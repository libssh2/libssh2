/*
 * Copyright (C) Daiki Ueno
 * Copyright (C) Daniel Stenberg
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright notice,
 *    this list of conditions and the following disclaimer in the documentation
 *    and/or other materials provided with the distribution.
 *
 * 3. Neither the name of the copyright holder nor the names of its
 *    contributors may be used to endorse or promote products derived from this
 *    software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
 * AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE
 * LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "libssh2_priv.h"

#include "agent.h"
#include "userauth.h"
#include "session.h"

#if defined(SSH2_AGENT_BACKEND_WIN32_OPENSSH) || \
    defined(SSH2_AGENT_BACKEND_UNIX)
#include <stdlib.h>  /* for getenv(), getenv_s(), _wgetenv_s() */
#ifdef SSH2_AGENT_BACKEND_WIN32_OPENSSH
#include <tchar.h>  /* for _tgetenv_s() */
#endif
#define OPENSSH_AUTH_SOCK "SSH_AUTH_SOCK"
#endif

/* Requests from client to agent for protocol 2 key operations */
#define SSH2_AGENTC_REQUEST_IDENTITIES 11
#define SSH2_AGENTC_SIGN_REQUEST       13
#if 0
#define SSH2_AGENTC_ADD_IDENTITY                 17
#define SSH2_AGENTC_REMOVE_IDENTITY              18
#define SSH2_AGENTC_REMOVE_ALL_IDENTITIES        19
#define SSH2_AGENTC_ADD_ID_CONSTRAINED           25

/* Key-type independent requests from client to agent */
#define SSH_AGENTC_ADD_SMARTCARD_KEY             20
#define SSH_AGENTC_REMOVE_SMARTCARD_KEY          21
#define SSH_AGENTC_LOCK                          22
#define SSH_AGENTC_UNLOCK                        23
#define SSH_AGENTC_ADD_SMARTCARD_KEY_CONSTRAINED 26

/* Generic replies from agent to client */
#define SSH_AGENT_FAILURE                        5
#define SSH_AGENT_SUCCESS                        6

/* Replies from agent to client for protocol 1 key operations */
#define SSH_AGENT_RSA_IDENTITIES_ANSWER          2
#define SSH_AGENT_RSA_RESPONSE                   4

/* Key constraint identifiers */
#define SSH_AGENT_CONSTRAIN_LIFETIME             1
#define SSH_AGENT_CONSTRAIN_CONFIRM              2
#endif

/* Replies from agent to client for protocol 2 key operations */
#define SSH2_AGENT_IDENTITIES_ANSWER 12
#define SSH2_AGENT_SIGN_RESPONSE     14

/* Signature request methods */
#define SSH_AGENT_RSA_SHA2_256 2
#define SSH_AGENT_RSA_SHA2_512 4

/* non-blocking mode on agent connection is not yet implemented, but
   for future use. */
typedef enum {
    agent_NB_state_init = 0,
    agent_NB_state_request_created,
    agent_NB_state_request_length_sent,
    agent_NB_state_request_sent,
    agent_NB_state_response_length_received,
    agent_NB_state_response_received
} agent_nonblocking_states;

struct agent_transaction_ctx {
    unsigned char *request;
    size_t request_len;
    unsigned char *response;
    size_t response_len;
    agent_nonblocking_states state;
    size_t send_recv_total;
};

struct agent_publickey {
    struct list_node node;

    /* this is the struct we expose externally */
    struct libssh2_agent_publickey external;
};

struct agent_ops {
    int (*connect_it)(LIBSSH2_AGENT *agent);  /* prevent name clash with
                                                 POSIX connect() */
    int (*transact)(LIBSSH2_AGENT *agent,
                    struct agent_transaction_ctx *transctx);
    int (*disconnect)(LIBSSH2_AGENT *agent);
};

struct _LIBSSH2_AGENT {
    LIBSSH2_SESSION *session;  /* the session this "belongs to" */

    libssh2_socket_t fd;

    struct agent_ops *ops;

    struct agent_transaction_ctx transctx;
    struct agent_publickey *identity;
    struct list_head head;              /* list of public keys */

    char *identity_agent_path; /* Path to a custom identity agent socket */

#ifdef SSH2_AGENT_BACKEND_WIN32_OPENSSH
    OVERLAPPED overlapped;
    HANDLE pipe;
    BOOL pending_io;
#endif
};

#ifdef SSH2_AGENT_BACKEND_WIN32_PAGEANT
/* Code to talk to Pageant was taken from PuTTY.
 *
 * Portions copyright Robert de Bath, Joris van Rantwijk, Delian
 * Delchev, Andreas Schultz, Jeroen Massar, Wez Furlong, Nicolas
 * Barry, Justin Bradford, Ben Harris, Malcolm Smith, Ahmad Khalifa,
 * Markus Kuhn, Colin Watson, and CORE SDI S.A.
 */
#define PAGEANT_COPYDATA_ID 0x804e50ba /* random goop */

/* Pageant is the only user of user32.dll in libssh2. Resolve the two
   functions it needs on first use, so that loading libssh2 does not map
   user32.dll (and gdi32.dll with it) into every process that links it. */
typedef HWND (WINAPI *pageant_findwindow_fn)(LPCTSTR, LPCTSTR);
typedef LRESULT (WINAPI *pageant_sendmessage_fn)(HWND, UINT, WPARAM, LPARAM);

static FARPROC pageant_user32_proc(const char *name)
{
    HMODULE user32 = GetModuleHandleW(L"user32.dll");
    if(!user32) {
        /* Load it by full path from the system directory, so that the DLL
           search order does not matter */
        static const WCHAR dll[] = L"\\user32.dll";
        WCHAR path[MAX_PATH];
        UINT len = GetSystemDirectoryW(path, MAX_PATH);
        if(len && len + sizeof(dll) / sizeof(dll[0]) <= MAX_PATH) {
            memcpy(path + len, dll, sizeof(dll));
            /* !checksrc! disable BANNEDFUNC 1 */
            user32 = LoadLibraryW(path);
        }
    }
    return user32 ? GetProcAddress(user32, name) : NULL;
}

static HWND pageant_find_window(void)
{
    pageant_findwindow_fn fn;
#ifdef UNICODE
    FARPROC proc = pageant_user32_proc("FindWindowW");
#else
    FARPROC proc = pageant_user32_proc("FindWindowA");
#endif
    if(!proc)
        return NULL;
#if defined(__clang__) && __clang_major__ >= 16
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wcast-function-type-strict"
#elif defined(__GNUC__) && __GNUC__ >= 8
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wcast-function-type"
#endif
    fn = (pageant_findwindow_fn)proc;
#if defined(__clang__) && __clang_major__ >= 16
#pragma clang diagnostic pop
#elif defined(__GNUC__) && __GNUC__ >= 8
#pragma GCC diagnostic pop
#endif
    return fn(TEXT("Pageant"), TEXT("Pageant"));
}

static LRESULT pageant_send_message(HWND hwnd, UINT msg, WPARAM wparam,
                                    LPARAM lparam)
{
    pageant_sendmessage_fn fn;
#ifdef UNICODE
    FARPROC proc = pageant_user32_proc("SendMessageW");
#else
    FARPROC proc = pageant_user32_proc("SendMessageA");
#endif
    if(!proc)
        return 0;
#if defined(__clang__) && __clang_major__ >= 16
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wcast-function-type-strict"
#elif defined(__GNUC__) && __GNUC__ >= 8
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wcast-function-type"
#endif
    fn = (pageant_sendmessage_fn)proc;
#if defined(__clang__) && __clang_major__ >= 16
#pragma clang diagnostic pop
#elif defined(__GNUC__) && __GNUC__ >= 8
#pragma GCC diagnostic pop
#endif
    return fn(hwnd, msg, wparam, lparam);
}

static int agent_connect_pageant(LIBSSH2_AGENT *agent)
{
    HWND hwnd;
    hwnd = pageant_find_window();
    if(!hwnd)
        return ssh2_err(agent->session, LIBSSH2_ERROR_AGENT_PROTOCOL,
                        "failed connecting agent");
    agent->fd = 0; /* Mark as the connection has been established */
    return LIBSSH2_ERROR_NONE;
}

static int agent_transact_pageant(LIBSSH2_AGENT *agent,
                                  struct agent_transaction_ctx *transctx)
{
    HWND hwnd;
    char mapname[23];
    HANDLE filemap;
    unsigned char *p;
    unsigned char *p2;
    LRESULT id;
    COPYDATASTRUCT cds;

    if(!transctx || transctx->request_len > AGENT_MAX_MSGLEN - 4)
        return ssh2_err(agent->session, LIBSSH2_ERROR_INVAL, "illegal input");

    hwnd = pageant_find_window();
    if(!hwnd)
        return ssh2_err(agent->session, LIBSSH2_ERROR_AGENT_PROTOCOL,
                        "found no pageant");

    ssh2_snprintf(mapname, sizeof(mapname),
                  "PageantRequest%08lx", GetCurrentThreadId());
    filemap = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE,
                                 0, AGENT_MAX_MSGLEN, mapname);

    if(!filemap || filemap == INVALID_HANDLE_VALUE)
        return ssh2_err(agent->session, LIBSSH2_ERROR_AGENT_PROTOCOL,
                        "failed setting up pageant filemap");

    p2 = p = MapViewOfFile(filemap, FILE_MAP_WRITE, 0, 0, 0);
    if(!p || !p2) {
        CloseHandle(filemap);
        return ssh2_err(agent->session, LIBSSH2_ERROR_AGENT_PROTOCOL,
                        "failed to open pageant filemap for writing");
    }

    ssh2_store_str(&p2, transctx->request, transctx->request_len);

    cds.dwData = PAGEANT_COPYDATA_ID;
    cds.cbData = (DWORD)(1 + strlen(mapname));
    cds.lpData = mapname;

    id = pageant_send_message(hwnd, WM_COPYDATA, (WPARAM)NULL, (LPARAM)&cds);
    if(id > 0) {
        transctx->response_len = ssh2_ntohu32(p);
        if(transctx->response_len > AGENT_MAX_MSGLEN - 4) {
            UnmapViewOfFile(p);
            CloseHandle(filemap);
            return ssh2_err(agent->session, LIBSSH2_ERROR_AGENT_PROTOCOL,
                            "agent response too large");
        }
        transctx->response = SSH2_ALLOC(agent->session,
                                        transctx->response_len);
        if(!transctx->response) {
            UnmapViewOfFile(p);
            CloseHandle(filemap);
            return ssh2_err(agent->session, LIBSSH2_ERROR_ALLOC,
                            "agent malloc failed");
        }
        memcpy(transctx->response, p + 4, transctx->response_len);
    }
    else {
        UnmapViewOfFile(p);
        CloseHandle(filemap);
        return ssh2_err(agent->session, LIBSSH2_ERROR_AGENT_PROTOCOL,
                        "pageant did not handle message");
    }

    UnmapViewOfFile(p);
    CloseHandle(filemap);
    return LIBSSH2_ERROR_NONE;
}

static int agent_disconnect_pageant(LIBSSH2_AGENT *agent)
{
    agent->fd = LIBSSH2_INVALID_SOCKET;
    return LIBSSH2_ERROR_NONE;
}

static struct agent_ops agent_ops_pageant = {
    agent_connect_pageant,
    agent_transact_pageant,
    agent_disconnect_pageant
};
#endif /* SSH2_AGENT_BACKEND_WIN32_PAGEANT */

#ifdef SSH2_AGENT_BACKEND_WIN32_OPENSSH

/* Code to talk to OpenSSH was taken and modified from the Win32 port of
 * Portable OpenSSH by the PowerShell team. Commit
 * 8ab565c53f3619d6a1f5ac229e212cad8a52852c of
 * https://github.com/PowerShell/openssh-portable.git was used as the base,
 * specifically the following files:
 *
 * - contrib\win32\win32compat\fileio.c
 *   - Structure of agent_connect_openssh from ssh_get_authentication_socket
 *   - Structure of agent_transact_openssh from ssh_request_reply
 * - contrib\win32\win32compat\wmain_common.c
 *   - Windows equivalent functions for common Unix functions, inlined into
 *     this implementation
 *     - fileio_connect replacing connect
 *     - fileio_read replacing read
 *     - fileio_write replacing write
 *     - fileio_close replacing close
 *
 * Author: Tatu Ylonen <ylo@cs.hut.fi>
 * Copyright (C) 1995 Tatu Ylonen <ylo@cs.hut.fi>, Espoo, Finland
 *                    All rights reserved
 * Functions for connecting the local authentication agent.
 *
 * As far as I am concerned, the code I have written for this software
 * can be used freely for any purpose.  Any derived versions of this
 * software must be clearly marked as such, and if the derived work is
 * incompatible with the protocol description in the RFC file, it must be
 * called by a name other than "ssh" or "Secure Shell".
 *
 * SSH2 implementation,
 * Copyright (C) 2000 Markus Friedl.  All rights reserved.
 *
 * Copyright (C) 2015 Microsoft Corp.
 * All rights reserved
 * Microsoft openssh win32 port
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

static int agent_connect_openssh(LIBSSH2_AGENT *agent)
{
    int ret = LIBSSH2_ERROR_NONE;
    LPTSTR path = NULL;
    int path_to_free = 0;
    HANDLE pipe = INVALID_HANDLE_VALUE;
    HANDLE event = NULL;

    if(agent->identity_agent_path) {
#ifdef UNICODE
        int len = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
                                      agent->identity_agent_path, -1, NULL, 0);
        if(len <= 0) {
            ret = LIBSSH2_ERROR_INVAL;
            goto cleanup;
        }
        if(len > 32767) {
            ret = LIBSSH2_ERROR_OUT_OF_BOUNDARY;
            goto cleanup;
        }
        path = SSH2_ALLOC(agent->session, len * sizeof(TCHAR));
        if(!path) {
            ret = LIBSSH2_ERROR_ALLOC;
            goto cleanup;
        }
        path_to_free = 1;
        if(!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
                                agent->identity_agent_path, -1, path, len)) {
            ret = LIBSSH2_ERROR_INVAL;
            goto cleanup;
        }
#else
        path = agent->identity_agent_path;
#endif
    }
    else {
        size_t len = 0;
        if(!_tgetenv_s(&len, path, 0, _TEXT(OPENSSH_AUTH_SOCK)) &&
           len > 0 && len <= 32767) {
            path = SSH2_ALLOC(agent->session, len * sizeof(TCHAR));
            if(path) {
                if(!_tgetenv_s(&len, path, len, _TEXT(OPENSSH_AUTH_SOCK)))
                    path_to_free = 1;
                else
                    SSH2_SAFEFREE(agent->session, path);
            }
        }
        if(!path)
            path = SSH2_UNCONST(TEXT("\\\\.\\pipe\\openssh-ssh-agent"));
    }

    for(;;) {
        /* Non-blocking mode for agent connections is not implemented at
         * the point this was implemented. The code for Win32 OpenSSH
         * should support non-blocking I/O, but the code calling it does not
         * support it as of yet.
         * When non-blocking I/O is implemented for the surrounding code,
         * uncomment the following line to enable support within the Win32
         * OpenSSH code.
         */
        /* !checksrc! disable BANNEDFUNC 1 */
        pipe = CreateFile(path, GENERIC_READ | GENERIC_WRITE, 0, NULL,
                          OPEN_EXISTING, /* FILE_FLAG_OVERLAPPED | */
                          SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                          NULL);

        if(pipe != INVALID_HANDLE_VALUE)
            break;
        if(GetLastError() != ERROR_PIPE_BUSY)
            break;

        /* Wait up to 1 second for a pipe instance to become available */
        if(!WaitNamedPipe(path, 1000))
            break;
    }

    if(pipe == INVALID_HANDLE_VALUE) {
        ret = ssh2_err(agent->session, LIBSSH2_ERROR_AGENT_PROTOCOL,
                       "unable to connect to agent pipe");
        goto cleanup;
    }

    if(SetHandleInformation(pipe, HANDLE_FLAG_INHERIT, 0) == FALSE) {
        ret = ssh2_err(agent->session, LIBSSH2_ERROR_AGENT_PROTOCOL,
                       "unable to set handle information of agent pipe");
        goto cleanup;
    }

    event = CreateEvent(NULL, TRUE, FALSE, NULL);
    if(!event) {
        ret = ssh2_err(agent->session, LIBSSH2_ERROR_AGENT_PROTOCOL,
                       "unable to create async I/O event");
        goto cleanup;
    }

    agent->pipe = pipe;
    pipe = INVALID_HANDLE_VALUE;
    agent->overlapped.hEvent = event;
    event = NULL;
    agent->fd = 0; /* Mark as the connection has been established */

cleanup:
    if(event)
        CloseHandle(event);
    if(pipe != INVALID_HANDLE_VALUE)
        CloseHandle(pipe);
    if(path_to_free && path)
        SSH2_FREE(agent->session, path);
    return ret;
}

#define WIN32_RECV_SEND_ALL(func, agent, buffer, length, total)        \
    DWORD bytes_transferred;                                           \
    BOOL ret;                                                          \
    DWORD err;                                                         \
    int rc;                                                            \
                                                                       \
    while(*(total) < (length)) {                                       \
        if(!(agent)->pending_io) {                                     \
            ret = (func)((agent)->pipe, (char *)(buffer) + *(total),   \
                         (DWORD)((length) - *(total)),                 \
                         &bytes_transferred,                           \
                         &(agent)->overlapped);                        \
            if(ret && !bytes_transferred)                              \
                return LIBSSH2_ERROR_SOCKET_DISCONNECT;                \
        }                                                              \
        else                                                           \
            ret = GetOverlappedResult((agent)->pipe,                   \
                                      &(agent)->overlapped,            \
                                      &bytes_transferred, FALSE);      \
                                                                       \
        *(total) += bytes_transferred;                                 \
        if(!ret) {                                                     \
            err = GetLastError();                                      \
            if((!(agent)->pending_io && ERROR_IO_PENDING == err) ||    \
               ((agent)->pending_io && ERROR_IO_INCOMPLETE == err)) {  \
                (agent)->pending_io = TRUE;                            \
                return LIBSSH2_ERROR_EAGAIN;                           \
            }                                                          \
                                                                       \
            return LIBSSH2_ERROR_SOCKET_NONE;                          \
        }                                                              \
        (agent)->pending_io = FALSE;                                   \
    }                                                                  \
                                                                       \
    rc = (int)*(total);                                                \
    *(total) = 0;                                                      \
    return rc;

static int win32_openssh_send_all(LIBSSH2_AGENT *agent,
                                  void *buffer, size_t length,
                                  size_t *send_recv_total)
{
    WIN32_RECV_SEND_ALL(WriteFile, agent, buffer, length, send_recv_total)
}

static int win32_openssh_recv_all(LIBSSH2_AGENT *agent,
                                  void *buffer, size_t length,
                                  size_t *send_recv_total)
{
    WIN32_RECV_SEND_ALL(ReadFile, agent, buffer, length, send_recv_total)
}

static int agent_transact_openssh(LIBSSH2_AGENT *agent,
                                  struct agent_transaction_ctx *transctx)
{
    unsigned char buf[4];
    int rc;

    /* Send the length of the request */
    if(transctx->state == agent_NB_state_request_created) {
        ssh2_htonu32(buf, (uint32_t)transctx->request_len);
        rc = win32_openssh_send_all(agent, buf, sizeof(buf),
                                    &transctx->send_recv_total);
        if(rc == LIBSSH2_ERROR_EAGAIN)
            return LIBSSH2_ERROR_EAGAIN;
        else if(rc < 0)
            return ssh2_err(agent->session, LIBSSH2_ERROR_SOCKET_SEND,
                            "agent send failed");
        transctx->state = agent_NB_state_request_length_sent;
    }

    /* Send the request body */
    if(transctx->state == agent_NB_state_request_length_sent) {
        rc = win32_openssh_send_all(agent, transctx->request,
                                    transctx->request_len,
                                    &transctx->send_recv_total);
        if(rc == LIBSSH2_ERROR_EAGAIN)
            return LIBSSH2_ERROR_EAGAIN;
        else if(rc < 0)
            return ssh2_err(agent->session, LIBSSH2_ERROR_SOCKET_SEND,
                            "agent send failed");
        transctx->state = agent_NB_state_request_sent;
    }

    /* Receive the length of the body */
    if(transctx->state == agent_NB_state_request_sent) {
        rc = win32_openssh_recv_all(agent, buf, sizeof(buf),
                                    &transctx->send_recv_total);
        if(rc == LIBSSH2_ERROR_EAGAIN)
            return LIBSSH2_ERROR_EAGAIN;
        else if(rc < 0)
            return ssh2_err(agent->session, LIBSSH2_ERROR_SOCKET_RECV,
                            "agent recv failed");

        transctx->response_len = ssh2_ntohu32(buf);
        if(transctx->response_len > AGENT_MAX_MSGLEN - 4) {
            return ssh2_err(agent->session, LIBSSH2_ERROR_AGENT_PROTOCOL,
                            "agent response too large");
        }
        transctx->response = SSH2_ALLOC(agent->session,
                                        transctx->response_len);
        if(!transctx->response)
            return ssh2_err(agent->session, LIBSSH2_ERROR_ALLOC,
                            "agent malloc failed");

        transctx->state = agent_NB_state_response_length_received;
    }

    /* Receive the response body */
    if(transctx->state == agent_NB_state_response_length_received) {
        rc = win32_openssh_recv_all(agent, transctx->response,
                                    transctx->response_len,
                                    &transctx->send_recv_total);
        if(rc == LIBSSH2_ERROR_EAGAIN)
            return LIBSSH2_ERROR_EAGAIN;
        else if(rc < 0)
            return ssh2_err(agent->session, LIBSSH2_ERROR_SOCKET_RECV,
                            "agent recv failed");
        transctx->state = agent_NB_state_response_received;
    }

    return LIBSSH2_ERROR_NONE;
}

static int agent_disconnect_openssh(LIBSSH2_AGENT *agent)
{
    if(!CancelIo(agent->pipe))
        return ssh2_err(agent->session, LIBSSH2_ERROR_SOCKET_DISCONNECT,
                        "failed to cancel pending I/O of agent pipe");
    if(!CloseHandle(agent->overlapped.hEvent))
        return ssh2_err(agent->session, LIBSSH2_ERROR_SOCKET_DISCONNECT,
                        "failed to close handle to async I/O event");
    agent->overlapped.hEvent = NULL;
    /* let queued APCs (if any) drain */
    SleepEx(0, TRUE);
    if(!CloseHandle(agent->pipe))
        return ssh2_err(agent->session, LIBSSH2_ERROR_SOCKET_DISCONNECT,
                        "failed to close handle to agent pipe");

    agent->pipe = INVALID_HANDLE_VALUE;
    agent->fd = LIBSSH2_INVALID_SOCKET;

    return LIBSSH2_ERROR_NONE;
}

static struct agent_ops agent_ops_openssh = {
    agent_connect_openssh,
    agent_transact_openssh,
    agent_disconnect_openssh
};

#endif /* SSH2_AGENT_BACKEND_WIN32_OPENSSH */

#ifdef SSH2_AGENT_BACKEND_UNIX
static int agent_connect_unix(LIBSSH2_AGENT *agent)
{
    const char *path;
    struct sockaddr_un s_un;
    size_t plen;

    path = agent->identity_agent_path;
    if(!path) {
        path = getenv(OPENSSH_AUTH_SOCK);
        if(!path)
            return ssh2_err(agent->session, LIBSSH2_ERROR_BAD_USE,
                            "no auth sock variable");
    }

    agent->fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if(agent->fd < 0)
        return ssh2_err(agent->session, LIBSSH2_ERROR_BAD_SOCKET,
                        "failed creating socket");

    plen = strlen(path);
    if(plen >= sizeof(s_un.sun_path)) {
        close(agent->fd);
        return ssh2_err(agent->session, LIBSSH2_ERROR_AGENT_PROTOCOL,
                        "SSH_AUTH_SOCK path too long");
    }

    s_un.sun_family = AF_UNIX;
    memcpy(s_un.sun_path, path, plen);
    s_un.sun_path[plen] = '\0';

    if(connect(agent->fd, (struct sockaddr *)&s_un, sizeof(s_un)) != 0) {
        close(agent->fd);
        return ssh2_err(agent->session, LIBSSH2_ERROR_AGENT_PROTOCOL,
                        "failed connecting with agent");
    }

    return LIBSSH2_ERROR_NONE;
}

#define RECV_SEND_ALL(func, socket, buffer, length, flags, abstract)      \
    do {                                                                  \
        size_t finished = 0;                                              \
                                                                          \
        while(finished < (length)) {                                      \
            ssize_t rc;                                                   \
            rc = (func)(socket,                                           \
                        (char *)(buffer) + finished, (length) - finished, \
                        flags, abstract);                                 \
            if(rc < 0)                                                    \
                return rc;                                                \
            else if(!rc)                                                  \
                return LIBSSH2_ERROR_SOCKET_DISCONNECT;                   \
                                                                          \
            finished += rc;                                               \
        }                                                                 \
                                                                          \
        return finished;                                                  \
    } while(0)

static ssize_t agent_send_all(LIBSSH2_SEND_FUNC(func), libssh2_socket_t socket,
                              const void *buffer, size_t length,
                              int flags, void **abstract)
{
    RECV_SEND_ALL(func, socket, SSH2_UNCONST(buffer), length, flags, abstract);
}

static ssize_t agent_recv_all(LIBSSH2_RECV_FUNC(func), libssh2_socket_t socket,
                              void *buffer, size_t length,
                              int flags, void **abstract)
{
    RECV_SEND_ALL(func, socket, buffer, length, flags, abstract);
}

static int agent_transact_unix(LIBSSH2_AGENT *agent,
                               struct agent_transaction_ctx *transctx)
{
    unsigned char buf[4];
    int rc;

    /* Send the length of the request */
    if(transctx->state == agent_NB_state_request_created) {
        ssh2_htonu32(buf, (uint32_t)transctx->request_len);
        rc = (int)agent_send_all(agent->session->send_cb, agent->fd,
                                 buf, sizeof(buf), 0,
                                 &agent->session->abstract);
        if(rc == -EAGAIN)
            return LIBSSH2_ERROR_EAGAIN;
        else if(rc < 0)
            return ssh2_err(agent->session, LIBSSH2_ERROR_SOCKET_SEND,
                            "agent send failed");
        transctx->state = agent_NB_state_request_length_sent;
    }

    /* Send the request body */
    if(transctx->state == agent_NB_state_request_length_sent) {
        rc = (int)agent_send_all(agent->session->send_cb, agent->fd,
                                 transctx->request, transctx->request_len, 0,
                                 &agent->session->abstract);
        if(rc == -EAGAIN)
            return LIBSSH2_ERROR_EAGAIN;
        else if(rc < 0)
            return ssh2_err(agent->session, LIBSSH2_ERROR_SOCKET_SEND,
                            "agent send failed");
        transctx->state = agent_NB_state_request_sent;
    }

    /* Receive the length of the response */
    if(transctx->state == agent_NB_state_request_sent) {
        rc = (int)agent_recv_all(agent->session->recv_cb, agent->fd,
                                 buf, sizeof(buf), 0,
                                 &agent->session->abstract);
        if(rc < 0) {
            if(rc == -EAGAIN)
                return LIBSSH2_ERROR_EAGAIN;
            return ssh2_err(agent->session, LIBSSH2_ERROR_SOCKET_RECV,
                            "agent recv failed");
        }
        transctx->response_len = ssh2_ntohu32(buf);
        if(transctx->response_len > AGENT_MAX_MSGLEN - 4) {
            return ssh2_err(agent->session, LIBSSH2_ERROR_AGENT_PROTOCOL,
                            "agent response too large");
        }
        transctx->response = SSH2_ALLOC(agent->session,
                                        transctx->response_len);
        if(!transctx->response)
            return ssh2_err(agent->session, LIBSSH2_ERROR_ALLOC,
                            "agent malloc failed");

        transctx->state = agent_NB_state_response_length_received;
    }

    /* Receive the response body */
    if(transctx->state == agent_NB_state_response_length_received) {
        rc = (int)agent_recv_all(agent->session->recv_cb, agent->fd,
                                 transctx->response, transctx->response_len, 0,
                                 &agent->session->abstract);
        if(rc < 0) {
            if(rc == -EAGAIN)
                return LIBSSH2_ERROR_EAGAIN;
            return ssh2_err(agent->session, LIBSSH2_ERROR_SOCKET_RECV,
                            "agent recv failed");
        }
        transctx->state = agent_NB_state_response_received;
    }

    return LIBSSH2_ERROR_NONE;
}

static int agent_disconnect_unix(LIBSSH2_AGENT *agent)
{
    if(close(agent->fd) == -1)
        return ssh2_err(agent->session, LIBSSH2_ERROR_SOCKET_DISCONNECT,
                        "failed closing the agent socket");

    agent->fd = LIBSSH2_INVALID_SOCKET;

    return LIBSSH2_ERROR_NONE;
}

static struct agent_ops agent_ops_unix = {
    agent_connect_unix,
    agent_transact_unix,
    agent_disconnect_unix
};
#endif /* SSH2_AGENT_BACKEND_UNIX */

static struct {
    const char *name;
    struct agent_ops *ops;
} agent_supported_backends[] = {
#ifdef SSH2_AGENT_BACKEND_WIN32_PAGEANT
    { SSH2_AGENT_BACKEND_WIN32_PAGEANT, &agent_ops_pageant },
#endif
#ifdef SSH2_AGENT_BACKEND_WIN32_OPENSSH
    { SSH2_AGENT_BACKEND_WIN32_OPENSSH, &agent_ops_openssh },
#endif
#ifdef SSH2_AGENT_BACKEND_UNIX
    { SSH2_AGENT_BACKEND_UNIX, &agent_ops_unix },
#endif
    { NULL, NULL }
};

static int agent_sign(LIBSSH2_SESSION *session,
                      unsigned char **sig, size_t *sig_len,
                      const unsigned char *data, size_t data_len,
                      void **abstract)
{
    LIBSSH2_AGENT *agent = (LIBSSH2_AGENT *)(*abstract);
    struct agent_transaction_ctx *transctx = &agent->transctx;
    struct agent_publickey *identity = agent->identity;
    size_t len, method_len;
    unsigned char *s;
    int rc;
    char *method_name = NULL;
    uint32_t sign_flags = 0;

    len = 1 + 4 + 4 + 4;  /* fixed parts */
    if(identity->external.blob_len > UINT32_MAX - len ||
       data_len > UINT32_MAX - len - identity->external.blob_len)
        return ssh2_err(session, LIBSSH2_ERROR_OUT_OF_BOUNDARY,
                        "Agent sign request too large");
    len += identity->external.blob_len + data_len;

    /* Create a request to sign the data */
    if(transctx->state == agent_NB_state_init) {
        s = transctx->request = SSH2_ALLOC(session, len);
        if(!transctx->request)
            return ssh2_err(session, LIBSSH2_ERROR_ALLOC, "out of memory");

        *s++ = SSH2_AGENTC_SIGN_REQUEST;
        /* key blob */
        ssh2_store_str(&s, identity->external.blob,
                           identity->external.blob_len);
        /* data */
        ssh2_store_str(&s, data, data_len);

        /* flags */
        if(session->userauth_pblc_method && *session->userauth_pblc_method) {
            if(!strcmp(session->userauth_pblc_method, "rsa-sha2-512"))
                sign_flags = SSH_AGENT_RSA_SHA2_512;
            else if(!strcmp(session->userauth_pblc_method, "rsa-sha2-256"))
                sign_flags = SSH_AGENT_RSA_SHA2_256;
        }
        ssh2_store_u32(&s, sign_flags);

        transctx->request_len = s - transctx->request;
        transctx->send_recv_total = 0;
        transctx->state = agent_NB_state_request_created;
    }

    /* Make sure to be re-called as a result of EAGAIN. */
    if(*transctx->request != SSH2_AGENTC_SIGN_REQUEST)
        return ssh2_err(session, LIBSSH2_ERROR_BAD_USE, "illegal request");

    /* if no agent has been connected, bail out */
    if(!agent->ops)
        return ssh2_err(session, LIBSSH2_ERROR_BAD_USE, "agent not connected");

    rc = agent->ops->transact(agent, transctx);
    if(rc)
        goto error;

    SSH2_SAFEFREE(session, transctx->request);

    len = transctx->response_len;
    s = transctx->response;
    if(len < 1) {
        rc = LIBSSH2_ERROR_AGENT_PROTOCOL;
        goto error;
    }
    if(*s != SSH2_AGENT_SIGN_RESPONSE) {
        rc = LIBSSH2_ERROR_AGENT_PROTOCOL;
        goto error;
    }
    len--;
    s++;

    /* Skip the entire length of the signature */
    if(len < 4) {
        rc = LIBSSH2_ERROR_AGENT_PROTOCOL;
        goto error;
    }
    len -= 4;
    s += 4;

    /* Skip signing method */
    if(len < 4) {
        rc = LIBSSH2_ERROR_AGENT_PROTOCOL;
        goto error;
    }

    /* method length */
    method_len = ssh2_ntohu32(s);
    len -= 4;
    s += 4;

    if(len < method_len) {
        rc = LIBSSH2_ERROR_AGENT_PROTOCOL;
        goto error;
    }

    /* method name */
    method_name = SSH2_ALLOC(session, method_len + 1);
    if(!method_name) {
        rc = LIBSSH2_ERROR_ALLOC;
        goto error;
    }
    memcpy(method_name, s, method_len);
    method_name[method_len] = '\0';
    len -= method_len;
    s += method_len;

    ssh2_userauth_plain_method(session->userauth_pblc_method);

    if(method_len != strlen(method_name)) {
        ssh2_deb((session, LIBSSH2_TRACE_KEX,
                  "Agent sign method contains null byte"));
        rc = LIBSSH2_ERROR_INVAL;
        goto error;
    }

    /* check to see if we match requested */
    if(strcmp(method_name, session->userauth_pblc_method)) {
        ssh2_deb((session, LIBSSH2_TRACE_KEX, "Agent sign method %.*s",
                  (int)method_len, method_name));
        rc = LIBSSH2_ERROR_ALGO_UNSUPPORTED;
        goto error;
    }

    /* Read the signature */
    if(len < 4) {
        rc = LIBSSH2_ERROR_AGENT_PROTOCOL;
        goto error;
    }

    *sig_len = ssh2_ntohu32(s);
    len -= 4;
    s += 4;

    if(len < *sig_len) {
        rc = LIBSSH2_ERROR_AGENT_PROTOCOL;
        goto error;
    }

    *sig = SSH2_ALLOC(session, *sig_len);
    if(!*sig) {
        rc = LIBSSH2_ERROR_ALLOC;
        goto error;
    }
    memcpy(*sig, s, *sig_len);

error:

    if(method_name)
        SSH2_FREE(session, method_name);

    SSH2_SAFEFREE(session, transctx->request);
    SSH2_SAFEFREE(session, transctx->response);

    transctx->state = agent_NB_state_init;

    return ssh2_err(session, rc, "agent sign failure");
}

static int agent_list_identities(LIBSSH2_AGENT *agent)
{
    static const unsigned char c = SSH2_AGENTC_REQUEST_IDENTITIES;

    struct agent_transaction_ctx *transctx = &agent->transctx;
    ssize_t len;
    size_t num_identities;
    unsigned char *s;
    int rc;

    /* Create a request to list identities */
    if(transctx->state == agent_NB_state_init) {
        transctx->request = SSH2_UNCONST(&c);
        transctx->request_len = 1;
        transctx->send_recv_total = 0;
        transctx->state = agent_NB_state_request_created;
    }

    /* Make sure to be re-called as a result of EAGAIN. */
    if(*transctx->request != SSH2_AGENTC_REQUEST_IDENTITIES)
        return ssh2_err(agent->session, LIBSSH2_ERROR_BAD_USE,
                        "illegal agent request");

    if(!agent->ops)
        /* if no agent has been connected, bail out */
        return ssh2_err(agent->session, LIBSSH2_ERROR_BAD_USE,
                        "agent not connected");

    rc = agent->ops->transact(agent, transctx);
    if(rc) {
        SSH2_SAFEFREE(agent->session, transctx->response);
        return rc;
    }
    transctx->request = NULL;

    len = transctx->response_len;
    s = transctx->response;
    if(len < 1) {
        rc = LIBSSH2_ERROR_AGENT_PROTOCOL;
        goto error;
    }
    if(*s != SSH2_AGENT_IDENTITIES_ANSWER) {
        rc = LIBSSH2_ERROR_AGENT_PROTOCOL;
        goto error;
    }
    len--;
    s++;

    /* Read the length of identities */
    if(len < 4) {
        rc = LIBSSH2_ERROR_AGENT_PROTOCOL;
        goto error;
    }
    num_identities = ssh2_ntohu32(s);
    len -= 4;
    s += 4;

    if(num_identities > 1024) {
        rc = LIBSSH2_ERROR_OUT_OF_BOUNDARY;
        goto error;
    }

    while(num_identities--) {
        struct agent_publickey *identity;
        size_t comment_len;

        /* Read the length of the blob */
        if(len < 4) {
            rc = LIBSSH2_ERROR_AGENT_PROTOCOL;
            goto error;
        }
        identity = SSH2_ALLOC(agent->session, sizeof(*identity));
        if(!identity) {
            rc = LIBSSH2_ERROR_ALLOC;
            goto error;
        }
        identity->external.blob_len = ssh2_ntohu32(s);
        len -= 4;
        s += 4;

        if(identity->external.blob_len > (256 * 1024)) {
            rc = LIBSSH2_ERROR_OUT_OF_BOUNDARY;
            SSH2_FREE(agent->session, identity);
            goto error;
        }
        /* Read the blob */
        if((size_t)len < identity->external.blob_len) {
            rc = LIBSSH2_ERROR_AGENT_PROTOCOL;
            SSH2_FREE(agent->session, identity);
            goto error;
        }

        identity->external.blob = SSH2_ALLOC(agent->session,
                                             identity->external.blob_len);
        if(!identity->external.blob) {
            rc = LIBSSH2_ERROR_ALLOC;
            SSH2_FREE(agent->session, identity);
            goto error;
        }
        memcpy(identity->external.blob, s, identity->external.blob_len);
        len -= identity->external.blob_len;
        s += identity->external.blob_len;

        /* Read the length of the comment */
        if(len < 4) {
            rc = LIBSSH2_ERROR_AGENT_PROTOCOL;
            SSH2_FREE(agent->session, identity->external.blob);
            SSH2_FREE(agent->session, identity);
            goto error;
        }
        comment_len = ssh2_ntohu32(s);
        len -= 4;
        s += 4;

        if(comment_len > (64 * 1024)) {
            rc = LIBSSH2_ERROR_OUT_OF_BOUNDARY;
            SSH2_FREE(agent->session, identity->external.blob);
            SSH2_FREE(agent->session, identity);
            goto error;
        }
        if(comment_len > (size_t)len) {
            rc = LIBSSH2_ERROR_AGENT_PROTOCOL;
            SSH2_FREE(agent->session, identity->external.blob);
            SSH2_FREE(agent->session, identity);
            goto error;
        }
        /* Read the comment */
        len -= comment_len;

        identity->external.comment = SSH2_ALLOC(agent->session,
                                                comment_len + 1);
        if(!identity->external.comment) {
            rc = LIBSSH2_ERROR_ALLOC;
            SSH2_FREE(agent->session, identity->external.blob);
            SSH2_FREE(agent->session, identity);
            goto error;
        }
        identity->external.comment[comment_len] = '\0';
        memcpy(identity->external.comment, s, comment_len);
        s += comment_len;

        ssh2_list_add(&agent->head, &identity->node);
    }
error:
    SSH2_SAFEFREE(agent->session, transctx->response);

    return ssh2_err(agent->session, rc, "agent list id failed");
}

static void agent_free_identities(LIBSSH2_AGENT *agent)
{
    struct agent_publickey *node;
    struct agent_publickey *next;

    for(node = ssh2_list_first(&agent->head); node; node = next) {
        next = ssh2_list_next(&node->node);
        SSH2_FREE(agent->session, node->external.blob);
        SSH2_FREE(agent->session, node->external.comment);
        SSH2_FREE(agent->session, node);
    }
    ssh2_list_init(&agent->head);
}

#define AGENT_PUBLICKEY_MAGIC 0x3bdefed2
/*
 * Copies data from the internal to the external representation struct.
 */
static struct libssh2_agent_publickey *agent_publickey_to_external(
    struct agent_publickey *node)
{
    struct libssh2_agent_publickey *ext = &node->external;

    ext->magic = AGENT_PUBLICKEY_MAGIC;
    ext->node = node;

    return ext;
}

/*
 * Init an ssh-agent handle. Returns the pointer to the handle.
 */
LIBSSH2_AGENT *libssh2_agent_init(LIBSSH2_SESSION *session)
{
    LIBSSH2_AGENT *agent;

    agent = SSH2_CALLOC(session, sizeof(*agent));
    if(!agent) {
        ssh2_err(session, LIBSSH2_ERROR_ALLOC,
                 "Unable to allocate space for agent connection");
        return NULL;
    }
    agent->fd = LIBSSH2_INVALID_SOCKET;
    agent->session = session;
    agent->identity_agent_path = NULL;
    ssh2_list_init(&agent->head);

#ifdef SSH2_AGENT_BACKEND_WIN32_OPENSSH
    agent->pipe = INVALID_HANDLE_VALUE;
    memset(&agent->overlapped, 0, sizeof(OVERLAPPED));
    agent->pending_io = FALSE;
#endif

    return agent;
}

/*
 * Connect to an ssh-agent.
 *
 * Returns 0 if succeeded, or a negative value for error.
 */
int libssh2_agent_connect(LIBSSH2_AGENT *agent)
{
    int i, rc = LIBSSH2_ERROR_METHOD_NOT_SUPPORTED;

    if(!agent)
        return LIBSSH2_ERROR_BAD_USE;

    for(i = 0; agent_supported_backends[i].name; i++) {
        agent->ops = agent_supported_backends[i].ops;
        rc = agent->ops->connect_it(agent);
        if(!rc)
            return LIBSSH2_ERROR_NONE;
    }
    return rc;
}

/*
 * Request ssh-agent to list identities.
 *
 * Returns 0 if succeeded, or a negative value for error.
 */
int libssh2_agent_list_identities(LIBSSH2_AGENT *agent)
{
    if(!agent)
        return LIBSSH2_ERROR_BAD_USE;

    memset(&agent->transctx, 0, sizeof(agent->transctx));
    /* Abandon the last fetched identities */
    agent_free_identities(agent);
    return agent_list_identities(agent);
}

/*
 * Traverse the internal list of public keys. Pass NULL to 'prev' to get
 * the first one. Or pass a pointer to the previously returned one to get the
 * next.
 *
 * Returns:
 * 0 if a fine public key was stored in 'store'
 * 1 if end of public keys
 * [negative] on errors
 */
int libssh2_agent_get_identity(LIBSSH2_AGENT *agent,
                               struct libssh2_agent_publickey **store,
                               struct libssh2_agent_publickey *prev)
{
    struct agent_publickey *node;

    if(!agent)
        return LIBSSH2_ERROR_BAD_USE;

    if(prev && prev->node) {
        /* we have a starting point */
        struct agent_publickey *prev_node = prev->node;

        /* get the next node in the list */
        node = ssh2_list_next(&prev_node->node);
    }
    else
        node = ssh2_list_first(&agent->head);

    if(!node)
        /* no (more) node */
        return 1;

    *store = agent_publickey_to_external(node);

    return 0;
}

/*
 * Do publickey user authentication with the help of ssh-agent.
 *
 * Returns 0 if succeeded, or a negative value for error.
 */
int libssh2_agent_userauth(LIBSSH2_AGENT *agent,
                           const char *username,
                           struct libssh2_agent_publickey *identity)
{
    void *abstract = agent;
    int rc;

    if(!agent)
        return LIBSSH2_ERROR_BAD_USE;

    if(agent->session->userauth_pblc_state == ssh2_NB_state_idle) {
        memset(&agent->transctx, 0, sizeof(agent->transctx));
        agent->identity = identity->node;
    }

    BLOCK_ADJUST(rc, agent->session,
                 ssh2_userauth_publickey(agent->session, username,
                                         strlen(username),
                                         identity->blob,
                                         identity->blob_len,
                                         agent_sign,
                                         &abstract));
    return rc;
}

/*
 * Sign a payload using a system-installed ssh-agent.
 *
 * Returns 0 if succeeded, or a negative value for error.
 */
int libssh2_agent_sign(LIBSSH2_AGENT *agent,
                       struct libssh2_agent_publickey *identity,
                       unsigned char **sig,
                       size_t *s_len,
                       const unsigned char *data,
                       size_t d_len,
                       const char *method,
                       unsigned int method_len)
{
    void *abstract = agent;
    int rc;
    uint32_t key_kind_len;

    if(!agent)
        return LIBSSH2_ERROR_BAD_USE;

    if(agent->session->userauth_pblc_state == ssh2_NB_state_idle) {
        memset(&agent->transctx, 0, sizeof(agent->transctx));
        agent->identity = identity->node;
    }

    if(identity->blob_len < sizeof(uint32_t))
        return LIBSSH2_ERROR_BUFFER_TOO_SMALL;

    key_kind_len = ssh2_ntohu32(identity->blob);

    if(identity->blob_len < sizeof(uint32_t) + key_kind_len)
        return LIBSSH2_ERROR_BUFFER_TOO_SMALL;

    agent->session->userauth_pblc_method = SSH2_ALLOC(agent->session,
                                                      method_len + 1);
    if(!agent->session->userauth_pblc_method)
        return LIBSSH2_ERROR_ALLOC;

    memcpy(agent->session->userauth_pblc_method, method, method_len);
    agent->session->userauth_pblc_method[method_len] = '\0';

    if(method_len != strlen(agent->session->userauth_pblc_method)) {
        rc = ssh2_err(agent->session, LIBSSH2_ERROR_INVAL,
                      "Identity method contains null byte");
        goto cleanup;
    }

    rc = agent_sign(agent->session, sig, s_len, data, d_len, &abstract);

cleanup:

    SSH2_SAFEFREE(agent->session, agent->session->userauth_pblc_method);

    return rc;
}

/*
 * Close a connection to an ssh-agent.
 *
 * Returns 0 if succeeded, or a negative value for error.
 */
int libssh2_agent_disconnect(LIBSSH2_AGENT *agent)
{
    if(!agent)
        return LIBSSH2_ERROR_BAD_USE;

    if(agent->ops && agent->fd != LIBSSH2_INVALID_SOCKET)
        return agent->ops->disconnect(agent);
    return LIBSSH2_ERROR_NONE;
}

/*
 * Free an ssh-agent handle.  This function also frees the internal
 * collection of public keys.
 */
void libssh2_agent_free(LIBSSH2_AGENT *agent)
{
    if(!agent)
        return;

    /* Allow connection freeing when the socket has lost its connection */
    if(agent->fd != LIBSSH2_INVALID_SOCKET)
        libssh2_agent_disconnect(agent);

    if(agent->identity_agent_path)
        SSH2_FREE(agent->session, agent->identity_agent_path);

    agent_free_identities(agent);
    SSH2_FREE(agent->session, agent);
}

/*
 * Allows a custom agent socket path beyond SSH_AUTH_SOCK env
 */
void libssh2_agent_set_identity_path(LIBSSH2_AGENT *agent, const char *path)
{
    if(!agent)
        return;

    if(agent->identity_agent_path)
        SSH2_SAFEFREE(agent->session, agent->identity_agent_path);

    if(path) {
        size_t path_len = strlen(path);
        if(path_len < SIZE_MAX - 1) {
            char *path_buf = SSH2_ALLOC(agent->session, path_len + 1);
            if(path_buf) {
                memcpy(path_buf, path, path_len);
                path_buf[path_len] = '\0';
                agent->identity_agent_path = path_buf;
            }
        }
    }
}

/*
 * Returns the custom agent socket path if set
 */
const char *libssh2_agent_get_identity_path(LIBSSH2_AGENT *agent)
{
    if(!agent)
        return NULL;

    return agent->identity_agent_path;
}
