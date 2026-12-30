/* Copyright (C) The libssh2 project and its contributors.
 *
 * libssh2 test for SCP when the remote command fails with a message on stderr
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "runner.h"

/* Silence the remote scp and leave only a message on stderr, to get what a
   server without scp replies. */
#define REMOTE_PATH "x </dev/null >/dev/null 2>&1; echo 'scp: not found' >&2"

static int check_failed(LIBSSH2_SESSION *session, LIBSSH2_CHANNEL *channel,
                        const char *function)
{
    int err;

    if(channel) {
        fprintf(stderr, "%s returned a channel for a failed command\n",
                function);
        libssh2_channel_free(channel);
        return 1;
    }

    err = libssh2_session_last_errno(session);
    if(err != LIBSSH2_ERROR_SCP_PROTOCOL) {
        fprintf(stderr, "%s set unexpected error: %d\n", function, err);
        return 1;
    }

    return 0;
}

int test(LIBSSH2_SESSION *session)
{
    libssh2_struct_stat sb;
    int failed;

    /* set in Dockerfile */
    if(test_auth_pubkey(session, 0, "libssh2", NULL,
                        "keys/id_rsa_pem.pub",
                        "keys/id_rsa_pem"))
        return 1;

    /* let the remote shell interpret REMOTE_PATH */
    if(libssh2_session_flag(session, LIBSSH2_FLAG_QUOTE_PATHS, 0)) {
        print_last_session_error("libssh2_session_flag");
        return 1;
    }

    failed = check_failed(session,
                          libssh2_scp_recv2(session, REMOTE_PATH, &sb),
                          "libssh2_scp_recv2");
    failed |= check_failed(session,
                           libssh2_scp_send64(session, REMOTE_PATH, 0644, 1,
                                              0, 0),
                           "libssh2_scp_send64");

    return failed;
}
