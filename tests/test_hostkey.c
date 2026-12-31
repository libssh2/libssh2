/* Copyright (C) The libssh2 project and its contributors.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "runner.h"
#include <string.h>

static const char EXPECTED_RSA_HOSTKEY[] =
    "AAAAB3NzaC1yc2EAAAABIwAAAQEArrr/JuJmaZligyfS8vcNur+mWR2ddDQtVdhHzdKU"
    "UoR6/Om6cvxpe61H1YZO1xCpLUBXmkki4HoNtYOpPB2W4V+8U4BDeVBD5crypEOE1+7B"
    "Am99fnEDxYIOZq2/jTP0yQmzCpWYS3COyFmkOL7sfX1wQMeW5zQT2WKcxC6FSWbhDqrB"
    "eNEGi687hJJoJ7YXgY/IdiYW5NcOuqRSWljjGS3dAJsHHWk4nJbhjEDXbPaeduMAwQU9"
    "i6ELfP3r+q6wdu0P4jWaoo3De1aYxnToV/ldXykpipON4NPamsb6Ph2qlJQKypq7J4iQ"
    "gkIIbCU1A31+4ExvcIVoxLQw/aTSbw==";

static const char EXPECTED_ECDSA_HOSTKEY[] =
    "AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBFu57owltkH3tjy9l"
    "Mf373ssUZChB+EdIQll9W0ZJQJj6RU23W7jW00DVf1MOd6sidSD9SrBB9yHUQEUH5n8mz"
    "6QT+Aj7hoA3uZ+PL4JxFRiBA0fJrfVYuLFlU0o8JeQSg==";

static const char EXPECTED_ED25519_HOSTKEY[] =
    "AAAAC3NzaC1lZDI1NTE5AAAAIO7Dhx/ox7Xoi/sg2GrR7j2x5NxvTGKnMH3wifd6UPCx";

/* Regression test: a @revoked entry must win over a plain entry for
   the same key in either order, and a @cert-authority entry must not
   be trusted as a plain host key. Line kinds: 0 = plain,
   1 = @revoked, 2 = @cert-authority. */
static int check_knownhost_markers(LIBSSH2_SESSION *session,
                                   const char *hostkey, size_t len,
                                   const char *key_type_name,
                                   const char *key, int key_type)
{
    static const struct {
        int lines[2];
        int count;
        int expected;
    } cases[] = {
        {{0, 0}, 1, LIBSSH2_KNOWNHOST_CHECK_MATCH},
        {{0, 1}, 2, LIBSSH2_KNOWNHOST_CHECK_MISMATCH},
        {{1, 0}, 2, LIBSSH2_KNOWNHOST_CHECK_MISMATCH},
        {{2, 0}, 1, LIBSSH2_KNOWNHOST_CHECK_NOTFOUND}
    };
    size_t i;

    for(i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        LIBSSH2_KNOWNHOSTS *knownhosts =
            libssh2_knownhost_init(session);
        int j;
        int rc = 0;

        if(!knownhosts)
            return 1;
        for(j = 0; j < cases[i].count; j++) {
            char line[1024];
            const char *prefix =
                cases[i].lines[j] == 1 ? "@revoked * " :
                cases[i].lines[j] == 2 ?
                "@cert-authority *.example.com " : "example.com ";

            snprintf(line, sizeof(line), "%s%s %s\n", prefix,
                     key_type_name, key);
            rc = libssh2_knownhost_readline(
                knownhosts, line, strlen(line),
                LIBSSH2_KNOWNHOST_FILE_OPENSSH);
            if(rc)
                break;
        }
        if(!rc)
            rc = libssh2_knownhost_check(
                     knownhosts, "example.com", hostkey, len,
                     LIBSSH2_KNOWNHOST_TYPE_PLAIN | key_type,
                     NULL) != cases[i].expected;
        libssh2_knownhost_free(knownhosts);
        if(rc) {
            fprintf(stderr, "knownhost marker case %u failed\n",
                    (unsigned int)i);
            return 1;
        }
    }
    return 0;
}

int test(LIBSSH2_SESSION *session)
{
    int rc;
    size_t len, len_str;
    int type;
    size_t expected_len = 0;
    char *expected_hostkey = NULL;
    const char *hostkey;
    const char *hostkey_str;
    const char *key_type_name = NULL;
    const char *expected_key = NULL;
    int key_type = 0;

    hostkey = libssh2_session_hostkey(session, &len, &type);
    if(!hostkey) {
        print_last_session_error("libssh2_session_hostkey()");
        return 1;
    }

    if(len < 4) {
        print_last_session_error("libssh2_session_hostkey() "
                                 "host key missing length");
        return 1;
    }

    len_str =
        ((uint32_t)((unsigned char)hostkey[0]) << 24) |
        ((uint32_t)((unsigned char)hostkey[1]) << 16) |
        ((uint32_t)((unsigned char)hostkey[2]) << 8)  |
        ((uint32_t)((unsigned char)hostkey[3]));
    hostkey_str = hostkey + 4;

    if(len_str > len - 4) {
        print_last_session_error("libssh2_session_hostkey() "
                                 "host key too short");
        return 1;
    }

    if(SSH2_IS_LITERAL(hostkey_str, len_str, "ssh-ed25519")) {
        key_type_name = "ssh-ed25519";
        expected_key = EXPECTED_ED25519_HOSTKEY;
        key_type = LIBSSH2_KNOWNHOST_KEY_ED25519;
        rc = ssh2_base64_decode(session, &expected_hostkey, &expected_len,
                                EXPECTED_ED25519_HOSTKEY,
                                sizeof(EXPECTED_ED25519_HOSTKEY) - 1);
    }
    else if(SSH2_IS_LITERAL(hostkey_str, len_str,
                            "ecdsa-sha2-nistp384")) {
        key_type_name = "ecdsa-sha2-nistp384";
        expected_key = EXPECTED_ECDSA_HOSTKEY;
        key_type = LIBSSH2_KNOWNHOST_KEY_ECDSA_384;
        rc = ssh2_base64_decode(session, &expected_hostkey, &expected_len,
                                EXPECTED_ECDSA_HOSTKEY,
                                sizeof(EXPECTED_ECDSA_HOSTKEY) - 1);
    }
    else if(SSH2_IS_LITERAL(hostkey_str, len_str, "ssh-rsa")) {
        key_type_name = "ssh-rsa";
        expected_key = EXPECTED_RSA_HOSTKEY;
        key_type = LIBSSH2_KNOWNHOST_KEY_SSHRSA;
        rc = ssh2_base64_decode(session, &expected_hostkey, &expected_len,
                                EXPECTED_RSA_HOSTKEY,
                                sizeof(EXPECTED_RSA_HOSTKEY) - 1);
    }
    else if(SSH2_IS_LITERAL(hostkey_str, len_str,
                            "ssh-ed25519-cert-v01@openssh.com")) {
        fprintf(stderr, "Signed host key: %.*s\n", (int)len_str, hostkey_str);
        return 0;
    }
    else {
        fprintf(stderr, "Unexpected type of host key: %d: %.*s\n",
                type, (int)len_str, hostkey_str);
        return 1;
    }

    if(rc) {
        print_last_session_error("ssh2_base64_decode()");
        return 1;
    }

    if(len != expected_len) {
        fprintf(stderr, "Host key does not have the expected length "
                "%lu!=%lu\n", (unsigned long)len, (unsigned long)expected_len);
        SSH2_FREE(session, expected_hostkey);
        return 1;
    }

    if(memcmp(hostkey, expected_hostkey, len)) {
        fprintf(stderr, "Host keys do not match\n");
        SSH2_FREE(session, expected_hostkey);
        return 1;
    }

    rc = check_knownhost_markers(session, hostkey, len, key_type_name,
                                 expected_key, key_type);
    SSH2_FREE(session, expected_hostkey);
    return rc;
}
