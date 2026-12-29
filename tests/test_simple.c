/* Copyright (C) The Written Word, Inc.
 * Copyright (C) Simon Josefsson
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
#include "libssh2_sftp.h"
#include "sftp.h"
#include "transport.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>  /* for atoi() */

static int test_ssh2_base64_decode(LIBSSH2_SESSION *session)
{
    char *data;
    size_t datalen;
    const char *src = "Zm5vcmQ=";
    int ret;

    ret = ssh2_base64_decode(session, &data, &datalen, src, strlen(src));
    if(ret)
        return ret;

    if(datalen != 5 || strcmp(data, "fnord")) {
        fprintf(stderr, "ssh2_base64_decode() failed (%d, %.*s)\n",
                (int)datalen, (int)datalen, data);
        return 1;
    }

    free(data);

    return 0;
}

static int test_knownhost_ipv6_case(LIBSSH2_SESSION *session,
                                    const char *stored,
                                    const char *checked,
                                    int port,
                                    int expected)
{
    static const char key[] = "AAAA";
    const int typemask =
        LIBSSH2_KNOWNHOST_TYPE_PLAIN |
        LIBSSH2_KNOWNHOST_KEYENC_BASE64 |
        LIBSSH2_KNOWNHOST_KEY_SSHRSA;
    LIBSSH2_KNOWNHOSTS *hosts;
    int rc;

    hosts = libssh2_knownhost_init(session);
    if(!hosts) {
        fprintf(stderr, "libssh2_knownhost_init() failed\n");
        return 1;
    }

    rc = libssh2_knownhost_addc(hosts, stored, NULL, key, strlen(key),
                                NULL, 0, typemask, NULL);
    if(rc) {
        fprintf(stderr, "libssh2_knownhost_addc(%s) failed: %d\n",
                stored, rc);
        libssh2_knownhost_free(hosts);
        return 1;
    }

    if(port >= 0)
        rc = libssh2_knownhost_checkp(hosts, checked, port, key,
                                      strlen(key), typemask, NULL);
    else
        rc = libssh2_knownhost_check(hosts, checked, key, strlen(key),
                                     typemask, NULL);

    libssh2_knownhost_free(hosts);

    if(rc != expected) {
        fprintf(stderr,
                "knownhost IPv6: stored=%s checked=%s port=%d "
                "expected=%d got=%d\n",
                stored, checked, port, expected, rc);
        return 1;
    }

    return 0;
}

static int test_knownhost_ipv6(LIBSSH2_SESSION *session)
{
    int err = 0;

    err |= test_knownhost_ipv6_case(
        session,
        "fd5f:4268:2387:97c1:0000:0000:0000:0002",
        "fd5f:4268:2387:97c1::2",
        -1, LIBSSH2_KNOWNHOST_CHECK_MATCH);

    err |= test_knownhost_ipv6_case(
        session,
        "fd5f:4268:2387:97c1::2",
        "fd5f:4268:2387:97c1:0:0:0:2",
        -1, LIBSSH2_KNOWNHOST_CHECK_MATCH);

    err |= test_knownhost_ipv6_case(
        session,
        "0:0:0:0:0:ffff:c000:0201",
        "::ffff:192.0.2.1",
        -1, LIBSSH2_KNOWNHOST_CHECK_MATCH);

    err |= test_knownhost_ipv6_case(
        session,
        "[fd5f:4268:2387:97c1:0000:0000:0000:0002]:2222",
        "fd5f:4268:2387:97c1::2",
        2222, LIBSSH2_KNOWNHOST_CHECK_MATCH);

    err |= test_knownhost_ipv6_case(
        session,
        "[fd5f:4268:2387:97c1:0000:0000:0000:0002]:2222",
        "fd5f:4268:2387:97c1::2",
        22, LIBSSH2_KNOWNHOST_CHECK_NOTFOUND);

    err |= test_knownhost_ipv6_case(
        session,
        "fd5f:4268:2387:97c1::2",
        "fd5f:4268:2387:97c1::3",
        -1, LIBSSH2_KNOWNHOST_CHECK_NOTFOUND);

    err |= test_knownhost_ipv6_case(
        session,
        "fd5f:4268:2387:97c1::2",
        "fd5f:4268:2387:97c1::1::2",
        -1, LIBSSH2_KNOWNHOST_CHECK_NOTFOUND);

    err |= test_knownhost_ipv6_case(
        session,
        "example.com",
        "example.com",
        -1, LIBSSH2_KNOWNHOST_CHECK_MATCH);

    err |= test_knownhost_ipv6_case(
        session,
        "example.com",
        "EXAMPLE.COM",
        -1, LIBSSH2_KNOWNHOST_CHECK_NOTFOUND);

    /* Hexadecimal digits are case-insensitive. */
    err |= test_knownhost_ipv6_case(
        session,
        "2001:0DB8:0000:0000:0000:0000:0000:0001",
        "2001:db8::1",
        -1, LIBSSH2_KNOWNHOST_CHECK_MATCH);

    /* Compression may represent the complete address. */
    err |= test_knownhost_ipv6_case(
        session,
        "0:0:0:0:0:0:0:0",
        "::",
        -1, LIBSSH2_KNOWNHOST_CHECK_MATCH);

    /* Compression at the end must expand to the remaining words. */
    err |= test_knownhost_ipv6_case(
        session,
        "2001:db8:1:2:3:4:0:0",
        "2001:db8:1:2:3:4::",
        -1, LIBSSH2_KNOWNHOST_CHECK_MATCH);

    /* More than eight words is not a valid IPv6 literal. */
    err |= test_knownhost_ipv6_case(
        session,
        "2001:db8::1",
        "1:2:3:4:5:6:7:8:9",
        -1, LIBSSH2_KNOWNHOST_CHECK_NOTFOUND);

    /* An embedded IPv4 address must contain valid octets. */
    err |= test_knownhost_ipv6_case(
        session,
        "::ffff:192.0.2.1",
        "::ffff:192.0.2.256",
        -1, LIBSSH2_KNOWNHOST_CHECK_NOTFOUND);

    /* Embedded IPv4 octets with leading zeros are not valid. */
    err |= test_knownhost_ipv6_case(
        session,
        "::ffff:192.168.001.1",
        "::ffff:192.168.1.1",
        -1, LIBSSH2_KNOWNHOST_CHECK_NOTFOUND);

    /* Identical malformed names retain the historical exact-string match. */
    err |= test_knownhost_ipv6_case(
        session,
        "::ffff:192.168.001.1",
        "::ffff:192.168.001.1",
        -1, LIBSSH2_KNOWNHOST_CHECK_MATCH);

    /*
     * Preserve the historical exact-string behavior even when a plain host
     * containing colons is not a valid IPv6 literal.
     */
    err |= test_knownhost_ipv6_case(
        session,
        "fd5f::1::2",
        "fd5f::1::2",
        -1, LIBSSH2_KNOWNHOST_CHECK_MATCH);

    return err > 0;
}

static int test_knownhost_check_raw_key(LIBSSH2_SESSION *session)
{
    /* an ssh-ed25519 host key in the blob form libssh2_session_hostkey()
       returns, and the same key as a known_hosts file stores it */
    static const unsigned char rawkey[] = {
        0x00, 0x00, 0x00, 0x0b, 's', 's', 'h', '-',
        'e', 'd', '2', '5', '5', '1', '9',
        0x00, 0x00, 0x00, 0x20,
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
    };
    static const char line[] =
        "host.example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYH"
        "CAkKCwwNDg8QERITFBUWFxgZGhscHR4f\n";
    const int typemask =
        LIBSSH2_KNOWNHOST_TYPE_PLAIN |
        LIBSSH2_KNOWNHOST_KEYENC_RAW |
        LIBSSH2_KNOWNHOST_KEY_ED25519;
    unsigned char otherkey[sizeof(rawkey)];
    LIBSSH2_KNOWNHOSTS *hosts;
    int err = 0;
    int rc;

    hosts = libssh2_knownhost_init(session);
    if(!hosts) {
        fprintf(stderr, "libssh2_knownhost_init() failed\n");
        return 1;
    }

    rc = libssh2_knownhost_readline(hosts, line, sizeof(line) - 1,
                                    LIBSSH2_KNOWNHOST_FILE_OPENSSH);
    if(rc) {
        fprintf(stderr, "libssh2_knownhost_readline() failed: %d\n", rc);
        libssh2_knownhost_free(hosts);
        return 1;
    }

    rc = libssh2_knownhost_checkp(hosts, "host.example.com", 22,
                                  (const char *)rawkey, sizeof(rawkey),
                                  typemask, NULL);
    if(rc != LIBSSH2_KNOWNHOST_CHECK_MATCH) {
        fprintf(stderr, "knownhost raw key: expected MATCH(%d) got %d\n",
                LIBSSH2_KNOWNHOST_CHECK_MATCH, rc);
        err = 1;
    }

    /* a key that differs in one byte must still be reported as changed */
    memcpy(otherkey, rawkey, sizeof(otherkey));
    otherkey[sizeof(otherkey) - 1] ^= 0x01;

    rc = libssh2_knownhost_checkp(hosts, "host.example.com", 22,
                                  (const char *)otherkey, sizeof(otherkey),
                                  typemask, NULL);
    if(rc != LIBSSH2_KNOWNHOST_CHECK_MISMATCH) {
        fprintf(stderr, "knownhost raw key: expected MISMATCH(%d) got %d\n",
                LIBSSH2_KNOWNHOST_CHECK_MISMATCH, rc);
        err = 1;
    }

    libssh2_knownhost_free(hosts);

    return err;
}

/* The argument checks of the known-host API are never made to reject
   anything by the rest of the test suite: every call it makes is a
   well-formed one. The three functions below drive each documented
   rejection of libssh2_knownhost_addc(), libssh2_knownhost_check()
   and libssh2_knownhost_readline() once, so that a check that stops
   rejecting is noticed.

   KNOWNHOST_MAX_LEN in src/knownhost.c, not a public constant. */
#define TEST_KNOWNHOST_MAX_LEN (1024 * 1024)

static int test_knownhost_addc_bad_args(LIBSSH2_SESSION *session)
{
    static const char key[] =
        "AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f";
    const int plain =
        LIBSSH2_KNOWNHOST_TYPE_PLAIN |
        LIBSSH2_KNOWNHOST_KEYENC_BASE64 |
        LIBSSH2_KNOWNHOST_KEY_ED25519;
    const int sha1 =
        LIBSSH2_KNOWNHOST_TYPE_SHA1 |
        LIBSSH2_KNOWNHOST_KEYENC_BASE64 |
        LIBSSH2_KNOWNHOST_KEY_ED25519;
    LIBSSH2_KNOWNHOSTS *hosts;
    char *big;
    int err = 0;
    int rc;
    size_t i;

    struct addc_case {
        const char *what;
        int use_hosts;
        const char *host;
        const char *salt;
        const char *key;
        size_t keylen;
        int typemask;
        int expected;
    };
    static const struct addc_case cases[] = {
        { "no collection", 0, "host.example.com", NULL,
          key, sizeof(key) - 1, 0, LIBSSH2_ERROR_BAD_USE },
        { "no host", 1, NULL, NULL,
          key, sizeof(key) - 1, 0, LIBSSH2_ERROR_BAD_USE },
        { "no key", 1, "host.example.com", NULL,
          NULL, sizeof(key) - 1, 0, LIBSSH2_ERROR_BAD_USE },
        { "zero key length", 1, "host.example.com", NULL,
          key, 0, 0, LIBSSH2_ERROR_BAD_USE },
        { "no key type", 1, "host.example.com", NULL,
          key, sizeof(key) - 1,
          LIBSSH2_KNOWNHOST_TYPE_PLAIN | LIBSSH2_KNOWNHOST_KEYENC_BASE64,
          LIBSSH2_ERROR_INVAL },
        { "no host type", 1, "host.example.com", NULL,
          key, sizeof(key) - 1,
          LIBSSH2_KNOWNHOST_KEYENC_BASE64 | LIBSSH2_KNOWNHOST_KEY_ED25519,
          LIBSSH2_ERROR_METHOD_NOT_SUPPORTED },
        { "sha1 host without salt", 1, "aG9zdA==", NULL,
          key, sizeof(key) - 1, 0 /* replaced with sha1 below */,
          LIBSSH2_ERROR_INVAL },
        { "sha1 host that is not base64", 1, "=", "c2FsdA==",
          key, sizeof(key) - 1, 0 /* replaced with sha1 below */,
          LIBSSH2_ERROR_INVAL },
        { "sha1 salt that is not base64", 1, "aG9zdA==", "=",
          key, sizeof(key) - 1, 0 /* replaced with sha1 below */,
          LIBSSH2_ERROR_INVAL }
    };

    if(libssh2_knownhost_init(NULL)) {
        fprintf(stderr, "libssh2_knownhost_init(NULL) returned a "
                "collection\n");
        return 1;
    }

    hosts = libssh2_knownhost_init(session);
    if(!hosts) {
        fprintf(stderr, "libssh2_knownhost_init() failed\n");
        return 1;
    }

    for(i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        int typemask = cases[i].typemask ? cases[i].typemask : plain;

        if(!strncmp(cases[i].what, "sha1", 4))
            typemask = sha1;

        rc = libssh2_knownhost_addc(cases[i].use_hosts ? hosts : NULL,
                                    cases[i].host, cases[i].salt,
                                    cases[i].key, cases[i].keylen,
                                    NULL, 0, typemask, NULL);
        if(rc != cases[i].expected) {
            fprintf(stderr, "knownhost_addc(%s): expected %d got %d\n",
                    cases[i].what, cases[i].expected, rc);
            err = 1;
        }
    }

    /* a host name and a key longer than the internal limit are rejected
       on length alone, before anything is copied */
    big = malloc(TEST_KNOWNHOST_MAX_LEN + 2);
    if(!big) {
        fprintf(stderr, "knownhost_addc: out of memory\n");
        libssh2_knownhost_free(hosts);
        return 1;
    }
    memset(big, 'a', TEST_KNOWNHOST_MAX_LEN + 1);
    big[TEST_KNOWNHOST_MAX_LEN + 1] = '\0';

    rc = libssh2_knownhost_addc(hosts, big, NULL, key, sizeof(key) - 1,
                                NULL, 0, plain, NULL);
    if(rc != LIBSSH2_ERROR_OUT_OF_BOUNDARY) {
        fprintf(stderr, "knownhost_addc(long host): expected %d got %d\n",
                LIBSSH2_ERROR_OUT_OF_BOUNDARY, rc);
        err = 1;
    }

    rc = libssh2_knownhost_addc(hosts, "host.example.com", NULL, big,
                                TEST_KNOWNHOST_MAX_LEN + 1, NULL, 0,
                                plain, NULL);
    if(rc != LIBSSH2_ERROR_OUT_OF_BOUNDARY) {
        fprintf(stderr, "knownhost_addc(long key): expected %d got %d\n",
                LIBSSH2_ERROR_OUT_OF_BOUNDARY, rc);
        err = 1;
    }

    /* the salt of a hashed host is length-checked the same way */
    rc = libssh2_knownhost_addc(hosts, "aG9zdA==", big, key, sizeof(key) - 1,
                                NULL, 0, sha1, NULL);
    if(rc != LIBSSH2_ERROR_OUT_OF_BOUNDARY) {
        fprintf(stderr, "knownhost_addc(long salt): expected %d got %d\n",
                LIBSSH2_ERROR_OUT_OF_BOUNDARY, rc);
        err = 1;
    }

    free(big);
    libssh2_knownhost_free(hosts);

    return err;
}

static int test_knownhost_check_bad_args(LIBSSH2_SESSION *session)
{
    static const char key[] =
        "AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f";
    const int plain =
        LIBSSH2_KNOWNHOST_TYPE_PLAIN |
        LIBSSH2_KNOWNHOST_KEYENC_BASE64 |
        LIBSSH2_KNOWNHOST_KEY_ED25519;
    LIBSSH2_KNOWNHOSTS *hosts;
    char longhost[300];
    char *big;
    int err = 0;
    int rc;

    hosts = libssh2_knownhost_init(session);
    if(!hosts) {
        fprintf(stderr, "libssh2_knownhost_init() failed\n");
        return 1;
    }

    rc = libssh2_knownhost_check(NULL, "host.example.com", key,
                                 sizeof(key) - 1, plain, NULL);
    if(rc != LIBSSH2_KNOWNHOST_CHECK_FAILURE) {
        fprintf(stderr, "knownhost_check(no collection): expected %d got %d\n",
                LIBSSH2_KNOWNHOST_CHECK_FAILURE, rc);
        err = 1;
    }

    rc = libssh2_knownhost_check(hosts, NULL, key, sizeof(key) - 1,
                                 plain, NULL);
    if(rc != LIBSSH2_KNOWNHOST_CHECK_FAILURE) {
        fprintf(stderr, "knownhost_check(no host): expected %d got %d\n",
                LIBSSH2_KNOWNHOST_CHECK_FAILURE, rc);
        err = 1;
    }

    rc = libssh2_knownhost_check(hosts, "host.example.com", NULL,
                                 sizeof(key) - 1, plain, NULL);
    if(rc != LIBSSH2_KNOWNHOST_CHECK_FAILURE) {
        fprintf(stderr, "knownhost_check(no key): expected %d got %d\n",
                LIBSSH2_KNOWNHOST_CHECK_FAILURE, rc);
        err = 1;
    }

    /* a SHA1-hashed host cannot be given as the input to look up */
    rc = libssh2_knownhost_check(hosts, "aG9zdA==", key, sizeof(key) - 1,
                                 LIBSSH2_KNOWNHOST_TYPE_SHA1 |
                                 LIBSSH2_KNOWNHOST_KEYENC_BASE64 |
                                 LIBSSH2_KNOWNHOST_KEY_ED25519, NULL);
    if(rc != LIBSSH2_KNOWNHOST_CHECK_MISMATCH) {
        fprintf(stderr, "knownhost_check(sha1 input): expected %d got %d\n",
                LIBSSH2_KNOWNHOST_CHECK_MISMATCH, rc);
        err = 1;
    }

    /* '[host]:port' is built in a fixed buffer, so a host name that does
       not fit has to be refused instead of truncated */
    memset(longhost, 'a', sizeof(longhost) - 1);
    longhost[sizeof(longhost) - 1] = '\0';

    rc = libssh2_knownhost_checkp(hosts, longhost, 22, key, sizeof(key) - 1,
                                  plain, NULL);
    if(rc != LIBSSH2_KNOWNHOST_CHECK_FAILURE) {
        fprintf(stderr, "knownhost_checkp(long host): expected %d got %d\n",
                LIBSSH2_KNOWNHOST_CHECK_FAILURE, rc);
        err = 1;
    }

    big = malloc(TEST_KNOWNHOST_MAX_LEN + 2);
    if(!big) {
        fprintf(stderr, "knownhost_check: out of memory\n");
        libssh2_knownhost_free(hosts);
        return 1;
    }
    memset(big, 'a', TEST_KNOWNHOST_MAX_LEN + 1);
    big[TEST_KNOWNHOST_MAX_LEN + 1] = '\0';

    rc = libssh2_knownhost_check(hosts, "host.example.com", big,
                                 TEST_KNOWNHOST_MAX_LEN + 1, plain, NULL);
    if(rc != LIBSSH2_KNOWNHOST_CHECK_FAILURE) {
        fprintf(stderr, "knownhost_check(long key): expected %d got %d\n",
                LIBSSH2_KNOWNHOST_CHECK_FAILURE, rc);
        err = 1;
    }

    free(big);
    libssh2_knownhost_free(hosts);

    return err;
}

static int test_knownhost_readline_rejects(LIBSSH2_SESSION *session)
{
    static const char longline_tail[] =
        " ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYH\n";
    LIBSSH2_KNOWNHOSTS *hosts;
    char longline[320];
    char *big;
    int err = 0;
    int rc;
    size_t i;

    struct line_case {
        const char *what;
        const char *line;
        int expected;
    };
    static const struct line_case cases[] = {
        /* lines that are skipped rather than stored */
        { "empty line", "", LIBSSH2_ERROR_NONE },
        { "newline only", "\n", LIBSSH2_ERROR_NONE },
        { "blanks only", " \t", LIBSSH2_ERROR_NONE },
        { "comment", "# host.example.com ssh-ed25519 AAAA\n",
          LIBSSH2_ERROR_NONE },
        { "indented comment", "\t# comment\n", LIBSSH2_ERROR_NONE },
        /* lines that are refused */
        { "host without key", "host.example.com\n",
          LIBSSH2_ERROR_METHOD_NOT_SUPPORTED },
        { "host with blanks but no key", "host.example.com   ",
          LIBSSH2_ERROR_METHOD_NOT_SUPPORTED },
        { "key too short", "host.example.com ssh-rsa AAAA\n",
          LIBSSH2_ERROR_METHOD_NOT_SUPPORTED },
        { "key type without a key",
          "host.example.com ssh-ed25519-but-no-key-at-all\n",
          LIBSSH2_ERROR_METHOD_NOT_SUPPORTED }
    };

    hosts = libssh2_knownhost_init(session);
    if(!hosts) {
        fprintf(stderr, "libssh2_knownhost_init() failed\n");
        return 1;
    }

    rc = libssh2_knownhost_readline(NULL, "host.example.com ssh-rsa AAAA", 29,
                                    LIBSSH2_KNOWNHOST_FILE_OPENSSH);
    if(rc != LIBSSH2_ERROR_BAD_USE) {
        fprintf(stderr, "knownhost_readline(no collection): expected %d "
                "got %d\n", LIBSSH2_ERROR_BAD_USE, rc);
        err = 1;
    }

    rc = libssh2_knownhost_readline(hosts, NULL, 0,
                                    LIBSSH2_KNOWNHOST_FILE_OPENSSH);
    if(rc != LIBSSH2_ERROR_BAD_USE) {
        fprintf(stderr, "knownhost_readline(no line): expected %d got %d\n",
                LIBSSH2_ERROR_BAD_USE, rc);
        err = 1;
    }

    /* LIBSSH2_KNOWNHOST_FILE_OPENSSH is the only store format there is */
    rc = libssh2_knownhost_readline(hosts, "host.example.com ssh-rsa AAAA",
                                    29, LIBSSH2_KNOWNHOST_FILE_OPENSSH + 1);
    if(rc != LIBSSH2_ERROR_METHOD_NOT_SUPPORTED) {
        fprintf(stderr, "knownhost_readline(bad store): expected %d got %d\n",
                LIBSSH2_ERROR_METHOD_NOT_SUPPORTED, rc);
        err = 1;
    }

    for(i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        rc = libssh2_knownhost_readline(hosts, cases[i].line,
                                        strlen(cases[i].line),
                                        LIBSSH2_KNOWNHOST_FILE_OPENSSH);
        if(rc != cases[i].expected) {
            fprintf(stderr, "knownhost_readline(%s): expected %d got %d\n",
                    cases[i].what, cases[i].expected, rc);
            err = 1;
        }
    }

    /* a legacy line copies each comma-separated name into a 256 byte
       buffer, so a longer name has to be refused before the copy */
    memset(longline, 'a', 260);
    memcpy(longline + 260, longline_tail, sizeof(longline_tail));

    rc = libssh2_knownhost_readline(hosts, longline, 260 + 49,
                                    LIBSSH2_KNOWNHOST_FILE_OPENSSH);
    if(rc != LIBSSH2_ERROR_METHOD_NOT_SUPPORTED) {
        fprintf(stderr, "knownhost_readline(long name): expected %d got %d\n",
                LIBSSH2_ERROR_METHOD_NOT_SUPPORTED, rc);
        err = 1;
    }

    big = malloc(TEST_KNOWNHOST_MAX_LEN + 2);
    if(!big) {
        fprintf(stderr, "knownhost_readline: out of memory\n");
        libssh2_knownhost_free(hosts);
        return 1;
    }
    memset(big, 'a', TEST_KNOWNHOST_MAX_LEN + 1);
    big[TEST_KNOWNHOST_MAX_LEN + 1] = '\0';

    rc = libssh2_knownhost_readline(hosts, big, TEST_KNOWNHOST_MAX_LEN + 1,
                                    LIBSSH2_KNOWNHOST_FILE_OPENSSH);
    if(rc != LIBSSH2_ERROR_OUT_OF_BOUNDARY) {
        fprintf(stderr, "knownhost_readline(long line): expected %d got %d\n",
                LIBSSH2_ERROR_OUT_OF_BOUNDARY, rc);
        err = 1;
    }

    free(big);
    libssh2_knownhost_free(hosts);

    return err;
}

static int test_ssh2_dh_validate(void)
{
    struct tbn {
        const char *f; const char *p; int expected;
    };
    static const struct tbn tests[] = {
        {   "2",  "10", -3 },
        {   "1",  "10", -1 },
        {   "0",  "10", -1 },
        {   "9",  "10", -2 }, /* f=9; p=10 => p-2=8, f>8 */
        {   "6",  "20", -3 }, /* f=6 (110); p=20 => p-2=18, 6<=18 */
        {  "27", "100",  0 }, /* f=27 (11011); p=100 => p-2=98, 27<=98 */
        { "240", "242",  0 }, /* f=p-2, f=240 (11110000); p=f+2=242 */
    };

    size_t i;
    int err = 0;

    for(i = 0; i < SSH2_ARRAYSIZE(tests); i++) {
        struct tbn t = tests[i];
        int got;
        ssh2_bn *f = ssh2_bn_init();
        ssh2_bn *p = ssh2_bn_init();
        if(!f || !p ||
           ssh2_bn_set_word(f, (uint32_t)atoi(t.f)) ||
           ssh2_bn_set_word(p, (uint32_t)atoi(t.p)))
            got = -9;
        else
            got = ssh2_dh_validate(f, p);
        ssh2_bn_free(f);
        ssh2_bn_free(p);
        if(got != t.expected) {
            fprintf(stderr,
                    "ssh2_dh_validate/%lu: f=%s p=%s: expected %d got %d\n",
                    (unsigned long)i, t.f, t.p, t.expected, got);
            err++;
        }
    }

    return err > 0;
}

static int test_ssh2_bn_from_bin(void)
{
    static const struct {
        unsigned char input[5];
        size_t length;
        size_t leading;
    } tests[] = {
        { { 1 }, 1, 0 },
        { { 0x7f }, 1, 0 },
        { { 0x80 }, 1, 0 },
        { { 0xff, 0x42 }, 2, 0 },
        { { 0, 1 }, 2, 1 },
        { { 0, 0x80 }, 2, 1 },
        { { 0, 0, 0x80, 0x42 }, 4, 2 },
        { { 0, 0, 0, 0, 1 }, 5, 4 },
    };
    size_t i;
    int rc = 0;

    for(i = 0; i < SSH2_ARRAYSIZE(tests); i++) {
        unsigned char actual[5] = { 0 };
        size_t length = tests[i].length - tests[i].leading;
        ssh2_bn *bn = NULL;
        if(ssh2_bn_from_bin(&bn, tests[i].input, tests[i].length) ||
           ssh2_bn_bytes(bn) != length ||
           ssh2_bn_to_bin(bn, actual) ||
           memcmp(actual, tests[i].input + tests[i].leading, length)) {
            fprintf(stderr, "ssh2_bn_from_bin case %lu failed\n",
                    (unsigned long)i);
            rc = 1;
        }
        ssh2_bn_free(bn);
    }
    return rc;
}

/* Return codes match scp.c (SCP_C_FIELDS_*). */
static int test_ssh2_scp_parse_c_fields(void)
{
    long mode = -1;
    libssh2_int64_t size = -1;
    char long_line[SSH2_SCP_RESPONSE_BUFLEN];
    int prefix_len;
    int prc;
    int err = 0;

    /* Normal complete line with short name */
    prc = ssh2_scp_parse_c_fields("C0644 123 shortname\n", 20, &mode, &size);
    if(prc || mode != 420L || size != 123) { /* 0644 octal == 420 */
        fprintf(stderr, "scp_parse short: prc=%d mode=%ld size=%lu\n",
                prc, mode, (unsigned long)size);
        err++;
    }

    /* Fields complete without trailing newline (name unfinished) */
    mode = -1;
    size = -1;
    prc = ssh2_scp_parse_c_fields("C0755 42 ", 9, &mode, &size);
    if(prc || mode != 493L || size != 42) { /* 0755 octal == 493 */
        fprintf(stderr, "scp_parse partial-name: prc=%d mode=%ld size=%lu\n",
                prc, mode, (unsigned long)size);
        err++;
    }

    /* Incomplete size digits still growing */
    prc = ssh2_scp_parse_c_fields("C0644 12", 8, &mode, &size);
    if(prc != 1) {
        fprintf(stderr, "scp_parse incomplete size: prc=%d (want 1)\n", prc);
        err++;
    }

    /*
     * Fixed buffer full of "Cmode size " + long name without newline. Mode and
     * size must still parse so scp_recv can drain the unused basename.
     */
    prefix_len = snprintf(long_line, sizeof(long_line), "C0644 99 ");
    if(prefix_len < 0 || (size_t)prefix_len >= sizeof(long_line)) {
        fprintf(stderr, "scp_parse long-name: snprintf failed (%d)\n",
                prefix_len);
        return 1;
    }
    memset(long_line + prefix_len, 'a',
           sizeof(long_line) - (size_t)prefix_len);
    mode = -1;
    size = -1;
    prc = ssh2_scp_parse_c_fields(long_line, sizeof(long_line), &mode, &size);
    if(prc || mode != 420L || size != 99) { /* 0644 octal == 420 */
        fprintf(stderr,
                "scp_parse long-name buffer: prc=%d mode=%ld size=%lu\n",
                prc, mode, (unsigned long)size);
        err++;
    }

    /* Malformed: bad mode */
    prc = ssh2_scp_parse_c_fields("Cxyz 1 name\n", 12, &mode, &size);
    if(prc != -1) {
        fprintf(stderr, "scp_parse bad mode: prc=%d (want -1)\n", prc);
        err++;
    }

    return err > 0;
}

/* A 0x80 length octet is the DER indefinite form and carries no length
   octets. It must be rejected without reading past the element. The byte
   after the 2-byte span is zero so that a parser reading it would take the
   element as empty and accept it. */
static int test_ssh2_pem_decode_indefinite(void)
{
    unsigned char seq[3] = { 0x30, 0x80, 0x00 };
    unsigned char integer[3] = { 0x02, 0x80, 0x00 };
    unsigned char *p;
    unsigned char *i = NULL;
    unsigned int ilen = 0;
    size_t len;
    int err = 0;

    p = seq;
    len = 2;
    if(ssh2_pem_decode_sequence(&p, &len) == 0) {
        fprintf(stderr, "pem_decode_sequence accepted indefinite length\n");
        err++;
    }

    p = integer;
    len = 2;
    if(ssh2_pem_decode_integer(&p, &len, &i, &ilen) == 0) {
        fprintf(stderr, "pem_decode_integer accepted indefinite length\n");
        err++;
    }

    return err > 0;
}

#if LIBSSH2_RSA_SHA2
static int test_userauth_sign_algs_fail_cleanup(LIBSSH2_SESSION *session)
{
    static const char server_algs[] = "ssh-ed25519";
    static const unsigned char rsa_key[] = {
        0, 0, 0, 7, 's', 's', 'h', '-', 'r', 's', 'a',
        0, 0, 0, 1, 3, 0, 0, 0, 1, 0x7f
    };
    int rc;
    int err = 0;

    /* server-sig-algs without any RSA algorithm we can upgrade to */
    session->server_sign_algorithms = SSH2_ALLOC(session, sizeof(server_algs));
    if(!session->server_sign_algorithms)
        return 1;
    memcpy(session->server_sign_algorithms, server_algs, sizeof(server_algs));

    rc = libssh2_userauth_publickey(session, "user",
                                    rsa_key, sizeof(rsa_key), NULL, NULL);
    if(rc != LIBSSH2_ERROR_METHOD_NONE) {
        fprintf(stderr, "userauth sign algs: rc=%d (want %d)\n",
                rc, LIBSSH2_ERROR_METHOD_NONE);
        err++;
    }

    /* a stale method name would be reused by the next key */
    if(session->userauth_pblc_method) {
        fprintf(stderr, "userauth sign algs: method left set: %s\n",
                session->userauth_pblc_method);
        SSH2_SAFEFREE(session, session->userauth_pblc_method);
        err++;
    }

    SSH2_SAFEFREE(session, session->server_sign_algorithms);

    return err > 0;
}
#endif

static int test_sftp_symlink_name_reply(LIBSSH2_SESSION *session)
{
    /* SSH_FXP_NAME (104) reply to request id 1 with one name: "evil" */
    static const unsigned char reply[] = {
        104, 0, 0, 0, 1, 0, 0, 0, 1,
        0, 0, 0, 4, 'e', 'v', 'i', 'l',
        0, 0, 0, 0, 0, 0, 0, 0
    };
    char linkpath[] = "/tmp/link";
    LIBSSH2_CHANNEL *channel;
    LIBSSH2_SFTP *sftp;
    struct sftp_packet *packet;
    int socket_state = session->socket_state;
    int rc;
    int err = 0;

    channel = SSH2_CALLOC(session, sizeof(*channel));
    sftp = SSH2_CALLOC(session, sizeof(*sftp));
    packet = SSH2_CALLOC(session, sizeof(*packet));
    if(packet)
        packet->data = SSH2_ALLOC(session, sizeof(reply));
    if(!channel || !sftp || !packet || !packet->data) {
        if(packet)
            SSH2_FREE(session, packet->data);
        SSH2_FREE(session, packet);
        SSH2_FREE(session, sftp);
        SSH2_FREE(session, channel);
        return 1;
    }
    channel->session = session;
    sftp->channel = channel;
    sftp->version = 3;
    ssh2_list_init(&sftp->packets);

    memcpy(packet->data, reply, sizeof(reply));
    packet->data_len = sizeof(reply);
    packet->request_id = 1;
    ssh2_list_add(&sftp->packets, &packet->node);

    /* SYMLINK request id 1 sent, the server answers with a NAME packet */
    sftp->symlink_state = ssh2_NB_state_sent;
    sftp->symlink_request_id = 1;
    session->socket_state = SSH2_SOCKET_CONNECTED;

    rc = libssh2_sftp_symlink(sftp, "/tmp/orig", linkpath);
    if(rc != LIBSSH2_ERROR_SFTP_PROTOCOL) {
        fprintf(stderr, "sftp symlink: rc=%d (want %d)\n",
                rc, LIBSSH2_ERROR_SFTP_PROTOCOL);
        err++;
    }
    if(strcmp(linkpath, "/tmp/link")) {
        fprintf(stderr, "sftp symlink: link path overwritten: %s\n",
                linkpath);
        err++;
    }

    session->socket_state = socket_state;

    packet = ssh2_list_first(&sftp->packets);
    if(packet) {
        ssh2_list_remove(&packet->node);
        SSH2_FREE(session, packet->data);
        SSH2_FREE(session, packet);
    }
    SSH2_FREE(session, sftp);
    SSH2_FREE(session, channel);

    return err > 0;
}

static int test_sftp_fstat_status_ok(LIBSSH2_SESSION *session)
{
    /* SSH_FXP_STATUS (101) reply to request id 1 with code SSH_FX_OK */
    static const unsigned char reply[] = {
        101, 0, 0, 0, 1, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0
    };
    LIBSSH2_SFTP_ATTRIBUTES attrs;
    LIBSSH2_CHANNEL *channel;
    LIBSSH2_SFTP *sftp;
    LIBSSH2_SFTP_HANDLE *handle;
    struct sftp_packet *packet;
    int socket_state = session->socket_state;
    int rc;
    int err = 0;

    channel = SSH2_CALLOC(session, sizeof(*channel));
    sftp = SSH2_CALLOC(session, sizeof(*sftp));
    handle = SSH2_CALLOC(session, sizeof(*handle));
    packet = SSH2_CALLOC(session, sizeof(*packet));
    if(packet)
        packet->data = SSH2_ALLOC(session, sizeof(reply));
    if(!channel || !sftp || !handle || !packet || !packet->data) {
        if(packet)
            SSH2_FREE(session, packet->data);
        SSH2_FREE(session, packet);
        SSH2_FREE(session, handle);
        SSH2_FREE(session, sftp);
        SSH2_FREE(session, channel);
        return 1;
    }
    channel->session = session;
    sftp->channel = channel;
    sftp->version = 3;
    ssh2_list_init(&sftp->packets);
    handle->sftp = sftp;

    memcpy(packet->data, reply, sizeof(reply));
    packet->data_len = sizeof(reply);
    packet->request_id = 1;
    ssh2_list_add(&sftp->packets, &packet->node);

    /* FSTAT request id 1 sent, the server answers with STATUS OK */
    sftp->fstat_state = ssh2_NB_state_sent;
    sftp->fstat_request_id = 1;
    session->socket_state = SSH2_SOCKET_CONNECTED;

    /* stale caller data that must not be reported back as attributes */
    memset(&attrs, 0xa5, sizeof(attrs));

    rc = libssh2_sftp_fstat_ex(handle, &attrs, 0);
    if(rc) {
        fprintf(stderr, "sftp fstat: rc=%d (want 0)\n", rc);
        err++;
    }
    if(attrs.flags) {
        fprintf(stderr, "sftp fstat: attributes left unset: flags=%lx\n",
                attrs.flags);
        err++;
    }

    session->socket_state = socket_state;

    packet = ssh2_list_first(&sftp->packets);
    if(packet) {
        ssh2_list_remove(&packet->node);
        SSH2_FREE(session, packet->data);
        SSH2_FREE(session, packet);
    }
    SSH2_FREE(session, handle);
    SSH2_FREE(session, sftp);
    SSH2_FREE(session, channel);

    return err > 0;
}

#if LIBSSH2_MD5_PEM && LIBSSH2_AES_CBC
static int pem_live_allocs;

static LIBSSH2_ALLOC_FUNC(pem_test_alloc)
{
    void *p = malloc(count);
    (void)abstract;
    if(p)
        pem_live_allocs++;
    return p;
}

static LIBSSH2_REALLOC_FUNC(pem_test_realloc)
{
    void *p = realloc(ptr, count);
    (void)abstract;
    if(p && !ptr)
        pem_live_allocs++;
    return p;
}

static LIBSSH2_FREE_FUNC(pem_test_free)
{
    (void)abstract;
    if(ptr)
        pem_live_allocs--;
    free(ptr);
}

static int test_ssh2_pem_parse_bad_padding(void)
{
    /* One AES-128-CBC block that decrypts to 15 zero bytes and a padding
       byte of 0xff, which is larger than the decrypted data */
    static const char pem[] =
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "Proc-Type: 4,ENCRYPTED\n"
        "DEK-Info: AES-128-CBC,000102030405060708090A0B0C0D0E0F\n"
        "\n"
        "x9wTwyw4T6PO7EmUNV0aow==\n"
        "-----END RSA PRIVATE KEY-----\n";
    LIBSSH2_SESSION *session;
    unsigned char *data;
    size_t datalen;
    int live;
    int rc;
    int err = 0;

    session = libssh2_session_init_ex(pem_test_alloc, pem_test_free,
                                      pem_test_realloc, NULL);
    if(!session) {
        fprintf(stderr, "pem bad padding: session init failed\n");
        return 1;
    }

    live = pem_live_allocs;
    rc = ssh2_pem_parse(session, "-----BEGIN RSA PRIVATE KEY-----",
                        "-----END RSA PRIVATE KEY-----", NULL,
                        pem, sizeof(pem) - 1, "pass", &data, &datalen, NULL);
    if(rc != LIBSSH2_ERROR_DECRYPT) {
        fprintf(stderr, "pem bad padding: rc=%d (want %d)\n",
                rc, LIBSSH2_ERROR_DECRYPT);
        err++;
    }
    if(pem_live_allocs != live) {
        fprintf(stderr, "pem bad padding: %d allocation(s) leaked\n",
                pem_live_allocs - live);
        err++;
    }

    libssh2_session_free(session);

    return err > 0;
}
#endif

static int sftp_mkdir_recv_calls;

/* nothing to read at first, then the connection is gone */
static LIBSSH2_RECV_FUNC(test_sftp_mkdir_recv)
{
    (void)socket;
    (void)buffer;
    (void)length;
    (void)flags;
    (void)abstract;
    return sftp_mkdir_recv_calls++ ? 0 : -EAGAIN;
}

static int test_sftp_mkdir_resume_fail_cleanup(void)
{
    LIBSSH2_SESSION *session;
    LIBSSH2_CHANNEL *channel;
    LIBSSH2_SFTP *sftp;
    int rc;
    int err = 0;

    session = libssh2_session_init();
    if(!session)
        return 1;

    channel = SSH2_CALLOC(session, sizeof(*channel));
    sftp = SSH2_CALLOC(session, sizeof(*sftp));
    if(!channel || !sftp) {
        if(channel)
            SSH2_FREE(session, channel);
        if(sftp)
            SSH2_FREE(session, sftp);
        libssh2_session_free(session);
        return 1;
    }

    session->recv_cb = test_sftp_mkdir_recv;
    session->socket_state = SSH2_SOCKET_CONNECTED;
    libssh2_session_set_blocking(session, 0);

    /* a zero local window makes the first write would-block */
    channel->session = session;
    ssh2_list_add(&session->channels, &channel->node);
    sftp->channel = channel;
    sftp->version = 3;

    rc = libssh2_sftp_mkdir(sftp, "/dir", 0755);
    if(rc != LIBSSH2_ERROR_EAGAIN || !sftp->mkdir_packet) {
        fprintf(stderr, "sftp mkdir: first call rc=%d (want %d)\n",
                rc, LIBSSH2_ERROR_EAGAIN);
        err++;
    }

    rc = libssh2_sftp_mkdir(sftp, "/dir", 0755);
    if(rc != LIBSSH2_ERROR_SOCKET_SEND) {
        fprintf(stderr, "sftp mkdir: retry rc=%d (want %d)\n",
                rc, LIBSSH2_ERROR_SOCKET_SEND);
        err++;
    }

    /* a freed packet left here is freed again by libssh2_sftp_shutdown() */
    if(sftp->mkdir_packet) {
        fprintf(stderr, "sftp mkdir: freed packet left set\n");
        sftp->mkdir_packet = NULL;
        err++;
    }

    session->socket_state = SSH2_SOCKET_DISCONNECTED;
    libssh2_sftp_shutdown(sftp);
    SSH2_FREE(session, sftp);
    libssh2_session_free(session);

    return err > 0;
}

static unsigned char sftp_wire[1024];
static size_t sftp_wire_len;

static LIBSSH2_SEND_FUNC(test_sftp_wire_send)
{
    (void)socket;
    (void)flags;
    (void)abstract;

    if(length > sizeof(sftp_wire) - sftp_wire_len)
        return -EAGAIN;

    memcpy(&sftp_wire[sftp_wire_len], buffer, length);
    sftp_wire_len += length;

    return (ssize_t)length;
}

static LIBSSH2_RECV_FUNC(test_sftp_wire_recv)
{
    (void)socket;
    (void)buffer;
    (void)length;
    (void)flags;
    (void)abstract;
    return -EAGAIN;
}

/* collect the SSH_MSG_CHANNEL_DATA payload from the plaintext packets */
static size_t sftp_wire_channel_data(unsigned char *out, size_t out_len)
{
    size_t pos = 0;
    size_t len = 0;

    while(pos + 5 <= sftp_wire_len) {
        uint32_t packet_length = ssh2_ntohu32(&sftp_wire[pos]);
        const unsigned char *payload = &sftp_wire[pos + 5];
        uint32_t data_len;

        if(pos + 4 + packet_length > sftp_wire_len)
            break;
        if(payload[0] == SSH_MSG_CHANNEL_DATA) {
            data_len = ssh2_ntohu32(payload + 5);
            if(data_len <= out_len - len) {
                memcpy(&out[len], payload + 9, data_len);
                len += data_len;
            }
        }
        pos += 4 + packet_length;
    }

    return len;
}

static int test_sftp_statvfs_partial_write(void)
{
    LIBSSH2_SESSION *session;
    LIBSSH2_CHANNEL *channel;
    LIBSSH2_SFTP *sftp;
    LIBSSH2_SFTP_STATVFS st;
    unsigned char stream[256];
    size_t stream_len;
    /* 36 bytes of header + "/tmp/x" */
    const size_t request_len = 36 + 6;
    int rc;
    int err = 0;

    session = libssh2_session_init();
    if(!session)
        return 1;

    channel = SSH2_CALLOC(session, sizeof(*channel));
    sftp = SSH2_CALLOC(session, sizeof(*sftp));
    if(!channel || !sftp) {
        if(channel)
            SSH2_FREE(session, channel);
        if(sftp)
            SSH2_FREE(session, sftp);
        libssh2_session_free(session);
        return 1;
    }

    sftp_wire_len = 0;
    session->send_cb = test_sftp_wire_send;
    session->recv_cb = test_sftp_wire_recv;
    session->socket_state = SSH2_SOCKET_CONNECTED;
    libssh2_session_set_blocking(session, 0);

    /* the window only has room for the first 10 bytes of the request */
    channel->session = session;
    channel->local.window_size = 10;
    channel->local.packet_size = 32768;
    ssh2_list_add(&session->channels, &channel->node);
    sftp->channel = channel;
    sftp->version = 3;

    rc = libssh2_sftp_statvfs(sftp, "/tmp/x", 6, &st);
    if(rc != LIBSSH2_ERROR_EAGAIN) {
        fprintf(stderr, "sftp statvfs: first call rc=%d (want %d)\n",
                rc, LIBSSH2_ERROR_EAGAIN);
        err++;
    }

    channel->local.window_size = 1000;
    rc = libssh2_sftp_statvfs(sftp, "/tmp/x", 6, &st);
    if(rc != LIBSSH2_ERROR_EAGAIN) {
        fprintf(stderr, "sftp statvfs: retry rc=%d (want %d)\n",
                rc, LIBSSH2_ERROR_EAGAIN);
        err++;
    }

    /* the request must reach the channel exactly once */
    stream_len = sftp_wire_channel_data(stream, sizeof(stream));
    if(stream_len != request_len ||
       ssh2_ntohu32(stream) != request_len - 4) {
        fprintf(stderr, "sftp statvfs: sent %lu bytes (want %lu)\n",
                (unsigned long)stream_len, (unsigned long)request_len);
        err++;
    }

    session->socket_state = SSH2_SOCKET_DISCONNECTED;
    libssh2_sftp_shutdown(sftp);
    SSH2_FREE(session, sftp);
    libssh2_session_free(session);

    return err > 0;
}

static const unsigned char *transport_feed;
static size_t transport_feed_len;

static LIBSSH2_RECV_FUNC(transport_feed_recv)
{
    size_t len = SSH2_MIN(length, transport_feed_len);

    (void)socket;
    (void)flags;
    (void)abstract;

    if(!len)
        return -EAGAIN;

    memcpy(buffer, transport_feed, len);
    transport_feed += len;
    transport_feed_len -= len;

    return (ssize_t)len;
}

static int test_transport_empty_payload(void)
{
    /* packet_length 5, padding_length 4: no room left for the message type */
    static const unsigned char packet[] = {
        0, 0, 0, 5, 4, SSH_MSG_REQUEST_SUCCESS, 0, 0, 0
    };
    LIBSSH2_SESSION *session;
    int rc;
    int err = 0;

    session = libssh2_session_init();
    if(!session)
        return 1;

    session->recv_cb = transport_feed_recv;
    transport_feed = packet;
    transport_feed_len = sizeof(packet);

    rc = ssh2_transport_read(session);
    if(rc != LIBSSH2_ERROR_PROTO) {
        fprintf(stderr, "transport empty payload: rc=%d (want %d)\n",
                rc, LIBSSH2_ERROR_PROTO);
        err++;
    }

    if(ssh2_list_first(&session->packets)) {
        fprintf(stderr, "transport empty payload: packet was queued\n");
        err++;
    }

    libssh2_session_free(session);

    return err > 0;
}

int main(int argc, char *argv[])
{
    LIBSSH2_SESSION *session;
    int rc;
    (void)argv;
    (void)argc;

    rc = libssh2_init(0);
    if(rc) {
        fprintf(stderr, "libssh2_init() failed: %d\n", rc);
        return 1;
    }

    session = libssh2_session_init();
    if(!session) {
        fprintf(stderr, "libssh2_session_init() failed\n");
        return 1;
    }

    rc = test_ssh2_base64_decode(session);
    rc |= test_knownhost_ipv6(session);
    rc |= test_knownhost_check_raw_key(session);
    rc |= test_knownhost_addc_bad_args(session);
    rc |= test_knownhost_check_bad_args(session);
    rc |= test_knownhost_readline_rejects(session);
    rc |= test_ssh2_dh_validate();
    rc |= test_ssh2_bn_from_bin();
    rc |= test_ssh2_scp_parse_c_fields();
    rc |= test_ssh2_pem_decode_indefinite();
    rc |= test_sftp_mkdir_resume_fail_cleanup();
    rc |= test_sftp_statvfs_partial_write();
#if LIBSSH2_RSA_SHA2
    rc |= test_userauth_sign_algs_fail_cleanup(session);
#endif
    rc |= test_sftp_symlink_name_reply(session);
    rc |= test_sftp_fstat_status_ok(session);
#if LIBSSH2_MD5_PEM && LIBSSH2_AES_CBC
    rc |= test_ssh2_pem_parse_bad_padding();
#endif

    rc |= test_transport_empty_payload();

    libssh2_session_free(session);

    libssh2_exit();

    return rc;
}
