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

#ifdef HAVE_UNISTD_H
#include <unistd.h>
#endif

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

static int test_session_blocking(LIBSSH2_SESSION *session)
{
    int blocking;
    for(blocking = -1; blocking <= 2; blocking++) {
        libssh2_session_set_blocking(session, blocking);
        if(libssh2_session_get_blocking(session) != (blocking ? 1 : 0)) {
            fprintf(stderr, "unexpected blocking mode for %d\n", blocking);
            return 1;
        }
    }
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

#if LIBSSH2_ECDSA
static int test_sk_ecdsa_truncated_privkey(LIBSSH2_SESSION *session)
{
    /* sk-ecdsa OpenSSH private key that ends right after the EC point,
       without the application, flags and key handle fields */
    static const char key[] =
        "-----BEGIN OPENSSH PRIVATE KEY-----\n"
        "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAfwAAACJz\n"
        "ay1lY2RzYS1zaGEyLW5pc3RwMjU2QG9wZW5zc2guY29tAAAACG5pc3RwMjU2AAAA\n"
        "QQRrF9Hy4SxCR/i85uVjpEDydwN9gS3rM6D0oTlF2JjClk/jQuL+Gn+bjufrSnwP\n"
        "nhYrzjNXazFezsu2QGg3v1H1AAAABHNzaDoAAAB/AAAAAQAAAAEAAAAic2stZWNk\n"
        "c2Etc2hhMi1uaXN0cDI1NkBvcGVuc3NoLmNvbQAAAAhuaXN0cDI1NgAAAEEEaxfR\n"
        "8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpZP40Li/hp/m47n60p8D54WK84z\n"
        "V2sxXs7LtkBoN79R9Q==\n"
        "-----END OPENSSH PRIVATE KEY-----\n";
    char *method = NULL;
    unsigned char *pubkeydata = NULL;
    size_t pubkeydata_len = 0;
    int rc;

    rc = ssh2_pub_privkey(session, &method, &pubkeydata, &pubkeydata_len,
                          NULL, key, sizeof(key) - 1, NULL);
    if(rc == 0) {
        fprintf(stderr, "sk-ecdsa truncated private key accepted "
                "(method %p, pubkey %p)\n",
                (void *)method, (void *)pubkeydata);
        if(method)
            SSH2_FREE(session, method);
        if(pubkeydata)
            SSH2_FREE(session, pubkeydata);
        return 1;
    }

    return 0;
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

#if defined(HAVE_SYS_UN_H) && defined(MSG_NOSIGNAL) && !defined(_WIN32)
static int test_banner_send_error(void)
{
    LIBSSH2_SESSION *session;
    int sockets[2];
    int rc;

    /* !checksrc! disable BANNEDFUNC 1 */
    if(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets)) {
        perror("socketpair");
        return 1;
    }
    close(sockets[1]);
    session = libssh2_session_init();
    if(!session) {
        close(sockets[0]);
        return 1;
    }
    rc = libssh2_session_handshake(session, sockets[0]);
    libssh2_session_free(session);
    close(sockets[0]);
    if(rc != LIBSSH2_ERROR_BANNER_SEND) {
        fprintf(stderr, "banner send: rc=%d (want %d)\n",
                rc, LIBSSH2_ERROR_BANNER_SEND);
        return 1;
    }
    return 0;
}
#endif

/* Each session owns its byte stream, including partial banner writes. */
struct callback_stream {
    char banner[32];
    size_t used;
    int reads;
    int writes;
    int send_error;
    int eof;
    LIBSSH2_SESSION *owner;
};

static LIBSSH2_RECV_FUNC(stream_recv);

static LIBSSH2_SEND_FUNC(stream_send)
{
    struct callback_stream *stream = *abstract;
    size_t n = SSH2_MIN(length, 3);
    (void)flags;
    if(socket != LIBSSH2_INVALID_SOCKET || !stream)
        return -EINVAL;
    *abstract = NULL; /* A callback cannot reroute subsequent operations. */
    stream->writes++;
    if(stream->owner && stream->writes == 1) {
        if(libssh2_keepalive_send(stream->owner, NULL) !=
           LIBSSH2_ERROR_BAD_USE ||
           libssh2_session_banner_set(stream->owner, "X") !=
           LIBSSH2_ERROR_BAD_USE ||
           libssh2_session_handshake_callbacks(stream->owner, stream_send,
                                              stream_recv) !=
           LIBSSH2_ERROR_BAD_USE ||
           libssh2_session_free(stream->owner) != LIBSSH2_ERROR_BAD_USE)
            return -EINVAL;
    }
    if(stream->send_error && stream->used)
        return -EIO;
    if(stream->writes % 2)
        return -EAGAIN;
    if(n > sizeof(stream->banner) - stream->used)
        return -EIO;
    memcpy(stream->banner + stream->used, buffer, n);
    stream->used += n;
    return (ssize_t)n;
}

static LIBSSH2_RECV_FUNC(stream_recv)
{
    struct callback_stream *stream = *abstract;
    (void)buffer;
    (void)length;
    (void)flags;
    if(socket != LIBSSH2_INVALID_SOCKET || !stream)
        return -EINVAL;
    stream->reads++;
    return stream->eof ? 0 : -EAGAIN;
}

static int resume_stream(LIBSSH2_SESSION *session)
{
    return libssh2_session_handshake_callbacks(session, stream_send,
                                               stream_recv);
}

static int test_callback_handshake(void)
{
    struct callback_stream a = {0};
    struct callback_stream b = {0};
    LIBSSH2_SESSION *first = libssh2_session_init_ex(NULL, NULL, NULL, &a);
    LIBSSH2_SESSION *second = libssh2_session_init_ex(NULL, NULL, NULL, &b);
    LIBSSH2_CHANNEL channel = {0};
    LIBSSH2_AGENT *agent = NULL;
    int i, rc, err = 1;
    static const char expected[] = "SSH-2.0-custom\r\n";
#ifndef LIBSSH2_NO_DEPRECATED
    LIBSSH2_POLLFD watch = {0};
    LIBSSH2_LISTENER listener = {0};
#endif

    a.owner = first;
    b.send_error = 1;
    if(!first || !second)
        goto cleanup;
    if(libssh2_session_handshake_callbacks(first, NULL, stream_recv) !=
       LIBSSH2_ERROR_BAD_USE ||
       libssh2_session_handshake_callbacks(first, stream_send, NULL) !=
       LIBSSH2_ERROR_BAD_USE)
        goto cleanup;
    agent = libssh2_agent_init(first);
    if(!agent || resume_stream(first) !=
       LIBSSH2_ERROR_BAD_USE)
        goto cleanup;
    libssh2_agent_free(agent);
    agent = NULL;
    if(libssh2_session_banner_set(first, "SSH-2.0-custom"))
        goto cleanup;
    rc = resume_stream(first);
    if(rc != LIBSSH2_ERROR_EAGAIN ||
       libssh2_session_block_directions(first) !=
       LIBSSH2_SESSION_BLOCK_OUTBOUND)
        goto cleanup;
    if(resume_stream(first) != LIBSSH2_ERROR_EAGAIN ||
       a.used != 3 || libssh2_session_banner_set(first, "x") !=
       LIBSSH2_ERROR_BAD_USE)
        goto cleanup;
    if(libssh2_session_handshake(first, 0) != LIBSSH2_ERROR_BAD_USE)
        goto cleanup;
    libssh2_session_set_last_error(first, 0, NULL);
    agent = libssh2_agent_init(first);
    if(agent || libssh2_session_last_errno(first) != LIBSSH2_ERROR_BAD_USE)
        goto cleanup;
    libssh2_session_set_last_error(first, 0, NULL);
    libssh2_session_set_blocking(first, 1);
    if(libssh2_session_get_blocking(first) ||
       libssh2_session_last_errno(first) != LIBSSH2_ERROR_BAD_USE)
        goto cleanup;
    channel.session = first;
    libssh2_session_set_last_error(first, 0, NULL);
    libssh2_channel_set_blocking(&channel, 1);
    if(libssh2_session_get_blocking(first) ||
       libssh2_session_last_errno(first) != LIBSSH2_ERROR_BAD_USE)
        goto cleanup;
#ifndef LIBSSH2_NO_DEPRECATED
    libssh2_session_set_last_error(first, 0, NULL);
    watch.type = LIBSSH2_POLLFD_CHANNEL;
    watch.fd.channel = &channel;
    if(libssh2_poll(&watch, 1, 0) != -1 ||
       libssh2_session_last_errno(first) != LIBSSH2_ERROR_BAD_USE)
        goto cleanup;
    listener.session = first;
    libssh2_session_set_last_error(first, 0, NULL);
    watch.type = LIBSSH2_POLLFD_LISTENER;
    watch.fd.listener = &listener;
    if(libssh2_poll(&watch, 1, 0) != -1 ||
       libssh2_session_last_errno(first) != LIBSSH2_ERROR_BAD_USE)
        goto cleanup;
#endif
    libssh2_session_set_last_error(first, 0, NULL);
    libssh2_session_callback_set2(first, LIBSSH2_CALLBACK_SEND, NULL);
    if(libssh2_session_last_errno(first) != LIBSSH2_ERROR_BAD_USE)
        goto cleanup;
    if(libssh2_session_handshake_callbacks(first, stream_send, NULL) !=
       LIBSSH2_ERROR_BAD_USE)
        goto cleanup;
    *libssh2_session_abstract(first) = &b;
    for(i = 0; i < 32 && !a.reads; i++)
        if(resume_stream(first) != LIBSSH2_ERROR_EAGAIN)
            goto cleanup;
    if(!a.reads || a.used != sizeof(expected) - 1 ||
       memcmp(expected, a.banner, a.used) ||
       libssh2_session_block_directions(first) !=
       LIBSSH2_SESSION_BLOCK_INBOUND)
        goto cleanup;
    if(resume_stream(second) != LIBSSH2_ERROR_EAGAIN ||
       resume_stream(second) != LIBSSH2_ERROR_EAGAIN ||
       resume_stream(second) != LIBSSH2_ERROR_BANNER_SEND ||
       resume_stream(second) != LIBSSH2_ERROR_BANNER_SEND ||
       b.writes != 3 || b.used != 3 || memcmp(b.banner, "SSH", 3) || b.reads)
        goto cleanup;
    a.eof = 1;
    if(resume_stream(first) !=
       LIBSSH2_ERROR_SOCKET_DISCONNECT)
        goto cleanup;
    err = 0;
cleanup:
    if(agent)
        libssh2_agent_free(agent);
    if(first)
        libssh2_session_free(first);
    if(second)
        libssh2_session_free(second);
    if(err)
        fprintf(stderr, "callback handshake contract failed\n");
    return err;
}

struct kex_offer {
    unsigned char bytes[256];
    size_t len;
    size_t pos;
};

static LIBSSH2_SEND_FUNC(offer_send)
{
    (void)socket;
    (void)buffer;
    (void)flags;
    (void)abstract;
    return (ssize_t)length;
}

static LIBSSH2_RECV_FUNC(offer_recv)
{
    struct kex_offer *offer = *abstract;
    size_t n = SSH2_MIN(length, offer->len - offer->pos);
    (void)socket;
    (void)flags;
    memcpy(buffer, offer->bytes + offer->pos, n);
    offer->pos += n;
    return (ssize_t)n;
}

static int test_callback_offer(void)
{
    static const unsigned char banner[] = "SSH-2.0-callback-test\r\n";
    static const char name[] = "no-common-method";
    unsigned int i, field;
    for(i = 0; i < 5; i++) {
        struct kex_offer offer = {{0}, 0, 0};
        unsigned char *frame = offer.bytes + sizeof(banner) - 1;
        unsigned char *payload = frame + 5;
        unsigned char *p = payload + 17;
        size_t padding, length;
        int rc;
        int expected = i ? LIBSSH2_ERROR_KEX_FAILURE :
            LIBSSH2_ERROR_METHOD_NONE;
        LIBSSH2_SESSION *session = libssh2_session_init_ex(NULL, NULL, NULL,
                                                           &offer);
        if(!session)
            return 1;
        memcpy(offer.bytes, banner, sizeof(banner) - 1);
        *payload = SSH_MSG_KEXINIT;
        for(field = 0; field < 8; field++) {
            ssh2_store_str(&p, name, sizeof(name) - 1);
            if(i == 1 && !field)
                p[-1] = ',';  /* Empty final algorithm name */
        }
        p += 8;  /* Two empty language lists */
        *p++ = i == 2 ? 2 : 0;
        if(i != 3)
            ssh2_store_u32(&p, i == 4 ? 1 : 0);
        length = (size_t)(p - payload);
        padding = 8 - (length + 5) % 8;
        if(padding < 4)
            padding += 8;
        ssh2_htonu32(frame, (uint32_t)(1 + length + padding));
        frame[4] = (unsigned char)padding;
        offer.len = (size_t)(p - offer.bytes) + padding;
        rc = libssh2_session_handshake_callbacks(session, offer_send,
                                                 offer_recv);
        libssh2_session_free(session);
        if(rc != expected) {
            fprintf(stderr, "callback offer %u returned %d, expected %d\n",
                    i, rc, expected);
            return 1;
        }
    }
    return 0;
}

int main(int argc, char *argv[])
{
    LIBSSH2_SESSION *session;
    int rc;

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

    if(argc == 2 && !strcmp(argv[1], "--callback-transport")) {
        rc = test_callback_handshake() | test_callback_offer();
        libssh2_session_free(session);
        libssh2_exit();
        return rc;
    }

    rc = test_ssh2_base64_decode(session);
    rc |= test_session_blocking(session);
    rc |= test_knownhost_ipv6(session);
    rc |= test_knownhost_check_raw_key(session);
    rc |= test_ssh2_dh_validate();
    rc |= test_ssh2_bn_from_bin();
    rc |= test_ssh2_scp_parse_c_fields();
    rc |= test_ssh2_pem_decode_indefinite();
    rc |= test_sftp_mkdir_resume_fail_cleanup();
    rc |= test_sftp_statvfs_partial_write();
#if LIBSSH2_RSA_SHA2
    rc |= test_userauth_sign_algs_fail_cleanup(session);
#endif
#if LIBSSH2_ECDSA
    rc |= test_sk_ecdsa_truncated_privkey(session);
#endif
    rc |= test_sftp_symlink_name_reply(session);
    rc |= test_sftp_fstat_status_ok(session);
#if LIBSSH2_MD5_PEM && LIBSSH2_AES_CBC
    rc |= test_ssh2_pem_parse_bad_padding();
#endif

    rc |= test_callback_handshake();
    rc |= test_callback_offer();
    rc |= test_transport_empty_payload();
#if defined(HAVE_SYS_UN_H) && defined(MSG_NOSIGNAL) && !defined(_WIN32)
    rc |= test_banner_send_error();
#endif

    libssh2_session_free(session);

    libssh2_exit();

    return rc;
}
