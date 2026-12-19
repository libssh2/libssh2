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
#include "libssh2_publickey.h"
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

static int test_ssh2_string_buf(void)
{
    unsigned char raw[] = {
        0x42,
        0x00, 0x7f,
        0x01, 0x02, 0x03, 0x04,
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
        0x00, 0x00, 0x00, 0x03, 'a', 'b', 'c',
        0x00, 0x00, 0x00, 0x02, 'o', 'k',
        0xAA, 0xBB
    };
    unsigned char bad_len_max[] = { 0xff, 0xff, 0xff, 0xff, 'x' };
    unsigned char bad_len_over[] = { 0x00, 0x00, 0x00, 0x02, 'x' };
    struct string_buf buf;
    unsigned char b = 0;
    uint32_t u32 = 0;
    libssh2_uint64_t u64 = 0;
    libssh2_uint64_t expected_u64;
    unsigned char *ptr = NULL;
    char *cptr = NULL;
    size_t len = 0;
    int err = 0;

    /* NULL buffer and NULL data checks */
    if(ssh2_check_length(NULL, 0) || ssh2_check_length(NULL, 1) ||
       !ssh2_eob(NULL) || ssh2_string_buf_left(NULL)) {
        fprintf(stderr, "string_buf: NULL buf check failed\n");
        err++;
    }

    ssh2_string_buf_init(&buf, NULL, 10);
    if(buf.len || ssh2_string_buf_left(&buf) || !ssh2_eob(&buf) ||
       !ssh2_check_length(&buf, 0) || ssh2_check_length(&buf, 1) ||
       !ssh2_get_byte(&buf, &b) || !ssh2_get_boolean(&buf, &b) ||
       !ssh2_get_u32(&buf, &u32) || !ssh2_skip_bytes(&buf, 1) ||
       ssh2_skip_bytes(&buf, 0)) {
        fprintf(stderr, "string_buf: NULL data check failed\n");
        err++;
    }

    /* Zero-length non-NULL buffer */
    ssh2_string_buf_init(&buf, raw, 0);
    if(ssh2_string_buf_left(&buf) || !ssh2_eob(&buf) ||
       !ssh2_check_length(&buf, 0) || ssh2_check_length(&buf, 1) ||
       ssh2_skip_bytes(&buf, 0) || !ssh2_skip_bytes(&buf, 1)) {
        fprintf(stderr, "string_buf: zero-len check failed\n");
        err++;
    }

    /* Out-of-range cursor defense (within raw allocation, past buf.len) */
    ssh2_string_buf_init(&buf, raw, 4);
    buf.dataptr = raw + 5;
    if(ssh2_string_buf_left(&buf) || !ssh2_eob(&buf) ||
       ssh2_check_length(&buf, 0) || ssh2_check_length(&buf, 1) ||
       !ssh2_skip_bytes(&buf, 0)) {
        fprintf(stderr, "string_buf: over-end cursor check failed\n");
        err++;
    }

    /* Normal sequential reads and wraparound/truncation checks */
    ssh2_string_buf_init(&buf, raw, sizeof(raw));
    if(ssh2_string_buf_left(&buf) != sizeof(raw) || ssh2_eob(&buf) ||
       ssh2_check_length(&buf, SIZE_MAX) ||
       ssh2_check_length(&buf, sizeof(raw) + 1) ||
       !ssh2_check_length(&buf, sizeof(raw))) {
        fprintf(stderr, "string_buf: initial bounds check failed\n");
        err++;
    }

    if(ssh2_get_byte(&buf, &b) || b != 0x42) {
        fprintf(stderr, "string_buf: get_byte failed\n");
        err++;
    }

    if(ssh2_get_boolean(&buf, &b) || b ||
       ssh2_get_boolean(&buf, &b) || b != 1) {
        fprintf(stderr, "string_buf: get_boolean failed\n");
        err++;
    }

    if(ssh2_get_u32(&buf, &u32) || u32 != 0x01020304U) {
        fprintf(stderr, "string_buf: get_u32 failed\n");
        err++;
    }

    expected_u64 = (libssh2_uint64_t)0x11223344U << 32;
    expected_u64 |= 0x55667788U;
    if(ssh2_get_u64(&buf, &u64) || u64 != expected_u64) {
        fprintf(stderr, "string_buf: get_u64 failed\n");
        err++;
    }

    if(ssh2_get_string(&buf, &ptr, &len) || len != 3 ||
       memcmp(ptr, "abc", 3)) {
        fprintf(stderr, "string_buf: get_string failed\n");
        err++;
    }

    if(ssh2_match_string(&buf, "ok")) {
        fprintf(stderr, "string_buf: match_string failed\n");
        err++;
    }

    /* Truncated read must fail and leave cursor unchanged */
    ptr = buf.dataptr;
    if(!ssh2_get_u32(&buf, &u32) || buf.dataptr != ptr ||
       !ssh2_skip_bytes(&buf, 3)) {
        fprintf(stderr, "string_buf: truncated read check failed\n");
        err++;
    }

    if(ssh2_skip_bytes(&buf, 2) || !ssh2_eob(&buf) ||
       ssh2_string_buf_left(&buf) || !ssh2_get_boolean(&buf, &b)) {
        fprintf(stderr, "string_buf: final skip/eob failed\n");
        err++;
    }

    /* Declared string length exceeding remaining bytes */
    ssh2_string_buf_init(&buf, bad_len_max, sizeof(bad_len_max));
    if(!ssh2_get_string(&buf, &ptr, &len) ||
       !ssh2_match_string(&buf, "x")) {
        fprintf(stderr, "string_buf: 0xFFFFFFFF length check failed\n");
        err++;
    }

    ssh2_string_buf_init(&buf, bad_len_over, sizeof(bad_len_over));
    if(!ssh2_get_chars(&buf, &cptr, &len)) {
        fprintf(stderr, "string_buf: remaining+1 length check failed\n");
        err++;
    }

    return err > 0;
}

static int test_packet_add_bounds(void)
{
    LIBSSH2_SESSION *session;
    LIBSSH2_CHANNEL *channel;
    unsigned char *pkt;
    int rc;
    int err = 0;

    session = libssh2_session_init();
    if(!session)
        return 1;

    channel = SSH2_CALLOC(session, sizeof(*channel));
    if(!channel) {
        libssh2_session_free(session);
        return 1;
    }
    channel->session = session;
    channel->local.id = 7;
    channel->local.window_size = 100;
    ssh2_list_add(&session->channels, &channel->node);

    /* Truncated SSH_MSG_GLOBAL_REQUEST with huge string length */
    pkt = SSH2_ALLOC(session, 5);
    if(!pkt)
        err++;
    else {
        pkt[0] = SSH_MSG_GLOBAL_REQUEST;
        pkt[1] = 0xff;
        pkt[2] = 0xff;
        pkt[3] = 0xff;
        pkt[4] = 0xff;
        rc = ssh2_packet_add(session, pkt, 5, 0, 0);
        if(rc) {
            fprintf(stderr, "packet_add truncated global req: rc=%d\n", rc);
            err++;
        }
    }

    /* SSH_MSG_GLOBAL_REQUEST with name present but missing want_reply byte */
    pkt = SSH2_ALLOC(session, 8);
    if(!pkt)
        err++;
    else {
        pkt[0] = SSH_MSG_GLOBAL_REQUEST;
        ssh2_htonu32(pkt + 1, 3);
        pkt[5] = 'a';
        pkt[6] = 'b';
        pkt[7] = 'c';
        rc = ssh2_packet_add(session, pkt, 8, 0, 0);
        if(rc) {
            fprintf(stderr, "packet_add missing want_reply: rc=%d\n", rc);
            err++;
        }
    }

    /* Truncated SSH_MSG_CHANNEL_DATA and EXTENDED_DATA */
    pkt = SSH2_ALLOC(session, 5);
    if(!pkt)
        err++;
    else {
        memset(pkt, 0, 5);
        pkt[0] = SSH_MSG_CHANNEL_DATA;
        rc = ssh2_packet_add(session, pkt, 5, 0, 0);
        if(rc) {
            fprintf(stderr, "packet_add truncated chan data: rc=%d\n", rc);
            err++;
        }
    }

    pkt = SSH2_ALLOC(session, 10);
    if(!pkt)
        err++;
    else {
        memset(pkt, 0, 10);
        pkt[0] = SSH_MSG_CHANNEL_EXTENDED_DATA;
        ssh2_htonu32(pkt + 1, 7);
        rc = ssh2_packet_add(session, pkt, 10, 0, 0);
        if(rc) {
            fprintf(stderr, "packet_add truncated ext data: rc=%d\n", rc);
            err++;
        }
    }

    /* Truncated SSH_MSG_CHANNEL_EOF and CLOSE */
    pkt = SSH2_ALLOC(session, 3);
    if(!pkt)
        err++;
    else {
        memset(pkt, 0, 3);
        pkt[0] = SSH_MSG_CHANNEL_EOF;
        rc = ssh2_packet_add(session, pkt, 3, 0, 0);
        if(rc || channel->remote.eof) {
            fprintf(stderr, "packet_add truncated eof: rc=%d\n", rc);
            err++;
        }
    }

    pkt = SSH2_ALLOC(session, 3);
    if(!pkt)
        err++;
    else {
        memset(pkt, 0, 3);
        pkt[0] = SSH_MSG_CHANNEL_CLOSE;
        rc = ssh2_packet_add(session, pkt, 3, 0, 0);
        if(rc || channel->remote.close) {
            fprintf(stderr, "packet_add truncated close: rc=%d\n", rc);
            err++;
        }
    }

    /* Truncated SSH_MSG_CHANNEL_WINDOW_ADJUST */
    pkt = SSH2_ALLOC(session, 8);
    if(!pkt)
        err++;
    else {
        memset(pkt, 0, 8);
        pkt[0] = SSH_MSG_CHANNEL_WINDOW_ADJUST;
        pkt[4] = 7;
        rc = ssh2_packet_add(session, pkt, 8, 0, 0);
        if(rc || channel->local.window_size != 100) {
            fprintf(stderr, "packet_add truncated winadj: rc=%d\n", rc);
            err++;
        }
    }

    /* Valid SSH_MSG_CHANNEL_WINDOW_ADJUST, EOF, and CLOSE on channel 7 */
    pkt = SSH2_ALLOC(session, 9);
    if(!pkt)
        err++;
    else {
        memset(pkt, 0, 9);
        pkt[0] = SSH_MSG_CHANNEL_WINDOW_ADJUST;
        pkt[4] = 7;
        pkt[8] = 50;
        rc = ssh2_packet_add(session, pkt, 9, 0, 0);
        if(rc || channel->local.window_size != 150) {
            fprintf(stderr, "packet_add valid winadj: rc=%d win=%u\n",
                    rc, channel->local.window_size);
            err++;
        }
    }

    pkt = SSH2_ALLOC(session, 5);
    if(!pkt)
        err++;
    else {
        memset(pkt, 0, 5);
        pkt[0] = SSH_MSG_CHANNEL_EOF;
        pkt[4] = 7;
        rc = ssh2_packet_add(session, pkt, 5, 0, 0);
        if(rc || !channel->remote.eof) {
            fprintf(stderr, "packet_add valid eof: rc=%d eof=%d\n",
                    rc, channel->remote.eof);
            err++;
        }
    }

    pkt = SSH2_ALLOC(session, 5);
    if(!pkt)
        err++;
    else {
        memset(pkt, 0, 5);
        pkt[0] = SSH_MSG_CHANNEL_CLOSE;
        pkt[4] = 7;
        rc = ssh2_packet_add(session, pkt, 5, 0, 0);
        if(rc || !channel->remote.close) {
            fprintf(stderr, "packet_add valid close: rc=%d close=%d\n",
                    rc, channel->remote.close);
            err++;
        }
    }

    /* Truncated SSH_MSG_CHANNEL_OPEN */
    pkt = SSH2_ALLOC(session, 17);
    if(!pkt)
        err++;
    else {
        memset(pkt, 0, 17);
        pkt[0] = SSH_MSG_CHANNEL_OPEN;
        pkt[1] = 0x7f;
        pkt[2] = 0xff;
        pkt[3] = 0xff;
        pkt[4] = 0xff;
        rc = ssh2_packet_add(session, pkt, 17, 0, 0);
        if(rc) {
            fprintf(stderr, "packet_add bad chan open: rc=%d\n", rc);
            err++;
        }
    }

    libssh2_session_free(session);

    return err > 0;
}

static int queue_channel_data(LIBSSH2_SESSION *session, uint32_t chan_id,
                              const unsigned char *payload, size_t len)
{
    unsigned char *data;

    data = SSH2_ALLOC(session, 9 + len);
    if(!data)
        return 1;

    data[0] = SSH_MSG_CHANNEL_DATA;
    ssh2_htonu32(data + 1, chan_id);
    ssh2_htonu32(data + 5, (uint32_t)len);
    if(len)
        memcpy(data + 9, payload, len);

    return ssh2_packet_add(session, data, 9 + len, 0, 0);
}

static int test_publickey_bounds(void)
{
    /* Truncated response ID (name_len=50, only 3 bytes follow) */
    static const unsigned char bad_respid[] = {
        0, 0, 0, 7, 0, 0, 0, 50, 'b', 'a', 'd'
    };
    /* Truncated STATUS packet: len=18, "status", status=0, descr_len=99 */
    static const unsigned char bad_status[] = {
        0, 0, 0, 18,
        0, 0, 0, 6, 's', 't', 'a', 't', 'u', 's',
        0, 0, 0, 0,
        0, 0, 0, 99
    };
    /* Version 1 PUBLICKEY with truncated blob */
    static const unsigned char bad_v1_pub[] = {
        0, 0, 0, 27,
        0, 0, 0, 9, 'p', 'u', 'b', 'l', 'i', 'c', 'k', 'e', 'y',
        0, 0, 0, 1, 'c',
        0, 0, 0, 1, 'n',
        0, 0, 0, 99
    };
    /* Version 1 valid PUBLICKEY with comment + STATUS OK */
    static const unsigned char good_v1_list[] = {
        0, 0, 0, 29,
        0, 0, 0, 9, 'p', 'u', 'b', 'l', 'i', 'c', 'k', 'e', 'y',
        0, 0, 0, 2, 'h', 'i',
        0, 0, 0, 1, 'n',
        0, 0, 0, 1, 'k',
        0, 0, 0, 22,
        0, 0, 0, 6, 's', 't', 'a', 't', 'u', 's',
        0, 0, 0, 0,
        0, 0, 0, 0,
        0, 0, 0, 0
    };
    /* Version 2 PUBLICKEY with num_attrs=1 and truncated attribute */
    static const unsigned char bad_v2_attr[] = {
        0, 0, 0, 31,
        0, 0, 0, 9, 'p', 'u', 'b', 'l', 'i', 'c', 'k', 'e', 'y',
        0, 0, 0, 1, 'n',
        0, 0, 0, 1, 'k',
        0, 0, 0, 1,
        0, 0, 0, 99
    };
    /* Oversized STATUS description (> LIBSSH2_PACKET_MAXPAYLOAD) */
    static const unsigned char bad_status_large_descr[] = {
        0, 0, 0, 18,
        0, 0, 0, 6, 's', 't', 'a', 't', 'u', 's',
        0, 0, 0, 0,
        0xff, 0xff, 0xff, 0xff
    };
    /* Version 2 PUBLICKEY with oversized key name */
    static const unsigned char bad_v2_large_name[] = {
        0, 0, 0, 17,
        0, 0, 0, 9, 'p', 'u', 'b', 'l', 'i', 'c', 'k', 'e', 'y',
        0xff, 0xff, 0xff, 0xff
    };
    /* Version 2 PUBLICKEY with oversized attribute name */
    static const unsigned char bad_v2_large_aname[] = {
        0, 0, 0, 31,
        0, 0, 0, 9, 'p', 'u', 'b', 'l', 'i', 'c', 'k', 'e', 'y',
        0, 0, 0, 1, 'n',
        0, 0, 0, 1, 'k',
        0, 0, 0, 1,
        0xff, 0xff, 0xff, 0xff
    };
    /* Version 2 PUBLICKEY with num_attrs > PUBLICKEY_ATTRS_MAX (1024) */
    static const unsigned char bad_v2_many_attrs[] = {
        0, 0, 0, 27,
        0, 0, 0, 9, 'p', 'u', 'b', 'l', 'i', 'c', 'k', 'e', 'y',
        0, 0, 0, 1, 'n',
        0, 0, 0, 1, 'k',
        0, 0, 4, 1
    };
    /* Valid v2 PUBLICKEY ("ssh-rsa", blob="ab", 0 attrs) + STATUS OK */
    static const unsigned char good_v2_list[] = {
        0, 0, 0, 34,
        0, 0, 0, 9, 'p', 'u', 'b', 'l', 'i', 'c', 'k', 'e', 'y',
        0, 0, 0, 7, 's', 's', 'h', '-', 'r', 's', 'a',
        0, 0, 0, 2, 'a', 'b',
        0, 0, 0, 0,
        0, 0, 0, 22,
        0, 0, 0, 6, 's', 't', 'a', 't', 'u', 's',
        0, 0, 0, 0,
        0, 0, 0, 0,
        0, 0, 0, 0
    };
    LIBSSH2_SESSION *session;
    LIBSSH2_CHANNEL *channel;
    LIBSSH2_PUBLICKEY *pkey;
    libssh2_publickey_list *list = NULL;
    unsigned long num_keys = 0;
    char *errmsg = NULL;
    int rc;
    int err = 0;

    session = libssh2_session_init();
    if(!session)
        return 1;

    channel = SSH2_CALLOC(session, sizeof(*channel));
    pkey = SSH2_CALLOC(session, sizeof(*pkey));
    if(!channel || !pkey) {
        SSH2_FREE(session, pkey);
        SSH2_FREE(session, channel);
        libssh2_session_free(session);
        return 1;
    }

    channel->session = session;
    channel->local.id = 1;
    channel->local.window_size = 65536;
    channel->remote.window_size = 65536;
    channel->remote.packet_size = 65536;
    ssh2_list_add(&session->channels, &channel->node);
    pkey->channel = channel;
    pkey->version = 2;
    session->recv_cb = transport_feed_recv;
    transport_feed = NULL;
    transport_feed_len = 0;
    session->socket_state = SSH2_SOCKET_CONNECTED;

    /* 1. Truncated response ID must fail closed */
    pkey->listFetch_state = ssh2_NB_state_sent;
    if(queue_channel_data(session, 1, bad_respid, sizeof(bad_respid)))
        err++;
    else {
        rc = libssh2_publickey_list_fetch(pkey, &num_keys, &list);
        if(rc != -1 ||
           libssh2_session_last_errno(session) !=
               LIBSSH2_ERROR_PUBLICKEY_PROTOCOL) {
            fprintf(stderr, "publickey bad respid: rc=%d err=%d\n",
                    rc, libssh2_session_last_errno(session));
            err++;
        }
    }

    /* 2. Truncated STATUS vs oversized field telemetry must be preserved */
    pkey->listFetch_state = ssh2_NB_state_sent;
    if(queue_channel_data(session, 1, bad_status, sizeof(bad_status)))
        err++;
    else {
        rc = libssh2_publickey_list_fetch(pkey, &num_keys, &list);
        if(rc != -1 ||
           libssh2_session_last_error(session, &errmsg, NULL, 0) !=
               LIBSSH2_ERROR_BUFFER_TOO_SMALL ||
           !errmsg || strcmp(errmsg, "ListFetch data too short")) {
            fprintf(stderr, "publickey bad status: rc=%d err=%d msg=%s\n",
                    rc, libssh2_session_last_errno(session),
                    errmsg ? errmsg : "(null)");
            err++;
        }
    }

    pkey->listFetch_state = ssh2_NB_state_sent;
    if(queue_channel_data(session, 1, bad_status_large_descr,
                          sizeof(bad_status_large_descr)))
        err++;
    else {
        rc = libssh2_publickey_list_fetch(pkey, &num_keys, &list);
        if(rc != -1 ||
           libssh2_session_last_error(session, &errmsg, NULL, 0) !=
               LIBSSH2_ERROR_OUT_OF_BOUNDARY ||
           !errmsg || strcmp(errmsg, "Public key description too large")) {
            fprintf(stderr,
                    "publickey large descr: rc=%d err=%d msg=%s\n",
                    rc, libssh2_session_last_errno(session),
                    errmsg ? errmsg : "(null)");
            err++;
        }
    }

    /* 3. Version 1 truncated blob and valid v1 entry */
    pkey->version = 1;
    pkey->listFetch_state = ssh2_NB_state_sent;
    if(queue_channel_data(session, 1, bad_v1_pub, sizeof(bad_v1_pub)))
        err++;
    else {
        rc = libssh2_publickey_list_fetch(pkey, &num_keys, &list);
        if(rc != -1 ||
           libssh2_session_last_errno(session) !=
               LIBSSH2_ERROR_BUFFER_TOO_SMALL) {
            fprintf(stderr, "publickey bad v1: rc=%d err=%d\n",
                    rc, libssh2_session_last_errno(session));
            err++;
        }
    }

    pkey->listFetch_state = ssh2_NB_state_sent;
    if(queue_channel_data(session, 1, good_v1_list, sizeof(good_v1_list)))
        err++;
    else {
        rc = libssh2_publickey_list_fetch(pkey, &num_keys, &list);
        if(rc || num_keys != 1 || !list || list[0].num_attrs != 1 ||
           list[0].attrs[0].value_len != 2 ||
           memcmp(list[0].attrs[0].value, "hi", 2)) {
            fprintf(stderr, "publickey valid v1: rc=%d num=%lu\n",
                    rc, num_keys);
            err++;
        }
        if(list) {
            libssh2_publickey_list_free(pkey, list);
            list = NULL;
        }
    }

    /* 4. Version 2 truncated attribute and oversized num_attrs */
    pkey->version = 2;
    pkey->listFetch_state = ssh2_NB_state_sent;
    if(queue_channel_data(session, 1, bad_v2_attr, sizeof(bad_v2_attr)))
        err++;
    else {
        rc = libssh2_publickey_list_fetch(pkey, &num_keys, &list);
        if(rc != -1 ||
           libssh2_session_last_errno(session) !=
               LIBSSH2_ERROR_BUFFER_TOO_SMALL) {
            fprintf(stderr, "publickey bad v2 attr: rc=%d err=%d\n",
                    rc, libssh2_session_last_errno(session));
            err++;
        }
    }

    pkey->listFetch_state = ssh2_NB_state_sent;
    if(queue_channel_data(session, 1, bad_v2_large_name,
                          sizeof(bad_v2_large_name)))
        err++;
    else {
        rc = libssh2_publickey_list_fetch(pkey, &num_keys, &list);
        if(rc != -1 ||
           libssh2_session_last_error(session, &errmsg, NULL, 0) !=
               LIBSSH2_ERROR_OUT_OF_BOUNDARY ||
           !errmsg || strcmp(errmsg, "Public key name too large")) {
            fprintf(stderr,
                    "publickey large name: rc=%d err=%d msg=%s\n",
                    rc, libssh2_session_last_errno(session),
                    errmsg ? errmsg : "(null)");
            err++;
        }
    }

    pkey->listFetch_state = ssh2_NB_state_sent;
    if(queue_channel_data(session, 1, bad_v2_large_aname,
                          sizeof(bad_v2_large_aname)))
        err++;
    else {
        rc = libssh2_publickey_list_fetch(pkey, &num_keys, &list);
        if(rc != -1 ||
           libssh2_session_last_error(session, &errmsg, NULL, 0) !=
               LIBSSH2_ERROR_OUT_OF_BOUNDARY ||
           !errmsg || strcmp(errmsg, "Public key attribute name too large")) {
            fprintf(stderr,
                    "publickey large aname: rc=%d err=%d msg=%s\n",
                    rc, libssh2_session_last_errno(session),
                    errmsg ? errmsg : "(null)");
            err++;
        }
    }

    pkey->listFetch_state = ssh2_NB_state_sent;
    if(queue_channel_data(session, 1, bad_v2_many_attrs,
                          sizeof(bad_v2_many_attrs)))
        err++;
    else {
        rc = libssh2_publickey_list_fetch(pkey, &num_keys, &list);
        if(rc != -1 ||
           libssh2_session_last_errno(session) !=
               LIBSSH2_ERROR_OUT_OF_BOUNDARY) {
            fprintf(stderr, "publickey too many attrs: rc=%d err=%d\n",
                    rc, libssh2_session_last_errno(session));
            err++;
        }
    }

    /* 5. Valid v2 PUBLICKEY + STATUS OK must succeed */
    pkey->listFetch_state = ssh2_NB_state_sent;
    if(queue_channel_data(session, 1, good_v2_list, sizeof(good_v2_list)))
        err++;
    else {
        rc = libssh2_publickey_list_fetch(pkey, &num_keys, &list);
        if(rc || num_keys != 1 || !list || list[0].name_len != 7 ||
           list[0].blob_len != 2 || memcmp(list[0].blob, "ab", 2)) {
            fprintf(stderr, "publickey valid v2: rc=%d num=%lu\n",
                    rc, num_keys);
            err++;
        }
        if(list)
            libssh2_publickey_list_free(pkey, list);
    }

    SSH2_FREE(session, pkey);
    libssh2_session_free(session);

    return err > 0;
}

static int queue_raw_packet(LIBSSH2_SESSION *session,
                            const unsigned char *payload, size_t len)
{
    unsigned char *data;

    data = SSH2_ALLOC(session, len);
    if(!data)
        return 1;

    memcpy(data, payload, len);
    return ssh2_packet_add(session, data, len, 0, 0);
}

static int test_userauth_bounds(void)
{
    /* Banner shorter than 5 bytes */
    static const unsigned char tiny_banner[] = {
        SSH_MSG_USERAUTH_BANNER, 0, 0, 0
    };
    /* Truncated SSH_MSG_USERAUTH_BANNER: banner_len=50, only 4 bytes */
    static const unsigned char bad_banner[] = {
        SSH_MSG_USERAUTH_BANNER, 0, 0, 0, 50, 'h', 'i', '!', '!'
    };
    /* Valid banner followed by empty-methods FAILURE */
    static const unsigned char good_banner[] = {
        SSH_MSG_USERAUTH_BANNER, 0, 0, 0, 5, 'h', 'e', 'l', 'l', 'o',
        0, 0, 0, 0
    };
    static const unsigned char empty_failure[] = {
        SSH_MSG_USERAUTH_FAILURE, 0, 0, 0, 0, 0
    };
    /* Failure shorter than 5 bytes */
    static const unsigned char tiny_failure[] = {
        SSH_MSG_USERAUTH_FAILURE, 0, 0, 0
    };
    /* SSH_MSG_USERAUTH_FAILURE missing trailing partial-success boolean */
    static const unsigned char bad_failure[] = {
        SSH_MSG_USERAUTH_FAILURE, 0, 0, 0, 4, 'n', 'o', 'n', 'e'
    };
    /* Valid SSH_MSG_USERAUTH_FAILURE with "publickey" + partial=0 */
    static const unsigned char good_failure[] = {
        SSH_MSG_USERAUTH_FAILURE,
        0, 0, 0, 9, 'p', 'u', 'b', 'l', 'i', 'c', 'k', 'e', 'y',
        0
    };
    /* Short (<4B), zero-method-len, and oversized method-len pubkeydata */
    static const unsigned char tiny_pubkey[] = { 0, 0, 1 };
    static const unsigned char zero_pubkey[] = { 0, 0, 0, 0, 'x' };
    static const unsigned char bad_pubkey[] = { 0, 0, 0, 99, 's', 's', 'h' };
    LIBSSH2_SESSION *session;
    char *methods;
    int rc;
    int err = 0;

    session = libssh2_session_init();
    if(!session)
        return 1;

    session->recv_cb = transport_feed_recv;
    transport_feed = NULL;
    transport_feed_len = 0;
    session->socket_state = SSH2_SOCKET_CONNECTED;

    /* 1. Tiny and truncated banner must fail closed */
    session->userauth_list_state = ssh2_NB_state_sent;
    if(queue_raw_packet(session, tiny_banner, sizeof(tiny_banner)))
        err++;
    else {
        methods = libssh2_userauth_list(session, "u", 1);
        if(methods ||
           libssh2_session_last_errno(session) != LIBSSH2_ERROR_PROTO) {
            fprintf(stderr, "userauth tiny banner: err=%d\n",
                    libssh2_session_last_errno(session));
            err++;
        }
    }

    session->userauth_list_state = ssh2_NB_state_sent;
    if(queue_raw_packet(session, bad_banner, sizeof(bad_banner)))
        err++;
    else {
        methods = libssh2_userauth_list(session, "u", 1);
        if(methods ||
           libssh2_session_last_errno(session) !=
               LIBSSH2_ERROR_OUT_OF_BOUNDARY) {
            fprintf(stderr, "userauth bad banner: err=%d\n",
                    libssh2_session_last_errno(session));
            err++;
        }
    }

    /* 2. Valid banner (EAGAIN waiting for FAILURE) + empty failure */
    libssh2_session_set_blocking(session, 0);
    session->userauth_list_state = ssh2_NB_state_sent;
    if(queue_raw_packet(session, good_banner, sizeof(good_banner)))
        err++;
    else {
        methods = libssh2_userauth_list(session, "u", 1);
        if(methods ||
           libssh2_session_last_errno(session) != LIBSSH2_ERROR_EAGAIN ||
           !session->userauth_banner ||
           strcmp(session->userauth_banner, "hello")) {
            fprintf(stderr, "userauth good banner: err=%d banner=%s\n",
                    libssh2_session_last_errno(session),
                    session->userauth_banner ? session->userauth_banner :
                    "(null)");
            err++;
        }
    }

    session->userauth_list_state = ssh2_NB_state_sent;
    if(queue_raw_packet(session, empty_failure, sizeof(empty_failure)))
        err++;
    else {
        methods = libssh2_userauth_list(session, "u", 1);
        if(!methods || methods[0]) {
            fprintf(stderr, "userauth empty fail: methods=%s\n",
                    methods ? methods : "(null)");
            err++;
        }
        SSH2_SAFEFREE(session, session->userauth_list_data);
    }
    libssh2_session_set_blocking(session, 1);

    /* 3. Tiny failure and failure missing partial-success byte */
    session->userauth_list_state = ssh2_NB_state_sent;
    if(queue_raw_packet(session, tiny_failure, sizeof(tiny_failure)))
        err++;
    else {
        methods = libssh2_userauth_list(session, "u", 1);
        if(methods ||
           libssh2_session_last_errno(session) != LIBSSH2_ERROR_PROTO) {
            fprintf(stderr, "userauth tiny failure: err=%d\n",
                    libssh2_session_last_errno(session));
            err++;
        }
    }

    session->userauth_list_state = ssh2_NB_state_sent;
    if(queue_raw_packet(session, bad_failure, sizeof(bad_failure)))
        err++;
    else {
        methods = libssh2_userauth_list(session, "u", 1);
        if(methods ||
           libssh2_session_last_errno(session) !=
               LIBSSH2_ERROR_OUT_OF_BOUNDARY) {
            fprintf(stderr, "userauth bad failure: err=%d\n",
                    libssh2_session_last_errno(session));
            err++;
        }
    }

    /* 4. Valid failure packet returns methods string */
    session->userauth_list_state = ssh2_NB_state_sent;
    if(queue_raw_packet(session, good_failure, sizeof(good_failure)))
        err++;
    else {
        methods = libssh2_userauth_list(session, "u", 1);
        if(!methods || strcmp(methods, "publickey")) {
            fprintf(stderr, "userauth good failure: methods=%s\n",
                    methods ? methods : "(null)");
            err++;
        }
        SSH2_SAFEFREE(session, session->userauth_list_data);
    }

    /* 5. pubkeydata < 4B, zero method_len, and oversized method_len */
    rc = libssh2_userauth_publickey(session, "u", tiny_pubkey,
                                    sizeof(tiny_pubkey), NULL, NULL);
    if(rc != LIBSSH2_ERROR_PUBLICKEY_UNVERIFIED) {
        fprintf(stderr, "userauth tiny pubkey: rc=%d\n", rc);
        err++;
    }

    rc = libssh2_userauth_publickey(session, "u", zero_pubkey,
                                    sizeof(zero_pubkey), NULL, NULL);
    if(rc != LIBSSH2_ERROR_OUT_OF_BOUNDARY) {
        fprintf(stderr, "userauth zero pubkey: rc=%d\n", rc);
        err++;
    }

    rc = libssh2_userauth_publickey(session, "u", bad_pubkey,
                                    sizeof(bad_pubkey), NULL, NULL);
    if(rc != LIBSSH2_ERROR_OUT_OF_BOUNDARY) {
        fprintf(stderr, "userauth bad pubkey: rc=%d\n", rc);
        err++;
    }

    libssh2_session_free(session);

    return err > 0;
}

static int queue_sftp_packet(LIBSSH2_SESSION *session, LIBSSH2_SFTP *sftp,
                             uint32_t req_id, const unsigned char *payload,
                             size_t len)
{
    struct sftp_packet *packet;

    packet = SSH2_CALLOC(session, sizeof(*packet));
    if(!packet)
        return 1;
    packet->data = SSH2_ALLOC(session, len);
    if(!packet->data) {
        SSH2_FREE(session, packet);
        return 1;
    }
    memcpy(packet->data, payload, len);
    packet->data_len = len;
    packet->request_id = req_id;
    ssh2_list_add(&sftp->packets, &packet->node);
    return 0;
}

static int test_sftp_bounds(LIBSSH2_SESSION *session)
{
    /* Truncated SSH_FXP_STATUS (only 7 bytes, needs 9) */
    static const unsigned char short_status[] = {
        101, 0, 0, 0, 1, 0, 0
    };
    /* Truncated SSH_FXP_HANDLE (only 7 bytes, needs 9+) */
    static const unsigned char short_handle[] = {
        102, 0, 0, 0, 4, 0, 0
    };
    /* Truncated SSH_FXP_EXTENDED_REPLY for statvfs (only 20 bytes) */
    static const unsigned char short_statvfs[] = {
        201, 0, 0, 0, 2,
        0, 0, 0, 0, 0, 0, 0, 1,
        0, 0, 0, 0, 0, 0, 0
    };
    /* sftp_readdir entry payloads: bad fname, bad lentry, and valid entry */
    static const unsigned char dir_bad_fname[] = { 0, 0, 0, 20, 'a' };
    static const unsigned char dir_bad_lentry[] = {
        0, 0, 0, 1, 'a', 0, 0, 0, 20, 'b'
    };
    static const unsigned char dir_good[] = {
        0, 0, 0, 3, 'f', 'o', 'o',
        0, 0, 0, 3, 'b', 'a', 'r',
        0, 0, 0, 0
    };
    unsigned char good_statvfs[93];
    LIBSSH2_SFTP_STATVFS st, sentinel;
    LIBSSH2_SFTP_ATTRIBUTES attrs;
    LIBSSH2_SFTP_HANDLE *dirh;
    LIBSSH2_SFTP_HANDLE *openh;
    LIBSSH2_CHANNEL *channel;
    LIBSSH2_SFTP *sftp;
    struct sftp_packet *packet;
    char fname[16], lentry[16];
    int socket_state = session->socket_state;
    int rc;
    int err = 0;
    size_t i;

    channel = SSH2_CALLOC(session, sizeof(*channel));
    sftp = SSH2_CALLOC(session, sizeof(*sftp));
    dirh = SSH2_CALLOC(session, sizeof(*dirh));
    if(!channel || !sftp || !dirh) {
        SSH2_FREE(session, dirh);
        SSH2_FREE(session, sftp);
        SSH2_FREE(session, channel);
        return 1;
    }
    channel->session = session;
    sftp->channel = channel;
    sftp->version = 3;
    ssh2_list_init(&sftp->packets);
    dirh->sftp = sftp;
    dirh->handle_type = LIBSSH2_SFTP_HANDLE_DIR;
    session->socket_state = SSH2_SOCKET_CONNECTED;

    /* 1. Truncated STATUS in rmdir must fail closed */
    sftp->rmdir_state = ssh2_NB_state_sent;
    sftp->rmdir_request_id = 1;
    if(queue_sftp_packet(session, sftp, 1, short_status, sizeof(short_status)))
        err++;
    else {
        rc = libssh2_sftp_rmdir_ex(sftp, "/x", 2);
        if(rc != LIBSSH2_ERROR_SFTP_PROTOCOL) {
            fprintf(stderr, "sftp short status: rc=%d (want %d)\n",
                    rc, LIBSSH2_ERROR_SFTP_PROTOCOL);
            err++;
        }
    }

    /* 2. Truncated statvfs must fail closed without mutating *st */
    memset(&sentinel, 0xA5, sizeof(sentinel));
    st = sentinel;
    sftp->statvfs_state = ssh2_NB_state_sent;
    sftp->statvfs_request_id = 2;
    if(queue_sftp_packet(session, sftp, 2, short_statvfs,
                         sizeof(short_statvfs)))
        err++;
    else {
        rc = libssh2_sftp_statvfs(sftp, "/", 1, &st);
        if(rc != LIBSSH2_ERROR_SFTP_PROTOCOL ||
           memcmp(&st, &sentinel, sizeof(st))) {
            fprintf(stderr, "sftp short statvfs: rc=%d (want %d)\n",
                    rc, LIBSSH2_ERROR_SFTP_PROTOCOL);
            err++;
        }
    }

    /* 3. Valid 93-byte statvfs and fstatvfs + short STATUS in fstatvfs */
    memset(good_statvfs, 0, sizeof(good_statvfs));
    good_statvfs[0] = 201; /* SSH_FXP_EXTENDED_REPLY */
    ssh2_htonu32(good_statvfs + 1, 3);
    for(i = 0; i < 11; i++) {
        unsigned char *p = good_statvfs + 5 + i * 8;
        libssh2_uint64_t val = (i == 9) ? 3 : (libssh2_uint64_t)(i + 10);
        ssh2_store_u64(&p, val);
    }
    sftp->statvfs_state = ssh2_NB_state_sent;
    sftp->statvfs_request_id = 3;
    memset(&st, 0, sizeof(st));
    if(queue_sftp_packet(session, sftp, 3, good_statvfs, sizeof(good_statvfs)))
        err++;
    else {
        rc = libssh2_sftp_statvfs(sftp, "/", 1, &st);
        if(rc || st.f_bsize != 10 || st.f_frsize != 11 || st.f_blocks != 12 ||
           st.f_namemax != 20 ||
           st.f_flag != (LIBSSH2_SFTP_ST_RDONLY | LIBSSH2_SFTP_ST_NOSUID)) {
            fprintf(stderr, "sftp valid statvfs: rc=%d bsize=%lu\n",
                    rc, (unsigned long)st.f_bsize);
            err++;
        }
    }

    sftp->fstatvfs_state = ssh2_NB_state_sent;
    sftp->fstatvfs_request_id = 1;
    if(queue_sftp_packet(session, sftp, 1, short_status, sizeof(short_status)))
        err++;
    else {
        rc = libssh2_sftp_fstatvfs(dirh, &st);
        if(rc != LIBSSH2_ERROR_SFTP_PROTOCOL) {
            fprintf(stderr, "sftp fstatvfs short status: rc=%d\n", rc);
            err++;
        }
    }

    sftp->fstatvfs_state = ssh2_NB_state_sent;
    sftp->fstatvfs_request_id = 3;
    memset(&st, 0, sizeof(st));
    if(queue_sftp_packet(session, sftp, 3, good_statvfs, sizeof(good_statvfs)))
        err++;
    else {
        rc = libssh2_sftp_fstatvfs(dirh, &st);
        if(rc || st.f_bsize != 10 || st.f_namemax != 20) {
            fprintf(stderr, "sftp valid fstatvfs: rc=%d\n", rc);
            err++;
        }
    }

    /* 4. Truncated FXP_HANDLE in sftp_open */
    sftp->open_state = ssh2_NB_state_sent;
    sftp->open_request_id = 4;
    if(queue_sftp_packet(session, sftp, 4, short_handle, sizeof(short_handle)))
        err++;
    else {
        openh = libssh2_sftp_open_ex(sftp, "/f", 2, 0, 0,
                                     LIBSSH2_SFTP_OPENFILE);
        if(openh ||
           libssh2_session_last_errno(session) !=
               LIBSSH2_ERROR_SFTP_PROTOCOL) {
            fprintf(stderr, "sftp short handle: err=%d\n",
                    libssh2_session_last_errno(session));
            err++;
        }
        sftp->open_state = ssh2_NB_state_idle;
    }

    /* 5. sftp_readdir name/longentry truncation and valid entry */
    dirh->u.dir.names_left = 1;
    dirh->u.dir.names_packet = SSH2_ALLOC(session, sizeof(dir_bad_fname));
    if(!dirh->u.dir.names_packet)
        err++;
    else {
        memcpy(dirh->u.dir.names_packet, dir_bad_fname, sizeof(dir_bad_fname));
        dirh->u.dir.next_name = (char *)dirh->u.dir.names_packet;
        dirh->u.dir.names_packet_len = sizeof(dir_bad_fname);
        rc = libssh2_sftp_readdir_ex(dirh, fname, sizeof(fname),
                                     lentry, sizeof(lentry), &attrs);
        if(rc != LIBSSH2_ERROR_PROTO) {
            fprintf(stderr, "sftp readdir bad fname: rc=%d\n", rc);
            err++;
        }
    }

    dirh->u.dir.names_left = 1;
    dirh->u.dir.names_packet = SSH2_ALLOC(session, sizeof(dir_bad_lentry));
    if(!dirh->u.dir.names_packet)
        err++;
    else {
        memcpy(dirh->u.dir.names_packet, dir_bad_lentry,
               sizeof(dir_bad_lentry));
        dirh->u.dir.next_name = (char *)dirh->u.dir.names_packet;
        dirh->u.dir.names_packet_len = sizeof(dir_bad_lentry);
        rc = libssh2_sftp_readdir_ex(dirh, fname, sizeof(fname),
                                     lentry, sizeof(lentry), &attrs);
        if(rc != LIBSSH2_ERROR_PROTO) {
            fprintf(stderr, "sftp readdir bad lentry: rc=%d\n", rc);
            err++;
        }
    }

    dirh->u.dir.names_left = 1;
    dirh->u.dir.names_packet = SSH2_ALLOC(session, sizeof(dir_good));
    if(!dirh->u.dir.names_packet)
        err++;
    else {
        memcpy(dirh->u.dir.names_packet, dir_good, sizeof(dir_good));
        dirh->u.dir.next_name = (char *)dirh->u.dir.names_packet;
        dirh->u.dir.names_packet_len = sizeof(dir_good);
        rc = libssh2_sftp_readdir_ex(dirh, fname, sizeof(fname),
                                     lentry, sizeof(lentry), &attrs);
        if(rc != 3 || strcmp(fname, "foo") || strcmp(lentry, "bar")) {
            fprintf(stderr, "sftp readdir good: rc=%d fn=%s le=%s\n",
                    rc, fname, lentry);
            err++;
        }
    }

    session->socket_state = socket_state;
    for(;;) {
        packet = ssh2_list_first(&sftp->packets);
        if(!packet)
            break;
        ssh2_list_remove(&packet->node);
        SSH2_FREE(session, packet->data);
        SSH2_FREE(session, packet);
    }
    SSH2_FREE(session, dirh);
    SSH2_FREE(session, sftp);
    SSH2_FREE(session, channel);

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

    rc |= test_transport_empty_payload();
    rc |= test_ssh2_string_buf();
    rc |= test_packet_add_bounds();
    rc |= test_publickey_bounds();
    rc |= test_userauth_bounds();
    rc |= test_sftp_bounds(session);

    libssh2_session_free(session);

    libssh2_exit();

    return rc;
}
