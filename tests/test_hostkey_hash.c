/* Copyright (C) The libssh2 project and its contributors.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "runner.h"

static const char *EXPECTED_RSA_HOSTKEY =
    "AAAAB3NzaC1yc2EAAAABIwAAAQEArrr/JuJmaZligyfS8vcNur+mWR2ddDQtVdhHzdKU"
    "UoR6/Om6cvxpe61H1YZO1xCpLUBXmkki4HoNtYOpPB2W4V+8U4BDeVBD5crypEOE1+7B"
    "Am99fnEDxYIOZq2/jTP0yQmzCpWYS3COyFmkOL7sfX1wQMeW5zQT2WKcxC6FSWbhDqrB"
    "eNEGi687hJJoJ7YXgY/IdiYW5NcOuqRSWljjGS3dAJsHHWk4nJbhjEDXbPaeduMAwQU9"
    "i6ELfP3r+q6wdu0P4jWaoo3De1aYxnToV/ldXykpipON4NPamsb6Ph2qlJQKypq7J4iQ"
    "gkIIbCU1A31+4ExvcIVoxLQw/aTSbw==";

static const char *EXPECTED_ECDSA_HOSTKEY =
    "AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBFu57owltkH3tjy9l"
    "Mf373ssUZChB+EdIQll9W0ZJQJj6RU23W7jW00DVf1MOd6sidSD9SrBB9yHUQEUH5n8mz"
    "6QT+Aj7hoA3uZ+PL4JxFRiBA0fJrfVYuLFlU0o8JeQSg==";

static const char *EXPECTED_ED25519_HOSTKEY =
    "AAAAC3NzaC1lZDI1NTE5AAAAIO7Dhx/ox7Xoi/sg2GrR7j2x5NxvTGKnMH3wifd6UPCx";

static const char *EXPECTED_MLDSA44_ED25519_HOSTKEY =
    "AAAAE3NzaC1tbGRzYTQ0LWVkMjU1MTkAAAVAhLVYXBTvglXKtw8Bg5gFJ2xxKS4ZrQIPn4V+V"
    "8vg3D9kIJEQJYUgGhJWxPcrLDKkQDawNkCJRBzu92blov29iTNfwBWi2J4h2QuLQTcFQ5ARHM"
    "DRqFgGSPN1c1e4lsOT6D2IE8QCEwWo4S6TcA0fwXw2Z/AqPhwY1iOHqL/+vCu8fVz41uuRjj3"
    "bRUlZjm2jZbLO5x5895XH1h6JNbgB5sE2uYxvNYGTgLcS8/j95lXkeQA7wQTF7JrnHqdOUrBf"
    "7m0w3nXuDifcldRClp3Qm8YQKb9sMd6PrHdFAw7XQOsAcA3NZu8HI37gi2R/wOLJEAfHXzbaU"
    "ItmVWGlDBsyPJ0DsJwbhVzPto9hOY75a5uBlj5wDTsGmBSJBdZX7OWZ38uK0PiAQp9UFqZhxC"
    "CpxER+02Sgeg9lgKTsVgDNG+RtyvIMXwwBXFXxn3GmNrmikOLr+Z7eMBhRVdZf+WawkcHl5N/"
    "Ac4ntdq2cR9O95EC+bn3/y+h53xr/opcdU4IE1Ng18sbpcdNafjCPVSAfbgv1n8eYTr/vbVNO"
    "TtMgTNi64i0QAC6G72rKa3bB6JKvbktiErcS60kGKUEJqPJEA+NCdS+6NVlkotFlYXvKd4aqF"
    "IbghH1pr8IS+qluoUUfHzyE1HmQRZdY23V30p4tHYvujKkQhcpF6k6WkCNGX540BSiL8a+9sn"
    "g4O82qJB5REadE/PSBtatf4qaiPmh/7pbwDfTHL3Z0ve4heQSa/XBrrLar1U2JY5PoWSvNjy/"
    "M+ai2vqmoVSrbRWDEDWE77J70YevQuNREDGwXPVh2vPdTuM3XJWoJmWpZFQ9LR8T/1eqUlHej"
    "bcYh3I/Szh2070LrKbxpWTSE55iKmKgZ9Pw3PX76iX6CIYetBvmhnA/a1UKOQsSvxmGewaXbY"
    "GgPfWyQbJ+A+3X21LxGmZvN3jz1UqiikZwObuPFXFj6jW1T2soQojGF1CI03fwqi1Npuro5ew"
    "2yiR/BYF48mMM0vmKVDVaUB6SBHxXMi+Kr+egvkbY+z5NjUbJS45PcdJYbIvhUrNwtimbTskh"
    "Oqy7ms/6MOIcxGrXqbofe+a2IUphY8nL97TA1qBwhFfdLDV7XbvAmtQzqcTf+eI1W6FkpuwEG"
    "eXKFBlRBteMxGhYAxoR88eL0o7TBEBdhctGFCQhpYE5IM/qFrwd2LBc2eOga7eEaoN0BUmcHX"
    "nJgZUc2HOl3jUYP651BpT4k4Mt8CMJJFjL+GfBPQVuMw5JY11Zcs1e1Fn2JcHHzVrPVELml9J"
    "dvkE19WEiDdA1xOV9uah0xyBVmcaHPkVVMmSifG5IqI/RreA1wxssrrOFC2c63AU6/1duZivb"
    "xEBY7PfAo/wr9n7N0Nr7ZjbWaYxzs1kEt1qCwrunwwu6rSPpDAedsdr1KCJw4F8epMoNV1yaT"
    "6Pzeq/CQkoa7EBbe5NK+5BTrz/R0mJg79Z2tdx9i11IOtAWlEe3Q5Ov73kIDjP+dAdZHDVZLQ"
    "5Q+SlJ3yBihb4VqD9hXpb8iPBFZsEfGRqEbvvG7xEIxYsJW9m2dkBK9DTjRl+KEUCg0iLV0vz"
    "UYTMtHZ3v5PZPP84NOcbxDmDcIHG9w8jPe2mQpmXK1sL1QRqAVZzzD3yIX1HjJ2pqw+f8nTpQ"
    "Fboa6I6cpLCIRYbRXUHlpIdc7OlhQDpO43T0krULNgAzFqxlI6ZtVRSXKVsgSYn4jh0B4E9Qm"
    "b8iynSWYJTD0C94adPpXdV1+YUb8EC02rDbhq8tIxcvC3XH/rDt6pp5Dp97YdLyfM8wkpiSm9"
    "+76";

#if LIBSSH2_MD5
static const char *EXPECTED_RSA_MD5_HASH_DIGEST =
    "0C0ED1A5BB10275F76924CE187CE5C5E";
#endif

static const char *EXPECTED_RSA_SHA1_HASH_DIGEST =
    "F3CD59E2913F4422B80F7B0A82B2B89EAE449387";

static const char *EXPECTED_RSA_SHA256_HASH_DIGEST =
    "92E3DA49DF3C7F99A828F505ED8239397A5D1F62914459760F878F7510F563A3";

#if LIBSSH2_MD5
static const char *EXPECTED_ECDSA_MD5_HASH_DIGEST =
    "46E1F07376880B4F01E9EBD5B3E60F20";
#endif

static const char *EXPECTED_ECDSA_SHA1_HASH_DIGEST =
    "6FFD5470E0DAB4B345FD20558A653A9E67E515A8";

static const char *EXPECTED_ECDSA_SHA256_HASH_DIGEST =
    "73228E51CAF334AADCCADC8770594186455ACAAE27A16A0F995BA0480BC961F3";

static const char *EXPECTED_ED25519_SHA256_HASH_DIGEST =
    "35578310E5AAE18186B89DD547C879550EE4534108BAEF87AC25CD5E37468B65";

static const char *EXPECTED_MLDSA44_ED25519_SHA256_HASH_DIGEST =
    "C71121DA24C29922A224A4C779A2BE1FD7435FA90144AA4A4E33EF1A424EBDAC";

#if LIBSSH2_MD5
#define MD5_HASH_SIZE     16
#endif
#define SHA1_HASH_SIZE    20
#define SHA256_HASH_SIZE  32

static void calculate_digest(const char *hash, size_t hash_len, char *buffer,
                             size_t buffer_len)
{
    size_t i;
    char *p = buffer;
    char *end = buffer + buffer_len;

    for(i = 0; i < hash_len && (end - p) >= 3; ++i, p += 2)
        snprintf(p, (size_t)(end - p), "%02X", (unsigned char)hash[i]);
}

int test(LIBSSH2_SESSION *session)
{
    char buf[SHA256_HASH_SIZE * 2 + 1];

    const char *hostkey;
    const char *hostkey_str;
#if LIBSSH2_MD5
    const char *md5_hash;
#endif
    const char *sha1_hash;
    const char *sha256_hash;
    int type;
    size_t len;
    size_t len_str;

    /* these are the host keys under test, they are currently unused */
    (void)EXPECTED_RSA_HOSTKEY;
    (void)EXPECTED_ECDSA_HOSTKEY;
    (void)EXPECTED_ED25519_HOSTKEY;
    (void)EXPECTED_MLDSA44_ED25519_HOSTKEY;

    hostkey = libssh2_session_hostkey(session, &len, &type);
    if(!hostkey) {
        print_last_session_error("libssh2_session_hostkey");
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

        if(type != LIBSSH2_HOSTKEY_TYPE_ED25519) {
            fprintf(stderr,
                    "libssh2_session_hostkey() type mismatch %.*s != %d\n",
                    (int)len_str, hostkey_str, LIBSSH2_HOSTKEY_TYPE_ED25519);
            return 1;
        }

        sha256_hash = libssh2_hostkey_hash(session,
                                           LIBSSH2_HOSTKEY_HASH_SHA256);
        if(!sha256_hash) {
            print_last_session_error(
                "libssh2_hostkey_hash(LIBSSH2_HOSTKEY_HASH_SHA256)");
            return 1;
        }

        calculate_digest(sha256_hash, SHA256_HASH_SIZE, buf, sizeof(buf));

        if(strcmp(buf, EXPECTED_ED25519_SHA256_HASH_DIGEST)) {
            fprintf(stderr,
                    "ED25519 SHA256 hash not as expected - digest %s != %s\n",
                    buf, EXPECTED_ED25519_SHA256_HASH_DIGEST);
            return 1;
        }
    }
    else if(SSH2_IS_LITERAL(hostkey_str, len_str, "ssh-mldsa44-ed25519")) {

        if(type != LIBSSH2_HOSTKEY_TYPE_MLDSA44_ED25519) {
            fprintf(stderr,
                    "libssh2_session_hostkey() type mismatch %.*s != %d\n",
                    (int)len_str, hostkey_str,
                    LIBSSH2_HOSTKEY_TYPE_MLDSA44_ED25519);
            return 1;
        }

        sha256_hash = libssh2_hostkey_hash(session,
                                           LIBSSH2_HOSTKEY_HASH_SHA256);
        if(!sha256_hash) {
            print_last_session_error(
                "libssh2_hostkey_hash(LIBSSH2_HOSTKEY_HASH_SHA256)");
            return 1;
        }

        calculate_digest(sha256_hash, SHA256_HASH_SIZE, buf, sizeof(buf));

        if(strcmp(buf, EXPECTED_MLDSA44_ED25519_SHA256_HASH_DIGEST)) {
            fprintf(stderr,
                    "MLDSA44-ED25519 SHA256 hash not as expected - "
                    "digest %s != %s\n",
                    buf, EXPECTED_MLDSA44_ED25519_SHA256_HASH_DIGEST);
            return 1;
        }
    }
    else if(SSH2_IS_LITERAL(hostkey_str, len_str, "ecdsa-sha2-nistp384")) {

        if(type != LIBSSH2_HOSTKEY_TYPE_ECDSA_384) {
            fprintf(stderr,
                    "libssh2_session_hostkey() type mismatch %.*s != %d\n",
                    (int)len_str, hostkey_str, LIBSSH2_HOSTKEY_TYPE_ECDSA_384);
            return 1;
        }

#if LIBSSH2_MD5
        md5_hash = libssh2_hostkey_hash(session, LIBSSH2_HOSTKEY_HASH_MD5);
        if(!md5_hash) {
            print_last_session_error(
                "libssh2_hostkey_hash(LIBSSH2_HOSTKEY_HASH_MD5)");
            return 1;
        }

        calculate_digest(md5_hash, MD5_HASH_SIZE, buf, sizeof(buf));

        if(strcmp(buf, EXPECTED_ECDSA_MD5_HASH_DIGEST)) {
            fprintf(stderr,
                    "ECDSA MD5 hash not as expected - digest %s != %s\n",
                    buf, EXPECTED_ECDSA_MD5_HASH_DIGEST);
            return 1;
        }
#endif

        sha1_hash = libssh2_hostkey_hash(session, LIBSSH2_HOSTKEY_HASH_SHA1);
        if(!sha1_hash) {
            print_last_session_error(
                "libssh2_hostkey_hash(LIBSSH2_HOSTKEY_HASH_SHA1)");
            return 1;
        }

        calculate_digest(sha1_hash, SHA1_HASH_SIZE, buf, sizeof(buf));

        if(strcmp(buf, EXPECTED_ECDSA_SHA1_HASH_DIGEST)) {
            fprintf(stderr,
                    "ECDSA SHA1 hash not as expected - digest %s != %s\n",
                    buf, EXPECTED_ECDSA_SHA1_HASH_DIGEST);
            return 1;
        }

        sha256_hash = libssh2_hostkey_hash(session,
                                           LIBSSH2_HOSTKEY_HASH_SHA256);
        if(!sha256_hash) {
            print_last_session_error(
                "libssh2_hostkey_hash(LIBSSH2_HOSTKEY_HASH_SHA256)");
            return 1;
        }

        calculate_digest(sha256_hash, SHA256_HASH_SIZE, buf, sizeof(buf));

        if(strcmp(buf, EXPECTED_ECDSA_SHA256_HASH_DIGEST)) {
            fprintf(stderr,
                    "ECDSA SHA256 hash not as expected - digest %s != %s\n",
                    buf, EXPECTED_ECDSA_SHA256_HASH_DIGEST);
            return 1;
        }
    }
    else if(SSH2_IS_LITERAL(hostkey_str, len_str, "ssh-rsa")) {

        if(type != LIBSSH2_HOSTKEY_TYPE_RSA) {
            fprintf(stderr,
                    "libssh2_session_hostkey() type mismatch %.*s != %d\n",
                    (int)len_str, hostkey_str, LIBSSH2_HOSTKEY_TYPE_RSA);
            return 1;
        }

#if LIBSSH2_MD5
        md5_hash = libssh2_hostkey_hash(session, LIBSSH2_HOSTKEY_HASH_MD5);
        if(!md5_hash) {
            print_last_session_error(
                "libssh2_hostkey_hash(LIBSSH2_HOSTKEY_HASH_MD5)");
            return 1;
        }

        calculate_digest(md5_hash, MD5_HASH_SIZE, buf, sizeof(buf));

        if(strcmp(buf, EXPECTED_RSA_MD5_HASH_DIGEST)) {
            fprintf(stderr,
                    "MD5 hash not as expected - digest %s != %s\n",
                    buf, EXPECTED_RSA_MD5_HASH_DIGEST);
            return 1;
        }
#endif

        sha1_hash = libssh2_hostkey_hash(session, LIBSSH2_HOSTKEY_HASH_SHA1);
        if(!sha1_hash) {
            print_last_session_error(
                "libssh2_hostkey_hash(LIBSSH2_HOSTKEY_HASH_SHA1)");
            return 1;
        }

        calculate_digest(sha1_hash, SHA1_HASH_SIZE, buf, sizeof(buf));

        if(strcmp(buf, EXPECTED_RSA_SHA1_HASH_DIGEST)) {
            fprintf(stderr,
                    "SHA1 hash not as expected - digest %s != %s\n",
                    buf, EXPECTED_RSA_SHA1_HASH_DIGEST);
            return 1;
        }

        sha256_hash = libssh2_hostkey_hash(session,
                                           LIBSSH2_HOSTKEY_HASH_SHA256);
        if(!sha256_hash) {
            print_last_session_error(
                "libssh2_hostkey_hash(LIBSSH2_HOSTKEY_HASH_SHA256)");
            return 1;
        }

        calculate_digest(sha256_hash, SHA256_HASH_SIZE, buf, sizeof(buf));

        if(strcmp(buf, EXPECTED_RSA_SHA256_HASH_DIGEST)) {
            fprintf(stderr,
                    "SHA256 hash not as expected - digest %s != %s\n",
                    buf, EXPECTED_RSA_SHA256_HASH_DIGEST);
            return 1;
        }
    }
    else if(SSH2_IS_LITERAL(hostkey_str, len_str,
                            "ssh-ed25519-cert-v01@openssh.com"))
        fprintf(stderr, "Signed host key: %.*s\n", (int)len_str, hostkey_str);
    else if(SSH2_IS_LITERAL(hostkey_str, len_str,
                            "ssh-mldsa44-ed25519-cert"))
        fprintf(stderr, "Signed host key: %.*s\n", (int)len_str, hostkey_str);
    else {
        fprintf(stderr, "Unexpected type of host key: %d: %.*s\n",
                type, (int)len_str, hostkey_str);
        return 1;
    }

    return 0;
}
