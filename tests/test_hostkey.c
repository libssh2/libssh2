/* Copyright (C) The libssh2 project and its contributors.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "runner.h"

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

static const char EXPECTED_MLDSA44_ED25519_HOSTKEY[] =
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

int test(LIBSSH2_SESSION *session)
{
    int rc;
    size_t len, len_str;
    int type;
    size_t expected_len = 0;
    char *expected_hostkey = NULL;
    const char *hostkey;
    const char *hostkey_str;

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

    if(SSH2_IS_LITERAL(hostkey_str, len_str, "ssh-ed25519"))
        rc = ssh2_base64_decode(session, &expected_hostkey, &expected_len,
                                EXPECTED_ED25519_HOSTKEY,
                                sizeof(EXPECTED_ED25519_HOSTKEY) - 1);
    else if(SSH2_IS_LITERAL(hostkey_str, len_str, "ssh-mldsa44-ed25519"))
        rc = ssh2_base64_decode(session, &expected_hostkey, &expected_len,
                                EXPECTED_MLDSA44_ED25519_HOSTKEY,
                                sizeof(EXPECTED_MLDSA44_ED25519_HOSTKEY) - 1);
    else if(SSH2_IS_LITERAL(hostkey_str, len_str, "ecdsa-sha2-nistp384"))
        rc = ssh2_base64_decode(session, &expected_hostkey, &expected_len,
                                EXPECTED_ECDSA_HOSTKEY,
                                sizeof(EXPECTED_ECDSA_HOSTKEY) - 1);
    else if(SSH2_IS_LITERAL(hostkey_str, len_str, "ssh-rsa"))
        rc = ssh2_base64_decode(session, &expected_hostkey, &expected_len,
                                EXPECTED_RSA_HOSTKEY,
                                sizeof(EXPECTED_RSA_HOSTKEY) - 1);
    else if(SSH2_IS_LITERAL(hostkey_str, len_str,
                            "ssh-ed25519-cert-v01@openssh.com")) {
        fprintf(stderr, "Signed host key: %.*s\n", (int)len_str, hostkey_str);
        return 0;
    }
    else if(SSH2_IS_LITERAL(hostkey_str, len_str,
                            "ssh-mldsa44-ed25519-cert")) {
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

    SSH2_FREE(session, expected_hostkey);
    return 0;
}
