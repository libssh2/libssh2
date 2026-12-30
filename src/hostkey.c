/* Copyright (C) Sara Golemon <sarag@libssh2.org>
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

#if LIBSSH2_RSA
/* *********
 * ssh-rsa *
 ********* */

/*
 * Shutdown the host key
 */
static int hostkey_method_ssh_rsa_dtor(LIBSSH2_SESSION *session,
                                       void **abstract)
{
    ssh2_rsa_ctx *rsa = (ssh2_rsa_ctx *)(*abstract);

    if(rsa)
        ssh2_rsa_free(rsa, session);

    *abstract = NULL;

    return 0;
}

/*
 * Initialize the server host key working area with e/n pair
 */
static int hostkey_method_ssh_rsa_init(LIBSSH2_SESSION *session,
                                       const unsigned char *hostkey_data,
                                       size_t hostkey_data_len,
                                       void **abstract)
{
    ssh2_rsa_ctx *rsa;
    unsigned char *e, *n, *type;
    size_t e_len, n_len, type_len;
    struct string_buf buf;

    if(*abstract) {
        hostkey_method_ssh_rsa_dtor(session, abstract);
        *abstract = NULL;
    }

    if(hostkey_data_len < 19) {
        ssh2_deb((session, LIBSSH2_TRACE_ERROR, "host key length too short"));
        return -1;
    }

    buf.data = SSH2_UNCONST(hostkey_data);
    buf.dataptr = buf.data;
    buf.len = hostkey_data_len;

    if(ssh2_get_string(&buf, &type, &type_len))
        return -1;

    /* we accept one of 3 header types */
    if(!SSH2_IS_LITERAL(type, type_len, "ssh-rsa") &&
       !SSH2_IS_LITERAL(type, type_len, "rsa-sha2-256") &&
       !SSH2_IS_LITERAL(type, type_len, "rsa-sha2-512")) {
        ssh2_deb((session, LIBSSH2_TRACE_ERROR, "unexpected RSA type: %.*s",
                  (int)type_len, type));
        return -1;
    }

    if(ssh2_get_string(&buf, &e, &e_len) ||
       ssh2_get_string(&buf, &n, &n_len) ||
       !ssh2_eob(&buf))
        return -1;

    if(ssh2_rsa_new(&rsa, session, e, e_len, n, n_len,
                    NULL, 0, NULL, 0, NULL, 0, NULL, 0, NULL, 0, NULL, 0))
        return -1;

    *abstract = rsa;

    return 0;
}

/*
 * Load a Private Key from a PEM file or blob
 */
static int hostkey_method_ssh_rsa_initPEM(LIBSSH2_SESSION *session,
                                          const char *privkeyfile,
                                          const char *privkeyblob,
                                          size_t privkeyblob_len,
                                          const char *passphrase,
                                          void **abstract)
{
    ssh2_rsa_ctx *rsa;

    if(*abstract) {
        hostkey_method_ssh_rsa_dtor(session, abstract);
        *abstract = NULL;
    }

    if(ssh2_rsa_new_priv(&rsa, session,
                         privkeyfile, privkeyblob, privkeyblob_len,
                         passphrase))
        return -1;

    *abstract = rsa;

    return 0;
}

#if LIBSSH2_RSA_SHA1
/*
 * Verify signature created by remote
 */
static int hostkey_method_ssh_rsa_sig_verify(LIBSSH2_SESSION *session,
                                             const unsigned char *sig,
                                             size_t sig_len,
                                             const unsigned char *m,
                                             size_t m_len, void **abstract)
{
    ssh2_rsa_ctx *rsa = (ssh2_rsa_ctx *)(*abstract);

    /* Skip past keyname_len(4) + keyname(7){"ssh-rsa"} + signature_len(4) */
    if(sig_len <= 15)
        return -1;

    sig += 15;
    sig_len -= 15;
    return ssh2_rsa_sha1_verify(rsa, session, sig, sig_len, m, m_len);
}

/*
 * Construct a signature from an array of vectors
 */
static int hostkey_method_ssh_rsa_signv(LIBSSH2_SESSION *session,
                                        unsigned char **signature,
                                        size_t *signature_len,
                                        int veccount,
                                        const struct iovec datavec[],
                                        void **abstract)
{
    ssh2_rsa_ctx *rsa = (ssh2_rsa_ctx *)(*abstract);
#ifdef ssh2_rsa_sha1_signv
    return ssh2_rsa_sha1_signv(rsa, session, signature, signature_len,
                               veccount, datavec);
#else
    int i;
    unsigned char hash[SSH2_SHA1_DIG_LEN];
    ssh2_hash_ctx ctx;

    if(!ssh2_hash_init(&ctx, SSH2_SHA1_ALG))
        return -1;
    for(i = 0; i < veccount; i++) {
        if(!ssh2_hash_update(&ctx, datavec[i].iov_base, datavec[i].iov_len)) {
            (void)ssh2_hash_final(&ctx, hash, sizeof(hash));
            return -1;
        }
    }
    if(!ssh2_hash_final(&ctx, hash, sizeof(hash)))
        return -1;

    if(ssh2_rsa_sha1_sign(rsa, session, hash, SSH2_SHA1_DIG_LEN,
                          signature, signature_len))
        return -1;

    return 0;
#endif
}
#endif /* LIBSSH2_RSA_SHA1 */

#if LIBSSH2_RSA_SHA2
/*
 * Verify signature created by remote
 */
static int hostkey_method_ssh_rsa_sha2_256_sig_verify(
    LIBSSH2_SESSION *session,
    const unsigned char *sig,
    size_t sig_len,
    const unsigned char *m,
    size_t m_len, void **abstract)
{
    ssh2_rsa_ctx *rsa = (ssh2_rsa_ctx *)(*abstract);

    /* Skip past keyname_len(4) + keyname(12){"rsa-sha2-256"} +
       signature_len(4) */
    if(sig_len <= 20)
        return -1;

    sig += 20;
    sig_len -= 20;
    return ssh2_rsa_sha2_verify(rsa, session, SSH2_SHA256_DIG_LEN,
                                sig, sig_len, m, m_len);
}

/*
 * Construct a signature from an array of vectors
 */
static int hostkey_method_ssh_rsa_sha2_256_signv(LIBSSH2_SESSION *session,
                                                 unsigned char **signature,
                                                 size_t *signature_len,
                                                 int veccount,
                                                 const struct iovec datavec[],
                                                 void **abstract)
{
    ssh2_rsa_ctx *rsa = (ssh2_rsa_ctx *)(*abstract);
#ifdef ssh2_rsa_sha2_256_signv
    return ssh2_rsa_sha2_256_signv(rsa, session, signature, signature_len,
                                   veccount, datavec);
#else
    int i;
    unsigned char hash[SSH2_SHA256_DIG_LEN];
    ssh2_hash_ctx ctx;

    if(!ssh2_hash_init(&ctx, SSH2_SHA256_ALG))
        return -1;
    for(i = 0; i < veccount; i++) {
        if(!ssh2_hash_update(&ctx, datavec[i].iov_base, datavec[i].iov_len)) {
            (void)ssh2_hash_final(&ctx, hash, sizeof(hash));
            return -1;
        }
    }
    if(!ssh2_hash_final(&ctx, hash, sizeof(hash)))
        return -1;

    if(ssh2_rsa_sha2_sign(rsa, session, hash, SSH2_SHA256_DIG_LEN,
                          signature, signature_len))
        return -1;

    return 0;
#endif
}

/*
 * Verify signature created by remote
 */
static int hostkey_method_ssh_rsa_sha2_512_sig_verify(
    LIBSSH2_SESSION *session,
    const unsigned char *sig,
    size_t sig_len,
    const unsigned char *m,
    size_t m_len, void **abstract)
{
    ssh2_rsa_ctx *rsa = (ssh2_rsa_ctx *)(*abstract);
    (void)session;

    /* Skip past keyname_len(4) + keyname(12){"rsa-sha2-512"} +
       signature_len(4) */
    if(sig_len <= 20)
        return -1;

    sig += 20;
    sig_len -= 20;
    return ssh2_rsa_sha2_verify(rsa, session, SSH2_SHA512_DIG_LEN,
                                sig, sig_len, m, m_len);
}

/*
 * Construct a signature from an array of vectors
 */
static int hostkey_method_ssh_rsa_sha2_512_signv(LIBSSH2_SESSION *session,
                                                 unsigned char **signature,
                                                 size_t *signature_len,
                                                 int veccount,
                                                 const struct iovec datavec[],
                                                 void **abstract)
{
    ssh2_rsa_ctx *rsa = (ssh2_rsa_ctx *)(*abstract);
#ifdef ssh2_rsa_sha2_512_signv
    return ssh2_rsa_sha2_512_signv(rsa, session, signature, signature_len,
                                   veccount, datavec);
#else
    int i;
    unsigned char hash[SSH2_SHA512_DIG_LEN];
    ssh2_hash_ctx ctx;

    if(!ssh2_hash_init(&ctx, SSH2_SHA512_ALG))
        return -1;
    for(i = 0; i < veccount; i++) {
        if(!ssh2_hash_update(&ctx, datavec[i].iov_base, datavec[i].iov_len)) {
            (void)ssh2_hash_final(&ctx, hash, sizeof(hash));
            return -1;
        }
    }
    if(!ssh2_hash_final(&ctx, hash, sizeof(hash)))
        return -1;

    if(ssh2_rsa_sha2_sign(rsa, session, hash, SSH2_SHA512_DIG_LEN,
                          signature, signature_len))
        return -1;

    return 0;
#endif
}
#endif /* LIBSSH2_RSA_SHA2 */

#if LIBSSH2_RSA_SHA1
static const struct hostkey_method hostkey_method_ssh_rsa = {
    "ssh-rsa",
    SSH2_SHA1_DIG_LEN,
    hostkey_method_ssh_rsa_init,
    hostkey_method_ssh_rsa_initPEM,
    hostkey_method_ssh_rsa_sig_verify,
    hostkey_method_ssh_rsa_signv,
    NULL, /* encrypt */
    hostkey_method_ssh_rsa_dtor,
};
#endif /* LIBSSH2_RSA_SHA1 */
#if LIBSSH2_RSA_SHA2
static const struct hostkey_method hostkey_method_ssh_rsa_sha2_256 = {
    "rsa-sha2-256",
    SSH2_SHA256_DIG_LEN,
    hostkey_method_ssh_rsa_init,
    hostkey_method_ssh_rsa_initPEM,
    hostkey_method_ssh_rsa_sha2_256_sig_verify,
    hostkey_method_ssh_rsa_sha2_256_signv,
    NULL, /* encrypt */
    hostkey_method_ssh_rsa_dtor,
};

static const struct hostkey_method hostkey_method_ssh_rsa_sha2_512 = {
    "rsa-sha2-512",
    SSH2_SHA512_DIG_LEN,
    hostkey_method_ssh_rsa_init,
    hostkey_method_ssh_rsa_initPEM,
    hostkey_method_ssh_rsa_sha2_512_sig_verify,
    hostkey_method_ssh_rsa_sha2_512_signv,
    NULL, /* encrypt */
    hostkey_method_ssh_rsa_dtor,
};
#endif /* LIBSSH2_RSA_SHA2 */

#if LIBSSH2_RSA_SHA1 || LIBSSH2_RSA_SHA2
/*
 * Initialize the server host key cert.
 *
 * OpenSSH certificate format (PROTOCOL.certkeys):
 *   string    "ssh-rsa-cert-v01@openssh.com"
 *   string    nonce
 *   mpint     e
 *   mpint     n
 *   <trailing cert metadata we do not read>
 *
 * The rsa-sha2-{256,512}-cert-v01 types appear only in KEXINIT and the
 * signature, so all three cert variants share this blob layout and init.
 * The existing per-variant sig_verify operates on the abstract (the inner
 * RSA key ctx) and is reused verbatim.
 */
static int hostkey_method_ssh_rsa_init_cert(LIBSSH2_SESSION *session,
                                            const unsigned char *hostkey_data,
                                            size_t hostkey_data_len,
                                            void **abstract)
{
    ssh2_rsa_ctx *rsa;
    unsigned char *e, *n, *nonce;
    size_t e_len, n_len, nonce_len;
    struct string_buf buf;

    if(*abstract) {
        hostkey_method_ssh_rsa_dtor(session, abstract);
        *abstract = NULL;
    }

    /* 4 + 28 + 4 + 16 + 4 + 4 */
    if(hostkey_data_len < 60) {
        ssh2_deb((session, LIBSSH2_TRACE_ERROR, "host key length too short"));
        return -1;
    }

    buf.data = SSH2_UNCONST(hostkey_data);
    buf.dataptr = buf.data;
    buf.len = hostkey_data_len;

    if(ssh2_match_string(&buf, "ssh-rsa-cert-v01@openssh.com"))
        return -1;

    /* nonce - must be min of 16 bytes */
    if(ssh2_get_string(&buf, &nonce, &nonce_len) || nonce_len < 16)
        return -1;

    if(ssh2_get_string(&buf, &e, &e_len) ||
       ssh2_get_string(&buf, &n, &n_len))
        return -1;

    /*
     * we cannot check for eob here because certs
     * have more meta data we do not read
     */

    if(ssh2_rsa_new(&rsa, session, e, e_len, n, n_len,
                    NULL, 0, NULL, 0, NULL, 0, NULL, 0, NULL, 0, NULL, 0))
        return -1;

    *abstract = rsa;

    return 0;
}
#endif /* LIBSSH2_RSA_SHA1 || LIBSSH2_RSA_SHA2 */

#if LIBSSH2_RSA_SHA1
static const struct hostkey_method hostkey_method_ssh_rsa_cert = {
    "ssh-rsa-cert-v01@openssh.com",
    SSH2_SHA1_DIG_LEN,
    hostkey_method_ssh_rsa_init_cert,
    hostkey_method_ssh_rsa_initPEM,
    hostkey_method_ssh_rsa_sig_verify,
    hostkey_method_ssh_rsa_signv,
    NULL, /* encrypt */
    hostkey_method_ssh_rsa_dtor,
};
#endif /* LIBSSH2_RSA_SHA1 */
#if LIBSSH2_RSA_SHA2
static const struct hostkey_method hostkey_method_ssh_rsa_sha2_256_cert = {
    "rsa-sha2-256-cert-v01@openssh.com",
    SSH2_SHA256_DIG_LEN,
    hostkey_method_ssh_rsa_init_cert,
    hostkey_method_ssh_rsa_initPEM,
    hostkey_method_ssh_rsa_sha2_256_sig_verify,
    hostkey_method_ssh_rsa_sha2_256_signv,
    NULL, /* encrypt */
    hostkey_method_ssh_rsa_dtor,
};

static const struct hostkey_method hostkey_method_ssh_rsa_sha2_512_cert = {
    "rsa-sha2-512-cert-v01@openssh.com",
    SSH2_SHA512_DIG_LEN,
    hostkey_method_ssh_rsa_init_cert,
    hostkey_method_ssh_rsa_initPEM,
    hostkey_method_ssh_rsa_sha2_512_sig_verify,
    hostkey_method_ssh_rsa_sha2_512_signv,
    NULL, /* encrypt */
    hostkey_method_ssh_rsa_dtor,
};
#endif /* LIBSSH2_RSA_SHA2 */
#endif /* LIBSSH2_RSA */

#if LIBSSH2_DSA
/* *********
 * ssh-dss *
 ********* */

/*
 * Shutdown the host key method
 */
static int hostkey_method_ssh_dss_dtor(LIBSSH2_SESSION *session,
                                       void **abstract)
{
    ssh2_dsa_ctx *dsa = (ssh2_dsa_ctx *)(*abstract);

    if(dsa)
        ssh2_dsa_free(dsa, session);

    *abstract = NULL;

    return 0;
}

/*
 * Initialize the server host key working area with p/q/g/y set
 */
static int hostkey_method_ssh_dss_init(LIBSSH2_SESSION *session,
                                       const unsigned char *hostkey_data,
                                       size_t hostkey_data_len,
                                       void **abstract)
{
    ssh2_dsa_ctx *dsa;
    unsigned char *p, *q, *g, *y;
    size_t p_len, q_len, g_len, y_len;
    struct string_buf buf;

    if(*abstract) {
        hostkey_method_ssh_dss_dtor(session, abstract);
        *abstract = NULL;
    }

    if(hostkey_data_len < 27) {
        ssh2_deb((session, LIBSSH2_TRACE_ERROR, "host key length too short"));
        return -1;
    }

    buf.data = SSH2_UNCONST(hostkey_data);
    buf.dataptr = buf.data;
    buf.len = hostkey_data_len;

    if(ssh2_match_string(&buf, "ssh-dss") ||
       ssh2_get_string(&buf, &p, &p_len) ||
       ssh2_get_string(&buf, &q, &q_len) ||
       ssh2_get_string(&buf, &g, &g_len) ||
       ssh2_get_string(&buf, &y, &y_len) ||
       !ssh2_eob(&buf))
        return -1;

    if(ssh2_dsa_new(&dsa, session, p, p_len, q, q_len, g, g_len, y, y_len,
                    NULL, 0))
        return -1;

    *abstract = dsa;

    return 0;
}

/*
 * Load a Private Key from a PEM file or blob
 */
static int hostkey_method_ssh_dss_initPEM(LIBSSH2_SESSION *session,
                                          const char *privkeyfile,
                                          const char *privkeyblob,
                                          size_t privkeyblob_len,
                                          const char *passphrase,
                                          void **abstract)
{
    ssh2_dsa_ctx *dsa;

    if(*abstract) {
        hostkey_method_ssh_dss_dtor(session, abstract);
        *abstract = NULL;
    }

    if(ssh2_dsa_new_priv(&dsa, session,
                         privkeyfile, privkeyblob, privkeyblob_len,
                         passphrase))
        return -1;

    *abstract = dsa;

    return 0;
}

/*
 * Verify signature created by remote
 */
static int hostkey_method_ssh_dss_sig_verify(LIBSSH2_SESSION *session,
                                             const unsigned char *sig,
                                             size_t sig_len,
                                             const unsigned char *m,
                                             size_t m_len, void **abstract)
{
    ssh2_dsa_ctx *dsa = (ssh2_dsa_ctx *)(*abstract);

    /* Skip past keyname_len(4) + keyname(7){"ssh-dss"} + signature_len(4) */
    if(sig_len != 55)
        return ssh2_err(session, LIBSSH2_ERROR_PROTO,
                        "Invalid DSS signature length");

    sig += 15;

    return ssh2_dsa_sha1_verify(dsa, session, sig, m, m_len);
}

/*
 * Construct a signature from an array of vectors
 */
static int hostkey_method_ssh_dss_signv(LIBSSH2_SESSION *session,
                                        unsigned char **signature,
                                        size_t *signature_len,
                                        int veccount,
                                        const struct iovec datavec[],
                                        void **abstract)
{
    ssh2_dsa_ctx *dsa = (ssh2_dsa_ctx *)(*abstract);

    int i;
    unsigned char hash[SSH2_SHA1_DIG_LEN];
    ssh2_hash_ctx ctx;

    *signature = SSH2_CALLOC(session, 2 * SSH2_SHA1_DIG_LEN);
    if(!*signature)
        goto cleanup;

    *signature_len = 2 * SSH2_SHA1_DIG_LEN;

    if(!ssh2_hash_init(&ctx, SSH2_SHA1_ALG))
        goto cleanup;
    for(i = 0; i < veccount; i++) {
        if(!ssh2_hash_update(&ctx, datavec[i].iov_base, datavec[i].iov_len)) {
            (void)ssh2_hash_final(&ctx, hash, sizeof(hash));
            goto cleanup;
        }
    }
    if(!ssh2_hash_final(&ctx, hash, sizeof(hash)))
        goto cleanup;

    if(ssh2_dsa_sha1_sign(dsa, session, hash, SSH2_SHA1_DIG_LEN, *signature))
        goto cleanup;

    return 0;

cleanup:

    if(*signature)
        SSH2_SAFEFREE(session, *signature);
    *signature_len = 0;

    return -1;
}

static const struct hostkey_method hostkey_method_ssh_dss = {
    "ssh-dss",
    SSH2_SHA1_DIG_LEN,
    hostkey_method_ssh_dss_init,
    hostkey_method_ssh_dss_initPEM,
    hostkey_method_ssh_dss_sig_verify,
    hostkey_method_ssh_dss_signv,
    NULL, /* encrypt */
    hostkey_method_ssh_dss_dtor,
};
#endif /* LIBSSH2_DSA */

#if LIBSSH2_ECDSA

/* *****************************
 * ecdsa-sha2-nistp256/384/521 *
 ***************************** */

/*
 * Shutdown the host key by freeing EC_KEY context
 */
static int hostkey_method_ssh_ecdsa_dtor(LIBSSH2_SESSION *session,
                                         void **abstract)
{
    ssh2_ecdsa_ctx *ec_ctx = (ssh2_ecdsa_ctx *)(*abstract);

    if(ec_ctx)
        ssh2_ecdsa_free(ec_ctx, session);

    *abstract = NULL;

    return 0;
}

/*
 * Initialize the server host key working area with e/n pair
 */
static int hostkey_method_ssh_ecdsa_init(LIBSSH2_SESSION *session,
                                         const unsigned char *hostkey_data,
                                         size_t hostkey_data_len,
                                         void **abstract)
{
    ssh2_ecdsa_ctx *ec_ctx = NULL;
    char *type_str, *domain;
    unsigned char *public_key;
    size_t key_len, len;
    ssh2_curve_type curve;
    struct string_buf buf;

    if(abstract && *abstract) {
        hostkey_method_ssh_ecdsa_dtor(session, abstract);
        *abstract = NULL;
    }

    if(hostkey_data_len < 39) {
        ssh2_deb((session, LIBSSH2_TRACE_ERROR, "host key length too short"));
        return -1;
    }

    buf.data = SSH2_UNCONST(hostkey_data);
    buf.dataptr = buf.data;
    buf.len = hostkey_data_len;

    if(ssh2_get_chars(&buf, &type_str, &len))
        return -1;

    /* The key blob type is part of the negotiated host key algorithm. Do not
       let the peer substitute another ECDSA curve after KEXINIT agreement. */
    if(!session->hostkey || len != strlen(session->hostkey->name) ||
       memcmp(type_str, session->hostkey->name, len))
        return -1;

    if(SSH2_IS_LITERAL(type_str, len, "ecdsa-sha2-nistp256"))
        curve = SSH2_EC_CURVE_NISTP256;
    else if(SSH2_IS_LITERAL(type_str, len, "ecdsa-sha2-nistp384"))
        curve = SSH2_EC_CURVE_NISTP384;
    else if(SSH2_IS_LITERAL(type_str, len, "ecdsa-sha2-nistp521"))
        curve = SSH2_EC_CURVE_NISTP521;
    else
        return -1;

    if(ssh2_get_chars(&buf, &domain, &len))
        return -1;

    if(curve == SSH2_EC_CURVE_NISTP256 &&
       !SSH2_IS_LITERAL(domain, len, "nistp256"))
        return -1;
    else if(curve == SSH2_EC_CURVE_NISTP384 &&
            !SSH2_IS_LITERAL(domain, len, "nistp384"))
        return -1;
    else if(curve == SSH2_EC_CURVE_NISTP521 &&
            !SSH2_IS_LITERAL(domain, len, "nistp521"))
        return -1;

    /* public key */
    if(ssh2_get_string(&buf, &public_key, &key_len))
        return -1;

    if(!ssh2_eob(&buf))
        return -1;

    if(ssh2_ecdsa_curve_name_with_octal_new(&ec_ctx, session, public_key,
                                            key_len, curve))
        return -1;

    if(abstract)
        *abstract = ec_ctx;

    return 0;
}

/*
 * Load a Private Key from a PEM file or blob
 */
static int hostkey_method_ssh_ecdsa_initPEM(LIBSSH2_SESSION *session,
                                            const char *privkeyfile,
                                            const char *privkeyblob,
                                            size_t privkeyblob_len,
                                            const char *passphrase,
                                            void **abstract)
{
    ssh2_ecdsa_ctx *ec_ctx = NULL;

    if(abstract && *abstract) {
        hostkey_method_ssh_ecdsa_dtor(session, abstract);
        *abstract = NULL;
    }

    if(ssh2_ecdsa_new_priv(&ec_ctx, session,
                           privkeyfile, privkeyblob, privkeyblob_len,
                           passphrase))
        return -1;

    if(abstract)
        *abstract = ec_ctx;

    return 0;
}

/*
 * Verify signature created by remote
 */
static int hostkey_method_ssh_ecdsa_sig_verify(LIBSSH2_SESSION *session,
                                               const unsigned char *sig,
                                               size_t sig_len,
                                               const unsigned char *m,
                                               size_t m_len, void **abstract)
{
    unsigned char *r, *s, *name;
    size_t r_len, s_len, name_len;
    uint32_t len;
    struct string_buf buf;
    ssh2_ecdsa_ctx *ec_ctx = (ssh2_ecdsa_ctx *)(*abstract);

    if(sig_len < 35)
        return -1;

    /* keyname_len(4) + keyname(19){"ecdsa-sha2-nistp256"} +
       signature_len(4) */
    buf.data = SSH2_UNCONST(sig);
    buf.dataptr = buf.data;
    buf.len = sig_len;

    if(ssh2_get_string(&buf, &name, &name_len) || name_len != 19)
        return -1;

    if(ssh2_get_u32(&buf, &len) != 0 || len < 8)
        return -1;

    if(ssh2_get_string(&buf, &r, &r_len))
        return -1;

    if(ssh2_get_string(&buf, &s, &s_len))
        return -1;

    return ssh2_ecdsa_verify(ec_ctx, session, r, r_len, s, s_len, m, m_len);
}

/*
 * Construct a signature from an array of vectors
 */
static int hostkey_method_ssh_ecdsa_signv(LIBSSH2_SESSION *session,
                                          unsigned char **signature,
                                          size_t *signature_len,
                                          int veccount,
                                          const struct iovec datavec[],
                                          void **abstract)
{
    ssh2_ecdsa_ctx *ec_ctx = (ssh2_ecdsa_ctx *)(*abstract);
    ssh2_curve_type curve = ssh2_ecdsa_get_curve_type(ec_ctx);
    unsigned char hash[MAX_SHA_DIGEST_LEN];
    ssh2_hash_ctx ctx;
    ssh2_hash_alg hash_alg;
    size_t hash_len;
    int i;

    if(curve == SSH2_EC_CURVE_NISTP256) {
        hash_alg = SSH2_SHA256_ALG;
        hash_len = SSH2_SHA256_DIG_LEN;
    }
    else if(curve == SSH2_EC_CURVE_NISTP384) {
        hash_alg = SSH2_SHA384_ALG;
        hash_len = SSH2_SHA384_DIG_LEN;
    }
    else if(curve == SSH2_EC_CURVE_NISTP521) {
        hash_alg = SSH2_SHA512_ALG;
        hash_len = SSH2_SHA512_DIG_LEN;
    }
    else
        return -1;

    if(!ssh2_hash_init(&ctx, hash_alg))
        return -1;

    for(i = 0; i < veccount; i++)
        if(!ssh2_hash_update(&ctx, datavec[i].iov_base, datavec[i].iov_len)) {
            (void)ssh2_hash_final(&ctx, hash, sizeof(hash));
            return -1;
        }

    if(!ssh2_hash_final(&ctx, hash, sizeof(hash)))
        return -1;

    return ssh2_ecdsa_sign(ec_ctx, session, hash, hash_len,
                           signature, signature_len);
}

static const struct hostkey_method hostkey_method_ecdsa_ssh_nistp256 = {
    "ecdsa-sha2-nistp256",
    SSH2_SHA256_DIG_LEN,
    hostkey_method_ssh_ecdsa_init,
    hostkey_method_ssh_ecdsa_initPEM,
    hostkey_method_ssh_ecdsa_sig_verify,
    hostkey_method_ssh_ecdsa_signv,
    NULL, /* encrypt */
    hostkey_method_ssh_ecdsa_dtor,
};

static const struct hostkey_method hostkey_method_ecdsa_ssh_nistp384 = {
    "ecdsa-sha2-nistp384",
    SSH2_SHA384_DIG_LEN,
    hostkey_method_ssh_ecdsa_init,
    hostkey_method_ssh_ecdsa_initPEM,
    hostkey_method_ssh_ecdsa_sig_verify,
    hostkey_method_ssh_ecdsa_signv,
    NULL, /* encrypt */
    hostkey_method_ssh_ecdsa_dtor,
};

static const struct hostkey_method hostkey_method_ecdsa_ssh_nistp521 = {
    "ecdsa-sha2-nistp521",
    SSH2_SHA512_DIG_LEN,
    hostkey_method_ssh_ecdsa_init,
    hostkey_method_ssh_ecdsa_initPEM,
    hostkey_method_ssh_ecdsa_sig_verify,
    hostkey_method_ssh_ecdsa_signv,
    NULL, /* encrypt */
    hostkey_method_ssh_ecdsa_dtor,
};

/*
 * Initialize the server host key cert.
 *
 * OpenSSH certificate format (PROTOCOL.certkeys):
 *   string    "ecdsa-sha2-nistpXXX-cert-v01@openssh.com"
 *   string    nonce
 *   string    curve        (same as the plain key)
 *   string    public_key   (EC point, same as the plain key)
 *   <trailing cert metadata we do not read>
 *
 * The cert type string is the same as the negotiated method by definition,
 * so we skip it and the nonce, then reuse the plain curve-name + EC point
 * parsing. The existing sig_verify operates on the abstract (the inner
 * key ctx) and is reused verbatim.
 */
static int hostkey_method_ssh_ecdsa_init_cert(
    LIBSSH2_SESSION *session,
    const unsigned char *hostkey_data,
    size_t hostkey_data_len,
    void **abstract)
{
    ssh2_ecdsa_ctx *ec_ctx = NULL;
    char *domain, *type_str;
    unsigned char *public_key, *nonce;
    size_t key_len, domain_len, type_len, nonce_len;
    ssh2_curve_type curve;
    struct string_buf buf;

    if(abstract && *abstract) {
        hostkey_method_ssh_ecdsa_dtor(session, abstract);
        *abstract = NULL;
    }

    /* Minimum size for a nistp256 certificate with a 16-byte nonce. */
    if(hostkey_data_len < 145) {
        ssh2_deb((session, LIBSSH2_TRACE_ERROR, "host key length too short"));
        return -1;
    }

    buf.data = SSH2_UNCONST(hostkey_data);
    buf.dataptr = buf.data;
    buf.len = hostkey_data_len;

    if(ssh2_get_chars(&buf, &type_str, &type_len))
        return -1;

    /* cert type string must match the negotiated host key method */
    if(type_len != strlen(session->hostkey->name) ||
       strncmp(type_str, session->hostkey->name, type_len))
        return -1;

    if(SSH2_IS_LITERAL(type_str, type_len,
                       "ecdsa-sha2-nistp256-cert-v01@openssh.com"))
        curve = SSH2_EC_CURVE_NISTP256;
    else if(SSH2_IS_LITERAL(type_str, type_len,
                            "ecdsa-sha2-nistp384-cert-v01@openssh.com"))
        curve = SSH2_EC_CURVE_NISTP384;
    else if(SSH2_IS_LITERAL(type_str, type_len,
                            "ecdsa-sha2-nistp521-cert-v01@openssh.com"))
        curve = SSH2_EC_CURVE_NISTP521;
    else
        return -1;

    /* nonce - must be min of 16 bytes */
    if(ssh2_get_string(&buf, &nonce, &nonce_len) || nonce_len < 16)
        return -1;

    /* inner public key: curve name */
    if(ssh2_get_chars(&buf, &domain, &domain_len))
        return -1;

    if((curve == SSH2_EC_CURVE_NISTP256 &&
        !SSH2_IS_LITERAL(domain, domain_len, "nistp256")) ||
       (curve == SSH2_EC_CURVE_NISTP384 &&
        !SSH2_IS_LITERAL(domain, domain_len, "nistp384")) ||
       (curve == SSH2_EC_CURVE_NISTP521 &&
        !SSH2_IS_LITERAL(domain, domain_len, "nistp521")))
        return -1;

    /* inner public key: EC point */
    if(ssh2_get_string(&buf, &public_key, &key_len))
        return -1;

    /*
     * we cannot check for eob here because certs
     * have more meta data we do not read
     */

    if(ssh2_ecdsa_curve_name_with_octal_new(&ec_ctx, session, public_key,
                                            key_len, curve))
        return -1;

    if(abstract)
        *abstract = ec_ctx;

    return 0;
}

static const struct hostkey_method hostkey_method_ecdsa_ssh_nistp256_cert = {
    "ecdsa-sha2-nistp256-cert-v01@openssh.com",
    SSH2_SHA256_DIG_LEN,
    hostkey_method_ssh_ecdsa_init_cert,
    hostkey_method_ssh_ecdsa_initPEM,
    hostkey_method_ssh_ecdsa_sig_verify,
    hostkey_method_ssh_ecdsa_signv,
    NULL, /* encrypt */
    hostkey_method_ssh_ecdsa_dtor,
};

static const struct hostkey_method hostkey_method_ecdsa_ssh_nistp384_cert = {
    "ecdsa-sha2-nistp384-cert-v01@openssh.com",
    SSH2_SHA384_DIG_LEN,
    hostkey_method_ssh_ecdsa_init_cert,
    hostkey_method_ssh_ecdsa_initPEM,
    hostkey_method_ssh_ecdsa_sig_verify,
    hostkey_method_ssh_ecdsa_signv,
    NULL, /* encrypt */
    hostkey_method_ssh_ecdsa_dtor,
};

static const struct hostkey_method hostkey_method_ecdsa_ssh_nistp521_cert = {
    "ecdsa-sha2-nistp521-cert-v01@openssh.com",
    SSH2_SHA512_DIG_LEN,
    hostkey_method_ssh_ecdsa_init_cert,
    hostkey_method_ssh_ecdsa_initPEM,
    hostkey_method_ssh_ecdsa_sig_verify,
    hostkey_method_ssh_ecdsa_signv,
    NULL, /* encrypt */
    hostkey_method_ssh_ecdsa_dtor,
};

#endif /* LIBSSH2_ECDSA */

#if LIBSSH2_ED25519

/* *********
 * ed25519 *
 ********* */

/*
 * Shutdown the host key by freeing key context
 */
static int hostkey_method_ssh_ed25519_dtor(LIBSSH2_SESSION *session,
                                           void **abstract)
{
    ssh2_ed25519_ctx *ed_ctx = (ssh2_ed25519_ctx *)(*abstract);

    if(ed_ctx)
        ssh2_ed25519_free(ed_ctx, session);

    *abstract = NULL;

    return 0;
}

/*
 * Initialize the server host key working area with e/n pair
 */
static int hostkey_method_ssh_ed25519_init(LIBSSH2_SESSION *session,
                                           const unsigned char *hostkey_data,
                                           size_t hostkey_data_len,
                                           void **abstract)
{
    size_t key_len;
    unsigned char *key;
    ssh2_ed25519_ctx *ed_ctx = NULL;
    struct string_buf buf;

    if(*abstract) {
        hostkey_method_ssh_ed25519_dtor(session, abstract);
        *abstract = NULL;
    }

    if(hostkey_data_len < 19) {
        ssh2_deb((session, LIBSSH2_TRACE_ERROR, "host key length too short"));
        return -1;
    }

    buf.data = SSH2_UNCONST(hostkey_data);
    buf.dataptr = buf.data;
    buf.len = hostkey_data_len;

    if(ssh2_match_string(&buf, "ssh-ed25519"))
        return -1;

    /* public key */
    if(ssh2_get_string(&buf, &key, &key_len))
        return -1;

    if(!ssh2_eob(&buf))
        return -1;

    if(ssh2_ed25519_new_public(&ed_ctx, session, key, key_len) != 0)
        return -1;

    *abstract = ed_ctx;

    return 0;
}

/*
 * Initialize the server host key cert
 */
static int hostkey_method_ssh_ed25519_init_cert(
    LIBSSH2_SESSION *session,
    const unsigned char *hostkey_data,
    size_t hostkey_data_len,
    void **abstract)
{
    size_t key_len, nonce_len;
    unsigned char *key;
    ssh2_ed25519_ctx *ed_ctx = NULL;
    struct string_buf buf;
    unsigned char *nonce;

    if(*abstract) {
        hostkey_method_ssh_ed25519_dtor(session, abstract);
        *abstract = NULL;
    }

    /* 4 + 32 + 4 + 16 + 4 */
    if(hostkey_data_len < 60) {
        ssh2_deb((session, LIBSSH2_TRACE_ERROR, "host key length too short"));
        return -1;
    }

    buf.data = SSH2_UNCONST(hostkey_data);
    buf.dataptr = buf.data;
    buf.len = hostkey_data_len;

    if(ssh2_match_string(&buf, "ssh-ed25519-cert-v01@openssh.com"))
        return -1;

    /* nonce - must be min of 16 bytes */
    if(ssh2_get_string(&buf, &nonce, &nonce_len) || nonce_len < 16)
        return -1;

    /* public key */
    if(ssh2_get_string(&buf, &key, &key_len))
        return -1;

    /*
     * we cannot check for eob here because certs
     * have more meta data we do not read
     */

    if(ssh2_ed25519_new_public(&ed_ctx, session, key, key_len) != 0)
        return -1;

    *abstract = ed_ctx;

    return 0;
}

/*
 * Load a Private Key from a PEM file or blob
 */
static int hostkey_method_ssh_ed25519_initPEM(LIBSSH2_SESSION *session,
                                              const char *privkeyfile,
                                              const char *privkeyblob,
                                              size_t privkeyblob_len,
                                              const char *passphrase,
                                              void **abstract)
{
    ssh2_ed25519_ctx *ed_ctx = NULL;

    if(*abstract) {
        hostkey_method_ssh_ed25519_dtor(session, abstract);
        *abstract = NULL;
    }

    if(ssh2_ed25519_new_priv(&ed_ctx, session,
                             privkeyfile, privkeyblob, privkeyblob_len,
                             passphrase))
        return -1;

    *abstract = ed_ctx;

    return 0;
}

/*
 * Verify signature created by remote
 */
static int hostkey_method_ssh_ed25519_sig_verify(LIBSSH2_SESSION *session,
                                                 const unsigned char *sig,
                                                 size_t sig_len,
                                                 const unsigned char *m,
                                                 size_t m_len, void **abstract)
{
    ssh2_ed25519_ctx *ed_ctx = (ssh2_ed25519_ctx *)(*abstract);
    (void)session;

    /* Skip past keyname_len(4) + keyname(11){"ssh-ed25519"} +
       signature_len(4) */
    if(sig_len <= 19)
        return -1;

    sig += 19;
    sig_len -= 19;

    if(sig_len != SSH2_ED25519_SIG_LEN)
        return -1;

    return ssh2_ed25519_verify(ed_ctx, session, sig, sig_len, m, m_len);
}

/*
 * Construct a signature from an array of vectors
 */
static int hostkey_method_ssh_ed25519_signv(LIBSSH2_SESSION *session,
                                            unsigned char **signature,
                                            size_t *signature_len,
                                            int veccount,
                                            const struct iovec datavec[],
                                            void **abstract)
{
    ssh2_ed25519_ctx *ed_ctx = (ssh2_ed25519_ctx *)(*abstract);

    if(veccount != 1)
        return -1;

    return ssh2_ed25519_sign(ed_ctx, session, signature, signature_len,
                             (const uint8_t *)datavec[0].iov_base,
                             datavec[0].iov_len);
}

static const struct hostkey_method hostkey_method_ssh_ed25519 = {
    "ssh-ed25519",
    SSH2_SHA256_DIG_LEN,
    hostkey_method_ssh_ed25519_init,
    hostkey_method_ssh_ed25519_initPEM,
    hostkey_method_ssh_ed25519_sig_verify,
    hostkey_method_ssh_ed25519_signv,
    NULL, /* encrypt */
    hostkey_method_ssh_ed25519_dtor,
};

static const struct hostkey_method hostkey_method_ssh_ed25519_cert = {
    "ssh-ed25519-cert-v01@openssh.com",
    SSH2_SHA256_DIG_LEN,
    hostkey_method_ssh_ed25519_init_cert,
    hostkey_method_ssh_ed25519_initPEM,
    hostkey_method_ssh_ed25519_sig_verify,
    hostkey_method_ssh_ed25519_signv,
    NULL, /* encrypt */
    hostkey_method_ssh_ed25519_dtor,
};

#endif /* LIBSSH2_ED25519 */

#if LIBSSH2_MLDSA && LIBSSH2_ED25519

static int hostkey_method_ssh_mldsa44_ed25519_dtor(LIBSSH2_SESSION *session,
                                                   void **abstract)
{
    ssh2_mldsa44_ed25519_ctx *mled_ctx =
        (ssh2_mldsa44_ed25519_ctx *)(*abstract);

    if(mled_ctx)
        ssh2_mldsa44_ed25519_free(mled_ctx, session);

    *abstract = NULL;

    return 0;
}

static int
hostkey_method_ssh_mldsa44_ed25519_init(LIBSSH2_SESSION *session,
                                        const unsigned char *hostkey_data,
                                        size_t hostkey_data_len,
                                        void **abstract)
{
    size_t key_len = 0;
    unsigned char *key = NULL;
    ssh2_mldsa44_ed25519_ctx *mled_ctx = NULL;
    struct string_buf buf = { 0 };

    if(*abstract) {
        hostkey_method_ssh_mldsa44_ed25519_dtor(session, abstract);
        *abstract = NULL;
    }

    /* 4 + 19 + 4 + 1344 */
    if(hostkey_data_len < 1371) {
        ssh2_deb((session, LIBSSH2_TRACE_ERROR, "host key length too short"));
        return -1;
    }

    buf.data = SSH2_UNCONST(hostkey_data);
    buf.dataptr = buf.data;
    buf.len = hostkey_data_len;

    if(ssh2_match_string(&buf, "ssh-mldsa44-ed25519"))
        return -1;

    /* public key */
    if(ssh2_get_string(&buf, &key, &key_len))
        return -1;

    if(!ssh2_eob(&buf))
        return -1;

    if(ssh2_mldsa44_ed25519_new_public(&mled_ctx, session, key, key_len) != 0)
        return -1;

    *abstract = mled_ctx;

    return 0;
}

static int
hostkey_method_ssh_mldsa44_ed25519_init_cert(LIBSSH2_SESSION *session,
                                             const unsigned char *hostkey_data,
                                             size_t hostkey_data_len,
                                             void **abstract)
{
    size_t nonce_len = 0;
    unsigned char *nonce = NULL;
    size_t key_len = 0;
    unsigned char *key = NULL;
    ssh2_mldsa44_ed25519_ctx *mled_ctx = NULL;
    struct string_buf buf = { 0 };

    if(*abstract) {
        hostkey_method_ssh_mldsa44_ed25519_dtor(session, abstract);
        *abstract = NULL;
    }

    /* 4 + 24 + 4 + 16 + 4 + 1344 */
    if(hostkey_data_len < 1396) {
        ssh2_deb((session, LIBSSH2_TRACE_ERROR, "host key length too short"));
        return -1;
    }

    buf.data = SSH2_UNCONST(hostkey_data);
    buf.dataptr = buf.data;
    buf.len = hostkey_data_len;

    if(ssh2_match_string(&buf, "ssh-mldsa44-ed25519-cert"))
        return -1;

    /* nonce - must be min of 16 bytes */
    if(ssh2_get_string(&buf, &nonce, &nonce_len) || nonce_len < 16)
        return -1;

    /* public key */
    if(ssh2_get_string(&buf, &key, &key_len))
        return -1;

    /*
     * we cannot check for eob here because certs
     * have more meta data we do not read
     */

    if(ssh2_mldsa44_ed25519_new_public(&mled_ctx, session, key, key_len) != 0)
        return -1;

    *abstract = mled_ctx;

    return 0;
}

static int hostkey_method_ssh_mldsa44_ed25519_initPEM(LIBSSH2_SESSION *session,
                                                      const char *privkeyfile,
                                                      const char *privkeyblob,
                                                      size_t privkeyblob_len,
                                                      const char *passphrase,
                                                      void **abstract)
{
    ssh2_mldsa44_ed25519_ctx *mled_ctx = NULL;

    if(*abstract) {
        hostkey_method_ssh_mldsa44_ed25519_dtor(session, abstract);
        *abstract = NULL;
    }

    if(ssh2_mldsa44_ed25519_new_priv(&mled_ctx, session,
                                     privkeyfile, privkeyblob, privkeyblob_len,
                                     passphrase))
        return -1;

    *abstract = mled_ctx;

    return 0;
}

static int
hostkey_method_ssh_mldsa44_ed25519_sig_verify(LIBSSH2_SESSION *session,
                                              const unsigned char *sig,
                                              size_t sig_len,
                                              const unsigned char *m,
                                              size_t m_len, void **abstract)
{
    ssh2_mldsa44_ed25519_ctx *mled_ctx =
        (ssh2_mldsa44_ed25519_ctx *)(*abstract);
    uint8_t m_hash[SSH2_SHA512_DIG_LEN] = { 0 };

    /* Skip past keyname_len(4) + keyname(19){"ssh-mldsa44-ed25519"} +
       signature_len(4) */
    if(sig_len <= 27)
        return -1;

    sig += 27;
    sig_len -= 27;

    if(!ssh2_hash(SSH2_SHA512_ALG, m, m_len, m_hash, sizeof(m_hash))) {
        return -1;
    }

    return ssh2_mldsa44_ed25519_verify(mled_ctx, session,
                                       sig, sig_len, m_hash, sizeof(m_hash));
}

static int
hostkey_method_ssh_mldsa44_ed25519_signv(LIBSSH2_SESSION *session,
                                         unsigned char **signature,
                                         size_t *signature_len,
                                         int veccount,
                                         const struct iovec datavec[],
                                         void **abstract)
{
    int rc = -1;
    ssh2_mldsa44_ed25519_ctx *mled_ctx =
        (ssh2_mldsa44_ed25519_ctx *)(*abstract);
    ssh2_hash_ctx hash_ctx;
    int finalize_hash = 0;
    uint8_t msg_hash[SSH2_SHA512_DIG_LEN] = { 0 };
    int i = 0;

    if(veccount < 0) {
        rc = ssh2_err(session, LIBSSH2_ERROR_INVAL, "Negative vector count");
        goto clean_exit;
    }

    if(!ssh2_hash_init(&hash_ctx, SSH2_SHA512_ALG)) {
        rc = ssh2_err(session, LIBSSH2_ERROR_HASH_INIT,
                      "Couldn't initialize SHA-512 context");
        goto clean_exit;
    }
    finalize_hash = 1;

    for(i = 0; i < veccount; ++i) {
        if(!ssh2_hash_update(&hash_ctx,
                             datavec[i].iov_base,
                             datavec[i].iov_len)) {
            rc = ssh2_err(session, LIBSSH2_ERROR_HASH_CALC,
                          "Couldn't update SHA-512");
            goto clean_exit;
        }
    }

    finalize_hash = 0;
    if(!ssh2_hash_final(&hash_ctx, msg_hash, sizeof(msg_hash))) {
        rc = ssh2_err(session, LIBSSH2_ERROR_HASH_CALC,
                      "Couldn't compute SHA-512");
        goto clean_exit;
    }

    rc = ssh2_mldsa44_ed25519_sign(mled_ctx, session,
                                   msg_hash, sizeof(msg_hash),
                                   signature, signature_len);

clean_exit:

    if(finalize_hash) {
        (void)ssh2_hash_final(&hash_ctx,
                              msg_hash, sizeof(msg_hash));
    }

    return rc;
}

static const struct hostkey_method hostkey_method_ssh_mldsa44_ed25519 = {
    "ssh-mldsa44-ed25519",
    SSH2_SHA512_DIG_LEN,
    hostkey_method_ssh_mldsa44_ed25519_init,
    hostkey_method_ssh_mldsa44_ed25519_initPEM,
    hostkey_method_ssh_mldsa44_ed25519_sig_verify,
    hostkey_method_ssh_mldsa44_ed25519_signv,
    NULL, /* encrypt */
    hostkey_method_ssh_mldsa44_ed25519_dtor,
};

static const struct hostkey_method hostkey_method_ssh_mldsa44_ed25519_cert = {
    "ssh-mldsa44-ed25519-cert",
    SSH2_SHA512_DIG_LEN,
    hostkey_method_ssh_mldsa44_ed25519_init_cert,
    hostkey_method_ssh_mldsa44_ed25519_initPEM,
    hostkey_method_ssh_mldsa44_ed25519_sig_verify,
    hostkey_method_ssh_mldsa44_ed25519_signv,
    NULL, /* encrypt */
    hostkey_method_ssh_mldsa44_ed25519_dtor,
};

#endif /* LIBSSH2_MLDSA && LIBSSH2_ED25519 */

/*
 * Host Key order matches OpenSSH for compatibility
 */
static const struct hostkey_method *hostkey_methods[] = {
#if LIBSSH2_ED25519
    &hostkey_method_ssh_ed25519_cert,
#endif
#if LIBSSH2_ECDSA
    &hostkey_method_ecdsa_ssh_nistp256_cert,
    &hostkey_method_ecdsa_ssh_nistp384_cert,
    &hostkey_method_ecdsa_ssh_nistp521_cert,
#endif
#if LIBSSH2_RSA
#if LIBSSH2_RSA_SHA2
    &hostkey_method_ssh_rsa_sha2_512_cert,
    &hostkey_method_ssh_rsa_sha2_256_cert,
#endif
#endif
#if LIBSSH2_MLDSA && LIBSSH2_ED25519
    &hostkey_method_ssh_mldsa44_ed25519_cert,
#endif
#if LIBSSH2_ED25519
    &hostkey_method_ssh_ed25519,
#endif
#if LIBSSH2_ECDSA
    &hostkey_method_ecdsa_ssh_nistp256,
    &hostkey_method_ecdsa_ssh_nistp384,
    &hostkey_method_ecdsa_ssh_nistp521,
#endif
#if LIBSSH2_RSA
#if LIBSSH2_RSA_SHA2
    &hostkey_method_ssh_rsa_sha2_512,
    &hostkey_method_ssh_rsa_sha2_256,
#endif /* LIBSSH2_RSA_SHA2 */
#if LIBSSH2_RSA_SHA1
    &hostkey_method_ssh_rsa,
    &hostkey_method_ssh_rsa_cert,
#endif /* LIBSSH2_RSA_SHA1 */
#endif /* LIBSSH2_RSA */
#if LIBSSH2_MLDSA && LIBSSH2_ED25519
    &hostkey_method_ssh_mldsa44_ed25519,
#endif
#if LIBSSH2_DSA
    &hostkey_method_ssh_dss,
#endif /* LIBSSH2_DSA */
    NULL
};

const struct hostkey_method **ssh2_hostkey_methods(void)
{
    return hostkey_methods;
}

/*
 * Returns hash signature
 * Returned buffer should NOT be freed
 * Length of buffer is determined by hash type
 * i.e. MD5 == 16, SHA1 == 20, SHA256 == 32
 */
const char *libssh2_hostkey_hash(LIBSSH2_SESSION *session, int hash_type)
{
    if(!session)
        return NULL;

    switch(hash_type) {
#if LIBSSH2_MD5
    case LIBSSH2_HOSTKEY_HASH_MD5:
        return session->server_hostkey_md5_valid
            ? (char *)session->server_hostkey_md5 : NULL;
#endif /* LIBSSH2_MD5 */
    case LIBSSH2_HOSTKEY_HASH_SHA1:
        return session->server_hostkey_sha1_valid
            ? (char *)session->server_hostkey_sha1 : NULL;
    case LIBSSH2_HOSTKEY_HASH_SHA256:
        return session->server_hostkey_sha256_valid
            ? (char *)session->server_hostkey_sha256 : NULL;
    default:
        return NULL;
    }
}

static int hostkey_type(const unsigned char *hostkey, size_t len)
{
    static const unsigned char rsa[] = {
        0, 0, 0, 0x07, 's', 's', 'h', '-', 'r', 's', 'a'
    };
#if LIBSSH2_DSA && !defined(LIBSSH2_NO_DEPRECATED)
    static const unsigned char dss[] = {
        0, 0, 0, 0x07, 's', 's', 'h', '-', 'd', 's', 's'
    };
#endif
    static const unsigned char ecdsa_256[] = {
        0, 0, 0, 0x13, 'e', 'c', 'd', 's', 'a', '-', 's', 'h', 'a', '2', '-',
        'n', 'i', 's', 't', 'p', '2', '5', '6'
    };
    static const unsigned char ecdsa_384[] = {
        0, 0, 0, 0x13, 'e', 'c', 'd', 's', 'a', '-', 's', 'h', 'a', '2', '-',
        'n', 'i', 's', 't', 'p', '3', '8', '4'
    };
    static const unsigned char ecdsa_521[] = {
        0, 0, 0, 0x13, 'e', 'c', 'd', 's', 'a', '-', 's', 'h', 'a', '2', '-',
        'n', 'i', 's', 't', 'p', '5', '2', '1'
    };
    static const unsigned char ed25519[] = {
        0, 0, 0, 0x0b, 's', 's', 'h', '-', 'e', 'd', '2', '5', '5', '1', '9'
    };
    static const unsigned char mldsa44_ed25519[] = {
        0, 0, 0, 0x13, 's', 's', 'h', '-', 'm', 'l', 'd', 's', 'a', '4', '4',
        '-', 'e', 'd', '2', '5', '5', '1', '9'
    };

    if(len < 11)
        return LIBSSH2_HOSTKEY_TYPE_UNKNOWN;

    if(!memcmp(rsa, hostkey, 11))
        return LIBSSH2_HOSTKEY_TYPE_RSA;

#if LIBSSH2_DSA && !defined(LIBSSH2_NO_DEPRECATED)
    if(!memcmp(dss, hostkey, 11))
        return LIBSSH2_HOSTKEY_TYPE_DSS;
#endif

    if(len < 15)
        return LIBSSH2_HOSTKEY_TYPE_UNKNOWN;

    if(!memcmp(ed25519, hostkey, 15))
        return LIBSSH2_HOSTKEY_TYPE_ED25519;

    if(len < 23)
        return LIBSSH2_HOSTKEY_TYPE_UNKNOWN;

    if(!memcmp(ecdsa_256, hostkey, 23))
        return LIBSSH2_HOSTKEY_TYPE_ECDSA_256;

    if(!memcmp(ecdsa_384, hostkey, 23))
        return LIBSSH2_HOSTKEY_TYPE_ECDSA_384;

    if(!memcmp(ecdsa_521, hostkey, 23))
        return LIBSSH2_HOSTKEY_TYPE_ECDSA_521;

    if(!memcmp(mldsa44_ed25519, hostkey, 23))
        return LIBSSH2_HOSTKEY_TYPE_MLDSA44_ED25519;

    return LIBSSH2_HOSTKEY_TYPE_UNKNOWN;
}

/*
 * Returns the server key and length.
 */
const char *libssh2_session_hostkey(LIBSSH2_SESSION *session, size_t *len,
                                    int *type)
{
    if(!session)
        return NULL;

    if(session->server_hostkey_len) {
        if(len)
            *len = session->server_hostkey_len;
        if(type)
            *type = hostkey_type(session->server_hostkey,
                                 session->server_hostkey_len);
        return (char *)session->server_hostkey;
    }

    if(len)
        *len = 0;
    if(type)
        *type = LIBSSH2_HOSTKEY_TYPE_UNKNOWN;

    return NULL;
}
