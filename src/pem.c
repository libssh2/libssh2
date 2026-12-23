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

static int pem_readline(char *line, size_t line_size,
                        const char *blob, size_t blob_len, size_t *blob_offset)
{
    size_t off, len;

    off = *blob_offset;

    for(len = 0; off + len < blob_len && len < line_size - 1; len++) {
        if(blob[off + len] == '\n' ||
           blob[off + len] == '\r')
            break;
    }

    if(len) {
        memcpy(line, blob + off, len);
        *blob_offset += len;
    }

    line[len] = '\0';

    if(*blob_offset < blob_len && blob[*blob_offset] == '\r')
        *blob_offset += 1;
    if(*blob_offset < blob_len && blob[*blob_offset] == '\n')
        *blob_offset += 1;

    return *blob_offset > off ? 0 : -1;
}

static unsigned char pem_hex_decode(char digit)
{
    return (unsigned char)
        ((digit >= 'A') ? (0xA + (digit - 'A')) : (digit - '0'));
}

int ssh2_file_to_blob(LIBSSH2_SESSION *session, const char *filename,
                      char **blob, size_t *blob_len)
{
    int ret = -1;
    long file_size;
    char *filedata = NULL;
    size_t filedata_len = 0;
    FILE *fp = NULL;

    *blob = NULL;
    *blob_len = 0;

    fp = ssh2_fopen(filename, "rb");
    if(!fp) {
        ret = ssh2_err(session, LIBSSH2_ERROR_FILE,
                       "Unable to open file for PEM parsing");
        goto out;
    }

    if(fseek(fp, 0L, SEEK_END)) {
        ret = ssh2_err(session, LIBSSH2_ERROR_FILE,
                       "Bad seek to file end in PEM parsing");
        goto out;
    }
    file_size = ftell(fp);
    if(file_size < 0) {
        ret = ssh2_err(session, LIBSSH2_ERROR_FILE,
                       "Error determining size in PEM parsing");
        goto out;
    }
    if(file_size == 0) {
        ret = ssh2_err(session, LIBSSH2_ERROR_FILE,
                       "Zero-length file in PEM parsing");
        goto out;
    }
    if(file_size > (1024 * 1024)) {
        ret = ssh2_err(session, LIBSSH2_ERROR_OUT_OF_BOUNDARY,
                       "Input too large in PEM parsing");
        goto out;
    }
    if(fseek(fp, 0L, SEEK_SET)) {
        ret = ssh2_err(session, LIBSSH2_ERROR_FILE,
                       "Bad seek to 0 in PEM parsing");
        goto out;
    }

    filedata_len = (size_t)file_size;
    filedata = SSH2_ALLOC(session, filedata_len + 1);
    if(!filedata) {
        ret = ssh2_err(session, LIBSSH2_ERROR_ALLOC,
                       "Unable to allocate memory for PEM parsing");
        goto out;
    }

    if(fread(filedata, 1, filedata_len, fp) != filedata_len) {
        ret = ssh2_err(session, LIBSSH2_ERROR_FILE, "Bad read in PEM parsing");
        goto out;
    }

    filedata[filedata_len] = '\0'; /* some parsers require a null-terminator */

    ret = 0;

out:

    if(!ret) {
        *blob = filedata;
        *blob_len = filedata_len;
    }
    else
        ssh2_zero_free(session, filedata, filedata_len + 1);

    if(fp)
        fclose(fp);

    return ret;
}

#define LINE_SIZE 128

int ssh2_pem_parse(LIBSSH2_SESSION *session,
                   const char *headerbegin,
                   const char *headerend,
                   const char *filename,
                   const char *blob, size_t blob_len,
                   const char *passphrase,
                   unsigned char **data, size_t *datalen,
                   size_t *blob_offset)
{
    static const char crypt_annotation[] = "Proc-Type: 4,ENCRYPTED";

    char line[LINE_SIZE];
    unsigned char iv[LINE_SIZE];
    char *b64data = NULL;
    size_t b64datalen = 0;
    size_t off = 0;
    int ret = -1;
    const struct crypt_method *method = NULL;
    char *filedata = NULL;
    size_t filedata_len = 0;

    *data = NULL;
    *datalen = 0;

    if(filename) {
        ret = ssh2_file_to_blob(session, filename, &filedata, &filedata_len);
        if(ret)
            goto out;
        blob = filedata;
        blob_len = filedata_len;
        /* reading the file worked, reset error */
        ret = -1;
    }

    do {
        *line = '\0';

        if(pem_readline(line, sizeof(line), blob, blob_len, &off))
            goto out;
    } while(strcmp(line, headerbegin));

    if(pem_readline(line, sizeof(line), blob, blob_len, &off))
        goto out;

    if(passphrase &&
       strlen(line) == sizeof(crypt_annotation) - 1 &&
       !memcmp(line, crypt_annotation, sizeof(crypt_annotation) - 1)) {
        const struct crypt_method **all_methods, *cur_method;
        size_t linelen;
        int i;

        if(pem_readline(line, sizeof(line), blob, blob_len, &off))
            goto out;

        linelen = strlen(line);
        memset(iv, 0, sizeof(iv));

        all_methods = ssh2_crypt_methods();
        /* !checksrc! disable EQUALSNULL 1 */
        while((cur_method = *all_methods++) != NULL) {
            size_t ann_len = strlen(cur_method->pem_annotation);
            if(ann_len && linelen >= ann_len &&
               !memcmp(line, cur_method->pem_annotation, ann_len)) {
                size_t iv_hex_len = 2 * (size_t)cur_method->iv_len;
                if(linelen < ann_len + 1 + iv_hex_len ||
                   line[ann_len] != ',') {
                    ret = ssh2_err(session, LIBSSH2_ERROR_PROTO,
                                   "Invalid PEM DEK-Info IV");
                    goto out;
                }
                method = cur_method;
                memcpy(iv, line + ann_len + 1, iv_hex_len);
                break;
            }
        }

        /* None of the available crypt methods were able to decrypt the key */
        if(!method) {
            ret = ssh2_err(session, LIBSSH2_ERROR_ALGO_UNSUPPORTED,
                           "Unable to decrypt PEM, unsupported algorithm");
            goto out;
        }

        /* Decode IV from hex */
        for(i = 0; i < method->iv_len; ++i) {
            iv[i] = (unsigned char)(pem_hex_decode(iv[2 * i]) << 4);
            iv[i] |= pem_hex_decode(iv[2 * i + 1]);
        }

        /* skip to the next line */
        if(pem_readline(line, sizeof(line), blob, blob_len, &off))
            goto out;
    }

    do {
        if(*line) {
            char *tmp;
            size_t linelen;

            linelen = strlen(line);
            tmp = SSH2_REALLOC(session, b64data, b64datalen + linelen);
            if(!tmp) {
                ret = ssh2_err(session, LIBSSH2_ERROR_ALLOC,
                               "Unable to allocate memory for PEM parsing");
                goto out;
            }
            memcpy(tmp + b64datalen, line, linelen);
            b64data = tmp;
            b64datalen += linelen;
        }

        *line = '\0';

        if(pem_readline(line, sizeof(line), blob, blob_len, &off))
            goto out;
    } while(strcmp(line, headerend));

    if(!b64data)
        goto out;

    if(ssh2_base64_decode(session, (char **)data, datalen,
                          b64data, b64datalen))
        goto out;

    if(!*datalen)
        goto out; /* Invalid decode */

    if(method) {
#if LIBSSH2_MD5_PEM
        /* Set up decryption */
        int free_iv = 0, free_secret = 0, len_decrypted = 0;
        size_t padding = 0;
        int blocksize = method->blocksize;
        void *abstract;
        unsigned char secret[2 * SSH2_MD5_DIG_LEN];
        ssh2_hash_ctx ctx;  /* fingerprint */
        int hok;

        /* Perform key derivation (PBKDF1/MD5) */
        hok = ssh2_hash_init(&ctx, SSH2_MD5_ALG);
        if(hok) {
            hok &= ssh2_hash_update(&ctx, passphrase, strlen(passphrase));
            hok &= ssh2_hash_update(&ctx, iv, 8);
            hok &= ssh2_hash_final(&ctx, secret, SSH2_MD5_DIG_LEN);
        }
        if(!hok) {
            ssh2_explicit_zero(secret, sizeof(secret));
            goto out;
        }
        if(method->secret_len > SSH2_MD5_DIG_LEN) {
            hok = ssh2_hash_init(&ctx, SSH2_MD5_ALG);
            if(hok) {
                hok &= ssh2_hash_update(&ctx, secret, SSH2_MD5_DIG_LEN);
                hok &= ssh2_hash_update(&ctx, passphrase, strlen(passphrase));
                hok &= ssh2_hash_update(&ctx, iv, 8);
                hok &= ssh2_hash_final(&ctx, secret + SSH2_MD5_DIG_LEN,
                                       SSH2_MD5_DIG_LEN);
            }
            if(!hok) {
                ssh2_explicit_zero(secret, sizeof(secret));
                goto out;
            }
        }

        /* Initialize the decryption */
        if(method->init(session, method, iv, &free_iv, secret,
                        &free_secret, 0, 1, &abstract)) {
            ssh2_explicit_zero(secret, sizeof(secret));
            goto out;
        }

        if(free_secret)
            ssh2_explicit_zero(secret, sizeof(secret));

        /* Do the actual decryption */
        if((*datalen % blocksize) != 0) {
            ssh2_explicit_zero(secret, sizeof(secret));
            method->dtor(session, &abstract);
            goto out;
        }

        if(method->flags & SSH2_CRYPT_FLAG_REQUIRES_FULL_PACKET) {
            if(method->crypt(session, 0, *data, *datalen, &abstract, 0)) {
                ret = LIBSSH2_ERROR_DECRYPT;
                ssh2_explicit_zero(secret, sizeof(secret));
                method->dtor(session, &abstract);
                goto out;
            }
        }
        else {
            while(len_decrypted <= (int)*datalen - blocksize) {
                if(method->crypt(session, 0, *data + len_decrypted, blocksize,
                                 &abstract,
                                 len_decrypted == 0
                                     ? FIRST_BLOCK
                                     : ((len_decrypted ==
                                         (int)*datalen - blocksize)
                                            ? LAST_BLOCK
                                            : MIDDLE_BLOCK))) {
                    ret = LIBSSH2_ERROR_DECRYPT;
                    ssh2_explicit_zero(secret, sizeof(secret));
                    method->dtor(session, &abstract);
                    goto out;
                }

                len_decrypted += blocksize;
            }
        }

        /* Clean up */
        ssh2_explicit_zero(secret, sizeof(secret));
        method->dtor(session, &abstract);

        /* Account for padding */
        padding = (*data)[*datalen - 1];
        if(padding > *datalen) {
            ret = LIBSSH2_ERROR_DECRYPT;  /* Invalid padding len */
            goto out;
        }
        memset(&(*data)[*datalen - padding], 0, padding);
        *datalen -= padding;
#else
        ret = ssh2_err(session, LIBSSH2_ERROR_ALGO_UNSUPPORTED,
                       "Unable to decrypt PEM, MD5 not enabled");
        goto out;
#endif
    }

    ret = 0;

out:

    if(ret && *data) {
        ssh2_zero_free(session, *data, *datalen);
        *data = NULL;
        *datalen = 0;
    }

    ssh2_zero_free(session, filedata, filedata_len + 1);
    ssh2_zero_free(session, b64data, b64datalen);

    if(blob_offset)
        *blob_offset = off;

    return ret;
}

/* OpenSSH formatted keys */

#define OPENSSH_PRIVKEY_HEADER     "-----BEGIN OPENSSH PRIVATE KEY-----"
#define OPENSSH_PRIVKEY_FOOTER     "-----END OPENSSH PRIVATE KEY-----"
#define OPENSSH_PRIVKEY_AUTH_MAGIC "openssh-key-v1"

#define SSH2_KDF_ROUNDS_MAX  (1 << 20)

static int pem_parse_data_openssh(LIBSSH2_SESSION *session,
                                  const char *passphrase,
                                  const char *b64data, size_t b64datalen,
                                  struct string_buf **decrypted_buf)
{
    const struct crypt_method *method = NULL;
    struct string_buf decoded, decrypted, kdf_buf;
    char *ciphername = NULL;
    char *kdfname = NULL;
    unsigned char *kdf = NULL;
    unsigned char *buf = NULL;
    unsigned char *salt = NULL;
    uint32_t nkeys, check1, check2;
    uint32_t rounds = 0;
    unsigned char *key = NULL;
    unsigned char *key_part = NULL;
    unsigned char *iv_part = NULL;
    char *f = NULL;
    size_t f_len = 0;
    int ret = 0, keylen = 0, ivlen = 0, total_len = 0;
    size_t ciphername_len = 0, kdfname_len = 0, kdf_len = 0, tmp_len = 0,
        salt_len = 0;

    if(decrypted_buf)
        *decrypted_buf = NULL;

    /* decode file */
    if(ssh2_base64_decode(session, &f, &f_len, b64data, b64datalen)) {
        ret = -1;
        goto out;
    }

    /* Parse the file */
    decoded.data = (unsigned char *)f;
    decoded.dataptr = decoded.data;
    decoded.len = f_len;

    if(decoded.len < sizeof(OPENSSH_PRIVKEY_AUTH_MAGIC)) {
        ret = ssh2_err(session, LIBSSH2_ERROR_PROTO, "key too short");
        goto out;
    }

    if(memcmp(decoded.dataptr, OPENSSH_PRIVKEY_AUTH_MAGIC,
              sizeof(OPENSSH_PRIVKEY_AUTH_MAGIC))) {
        ret = ssh2_err(session, LIBSSH2_ERROR_PROTO,
                       "key auth magic mismatch");
        goto out;
    }

    decoded.dataptr += sizeof(OPENSSH_PRIVKEY_AUTH_MAGIC);

    if(ssh2_get_chars(&decoded, &ciphername, &ciphername_len) ||
       ciphername_len == 0) {
        ret = ssh2_err(session, LIBSSH2_ERROR_PROTO, "ciphername is missing");
        goto out;
    }

    if(ssh2_get_chars(&decoded, &kdfname, &kdfname_len) || kdfname_len == 0) {
        ret = ssh2_err(session, LIBSSH2_ERROR_PROTO, "kdfname is missing");
        goto out;
    }

    if(ssh2_get_string(&decoded, &kdf, &kdf_len)) {
        ret = ssh2_err(session, LIBSSH2_ERROR_PROTO, "KDF is missing");
        goto out;
    }
    else {
        kdf_buf.data = kdf;
        kdf_buf.dataptr = kdf_buf.data;
        kdf_buf.len = kdf_len;
    }

    if((!passphrase || strlen(passphrase) == 0) &&
       !SSH2_IS_LITERAL(ciphername, ciphername_len, "none")) {
        /* passphrase required */
        ret = LIBSSH2_ERROR_KEYFILE_AUTH_FAILED;
        goto out;
    }

    if(!SSH2_IS_LITERAL(kdfname, kdfname_len, "none") &&
       !SSH2_IS_LITERAL(kdfname, kdfname_len, "bcrypt")) {
        ret = ssh2_err(session, LIBSSH2_ERROR_PROTO,
                       "unrecognized KDF algorithm");
        goto out;
    }

    if(SSH2_IS_LITERAL(kdfname, kdfname_len, "none") &&
       !SSH2_IS_LITERAL(ciphername, ciphername_len, "none")) {
        ret = ssh2_err(session, LIBSSH2_ERROR_PROTO, "invalid format");
        goto out;
    }

    if(ssh2_get_u32(&decoded, &nkeys) != 0 || nkeys != 1) {
        ret = ssh2_err(session, LIBSSH2_ERROR_PROTO,
                       "Multiple keys are unsupported");
        goto out;
    }

    /* unencrypted public key */

    if(ssh2_get_string(&decoded, &buf, &tmp_len) || tmp_len == 0) {
        ret = ssh2_err(session, LIBSSH2_ERROR_PROTO,
                       "Invalid private key; expect embedded public key");
        goto out;
    }

    if(ssh2_get_string(&decoded, &buf, &tmp_len) || tmp_len == 0) {
        ret = ssh2_err(session, LIBSSH2_ERROR_PROTO,
                       "Private key data not found");
        goto out;
    }

    /* decode encrypted private key */
    decrypted.data = decrypted.dataptr = buf;
    decrypted.len = tmp_len;

    if(ciphername && !SSH2_IS_LITERAL(ciphername, ciphername_len, "none")) {
        const struct crypt_method **all_methods, *cur_method;

        all_methods = ssh2_crypt_methods();
        /* !checksrc! disable EQUALSNULL 1 */
        while((cur_method = *all_methods++) != NULL) {
            if(*cur_method->name) {
                size_t want_len = strlen(cur_method->name);
                if(ciphername_len == want_len &&
                   !memcmp(ciphername, cur_method->name, want_len))
                    method = cur_method;
            }
        }

        /* None of the available crypt methods were able to decrypt the key */

        if(!method) {
            ret = ssh2_err(session, LIBSSH2_ERROR_PROTO,
                           "No supported cipher found");
            goto out;
        }
    }

    if(method) {
        int free_iv = 0, free_secret = 0, len_decrypted = 0;
        int blocksize;
        void *abstract = NULL;

        keylen = method->secret_len;
        ivlen = method->iv_len;
        total_len = keylen + ivlen;

        key = SSH2_CALLOC(session, total_len);
        if(!key) {
            ret = ssh2_err(session, LIBSSH2_ERROR_PROTO,
                           "Could not alloc key");
            goto out;
        }

        if(SSH2_IS_LITERAL(kdfname, kdfname_len, "bcrypt") && passphrase) {
            if(ssh2_get_string(&kdf_buf, &salt, &salt_len) ||
               ssh2_get_u32(&kdf_buf, &rounds) != 0) {
                ret = ssh2_err(session, LIBSSH2_ERROR_PROTO,
                               "KDF contains unexpected values");
                goto out;
            }

            if(rounds > SSH2_KDF_ROUNDS_MAX) {
                ret = ssh2_err(session, LIBSSH2_ERROR_PROTO,
                               "Too many KDF rounds");
                goto out;
            }

            if(ssh2_bcrypt_pbkdf(passphrase, strlen(passphrase),
                                 salt, salt_len, key,
                                 keylen + ivlen, rounds) < 0) {
                ret = ssh2_err(session, LIBSSH2_ERROR_DECRYPT,
                               "invalid format");
                goto out;
            }
        }
        else {
            ret = ssh2_err(session, LIBSSH2_ERROR_KEYFILE_AUTH_FAILED,
                           "bcrypt-encrypted without passphrase");
            goto out;
        }

        /* Set up decryption */
        blocksize = method->blocksize;

        key_part = SSH2_CALLOC(session, keylen);
        if(!key_part) {
            ret = ssh2_err(session, LIBSSH2_ERROR_PROTO,
                           "Could not alloc key part");
            goto out;
        }

        if(ivlen) {
            iv_part = SSH2_CALLOC(session, ivlen);
            if(!iv_part) {
                ret = ssh2_err(session, LIBSSH2_ERROR_PROTO,
                               "Could not alloc IV part");
                goto out;
            }
        }

        memcpy(key_part, key, keylen);
        if(iv_part)
            memcpy(iv_part, key + keylen, ivlen);

        /* Initialize the decryption */
        if(method->init(session, method, iv_part, &free_iv, key_part,
                        &free_secret, 0, 1, &abstract)) {
            ret = LIBSSH2_ERROR_DECRYPT;
            goto out;
        }

        /* Do the actual decryption */
        if((decrypted.len % blocksize) != 0) {
            method->dtor(session, &abstract);
            ret = LIBSSH2_ERROR_DECRYPT;
            goto out;
        }

        if(method->flags & SSH2_CRYPT_FLAG_REQUIRES_FULL_PACKET) {
            if(!ssh2_check_length(&decoded, method->auth_len)) {
                ret = ssh2_err(session, LIBSSH2_ERROR_PROTO,
                               "OpenSSH key full packet auth tag missing");
                method->dtor(session, &abstract);
                goto out;
            }
            if(method->crypt(session, 0, decrypted.data,
                             decrypted.len, &abstract, MIDDLE_BLOCK)) {
                ret = ssh2_err(session, LIBSSH2_ERROR_DECRYPT,
                               "OpenSSH key full packet decrypt failed");
                method->dtor(session, &abstract);
                goto out;
            }
        }
        else {
            while((size_t)len_decrypted <= decrypted.len - blocksize) {
                /* We always pass MIDDLE_BLOCK here because OpenSSH Key Files
                 * do not use AAD to authenticate the length.
                 * Furthermore, the authentication tag is appended after the
                 * encrypted key, and the length of the authentication tag is
                 * not included in the key length, so we check it after the
                 * loop.
                 */
                if(method->crypt(session, 0, decrypted.data + len_decrypted,
                                 blocksize, &abstract, MIDDLE_BLOCK)) {
                    ret = ssh2_err(session, LIBSSH2_ERROR_DECRYPT,
                                   "OpenSSH key decrypt failed");
                    method->dtor(session, &abstract);
                    goto out;
                }

                len_decrypted += blocksize;
            }

            /* No padding */

            /* for the AES-GCM methods, the 16-byte authentication tag is
             * appended to the encrypted key */
            if(!strcmp(method->name, "aes256-gcm@openssh.com") ||
               !strcmp(method->name, "aes128-gcm@openssh.com")) {
                if(!ssh2_check_length(&decoded, 16)) {
                    ret = ssh2_err(session, LIBSSH2_ERROR_PROTO,
                                   "GCM auth tag missing");
                    method->dtor(session, &abstract);
                    goto out;
                }
                if(method->crypt(session, 0, decoded.dataptr,
                                 16, &abstract, LAST_BLOCK)) {
                    ret = ssh2_err(session, LIBSSH2_ERROR_DECRYPT,
                                   "GCM auth tag invalid");
                    method->dtor(session, &abstract);
                    goto out;
                }
                decoded.dataptr += 16;
            }
        }

        method->dtor(session, &abstract);
    }

    /* Check random bytes match */

    if(ssh2_get_u32(&decrypted, &check1) != 0 ||
       ssh2_get_u32(&decrypted, &check2) != 0 ||
       check1 != check2) {
        ssh2_err(session, LIBSSH2_ERROR_PROTO,
                 "Private key unpack failed (correct password?)");
        ret = LIBSSH2_ERROR_KEYFILE_AUTH_FAILED;
        goto out;
    }

    if(decrypted_buf) {
        /* copy data to out-going buffer */
        struct string_buf *out_buf = ssh2_string_buf_new(session);
        if(!out_buf) {
            ret = ssh2_err(session, LIBSSH2_ERROR_ALLOC,
                           "Unable to allocate memory for decrypted struct");
            goto out;
        }

        /* Allocate one extra (zeroed) byte so the buffer is null-terminated.
           Some parsers rely on this. */
        out_buf->data = SSH2_CALLOC(session, decrypted.len + 1);
        if(!out_buf->data) {
            ret = ssh2_err(session, LIBSSH2_ERROR_ALLOC,
                           "Unable to allocate memory for decrypted struct");
            ssh2_string_buf_free(session, out_buf);
            goto out;
        }
        memcpy(out_buf->data, decrypted.data, decrypted.len);
        out_buf->dataptr = out_buf->data +
            (decrypted.dataptr - decrypted.data);
        out_buf->len = decrypted.len;

        *decrypted_buf = out_buf;
    }

out:

    ssh2_zero_free(session, key, total_len);
    ssh2_zero_free(session, key_part, keylen);
    ssh2_zero_free(session, iv_part, ivlen);
    ssh2_zero_free(session, f, f_len);

    return ret;
}

int ssh2_openssh_pem_parse(LIBSSH2_SESSION *session,
                           const char *filename,
                           const char *blob, size_t blob_len,
                           const char *passphrase,
                           struct string_buf **decrypted_buf)
{
    char line[LINE_SIZE];
    char *b64data = NULL;
    size_t b64datalen = 0;
    size_t off = 0;
    char *filedata = NULL;
    size_t filedata_len = 0;
    int ret;

    if(decrypted_buf)
        *decrypted_buf = NULL;

    if(!filename && (!blob || !blob_len))
        return ssh2_err(session, LIBSSH2_ERROR_PROTO,
                        "Error parsing PEM: filename/blob missing");

    if(filename) {
        ret = ssh2_file_to_blob(session, filename, &filedata, &filedata_len);
        if(ret)
            goto out;
        blob = filedata;
        blob_len = filedata_len;
    }

    do {

        *line = '\0';

        if(off >= blob_len) {
            ret = ssh2_err(session, LIBSSH2_ERROR_PROTO,
                           "Error parsing PEM: OpenSSH header not found");
            goto out;
        }

        if(pem_readline(line, sizeof(line), blob, blob_len, &off)) {
            ret = -1;
            goto out;
        }
    } while(strcmp(line, OPENSSH_PRIVKEY_HEADER));

    *line = '\0';

    do {
        if(*line) {
            char *tmp;
            size_t linelen;

            linelen = strlen(line);
            tmp = SSH2_REALLOC(session, b64data, b64datalen + linelen);
            if(!tmp) {
                ret = ssh2_err(session, LIBSSH2_ERROR_ALLOC,
                               "Unable to allocate memory for PEM parsing");
                goto out;
            }
            memcpy(tmp + b64datalen, line, linelen);
            b64data = tmp;
            b64datalen += linelen;
        }

        *line = '\0';

        if(off >= blob_len) {
            ret = ssh2_err(session, LIBSSH2_ERROR_PROTO,
                           "Error parsing PEM: offset out of bounds");
            goto out;
        }

        if(pem_readline(line, sizeof(line), blob, blob_len, &off)) {
            ret = -1;
            goto out;
        }
    } while(strcmp(line, OPENSSH_PRIVKEY_FOOTER));

    if(!b64data) {
        ret = ssh2_err(session, LIBSSH2_ERROR_PROTO,
                       "Error parsing PEM: base 64 data missing");
        goto out;
    }

    ret = pem_parse_data_openssh(session, passphrase,
                                 b64data, b64datalen, decrypted_buf);

out:

    ssh2_zero_free(session, filedata, filedata_len + 1);
    ssh2_zero_free(session, b64data, b64datalen);

    return ret;
}

static int pem_read_asn1_length(const unsigned char *data,
                                size_t datalen, size_t *len)
{
    unsigned int lenlen;
    int nextpos;

    if(datalen < 1)
        return -1;
    *len = data[0];

    if(*len >= 0x80) {
        lenlen = *len & 0x7F;
        /* 0x80 is the indefinite form and carries no length octets */
        if(lenlen < 1 || 1 + lenlen > datalen)
            return -1;
        *len = data[1];
        if(lenlen > 1) {
            *len <<= 8;
            if(2 + lenlen > datalen)
                return -1;
            *len |= data[2];
        }
    }
    else
        lenlen = 0;

    nextpos = 1 + lenlen;
    if(lenlen > 2 || 1 + lenlen + *len > datalen)
        return -1;

    return nextpos;
}

int ssh2_pem_decode_sequence(unsigned char **data, size_t *datalen)
{
    size_t len;
    int lenlen;

    if(*datalen < 1)
        return -1;

    if((*data)[0] != '\x30')
        return -1;

    (*data)++;
    (*datalen)--;

    lenlen = pem_read_asn1_length(*data, *datalen, &len);
    if(lenlen < 0 || lenlen + len != *datalen)
        return -1;

    *data += lenlen;
    *datalen -= lenlen;

    return 0;
}

int ssh2_pem_decode_integer(unsigned char **data, size_t *datalen,
                            unsigned char **i, unsigned int *ilen)
{
    size_t len;
    int lenlen;

    if(*datalen < 1)
        return -1;

    if((*data)[0] != '\x02')
        return -1;

    (*data)++;
    (*datalen)--;

    lenlen = pem_read_asn1_length(*data, *datalen, &len);
    if(lenlen < 0 || lenlen + len > *datalen)
        return -1;

    *data += lenlen;
    *datalen -= lenlen;

    *i = *data;
    *ilen = (unsigned int)len;

    *data += len;
    *datalen -= len;

    return 0;
}

#if LIBSSH2_ECDSA
/*
 * returns 0 for success, key curve type that maps to ssh2_curve_type
 */
int ssh2_pem_ecdsa_curve_type_from_name(const char *name, size_t name_len,
                                        ssh2_curve_type *out_curve)
{
    ssh2_curve_type curve;

    if(SSH2_IS_LITERAL(name, name_len, "ecdsa-sha2-nistp256"))
        curve = SSH2_EC_CURVE_NISTP256;
    else if(SSH2_IS_LITERAL(name, name_len, "ecdsa-sha2-nistp384"))
        curve = SSH2_EC_CURVE_NISTP384;
    else if(SSH2_IS_LITERAL(name, name_len, "ecdsa-sha2-nistp521"))
        curve = SSH2_EC_CURVE_NISTP521;
    else
        return -1;

    if(out_curve)
        *out_curve = curve;

    return 0;
}
#endif
