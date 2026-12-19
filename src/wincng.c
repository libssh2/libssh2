/*
 * Copyright (C) Marc Hoersken <info@marc-hoersken.de>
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

#ifdef LIBSSH2_WINCNG

/* required for cross-compilation against the w64 mingw-runtime package */
#if defined(_WIN32_WINNT) && _WIN32_WINNT < 0x0600
#undef _WIN32_WINNT
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0600
#endif

#ifdef _MSC_VER
#pragma comment(lib, "bcrypt.lib")
#if LIBSSH2_RSA || LIBSSH2_DSA
#pragma comment(lib, "crypt32.lib")
#endif
#endif

#include <windows.h>
#if LIBSSH2_RSA || LIBSSH2_DSA
#include <wincrypt.h>  /* for CryptDecodeObjectEx() */
#endif
#include <bcrypt.h>

#include <stdlib.h>

#ifndef STATUS_INVALID_PARAMETER
#define STATUS_INVALID_PARAMETER ((NTSTATUS)0xC000000D)
#endif

#if LIBSSH2_ECDSA
/* Define these manually to avoid including <ntstatus.h> and thus
   clashing with <windows.h> symbols. */
#ifndef STATUS_INVALID_SIGNATURE
#define STATUS_INVALID_SIGNATURE ((NTSTATUS)0xC000A000)
#endif
#endif

#ifndef STATUS_NOT_SUPPORTED
#define STATUS_NOT_SUPPORTED ((NTSTATUS)0xC00000BB)
#endif

/*******************************************************************/
/*
 * Windows CNG backend: Missing definitions (for mingw-w64 and MS SDK)
 */

/* Offered by mingw-w64 9+, MS SDK 10.0.14393.0/VS2015-u3+ */
#ifndef BCRYPT_KDF_RAW_SECRET
#define BCRYPT_KDF_RAW_SECRET L"TRUNCATE"
#endif

/* Offered by mingw-w64 3+, MS SDK 8.0/~VS2012+ */
#ifndef BCRYPT_MESSAGE_BLOCK_LENGTH
#define BCRYPT_MESSAGE_BLOCK_LENGTH L"MessageBlockLength"
#endif

#if defined(_MSC_VER) && _MSC_VER < 1700
/* Workaround for warning C4306:
   'type cast' : conversion from 'int' to 'LPCSTR' of greater size */
#undef X509_SEQUENCE_OF_ANY
#undef X509_MULTI_BYTE_UINT
#undef PKCS_RSA_PRIVATE_KEY
#define X509_SEQUENCE_OF_ANY ((LPCSTR)(size_t)34)
#define X509_MULTI_BYTE_UINT ((LPCSTR)(size_t)38)
#define PKCS_RSA_PRIVATE_KEY ((LPCSTR)(size_t)43)
#endif

static void wcng_zero_free(void *buf, size_t len)
{
    if(!buf)
        return;

    if(len)
        ssh2_explicit_zero(buf, len);

    free(buf);
}

/* Copy a big endian set of bits from src to dest.
 * if the size of src is smaller than dest then pad the "left" (MSB)
 * end with zeroes and copy the bits into the "right" (LSB) end. */
static void wcng_memcpy_with_be_padding(unsigned char *dest,
                                        size_t dest_len,
                                        const unsigned char *src,
                                        size_t src_len)
{
    if(dest_len > src_len)
        memset(dest, 0, dest_len - src_len);

    memcpy((dest + dest_len) - src_len, src, src_len);
}

/*******************************************************************/
/*
 * Windows CNG backend: BigNumber functions
 */

ssh2_bn *ssh2_bn_init(void)
{
    ssh2_bn *bignum = malloc(sizeof(ssh2_bn));
    if(bignum) {
        bignum->bignum = NULL;
        bignum->length = 0;
    }

    return bignum;
}

static int wcng_bn_resize(ssh2_bn *bn, size_t length)
{
    unsigned char *bignum;

    if(!bn)
        return -1;

    if(length == bn->length)
        return 0;

    if(bn->bignum && bn->length > 0 && length < bn->length)
        ssh2_explicit_zero(bn->bignum + length, bn->length - length);

    bignum = realloc(bn->bignum, length);
    if(!bignum)
        return -1;

    bn->bignum = bignum;
    bn->length = length;

    return 0;
}

static int wcng_bn_random(ssh2_bn *rnd, int bits, int top, int bottom)
{
    unsigned char *bignum;
    size_t length;

    if(!rnd || bits <= 0)
        return -1;

    length = (bits + 7) / 8;
    if(wcng_bn_resize(rnd, length))
        return -1;

    bignum = rnd->bignum;

    if(!bignum)
        return -1;

    if(ssh2_random(bignum, length))
        return -1;

    /* calculate significant bits in most significant byte */
    bits %= 8;
    if(bits == 0)
        bits = 8;

    /* fill most significant byte with zero padding */
    bignum[0] &= (unsigned char)((1 << bits) - 1);

    /* set most significant bits in most significant byte */
    if(top == 0)
        bignum[0] |= (unsigned char)(1 << (bits - 1));
    else if(top == 1)
        bignum[0] |= (unsigned char)(3 << (bits - 2));

    /* make odd by setting first bit in least significant byte */
    if(bottom)
        bignum[length - 1] |= 1;

    return 0;
}

static int wcng_bn_mod_exp(ssh2_bn *r, const ssh2_bn *a, const ssh2_bn *p,
                           const ssh2_bn *m)
{
    BCRYPT_KEY_HANDLE hKey;
    BCRYPT_RSAKEY_BLOB *rsakey;
    unsigned char *bignum;
    size_t keylen;
    ULONG offset, length;
    NTSTATUS ret;

    if(!r || !a || !p || !m)
        return -1;

    offset = sizeof(BCRYPT_RSAKEY_BLOB);
    keylen = offset + p->length + m->length;

    rsakey = malloc(keylen);
    if(!rsakey)
        return -1;

    /* https://learn.microsoft.com/windows/win32/api/bcrypt/ns-bcrypt-bcrypt_rsakey_blob */
    rsakey->Magic = BCRYPT_RSAPUBLIC_MAGIC;
    rsakey->BitLength = (ULONG)(m->length * 8);
    rsakey->cbPublicExp = (ULONG)p->length;
    rsakey->cbModulus = (ULONG)m->length;
    rsakey->cbPrime1 = 0;
    rsakey->cbPrime2 = 0;

    memcpy((unsigned char *)rsakey + offset, p->bignum, p->length);
    offset += (ULONG)p->length;

    memcpy((unsigned char *)rsakey + offset, m->bignum, m->length);
    offset = 0;

    ret = BCryptImportKeyPair(ssh2_wcng.hAlgRSA, NULL, BCRYPT_RSAPUBLIC_BLOB,
                              &hKey, (PUCHAR)rsakey, (ULONG)keylen, 0);
    if(BCRYPT_SUCCESS(ret)) {
        ret = BCryptEncrypt(hKey, a->bignum, (ULONG)a->length, NULL, NULL, 0,
                            NULL, 0, &length, BCRYPT_PAD_NONE);
        if(BCRYPT_SUCCESS(ret)) {
            if(!wcng_bn_resize(r, length)) {
                length = max((ULONG)a->length, length);
                bignum = malloc(length);
                if(bignum) {
                    wcng_memcpy_with_be_padding(bignum, length,
                                                a->bignum, (ULONG)a->length);

                    ret = BCryptEncrypt(hKey, bignum, length, NULL, NULL, 0,
                                        r->bignum, (ULONG)r->length, &offset,
                                        BCRYPT_PAD_NONE);
                    wcng_zero_free(bignum, length);
                    if(BCRYPT_SUCCESS(ret) &&
                        (!offset || wcng_bn_resize(r, offset)))
                    ret = (NTSTATUS)STATUS_NO_MEMORY;
                }
                else
                    ret = (NTSTATUS)STATUS_NO_MEMORY;
            }
            else
                ret = (NTSTATUS)STATUS_NO_MEMORY;
        }

        BCryptDestroyKey(hKey);
    }

    wcng_zero_free(rsakey, keylen);

    return BCRYPT_SUCCESS(ret) ? 0 : -1;
}

int ssh2_bn_set_word(ssh2_bn *bn, uint32_t word)
{
    size_t offset, number, bits, length;

    if(!bn)
        return -1;

    bits = 0;
    number = word;
    while(number >>= 1)
        bits++;
    bits++;

    length = (bits + 7) / 8;
    if(wcng_bn_resize(bn, length))
        return -1;

    for(offset = 0; offset < length; offset++)
        bn->bignum[offset] = (word >> (offset * 8)) & 0xff;

    return 0;
}

size_t ssh2_bn_bits(const ssh2_bn *bn)
{
    unsigned char number;
    size_t offset, length, bits;

    if(!bn || !bn->bignum || !bn->length)
        return 0;

    offset = 0;
    length = bn->length - 1;
    while(!bn->bignum[offset] && offset < length)
        offset++;

    bits = (length - offset) * 8;
    number = bn->bignum[offset];
    while(number >>= 1)
        bits++;
    bits++;

    return bits;
}

static void wcng_bn_normalize(ssh2_bn *bn)
{
    size_t offset = 0;

    if(!bn || !bn->bignum || !bn->length)
        return;

    while(!bn->bignum[offset] && offset + 1 < bn->length)
        offset++;

    if(offset > 0) {
        memmove(bn->bignum, bn->bignum + offset, bn->length - offset);
        ssh2_explicit_zero(bn->bignum + bn->length - offset, offset);
        bn->length -= offset;
    }
}

int ssh2_bn_from_bin(ssh2_bn **bn, const unsigned char *bin, size_t len)
{
    if(!bn || !bin || !len)
        return -1;

    if(!*bn) {
        *bn = ssh2_bn_init();
        if(!*bn)
            return -1;
    }

    if(wcng_bn_resize(*bn, len))
        return -1;

    memcpy((*bn)->bignum, bin, len);
    wcng_bn_normalize(*bn);
    return 0;
}

int ssh2_bn_to_bin(const ssh2_bn *bn, unsigned char *bin)
{
    if(bin && bn && bn->bignum && bn->length > 0) {
        memcpy(bin, bn->bignum, bn->length);
        return 0;
    }

    return -1;
}

void ssh2_bn_free(ssh2_bn *bn)
{
    if(bn) {
        if(bn->bignum) {
            wcng_zero_free(bn->bignum, bn->length);
            bn->bignum = NULL;
        }
        bn->length = 0;
        wcng_zero_free(bn, sizeof(ssh2_bn));
    }
}

/*******************************************************************/
/*
 * Windows CNG backend: ECDSA-specific declarations.
 */
#if LIBSSH2_ECDSA

typedef enum {
    WCNG_ECC_KEYTYPE_ECDSA = 0,
    WCNG_ECC_KEYTYPE_ECDH = 1,
} wcng_ecc_keytype;

struct ecdsa_algorithm {
    const char *name;               /* Algorithm name */
    ULONG key_length;               /* Key length, in bits */
    ULONG point_length;             /* Length of each point, in bytes */
    LPCWSTR provider[2];            /* Name of CNG algorithm provider,
                                       indexed by wcng_ecc_keytype */
    ULONG public_import_magic[2];   /* Magic for public key import,
                                       indexed by wcng_ecc_keytype */
    ULONG private_import_magic[2];  /* Magic for private key import,
                                       indexed by wcng_ecc_keytype */
};

/* Supported algorithms, indexed by ssh2_curve_type */
static const struct ecdsa_algorithm wcng_ecdsa_algs[] = {
    {
        "ecdsa-sha2-nistp256",
        256,
        256 / 8,
        { BCRYPT_ECDSA_P256_ALGORITHM, BCRYPT_ECDH_P256_ALGORITHM },
        { BCRYPT_ECDSA_PUBLIC_P256_MAGIC, BCRYPT_ECDH_PUBLIC_P256_MAGIC },
        { BCRYPT_ECDSA_PRIVATE_P256_MAGIC, BCRYPT_ECDH_PRIVATE_P256_MAGIC }
    },
    {
        "ecdsa-sha2-nistp384",
        384,
        384 / 8,
        { BCRYPT_ECDSA_P384_ALGORITHM, BCRYPT_ECDH_P384_ALGORITHM },
        { BCRYPT_ECDSA_PUBLIC_P384_MAGIC, BCRYPT_ECDH_PUBLIC_P384_MAGIC },
        { BCRYPT_ECDSA_PRIVATE_P384_MAGIC, BCRYPT_ECDH_PRIVATE_P384_MAGIC }
    },
    {
        "ecdsa-sha2-nistp521",
        521,
        ((521 + 7) & ~7) / 8,
        { BCRYPT_ECDSA_P521_ALGORITHM, BCRYPT_ECDH_P521_ALGORITHM },
        { BCRYPT_ECDSA_PUBLIC_P521_MAGIC, BCRYPT_ECDH_PUBLIC_P521_MAGIC },
        { BCRYPT_ECDSA_PRIVATE_P521_MAGIC, BCRYPT_ECDH_PRIVATE_P521_MAGIC }
    },
};

/* An encoded point */
struct ecdsa_point {
    ssh2_curve_type curve;

    const unsigned char *x;
    ULONG x_len;

    const unsigned char *y;
    ULONG y_len;
};

#endif

/*******************************************************************/
/*
 * Windows CNG backend: Generic functions
 */

struct wcng_ctx ssh2_wcng;

void ssh2_crypto_init(void)
{
    int ret;

#if LIBSSH2_ECDSA
    unsigned int curve;
#endif

    memset(&ssh2_wcng, 0, sizeof(ssh2_wcng));

    ret = BCryptOpenAlgorithmProvider(&ssh2_wcng.hAlgRNG,
                                      BCRYPT_RNG_ALGORITHM, NULL, 0);
    if(!BCRYPT_SUCCESS(ret))
        ssh2_wcng.hAlgRNG = NULL;

#if LIBSSH2_MD5 || LIBSSH2_MD5_PEM
    ret = BCryptOpenAlgorithmProvider(&ssh2_wcng.hAlgHashMD5,
                                      BCRYPT_MD5_ALGORITHM, NULL, 0);
    if(!BCRYPT_SUCCESS(ret))
        ssh2_wcng.hAlgHashMD5 = NULL;
#endif
    ret = BCryptOpenAlgorithmProvider(&ssh2_wcng.hAlgHashSHA1,
                                      BCRYPT_SHA1_ALGORITHM, NULL, 0);
    if(!BCRYPT_SUCCESS(ret))
        ssh2_wcng.hAlgHashSHA1 = NULL;
    ret = BCryptOpenAlgorithmProvider(&ssh2_wcng.hAlgHashSHA256,
                                      BCRYPT_SHA256_ALGORITHM, NULL, 0);
    if(!BCRYPT_SUCCESS(ret))
        ssh2_wcng.hAlgHashSHA256 = NULL;
    ret = BCryptOpenAlgorithmProvider(&ssh2_wcng.hAlgHashSHA384,
                                      BCRYPT_SHA384_ALGORITHM, NULL, 0);
    if(!BCRYPT_SUCCESS(ret))
        ssh2_wcng.hAlgHashSHA384 = NULL;
    ret = BCryptOpenAlgorithmProvider(&ssh2_wcng.hAlgHashSHA512,
                                      BCRYPT_SHA512_ALGORITHM, NULL, 0);
    if(!BCRYPT_SUCCESS(ret))
        ssh2_wcng.hAlgHashSHA512 = NULL;
#if LIBSSH2_MD5
    ret = BCryptOpenAlgorithmProvider(&ssh2_wcng.hAlgHmacMD5,
                                      BCRYPT_MD5_ALGORITHM, NULL,
                                      BCRYPT_ALG_HANDLE_HMAC_FLAG);
    if(!BCRYPT_SUCCESS(ret))
        ssh2_wcng.hAlgHmacMD5 = NULL;
#endif
    ret = BCryptOpenAlgorithmProvider(&ssh2_wcng.hAlgHmacSHA1,
                                      BCRYPT_SHA1_ALGORITHM, NULL,
                                      BCRYPT_ALG_HANDLE_HMAC_FLAG);
    if(!BCRYPT_SUCCESS(ret))
        ssh2_wcng.hAlgHmacSHA1 = NULL;
    ret = BCryptOpenAlgorithmProvider(&ssh2_wcng.hAlgHmacSHA256,
                                      BCRYPT_SHA256_ALGORITHM, NULL,
                                      BCRYPT_ALG_HANDLE_HMAC_FLAG);
    if(!BCRYPT_SUCCESS(ret))
        ssh2_wcng.hAlgHmacSHA256 = NULL;
    ret = BCryptOpenAlgorithmProvider(&ssh2_wcng.hAlgHmacSHA384,
                                      BCRYPT_SHA384_ALGORITHM, NULL,
                                      BCRYPT_ALG_HANDLE_HMAC_FLAG);
    if(!BCRYPT_SUCCESS(ret))
        ssh2_wcng.hAlgHmacSHA384 = NULL;
    ret = BCryptOpenAlgorithmProvider(&ssh2_wcng.hAlgHmacSHA512,
                                      BCRYPT_SHA512_ALGORITHM, NULL,
                                      BCRYPT_ALG_HANDLE_HMAC_FLAG);
    if(!BCRYPT_SUCCESS(ret))
        ssh2_wcng.hAlgHmacSHA512 = NULL;

    ret = BCryptOpenAlgorithmProvider(&ssh2_wcng.hAlgRSA,
                                      BCRYPT_RSA_ALGORITHM, NULL, 0);
    if(!BCRYPT_SUCCESS(ret))
        ssh2_wcng.hAlgRSA = NULL;
#if LIBSSH2_DSA
    ret = BCryptOpenAlgorithmProvider(&ssh2_wcng.hAlgDSA,
                                      BCRYPT_DSA_ALGORITHM, NULL, 0);
    if(!BCRYPT_SUCCESS(ret))
        ssh2_wcng.hAlgDSA = NULL;
#endif
    ret = BCryptOpenAlgorithmProvider(&ssh2_wcng.hAlgAES_CBC,
                                      BCRYPT_AES_ALGORITHM, NULL, 0);
    if(!BCRYPT_SUCCESS(ret))
        ssh2_wcng.hAlgAES_CBC = NULL;
    else {
        ret = BCryptSetProperty(ssh2_wcng.hAlgAES_CBC,
                                BCRYPT_CHAINING_MODE,
                                (PBYTE)SSH2_UNCONST(BCRYPT_CHAIN_MODE_CBC),
                                sizeof(BCRYPT_CHAIN_MODE_CBC), 0);
        if(!BCRYPT_SUCCESS(ret)) {
            (void)BCryptCloseAlgorithmProvider(ssh2_wcng.hAlgAES_CBC, 0);
            ssh2_wcng.hAlgAES_CBC = NULL;
        }
    }

    ret = BCryptOpenAlgorithmProvider(&ssh2_wcng.hAlgAES_ECB,
                                      BCRYPT_AES_ALGORITHM, NULL, 0);
    if(!BCRYPT_SUCCESS(ret))
        ssh2_wcng.hAlgAES_ECB = NULL;
    else {
        ret = BCryptSetProperty(ssh2_wcng.hAlgAES_ECB,
                                BCRYPT_CHAINING_MODE,
                                (PBYTE)SSH2_UNCONST(BCRYPT_CHAIN_MODE_ECB),
                                sizeof(BCRYPT_CHAIN_MODE_ECB), 0);
        if(!BCRYPT_SUCCESS(ret)) {
            (void)BCryptCloseAlgorithmProvider(ssh2_wcng.hAlgAES_ECB, 0);
            ssh2_wcng.hAlgAES_ECB = NULL;
        }
    }
#if LIBSSH2_RC4
    ret = BCryptOpenAlgorithmProvider(&ssh2_wcng.hAlgRC4_NA,
                                      BCRYPT_RC4_ALGORITHM, NULL, 0);
    if(!BCRYPT_SUCCESS(ret))
        ssh2_wcng.hAlgRC4_NA = NULL;
    else {
        ret = BCryptSetProperty(ssh2_wcng.hAlgRC4_NA,
                                BCRYPT_CHAINING_MODE,
                                (PBYTE)SSH2_UNCONST(BCRYPT_CHAIN_MODE_NA),
                                sizeof(BCRYPT_CHAIN_MODE_NA), 0);
        if(!BCRYPT_SUCCESS(ret)) {
            (void)BCryptCloseAlgorithmProvider(ssh2_wcng.hAlgRC4_NA, 0);
            ssh2_wcng.hAlgRC4_NA = NULL;
        }
    }
#endif
#if LIBSSH2_3DES
    ret = BCryptOpenAlgorithmProvider(&ssh2_wcng.hAlg3DES_CBC,
                                      BCRYPT_3DES_ALGORITHM, NULL, 0);
    if(!BCRYPT_SUCCESS(ret))
        ssh2_wcng.hAlg3DES_CBC = NULL;
    else {
        ret = BCryptSetProperty(ssh2_wcng.hAlg3DES_CBC,
                                BCRYPT_CHAINING_MODE,
                                (PBYTE)SSH2_UNCONST(BCRYPT_CHAIN_MODE_CBC),
                                sizeof(BCRYPT_CHAIN_MODE_CBC), 0);
        if(!BCRYPT_SUCCESS(ret)) {
            (void)BCryptCloseAlgorithmProvider(ssh2_wcng.hAlg3DES_CBC, 0);
            ssh2_wcng.hAlg3DES_CBC = NULL;
        }
    }
#endif
    ret = BCryptOpenAlgorithmProvider(&ssh2_wcng.hAlgDH,
                                      BCRYPT_DH_ALGORITHM, NULL, 0);
    if(!BCRYPT_SUCCESS(ret))
        ssh2_wcng.hAlgDH = NULL;

#if LIBSSH2_ECDSA
    for(curve = 0; curve < SSH2_ARRAYSIZE(wcng_ecdsa_algs); curve++) {
        BCRYPT_ALG_HANDLE alg_handle_ecdsa;
        BCRYPT_ALG_HANDLE alg_handle_ecdh;

        ret = BCryptOpenAlgorithmProvider(
                &alg_handle_ecdsa,
                wcng_ecdsa_algs[curve].provider[WCNG_ECC_KEYTYPE_ECDSA],
                NULL,
                0);
        if(BCRYPT_SUCCESS(ret))
            ssh2_wcng.hAlgECDSA[curve] = alg_handle_ecdsa;

        ret = BCryptOpenAlgorithmProvider(
                &alg_handle_ecdh,
                wcng_ecdsa_algs[curve].provider[WCNG_ECC_KEYTYPE_ECDH],
                NULL,
                0);
        if(BCRYPT_SUCCESS(ret))
            ssh2_wcng.hAlgECDH[curve] = alg_handle_ecdh;
    }
#endif
}

void ssh2_crypto_exit(void)
{
#if LIBSSH2_ECDSA
    unsigned int curve;
#endif

    if(ssh2_wcng.hAlgRNG)
        (void)BCryptCloseAlgorithmProvider(ssh2_wcng.hAlgRNG, 0);
#if LIBSSH2_MD5 || LIBSSH2_MD5_PEM
    if(ssh2_wcng.hAlgHashMD5)
        (void)BCryptCloseAlgorithmProvider(ssh2_wcng.hAlgHashMD5, 0);
#endif
    if(ssh2_wcng.hAlgHashSHA1)
        (void)BCryptCloseAlgorithmProvider(ssh2_wcng.hAlgHashSHA1, 0);
    if(ssh2_wcng.hAlgHashSHA256)
        (void)BCryptCloseAlgorithmProvider(ssh2_wcng.hAlgHashSHA256, 0);
    if(ssh2_wcng.hAlgHashSHA384)
        (void)BCryptCloseAlgorithmProvider(ssh2_wcng.hAlgHashSHA384, 0);
    if(ssh2_wcng.hAlgHashSHA512)
        (void)BCryptCloseAlgorithmProvider(ssh2_wcng.hAlgHashSHA512, 0);
#if LIBSSH2_MD5
    if(ssh2_wcng.hAlgHmacMD5)
        (void)BCryptCloseAlgorithmProvider(ssh2_wcng.hAlgHmacMD5, 0);
#endif
    if(ssh2_wcng.hAlgHmacSHA1)
        (void)BCryptCloseAlgorithmProvider(ssh2_wcng.hAlgHmacSHA1, 0);
    if(ssh2_wcng.hAlgHmacSHA256)
        (void)BCryptCloseAlgorithmProvider(ssh2_wcng.hAlgHmacSHA256, 0);
    if(ssh2_wcng.hAlgHmacSHA384)
        (void)BCryptCloseAlgorithmProvider(ssh2_wcng.hAlgHmacSHA384, 0);
    if(ssh2_wcng.hAlgHmacSHA512)
        (void)BCryptCloseAlgorithmProvider(ssh2_wcng.hAlgHmacSHA512, 0);
    if(ssh2_wcng.hAlgRSA)
        (void)BCryptCloseAlgorithmProvider(ssh2_wcng.hAlgRSA, 0);
#if LIBSSH2_DSA
    if(ssh2_wcng.hAlgDSA)
        (void)BCryptCloseAlgorithmProvider(ssh2_wcng.hAlgDSA, 0);
#endif
    if(ssh2_wcng.hAlgAES_CBC)
        (void)BCryptCloseAlgorithmProvider(ssh2_wcng.hAlgAES_CBC, 0);
    if(ssh2_wcng.hAlgAES_ECB)
        (void)BCryptCloseAlgorithmProvider(ssh2_wcng.hAlgAES_ECB, 0);
#if LIBSSH2_RC4
    if(ssh2_wcng.hAlgRC4_NA)
        (void)BCryptCloseAlgorithmProvider(ssh2_wcng.hAlgRC4_NA, 0);
#endif
#if LIBSSH2_3DES
    if(ssh2_wcng.hAlg3DES_CBC)
        (void)BCryptCloseAlgorithmProvider(ssh2_wcng.hAlg3DES_CBC, 0);
#endif
    if(ssh2_wcng.hAlgDH)
        (void)BCryptCloseAlgorithmProvider(ssh2_wcng.hAlgDH, 0);

#if LIBSSH2_ECDSA
    for(curve = 0; curve < SSH2_ARRAYSIZE(wcng_ecdsa_algs); curve++) {
        if(ssh2_wcng.hAlgECDSA[curve])
            (void)BCryptCloseAlgorithmProvider(ssh2_wcng.hAlgECDSA[curve], 0);
        if(ssh2_wcng.hAlgECDH[curve])
            (void)BCryptCloseAlgorithmProvider(ssh2_wcng.hAlgECDH[curve], 0);
    }
#endif

    memset(&ssh2_wcng, 0, sizeof(ssh2_wcng));
}

int ssh2_random(unsigned char *buf, size_t len)
{
    int ret;

    if(len > ULONG_MAX)
        return -1;

    ret = BCryptGenRandom(ssh2_wcng.hAlgRNG, buf, (ULONG)len, 0);

    return BCRYPT_SUCCESS(ret) ? 0 : -1;
}

/*******************************************************************/
/*
 * Windows CNG backend: Hash functions
 */

static int ssh2_hash_init_low(ssh2_hash_ctx *ctx, ssh2_hash_alg alg,
                              unsigned char *key, ULONG key_len)
{
    BCRYPT_HASH_HANDLE hHash;
    unsigned char *pbHashObject;
    ULONG dwHashObject, dwHash, cbData;
    int ret;

    ret = BCryptGetProperty(alg, BCRYPT_HASH_LENGTH,
                            (unsigned char *)&dwHash,
                            sizeof(dwHash),
                            &cbData, 0);
    if(!BCRYPT_SUCCESS(ret))
        return 0;

    ret = BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH,
                            (unsigned char *)&dwHashObject,
                            sizeof(dwHashObject),
                            &cbData, 0);
    if(!BCRYPT_SUCCESS(ret))
        return 0;

    pbHashObject = malloc(dwHashObject);
    if(!pbHashObject)
        return 0;

    ret = BCryptCreateHash(alg, &hHash,
                           pbHashObject, dwHashObject,
                           key, key_len, 0);
    if(!BCRYPT_SUCCESS(ret)) {
        wcng_zero_free(pbHashObject, dwHashObject);
        return 0;
    }

    ctx->hHash = hHash;
    ctx->pbHashObject = pbHashObject;
    ctx->dwHashObject = dwHashObject;
    ctx->cbHash = dwHash;

    return 1;
}

int ssh2_hash_init(ssh2_hash_ctx *ctx, ssh2_hash_alg alg)
{
    return ssh2_hash_init_low(ctx, alg, NULL, 0);
}

int ssh2_hash_update(ssh2_hash_ctx *ctx, const void *input, size_t input_len)
{
    const BYTE *bytes = input;
    do {
        ULONG ilen = (ULONG)SSH2_MIN(input_len, ULONG_MAX);
        if(!BCRYPT_SUCCESS(BCryptHashData(ctx->hHash, SSH2_UNCONST(bytes),
                                          ilen, 0)))
            return 0;
        input_len -= ilen;
        bytes += ilen;
    } while(input_len);
    return 1;
}

int ssh2_hash_final(ssh2_hash_ctx *ctx, void *digest, size_t digest_len)
{
    int ret = 0;

    if(digest_len >= ctx->cbHash &&
       BCRYPT_SUCCESS(BCryptFinishHash(ctx->hHash, digest, ctx->cbHash, 0)))
        ret = 1;

    BCryptDestroyHash(ctx->hHash);
    ctx->hHash = NULL;

    wcng_zero_free(ctx->pbHashObject, ctx->dwHashObject);
    ctx->pbHashObject = NULL;
    ctx->dwHashObject = 0;
    ctx->cbHash = 0;

    return ret;
}

/*******************************************************************/
/*
 * Windows CNG backend: HMAC functions
 */

int ssh2_hmac_ctx_init(ssh2_hmac_ctx *ctx)
{
    memset(ctx, 0, sizeof(*ctx));
    return 1;
}

int ssh2_hmac_init(ssh2_hmac_ctx *ctx, ssh2_hmac_alg alg,
                   void *key, size_t key_len)
{
    return ssh2_hash_init_low(ctx, alg, key, (ULONG)key_len);
}

int ssh2_hmac_update(ssh2_hmac_ctx *ctx, const void *input, size_t input_len)
{
    return ssh2_hash_update(ctx, input, input_len);
}

int ssh2_hmac_final(ssh2_hmac_ctx *ctx, void *mac, size_t mac_len)
{
    return BCRYPT_SUCCESS(BCryptFinishHash(ctx->hHash,
                                           mac, (ULONG)mac_len, 0));
}

void ssh2_hmac_cleanup(ssh2_hmac_ctx *ctx)
{
    BCryptDestroyHash(ctx->hHash);
    ctx->hHash = NULL;

    wcng_zero_free(ctx->pbHashObject, ctx->dwHashObject);
    ctx->pbHashObject = NULL;
    ctx->dwHashObject = 0;
}

/*******************************************************************/
/*
 * Windows CNG backend: Key functions
 */

#if LIBSSH2_RSA || LIBSSH2_DSA
static int wcng_key_sha_verify(struct wcng_key_ctx *ctx,
                               LIBSSH2_SESSION *session,
                               ULONG hash_len,
                               const unsigned char *sig, ULONG sig_len,
                               const unsigned char *m, ULONG m_len,
                               ULONG flags)
{
    BCRYPT_PKCS1_PADDING_INFO paddingInfoPKCS1;
    ssh2_hash_alg hash_alg;
    void *pPaddingInfo;
    unsigned char *data, *hash;
    ULONG datalen;
    int ret;

#if LIBSSH2_RSA_SHA1 || LIBSSH2_DSA
    if(hash_len == SSH2_SHA1_DIG_LEN) {
        hash_alg = SSH2_SHA1_ALG;
        paddingInfoPKCS1.pszAlgId = BCRYPT_SHA1_ALGORITHM;
    }
    else
#endif
    if(hash_len == SSH2_SHA256_DIG_LEN) {
        hash_alg = SSH2_SHA256_ALG;
        paddingInfoPKCS1.pszAlgId = BCRYPT_SHA256_ALGORITHM;
    }
    else if(hash_len == SSH2_SHA384_DIG_LEN) {
        hash_alg = SSH2_SHA384_ALG;
        paddingInfoPKCS1.pszAlgId = BCRYPT_SHA384_ALGORITHM;
    }
    else if(hash_len == SSH2_SHA512_DIG_LEN) {
        hash_alg = SSH2_SHA512_ALG;
        paddingInfoPKCS1.pszAlgId = BCRYPT_SHA512_ALGORITHM;
    }
    else
        return -1;

    datalen = m_len;
    data = SSH2_ALLOC(session, datalen);
    if(!data)
        return -1;

    hash = SSH2_ALLOC(session, hash_len);
    if(!hash) {
        SSH2_FREE(session, data);
        return -1;
    }
    memcpy(data, m, datalen);

    ret = ssh2_hash(hash_alg, data, datalen, hash, hash_len);
    ssh2_zero_free(session, data, datalen);
    if(!ret) {
        ssh2_zero_free(session, hash, hash_len);
        return -1;
    }

    datalen = sig_len;
    data = SSH2_ALLOC(session, datalen);
    if(!data) {
        ssh2_zero_free(session, hash, hash_len);
        return -1;
    }

    if(flags & BCRYPT_PAD_PKCS1)
        pPaddingInfo = &paddingInfoPKCS1;
    else
        pPaddingInfo = NULL;

    memcpy(data, sig, datalen);

    ret = BCryptVerifySignature(ctx->hKey, pPaddingInfo,
                                hash, hash_len, data, datalen, flags);

    ssh2_zero_free(session, hash, hash_len);
    ssh2_zero_free(session, data, datalen);

    return BCRYPT_SUCCESS(ret) ? 0 : -1;
}

static int wcng_load_priv(LIBSSH2_SESSION *session,
                          const char *filename,
                          const char *privkeyblob, size_t privkeyblob_len,
                          const char *passphrase,
                          unsigned char **ppbEncoded, size_t *pcbEncoded,
                          int tryLoadRSA, int tryLoadDSA)
{
    int ret = -1;
    unsigned char *data = NULL;
    size_t datalen = 0;

#if LIBSSH2_RSA
    if(ret && tryLoadRSA)
        ret = ssh2_pem_parse(session, PEM_RSA_HEADER, PEM_RSA_FOOTER,
                             filename, privkeyblob, privkeyblob_len,
                             passphrase, &data, &datalen, NULL);
#else
    (void)tryLoadRSA;
#endif

#if LIBSSH2_DSA
    if(ret && tryLoadDSA)
        ret = ssh2_pem_parse(session, PEM_DSA_HEADER, PEM_DSA_FOOTER,
                             filename, privkeyblob, privkeyblob_len,
                             passphrase, &data, &datalen, NULL);
#else
    (void)tryLoadDSA;
#endif

    if(!ret) {
        *ppbEncoded = data;
        *pcbEncoded = datalen;
    }

    return ret;
}

static int wcng_asn_decode(LIBSSH2_SESSION *session,
                           const unsigned char *pbEncoded, DWORD cbEncoded,
                           LPCSTR lpszStructType,
                           unsigned char **ppbDecoded, DWORD *pcbDecoded)
{
    unsigned char *pbDecoded = NULL;
    DWORD cbDecoded = 0;
    int ret;

    ret = CryptDecodeObjectEx(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                              lpszStructType,
                              pbEncoded, cbEncoded, 0, NULL,
                              NULL, &cbDecoded);
    if(!ret)
        return -1;

    pbDecoded = SSH2_ALLOC(session, cbDecoded);
    if(!pbDecoded)
        return -1;

    ret = CryptDecodeObjectEx(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                              lpszStructType,
                              pbEncoded, cbEncoded, 0, NULL,
                              pbDecoded, &cbDecoded);
    if(!ret) {
        ssh2_zero_free(session, pbDecoded, cbDecoded);
        return -1;
    }

    *ppbDecoded = pbDecoded;
    *pcbDecoded = cbDecoded;

    return 0;
}

static int wcng_bn_ltob(LIBSSH2_SESSION *session,
                        const unsigned char *pbInput, DWORD cbInput,
                        unsigned char **ppbOutput, DWORD *pcbOutput)
{
    unsigned char *pbOutput;
    DWORD cbOutput, index, offset, length;

    *ppbOutput = NULL;
    *pcbOutput = 0;

    if(cbInput < 1)
        return 0;

    offset = 0;
    length = cbInput - 1;
    cbOutput = cbInput;
    if(pbInput[length] & (1 << 7)) {
        offset++;
        cbOutput += offset;
    }

    pbOutput = SSH2_ALLOC(session, cbOutput);
    if(!pbOutput)
        return -1;

    pbOutput[0] = 0;
    for(index = 0; (index + offset) < cbOutput && index < cbInput; index++)
        pbOutput[index + offset] = pbInput[length - index];

    *ppbOutput = pbOutput;
    *pcbOutput = cbOutput;

    return 0;
}

static int wcng_asn_decode_bn(LIBSSH2_SESSION *session,
                              const unsigned char *pbEncoded, DWORD cbEncoded,
                              unsigned char **ppbDecoded, DWORD *pcbDecoded)
{
    unsigned char *pbDecoded = NULL;
    PCRYPT_DATA_BLOB pbInteger;
    DWORD cbDecoded = 0, cbInteger;
    int ret;

    ret = wcng_asn_decode(session, pbEncoded, cbEncoded, X509_MULTI_BYTE_UINT,
                          (void *)&pbInteger, &cbInteger);
    if(!ret) {
        ret = wcng_bn_ltob(session,
                           pbInteger->pbData,
                           pbInteger->cbData,
                           &pbDecoded, &cbDecoded);
        if(!ret) {
            *ppbDecoded = pbDecoded;
            *pcbDecoded = cbDecoded;
        }
        ssh2_zero_free(session, pbInteger, cbInteger);
    }

    return ret;
}

static int wcng_asn_decode_bns(LIBSSH2_SESSION *session,
                               const unsigned char *pbEncoded,
                               DWORD cbEncoded,
                               unsigned char ***prpbDecoded,
                               DWORD **prcbDecoded,
                               DWORD *pcbCount)
{
    PCRYPT_DER_BLOB pBlob;
    unsigned char **rpbDecoded;
    PCRYPT_SEQUENCE_OF_ANY pbDecoded;
    DWORD cbDecoded, *rcbDecoded, index, length;
    int ret;

    ret = wcng_asn_decode(session, pbEncoded, cbEncoded, X509_SEQUENCE_OF_ANY,
                          (void *)&pbDecoded, &cbDecoded);
    if(!ret) {
        length = pbDecoded->cValue;

        rpbDecoded = SSH2_ALLOC(session, sizeof(PBYTE) * length);
        if(rpbDecoded) {
            rcbDecoded = SSH2_ALLOC(session, sizeof(DWORD) * length);
            if(rcbDecoded) {
                for(index = 0; index < length; index++) {
                    pBlob = &pbDecoded->rgValue[index];
                    ret = wcng_asn_decode_bn(session,
                                             pBlob->pbData,
                                             pBlob->cbData,
                                             &rpbDecoded[index],
                                             &rcbDecoded[index]);
                    if(ret)
                        break;
                }

                if(!ret) {
                    *prpbDecoded = rpbDecoded;
                    *prcbDecoded = rcbDecoded;
                    *pcbCount = length;
                }
                else {
                    for(length = 0; length < index; length++) {
                        ssh2_zero_free(session,
                                       rpbDecoded[length],
                                       rcbDecoded[length]);
                        rpbDecoded[length] = NULL;
                        rcbDecoded[length] = 0;
                    }
                    SSH2_FREE(session, rpbDecoded);
                    SSH2_FREE(session, rcbDecoded);
                }
            }
            else {
                SSH2_FREE(session, rpbDecoded);
                ret = -1;
            }
        }
        else
            ret = -1;

        ssh2_zero_free(session, pbDecoded, cbDecoded);
    }

    return ret;
}

static size_t wcng_bn_size(const unsigned char *bignum, size_t length)
{
    size_t offset;

    if(!bignum || length == 0)
        return 0;

    length--;

    offset = 0;
    while(!*(bignum + offset) && offset < length)
        offset++;

    length++;

    return length - offset;
}
#endif /* LIBSSH2_RSA || LIBSSH2_DSA */

#if LIBSSH2_ECDSA || LIBSSH2_RSA
static void wcng_strip_leading_zeros(const unsigned char **buf, size_t *len)
{
    while(*len > 0 && (*buf)[0] == 0x00) {
        (*buf)++;
        (*len)--;
    }
}
#endif

#if LIBSSH2_RSA
/*******************************************************************/
/*
 * Windows CNG backend: RSA functions
 */

int ssh2_rsa_new(ssh2_rsa_ctx **rsa, LIBSSH2_SESSION *session,
                 const unsigned char *edata, size_t elen,
                 const unsigned char *ndata, size_t nlen,
                 const unsigned char *ddata, size_t dlen,
                 const unsigned char *pdata, size_t plen,
                 const unsigned char *qdata, size_t qlen,
                 const unsigned char *e1data, size_t e1len,
                 const unsigned char *e2data, size_t e2len,
                 const unsigned char *coeffdata, size_t coefflen)
{
    BCRYPT_KEY_HANDLE hKey;
    BCRYPT_RSAKEY_BLOB *rsakey;
    LPCWSTR lpszBlobType;
    size_t keylen, offset, mlen, p1len = 0, p2len = 0;
    int ret;

    (void)session;

    mlen = max(wcng_bn_size(ndata, nlen),
               wcng_bn_size(ddata, dlen));
    offset = sizeof(BCRYPT_RSAKEY_BLOB);
    keylen = offset + elen + mlen;
    if(ddata && dlen > 0) {
        p1len = max(wcng_bn_size(pdata, plen),
                    wcng_bn_size(e1data, e1len));
        p2len = max(wcng_bn_size(qdata, qlen),
                    wcng_bn_size(e2data, e2len));
        keylen += p1len * 3 + p2len * 2 + mlen;
    }

    rsakey = SSH2_ALLOC(session, keylen);
    if(!rsakey)
        return -1;

    memset(rsakey, 0, keylen);

    /* https://learn.microsoft.com/windows/win32/api/bcrypt/ns-bcrypt-bcrypt_rsakey_blob */
    rsakey->BitLength = (ULONG)(mlen * 8);
    rsakey->cbPublicExp = (ULONG)elen;
    rsakey->cbModulus = (ULONG)mlen;

    memcpy((unsigned char *)rsakey + offset, edata, elen);
    offset += elen;

    if(nlen < mlen)
        memcpy((unsigned char *)rsakey + offset + mlen - nlen, ndata, nlen);
    else
        memcpy((unsigned char *)rsakey + offset, ndata + nlen - mlen, mlen);

    if(ddata && dlen > 0) {
        offset += mlen;

        if(plen < p1len)
            memcpy((unsigned char *)rsakey + offset + p1len - plen,
                    pdata, plen);
        else
            memcpy((unsigned char *)rsakey + offset,
                    pdata + plen - p1len, p1len);
        offset += p1len;

        if(qlen < p2len)
            memcpy((unsigned char *)rsakey + offset + p2len - qlen,
                qdata, qlen);
        else
            memcpy((unsigned char *)rsakey + offset,
                    qdata + qlen - p2len, p2len);
        offset += p2len;

        if(e1len < p1len)
            memcpy((unsigned char *)rsakey + offset + p1len - e1len,
                    e1data, e1len);
        else
            memcpy((unsigned char *)rsakey + offset,
                    e1data + e1len - p1len, p1len);
        offset += p1len;

        if(e2len < p2len)
            memcpy((unsigned char *)rsakey + offset + p2len - e2len,
                    e2data, e2len);
        else
            memcpy((unsigned char *)rsakey + offset,
                    e2data + e2len - p2len, p2len);
        offset += p2len;

        if(coefflen < p1len)
            memcpy((unsigned char *)rsakey + offset + p1len - coefflen,
                    coeffdata, coefflen);
        else
            memcpy((unsigned char *)rsakey + offset,
                        coeffdata + coefflen - p1len, p1len);
        offset += p1len;

        if(dlen < mlen)
            memcpy((unsigned char *)rsakey + offset + mlen - dlen,
                    ddata, dlen);
        else
            memcpy((unsigned char *)rsakey + offset,
                    ddata + dlen - mlen, mlen);

        lpszBlobType = BCRYPT_RSAFULLPRIVATE_BLOB;
        rsakey->Magic = BCRYPT_RSAFULLPRIVATE_MAGIC;
        rsakey->cbPrime1 = (ULONG)p1len;
        rsakey->cbPrime2 = (ULONG)p2len;
    }
    else {
        lpszBlobType = BCRYPT_RSAPUBLIC_BLOB;
        rsakey->Magic = BCRYPT_RSAPUBLIC_MAGIC;
        rsakey->cbPrime1 = 0;
        rsakey->cbPrime2 = 0;
    }

    ret = BCryptImportKeyPair(ssh2_wcng.hAlgRSA, NULL, lpszBlobType,
                              &hKey, (PUCHAR)rsakey, (ULONG)keylen, 0);
    if(!BCRYPT_SUCCESS(ret)) {
        ssh2_zero_free(session, rsakey, keylen);
        return -1;
    }

    *rsa = SSH2_ALLOC(session, sizeof(ssh2_rsa_ctx));
    if(!*rsa) {
        BCryptDestroyKey(hKey);
        ssh2_zero_free(session, rsakey, keylen);
        return -1;
    }

    (*rsa)->hKey = hKey;
    (*rsa)->pbKeyObject = rsakey;
    (*rsa)->cbKeyObject = (DWORD)keylen;

    return 0;
}

static int wcng_rsa_new_priv_parse(ssh2_rsa_ctx **rsa,
                                   LIBSSH2_SESSION *session,
                                   unsigned char *pbEncoded, size_t cbEncoded)
{
    BCRYPT_KEY_HANDLE hKey;
    unsigned char *pbStructInfo;
    DWORD cbStructInfo;
    int ret;

    (void)session;

    ret = wcng_asn_decode(session,
                          pbEncoded, (DWORD)cbEncoded, PKCS_RSA_PRIVATE_KEY,
                          &pbStructInfo, &cbStructInfo);
    ssh2_zero_free(session, pbEncoded, cbEncoded);
    if(ret)
        return -1;

    ret = BCryptImportKeyPair(ssh2_wcng.hAlgRSA, NULL, LEGACY_RSAPRIVATE_BLOB,
                              &hKey, pbStructInfo, cbStructInfo, 0);
    if(!BCRYPT_SUCCESS(ret)) {
        ssh2_zero_free(session, pbStructInfo, cbStructInfo);
        return -1;
    }

    *rsa = SSH2_ALLOC(session, sizeof(ssh2_rsa_ctx));
    if(!*rsa) {
        BCryptDestroyKey(hKey);
        ssh2_zero_free(session, pbStructInfo, cbStructInfo);
        return -1;
    }

    (*rsa)->hKey = hKey;
    (*rsa)->pbKeyObject = pbStructInfo;
    (*rsa)->cbKeyObject = cbStructInfo;

    return 0;
}

/* Format SSH wire public key blob for RSA:
   string("ssh-rsa") || mpint(e) || mpint(n) */
static int wcng_rsa_point_to_pubkey(LIBSSH2_SESSION *session,
                                    const unsigned char *e, size_t elen,
                                    const unsigned char *n, size_t nlen,
                                    char **method,
                                    unsigned char **pubkeydata,
                                    size_t *pubkeydata_len)
{
    unsigned char *out, *p;
    char *method_buf;
    size_t epad = (elen > 0 && (e[0] & 0x80)) ? 1 : 0;
    size_t npad = (nlen > 0 && (n[0] & 0x80)) ? 1 : 0;
    size_t total_len = (4 + 7) + (4 + epad + elen) + (4 + npad + nlen);

    method_buf = SSH2_ALLOC(session, 8);
    if(!method_buf)
        return ssh2_err(session, LIBSSH2_ERROR_ALLOC,
                        "Unable to allocate RSA method string");
    memcpy(method_buf, "ssh-rsa", 8);

    out = SSH2_ALLOC(session, total_len);
    if(!out) {
        SSH2_FREE(session, method_buf);
        return ssh2_err(session, LIBSSH2_ERROR_ALLOC,
                        "Unable to allocate RSA public key blob");
    }

    p = out;
    ssh2_store_str(&p, "ssh-rsa", 7);

    /* Store MPInt e (prepend 0x00 if MSB is set) */
    ssh2_htonu32(p, (uint32_t)(epad + elen));
    p += 4;
    if(epad)
        *p++ = 0x00;
    memcpy(p, e, elen);
    p += elen;

    /* Store MPInt n (prepend 0x00 if MSB is set) */
    ssh2_htonu32(p, (uint32_t)(npad + nlen));
    p += 4;
    if(npad)
        *p++ = 0x00;
    memcpy(p, n, nlen);

    *method = method_buf;
    *pubkeydata = out;
    *pubkeydata_len = total_len;

    return 0;
}

static int wcng_rsa_openssh_priv_to_pubkey(LIBSSH2_SESSION *session,
                                           struct string_buf *decrypted,
                                           char **method,
                                           unsigned char **pubkeydata,
                                           size_t *pubkeydata_len,
                                           ssh2_rsa_ctx **rsa)
{
    int rc = 0;
    size_t nlen, elen, dlen, plen, qlen, coefflen, commentlen;
    unsigned char *n, *e, *d, *p, *q, *coeff, *comment;
    const unsigned char* cn, * ce, * cp, * cq;
    BCRYPT_RSAKEY_BLOB *rsakey = NULL;
    BCRYPT_KEY_HANDLE hKey = NULL;
    size_t keylen;
    unsigned char *dst;
    NTSTATUS ret;

    ssh2_deb((session, LIBSSH2_TRACE_AUTH,
              "Computing RSA keys from private key data"));

    /* public key data */
    if(ssh2_get_bignum_bytes(decrypted, &n, &nlen))
        return ssh2_err(session, LIBSSH2_ERROR_PROTO, "RSA no n");

    if(ssh2_get_bignum_bytes(decrypted, &e, &elen))
        return ssh2_err(session, LIBSSH2_ERROR_PROTO, "RSA no e");

    /* private key data */
    if(ssh2_get_bignum_bytes(decrypted, &d, &dlen))
        return ssh2_err(session, LIBSSH2_ERROR_PROTO, "RSA no d");

    if(ssh2_get_bignum_bytes(decrypted, &coeff, &coefflen))
        return ssh2_err(session, LIBSSH2_ERROR_PROTO, "RSA no coeff");

    if(ssh2_get_bignum_bytes(decrypted, &p, &plen))
        return ssh2_err(session, LIBSSH2_ERROR_PROTO, "RSA no p");

    if(ssh2_get_bignum_bytes(decrypted, &q, &qlen))
        return ssh2_err(session, LIBSSH2_ERROR_PROTO, "RSA no q");

    (void)ssh2_get_string(decrypted, &comment, &commentlen);

    cn = n;
    ce = e;
    cp = p;
    cq = q;
    wcng_strip_leading_zeros(&cn, &nlen);
    wcng_strip_leading_zeros(&ce, &elen);
    wcng_strip_leading_zeros(&cp, &plen);
    wcng_strip_leading_zeros(&cq, &qlen);

    if(nlen == 0 || elen == 0 || plen == 0 || qlen == 0)
        return ssh2_err(session, LIBSSH2_ERROR_PROTO, "RSA empty parameter");

    /* Build BCRYPT_RSAPRIVATE_BLOB: header || e || n || p || q */
    keylen = sizeof(BCRYPT_RSAKEY_BLOB) + elen + nlen + plen + qlen;
    rsakey = SSH2_ALLOC(session, keylen);
    if(!rsakey)
        return ssh2_err(session, LIBSSH2_ERROR_ALLOC,
                        "Unable to allocate memory for private key data");

    rsakey->Magic = BCRYPT_RSAPRIVATE_MAGIC;
    rsakey->BitLength = (ULONG)(nlen * 8);
    rsakey->cbPublicExp = (ULONG)elen;
    rsakey->cbModulus = (ULONG)nlen;
    rsakey->cbPrime1 = (ULONG)plen;
    rsakey->cbPrime2 = (ULONG)qlen;

    dst = (unsigned char *)(rsakey + 1);
    memcpy(dst, e, elen); dst += elen;
    memcpy(dst, n, nlen); dst += nlen;
    memcpy(dst, p, plen); dst += plen;
    memcpy(dst, q, qlen);

    ret = BCryptImportKeyPair(ssh2_wcng.hAlgRSA, NULL, BCRYPT_RSAPRIVATE_BLOB,
                              &hKey, (PUCHAR)rsakey, (ULONG)keylen, 0);
    if(!BCRYPT_SUCCESS(ret)) {
        ssh2_zero_free(session, rsakey, keylen);
        return ssh2_err(session, LIBSSH2_ERROR_PUBLICKEY_PROTOCOL,
                        "Could not import RSA private key");
    }

    if(pubkeydata && pubkeydata_len && method) {
        rc = wcng_rsa_point_to_pubkey(session, e, elen, n, nlen,
                                    method, pubkeydata, pubkeydata_len);
        if(rc) {
            BCryptDestroyKey(hKey);
            ssh2_zero_free(session, rsakey, keylen);
            return rc;
        }
    }

    if(rsa) {
        *rsa = SSH2_ALLOC(session, sizeof(ssh2_rsa_ctx));
        if(!*rsa) {
            BCryptDestroyKey(hKey);
            ssh2_zero_free(session, rsakey, keylen);
            if(pubkeydata && *pubkeydata) {
                SSH2_SAFEFREE(session, *pubkeydata);
            }
            if(method && *method) {
                SSH2_SAFEFREE(session, *method);
            }
            return ssh2_err(session, LIBSSH2_ERROR_ALLOC,
                            "Unable to allocate memory for RSA context");
        }
        (*rsa)->hKey = hKey;
        (*rsa)->pbKeyObject = rsakey;
        (*rsa)->cbKeyObject = (DWORD)keylen;
    }
    else {
        BCryptDestroyKey(hKey);
        ssh2_zero_free(session, rsakey, keylen);
    }
    return 0;
}

static int wcng_key_from_openssh(LIBSSH2_SESSION *session,
                                 void **key_ctx,
                                 const char *want_method,
                                 char **method,
                                 unsigned char **pubkeydata,
                                 size_t *pubkeydata_len,
                                 const char *privkeyfile,
                                 const char *privkeyblob,
                                 size_t privkeyblob_len,
                                 const char *passphrase);

int ssh2_rsa_new_priv(ssh2_rsa_ctx **rsa,
                      LIBSSH2_SESSION *session,
                      const char *filename,
                      const char *blob, size_t blob_len,
                      const char *passphrase)
{
    int rc;
    unsigned char *pbEncoded;
    size_t cbEncoded;

    if(!rsa || !session || (!filename && !blob))
        return LIBSSH2_ERROR_INVAL;

    *rsa = NULL;

    /* Try OpenSSH format first */
    rc = wcng_key_from_openssh(session, (void **)rsa, "ssh-rsa", NULL, NULL,
                               NULL, filename, blob, blob_len, passphrase);
    if(rc == 0 || rc == LIBSSH2_ERROR_DECRYPT
        || rc == LIBSSH2_ERROR_KEYFILE_AUTH_FAILED)
        return rc;

    /* Fall back to legacy PEM RSA format */
    if(wcng_load_priv(session, filename, blob, blob_len, passphrase,
                      &pbEncoded, &cbEncoded, 1, 0))
        return -1;

    return wcng_rsa_new_priv_parse(rsa, session, pbEncoded, cbEncoded);
}

#if LIBSSH2_RSA_SHA1
int ssh2_rsa_sha1_verify(ssh2_rsa_ctx *rsa, LIBSSH2_SESSION *session,
                         const unsigned char *sig, size_t sig_len,
                         const unsigned char *m, size_t m_len)
{
    return wcng_key_sha_verify(rsa, session, SSH2_SHA1_DIG_LEN,
                               sig, (ULONG)sig_len,
                               m, (ULONG)m_len,
                               BCRYPT_PAD_PKCS1);
}
#endif
#if LIBSSH2_RSA_SHA2
int ssh2_rsa_sha2_verify(ssh2_rsa_ctx *rsa, LIBSSH2_SESSION *session,
                         size_t hash_len,
                         const unsigned char *sig, size_t sig_len,
                         const unsigned char *m, size_t m_len)
{
    return wcng_key_sha_verify(rsa, session, (ULONG)hash_len,
                               sig, (ULONG)sig_len,
                               m, (ULONG)m_len,
                               BCRYPT_PAD_PKCS1);
}
#endif

static int wcng_rsa_sha_sign(ssh2_rsa_ctx *rsa, LIBSSH2_SESSION *session,
                             const unsigned char *hash, size_t hash_len,
                             unsigned char **signature, size_t *signature_len)
{
    BCRYPT_PKCS1_PADDING_INFO paddingInfo;
    unsigned char *data, *sig;
    ULONG cbData, datalen, siglen;
    NTSTATUS ret;

#if LIBSSH2_RSA_SHA1
    if(hash_len == SSH2_SHA1_DIG_LEN)
        paddingInfo.pszAlgId = BCRYPT_SHA1_ALGORITHM;
    else
#endif
    if(hash_len == SSH2_SHA256_DIG_LEN)
        paddingInfo.pszAlgId = BCRYPT_SHA256_ALGORITHM;
    else if(hash_len == SSH2_SHA384_DIG_LEN)
        paddingInfo.pszAlgId = BCRYPT_SHA384_ALGORITHM;
    else if(hash_len == SSH2_SHA512_DIG_LEN)
        paddingInfo.pszAlgId = BCRYPT_SHA512_ALGORITHM;
    else {
        ssh2_err(session, LIBSSH2_ERROR_PROTO,
                "Unsupported hash digest length");
        return -1;
    }

    datalen = (ULONG)hash_len;
    data = SSH2_ALLOC(session, datalen);
    if(!data)
        return -1;
    memcpy(data, hash, datalen);

    ret = BCryptSignHash(rsa->hKey, &paddingInfo,
                         data, datalen, NULL, 0,
                         &cbData, BCRYPT_PAD_PKCS1);
    if(BCRYPT_SUCCESS(ret)) {
        siglen = cbData;
        sig = SSH2_ALLOC(session, siglen);
        if(sig) {
            ret = BCryptSignHash(rsa->hKey, &paddingInfo,
                                    data, datalen, sig, siglen,
                                    &cbData, BCRYPT_PAD_PKCS1);
            if(BCRYPT_SUCCESS(ret)) {
                *signature_len = siglen;
                *signature = sig;
            }
            else
                SSH2_FREE(session, sig);
        }
        else
            ret = (NTSTATUS)STATUS_NO_MEMORY;
    }

    ssh2_zero_free(session, data, datalen);

    return BCRYPT_SUCCESS(ret) ? 0 : -1;
}

#if LIBSSH2_RSA_SHA1
int ssh2_rsa_sha1_sign(ssh2_rsa_ctx *rsa, LIBSSH2_SESSION *session,
                       const unsigned char *hash, size_t hash_len,
                       unsigned char **signature, size_t *signature_len)
{
    return wcng_rsa_sha_sign(rsa, session,
                             hash, hash_len, signature, signature_len);
}
#endif
#if LIBSSH2_RSA_SHA2
int ssh2_rsa_sha2_sign(ssh2_rsa_ctx *rsa, LIBSSH2_SESSION *session,
                       const unsigned char *hash, size_t hash_len,
                       unsigned char **signature, size_t *signature_len)
{
    return wcng_rsa_sha_sign(rsa, session,
                             hash, hash_len, signature, signature_len);
}
#endif

void ssh2_rsa_free(ssh2_rsa_ctx *rsa, LIBSSH2_SESSION *session)
{
    if(!rsa)
        return;

    BCryptDestroyKey(rsa->hKey);
    rsa->hKey = NULL;

    ssh2_zero_free(session, rsa->pbKeyObject, rsa->cbKeyObject);
    ssh2_zero_free(session, rsa, sizeof(ssh2_rsa_ctx));
}
#endif

/*******************************************************************/
/*
 * Windows CNG backend: DSA functions
 */

#if LIBSSH2_DSA
int ssh2_dsa_new(ssh2_dsa_ctx **dsa, LIBSSH2_SESSION *session,
                 const unsigned char *pdata, size_t plen,
                 const unsigned char *qdata, size_t qlen,
                 const unsigned char *gdata, size_t glen,
                 const unsigned char *ydata, size_t ylen,
                 const unsigned char *xdata, size_t xlen)
{
    BCRYPT_KEY_HANDLE hKey;
    BCRYPT_DSA_KEY_BLOB *dsakey;
    LPCWSTR lpszBlobType;
    size_t keylen, offset, length;
    int ret;

    length = max(max(wcng_bn_size(pdata, plen),
                 wcng_bn_size(gdata, glen)),
                 wcng_bn_size(ydata, ylen));
    offset = sizeof(BCRYPT_DSA_KEY_BLOB);
    keylen = offset + length * 3;
    if(xdata && xlen > 0)
        keylen += 20;

    dsakey = SSH2_ALLOC(session, keylen);
    if(!dsakey)
        return -1;

    memset(dsakey, 0, keylen);

    /* https://learn.microsoft.com/windows/win32/api/bcrypt/ns-bcrypt-bcrypt_dsa_key_blob */
    dsakey->cbKey = (ULONG)length;

    memset(dsakey->Count, -1, sizeof(dsakey->Count));
    memset(dsakey->Seed, -1, sizeof(dsakey->Seed));

    if(qlen < 20)
        memcpy(dsakey->q + 20 - qlen, qdata, qlen);
    else
        memcpy(dsakey->q, qdata + qlen - 20, 20);

    if(plen < length)
        memcpy((unsigned char *)dsakey + offset + length - plen,
                pdata, plen);
    else
        memcpy((unsigned char *)dsakey + offset,
                pdata + plen - length, length);
    offset += length;

    if(glen < length)
        memcpy((unsigned char *)dsakey + offset + length - glen,
                gdata, glen);
    else
        memcpy((unsigned char *)dsakey + offset,
                gdata + glen - length, length);
    offset += length;

    if(ylen < length)
        memcpy((unsigned char *)dsakey + offset + length - ylen,
                ydata, ylen);
    else
        memcpy((unsigned char *)dsakey + offset,
                ydata + ylen - length, length);

    if(xdata && xlen > 0) {
        offset += length;

        if(xlen < 20)
            memcpy((unsigned char *)dsakey + offset + 20 - xlen, xdata, xlen);
        else
            memcpy((unsigned char *)dsakey + offset, xdata + xlen - 20, 20);

        lpszBlobType = BCRYPT_DSA_PRIVATE_BLOB;
        dsakey->dwMagic = BCRYPT_DSA_PRIVATE_MAGIC;
    }
    else {
        lpszBlobType = BCRYPT_DSA_PUBLIC_BLOB;
        dsakey->dwMagic = BCRYPT_DSA_PUBLIC_MAGIC;
    }

    ret = BCryptImportKeyPair(ssh2_wcng.hAlgDSA, NULL, lpszBlobType,
                              &hKey, (PUCHAR)dsakey, (ULONG)keylen, 0);
    if(!BCRYPT_SUCCESS(ret)) {
        ssh2_zero_free(session, dsakey, keylen);
        return -1;
    }

    *dsa = SSH2_ALLOC(session, sizeof(ssh2_dsa_ctx));
    if(!*dsa) {
        BCryptDestroyKey(hKey);
        ssh2_zero_free(session, dsakey, keylen);
        return -1;
    }

    (*dsa)->hKey = hKey;
    (*dsa)->pbKeyObject = dsakey;
    (*dsa)->cbKeyObject = (DWORD)keylen;

    return 0;
}

static int wcng_dsa_new_priv_parse(ssh2_dsa_ctx **dsa,
                                   LIBSSH2_SESSION *session,
                                   unsigned char *pbEncoded, size_t cbEncoded)
{
    unsigned char **rpbDecoded;
    DWORD *rcbDecoded, index, length;
    int ret;

    (void)session;

    ret = wcng_asn_decode_bns(session, pbEncoded, (DWORD)cbEncoded,
                              &rpbDecoded, &rcbDecoded, &length);
    ssh2_zero_free(session, pbEncoded, cbEncoded);
    if(ret)
        return -1;

    if(length == 6)
        ret = ssh2_dsa_new(dsa, session,
                           rpbDecoded[1], rcbDecoded[1],
                           rpbDecoded[2], rcbDecoded[2],
                           rpbDecoded[3], rcbDecoded[3],
                           rpbDecoded[4], rcbDecoded[4],
                           rpbDecoded[5], rcbDecoded[5]);
    else
        ret = -1;

    for(index = 0; index < length; index++) {
        ssh2_zero_free(session, rpbDecoded[index], rcbDecoded[index]);
        rpbDecoded[index] = NULL;
        rcbDecoded[index] = 0;
    }

    SSH2_FREE(session, rpbDecoded);
    SSH2_FREE(session, rcbDecoded);

    return ret;
}

int ssh2_dsa_new_priv(ssh2_dsa_ctx **dsa,
                      LIBSSH2_SESSION *session,
                      const char *filename,
                      const char *blob, size_t blob_len,
                      const char *passphrase)
{
    unsigned char *pbEncoded;
    size_t cbEncoded;

    if(wcng_load_priv(session, filename, blob, blob_len, passphrase,
                      &pbEncoded, &cbEncoded, 0, 1))
        return -1;

    return wcng_dsa_new_priv_parse(dsa, session, pbEncoded, cbEncoded);
}

int ssh2_dsa_sha1_verify(ssh2_dsa_ctx *dsa, LIBSSH2_SESSION *session,
                         const unsigned char *sig,
                         const unsigned char *m, size_t m_len)
{
    return wcng_key_sha_verify(dsa, session, SSH2_SHA1_DIG_LEN,
                               sig, 40, m, (ULONG)m_len, 0);
}

int ssh2_dsa_sha1_sign(ssh2_dsa_ctx *dsa, LIBSSH2_SESSION *session,
                       const unsigned char *hash, size_t hash_len,
                       unsigned char *signature)
{
    unsigned char *data, *sig;
    ULONG cbData, datalen, siglen;
    NTSTATUS ret;

    datalen = (ULONG)hash_len;
    data = SSH2_ALLOC(session, datalen);
    if(!data)
        return -1;

    memcpy(data, hash, datalen);

    ret = BCryptSignHash(dsa->hKey, NULL, data, datalen,
                         NULL, 0, &cbData, 0);
    if(BCRYPT_SUCCESS(ret)) {
        siglen = cbData;
        if(siglen == 40) {
            sig = SSH2_ALLOC(session, siglen);
        if(sig) {
            ret = BCryptSignHash(dsa->hKey, NULL, data, datalen,
                                sig, siglen, &cbData, 0);
            if(BCRYPT_SUCCESS(ret))
                memcpy(signature, sig, siglen);

            ssh2_zero_free(session, sig, siglen);
        }
        else
            ret = (NTSTATUS)STATUS_NO_MEMORY;
        }
        else
            ret = (NTSTATUS)STATUS_INVALID_PARAMETER;
    }

    ssh2_zero_free(session, data, datalen);

    return BCRYPT_SUCCESS(ret) ? 0 : -1;
}

void ssh2_dsa_free(ssh2_dsa_ctx *dsa, LIBSSH2_SESSION *session)
{
    if(!dsa)
        return;

    BCryptDestroyKey(dsa->hKey);
    dsa->hKey = NULL;

    ssh2_zero_free(session, dsa->pbKeyObject, dsa->cbKeyObject);
    ssh2_zero_free(session, dsa, sizeof(ssh2_dsa_ctx));
}
#endif

/*******************************************************************/
/*
 * Windows CNG backend: ECDSA helper functions
 */

#if LIBSSH2_ECDSA

/*
 * Decode an uncompressed point.
 */
static int wcng_ecdsa_decode_uncompressed_point(
    IN const unsigned char *encoded_point,
    IN size_t encoded_point_len,
    OUT struct ecdsa_point *point)
{
    unsigned int curve;

    if(!point)
        return LIBSSH2_ERROR_INVAL;

    /* Verify that the point uses uncompressed format */
    if(encoded_point_len == 0 || encoded_point[0] != 4)
        return LIBSSH2_ERROR_INVAL;

    for(curve = 0; curve < SSH2_ARRAYSIZE(wcng_ecdsa_algs); curve++)
        if(wcng_ecdsa_algs[curve].point_length ==
            (encoded_point_len - 1) / 2) {

            point->curve = (ssh2_curve_type)curve;

            point->x = encoded_point + 1;
            point->x_len = wcng_ecdsa_algs[curve].point_length;

            point->y = point->x + point->x_len;
            point->y_len = wcng_ecdsa_algs[curve].point_length;

            return LIBSSH2_ERROR_NONE;
        }

    return LIBSSH2_ERROR_INVAL;
}

/*
 * Create a IEEE P-1363 signature from a point.
 *
 * The IEEE P-1363 format is defined as r || s,
 * where r and s are of the same length.
 */
static int wcng_p1363signature_from_point(IN LIBSSH2_SESSION *session,
                                          IN const unsigned char *r,
                                          IN size_t r_len,
                                          IN const unsigned char *s,
                                          IN size_t s_len,
                                          IN ssh2_curve_type curve,
                                          OUT PUCHAR *signature,
                                          OUT size_t *signature_length)
{
    const unsigned char *r_trimmed;
    const unsigned char *s_trimmed;
    size_t r_trimmed_len;
    size_t s_trimmed_len;

    /* Validate parameters */
    if(curve >= SSH2_ARRAYSIZE(wcng_ecdsa_algs))
        return LIBSSH2_ERROR_INVAL;

    *signature = NULL;
    *signature_length = (size_t)wcng_ecdsa_algs[curve].point_length * 2;

    /* Trim leading zero, if any */
    r_trimmed = r;
    r_trimmed_len = r_len;
    if(r_len > 0 && r[0] == '\0') {
        r_trimmed++;
        r_trimmed_len--;
    }

    s_trimmed = s;
    s_trimmed_len = s_len;
    if(s_len > 0 && s[0] == '\0') {
        s_trimmed++;
        s_trimmed_len--;
    }

    /* Validate r and s fits into signature */
    if(r_trimmed_len > *signature_length / 2 ||
       s_trimmed_len > *signature_length / 2)
        return LIBSSH2_ERROR_INVAL;

    /* Concatenate into zero-filled buffer and zero-pad if necessary */
    *signature = SSH2_CALLOC(session, *signature_length);
    if(!*signature)
        return LIBSSH2_ERROR_ALLOC;

    memcpy(*signature + (*signature_length / 2) - r_trimmed_len,
           r_trimmed, r_trimmed_len);
    memcpy(*signature + (*signature_length) - s_trimmed_len,
           s_trimmed, s_trimmed_len);

    return LIBSSH2_ERROR_NONE;
}

/*
 * Create a CNG public key from an ECC point.
 */
static int wcng_publickey_from_point(IN LIBSSH2_SESSION *session,
                                     IN wcng_ecc_keytype keytype,
                                     IN const struct ecdsa_point *point,
                                     OUT BCRYPT_KEY_HANDLE *key)
{
    int result = LIBSSH2_ERROR_NONE;
    NTSTATUS status;

    PBCRYPT_ECCKEY_BLOB ecc_blob;
    size_t ecc_blob_len;

    /* Validate parameters */
    if(!key)
        return LIBSSH2_ERROR_INVAL;

    if(point->x_len != point->y_len)
        return LIBSSH2_ERROR_INVAL;

    *key = NULL;

    /* Initialize a blob to import */
    ecc_blob_len = sizeof(BCRYPT_ECCKEY_BLOB) + point->x_len + point->y_len;
    ecc_blob = SSH2_ALLOC(session, ecc_blob_len);
    if(!ecc_blob)
        return LIBSSH2_ERROR_ALLOC;

    ecc_blob->cbKey = point->x_len;
    ecc_blob->dwMagic =
      wcng_ecdsa_algs[point->curve].public_import_magic[keytype];

    /** Copy x, y */
    memcpy((char *)ecc_blob + sizeof(BCRYPT_ECCKEY_BLOB),
           point->x, point->x_len);
    memcpy((char *)ecc_blob + sizeof(BCRYPT_ECCKEY_BLOB) + point->x_len,
           point->y, point->y_len);

    status = BCryptImportKeyPair(
        keytype == WCNG_ECC_KEYTYPE_ECDSA
            ? ssh2_wcng.hAlgECDSA[point->curve]
            : ssh2_wcng.hAlgECDH[point->curve],
        NULL,
        BCRYPT_ECCPUBLIC_BLOB,
        key,
        (PUCHAR)ecc_blob, (ULONG)ecc_blob_len,
        0);
    if(!BCRYPT_SUCCESS(status)) {
        result = LIBSSH2_ERROR_PUBLICKEY_PROTOCOL;
        goto cleanup;
    }

    result = LIBSSH2_ERROR_NONE;

cleanup:
    SSH2_FREE(session, ecc_blob);
    return result;
}

/*
 * Create a CNG private key from an ECC point.
 */
static int wcng_privatekey_from_point(IN LIBSSH2_SESSION *session,
                                      IN wcng_ecc_keytype keytype,
                                      IN const struct ecdsa_point *q,
                                      IN const unsigned char *d,
                                      IN size_t d_len,
                                      OUT BCRYPT_KEY_HANDLE *key)
{
    int result = LIBSSH2_ERROR_NONE;
    NTSTATUS status;

    PBCRYPT_ECCKEY_BLOB ecc_blob;
    size_t ecc_blob_len;

    /* Validate parameters */
    if(!key)
        return LIBSSH2_ERROR_INVAL;

    if(q->x_len != q->y_len)
        return LIBSSH2_ERROR_INVAL;

    wcng_strip_leading_zeros(&d, &d_len);
    if(d_len > q->x_len)
        return LIBSSH2_ERROR_INVAL;

    *key = NULL;

    /* Initialize a blob to import */
    ecc_blob_len =
        sizeof(BCRYPT_ECCKEY_BLOB) + q->x_len * 3;
    ecc_blob = SSH2_ALLOC(session, ecc_blob_len);
    if(!ecc_blob)
        return LIBSSH2_ERROR_ALLOC;

    ecc_blob->cbKey = q->x_len;
    ecc_blob->dwMagic =
        wcng_ecdsa_algs[q->curve].private_import_magic[keytype];

    /* Copy x, y, d */
    memcpy((char *)ecc_blob + sizeof(BCRYPT_ECCKEY_BLOB),
           q->x, q->x_len);
    memcpy((char *)ecc_blob + sizeof(BCRYPT_ECCKEY_BLOB) + q->x_len,
           q->y, q->y_len);
    wcng_memcpy_with_be_padding((unsigned char *)ecc_blob
           + sizeof(BCRYPT_ECCKEY_BLOB) + q->x_len + q->y_len, q->x_len,
           d, d_len);

    status = BCryptImportKeyPair(
        keytype == WCNG_ECC_KEYTYPE_ECDSA
            ? ssh2_wcng.hAlgECDSA[q->curve]
            : ssh2_wcng.hAlgECDH[q->curve],
        NULL,
        BCRYPT_ECCPRIVATE_BLOB,
        key,
        (PUCHAR)ecc_blob, (ULONG)ecc_blob_len,
        0);
    if(!BCRYPT_SUCCESS(status)) {
        result = LIBSSH2_ERROR_PUBLICKEY_PROTOCOL;
        goto cleanup;
    }

    result = LIBSSH2_ERROR_NONE;

cleanup:
    ssh2_zero_free(session, ecc_blob, ecc_blob_len);
    return result;
}

/*
 * Get the uncompressed point encoding for a CNG key.
 */
static int wcng_uncompressed_point_from_publickey(
    IN LIBSSH2_SESSION *session,
    IN ssh2_curve_type curve,
    IN BCRYPT_KEY_HANDLE key,
    OUT PUCHAR *encoded_point,
    OUT size_t *encoded_point_len)
{
    int result = LIBSSH2_ERROR_NONE;
    NTSTATUS status;

    PBCRYPT_ECCKEY_BLOB ecc_blob = NULL;
    ULONG ecc_blob_len;
    PUCHAR point_x;
    PUCHAR point_y;

    /* Validate parameters */
    if(curve >= SSH2_ARRAYSIZE(wcng_ecdsa_algs))
        return LIBSSH2_ERROR_INVAL;

    if(!encoded_point || !encoded_point_len)
        return LIBSSH2_ERROR_INVAL;

    *encoded_point = NULL;
    *encoded_point_len = 0;

    /*
     * Export point as BCRYPT_ECCKEY_BLOB, a dynamically-sized structure.
     */
    status = BCryptExportKey(key,
        NULL,
        BCRYPT_ECCPUBLIC_BLOB,
        NULL,
        0, &ecc_blob_len,
        0);
    if(!BCRYPT_SUCCESS(status) || ecc_blob_len == 0) {
        result = ssh2_err(session, LIBSSH2_ERROR_PUBLICKEY_PROTOCOL,
                          "Preparing to decode the ECC public key failed");
        goto cleanup;
    }

    ecc_blob = SSH2_ALLOC(session, ecc_blob_len);
    if(!ecc_blob) {
        result = LIBSSH2_ERROR_ALLOC;
        goto cleanup;
    }

    status = BCryptExportKey(key,
        NULL,
        BCRYPT_ECCPUBLIC_BLOB,
        (PUCHAR)ecc_blob,
        ecc_blob_len, &ecc_blob_len,
        0);
    if(!BCRYPT_SUCCESS(status)) {
        result = ssh2_err(session, LIBSSH2_ERROR_PUBLICKEY_PROTOCOL,
                          "Decoding the ECC public key failed");
        goto cleanup;
    }

    point_x = (PUCHAR)ecc_blob + sizeof(BCRYPT_ECCKEY_BLOB);
    point_y = (PUCHAR)ecc_blob + ecc_blob->cbKey + sizeof(BCRYPT_ECCKEY_BLOB);

    /*
     * Create uncompressed point, which needs to look like the following:
     *
     * struct uncompressed_point {
     *     UCHAR tag = 4; // uncompressed
     *     PUCHAR[size] x;
     *     PUCHAR[size] y;
     * }
     */

    *encoded_point_len = (size_t)ecc_blob->cbKey * 2 + 1;
    *encoded_point = SSH2_ALLOC(session, *encoded_point_len);
    if(!*encoded_point) {
        result = LIBSSH2_ERROR_ALLOC;
        goto cleanup;
    }

    **encoded_point = 4; /* Uncompressed tag */
    memcpy((*encoded_point) + 1, point_x, ecc_blob->cbKey);
    memcpy((*encoded_point) + 1 + ecc_blob->cbKey, point_y, ecc_blob->cbKey);

cleanup:
    if(ecc_blob)
        SSH2_FREE(session, ecc_blob);

    return result;
}

/*
 * Format SSH wire-format ECDSA public key and method name from curve + point
 */
static int wcng_ecdsa_point_to_pubkey(LIBSSH2_SESSION *session,
                                      ssh2_curve_type curve,
                                      const unsigned char *pointbuf,
                                      size_t pointbuf_len,
                                      char **method,
                                      unsigned char **pubkeydata,
                                      size_t *pubkeydata_len)
{
    const char *alg_name;
    size_t alg_len, key_len;
    char *method_buf = NULL;
    unsigned char *key = NULL, *p;

    if(curve >= SSH2_ARRAYSIZE(wcng_ecdsa_algs))
        return -1;

    alg_name = wcng_ecdsa_algs[curve].name;
    alg_len = strlen(alg_name); /* 19: "ecdsa-sha2-nistp256" */

    method_buf = SSH2_ALLOC(session, alg_len + 1);
    if(!method_buf)
        return ssh2_err(session, LIBSSH2_ERROR_ALLOC, "out of memory");
    memcpy(method_buf, alg_name, alg_len + 1);

    /* Key form:string(alg_name)+string(domain "nistpXXX")+string(pointbuf) */
    key_len = 4 + alg_len + 4 + 8 + 4 + pointbuf_len;
    key = p = SSH2_ALLOC(session, key_len);
    if(!key) {
        SSH2_FREE(session, method_buf);
        return ssh2_err(session, LIBSSH2_ERROR_ALLOC, "out of memory");
    }

    ssh2_store_str(&p, method_buf, alg_len);
    ssh2_store_str(&p, method_buf + sizeof("ecdsa-sha2-") - 1, 8);
    ssh2_store_str(&p, pointbuf, pointbuf_len);

    *method = method_buf;
    *pubkeydata = key;
    if(pubkeydata_len)
        *pubkeydata_len = key_len;

    return 0;
}

/*******************************************************************/
/*
 * Windows CNG backend: ECDSA functions
 */
void ssh2_ecdsa_free(ssh2_ecdsa_ctx *ec_ctx, LIBSSH2_SESSION *session)
{
    if(!ec_ctx)
        return;

    (void)BCryptDestroyKey(ec_ctx->handle);

    SSH2_FREE(session, ec_ctx);
}

/*
 * Creates a local private ECDH key based on input curve
 * and returns the public key in uncompressed point encoding.
 */
int ssh2_ecdsa_create_key(OUT ssh2_ecdsa_ctx **ec_ctx,
                          IN LIBSSH2_SESSION *session,
                          OUT unsigned char **out_public_key_octal,
                          OUT size_t *out_public_key_octal_len,
                          IN ssh2_curve_type curve)
{
    int result = LIBSSH2_ERROR_NONE;
    NTSTATUS status;

    BCRYPT_KEY_HANDLE key_handle = NULL;

    /* Validate parameters */
    if(curve >= SSH2_ARRAYSIZE(wcng_ecdsa_algs))
        return LIBSSH2_ERROR_INVAL;

    if(!ssh2_wcng.hAlgECDH[curve])
        return LIBSSH2_ERROR_INVAL;

    if(!ec_ctx || !out_public_key_octal || !out_public_key_octal_len)
        return LIBSSH2_ERROR_INVAL;

    *out_public_key_octal = NULL;
    *out_public_key_octal_len = 0;

    *ec_ctx = SSH2_ALLOC(session, sizeof(ssh2_ecdsa_ctx));
    if(!*ec_ctx) {
        result = LIBSSH2_ERROR_ALLOC;
        goto cleanup;
    }

    /* Create an ECDH key pair using the requested curve */
    status = BCryptGenerateKeyPair(
        ssh2_wcng.hAlgECDH[curve],
        &key_handle,
        wcng_ecdsa_algs[curve].key_length,
        0);
    if(!BCRYPT_SUCCESS(status)) {
        result = ssh2_err(session, LIBSSH2_ERROR_PUBLICKEY_PROTOCOL,
                          "Creating ECC key pair failed");
        goto cleanup;
    }

    status = BCryptFinalizeKeyPair(key_handle, 0);
    if(!BCRYPT_SUCCESS(status)) {
        result = ssh2_err(session, LIBSSH2_ERROR_PUBLICKEY_PROTOCOL,
                          "Creating ECDH key pair failed");
        goto cleanup;
    }

    result = wcng_uncompressed_point_from_publickey(
        session,
        curve,
        key_handle,
        out_public_key_octal,
        out_public_key_octal_len);
    if(result != LIBSSH2_ERROR_NONE) {
        result = ssh2_err(session, LIBSSH2_ERROR_PUBLICKEY_PROTOCOL,
                          "Exporting ECDH key pair failed");
        goto cleanup;
    }

    (*ec_ctx)->curve = curve;
    (*ec_ctx)->handle = key_handle;

cleanup:
    if(result != LIBSSH2_ERROR_NONE) {
        if(key_handle)
            (void)BCryptDestroyKey(key_handle);
        if(*ec_ctx)
            SSH2_SAFEFREE(session, *ec_ctx);
    }

    return result;
}

/*
 * Creates an ECDSA public key from an uncompressed point.
 */
int ssh2_ecdsa_curve_name_with_octal_new(
    OUT ssh2_ecdsa_ctx **ec_ctx, IN LIBSSH2_SESSION *session,
    IN const unsigned char *publickey_encoded, IN size_t publickey_encoded_len,
    IN ssh2_curve_type curve)
{
    int result = LIBSSH2_ERROR_NONE;

    BCRYPT_KEY_HANDLE publickey_handle;
    struct ecdsa_point publickey;

    (void)session;

    /* Validate parameters */
    if(curve >= SSH2_ARRAYSIZE(wcng_ecdsa_algs))
        return LIBSSH2_ERROR_INVAL;

    if(!ec_ctx)
        return LIBSSH2_ERROR_INVAL;

    *ec_ctx = SSH2_ALLOC(session, sizeof(ssh2_ecdsa_ctx));
    if(!*ec_ctx) {
        result = LIBSSH2_ERROR_ALLOC;
        goto cleanup;
    }

    result = wcng_ecdsa_decode_uncompressed_point(
        publickey_encoded,
        publickey_encoded_len,
        &publickey);
    if(result != LIBSSH2_ERROR_NONE)
        goto cleanup;

    result = wcng_publickey_from_point(session,
        WCNG_ECC_KEYTYPE_ECDSA,
        &publickey,
        &publickey_handle);
    if(result != LIBSSH2_ERROR_NONE)
        goto cleanup;

    (*ec_ctx)->handle = publickey_handle;
    (*ec_ctx)->curve = curve;

cleanup:

    if(result != LIBSSH2_ERROR_NONE && *ec_ctx)
        SSH2_SAFEFREE(session, *ec_ctx);

    return result;
}

/*
 * Computes the shared secret K given a local private key,
 * remote public key and length
 */
int ssh2_ecdh_gen_k(OUT ssh2_bn **k, LIBSSH2_SESSION *session,
                    IN ssh2_ecdsa_ctx *private_key,
                    IN const unsigned char *server_public_key,
                    IN size_t server_public_key_len)
{
    int result = LIBSSH2_ERROR_NONE;
    NTSTATUS status;

    BCRYPT_KEY_HANDLE publickey_handle = NULL;
    BCRYPT_SECRET_HANDLE agreed_secret_handle = NULL;
    ULONG secret_len;
    struct ecdsa_point server_publickey;

    (void)session;

    /* Validate parameters */
    if(!k)
        return LIBSSH2_ERROR_INVAL;

    *k = NULL;

    /* Decode the public key */
    result = wcng_ecdsa_decode_uncompressed_point(
        server_public_key,
        server_public_key_len,
        &server_publickey);
    if(result != LIBSSH2_ERROR_NONE)
        return result;

    result = wcng_publickey_from_point(session,
        WCNG_ECC_KEYTYPE_ECDH,
        &server_publickey,
        &publickey_handle);
    if(result != LIBSSH2_ERROR_NONE)
        return result;

    /* Establish the shared secret between ourselves and the peer */
    status = BCryptSecretAgreement(
        private_key->handle,
        publickey_handle,
        &agreed_secret_handle,
        0);
    if(!BCRYPT_SUCCESS(status)) {
        result = LIBSSH2_ERROR_PUBLICKEY_PROTOCOL;
        goto cleanup;
    }

    /* Compute the size of the buffer that is needed to hold the derived
     * shared secret.
     *
     * NB. The use of BCRYPT_KDF_RAW_SECRET requires Windows 10 or newer.
     * On older versions, the BCryptDeriveKey returns STATUS_NOT_SUPPORTED.
     */
    status = BCryptDeriveKey(
        agreed_secret_handle,
        BCRYPT_KDF_RAW_SECRET,
        NULL,
        NULL,
        0,
        &secret_len,
        0);
    if(!BCRYPT_SUCCESS(status)) {
        result = LIBSSH2_ERROR_PUBLICKEY_PROTOCOL;
        goto cleanup;
    }

    /* Allocate a secret bignum to be ready to receive the derived secret */
    *k = ssh2_bn_init();
    if(!*k) {
        result = LIBSSH2_ERROR_ALLOC;
        goto cleanup;
    }

    if(wcng_bn_resize(*k, secret_len)) {
        result = LIBSSH2_ERROR_ALLOC;
        goto cleanup;
    }

    /* Populate the secret bignum */
    status = BCryptDeriveKey(
        agreed_secret_handle,
        BCRYPT_KDF_RAW_SECRET,
        NULL,
        (*k)->bignum,
        secret_len,
        &secret_len,
        0);
    if(!BCRYPT_SUCCESS(status)) {
        result = LIBSSH2_ERROR_PUBLICKEY_PROTOCOL;
        goto cleanup;
    }

    /* BCRYPT_KDF_RAW_SECRET returns the little-endian representation of the
     * raw secret, so we need to swap it to big endian order.
     */

    ssh2_swap_bytes((*k)->bignum, secret_len);
    wcng_bn_normalize(*k);

    result = LIBSSH2_ERROR_NONE;

cleanup:
    if(result != LIBSSH2_ERROR_NONE && *k) {
        ssh2_bn_free(*k);
        *k = NULL;
    }

    if(agreed_secret_handle)
        BCryptDestroySecret(agreed_secret_handle);

    if(publickey_handle)
        BCryptDestroyKey(publickey_handle);

    return result;
}

static int wcng_ecdsa_curve_type_from_name(IN const char *name,
                                           IN size_t name_len,
                                           OUT ssh2_curve_type *out_curve)
{
    unsigned int curve;

    /* Validate parameters */
    if(!name || !out_curve)
        return LIBSSH2_ERROR_INVAL;

    for(curve = 0; curve < SSH2_ARRAYSIZE(wcng_ecdsa_algs); curve++) {
        size_t want_len = strlen(wcng_ecdsa_algs[curve].name);
        if(name_len == want_len &&
           !memcmp(name, wcng_ecdsa_algs[curve].name, want_len)) {
            *out_curve = (ssh2_curve_type)curve;
            return LIBSSH2_ERROR_NONE;
        }
    }

    return LIBSSH2_ERROR_INVAL;
}

/*
 * Verifies the ECDSA signature of a hashed message
 */
int ssh2_ecdsa_verify(IN ssh2_ecdsa_ctx *ec_ctx, LIBSSH2_SESSION *session,
                      IN const unsigned char *r, IN size_t r_len,
                      IN const unsigned char *s, IN size_t s_len,
                      IN const unsigned char *m, IN size_t m_len)
{
    int result = LIBSSH2_ERROR_NONE;
    NTSTATUS status;

    PUCHAR signature_p1363 = NULL;
    size_t signature_p1363_len;
    size_t hash_len;
    PUCHAR hash = NULL;
    ssh2_hash_alg hash_alg;

    /* CNG expects signatures in IEEE P-1363 format. */
    result = wcng_p1363signature_from_point(session,
        r, r_len,
        s, s_len,
        ssh2_ecdsa_get_curve_type(ec_ctx),
        &signature_p1363,
        &signature_p1363_len);
    if(result != LIBSSH2_ERROR_NONE)
        goto cleanup;

    /* Create hash over m */
    switch(ssh2_ecdsa_get_curve_type(ec_ctx)) {
    case SSH2_EC_CURVE_NISTP256:
        hash_len = SSH2_SHA256_DIG_LEN;
        hash_alg = SSH2_SHA256_ALG;
        break;

    case SSH2_EC_CURVE_NISTP384:
        hash_len = SSH2_SHA384_DIG_LEN;
        hash_alg = SSH2_SHA384_ALG;
        break;

    case SSH2_EC_CURVE_NISTP521:
        hash_len = SSH2_SHA512_DIG_LEN;
        hash_alg = SSH2_SHA512_ALG;
        break;

    default:
        result = LIBSSH2_ERROR_INVAL;
        goto cleanup;
    }

    hash = SSH2_ALLOC(session, hash_len);
    if(!hash) {
        result = LIBSSH2_ERROR_ALLOC;
        goto cleanup;
    }
    if(!ssh2_hash(hash_alg, m, m_len, hash, hash_len)) {
        result = LIBSSH2_ERROR_PUBLICKEY_PROTOCOL;
        goto cleanup;
    }

    /* Verify signature over hash */
    status = BCryptVerifySignature(
        ec_ctx->handle,
        NULL,
        hash,
        (ULONG)hash_len,
        signature_p1363,
        (ULONG)signature_p1363_len,
        0);

    if(status == STATUS_INVALID_SIGNATURE) {
        result = LIBSSH2_ERROR_PUBLICKEY_PROTOCOL;
        goto cleanup;
    }
    else if(!BCRYPT_SUCCESS(status)) {
        result = LIBSSH2_ERROR_PUBLICKEY_PROTOCOL;
        goto cleanup;
    }

    result = LIBSSH2_ERROR_NONE;

cleanup:
    if(hash)
        SSH2_FREE(session, hash);

    if(signature_p1363)
        SSH2_FREE(session, signature_p1363);

    return result;
}

static int wcng_ecdsa_openssh_priv_to_pubkey(LIBSSH2_SESSION *session,
                                             ssh2_curve_type curve,
                                             struct string_buf *decrypted,
                                             char **method,
                                             unsigned char **pubkeydata,
                                             size_t *pubkeydata_len,
                                             ssh2_ecdsa_ctx **ec_ctx)
{
    int rc = 0;
    size_t curvebuf_len, exponent_len, pointbuf_len;
    unsigned char *curvebuf, *exponent, *pointbuf;
    struct ecdsa_point q;
    BCRYPT_KEY_HANDLE key_handle = NULL;
    ssh2_ecdsa_ctx *ctx = NULL;

    ssh2_deb((session, LIBSSH2_TRACE_AUTH,
              "Computing ECDSA keys from private key data"));

    if(ssh2_get_string(decrypted, &curvebuf, &curvebuf_len) || !curvebuf_len)
        return ssh2_err(session, LIBSSH2_ERROR_PROTO, "ECDSA no curve");

    if(ssh2_get_string(decrypted, &pointbuf, &pointbuf_len))
        return ssh2_err(session, LIBSSH2_ERROR_PROTO, "ECDSA no point");

    if(ssh2_get_bignum_bytes(decrypted, &exponent, &exponent_len))
        return ssh2_err(session, LIBSSH2_ERROR_PROTO, "ECDSA no exponent");

    if(wcng_ecdsa_decode_uncompressed_point(pointbuf, pointbuf_len, &q) !=
       LIBSSH2_ERROR_NONE || q.curve != curve)
        return ssh2_err(session, LIBSSH2_ERROR_PROTO,
                        "ECDSA invalid public point");

    if(wcng_privatekey_from_point(session, WCNG_ECC_KEYTYPE_ECDSA,
       &q, exponent, exponent_len,
       &key_handle) != LIBSSH2_ERROR_NONE)
        return ssh2_err(session, LIBSSH2_ERROR_PROTO,
                        "ECDSA could not create key");

    ctx = SSH2_ALLOC(session, sizeof(ssh2_ecdsa_ctx));
    if(!ctx) {
        BCryptDestroyKey(key_handle);
        return ssh2_err(session, LIBSSH2_ERROR_ALLOC,
                        "Unable to allocate memory for private key data");
    }
    ctx->handle = key_handle;
    ctx->curve = curve;

    if(pubkeydata && method) {
        rc = wcng_ecdsa_point_to_pubkey(session, curve, pointbuf, pointbuf_len,
                                        method, pubkeydata, pubkeydata_len);
    }

    if(rc == 0 && ec_ctx)
        *ec_ctx = ctx;
    else
        ssh2_ecdsa_free(ctx, session);

    return rc;
}

/*
 * Minimal DER TLV reader for SEC1 ECPrivateKey:
 * SEQUENCE {
 *   version        INTEGER (1),
 *   privateKey     OCTET STRING,
 *   parameters [0] EXPLICIT OBJECT IDENTIFIER OPTIONAL,
 *   publicKey  [1] EXPLICIT BIT STRING OPTIONAL
 * }
 */
static int wcng_der_read_tlv(const unsigned char **p, const unsigned char *end,
                             unsigned char *tag,
                             const unsigned char **val, size_t *val_len) {
    size_t len;

    if(*p >= end)
        return -1;

    *tag = *(*p)++;
    if(*p >= end)
        return -1;

    len = *(*p)++;
    if(len & 0x80) {
        size_t nbytes = len & 0x7F;
        if(nbytes == 0 || nbytes > sizeof(size_t)
           || (size_t)(end - *p) < nbytes)
            return -1;
        len = 0;
        while(nbytes--)
            len = (len << 8) | *(*p)++;
    }

    if((size_t)(end - *p) < len)
        return -1;

    *val = *p;
    *val_len = len;
    *p += len;
    return 0;
}

static int wcng_ecdsa_pem_parse_der(LIBSSH2_SESSION *session,
                                    const unsigned char *der, size_t der_len,
                                    ssh2_curve_type *out_curve,
                                    const unsigned char **out_priv,
                                    size_t *out_priv_len,
                                    const unsigned char **out_pub,
                                    size_t *out_pub_len) {
    /* NIST P-256 (1.2.840.10045.3.1.7),
       P-384 (1.3.132.0.34),
       P-521 (1.3.132.0.35) */
    static const unsigned char oid_p256[] = { 0x06, 0x08, 0x2A, 0x86, 0x48,
                                              0xCE, 0x3D, 0x03, 0x01, 0x07 };
    static const unsigned char oid_p384[] = { 0x06, 0x05, 0x2B, 0x81, 0x04,
                                              0x00, 0x22 };
    static const unsigned char oid_p521[] = { 0x06, 0x05, 0x2B, 0x81, 0x04,
                                              0x00, 0x23 };

    const unsigned char *p = der, *end = der + der_len;
    const unsigned char *seq, *val;
    size_t seq_len, val_len;
    unsigned char tag;
    int have_curve = 0, have_pub = 0;

    (void)session;

    if(wcng_der_read_tlv(&p, end, &tag, &seq, &seq_len) || tag != 0x30)
        return -1;

    p = seq;
    end = seq + seq_len;

    /* 1. version INTEGER == 1 */
    if(wcng_der_read_tlv(&p, end, &tag, &val, &val_len)
        || tag != 0x02 || val_len != 1 || val[0] != 1)
        return -1;

    /* 2. privateKey OCTET STRING */
    if(wcng_der_read_tlv(&p, end, &tag, out_priv, out_priv_len)
        || tag != 0x04)
        return -1;

    /* 3. Optional [0] parameters and [1] publicKey */
    while(p < end) {
        if(wcng_der_read_tlv(&p, end, &tag, &val, &val_len))
            return -1;

        if(tag == 0xA0) { /* [0] EXPLICIT curve OID */
            if(have_curve)
                return -1; /* Reject duplicate [0] parameters tag */

        if(val_len == sizeof(oid_p256)
            && !memcmp(val, oid_p256, val_len)) {
            *out_curve = SSH2_EC_CURVE_NISTP256;
            have_curve = 1;
        }
        else if(val_len == sizeof(oid_p384)
                && !memcmp(val, oid_p384, val_len)) {
            *out_curve = SSH2_EC_CURVE_NISTP384;
            have_curve = 1;
        }
        else if(val_len == sizeof(oid_p521)
                && !memcmp(val, oid_p521, val_len)) {
            *out_curve = SSH2_EC_CURVE_NISTP521;
            have_curve = 1;
        }
        else
            return -1;
        }
        else if(tag == 0xA1) { /* [1] EXPLICIT BIT STRING publicKey */
            const unsigned char *bp = val, *bend = val + val_len;
            const unsigned char *bits;
            size_t bits_len;
            unsigned char btag;

            if(have_pub)
                return -1; /* Reject duplicate [1] publicKey tag */

            if(wcng_der_read_tlv(&bp, bend, &btag, &bits, &bits_len)
               || btag != 0x03 || bits_len < 2 || bits[0] != 0x00)
                return -1;

            *out_pub = bits + 1; /* skip unused-bits byte (0x00) */
            *out_pub_len = bits_len - 1;
            have_pub = 1;
        }
        else
            return -1; /* Reject unexpected ASN.1 tags */
    }
    return (have_curve && have_pub) ? 0 : -1;
}

static int wcng_ecdsa_pem_to_pubkey(LIBSSH2_SESSION *session,
                                    char **method,
                                    unsigned char **pubkeydata,
                                    size_t *pubkeydata_len,
                                    const char *privkeyfile,
                                    const char *privkeyblob,
                                    size_t privkeyblob_len,
                                    const char *passphrase) {
    unsigned char *der = NULL;
    size_t der_len = 0;
    ssh2_curve_type curve;
    const unsigned char *priv = NULL, *pub = NULL;
    size_t priv_len = 0, pub_len = 0;
    struct ecdsa_point q;
    int rc;

    rc = ssh2_pem_parse(session, PEM_ECDSA_HEADER, PEM_ECDSA_FOOTER,
        privkeyfile, privkeyblob, privkeyblob_len,
        passphrase, &der, &der_len, NULL);
    if(rc)
        return rc;

    if(wcng_ecdsa_pem_parse_der(session, der, der_len, &curve,
        &priv, &priv_len, &pub, &pub_len)
        || wcng_ecdsa_decode_uncompressed_point(pub, pub_len, &q)
           != LIBSSH2_ERROR_NONE || q.curve != curve) {
        ssh2_zero_free(session, der, der_len);
        return LIBSSH2_ERROR_FILE;
    }

    rc = wcng_ecdsa_point_to_pubkey(session, curve, pub, pub_len,
                                    method, pubkeydata, pubkeydata_len);
    ssh2_zero_free(session, der, der_len);
    return rc;
}

/*
 * Creates a new private key given a file or blob and password.
 * ECDSA private key files use the decoding defined in PROTOCOL.key
 * in the OpenSSH source tree.
 */
int ssh2_ecdsa_new_priv(OUT ssh2_ecdsa_ctx **ec_ctx,
                        IN LIBSSH2_SESSION *session,
                        IN const char *filename,
                        IN const char *blob, IN size_t blob_len,
                        IN const char *passphrase) {
    int result;
    unsigned char *der = NULL;
    size_t der_len = 0;
    ssh2_curve_type curve;
    const unsigned char *priv = NULL, *pub = NULL;
    size_t priv_len = 0, pub_len = 0;
    struct ecdsa_point q;
    BCRYPT_KEY_HANDLE key_handle = NULL;

    if(!ec_ctx || !session || (!filename && !blob))
        return LIBSSH2_ERROR_INVAL;

    *ec_ctx = NULL;

    /* Try OpenSSH format first */
    result = wcng_key_from_openssh(session, (void **)ec_ctx, "ssh-ecdsa",
                                   NULL, NULL, NULL,
                                   filename, blob, blob_len, passphrase);
    if(result == 0 || result == LIBSSH2_ERROR_DECRYPT
        || result == LIBSSH2_ERROR_KEYFILE_AUTH_FAILED)
        return result;

    /* Fall back to legacy SEC1 PEM format */
    result = ssh2_pem_parse(session, PEM_ECDSA_HEADER, PEM_ECDSA_FOOTER,
        filename, blob, blob_len,
        passphrase, &der, &der_len, NULL);
    if(result)
        return result;

    if(wcng_ecdsa_pem_parse_der(session, der, der_len, &curve,
        &priv, &priv_len, &pub, &pub_len)
        || wcng_ecdsa_decode_uncompressed_point(pub, pub_len, &q)
           != LIBSSH2_ERROR_NONE
        || q.curve != curve
        || wcng_privatekey_from_point(session, WCNG_ECC_KEYTYPE_ECDSA,
                                      &q, priv, priv_len, &key_handle)
           != LIBSSH2_ERROR_NONE) {
        ssh2_zero_free(session, der, der_len);
        return ssh2_err(session, LIBSSH2_ERROR_PROTO,
                        "Invalid ECDSA PEM private key");
    }

    ssh2_zero_free(session, der, der_len);

    *ec_ctx = SSH2_ALLOC(session, sizeof(ssh2_ecdsa_ctx));
    if(!*ec_ctx) {
        BCryptDestroyKey(key_handle);
        return ssh2_err(session, LIBSSH2_ERROR_ALLOC,
                        "Unable to allocate memory for ECDSA key");
    }

    (*ec_ctx)->curve = curve;
    (*ec_ctx)->handle = key_handle;
    return 0;
}

/*
 * Computes the ECDSA signature of a previously-hashed message
 */
int ssh2_ecdsa_sign(IN ssh2_ecdsa_ctx *ec_ctx,
                    IN LIBSSH2_SESSION *session,
                    IN const unsigned char *hash, IN size_t hash_len,
                    OUT unsigned char **signature, OUT size_t *signature_len)
{
    NTSTATUS status;
    int result = LIBSSH2_ERROR_NONE;

    unsigned char *hash_buffer;

    unsigned char *cng_signature = NULL;
    ULONG cng_signature_len;

    ULONG signature_maxlen;
    unsigned char *signature_ptr;

    *signature = NULL;
    *signature_len = 0;

    /* CNG expects a mutable buffer */
    hash_buffer = SSH2_ALLOC(session, hash_len);
    if(!hash_buffer) {
        result = LIBSSH2_ERROR_ALLOC;
        goto cleanup;
    }

    memcpy(hash_buffer, hash, hash_len);

    status = BCryptSignHash(
        ec_ctx->handle,
        NULL,
        hash_buffer,
        (ULONG)hash_len,
        NULL,
        0,
        &cng_signature_len,
        0);
    if(!BCRYPT_SUCCESS(status)) {
        result = LIBSSH2_ERROR_PUBLICKEY_PROTOCOL;
        goto cleanup;
    }

    cng_signature = SSH2_ALLOC(session, cng_signature_len);
    if(!cng_signature) {
        result = LIBSSH2_ERROR_ALLOC;
        goto cleanup;
    }

    status = BCryptSignHash(
        ec_ctx->handle,
        NULL,
        hash_buffer,
        (ULONG)hash_len,
        cng_signature,
        cng_signature_len,
        &cng_signature_len,
        0);
    if(!BCRYPT_SUCCESS(status)) {
        result = LIBSSH2_ERROR_PUBLICKEY_PROTOCOL;
        goto cleanup;
    }

    /* cng_signature is in IEEE P-1363 format: r || s.
       Convert to ecdsa_signature_blob: mpint(r) || mpint(s) */

    signature_maxlen =
        cng_signature_len / 2 + 5 + /* mpint(r) */
        cng_signature_len / 2 + 5;  /* mpint(s) */

    *signature = SSH2_ALLOC(session, signature_maxlen);
    if(!*signature) {
        result = LIBSSH2_ERROR_ALLOC;
        goto cleanup;
    }
    signature_ptr = *signature;

    if(ssh2_store_bignum_bytes(&signature_ptr,
                               cng_signature,
                               cng_signature_len / 2) &&
       ssh2_store_bignum_bytes(&signature_ptr,
                                  cng_signature + (cng_signature_len / 2),
                                  cng_signature_len / 2)) {
        *signature_len = signature_ptr - *signature;
    }
    else {
        ssh2_deb((session, LIBSSH2_ERROR_STORE_OVERFLOW,
                 "Write operation exceeded buffer size."));
        result = LIBSSH2_ERROR_STORE_OVERFLOW;
        goto cleanup;
    }

cleanup:
    if(result != LIBSSH2_ERROR_NONE && *signature) {
        SSH2_SAFEFREE(session, *signature);
        *signature_len = 0;
    }

    if(cng_signature)
        SSH2_FREE(session, cng_signature);
    if(hash_buffer)
        ssh2_zero_free(session, hash_buffer, hash_len);

    return result;
}

/*
 * returns key curve type that maps to ssh2_curve_type
 */
ssh2_curve_type ssh2_ecdsa_get_curve_type(const ssh2_ecdsa_ctx *ec_ctx)
{
    return ec_ctx->curve;
}

#endif

/*******************************************************************/
/*
 * Windows CNG backend: Key functions
 */

#if LIBSSH2_RSA || LIBSSH2_DSA
static DWORD wcng_pub_priv_write(unsigned char *key, DWORD offset,
                                 const void *buf, const DWORD length)
{
    ssh2_htonu32(key + offset, length);
    offset += 4;

    memcpy(key + offset, buf, length);
    offset += length;

    return offset;
}

static int wcng_pub_priv_parse(LIBSSH2_SESSION *session, char **method,
                               unsigned char **pubkeydata,
                               size_t *pubkeydata_len,
                               unsigned char *pbEncoded, size_t cbEncoded)
{
    unsigned char **rpbDecoded = NULL;
    DWORD *rcbDecoded = NULL;
    char *method_buf = NULL;
    unsigned char *key = NULL;
    DWORD keylen = 0;
    DWORD index, off, length = 0;
    int ret;

    ret = wcng_asn_decode_bns(session, pbEncoded, (DWORD)cbEncoded,
                              &rpbDecoded, &rcbDecoded, &length);
    ssh2_zero_free(session, pbEncoded, cbEncoded);
    if(ret)
        goto cleanup;

    ret = -1;

    if(length == 9) { /* private RSA key */
        static const char method_name[] = "ssh-rsa";
        method_buf = SSH2_ALLOC(session, sizeof(method_name));
        if(!method_buf)
            goto cleanup;
        memcpy(method_buf, method_name, sizeof(method_name));

        if(rcbDecoded[2] > (32 * 1024) ||
           rcbDecoded[1] > (32 * 1024))
            goto cleanup;

        keylen = 4 + (DWORD)sizeof(method_name) - 1 +
                 4 + rcbDecoded[2] +
                 4 + rcbDecoded[1];
        key = SSH2_ALLOC(session, keylen);
        if(!key)
            goto cleanup;

        off = wcng_pub_priv_write(key, 0, method_buf, sizeof(method_name) - 1);
        off = wcng_pub_priv_write(key, off, rpbDecoded[2], rcbDecoded[2]);
        wcng_pub_priv_write(key, off, rpbDecoded[1], rcbDecoded[1]);
        ret = 0; /* success */
    }
    else if(length == 6) { /* private DSA key */
        static const char method_name[] = "ssh-dss";
        method_buf = SSH2_ALLOC(session, sizeof(method_name));
        if(!method_buf)
            goto cleanup;
        memcpy(method_buf, method_name, sizeof(method_name));

        if(rcbDecoded[1] > (32 * 1024) ||
           rcbDecoded[2] > (32 * 1024) ||
           rcbDecoded[3] > (32 * 1024) ||
           rcbDecoded[4] > (32 * 1024))
            goto cleanup;

        keylen = 4 + (DWORD)sizeof(method_name) - 1 +
                 4 + rcbDecoded[1] +
                 4 + rcbDecoded[2] +
                 4 + rcbDecoded[3] +
                 4 + rcbDecoded[4];
        key = SSH2_ALLOC(session, keylen);
        if(!key)
            goto cleanup;

        off = wcng_pub_priv_write(key, 0, method_buf, sizeof(method_name) - 1);
        off = wcng_pub_priv_write(key, off, rpbDecoded[1], rcbDecoded[1]);
        off = wcng_pub_priv_write(key, off, rpbDecoded[2], rcbDecoded[2]);
        off = wcng_pub_priv_write(key, off, rpbDecoded[3], rcbDecoded[3]);
        wcng_pub_priv_write(key, off, rpbDecoded[4], rcbDecoded[4]);
        ret = 0; /* success */
    }

cleanup:

    for(index = 0; index < length; index++) {
        ssh2_zero_free(session, rpbDecoded[index], rcbDecoded[index]);
        rpbDecoded[index] = NULL;
        rcbDecoded[index] = 0;
    }

    SSH2_FREE(session, rpbDecoded);
    SSH2_FREE(session, rcbDecoded);

    if(ret) {
        if(method_buf)
            SSH2_FREE(session, method_buf);
        if(key)
            SSH2_FREE(session, key);
    }
    else {
        *method = method_buf;
        *pubkeydata = key;
        *pubkeydata_len = keylen;
    }

    return ret;
}
#endif /* LIBSSH2_RSA || LIBSSH2_DSA */

#if LIBSSH2_ECDSA || LIBSSH2_RSA
static int wcng_key_from_openssh(LIBSSH2_SESSION *session,
                                 void **key_ctx,
                                 const char *want_method,
                                 char **method,
                                 unsigned char **pubkeydata,
                                 size_t *pubkeydata_len,
                                 const char *privkeyfile,
                                 const char *privkeyblob,
                                 size_t privkeyblob_len,
                                 const char *passphrase)
{
    int rc;
    char *buf = NULL;
    size_t buf_len = 0;
    struct string_buf *decrypted = NULL;
#if LIBSSH2_ECDSA
    ssh2_curve_type curve;
#endif

    if(key_ctx)
        *key_ctx = NULL;

    if(!session)
        return LIBSSH2_ERROR_BAD_USE;

    if(want_method && strlen(want_method) < 7)
        return ssh2_err(session, LIBSSH2_ERROR_PROTO, "type is invalid");

    rc = ssh2_openssh_pem_parse(session, privkeyfile, privkeyblob,
                                privkeyblob_len, passphrase, &decrypted);
    if(rc)
        return rc;

    /* We have a new key file, now try and parse it using supported types */
    rc = ssh2_get_chars(decrypted, &buf, &buf_len);
    if(rc || !buf) {
        rc = ssh2_err(session, LIBSSH2_ERROR_PROTO,
                    "Public key type in decrypted key data not found");
        goto cleanup;
    }

    rc = LIBSSH2_ERROR_FILE;

    /* Avoid unused variable warnings when all branches below are disabled */
    (void)method;
    (void)pubkeydata;
    (void)pubkeydata_len;

#if LIBSSH2_ECDSA
    if(ssh2_pem_ecdsa_curve_type_from_name(buf, buf_len, &curve) == 0 &&
        (!want_method || !strcmp("ssh-ecdsa", want_method)))
        rc = wcng_ecdsa_openssh_priv_to_pubkey(session, curve, decrypted,
                                                method, pubkeydata,
                                                pubkeydata_len,
                                                (ssh2_ecdsa_ctx **)key_ctx);
#endif
#if LIBSSH2_RSA
    if(SSH2_IS_LITERAL(buf, buf_len, "ssh-rsa") &&
        (!want_method || !strcmp("ssh-rsa", want_method)))
        rc = wcng_rsa_openssh_priv_to_pubkey(session, decrypted,
                method,
                pubkeydata, pubkeydata_len,
                (ssh2_rsa_ctx **)key_ctx);
#endif

    if(rc == LIBSSH2_ERROR_FILE)
        rc = ssh2_err(session, LIBSSH2_ERROR_FILE,
                      "Unable to extract public key from private key: "
                      "invalid/unrecognized private key format");

cleanup:
    if(decrypted)
        ssh2_string_buf_free(session, decrypted);

    return rc;
}
#endif /* LIBSSH2_ECDSA || LIBSSH2_RSA */

int ssh2_pub_privkey(LIBSSH2_SESSION *session, char **method,
                     unsigned char **pubkeydata, size_t *pubkeydata_len,
                     const char *privkeyfile,
                     const char *privkeyblob, size_t privkeyblob_len,
                     const char *passphrase)
{
    int rc;
#if LIBSSH2_RSA || LIBSSH2_DSA
    unsigned char *pbEncoded = NULL;
    size_t cbEncoded = 0;
#endif

#if LIBSSH2_ECDSA || LIBSSH2_RSA
    /* Try OpenSSH format */
    rc = wcng_key_from_openssh(session, NULL, NULL, method, pubkeydata,
                               pubkeydata_len, privkeyfile, privkeyblob,
                               privkeyblob_len, passphrase);
    if(rc == 0 || rc == LIBSSH2_ERROR_DECRYPT
       || rc == LIBSSH2_ERROR_KEYFILE_AUTH_FAILED)
        return rc;

#if LIBSSH2_ECDSA
    /* Try legacy SEC1 PEM EC format */
    rc = wcng_ecdsa_pem_to_pubkey(session, method, pubkeydata, pubkeydata_len,
                                  privkeyfile, privkeyblob, privkeyblob_len,
                                  passphrase);
    if(rc == 0 || rc == LIBSSH2_ERROR_DECRYPT
        || rc == LIBSSH2_ERROR_KEYFILE_AUTH_FAILED)
        return rc;
#endif
#endif

#if LIBSSH2_RSA || LIBSSH2_DSA
    /* Fall back to legacy PEM RSA / DSA */
    if(wcng_load_priv(session, privkeyfile, privkeyblob, privkeyblob_len,
                      passphrase, &pbEncoded, &cbEncoded, 1, 1))
        return -1;

    return wcng_pub_priv_parse(session, method, pubkeydata, pubkeydata_len,
                               pbEncoded, cbEncoded);
#else
    (void)session;
    (void)method;
    (void)pubkeydata;
    (void)pubkeydata_len;
    (void)privkeyfile;
    (void)privkeyblob;
    (void)privkeyblob_len;
    (void)passphrase;
    return -1;
#endif
}

/*******************************************************************/
/*
 * Windows CNG backend: Cipher functions
 */
int ssh2_cipher_init(ssh2_cipher_ctx *ctx, SSH2_CIPHER_T(algo),
                     unsigned char *iv, unsigned char *secret, int encrypt)
{
    BCRYPT_KEY_HANDLE hKey;
    BCRYPT_KEY_DATA_BLOB_HEADER *header;
    unsigned char *pbKeyObject, *pbIV, *pbCtr, *pbIVCopy;
    ULONG dwKeyObject, dwIV, dwCtrLength, dwBlockLength, cbData, keylen;
    int ret;

    (void)encrypt;

    ret = BCryptGetProperty(*algo.phAlg, BCRYPT_OBJECT_LENGTH,
                            (unsigned char *)&dwKeyObject,
                            sizeof(dwKeyObject),
                            &cbData, 0);
    if(!BCRYPT_SUCCESS(ret))
        return -1;

    ret = BCryptGetProperty(*algo.phAlg, BCRYPT_BLOCK_LENGTH,
                            (unsigned char *)&dwBlockLength,
                            sizeof(dwBlockLength),
                            &cbData, 0);
    if(!BCRYPT_SUCCESS(ret))
        return -1;

    pbKeyObject = malloc(dwKeyObject);
    if(!pbKeyObject)
        return -1;

    keylen = (ULONG)sizeof(BCRYPT_KEY_DATA_BLOB_HEADER) + algo.dwKeyLength;
    header = malloc(keylen);
    if(!header) {
        free(pbKeyObject);
        return -1;
    }

    header->dwMagic = BCRYPT_KEY_DATA_BLOB_MAGIC;
    header->dwVersion = BCRYPT_KEY_DATA_BLOB_VERSION1;
    header->cbKeyData = algo.dwKeyLength;

    memcpy((unsigned char *)header + sizeof(BCRYPT_KEY_DATA_BLOB_HEADER),
           secret, algo.dwKeyLength);

    ret = BCryptImportKey(*algo.phAlg, NULL, BCRYPT_KEY_DATA_BLOB, &hKey,
                          pbKeyObject, dwKeyObject,
                          (PUCHAR)header, keylen, 0);
    wcng_zero_free(header, keylen);
    if(!BCRYPT_SUCCESS(ret)) {
        wcng_zero_free(pbKeyObject, dwKeyObject);
        return -1;
    }

    pbIV = NULL;
    pbCtr = NULL;
    dwIV = 0;
    dwCtrLength = 0;

    if(algo.useIV || algo.ctrMode) {
        pbIVCopy = malloc(dwBlockLength);
        if(!pbIVCopy) {
            BCryptDestroyKey(hKey);
            wcng_zero_free(pbKeyObject, dwKeyObject);
            return -1;
        }
        memcpy(pbIVCopy, iv, dwBlockLength);

        if(algo.ctrMode) {
            pbCtr = pbIVCopy;
            dwCtrLength = dwBlockLength;
        }
            else if(algo.useIV) {
            pbIV = pbIVCopy;
            dwIV = dwBlockLength;
        }
    }

    ctx->hKey = hKey;
    ctx->pbKeyObject = pbKeyObject;
    ctx->pbIV = pbIV;
    ctx->pbCtr = pbCtr;
    ctx->dwKeyObject = dwKeyObject;
    ctx->dwIV = dwIV;
    ctx->dwBlockLength = dwBlockLength;
    ctx->dwCtrLength = dwCtrLength;

    return 0;
}

/* Increments an AES CTR buffer to prepare it for use with the
   next AES block. */
static void wcng_aes_ctr_increment(unsigned char *ctr, size_t length)
{
    unsigned char *pc;
    unsigned int val, carry;

    pc = ctr + length - 1;
    carry = 1;

    while(pc >= ctr) {
        val = (unsigned int)*pc + carry;
        *pc-- = val & 0xFF;
        carry = val >> 8;
    }
}

/* XOR operation on buffers input1 and input2, result in dst.
   It is safe to use an input buffer as the output buffer. */
static void wcng_xor_data(unsigned char *dst,
                          const unsigned char *input1,
                          const unsigned char *input2,
                          size_t length)
{
    size_t i;

    for(i = 0; i < length; i++)
        *dst++ = *input1++ ^ *input2++;
}

int ssh2_cipher_crypt(ssh2_cipher_ctx *ctx, SSH2_CIPHER_T(algo),
                      int encrypt, unsigned char *block, size_t blocksize,
                      int firstlast)
{
    unsigned char *pbOutput, *pbInput;
    ULONG cbOutput, cbInput;
    NTSTATUS ret;

    (void)algo;
    (void)firstlast;

    cbInput = (ULONG)blocksize;

    if(algo.ctrMode)
        pbInput = ctx->pbCtr;
    else
        pbInput = block;

    if(encrypt || algo.ctrMode)
        ret = BCryptEncrypt(ctx->hKey, pbInput, cbInput, NULL,
                            ctx->pbIV, ctx->dwIV, NULL, 0, &cbOutput, 0);
    else
        ret = BCryptDecrypt(ctx->hKey, pbInput, cbInput, NULL,
                            ctx->pbIV, ctx->dwIV, NULL, 0, &cbOutput, 0);

    if(BCRYPT_SUCCESS(ret)) {
        pbOutput = malloc(cbOutput);
        if(pbOutput) {
            if(encrypt || algo.ctrMode)
                ret = BCryptEncrypt(ctx->hKey, pbInput, cbInput, NULL,
                                    ctx->pbIV, ctx->dwIV,
                                    pbOutput, cbOutput, &cbOutput, 0);
            else
                ret = BCryptDecrypt(ctx->hKey, pbInput, cbInput, NULL,
                                    ctx->pbIV, ctx->dwIV,
                                    pbOutput, cbOutput, &cbOutput, 0);

        if(BCRYPT_SUCCESS(ret)) {
            if(algo.ctrMode) {
                /* CTR mode intentionally XORs in place:
                block = block XOR pbOutput. */
                wcng_xor_data(block, block, pbOutput, blocksize);
                wcng_aes_ctr_increment(ctx->pbCtr, ctx->dwCtrLength);
            }
            else
                memcpy(block, pbOutput, cbOutput);
            }

            wcng_zero_free(pbOutput, cbOutput);
        }
        else
            ret = (NTSTATUS)STATUS_NO_MEMORY;
    }

    return BCRYPT_SUCCESS(ret) ? 0 : -1;
}

void ssh2_cipher_dtor(ssh2_cipher_ctx *ctx)
{
    BCryptDestroyKey(ctx->hKey);
    ctx->hKey = NULL;

    wcng_zero_free(ctx->pbKeyObject, ctx->dwKeyObject);
    ctx->pbKeyObject = NULL;
    ctx->dwKeyObject = 0;

    wcng_zero_free(ctx->pbIV, ctx->dwBlockLength);
    ctx->pbIV = NULL;
    ctx->dwBlockLength = 0;

    wcng_zero_free(ctx->pbCtr, ctx->dwCtrLength);
    ctx->pbCtr = NULL;
    ctx->dwCtrLength = 0;
}

/*******************************************************************/
/*
 * Windows CNG backend: Diffie-Hellman support.
 */

void ssh2_dh_init(ssh2_dh_ctx *dhctx)
{
    /* Random from client */
    dhctx->dh_handle = NULL;
    dhctx->dh_params = NULL;
    dhctx->dh_privbn = NULL;
}

void ssh2_dh_dtor(ssh2_dh_ctx *dhctx)
{
    if(dhctx->dh_handle) {
        BCryptDestroyKey(dhctx->dh_handle);
        dhctx->dh_handle = NULL;
    }
    if(dhctx->dh_params) {
        /* Since public dh_params are shared in clear text,
        * we do not need to securely zero them out here */
        free(dhctx->dh_params);
        dhctx->dh_params = NULL;
    }
    if(dhctx->dh_privbn) {
        ssh2_bn_free(dhctx->dh_privbn);
        dhctx->dh_privbn = NULL;
    }
}

static size_t wcng_round_down(size_t number, size_t multiple)
{
    return (number / multiple) * multiple;
}

/* Generates a Diffie-Hellman key pair using base `g', prime `p' and the given
 * `group_order'. Can use the given big number context `bnctx' if needed.  The
 * private key is stored as opaque in the Diffie-Hellman context `*dhctx' and
 * the public key is returned in `pub'. 0 is returned upon success, else -1. */
int ssh2_dh_key_pair(ssh2_dh_ctx *dhctx, ssh2_bn *pub, const ssh2_bn *g,
                     const ssh2_bn *p, int group_order, ssh2_bn_ctx *bnctx)
{
    const int hasAlgDHwithKDF = ssh2_wcng.hasAlgDHwithKDF;

    (void)bnctx;

    if(group_order <= 0)
        return -1;

    while(ssh2_wcng.hAlgDH && hasAlgDHwithKDF != -1) {
        BCRYPT_DH_PARAMETER_HEADER *dh_params;
        ULONG dh_params_len;
        int status;
        /* The DH provider requires keys to be multiples of 64 bits. Since
        * group_order can be values like 257, we round down to the nearest
        * multiple of 8 bytes (64 bits / 8) to meet this requirement for key
        * exchange success. */
        size_t group_order_round = wcng_round_down(group_order, 8);
        ULONG key_length_bytes = (ULONG)max(group_order_round,
                                            max(g->length, p->length));
        BCRYPT_DH_KEY_BLOB *dh_key_blob;
        LPCWSTR key_type;

        /* Prepare a key pair; pass the in the bit length of the key,
        * but the key is not ready for consumption until it is finalized. */
        status = BCryptGenerateKeyPair(ssh2_wcng.hAlgDH,
                                        &dhctx->dh_handle,
                                        key_length_bytes * 8, 0);
        if(!BCRYPT_SUCCESS(status))
            return -1;

        dh_params_len = (ULONG)sizeof(*dh_params) + 2 * key_length_bytes;
        dh_params = malloc(dh_params_len);
        if(!dh_params)
            return -1;

        /* Populate DH parameters blob; after the header follows the `p`
        * value and the `g` value. */
        dh_params->cbLength = dh_params_len;
        dh_params->dwMagic = BCRYPT_DH_PARAMETERS_MAGIC;
        dh_params->cbKeyLength = key_length_bytes;
        wcng_memcpy_with_be_padding((unsigned char *)dh_params +
                                    sizeof(*dh_params),
                                    key_length_bytes, p->bignum, p->length);
        wcng_memcpy_with_be_padding((unsigned char *)dh_params +
                                    sizeof(*dh_params) + key_length_bytes,
                                    key_length_bytes, g->bignum, g->length);

        status = BCryptSetProperty(dhctx->dh_handle, BCRYPT_DH_PARAMETERS,
                                   (PUCHAR)dh_params, dh_params_len, 0);
        if(hasAlgDHwithKDF == -1)
            /* We know that the raw KDF is not supported, so discard this. */
            free(dh_params);
        else
            /* Pass ownership to dhctx; these parameters are freed when
             * the context is destroyed. We need to keep the parameters more
             * easily available so that we have access to the `g` value when
             * ssh2_dh_secret() is called later. */
            dhctx->dh_params = dh_params;

        dh_params = NULL;

        if(!BCRYPT_SUCCESS(status))
            return -1;

        status = BCryptFinalizeKeyPair(dhctx->dh_handle, 0);
        if(!BCRYPT_SUCCESS(status))
            return -1;

        key_length_bytes = 0;
        if(hasAlgDHwithKDF == 1)
            /* Now we need to extract the public portion of the key so that we
            * set it in the `pub` bignum to satisfy our caller.
            * First measure up the size of the required buffer. */
            key_type = BCRYPT_DH_PUBLIC_BLOB;
        else
            /* We also need to extract the private portion of the key to
            * set it in the `*dhctx' bignum if the raw KDF is not supported.
            * First measure up the size of the required buffer. */
            key_type = BCRYPT_DH_PRIVATE_BLOB;

        status = BCryptExportKey(dhctx->dh_handle, NULL, key_type,
                                 NULL, 0, &key_length_bytes, 0);
        if(!BCRYPT_SUCCESS(status))
            return -1;

        dh_key_blob = malloc(key_length_bytes);
        if(!dh_key_blob)
            return -1;

        status = BCryptExportKey(dhctx->dh_handle, NULL, key_type,
                                 (PUCHAR)dh_key_blob, key_length_bytes,
                                 &key_length_bytes, 0);
        if(!BCRYPT_SUCCESS(status)) {
            if(hasAlgDHwithKDF == 1)
                /* We have no private data, because raw KDF is supported */
                free(dh_key_blob);
            else /* we may have potentially private data, use secure free */
                wcng_zero_free(dh_key_blob, key_length_bytes);
            return -1;
        }

        if(hasAlgDHwithKDF == -1) {
            /* We know that the raw KDF is not supported, so discard this */
            BCryptDestroyKey(dhctx->dh_handle);
            dhctx->dh_handle = NULL;
        }

        /* BCRYPT_DH_PUBLIC_BLOB corresponds to a BCRYPT_DH_KEY_BLOB header
         * followed by the Modulus, Generator and Public data. Those components
         * each have equal size, specified by dh_key_blob->cbKey. */
        if(wcng_bn_resize(pub, dh_key_blob->cbKey)) {
            if(hasAlgDHwithKDF == 1)
                /* We have no private data, because raw KDF is supported */
                free(dh_key_blob);
            else /* we may have potentially private data, use secure free */
                wcng_zero_free(dh_key_blob, key_length_bytes);
            return -1;
        }

        /* Copy the public key data into the public bignum data buffer */
        memcpy(pub->bignum, (unsigned char *)dh_key_blob +
                            sizeof(*dh_key_blob) + 2 * dh_key_blob->cbKey,
               dh_key_blob->cbKey);
        wcng_bn_normalize(pub);

        if(dh_key_blob->dwMagic == BCRYPT_DH_PRIVATE_MAGIC) {
            /* BCRYPT_DH_PRIVATE_BLOB additionally contains the Private data */
            dhctx->dh_privbn = ssh2_bn_init();
            if(!dhctx->dh_privbn) {
                wcng_zero_free(dh_key_blob, key_length_bytes);
                return -1;
            }
            if(wcng_bn_resize(dhctx->dh_privbn, dh_key_blob->cbKey)) {
                wcng_zero_free(dh_key_blob, key_length_bytes);
                return -1;
            }

            /* Copy the private key data into the dhctx bignum data buffer */
            memcpy(dhctx->dh_privbn->bignum, (unsigned char *)dh_key_blob +
                                            sizeof(*dh_key_blob) +
                                            3 * dh_key_blob->cbKey,
                    dh_key_blob->cbKey);

            /* Make sure the private key is an odd number, because only
            * odd primes can be used with the RSA-based fallback while
            * DH itself does not seem to care about it being odd or not. */
            if(!(dhctx->dh_privbn->bignum[dhctx->dh_privbn->length - 1] % 2)) {
                wcng_zero_free(dh_key_blob, key_length_bytes);
                /* discard everything first, then try again */
                ssh2_dh_dtor(dhctx);
                ssh2_dh_init(dhctx);
                continue;
            }
        }

        wcng_zero_free(dh_key_blob, key_length_bytes);

        return 0;
    }

    /* Generate x and e */
    dhctx->dh_privbn = ssh2_bn_init();
    if(!dhctx->dh_privbn)
        return -1;
    if(wcng_bn_random(dhctx->dh_privbn, (group_order * 8) - 1, 0, -1))
        return -1;
    if(wcng_bn_mod_exp(pub, g, dhctx->dh_privbn, p))
        return -1;
    wcng_bn_normalize(pub);

    return 0;
}

/* Validate that the peer's Diffie-Hellman public value `f' lies in the safe
 * range 1 < f < p-1 and carries at least four set bits, matching the check
 * the other crypto backends perform. `f' and `p' are the big-endian values
 * as stored by ssh2_bn_from_bin(). Returns 0 when valid, negative otherwise.
 */
int ssh2_dh_validate(const ssh2_bn *f, const ssh2_bn *p)
{
    const unsigned char *fb, *pb, *q;
    unsigned char *pm1;
    size_t flen, plen, pm1len, i, bits_set = 0;
    int ret;

    if(!f || !f->bignum || !p || !p->bignum)
        return -4;

    /* strip leading zero bytes to normalize the big-endian values */
    fb = f->bignum;
    flen = f->length;
    while(flen && !*fb) {
        fb++;
        flen--;
    }
    pb = p->bignum;
    plen = p->length;
    while(plen && !*pb) {
        pb++;
        plen--;
    }

    /* f <= 1 */
    if(flen == 0 || (flen == 1 && fb[0] <= 1))
        return -1;

    /* reject f >= p - 1, i.e. require f <= p - 2 */
    if(plen == 0)
        return -4;
    pm1 = malloc(plen);
    if(!pm1)
        return -4;
    memcpy(pm1, pb, plen);
    for(i = plen; i-- > 0;) {
        if(pm1[i]--)  /* subtract one with borrow, big-endian */
        break;
    }
    q = pm1;
    pm1len = plen;
    while(pm1len && !*q) {
        q++;
        pm1len--;
    }
    ret = (flen > pm1len ||
           (flen == pm1len && memcmp(fb, q, flen) >= 0)) ? -2 : 0;
    free(pm1);
    if(ret)
        return ret;

    /* require at least four set bits, as the other backends do */
    for(i = 0; i < flen; i++) {
        unsigned char b = fb[i];
        while(b) {
            bits_set += (size_t)(b & 1U);
            b >>= 1;
        }
    }
    if(bits_set < 4)
        return -3;

    return 0;
}

/* Computes the Diffie-Hellman secret from the previously created context
 * `*dhctx', the public key `f' from the other party and the same prime `p'
 * used at context creation. The result is stored in `secret'.  0 is returned
 * upon success, else -1.  */
int ssh2_dh_secret(ssh2_dh_ctx *dhctx, ssh2_bn *secret,
                   const ssh2_bn *f, const ssh2_bn *p, ssh2_bn_ctx *bnctx)
{
    (void)bnctx;

    if(ssh2_dh_validate(f, p))  /* Verify if parameters are valid */
        return -1;

    if(ssh2_wcng.hAlgDH && ssh2_wcng.hasAlgDHwithKDF != -1 &&
       dhctx->dh_handle && dhctx->dh_params && f) {
        BCRYPT_KEY_HANDLE peer_public = NULL;
        BCRYPT_SECRET_HANDLE agreement = NULL;
        ULONG secret_len_bytes = 0;
        NTSTATUS status;
        BCRYPT_DH_KEY_BLOB *public_blob;
        ULONG key_length_bytes = (ULONG)max(f->length,
                                            dhctx->dh_params->cbKeyLength);
        ULONG public_blob_len = (ULONG)(sizeof(*public_blob) +
                                        3 * key_length_bytes);

        {
            /* Populate a BCRYPT_DH_KEY_BLOB; after the header follows the
            * Modulus, Generator and Public data. Those components must have
            * equal size in this representation. */
            unsigned char *dest;
            unsigned char *src;

            public_blob = malloc(public_blob_len);
            if(!public_blob)
                return -1;

            public_blob->dwMagic = BCRYPT_DH_PUBLIC_MAGIC;
            public_blob->cbKey = key_length_bytes;

            dest = (unsigned char *)(public_blob + 1);
            src = (unsigned char *)(dhctx->dh_params + 1);

            /* Modulus (the p-value from the first call) */
            wcng_memcpy_with_be_padding(dest, key_length_bytes,
                                        src, dhctx->dh_params->cbKeyLength);
            /* Generator (the g-value from the first call) */
            wcng_memcpy_with_be_padding(dest + key_length_bytes,
                                        key_length_bytes,
                                        src + dhctx->dh_params->cbKeyLength,
                                        dhctx->dh_params->cbKeyLength);
            /* Public from the peer */
            wcng_memcpy_with_be_padding(dest + 2 * key_length_bytes,
                                        key_length_bytes,
                                        f->bignum, f->length);
        }

        /* Import the peer public key information */
        status = BCryptImportKeyPair(ssh2_wcng.hAlgDH, NULL,
                                     BCRYPT_DH_PUBLIC_BLOB, &peer_public,
                                     (PUCHAR)public_blob, public_blob_len, 0);
        if(!BCRYPT_SUCCESS(status))
            goto out;

        /* Set up a handle that we can use to establish the shared secret
         * between ourselves (our saved dh_handle) and the peer. */
        status = BCryptSecretAgreement(dhctx->dh_handle, peer_public,
                                       &agreement, 0);
        if(!BCRYPT_SUCCESS(status))
            goto out;

        /* Compute the size of the buffer that is needed to hold the derived
         * shared secret. */
        status = BCryptDeriveKey(agreement, BCRYPT_KDF_RAW_SECRET, NULL, NULL,
                                 0, &secret_len_bytes, 0);
        if(!BCRYPT_SUCCESS(status)) {
            if(status == STATUS_NOT_SUPPORTED)
                /* Before Windows 10.14393 / Server 2016 */
                ssh2_wcng.hasAlgDHwithKDF = -1;
            goto out;
        }

        /* Expand the secret bignum to be ready to receive the derived secret
         * */
        if(wcng_bn_resize(secret, secret_len_bytes)) {
            status = (NTSTATUS)STATUS_NO_MEMORY;
            goto out;
        }

        /* Populate the secret bignum */
        status = BCryptDeriveKey(agreement, BCRYPT_KDF_RAW_SECRET, NULL,
                                 secret->bignum, secret_len_bytes,
                                 &secret_len_bytes, 0);
        if(!BCRYPT_SUCCESS(status)) {
            if(status == STATUS_NOT_SUPPORTED)
                /* Before Windows 10.14393 / Server 2016 */
                ssh2_wcng.hasAlgDHwithKDF = -1;
            goto out;
        }

        /* Counter to all the other data in the BCrypt APIs, the raw secret is
         * returned to us in host byte order, so we need to swap it to big
         * endian order. */
        ssh2_swap_bytes(secret->bignum, secret->length);
        wcng_bn_normalize(secret);

        status = 0;
        ssh2_wcng.hasAlgDHwithKDF = 1;

out:
        if(peer_public)
            BCryptDestroyKey(peer_public);
        if(agreement)
            BCryptDestroySecret(agreement);

        free(public_blob);

        if(status == STATUS_NOT_SUPPORTED && ssh2_wcng.hasAlgDHwithKDF == -1)
            goto fallback; /* fallback to RSA-based implementation */

        return BCRYPT_SUCCESS(status) ? 0 : -1;
    }

fallback:
    /* Compute the shared secret */
    if(wcng_bn_mod_exp(secret, f, dhctx->dh_privbn, p))
        return -1;
    wcng_bn_normalize(secret);

    return 0;
}

#endif /* LIBSSH2_WINCNG */
