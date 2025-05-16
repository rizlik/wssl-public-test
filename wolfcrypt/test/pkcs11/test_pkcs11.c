/* test_pkcs11.c
 *
 * Copyright (C) 2006-2025 wolfSSL Inc.
 *
 * This file is part of wolfSSL.
 *
 * wolfSSL is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 *
 * wolfSSL is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1335, USA
 */

/* This is a utility for testing a PKCS#11 library using the wolfCrypt
 * PKCS#11 helper functions. */

#ifdef HAVE_CONFIG_H
    #include <config.h>
#endif

#if !defined(WOLFSSL_USER_SETTINGS) && !defined(WOLFSSL_NO_OPTIONS_H)
    #include <wolfssl/options.h>
#endif
#include <wolfssl/wolfcrypt/settings.h>

#ifdef USE_FLAT_TEST_H
    #ifdef HAVE_CONFIG_H
        #include "../test_paths.h"
    #endif
    #include "../test.h"
#else
    #ifdef HAVE_CONFIG_H
        #include "wolfcrypt/test/test_paths.h"
    #endif
    #include "wolfcrypt/test/test.h"
#endif

#include <wolfssl/wolfcrypt/wc_pkcs11.h>

#ifndef HAVE_WOLFCRYPT_TEST_OPTIONS
/* func_args from test.h, so don't have to pull in other stuff */
typedef struct func_args {
    int    argc;
    char** argv;
    wc_test_ret_t return_code;
} func_args;
#endif /* !HAVE_WOLFCRYPT_TEST_OPTIONS */

#define WC11_CHK_TRU(x) do { \
    if (!(x)) { \
        fprintf(stderr, "%s:%d Error: %s failed with %d\n", __FILE__, __LINE__, #x, ret); \
        ret = 1; \
        goto cleanup; \
    } \
} while(0)

#define WC11_CHK(x) do { \
    ret = (wc_test_ret_t)(x); \
    if (ret != 0) { \
        fprintf(stderr, "%s:%d Error: %s failed with %d\n", __FILE__, __LINE__, #x, ret); \
        goto cleanup; \
    } \
} while(0)

#define TEST(dev, f) do { \
    CK_SESSION_HANDLE s; \
    XMEMSET(&s, 0, sizeof(s)); \
    WC11_CHK(pkcs11_open_session(&s, dev));\
    WC11_CHK(f(&s, dev));\
    pkcs11_close_session(&s, dev); \
} while(0)

//static CK_OBJECT_CLASS privateKeyClass = CKO_PRIVATE_KEY;
static CK_OBJECT_CLASS secretKeyClass  = CKO_SECRET_KEY;
static CK_OBJECT_CLASS privKeyClass    = CKO_PRIVATE_KEY;

static CK_KEY_TYPE genKeyType  = CKK_GENERIC_SECRET;
static CK_KEY_TYPE aesKeyType  = CKK_AES;
static CK_KEY_TYPE rsaKeyType  = CKK_RSA;

static CK_BBOOL    ckTrue  = CK_TRUE;

static unsigned char key128[] = {
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
    0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
};

static unsigned char key256[] = {
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
    0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
    0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
};

static unsigned char rsa_2048_modulus[] = {
    0xC3, 0x03, 0xD1, 0x2B, 0xFE, 0x39, 0xA4, 0x32,
    0x45, 0x3B, 0x53, 0xC8, 0x84, 0x2B, 0x2A, 0x7C,
    0x74, 0x9A, 0xBD, 0xAA, 0x2A, 0x52, 0x07, 0x47,
    0xD6, 0xA6, 0x36, 0xB2, 0x07, 0x32, 0x8E, 0xD0,
    0xBA, 0x69, 0x7B, 0xC6, 0xC3, 0x44, 0x9E, 0xD4,
    0x81, 0x48, 0xFD, 0x2D, 0x68, 0xA2, 0x8B, 0x67,
    0xBB, 0xA1, 0x75, 0xC8, 0x36, 0x2C, 0x4A, 0xD2,
    0x1B, 0xF7, 0x8B, 0xBA, 0xCF, 0x0D, 0xF9, 0xEF,
    0xEC, 0xF1, 0x81, 0x1E, 0x7B, 0x9B, 0x03, 0x47,
    0x9A, 0xBF, 0x65, 0xCC, 0x7F, 0x65, 0x24, 0x69,
    0xA6, 0xE8, 0x14, 0x89, 0x5B, 0xE4, 0x34, 0xF7,
    0xC5, 0xB0, 0x14, 0x93, 0xF5, 0x67, 0x7B, 0x3A,
    0x7A, 0x78, 0xE1, 0x01, 0x56, 0x56, 0x91, 0xA6,
    0x13, 0x42, 0x8D, 0xD2, 0x3C, 0x40, 0x9C, 0x4C,
    0xEF, 0xD1, 0x86, 0xDF, 0x37, 0x51, 0x1B, 0x0C,
    0xA1, 0x3B, 0xF5, 0xF1, 0xA3, 0x4A, 0x35, 0xE4,
    0xE1, 0xCE, 0x96, 0xDF, 0x1B, 0x7E, 0xBF, 0x4E,
    0x97, 0xD0, 0x10, 0xE8, 0xA8, 0x08, 0x30, 0x81,
    0xAF, 0x20, 0x0B, 0x43, 0x14, 0xC5, 0x74, 0x67,
    0xB4, 0x32, 0x82, 0x6F, 0x8D, 0x86, 0xC2, 0x88,
    0x40, 0x99, 0x36, 0x83, 0xBA, 0x1E, 0x40, 0x72,
    0x22, 0x17, 0xD7, 0x52, 0x65, 0x24, 0x73, 0xB0,
    0xCE, 0xEF, 0x19, 0xCD, 0xAE, 0xFF, 0x78, 0x6C,
    0x7B, 0xC0, 0x12, 0x03, 0xD4, 0x4E, 0x72, 0x0D,
    0x50, 0x6D, 0x3B, 0xA3, 0x3B, 0xA3, 0x99, 0x5E,
    0x9D, 0xC8, 0xD9, 0x0C, 0x85, 0xB3, 0xD9, 0x8A,
    0xD9, 0x54, 0x26, 0xDB, 0x6D, 0xFA, 0xAC, 0xBB,
    0xFF, 0x25, 0x4C, 0xC4, 0xD1, 0x79, 0xF4, 0x71,
    0xD3, 0x86, 0x40, 0x18, 0x13, 0xB0, 0x63, 0xB5,
    0x72, 0x4E, 0x30, 0xC4, 0x97, 0x84, 0x86, 0x2D,
    0x56, 0x2F, 0xD7, 0x15, 0xF7, 0x7F, 0xC0, 0xAE,
    0xF5, 0xFC, 0x5B, 0xE5, 0xFB, 0xA1, 0xBA, 0xD3
};

static unsigned char rsa_2048_pub_exp[] = {
    0x01, 0x00, 0x01
};

static unsigned char rsa_2048_priv_exp[] = {
    0xA2, 0xE6, 0xD8, 0x5F, 0x10, 0x71, 0x64, 0x08,
    0x9E, 0x2E, 0x6D, 0xD1, 0x6D, 0x1E, 0x85, 0xD2,
    0x0A, 0xB1, 0x8C, 0x47, 0xCE, 0x2C, 0x51, 0x6A,
    0xA0, 0x12, 0x9E, 0x53, 0xDE, 0x91, 0x4C, 0x1D,
    0x6D, 0xEA, 0x59, 0x7B, 0xF2, 0x77, 0xAA, 0xD9,
    0xC6, 0xD9, 0x8A, 0xAB, 0xD8, 0xE1, 0x16, 0xE4,
    0x63, 0x26, 0xFF, 0xB5, 0x6C, 0x13, 0x59, 0xB8,
    0xE3, 0xA5, 0xC8, 0x72, 0x17, 0x2E, 0x0C, 0x9F,
    0x6F, 0xE5, 0x59, 0x3F, 0x76, 0x6F, 0x49, 0xB1,
    0x11, 0xC2, 0x5A, 0x2E, 0x16, 0x29, 0x0D, 0xDE,
    0xB7, 0x8E, 0xDC, 0x40, 0xD5, 0xA2, 0xEE, 0xE0,
    0x1E, 0xA1, 0xF4, 0xBE, 0x97, 0xDB, 0x86, 0x63,
    0x96, 0x14, 0xCD, 0x98, 0x09, 0x60, 0x2D, 0x30,
    0x76, 0x9C, 0x3C, 0xCD, 0xE6, 0x88, 0xEE, 0x47,
    0x92, 0x79, 0x0B, 0x5A, 0x00, 0xE2, 0x5E, 0x5F,
    0x11, 0x7C, 0x7D, 0xF9, 0x08, 0xB7, 0x20, 0x06,
    0x89, 0x2A, 0x5D, 0xFD, 0x00, 0xAB, 0x22, 0xE1,
    0xF0, 0xB3, 0xBC, 0x24, 0xA9, 0x5E, 0x26, 0x0E,
    0x1F, 0x00, 0x2D, 0xFE, 0x21, 0x9A, 0x53, 0x5B,
    0x6D, 0xD3, 0x2B, 0xAB, 0x94, 0x82, 0x68, 0x43,
    0x36, 0xD8, 0xF6, 0x2F, 0xC6, 0x22, 0xFC, 0xB5,
    0x41, 0x5D, 0x0D, 0x33, 0x60, 0xEA, 0xA4, 0x7D,
    0x7E, 0xE8, 0x4B, 0x55, 0x91, 0x56, 0xD3, 0x5C,
    0x57, 0x8F, 0x1F, 0x94, 0x17, 0x2F, 0xAA, 0xDE,
    0xE9, 0x9E, 0xA8, 0xF4, 0xCF, 0x8A, 0x4C, 0x8E,
    0xA0, 0xE4, 0x56, 0x73, 0xB2, 0xCF, 0x4F, 0x86,
    0xC5, 0x69, 0x3C, 0xF3, 0x24, 0x20, 0x8B, 0x5C,
    0x96, 0x0C, 0xFA, 0x6B, 0x12, 0x3B, 0x9A, 0x67,
    0xC1, 0xDF, 0xC6, 0x96, 0xB2, 0xA5, 0xD5, 0x92,
    0x0D, 0x9B, 0x09, 0x42, 0x68, 0x24, 0x10, 0x45,
    0xD4, 0x50, 0xE4, 0x17, 0x39, 0x48, 0xD0, 0x35,
    0x8B, 0x94, 0x6D, 0x11, 0xDE, 0x8F, 0xCA, 0x59,
};

static unsigned char rsa_2048_p[] = {
    0xEA, 0x24, 0xA7, 0xF9, 0x69, 0x33, 0xE9, 0x71,
    0xDC, 0x52, 0x7D, 0x88, 0x21, 0x28, 0x2F, 0x49,
    0xDE, 0xBA, 0x72, 0x16, 0xE9, 0xCC, 0x47, 0x7A,
    0x88, 0x0D, 0x94, 0x57, 0x84, 0x58, 0x16, 0x3A,
    0x81, 0xB0, 0x3F, 0xA2, 0xCF, 0xA6, 0x6C, 0x1E,
    0xB0, 0x06, 0x29, 0x00, 0x8F, 0xE7, 0x77, 0x76,
    0xAC, 0xDB, 0xCA, 0xC7, 0xD9, 0x5E, 0x9B, 0x3F,
    0x26, 0x90, 0x52, 0xAE, 0xFC, 0x38, 0x90, 0x00,
    0x14, 0xBB, 0xB4, 0x0F, 0x58, 0x94, 0xE7, 0x2F,
    0x6A, 0x7E, 0x1C, 0x4F, 0x41, 0x21, 0xD4, 0x31,
    0x59, 0x1F, 0x4E, 0x8A, 0x1A, 0x8D, 0xA7, 0x57,
    0x6C, 0x22, 0xD8, 0xE5, 0xF4, 0x7E, 0x32, 0xA6,
    0x10, 0xCB, 0x64, 0xA5, 0x55, 0x03, 0x87, 0xA6,
    0x27, 0x05, 0x8C, 0xC3, 0xD7, 0xB6, 0x27, 0xB2,
    0x4D, 0xBA, 0x30, 0xDA, 0x47, 0x8F, 0x54, 0xD3,
    0x3D, 0x8B, 0x84, 0x8D, 0x94, 0x98, 0x58, 0xA5,
};

static unsigned char rsa_2048_q[] = {
    0xD5, 0x38, 0x1B, 0xC3, 0x8F, 0xC5, 0x93, 0x0C,
    0x47, 0x0B, 0x6F, 0x35, 0x92, 0xC5, 0xB0, 0x8D,
    0x46, 0xC8, 0x92, 0x18, 0x8F, 0xF5, 0x80, 0x0A,
    0xF7, 0xEF, 0xA1, 0xFE, 0x80, 0xB9, 0xB5, 0x2A,
    0xBA, 0xCA, 0x18, 0xB0, 0x5D, 0xA5, 0x07, 0xD0,
    0x93, 0x8D, 0xD8, 0x9C, 0x04, 0x1C, 0xD4, 0x62,
    0x8E, 0xA6, 0x26, 0x81, 0x01, 0xFF, 0xCE, 0x8A,
    0x2A, 0x63, 0x34, 0x35, 0x40, 0xAA, 0x6D, 0x80,
    0xDE, 0x89, 0x23, 0x6A, 0x57, 0x4D, 0x9E, 0x6E,
    0xAD, 0x93, 0x4E, 0x56, 0x90, 0x0B, 0x6D, 0x9D,
    0x73, 0x8B, 0x0C, 0xAE, 0x27, 0x3D, 0xDE, 0x4E,
    0xF0, 0xAA, 0xC5, 0x6C, 0x78, 0x67, 0x6C, 0x94,
    0x52, 0x9C, 0x37, 0x67, 0x6C, 0x2D, 0xEF, 0xBB,
    0xAF, 0xDF, 0xA6, 0x90, 0x3C, 0xC4, 0x47, 0xCF,
    0x8D, 0x96, 0x9E, 0x98, 0xA9, 0xB4, 0x9F, 0xC5,
    0xA6, 0x50, 0xDC, 0xB3, 0xF0, 0xFB, 0x74, 0x17,
};

static unsigned char rsa_2048_dP[] = {
    0x5E, 0x83, 0x09, 0x62, 0xBD, 0xBA, 0x7C, 0xA2,
    0xBF, 0x42, 0x74, 0xF5, 0x7C, 0x1C, 0xD2, 0x69,
    0xC9, 0x04, 0x0D, 0x85, 0x7E, 0x3E, 0x3D, 0x24,
    0x12, 0xC3, 0x18, 0x7B, 0xF3, 0x29, 0xF3, 0x5F,
    0x0E, 0x76, 0x6C, 0x59, 0x75, 0xE4, 0x41, 0x84,
    0x69, 0x9D, 0x32, 0xF3, 0xCD, 0x22, 0xAB, 0xB0,
    0x35, 0xBA, 0x4A, 0xB2, 0x3C, 0xE5, 0xD9, 0x58,
    0xB6, 0x62, 0x4F, 0x5D, 0xDE, 0xE5, 0x9E, 0x0A,
    0xCA, 0x53, 0xB2, 0x2C, 0xF7, 0x9E, 0xB3, 0x6B,
    0x0A, 0x5B, 0x79, 0x65, 0xEC, 0x6E, 0x91, 0x4E,
    0x92, 0x20, 0xF6, 0xFC, 0xFC, 0x16, 0xED, 0xD3,
    0x76, 0x0C, 0xE2, 0xEC, 0x7F, 0xB2, 0x69, 0x13,
    0x6B, 0x78, 0x0E, 0x5A, 0x46, 0x64, 0xB4, 0x5E,
    0xB7, 0x25, 0xA0, 0x5A, 0x75, 0x3A, 0x4B, 0xEF,
    0xC7, 0x3C, 0x3E, 0xF7, 0xFD, 0x26, 0xB8, 0x20,
    0xC4, 0x99, 0x0A, 0x9A, 0x73, 0xBE, 0xC3, 0x19,
};

static unsigned char rsa_2048_dQ[] = {
    0xBA, 0x44, 0x93, 0x14, 0xAC, 0x34, 0x19, 0x3B,
    0x5F, 0x91, 0x60, 0xAC, 0xF7, 0xB4, 0xD6, 0x81,
    0x05, 0x36, 0x51, 0x53, 0x3D, 0xE8, 0x65, 0xDC,
    0xAF, 0x2E, 0xDC, 0x61, 0x3E, 0xC9, 0x7D, 0xB8,
    0x7F, 0x87, 0xF0, 0x3B, 0x9B, 0x03, 0x82, 0x29,
    0x37, 0xCE, 0x72, 0x4E, 0x11, 0xD5, 0xB1, 0xC1,
    0x0C, 0x07, 0xA0, 0x99, 0x91, 0x4A, 0x8D, 0x7F,
    0xEC, 0x79, 0xCF, 0xF1, 0x39, 0xB5, 0xE9, 0x85,
    0xEC, 0x62, 0xF7, 0xDA, 0x7D, 0xBC, 0x64, 0x4D,
    0x22, 0x3C, 0x0E, 0xF2, 0xD6, 0x51, 0xF5, 0x87,
    0xD8, 0x99, 0xC0, 0x11, 0x20, 0x5D, 0x0F, 0x29,
    0xFD, 0x5B, 0xE2, 0xAE, 0xD9, 0x1C, 0xD9, 0x21,
    0x56, 0x6D, 0xFC, 0x84, 0xD0, 0x5F, 0xED, 0x10,
    0x15, 0x1C, 0x18, 0x21, 0xE7, 0xC4, 0x3D, 0x4B,
    0xD7, 0xD0, 0x9E, 0x6A, 0x95, 0xCF, 0x22, 0xC9,
    0x03, 0x7B, 0x9E, 0xE3, 0x60, 0x01, 0xFC, 0x2F,
};

static unsigned char rsa_2048_u[] = {
    0x11, 0xD0, 0x4B, 0xCF, 0x1B, 0x67, 0xB9, 0x9F,
    0x10, 0x75, 0x47, 0x86, 0x65, 0xAE, 0x31, 0xC2,
    0xC6, 0x30, 0xAC, 0x59, 0x06, 0x50, 0xD9, 0x0F,
    0xB5, 0x70, 0x06, 0xF7, 0xF0, 0xD3, 0xC8, 0x62,
    0x7C, 0xA8, 0xDA, 0x6E, 0xF6, 0x21, 0x3F, 0xD3,
    0x7F, 0x5F, 0xEA, 0x8A, 0xAB, 0x3F, 0xD9, 0x2A,
    0x5E, 0xF3, 0x51, 0xD2, 0xC2, 0x30, 0x37, 0xE3,
    0x2D, 0xA3, 0x75, 0x0D, 0x1E, 0x4D, 0x21, 0x34,
    0xD5, 0x57, 0x70, 0x5C, 0x89, 0xBF, 0x72, 0xEC,
    0x4A, 0x6E, 0x68, 0xD5, 0xCD, 0x18, 0x74, 0x33,
    0x4E, 0x8C, 0x3A, 0x45, 0x8F, 0xE6, 0x96, 0x40,
    0xEB, 0x63, 0xF9, 0x19, 0x86, 0x3A, 0x51, 0xDD,
    0x89, 0x4B, 0xB0, 0xF3, 0xF9, 0x9F, 0x5D, 0x28,
    0x95, 0x38, 0xBE, 0x35, 0xAB, 0xCA, 0x5C, 0xE7,
    0x93, 0x53, 0x34, 0xA1, 0x45, 0x5D, 0x13, 0x39,
    0x65, 0x42, 0x46, 0xA1, 0x9F, 0xCD, 0xF5, 0xBF
};

const char* libName = NULL;

static wc_test_ret_t test_C_DeriveKey_AES_CBC(CK_SESSION_HANDLE* session,
        Pkcs11Dev* dev)
{
    wc_test_ret_t    ret = -1;
    CK_BYTE          expectedKey[32] = {
        0xfd, 0xe4, 0xfb, 0xae, 0x4a, 0x09, 0xe0, 0x20,
        0xef, 0xf7, 0x22, 0x96, 0x9f, 0x83, 0x83, 0x2b,
        0xef, 0xd8, 0xc3, 0x76, 0xcd, 0xba, 0xb8, 0xda,
        0x09, 0x6e, 0x7b, 0xcb, 0x06, 0x73, 0xcf, 0x8e,
    };
    CK_OBJECT_HANDLE baseKey = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;

    {
        /* Store a fixed key */
        CK_ATTRIBUTE     aes_key[] = {
            { CKA_CLASS,             &secretKeyClass,   sizeof(secretKeyClass)},
            { CKA_KEY_TYPE,          &aesKeyType,       sizeof(aesKeyType)    },
            { CKA_DERIVE,            &ckTrue,           sizeof(ckTrue)        },
            { CKA_VALUE,             key128,            sizeof(key128)        },
        };

        WC11_CHK(dev->func->C_CreateObject(*session, aes_key,
                 XELEM_CNT(aes_key), &baseKey));
    }

    {
        /* Derive a key using the fixed key */
        CK_KEY_TYPE                    keyType = CKK_AES;
        CK_ULONG                       secSz = sizeof(expectedKey);
        CK_ATTRIBUTE                   tmpl[] = {
            { CKA_CLASS,       &secretKeyClass, sizeof(secretKeyClass) },
            { CKA_KEY_TYPE,    &keyType,        sizeof(keyType)        },
            { CKA_VALUE_LEN,   &secSz,          sizeof(secSz)          },
            { CKA_EXTRACTABLE, &ckTrue,         sizeof(ckTrue)         },
        };
        CK_BYTE data[32] = { 0 };
        CK_AES_CBC_ENCRYPT_DATA_PARAMS aesParams = {
            { 0 }, data, sizeof(data)
        };
        CK_MECHANISM                   mech = {
            CKM_AES_CBC_ENCRYPT_DATA, &aesParams, sizeof(aesParams)
        };
        WC11_CHK(dev->func->C_DeriveKey(*session, &mech, baseKey, tmpl,
                 XELEM_CNT(tmpl), &key));
    }

    {
        /* Retrieve the key */
        CK_BYTE      out[sizeof(expectedKey)];
        CK_ATTRIBUTE getTmpl[] = {
            { CKA_VALUE, out, sizeof(out) }
        };
        WC11_CHK(dev->func->C_GetAttributeValue(*session, key, getTmpl,
                 XELEM_CNT(getTmpl)));
        WC11_CHK_TRU(getTmpl[0].ulValueLen == sizeof(expectedKey));
        WC11_CHK(XMEMCMP(out, expectedKey, sizeof(expectedKey)));
    }

    ret = 0;
cleanup:
    return ret;
}

static wc_test_ret_t test_C_DeriveKey_CKM_HKDF_DERIVE(CK_SESSION_HANDLE* session,
        Pkcs11Dev* dev)
{
    wc_test_ret_t    ret = -1;
    CK_BYTE          expectedKey[] = {
        0xb4, 0xad, 0x53, 0x68, 0xd8, 0x6a, 0xa5, 0x90, 0x7f, 0x6b, 0x49, 0xd8,
        0x17, 0xa7, 0x46, 0x55, 0x95, 0xbe, 0x69, 0x1a, 0xdc, 0x12, 0x42, 0x42,
        0xea, 0x68, 0x8c, 0xcf, 0x96, 0xaf, 0xd5, 0x0e
    };
    CK_OBJECT_HANDLE baseKey = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;

    {
        /* Store a fixed key */
        CK_ATTRIBUTE     aes_key[] = {
            { CKA_CLASS,             &secretKeyClass,   sizeof(secretKeyClass)},
            { CKA_KEY_TYPE,          &aesKeyType,       sizeof(aesKeyType)    },
            { CKA_DERIVE,            &ckTrue,           sizeof(ckTrue)        },
            { CKA_VALUE,             key256,            sizeof(key256)        },
        };

        WC11_CHK(dev->func->C_CreateObject(*session, aes_key,
                 XELEM_CNT(aes_key), &baseKey));
    }
    {
        /* Derive a key using the fixed key */
        CK_KEY_TYPE                    keyType = CKK_AES;
        CK_ULONG                       secSz = sizeof(expectedKey);
        CK_ATTRIBUTE                   tmpl[] = {
            { CKA_CLASS,       &secretKeyClass, sizeof(secretKeyClass) },
            { CKA_KEY_TYPE,    &keyType,        sizeof(keyType)        },
            { CKA_VALUE_LEN,   &secSz,          sizeof(secSz)          },
            { CKA_EXTRACTABLE, &ckTrue,         sizeof(ckTrue)         },
        };
        CK_BYTE                        info[] = {
            0x00, 0x20, 0x09, 0x74, 0x6c, 0x73, 0x31, 0x33,
            0x20, 0x6b, 0x65, 0x79, 0x00
        };
        CK_HKDF_PARAMS params = {
            0, 1, CKM_SHA384, 0, NULL, 0, CK_INVALID_HANDLE, info, sizeof(info)
        };
        CK_MECHANISM                   mech = {
            CKM_HKDF_DATA, &params, sizeof(params)
        };
        WC11_CHK(dev->func->C_DeriveKey(*session, &mech, baseKey, tmpl,
                 XELEM_CNT(tmpl), &key));
    }

    {
        /* Retrieve the key */
        CK_BYTE      out[sizeof(expectedKey)];
        CK_ATTRIBUTE getTmpl[] = {
            { CKA_VALUE, out, sizeof(out) }
        };
        WC11_CHK(dev->func->C_GetAttributeValue(*session, key, getTmpl,
                 XELEM_CNT(getTmpl)));
        WC11_CHK_TRU(getTmpl[0].ulValueLen == sizeof(expectedKey));
        WC11_CHK(XMEMCMP(out, expectedKey, sizeof(expectedKey)));
    }

    ret = 0;
cleanup:
    return ret;
}

static wc_test_ret_t test_CKM_TLS_MAC(CK_SESSION_HANDLE* session,
        Pkcs11Dev* dev)
{
    wc_test_ret_t    ret = -1;
    CK_BYTE          data[100] = { 0 };
    CK_BYTE          sigOut[12] = { 0 };
    CK_ULONG         sigOutLen = sizeof(sigOut);
    CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
    CK_BYTE          expectedKey0[] = {
        0x4e, 0x28, 0xf7, 0x32, 0xf7, 0xff, 0xa3, 0x5f, 0x5e, 0x8d, 0xa1, 0x52
    };
    CK_BYTE          expectedKey1[] = {
        0xb4, 0xe3, 0x04, 0x07, 0x67, 0xae, 0x0c, 0xac, 0xf9, 0xdc, 0x21, 0x95
    };

    {
        /* Store a fixed key */
        CK_ATTRIBUTE     gen_key[] = {
            { CKA_CLASS,             &secretKeyClass,   sizeof(secretKeyClass)},
            { CKA_KEY_TYPE,          &genKeyType,       sizeof(genKeyType)    },
            { CKA_SIGN,              &ckTrue,           sizeof(ckTrue)        },
            { CKA_VERIFY,            &ckTrue,           sizeof(ckTrue)        },
            { CKA_VALUE,             key128,            sizeof(key128)        },
        };

        WC11_CHK(dev->func->C_CreateObject(*session, gen_key,
                 XELEM_CNT(gen_key), &key));
    }
    {
        /* Sign */
        CK_TLS_MAC_PARAMS params = { CKM_TLS_PRF, 12, 2 };
        CK_MECHANISM mech = { CKM_TLS_MAC, &params, sizeof(params) };
        WC11_CHK(dev->func->C_SignInit(*session, &mech, key));
        WC11_CHK(dev->func->C_Sign(*session, data, sizeof(data), sigOut,
                                   &sigOutLen));
    }
    /* Compare expected */
    WC11_CHK_TRU(sigOutLen == sizeof(expectedKey0));
    WC11_CHK(XMEMCMP(sigOut, expectedKey0, sizeof(expectedKey0)));

    if (strstr(libName, "libsoftokn3.so") == NULL) {
        /* Verify */
        CK_TLS_MAC_PARAMS params = { CKM_TLS_PRF, 12, 2 };
        CK_MECHANISM mech = { CKM_TLS_MAC, &params, sizeof(params) };
        WC11_CHK(dev->func->C_VerifyInit(*session, &mech, key));
        WC11_CHK(dev->func->C_Verify(*session, data, sizeof(data), expectedKey0,
                 sizeof(expectedKey0)));
    }

    {
        /* Sign */
        CK_TLS_MAC_PARAMS params = { CKM_SHA384, 12, 2 };
        CK_MECHANISM mech = { CKM_TLS_MAC, &params, sizeof(params) };
        WC11_CHK(dev->func->C_SignInit(*session, &mech, key));
        WC11_CHK(dev->func->C_Sign(*session, data, sizeof(data), sigOut,
                                   &sigOutLen));
    }

    /* Compare expected */
    WC11_CHK_TRU(sigOutLen == sizeof(expectedKey1));
    WC11_CHK(XMEMCMP(sigOut, expectedKey1, sizeof(expectedKey1)));

    if (strstr(libName, "libsoftokn3.so") == NULL) {
        /* Verify */
        CK_TLS_MAC_PARAMS params = { CKM_SHA384, 12, 2 };
        CK_MECHANISM mech = { CKM_TLS_MAC, &params, sizeof(params) };
        WC11_CHK(dev->func->C_VerifyInit(*session, &mech, key));
        WC11_CHK(dev->func->C_Verify(*session, data, sizeof(data), expectedKey1,
                 sizeof(expectedKey1)));
    }

    ret = 0;
cleanup:
    return ret;
}
static wc_test_ret_t test_C_Sign_Verify_AES_CMAC(CK_SESSION_HANDLE* session,
        Pkcs11Dev* dev)
{
    wc_test_ret_t    ret = -1;
    CK_BYTE          data[100] = { 0 };
    CK_BYTE          sigOut[8] = { 0 };
    CK_ULONG         sigOutLen = sizeof(sigOut);
    CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
    CK_BYTE          expectedKey[] = {
        0xc9, 0xa3, 0x7d, 0xdd, 0x12, 0xf8, 0xad, 0x46
    };

    {
        /* Store a fixed key */
        CK_ATTRIBUTE     aes_key[] = {
            { CKA_CLASS,             &secretKeyClass,   sizeof(secretKeyClass)},
            { CKA_KEY_TYPE,          &aesKeyType,       sizeof(aesKeyType)    },
            { CKA_SIGN,              &ckTrue,           sizeof(ckTrue)        },
            { CKA_VERIFY,            &ckTrue,           sizeof(ckTrue)        },
            { CKA_VALUE,             key128,            sizeof(key128)        },
        };

        WC11_CHK(dev->func->C_CreateObject(*session, aes_key,
                 XELEM_CNT(aes_key), &key));
    }
    {
        /* Sign */
        CK_MECHANISM mech = { CKM_AES_CMAC, NULL, 0 };
        WC11_CHK(dev->func->C_SignInit(*session, &mech, key));
        WC11_CHK(dev->func->C_Sign(*session, data, sizeof(data), sigOut,
                                   &sigOutLen));
    }

    /* Compare expected */
    WC11_CHK_TRU(sigOutLen == sizeof(expectedKey));
    WC11_CHK(XMEMCMP(sigOut, expectedKey, sizeof(expectedKey)));

    if (strstr(libName, "libsoftokn3.so") == NULL) {
        /* Verify (NSS doesn't support verifying with AES-CMAC */
        CK_MECHANISM mech = { CKM_AES_CMAC, NULL, 0 };
        WC11_CHK(dev->func->C_VerifyInit(*session, &mech, key));
        WC11_CHK(dev->func->C_Verify(*session, data, sizeof(data), expectedKey,
                 sizeof(expectedKey)));
    }

    ret = 0;
cleanup:
    return ret;
}

static wc_test_ret_t test_CKM_AES_KEY_WRAP(CK_SESSION_HANDLE* session,
        Pkcs11Dev* dev)
{
    wc_test_ret_t    ret = -1;
    CK_BYTE          data[72] = { 0 };
    CK_BYTE          buf[80] = { 0 };
    CK_ULONG         bufLen = 0;
    unsigned char expectedWrapped[] = {
        0xa6, 0xa4, 0x54, 0x59, 0x7f, 0x99, 0x0b, 0x8b, 0xb5, 0xdd, 0x23, 0x1b,
        0x37, 0x77, 0xa0, 0x75, 0x95, 0x43, 0x5c, 0xe5, 0xe4, 0x93, 0x16, 0xfb,
        0xa9, 0xad, 0x63, 0xf9, 0x8c, 0x8c, 0x50, 0x83, 0xc3, 0x99, 0x10, 0x22,
        0xdd, 0x18, 0x95, 0x24, 0xd3, 0x50, 0xb4, 0x57, 0x15, 0xd4, 0x8b, 0x96,
        0x57, 0x22, 0x9c, 0xc6, 0xab, 0xba, 0x88, 0x76, 0x5b, 0xce, 0xec, 0x41,
        0x93, 0x25, 0xa7, 0x9b, 0x5f, 0x1e, 0x57, 0xa3, 0x2e, 0x9a, 0x77, 0xc1,
        0x5a, 0x24, 0xc9, 0x58, 0x0b, 0x9d, 0x07, 0x09
    };
    unsigned char expectedWrappedKey[] = {
        0x87, 0x4e, 0xfb, 0xc3, 0x75, 0x50, 0xd2, 0xa7, 0x9c, 0x0a, 0x00, 0xc9,
        0x78, 0xb8, 0x45, 0x55, 0x2f, 0x04, 0x45, 0x9e, 0x1d, 0xec, 0xc4, 0x4a
    };
    CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE unwrappedKey = CK_INVALID_HANDLE;

    {
        /* Store a fixed key */
        CK_ATTRIBUTE     aes_key[] = {
            { CKA_CLASS,             &secretKeyClass,   sizeof(secretKeyClass)},
            { CKA_KEY_TYPE,          &aesKeyType,       sizeof(aesKeyType)    },
            { CKA_SIGN,              &ckTrue,           sizeof(ckTrue)        },
            { CKA_VERIFY,            &ckTrue,           sizeof(ckTrue)        },
            { CKA_VALUE,             key128,            sizeof(key128)        },
        };

        WC11_CHK(dev->func->C_CreateObject(*session, aes_key,
                 XELEM_CNT(aes_key), &key));
    }
    {
        /* Encrypt */
        CK_MECHANISM mech = { CKM_AES_KEY_WRAP, NULL, 0 };
        WC11_CHK(dev->func->C_EncryptInit(*session, &mech, key));
        WC11_CHK(dev->func->C_Encrypt(*session, data, sizeof(data), NULL,
                &bufLen));
        WC11_CHK_TRU(bufLen == sizeof(data) + 16 ||
                bufLen == sizeof(data) + 8);
        bufLen = sizeof(buf);
        WC11_CHK(dev->func->C_Encrypt(*session, data, sizeof(data), buf,
                &bufLen));
        WC11_CHK_TRU(bufLen == sizeof(buf));
        WC11_CHK_TRU(XMEMCMP(buf, expectedWrapped, sizeof(buf)) == 0);
    }
    {
        /* Decrypt */
        CK_MECHANISM mech = { CKM_AES_KEY_WRAP, NULL, 0 };
        WC11_CHK(dev->func->C_DecryptInit(*session, &mech, key));
        WC11_CHK(dev->func->C_Decrypt(*session, expectedWrapped,
                sizeof(expectedWrapped), NULL, &bufLen));
        WC11_CHK_TRU(bufLen == sizeof(data) + 16 ||
                bufLen == sizeof(data));
        bufLen = sizeof(buf);
        WC11_CHK(dev->func->C_Decrypt(*session, expectedWrapped,
                sizeof(expectedWrapped), buf, &bufLen));
        WC11_CHK_TRU(bufLen == sizeof(data));
        WC11_CHK_TRU(XMEMCMP(buf, data, sizeof(data)) == 0);
    }
    {
        /* Wrapkey */
        CK_MECHANISM mech = { CKM_AES_KEY_WRAP, NULL, 0 };
        WC11_CHK(dev->func->C_WrapKey(*session, &mech, key, key, NULL, &bufLen));
        WC11_CHK_TRU(bufLen == 32 || bufLen == 24);
        WC11_CHK(dev->func->C_WrapKey(*session, &mech, key, key, buf, &bufLen));
        WC11_CHK_TRU(bufLen == sizeof(expectedWrappedKey));
        WC11_CHK(XMEMCMP(buf, expectedWrappedKey, sizeof(expectedWrappedKey)));
    }
    {
        /* Unwrapkey */
        CK_MECHANISM mech = { CKM_AES_KEY_WRAP, NULL, 0 };
        CK_ATTRIBUTE     aes_key[] = {
            { CKA_CLASS,             &secretKeyClass,   sizeof(secretKeyClass)},
            { CKA_KEY_TYPE,          &aesKeyType,       sizeof(aesKeyType)    },
            { CKA_SIGN,              &ckTrue,           sizeof(ckTrue)        },
            { CKA_VERIFY,            &ckTrue,           sizeof(ckTrue)        },
            { CKA_EXTRACTABLE,       &ckTrue,           sizeof(ckTrue)        },
        };
        WC11_CHK(dev->func->C_UnwrapKey(*session, &mech, key,
                expectedWrappedKey, sizeof(expectedWrappedKey), aes_key,
                XELEM_CNT(aes_key), &unwrappedKey));
    }
    {
        /* Retrieve the key */
        CK_BYTE      out[sizeof(key128)];
        CK_ATTRIBUTE getTmpl[] = {
            { CKA_VALUE, out, sizeof(out) }
        };
        WC11_CHK(dev->func->C_GetAttributeValue(*session, unwrappedKey, getTmpl,
                 XELEM_CNT(getTmpl)));
        WC11_CHK_TRU(getTmpl[0].ulValueLen == sizeof(key128));
        WC11_CHK(XMEMCMP(out, key128, sizeof(key128)));
    }


    ret = 0;
cleanup:
    return ret;
}

static wc_test_ret_t test_CKM_AES_KEY_WRAP_PAD(CK_SESSION_HANDLE* session,
        Pkcs11Dev* dev)
{
    wc_test_ret_t    ret = -1;
    CK_BYTE          data[66] = { 0 };
    CK_BYTE          buf[80] = { 0 };
    CK_ULONG         bufLen = 0;
    unsigned char expectedWrapped[] = {
        0x14, 0x5e, 0x63, 0x1f, 0x37, 0x32, 0x4c, 0x5e, 0xa7, 0x07, 0x27, 0x24,
        0xdb, 0xc3, 0xc9, 0xa7, 0x00, 0xb5, 0xe5, 0xe0, 0x11, 0x25, 0xf9, 0xa9,
        0x22, 0x62, 0x3b, 0xfd, 0x50, 0x38, 0xea, 0x42, 0xd5, 0x20, 0xfa, 0x66,
        0xa7, 0x8c, 0xca, 0xd1, 0xfe, 0xd6, 0xd0, 0x33, 0xa0, 0x4f, 0x6e, 0x89,
        0xc5, 0x4e, 0x1a, 0x7b, 0xb6, 0x4d, 0xcc, 0xa6, 0x98, 0x13, 0x46, 0x93,
        0x8b, 0x57, 0x20, 0x92, 0x8e, 0xae, 0x1c, 0x56, 0xfd, 0x8a, 0x59, 0x35,
        0x0e, 0x74, 0x78, 0x4b, 0xae, 0x5c, 0x6c, 0xbb
    };
    unsigned char expectedWrappedKey[] = {
        0x01, 0xc6, 0xc7, 0xbe, 0x23, 0x95, 0xf1, 0xc8, 0x3c, 0x3d, 0x0f, 0x99,
        0x25, 0xf1, 0x49, 0x39, 0x12, 0xc1, 0xac, 0xfb, 0xfd, 0x91, 0xbb, 0x29,
        0xc5, 0xc9, 0x90, 0x2f, 0x70, 0xdf, 0x94, 0x60
    };
    CK_OBJECT_HANDLE wrappingKey = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE unwrappedKey = CK_INVALID_HANDLE;

    {
        /* Store a fixed key */
        CK_ATTRIBUTE     aes_key[] = {
            { CKA_CLASS,             &secretKeyClass,   sizeof(secretKeyClass)},
            { CKA_KEY_TYPE,          &aesKeyType,       sizeof(aesKeyType)    },
            { CKA_SIGN,              &ckTrue,           sizeof(ckTrue)        },
            { CKA_VERIFY,            &ckTrue,           sizeof(ckTrue)        },
            { CKA_VALUE,             key128,            sizeof(key128)        },
        };

        WC11_CHK(dev->func->C_CreateObject(*session, aes_key,
                 XELEM_CNT(aes_key), &wrappingKey));
    }
    {
        /* Encrypt */
        CK_MECHANISM mech = { CKM_AES_KEY_WRAP_PAD, NULL, 0 };
        WC11_CHK(dev->func->C_EncryptInit(*session, &mech, wrappingKey));
        WC11_CHK(dev->func->C_Encrypt(*session, data, sizeof(data), NULL,
                &bufLen));
        WC11_CHK_TRU(bufLen == sizeof(data) + 16 ||
                bufLen == sizeof(buf));
        bufLen = sizeof(buf);
        WC11_CHK(dev->func->C_Encrypt(*session, data, sizeof(data), buf,
                &bufLen));
        WC11_CHK_TRU(bufLen == sizeof(buf));
        WC11_CHK_TRU(XMEMCMP(buf, expectedWrapped, sizeof(buf)) == 0);
    }
    {
        /* Decrypt */
        CK_MECHANISM mech = { CKM_AES_KEY_WRAP_PAD, NULL, 0 };
        WC11_CHK(dev->func->C_DecryptInit(*session, &mech, wrappingKey));
        WC11_CHK(dev->func->C_Decrypt(*session, expectedWrapped,
                sizeof(expectedWrapped), NULL, &bufLen));
        WC11_CHK_TRU(bufLen == sizeof(buf) + 8 ||
                bufLen == sizeof(buf) - 8);
        bufLen = sizeof(buf);
        WC11_CHK(dev->func->C_Decrypt(*session, expectedWrapped,
                sizeof(expectedWrapped), buf, &bufLen));
        WC11_CHK_TRU(bufLen == sizeof(data));
        WC11_CHK_TRU(XMEMCMP(buf, data, sizeof(data)) == 0);
    }
    {
        /* Wrapkey */
        CK_MECHANISM mech = { CKM_AES_KEY_WRAP_PAD, NULL, 0 };
        WC11_CHK(dev->func->C_WrapKey(*session, &mech, wrappingKey, wrappingKey, NULL, &bufLen));
        WC11_CHK_TRU(bufLen == 32 || bufLen == 24);
        WC11_CHK(dev->func->C_WrapKey(*session, &mech, wrappingKey, wrappingKey, buf, &bufLen));
        WC11_CHK_TRU(bufLen == sizeof(expectedWrappedKey));
        WC11_CHK(XMEMCMP(buf, expectedWrappedKey, sizeof(expectedWrappedKey)));
    }
    {
        /* Unwrapkey */
        CK_MECHANISM mech = { CKM_AES_KEY_WRAP_PAD, NULL, 0 };
        CK_ATTRIBUTE     aes_key[] = {
            { CKA_CLASS,             &secretKeyClass,   sizeof(secretKeyClass)},
            { CKA_KEY_TYPE,          &aesKeyType,       sizeof(aesKeyType)    },
            { CKA_SIGN,              &ckTrue,           sizeof(ckTrue)        },
            { CKA_VERIFY,            &ckTrue,           sizeof(ckTrue)        },
            { CKA_EXTRACTABLE,       &ckTrue,           sizeof(ckTrue)        },
        };
        WC11_CHK(dev->func->C_UnwrapKey(*session, &mech, wrappingKey,
                expectedWrappedKey, sizeof(expectedWrappedKey), aes_key,
                XELEM_CNT(aes_key), &unwrappedKey));
    }
    {
        /* Retrieve the key */
        CK_BYTE      out[sizeof(key128)];
        CK_ATTRIBUTE getTmpl[] = {
            { CKA_VALUE, out, sizeof(out) }
        };
        WC11_CHK(dev->func->C_GetAttributeValue(*session, unwrappedKey, getTmpl,
                 XELEM_CNT(getTmpl)));
        WC11_CHK_TRU(getTmpl[0].ulValueLen == sizeof(key128));
        WC11_CHK(XMEMCMP(out, key128, sizeof(key128)));
    }


    ret = 0;
cleanup:
    return ret;
}

static wc_test_ret_t test_CKM_AES_KEY_WRAP_KWP(CK_SESSION_HANDLE* session,
        Pkcs11Dev* dev)
{
    wc_test_ret_t    ret = -1;
    CK_BYTE          data[66] = { 0 };
    CK_BYTE          buf[80] = { 0 };
    CK_ULONG         bufLen = 0;
    unsigned char expectedWrapped[] = {
        0x6d, 0xec, 0xa2, 0xe8, 0x61, 0x6e, 0x3d, 0xdf, 0x73, 0xbf, 0x9f, 0x83,
        0x10, 0x97, 0xd5, 0xe1, 0x25, 0xbb, 0x04, 0x48, 0xa5, 0x5c, 0xbb, 0x13,
        0x76, 0xa5, 0xa9, 0xe5, 0xb0, 0xdf, 0xba, 0xcc, 0xf3, 0xad, 0xc8, 0xa1,
        0x7b, 0xa7, 0x6f, 0x50, 0xd2, 0x16, 0x2b, 0x6a, 0x42, 0xfa, 0xbd, 0x4e,
        0x0d, 0x31, 0x3d, 0x2e, 0x31, 0x2a, 0xa2, 0x6b, 0x58, 0x64, 0xea, 0x15,
        0xec, 0xff, 0x30, 0x96, 0x81, 0x24, 0x6a, 0xde, 0xdd, 0x3e, 0x81, 0x4f,
        0xfa, 0x74, 0x5a, 0x11, 0x31, 0x90, 0x57, 0x1e
    };
    unsigned char expectedWrappedKey[] = {
        0x13, 0xa7, 0x3f, 0xaf, 0xd5, 0xc8, 0x1a, 0x13, 0x18, 0xd6, 0x05, 0x7c,
        0x95, 0x41, 0x27, 0xbe, 0x42, 0xa3, 0xe1, 0xba, 0xcb, 0x2f, 0x58, 0xbd
    };
    CK_OBJECT_HANDLE wrappingKey = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE unwrappedKey = CK_INVALID_HANDLE;

    {
        /* Store a fixed key */
        CK_ATTRIBUTE     aes_key[] = {
            { CKA_CLASS,             &secretKeyClass,   sizeof(secretKeyClass)},
            { CKA_KEY_TYPE,          &aesKeyType,       sizeof(aesKeyType)    },
            { CKA_SIGN,              &ckTrue,           sizeof(ckTrue)        },
            { CKA_VERIFY,            &ckTrue,           sizeof(ckTrue)        },
            { CKA_VALUE,             key128,            sizeof(key128)        },
        };

        WC11_CHK(dev->func->C_CreateObject(*session, aes_key,
                 XELEM_CNT(aes_key), &wrappingKey));
    }
    {
        /* Encrypt */
        CK_MECHANISM mech = { CKM_AES_KEY_WRAP_KWP, NULL, 0 };
        WC11_CHK(dev->func->C_EncryptInit(*session, &mech, wrappingKey));
        WC11_CHK(dev->func->C_Encrypt(*session, data, sizeof(data), NULL,
                &bufLen));
        WC11_CHK_TRU(bufLen == sizeof(data));
        bufLen = sizeof(buf);
        WC11_CHK(dev->func->C_Encrypt(*session, data, sizeof(data), buf,
                &bufLen));
        WC11_CHK_TRU(bufLen == sizeof(buf));
        WC11_CHK_TRU(XMEMCMP(buf, expectedWrapped, sizeof(buf)) == 0);
    }
    {
        /* Decrypt */
        CK_MECHANISM mech = { CKM_AES_KEY_WRAP_KWP, NULL, 0 };
        WC11_CHK(dev->func->C_DecryptInit(*session, &mech, wrappingKey));
        WC11_CHK(dev->func->C_Decrypt(*session, expectedWrapped,
                sizeof(expectedWrapped), NULL, &bufLen));
        WC11_CHK_TRU(bufLen == sizeof(buf));
        bufLen = sizeof(buf);
        WC11_CHK(dev->func->C_Decrypt(*session, expectedWrapped,
                sizeof(expectedWrapped), buf, &bufLen));
        WC11_CHK_TRU(bufLen == sizeof(data));
        WC11_CHK_TRU(XMEMCMP(buf, data, sizeof(data)) == 0);
    }
    {
        /* Wrapkey */
        CK_MECHANISM mech = { CKM_AES_KEY_WRAP_KWP, NULL, 0 };
        WC11_CHK(dev->func->C_WrapKey(*session, &mech, wrappingKey, wrappingKey, NULL, &bufLen));
        WC11_CHK_TRU(bufLen == 16);
        bufLen = sizeof(buf);
        WC11_CHK(dev->func->C_WrapKey(*session, &mech, wrappingKey, wrappingKey, buf, &bufLen));
        WC11_CHK_TRU(bufLen == sizeof(expectedWrappedKey));
        WC11_CHK(XMEMCMP(buf, expectedWrappedKey, sizeof(expectedWrappedKey)));
    }
    {
        /* Unwrapkey */
        CK_MECHANISM mech = { CKM_AES_KEY_WRAP_KWP, NULL, 0 };
        CK_ATTRIBUTE     aes_key[] = {
            { CKA_CLASS,             &secretKeyClass,   sizeof(secretKeyClass)},
            { CKA_KEY_TYPE,          &aesKeyType,       sizeof(aesKeyType)    },
            { CKA_SIGN,              &ckTrue,           sizeof(ckTrue)        },
            { CKA_VERIFY,            &ckTrue,           sizeof(ckTrue)        },
            { CKA_EXTRACTABLE,       &ckTrue,           sizeof(ckTrue)        },
        };
        WC11_CHK(dev->func->C_UnwrapKey(*session, &mech, wrappingKey,
                expectedWrappedKey, sizeof(expectedWrappedKey), aes_key,
                XELEM_CNT(aes_key), &unwrappedKey));
    }
    {
        /* Retrieve the key */
        CK_BYTE      out[sizeof(key128)];
        CK_ATTRIBUTE getTmpl[] = {
            { CKA_VALUE, out, sizeof(out) }
        };
        WC11_CHK(dev->func->C_GetAttributeValue(*session, unwrappedKey, getTmpl,
                 XELEM_CNT(getTmpl)));
        WC11_CHK_TRU(getTmpl[0].ulValueLen == sizeof(key128));
        WC11_CHK(XMEMCMP(out, key128, sizeof(key128)));
    }


    ret = 0;
cleanup:
    return ret;
}

static wc_test_ret_t test_sha256_rsa_pkcs15(CK_SESSION_HANDLE* session,
        Pkcs11Dev* dev)
{
    wc_test_ret_t    ret = -1;
    CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
    CK_BYTE          data[72] = { 0 };
    CK_BYTE          sigOut[256] = { 0 };
    CK_ULONG         sigOutLen = sizeof(sigOut);
    CK_BYTE          expectedKey[] = {
        0x30, 0xb5, 0xf9, 0x9e, 0xde, 0x21, 0x49, 0x91, 0x65, 0x19, 0x3b, 0x30,
        0x45, 0x42, 0xe8, 0x6e, 0x51, 0x8d, 0xce, 0x12, 0xf1, 0x29, 0xba, 0x95,
        0x09, 0x9a, 0xbb, 0x9c, 0x5b, 0x0f, 0x3a, 0x12, 0x44, 0xe1, 0xc9, 0xea,
        0x03, 0x8c, 0x65, 0x4c, 0xd2, 0x14, 0x28, 0x6a, 0x11, 0xf3, 0x61, 0x9b,
        0xd8, 0x5d, 0x6b, 0x7f, 0x19, 0xd3, 0xff, 0x02, 0xfa, 0xbb, 0xb6, 0xd4,
        0xa1, 0x9f, 0x2b, 0xcc, 0x9e, 0x98, 0x66, 0xa1, 0x84, 0x32, 0x77, 0x2b,
        0xf9, 0xd3, 0xe4, 0x00, 0x19, 0x69, 0x4d, 0xa5, 0x09, 0xf9, 0x28, 0x00,
        0x7d, 0xe2, 0x4d, 0x6e, 0x06, 0x3b, 0xae, 0x88, 0xc6, 0x10, 0xdd, 0x57,
        0xc4, 0x2c, 0x71, 0x8a, 0xa5, 0x4e, 0xf5, 0x6e, 0xc8, 0x91, 0x63, 0x02,
        0xb7, 0xd0, 0xfc, 0x81, 0x23, 0xd8, 0xa7, 0xa1, 0x50, 0x64, 0xfe, 0x5f,
        0xda, 0x7c, 0xb6, 0x1f, 0xd6, 0x7d, 0x90, 0x8f, 0x92, 0xe6, 0xb2, 0xaa,
        0x61, 0xea, 0xfb, 0xd1, 0xa9, 0x51, 0x27, 0xd8, 0xe3, 0x63, 0xa8, 0xe0,
        0xa4, 0xba, 0x26, 0xe7, 0x7a, 0xec, 0x51, 0x1c, 0xec, 0x51, 0x31, 0x6b,
        0x19, 0x07, 0x60, 0x81, 0x12, 0xab, 0xcb, 0xdf, 0x09, 0x9e, 0xec, 0x0a,
        0xfe, 0xe5, 0x68, 0xfa, 0x2b, 0xb7, 0xf4, 0x70, 0x24, 0xea, 0xd5, 0x16,
        0xaa, 0xa8, 0x0d, 0xa1, 0xd3, 0x2d, 0x88, 0xfe, 0x57, 0x71, 0x35, 0x4a,
        0xdb, 0xde, 0x0a, 0xdb, 0x8d, 0x9b, 0x8a, 0x1e, 0xfa, 0x52, 0xb5, 0x49,
        0x7d, 0x1a, 0x54, 0x34, 0xaf, 0x81, 0xe2, 0xc2, 0x1f, 0x92, 0xdc, 0x0e,
        0x4c, 0xb8, 0x4c, 0xec, 0x42, 0xb9, 0x1f, 0x5b, 0x69, 0xd6, 0xb3, 0x97,
        0x9e, 0x97, 0x0d, 0x5d, 0xfc, 0x68, 0xf2, 0xf9, 0x59, 0xfb, 0xa8, 0xcb,
        0xe6, 0xc2, 0x13, 0xba, 0xb2, 0x8a, 0x4a, 0xee, 0x62, 0x09, 0x5d, 0xa9,
        0xc4, 0x8c, 0x89, 0x72
    };

    {
        /* Store a fixed key */
        CK_ATTRIBUTE rsa_2048_priv_key[] = {
            { CKA_CLASS,             &privKeyClass,     sizeof(privKeyClass)      },
            { CKA_KEY_TYPE,          &rsaKeyType,       sizeof(rsaKeyType)        },
            { CKA_DECRYPT,           &ckTrue,           sizeof(ckTrue)            },
            { CKA_MODULUS,           rsa_2048_modulus,  sizeof(rsa_2048_modulus)  },
            { CKA_PRIVATE_EXPONENT,  rsa_2048_priv_exp, sizeof(rsa_2048_priv_exp) },
            { CKA_PRIME_1,           rsa_2048_p,        sizeof(rsa_2048_p)        },
            { CKA_PRIME_2,           rsa_2048_q,        sizeof(rsa_2048_q)        },
            { CKA_EXPONENT_1,        rsa_2048_dP,       sizeof(rsa_2048_dP)       },
            { CKA_EXPONENT_2,        rsa_2048_dQ,       sizeof(rsa_2048_dQ)       },
            { CKA_COEFFICIENT,       rsa_2048_u,        sizeof(rsa_2048_u)        },
            { CKA_PUBLIC_EXPONENT,   rsa_2048_pub_exp,  sizeof(rsa_2048_pub_exp)  },
            { CKA_EXTRACTABLE,       &ckTrue,           sizeof(ckTrue)            },
        };

        WC11_CHK(dev->func->C_CreateObject(*session, rsa_2048_priv_key,
                 XELEM_CNT(rsa_2048_priv_key), &key));
    }
    {
        /* Sign with RSA */
        CK_MECHANISM mech = { CKM_SHA256_RSA_PKCS, NULL, 0 };
        WC11_CHK(dev->func->C_SignInit(*session, &mech, key));
        WC11_CHK(dev->func->C_Sign(*session, data, sizeof(data), sigOut,
                                   &sigOutLen));
        WC11_CHK_TRU(sigOutLen == sizeof(expectedKey));
        WC11_CHK(XMEMCMP(sigOut, expectedKey, sizeof(expectedKey)));
    }

    ret = 0;
cleanup:
    return ret;
}


static wc_test_ret_t test_aes_gcm(CK_SESSION_HANDLE* session,
        Pkcs11Dev* dev)
{
    wc_test_ret_t    ret = -1;
    CK_BYTE          data[100] = { 0 };
    CK_BYTE          out[sizeof(data) + 16] = { 0 };
    CK_ULONG         outLen = sizeof(out);
    CK_BYTE          encData[] = {
        0x0c, 0x2d, 0xab, 0xb6, 0x32, 0x26, 0x0a, 0x0f, 0xb8, 0x49, 0x17, 0xe3,
        0x38, 0xc4, 0x3b, 0xf8, 0x39, 0x77, 0x15, 0xf9, 0xcc, 0x37, 0x0d, 0xf3,
        0x36, 0xba, 0xa7, 0xf0, 0x12, 0x0e, 0x87, 0x1a, 0xd8, 0xa0, 0xee, 0x65,
        0xc0, 0x51, 0x13, 0x9b, 0xcc, 0xc0, 0xbd, 0xf7, 0xf9, 0x62, 0x56, 0x0a,
        0xd9, 0xb2, 0x7d, 0x4b, 0x9a, 0x6b, 0x4a, 0x13, 0x00, 0x59, 0xb5, 0x14,
        0x4b, 0xcd, 0xfc, 0x7c, 0xf4, 0x8f, 0x93, 0x87, 0x16, 0x89, 0xcb, 0x17,
        0x64, 0xfc, 0xf4, 0xa7, 0xaf, 0x1f, 0xac, 0x08, 0xb5, 0x5f, 0x76, 0x6f,
        0x81, 0xfc, 0xb8, 0x2c, 0xab, 0xee, 0x67, 0x51, 0xf3, 0x15, 0x77, 0xc3,
        0xd4, 0xd6, 0x7c, 0x49, 0x2e, 0x4c, 0x65, 0x3b, 0xd8, 0x0f, 0x80, 0x0d,
        0xf5, 0xd7, 0x78, 0x5d, 0x44, 0x19, 0x82, 0xa2
    };
    CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
    CK_BYTE          iv[] = {
        0x90, 0xb3, 0x97, 0xe8, 0x14, 0x58, 0x00, 0x00, 0x0c, 0x00, 0x00, 0x00
    };
    CK_BYTE          aad[] = { 0x17, 0x03, 0x03, 0x00, 0x2a };

    {
        /* Store a fixed key */
        CK_ATTRIBUTE     aes_key[] = {
            { CKA_CLASS,             &secretKeyClass,   sizeof(secretKeyClass)},
            { CKA_KEY_TYPE,          &aesKeyType,       sizeof(aesKeyType)    },
            { CKA_ENCRYPT,           &ckTrue,           sizeof(ckTrue)        },
            { CKA_DECRYPT,           &ckTrue,           sizeof(ckTrue)        },
            { CKA_VERIFY,            &ckTrue,           sizeof(ckTrue)        },
            { CKA_VALUE,             key256,            sizeof(key256)        },
        };

        WC11_CHK(dev->func->C_CreateObject(*session, aes_key,
                 XELEM_CNT(aes_key), &key));
    }
    {
        /* Encrypt */
        CK_GCM_PARAMS params = {
            iv, sizeof(iv), sizeof(iv) * 8, aad, sizeof(aad), 128
        };
        CK_MECHANISM mech = { CKM_AES_GCM, &params, sizeof(params) };
        outLen = sizeof(out);
        WC11_CHK(dev->func->C_EncryptInit(*session, &mech, key));
        WC11_CHK(dev->func->C_Encrypt(*session, data, sizeof(data), out,
                &outLen));
        WC11_CHK_TRU(outLen == sizeof(encData));
        WC11_CHK(XMEMCMP(out, encData, sizeof(encData)));
    }
    {
        /* Decrypt */
        CK_GCM_PARAMS params = {
            iv, sizeof(iv), sizeof(iv) * 8, aad, sizeof(aad), 128
        };
        CK_MECHANISM mech = { CKM_AES_GCM, &params, sizeof(params) };
        outLen = sizeof(out);
        WC11_CHK(dev->func->C_DecryptInit(*session, &mech, key));
        WC11_CHK(dev->func->C_Decrypt(*session, encData, sizeof(encData),
                out, &outLen));
        WC11_CHK_TRU(outLen == sizeof(data));
        WC11_CHK(XMEMCMP(out, data, sizeof(data)));
    }

    ret = 0;
cleanup:
    return ret;
}

static wc_test_ret_t test_HKDF_KEY_GEN(CK_SESSION_HANDLE* session,
        Pkcs11Dev* dev)
{
    wc_test_ret_t    ret = -1;
    CK_OBJECT_HANDLE  key = CK_INVALID_HANDLE;

    {
        CK_MECHANISM mech = { CKM_HKDF_KEY_GEN, NULL, 0 };
        CK_ULONG     keyLen = 32;
        CK_ATTRIBUTE keyTmpl[] = {
            { CKA_VALUE_LEN,       &keyLen,            sizeof(keyLen)         },
        };
        WC11_CHK(dev->func->C_GenerateKey(*session, &mech, keyTmpl,
                XELEM_CNT(keyTmpl), &key));
    }

    ret = 0;
cleanup:
    return ret;
}


static wc_test_ret_t pkcs11_open_session(CK_SESSION_HANDLE* session,
        Pkcs11Dev* dev)
{
    int sessFlags = CKF_SERIAL_SESSION | CKF_RW_SESSION;
    /* Use a static size for testing */
    CK_SLOT_ID slots[1];
    CK_ULONG cnt = XELEM_CNT(slots);
    wc_test_ret_t ret = -1;

    ret = (wc_test_ret_t)dev->func->C_GetSlotList(CK_FALSE, slots, &cnt);
    if (ret != 0)
        return ret;

    if (cnt == 0)
        return -1;

    return (wc_test_ret_t)dev->func->C_OpenSession(slots[0], sessFlags, NULL, NULL,
                                                   session);
}

static void pkcs11_close_session(CK_SESSION_HANDLE* session,
        Pkcs11Dev* dev)
{
    dev->func->C_CloseSession(*session);
}

wc_test_ret_t wolfcrypt_pkcs11_test(void* inArgs)
{
    wc_test_ret_t ret = -1;
    func_args* args = (func_args*)inArgs;
    Pkcs11Dev dev;

    XMEMSET(&dev, 0, sizeof(dev));

    if (!args) {
        fprintf(stderr, "Error: args is NULL\n");
        exit(1);
    }
    args->return_code = ret;

    if (args->argc < 2) {
        fprintf(stderr, "Usage: %s <libname>\n", args->argv[0]);
        return ret;
    }
    libName = args->argv[1];

    WC11_CHK(wolfCrypt_Init());
    WC11_CHK(wc_Pkcs11_Initialize(&dev, libName, NULL));

    TEST(&dev, test_HKDF_KEY_GEN);
    TEST(&dev, test_CKM_TLS_MAC);
    goto cleanup;

    (void)test_C_DeriveKey_AES_CBC;
//    TEST(&dev, test_C_DeriveKey_AES_CBC);
    TEST(&dev, test_C_Sign_Verify_AES_CMAC);
    TEST(&dev, test_CKM_AES_KEY_WRAP);
    TEST(&dev, test_CKM_AES_KEY_WRAP_PAD);
    TEST(&dev, test_C_DeriveKey_CKM_HKDF_DERIVE);
    if (strstr(libName, "libwolfpkcs11.so") == NULL)
        TEST(&dev, test_CKM_AES_KEY_WRAP_KWP);
    TEST(&dev, test_aes_gcm);
    (void)test_sha256_rsa_pkcs15;
//    TEST(&dev, test_sha256_rsa_pkcs15);

    ret = 0;
cleanup:
    args->return_code = ret;
    return ret;
}

int main(int argc, char** argv)
{
    func_args args = { 0, 0, 0 };

    XMEMSET(&args, 0, sizeof(args));
    args.argc = argc;
    args.argv = argv;

    wolfcrypt_pkcs11_test(&args);

    if (args.return_code == 0)
        printf("wolfCrypt PKCS#11 test passed\n");
    return args.return_code;
}
