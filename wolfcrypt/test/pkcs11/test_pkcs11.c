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

static CK_KEY_TYPE aesKeyType  = CKK_AES;

static CK_BBOOL    ckTrue  = CK_TRUE;

static unsigned char key128[] = {
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
    0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff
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
        WC11_CHK_TRU(bufLen == sizeof(data) + 16);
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
        WC11_CHK_TRU(bufLen == sizeof(data) + 16);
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
        WC11_CHK_TRU(bufLen == 32);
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
            { CKA_EXTRACTABLE, &ckTrue,         sizeof(ckTrue)         },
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

    TEST(&dev, test_C_DeriveKey_AES_CBC);
    TEST(&dev, test_C_Sign_Verify_AES_CMAC);
    TEST(&dev, test_CKM_AES_KEY_WRAP);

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
