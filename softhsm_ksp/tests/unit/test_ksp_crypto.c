/* test_ksp_crypto.c — Coverage of ksp_crypto.c
 * Tests: SignHash (RSA PKCS1, PSS, ECDSA), Decrypt (PKCS1, OAEP), ExportKey, ImportKey
 */
#include "../mock/windows_compat.h"
#include "../mock/p11_mock.h"
#include "../../src/pkcs11/pkcs11.h"
#include "../../src/common/config.h"
#include "test_framework.h"
#include <wchar.h>
#include <string.h>

/* ── PKCS#11 context stubs ──────────────────────────────────────────────── */
typedef struct { void *hModule; CK_FUNCTION_LIST_PTR pFunctionList;
                 CK_SLOT_ID slotId; BOOL bInitialized; } P11_CONTEXT;
static P11_CONTEXT g_testCtx;
P11_CONTEXT *P11_GetContext(void) { return &g_testCtx; }

SECURITY_STATUS P11_Initialize(void)             { return ERROR_SUCCESS; }
SECURITY_STATUS P11_SessionPool_Initialize(void) { return ERROR_SUCCESS; }
void Log_Debug(const char *f, ...) { (void)f; }
void Log_Error(const char *f, ...) { (void)f; }
void Log_Initialize(void) {}

void *KSP_Alloc(SIZE_T n);
void *KSP_AllocZero(SIZE_T n);
void  KSP_Free(void *p);

/* ── Session stubs ────────────────────────────────────────────────────────── */
/* The scope parameter is not used here: these suites run against one mock
 * token, which is a single-token deployment, and PoolFor() collapses every
 * scope onto one pool in that configuration.
 *
 * p11_session.h is included above so the COMPILER checks this stub against
 * the real prototype. It was not, and when P11_AcquireSession gained the
 * scope parameter every one of these stubs kept its old shape: no
 * diagnostic, because the mismatch is across translation units, and then
 * ten segfaults as the scope argument arrived in the pointer parameter. A
 * stub that is not checked against the thing it stands in for is a trap
 * waiting for the next signature change. */
SECURITY_STATUS P11_AcquireSession(int nScope, CK_SESSION_HANDLE *ph)
{
    *ph = (CK_SESSION_HANDLE)0xBEEF;
    return ERROR_SUCCESS;
}
void P11_ReleaseSession(CK_SESSION_HANDLE h) { (void)h; }

/* ksp_key.c is linked into this suite now — KSP_ExportKey asks it which
 * curve family a key belongs to, so that KSP_IsEddsaAlg and
 * KSP_IsMontgomeryAlg are the real ones here rather than a copy that could
 * drift from them. It also supplies the real KSP_IsValidKey, which this
 * file used to stub. */
#include "../../src/ksp/ksp_key.h"

#include "../../src/ksp/ksp_provider.h"
#include "../../src/ksp/ksp_crypto.h"
#include "../../src/pkcs11/p11_session.h"

/* ── Test key constructor ────────────────────────────────────────────────── */
static NCRYPT_KEY_HANDLE make_test_key(
    LPCWSTR szAlg, DWORD bits, DWORD spec, BOOL finalized)
{
    KSP_KEY *k = (KSP_KEY *)KSP_AllocZero(sizeof(KSP_KEY));
    k->dwMagic     = KSP_KEY_MAGIC;
    k->dwKeyBitLen = bits;
    k->dwKeySpec   = spec;
    k->hPrivKey    = finalized ? (CK_OBJECT_HANDLE)0x21 : CK_INVALID_HANDLE;
    k->hPubKey     = finalized ? (CK_OBJECT_HANDLE)0x20 : CK_INVALID_HANDLE;
    k->bFinalized  = finalized;
    k->slotId      = 0;
    wcscpy_s(k->szAlgId,   MAX_ALG_ID_LEN,   szAlg);
    wcscpy_s(k->szKeyName, MAX_KEY_LABEL_LEN, L"TestKey");
    return (NCRYPT_KEY_HANDLE)(ULONG_PTR)k;
}

/* ── Dummy DER P256 ECDSA signature ───────────────────────────────────────── */
/* 30 44 02 20 [r=0x11×32] 02 20 [s=0x22×32] */
static BYTE g_derSigP256[70];

static void build_der_p256_sig(void)
{
    g_derSigP256[0] = 0x30; g_derSigP256[1] = 0x44;
    g_derSigP256[2] = 0x02; g_derSigP256[3] = 0x20;
    memset(g_derSigP256 + 4,  0x11, 32);
    g_derSigP256[36] = 0x02; g_derSigP256[37] = 0x20;
    memset(g_derSigP256 + 38, 0x22, 32);
}

int main(void)
{
    NCRYPT_PROV_HANDLE hProv = 0;
    SECURITY_STATUS    ss;
    DWORD              cbResult;

    build_der_p256_sig();

    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    g_testCtx.bInitialized  = TRUE;
    KSP_OpenProvider(&hProv, KSP_PROVIDER_NAME, 0);

    /* ── Suite 1 : KSP_SignHash — RSA PKCS1 ─────────────────────────────── */
    TEST_SUITE("KSP_SignHash — RSA PKCS1");

    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    P11Mock_GetConfig()->cbSignature = 256;

    NCRYPT_KEY_HANDLE hRsa = make_test_key(ALG_RSA, 2048, AT_SIGNATURE, TRUE);
    BYTE hash[32]; memset(hash, 0xAA, sizeof hash);
    /* PSS parameters are captured from C_SignInit, so those tests must
     * sign for real — a size query no longer reaches the token. */
    BYTE sigbuf[512];

    /* Size-only mode (pbSignature=NULL) */
    cbResult = 0;
    ss = KSP_SignHash(hProv, hRsa, NULL, hash, sizeof hash,
        NULL, 0, &cbResult, NCRYPT_PAD_PKCS1_FLAG);
    ASSERT_OK("SignHash RSA PKCS1 size → OK", ss);
    ASSERT_EQ("cbResult = 256", cbResult, 256U);
    /* A size query must NOT start a token operation. It used to, and the
     * abandoned operation stayed active on a POOLED session — the next
     * caller to draw that session got CKR_OPERATION_ACTIVE from its own
     * C_SignInit. SoftHSM2 tolerates re-init over an active operation so
     * the bug was invisible until the provider met a stricter token. */
    ASSERT_EQ("Size query does not call C_SignInit",
        P11Mock_GetCalls()->nSignInit, 0);
    ASSERT_EQ("nor C_Sign", P11Mock_GetCalls()->nSign, 0);

    /* Actual signing mode */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    P11Mock_GetConfig()->cbSignature = 256;

    BYTE sigBuf[256]; memset(sigBuf, 0, sizeof sigBuf);
    cbResult = 0;
    ss = KSP_SignHash(hProv, hRsa, NULL, hash, sizeof hash,
        sigBuf, sizeof sigBuf, &cbResult, NCRYPT_PAD_PKCS1_FLAG);
    ASSERT_OK("SignHash RSA PKCS1 actual → OK", ss);
    ASSERT_EQ("cbResult = 256", cbResult, 256U);
    ASSERT_EQ("Sign called 2× (size + data)",
        P11Mock_GetCalls()->nSign, 2);
    ASSERT_EQ("first signature byte = 0xAB",
        sigBuf[0], (BYTE)0xAB);

    KSP_Free((void *)(ULONG_PTR)hRsa); hRsa = 0;

    /* ── Suite 1b : RSA PKCS#1 v1.5 — the DigestInfo ─────────────────────
     *
     * CKM_RSA_PKCS pads whatever it is given and adds nothing else, so the
     * provider has to wrap the hash in a DER DigestInfo itself, choosing
     * the OID from BCRYPT_PKCS1_PADDING_INFO.pszAlgId. It did not: the bare
     * hash went to the token, and the result was a signature no X.509,
     * TLS or AD CS verifier accepts. The provider's own verify had the
     * same omission, so every round trip passed.
     *
     * The prefixes below are RFC 8017 section 9.2, note 1. They are the
     * same bytes the provider holds, so this suite proves the provider
     * USES them, not that they are right. The live ADCS suite proves that,
     * by having the token verify with CKM_SHA256_RSA_PKCS, which builds
     * its own DigestInfo. */
    TEST_SUITE("KSP_SignHash / VerifySignature — RSA PKCS#1 DigestInfo");
    {
        static const BYTE abPfx1[]   = { 0x30,0x21,0x30,0x09,0x06,0x05,0x2b,
            0x0e,0x03,0x02,0x1a,0x05,0x00,0x04,0x14 };
        static const BYTE abPfx224[] = { 0x30,0x2d,0x30,0x0d,0x06,0x09,0x60,
            0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x04,0x05,0x00,0x04,0x1c };
        static const BYTE abPfx256[] = { 0x30,0x31,0x30,0x0d,0x06,0x09,0x60,
            0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x01,0x05,0x00,0x04,0x20 };
        static const BYTE abPfx384[] = { 0x30,0x41,0x30,0x0d,0x06,0x09,0x60,
            0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x02,0x05,0x00,0x04,0x30 };
        static const BYTE abPfx512[] = { 0x30,0x51,0x30,0x0d,0x06,0x09,0x60,
            0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x03,0x05,0x00,0x04,0x40 };
        static const struct {
            LPCWSTR     pszAlg;
            const BYTE *pbPfx;
            DWORD       cbPfx;
            DWORD       cbHash;
        } aCase[] = {
            { L"SHA1",   abPfx1,   sizeof(abPfx1),   20 },
            { L"SHA224", abPfx224, sizeof(abPfx224), 28 },
            { L"SHA256", abPfx256, sizeof(abPfx256), 32 },
            { L"SHA384", abPfx384, sizeof(abPfx384), 48 },
            { L"SHA512", abPfx512, sizeof(abPfx512), 64 },
        };
        BCRYPT_PKCS1_PADDING_INFO pad;
        NCRYPT_KEY_HANDLE hKey = make_test_key(ALG_RSA, 2048, AT_SIGNATURE, TRUE);
        BYTE  abHash[64];
        BYTE  abSig[256];
        DWORD i;
        char  szMsg[96];

        for (i = 0; i < sizeof(abHash); i++)
            abHash[i] = (BYTE)(0xC0 + i);

        for (i = 0; i < sizeof(aCase) / sizeof(aCase[0]); i++) {
            P11_MOCK_CONFIG *c;

            P11Mock_Reset();
            g_testCtx.pFunctionList = P11Mock_GetFunctionList();
            c = P11Mock_GetConfig();
            c->cbSignature = 256;
            pad.pszAlgId = aCase[i].pszAlg;

            snprintf(szMsg, sizeof szMsg, "%ls: SignHash OK", aCase[i].pszAlg);
            ASSERT_OK(szMsg, KSP_SignHash(hProv, hKey, &pad, abHash,
                aCase[i].cbHash, abSig, sizeof abSig, &cbResult,
                NCRYPT_PAD_PKCS1_FLAG));
            snprintf(szMsg, sizeof szMsg,
                     "%ls: the token signs DigestInfo, not the bare hash",
                     aCase[i].pszAlg);
            ASSERT_EQ(szMsg, (DWORD)c->cbLastSignData,
                      aCase[i].cbPfx + aCase[i].cbHash);
            snprintf(szMsg, sizeof szMsg, "%ls: with the right OID prefix",
                     aCase[i].pszAlg);
            ASSERT(szMsg,
                memcmp(c->lastSignData, aCase[i].pbPfx, aCase[i].cbPfx) == 0);
            snprintf(szMsg, sizeof szMsg, "%ls: followed by the hash",
                     aCase[i].pszAlg);
            ASSERT(szMsg, memcmp(c->lastSignData + aCase[i].cbPfx,
                                      abHash, aCase[i].cbHash) == 0);

            snprintf(szMsg, sizeof szMsg, "%ls: VerifySignature OK",
                     aCase[i].pszAlg);
            ASSERT_OK(szMsg, KSP_VerifySignature(hProv, hKey, &pad, abHash,
                aCase[i].cbHash, abSig, 256, NCRYPT_PAD_PKCS1_FLAG));
            snprintf(szMsg, sizeof szMsg,
                     "%ls: verify checks the same DigestInfo", aCase[i].pszAlg);
            ASSERT(szMsg,
                c->cbLastVerifyData == aCase[i].cbPfx + aCase[i].cbHash &&
                memcmp(c->lastVerifyData, aCase[i].pbPfx, aCase[i].cbPfx) == 0 &&
                memcmp(c->lastVerifyData + aCase[i].cbPfx, abHash,
                       aCase[i].cbHash) == 0);
        }

        /* No algorithm named: CNG signs the hash as given, with no OID.
         * That is the documented meaning of a NULL pszAlgId, and the TLS
         * 1.0/1.1 client-auth MD5||SHA-1 construction depends on it. */
        P11Mock_Reset();
        g_testCtx.pFunctionList = P11Mock_GetFunctionList();
        P11Mock_GetConfig()->cbSignature = 256;
        pad.pszAlgId = NULL;
        ASSERT_OK("NULL pszAlgId: signs", KSP_SignHash(hProv, hKey, &pad,
            abHash, 36, abSig, sizeof abSig, &cbResult, NCRYPT_PAD_PKCS1_FLAG));
        ASSERT_EQ("NULL pszAlgId: the hash goes through as given",
            (DWORD)P11Mock_GetConfig()->cbLastSignData, 36U);
        ASSERT_OK("NULL padding info: signs", KSP_SignHash(hProv, hKey, NULL,
            abHash, 36, abSig, sizeof abSig, &cbResult, NCRYPT_PAD_PKCS1_FLAG));
        ASSERT_EQ("NULL padding info: the hash goes through as given",
            (DWORD)P11Mock_GetConfig()->cbLastSignData, 36U);

        /* A hash whose length does not match its algorithm is refused
         * before the token is touched — and on the size query too, so a
         * caller learns at the first of CNG's two calls. */
        P11Mock_Reset();
        g_testCtx.pFunctionList = P11Mock_GetFunctionList();
        P11Mock_GetConfig()->cbSignature = 256;
        pad.pszAlgId = L"SHA256";
        ASSERT_EQ("SHA256 with a 20-byte hash is refused",
            KSP_SignHash(hProv, hKey, &pad, abHash, 20, abSig, sizeof abSig,
                         &cbResult, NCRYPT_PAD_PKCS1_FLAG),
            (SECURITY_STATUS)NTE_INVALID_PARAMETER);
        ASSERT_EQ("on the size query as well",
            KSP_SignHash(hProv, hKey, &pad, abHash, 20, NULL, 0,
                         &cbResult, NCRYPT_PAD_PKCS1_FLAG),
            (SECURITY_STATUS)NTE_INVALID_PARAMETER);
        ASSERT_EQ("and verify refuses it too",
            KSP_VerifySignature(hProv, hKey, &pad, abHash, 20, abSig, 256,
                                NCRYPT_PAD_PKCS1_FLAG),
            (SECURITY_STATUS)NTE_INVALID_PARAMETER);
        ASSERT_EQ("no token operation was started",
            P11Mock_GetCalls()->nSignInit + P11Mock_GetCalls()->nVerifyInit, 0);

        /* An algorithm with no DigestInfo here is refused rather than
         * signed bare: a bare signature would look like success and fail
         * at every verifier. MD5 is deliberately not offered. */
        pad.pszAlgId = L"MD5";
        ASSERT_EQ("MD5 is refused",
            KSP_SignHash(hProv, hKey, &pad, abHash, 16, abSig, sizeof abSig,
                         &cbResult, NCRYPT_PAD_PKCS1_FLAG),
            (SECURITY_STATUS)NTE_NOT_SUPPORTED);

        KSP_Free((void *)(ULONG_PTR)hKey);
    }

    /* ── Suite 2 : KSP_SignHash — RSA PSS ────────────────────────────────── */
    TEST_SUITE("KSP_SignHash — RSA PSS");

    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    P11Mock_GetConfig()->cbSignature = 256;

    NCRYPT_KEY_HANDLE hRsaPss = make_test_key(ALG_RSA, 2048, AT_SIGNATURE, TRUE);

    BCRYPT_PSS_PADDING_INFO pssInfo;
    pssInfo.pszAlgId = BCRYPT_SHA256_ALGORITHM;
    pssInfo.cbSalt   = 32;

    cbResult = 0;
    ss = KSP_SignHash(hProv, hRsaPss, &pssInfo, hash, sizeof hash,
        NULL, 0, &cbResult, NCRYPT_PAD_PSS_FLAG);
    ASSERT_OK("SignHash RSA PSS size → OK", ss);
    ASSERT_EQ("cbResult PSS = 256", cbResult, 256U);

    /* PSS with SHA1 */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    P11Mock_GetConfig()->cbSignature = 256;

    BCRYPT_PSS_PADDING_INFO pssInfoSha1;
    pssInfoSha1.pszAlgId = BCRYPT_SHA1_ALGORITHM;
    pssInfoSha1.cbSalt   = 20;

    cbResult = 0;
    ss = KSP_SignHash(hProv, hRsaPss, &pssInfoSha1, hash, 20,
        sigbuf, sizeof sigbuf, &cbResult, NCRYPT_PAD_PSS_FLAG);
    ASSERT_OK("SignHash RSA PSS SHA1 size → OK", ss);
    ASSERT_EQ("PSS SHA-1 → hashAlg CKM_SHA_1",
        (CK_ULONG)P11Mock_GetConfig()->lastSignPss.hashAlg, (CK_ULONG)CKM_SHA_1);
    ASSERT_EQ("PSS SHA-1 → mgf CKG_MGF1_SHA1",
        (CK_ULONG)P11Mock_GetConfig()->lastSignPss.mgf, (CK_ULONG)CKG_MGF1_SHA1);
    ASSERT_EQ("PSS SHA-1 → salt 20 bytes",
        (CK_ULONG)P11Mock_GetConfig()->lastSignPss.sLen, (CK_ULONG)20);

    /* PSS with SHA512 */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    P11Mock_GetConfig()->cbSignature = 256;

    BCRYPT_PSS_PADDING_INFO pssInfoSha512;
    pssInfoSha512.pszAlgId = BCRYPT_SHA512_ALGORITHM;
    pssInfoSha512.cbSalt   = 64;

    cbResult = 0;
    ss = KSP_SignHash(hProv, hRsaPss, &pssInfoSha512, hash, 32,
        sigbuf, sizeof sigbuf, &cbResult, NCRYPT_PAD_PSS_FLAG);
    ASSERT_OK("SignHash RSA PSS SHA512 size → OK", ss);
    ASSERT_EQ("PSS SHA-512 → hashAlg CKM_SHA512",
        (CK_ULONG)P11Mock_GetConfig()->lastSignPss.hashAlg, (CK_ULONG)CKM_SHA512);
    ASSERT_EQ("PSS SHA-512 → mgf CKG_MGF1_SHA512",
        (CK_ULONG)P11Mock_GetConfig()->lastSignPss.mgf, (CK_ULONG)CKG_MGF1_SHA512);
    ASSERT_EQ("PSS SHA-512 → salt 64 bytes",
        (CK_ULONG)P11Mock_GetConfig()->lastSignPss.sLen, (CK_ULONG)64);

    /* PSS with SHA384 */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    P11Mock_GetConfig()->cbSignature = 256;

    BCRYPT_PSS_PADDING_INFO pssInfoSha384;
    pssInfoSha384.pszAlgId = BCRYPT_SHA384_ALGORITHM;
    pssInfoSha384.cbSalt   = 48;

    cbResult = 0;
    ss = KSP_SignHash(hProv, hRsaPss, &pssInfoSha384, hash, 32,
        sigbuf, sizeof sigbuf, &cbResult, NCRYPT_PAD_PSS_FLAG);
    ASSERT_OK("SignHash RSA PSS SHA384 size → OK", ss);
    ASSERT_EQ("PSS SHA-384 → hashAlg CKM_SHA384",
        (CK_ULONG)P11Mock_GetConfig()->lastSignPss.hashAlg, (CK_ULONG)CKM_SHA384);
    ASSERT_EQ("PSS SHA-384 → mgf CKG_MGF1_SHA384",
        (CK_ULONG)P11Mock_GetConfig()->lastSignPss.mgf, (CK_ULONG)CKG_MGF1_SHA384);
    ASSERT_EQ("PSS SHA-384 → salt 48 bytes",
        (CK_ULONG)P11Mock_GetConfig()->lastSignPss.sLen, (CK_ULONG)48);

    /* PSS with SHA224 */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    P11Mock_GetConfig()->cbSignature = 256;

    BCRYPT_PSS_PADDING_INFO pssInfoSha224;
    pssInfoSha224.pszAlgId = KSP_SHA224_ALGORITHM;
    pssInfoSha224.cbSalt   = 28;

    cbResult = 0;
    ss = KSP_SignHash(hProv, hRsaPss, &pssInfoSha224, hash, 28,
        sigbuf, sizeof sigbuf, &cbResult, NCRYPT_PAD_PSS_FLAG);
    ASSERT_OK("SignHash RSA PSS SHA224 size → OK", ss);
    ASSERT_EQ("PSS SHA-224 → hashAlg CKM_SHA224",
        (CK_ULONG)P11Mock_GetConfig()->lastSignPss.hashAlg, (CK_ULONG)CKM_SHA224);
    ASSERT_EQ("PSS SHA-224 → mgf CKG_MGF1_SHA224",
        (CK_ULONG)P11Mock_GetConfig()->lastSignPss.mgf, (CK_ULONG)CKG_MGF1_SHA224);
    ASSERT_EQ("PSS SHA-224 → salt 28 bytes",
        (CK_ULONG)P11Mock_GetConfig()->lastSignPss.sLen, (CK_ULONG)28);

    /* PSS without pPaddingInfo → default parameters */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    P11Mock_GetConfig()->cbSignature = 256;

    cbResult = 0;
    ss = KSP_SignHash(hProv, hRsaPss, NULL, hash, sizeof hash,
        sigbuf, sizeof sigbuf, &cbResult, NCRYPT_PAD_PSS_FLAG);
    ASSERT_OK("SignHash RSA PSS without info → OK (default SHA256)", ss);
    ASSERT_EQ("PSS default → hashAlg CKM_SHA256",
        (CK_ULONG)P11Mock_GetConfig()->lastSignPss.hashAlg, (CK_ULONG)CKM_SHA256);

    KSP_Free((void *)(ULONG_PTR)hRsaPss); hRsaPss = 0;

    /* ── Suite 3 : KSP_SignHash — ECDSA P256 ─────────────────────────────── */
    TEST_SUITE("KSP_SignHash — ECDSA P256");

    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    P11Mock_GetConfig()->pbSignature = g_derSigP256;
    P11Mock_GetConfig()->cbSignature = 70;

    NCRYPT_KEY_HANDLE hEc = make_test_key(ALG_ECDSA_P256, 256, AT_SIGNATURE, TRUE);

    /* Size only */
    cbResult = 0;
    ss = KSP_SignHash(hProv, hEc, NULL, hash, sizeof hash,
        NULL, 0, &cbResult, 0);
    ASSERT_OK("SignHash ECDSA P256 size → OK", ss);
    ASSERT_EQ("cbResult ECDSA = 64 (r||s)", cbResult, 64U);

    /* Actual signature */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    P11Mock_GetConfig()->pbSignature = g_derSigP256;
    P11Mock_GetConfig()->cbSignature = 70;

    BYTE ecSigBuf[64]; memset(ecSigBuf, 0, sizeof ecSigBuf);
    cbResult = sizeof ecSigBuf;
    ss = KSP_SignHash(hProv, hEc, NULL, hash, sizeof hash,
        ecSigBuf, sizeof ecSigBuf, &cbResult, 0);
    ASSERT_OK("SignHash ECDSA P256 actual → OK", ss);
    ASSERT_EQ("cbResult = 64", cbResult, 64U);
    /* r = 0x11 * 32 bytes */
    ASSERT_EQ("r[0] = 0x11", ecSigBuf[0], (BYTE)0x11);
    ASSERT_EQ("s[0] = 0x22", ecSigBuf[32], (BYTE)0x22);

    /* The conformant case, which is what a PKCS#11 token actually returns.
     *
     * PKCS#11 v2.40 section 2.3.1: CKM_ECDSA produces r||s, each padded to
     * the length of the curve order. It is NOT DER. This provider decoded
     * DER unconditionally — including from SoftHSM2, whose OSSLECDSA.cpp
     * writes BN_bn2bin(r) then BN_bn2bin(s) into a 2*len buffer — so every
     * ECDSA signature was parsed as a structure it never was. The mock hid
     * it by returning whatever DER these tests supplied; a run against
     * Kryoptic returned NTE_INVALID_PARAMETER on the first real signature.
     *
     * The DER path above is kept as a fallback for a non-conformant token,
     * so both shapes are pinned here. */
    {
        static BYTE abRawSig[64];
        DWORD i;
        for (i = 0; i < 32; i++)  abRawSig[i]      = 0xA1;
        for (i = 0; i < 32; i++)  abRawSig[32 + i] = 0xB2;

        P11Mock_Reset();
        g_testCtx.pFunctionList = P11Mock_GetFunctionList();
        P11Mock_GetConfig()->pbSignature = abRawSig;
        P11Mock_GetConfig()->cbSignature = 64;    /* raw r||s, 2 * 32 */

        memset(ecSigBuf, 0, sizeof ecSigBuf);
        cbResult = 0;
        ss = KSP_SignHash(hProv, hEc, NULL, hash, sizeof hash,
            ecSigBuf, sizeof ecSigBuf, &cbResult, 0);
        ASSERT_OK("A raw r||s signature is accepted as-is", ss);
        ASSERT_EQ("still 64 bytes", cbResult, 64U);
        ASSERT_EQ("r passed through unaltered", ecSigBuf[0],  (BYTE)0xA1);
        ASSERT_EQ("s passed through unaltered", ecSigBuf[32], (BYTE)0xB2);
    }

    KSP_Free((void *)(ULONG_PTR)hEc); hEc = 0;

    /* ── Suite 4 : KSP_SignHash — cas d'erreur ────────────────────────────── */
    TEST_SUITE("KSP_SignHash — cas d'erreur");

    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    P11Mock_GetConfig()->cbSignature = 256;

    NCRYPT_KEY_HANDLE hErrKey = make_test_key(ALG_RSA, 2048, AT_SIGNATURE, TRUE);

    /* pcbResult = NULL */
    ss = KSP_SignHash(hProv, hErrKey, NULL, hash, sizeof hash,
        NULL, 0, NULL, NCRYPT_PAD_PKCS1_FLAG);
    ASSERT_EQ("pcbResult=NULL → NTE_INVALID_PARAMETER",
        ss, (SECURITY_STATUS)NTE_INVALID_PARAMETER);

    /* pbHashValue = NULL */
    ss = KSP_SignHash(hProv, hErrKey, NULL, NULL, sizeof hash,
        NULL, 0, &cbResult, NCRYPT_PAD_PKCS1_FLAG);
    ASSERT_EQ("pbHash=NULL → NTE_INVALID_PARAMETER",
        ss, (SECURITY_STATUS)NTE_INVALID_PARAMETER);

    /* invalid hKey */
    ss = KSP_SignHash(hProv, 0, NULL, hash, sizeof hash,
        NULL, 0, &cbResult, NCRYPT_PAD_PKCS1_FLAG);
    ASSERT_EQ("hKey=0 → NTE_INVALID_PARAMETER",
        ss, (SECURITY_STATUS)NTE_INVALID_PARAMETER);

    /* invalid hProv */
    ss = KSP_SignHash(0, hErrKey, NULL, hash, sizeof hash,
        NULL, 0, &cbResult, NCRYPT_PAD_PKCS1_FLAG);
    ASSERT_EQ("hProv=0 → NTE_INVALID_PARAMETER",
        ss, (SECURITY_STATUS)NTE_INVALID_PARAMETER);

    /* Unfinalized key → NTE_INVALID_HANDLE */
    NCRYPT_KEY_HANDLE hUnfin = make_test_key(ALG_RSA, 2048, AT_SIGNATURE, FALSE);
    ss = KSP_SignHash(hProv, hUnfin, NULL, hash, sizeof hash,
        NULL, 0, &cbResult, NCRYPT_PAD_PKCS1_FLAG);
    ASSERT_EQ("Unfinalized key → NTE_INVALID_HANDLE",
        ss, (SECURITY_STATUS)NTE_INVALID_HANDLE);
    KSP_Free((void *)(ULONG_PTR)hUnfin);

    /* Unknown mechanism */
    NCRYPT_KEY_HANDLE hBadAlg = make_test_key(L"DES", 0, AT_SIGNATURE, TRUE);
    ss = KSP_SignHash(hProv, hBadAlg, NULL, hash, sizeof hash,
        NULL, 0, &cbResult, 0);
    ASSERT_EQ("Unknown mechanism → NTE_BAD_ALGID",
        ss, (SECURITY_STATUS)NTE_BAD_ALGID);
    KSP_Free((void *)(ULONG_PTR)hBadAlg);

    /* C_SignInit fails */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    P11Mock_GetConfig()->cbSignature = 256;
    P11Mock_GetConfig()->rv_SignInit  = CKR_FUNCTION_FAILED;
    ss = KSP_SignHash(hProv, hErrKey, NULL, hash, sizeof hash,
        sigbuf, sizeof sigbuf, &cbResult, NCRYPT_PAD_PKCS1_FLAG);
    ASSERT_ERR("C_SignInit fails → error", ss);
    /* The same failure is invisible to a size query, and that is correct:
     * the query is answered from the key, not from the token. */
    cbResult = 0;
    ss = KSP_SignHash(hProv, hErrKey, NULL, hash, sizeof hash,
        NULL, 0, &cbResult, NCRYPT_PAD_PKCS1_FLAG);
    ASSERT_OK("but a size query still answers", ss);
    ASSERT_EQ("with the modulus length", cbResult, 256U);

    /* C_Sign (size) fails */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    P11Mock_GetConfig()->cbSignature = 256;
    P11Mock_GetConfig()->rv_Sign     = CKR_FUNCTION_FAILED;
    ss = KSP_SignHash(hProv, hErrKey, NULL, hash, sizeof hash,
        sigbuf, sizeof sigbuf, &cbResult, NCRYPT_PAD_PKCS1_FLAG);
    ASSERT_ERR("C_Sign fails → error", ss);

    /* Output buffer too small (RSA) */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    P11Mock_GetConfig()->cbSignature = 256;

    BYTE smallBuf[10];
    cbResult = 0;
    ss = KSP_SignHash(hProv, hErrKey, NULL, hash, sizeof hash,
        smallBuf, sizeof smallBuf, &cbResult, NCRYPT_PAD_PKCS1_FLAG);
    ASSERT_EQ("RSA buffer too small → NTE_BUFFER_TOO_SMALL",
        ss, (SECURITY_STATUS)NTE_BUFFER_TOO_SMALL);

    KSP_Free((void *)(ULONG_PTR)hErrKey);

    /* ── Suite 5 : KSP_Decrypt — PKCS1 ──────────────────────────────────── */
    TEST_SUITE("KSP_Decrypt — RSA PKCS1");

    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();

    NCRYPT_KEY_HANDLE hDecRsa = make_test_key(ALG_RSA, 2048, AT_KEYEXCHANGE, TRUE);
    BYTE ciphertext[256]; memset(ciphertext, 0xCC, sizeof ciphertext);

    /* Size-only mode (pbOutput=NULL) */
    cbResult = 0;
    ss = KSP_Decrypt(hProv, hDecRsa, ciphertext, sizeof ciphertext,
        NULL, NULL, 0, &cbResult, 0);
    ASSERT_OK("Decrypt RSA PKCS1 size → OK", ss);
    /* The plaintext length is not known until the padding comes off, so the
     * query reports the modulus as an upper bound rather than starting a
     * decryption and abandoning it on a pooled session. */
    ASSERT_EQ("cbResult is the modulus length", cbResult, 256U);
    ASSERT_EQ("and the token was never asked",
        P11Mock_GetCalls()->nDecryptInit, 0);

    /* Actual decryption */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();

    BYTE plain[64]; memset(plain, 0, sizeof plain);
    cbResult = sizeof plain;
    ss = KSP_Decrypt(hProv, hDecRsa, ciphertext, sizeof ciphertext,
        NULL, plain, sizeof plain, &cbResult, 0);
    ASSERT_OK("Decrypt RSA PKCS1 actual → OK", ss);
    ASSERT_EQ("cbResult = 32", cbResult, 32U);
    ASSERT_EQ("plain[0] = 0x42 (mock)", plain[0], (BYTE)0x42);

    KSP_Free((void *)(ULONG_PTR)hDecRsa); hDecRsa = 0;

    /* ── Suite 6 : KSP_Decrypt — OAEP ───────────────────────────────────── */
    TEST_SUITE("KSP_Decrypt — RSA OAEP");

    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();

    NCRYPT_KEY_HANDLE hDecOaep = make_test_key(ALG_RSA, 2048, AT_KEYEXCHANGE, TRUE);

    /* OAEP SHA256 */
    BCRYPT_OAEP_PADDING_INFO oaepInfo;
    oaepInfo.pszAlgId = BCRYPT_SHA256_ALGORITHM;
    oaepInfo.pbLabel  = NULL;
    oaepInfo.cbLabel  = 0;

    BYTE plainOaep[64]; memset(plainOaep, 0, sizeof plainOaep);
    cbResult = sizeof plainOaep;
    ss = KSP_Decrypt(hProv, hDecOaep, ciphertext, sizeof ciphertext,
        &oaepInfo, plainOaep, sizeof plainOaep, &cbResult,
        NCRYPT_PAD_OAEP_FLAG);
    ASSERT_OK("Decrypt RSA OAEP SHA256 → OK", ss);

    /* OAEP without info (SHA1 default) */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();

    cbResult = sizeof plainOaep;
    ss = KSP_Decrypt(hProv, hDecOaep, ciphertext, sizeof ciphertext,
        NULL, plainOaep, sizeof plainOaep, &cbResult,
        NCRYPT_PAD_OAEP_FLAG);
    ASSERT_OK("Decrypt RSA OAEP without info (SHA1) → OK", ss);

    /* OAEP with explicit SHA1 */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();

    BCRYPT_OAEP_PADDING_INFO oaepInfoSha1;
    oaepInfoSha1.pszAlgId = BCRYPT_SHA1_ALGORITHM;
    oaepInfoSha1.pbLabel  = NULL;
    oaepInfoSha1.cbLabel  = 0;

    cbResult = sizeof plainOaep;
    ss = KSP_Decrypt(hProv, hDecOaep, ciphertext, sizeof ciphertext,
        &oaepInfoSha1, plainOaep, sizeof plainOaep, &cbResult,
        NCRYPT_PAD_OAEP_FLAG);
    ASSERT_OK("Decrypt RSA OAEP SHA1 → OK", ss);

    KSP_Free((void *)(ULONG_PTR)hDecOaep); hDecOaep = 0;

    /* ── Suite 7 : KSP_Decrypt — cas d'erreur ────────────────────────────── */
    TEST_SUITE("KSP_Decrypt — cas d'erreur");

    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();

    NCRYPT_KEY_HANDLE hDecErr = make_test_key(ALG_RSA, 2048, AT_KEYEXCHANGE, TRUE);

    /* Unfinalized key */
    NCRYPT_KEY_HANDLE hDecUnfin = make_test_key(ALG_RSA, 2048, AT_KEYEXCHANGE, FALSE);
    ss = KSP_Decrypt(hProv, hDecUnfin, ciphertext, sizeof ciphertext,
        NULL, NULL, 0, &cbResult, 0);
    ASSERT_EQ("Unfinalized key → NTE_INVALID_HANDLE",
        ss, (SECURITY_STATUS)NTE_INVALID_HANDLE);
    KSP_Free((void *)(ULONG_PTR)hDecUnfin);

    /* Invalid parameters */
    ss = KSP_Decrypt(hProv, hDecErr, NULL, 0, NULL, NULL, 0, &cbResult, 0);
    ASSERT_EQ("pbInput=NULL → NTE_INVALID_PARAMETER",
        ss, (SECURITY_STATUS)NTE_INVALID_PARAMETER);

    ss = KSP_Decrypt(hProv, hDecErr, ciphertext, sizeof ciphertext,
        NULL, NULL, 0, NULL, 0);
    ASSERT_EQ("pcbResult=NULL → NTE_INVALID_PARAMETER",
        ss, (SECURITY_STATUS)NTE_INVALID_PARAMETER);

    ss = KSP_Decrypt(0, hDecErr, ciphertext, sizeof ciphertext,
        NULL, NULL, 0, &cbResult, 0);
    ASSERT_EQ("hProv=0 → NTE_INVALID_PARAMETER",
        ss, (SECURITY_STATUS)NTE_INVALID_PARAMETER);

    ss = KSP_Decrypt(hProv, 0, ciphertext, sizeof ciphertext,
        NULL, NULL, 0, &cbResult, 0);
    ASSERT_EQ("hKey=0 → NTE_INVALID_PARAMETER",
        ss, (SECURITY_STATUS)NTE_INVALID_PARAMETER);

    /* C_DecryptInit fails */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    P11Mock_GetConfig()->rv_DecryptInit = CKR_FUNCTION_FAILED;
    {
        BYTE abPlain[256];
        ss = KSP_Decrypt(hProv, hDecErr, ciphertext, sizeof ciphertext,
            NULL, abPlain, sizeof abPlain, &cbResult, 0);
        ASSERT_ERR("C_DecryptInit fails → error", ss);
    }

    /* C_Decrypt fails */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    P11Mock_GetConfig()->rv_Decrypt = CKR_FUNCTION_FAILED;
    BYTE plainTmp[64]; cbResult = sizeof plainTmp;
    ss = KSP_Decrypt(hProv, hDecErr, ciphertext, sizeof ciphertext,
        NULL, plainTmp, sizeof plainTmp, &cbResult, 0);
    ASSERT_ERR("C_Decrypt fails → error", ss);

    KSP_Free((void *)(ULONG_PTR)hDecErr);

    /* ── Suite 8 : KSP_ExportKey ─────────────────────────────────────────── */
    TEST_SUITE("KSP_ExportKey");

    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();

    NCRYPT_KEY_HANDLE hExpRsa = make_test_key(ALG_RSA, 2048, AT_SIGNATURE, TRUE);

    /* RSA public blob size */
    cbResult = 0;
    ss = KSP_ExportKey(hProv, hExpRsa, 0, BCRYPT_RSAPUBLIC_BLOB,
        NULL, NULL, 0, &cbResult, 0);
    ASSERT_OK("ExportKey RSA public size → OK", ss);
    ASSERT("cbResult RSA > 0", cbResult > 0);

    /* Actual RSA public blob */
    BYTE *pbBlob = (BYTE *)KSP_Alloc(cbResult);
    ss = KSP_ExportKey(hProv, hExpRsa, 0, BCRYPT_RSAPUBLIC_BLOB,
        NULL, pbBlob, cbResult, &cbResult, 0);
    ASSERT_OK("ExportKey RSA public content → OK", ss);
    {
        BCRYPT_RSAKEY_BLOB *pHdr = (BCRYPT_RSAKEY_BLOB *)pbBlob;
        ASSERT_EQ("Magic = RSAPUBLIC", pHdr->Magic, (DWORD)BCRYPT_RSAPUBLIC_MAGIC);
        ASSERT_EQ("BitLength = 2048", pHdr->BitLength, 2048U);
    }
    KSP_Free(pbBlob); pbBlob = NULL;

    KSP_Free((void *)(ULONG_PTR)hExpRsa); hExpRsa = 0;

    /* Export EC public */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();

    NCRYPT_KEY_HANDLE hExpEc = make_test_key(ALG_ECDSA_P256, 256, AT_SIGNATURE, TRUE);

    cbResult = 0;
    ss = KSP_ExportKey(hProv, hExpEc, 0, BCRYPT_ECCPUBLIC_BLOB,
        NULL, NULL, 0, &cbResult, 0);
    ASSERT_OK("ExportKey EC P256 size → OK", ss);
    ASSERT("cbResult EC > 0", cbResult > 0);

    pbBlob = (BYTE *)KSP_Alloc(cbResult);
    ss = KSP_ExportKey(hProv, hExpEc, 0, BCRYPT_ECCPUBLIC_BLOB,
        NULL, pbBlob, cbResult, &cbResult, 0);
    ASSERT_OK("ExportKey EC P256 content → OK", ss);
    {
        BCRYPT_ECCKEY_BLOB *pHdr = (BCRYPT_ECCKEY_BLOB *)pbBlob;
        ASSERT_EQ("Magic = ECDSA_P256",
            pHdr->dwMagic, (DWORD)BCRYPT_ECDSA_PUBLIC_P256_MAGIC);
        ASSERT_EQ("cbKey = 32", pHdr->cbKey, 32U);
    }
    KSP_Free(pbBlob); pbBlob = NULL;

    /* Buffer too small */
    ss = KSP_ExportKey(hProv, hExpEc, 0, BCRYPT_ECCPUBLIC_BLOB,
        NULL, (BYTE *)1, 1, &cbResult, 0);
    ASSERT_EQ("Buffer too small → NTE_BUFFER_TOO_SMALL",
        ss, (SECURITY_STATUS)NTE_BUFFER_TOO_SMALL);

    KSP_Free((void *)(ULONG_PTR)hExpEc); hExpEc = 0;

    /* Private blob types → NTE_NOT_SUPPORTED */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    NCRYPT_KEY_HANDLE hPrivExp = make_test_key(ALG_RSA, 2048, AT_SIGNATURE, TRUE);

    ss = KSP_ExportKey(hProv, hPrivExp, 0, BCRYPT_RSAPRIVATE_BLOB,
        NULL, NULL, 0, &cbResult, 0);
    ASSERT_EQ("Export RSA private → NTE_NOT_SUPPORTED",
        ss, (SECURITY_STATUS)NTE_NOT_SUPPORTED);

    ss = KSP_ExportKey(hProv, hPrivExp, 0, BCRYPT_RSAFULLPRIVATE_BLOB,
        NULL, NULL, 0, &cbResult, 0);
    ASSERT_EQ("Export RSA full private → NTE_NOT_SUPPORTED",
        ss, (SECURITY_STATUS)NTE_NOT_SUPPORTED);

    ss = KSP_ExportKey(hProv, hPrivExp, 0, BCRYPT_ECCPRIVATE_BLOB,
        NULL, NULL, 0, &cbResult, 0);
    ASSERT_EQ("Export EC private → NTE_NOT_SUPPORTED",
        ss, (SECURITY_STATUS)NTE_NOT_SUPPORTED);

    /* Unknown type */
    ss = KSP_ExportKey(hProv, hPrivExp, 0, L"UNKNOWNBLOB",
        NULL, NULL, 0, &cbResult, 0);
    ASSERT_EQ("Unknown type → NTE_NOT_SUPPORTED",
        ss, (SECURITY_STATUS)NTE_NOT_SUPPORTED);

    /* Key without hPubKey */
    ((KSP_KEY *)(ULONG_PTR)hPrivExp)->hPubKey = CK_INVALID_HANDLE;
    ss = KSP_ExportKey(hProv, hPrivExp, 0, BCRYPT_RSAPUBLIC_BLOB,
        NULL, NULL, 0, &cbResult, 0);
    ASSERT_EQ("Key without pub → NTE_BAD_KEY",
        ss, (SECURITY_STATUS)NTE_BAD_KEY);

    KSP_Free((void *)(ULONG_PTR)hPrivExp);

    /* Invalid parameters */
    NCRYPT_KEY_HANDLE hExpValid = make_test_key(ALG_RSA, 2048, AT_SIGNATURE, TRUE);
    ss = KSP_ExportKey(hProv, hExpValid, 0, BCRYPT_RSAPUBLIC_BLOB,
        NULL, NULL, 0, NULL, 0);
    ASSERT_EQ("pcbResult=NULL → NTE_INVALID_PARAMETER",
        ss, (SECURITY_STATUS)NTE_INVALID_PARAMETER);

    ss = KSP_ExportKey(hProv, hExpValid, 0, NULL,
        NULL, NULL, 0, &cbResult, 0);
    ASSERT_EQ("pszBlobType=NULL → NTE_INVALID_PARAMETER",
        ss, (SECURITY_STATUS)NTE_INVALID_PARAMETER);

    ss = KSP_ExportKey(0, hExpValid, 0, BCRYPT_RSAPUBLIC_BLOB,
        NULL, NULL, 0, &cbResult, 0);
    ASSERT_EQ("hProv=0 → NTE_INVALID_PARAMETER",
        ss, (SECURITY_STATUS)NTE_INVALID_PARAMETER);

    KSP_Free((void *)(ULONG_PTR)hExpValid);

    /* ── Suite 9 : KSP_ImportKey ─────────────────────────────────────────── */
    TEST_SUITE("KSP_ImportKey");

    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();

    /* Import a manually-built RSA public blob */
    BYTE modulus[256]; memset(modulus, 0xCC, sizeof modulus);
    BYTE exponent[3] = { 0x01, 0x00, 0x01 };

    DWORD cbRsaBlob = (DWORD)(sizeof(BCRYPT_RSAKEY_BLOB) +
                               sizeof(exponent) + sizeof(modulus));
    BYTE *pbRsaBlob = (BYTE *)KSP_AllocZero(cbRsaBlob);
    BCRYPT_RSAKEY_BLOB *pRsaHdr = (BCRYPT_RSAKEY_BLOB *)pbRsaBlob;
    pRsaHdr->Magic       = BCRYPT_RSAPUBLIC_MAGIC;
    pRsaHdr->BitLength   = 2048;
    pRsaHdr->cbPublicExp = sizeof(exponent);
    pRsaHdr->cbModulus   = sizeof(modulus);
    pRsaHdr->cbPrime1    = 0;
    pRsaHdr->cbPrime2    = 0;
    memcpy(pbRsaBlob + sizeof(BCRYPT_RSAKEY_BLOB), exponent, sizeof(exponent));
    memcpy(pbRsaBlob + sizeof(BCRYPT_RSAKEY_BLOB) + sizeof(exponent),
           modulus, sizeof(modulus));

    NCRYPT_KEY_HANDLE hImpRsa = 0;
    ss = KSP_ImportKey(hProv, 0, BCRYPT_RSAPUBLIC_BLOB, NULL,
        &hImpRsa, pbRsaBlob, cbRsaBlob, 0);
    ASSERT_OK("ImportKey RSA public → OK", ss);
    ASSERT_NOTNULL("hImpRsa non-null", (void *)(ULONG_PTR)hImpRsa);
    {
        KSP_KEY *k = (KSP_KEY *)(ULONG_PTR)hImpRsa;
        ASSERT("szAlgId = RSA", _wcsicmp(k->szAlgId, ALG_RSA) == 0);
        ASSERT_EQ("dwKeyBitLen = 2048", k->dwKeyBitLen, 2048U);
        ASSERT("bFinalized = TRUE", k->bFinalized == TRUE);
        ASSERT_EQ("hPrivKey = CK_INVALID_HANDLE",
            k->hPrivKey, (CK_OBJECT_HANDLE)CK_INVALID_HANDLE);
    }
    KSP_Free(pbRsaBlob);
    KSP_Free((void *)(ULONG_PTR)hImpRsa); hImpRsa = 0;

    /* CreateObject fails → error */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    P11Mock_GetConfig()->rv_CreateObject = CKR_FUNCTION_FAILED;

    pbRsaBlob = (BYTE *)KSP_AllocZero(cbRsaBlob);
    memcpy(pbRsaBlob, pRsaHdr, sizeof(BCRYPT_RSAKEY_BLOB));
    ss = KSP_ImportKey(hProv, 0, BCRYPT_RSAPUBLIC_BLOB, NULL,
        &hImpRsa, pbRsaBlob, cbRsaBlob, 0);
    ASSERT_ERR("ImportKey RSA CreateObject fails → error", ss);
    KSP_Free(pbRsaBlob);

    /* Import an EC P256 public blob */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();

    DWORD cbEccBlob = (DWORD)(sizeof(BCRYPT_ECCKEY_BLOB) + 64);
    BYTE *pbEccBlob = (BYTE *)KSP_AllocZero(cbEccBlob);
    BCRYPT_ECCKEY_BLOB *pEccHdr = (BCRYPT_ECCKEY_BLOB *)pbEccBlob;
    pEccHdr->dwMagic = BCRYPT_ECDSA_PUBLIC_P256_MAGIC;
    pEccHdr->cbKey   = 32;
    memset(pbEccBlob + sizeof(BCRYPT_ECCKEY_BLOB), 0xAA, 64);

    NCRYPT_KEY_HANDLE hImpEc = 0;
    ss = KSP_ImportKey(hProv, 0, BCRYPT_ECCPUBLIC_BLOB, NULL,
        &hImpEc, pbEccBlob, cbEccBlob, 0);
    ASSERT_OK("ImportKey EC P256 → OK", ss);
    {
        KSP_KEY *k = (KSP_KEY *)(ULONG_PTR)hImpEc;
        ASSERT("szAlgId = ECDSA_P256",
               _wcsicmp(k->szAlgId, ALG_ECDSA_P256) == 0);
        ASSERT_EQ("dwKeyBitLen = 256", k->dwKeyBitLen, 256U);
    }
    KSP_Free(pbEccBlob);
    KSP_Free((void *)(ULONG_PTR)hImpEc); hImpEc = 0;

    /* Import EC P384 (cbKey = 48) */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();

    DWORD cbEcc384Blob = (DWORD)(sizeof(BCRYPT_ECCKEY_BLOB) + 96);
    BYTE *pbEcc384 = (BYTE *)KSP_AllocZero(cbEcc384Blob);
    BCRYPT_ECCKEY_BLOB *pEcc384Hdr = (BCRYPT_ECCKEY_BLOB *)pbEcc384;
    pEcc384Hdr->dwMagic = BCRYPT_ECDSA_PUBLIC_P384_MAGIC;
    pEcc384Hdr->cbKey   = 48;

    NCRYPT_KEY_HANDLE hImpEc384 = 0;
    ss = KSP_ImportKey(hProv, 0, BCRYPT_ECCPUBLIC_BLOB, NULL,
        &hImpEc384, pbEcc384, cbEcc384Blob, 0);
    ASSERT_OK("ImportKey EC P384 → OK", ss);
    {
        KSP_KEY *k = (KSP_KEY *)(ULONG_PTR)hImpEc384;
        ASSERT("szAlgId = ECDSA_P384",
               _wcsicmp(k->szAlgId, ALG_ECDSA_P384) == 0);
        ASSERT_EQ("dwKeyBitLen = 384", k->dwKeyBitLen, 384U);
    }
    KSP_Free(pbEcc384);
    KSP_Free((void *)(ULONG_PTR)hImpEc384);

    /* Import EC blob too short (< sizeof BCRYPT_ECCKEY_BLOB) */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();

    BYTE smallEcc[2] = {0};
    NCRYPT_KEY_HANDLE hSmallEc = 0;
    ss = KSP_ImportKey(hProv, 0, BCRYPT_ECCPUBLIC_BLOB, NULL,
        &hSmallEc, smallEcc, sizeof smallEcc, 0);
    ASSERT_EQ("ImportKey EC blob shorter than header → NTE_INVALID_PARAMETER",
              ss, (SECURITY_STATUS)NTE_INVALID_PARAMETER);

    /* Header present but coordinates truncated → still rejected */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    {
        BYTE truncEcc[sizeof(BCRYPT_ECCKEY_BLOB) + 10];
        BCRYPT_ECCKEY_BLOB *pT = (BCRYPT_ECCKEY_BLOB *)truncEcc;
        NCRYPT_KEY_HANDLE hTrunc = 0;
        memset(truncEcc, 0, sizeof truncEcc);
        pT->dwMagic = BCRYPT_ECDSA_PUBLIC_P256_MAGIC;
        pT->cbKey   = EC_P256_COORD_SIZE;   /* claims 32+32 but only 10 present */
        ss = KSP_ImportKey(hProv, 0, BCRYPT_ECCPUBLIC_BLOB, NULL,
            &hTrunc, truncEcc, sizeof truncEcc, 0);
        ASSERT_EQ("ImportKey EC truncated coordinates → NTE_INVALID_PARAMETER",
                  ss, (SECURITY_STATUS)NTE_INVALID_PARAMETER);
    }

    /* Unknown coordinate size → NTE_BAD_ALGID */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    {
        BYTE oddEcc[sizeof(BCRYPT_ECCKEY_BLOB) + 2 * 20];
        BCRYPT_ECCKEY_BLOB *pO = (BCRYPT_ECCKEY_BLOB *)oddEcc;
        NCRYPT_KEY_HANDLE hOdd = 0;
        memset(oddEcc, 0, sizeof oddEcc);
        pO->dwMagic = BCRYPT_ECDSA_PUBLIC_P256_MAGIC;
        pO->cbKey   = 20;                   /* not a supported curve size */
        ss = KSP_ImportKey(hProv, 0, BCRYPT_ECCPUBLIC_BLOB, NULL,
            &hOdd, oddEcc, sizeof oddEcc, 0);
        ASSERT_EQ("ImportKey EC unknown curve size → NTE_BAD_ALGID",
                  ss, (SECURITY_STATUS)NTE_BAD_ALGID);
    }

    /* Private blob → NTE_NOT_SUPPORTED */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();

    NCRYPT_KEY_HANDLE hPrivImp = 0;
    ss = KSP_ImportKey(hProv, 0, BCRYPT_ECCPRIVATE_BLOB, NULL,
        &hPrivImp, (BYTE *)1, 1, 0);
    ASSERT_EQ("ImportKey private → NTE_NOT_SUPPORTED",
        ss, (SECURITY_STATUS)NTE_NOT_SUPPORTED);

    ss = KSP_ImportKey(hProv, 0, BCRYPT_RSAPRIVATE_BLOB, NULL,
        &hPrivImp, (BYTE *)1, 1, 0);
    ASSERT_EQ("ImportKey RSA private → NTE_NOT_SUPPORTED",
        ss, (SECURITY_STATUS)NTE_NOT_SUPPORTED);

    /* Invalid parameters */
    ss = KSP_ImportKey(hProv, 0, BCRYPT_RSAPUBLIC_BLOB, NULL,
        NULL, (BYTE *)1, 1, 0);
    ASSERT_EQ("phKey=NULL → NTE_INVALID_PARAMETER",
        ss, (SECURITY_STATUS)NTE_INVALID_PARAMETER);

    ss = KSP_ImportKey(hProv, 0, BCRYPT_RSAPUBLIC_BLOB, NULL,
        &hImpRsa, NULL, 1, 0);
    ASSERT_EQ("pbData=NULL → NTE_INVALID_PARAMETER",
        ss, (SECURITY_STATUS)NTE_INVALID_PARAMETER);

    ss = KSP_ImportKey(0, 0, BCRYPT_RSAPUBLIC_BLOB, NULL,
        &hImpRsa, (BYTE *)1, 1, 0);
    ASSERT_EQ("hProv=0 → NTE_INVALID_PARAMETER",
        ss, (SECURITY_STATUS)NTE_INVALID_PARAMETER);

    /* ── Suite : BCRYPT_KEY_DATA_BLOB import (FMT-08) ─────────────────── */
    TEST_SUITE("KSP_ImportKey — BCRYPT_KEY_DATA_BLOB");
    {
        BYTE blob[sizeof(BCRYPT_KEY_DATA_BLOB_HEADER) + 32];
        BCRYPT_KEY_DATA_BLOB_HEADER *pHdr =
            (BCRYPT_KEY_DATA_BLOB_HEADER *)blob;
        BYTE *pbKey = blob + sizeof(BCRYPT_KEY_DATA_BLOB_HEADER);
        NCRYPT_KEY_HANDLE hSym = 0;
        size_t i;

        for (i = 0; i < 32; i++) pbKey[i] = (BYTE)i;

        #define INIT_HDR(n) do {                                   \
            pHdr->dwMagic   = BCRYPT_KEY_DATA_BLOB_MAGIC;          \
            pHdr->dwVersion = BCRYPT_KEY_DATA_BLOB_VERSION1;       \
            pHdr->cbKeyData = (n);                                 \
        } while (0)

        /* AES-256 */
        P11Mock_Reset();
        g_testCtx.pFunctionList = P11Mock_GetFunctionList();
        INIT_HDR(32);
        hSym = 0;
        ss = KSP_ImportKey(hProv, 0, BCRYPT_KEY_DATA_BLOB, NULL, &hSym,
                blob, (DWORD)(sizeof(BCRYPT_KEY_DATA_BLOB_HEADER) + 32), 0);
        ASSERT_OK("Import 32-byte key → OK", ss);
        ASSERT("Handle returned", hSym != 0);
        if (hSym) {
            KSP_KEY *k = (KSP_KEY *)(ULONG_PTR)hSym;
            ASSERT_WSTR("Recognised as AES", k->szAlgId, ALG_AES);
            ASSERT_EQ("256 bits", k->dwKeyBitLen, 256U);
            ASSERT("Stored as a secret key",
                k->hSecretKey != (CK_OBJECT_HANDLE)CK_INVALID_HANDLE);
            ASSERT("Not an asymmetric key",
                k->hPrivKey == (CK_OBJECT_HANDLE)CK_INVALID_HANDLE);
            ASSERT("Marked finalized", k->bFinalized);
            KSP_Free((void *)(ULONG_PTR)hSym);
        }
        ASSERT_EQ("Created one PKCS#11 object",
            P11Mock_GetCalls()->nCreateObject, 1);

        /* AES-128 and AES-192 are the other legal AES sizes. */
        P11Mock_Reset();
        g_testCtx.pFunctionList = P11Mock_GetFunctionList();
        INIT_HDR(16);
        hSym = 0;
        ss = KSP_ImportKey(hProv, 0, BCRYPT_KEY_DATA_BLOB, NULL, &hSym,
                blob, (DWORD)(sizeof(BCRYPT_KEY_DATA_BLOB_HEADER) + 16), 0);
        ASSERT_OK("Import 16-byte key → OK", ss);
        if (hSym) {
            ASSERT_WSTR("AES", ((KSP_KEY *)(ULONG_PTR)hSym)->szAlgId, ALG_AES);
            ASSERT_EQ("128 bits",
                ((KSP_KEY *)(ULONG_PTR)hSym)->dwKeyBitLen, 128U);
            KSP_Free((void *)(ULONG_PTR)hSym);
        }

        /* A length that is not an AES size becomes a generic secret,
         * which is how SoftHSM2 stores HMAC keys. */
        P11Mock_Reset();
        g_testCtx.pFunctionList = P11Mock_GetFunctionList();
        INIT_HDR(20);
        hSym = 0;
        ss = KSP_ImportKey(hProv, 0, BCRYPT_KEY_DATA_BLOB, NULL, &hSym,
                blob, (DWORD)(sizeof(BCRYPT_KEY_DATA_BLOB_HEADER) + 20), 0);
        ASSERT_OK("Import 20-byte key → OK", ss);
        if (hSym) {
            ASSERT_EQ("160 bits",
                ((KSP_KEY *)(ULONG_PTR)hSym)->dwKeyBitLen, 160U);
            ASSERT("Not treated as AES",
                wcscmp(((KSP_KEY *)(ULONG_PTR)hSym)->szAlgId, ALG_AES) != 0);
            KSP_Free((void *)(ULONG_PTR)hSym);
        }

        /* Malformed blobs. cbKeyData is caller-supplied, so a value
         * larger than the buffer must be rejected before it is read. */
        P11Mock_Reset();
        g_testCtx.pFunctionList = P11Mock_GetFunctionList();

        INIT_HDR(32);
        pHdr->dwMagic = 0xDEADBEEF;
        ASSERT_EQ("Wrong magic → NTE_BAD_DATA",
            KSP_ImportKey(hProv, 0, BCRYPT_KEY_DATA_BLOB, NULL, &hSym,
                blob, (DWORD)sizeof(blob), 0),
            (SECURITY_STATUS)NTE_BAD_DATA);

        INIT_HDR(32);
        pHdr->dwVersion = 99;
        ASSERT_EQ("Wrong version → NTE_BAD_DATA",
            KSP_ImportKey(hProv, 0, BCRYPT_KEY_DATA_BLOB, NULL, &hSym,
                blob, (DWORD)sizeof(blob), 0),
            (SECURITY_STATUS)NTE_BAD_DATA);

        INIT_HDR(1000);
        ASSERT_EQ("cbKeyData beyond the buffer → NTE_INVALID_PARAMETER",
            KSP_ImportKey(hProv, 0, BCRYPT_KEY_DATA_BLOB, NULL, &hSym,
                blob, (DWORD)sizeof(blob), 0),
            (SECURITY_STATUS)NTE_INVALID_PARAMETER);

        INIT_HDR(0);
        ASSERT_EQ("Zero-length key → NTE_INVALID_PARAMETER",
            KSP_ImportKey(hProv, 0, BCRYPT_KEY_DATA_BLOB, NULL, &hSym,
                blob, (DWORD)sizeof(blob), 0),
            (SECURITY_STATUS)NTE_INVALID_PARAMETER);

        INIT_HDR(32);
        ASSERT_EQ("Buffer shorter than the header → NTE_INVALID_PARAMETER",
            KSP_ImportKey(hProv, 0, BCRYPT_KEY_DATA_BLOB, NULL, &hSym,
                blob, 4, 0),
            (SECURITY_STATUS)NTE_INVALID_PARAMETER);

        ASSERT_EQ("No object created from a malformed blob",
            P11Mock_GetCalls()->nCreateObject, 0);

        #undef INIT_HDR
    }

    /* Export of symmetric material is refused, and says why. Every key
     * this provider holds is CKA_EXTRACTABLE=FALSE. */
    TEST_SUITE("KSP_ExportKey — BCRYPT_KEY_DATA_BLOB refused");
    {
        /* A real imported key, so the refusal comes from the blob-type
         * check rather than from handle validation. */
        BYTE blob[sizeof(BCRYPT_KEY_DATA_BLOB_HEADER) + 32];
        BCRYPT_KEY_DATA_BLOB_HEADER *pHdr =
            (BCRYPT_KEY_DATA_BLOB_HEADER *)blob;
        NCRYPT_KEY_HANDLE hSym = 0;
        DWORD cb = 0;

        P11Mock_Reset();
        g_testCtx.pFunctionList = P11Mock_GetFunctionList();
        memset(blob, 0, sizeof blob);
        pHdr->dwMagic   = BCRYPT_KEY_DATA_BLOB_MAGIC;
        pHdr->dwVersion = BCRYPT_KEY_DATA_BLOB_VERSION1;
        pHdr->cbKeyData = 32;

        ss = KSP_ImportKey(hProv, 0, BCRYPT_KEY_DATA_BLOB, NULL, &hSym,
                blob, (DWORD)sizeof(blob), 0);
        ASSERT_OK("Import a key to export", ss);

        ASSERT_EQ("Export symmetric blob → NTE_NOT_SUPPORTED",
            KSP_ExportKey(hProv, hSym, 0, BCRYPT_KEY_DATA_BLOB, NULL,
                NULL, 0, &cb, 0),
            (SECURITY_STATUS)NTE_NOT_SUPPORTED);

        if (hSym) KSP_Free((void *)(ULONG_PTR)hSym);
    }

    /* ── Suite : KSP_VerifySignature ───────────────────────────────────── */
    TEST_SUITE("KSP_VerifySignature");

    /* The slot used to be a stub returning NTE_NOT_SUPPORTED. It now goes
     * to C_Verify, and the thing most worth pinning down is WHICH object
     * it verifies with: an asymmetric key must present its PUBLIC object.
     * Passing the private one is the same class of mistake that left HMAC
     * signing impossible for six sessions. */
    {
        NCRYPT_KEY_HANDLE hKey;
        KSP_KEY          *k;

        /* A full reset, not just the counters: an earlier suite may have
         * left an injected return value in the config. */
        P11Mock_Reset();
        g_testCtx.pFunctionList = P11Mock_GetFunctionList();

        ASSERT_EQ("A bad key handle is refused",
            KSP_VerifySignature(hProv, 0, NULL, (PBYTE)"h", 1, (PBYTE)"s", 1, 0),
            (SECURITY_STATUS)NTE_INVALID_PARAMETER);

        hKey = make_test_key(ALG_RSA, 2048, AT_SIGNATURE, TRUE);
        k = (KSP_KEY *)(ULONG_PTR)hKey;
        k->hPubKey  = (CK_OBJECT_HANDLE)0x99;
        k->hPrivKey = (CK_OBJECT_HANDLE)0x21;

        ASSERT_EQ("A NULL hash is refused",
            KSP_VerifySignature(hProv, hKey, NULL, NULL, 0, (PBYTE)"s", 1, 0),
            (SECURITY_STATUS)NTE_INVALID_PARAMETER);
        ASSERT_EQ("An empty signature is refused",
            KSP_VerifySignature(hProv, hKey, NULL, (PBYTE)"h", 1, (PBYTE)"s", 0, 0),
            (SECURITY_STATUS)NTE_INVALID_PARAMETER);

        P11Mock_ResetCalls();
        ASSERT_OK("RSA PKCS#1 signature verified",
            KSP_VerifySignature(hProv, hKey, NULL, (PBYTE)"hash", 4,
                                (PBYTE)"sig", 3, NCRYPT_PAD_PKCS1_FLAG));
        ASSERT_EQ("C_VerifyInit was called once",
                  (DWORD)P11Mock_GetCalls()->nVerifyInit, 1U);
        ASSERT_EQ("with CKM_RSA_PKCS",
                  P11Mock_GetConfig()->lastVerifyMech,
                  (CK_MECHANISM_TYPE)CKM_RSA_PKCS);
        ASSERT_EQ("and with the PUBLIC key object, not the private one",
                  (DWORD)P11Mock_GetConfig()->lastVerifyKey, 0x99U);

        /* A rejected signature is a verdict, not a malfunction. */
        P11Mock_ResetCalls();
        P11Mock_GetConfig()->rv_Verify = CKR_SIGNATURE_INVALID;
        ASSERT_EQ("A bad signature reports NTE_BAD_SIGNATURE",
            KSP_VerifySignature(hProv, hKey, NULL, (PBYTE)"hash", 4,
                                (PBYTE)"sig", 3, NCRYPT_PAD_PKCS1_FLAG),
            (SECURITY_STATUS)NTE_BAD_SIGNATURE);
        P11Mock_GetConfig()->rv_Verify = CKR_OK;

        /* PSS carries its parameters in pPaddingInfo, exactly as signing
         * does — a verifier that ignored them would check against the
         * wrong salt length and hash. */
        {
            BCRYPT_PSS_PADDING_INFO pssInfo;
            pssInfo.pszAlgId = BCRYPT_SHA384_ALGORITHM;
            pssInfo.cbSalt   = 48;

            P11Mock_ResetCalls();
            ASSERT_OK("RSA-PSS signature verified",
                KSP_VerifySignature(hProv, hKey, &pssInfo, (PBYTE)"hash", 4,
                                    (PBYTE)"sig", 3, NCRYPT_PAD_PSS_FLAG));
            ASSERT_EQ("with CKM_RSA_PKCS_PSS",
                      P11Mock_GetConfig()->lastVerifyMech,
                      (CK_MECHANISM_TYPE)CKM_RSA_PKCS_PSS);
        }

        /* A token that refuses C_VerifyInit reports its own reason, not a
         * bad-signature verdict — the two mean very different things to a
         * caller. */
        P11Mock_ResetCalls();
        P11Mock_GetConfig()->rv_VerifyInit = CKR_KEY_FUNCTION_NOT_PERMITTED;
        ASSERT("A refused C_VerifyInit is not reported as a bad signature",
               KSP_VerifySignature(hProv, hKey, NULL, (PBYTE)"hash", 4,
                                   (PBYTE)"sig", 3, NCRYPT_PAD_PKCS1_FLAG)
               != (SECURITY_STATUS)NTE_BAD_SIGNATURE);
        ASSERT_EQ("and C_Verify is never reached",
                  (DWORD)P11Mock_GetCalls()->nVerify, 0U);
        P11Mock_GetConfig()->rv_VerifyInit = CKR_OK;

        /* An algorithm the provider cannot map is refused before any
         * session is taken. */
        wcscpy_s(k->szAlgId, MAX_ALG_ID_LEN, L"NoSuchAlgorithm");
        P11Mock_ResetCalls();
        ASSERT("An unresolvable algorithm is refused",
               KSP_VerifySignature(hProv, hKey, NULL, (PBYTE)"h", 1,
                                   (PBYTE)"s", 1, 0) != ERROR_SUCCESS);
        ASSERT_EQ("without calling the token",
                  (DWORD)P11Mock_GetCalls()->nVerifyInit, 0U);
        wcscpy_s(k->szAlgId, MAX_ALG_ID_LEN, ALG_RSA);

        /* A key with no public object cannot verify, and must say so
         * rather than reaching for the private one. */
        k->hPubKey = CK_INVALID_HANDLE;
        ASSERT_EQ("Without a public object, verification is refused",
            KSP_VerifySignature(hProv, hKey, NULL, (PBYTE)"h", 1,
                                (PBYTE)"s", 1, NCRYPT_PAD_PKCS1_FLAG),
            (SECURITY_STATUS)NTE_INVALID_HANDLE);

        KSP_FreeKey(hProv, hKey);
    }

    /* A symmetric key verifies with itself — it has no public object. */
    {
        NCRYPT_KEY_HANDLE hMac = make_test_key(ALG_AES, 256, 0, TRUE);
        KSP_KEY          *k    = (KSP_KEY *)(ULONG_PTR)hMac;

        k->dwKeyClass = KSP_KEY_CLASS_SYMMETRIC;
        k->hSecretKey = (CK_OBJECT_HANDLE)0x55;
        k->hPubKey    = CK_INVALID_HANDLE;
        wcscpy_s(k->szAlgId, MAX_ALG_ID_LEN, BCRYPT_AES_CMAC_ALGORITHM);

        P11Mock_ResetCalls();
        ASSERT_OK("A CMAC key verifies",
            KSP_VerifySignature(hProv, hMac, NULL, (PBYTE)"hash", 4,
                                (PBYTE)"sig", 3, 0));
        ASSERT_EQ("using its secret object",
                  (DWORD)P11Mock_GetConfig()->lastVerifyKey, 0x55U);

        KSP_FreeKey(hProv, hMac);
    }

    /* Ed448 requires CK_EDDSA_PARAMS and Ed25519 must not be given them —
     * the same asymmetry signing has, for the same RFC 8032 reason. */
    {
        NCRYPT_KEY_HANDLE hEd;
        KSP_KEY          *k;

        hEd = make_test_key(ALG_EDDSA_ED25519, 255, AT_SIGNATURE, TRUE);
        k = (KSP_KEY *)(ULONG_PTR)hEd;
        k->hPubKey = (CK_OBJECT_HANDLE)0x77;
        P11Mock_ResetCalls();
        ASSERT_OK("Ed25519 verifies",
            KSP_VerifySignature(hProv, hEd, NULL, (PBYTE)"m", 1,
                                (PBYTE)"s", 1, 0));
        ASSERT("and is given NO CK_EDDSA_PARAMS — params would select "
               "Ed25519ctx, a different scheme",
               P11Mock_GetConfig()->lastVerifyEddsaParams == 0);
        KSP_FreeKey(hProv, hEd);

        hEd = make_test_key(ALG_EDDSA_ED448, 448, AT_SIGNATURE, TRUE);
        k = (KSP_KEY *)(ULONG_PTR)hEd;
        k->hPubKey = (CK_OBJECT_HANDLE)0x78;
        P11Mock_ResetCalls();
        ASSERT_OK("Ed448 verifies",
            KSP_VerifySignature(hProv, hEd, NULL, (PBYTE)"m", 1,
                                (PBYTE)"s", 1, 0));
        ASSERT("and IS given CK_EDDSA_PARAMS, which it cannot work without",
               P11Mock_GetConfig()->lastVerifyEddsaParams != 0);
        KSP_FreeKey(hProv, hEd);
    }

    KSP_FreeProvider(hProv);

    TEST_REPORT();
    TEST_EXIT();
}
