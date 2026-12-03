/* test_ksp_key_ops.c — Coverage of ksp_key.c
 * Tests: OpenKey, CreatePersistedKey, FinalizeKey, DeleteKey, FreeKey, EnumKeys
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
LPWSTR KSP_WStrDup(LPCWSTR p);

/* ── Session and PKCS#11 utility stubs ───────────────────────────────────── */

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

/* Which object class the stub should report as present.
 * CKO_PRIVATE_KEY (the default) exercises the asymmetric path;
 * CKO_SECRET_KEY exercises the symmetric path in KSP_OpenKey. */
static CK_OBJECT_CLASS g_findableClass = CKO_PRIVATE_KEY;

/* Labels the code under test asked for, in order, so a test can assert
 * that the scoped name is tried before the legacy one. */
static WCHAR g_aTried[8][128];
static int   g_nTried = 0;
/* When set, only this exact label resolves. NULL means any label does. */
static const WCHAR *g_pszFindable = NULL;

static void ResetFind(void) { g_nTried = 0; g_pszFindable = NULL; }

CK_OBJECT_HANDLE P11_FindObjectByLabel(
    CK_SESSION_HANDLE h, CK_OBJECT_CLASS cls, LPCWSTR pszLabel)
{
    (void)h;
    if (pszLabel && g_nTried < 8) {
        wcsncpy(g_aTried[g_nTried], pszLabel, 127);
        g_aTried[g_nTried][127] = L'\0';
        g_nTried++;
    }
    if (P11Mock_GetConfig()->nKeyObjects <= 0)
        return CK_INVALID_HANDLE;
    if (g_pszFindable && pszLabel && wcscmp(pszLabel, g_pszFindable) != 0)
        return CK_INVALID_HANDLE;

    /* Public keys are always reported alongside a findable private key */
    if (cls == CKO_PUBLIC_KEY && g_findableClass == CKO_PRIVATE_KEY)
        return (CK_OBJECT_HANDLE)0x11;

    if (cls != g_findableClass)
        return CK_INVALID_HANDLE;

    return (CK_OBJECT_HANDLE)0x10;
}

/* Curve OID lookup — mirrors the real P11_GetCurveOid mapping */
const char *P11_GetCurveOid(LPCWSTR pszAlgId, CK_ULONG *pcbOid)
{
    if (!pszAlgId || !pcbOid) return NULL;
    if (wcscmp(pszAlgId, ALG_ECDSA_P256) == 0 ||
        wcscmp(pszAlgId, ALG_ECDH_P256)  == 0) {
        *pcbOid = EC_OID_P256_LEN; return EC_OID_P256;
    }
    if (wcscmp(pszAlgId, ALG_ECDSA_P384) == 0 ||
        wcscmp(pszAlgId, ALG_ECDH_P384)  == 0) {
        *pcbOid = EC_OID_P384_LEN; return EC_OID_P384;
    }
    if (wcscmp(pszAlgId, ALG_ECDSA_P521) == 0 ||
        wcscmp(pszAlgId, ALG_ECDH_P521)  == 0) {
        *pcbOid = EC_OID_P521_LEN; return EC_OID_P521;
    }
    if (wcscmp(pszAlgId, ALG_EDDSA_ED25519) == 0) {
        *pcbOid = EC_OID_ED25519_LEN; return EC_OID_ED25519;
    }
    if (wcscmp(pszAlgId, ALG_EDDSA_ED448) == 0) {
        *pcbOid = EC_OID_ED448_LEN; return EC_OID_ED448;
    }
    if (wcscmp(pszAlgId, ALG_ECDSA_SECP256K1) == 0) {
        *pcbOid = EC_OID_SECP256K1_LEN; return EC_OID_SECP256K1;
    }
    if (wcscmp(pszAlgId, ALG_ECDH_X25519) == 0) {
        *pcbOid = EC_OID_X25519_LEN; return EC_OID_X25519;
    }
    return NULL;
}

/* ML-DSA parameter sets — mirrors the real table in p11_utils.c.
 *
 * This suite stubs p11_utils.c rather than linking it, so the mapping is
 * repeated here. The real table is what test_mldsa.c exercises; these
 * stubs exist only so ksp_key.c links, and they are kept deliberately
 * dumb — if they ever disagree with the real ones, test_mldsa is the
 * suite that will say so. */
/* Certificate subject extraction lives in p11_utils.c, which this suite
 * stubs rather than links. Refusing here exercises the empty-Name fallback
 * in KSP_StoreCertificate; test_cert_subject.c covers the real parser. */
BOOL P11_ExtractCertSubject(const BYTE *pbCert, DWORD cbCert,
                            const BYTE **ppSubject, DWORD *pcbSubject)
{
    (void)pbCert; (void)cbCert; (void)ppSubject; (void)pcbSubject;
    return FALSE;
}

/* The reverse curve lookup, built out of the forward stub above rather
 * than as a second hand-written table — the two therefore cannot disagree
 * with each other, which is the same property the real pair now has by
 * reading one table. The real functions are covered by the round-trip
 * test in test_mechanism_resolve.c, which links p11_utils.c. */
/* NIST curves only — enough for the deferred-generation test to name a
 * curve between create and finalize. The real table is covered by
 * test_mechanism_resolve.c, which links p11_utils.c. */
LPCWSTR P11_CurveNameToAlgId(LPCWSTR pszCurveName, BOOL bAgreement)
{
    if (!pszCurveName) return NULL;
    if (_wcsicmp(pszCurveName, BCRYPT_ECC_CURVE_NISTP256) == 0)
        return bAgreement ? ALG_ECDH_P256 : ALG_ECDSA_P256;
    if (_wcsicmp(pszCurveName, BCRYPT_ECC_CURVE_NISTP384) == 0)
        return bAgreement ? ALG_ECDH_P384 : ALG_ECDSA_P384;
    if (_wcsicmp(pszCurveName, BCRYPT_ECC_CURVE_NISTP521) == 0)
        return bAgreement ? ALG_ECDH_P521 : ALG_ECDSA_P521;
    return NULL;
}

LPCWSTR P11_CurveAlgFromOid(const BYTE *pbOid, DWORD cbOid,
                            BOOL bDerive, DWORD *pdwBits)
{
    static const struct { LPCWSTR szAlg; DWORD dwBits; } aCandidates[] = {
        { ALG_ECDH_P256,     256 }, { ALG_ECDH_P384,   384 },
        { ALG_ECDH_P521,     521 }, { ALG_ECDH_X25519, 255 },
        { ALG_ECDSA_P256,    256 }, { ALG_ECDSA_P384,  384 },
        { ALG_ECDSA_P521,    521 },
        { ALG_EDDSA_ED25519, 255 }, { ALG_EDDSA_ED448, 448 },
    };
    size_t i;

    if (!pbOid || cbOid == 0)
        return NULL;

    /* The agreement names come first, so scanning forward when bDerive is
     * set finds ECDH_P256 before ECDSA_P256, and scanning from the signing
     * names when it is not. */
    for (i = bDerive ? 0 : 4; i < sizeof(aCandidates) / sizeof(aCandidates[0]);
         i++) {
        CK_ULONG    cbCand = 0;
        const char *pbCand = P11_GetCurveOid(aCandidates[i].szAlg, &cbCand);

        if (!pbCand || cbCand != cbOid || memcmp(pbCand, pbOid, cbOid) != 0)
            continue;
        if (pdwBits) *pdwBits = aCandidates[i].dwBits;
        return aCandidates[i].szAlg;
    }
    return NULL;
}

LPCWSTR P11_MlDsaAlgFromParameterSet(CK_ULONG ulParamSet)
{
    if (ulParamSet == CKP_ML_DSA_44) return ALG_MLDSA_44;
    if (ulParamSet == CKP_ML_DSA_65) return ALG_MLDSA_65;
    if (ulParamSet == CKP_ML_DSA_87) return ALG_MLDSA_87;
    return NULL;
}

CK_ULONG P11_MlDsaParameterSet(LPCWSTR pszAlgId)
{
    if (!pszAlgId) return 0;
    if (wcscmp(pszAlgId, ALG_MLDSA_44) == 0) return CKP_ML_DSA_44;
    if (wcscmp(pszAlgId, ALG_MLDSA_65) == 0) return CKP_ML_DSA_65;
    if (wcscmp(pszAlgId, ALG_MLDSA_87) == 0) return CKP_ML_DSA_87;
    return 0;
}

DWORD P11_MlDsaPublicKeySize(LPCWSTR pszAlgId)
{
    if (!pszAlgId) return 0;
    if (wcscmp(pszAlgId, ALG_MLDSA_44) == 0) return MLDSA_44_PUBKEY_SIZE;
    if (wcscmp(pszAlgId, ALG_MLDSA_65) == 0) return MLDSA_65_PUBKEY_SIZE;
    if (wcscmp(pszAlgId, ALG_MLDSA_87) == 0) return MLDSA_87_PUBKEY_SIZE;
    return 0;
}

CK_RV P11_GetUlongAttr(CK_SESSION_HANDLE h, CK_OBJECT_HANDLE o,
    CK_ATTRIBUTE_TYPE t, CK_ULONG *pv)
{
    (void)h; (void)o;
    switch (t) {
    case CKA_KEY_TYPE:     *pv = P11Mock_GetConfig()->ulKeyType;   return CKR_OK;
    case CKA_MODULUS_BITS: *pv = P11Mock_GetConfig()->ulModBits;   return CKR_OK;
    case CKA_VALUE_LEN:    *pv = P11Mock_GetConfig()->ulValueLen;  return CKR_OK;
    case CKA_DERIVE:       *pv = P11Mock_GetConfig()->ulDerive;    return CKR_OK;
    /* An ML-DSA key's whole identity: it has neither a curve nor a
     * modulus, so a reopen that does not read this has nothing. */
    case CKA_PARAMETER_SET:
        *pv = P11Mock_GetConfig()->ulParameterSet;                  return CKR_OK;
    default: return CKR_ATTRIBUTE_TYPE_INVALID;
    }
}

CK_RV P11_GetBinaryAttr(CK_SESSION_HANDLE h, CK_OBJECT_HANDLE o,
    CK_ATTRIBUTE_TYPE t, BYTE **ppData, DWORD *pcbData)
{
    (void)h; (void)o;
    P11_MOCK_CONFIG *cfg = P11Mock_GetConfig();
    if (t == CKA_EC_PARAMS && cfg->pbEcParams) {
        *ppData = (BYTE *)KSP_Alloc(cfg->cbEcParams);
        if (!*ppData) return CKR_HOST_MEMORY;
        memcpy(*ppData, cfg->pbEcParams, cfg->cbEcParams);
        *pcbData = (DWORD)cfg->cbEcParams;
        return CKR_OK;
    }
    return CKR_ATTRIBUTE_TYPE_INVALID;
}

SECURITY_STATUS P11RvToSecStatus(CK_RV rv)
{
    if (rv == CKR_OK)         return ERROR_SUCCESS;
    if (rv == CKR_HOST_MEMORY) return NTE_NO_MEMORY;
    return NTE_FAIL;
}

#include "../../src/ksp/ksp_key.h"
#include "../unit/create_finalize.h"
#include "../../src/ksp/ksp_provider.h"
#include "../../src/pkcs11/p11_session.h"
#include "../../src/ksp/ksp_properties.h"

int main(void)
{
    NCRYPT_PROV_HANDLE hProv = 0;
    SECURITY_STATUS    ss;

    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    g_testCtx.bInitialized  = TRUE;
    KSP_OpenProvider(&hProv, KSP_PROVIDER_NAME, 0);

    /* ── Suite 1 : KSP_OpenKey ────────────────────────────────────────────── */
    TEST_SUITE("KSP_OpenKey");

    /* RSA 2048 key */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    P11Mock_GetConfig()->nKeyObjects = 1;
    P11Mock_GetConfig()->ulKeyType   = CKK_RSA;
    P11Mock_GetConfig()->ulModBits   = 2048;

    NCRYPT_KEY_HANDLE hKey = 0;
    ss = KSP_OpenKey(hProv, &hKey, L"TestKey", AT_SIGNATURE, 0);
    ASSERT_OK("OpenKey RSA 2048 → OK", ss);
    ASSERT_NOTNULL("hKey non-null (RSA)", (void *)(ULONG_PTR)hKey);
    {
        KSP_KEY *k = (KSP_KEY *)(ULONG_PTR)hKey;
        ASSERT_EQ("dwKeyBitLen = 2048", k->dwKeyBitLen, 2048U);
        ASSERT("szAlgId = RSA", _wcsicmp(k->szAlgId, ALG_RSA) == 0);
        ASSERT("bFinalized = TRUE", k->bFinalized == TRUE);
        ASSERT("dwKeySpec = AT_SIGNATURE", k->dwKeySpec == AT_SIGNATURE);
        ASSERT_EQ("hPrivKey = 0x10", k->hPrivKey, (CK_OBJECT_HANDLE)0x10);
    }
    KSP_Free((void *)(ULONG_PTR)hKey); hKey = 0;

    /* RSA AT_KEYEXCHANGE key */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    P11Mock_GetConfig()->nKeyObjects = 1;
    P11Mock_GetConfig()->ulKeyType   = CKK_RSA;
    P11Mock_GetConfig()->ulModBits   = 4096;

    ss = KSP_OpenKey(hProv, &hKey, L"BigKey", AT_KEYEXCHANGE, 0);
    ASSERT_OK("OpenKey RSA 4096 AT_KEYEXCHANGE → OK", ss);
    {
        KSP_KEY *k = (KSP_KEY *)(ULONG_PTR)hKey;
        ASSERT_EQ("dwKeyBitLen = 4096", k->dwKeyBitLen, 4096U);
        ASSERT_EQ("dwKeySpec = AT_KEYEXCHANGE", k->dwKeySpec, (DWORD)AT_KEYEXCHANGE);
    }
    KSP_Free((void *)(ULONG_PTR)hKey); hKey = 0;

    /* EC P256 key */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    P11Mock_GetConfig()->nKeyObjects = 1;
    P11Mock_GetConfig()->ulKeyType   = CKK_EC;
    /* pbEcParams = default OID P256 (already set by P11Mock_Reset) */

    ss = KSP_OpenKey(hProv, &hKey, L"TestEC", AT_KEYEXCHANGE, 0);
    ASSERT_OK("OpenKey EC P256 → OK", ss);
    {
        KSP_KEY *k = (KSP_KEY *)(ULONG_PTR)hKey;
        ASSERT("szAlgId = ECDSA_P256",
               _wcsicmp(k->szAlgId, ALG_ECDSA_P256) == 0);
        ASSERT_EQ("dwKeyBitLen = 256", k->dwKeyBitLen, 256U);
        ASSERT_EQ("dwKeySpec = AT_KEYEXCHANGE", k->dwKeySpec, (DWORD)AT_KEYEXCHANGE);
    }
    KSP_Free((void *)(ULONG_PTR)hKey); hKey = 0;

    /* EC P384 key */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    P11Mock_GetConfig()->nKeyObjects = 1;
    P11Mock_GetConfig()->ulKeyType   = CKK_EC;
    static const char g_oidP384[] = "\x06\x05\x2b\x81\x04\x00\x22";
    P11Mock_GetConfig()->pbEcParams = g_oidP384;
    P11Mock_GetConfig()->cbEcParams = 7;

    ss = KSP_OpenKey(hProv, &hKey, L"TestP384", 0, 0);
    ASSERT_OK("OpenKey EC P384 → OK", ss);
    {
        KSP_KEY *k = (KSP_KEY *)(ULONG_PTR)hKey;
        ASSERT("szAlgId = ECDSA_P384",
               _wcsicmp(k->szAlgId, ALG_ECDSA_P384) == 0);
        ASSERT_EQ("dwKeyBitLen = 384", k->dwKeyBitLen, 384U);
    }
    KSP_Free((void *)(ULONG_PTR)hKey); hKey = 0;

    /* Missing key → NTE_BAD_KEYSET */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    P11Mock_GetConfig()->nKeyObjects = 0;

    ss = KSP_OpenKey(hProv, &hKey, L"Missing", 0, 0);
    ASSERT_EQ("Missing key → NTE_BAD_KEYSET",
        ss, (SECURITY_STATUS)NTE_BAD_KEYSET);

    /* Invalid parameters */
    ss = KSP_OpenKey(hProv, NULL, L"TestKey", 0, 0);
    ASSERT_EQ("phKey=NULL → NTE_INVALID_PARAMETER",
        ss, (SECURITY_STATUS)NTE_INVALID_PARAMETER);

    ss = KSP_OpenKey(hProv, &hKey, NULL, 0, 0);
    ASSERT_EQ("pszKeyName=NULL → NTE_INVALID_PARAMETER",
        ss, (SECURITY_STATUS)NTE_INVALID_PARAMETER);

    ss = KSP_OpenKey(0, &hKey, L"TestKey", 0, 0);
    ASSERT_EQ("hProv=0 → NTE_INVALID_PARAMETER",
        ss, (SECURITY_STATUS)NTE_INVALID_PARAMETER);

    /* ── Suite 2 : KSP_CreatePersistedKey ────────────────────────────────── */
    TEST_SUITE("KSP_CreatePersistedKey");

    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();

    /* Generation waits for FinalizeKey — whatever the flags.
     *
     * CNG's contract is create, set properties, finalize: the key does not
     * exist until NCryptFinalizeKey. The provider used to generate inside
     * CreatePersistedKey unless NCRYPT_PERSIST_ONLY_FLAG was passed, a flag
     * CNG does not define for that call and an ordinary caller never
     * passes. So every property that shapes the key was refused afterwards
     * as "already finalized": an RSA-4096 request silently produced the
     * default size, and a generic ECDSA key failed outright because its
     * curve was still unset at generation. Every test passed the flag. */
    hKey = 0;
    ss = KSP_CreatePersistedKey(hProv, &hKey, ALG_RSA, L"RsaKey",
        AT_SIGNATURE, 0);
    ASSERT_OK("CreatePersistedKey RSA, no flags → OK", ss);
    ASSERT_NOTNULL("hKey RSA non-null", (void *)(ULONG_PTR)hKey);
    {
        KSP_KEY *k = (KSP_KEY *)(ULONG_PTR)hKey;
        DWORD    dwBits = 3072;

        ASSERT("not finalized yet", k->bFinalized == FALSE);
        ASSERT_EQ("nothing generated at create",
            P11Mock_GetCalls()->nGenerateKeyPair, 0);
        ASSERT_EQ("dwKeyBitLen = 2048 (default) until told otherwise",
            k->dwKeyBitLen, 2048U);
        ASSERT("dwKeySpec = AT_SIGNATURE", k->dwKeySpec == AT_SIGNATURE);
        ASSERT("szKeyName = RsaKey",
               _wcsicmp(k->szKeyName, L"RsaKey") == 0);

        ASSERT_OK("the length can still be set",
            KSP_SetKeyProperty(hProv, hKey, NCRYPT_LENGTH_PROPERTY,
                               (PBYTE)&dwBits, sizeof(dwBits), 0));
        ASSERT_OK("FinalizeKey generates", KSP_FinalizeKey(hProv, hKey, 0));
        ASSERT_EQ("GenerateKeyPair called 1×, at finalize",
            P11Mock_GetCalls()->nGenerateKeyPair, 1);
        ASSERT("finalized", k->bFinalized == TRUE);
        ASSERT_EQ("at the size that was asked for", k->dwKeyBitLen, 3072U);
    }
    KSP_Free((void *)(ULONG_PTR)hKey); hKey = 0;

    /* A generic ECDSA key names its curve between create and finalize. */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    hKey = 0;
    ss = KSP_CreatePersistedKey(hProv, &hKey, BCRYPT_ECDSA_ALGORITHM,
        L"GenericEc", AT_SIGNATURE, 0);
    ASSERT_OK("CreatePersistedKey generic ECDSA, no flags → OK", ss);
    if (ss == ERROR_SUCCESS) {
        KSP_KEY *k = (KSP_KEY *)(ULONG_PTR)hKey;
        const WCHAR wszCurve[] = BCRYPT_ECC_CURVE_NISTP384;

        ASSERT_OK("the curve can be set",
            KSP_SetKeyProperty(hProv, hKey, BCRYPT_ECC_CURVE_NAME,
                               (PBYTE)wszCurve, sizeof(wszCurve), 0));
        ASSERT_OK("FinalizeKey generates", KSP_FinalizeKey(hProv, hKey, 0));
        ASSERT("on P-384", _wcsicmp(k->szAlgId, ALG_ECDSA_P384) == 0);
        ASSERT_EQ("GenerateKeyPair called 1×",
            P11Mock_GetCalls()->nGenerateKeyPair, 1);
        KSP_Free((void *)(ULONG_PTR)hKey); hKey = 0;
    }

    /* NCRYPT_PERSIST_ONLY_FLAG still means the same as no flag here. */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    ss = KSP_CreatePersistedKey(hProv, &hKey, ALG_RSA, L"Deferred",
        AT_SIGNATURE, NCRYPT_PERSIST_ONLY_FLAG);
    ASSERT_OK("CreatePersistedKey RSA PERSIST_ONLY → OK", ss);
    {
        KSP_KEY *k = (KSP_KEY *)(ULONG_PTR)hKey;
        ASSERT("bFinalized = FALSE", k->bFinalized == FALSE);
        ASSERT_EQ("GenerateKeyPair NOT called",
            P11Mock_GetCalls()->nGenerateKeyPair, 0);
    }
    KSP_Free((void *)(ULONG_PTR)hKey); hKey = 0;

    /* EC P256 */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    ss = CreateAndFinalize(hProv, &hKey, ALG_ECDSA_P256, L"EcKey",
        AT_KEYEXCHANGE, 0);
    ASSERT_OK("CreatePersistedKey ECDSA_P256 → OK", ss);
    {
        KSP_KEY *k = (KSP_KEY *)(ULONG_PTR)hKey;
        ASSERT("szAlgId = ECDSA_P256",
               _wcsicmp(k->szAlgId, ALG_ECDSA_P256) == 0);
        ASSERT_EQ("dwKeyBitLen = 256", k->dwKeyBitLen, 256U);
        ASSERT("dwKeySpec = AT_KEYEXCHANGE",
               k->dwKeySpec == AT_KEYEXCHANGE);
    }
    KSP_Free((void *)(ULONG_PTR)hKey); hKey = 0;

    /* EC P384 */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    ss = CreateAndFinalize(hProv, &hKey, ALG_ECDSA_P384, L"P384Key",
        0, 0);
    ASSERT_OK("CreatePersistedKey ECDSA_P384 → OK", ss);
    {
        KSP_KEY *k = (KSP_KEY *)(ULONG_PTR)hKey;
        ASSERT_EQ("dwKeyBitLen = 384", k->dwKeyBitLen, 384U);
    }
    KSP_Free((void *)(ULONG_PTR)hKey); hKey = 0;

    /* Key without name (NULL pszKeyName) with PERSIST_ONLY → OK */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    ss = KSP_CreatePersistedKey(hProv, &hKey, ALG_RSA, NULL,
        AT_SIGNATURE, NCRYPT_PERSIST_ONLY_FLAG);
    ASSERT_OK("CreatePersistedKey without name PERSIST_ONLY → OK", ss);
    {
        KSP_KEY *k = (KSP_KEY *)(ULONG_PTR)hKey;
        ASSERT("szKeyName empty", k->szKeyName[0] == L'\0');
    }
    KSP_Free((void *)(ULONG_PTR)hKey); hKey = 0;

    /* Unknown algorithm */
    ss = CreateAndFinalize(hProv, &hKey, L"DES", L"k", 0, 0);
    ASSERT_EQ("Unknown alg → NTE_BAD_ALGID",
        ss, (SECURITY_STATUS)NTE_BAD_ALGID);

    /* Invalid parameters */
    ss = CreateAndFinalize(hProv, NULL, ALG_RSA, L"k", 0, 0);
    ASSERT_EQ("phKey=NULL → NTE_INVALID_PARAMETER",
        ss, (SECURITY_STATUS)NTE_INVALID_PARAMETER);

    ss = CreateAndFinalize(hProv, &hKey, NULL, L"k", 0, 0);
    ASSERT_EQ("pszAlgId=NULL → NTE_INVALID_PARAMETER",
        ss, (SECURITY_STATUS)NTE_INVALID_PARAMETER);

    ss = CreateAndFinalize(0, &hKey, ALG_RSA, L"k", 0, 0);
    ASSERT_EQ("hProv=0 → NTE_INVALID_PARAMETER",
        ss, (SECURITY_STATUS)NTE_INVALID_PARAMETER);

    /* GenerateKeyPair fails → error propagated */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    P11Mock_GetConfig()->rv_GenerateKeyPair = CKR_FUNCTION_FAILED;
    ss = CreateAndFinalize(hProv, &hKey, ALG_RSA, L"BadKey",
        AT_SIGNATURE, 0);
    ASSERT_ERR("GenerateKeyPair fails → error", ss);
    ASSERT_EQ("hKey remains 0 after error", hKey, (NCRYPT_KEY_HANDLE)0);

    /* GenerateKeyPair also fails on EC */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    P11Mock_GetConfig()->rv_GenerateKeyPair = CKR_FUNCTION_FAILED;
    ss = CreateAndFinalize(hProv, &hKey, ALG_ECDSA_P256, L"BadEC",
        0, 0);
    ASSERT_ERR("GenerateKeyPair EC fails → error", ss);

    /* ── Suite 3 : KSP_FinalizeKey ───────────────────────────────────────── */
    TEST_SUITE("KSP_FinalizeKey");

    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();

    /* Deferred RSA key → finalized on first call */
    NCRYPT_KEY_HANDLE hPre = 0;
    ss = KSP_CreatePersistedKey(hProv, &hPre, ALG_RSA, L"PreKey",
        AT_SIGNATURE, NCRYPT_PERSIST_ONLY_FLAG);
    ASSERT_OK("Create deferred RSA key", ss);
    ASSERT("Not yet finalized",
           !((KSP_KEY *)(ULONG_PTR)hPre)->bFinalized);

    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    ss = KSP_FinalizeKey(hProv, hPre, 0);
    ASSERT_OK("FinalizeKey RSA → OK", ss);
    {
        KSP_KEY *k = (KSP_KEY *)(ULONG_PTR)hPre;
        ASSERT("bFinalized = TRUE after Finalize", k->bFinalized == TRUE);
        ASSERT_EQ("GenerateKeyPair called",
            P11Mock_GetCalls()->nGenerateKeyPair, 1);
    }

    /* Second FinalizeKey → no-op */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    ss = KSP_FinalizeKey(hProv, hPre, 0);
    ASSERT_OK("FinalizeKey already finalized → OK (no-op)", ss);
    ASSERT_EQ("GenerateKeyPair NOT called again",
        P11Mock_GetCalls()->nGenerateKeyPair, 0);

    KSP_Free((void *)(ULONG_PTR)hPre);

    /* Deferred EC P256 key → finalized */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    NCRYPT_KEY_HANDLE hEcPre = 0;
    ss = KSP_CreatePersistedKey(hProv, &hEcPre, ALG_ECDSA_P256, L"ECPre",
        0, NCRYPT_PERSIST_ONLY_FLAG);
    ASSERT_OK("Create deferred EC key", ss);
    ss = KSP_FinalizeKey(hProv, hEcPre, 0);
    ASSERT_OK("FinalizeKey EC → OK", ss);
    ASSERT("EC bFinalized = TRUE",
           ((KSP_KEY *)(ULONG_PTR)hEcPre)->bFinalized == TRUE);
    KSP_Free((void *)(ULONG_PTR)hEcPre);

    /* Deferred EC P384 key → finalized */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    NCRYPT_KEY_HANDLE hP384Pre = 0;
    ss = KSP_CreatePersistedKey(hProv, &hP384Pre, ALG_ECDSA_P384, L"P384Pre",
        0, NCRYPT_PERSIST_ONLY_FLAG);
    ASSERT_OK("Create deferred P384 key", ss);
    ss = KSP_FinalizeKey(hProv, hP384Pre, 0);
    ASSERT_OK("FinalizeKey P384 → OK", ss);
    KSP_Free((void *)(ULONG_PTR)hP384Pre);

    /* FinalizeKey but GenerateKeyPair fails */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    NCRYPT_KEY_HANDLE hFailPre = 0;
    KSP_CreatePersistedKey(hProv, &hFailPre, ALG_RSA, L"FailKey",
        AT_SIGNATURE, NCRYPT_PERSIST_ONLY_FLAG);
    P11Mock_GetConfig()->rv_GenerateKeyPair = CKR_FUNCTION_FAILED;
    ss = KSP_FinalizeKey(hProv, hFailPre, 0);
    ASSERT_ERR("FinalizeKey generation fails → error", ss);
    ASSERT("bFinalized remains FALSE",
           !((KSP_KEY *)(ULONG_PTR)hFailPre)->bFinalized);
    KSP_Free((void *)(ULONG_PTR)hFailPre);

    /* Invalid handle */
    ss = KSP_FinalizeKey(hProv, 0, 0);
    ASSERT_EQ("FinalizeKey hKey=0 → NTE_INVALID_PARAMETER",
        ss, (SECURITY_STATUS)NTE_INVALID_PARAMETER);

    ss = KSP_FinalizeKey(0, (NCRYPT_KEY_HANDLE)1, 0);
    ASSERT_EQ("FinalizeKey hProv=0 → NTE_INVALID_PARAMETER",
        ss, (SECURITY_STATUS)NTE_INVALID_PARAMETER);

    /* ── Suite 4 : KSP_DeleteKey ─────────────────────────────────────────── */
    TEST_SUITE("KSP_DeleteKey");

    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();

    /* Key with priv + pub handles (immediately generated) */
    NCRYPT_KEY_HANDLE hDel = 0;
    ss = CreateAndFinalize(hProv, &hDel, ALG_RSA, L"DelKey",
        AT_SIGNATURE, 0);
    ASSERT_OK("Create key for deletion", ss);

    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    ss = KSP_DeleteKey(hProv, hDel, 0);
    ASSERT_OK("DeleteKey → OK", ss);
    ASSERT_EQ("DestroyObject called 2× (priv + pub)",
        P11Mock_GetCalls()->nDestroyObject, 2);

    /* Key with only hPrivKey */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    NCRYPT_KEY_HANDLE hPrivOnly = 0;
    CreateAndFinalize(hProv, &hPrivOnly, ALG_RSA, L"PrivOnly",
        AT_SIGNATURE, 0);
    ((KSP_KEY *)(ULONG_PTR)hPrivOnly)->hPubKey = CK_INVALID_HANDLE;

    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    ss = KSP_DeleteKey(hProv, hPrivOnly, 0);
    ASSERT_OK("DeleteKey priv-only → OK", ss);
    ASSERT_EQ("DestroyObject called 1× (priv only)",
        P11Mock_GetCalls()->nDestroyObject, 1);

    /* Key with no handles */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    NCRYPT_KEY_HANDLE hNoHandle = 0;
    KSP_CreatePersistedKey(hProv, &hNoHandle, ALG_RSA, L"NoHandle",
        AT_SIGNATURE, NCRYPT_PERSIST_ONLY_FLAG);

    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    ss = KSP_DeleteKey(hProv, hNoHandle, 0);
    ASSERT_OK("DeleteKey sans handles → OK", ss);
    ASSERT_EQ("DestroyObject NOT called",
        P11Mock_GetCalls()->nDestroyObject, 0);

    /* Invalid handle */
    ss = KSP_DeleteKey(hProv, 0, 0);
    ASSERT_EQ("DeleteKey hKey=0 → NTE_INVALID_PARAMETER",
        ss, (SECURITY_STATUS)NTE_INVALID_PARAMETER);

    ss = KSP_DeleteKey(0, (NCRYPT_KEY_HANDLE)1, 0);
    ASSERT_EQ("DeleteKey hProv=0 → NTE_INVALID_PARAMETER",
        ss, (SECURITY_STATUS)NTE_INVALID_PARAMETER);

    /* ── Suite 5 : KSP_FreeKey ───────────────────────────────────────────── */
    TEST_SUITE("KSP_FreeKey");

    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();

    NCRYPT_KEY_HANDLE hFree = 0;
    ss = KSP_CreatePersistedKey(hProv, &hFree, ALG_RSA, L"FreeKey",
        AT_SIGNATURE, NCRYPT_PERSIST_ONLY_FLAG);
    ASSERT_OK("Create key for FreeKey", ss);

    ss = KSP_FreeKey(hProv, hFree);
    ASSERT_OK("FreeKey → OK", ss);
    /* Note: hFree is freed — do not dereference memory after free */

    /* Invalid handle */
    ss = KSP_FreeKey(hProv, 0);
    ASSERT_EQ("FreeKey(0) → NTE_INVALID_HANDLE",
        ss, (SECURITY_STATUS)NTE_INVALID_HANDLE);

    /* Wrong magic → NTE_INVALID_HANDLE (without dereferencing a wild pointer) */
    KSP_KEY badKey;
    memset(&badKey, 0, sizeof(badKey));
    badKey.dwMagic = 0xDEADBEEFUL;
    ss = KSP_FreeKey(hProv, (NCRYPT_KEY_HANDLE)(ULONG_PTR)&badKey);
    ASSERT_EQ("FreeKey(wrong magic) → NTE_INVALID_HANDLE",
        ss, (SECURITY_STATUS)NTE_INVALID_HANDLE);

    /* ── Suite 6 : KSP_EnumKeys ──────────────────────────────────────────── */
    TEST_SUITE("KSP_EnumKeys");

    /* Empty token → NTE_NO_MORE_ITEMS immediately */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    P11Mock_GetConfig()->nKeyObjects = 0;
    P11Mock_GetConfig()->nSecretKeyObjects = 0;

    NCryptKeyName *pName = NULL;
    PVOID pState = NULL;
    ss = KSP_EnumKeys(hProv, NULL, &pName, &pState, 0);
    ASSERT_EQ("Empty token → NTE_NO_MORE_ITEMS",
        ss, (SECURITY_STATUS)NTE_NO_MORE_ITEMS);
    ASSERT_NULL("pState=NULL after end on empty token", pState);

    /* One key → success then NTE_NO_MORE_ITEMS */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    P11Mock_GetConfig()->nKeyObjects = 1;
    P11Mock_GetConfig()->nSecretKeyObjects = 0;
    strcpy(P11Mock_GetConfig()->szKeyLabel, "MyKey");

    pName = NULL; pState = NULL;
    ss = KSP_EnumKeys(hProv, NULL, &pName, &pState, 0);
    ASSERT_OK("EnumKeys 1 key → OK", ss);
    ASSERT_NOTNULL("pName non-null", pName);
    ASSERT_NOTNULL("pName->pszName non-null", pName->pszName);
    KSP_Free(pName); pName = NULL;

    ss = KSP_EnumKeys(hProv, NULL, &pName, &pState, 0);
    ASSERT_EQ("Second call → NTE_NO_MORE_ITEMS",
        ss, (SECURITY_STATUS)NTE_NO_MORE_ITEMS);
    ASSERT_NULL("pState=NULL after complete enumeration", pState);

    /* Three keys */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    P11Mock_GetConfig()->nKeyObjects = 3;
    P11Mock_GetConfig()->nSecretKeyObjects = 0;
    strcpy(P11Mock_GetConfig()->szKeyLabel, "Key");

    pName = NULL; pState = NULL;
    int nKeys = 0;
    while ((ss = KSP_EnumKeys(hProv, NULL, &pName, &pState, 0)) == ERROR_SUCCESS) {
        nKeys++;
        KSP_Free(pName); pName = NULL;
    }
    ASSERT_EQ("3 keys enumerated", nKeys, 3);
    ASSERT_EQ("End of 3 keys → NTE_NO_MORE_ITEMS",
        ss, (SECURITY_STATUS)NTE_NO_MORE_ITEMS);

    /* FindObjectsInit fails → NTE_NO_MORE_ITEMS */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    P11Mock_GetConfig()->nKeyObjects   = 1;
    P11Mock_GetConfig()->rv_FindObjectsInit = CKR_SESSION_HANDLE_INVALID;

    pName = NULL; pState = NULL;
    ss = KSP_EnumKeys(hProv, NULL, &pName, &pState, 0);
    ASSERT_EQ("FindObjectsInit fails → NTE_NO_MORE_ITEMS",
        ss, (SECURITY_STATUS)NTE_NO_MORE_ITEMS);

    /* FindObjects fails → NTE_NO_MORE_ITEMS */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    P11Mock_GetConfig()->nKeyObjects = 1;
    P11Mock_GetConfig()->rv_FindObjects = CKR_SESSION_HANDLE_INVALID;

    pName = NULL; pState = NULL;
    ss = KSP_EnumKeys(hProv, NULL, &pName, &pState, 0);
    ASSERT_EQ("FindObjects fails → NTE_NO_MORE_ITEMS",
        ss, (SECURITY_STATUS)NTE_NO_MORE_ITEMS);

    /* Machine scope, flags passed on the FIRST call only. KSP_ENUM_STATE
     * carries the scope forward because a continuation may arrive without
     * the flag. The token used to follow the saved scope while the label
     * prefix was recomputed from each call's own dwFlags. So the second
     * call filtered "m/" keys against "u/", skipped every remaining one,
     * and the enumeration ended after the first machine key. */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    P11Mock_GetConfig()->nKeyObjects       = 3;
    P11Mock_GetConfig()->nSecretKeyObjects = 0;
    strcpy(P11Mock_GetConfig()->szKeyLabel, KSP_SCOPE_PREFIX_MACHINE "Key");

    pName = NULL; pState = NULL; nKeys = 0;
    {
        DWORD dwFl = NCRYPT_MACHINE_KEY_FLAG;
        int   bNameOk = 1;
        while ((ss = KSP_EnumKeys(hProv, NULL, &pName, &pState, dwFl))
                   == ERROR_SUCCESS) {
            nKeys++;
            if (wcscmp(pName->pszName, L"Key") != 0) bNameOk = 0;
            KSP_Free(pName); pName = NULL;
            dwFl = 0;                      /* continuations carry no flags */
        }
        ASSERT_EQ("Machine scope, flag on first call only → all 3 keys",
            nKeys, 3);
        ASSERT_EQ("and each is reported without the m/ prefix", bNameOk, 1);
        ASSERT_EQ("End → NTE_NO_MORE_ITEMS",
            ss, (SECURITY_STATUS)NTE_NO_MORE_ITEMS);
    }

    /* The same with the flag on every call, which must not change. */
    P11Mock_ResetCalls();
    pName = NULL; pState = NULL; nKeys = 0;
    while (KSP_EnumKeys(hProv, NULL, &pName, &pState,
                        NCRYPT_MACHINE_KEY_FLAG) == ERROR_SUCCESS) {
        nKeys++;
        KSP_Free(pName); pName = NULL;
    }
    ASSERT_EQ("Machine scope, flag on every call → all 3 keys", nKeys, 3);

    /* A user-scope enumeration must see none of them. */
    P11Mock_ResetCalls();
    pName = NULL; pState = NULL;
    ss = KSP_EnumKeys(hProv, NULL, &pName, &pState, 0);
    ASSERT_EQ("User scope over machine-only keys → NTE_NO_MORE_ITEMS",
        ss, (SECURITY_STATUS)NTE_NO_MORE_ITEMS);
    ASSERT_NULL("and no name was handed out", pName);
    ASSERT_NULL("and the state was released", pState);

    /* More than 256 keys. One C_FindObjects call with a 256-entry buffer
     * used to be the whole search, so key 257 onwards silently did not
     * exist as far as enumeration was concerned. PKCS#11 returns a search
     * in pieces, and the caller has to keep calling until it gets 0. */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    P11Mock_GetConfig()->nKeyObjects       = 300;
    P11Mock_GetConfig()->nSecretKeyObjects = 0;
    strcpy(P11Mock_GetConfig()->szKeyLabel, KSP_SCOPE_PREFIX_USER "Many");

    pName = NULL; pState = NULL; nKeys = 0;
    while ((ss = KSP_EnumKeys(hProv, NULL, &pName, &pState, 0))
               == ERROR_SUCCESS) {
        nKeys++;
        KSP_Free(pName); pName = NULL;
    }
    ASSERT_EQ("300 keys on the token → 300 enumerated, not 256", nKeys, 300);
    ASSERT_EQ("End → NTE_NO_MORE_ITEMS",
        ss, (SECURITY_STATUS)NTE_NO_MORE_ITEMS);

    /* Persisted AES and HMAC keys are CKO_SECRET_KEY. KSP_OpenKey opens
     * them by name, so enumeration has to list them too. Otherwise a key
     * the caller can open is one it can never discover. */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    P11Mock_GetConfig()->nKeyObjects       = 0;
    P11Mock_GetConfig()->nSecretKeyObjects = 2;
    strcpy(P11Mock_GetConfig()->szKeyLabel, KSP_SCOPE_PREFIX_USER "Aes");

    pName = NULL; pState = NULL; nKeys = 0;
    while (KSP_EnumKeys(hProv, NULL, &pName, &pState, 0) == ERROR_SUCCESS) {
        nKeys++;
        KSP_Free(pName); pName = NULL;
    }
    ASSERT_EQ("2 persisted secret keys → 2 enumerated", nKeys, 2);

    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    P11Mock_GetConfig()->nKeyObjects       = 2;
    P11Mock_GetConfig()->nSecretKeyObjects = 1;
    strcpy(P11Mock_GetConfig()->szKeyLabel, KSP_SCOPE_PREFIX_USER "Mix");

    pName = NULL; pState = NULL; nKeys = 0;
    while (KSP_EnumKeys(hProv, NULL, &pName, &pState, 0) == ERROR_SUCCESS) {
        nKeys++;
        KSP_Free(pName); pName = NULL;
    }
    ASSERT_EQ("2 private + 1 secret → 3 enumerated", nKeys, 3);

    /* An object with no label has no name to open it by, so it is not
     * listed. Reporting it as "" would hand the caller a name that
     * KSP_OpenKey refuses. */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    P11Mock_GetConfig()->nKeyObjects       = 2;
    P11Mock_GetConfig()->nSecretKeyObjects = 0;
    P11Mock_GetConfig()->szKeyLabel[0]     = '\0';

    pName = NULL; pState = NULL;
    ss = KSP_EnumKeys(hProv, NULL, &pName, &pState, 0);
    ASSERT_EQ("Unlabelled objects only → NTE_NO_MORE_ITEMS",
        ss, (SECURITY_STATUS)NTE_NO_MORE_ITEMS);
    ASSERT_NULL("and the state was released", pState);

    /* Invalid parameters */
    ss = KSP_EnumKeys(hProv, NULL, NULL, &pState, 0);
    ASSERT_EQ("ppKeyName=NULL → NTE_INVALID_PARAMETER",
        ss, (SECURITY_STATUS)NTE_INVALID_PARAMETER);

    ss = KSP_EnumKeys(hProv, NULL, &pName, NULL, 0);
    ASSERT_EQ("ppEnumState=NULL → NTE_INVALID_PARAMETER",
        ss, (SECURITY_STATUS)NTE_INVALID_PARAMETER);

    ss = KSP_EnumKeys(0, NULL, &pName, &pState, 0);
    ASSERT_EQ("hProv=0 → NTE_INVALID_PARAMETER",
        ss, (SECURITY_STATUS)NTE_INVALID_PARAMETER);

    /* ── Suite: OpenKey — curve identification (P-521, EdDSA, ECDH) ─────── */
    TEST_SUITE("KSP_OpenKey — curve identification");

    /* P-521 is recognised from its DER OID */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    g_findableClass = CKO_PRIVATE_KEY;
    P11Mock_GetConfig()->nKeyObjects = 1;
    P11Mock_GetConfig()->ulKeyType   = CKK_EC;
    P11Mock_GetConfig()->pbEcParams  = EC_OID_P521;
    P11Mock_GetConfig()->cbEcParams  = EC_OID_P521_LEN;
    P11Mock_GetConfig()->ulDerive    = 0;
    {
        NCRYPT_KEY_HANDLE h = 0;
        ss = KSP_OpenKey(hProv, &h, L"P521Key", AT_SIGNATURE, 0);
        ASSERT_OK("P-521 key opened", ss);
        {
            KSP_KEY *k = (KSP_KEY *)(ULONG_PTR)h;
            ASSERT_WSTR("Algorithm is ECDSA_P521", k->szAlgId, ALG_ECDSA_P521);
            ASSERT_EQ("Length is 521 bits", k->dwKeyBitLen, 521U);
        }
        KSP_FreeKey(hProv, h);
    }

    /* X25519, which used to fall through to the P-384 default.
     *
     * The reopen path identified curves with a hand-written chain whose
     * final else named everything it did not recognise ECDSA/ECDH_P384.
     * X25519, secp256k1 and all three Brainpool curves went through it,
     * so a key generated by this provider came back as a different curve
     * at a different size. */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    g_findableClass = CKO_PRIVATE_KEY;
    P11Mock_GetConfig()->nKeyObjects = 1;
    P11Mock_GetConfig()->ulKeyType   = CKK_EC_MONTGOMERY;
    P11Mock_GetConfig()->pbEcParams  = EC_OID_X25519;
    P11Mock_GetConfig()->cbEcParams  = EC_OID_X25519_LEN;
    P11Mock_GetConfig()->ulDerive    = 1;
    {
        NCRYPT_KEY_HANDLE h = 0;
        ss = KSP_OpenKey(hProv, &h, L"X25519Key", AT_KEYEXCHANGE, 0);
        ASSERT_OK("X25519 key opened", ss);
        if (ss == ERROR_SUCCESS) {
            KSP_KEY *k = (KSP_KEY *)(ULONG_PTR)h;
            ASSERT_WSTR("Algorithm is ECDH_X25519", k->szAlgId,
                        ALG_ECDH_X25519);
            ASSERT_EQ("Length is 255 bits", k->dwKeyBitLen, 255U);
            KSP_FreeKey(hProv, h);
        }
    }

    /* An OID the provider does not know is refused, not guessed. P-192,
     * which this provider deliberately does not support. */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    g_findableClass = CKO_PRIVATE_KEY;
    P11Mock_GetConfig()->nKeyObjects = 1;
    P11Mock_GetConfig()->ulKeyType   = CKK_EC;
    P11Mock_GetConfig()->pbEcParams  =
        "\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x01";
    P11Mock_GetConfig()->cbEcParams  = 10;
    P11Mock_GetConfig()->ulDerive    = 0;
    {
        NCRYPT_KEY_HANDLE h = 0;
        ss = KSP_OpenKey(hProv, &h, L"P192Key", AT_SIGNATURE, 0);
        ASSERT_EQ("An unknown curve is refused, not called P-384",
            ss, (SECURITY_STATUS)NTE_BAD_ALGID);
    }

    /* ML-DSA: CKA_PARAMETER_SET is the whole identity of the key. Nothing
     * read it back, so a reopened ML-DSA key had an empty algorithm name
     * and a zero key size. */
    {
        struct { CK_ULONG ulSet; LPCWSTR szAlg; } aSets[] = {
            { CKP_ML_DSA_44, ALG_MLDSA_44 },
            { CKP_ML_DSA_65, ALG_MLDSA_65 },
            { CKP_ML_DSA_87, ALG_MLDSA_87 },
        };
        size_t i;
        for (i = 0; i < sizeof(aSets) / sizeof(aSets[0]); i++) {
            NCRYPT_KEY_HANDLE h = 0;
            P11Mock_Reset();
            g_testCtx.pFunctionList = P11Mock_GetFunctionList();
            g_findableClass = CKO_PRIVATE_KEY;
            P11Mock_GetConfig()->nKeyObjects   = 1;
            P11Mock_GetConfig()->ulKeyType     = CKK_ML_DSA;
            P11Mock_GetConfig()->ulParameterSet = aSets[i].ulSet;

            ss = KSP_OpenKey(hProv, &h, L"MlDsaKey", AT_SIGNATURE, 0);
            ASSERT_OK("ML-DSA key opened", ss);
            if (ss == ERROR_SUCCESS) {
                KSP_KEY *k = (KSP_KEY *)(ULONG_PTR)h;
                ASSERT_WSTR("and the parameter set came back intact",
                            k->szAlgId, aSets[i].szAlg);
                ASSERT("with a non-zero key size", k->dwKeyBitLen > 0);
                KSP_FreeKey(hProv, h);
            }
        }

        /* A parameter set the provider does not know. */
        P11Mock_Reset();
        g_testCtx.pFunctionList = P11Mock_GetFunctionList();
        g_findableClass = CKO_PRIVATE_KEY;
        P11Mock_GetConfig()->nKeyObjects    = 1;
        P11Mock_GetConfig()->ulKeyType      = CKK_ML_DSA;
        P11Mock_GetConfig()->ulParameterSet = 0x7FFFFFFF;
        {
            NCRYPT_KEY_HANDLE h = 0;
            ss = KSP_OpenKey(hProv, &h, L"MlDsaKey", AT_SIGNATURE, 0);
            ASSERT_EQ("An unknown ML-DSA parameter set is refused",
                ss, (SECURITY_STATUS)NTE_BAD_ALGID);
        }
    }

    /* CKA_DERIVE set on a P-256 key means ECDH, not ECDSA */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    g_findableClass = CKO_PRIVATE_KEY;
    P11Mock_GetConfig()->nKeyObjects = 1;
    P11Mock_GetConfig()->ulKeyType   = CKK_EC;
    P11Mock_GetConfig()->pbEcParams  = EC_OID_P256;
    P11Mock_GetConfig()->cbEcParams  = EC_OID_P256_LEN;
    P11Mock_GetConfig()->ulDerive    = 1;
    {
        NCRYPT_KEY_HANDLE h = 0;
        ss = KSP_OpenKey(hProv, &h, L"EcdhKey", AT_KEYEXCHANGE, 0);
        ASSERT_OK("ECDH P-256 key opened", ss);
        {
            KSP_KEY *k = (KSP_KEY *)(ULONG_PTR)h;
            ASSERT_WSTR("CKA_DERIVE → ECDH_P256", k->szAlgId, ALG_ECDH_P256);
            ASSERT_EQ("Length is 256 bits", k->dwKeyBitLen, 256U);
        }
        KSP_FreeKey(hProv, h);
    }

    /* Ed25519 is recognised from its OID and reported as an Edwards curve */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    g_findableClass = CKO_PRIVATE_KEY;
    P11Mock_GetConfig()->nKeyObjects = 1;
    P11Mock_GetConfig()->ulKeyType   = CKK_EC_EDWARDS;
    P11Mock_GetConfig()->pbEcParams  = EC_OID_ED25519;
    P11Mock_GetConfig()->cbEcParams  = EC_OID_ED25519_LEN;
    {
        NCRYPT_KEY_HANDLE h = 0;
        ss = KSP_OpenKey(hProv, &h, L"Ed25519Key", AT_SIGNATURE, 0);
        ASSERT_OK("Ed25519 key opened", ss);
        {
            KSP_KEY *k = (KSP_KEY *)(ULONG_PTR)h;
            ASSERT_WSTR("Algorithm is EDDSA_ED25519", k->szAlgId,
                        ALG_EDDSA_ED25519);
            ASSERT_EQ("Length is 255 bits", k->dwKeyBitLen, 255U);
        }
        KSP_FreeKey(hProv, h);
    }

    /* Ed448 */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    g_findableClass = CKO_PRIVATE_KEY;
    P11Mock_GetConfig()->nKeyObjects = 1;
    P11Mock_GetConfig()->ulKeyType   = CKK_EC_EDWARDS;
    P11Mock_GetConfig()->pbEcParams  = EC_OID_ED448;
    P11Mock_GetConfig()->cbEcParams  = EC_OID_ED448_LEN;
    {
        NCRYPT_KEY_HANDLE h = 0;
        ss = KSP_OpenKey(hProv, &h, L"Ed448Key", AT_SIGNATURE, 0);
        ASSERT_OK("Ed448 key opened", ss);
        {
            KSP_KEY *k = (KSP_KEY *)(ULONG_PTR)h;
            ASSERT_WSTR("Algorithm is EDDSA_ED448", k->szAlgId,
                        ALG_EDDSA_ED448);
            ASSERT_EQ("Length is 448 bits", k->dwKeyBitLen, 448U);
        }
        KSP_FreeKey(hProv, h);
    }

    /* ── Suite: OpenKey — symmetric keys ────────────────────────────────── */
    TEST_SUITE("KSP_OpenKey — symmetric keys");

    /* An AES key has no private object, only a secret object */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    g_findableClass = CKO_SECRET_KEY;
    P11Mock_GetConfig()->nKeyObjects = 1;
    P11Mock_GetConfig()->ulKeyType   = CKK_AES;
    P11Mock_GetConfig()->ulValueLen  = 32;      /* 256-bit AES key */
    {
        NCRYPT_KEY_HANDLE h = 0;
        ss = KSP_OpenKey(hProv, &h, L"AesKey", 0, 0);
        ASSERT_OK("AES key opened", ss);
        {
            KSP_KEY *k = (KSP_KEY *)(ULONG_PTR)h;
            ASSERT_WSTR("Algorithm is AES", k->szAlgId, ALG_AES);
            ASSERT_EQ("Key class is symmetric", k->dwKeyClass,
                      (DWORD)KSP_KEY_CLASS_SYMMETRIC);
            ASSERT_EQ("Length derived from CKA_VALUE_LEN", k->dwKeyBitLen, 256U);
            ASSERT_NEQ("Secret handle set", k->hSecretKey,
                       (CK_OBJECT_HANDLE)CK_INVALID_HANDLE);
            ASSERT_EQ("No private key handle", k->hPrivKey,
                      (CK_OBJECT_HANDLE)CK_INVALID_HANDLE);
        }
        KSP_FreeKey(hProv, h);
    }

    /* A generic-secret object is reported as an HMAC key */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    g_findableClass = CKO_SECRET_KEY;
    P11Mock_GetConfig()->nKeyObjects = 1;
    P11Mock_GetConfig()->ulKeyType   = CKK_GENERIC_SECRET;
    P11Mock_GetConfig()->ulValueLen  = 48;      /* 384-bit HMAC key */
    {
        NCRYPT_KEY_HANDLE h = 0;
        ss = KSP_OpenKey(hProv, &h, L"HmacKey", 0, 0);
        ASSERT_OK("HMAC key opened", ss);
        {
            KSP_KEY *k = (KSP_KEY *)(ULONG_PTR)h;
            ASSERT_WSTR("Algorithm is HMAC_SHA256", k->szAlgId,
                        ALG_HMAC_SHA256);
            ASSERT_EQ("Key class is symmetric", k->dwKeyClass,
                      (DWORD)KSP_KEY_CLASS_SYMMETRIC);
            ASSERT_EQ("Length is 384 bits", k->dwKeyBitLen, 384U);
        }
        KSP_FreeKey(hProv, h);
    }

    /* Neither a private nor a secret object exists */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    g_findableClass = CKO_DATA;      /* nothing the KSP looks for */
    P11Mock_GetConfig()->nKeyObjects = 1;
    {
        NCRYPT_KEY_HANDLE h = 0;
        ss = KSP_OpenKey(hProv, &h, L"Missing", 0, 0);
        ASSERT_EQ("No key object → NTE_BAD_KEYSET", ss,
                  (SECURITY_STATUS)NTE_BAD_KEYSET);
    }

    /* ── Suite: symmetric key creation and deletion ─────────────────────── */
    TEST_SUITE("Symmetric key creation and deletion");

    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    {
        NCRYPT_KEY_HANDLE h = 0;
        ss = CreateAndFinalize(hProv, &h, ALG_AES, L"AesDel",
                                    AT_KEYEXCHANGE, 0);
        ASSERT_OK("AES key created", ss);
        ASSERT_EQ("C_GenerateKey used, not C_GenerateKeyPair",
                  P11Mock_GetCalls()->nGenerateKeyPair, 0);
        ASSERT_EQ("C_GenerateKey called once",
                  P11Mock_GetCalls()->nGenerateKey, 1);

        /* Deleting a symmetric key destroys its secret object */
        ss = KSP_DeleteKey(hProv, h, 0);
        ASSERT_OK("AES key deleted", ss);
        ASSERT_EQ("Secret object destroyed",
                  P11Mock_GetCalls()->nDestroyObject, 1);
    }

    /* Symmetric generation failure propagates */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    P11Mock_GetConfig()->rv_GenerateKey = CKR_DEVICE_ERROR;
    {
        NCRYPT_KEY_HANDLE h = 0;
        ss = CreateAndFinalize(hProv, &h, ALG_AES, L"AesFail",
                                    AT_KEYEXCHANGE, 0);
        ASSERT_ERR("C_GenerateKey failure propagates", ss);
    }

    /* An unknown algorithm is rejected before any PKCS#11 call */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    {
        NCRYPT_KEY_HANDLE h = 0;
        ss = CreateAndFinalize(hProv, &h, L"DSA", L"DsaKey",
                                    AT_SIGNATURE, 0);
        ASSERT_EQ("DSA → NTE_BAD_ALGID", ss, (SECURITY_STATUS)NTE_BAD_ALGID);
        ASSERT_EQ("No key generated", P11Mock_GetCalls()->nGenerateKeyPair, 0);
    }

    /* ── Suite: P-521 and ECDH key generation ───────────────────────────── */
    TEST_SUITE("P-521 and ECDH key generation");

    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    {
        NCRYPT_KEY_HANDLE h = 0;
        ss = CreateAndFinalize(hProv, &h, ALG_ECDSA_P521, L"P521Gen",
                                    AT_SIGNATURE, 0);
        ASSERT_OK("ECDSA P-521 key created", ss);
        {
            KSP_KEY *k = (KSP_KEY *)(ULONG_PTR)h;
            ASSERT_EQ("Default length is 521 bits", k->dwKeyBitLen, 521U);
            ASSERT_EQ("Key spec is AT_SIGNATURE", k->dwKeySpec,
                      (DWORD)AT_SIGNATURE);
        }
        KSP_FreeKey(hProv, h);
    }

    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    {
        NCRYPT_KEY_HANDLE h = 0;
        /* ECDH keys are key-agreement keys even when AT_SIGNATURE is asked */
        ss = CreateAndFinalize(hProv, &h, ALG_ECDH_P384, L"EcdhGen",
                                    AT_SIGNATURE, 0);
        ASSERT_OK("ECDH P-384 key created", ss);
        {
            KSP_KEY *k = (KSP_KEY *)(ULONG_PTR)h;
            ASSERT_EQ("ECDH forces AT_KEYEXCHANGE", k->dwKeySpec,
                      (DWORD)AT_KEYEXCHANGE);
            ASSERT_EQ("Default length is 384 bits", k->dwKeyBitLen, 384U);
        }
        KSP_FreeKey(hProv, h);
    }

    /* ── secp256k1 and the configurable RSA public exponent ───────────── */
    TEST_SUITE("secp256k1 generation and RSA public exponent");

    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    {
        NCRYPT_KEY_HANDLE h = 0;
        ss = CreateAndFinalize(hProv, &h, ALG_ECDSA_SECP256K1,
                                    L"K1Gen", AT_SIGNATURE, 0);
        ASSERT_OK("secp256k1 key created", ss);
        ASSERT("secp256k1 handle non-null", h != 0);
        if (h != 0) {
            KSP_KEY *k = (KSP_KEY *)(ULONG_PTR)h;
            ASSERT_EQ("Default length is 256 bits", k->dwKeyBitLen, 256U);
            ASSERT_EQ("Key spec stays AT_SIGNATURE", k->dwKeySpec,
                      (DWORD)AT_SIGNATURE);
            ASSERT_EQ("Signing key, not a derive key", k->dwKeySpec,
                      (DWORD)AT_SIGNATURE);
        }
        ASSERT_EQ("Generated with CKM_EC_KEY_PAIR_GEN",
            (CK_ULONG)P11Mock_GetConfig()->lastGenerateKeyPairMech,
            (CK_ULONG)CKM_EC_KEY_PAIR_GEN);
        KSP_FreeKey(hProv, h);
    }

    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    {
        /* HMAC-SHA224 rounds out the HMAC family. */
        NCRYPT_KEY_HANDLE h = 0;
        ss = CreateAndFinalize(hProv, &h, ALG_HMAC_SHA224,
                                    L"Hmac224", AT_SIGNATURE, 0);
        ASSERT_OK("HMAC-SHA224 key created", ss);
        ASSERT("HMAC-SHA224 handle non-null", h != 0);
        if (h != 0)
            ASSERT_EQ("Default length is 224 bits",
                      ((KSP_KEY *)(ULONG_PTR)h)->dwKeyBitLen, 224U);
        KSP_FreeKey(hProv, h);
    }

    {
        /* A new RSA key must still default to F4. */
        NCRYPT_KEY_HANDLE h = 0;
        P11Mock_Reset();
        g_testCtx.pFunctionList = P11Mock_GetFunctionList();
        ss = CreateAndFinalize(hProv, &h, ALG_RSA, L"RsaExp",
                                    AT_SIGNATURE, 0);
        ASSERT_OK("RSA key created", ss);
        ASSERT("RSA handle non-null", h != 0);
        if (h != 0)
            ASSERT_EQ("Public exponent defaults to 65537",
                ((KSP_KEY *)(ULONG_PTR)h)->dwPublicExponent,
                (DWORD)RSA_DEFAULT_PUBEXP);
        KSP_FreeKey(hProv, h);
    }

    /* KSP_EncodePublicExponent: DWORD → big-endian, no leading zero bytes,
     * which is what CKA_PUBLIC_EXPONENT requires. */
    {
        CK_BYTE  buf[4];
        CK_ULONG n;

        n = KSP_EncodePublicExponent(65537, buf);
        ASSERT_EQ("F4 encodes to 3 bytes", (CK_ULONG)n, (CK_ULONG)3);
        ASSERT_EQ("F4 byte 0 = 0x01", (CK_ULONG)buf[0], (CK_ULONG)0x01);
        ASSERT_EQ("F4 byte 1 = 0x00", (CK_ULONG)buf[1], (CK_ULONG)0x00);
        ASSERT_EQ("F4 byte 2 = 0x01", (CK_ULONG)buf[2], (CK_ULONG)0x01);

        n = KSP_EncodePublicExponent(3, buf);
        ASSERT_EQ("3 encodes to 1 byte", (CK_ULONG)n, (CK_ULONG)1);
        ASSERT_EQ("3 byte 0 = 0x03", (CK_ULONG)buf[0], (CK_ULONG)0x03);

        n = KSP_EncodePublicExponent(17, buf);
        ASSERT_EQ("17 encodes to 1 byte", (CK_ULONG)n, (CK_ULONG)1);
        ASSERT_EQ("17 byte 0 = 0x11", (CK_ULONG)buf[0], (CK_ULONG)0x11);

        n = KSP_EncodePublicExponent(0x01000001, buf);
        ASSERT_EQ("0x01000001 encodes to 4 bytes", (CK_ULONG)n, (CK_ULONG)4);
        ASSERT_EQ("byte 0 = 0x01", (CK_ULONG)buf[0], (CK_ULONG)0x01);
        ASSERT_EQ("byte 3 = 0x01", (CK_ULONG)buf[3], (CK_ULONG)0x01);

        n = KSP_EncodePublicExponent(0x0000FFFF, buf);
        ASSERT_EQ("0xFFFF encodes to 2 bytes", (CK_ULONG)n, (CK_ULONG)2);
        ASSERT_EQ("0xFFFF byte 0 = 0xFF", (CK_ULONG)buf[0], (CK_ULONG)0xFF);

        /* Degenerate input still yields a well-formed single zero byte
         * rather than a zero-length attribute. */
        n = KSP_EncodePublicExponent(0, buf);
        ASSERT_EQ("0 encodes to 1 byte", (CK_ULONG)n, (CK_ULONG)1);
        ASSERT_EQ("0 byte 0 = 0x00", (CK_ULONG)buf[0], (CK_ULONG)0x00);
    }

    /* ── Machine vs user key scope (LIFE-08) ──────────────────────────── */
    TEST_SUITE("Key scope — machine vs user");

    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    {
        /* A user key's CKA_LABEL carries the "u/" prefix. */
        NCRYPT_KEY_HANDLE h = 0;
        ss = CreateAndFinalize(hProv, &h, ALG_RSA, L"mykey",
                                    AT_SIGNATURE, 0);
        ASSERT_OK("Create a user-scope key", ss);
        ASSERT_STR("Label is prefixed u/",
            P11Mock_GetConfig()->lastLabel, "u/mykey");
        if (h) KSP_FreeKey(hProv, h);
    }

    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    {
        /* The same name in machine scope is a different object. */
        NCRYPT_KEY_HANDLE h = 0;
        ss = CreateAndFinalize(hProv, &h, ALG_RSA, L"mykey",
                                    AT_SIGNATURE, NCRYPT_MACHINE_KEY_FLAG);
        ASSERT_OK("Create a machine-scope key of the same name", ss);
        ASSERT_STR("Label is prefixed m/",
            P11Mock_GetConfig()->lastLabel, "m/mykey");
        if (h) {
            ASSERT("Key records its scope",
                   ((KSP_KEY *)(ULONG_PTR)h)->bMachineKey);
            KSP_FreeKey(hProv, h);
        }
    }

    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    {
        /* Symmetric keys take the same treatment. */
        NCRYPT_KEY_HANDLE h = 0;
        ss = CreateAndFinalize(hProv, &h, ALG_AES, L"aeskey",
                                    AT_KEYEXCHANGE, NCRYPT_MACHINE_KEY_FLAG);
        ASSERT_OK("Create a machine-scope AES key", ss);
        ASSERT_STR("AES label is prefixed m/",
            P11Mock_GetConfig()->lastLabel, "m/aeskey");
        if (h) KSP_FreeKey(hProv, h);
    }

    /* Lookup order: the scoped name first. */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    g_findableClass = CKO_PRIVATE_KEY;
    P11Mock_GetConfig()->nKeyObjects = 1;
    {
        NCRYPT_KEY_HANDLE h = 0;
        ResetFind();
        ss = KSP_OpenKey(hProv, &h, L"mykey", AT_SIGNATURE, 0);
        ASSERT_OK("Open without the flag", ss);
        ASSERT("A label was looked up", g_nTried > 0);
        ASSERT_WSTR("User scope is tried first", g_aTried[0], L"u/mykey");
        if (h) KSP_FreeKey(hProv, h);

        ResetFind();
        h = 0;
        ss = KSP_OpenKey(hProv, &h, L"mykey", AT_SIGNATURE,
                         NCRYPT_MACHINE_KEY_FLAG);
        ASSERT_OK("Open with NCRYPT_MACHINE_KEY_FLAG", ss);
        ASSERT_WSTR("Machine scope is tried first", g_aTried[0], L"m/mykey");
        if (h) {
            ASSERT("Opened key records machine scope",
                   ((KSP_KEY *)(ULONG_PTR)h)->bMachineKey);
            KSP_FreeKey(hProv, h);
        }
    }

    /* Keys created before scoping have no prefix and must still open. */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    g_findableClass = CKO_PRIVATE_KEY;
    P11Mock_GetConfig()->nKeyObjects = 1;
    {
        NCRYPT_KEY_HANDLE h = 0;
        ResetFind();
        g_pszFindable = L"legacykey";      /* only the unprefixed label */

        ss = KSP_OpenKey(hProv, &h, L"legacykey", AT_SIGNATURE, 0);
        ASSERT_OK("Legacy unprefixed key still opens", ss);
        /* Both scoped classes before either legacy one: a scoped secret
         * key of this name must win over a legacy private key. */
        ASSERT("Scoped names were tried first", g_nTried >= 3);
        ASSERT_WSTR("  first the scoped private key", g_aTried[0],
                    L"u/legacykey");
        ASSERT_WSTR("  then the scoped secret key", g_aTried[1],
                    L"u/legacykey");
        ASSERT_WSTR("  then the legacy name", g_aTried[2], L"legacykey");
        if (h) {
            ASSERT("the key remembers it was found by its legacy label",
                   ((KSP_KEY *)(ULONG_PTR)h)->bLegacyLabel);
            KSP_FreeKey(hProv, h);
        }
        g_pszFindable = NULL;
    }

    /* The legacy fallback must never cross scopes.
     *
     * A machine key's real CKA_LABEL is "m/CAKey". A user-scope request
     * for the name "m/CAKey" builds "u/m/CAKey", misses, and the legacy
     * fallback then looked up the raw name — the machine key's own label —
     * and opened the machine CA key. With NCRYPT_OVERWRITE_KEY_FLAG the
     * same lookup marked the CA key's objects for destruction. A name that
     * already carries a scope prefix is never a legacy name. */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    g_findableClass = CKO_PRIVATE_KEY;
    P11Mock_GetConfig()->nKeyObjects = 1;
    {
        NCRYPT_KEY_HANDLE h = 0;
        int i;
        BOOL bRaw = FALSE;

        ResetFind();
        g_pszFindable = L"m/CAKey";        /* the machine CA key exists */

        ss = KSP_OpenKey(hProv, &h, L"m/CAKey", AT_SIGNATURE, 0);
        ASSERT_EQ("user scope cannot open the machine key by its label",
            ss, (SECURITY_STATUS)NTE_BAD_KEYSET);
        for (i = 0; i < g_nTried; i++)
            if (wcscmp(g_aTried[i], L"m/CAKey") == 0) bRaw = TRUE;
        ASSERT("the raw label was never looked up", !bRaw);
        if (h) KSP_FreeKey(hProv, h);

        /* The same for u/ from machine scope. */
        ResetFind();
        g_pszFindable = L"u/alice";
        h = 0;
        ss = KSP_OpenKey(hProv, &h, L"u/alice", AT_SIGNATURE,
                         NCRYPT_MACHINE_KEY_FLAG);
        ASSERT_EQ("machine scope cannot open a user key by its label",
            ss, (SECURITY_STATUS)NTE_BAD_KEYSET);
        if (h) KSP_FreeKey(hProv, h);

        /* And an overwrite cannot reach it. */
        ResetFind();
        g_pszFindable = L"m/CAKey";
        h = 0;
        /* Inspected between create and finalize: finalize clears what it
         * destroys, so afterwards these fields would prove nothing. */
        ss = KSP_CreatePersistedKey(hProv, &h, ALG_RSA, L"m/CAKey",
                                    AT_SIGNATURE, NCRYPT_OVERWRITE_KEY_FLAG);
        ASSERT_OK("a user key named m/CAKey can be created", ss);
        if (h) {
            KSP_KEY *k = (KSP_KEY *)(ULONG_PTR)h;
            ASSERT("it did not find the machine key as 'existing'",
                   !k->bOverwrite &&
                   k->hOldPriv == CK_INVALID_HANDLE &&
                   k->hOldPub  == CK_INVALID_HANDLE &&
                   k->hOldCert == CK_INVALID_HANDLE);
            ASSERT_OK("and it finalizes", KSP_FinalizeKey(hProv, h, 0));
            KSP_FreeKey(hProv, h);
        }
        ASSERT_EQ("and nothing was destroyed",
            P11Mock_GetCalls()->nDestroyObject, 0);
        g_pszFindable = NULL;
    }

    /* Key names that do not fit.
     *
     * A key's CKA_LABEL is "m/" or "u/" plus the name in UTF-8, in a
     * MAX_KEY_LABEL_LEN buffer; the name itself is copied into a
     * MAX_KEY_LABEL_LEN wide buffer with wcscpy_s. Nothing checked the
     * length, and on Windows wcscpy_s into a short buffer terminates the
     * process — so a 257-character name from any caller killed certsrv or
     * lsass. The mock's wcscpy_s now aborts the same way; before that it
     * truncated, which is why no test here ever saw it.
     *
     * The limit is on the encoded label, not on characters: 253 ASCII
     * characters fit (2 + 253 + NUL = 256), 254 do not, and a name of
     * two-byte characters reaches the limit at half the length. */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    P11Mock_GetConfig()->nKeyObjects = 0;
    {
        static WCHAR wszName[400];
        NCRYPT_KEY_HANDLE h = 0;
        int i;

        ResetFind();
        for (i = 0; i < 300; i++) wszName[i] = L'A';
        wszName[300] = L'\0';
        ss = KSP_CreatePersistedKey(hProv, &h, ALG_RSA, wszName,
                                    AT_SIGNATURE, 0);
        ASSERT_EQ("a 300-character name is refused at create",
            ss, (SECURITY_STATUS)NTE_INVALID_PARAMETER);
        ASSERT_EQ("  and no handle is returned", h, (NCRYPT_KEY_HANDLE)0);
        ss = KSP_OpenKey(hProv, &h, wszName, AT_SIGNATURE, 0);
        ASSERT_EQ("and at open",
            ss, (SECURITY_STATUS)NTE_INVALID_PARAMETER);
        ss = KSP_OpenKey(hProv, &h, wszName, AT_SIGNATURE,
                         NCRYPT_MACHINE_KEY_FLAG);
        ASSERT_EQ("and at open in machine scope",
            ss, (SECURITY_STATUS)NTE_INVALID_PARAMETER);
        ASSERT_EQ("before any token lookup", g_nTried, 0);

        wszName[256] = L'\0';
        ASSERT_EQ("256 characters is refused",
            KSP_CreatePersistedKey(hProv, &h, ALG_RSA, wszName,
                                   AT_SIGNATURE, 0),
            (SECURITY_STATUS)NTE_INVALID_PARAMETER);

        wszName[254] = L'\0';
        ASSERT_EQ("254 characters is refused: the label would be 256",
            KSP_CreatePersistedKey(hProv, &h, ALG_RSA, wszName,
                                   AT_SIGNATURE, 0),
            (SECURITY_STATUS)NTE_INVALID_PARAMETER);

        wszName[253] = L'\0';
        h = 0;
        ss = CreateAndFinalize(hProv, &h, ALG_RSA, wszName, AT_SIGNATURE, 0);
        ASSERT_OK("253 characters fits exactly", ss);
        ASSERT_EQ("  and the whole name is the label",
            (DWORD)strlen(P11Mock_GetConfig()->lastLabel), 255U);
        if (h) { KSP_FreeKey(hProv, h); h = 0; }

        for (i = 0; i < 127; i++) wszName[i] = 0x00E9;   /* e-acute */
        wszName[127] = L'\0';
        ASSERT_EQ("127 two-byte characters is refused (254 bytes)",
            KSP_CreatePersistedKey(hProv, &h, ALG_RSA, wszName,
                                   AT_SIGNATURE, 0),
            (SECURITY_STATUS)NTE_INVALID_PARAMETER);
        wszName[126] = L'\0';
        ss = CreateAndFinalize(hProv, &h, ALG_RSA, wszName, AT_SIGNATURE, 0);
        ASSERT_OK("126 of them fit (252 bytes)", ss);
        if (h) { KSP_FreeKey(hProv, h); h = 0; }
    }

    /* An overwrite never destroys a legacy object either. New keys are
     * always written with a prefix, so a legacy key of the same name is a
     * different object in nobody's scope, and a create in one scope has no
     * business destroying it. */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    g_findableClass = CKO_PRIVATE_KEY;
    P11Mock_GetConfig()->nKeyObjects = 1;
    {
        NCRYPT_KEY_HANDLE h = 0;

        ResetFind();
        g_pszFindable = L"oldkey";
        ss = CreateAndFinalize(hProv, &h, ALG_RSA, L"oldkey", AT_SIGNATURE,
                               NCRYPT_OVERWRITE_KEY_FLAG);
        ASSERT_OK("create over a legacy name succeeds", ss);
        ASSERT_EQ("without destroying the legacy key",
            P11Mock_GetCalls()->nDestroyObject, 0);
        if (h) KSP_FreeKey(hProv, h);
        g_pszFindable = NULL;
    }

    /* A name present in neither scope is still not found. */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    P11Mock_GetConfig()->nKeyObjects = 0;
    {
        NCRYPT_KEY_HANDLE h = 0;
        ResetFind();
        ss = KSP_OpenKey(hProv, &h, L"nosuchkey", AT_SIGNATURE, 0);
        ASSERT_EQ("Missing key → NTE_BAD_KEYSET",
            ss, (SECURITY_STATUS)NTE_BAD_KEYSET);
    }

    /* ── A name already in use (ADCS G4) ─────────────────────────────────
     *
     * CNG's contract: NCryptCreatePersistedKey on a name already taken is
     * NTE_EXISTS, unless the caller passes NCRYPT_OVERWRITE_KEY_FLAG. This
     * provider checked nothing, so a second create added a SECOND object
     * with the same CKA_LABEL and NCryptOpenKey afterwards returned
     * whichever the token's search found first.
     *
     * For a CA that is a correctness failure with certificate-validity
     * consequences: renewing a CA certificate is exactly the operation that
     * reuses a container name, and a CA signing with an indeterminate key
     * generation issues certificates that may not chain.
     *
     * Tested in BOTH directions. A refusal that never fires is as useless
     * as none, and an overwrite that never replaces anything is worse —
     * it leaves the duplicate the feature exists to prevent. */
    TEST_SUITE("Duplicate key names (NTE_EXISTS / OVERWRITE)");

    /* The name is free: unchanged behaviour. */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    P11Mock_GetConfig()->nKeyObjects = 0;
    {
        NCRYPT_KEY_HANDLE h = 0;
        ResetFind();
        ASSERT_OK("A free name still creates",
            CreateAndFinalize(hProv, &h, BCRYPT_RSA_ALGORITHM,
                                   L"freename", AT_SIGNATURE, 0));
        ASSERT_EQ("and the key was generated",
            P11Mock_GetCalls()->nGenerateKeyPair, 1);
        KSP_FreeKey(hProv, h);
    }

    /* The name is taken, and the caller did not say to replace it. */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    P11Mock_GetConfig()->nKeyObjects = 1;
    {
        NCRYPT_KEY_HANDLE h = 0;
        ResetFind();
        ASSERT_EQ("A taken name → NTE_EXISTS",
            CreateAndFinalize(hProv, &h, BCRYPT_RSA_ALGORITHM,
                                   L"taken", AT_SIGNATURE, 0),
            (SECURITY_STATUS)NTE_EXISTS);
        ASSERT_EQ("and NOTHING was generated",
            P11Mock_GetCalls()->nGenerateKeyPair, 0);
        ASSERT_EQ("and nothing was destroyed",
            P11Mock_GetCalls()->nDestroyObject, 0);
        ASSERT_EQ("and no handle was returned", (int)(h == 0), 1);
    }

    /* The name is taken and the caller said to replace it. */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    P11Mock_GetConfig()->nKeyObjects  = 1;
    P11Mock_GetConfig()->nCertObjects = 1;
    {
        NCRYPT_KEY_HANDLE h = 0;
        ResetFind();
        ASSERT_OK("OVERWRITE on a taken name succeeds",
            CreateAndFinalize(hProv, &h, BCRYPT_RSA_ALGORITHM,
                                   L"taken", AT_SIGNATURE,
                                   NCRYPT_OVERWRITE_KEY_FLAG));
        ASSERT_EQ("the new key was generated",
            P11Mock_GetCalls()->nGenerateKeyPair, 1);
        ASSERT("and the replaced objects were destroyed",
            P11Mock_GetCalls()->nDestroyObject > 0);
        KSP_FreeKey(hProv, h);
    }

    /* The assertion that matters most for a CA.
     *
     * If generation fails, the key being replaced must survive. The obvious
     * implementation — destroy first, then generate — loses the existing
     * key outright when generation fails, and for a CA key that is
     * unrecoverable. Generating first costs a moment in which two objects
     * share a label; that is the right trade, because the failure mode is a
     * duplicate rather than a destroyed key. */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    P11Mock_GetConfig()->nKeyObjects        = 1;
    P11Mock_GetConfig()->rv_GenerateKeyPair = CKR_DEVICE_ERROR;
    {
        NCRYPT_KEY_HANDLE h = 0;
        ResetFind();
        ASSERT_ERR("OVERWRITE with a failing generation fails",
            CreateAndFinalize(hProv, &h, BCRYPT_RSA_ALGORITHM,
                                   L"taken", AT_SIGNATURE,
                                   NCRYPT_OVERWRITE_KEY_FLAG));
        ASSERT_EQ("and the key it would have replaced is UNTOUCHED",
            P11Mock_GetCalls()->nDestroyObject, 0);
    }

    /* An unnamed key is ephemeral and can collide with nothing, so it must
     * not pay for a token round trip to discover that. */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    P11Mock_GetConfig()->nKeyObjects = 1;
    {
        NCRYPT_KEY_HANDLE h = 0;
        ResetFind();
        ASSERT_OK("An unnamed key ignores the existence check",
            CreateAndFinalize(hProv, &h, BCRYPT_RSA_ALGORITHM,
                                   NULL, AT_SIGNATURE, 0));
        ASSERT_EQ("and never searched the token for a name",
            P11Mock_GetCalls()->nFindObjectsInit, 0);
        KSP_FreeKey(hProv, h);
    }

    /* The deferred path: with NCRYPT_PERSIST_ONLY_FLAG the key is generated
     * at FinalizeKey, so the replacement must happen there too — not at
     * create, where a caller who never finalises would have destroyed the
     * old key for nothing. */
    P11Mock_Reset();
    g_testCtx.pFunctionList = P11Mock_GetFunctionList();
    P11Mock_GetConfig()->nKeyObjects = 1;
    {
        NCRYPT_KEY_HANDLE h = 0;
        ResetFind();
        ASSERT_OK("Deferred create with OVERWRITE",
            KSP_CreatePersistedKey(hProv, &h, BCRYPT_RSA_ALGORITHM,
                                   L"taken", AT_SIGNATURE,
                                   NCRYPT_OVERWRITE_KEY_FLAG |
                                   NCRYPT_PERSIST_ONLY_FLAG));
        ASSERT_EQ("nothing generated yet",
            P11Mock_GetCalls()->nGenerateKeyPair, 0);
        ASSERT_EQ("and nothing destroyed yet — the caller may never finalise",
            P11Mock_GetCalls()->nDestroyObject, 0);

        ASSERT_OK("FinalizeKey", KSP_FinalizeKey(hProv, h, 0));
        ASSERT_EQ("now it is generated",
            P11Mock_GetCalls()->nGenerateKeyPair, 1);
        ASSERT("and only now are the replaced objects destroyed",
            P11Mock_GetCalls()->nDestroyObject > 0);
        KSP_FreeKey(hProv, h);
    }

    KSP_FreeProvider(hProv);

    TEST_REPORT();
    TEST_EXIT();
}
