/* test_real_backend.c — the provider against a PKCS#11 module nobody here wrote.
 *
 * Everything else this project knows about itself comes from
 * tests/mock/p11_mock.c, which I wrote to behave the way I believed a token
 * behaves. That is fine for pinning down the provider's own logic and
 * worthless for the one claim the architecture rests on: that any PKCS#11
 * v2.40+ module can back this provider, and that the capability probe
 * narrows what it advertises to what that module actually implements.
 *
 * A mock cannot test that claim. It can only agree with it.
 *
 * So this runs the real p11_context.c, p11_caps.c, p11_session.c and the
 * KSP layer — the same source the Windows DLL compiles — against Kryoptic,
 * a PKCS#11 token written in Rust by people who have never heard of this
 * repository. The only thing swapped in is the loader: LoadLibraryW becomes
 * dlopen (tests/linux/p11_real_loader.c) instead of the mock's fake handle.
 *
 * The Kryoptic build this runs against is deliberately NOT the full one.
 * It is configured without eddsa and without the post-quantum mechanisms,
 * so its mechanism list differs from SoftHSM2's in ways the provider must
 * notice. A probe that reported the same answers for both tokens would be
 * reporting the compiled-in list, which is the bug phase 4 existed to fix.
 *
 *   KSP_PKCS11_LIB   path to the module      (set by the caller)
 *   SOFTHSM2_PIN     user PIN for the token  (historic name, any module)
 */
#include "../mock/windows_compat.h"
#include "../../src/pkcs11/pkcs11.h"
#include "../../src/pkcs11/p11_context.h"
#include "../../src/pkcs11/p11_caps.h"
#include "../../src/pkcs11/p11_session.h"
#include "../../src/pkcs11/p11_utils.h"
#include "../../src/ksp/ksp_key.h"
#include "../unit/create_finalize.h"
#include "../../src/ksp/ksp_crypto.h"
#include "../../src/ksp/ksp_properties.h"
#include "../../src/ksp/ksp_provider.h"
#include "../../src/common/config.h"
#include "../../src/common/memory.h"
#include "../unit/test_framework.h"
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

/* Is pszName in the list EnumAlgorithms returned? */
static BOOL Advertises(NCryptAlgorithmName *pList, DWORD cCount, LPCWSTR pszName)
{
    DWORD i;
    for (i = 0; i < cCount; i++) {
        if (pList[i].pszName && _wcsicmp(pList[i].pszName, pszName) == 0)
            return TRUE;
    }
    return FALSE;
}

int main(void)
{
    NCRYPT_PROV_HANDLE   hProv = 0;
    NCRYPT_KEY_HANDLE    hKey  = 0;
    SECURITY_STATUS      ss;
    NCryptAlgorithmName *pList = NULL;
    DWORD                cAlgs = 0;
    const char          *pszModule = getenv("KSP_PKCS11_LIB");

    if (!pszModule || !*pszModule) {
        fprintf(stderr,
            "KSP_PKCS11_LIB is not set — this suite needs a real module.\n");
        return 2;
    }
    printf("module under test: %s\n\n", pszModule);

    /* ── Suite 1 : the provider loads a module it has never seen ────────── */
    TEST_SUITE("Initialisation against a second backend");

    /* No mock anywhere in this process. P11_Initialize does what it does on
     * Windows: read the path, load the module, C_Initialize.
     *
     * It no longer picks a slot or probes the token. Those moved into
     * P11_EnsureSlotSelected when token selection became settable through
     * NCryptSetProperty (IFACE-04): loading the module does not need a
     * token, so doing it all at once closed the window in which a caller
     * could still say which token it wanted. Anything that needs a token
     * binds one on the way — a session, or a capability question. */
    ss = P11_Initialize();
    ASSERT_OK("P11_Initialize against a real module", ss);
    ASSERT("A function list was obtained",
        P11_GetContext()->pFunctionList != NULL);
    ASSERT("Context reports itself initialised",
        P11_GetContext()->bInitialized);
    ASSERT("but no slot is bound yet, and nothing is probed",
        !P11_IsSlotBound() && !P11_CapsProbed());

    ss = P11_SessionPool_Initialize();
    ASSERT_OK("Session pool initialised", ss);

    /* ── Suite 2 : the probe read THIS token ───────────────────────────── */
    TEST_SUITE("Capability probe");

    ss = P11_EnsureSlotSelected();
    ASSERT_OK("Binding a slot against a real module", ss);
    ASSERT("The token was probed", P11_CapsProbed());
    ASSERT("One token here, so both scopes are the same slot",
        !P11_HasPerScopeTokens() &&
        P11_GetScopeSlot(P11_SCOPE_USER) ==
        P11_GetScopeSlot(P11_SCOPE_MACHINE));

    {
        CK_BYTE bMajor = 0, bMinor = 0;
        P11_GetCryptokiVersion(&bMajor, &bMinor);
        printf("  token reports Cryptoki %u.%u\n",
               (unsigned)bMajor, (unsigned)bMinor);
        ASSERT("Cryptoki version is at least 2.40",
            P11_CryptokiAtLeast(2, 40));
    }

    /* What this build of Kryoptic has. */
    ASSERT("RSA key pair generation present",
        P11_HasMechanism(CKM_RSA_PKCS_KEY_PAIR_GEN));
    ASSERT("RSA PKCS#1 present", P11_HasMechanism(CKM_RSA_PKCS));
    ASSERT("EC key pair generation present",
        P11_HasMechanism(CKM_EC_KEY_PAIR_GEN));
    ASSERT("ECDSA present", P11_HasMechanism(CKM_ECDSA));
    ASSERT("AES key generation present", P11_HasMechanism(CKM_AES_KEY_GEN));

    /* And that the probe is reporting the TOKEN, not a list compiled into
     * the provider. Naming specific absences would only hold for one
     * Kryoptic feature set — the eddsa and pqc builds of step 2 flip them —
     * so this asks the token directly and requires the probe to agree on
     * every mechanism it is asked about, present or absent. That property
     * is true of any build, and it is the one a mock cannot establish: a
     * mock answers from whatever the test just told it to say. */
    {
        P11_CONTEXT      *pCtx = P11_GetContext();
        CK_MECHANISM_TYPE aRaw[512];
        CK_ULONG          nRaw = sizeof(aRaw) / sizeof(aRaw[0]);
        CK_RV             rvMech;
        /* A spread: some this build has, some it does not, and the three
         * that later steps turn on. */
        CK_MECHANISM_TYPE aAsk[] = {
            CKM_RSA_PKCS_KEY_PAIR_GEN, CKM_RSA_PKCS, CKM_RSA_PKCS_PSS,
            CKM_RSA_PKCS_OAEP, CKM_EC_KEY_PAIR_GEN, CKM_ECDSA,
            CKM_ECDH1_DERIVE, CKM_EC_MONTGOMERY_KEY_PAIR_GEN,
            CKM_EC_EDWARDS_KEY_PAIR_GEN, CKM_EDDSA, CKM_ML_DSA,
            CKM_ML_DSA_KEY_PAIR_GEN, CKM_AES_KEY_GEN, CKM_AES_CBC,
            CKM_AES_GCM, CKM_SHA256_HMAC, CKM_GENERIC_SECRET_KEY_GEN,
            /* One mechanism no token implements, so the "absent" half of
               the sample is non-empty whatever features are compiled in.
               CKM_VENDOR_DEFINED is the start of the vendor range; nothing
               in it is defined by any standard. */
            (CK_MECHANISM_TYPE)(CKM_VENDOR_DEFINED | 0x0BADF00DUL),
        };
        size_t   iAsk;
        CK_ULONG iRaw;
        int      nAgree = 0, nDisagree = 0, nPresent = 0;

        rvMech = pCtx->pFunctionList->C_GetMechanismList(
                     pCtx->slotId, aRaw, &nRaw);
        ASSERT("The token answers C_GetMechanismList directly",
               rvMech == CKR_OK);
        printf("  token reports %lu mechanisms\n", (unsigned long)nRaw);

        if (rvMech == CKR_OK) {
            for (iAsk = 0; iAsk < sizeof(aAsk) / sizeof(aAsk[0]); iAsk++) {
                BOOL bRawHas = FALSE;
                for (iRaw = 0; iRaw < nRaw; iRaw++)
                    if (aRaw[iRaw] == aAsk[iAsk]) { bRawHas = TRUE; break; }
                if (bRawHas) nPresent++;
                if (P11_HasMechanism(aAsk[iAsk]) == bRawHas) nAgree++;
                else                                         nDisagree++;
            }
        }

        ASSERT("The probe agrees with the token on every mechanism asked",
               nDisagree == 0 &&
               nAgree == (int)(sizeof(aAsk) / sizeof(aAsk[0])));
        /* Both halves have to be non-empty or the agreement is vacuous:
         * a probe that answered TRUE to everything would also "agree" if
         * the token happened to have all seventeen. */
        ASSERT("and the sample covers both present and absent mechanisms",
               nPresent > 0 &&
               nPresent < (int)(sizeof(aAsk) / sizeof(aAsk[0])));
    }

    /* ── Suite 3 : advertisement follows the token ──────────────────────── */
    TEST_SUITE("EnumAlgorithms reflects this token");

    ss = KSP_OpenProvider(&hProv, KSP_PROVIDER_NAME, 0);
    ASSERT_OK("Provider opened", ss);

    ss = KSP_EnumAlgorithms(hProv, 0, &cAlgs, &pList, 0);
    ASSERT_OK("EnumAlgorithms", ss);
    printf("  provider advertises %lu algorithms\n", (unsigned long)cAlgs);

    ASSERT("RSA advertised", Advertises(pList, cAlgs, ALG_RSA));
    ASSERT("ECDSA_P256 advertised", Advertises(pList, cAlgs, ALG_ECDSA_P256));
    ASSERT("AES advertised", Advertises(pList, cAlgs, ALG_AES));
    /* ML-DSA is wired into this provider but must be advertised only when
     * the token can actually do it — which is the whole point of the
     * probe. Both answers are checked against the token rather than
     * asserted outright, because the pqc build of step 2c flips it. */
    {
        BOOL bTokenPqc = P11_HasMechanism(CKM_ML_DSA_KEY_PAIR_GEN) &&
                         P11_HasMechanism(CKM_ML_DSA);
        ASSERT("ML-DSA advertised exactly when the token implements it",
               Advertises(pList, cAlgs, ALG_MLDSA_65) == bTokenPqc);
        KSP_FreeBuffer(pList);

        ASSERT_OK("IsAlgSupported(RSA)",
                  KSP_IsAlgSupported(hProv, ALG_RSA, 0));
        ASSERT_EQ("IsAlgSupported(ML-DSA-65) follows the token",
                  KSP_IsAlgSupported(hProv, ALG_MLDSA_65, 0),
                  bTokenPqc ? (SECURITY_STATUS)ERROR_SUCCESS
                            : (SECURITY_STATUS)NTE_NOT_SUPPORTED);
    }

    /* ── Suite 4 : a real key, on a real token ─────────────────────────── */
    TEST_SUITE("RSA key generation and signing");

    /* Delete any leftover from a previous run so the suite is re-runnable. */
    {
        NCRYPT_KEY_HANDLE hOld = 0;
        if (KSP_OpenKey(hProv, &hOld, L"phase7-rsa", 0, 0) == ERROR_SUCCESS) {
            KSP_DeleteKey(hProv, hOld, 0);
        }
    }

    ss = CreateAndFinalize(hProv, &hKey, ALG_RSA, L"phase7-rsa", 0, 0);
    ASSERT_OK("RSA-2048 generated on the token", ss);
    ASSERT("Key handle returned", hKey != 0);

    {
        BYTE  abHash[32];
        BYTE  abSig[512];
        DWORD cbSig = 0;
        DWORD i;

        for (i = 0; i < sizeof(abHash); i++)
            abHash[i] = (BYTE)i;

        cbSig = 0;
        ss = KSP_SignHash(hProv, hKey, NULL, abHash, sizeof(abHash),
                          NULL, 0, &cbSig, NCRYPT_PAD_PKCS1_FLAG);
        ASSERT_OK("Signature size query", ss);
        ASSERT_EQ("RSA-2048 signature is 256 bytes", cbSig, 256U);

        memset(abSig, 0, sizeof(abSig));
        cbSig = 0;
        ss = KSP_SignHash(hProv, hKey, NULL, abHash, sizeof(abHash),
                          abSig, sizeof(abSig), &cbSig, NCRYPT_PAD_PKCS1_FLAG);
        ASSERT_OK("Signed by the token", ss);
        ASSERT_EQ("256 bytes returned", cbSig, 256U);

        /* A token that returned a zero-filled buffer would pass every
         * length check above. */
        {
            BOOL bAllZero = TRUE;
            for (i = 0; i < cbSig; i++)
                if (abSig[i] != 0) { bAllZero = FALSE; break; }
            ASSERT("The signature is not all zeroes", !bAllZero);
        }
    }

    /* ── Suite 5 : the public key comes back in CNG's shape ────────────── */
    TEST_SUITE("Public key export");

    {
        BYTE  abBlob[1024];
        DWORD cbBlob = 0;

        ss = KSP_ExportKey(hProv, hKey, 0, BCRYPT_RSAPUBLIC_BLOB, NULL,
                           NULL, 0, &cbBlob, 0);
        ASSERT_OK("Export size query", ss);
        ASSERT("A blob size was reported", cbBlob > 0);

        ss = KSP_ExportKey(hProv, hKey, 0, BCRYPT_RSAPUBLIC_BLOB, NULL,
                           abBlob, sizeof(abBlob), &cbBlob, 0);
        ASSERT_OK("Exported", ss);

        {
            BCRYPT_RSAKEY_BLOB *p = (BCRYPT_RSAKEY_BLOB *)abBlob;
            ASSERT_EQ("Magic is BCRYPT_RSAPUBLIC_MAGIC",
                p->Magic, (ULONG)BCRYPT_RSAPUBLIC_MAGIC);
            ASSERT_EQ("2048-bit modulus", p->BitLength, 2048U);
            ASSERT("Modulus present", p->cbModulus == 256);
            ASSERT("Public exponent present", p->cbPublicExp > 0);
        }
    }

    /* ── Suite 6 : an EC key, to exercise a different mechanism ─────────── */
    TEST_SUITE("ECDSA P-256");

    {
        NCRYPT_KEY_HANDLE hEc = 0;
        BYTE  abHash[32];
        BYTE  abSig[256];
        DWORD cbSig = 0;

        {
            NCRYPT_KEY_HANDLE hOld = 0;
            if (KSP_OpenKey(hProv, &hOld, L"phase7-ec", 0, 0) == ERROR_SUCCESS)
                KSP_DeleteKey(hProv, hOld, 0);
        }

        ss = CreateAndFinalize(hProv, &hEc, ALG_ECDSA_P256,
                                    L"phase7-ec", 0, 0);
        ASSERT_OK("P-256 key generated on the token", ss);

        memset(abHash, 0x7C, sizeof(abHash));
        cbSig = 0;
        ss = KSP_SignHash(hProv, hEc, NULL, abHash, sizeof(abHash),
                          abSig, sizeof(abSig), &cbSig, 0);
        ASSERT_OK("ECDSA signature produced", ss);
        /* The token returns DER; the provider converts to CNG's raw r||s.
         * This is the conversion that a mock can only ever confirm against
         * a DER blob the same test wrote. */
        ASSERT_EQ("Converted to 64-byte raw r||s", cbSig, 64U);

        ss = KSP_DeleteKey(hProv, hEc, 0);
        ASSERT_OK("EC key deleted from the token", ss);
    }


    /* ── Suite 8 : ECDH agreement and the KDFs ─────────────────────────────
     *
     * The most provider logic between CNG and the token of anything here:
     * the peer's public key arrives as a CNG blob, is imported as a PKCS#11
     * object, agreed with CKM_ECDH1_DERIVE, and the raw Z is then run
     * through whichever KDF the caller named. None of it had ever met a
     * real token. */
    TEST_SUITE("ECDH agreement");

    {
        NCRYPT_KEY_HANDLE    hAlice = 0, hBob = 0, hPeer = 0;
        NCRYPT_SECRET_HANDLE hSecret = 0;
        BYTE   abPeerBlob[512];
        DWORD  cbPeerBlob = 0;

        {
            NCRYPT_KEY_HANDLE hOld = 0;
            if (KSP_OpenKey(hProv, &hOld, L"phase7-dh-a", 0, 0) == ERROR_SUCCESS)
                KSP_DeleteKey(hProv, hOld, 0);
            hOld = 0;
            if (KSP_OpenKey(hProv, &hOld, L"phase7-dh-b", 0, 0) == ERROR_SUCCESS)
                KSP_DeleteKey(hProv, hOld, 0);
        }

        ss = CreateAndFinalize(hProv, &hAlice, ALG_ECDH_P256,
                                    L"phase7-dh-a", 0, 0);
        ASSERT_OK("ECDH P-256 key A generated", ss);
        ss = CreateAndFinalize(hProv, &hBob, ALG_ECDH_P256,
                                    L"phase7-dh-b", 0, 0);
        ASSERT_OK("ECDH P-256 key B generated", ss);

        /* B's public half, in CNG's blob format, then back in as a peer. */
        cbPeerBlob = 0;
        ss = KSP_ExportKey(hProv, hBob, 0, BCRYPT_ECCPUBLIC_BLOB, NULL,
                           abPeerBlob, sizeof(abPeerBlob), &cbPeerBlob, 0);
        ASSERT_OK("B's public key exported", ss);
        ASSERT("Blob is not empty", cbPeerBlob > 0);

        ss = KSP_ImportKey(hProv, 0, BCRYPT_ECCPUBLIC_BLOB, NULL,
                           &hPeer, abPeerBlob, cbPeerBlob, 0);
        ASSERT_OK("and imported as a peer public key", ss);

        ss = KSP_SecretAgreement(hProv, hAlice, hPeer, &hSecret, 0);
        ASSERT_OK("Secret agreement on the token", ss);
        ASSERT("A secret handle came back", hSecret != 0);

        if (ss == ERROR_SUCCESS) {
            BYTE  abZ[64], abZ2[64], abHash[64], abHkdf[32];
            DWORD cbZ = 0, cbZ2 = 0, cbHash = 0, cbHkdf = 0;
            DWORD i;

            ss = KSP_DeriveKey(hProv, hSecret, BCRYPT_KDF_RAW_SECRET, NULL,
                               abZ, sizeof(abZ), &cbZ, 0);
            ASSERT_OK("Raw Z derived", ss);
            ASSERT_EQ("P-256 shared secret is 32 bytes", cbZ, 32U);

            {
                BOOL bZero = TRUE;
                for (i = 0; i < cbZ; i++)
                    if (abZ[i] != 0) { bZero = FALSE; break; }
                ASSERT("The shared secret is not all zeroes", !bZero);
            }

            /* Deriving twice from the same secret must be stable. */
            ss = KSP_DeriveKey(hProv, hSecret, BCRYPT_KDF_RAW_SECRET, NULL,
                               abZ2, sizeof(abZ2), &cbZ2, 0);
            ASSERT_OK("Raw Z derived again", ss);
            ASSERT_EQ("same length", cbZ2, cbZ);
            ASSERT("and the same bytes", memcmp(abZ, abZ2, cbZ) == 0);

            ss = KSP_DeriveKey(hProv, hSecret, BCRYPT_KDF_HASH, NULL,
                               abHash, sizeof(abHash), &cbHash, 0);
            ASSERT_OK("Hash KDF", ss);
            ASSERT("produced output", cbHash > 0);

            ss = KSP_DeriveKey(hProv, hSecret, BCRYPT_KDF_HKDF, NULL,
                               abHkdf, sizeof(abHkdf), &cbHkdf, 0);
            ASSERT_OK("HKDF", ss);
            ASSERT_EQ("filled the requested length", cbHkdf, 32U);

            /* A KDF the provider refuses on purpose. */
            {
                BYTE  abTls[48];
                DWORD cbTls = 0;
                ss = KSP_DeriveKey(hProv, hSecret, L"TLS_PRF_1_1", NULL,
                                   abTls, sizeof(abTls), &cbTls, 0);
                ASSERT_ERR("An unknown KDF is refused", ss);
            }

            KSP_FreeSecret(hProv, hSecret);
        }

        if (hPeer) KSP_FreeKey(hProv, hPeer);
        ss = KSP_DeleteKey(hProv, hAlice, 0);
        ASSERT_OK("ECDH key A deleted", ss);
        ss = KSP_DeleteKey(hProv, hBob, 0);
        ASSERT_OK("ECDH key B deleted", ss);
    }

    /* ── Suite 9 : AES through a KSP ───────────────────────────────────── */
    TEST_SUITE("AES encryption");

    {
        NCRYPT_KEY_HANDLE hAes = 0;
        BYTE  abPlain[32];
        BYTE  abCipher[128];
        BYTE  abBack[128];
        BYTE  abIv[AES_BLOCK_SIZE];
        DWORD cbCipher = 0, cbBack = 0;
        DWORD i;

        for (i = 0; i < sizeof(abPlain); i++) abPlain[i] = (BYTE)(i * 3);
        memset(abIv, 0x5A, sizeof(abIv));

        {
            NCRYPT_KEY_HANDLE hOld = 0;
            if (KSP_OpenKey(hProv, &hOld, L"phase7-aes", 0, 0) == ERROR_SUCCESS)
                KSP_DeleteKey(hProv, hOld, 0);
        }

        ss = CreateAndFinalize(hProv, &hAes, ALG_AES, L"phase7-aes", 0, 0);
        ASSERT_OK("AES-256 key generated on the token", ss);

        ss = KSP_SetKeyProperty(hProv, hAes, NCRYPT_CHAINING_MODE_PROPERTY,
                                (PBYTE)BCRYPT_CHAIN_MODE_CBC,
                                (DWORD)((wcslen(BCRYPT_CHAIN_MODE_CBC) + 1)
                                        * sizeof(WCHAR)), 0);
        ASSERT_OK("CBC chaining mode set", ss);
        ss = KSP_SetKeyProperty(hProv, hAes, NCRYPT_INITIALIZATION_VECTOR,
                                abIv, sizeof(abIv), 0);
        ASSERT_OK("IV set", ss);

        cbCipher = 0;
        ss = KSP_Encrypt(hProv, hAes, abPlain, sizeof(abPlain), NULL,
                         abCipher, sizeof(abCipher), &cbCipher, 0);
        ASSERT_OK("AES-CBC encryption on the token", ss);
        ASSERT_EQ("two blocks in, two blocks out", cbCipher, 32U);
        ASSERT("The ciphertext differs from the plaintext",
               memcmp(abCipher, abPlain, sizeof(abPlain)) != 0);

        /* The round trip is the assertion that matters — a mock can return
         * any bytes and call them ciphertext. */
        ss = KSP_SetKeyProperty(hProv, hAes, NCRYPT_INITIALIZATION_VECTOR,
                                abIv, sizeof(abIv), 0);
        ASSERT_OK("IV reset for decryption", ss);

        cbBack = 0;
        ss = KSP_Decrypt(hProv, hAes, abCipher, cbCipher, NULL,
                         abBack, sizeof(abBack), &cbBack, 0);
        ASSERT_OK("AES-CBC decryption", ss);
        ASSERT_EQ("plaintext length restored", cbBack, (DWORD)sizeof(abPlain));
        ASSERT("and the plaintext round-trips",
               memcmp(abBack, abPlain, sizeof(abPlain)) == 0);

        ss = KSP_DeleteKey(hProv, hAes, 0);
        ASSERT_OK("AES key deleted", ss);
    }

    /* ── Suite 10 : the certificate property, on a real token ──────────── */
    TEST_SUITE("Certificate storage");

    {
        NCRYPT_KEY_HANDLE hCertKey = 0;
        BYTE  abRead[2048];
        DWORD cbRead = 0;

        /* A real certificate, not a shaped blob. Kryoptic requires
         * CKA_SUBJECT — it answers CKR_TEMPLATE_INCONSISTENT without one —
         * so this is what exercises P11_ExtractCertSubject end to end. A
         * fake blob would take the empty-Name fallback and prove nothing
         * about the parser. The bytes and the expected subject offset are
         * pinned in tests/unit/test_cert_subject.c. */
        extern const BYTE g_realCert[];
        extern const DWORD g_cbRealCert;
        const BYTE *abCert = g_realCert;
        const DWORD cbCert = g_cbRealCert;

        {
            NCRYPT_KEY_HANDLE hOld = 0;
            if (KSP_OpenKey(hProv, &hOld, L"phase7-cert", 0, 0) == ERROR_SUCCESS)
                KSP_DeleteKey(hProv, hOld, 0);
        }

        ss = CreateAndFinalize(hProv, &hCertKey, ALG_RSA,
                                    L"phase7-cert", 0, 0);
        ASSERT_OK("Key for enrolment generated", ss);

        /* Before enrolment there is no certificate, and that is not an
         * error — it is the normal state of a freshly generated key. */
        cbRead = 0;
        ss = KSP_GetKeyProperty(hProv, hCertKey, NCRYPT_CERTIFICATE_PROPERTY,
                                NULL, 0, &cbRead, 0);
        ASSERT_EQ("No certificate yet → NTE_NOT_FOUND",
                  ss, (SECURITY_STATUS)NTE_NOT_FOUND);

        ss = KSP_SetKeyProperty(hProv, hCertKey, NCRYPT_CERTIFICATE_PROPERTY,
                                (PBYTE)abCert, cbCert, 0);
        /* This is the assertion that failed before CKA_SUBJECT was set:
         * Kryoptic refused the object outright. */
        ASSERT_OK("Certificate stored on a token that requires CKA_SUBJECT",
                  ss);

        cbRead = 0;
        ss = KSP_GetKeyProperty(hProv, hCertKey, NCRYPT_CERTIFICATE_PROPERTY,
                                abRead, sizeof(abRead), &cbRead, 0);
        ASSERT_OK("Certificate read back", ss);
        ASSERT_EQ("same length", cbRead, cbCert);
        ASSERT("and the same bytes", memcmp(abRead, abCert, cbCert) == 0);

        ss = KSP_DeleteKey(hProv, hCertKey, 0);
        ASSERT_OK("Key deleted", ss);
    }


    /* ── Suite 11 : AES-CMAC (AES-10, phase 5) ──────────────────────────── */
    TEST_SUITE("AES-CMAC");

    {
        NCRYPT_KEY_HANDLE hCmac = 0;
        BYTE  abData[32];
        BYTE  abMac[64];
        DWORD cbMac = 0;

        memset(abData, 0x4D, sizeof(abData));

        {
            NCRYPT_KEY_HANDLE hOld = 0;
            if (KSP_OpenKey(hProv, &hOld, L"phase7-cmac", 0, 0) == ERROR_SUCCESS)
                KSP_DeleteKey(hProv, hOld, 0);
        }

        ASSERT("The token implements CKM_AES_CMAC",
               P11_HasMechanism(CKM_AES_CMAC));

        ss = CreateAndFinalize(hProv, &hCmac, BCRYPT_AES_CMAC_ALGORITHM,
                                    L"phase7-cmac", 0, 0);
        ASSERT_OK("CMAC key generated on the token", ss);

        cbMac = 0;
        ss = KSP_SignHash(hProv, hCmac, NULL, abData, sizeof(abData),
                          NULL, 0, &cbMac, 0);
        ASSERT_OK("MAC size query", ss);
        ASSERT_EQ("CMAC is one AES block", cbMac, (DWORD)AES_BLOCK_SIZE);

        memset(abMac, 0, sizeof(abMac));
        cbMac = 0;
        ss = KSP_SignHash(hProv, hCmac, NULL, abData, sizeof(abData),
                          abMac, sizeof(abMac), &cbMac, 0);
        ASSERT_OK("MAC produced by the token", ss);
        ASSERT_EQ("16 bytes returned", cbMac, (DWORD)AES_BLOCK_SIZE);

        {
            BOOL bZero = TRUE;
            DWORD i;
            for (i = 0; i < cbMac; i++)
                if (abMac[i] != 0) { bZero = FALSE; break; }
            ASSERT("and it is not all zeroes", !bZero);
        }

        ss = KSP_DeleteKey(hProv, hCmac, 0);
        ASSERT_OK("CMAC key deleted", ss);
    }

    /* ── Suite 12 : HMAC ────────────────────────────────────────────────── */
    TEST_SUITE("HMAC");

    {
        NCRYPT_KEY_HANDLE hMac = 0;
        BYTE  abData[32];
        BYTE  abMac[128];
        DWORD cbMac = 0;

        memset(abData, 0x68, sizeof(abData));

        {
            NCRYPT_KEY_HANDLE hOld = 0;
            if (KSP_OpenKey(hProv, &hOld, L"phase7-hmac", 0, 0) == ERROR_SUCCESS)
                KSP_DeleteKey(hProv, hOld, 0);
        }

        ss = CreateAndFinalize(hProv, &hMac, ALG_HMAC_SHA256,
                                    L"phase7-hmac", 0, 0);
        ASSERT_OK("HMAC-SHA256 key generated on the token", ss);

        cbMac = 0;
        ss = KSP_SignHash(hProv, hMac, NULL, abData, sizeof(abData),
                          abMac, sizeof(abMac), &cbMac, 0);
        ASSERT_OK("HMAC produced by the token", ss);
        ASSERT_EQ("SHA-256 HMAC is 32 bytes", cbMac, 32U);

        ss = KSP_DeleteKey(hProv, hMac, 0);
        ASSERT_OK("HMAC key deleted", ss);
    }

    /* ── Suite 13 : AES key wrap (AES-09, phase 5) ──────────────────────── */
    TEST_SUITE("AES key wrap");

    {
        NCRYPT_KEY_HANDLE hKek = 0;
        NCRYPT_KEY_HANDLE hTarget = 0;

        {
            NCRYPT_KEY_HANDLE hOld = 0;
            if (KSP_OpenKey(hProv, &hOld, L"phase7-kek", 0, 0) == ERROR_SUCCESS)
                KSP_DeleteKey(hProv, hOld, 0);
            hOld = 0;
            if (KSP_OpenKey(hProv, &hOld, L"phase7-wrapped", 0, 0) == ERROR_SUCCESS)
                KSP_DeleteKey(hProv, hOld, 0);
        }

        ASSERT("The token implements CKM_AES_KEY_WRAP",
               P11_HasMechanism(CKM_AES_KEY_WRAP));

        ss = CreateAndFinalize(hProv, &hKek, ALG_AES, L"phase7-kek", 0, 0);
        ASSERT_OK("Key-encryption key generated", ss);
        ss = CreateAndFinalize(hProv, &hTarget, ALG_AES,
                                    L"phase7-wrapped", 0, 0);
        ASSERT_OK("Target key generated", ss);

        /* Wrapping a key this provider created must fail, and the token is
         * what refuses it: every key here is CKA_EXTRACTABLE=FALSE. This is
         * the posture working, not a defect. */
        {
            BYTE  abWrapped[128];
            DWORD cbWrapped = 0;

            ss = KSP_ExportKey(hProv, hTarget, hKek, BCRYPT_AES_WRAP_KEY_BLOB,
                               NULL, abWrapped, sizeof(abWrapped),
                               &cbWrapped, 0);
            ASSERT_EQ("Wrapping a non-extractable key → NTE_NOT_SUPPORTED",
                      ss, (SECURITY_STATUS)NTE_NOT_SUPPORTED);
        }

        /* Unwrap is the direction that works anywhere. A genuinely wrapped
         * blob is needed, and only the token can make one — so an
         * extractable key is created directly through the function list,
         * wrapped by the token, and the blob handed to the provider. */
        {
            P11_CONTEXT      *pCtx = P11_GetContext();
            CK_SESSION_HANDLE hSess = CK_INVALID_HANDLE;
            CK_OBJECT_HANDLE  hPlain = CK_INVALID_HANDLE;
            KSP_KEY          *pKek = (KSP_KEY *)(ULONG_PTR)hKek;
            BYTE   abBlob[128];
            CK_ULONG cbBlob = sizeof(abBlob);
            CK_RV  rv = CKR_OK;

            if (P11_AcquireSession(P11_SCOPE_USER, &hSess) == ERROR_SUCCESS) {
                CK_MECHANISM    gen  = { CKM_AES_KEY_GEN, NULL, 0 };
                CK_MECHANISM    wrap = { CKM_AES_KEY_WRAP, NULL, 0 };
                CK_OBJECT_CLASS cls  = CKO_SECRET_KEY;
                CK_KEY_TYPE     kt   = CKK_AES;
                CK_ULONG        len  = 32;
                CK_BBOOL        T = CK_TRUE, F = CK_FALSE;
                CK_ATTRIBUTE    t[] = {
                    { CKA_CLASS,       &cls, sizeof(cls) },
                    { CKA_KEY_TYPE,    &kt,  sizeof(kt)  },
                    { CKA_TOKEN,       &F,   sizeof(F)   },
                    { CKA_VALUE_LEN,   &len, sizeof(len) },
                    { CKA_SENSITIVE,   &F,   sizeof(F)   },
                    { CKA_EXTRACTABLE, &T,   sizeof(T)   },
                };

                rv = pCtx->pFunctionList->C_GenerateKey(hSess, &gen, t, 6,
                                                        &hPlain);
                ASSERT_EQ("An extractable key made directly on the token",
                          (DWORD)rv, (DWORD)CKR_OK);

                if (rv == CKR_OK) {
                    rv = pCtx->pFunctionList->C_WrapKey(hSess, &wrap,
                                                        pKek->hSecretKey,
                                                        hPlain,
                                                        abBlob, &cbBlob);
                    ASSERT_EQ("and wrapped by the token", (DWORD)rv,
                              (DWORD)CKR_OK);
                    pCtx->pFunctionList->C_DestroyObject(hSess, hPlain);
                }
                P11_ReleaseSession(hSess);
            }

            if (rv == CKR_OK) {
                NCRYPT_KEY_HANDLE hUnwrapped = 0;

                ss = KSP_ImportKey(hProv, hKek, BCRYPT_AES_WRAP_KEY_BLOB,
                                   NULL, &hUnwrapped, abBlob,
                                   (DWORD)cbBlob, 0);
                ASSERT_OK("A genuinely wrapped key unwraps through the KSP",
                          ss);
                ASSERT("and a handle comes back", hUnwrapped != 0);

                if (hUnwrapped) {
                    KSP_KEY *pNew = (KSP_KEY *)(ULONG_PTR)hUnwrapped;
                    ASSERT("holding a real token object",
                           pNew->hSecretKey != CK_INVALID_HANDLE);
                    KSP_FreeKey(hProv, hUnwrapped);
                }
            }
        }

        ss = KSP_DeleteKey(hProv, hTarget, 0);
        ASSERT_OK("Target key deleted", ss);
        ss = KSP_DeleteKey(hProv, hKek, 0);
        ASSERT_OK("KEK deleted", ss);
    }

    /* ── Suite 14 : per-key PIN (PROP-13, phase 5) ──────────────────────── */
    TEST_SUITE("Per-key PIN");

    {
        NCRYPT_KEY_HANDLE hPinKey = 0;
        BYTE  abHash[32];
        BYTE  abSig[512];
        DWORD cbSig = 0;

        memset(abHash, 0x9A, sizeof(abHash));

        {
            NCRYPT_KEY_HANDLE hOld = 0;
            if (KSP_OpenKey(hProv, &hOld, L"phase7-pin", 0, 0) == ERROR_SUCCESS)
                KSP_DeleteKey(hProv, hOld, 0);
        }

        ss = CreateAndFinalize(hProv, &hPinKey, ALG_RSA,
                                    L"phase7-pin", 0, 0);
        ASSERT_OK("Key generated", ss);

        ss = KSP_SetKeyProperty(hProv, hPinKey, NCRYPT_PIN_PROPERTY,
                                (PBYTE)L"1234", 4 * sizeof(WCHAR), 0);
        ASSERT_OK("Per-key PIN accepted", ss);

        /* This key is not CKA_ALWAYS_AUTHENTICATE, so the token has no
         * re-authentication to perform and answers
         * CKR_OPERATION_NOT_INITIALIZED. Tolerating that is what keeps a
         * caller from being punished for supplying a credential the key
         * never needed — and this is the first time that tolerance has been
         * exercised against a token rather than a mock. */
        cbSig = 0;
        ss = KSP_SignHash(hProv, hPinKey, NULL, abHash, sizeof(abHash),
                          abSig, sizeof(abSig), &cbSig, NCRYPT_PAD_PKCS1_FLAG);
        ASSERT_OK("Signing still works with a PIN the key does not need", ss);
        ASSERT_EQ("and produces a full signature", cbSig, 256U);

        ss = KSP_DeleteKey(hProv, hPinKey, 0);
        ASSERT_OK("Key deleted", ss);
    }


    /* ── Suite 15 : RSA decryption, both paddings ───────────────────────── */
    TEST_SUITE("RSA decryption");

    {
        NCRYPT_KEY_HANDLE hDec = 0;
        P11_CONTEXT      *pCtx = P11_GetContext();
        BYTE   abPlain[32];
        BYTE   abCipher[512];
        BYTE   abBack[512];
        DWORD  cbBack = 0;
        DWORD  i;

        for (i = 0; i < sizeof(abPlain); i++) abPlain[i] = (BYTE)(0xE0 ^ i);

        {
            NCRYPT_KEY_HANDLE hOld = 0;
            if (KSP_OpenKey(hProv, &hOld, L"phase7-dec", 0, 0) == ERROR_SUCCESS)
                KSP_DeleteKey(hProv, hOld, 0);
        }

        /* AT_KEYEXCHANGE, so the public half carries CKA_ENCRYPT and the
         * token can produce its own ciphertext — no second crypto library
         * in the test, and the bytes under test come from the same
         * implementation that must undo them. */
        ss = CreateAndFinalize(hProv, &hDec, ALG_RSA, L"phase7-dec",
                                    AT_KEYEXCHANGE, 0);
        ASSERT_OK("RSA key-exchange key generated", ss);

        /* ---- PKCS#1 v1.5 ---- */
        {
            KSP_KEY          *pDec = (KSP_KEY *)(ULONG_PTR)hDec;
            CK_SESSION_HANDLE hSess = CK_INVALID_HANDLE;
            CK_MECHANISM      mech = { CKM_RSA_PKCS, NULL, 0 };
            CK_ULONG          cbCipher = sizeof(abCipher);
            CK_RV             rv = CKR_GENERAL_ERROR;

            if (P11_AcquireSession(P11_SCOPE_USER, &hSess) == ERROR_SUCCESS) {
                rv = pCtx->pFunctionList->C_EncryptInit(hSess, &mech,
                                                        pDec->hPubKey);
                if (rv == CKR_OK)
                    rv = pCtx->pFunctionList->C_Encrypt(hSess, abPlain,
                            (CK_ULONG)sizeof(abPlain), abCipher, &cbCipher);
                P11_ReleaseSession(hSess);
            }
            ASSERT_EQ("Token encrypted with PKCS#1 v1.5",
                      (DWORD)rv, (DWORD)CKR_OK);

            if (rv == CKR_OK) {
                cbBack = 0;
                ss = KSP_Decrypt(hProv, hDec, abCipher, (DWORD)cbCipher, NULL,
                                 abBack, sizeof(abBack), &cbBack,
                                 NCRYPT_PAD_PKCS1_FLAG);
                ASSERT_OK("PKCS#1 decryption through the KSP", ss);
                ASSERT_EQ("plaintext length restored", cbBack,
                          (DWORD)sizeof(abPlain));
                ASSERT("and the plaintext round-trips",
                       memcmp(abBack, abPlain, sizeof(abPlain)) == 0);
            }
        }

        /* ---- OAEP, SHA-256 ---- */
        {
            KSP_KEY          *pDec = (KSP_KEY *)(ULONG_PTR)hDec;
            CK_SESSION_HANDLE hSess = CK_INVALID_HANDLE;
            CK_RSA_PKCS_OAEP_PARAMS oaep;
            CK_MECHANISM      mech;
            CK_ULONG          cbCipher = sizeof(abCipher);
            CK_RV             rv = CKR_GENERAL_ERROR;
            BCRYPT_OAEP_PADDING_INFO oaepInfo;

            memset(&oaep, 0, sizeof(oaep));
            oaep.hashAlg    = CKM_SHA256;
            oaep.mgf        = CKG_MGF1_SHA256;
            oaep.source     = 0;
            oaep.pSourceData = NULL;
            oaep.ulSourceDataLen = 0;

            mech.mechanism      = CKM_RSA_PKCS_OAEP;
            mech.pParameter     = &oaep;
            mech.ulParameterLen = sizeof(oaep);

            if (P11_AcquireSession(P11_SCOPE_USER, &hSess) == ERROR_SUCCESS) {
                rv = pCtx->pFunctionList->C_EncryptInit(hSess, &mech,
                                                        pDec->hPubKey);
                if (rv == CKR_OK)
                    rv = pCtx->pFunctionList->C_Encrypt(hSess, abPlain,
                            (CK_ULONG)sizeof(abPlain), abCipher, &cbCipher);
                P11_ReleaseSession(hSess);
            }
            ASSERT_EQ("Token encrypted with OAEP-SHA256",
                      (DWORD)rv, (DWORD)CKR_OK);

            if (rv == CKR_OK) {
                oaepInfo.pszAlgId = BCRYPT_SHA256_ALGORITHM;
                oaepInfo.pbLabel  = NULL;
                oaepInfo.cbLabel  = 0;

                cbBack = 0;
                ss = KSP_Decrypt(hProv, hDec, abCipher, (DWORD)cbCipher,
                                 &oaepInfo, abBack, sizeof(abBack), &cbBack,
                                 NCRYPT_PAD_OAEP_FLAG);
                ASSERT_OK("OAEP decryption through the KSP", ss);
                ASSERT_EQ("plaintext length restored", cbBack,
                          (DWORD)sizeof(abPlain));
                ASSERT("and the plaintext round-trips",
                       memcmp(abBack, abPlain, sizeof(abPlain)) == 0);
            }
        }

        ss = KSP_DeleteKey(hProv, hDec, 0);
        ASSERT_OK("Key-exchange key deleted", ss);
    }

    /* ── Suite 16 : RSA-PSS signing ─────────────────────────────────────── */
    TEST_SUITE("RSA-PSS");

    {
        NCRYPT_KEY_HANDLE hPss = 0;
        BCRYPT_PSS_PADDING_INFO pssInfo;
        BYTE  abHash[32];
        BYTE  abSig[512];
        DWORD cbSig = 0;

        memset(abHash, 0x2B, sizeof(abHash));
        pssInfo.pszAlgId = BCRYPT_SHA256_ALGORITHM;
        pssInfo.cbSalt   = 32;

        {
            NCRYPT_KEY_HANDLE hOld = 0;
            if (KSP_OpenKey(hProv, &hOld, L"phase7-pss", 0, 0) == ERROR_SUCCESS)
                KSP_DeleteKey(hProv, hOld, 0);
        }

        ss = CreateAndFinalize(hProv, &hPss, ALG_RSA, L"phase7-pss", 0, 0);
        ASSERT_OK("RSA signing key generated", ss);

        cbSig = 0;
        ss = KSP_SignHash(hProv, hPss, &pssInfo, abHash, sizeof(abHash),
                          abSig, sizeof(abSig), &cbSig, NCRYPT_PAD_PSS_FLAG);
        ASSERT_OK("PSS signature produced by the token", ss);
        ASSERT_EQ("and is the modulus length", cbSig, 256U);

        /* PSS is randomised: two signatures over the same hash must differ,
         * which also proves the salt reached the token. */
        {
            BYTE  abSig2[512];
            DWORD cbSig2 = 0;
            ss = KSP_SignHash(hProv, hPss, &pssInfo, abHash, sizeof(abHash),
                              abSig2, sizeof(abSig2), &cbSig2,
                              NCRYPT_PAD_PSS_FLAG);
            ASSERT_OK("A second PSS signature", ss);
            ASSERT("differs from the first — PSS is randomised",
                   memcmp(abSig, abSig2, cbSig) != 0);
        }

        ss = KSP_DeleteKey(hProv, hPss, 0);
        ASSERT_OK("PSS key deleted", ss);
    }

    /* ── Suite 17 : the other AES chaining modes ────────────────────────── */
    TEST_SUITE("AES chaining modes");

    {
        NCRYPT_KEY_HANDLE hAes = 0;
        BYTE  abPlain[32];
        BYTE  abCipher[128];
        BYTE  abBack[128];
        DWORD cbCipher = 0, cbBack = 0;
        DWORD i;

        for (i = 0; i < sizeof(abPlain); i++) abPlain[i] = (BYTE)(i + 1);

        {
            NCRYPT_KEY_HANDLE hOld = 0;
            if (KSP_OpenKey(hProv, &hOld, L"phase7-modes", 0, 0) == ERROR_SUCCESS)
                KSP_DeleteKey(hProv, hOld, 0);
        }

        ss = CreateAndFinalize(hProv, &hAes, ALG_AES, L"phase7-modes",
                                    0, 0);
        ASSERT_OK("AES key generated", ss);

        /* ECB takes no IV. */
        ss = KSP_SetKeyProperty(hProv, hAes, NCRYPT_CHAINING_MODE_PROPERTY,
                                (PBYTE)BCRYPT_CHAIN_MODE_ECB,
                                (DWORD)((wcslen(BCRYPT_CHAIN_MODE_ECB) + 1)
                                        * sizeof(WCHAR)), 0);
        ASSERT_OK("ECB selected", ss);
        cbCipher = 0;
        ss = KSP_Encrypt(hProv, hAes, abPlain, sizeof(abPlain), NULL,
                         abCipher, sizeof(abCipher), &cbCipher, 0);
        ASSERT_OK("ECB encryption", ss);
        cbBack = 0;
        ss = KSP_Decrypt(hProv, hAes, abCipher, cbCipher, NULL,
                         abBack, sizeof(abBack), &cbBack, 0);
        ASSERT_OK("ECB decryption", ss);
        ASSERT("ECB round-trips", cbBack == sizeof(abPlain) &&
               memcmp(abBack, abPlain, sizeof(abPlain)) == 0);

        /* CTR — this provider's own chaining-mode name, so nothing but a
         * caller written against this KSP can reach it. */
        {
            BYTE abCtr[AES_BLOCK_SIZE];
            memset(abCtr, 0x01, sizeof(abCtr));

            ss = KSP_SetKeyProperty(hProv, hAes, NCRYPT_CHAINING_MODE_PROPERTY,
                                    (PBYTE)KSP_CHAIN_MODE_CTR,
                                    (DWORD)((wcslen(KSP_CHAIN_MODE_CTR) + 1)
                                            * sizeof(WCHAR)), 0);
            ASSERT_OK("CTR selected", ss);
            ss = KSP_SetKeyProperty(hProv, hAes, NCRYPT_INITIALIZATION_VECTOR,
                                    abCtr, sizeof(abCtr), 0);
            ASSERT_OK("counter block set", ss);

            cbCipher = 0;
            ss = KSP_Encrypt(hProv, hAes, abPlain, sizeof(abPlain), NULL,
                             abCipher, sizeof(abCipher), &cbCipher, 0);
            ASSERT_OK("CTR encryption", ss);

            ss = KSP_SetKeyProperty(hProv, hAes, NCRYPT_INITIALIZATION_VECTOR,
                                    abCtr, sizeof(abCtr), 0);
            ASSERT_OK("counter block reset", ss);
            cbBack = 0;
            ss = KSP_Decrypt(hProv, hAes, abCipher, cbCipher, NULL,
                             abBack, sizeof(abBack), &cbBack, 0);
            ASSERT_OK("CTR decryption", ss);
            ASSERT("CTR round-trips", cbBack == sizeof(abPlain) &&
                   memcmp(abBack, abPlain, sizeof(abPlain)) == 0);
        }

        /* GCM — 12-byte nonce, and the tag rides in the ciphertext. */
        {
            BYTE abNonce[12];
            memset(abNonce, 0x77, sizeof(abNonce));

            ss = KSP_SetKeyProperty(hProv, hAes, NCRYPT_CHAINING_MODE_PROPERTY,
                                    (PBYTE)BCRYPT_CHAIN_MODE_GCM,
                                    (DWORD)((wcslen(BCRYPT_CHAIN_MODE_GCM) + 1)
                                            * sizeof(WCHAR)), 0);
            ASSERT_OK("GCM selected", ss);
            ss = KSP_SetKeyProperty(hProv, hAes, NCRYPT_INITIALIZATION_VECTOR,
                                    abNonce, sizeof(abNonce), 0);
            ASSERT_OK("nonce set", ss);

            cbCipher = 0;
            ss = KSP_Encrypt(hProv, hAes, abPlain, sizeof(abPlain), NULL,
                             abCipher, sizeof(abCipher), &cbCipher, 0);
            ASSERT_OK("GCM encryption", ss);
            ASSERT("ciphertext carries the 16-byte tag",
                   cbCipher == sizeof(abPlain) + 16);

            ss = KSP_SetKeyProperty(hProv, hAes, NCRYPT_INITIALIZATION_VECTOR,
                                    abNonce, sizeof(abNonce), 0);
            ASSERT_OK("nonce reset", ss);
            cbBack = 0;
            ss = KSP_Decrypt(hProv, hAes, abCipher, cbCipher, NULL,
                             abBack, sizeof(abBack), &cbBack, 0);
            ASSERT_OK("GCM decryption", ss);
            ASSERT("GCM round-trips", cbBack == sizeof(abPlain) &&
                   memcmp(abBack, abPlain, sizeof(abPlain)) == 0);
        }

        ss = KSP_DeleteKey(hProv, hAes, 0);
        ASSERT_OK("AES key deleted", ss);
    }

    /* ── Suite 18 : the standard curve-name route ───────────────────────── */
    TEST_SUITE("Generic ECDSA plus BCRYPT_ECC_CURVE_NAME");

    {
        NCRYPT_KEY_HANDLE hGen = 0;
        BYTE  abHash[48];
        BYTE  abSig[256];
        DWORD cbSig = 0;

        memset(abHash, 0x3C, sizeof(abHash));

        {
            NCRYPT_KEY_HANDLE hOld = 0;
            if (KSP_OpenKey(hProv, &hOld, L"phase7-generic", 0, 0) == ERROR_SUCCESS)
                KSP_DeleteKey(hProv, hOld, 0);
        }

        /* How a portable application reaches a curve: the generic algorithm
         * plus a curve name, with nothing provider-specific anywhere. */
        ss = KSP_CreatePersistedKey(hProv, &hGen, BCRYPT_ECDSA_ALGORITHM,
                                    L"phase7-generic", 0,
                                    NCRYPT_PERSIST_ONLY_FLAG);
        ASSERT_OK("Generic ECDSA key created", ss);

        ss = KSP_SetKeyProperty(hProv, hGen, BCRYPT_ECC_CURVE_NAME,
                                (PBYTE)BCRYPT_ECC_CURVE_NISTP384,
                                (DWORD)((wcslen(BCRYPT_ECC_CURVE_NISTP384) + 1)
                                        * sizeof(WCHAR)), 0);
        ASSERT_OK("Curve named as nistP384", ss);

        ss = KSP_FinalizeKey(hProv, hGen, 0);
        ASSERT_OK("Finalised on the token", ss);

        cbSig = 0;
        ss = KSP_SignHash(hProv, hGen, NULL, abHash, sizeof(abHash),
                          abSig, sizeof(abSig), &cbSig, 0);
        ASSERT_OK("Signed", ss);
        ASSERT_EQ("P-384 signature is 96 bytes", cbSig, 96U);

        ss = KSP_DeleteKey(hProv, hGen, 0);
        ASSERT_OK("Generic key deleted", ss);
    }

    /* ── Suite 19 : machine and user scopes are distinct objects ────────── */
    TEST_SUITE("Machine and user key scoping");

    {
        NCRYPT_KEY_HANDLE hUser = 0, hMachine = 0, hReopen = 0;

        {
            NCRYPT_KEY_HANDLE hOld = 0;
            if (KSP_OpenKey(hProv, &hOld, L"phase7-scope", 0, 0) == ERROR_SUCCESS)
                KSP_DeleteKey(hProv, hOld, 0);
            hOld = 0;
            if (KSP_OpenKey(hProv, &hOld, L"phase7-scope", 0,
                            NCRYPT_MACHINE_KEY_FLAG) == ERROR_SUCCESS)
                KSP_DeleteKey(hProv, hOld, 0);
        }

        ss = CreateAndFinalize(hProv, &hUser, ALG_ECDSA_P256,
                                    L"phase7-scope", 0, 0);
        ASSERT_OK("User-scoped key created", ss);
        ss = CreateAndFinalize(hProv, &hMachine, ALG_ECDSA_P256,
                                    L"phase7-scope", 0,
                                    NCRYPT_MACHINE_KEY_FLAG);
        ASSERT_OK("Machine-scoped key of the SAME name created", ss);

        /* Before scoping existed these aliased each other. Both must now be
         * openable independently and be different objects on the token. */
        ss = KSP_OpenKey(hProv, &hReopen, L"phase7-scope", 0, 0);
        ASSERT_OK("The user key reopens", ss);
        if (ss == ERROR_SUCCESS) {
            KSP_KEY *pA = (KSP_KEY *)(ULONG_PTR)hReopen;
            KSP_KEY *pB = (KSP_KEY *)(ULONG_PTR)hMachine;
            ASSERT("and is not the machine key's object",
                   pA->hPrivKey != pB->hPrivKey);
            KSP_FreeKey(hProv, hReopen);
            hReopen = 0;
        }

        ss = KSP_OpenKey(hProv, &hReopen, L"phase7-scope", 0,
                         NCRYPT_MACHINE_KEY_FLAG);
        ASSERT_OK("The machine key reopens", ss);
        if (hReopen) KSP_FreeKey(hProv, hReopen);

        ss = KSP_DeleteKey(hProv, hMachine, 0);
        ASSERT_OK("Machine key deleted", ss);
        ss = KSP_DeleteKey(hProv, hUser, 0);
        ASSERT_OK("User key deleted", ss);
    }


    /* ── Suite 20 : X25519 key agreement ────────────────────────────────── */
    TEST_SUITE("X25519");

    {
        NCRYPT_KEY_HANDLE    hA = 0, hB = 0, hPeer = 0;
        NCRYPT_SECRET_HANDLE hSecret = 0;
        BYTE   abPeerBlob[512];
        DWORD  cbPeerBlob = 0;

        /* X25519 is a standard CNG curve — unlike Ed25519, which CNG names
         * nowhere — and this provider has offered it since session 4. It
         * had never met a real token, and did not work against one: it
         * generated Montgomery keys with the EDWARDS generator and
         * CKK_EC_EDWARDS. PKCS#11 3.0 gives Montgomery curves their own
         * pair. This token proves the two are separable — it implements
         * CKM_EC_MONTGOMERY_KEY_PAIR_GEN and not the Edwards one, which is
         * exactly the configuration that exposes the confusion. */
        ASSERT("The token implements the Montgomery generator",
               P11_HasMechanism(CKM_EC_MONTGOMERY_KEY_PAIR_GEN));
        /* The two generators are separate mechanisms, and a build without
         * the eddsa feature proves it by having one and not the other.
         * Once eddsa is compiled in the token has both, so what can still
         * be asserted everywhere is that the provider asks for the
         * Montgomery one — which the generation below would fail without
         * on any token that lacks the Edwards generator. */
        printf("      [token %s the Edwards generator]\n",
               P11_HasMechanism(CKM_EC_EDWARDS_KEY_PAIR_GEN)
               ? "also implements" : "does NOT implement");

        {
            NCRYPT_KEY_HANDLE hOld = 0;
            if (KSP_OpenKey(hProv, &hOld, L"phase7-x-a", 0, 0) == ERROR_SUCCESS)
                KSP_DeleteKey(hProv, hOld, 0);
            hOld = 0;
            if (KSP_OpenKey(hProv, &hOld, L"phase7-x-b", 0, 0) == ERROR_SUCCESS)
                KSP_DeleteKey(hProv, hOld, 0);
        }

        ss = CreateAndFinalize(hProv, &hA, ALG_ECDH_X25519,
                                    L"phase7-x-a", 0, 0);
        ASSERT_OK("X25519 key A generated on the token", ss);
        ss = CreateAndFinalize(hProv, &hB, ALG_ECDH_X25519,
                                    L"phase7-x-b", 0, 0);
        ASSERT_OK("X25519 key B generated on the token", ss);

        if (hA && hB) {
            NCRYPT_KEY_HANDLE    hPeerA  = 0;
            NCRYPT_SECRET_HANDLE hSecret2 = 0;
            BYTE   abOwnBlob[512];
            DWORD  cbOwnBlob = 0;
            BYTE   abZ1[64], abZ2[64];
            DWORD  cbZ1 = 0, cbZ2 = 0;

            cbPeerBlob = 0;
            ss = KSP_ExportKey(hProv, hB, 0, BCRYPT_ECCPUBLIC_BLOB, NULL,
                               abPeerBlob, sizeof(abPeerBlob), &cbPeerBlob, 0);
            ASSERT_OK("B's public key exported", ss);
            ASSERT_EQ("as an 8-byte header plus 32 raw bytes — no X9.62 point",
                      cbPeerBlob,
                      (DWORD)(sizeof(BCRYPT_ECCKEY_BLOB) + 32));

            if (ss == ERROR_SUCCESS) {
                BCRYPT_ECCKEY_BLOB *pB = (BCRYPT_ECCKEY_BLOB *)abPeerBlob;
                /* The magic is load-bearing: it is the only thing telling
                 * a 32-byte X25519 key from a 32-byte Ed25519 one. */
                ASSERT_EQ("carrying the ECDH generic magic",
                          pB->dwMagic,
                          (DWORD)BCRYPT_ECDH_PUBLIC_GENERIC_MAGIC);
                ASSERT_EQ("and cbKey = 32", pB->cbKey, 32U);

                ss = KSP_ImportKey(hProv, 0, BCRYPT_ECCPUBLIC_BLOB, NULL,
                                   &hPeer, abPeerBlob, cbPeerBlob, 0);
                ASSERT_OK("and imported as a peer", ss);
            }

            cbOwnBlob = 0;
            ss = KSP_ExportKey(hProv, hA, 0, BCRYPT_ECCPUBLIC_BLOB, NULL,
                               abOwnBlob, sizeof(abOwnBlob), &cbOwnBlob, 0);
            ASSERT_OK("A's public key exported", ss);
            if (ss == ERROR_SUCCESS) {
                ss = KSP_ImportKey(hProv, 0, BCRYPT_ECCPUBLIC_BLOB, NULL,
                                   &hPeerA, abOwnBlob, cbOwnBlob, 0);
                ASSERT_OK("and imported as a peer", ss);
            }

            if (hPeer) {
                ss = KSP_SecretAgreement(hProv, hA, hPeer, &hSecret, 0);
                ASSERT_OK("X25519 agreement A+pub(B) on the token", ss);

                if (ss == ERROR_SUCCESS) {
                    ss = KSP_DeriveKey(hProv, hSecret, BCRYPT_KDF_RAW_SECRET,
                                       NULL, abZ1, sizeof(abZ1), &cbZ1, 0);
                    ASSERT_OK("Raw Z derived", ss);
                    ASSERT_EQ("X25519 shared secret is 32 bytes", cbZ1, 32U);
                    KSP_FreeSecret(hProv, hSecret);
                }
            }

            if (hPeerA) {
                ss = KSP_SecretAgreement(hProv, hB, hPeerA, &hSecret2, 0);
                ASSERT_OK("X25519 agreement B+pub(A) on the token", ss);

                if (ss == ERROR_SUCCESS) {
                    ss = KSP_DeriveKey(hProv, hSecret2, BCRYPT_KDF_RAW_SECRET,
                                       NULL, abZ2, sizeof(abZ2), &cbZ2, 0);
                    ASSERT_OK("Raw Z derived from the other side", ss);
                    KSP_FreeSecret(hProv, hSecret2);
                }
            }

            /* The point of a key agreement. A secret that is merely
             * non-zero proves nothing — both sides must reach the SAME
             * one, and that is what a wrong curve, a mis-encoded point or
             * a truncated scalar would break. */
            ASSERT("Both sides derived the same shared secret",
                   cbZ1 == 32 && cbZ1 == cbZ2 &&
                   memcmp(abZ1, abZ2, cbZ1) == 0);
            {
                DWORD i; BOOL bZero = TRUE;
                for (i = 0; i < cbZ1; i++)
                    if (abZ1[i] != 0) { bZero = FALSE; break; }
                ASSERT("and it is not all zeroes", !bZero);
            }

            if (hPeerA) KSP_FreeKey(hProv, hPeerA);
            if (hPeer)  KSP_FreeKey(hProv, hPeer);
        }

        /* Reopen by name. Generation and use both work from the algorithm
         * the CALLER passed in; only a reopen has to recover it from the
         * token, and that path read CKA_EC_PARAMS through a chain covering
         * five of the ten curves this provider can generate. X25519 fell
         * through to a final else that named it ECDH_P384, at 384 bits. */
        if (hB) {
            NCRYPT_KEY_HANDLE hRe = 0;
            ss = KSP_OpenKey(hProv, &hRe, L"phase7-x-b", 0, 0);
            ASSERT_OK("X25519 key reopened by name", ss);
            if (ss == ERROR_SUCCESS) {
                KSP_KEY *pRe = (KSP_KEY *)(ULONG_PTR)hRe;
                ASSERT("and it comes back as X25519, not some other curve",
                       _wcsicmp(pRe->szAlgId, ALG_ECDH_X25519) == 0);
                ASSERT_EQ("with the right key size", pRe->dwKeyBitLen, 255U);
                KSP_FreeKey(hProv, hRe);
            }
        }

        if (hB) { ss = KSP_DeleteKey(hProv, hB, 0);
                  ASSERT_OK("X25519 key B deleted", ss); }
        if (hA) { ss = KSP_DeleteKey(hProv, hA, 0);
                  ASSERT_OK("X25519 key A deleted", ss); }
    }


    /* ── Suite 21 : EdDSA, on whichever side of the gate this token is ──── */
    TEST_SUITE("EdDSA");

    /* This suite deliberately tests BOTH sides of the capability probe.
     * Kryoptic's eddsa feature needs OpenSSL 3.2+, so the same source runs
     * against a token that has CKM_EDDSA and one that does not, and both
     * are real answers: with the mechanism, EdDSA must work end to end;
     * without it, the provider must refuse rather than generate a key it
     * cannot then use. A mock can be told to say either, which is exactly
     * why being told by a real token is worth more. */
    {
        BOOL bHasEddsa = P11_HasMechanism(CKM_EDDSA) &&
                         P11_HasMechanism(CKM_EC_EDWARDS_KEY_PAIR_GEN);
        struct { LPCWSTR szAlg; LPCWSTR szName; DWORD cbSig; DWORD cbPub; }
        aCurves[] = {
            { ALG_EDDSA_ED25519, L"phase7-ed25519", ED25519_SIG_SIZE,
              ED25519_PUBKEY_SIZE },
            { ALG_EDDSA_ED448,   L"phase7-ed448",   ED448_SIG_SIZE,
              ED448_PUBKEY_SIZE },
        };
        size_t i;

        printf("      [token %s CKM_EDDSA]\n",
               bHasEddsa ? "implements" : "does NOT implement");

        for (i = 0; i < sizeof(aCurves) / sizeof(aCurves[0]); i++) {
            NCRYPT_KEY_HANDLE hEd = 0;
            BYTE   abHash[64];
            BYTE   abSig[256];
            DWORD  cbSig = 0;
            DWORD  j;

            for (j = 0; j < sizeof(abHash); j++)
                abHash[j] = (BYTE)(j + 1);

            {
                NCRYPT_KEY_HANDLE hOld = 0;
                if (KSP_OpenKey(hProv, &hOld, aCurves[i].szName, 0, 0)
                        == ERROR_SUCCESS)
                    KSP_DeleteKey(hProv, hOld, 0);
            }

            ss = CreateAndFinalize(hProv, &hEd, aCurves[i].szAlg,
                                        aCurves[i].szName, 0, 0);

            if (!bHasEddsa) {
                /* The token cannot do it, so the provider must not pretend
                 * it can. Any success here is the provider handing back a
                 * key that no later operation could use. */
                ASSERT("Without CKM_EDDSA the token refuses the key",
                       ss != ERROR_SUCCESS);
                if (ss == ERROR_SUCCESS && hEd)
                    KSP_DeleteKey(hProv, hEd, 0);
                continue;
            }

            ASSERT_OK("EdDSA key generated on the token", ss);
            if (ss != ERROR_SUCCESS)
                continue;

            /* Size query first. It must not leave an operation live on the
             * pooled session — the defect step 1 found — so the signature
             * that follows is also the check that the pool is still sane. */
            cbSig = 0;
            ss = KSP_SignHash(hProv, hEd, NULL, abHash, 32,
                              NULL, 0, &cbSig, 0);
            ASSERT_OK("Signature length answered", ss);
            ASSERT_EQ("and it is the raw EdDSA signature size",
                      cbSig, aCurves[i].cbSig);

            cbSig = 0;
            ss = KSP_SignHash(hProv, hEd, NULL, abHash, 32,
                              abSig, sizeof(abSig), &cbSig, 0);
            ASSERT_OK("EdDSA signature produced by the token", ss);
            ASSERT_EQ("of exactly the raw size — no DER wrapper",
                      cbSig, aCurves[i].cbSig);

            /* EdDSA signatures are raw r||s like ECDSA's. A DER-encoded
             * signature would start 0x30; catching that here is the same
             * defect class step 1 found in ECDSA. */
            ASSERT("and it is not DER — a raw signature has no 0x30 header",
                   cbSig > 0 && abSig[0] != 0x30);

            {
                BYTE  abBlob[256];
                DWORD cbBlob = 0;
                ss = KSP_ExportKey(hProv, hEd, 0, BCRYPT_ECCPUBLIC_BLOB, NULL,
                                   abBlob, sizeof(abBlob), &cbBlob, 0);
                ASSERT_OK("EdDSA public key exported", ss);
                ASSERT_EQ("as a header plus the raw compressed point",
                          cbBlob,
                          (DWORD)(sizeof(BCRYPT_ECCKEY_BLOB) +
                                  aCurves[i].cbPub));

                if (ss == ERROR_SUCCESS) {
                    BCRYPT_ECCKEY_BLOB *pB = (BCRYPT_ECCKEY_BLOB *)abBlob;
                    NCRYPT_KEY_HANDLE   hImp = 0;

                    /* A signing curve takes the ECDSA generic magic. That
                     * is what stops a 32-byte Ed25519 key being read back
                     * as a 32-byte X25519 one. */
                    ASSERT_EQ("carrying the ECDSA generic magic",
                              pB->dwMagic,
                              (DWORD)BCRYPT_ECDSA_PUBLIC_GENERIC_MAGIC);

                    ss = KSP_ImportKey(hProv, 0, BCRYPT_ECCPUBLIC_BLOB, NULL,
                                       &hImp, abBlob, cbBlob, 0);
                    ASSERT_OK("and imported back as a public key", ss);
                    if (hImp) KSP_FreeKey(hProv, hImp);
                }
            }

            ss = KSP_DeleteKey(hProv, hEd, 0);
            ASSERT_OK("EdDSA key deleted", ss);
        }
    }


    /* ── Suite 22 : ML-DSA, on whichever side of the gate this token is ─── */
    TEST_SUITE("ML-DSA");

    /* Post-quantum signing has been implemented and gated since phase 4 and
     * had never run: SoftHSM2 2.7.0 defines the mechanisms and implements
     * none of them, so the gate never opened and the code beyond it was
     * only ever reached by a mock told to say yes. Kryoptic built with the
     * pqc feature — which needs OpenSSL 3.5 — opens it for real. */
    {
        BOOL bHasMlDsa = P11_HasMechanism(CKM_ML_DSA_KEY_PAIR_GEN) &&
                         P11_HasMechanism(CKM_ML_DSA);
        struct { LPCWSTR szAlg; LPCWSTR szName; DWORD cbSig; } aSets[] = {
            { ALG_MLDSA_44, L"phase7-mldsa44", MLDSA_44_SIG_SIZE },
            { ALG_MLDSA_65, L"phase7-mldsa65", MLDSA_65_SIG_SIZE },
            { ALG_MLDSA_87, L"phase7-mldsa87", MLDSA_87_SIG_SIZE },
        };
        size_t i;

        printf("      [token %s ML-DSA]\n",
               bHasMlDsa ? "implements" : "does NOT implement");

        for (i = 0; i < sizeof(aSets) / sizeof(aSets[0]); i++) {
            NCRYPT_KEY_HANDLE hMl = 0;
            BYTE  abHash[64];
            BYTE *pbSig = NULL;
            DWORD cbSig = 0;
            DWORD j;

            for (j = 0; j < sizeof(abHash); j++)
                abHash[j] = (BYTE)(0xA0 ^ j);

            {
                NCRYPT_KEY_HANDLE hOld = 0;
                if (KSP_OpenKey(hProv, &hOld, aSets[i].szName, 0, 0)
                        == ERROR_SUCCESS)
                    KSP_DeleteKey(hProv, hOld, 0);
            }

            ss = CreateAndFinalize(hProv, &hMl, aSets[i].szAlg,
                                        aSets[i].szName, 0, 0);

            if (!bHasMlDsa) {
                ASSERT("Without the ML-DSA mechanisms the key is refused",
                       ss != ERROR_SUCCESS);
                ASSERT_EQ("and refused as NOT SUPPORTED, not some other error",
                          ss, (SECURITY_STATUS)NTE_NOT_SUPPORTED);
                if (ss == ERROR_SUCCESS && hMl)
                    KSP_DeleteKey(hProv, hMl, 0);
                continue;
            }

            ASSERT_OK("ML-DSA key generated on the token", ss);
            if (ss != ERROR_SUCCESS)
                continue;

            /* The parameter set is the key's identity — there is no curve
             * and no modulus — so a reopen has to recover it from
             * CKA_PARAMETER_SET. Nothing read that attribute back, so an
             * ML-DSA key reopened by name had an empty algorithm. */
            {
                NCRYPT_KEY_HANDLE hRe = 0;
                ss = KSP_OpenKey(hProv, &hRe, aSets[i].szName, 0, 0);
                ASSERT_OK("ML-DSA key reopened by name", ss);
                if (ss == ERROR_SUCCESS) {
                    KSP_KEY *pRe = (KSP_KEY *)(ULONG_PTR)hRe;
                    ASSERT("and the parameter set came back intact",
                           _wcsicmp(pRe->szAlgId, aSets[i].szAlg) == 0);
                    KSP_FreeKey(hProv, hRe);
                }
            }

            cbSig = 0;
            ss = KSP_SignHash(hProv, hMl, NULL, abHash, 32,
                              NULL, 0, &cbSig, 0);
            ASSERT_OK("Signature length answered", ss);
            ASSERT_EQ("and it is this parameter set's signature size",
                      cbSig, aSets[i].cbSig);

            pbSig = (BYTE *)malloc(aSets[i].cbSig + 64);
            if (pbSig) {
                cbSig = 0;
                ss = KSP_SignHash(hProv, hMl, NULL, abHash, 32,
                                  pbSig, aSets[i].cbSig + 64, &cbSig, 0);
                ASSERT_OK("ML-DSA signature produced by the token", ss);
                ASSERT_EQ("of exactly the expected size",
                          cbSig, aSets[i].cbSig);
                free(pbSig);
            }

            /* Export stays refused on purpose. The CNG post-quantum blob
             * layout lives in a Windows SDK header not available in this
             * workspace, and a guessed layout would pass every test here
             * and fail only on Windows — which is exactly how the
             * BCRYPT_SHA224_ALGORITHM mistake happened. Having a real PQC
             * token does not change that; the missing piece is a Windows
             * header, not a backend. */
            {
                BYTE  abBlob[4096];
                DWORD cbBlob = 0;
                ss = KSP_ExportKey(hProv, hMl, 0, BCRYPT_ECCPUBLIC_BLOB, NULL,
                                   abBlob, sizeof(abBlob), &cbBlob, 0);
                ASSERT("ML-DSA public key export is still refused",
                       ss != ERROR_SUCCESS);
            }

            ss = KSP_DeleteKey(hProv, hMl, 0);
            ASSERT_OK("ML-DSA key deleted", ss);
        }
    }


    /* ── Suite 23 : the three mechanisms SoftHSM2 cannot do ─────────────── */
    TEST_SUITE("Raw RSA, AES-CCM, AES-CFB");

    /* All three were recorded in the feature matrix as "blocked by the
     * backend, not the KSP". That stopped being true when the capability
     * probe landed in phase 4: the mechanism can be wired and gated, dark
     * on a token without it and live on one with it. This token has all
     * three, so for the first time they can be verified rather than
     * written blind — which is how this project accumulated code that only
     * worked against its own assumptions. */
    {
        BOOL bRawRsa = P11_HasMechanism(CKM_RSA_X_509);
        BOOL bCcm    = P11_HasMechanism(CKM_AES_CCM);
        BOOL bCfb8   = P11_HasMechanism(CKM_AES_CFB8);
        BOOL bCfb128 = P11_HasMechanism(CKM_AES_CFB128);

        printf("      [token: raw RSA %s, CCM %s, CFB8 %s, CFB128 %s]\n",
               bRawRsa ? "yes" : "no", bCcm ? "yes" : "no",
               bCfb8 ? "yes" : "no", bCfb128 ? "yes" : "no");

        /* ── Raw RSA ─────────────────────────────────────────────────── */
        {
            NCRYPT_KEY_HANDLE hRsa = 0;
            NCRYPT_KEY_HANDLE hOld = 0;

            if (KSP_OpenKey(hProv, &hOld, L"phase6-rawrsa", 0, 0)
                    == ERROR_SUCCESS)
                KSP_DeleteKey(hProv, hOld, 0);

            ss = CreateAndFinalize(hProv, &hRsa, ALG_RSA,
                                        L"phase6-rawrsa", AT_KEYEXCHANGE, 0);
            ASSERT_OK("RSA key for raw operations", ss);

            if (ss == ERROR_SUCCESS) {
                /* Raw RSA takes a full modulus-width input. A shorter one
                 * is not padded — there is no padding — so the test feeds
                 * exactly 256 bytes with the top byte small enough to keep
                 * the value below the modulus. */
                BYTE  abIn[256];
                BYTE  abOut[512];
                DWORD cbOut = 0;
                DWORD i;

                abIn[0] = 0x00;
                for (i = 1; i < sizeof(abIn); i++)
                    abIn[i] = (BYTE)(i * 3 + 1);

                cbOut = 0;
                ss = KSP_Decrypt(hProv, hRsa, abIn, sizeof(abIn), NULL,
                                 abOut, sizeof(abOut), &cbOut,
                                 NCRYPT_NO_PADDING_FLAG);

                if (bRawRsa) {
                    ASSERT_OK("Raw RSA (CKM_RSA_X_509) accepted", ss);
                    ASSERT("and returns a modulus-wide result",
                           ss != ERROR_SUCCESS || cbOut == sizeof(abIn));
                } else {
                    ASSERT_EQ("Without CKM_RSA_X_509 raw RSA is refused",
                              ss, (SECURITY_STATUS)NTE_NOT_SUPPORTED);
                }

                KSP_DeleteKey(hProv, hRsa, 0);
            }
        }

        /* ── AES-CCM and AES-CFB ─────────────────────────────────────── */
        {
            NCRYPT_KEY_HANDLE hAes = 0;
            NCRYPT_KEY_HANDLE hOld = 0;
            BYTE  abPlain[32];
            BYTE  abCipher[128];
            BYTE  abBack[128];
            DWORD cbCipher = 0, cbBack = 0;
            DWORD i;

            for (i = 0; i < sizeof(abPlain); i++)
                abPlain[i] = (BYTE)(i ^ 0x5A);

            if (KSP_OpenKey(hProv, &hOld, L"phase6-modes", 0, 0)
                    == ERROR_SUCCESS)
                KSP_DeleteKey(hProv, hOld, 0);

            ss = CreateAndFinalize(hProv, &hAes, ALG_AES,
                                        L"phase6-modes", 0, 0);
            ASSERT_OK("AES key for CCM and CFB", ss);

            if (ss == ERROR_SUCCESS) {
                /* CCM — the nonce, AAD and tag arrive through
                 * BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO, which is the
                 * standard CNG route and the one this provider did not
                 * read until now. */
                BYTE abNonce[12];
                BYTE abAad[16];
                BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;

                memset(abNonce, 0xA5, sizeof(abNonce));
                memset(abAad,   0x3C, sizeof(abAad));

                memset(&info, 0, sizeof(info));
                info.cbSize        = sizeof(info);
                info.dwInfoVersion = BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO_VERSION;
                info.pbNonce       = abNonce;
                info.cbNonce       = sizeof(abNonce);
                info.pbAuthData    = abAad;
                info.cbAuthData    = sizeof(abAad);
                info.cbTag         = 16;

                ss = KSP_SetKeyProperty(hProv, hAes,
                        NCRYPT_CHAINING_MODE_PROPERTY,
                        (PBYTE)BCRYPT_CHAIN_MODE_CCM,
                        (DWORD)((wcslen(BCRYPT_CHAIN_MODE_CCM) + 1)
                                * sizeof(WCHAR)), 0);
                ASSERT_OK("CCM selected", ss);

                cbCipher = 0;
                ss = KSP_Encrypt(hProv, hAes, abPlain, sizeof(abPlain),
                                 &info, abCipher, sizeof(abCipher),
                                 &cbCipher, 0);

                if (bCcm) {
                    ASSERT_OK("CCM encryption", ss);
                    ASSERT("and the ciphertext carries the 16-byte tag",
                           ss != ERROR_SUCCESS ||
                           cbCipher == sizeof(abPlain) + 16);

                    if (ss == ERROR_SUCCESS) {
                        cbBack = 0;
                        ss = KSP_Decrypt(hProv, hAes, abCipher, cbCipher,
                                         &info, abBack, sizeof(abBack),
                                         &cbBack, 0);
                        ASSERT_OK("CCM decryption", ss);
                        ASSERT("CCM round-trips",
                               cbBack == sizeof(abPlain) &&
                               memcmp(abBack, abPlain,
                                      sizeof(abPlain)) == 0);
                    }

                    /* The AAD is authenticated, not encrypted: changing it
                     * must break the tag. Without this the AAD could be
                     * ignored entirely and every assertion above would
                     * still pass. */
                    if (ss == ERROR_SUCCESS) {
                        BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO bad = info;
                        BYTE abOther[16];
                        memset(abOther, 0x77, sizeof(abOther));
                        bad.pbAuthData = abOther;

                        cbBack = 0;
                        ss = KSP_Decrypt(hProv, hAes, abCipher, cbCipher,
                                         &bad, abBack, sizeof(abBack),
                                         &cbBack, 0);
                        ASSERT("Tampering with the AAD fails the tag",
                               ss != ERROR_SUCCESS);
                    }
                } else {
                    ASSERT_EQ("Without CKM_AES_CCM the mode is refused",
                              ss, (SECURITY_STATUS)NTE_NOT_SUPPORTED);
                }

                /* CFB — the default feedback size is 8-bit, NOT the full
                 * block. Microsoft's MessageBlockLength documentation:
                 * "By default, this property is set to 1 for 8-bit CFB."
                 * The feature matrix said this gap needed CKM_AES_CFB128,
                 * which is the mechanism a caller reaches only by setting
                 * the property. */
                {
                    BYTE  abIv[AES_BLOCK_SIZE];
                    DWORD dwBlock;

                    memset(abIv, 0x11, sizeof(abIv));

                    ss = KSP_SetKeyProperty(hProv, hAes,
                            NCRYPT_CHAINING_MODE_PROPERTY,
                            (PBYTE)BCRYPT_CHAIN_MODE_CFB,
                            (DWORD)((wcslen(BCRYPT_CHAIN_MODE_CFB) + 1)
                                    * sizeof(WCHAR)), 0);
                    ASSERT_OK("CFB selected", ss);
                    ss = KSP_SetKeyProperty(hProv, hAes,
                            NCRYPT_INITIALIZATION_VECTOR,
                            abIv, sizeof(abIv), 0);
                    ASSERT_OK("CFB IV set", ss);

                    /* Unset MessageBlockLength must read back as 1. */
                    dwBlock = 0;
                    cbBack = 0;
                    ss = KSP_GetKeyProperty(hProv, hAes,
                            BCRYPT_MESSAGE_BLOCK_LENGTH,
                            (PBYTE)&dwBlock, sizeof(dwBlock), &cbBack, 0);
                    ASSERT_OK("MessageBlockLength readable", ss);
                    ASSERT_EQ("and defaults to 1 — 8-bit CFB, per CNG",
                              dwBlock, 1U);

                    cbCipher = 0;
                    ss = KSP_Encrypt(hProv, hAes, abPlain, sizeof(abPlain),
                                     NULL, abCipher, sizeof(abCipher),
                                     &cbCipher, 0);
                    if (bCfb8) {
                        ASSERT_OK("CFB8 encryption (the default)", ss);
                        ASSERT("and a stream mode adds no length",
                               ss != ERROR_SUCCESS ||
                               cbCipher == sizeof(abPlain));

                        if (ss == ERROR_SUCCESS) {
                            ss = KSP_SetKeyProperty(hProv, hAes,
                                    NCRYPT_INITIALIZATION_VECTOR,
                                    abIv, sizeof(abIv), 0);
                            ASSERT_OK("CFB IV reset", ss);
                            cbBack = 0;
                            ss = KSP_Decrypt(hProv, hAes, abCipher,
                                             cbCipher, NULL, abBack,
                                             sizeof(abBack), &cbBack, 0);
                            ASSERT_OK("CFB8 decryption", ss);
                            ASSERT("CFB8 round-trips",
                                   cbBack == sizeof(abPlain) &&
                                   memcmp(abBack, abPlain,
                                          sizeof(abPlain)) == 0);
                        }
                    } else {
                        ASSERT_EQ("Without CKM_AES_CFB8 the mode is refused",
                                  ss, (SECURITY_STATUS)NTE_NOT_SUPPORTED);
                    }

                    /* Full-block CFB, selected explicitly. It must produce
                     * DIFFERENT ciphertext from CFB8 over the same input —
                     * otherwise the property is being ignored and both
                     * paths are silently the same mechanism. */
                    if (bCfb8 && bCfb128 && cbCipher == sizeof(abPlain)) {
                        BYTE  abCipher128[128];
                        DWORD cbCipher128 = 0;

                        dwBlock = AES_BLOCK_SIZE;
                        ss = KSP_SetKeyProperty(hProv, hAes,
                                BCRYPT_MESSAGE_BLOCK_LENGTH,
                                (PBYTE)&dwBlock, sizeof(dwBlock), 0);
                        ASSERT_OK("MessageBlockLength set to the block size",
                                  ss);
                        ss = KSP_SetKeyProperty(hProv, hAes,
                                NCRYPT_INITIALIZATION_VECTOR,
                                abIv, sizeof(abIv), 0);
                        ASSERT_OK("CFB IV reset", ss);

                        ss = KSP_Encrypt(hProv, hAes, abPlain,
                                         sizeof(abPlain), NULL,
                                         abCipher128, sizeof(abCipher128),
                                         &cbCipher128, 0);
                        ASSERT_OK("CFB128 encryption", ss);
                        ASSERT("Full-block CFB differs from 8-bit CFB — the "
                               "feedback size is not being ignored",
                               ss != ERROR_SUCCESS ||
                               cbCipher128 != cbCipher ||
                               memcmp(abCipher128, abCipher,
                                      cbCipher128) != 0);

                        /* 64-bit feedback: the third size CNG can express,
                         * and the one that used to be refused.
                         *
                         * Its ciphertext must differ from BOTH the others.
                         * One comparison would not do: a provider that
                         * mapped 8 bytes to CFB128 would pass a test that
                         * only checked it against CFB8, and one that mapped
                         * it to CFB8 would pass a test that only checked it
                         * against CFB128. */
                        if (P11_HasMechanism(CKM_AES_CFB64)) {
                            BYTE  abCipher64[128];
                            DWORD cbCipher64 = 0;

                            dwBlock = 8;
                            ss = KSP_SetKeyProperty(hProv, hAes,
                                    BCRYPT_MESSAGE_BLOCK_LENGTH,
                                    (PBYTE)&dwBlock, sizeof(dwBlock), 0);
                            ASSERT_OK("MessageBlockLength set to 8", ss);
                            ss = KSP_SetKeyProperty(hProv, hAes,
                                    NCRYPT_INITIALIZATION_VECTOR,
                                    abIv, sizeof(abIv), 0);
                            ASSERT_OK("CFB IV reset", ss);

                            ss = KSP_Encrypt(hProv, hAes, abPlain,
                                             sizeof(abPlain), NULL,
                                             abCipher64, sizeof(abCipher64),
                                             &cbCipher64, 0);
                            ASSERT_OK("CFB64 encryption", ss);
                            ASSERT("64-bit feedback differs from 8-bit",
                                   ss != ERROR_SUCCESS ||
                                   cbCipher64 != cbCipher ||
                                   memcmp(abCipher64, abCipher,
                                          cbCipher64) != 0);
                            ASSERT("and from full-block",
                                   ss != ERROR_SUCCESS ||
                                   cbCipher64 != cbCipher128 ||
                                   memcmp(abCipher64, abCipher128,
                                          cbCipher64) != 0);
                        }
                    }

                    /* 4 bytes: a size CNG permits and PKCS#11 names no
                     * mechanism for. Refused rather than rounded to a
                     * different cipher. (1, 8 and 16 are all mapped.) */
                    dwBlock = 4;
                    ss = KSP_SetKeyProperty(hProv, hAes,
                            BCRYPT_MESSAGE_BLOCK_LENGTH,
                            (PBYTE)&dwBlock, sizeof(dwBlock), 0);
                    ASSERT_EQ("A feedback size with no PKCS#11 mechanism "
                              "is refused",
                              ss, (SECURITY_STATUS)NTE_NOT_SUPPORTED);
                }

                /* AuthTagLength reports a RANGE and is not a setter. It
                 * used to be misused to carry the AAD. */
                {
                    BCRYPT_AUTH_TAG_LENGTHS_STRUCT tags;
                    DWORD cb = 0;
                    BYTE  abJunk[4] = { 1, 2, 3, 4 };

                    ss = KSP_SetKeyProperty(hProv, hAes,
                            NCRYPT_AUTH_TAG_LENGTH, abJunk,
                            sizeof(abJunk), 0);
                    ASSERT_EQ("Setting AuthTagLength is refused — it is a "
                              "read-only algorithm property",
                              ss, (SECURITY_STATUS)NTE_NOT_SUPPORTED);

                    ss = KSP_SetKeyProperty(hProv, hAes,
                            NCRYPT_CHAINING_MODE_PROPERTY,
                            (PBYTE)BCRYPT_CHAIN_MODE_GCM,
                            (DWORD)((wcslen(BCRYPT_CHAIN_MODE_GCM) + 1)
                                    * sizeof(WCHAR)), 0);
                    ASSERT_OK("GCM selected", ss);

                    memset(&tags, 0, sizeof(tags));
                    ss = KSP_GetKeyProperty(hProv, hAes,
                            NCRYPT_AUTH_TAG_LENGTH, (PBYTE)&tags,
                            sizeof(tags), &cb, 0);
                    ASSERT_OK("AuthTagLength reads back as a range", ss);
                    ASSERT_EQ("of the documented struct size",
                              cb, (DWORD)sizeof(tags));
                    ASSERT("with a sane GCM range",
                           tags.dwMinLength <= tags.dwMaxLength &&
                           tags.dwMaxLength == 16);
                }

                KSP_DeleteKey(hProv, hAes, 0);
            }
        }
    }


    /* ── Suite 24 : verification on the token ───────────────────────────── */
    TEST_SUITE("KSP_VerifySignature");

    /* The slot was a stub until now. Against a real token the test that
     * matters is the round trip: sign, verify, then change one bit and
     * require the verdict to flip. A verifier that always returns success
     * passes every check except the last one. */
    {
        struct { LPCWSTR szAlg; LPCWSTR szName; DWORD dwFlags; } aCases[] = {
            { ALG_RSA,        L"phase8-vrfy-rsa",   NCRYPT_PAD_PKCS1_FLAG },
            { ALG_ECDSA_P256, L"phase8-vrfy-ec",    0 },
        };
        size_t i;

        for (i = 0; i < sizeof(aCases) / sizeof(aCases[0]); i++) {
            NCRYPT_KEY_HANDLE hK = 0, hOld = 0;
            BYTE  abHash[32];
            BYTE  abSig[512];
            DWORD cbSig = 0;
            DWORD j;

            for (j = 0; j < sizeof(abHash); j++)
                abHash[j] = (BYTE)(j * 5 + 3);

            if (KSP_OpenKey(hProv, &hOld, aCases[i].szName, 0, 0)
                    == ERROR_SUCCESS)
                KSP_DeleteKey(hProv, hOld, 0);

            ss = CreateAndFinalize(hProv, &hK, aCases[i].szAlg,
                                        aCases[i].szName, AT_SIGNATURE, 0);
            ASSERT_OK("Key generated for verification", ss);
            if (ss != ERROR_SUCCESS)
                continue;

            cbSig = 0;
            ss = KSP_SignHash(hProv, hK, NULL, abHash, sizeof(abHash),
                              abSig, sizeof(abSig), &cbSig,
                              aCases[i].dwFlags);
            ASSERT_OK("Signed", ss);

            if (ss == ERROR_SUCCESS) {
                ss = KSP_VerifySignature(hProv, hK, NULL,
                                         abHash, sizeof(abHash),
                                         abSig, cbSig, aCases[i].dwFlags);
                ASSERT_OK("and the token verifies its own signature", ss);

                /* Flip one bit of the signature. */
                abSig[cbSig / 2] ^= 0x01;
                ss = KSP_VerifySignature(hProv, hK, NULL,
                                         abHash, sizeof(abHash),
                                         abSig, cbSig, aCases[i].dwFlags);
                ASSERT("A corrupted signature is rejected",
                       ss != ERROR_SUCCESS);
                abSig[cbSig / 2] ^= 0x01;

                /* Change the hash instead. Both must fail, and for the
                 * same reason: the pair no longer matches. */
                abHash[0] ^= 0xFF;
                ss = KSP_VerifySignature(hProv, hK, NULL,
                                         abHash, sizeof(abHash),
                                         abSig, cbSig, aCases[i].dwFlags);
                ASSERT("A different hash is rejected", ss != ERROR_SUCCESS);
                abHash[0] ^= 0xFF;

                /* And the untouched pair still verifies, so the rejections
                 * above were about the tampering and not about the key
                 * having been left in a bad state. */
                ss = KSP_VerifySignature(hProv, hK, NULL,
                                         abHash, sizeof(abHash),
                                         abSig, cbSig, aCases[i].dwFlags);
                ASSERT_OK("and the original pair still verifies", ss);
            }

            ss = KSP_DeleteKey(hProv, hK, 0);
            ASSERT_OK("Verification key deleted", ss);
        }
    }


    /* ── Suite 25 : export policy, enforced by the token ────────────────── */
    TEST_SUITE("NCRYPT_EXPORT_POLICY_PROPERTY");

    /* The unit suite asserts which attributes the provider PUTS in the
     * template. Only the token can say whether those attributes actually
     * buy what they are supposed to buy, and this is the assertion the
     * mock cannot make: it would agree with whatever the template said. */
    {
        struct {
            DWORD       dwPolicy;
            LPCWSTR     szName;
            BOOL        bWrapShouldWork;
            BOOL        bPlainShouldWork;
            const char *szWhat;
        } aCases[] = {
            { 0,
              L"phase9-sealed",  FALSE, FALSE, "default (sealed)" },
            { NCRYPT_ALLOW_EXPORT_FLAG,
              L"phase9-wrap",    TRUE,  FALSE, "ALLOW_EXPORT" },
            { NCRYPT_ALLOW_PLAINTEXT_EXPORT_FLAG,
              L"phase9-plain",   TRUE,  TRUE,  "ALLOW_PLAINTEXT_EXPORT" },
        };
        size_t i;
        NCRYPT_KEY_HANDLE hKek = 0;

        /* A KEK to wrap with. It never needs to leave, so it keeps the
         * default policy. */
        {
            NCRYPT_KEY_HANDLE hOld = 0;
            if (KSP_OpenKey(hProv, &hOld, L"phase9-kek", 0, 0) == ERROR_SUCCESS)
                KSP_DeleteKey(hProv, hOld, 0);
        }
        ss = CreateAndFinalize(hProv, &hKek, ALG_AES, L"phase9-kek", 0, 0);
        ASSERT_OK("KEK generated", ss);

        for (i = 0; i < sizeof(aCases) / sizeof(aCases[0]); i++) {
            NCRYPT_KEY_HANDLE hKey = 0, hOld = 0;
            DWORD  dwBits = 256;
            BYTE   abBlob[512];
            DWORD  cbBlob = 0;
            SECURITY_STATUS ssWrap, ssPlain;

            printf("      [%s]\n", aCases[i].szWhat);

            if (KSP_OpenKey(hProv, &hOld, aCases[i].szName, 0, 0)
                    == ERROR_SUCCESS)
                KSP_DeleteKey(hProv, hOld, 0);

            ss = KSP_CreatePersistedKey(hProv, &hKey, ALG_AES,
                                        aCases[i].szName, 0,
                                        NCRYPT_PERSIST_ONLY_FLAG);
            ASSERT_OK("Deferred AES key created", ss);
            if (ss != ERROR_SUCCESS)
                continue;

            if (aCases[i].dwPolicy) {
                ss = KSP_SetKeyProperty(hProv, hKey,
                        NCRYPT_EXPORT_POLICY_PROPERTY,
                        (PBYTE)&aCases[i].dwPolicy,
                        sizeof(aCases[i].dwPolicy), 0);
                ASSERT_OK("Export policy set before finalize", ss);
            }
            (void)KSP_SetKeyProperty(hProv, hKey, NCRYPT_LENGTH_PROPERTY,
                                     (PBYTE)&dwBits, sizeof(dwBits), 0);

            ss = KSP_FinalizeKey(hProv, hKey, 0);
            ASSERT_OK("Key generated on the token", ss);
            if (ss != ERROR_SUCCESS) { KSP_FreeKey(hProv, hKey); continue; }

            /* Wrapped export — gated by CKA_EXTRACTABLE. */
            cbBlob = 0;
            ssWrap = KSP_ExportKey(hProv, hKey, hKek,
                                   BCRYPT_AES_WRAP_KEY_BLOB, NULL,
                                   abBlob, sizeof(abBlob), &cbBlob, 0);
            if (aCases[i].bWrapShouldWork) {
                ASSERT_OK("the token permits wrapped export", ssWrap);
                ASSERT("and returns a wrapped blob",
                       ssWrap != ERROR_SUCCESS || cbBlob > 0);
            } else {
                ASSERT("the token refuses wrapped export",
                       ssWrap != ERROR_SUCCESS);
            }

            /* Plaintext export — gated by CKA_SENSITIVE, which is a
             * DIFFERENT attribute. This is the pair that must not be
             * collapsed: the ALLOW_EXPORT case above wraps and must still
             * fail here. */
            cbBlob = 0;
            ssPlain = KSP_ExportKey(hProv, hKey, 0, BCRYPT_KEY_DATA_BLOB,
                                    NULL, abBlob, sizeof(abBlob), &cbBlob, 0);
            if (aCases[i].bPlainShouldWork) {
                ASSERT_OK("the token permits plaintext export", ssPlain);
                if (ssPlain == ERROR_SUCCESS) {
                    BCRYPT_KEY_DATA_BLOB_HEADER *pHdr =
                        (BCRYPT_KEY_DATA_BLOB_HEADER *)abBlob;
                    ASSERT_EQ("with the CNG blob magic", pHdr->dwMagic,
                              (DWORD)BCRYPT_KEY_DATA_BLOB_MAGIC);
                    ASSERT_EQ("and 32 bytes of AES-256 key",
                              pHdr->cbKeyData, 32U);
                    ASSERT_EQ("so the blob is header plus key", cbBlob,
                              (DWORD)(sizeof(BCRYPT_KEY_DATA_BLOB_HEADER) + 32));
                }
            } else {
                ASSERT("the token refuses plaintext export",
                       ssPlain != ERROR_SUCCESS);
            }

            ss = KSP_DeleteKey(hProv, hKey, 0);
            ASSERT_OK("Key deleted", ss);
        }

        if (hKek) KSP_DeleteKey(hProv, hKek, 0);
    }

    /* ── Suite 25b : key names at the length limit ───────────────────────
     *
     * An unchecked name once reached wcscpy_s, which on Windows terminates
     * the host. The provider now refuses a name whose scoped UTF-8 label
     * would not fit 255 bytes; this checks that the longest name it DOES
     * accept is one a real token stores and finds again, and that the
     * refusal happens without touching the token. */
    TEST_SUITE("Key names at the length limit");
    {
        static WCHAR wszName[300];
        NCRYPT_KEY_HANDLE h = 0;
        int i;

        for (i = 0; i < 253; i++) wszName[i] = (WCHAR)(L'a' + i % 26);
        wszName[253] = L'\0';
        { NCRYPT_KEY_HANDLE hOld = 0;
          if (KSP_OpenKey(hProv, &hOld, wszName, AT_SIGNATURE, 0)
                  == ERROR_SUCCESS)
              KSP_DeleteKey(hProv, hOld, 0); }

        ASSERT_OK("a 253-character name is created on the token",
            CreateAndFinalize(hProv, &h, ALG_ECDSA_P256, wszName,
                              AT_SIGNATURE, 0));
        if (h) { KSP_FreeKey(hProv, h); h = 0; }
        ASSERT_OK("and opens again by that name",
            KSP_OpenKey(hProv, &h, wszName, AT_SIGNATURE, 0));
        if (h) {
            ASSERT_OK("and deletes", KSP_DeleteKey(hProv, h, 0));
            h = 0;
        }

        for (i = 253; i < 299; i++) wszName[i] = L'z';
        wszName[299] = L'\0';
        ASSERT_EQ("a 299-character name is refused, not a crash",
            KSP_CreatePersistedKey(hProv, &h, ALG_ECDSA_P256, wszName,
                                   AT_SIGNATURE, 0),
            (SECURITY_STATUS)NTE_INVALID_PARAMETER);
        ASSERT_EQ("and so is opening it",
            KSP_OpenKey(hProv, &h, wszName, AT_SIGNATURE, 0),
            (SECURITY_STATUS)NTE_INVALID_PARAMETER);
    }

    /* ── Suite 26 : enumeration and cleanup ─────────────────────────────── */
    TEST_SUITE("EnumKeys and deletion");

    {
        NCryptKeyName *pName  = NULL;
        PVOID          pState = NULL;
        int            nFound = 0;
        BOOL           bFoundOurs = FALSE;

        while (KSP_EnumKeys(hProv, NULL, &pName, &pState, 0) == ERROR_SUCCESS
               && pName) {
            nFound++;
            if (pName->pszName && _wcsicmp(pName->pszName, L"phase7-rsa") == 0)
                bFoundOurs = TRUE;
            KSP_FreeBuffer(pName);
            pName = NULL;
        }
        if (pState) KSP_FreeBuffer(pState);

        ASSERT("Enumeration found at least one key", nFound > 0);
        ASSERT("and it found the key this suite created", bFoundOurs);
    }

    ss = KSP_DeleteKey(hProv, hKey, 0);
    ASSERT_OK("RSA key deleted from the token", ss);

    KSP_FreeProvider(hProv);
    P11_SessionPool_Finalize();
    P11_Finalize();

    TEST_REPORT();
    TEST_EXIT();
}
