/* create_finalize.h — NCryptCreatePersistedKey + NCryptFinalizeKey as one step.
 *
 * KSP_CreatePersistedKey generates nothing: CNG's contract is create, set
 * properties, finalize, and the key exists only after the last. Until
 * session 21 the provider generated at create unless the caller passed
 * NCRYPT_PERSIST_ONLY_FLAG, and many suites were written against that.
 *
 * This helper is what those suites meant: a key that exists. It is the
 * sequence every real CNG caller performs with no properties in between.
 * A failed generation frees the half-made key and leaves *phKey at 0, so
 * a test asserting on a failure sees the same handle state as before.
 *
 * Suites testing the create/finalize split itself call the two functions
 * separately and must not use this.
 *
 * Include after ksp_key.h. */
#ifndef KSP_TEST_CREATE_FINALIZE_H
#define KSP_TEST_CREATE_FINALIZE_H

static SECURITY_STATUS CreateAndFinalize(NCRYPT_PROV_HANDLE  hProvider,
                                         NCRYPT_KEY_HANDLE  *phKey,
                                         LPCWSTR             pszAlgId,
                                         LPCWSTR             pszKeyName,
                                         DWORD               dwLegacyKeySpec,
                                         DWORD               dwFlags)
{
    SECURITY_STATUS ss = KSP_CreatePersistedKey(hProvider, phKey, pszAlgId,
                                                pszKeyName, dwLegacyKeySpec,
                                                dwFlags);
    if (ss != ERROR_SUCCESS || !phKey)
        return ss;

    ss = KSP_FinalizeKey(hProvider, *phKey, 0);
    if (ss != ERROR_SUCCESS) {
        KSP_FreeKey(hProvider, *phKey);
        *phKey = 0;
    }
    return ss;
}

#endif
