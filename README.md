# Noida: a CNG Key Storage Provider over PKCS#11

A Windows **CNG Key Storage Provider (KSP)** that sends every cryptographic
operation to a **PKCS#11** token. The main goal is to let an **Active
Directory Certificate Services (AD CS)** certification authority keep its
private key on an HSM. Development targets SoftHSM2 2.7.0, and the test
suite also runs against a second, unrelated token (Kryoptic).

> **Status: prototype. Not production-ready.** The provider DLL has never
> been built or loaded on Windows (see [Known issues](#known-issues)), and
> AD CS has never run against it. Everything below is tested on Linux,
> against a mock token and against a real PKCS#11 token, through the
> provider's own entry points.

> **Made by AI.** Nearly all of the code, tests and documentation in this
> repository were written by an AI model (Anthropic's Claude), working
> under human direction through Claude Code. Most commits carry a
> `Co-Authored-By: Claude` trailer, and `CLAUDE.md` holds the working
> notes the model kept between sessions. This repository records no
> independent human security review. Review the code yourself before you
> trust it with key material.

---

## Contents

- [How it fits together](#how-it-fits-together)
- [AD CS integration](#ad-cs-integration)
- [Implemented features and algorithms](#implemented-features-and-algorithms)
- [Known issues](#known-issues)
- [Missing features](#missing-features)
- [Building and testing](#building-and-testing)
- [Repository layout](#repository-layout)

---

## How it fits together

Windows applications call `NCrypt*()`. `ncrypt.dll` loads this provider
from the registry and calls its 26-entry function table. The provider turns
each call into PKCS#11 calls on whatever module `KSP_PKCS11_LIB` points to.

```
Application (certsrv, IIS, signtool, ...)
    │  NCryptCreatePersistedKey / NCryptSignHash / ...
    ▼
ncrypt.dll ── registry: SoftHSM KSP → softhsm_ksp.dll
    │  NCRYPT_KEY_STORAGE_FUNCTION_TABLE (26 entry points)
    ▼
softhsm_ksp.dll
    ├── src/ksp/      CNG semantics: keys, properties, sign/verify,
    │                 encrypt/decrypt, key agreement, import/export
    ├── src/pkcs11/   PKCS#11 side:
    │     p11_context   LoadLibrary + C_Initialize (CKF_OS_LOCKING_OK), retried on failure
    │     p11_caps      C_GetMechanismList probe: advertise only what the token has
    │     p11_session   pool of 16 logged-in sessions per scope, semaphore-guarded
    │     p11_credential PIN from env var, NCRYPT_PIN_PROPERTY, or a DPAPI registry blob
    │     p11_utils     mechanism mapping, DER/blob encoding, attribute helpers
    └── src/common/   logging (OutputDebugString), heap helpers, constants
    │  C_GenerateKeyPair / C_Sign / C_Decrypt / C_DeriveKey / ...
    ▼
PKCS#11 v2.40+ module (SoftHSM2, a vendor HSM library, Kryoptic, ...)
```

**Design choices worth knowing:**

- **The token decides what is offered.** At start-up the provider asks the
  token which mechanisms it supports. `NCryptEnumAlgorithms` and
  `NCryptIsAlgSupported` then report only algorithms that both the
  provider maps and the token implements. A different PKCS#11 module needs
  configuration, not porting.
- **The token decides how to log in.** The provider reads
  `CK_TOKEN_INFO.flags` and supports all three PKCS#11 models: no login,
  a protected authentication path (PIN pad) with no PIN sent, or a PIN.
  There is no compiled-in default PIN; without one the provider refuses
  to start.
- **Keys stay on the token.** Every key is `CKA_TOKEN=TRUE`,
  `CKA_SENSITIVE=TRUE` and `CKA_EXTRACTABLE=FALSE`, unless
  `NCRYPT_EXPORT_POLICY_PROPERTY` is set before `NCryptFinalizeKey`.
- **Machine and user scope.** Keys are labelled `m/` or `u/` within one
  token. That separates names but doesn't isolate them. For real
  isolation, give each scope its own token with its own PIN and session
  pool (`KSP_MACHINE_TOKEN_LABEL` / `KSP_USER_TOKEN_LABEL`). A partial or
  contradictory configuration is refused.
- **Size queries never start a token operation.** CNG calls every
  operation twice: first for the output length, then for the result. The
  length is answered from the key's metadata, so a pooled session is never
  left with an unfinished operation.

The full design is in [`softhsm_ksp/docs/`](softhsm_ksp/docs/00-index.md),
starting with [01-architecture.md](softhsm_ksp/docs/01-architecture.md).

---

## AD CS integration

AD CS is the use case this project is built for. The full assessment, with
the evidence behind each line, is
[docs/16-adcs-readiness.md](softhsm_ksp/docs/16-adcs-readiness.md).

### What a CA needs, and where it stands

| What `certsrv` needs | State |
|---|---|
| Registration as a key storage provider | `tools/register_ksp.ps1` (BCrypt registration APIs plus algorithm publication). **Parsed and compiled, never run on Windows** |
| Machine-scoped RSA or ECDSA CA key | Implemented. `NCRYPT_MACHINE_KEY_FLAG` |
| Key size chosen in the setup wizard | Implemented. `NCRYPT_LENGTHS_PROPERTY` reports the allowed range, and generation waits for `NCryptFinalizeKey`, so the chosen length takes effect |
| Signing that relying parties accept | Implemented. RSA PKCS#1 v1.5 with a proper DigestInfo (SHA-1/224/256/384/512), RSA-PSS, ECDSA P-256/384/521. Checked by the token's own verifier |
| Opening the CA key by container name | Implemented, including after a restart |
| Storing the CA certificate with its key | Implemented. `NCRYPT_CERTIFICATE_PROPERTY`, kept on the token beside the key |
| Renewal under the same container name | Implemented. `NTE_EXISTS` unless `NCRYPT_OVERWRITE_KEY_FLAG` is passed; the old key is destroyed only after the new one exists |
| User-scope callers kept away from the CA key | Implemented, tested against a real token |
| Unattended start (no PIN prompt) | Implemented. PIN from a DPAPI-protected registry value (`tools/set_ksp_pin.ps1`) or a PIN-pad token. **The DPAPI path has not been run on Windows** |
| Many threads at once | Tested: 32 threads over the 16-session pool, values checked byte for byte, under ThreadSanitizer |
| Access control on the CA key | **Missing.** `NCRYPT_SECURITY_DESCR_PROPERTY` isn't implemented, and PKCS#11 has no ACL model |
| A signed DLL | **Missing.** `tools/sign_ksp.ps1` is ready; it needs a purchased code-signing certificate |

`tests/linux/test_adcs_lifecycle.c` runs the sequence a CA performs,
against a real token, twice in a row:

1. Query the key sizes.
2. Create the machine key with certsrv's flags, set 4096 bits, finalize.
3. Sign, with the signature checked by the token.
4. Store the certificate.
5. Show a user-scope caller can't reach the key.
6. Get a refused duplicate.
7. Renew with overwrite.
8. Delete, leaving nothing behind.

### What stands between this and a pilot

1. **Build the DLL on Windows.** `ksp_main.c` needs `ncrypt_provider.h`,
   which is not in the Windows SDK, not in mingw-w64 and not on a GitHub
   runner. The other nine source files compile clean under MSVC.
2. **Run the Windows suites** (`test_ksp_integration.exe`,
   `tools/test_ksp.ps1`, `tools/test_cng_hlk.ps1`). None has ever run.
3. **Decide the CA's threat model**: who may use the key (there's no
   ACL), and where the token PIN lives.
4. **Run the pilot**: install a CA on the provider, issue certificates,
   and renew.

---

## Implemented features and algorithms

### Algorithms

Each row is offered only if the token implements the mechanism.

| Key type | CNG identifier | Sizes | Operations |
|---|---|---|---|
| RSA | `RSA` | 2048–16384 bits, step 64 | Sign: PKCS#1 v1.5 and PSS (SHA-1/224/256/384/512). Decrypt: PKCS#1 v1.5 and OAEP (same hashes, optional label). Raw RSA if the token has `CKM_RSA_X_509` |
| ECDSA | `ECDSA_P256/384/521`, or `ECDSA` + curve name | 256 / 384 / 521 | Sign, verify. Signatures are raw `r‖s`, as CNG expects |
| ECDSA (extra curves) | `ECDSA_SECP256K1`, `ECDSA_BRAINPOOLP256R1/384R1/512R1` | 256–512 | Sign, verify |
| ECDH | `ECDH_P256/384/521`, or `ECDH` + curve name | 256 / 384 / 521 | Key agreement, plus the KDFs below |
| X25519 | `ECDH_X25519` | 255 | Key agreement |
| EdDSA | `EDDSA_ED25519`, `EDDSA_ED448` | 255 / 448 | Sign, verify (pure Ed25519 / Ed448) |
| AES | `AES` | 128 / 192 / 256 | ECB, CBC, CBC-PAD, CTR, GCM; CCM and CFB if the token has them; key wrap/unwrap |
| AES-CMAC | `AES-CMAC` | 128 / 192 / 256 | MAC |
| HMAC | `HMAC_SHA1/224/256/384/512` | 160–512 | MAC |
| ML-DSA (post-quantum) | `ML-DSA-44/65/87` | per parameter set | Generate, sign, verify. Needs a PKCS#11 v3.2 token; SoftHSM2 2.7.0 has none |

**Key derivation** (`NCryptDeriveKey`): raw secret, hash, HMAC, HKDF, and
the TLS 1.2 PRF. The TLS 1.0/1.1 PRF is refused on purpose (RFC 8996).

**Non-standard identifiers.** `EDDSA_*`, `HMAC_*`, `ECDSA_SECP256K1`,
`ECDSA_BRAINPOOL*`, `ECDH_X25519`, `ML-DSA-*`, `ChainingModeCTR` and the
SHA-224 hash name belong to this provider; CNG defines no such names. Only
software written against this provider will use them. Everything else uses
standard CNG names.

### Provider features

- All 26 CNG entry points: open, create, finalize, delete and enumerate
  keys; sign and verify; encrypt and decrypt; import and export; key
  agreement; derive.
- **Public-key export and import**: RSA, EC, EdDSA and X25519, in the
  standard BCrypt blob formats.
- **Private keys never leave the token by default.**
  `NCRYPT_EXPORT_POLICY_PROPERTY` (set before finalize) can allow export,
  either wrapped under a key-encryption key or in plaintext. These are two
  separate permissions, on two separate PKCS#11 attributes.
- **Token selection** by label or slot, through `NCryptSetProperty` or
  environment variables. A selection that matches nothing is an error,
  never a silent fallback.
- **Per-scope tokens** give real isolation between machine and user keys.
- **Per-key PIN** via `NCRYPT_PIN_PROPERTY` and
  `C_Login(CKU_CONTEXT_SPECIFIC)`. The PIN is never readable back.
- **Certificate storage** beside the key, replaced on re-enrolment and
  deleted with the key.
- **Thread safety**, tested under contention and ThreadSanitizer.
- **Recoverable start-up**: a failed `C_Initialize` is retried on the next
  call instead of disabling the provider until the host restarts.

### Testing

| Layer | What runs | Where |
|---|---|---|
| Unit | 27 suites, 2139 assertions, mock PKCS#11 | Linux/GCC, `make run` in `softhsm_ksp/tests/unit` |
| Real token | Kryoptic (a PKCS#11 token in Rust): main suite run twice, AD CS lifecycle, two-token selection, per-scope isolation, 32-thread concurrency under TSan | Linux, `make all` in `softhsm_ksp/tests/linux` |
| Token qualification | `tools/p11_qualify.c`: 18 conformance checks and 4 strictness probes against any vendor PKCS#11 library | any OS with a C compiler |
| Windows | 40 integration tests, a functional PowerShell suite, and a ~150-test HLK-style suite | **never run**, because no DLL exists yet |

Five static checks run in CI. They compare documentation against code,
the test mock against the real Windows headers, and the registration
script against the advertised algorithms.

---

## Known issues

These were found by code review and confirmed in the code but **are not
yet fixed**. `CLAUDE.md` ("Open Defects") keeps the authoritative list.
Most severe first:

1. **AES-GCM/CCM nonce reuse and dropped tag.** If the caller supplies no
   authenticated-cipher info, the key's fixed IV is used as the nonce.
   Reusing a GCM nonce breaks it. The tag stays appended to the ciphertext
   instead of going to `pbTag`, so output doesn't match BCrypt's layout.
2. **ECDH secrets are always freed through the user token**, even when
   machine and user scopes have separate tokens.
3. **Imported keys are mis-set.** An imported AES key is treated as
   asymmetric, imports lose their machine scope, and imported secret
   objects are not destroyed when freed.
4. **RSA public-key import doesn't check blob lengths** against the
   buffer, so a crafted blob can read out of bounds.
5. **Some error paths put a session back in the pool with an operation
   still active**, so the next caller to draw it fails.
6. **`NCryptDeleteKey` reports success** even when the token refuses to
   delete.
7. **The per-key PIN is not wiped** from memory when the key handle is
   freed.
8. **Abandoning `NCryptEnumKeys` early leaks** the enumeration's handle
   array.
9. **`NCRYPT_KEY_TYPE_PROPERTY` returns the wrong value** (the key spec
   instead of the machine-key flag).
10. **Unnamed (ephemeral) keys are stored permanently** on the token.
11. A session-pool timeout reports `NTE_NO_MEMORY`, which is misleading.
12. Unloading the DLL with `FreeLibrary` still calls `C_Finalize` under
    the loader lock. This is a deliberate trade-off against leaking
    sessions on every load and unload.

Plus the limits that block deployment:

- **The DLL has never been built.** `ncrypt_provider.h` is unavailable,
  so CI compiles everything except the file that defines the function
  table, and skips the DLL target.
- **Nothing has run on Windows**: no registration, no DPAPI PIN path, and
  none of the Windows test suites.
- **SoftHSM2 is a software token.** Production needs a real HSM behind the
  same PKCS#11 interface. Check that HSM with `tools/p11_qualify` first.
- SoftHSM2's OAEP accepts only SHA-1, even though it advertises the
  mechanism. The provider supports all five hashes; the limit is the
  token's.

---

## Missing features

Compared with shipping CNG providers (the full audit is in
[docs/11-market-comparison.md](softhsm_ksp/docs/11-market-comparison.md)
and the feature matrix PDF):

| Feature | Why it's missing |
|---|---|
| Key access control (`NCRYPT_SECURITY_DESCR_PROPERTY`) | PKCS#11 has no ACL model; it would need a separate store |
| PIN prompt UI (`PromptUser`, UI policy, window handle) | Needs a UI thread; not done |
| Key usage counter (`NCRYPT_USE_COUNT_PROPERTY`) | No atomic counter in PKCS#11 |
| Private-key import (PKCS#8 and others) | Conflicts with the HSM model; only worth adding for a migration need |
| Opaque transport blob (moving keys between instances) | No standard to follow |
| ML-DSA public-key export | The CNG post-quantum blob layout is in a Windows SDK header not available here |
| ML-KEM | CNG gives a storage provider no encapsulate/decapsulate entry point |
| LMS / XMSS | No PKCS#11 token implements them |
| Key attestation | No standard PKCS#11 mechanism |
| Hardware protection, FIPS 140 validation | Depend on the token, not the provider |
| Authenticode signature | Needs a purchased certificate |
| Async operation reporting (`GetOperationProperty`) | PKCS#11 is synchronous |
| DSA, finite-field DH, DES/3DES, GOST | Out of scope on purpose |
| RSA below 2048 bits | Build-time opt-in only (`KSP_RSA_MIN_BITS`) |

---

## Building and testing

Build, registration and configuration details are in
[`softhsm_ksp/README.md`](softhsm_ksp/README.md) and `CLAUDE.md`. In short:

```bash
# Unit tests (Linux, no token needed)
cd softhsm_ksp/tests/unit && make run

# Against a real PKCS#11 token (builds Kryoptic, initialises a token)
cd softhsm_ksp/tests/linux && make all

# Qualify a vendor HSM against the provider's requirements
gcc -O2 -o p11_qualify softhsm_ksp/tools/p11_qualify.c -Isofthsm_ksp/src/pkcs11 -ldl
P11_QUALIFY_PIN=... ./p11_qualify /path/to/vendor-pkcs11.so --label TOKEN
```

```powershell
# Windows (needs ncrypt_provider.h for the DLL target)
cd softhsm_ksp; mkdir build; cd build
cmake .. -A x64 -DSOFTHSM2_DIR=..\..\softhsm2-install -DCPDK_INCLUDE_DIR=<dir with ncrypt_provider.h>
cmake --build . --config Release
.\tools\register_ksp.ps1 -DllPath <path>\softhsm_ksp.dll    # as Administrator
```

Main settings: `KSP_PKCS11_LIB` (module path), `SOFTHSM2_PIN` or the
DPAPI blob (PIN), and `SOFTHSM2_TOKEN_LABEL` / `SOFTHSM2_SLOT` (token).
The full table is in `CLAUDE.md`.

---

## Repository layout

```
softhsm_ksp/           the provider: src/, tests/, tools/, docs/
softhsm2/              SoftHSM2 2.7.0 (git submodule)
scripts/               SoftHSM2 build for Linux
generate_*.py          build the Word/PDF/slide documents from their sources
CLAUDE.md              the AI's working notes: history, decisions, open defects
.github/workflows/     CI: unit tests, mingw cross-compile, MSVC, PowerShell, live token
```
