# Test suite — SoftHSM2 KSP

## Test strategy — Four-layer pyramid

```
                 ┌──────────────────────────────────────┐
                 │  Layer 4 — Official Microsoft HLK     │  (HLK controller + client)
                 │  HLK Studio, test 7c938be0-...        │
                 └──────────────┬───────────────────────┘
                                │
                 ┌──────────────┴───────────────────────┐
                 │  Layer 3 — PowerShell functional      │  (Windows, KSP registered)
                 │  test_ksp.ps1   9 scenarios / 17 chk  │
                 │  test_cng_hlk.ps1  ~150 HLK tests     │
                 └──────────────┬───────────────────────┘
                                │
               ┌────────────────┴───────────────────────┐
               │   Layer 2 — KSP integration tests       │  (Windows, direct link)
               │   test_ksp_integration.exe  40 tests    │
               │   Tests 1-14:  original suite           │
               │   Tests 15-21: HLK-conformant scenarios │
               │   Tests 22-40: 2.7.0 mechanism coverage │
               └────────────────┬───────────────────────┘
                                │
   ┌────────────────────────────┴───────────────────────────────────┐
   │         Layer 1 — Unit tests (Linux/GCC, no SoftHSM2 needed)   │
   │         27 test suites · 2128 assertions · gcov coverage         │
   │         Lines: 86.2 %    Functions: 100 %                       │
   └────────────────────────────────────────────────────────────────┘
```

Each layer builds on the previous:
- **Layer 1** — Isolated unit tests with PKCS#11 mocks; fast, run on Linux CI without Windows SDK or SoftHSM2.
- **Layer 2** — End-to-end integration against the full KSP stack; requires Windows and a live SoftHSM2 token.
- **Layer 3** — Full Windows NCrypt API exercised through PowerShell P/Invoke + BCrypt verification; requires the KSP to be registered in the Windows registry.
- **Layer 4** — The official Microsoft HLK runner. Needs a controller and a separate test client; see [10 — Running the Microsoft HLK tests](./10-hlk-execution.md).

---

## Layer 1 — Unit tests

### Running

```powershell
# On Linux/macOS (GCC + gcov):
cd tests/unit
make

# Run each suite:
./test_p11rv_mapping
./test_logging
./test_mechanism_resolve
./test_export_blobs
./test_ksp_provider
./test_ksp_key_ops
./test_ksp_crypto
./test_ksp_key_props
./test_memory
./test_ecdsa_decode
./test_oaep_params
./test_ecdh
./test_eddsa
./test_aes_keys

# Or simply:
make run          # builds and runs all 27 suites
make coverage     # plus an HTML coverage report
make syntax-check # parses the Windows-only integration test
```

### Test suites

| Suite | File | Assertions | What is tested |
|-------|------|:----------:|----------------|
| CNG function table | `test_function_table.c` | 73 | `GetKeyStorageInterface`, every `NCRYPT_KEY_STORAGE_FUNCTION_TABLE` slot, `DllMain` — including that a process-exit detach calls nothing in the PKCS#11 layer |
| PKCS#11 session pool | `test_p11_session.c` | 57 | PIN override and precedence, lazy open, login states, recovery after token logout, pool lifecycle, and the **three token authentication models** — a PIN, a protected authentication path (`C_Login` with `pPin = NULL`), and a token wanting no login at all. The load-bearing assertions are what `C_Login` *received*, since "a login happened" is satisfied by a provider that sends a PIN to a token which asked for NULL |
| PKCS#11 error mapping | `test_p11rv_mapping.c` | 26 | `P11RvToSecStatus()` — all CK_RV codes → SECURITY_STATUS |
| Logging | `test_logging.c` | 7 | `Log_Initialize`, `Log_Debug`, `Log_Error`, `KSP_DEBUG` toggle |
| Mechanism resolution | `test_mechanism_resolve.c` | 145 | `P11_ResolveMechanism()` for all algorithm/flag combinations |
| Export blobs | `test_export_blobs.c` | 52 | `P11_ExportRsaPublicKey`, `P11_ExportEcPublicKey`, `P11_FindObjectByLabel`, `P11_GetUlongAttr` |
| KSP provider | `test_ksp_provider.c` | 150 | `KSP_OpenProvider`, `KSP_FreeProvider`, `KSP_GetProviderProperty`, `KSP_SetProviderProperty` (PIN, export policy, token selection and the counted-buffer boundary both conventions produce), `KSP_FreeBuffer`, and that a capability query binds a slot before answering |
| KSP key operations | `test_ksp_key_ops.c` | 238 | `KSP_OpenKey`, `KSP_CreatePersistedKey` (generates nothing), `KSP_FinalizeKey` (generates, after any properties), `KSP_DeleteKey`, `KSP_FreeKey`, `KSP_EnumKeys` (scope fixed on the first call, searches longer than one `C_FindObjects` batch, persisted secret keys), and that a taken container name is `NTE_EXISTS` unless the caller passes `NCRYPT_OVERWRITE_KEY_FLAG` — with the replaced objects destroyed only after the new key generates |
| KSP crypto | `test_ksp_crypto.c` | 187 | `KSP_SignHash` (RSA/ECDSA, the PKCS#1 DigestInfo per hash), `KSP_Decrypt` (PKCS1/OAEP), `KSP_ExportKey`, `KSP_ImportKey` |
| KSP key properties | `test_ksp_key_props.c` | 160 | `KSP_GetKeyProperty`, `KSP_SetKeyProperty` for all property types, including `NCRYPT_LENGTHS_PROPERTY` as `NCRYPT_SUPPORTED_LENGTHS` |
| Memory | `test_memory.c` | 21 | `KSP_Alloc`, `KSP_AllocZero`, `KSP_Free`, `KSP_WStrDup` |
| ECDSA DER decode | `test_ecdsa_decode.c` | 47 | `P11_DecodeDerEcdsaSignature()` DER parsing, `P11_EcCoordSize()` for P-256 / P-384 / P-521 and the ECDH curves |
| OAEP parameters | `test_oaep_params.c` | 49 | `P11_MapHashAlg()` and `P11_BuildOaepParams()` across SHA-1/224/256/384/512, label pass-through, unsupported-hash rejection |
| ECDH agreement | `test_ecdh.c` | 133 | `KSP_SecretAgreement`, `KSP_DeriveKey`, `KSP_FreeSecret`, `KSP_IsValidSecret`; DER unwrapping of the peer point on all three curves |
| EdDSA | `test_eddsa.c` | 58 | Ed25519 / Ed448 classifiers, curve OIDs, `CKM_EDDSA` resolution, key generation, signing, public-key export |
| AES and HMAC | `test_aes_keys.c` | 176 | AES-128/192/256 generation, chaining mode + IV properties, `KSP_Encrypt`/`KSP_Decrypt` over ECB/CBC/CTR/GCM, HMAC generic secrets |
| Capability probe and ML-DSA | `test_mldsa.c` | 109 | `P11_ProbeCapabilities` against tokens that vary by mechanism list and Cryptoki version; `EnumAlgorithms` / `IsAlgSupported` tracking the token; ML-DSA parameter sets, mechanism resolution, gated key generation, refused export; ML-KEM recognised and deliberately not offered |
| Certificate property | `test_certificate.c` | 46 | `KSP_StoreCertificate` / `KSP_LoadCertificate`, the CKO_CERTIFICATE object's class, type and scoped label, replacement on re-enrolment, and the property dispatch |
| AES key wrap | `test_keywrap.c` | 42 | `C_WrapKey` / `C_UnwrapKey` through `BCRYPT_AES_WRAP_KEY_BLOB`, both calls of the two-call convention, the non-extractable refusal, and capability gating |
| PKCS#11 context | `test_p11_context.c` | 130 | Module load failure and recovery without a restart, C_Initialize failure modes, the deferred slot binding and the probe that goes with it, token selection through the property and its refusals, and per-scope token resolution including every way a misconfiguration must fail closed |
| Per-key PIN | `test_key_pin.c` | 25 | `CKU_CONTEXT_SPECIFIC` re-authentication on sign and decrypt, replay per operation, token responses, and refusal to read the credential back |
| X.509 subject extraction | `test_cert_subject.c` | 19 | `P11_ExtractCertSubject` against a real OpenSSL-generated certificate, with every truncation of it walked under AddressSanitizer |
| Function-table entry contracts | `test_entry_contracts.c` | 115 | Every one of the 26 function-table slots, **called**: each of the 24 that takes a handle is given a NULL and a wrong-magic provider handle, and the 14 taking a key or secret handle are given a wrong-magic one with a VALID provider. Completeness is enforced by comparing each adapter against the table slot by pointer, so a new slot with no probe fails. Other arguments are plausible, so the handle is the only thing wrong — otherwise argument-first validation would masquerade as a handle check |
| DPAPI PIN blob validation | `test_credential.c` | 38 | `KspAcceptPinBytes`, the testable half of ADCS plan option C-b: the length boundary walked across every value into a small buffer, a stored terminator stripped exactly once, an embedded NUL refused, and an over-long value **refused rather than truncated**. Split into its own function because a counted buffer whose terminator is mishandled is this project's recurring defect — the same off-by-one shipped twice in session 15. The registry read and `CryptUnprotectData` are Windows-only, compile-checked by the cross-compile job and **not run** |
| RSA size range under a moved floor | `test_rsa_lengths.c` | 25 | Built **three times** — default, `-DKSP_RSA_MIN_BITS=1024`, `-DKSP_RSA_MIN_BITS=4096` — because what it checks is how `NCRYPT_LENGTHS_PROPERTY`'s reported default moves when the floor moves, and the floor is a compile-time macro. A legacy build must not make 1024 the size a CA wizard preselects; a 4096 policy must not have the wizard preselect 2048 and be refused at FinalizeKey |
| **Total** | | **2128** | |

## Layer 1b — against a second, real PKCS#11 module

`tests/linux/` is not part of the unit pyramid and does not use the mock.
It builds **Kryoptic**, a PKCS#11 token written in Rust with no connection
to this project, initialises a token in it, and runs the real `p11_*` and
`ksp_*` sources against it. The only substitution is the loader:
`LoadLibraryW` becomes `dlopen`.

```bash
cd softhsm_ksp/tests/linux
make            # fetch + build Kryoptic, init tokens, run everything
make run-twice  # the main suite, twice against the same token
make concurrent # 32 threads over the 16-session pool
make tsan       # the same under ThreadSanitizer. On a kernel with high
                # ASLR entropy TSan aborts with "unexpected memory mapping";
                # run it as: setarch $(uname -m) -R make tsan
make token-two  # initialise TWO tokens behind the one module
make two-tokens # token selection — needs both tokens to mean anything
make scope-tokens # per-scope token isolation (LIFE-08)
```

**It runs twice against the same token, and that is not belt and braces.**
A whole class of defect is invisible to a single pass: anything the provider
leaves behind. The orphaned-certificate bug was found exactly this way — a
second run reading back what the first had left — and a single pass passed
it happily.

256 assertions, covering initialisation against an unfamiliar module, the
capability probe reporting *that* token's mechanisms, algorithm
advertisement narrowing to match, RSA and EC key generation and signing,
public key export in CNG's blob format, ECDH agreement and the KDFs, AES
round-trip encryption in four chaining modes, RSA PKCS#1 and OAEP
decryption, RSA-PSS signing, certificate storage, AES-CMAC and HMAC
signing, key wrap and unwrap, the per-key PIN, the standard
curve-name route, machine/user scoping, enumeration and deletion.

### Two tokens, because one cannot answer the question

`make token-two` stands up **two** tokens behind the one module, with
different labels, different PINs and different keys. Two suites need that:

- **`make two-tokens` — 53 assertions, token selection (IFACE-04).** With a
  single token every selection "succeeds" by landing on the slot the default
  would have chosen anyway, so the assertions pass whether the provider
  reads the caller's choice or discards it. The assertion that does the work
  is the pair *absent from one token, present on the other*: a key created
  on one must not be visible from the other, and must be visible from its
  own. Either half alone proves nothing — a key that was never created is
  absent too.
- **`make adcs-twice` — 56 assertions, the CA-shaped lifecycle.** The
  sequence a certification authority actually performs, in order: the setup
  wizard's key-size query, machine-scoped key creation, signing, certificate
  storage, that a user-scope caller can neither open nor overwrite the CA
  key by naming its label, a refused duplicate name, a deliberate renewal,
  deletion. Run
  twice over one token, with a no-PIN case in its own process. The assertion
  that carries the weight is a **count** of objects on the token, not a
  status: "create twice is refused" can pass while the token quietly holds
  two objects, because a refusal and a clean token are different facts.
  The CA's RSA signatures are checked by the **token's own** hash-and-sign
  verifier (`CKM_SHA256_RSA_PKCS` and its SHA-1/224/384/512 siblings),
  never only by the provider's: the provider once signed the bare hash
  with no DigestInfo, and its own verify made the same omission, so every
  round trip passed while no relying party could have verified anything.
- **`make scope-tokens` — 28 assertions, per-scope isolation (LIFE-08).**
  The machine and user scopes on separate tokens with separate PINs. One
  case runs *without* the machine PIN in the environment and requires the
  machine token to be unreachable; under the one-token label-prefix scheme
  it would have been readable with the one PIN, so that case is the whole
  difference between isolation and namespacing. The remaining cases require
  a half-configured or same-token setup to fail closed rather than
  half-apply.

Both suites run one process per case, because the PKCS#11 context is a
per-process singleton and `C_Initialize` is not idempotent — which is also
the state a real application starts in.

**It exists because a mock cannot test the claim it is asked to test.** The
unit suites ask whether the provider agrees with itself. This one asks
whether it agrees with someone else's token, and on its first run it found
five defects that the mock assertions had not: a size query that left an
operation active on a pooled session, an ECDSA path that DER-decoded
signatures PKCS#11 mandates be raw, a certificate left orphaned on the token
when its key was deleted, a symmetric key that could never sign at all, and
AES keys created without the right to wrap. See
[13 — Roadmap](./13-roadmap.md), phase 7.

Counts above are the assertions each suite reports, read back from a full
`make run`. The earlier figures (10 suites / 281 assertions) predate the
SoftHSM2 2.7.0 mechanism work; the jump from 676 to 780 is the small-gap
work described in `docs/11-market-comparison.md`, and 780 to 903 is Phase 0
of `docs/13-roadmap.md` — chiefly `test_function_table.c`, which covers
`ksp_main.c` for the first time, and the algorithm-discovery entry points.

### Coverage (gcov / gcovr — 2026-10-01)

| Module | Lines | Hit | Line % | Functions | Hit | Func % |
|--------|------:|----:|:------:|----------:|----:|:------:|
| **Total** | **3547** | **3058** | **86.2 %** | **136** | **136** | **100 %** |

> Full HTML report: `tests/unit/coverage_html/index.html`

**The line figure has fallen as the provider grew, and the fall is real
rather than cosmetic.** 2427 lines became 3547 across phases 4 to 7 and
proposals A to D, and much of the new code — raw RSA, CCM, CFB64, per-scope
tokens, key wrap — is only reachable against a live token, so it is covered
by `tests/linux` instead. The **function** figure is the one held at 100 %,
and it is checked after every change: three functions added for per-scope
tokens were initially reachable only from the live suite, which showed up
here as 97.8 % and was closed by adding unit coverage for the resolution
logic.

#### Uncovered lines

The lines not hit by unit tests fall into four categories:

| Category | Examples | Covered by |
|----------|---------|------------|
| Out-of-memory branches | `KSP_AllocZero` returning NULL | Not reachable without allocator injection |
| PKCS#11 error branches | `C_Finalize` failure paths | Manual integration tests |
| Large key generation (RSA 3072/4096) | Slow paths skipped in unit | Integration tests 14, 19 |
| Session pool exhaustion | `WAIT_TIMEOUT` after 5 s | Concurrency stress test |

Regenerate the report with `make coverage` (needs `lcov`), or with
`gcovr` if `lcov` is unavailable:

```bash
gcovr --root .. --filter '.*/src/.*' --print-summary \
      --html-details coverage_html/index.html
```

---

## Layer 2 — KSP integration tests

### Running

```powershell
# Build (Visual Studio x64 Developer Command Prompt):
cmake -B build -A x64 ^
      -DSOFTHSM2_DIR=..\softhsm2-install
cmake --build build --config Release

# Prerequisites:
set SOFTHSM2_LIB=C:\Program Files\SoftHSM2\lib\softhsm2-x64.dll
set SOFTHSM2_PIN=1234

.\build\Release\test_ksp_integration.exe
```

The integration test only *runs* on Windows, but it can be parsed on any
platform to catch typos before a Windows build:

```bash
cd tests/unit && make syntax-check
```

### Original suite (Tests 1–14)

| Test | Name | What is verified |
|------|------|-----------------|
| 1 | `OpenProvider` | `KSP_OpenProvider` succeeds; handle is non-null |
| 2 | `GetProviderProperty` | NAME, VERSION (=1), IMPL_TYPE (hardware flag set) |
| 3 | `CreatePersistedKey RSA 2048` | Key created with unique label |
| 4 | `FinalizeKey RSA` | Key pair generated in SoftHSM2 token |
| 5 | `GetKeyProperty` | ALGORITHM = "RSA", LENGTH = 2048 |
| 6 | `SignHash RSA PKCS1` | Double-call pattern (size query + actual sign) |
| 7 | `ExportKey BCRYPT_RSAPUBLIC_BLOB` | Blob size and `BCRYPT_RSAPUBLIC_MAGIC` header |
| 8 | `ExportKey private → NTE_NOT_SUPPORTED` | Private key export refused |
| 9 | `OpenKey (reopen)` | Existing key retrieved by label from token |
| 10 | `CreatePersistedKey ECDSA P-256` | ECDSA_P256 key created |
| 11 | `SignHash ECDSA` | 64-byte raw r‖s signature |
| 12 | `EnumKeys` | Both test keys appear in enumeration |
| 13 | `DeleteKey` | Keys destroyed; subsequent OpenKey fails |
| 14 | `SetKeyProperty NCRYPT_LENGTH` | Create → SetProperty(4096) → FinalizeKey generates RSA 4096 |

### HLK-conformant scenarios (Tests 15–21)

Mirrors Microsoft's **TPM 2.0 Platform Crypto Provider KSP Test**
(HLK ID: `7c938be0-ff4a-44f9-916c-b578f027f0ca`).

| Test | Name | What is verified |
|------|------|-----------------|
| 15 | `RSA PSS sign + BCrypt verify` | `BCRYPT_PSS_PADDING_INFO` (SHA-256, cbSalt=32); BCrypt imports KSP public blob and verifies signature |
| 16 | `RSA PKCS1 BCrypt verify + properties` | End-to-end PKCS1 verify; KEY_USAGE=ALLOW_SIGNING, EXPORT_POLICY=0, ALG_GROUP="RSA", UNIQUE_NAME=label |
| 17 | `ECDSA P-256 BCrypt verify` | 64-byte raw signature; `BCryptImportKeyPair(ECCPUBLICBLOB)` + `BCryptVerifySignature`; ALG_GROUP="ECDSA" |
| 18 | `ECDSA P-384` | 96-byte r‖s (P-384); SHA-384 hash (48 bytes); full BCrypt round-trip |
| 19 | `RSA 3072 deferred` | Create → SetProperty(3072) → FinalizeKey; 384-byte sig; BCrypt PKCS1 verify |
| 20 | `RSA OAEP decrypt` | AT_KEYEXCHANGE key; `BCryptEncrypt(OAEP/SHA-1)` → `KSP_Decrypt(OAEP)`; plaintext equality |
| 21 | `Error conditions` | Invalid handle, non-existent key, forbidden private export, NULL provider |

### Assertion summary

| Suite | Tests | Assertions |
|-------|------:|----------:|
| Original (1–14) | 14 | 40 |
| HLK scenarios (15–21) | 7 | 51 |
| **Total** | **21** | **91** |

---

## Layer 3 — PowerShell functional tests

These tests run against the fully registered KSP (`regsvr32 softhsm_ksp.dll`) using
the official Windows `NCrypt*` API and `BCrypt*` API through PowerShell P/Invoke.

### Running

```powershell
# Both scripts require Administrator and the KSP registered:
.\tools\test_ksp.ps1
.\tools\test_cng_hlk.ps1
```

### `test_ksp.ps1` — Basic functional tests (9 tests)

| # | Test | API exercised |
|---|------|---------------|
| 1 | KSP enumeration | `certutil -csplist` |
| 2 | RSA 2048 key generation | `NCryptCreatePersistedKey` + `NCryptFinalizeKey` |
| 3 | RSA PKCS1 signing | `NCryptSignHash` (`NCRYPT_PAD_PKCS1_FLAG`) |
| 4 | RSA signature verification | Implicit (non-null signature = PKCS#11 success) |
| 5 | ECDSA P-256 key generation | `NCryptCreatePersistedKey("ECDSA_P256")` |
| 6 | ECDSA signing | `NCryptSignHash` (no padding) |
| 7 | ECDSA verification | Implicit |
| 8 | EnumKeys | `NCryptEnumKeys` with state loop |
| 9 | Key deletion | `NCryptDeleteKey` for both test keys |

### `test_cng_hlk.ps1` — HLK-conformant test suite (~150 tests)

| Section | Description | Tests |
|---------|-------------|------:|
| S1 | Provider enumeration and properties (Name, Version, ImplType) | 4 |
| S2 | RSA 2048 AT_SIGNATURE: PKCS1 + PSS signing, BCrypt verification, 6 property queries, private export rejection | 14 |
| S3 | RSA 2048 AT_KEYEXCHANGE: BCrypt OAEP encrypt → `NCryptDecrypt` round-trip | 6 |
| S4 | RSA 3072 deferred creation (`SetProperty` + `FinalizeKey`), BCrypt PKCS1 verify | 6 |
| S5 | ECDSA P-256: create, sign, BCrypt verify, property queries (ALGORITHM, LENGTH, KEY_USAGE, ALG_GROUP) | 9 |
| S6 | ECDSA P-384: sign SHA-384 (48-byte hash), 96-byte r‖s signature, BCrypt verify | 6 |
| S7 | `NCryptEnumKeys` (5 test keys found) + `NCryptOpenKey` round-trip | 7 |
| S8 | Error conditions: invalid handle, private blob, non-existent key, NULL property handle | 4 |
| S9 | Cleanup: `NCryptDeleteKey` for every key the run created | 5+ |
| S10 | ECDSA P-521: create, sign SHA-512 (132-byte r‖s), export, blob layout, BCrypt verify | 11 |
| S11 | ECDH over P-256 / P-384 / P-521: export/import public keys, both parties agree on the same secret | 27 |
| S12 | EdDSA Ed25519 (64-byte sig) and Ed448 (114-byte sig): create, sign, export, blob layout | 18 |
| S13 | AES-256 across ECB / CBC / CTR / GCM: chaining mode, IV, encrypt-decrypt round-trip | 29 |
| S14 | Error conditions for the extended set: unsupported curve, bad AES length, cipher properties on RSA keys, mismatched-curve ECDH | 5 |
| **Total** | | **~150** |

Sections S10–S14 cover the mechanisms added for SoftHSM2 2.7.0. S11 is the
strongest test in the suite: it runs a full two-party key agreement and
asserts both sides derive **byte-identical** secrets.

#### Validating the suite without Windows

The suite compiles an embedded C# P/Invoke block at run time. Parse errors
and P/Invoke signature mistakes can be caught anywhere PowerShell 7+ runs:

```bash
pwsh -File tools/validate_hlk_script.ps1
```

#### BCrypt verification helpers (C# P/Invoke inside `Add-Type`)

The HLK script includes managed C# helper methods to avoid raw pointer marshalling in PowerShell:

| Helper | Description |
|--------|-------------|
| `Hlk.VerifyRsaPkcs1()` | `BCryptImportKeyPair(RSAPUBLICBLOB)` + `BCryptVerifySignature(BCRYPT_PAD_PKCS1)` |
| `Hlk.VerifyRsaPss()` | Same + `BCryptVerifySignature(BCRYPT_PAD_PSS)` with marshalled `BCRYPT_PSS_PADDING_INFO` |
| `Hlk.VerifyEcdsa()` | `BCryptImportKeyPair(ECCPUBLICBLOB)` + `BCryptVerifySignature` (no padding) |
| `Hlk.EncryptRsaOaep()` | `BCryptEncrypt` with marshalled `BCRYPT_OAEP_PADDING_INFO` |
| `Hlk.DecryptOaep()` | `NCryptDecrypt` with marshalled `BCRYPT_OAEP_PADDING_INFO` |
| `Hlk.ExportPublicKey()` | `NCryptExportKey` double-call pattern |
| `Hlk.GetStringProperty()` / `GetDwordProperty()` | `NCryptGetProperty` wrappers |
| `Hlk.SignPkcs1()` / `SignPss()` / `SignEcdsa()` | `NCryptSignHash` wrappers |
| `Hlk.SetStringProperty()` / `SetBinaryProperty()` / `SetDwordProperty()` | `NCryptSetProperty` wrappers (chaining mode, IV, key length) |
| `Hlk.Encrypt()` / `DecryptSym()` | `NCryptEncrypt` / `NCryptDecrypt` double-call pattern for symmetric keys |
| `Hlk.AgreeAndDeriveRaw()` | `NCryptSecretAgreement` + `NCryptDeriveKey("TRUNCATE")`, freeing the secret handle |
| `Hlk.ImportPublic()` | `NCryptImportKey` for a public key blob |
| `Hlk.BytesEqual()` / `BytesDiffer()` | Byte-array comparison in C#, avoiding LINQ generic inference from PowerShell |

---

## Test coverage overview — All layers combined

| Scenario | Unit | Integration | HLK (PS) |
|----------|:----:|:-----------:|:--------:|
| Provider open/close | ✓ | ✓ | ✓ |
| Provider properties (Name, Version, ImplType) | ✓ | ✓ | ✓ |
| RSA 2048 key creation | ✓ | ✓ | ✓ |
| RSA 3072 key creation (deferred) | — | ✓ | ✓ |
| RSA 4096 key creation (deferred) | — | ✓ | — |
| ECDSA P-256 key creation | ✓ | ✓ | ✓ |
| ECDSA P-384 key creation | — | ✓ | ✓ |
| RSA PKCS1 signing | ✓ | ✓ | ✓ |
| RSA PSS signing (SHA-256/384/512) | ✓ | ✓ | ✓ |
| ECDSA P-256 signing + BCrypt verify | ✓ | ✓ | ✓ |
| ECDSA P-384 signing + BCrypt verify | — | ✓ | ✓ |
| RSA OAEP decryption | ✓ | ✓ | ✓ |
| RSA PKCS1 BCrypt end-to-end verify | — | ✓ | ✓ |
| RSA PSS BCrypt end-to-end verify | — | ✓ | ✓ |
| Public key export (RSA + EC blobs) | ✓ | ✓ | ✓ |
| Private key export → NTE_NOT_SUPPORTED | ✓ | ✓ | ✓ |
| Key enumeration | ✓ | ✓ | ✓ |
| OpenKey round-trip | ✓ | ✓ | ✓ |
| Key deletion | ✓ | ✓ | ✓ |
| KEY_USAGE / EXPORT_POLICY / ALG_GROUP | ✓ | ✓ | ✓ |
| Invalid handle error conditions | ✓ | ✓ | ✓ |
| ECDSA P-521 key creation and signing | ✓ | ✓ | ✓ |
| ECDH P-256 / P-384 / P-521 agreement | ✓ | ✓ | ✓ |
| Two-party ECDH secret equality | — | ✓ | ✓ |
| EdDSA Ed25519 / Ed448 signing | ✓ | ✓ | ✓ |
| AES-128/192/256 key generation | ✓ | ✓ | ✓ |
| AES ECB / CBC / CTR / GCM round-trip | ✓ | ✓ | ✓ |
| HMAC-SHA256 generic secret keys | ✓ | ✓ | — |
| RSA OAEP SHA-384 / SHA-512 | ✓ | ✓ | — |
| OAEP application label | ✓ | ✓ | — |
| EC public key import (real PKCS#11 object) | ✓ | ✓ | ✓ |
| Symmetric key reopen by name | ✓ | ✓ | — |
| Session pool concurrency | — | ✓ | — |
| Missing SoftHSM2 DLL | — | — | — |
