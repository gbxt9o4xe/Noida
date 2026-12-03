# Cryptographic operations — CNG → PKCS#11 mapping

## Mechanism mapping overview

| CNG call | Flag / Info | PKCS#11 mechanism | Parameters |
|----------|------------|-------------------|------------|
| `SignHash("RSA")` | `NCRYPT_PAD_PKCS1_FLAG` + `BCRYPT_PKCS1_PADDING_INFO` | `CKM_RSA_PKCS` over the DigestInfo the KSP builds | none |
| `SignHash("RSA")` | `NCRYPT_PAD_PSS_FLAG` + `BCRYPT_PSS_PADDING_INFO` | `CKM_RSA_PKCS_PSS` | `CK_RSA_PKCS_PSS_PARAMS` |
| `SignHash("ECDSA_P256/384/521")` | — | `CKM_ECDSA` | none |
| `SignHash("EDDSA_ED25519/ED448")` | — | `CKM_EDDSA` | none |
| `SignHash("HMAC_SHA1/224/256/384/512")` | — | `CKM_SHA*_HMAC` | none |
| `Decrypt("RSA")` | `NCRYPT_PAD_PKCS1_FLAG` | `CKM_RSA_PKCS` | none |
| `Decrypt("RSA")` | `NCRYPT_PAD_OAEP_FLAG` + `BCRYPT_OAEP_PADDING_INFO` | `CKM_RSA_PKCS_OAEP` | `CK_RSA_PKCS_OAEP_PARAMS` |
| `Encrypt("AES")` / `Decrypt("AES")` | chaining mode key property | `CKM_AES_ECB/CBC/CBC_PAD/CTR/GCM` | IV, `CK_GCM_PARAMS` or `CK_AES_CTR_PARAMS` |
| `SecretAgreement("ECDH_P256/384/521")` | — | `CKM_ECDH1_DERIVE` | `CK_ECDH1_DERIVE_PARAMS` |

Signing dispatch lives in `P11_ResolveMechanism()`; the AES mechanism is
built by `KspBuildAesMechanism()`, which reads the chaining mode and IV from
the key rather than from call flags.

---

## SignHash — RSA PKCS#1 v1.5

### The DigestInfo is the provider's job

EMSA-PKCS1-v1_5 (RFC 8017 §9.2) signs `DER(DigestInfo{hash OID, hash})`,
not the bare hash. `CKM_RSA_PKCS` applies only the block-type-1 padding,
so the KSP wraps the hash itself, choosing the OID from
`BCRYPT_PKCS1_PADDING_INFO.pszAlgId`: SHA-1, SHA-224, SHA-256, SHA-384 and
SHA-512. `KSP_VerifySignature` does the same before `C_Verify`.

- A NULL `pPaddingInfo` or NULL `pszAlgId` signs the hash **as given**,
  with no OID — CNG's documented meaning, and what the TLS 1.0/1.1
  MD5‖SHA-1 client signature relies on.
- A hash whose length does not match the named algorithm is
  `NTE_INVALID_PARAMETER`; an algorithm with no DigestInfo here (MD5
  included, deliberately) is `NTE_NOT_SUPPORTED`. Both are refused before
  any token call and on the size query too.

**Until session 21 the provider sent the bare hash.** The signatures were
valid RSA operations that no X.509, TLS or AD CS verifier accepts, and the
provider's own verify omitted the DigestInfo the same way, so every round
trip passed. The live ADCS suite now has the token verify with
`CKM_SHA*_RSA_PKCS`, which builds its own DigestInfo, for all five hashes.

### CNG double-call pattern

CNG requires a two-step protocol: the first call with `pbSignature=NULL`
returns the required size, the second performs the actual signing.

```mermaid
sequenceDiagram
    participant App as Application
    participant NCrypt as ncrypt.dll
    participant KSP as ksp_crypto.c
    participant Session as p11_session.c
    participant HSM as SoftHSM2

    note over App: Step 1: get the size

    App->>NCrypt: NCryptSignHash(hKey, NULL, pbHash, 32,<br/>NULL, 0, &cbResult, NCRYPT_PAD_PKCS1_FLAG)
    NCrypt->>KSP: KSP_SignHash(..., NULL, cbHash=32,<br/>pbSignature=NULL, cbSignature=0, &cbResult)

    KSP->>KSP: P11_ResolveMechanism("RSA", PKCS1_FLAG)<br/>→ mech = {CKM_RSA_PKCS, NULL, 0}

    KSP->>Session: P11_AcquireSession(&hSession)
    Session-->>KSP: hSession

    KSP->>HSM: C_SignInit(hSession, CKM_RSA_PKCS, hPrivKey)
    HSM-->>KSP: CKR_OK

    KSP->>HSM: C_Sign(hSession, pbHash, 32,<br/>pSignature=NULL, &cbRawSig)
    note over HSM: SoftHSM2 returns the size without signing
    HSM-->>KSP: CKR_OK, cbRawSig=256

    KSP->>Session: P11_ReleaseSession(hSession)

    KSP->>KSP: pbSignature == NULL → return size only<br/>*pcbResult = 256
    KSP-->>NCrypt: ERROR_SUCCESS, cbResult=256
    NCrypt-->>App: ERROR_SUCCESS, cbResult=256

    note over App: Step 2: actual signing

    App->>NCrypt: NCryptSignHash(hKey, &pad{SHA256}, pbHash, 32,<br/>pbSig, 256, &cbResult, NCRYPT_PAD_PKCS1_FLAG)
    NCrypt->>KSP: KSP_SignHash(..., pbSignature=pbSig, cbSignature=256)

    KSP->>Session: P11_AcquireSession(&hSession)

    KSP->>HSM: C_SignInit(hSession, CKM_RSA_PKCS, hPrivKey)
    HSM-->>KSP: CKR_OK

    KSP->>KSP: KspPkcs1Input(pszAlgId="SHA256")<br/>→ DigestInfo = 19-byte prefix || hash (51 bytes)
    KSP->>HSM: C_Sign(hSession, DigestInfo, 51, pbRawSig, &cbRawSig)
    note over HSM: CKM_RSA_PKCS pads what it is given and nothing more<br/>EM = 0x00 0x01 0xFF...FF 0x00 || DigestInfo
    HSM-->>KSP: CKR_OK, signature 256 bytes

    KSP->>Session: P11_ReleaseSession(hSession)

    KSP->>KSP: memcpy(pbSignature, pbRawSig, 256)<br/>*pcbResult = 256

    KSP-->>NCrypt: ERROR_SUCCESS, cbResult=256
    NCrypt-->>App: ERROR_SUCCESS
```

---

## SignHash — RSA PSS

### Mapping BCRYPT_PSS_PADDING_INFO → CK_RSA_PKCS_PSS_PARAMS

```mermaid
sequenceDiagram
    participant App as Application
    participant NCrypt as ncrypt.dll
    participant KSP as ksp_crypto.c
    participant Session as p11_session.c
    participant HSM as SoftHSM2

    App->>NCrypt: NCryptSignHash(hKey, &pssInfo, pbHash, 32,<br/>pbSig, 256, &cbResult, NCRYPT_PAD_PSS_FLAG)

    note over NCrypt: pssInfo = {<br/>  pszAlgId = BCRYPT_SHA256_ALGORITHM,<br/>  cbSalt   = 32<br/>}

    NCrypt->>KSP: KSP_SignHash(..., pPaddingInfo=&pssInfo,<br/>dwFlags=NCRYPT_PAD_PSS_FLAG)

    KSP->>KSP: P11_ResolveMechanism("RSA", PSS_FLAG)<br/>→ mech = {CKM_RSA_PKCS_PSS, &pssParams, sizeof}

    KSP->>KSP: FillPssParams(pssInfo, &pssParams)<br/>pssParams.hashAlg = CKM_SHA256<br/>pssParams.mgf     = CKG_MGF1_SHA256<br/>pssParams.sLen    = 32

    KSP->>Session: P11_AcquireSession(&hSession)

    KSP->>HSM: C_SignInit(hSession,<br/>  {CKM_RSA_PKCS_PSS, &pssParams, 12},<br/>  hPrivKey)
    note over HSM: SoftHSM2 configures the PSS operation<br/>with SHA-256 + MGF1-SHA256 + salt=32 bytes
    HSM-->>KSP: CKR_OK

    KSP->>HSM: C_Sign(hSession, pbHash, 32, pbRawSig, &cbSig)
    note over HSM: RSA-PSS signature:<br/>1. MGF1(H(M)) → mask<br/>2. PSS encoding (RFC 8017)<br/>3. RSASP1(privKey, encoded)
    HSM-->>KSP: CKR_OK, 256 bytes

    KSP->>Session: P11_ReleaseSession(hSession)
    KSP-->>NCrypt: ERROR_SUCCESS

    note over KSP: PSS hash algorithm mapping:<br/>BCRYPT_SHA1_ALGORITHM   → CKM_SHA_1  + CKG_MGF1_SHA1<br/>KSP_SHA224_ALGORITHM    → CKM_SHA224 + CKG_MGF1_SHA224<br/>BCRYPT_SHA256_ALGORITHM → CKM_SHA256 + CKG_MGF1_SHA256<br/>BCRYPT_SHA384_ALGORITHM → CKM_SHA384 + CKG_MGF1_SHA384<br/>BCRYPT_SHA512_ALGORITHM → CKM_SHA512 + CKG_MGF1_SHA512
```

---

## SignHash — ECDSA (with format conversion)

### Problem: DER format vs Windows format

SoftHSM2 returns the ECDSA signature in **ASN.1 DER** format (SEQUENCE { INTEGER r, INTEGER s }),
but Windows CNG expects the **r‖s** format (raw concatenation, fixed size per curve).

```
DER format (SoftHSM2):              Expected Windows CNG format:
30 44                         ← SEQUENCE                r (32 bytes, big-endian, zero-padded)
  02 20                       ← INTEGER r               s (32 bytes, big-endian, zero-padded)
    <32 bytes of r>           ─────────────────────────────────────────────────
  02 20                       ← INTEGER s               Total: 64 bytes (P-256)
    <32 bytes of s>                                             96 bytes (P-384)
```

```mermaid
sequenceDiagram
    participant App as Application
    participant NCrypt as ncrypt.dll
    participant KSP as ksp_crypto.c
    participant Utils as p11_utils.c
    participant Session as p11_session.c
    participant HSM as SoftHSM2

    App->>NCrypt: NCryptSignHash(hKey, NULL, pbHash, 32,<br/>NULL, 0, &cbResult, 0)
    NCrypt->>KSP: KSP_SignHash("ECDSA_P256", pbHash, 32, NULL)

    KSP->>KSP: P11_ResolveMechanism("ECDSA_P256", 0)<br/>→ CKM_ECDSA (no parameters)

    KSP->>Session: P11_AcquireSession(&hSession)

    KSP->>HSM: C_SignInit(hSession, CKM_ECDSA, hPrivKey)
    HSM-->>KSP: CKR_OK

    KSP->>HSM: C_Sign(hSession, pbHash, 32, NULL, &cbRawSig)
    note over HSM: DER size ≈ 70–72 bytes for P-256
    HSM-->>KSP: CKR_OK, cbRawSig=70

    KSP->>KSP: pbSignature == NULL<br/>→ size = P11_EcCoordSize("ECDSA_P256") × 2<br/>→ *pcbResult = 64

    KSP->>Session: P11_ReleaseSession(hSession)
    KSP-->>NCrypt: ERROR_SUCCESS, cbResult=64

    note over App: Step 2: actual signature + conversion

    App->>NCrypt: NCryptSignHash(..., pbSig, 64, &cbResult, 0)
    NCrypt->>KSP: KSP_SignHash(..., pbSig, 64)

    KSP->>Session: P11_AcquireSession(&hSession)
    KSP->>HSM: C_SignInit + C_Sign(pbHash, 32, pbRawSig, &cbDer)
    HSM-->>KSP: DER [30 44 02 20 <r> 02 20 <s>] (70 bytes)
    KSP->>Session: P11_ReleaseSession(hSession)

    KSP->>Utils: P11_DecodeDerEcdsaSignature("ECDSA_P256",<br/>pbDer, 70, pbSig, &cbOut)

    note over Utils: DER decoding:<br/>1. Skip SEQUENCE tag + length<br/>2. INTEGER r: extract, strip 0x00 sign byte, zero-pad to 32<br/>3. INTEGER s: same<br/>4. Copy r → pbSig[0..31]<br/>   Copy s → pbSig[32..63]

    Utils-->>KSP: pbSig = r‖s (64 bytes), ERROR_SUCCESS

    KSP-->>NCrypt: ERROR_SUCCESS, cbResult=64
    NCrypt-->>App: ERROR_SUCCESS
```

### ECDSA signature format

**A conformant PKCS#11 token already returns what CNG wants.** PKCS#11 v2.40
§2.3.1 specifies that `CKM_ECDSA` produces `r‖s`, each padded to the length
of the curve order — not DER. SoftHSM2 follows it: `OSSLECDSA.cpp` sizes the
buffer at `2 * len` and fills it with `BN_bn2bin(r)` then `BN_bn2bin(s)`.

So the normal path is a length check and a copy. `KSP_SignHash` compares the
signature length against `2 × P11_EcCoordSize()`; if they match, the bytes
pass through untouched.

> **This was wrong until session 10.** The provider decoded DER
> unconditionally, on the documented-but-false premise that SoftHSM2 returns
> DER. Every ECDSA signature was parsed as a structure it never was. No unit
> test caught it because the mock returned whatever DER the test itself had
> constructed; it surfaced the first time the provider ran against a second
> token (Kryoptic), as `NTE_INVALID_PARAMETER`. See
> [13 — Roadmap](./13-roadmap.md), phase 7.

The decoder below is retained as a **fallback**, selected only when the
signature length does not match the curve, for a token that returns the
OpenSSL EVP form instead.

### DER → r‖s decoding algorithm (fallback only)

```
Input:  SEQUENCE { INTEGER r, INTEGER s }  (DER format)
Output: r‖s  (fixed size cbCoord×2)

1. Check tag=0x30 (SEQUENCE)
2. Skip the sequence length
3. Read INTEGER r:
   a. Check tag=0x02
   b. Read length cbInt, point pbInt
   c. If pbInt[0] == 0x00 → skip (DER sign byte), cbInt--
   d. If cbInt > cbCoord → error (overflow)
   e. Copy into pbOut[cbCoord - cbInt .. cbCoord - 1]
      (right-aligned, zero-padded on the left)
4. Repeat for INTEGER s → pbOut[cbCoord .. 2*cbCoord - 1]
```

---

## Decrypt — RSA OAEP

```mermaid
sequenceDiagram
    participant App as Application
    participant NCrypt as ncrypt.dll
    participant KSP as ksp_crypto.c
    participant Session as p11_session.c
    participant HSM as SoftHSM2

    App->>NCrypt: NCryptDecrypt(hKey, pbCipher, 256,<br/>&oaepInfo, pbPlain, cbPlain, &cbResult,<br/>NCRYPT_PAD_OAEP_FLAG)

    note over NCrypt: oaepInfo = {<br/>  pszAlgId = BCRYPT_SHA256_ALGORITHM,<br/>  pbLabel = NULL, cbLabel = 0<br/>}

    NCrypt->>KSP: KSP_Decrypt(..., pPaddingInfo=&oaepInfo,<br/>dwFlags=NCRYPT_PAD_OAEP_FLAG)

    KSP->>KSP: Build CK_RSA_PKCS_OAEP_PARAMS:<br/>hashAlg = CKM_SHA256<br/>mgf     = CKG_MGF1_SHA256<br/>source  = CKZ_DATA_SPECIFIED<br/>pSourceData = NULL<br/>ulSourceDataLen = 0

    KSP->>KSP: mech = {CKM_RSA_PKCS_OAEP,<br/>  &oaepParams, sizeof oaepParams}

    KSP->>Session: P11_AcquireSession(&hSession)

    KSP->>HSM: C_DecryptInit(hSession,<br/>  {CKM_RSA_PKCS_OAEP, &params},<br/>  hPrivKey)
    HSM-->>KSP: CKR_OK

    KSP->>HSM: C_Decrypt(hSession,<br/>  pbCipher, 256,<br/>  pbPlain, &cbDecrypted)
    note over HSM: OAEP with SHA-256:<br/>1. RSAEP(pubKey, C) → EM<br/>2. OAEP-Decode(EM, hash, label)<br/>3. Return M (plaintext)
    HSM-->>KSP: CKR_OK, cbDecrypted = len(M)

    KSP->>Session: P11_ReleaseSession(hSession)
    KSP-->>NCrypt: ERROR_SUCCESS, cbResult=len(M)
    NCrypt-->>App: ERROR_SUCCESS
```

### OAEP hash and label mapping

`P11_BuildOaepParams()` fills `CK_RSA_PKCS_OAEP_PARAMS` from the caller's
`BCRYPT_OAEP_PADDING_INFO`. All five SHA-2 family hashes are supported:

| `pszAlgId` | `hashAlg` | `mgf` |
|-----------|-----------|-------|
| `BCRYPT_SHA1_ALGORITHM` | `CKM_SHA_1` | `CKG_MGF1_SHA1` |
| `KSP_SHA224_ALGORITHM` * | `CKM_SHA224` | `CKG_MGF1_SHA224` |
| `BCRYPT_SHA256_ALGORITHM` | `CKM_SHA256` | `CKG_MGF1_SHA256` |
| `BCRYPT_SHA384_ALGORITHM` | `CKM_SHA384` | `CKG_MGF1_SHA384` |
| `BCRYPT_SHA512_ALGORITHM` | `CKM_SHA512` | `CKG_MGF1_SHA512` |

\* `KSP_SHA224_ALGORITHM` (`L"SHA224"`) is this provider's own name. **CNG
defines no SHA-224 algorithm identifier** — Windows has no SHA-224 at all,
so there is no `BCRYPT_SHA224_ALGORITHM` and no standard caller can request
it. Only an application coded against this KSP will reach the SHA-224 rows
in this table and the PSS table above.

Any other name returns `NTE_NOT_SUPPORTED`. A `NULL` padding info, or a
`NULL` `pszAlgId`, defaults to SHA-1 — the CNG legacy behaviour.

When `pbLabel` is non-NULL and `cbLabel` is non-zero, the label is passed
through as `pSourceData` / `ulSourceDataLen`. A zero-length label is treated
as absent. Decryption with a different label than encryption fails, which is
the point of the label.

---

## SignHash — EdDSA (Ed25519 / Ed448)

EdDSA differs from every other signing path in three ways:

1. **No padding parameters — but Ed448 needs a mechanism parameter anyway.**
   Padding flags in `dwFlags` are ignored for both curves. `CKM_EDDSA`
   nevertheless takes `CK_EDDSA_PARAMS`, and the two curves differ:

   RFC 8032 defines five algorithms, not two. Ed25519 has a pure,
   context-free form, so an **absent** parameter selects it and a
   **present** one with `phFlag` false selects Ed25519ctx — a different
   scheme whose signatures no Ed25519 verifier accepts. Ed448 has no
   context-free form at all; its context is merely empty by default, and a
   token given no parameter answers `CKR_MECHANISM_PARAM_INVALID`.

   So the provider sends `CK_EDDSA_PARAMS{phFlag = CK_FALSE, no context}`
   for Ed448 and nothing for Ed25519. **This is not symmetry that can be
   tidied up**; both halves are fault-injected in
   `tests/linux/test_real_backend.c` and both are caught. The provider
   sent NULL for both until session 10, so Ed448 had never signed —
   SoftHSM2 accepts the bare mechanism for either curve, which is why it
   survived that long.
2. **No DER conversion.** The token returns the signature already in raw
   form, so `P11_DecodeDerEcdsaSignature()` is not called.
3. **The input is the message, not a digest.** EdDSA hashes internally, so
   what CNG calls the "hash" is passed through unchanged.

| Curve | Signature size | Public key size |
|-------|---------------:|----------------:|
| Ed25519 | 64 bytes | 32 bytes |
| Ed448 | 114 bytes | 57 bytes |

Export uses `BCRYPT_ECDSA_PUBLIC_GENERIC_MAGIC` and a single raw point
after the `BCRYPT_ECCKEY_BLOB` header — there is no X/Y split. X25519
exports the same shape but with `BCRYPT_ECDH_PUBLIC_GENERIC_MAGIC`, and
**the magic is load-bearing**: an X25519 key and an Ed25519 key are both
32 raw bytes, so on import nothing else distinguishes them. Import reads
it; identifying the curve from `cbKey` alone also collided X25519 with a
P-256 coordinate.

`KSP_ExportKey` dispatches on the curve family to reach this path at all.
It dispatched on the blob type alone until session 10, sending every
EC-family key to the X9.62 parser, so `P11_ExportEddsaPublicKey` was
unreachable from the provider's own entry point despite being unit-tested
directly. Against that parser a raw key is not merely rejected: one whose
first byte happens to be `0x04` parses as an uncompressed point and yields
a well-formed blob of nonsense, roughly one key in 256.

---

## Encrypt / Decrypt — AES

AES follows the CNG symmetric contract: the chaining mode and IV are **key
properties set before the operation**, not call arguments.

```
NCryptSetProperty(hKey, NCRYPT_CHAINING_MODE_PROPERTY, "ChainingModeGCM")
NCryptSetProperty(hKey, NCRYPT_INITIALIZATION_VECTOR, nonce, 12)
NCryptEncrypt(hKey, plaintext, ...)
```

| Chaining mode | PKCS#11 mechanism | IV | Mechanism parameter |
|---------------|-------------------|-----|---------------------|
| `ChainingModeECB` | `CKM_AES_ECB` | none | none |
| `ChainingModeCBC` | `CKM_AES_CBC` | 16 bytes | raw IV bytes |
| `ChainingModeCBC` + `NCRYPT_PAD_CIPHER_FLAG` | `CKM_AES_CBC_PAD` | 16 bytes | raw IV bytes |
| `ChainingModeCTR` | `CKM_AES_CTR` | 16 bytes | `CK_AES_CTR_PARAMS`, 32-bit counter |
| `ChainingModeGCM` | `CKM_AES_GCM` | 12 bytes typical | `CK_GCM_PARAMS`, tag from the auth info |
| `ChainingModeCCM` | `CKM_AES_CCM` | 7–13 bytes | `CK_CCM_PARAMS`, plaintext length up front |
| `ChainingModeCFB` | `CKM_AES_CFB8` **by default** | 16 bytes | raw IV bytes |
| `ChainingModeCFB` + `MessageBlockLength` = 16 | `CKM_AES_CFB128` | 16 bytes | raw IV bytes |

`ChainingModeCTR` is a KSP extension: CNG defines no standard string for
counter mode.

**CCM and CFB are gated on the capability probe, not refused outright.**
They used to return `NTE_NOT_SUPPORTED` from the property setter because
no SoftHSM2 mechanism was wired to them. That was right while nothing
could do them and wrong once the probe existed: which modes are available
is a property of the token, not of a list compiled into this provider.

**CFB's default feedback size is 8 bits, not the full block.** Microsoft's
documentation for `MessageBlockLength`: *"By default, this property is set
to 1 for 8-bit CFB. Setting it to the block size in bytes causes
full-block CFB to be used."* So a caller who selects `ChainingModeCFB` and
nothing else means CFB8, and mapping that to `CKM_AES_CFB128` would
produce ciphertext no other CNG implementation could decrypt. PKCS#11
defines mechanisms for 1, 8, 64 and 128-bit feedback; this provider wires
the two CNG can reach and refuses any other size rather than rounding it
to a different cipher.

**CCM is not an online mode.** `CK_CCM_PARAMS.ulDataLen` is the plaintext
length and the token needs it before any data arrives — on decryption that
is the ciphertext minus the MAC. That is the practical difference from
GCM, which streams.

### Nonce, AAD and tag

For GCM and CCM these come from `BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO`,
passed as `pPaddingInfo`. That is the standard CNG route and the only
correct one.

Additional authenticated data used to be supplied through
`NCRYPT_AUTH_TAG_LENGTH`, which never meant that. Microsoft: *"The
authentication tag lengths that are supported by the algorithm. This
property is a `BCRYPT_AUTH_TAG_LENGTHS_STRUCT` structure. This property
only applies to algorithms."* It reports a range, it is read-only, and it
is not per-key. Setting it copied the caller's bytes into the key's AAD
buffer, so an application that legitimately wrote a tag length would have
had those four bytes become GCM AAD and fail authentication — and AAD had
no correct route at all. Setting it is now refused; reading it returns the
range, which differs between GCM (12–16, step 1) and CCM (4–16, step 2).

The key-property IV remains a fallback when no auth info is supplied, so
callers written against this provider before the auth-info route existed
keep working.

> **The IV is consumed by the operation.** Set it again before decrypting
> the ciphertext you just produced, exactly as with BCrypt.

`KSP_Encrypt` rejects asymmetric keys with `NTE_NOT_SUPPORTED`: RSA
encryption is a public-key operation that BCrypt performs on the exported
public key, not something a storage provider does.

---

## SecretAgreement / DeriveKey — ECDH

ECDH is a two-call sequence. `NCryptSecretAgreement` produces an opaque
`NCRYPT_SECRET_HANDLE`; `NCryptDeriveKey` turns it into key material.

```mermaid
sequenceDiagram
    participant App as Application
    participant KSP as ksp_crypto.c
    participant HSM as SoftHSM2

    note over App: Party A holds hPrivA, and hPubB<br/>imported from party B's blob

    App->>KSP: NCryptSecretAgreement(hPrivA, hPubB, &hSecret, 0)

    KSP->>KSP: Check both curves match<br/>(P11_EcCoordSize equal), else NTE_BAD_ALGID
    KSP->>HSM: C_GetAttributeValue(hPubB, CKA_EC_POINT)
    HSM-->>KSP: DER OCTET STRING { 04 || X || Y }
    KSP->>KSP: Strip the DER wrapper —<br/>CKM_ECDH1_DERIVE wants the raw point

    KSP->>HSM: C_DeriveKey(CKM_ECDH1_DERIVE,<br/>  {kdf=CKD_NULL, pPublicData=raw point},<br/>  hPrivA, template, &hDerived)
    note over HSM: Computes Z = d_A · Q_B<br/>CKD_NULL → raw Z, no KDF
    HSM-->>KSP: CKR_OK, hDerived

    KSP->>KSP: Wrap in KSP_SECRET<br/>{magic, hDerived, len}
    KSP-->>App: NCRYPT_SECRET_HANDLE

    App->>KSP: NCryptDeriveKey(hSecret, "TRUNCATE", ...)
    KSP->>HSM: C_GetAttributeValue(hDerived, CKA_VALUE)
    HSM-->>KSP: raw Z bytes
    KSP-->>App: shared secret

    App->>KSP: NCryptFreeObject(hSecret)
    KSP->>HSM: C_DestroyObject(hDerived)
```

| Curve | Shared secret size |
|-------|-------------------:|
| P-256 | 32 bytes |
| P-384 | 48 bytes |
| P-521 | 66 bytes |

Two constraints are enforced before any PKCS#11 call:

- **Both keys must be on the same curve**, or the call returns
  `NTE_BAD_ALGID`. `P11_EcCoordSize()` on each algorithm name is the check.
- **The private key must have a real private object** and the public key a
  real public object, or the call returns `NTE_BAD_KEY`. This is why
  Phase 3's import fix matters: an imported peer key with
  `CK_INVALID_HANDLE` could not be used as an ECDH peer.

### Supported KDFs

`KSP_DeriveKey` implements `BCRYPT_KDF_RAW_SECRET` (`"TRUNCATE"`) only,
returning the raw Z value. A `NULL` KDF name is treated as the raw secret.
Hash-based KDFs return `NTE_NOT_SUPPORTED` — request the raw secret and run
the KDF with BCrypt.

The derived secret object is created with `CKA_EXTRACTABLE=TRUE` and
`CKA_TOKEN=FALSE`: it is a short-lived session object that exists only so
its `CKA_VALUE` can be read back, and `KSP_FreeSecret` destroys it.

---

## ExportKey — RSA public key → BCRYPT_RSAKEY_BLOB

```mermaid
sequenceDiagram
    participant App as Application
    participant NCrypt as ncrypt.dll
    participant KSP as ksp_crypto.c
    participant Utils as p11_utils.c
    participant Session as p11_session.c
    participant HSM as SoftHSM2

    App->>NCrypt: NCryptExportKey(hKey, 0,<br/>BCRYPT_RSAPUBLIC_BLOB, NULL,<br/>pbOut, cbOut, &cbResult, 0)
    NCrypt->>KSP: KSP_ExportKey(..., L"RSAPUBLICBLOB", ...)

    KSP->>Session: P11_AcquireSession(&hSession)

    KSP->>Utils: P11_ExportRsaPublicKey(hSession, hPubKey,<br/>&pbBlob, &cbBlob)

    Utils->>HSM: C_GetAttributeValue(hSession, hPubKey,<br/>  {CKA_MODULUS, NULL, 0})
    HSM-->>Utils: cbModulus = 256 (for 2048 bits)

    Utils->>Utils: Allocate pbModulus[256]
    Utils->>HSM: C_GetAttributeValue(..., CKA_MODULUS, pbModulus)
    HSM-->>Utils: 256 bytes (big-endian)

    Utils->>HSM: C_GetAttributeValue(..., CKA_PUBLIC_EXPONENT, NULL)
    HSM-->>Utils: cbExponent = 3 (65537 = 01 00 01)

    Utils->>Utils: Allocate pbExponent[3]
    Utils->>HSM: C_GetAttributeValue(..., CKA_PUBLIC_EXPONENT, pbExponent)
    HSM-->>Utils: [01 00 01]

    Utils->>Utils: cbBlob = sizeof(BCRYPT_RSAKEY_BLOB) + 3 + 256<br/>Allocate pbBlob[cbBlob]

    note over Utils: Build BCRYPT_RSAKEY_BLOB:<br/>Magic       = BCRYPT_RSAPUBLIC_MAGIC<br/>BitLength   = 2048<br/>cbPublicExp = 3<br/>cbModulus   = 256<br/>cbPrime1    = 0<br/>cbPrime2    = 0<br/>+ [01 00 01] (exponent)<br/>+ [N…N] 256 bytes (modulus)

    Utils-->>KSP: pbBlob, cbBlob, ERROR_SUCCESS
    KSP->>Session: P11_ReleaseSession(hSession)

    KSP->>KSP: memcpy(pbOut, pbBlob, cbBlob)<br/>*cbResult = cbBlob

    KSP-->>NCrypt: ERROR_SUCCESS
    NCrypt-->>App: ERROR_SUCCESS
```

### BCRYPT_RSAKEY_BLOB memory layout

```
Offset  Size    Content
──────  ──────  ──────────────────────────────────────────
0       4       Magic = 0x31415352 ('RSA1' = RSAPUBLIC)
4       4       BitLength = 2048
8       4       cbPublicExp = 3
12      4       cbModulus = 256
16      4       cbPrime1 = 0
20      4       cbPrime2 = 0
24      3       Public exponent [01 00 01]
27      256     Modulus N (big-endian)
```

---

## ExportKey — EC public key → BCRYPT_ECCKEY_BLOB

```mermaid
sequenceDiagram
    participant KSP as ksp_crypto.c
    participant Utils as p11_utils.c
    participant Session as p11_session.c
    participant HSM as SoftHSM2

    KSP->>Utils: P11_ExportEcPublicKey(hSession, hPubKey,<br/>&pbBlob, &cbBlob)

    Utils->>HSM: C_GetAttributeValue(..., CKA_EC_POINT, NULL)
    HSM-->>Utils: cbEcPoint = 67 (P-256: 2 + 1 + 32 + 32)

    Utils->>HSM: C_GetAttributeValue(..., CKA_EC_POINT, pbEcPoint)
    note over HSM: Format returned by SoftHSM2:<br/>DER OCTET STRING wrapping:<br/>04 41 → TAG(OCTET STRING) LEN=65<br/>  04   → uncompressed point<br/>  Qx   → 32 bytes<br/>  Qy   → 32 bytes

    HSM-->>Utils: [04 41 04 <Qx 32 bytes> <Qy 32 bytes>]

    Utils->>Utils: Detect DER OCTET STRING wrapper<br/>(pbPoint[0]==0x04 && pbPoint[2]==0x04)<br/>→ skip first 2 bytes<br/>→ point to [04 Qx Qy]

    Utils->>Utils: cbCoord = (67 - 2 - 1) / 2 = 32<br/>cbBlob = sizeof(BCRYPT_ECCKEY_BLOB) + 64

    note over Utils: Build BCRYPT_ECCKEY_BLOB:<br/>dwMagic = BCRYPT_ECDSA_PUBLIC_P256_MAGIC<br/>cbKey   = 32<br/>+ Qx (32 bytes)<br/>+ Qy (32 bytes)

    Utils-->>KSP: pbBlob, cbBlob=72, ERROR_SUCCESS
```

### BCRYPT_ECCKEY_BLOB memory layout

```
Offset  Size    Content (P-256)
──────  ──────  ──────────────────────────────────────────
0       4       dwMagic = 0x31534345 (ECDSA P-256 public)
4       4       cbKey = 32
8       32      Qx (X coordinate of the public point)
40      32      Qy (Y coordinate of the public point)
```

---

## ImportKey — RSA public key

```mermaid
sequenceDiagram
    participant App as Application
    participant NCrypt as ncrypt.dll
    participant KSP as ksp_crypto.c
    participant Session as p11_session.c
    participant HSM as SoftHSM2

    App->>NCrypt: NCryptImportKey(hProv, 0,<br/>BCRYPT_RSAPUBLIC_BLOB, NULL,<br/>&hKey, pbData, cbData, 0)
    NCrypt->>KSP: KSP_ImportKey(..., L"RSAPUBLICBLOB",<br/>pbData, cbData)

    KSP->>KSP: Parse BCRYPT_RSAKEY_BLOB:<br/>pbExp = pbData + sizeof(header)<br/>pbMod = pbExp + cbPublicExp

    KSP->>Session: P11_AcquireSession(&hSession)

    KSP->>HSM: C_CreateObject(hSession, template, N, &hPubObj)

    note over HSM: Template:<br/>CKA_CLASS=CKO_PUBLIC_KEY<br/>CKA_KEY_TYPE=CKK_RSA<br/>CKA_TOKEN=FALSE  (session only)<br/>CKA_MODULUS=pbMod<br/>CKA_PUBLIC_EXPONENT=pbExp<br/>CKA_MODULUS_BITS=BitLength<br/>CKA_VERIFY=TRUE

    HSM-->>KSP: CKR_OK, hPubObj

    KSP->>Session: P11_ReleaseSession(hSession)

    KSP->>KSP: AllocZero(KSP_KEY)<br/>hPubKey=hPubObj<br/>hPrivKey=INVALID (no private key)<br/>szAlgId="RSA"

    KSP-->>NCrypt: hKey, ERROR_SUCCESS
```

> **Note:** Private key import returns `NTE_NOT_SUPPORTED`.
> Private keys never leave SoftHSM2 (`CKA_EXTRACTABLE=FALSE`).

---

## ImportKey — EC public key

EC import follows the same shape as RSA but must rebuild `CKA_EC_POINT`
from the blob's X and Y coordinates.

```
BCRYPT_ECCKEY_BLOB { dwMagic, cbKey } || X (cbKey) || Y (cbKey)
           │
           ▼  P11_BuildEcPointDer()
DER OCTET STRING { 0x04 || X || Y }
           │
           ▼  C_CreateObject
CKO_PUBLIC_KEY { CKA_KEY_TYPE=CKK_EC, CKA_EC_PARAMS=<curve OID>,
                 CKA_EC_POINT=<DER>, CKA_VERIFY=TRUE, CKA_DERIVE=TRUE }
```

The curve is identified from `cbKey`: 32 → P-256, 48 → P-384, 66 → P-521.
Any other size returns `NTE_BAD_ALGID`.

`P11_BuildEcPointDer()` selects the DER length form by size. A P-256 point
is 65 bytes and uses the short form (`04 41 04 …`); a P-521 point is 133
bytes and needs the long form (`04 81 85 04 …`). Getting this wrong is the
classic P-521 bug — the same asymmetry appears when *reading*
`CKA_EC_POINT` back in `P11_ExportEcPublicKey`.

Validation before any PKCS#11 call:

| Condition | Result |
|-----------|--------|
| `cbData < sizeof(BCRYPT_ECCKEY_BLOB)` | `NTE_INVALID_PARAMETER` |
| `cbData < header + 2 × cbKey` | `NTE_INVALID_PARAMETER` |
| `cbKey` not 32 / 48 / 66 | `NTE_BAD_ALGID` |

The resulting key is marked `bSessionObject = TRUE`, so `KSP_FreeKey`
destroys the session object instead of leaking it. `CKA_DERIVE=TRUE` is set
so the imported key can serve as an ECDH peer.

---

## Importing raw symmetric key material

`NCryptImportKey` accepts `BCRYPT_KEY_DATA_BLOB` — a
`BCRYPT_KEY_DATA_BLOB_HEADER` followed by `cbKeyData` bytes of key.

| `cbKeyData` | Stored as | Algorithm reported |
|-------------|-----------|--------------------|
| 16, 24, 32 | `CKK_AES` | `AES` |
| anything else | `CKK_GENERIC_SECRET` | `HMAC_SHA256` |

The blob carries no algorithm name, so length is the only signal available.

`cbKeyData` is caller-supplied and is checked against the bytes actually
present before any of them are read; a header magic or version that does
not match returns `NTE_BAD_DATA`, and a length of zero or one larger than
the buffer returns `NTE_INVALID_PARAMETER`.

The imported object is created `CKA_EXTRACTABLE=FALSE`, exactly like every
key this provider generates.

### Export is refused, deliberately

`NCryptExportKey` with `BCRYPT_KEY_DATA_BLOB` returns `NTE_NOT_SUPPORTED`
and logs why. Because the key is not extractable, `C_GetAttributeValue`
would refuse `CKA_VALUE` and the failure would otherwise surface as a
generic PKCS#11 error several layers down.

This is not a gap waiting to be filled. Making export work would mean
creating keys `CKA_EXTRACTABLE=TRUE` — weakening every deployment to
satisfy one blob type. Material goes in; from then on only the token uses
it. Callers that need the bytes back should keep their own copy.

---

## Key derivation (`NCryptDeriveKey`)

| KDF | Status |
|-----|--------|
| `BCRYPT_KDF_RAW_SECRET` (`L"TRUNCATE"`) | Returns the raw Z |
| `BCRYPT_KDF_HASH` (`L"HASH"`) | `Hash(prepend ‖ Z ‖ append)` |
| `BCRYPT_KDF_HKDF` (`L"HKDF"`) | RFC 5869 extract-and-expand |
| `BCRYPT_KDF_HMAC` (`L"HMAC"`) | `HMAC(key, prepend ‖ Z ‖ append)` |
| `BCRYPT_KDF_TLS_PRF` (`L"TLS_PRF"`) | TLS **1.2** PRF (RFC 5246 §5) |

### `BCRYPT_KDF_HASH`

Parameters come from the `NCryptBufferDesc`:

| Buffer type | Meaning |
|-------------|---------|
| `KDF_HASH_ALGORITHM` | Hash name. **Absent means SHA-1** — the documented CNG default, not a choice made here |
| `KDF_SECRET_PREPEND` | Bytes hashed before Z |
| `KDF_SECRET_APPEND` | Bytes hashed after Z |

SHA-1, SHA-224\*, SHA-256, SHA-384 and SHA-512 are accepted; any other name
returns `NTE_BAD_ALGID`. Several `PREPEND` or `APPEND` buffers may be given
and are concatenated in the order they appear, which the test suite asserts
directly rather than inferring from the output length.

The digest runs on the token via `C_DigestInit` / `C_DigestUpdate` /
`C_DigestFinal`. That is **not** a security boundary — `CKD_NULL` has
already handed the raw Z to the provider — but it keeps the KSP free of its
own crypto implementation and reuses mechanisms SoftHSM2 certainly has.

Output is exactly one digest. A shorter buffer returns
`NTE_BUFFER_TOO_SMALL` with the required size, and derives nothing.

\* SHA-224 uses this provider's own `KSP_SHA224_ALGORITHM`; CNG has no
SHA-224 identifier.

### `BCRYPT_KDF_HKDF`

RFC 5869, in two stages:

```
PRK  = HMAC(salt, Z)                          extract
T(i) = HMAC(PRK, T(i-1) ‖ info ‖ byte(i))     expand
OKM  = T(1) ‖ T(2) ‖ … truncated to the request
```

| Buffer type | Meaning |
|-------------|---------|
| `KDF_HASH_ALGORITHM` | Hash name; SHA-1 when absent |
| `KDF_HKDF_SALT` | Optional. Absent is the RFC's "no salt" case |
| `KDF_HKDF_INFO` | Optional context |

Output may be any length up to 255 × HashLen, as the RFC allows; beyond that
returns `NTE_INVALID_PARAMETER`.

**Why this is more than a longer digest chain.** HKDF is *keyed*, and
PKCS#11 has no "HMAC these bytes with that key" call — the key must be an
object first. Every HMAC here is therefore `C_CreateObject`, `C_SignInit`,
`C_Sign`, `C_DestroyObject`. The destroy runs even when signing fails; a
long expansion that leaked one generic secret per round would fill the
token. The test suite asserts creates and destroys stay equal, and fault
injection confirms it notices when they do not.

### `BCRYPT_KDF_HMAC`

A single `HMAC(key, prepend ‖ Z ‖ append)`. The key comes from a
`KDF_HMAC_KEY` buffer; absent means an empty key, which HMAC's padding
rules make well defined.

CNG also defines `KDF_USE_SECRET_AS_HMAC_KEY_FLAG`, passed in `dwFlags`.
With it set, **Z becomes the key** and leaves the message, so the result is
`HMAC(Z, prepend ‖ append)`. That flag is honoured rather than ignored: the
alternative is silently computing something different from what the caller
asked for, and the two results share no structure.

### `BCRYPT_KDF_TLS_PRF`

```
A(0)   = label ‖ seed
A(i)   = HMAC(secret, A(i-1))
output = HMAC(secret, A(1) ‖ label ‖ seed) ‖
         HMAC(secret, A(2) ‖ label ‖ seed) ‖ …
```

| Buffer type | Meaning |
|-------------|---------|
| `KDF_TLS_PRF_LABEL` | The PRF label |
| `KDF_TLS_PRF_SEED` | The seed |
| `KDF_TLS_PRF_PROTOCOL` | Optional; little-endian version word |
| `KDF_HASH_ALGORITHM` | Hash for the 1.2 PRF; SHA-1 when absent |

**TLS 1.0 and 1.1 are refused**, returning `NTE_NOT_SUPPORTED`. Their PRF is
a different construction — the secret split in half, `P_MD5` of one half
XORed with `P_SHA1` of the other — which exists only to use MD5. Both
protocol versions are deprecated by **RFC 8996**, so this provider does not
implement the primitive rather than adding MD5-based key derivation to a new
codebase. A caller that asks gets a clear refusal instead of a silently
different key.

All KDFs share the same keyed machinery, so each HMAC is still a
create/sign/destroy cycle and the suite asserts no key object leaks across a
multi-block expansion.

---

## VerifySignature

`NCryptVerifySignature` reaches the provider through the `VerifySignature`
slot, which was a stub returning `NTE_NOT_SUPPORTED` until session 14. It
now goes to `C_VerifyInit` + `C_Verify`.

It mirrors `SignHash` deliberately, including the parts that look like they
could be simplified:

| | `SignHash` | `VerifySignature` |
|---|---|---|
| Object used | `hPrivKey`, or `hSecretKey` for a MAC key | `hPubKey`, or `hSecretKey` for a MAC key |
| ECDSA format | raw `r‖s` through, no conversion | raw `r‖s` through, no conversion |
| Ed25519 | `CKM_EDDSA`, **no** params | `CKM_EDDSA`, **no** params |
| Ed448 | `CKM_EDDSA` + `CK_EDDSA_PARAMS` | `CKM_EDDSA` + `CK_EDDSA_PARAMS` |

A key with no public object cannot verify and says so with
`NTE_INVALID_HANDLE` rather than reaching for the private one.

`CKR_SIGNATURE_INVALID` maps to `NTE_BAD_SIGNATURE`. **That is a verdict,
not a malfunction** — the caller asked a question and got the answer no.

Unlike a size query, `C_Verify` completes its operation whatever the
verdict, so the session returns to the pool clean and the failure mode that
made size queries poison the pool does not arise here.
