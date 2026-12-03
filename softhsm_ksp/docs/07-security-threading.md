# Security and threading

## Concurrency model

### Thread-safety guarantees

| Component | Mechanism | Scope |
|-----------|-----------|-------|
| Singleton initialisation | `InitOnceExecuteOnce` | Entire process |
| Session pool | `CreateSemaphore` (counter) | Pool access |
| Free slot search | `CRITICAL_SECTION csPool` | Slot list |
| Per-session operation | `CRITICAL_SECTION cs[i]` | Individual session |
| SoftHSM2 (internal) | `CKF_OS_LOCKING_OK` | PKCS#11 library |

### Key invariant

> Two threads can perform cryptographic operations **simultaneously**
> because each uses a distinct session from the pool (different `CK_SESSION_HANDLE`).
> `CKF_OS_LOCKING_OK` tells the module it will be called from several
> threads, which PKCS#11 v2.40 §5.4 requires before an application may
> rely on the module's own locking.

### This is tested, not asserted

Until session 11 the paragraph above was a claim about code nobody had run
concurrently. `tests/linux/test_concurrent.c` now runs **32 threads over
the pool of 16 sessions** against a live token — more threads than
sessions on purpose, so every thread blocks on the semaphore and reuses a
session another thread has just returned.

**Correctness is checked by value, not by return code.** The failure mode
that matters here is silent: if two threads' operations cross, the likely
result is not a crash but a signature computed with the wrong key,
returned with `ERROR_SUCCESS`. RSA PKCS#1 v1.5 is deterministic, so each
reference signature is computed single-threaded and recomputed under
contention and compared byte for byte. ECDSA cannot serve this purpose —
it is randomised, and two correct signatures over one hash differ.

The suite is also run under ThreadSanitizer, which answers a different
question: a race is timing-dependent, so a clean run proves little, while
TSan reports the race whether or not it corrupted anything that time.

Each claim about what the suite detects was established by injecting the
defect. Removing the pool lock from `P11_AcquireSession` is caught by TSan
and **not** by the value checks; a release freeing the wrong entry is
caught by the value checks and not by TSan. Neither tool subsumes the
other, which is why both run in CI.

---

## Diagram — Concurrent access to the session pool

```mermaid
sequenceDiagram
    participant T1 as Thread 1
    participant T2 as Thread 2
    participant T3 as Thread 3 (waiting)
    participant Sem as Semaphore (16)
    participant Pool as Pool[0..15]

    note over Sem: Initial state: count=16

    T1->>Sem: WaitForSingleObject → count=15
    T2->>Sem: WaitForSingleObject → count=14

    T1->>Pool: EnterCS(csPool), slot[0].bInUse=TRUE, LeaveCS
    T2->>Pool: EnterCS(csPool), slot[1].bInUse=TRUE, LeaveCS

    T1->>Pool: C_Sign() on session[0]
    T2->>Pool: C_Sign() on session[1]
    note over T1,T2: Concurrency OK — distinct sessions

    note over T3: Pool full (all 16 sessions in use)
    T3->>Sem: WaitForSingleObject(5000ms) → BLOCKED

    T1->>Pool: slot[0].bInUse=FALSE
    T1->>Sem: ReleaseSemaphore → count=1

    note over T3: Unblocked
    T3->>Sem: WaitForSingleObject → count=0
    T3->>Pool: slot[0].bInUse=TRUE
```

---

## Secure PIN handling

```mermaid
flowchart TD
    A["GetEnvironmentVariableA(SOFTHSM2_PIN_ENV,\nszPin, sizeof szPin)"]
    A --> B{Variable defined?}
    B -- No --> C["szPin = SOFTHSM2_PIN_DEFAULT\n= '1234'"]
    B -- Yes --> D["szPin = value read"]
    C --> E["C_Login(hSession, CKU_USER,\nszPin, strlen(szPin))"]
    D --> E
    E --> F["SecureZeroMemory(szPin, sizeof szPin)"]
    note right of F: Immediately erases the PIN<br/>from the stack/heap to prevent<br/>it from remaining accessible in memory
    F --> G["CK_RV result"]
```

> **Production recommendation**: never store the PIN in an environment variable
> in production. Use a secrets vault (Windows DPAPI, Azure Key Vault, etc.)

---

## Handle validation

Every KSP function validates incoming handles before any processing:

```mermaid
flowchart LR
    H["NCRYPT_PROV_HANDLE hProv"]
    A["(KSP_PROVIDER *)hProv"]
    B{"pProv != NULL\nand\npProv->dwMagic ==\nKSP_PROVIDER_MAGIC ?"}
    OK["Normal processing"]
    ERR["NTE_INVALID_HANDLE\nor NTE_INVALID_PARAMETER"]

    H --> A --> B
    B -- Yes --> OK
    B -- No --> ERR
```

```mermaid
flowchart LR
    H["NCRYPT_KEY_HANDLE hKey"]
    A["(KSP_KEY *)hKey"]
    B{"pKey != NULL\nand\npKey->dwMagic ==\nKSP_KEY_MAGIC ?"}
    OK["Normal processing"]
    ERR["NTE_INVALID_HANDLE"]

    H --> A --> B
    B -- Yes --> OK
    B -- No --> ERR
```

ECDH introduces a third handle type with its own magic, validated by
`KSP_IsValidSecret()`:

```mermaid
flowchart LR
    H["NCRYPT_SECRET_HANDLE hSecret"]
    A["(KSP_SECRET *)hSecret"]
    B{"pSecret != NULL\nand\npSecret->dwMagic ==\nKSP_SECRET_MAGIC ?"}
    OK["Normal processing"]
    ERR["NTE_INVALID_HANDLE"]

    H --> A --> B
    B -- Yes --> OK
    B -- No --> ERR
```

| Handle type | Struct | Magic | Value |
|-------------|--------|-------|-------|
| `NCRYPT_PROV_HANDLE` | `KSP_PROVIDER` | `KSP_PROVIDER_MAGIC` | `0x4B535050` (`'KSPP'`) |
| `NCRYPT_KEY_HANDLE` | `KSP_KEY` | `KSP_KEY_MAGIC` | `0x4B53504B` (`'KSPK'`) |
| `NCRYPT_SECRET_HANDLE` | `KSP_SECRET` | `KSP_SECRET_MAGIC` | `0x4B535053` (`'KSPS'`) |

The magic numbers serve as canaries: if a caller passes an arbitrary pointer
or a handle from another provider, the magic check fails before any potentially
dangerous dereference. Each magic is zeroed on free, so a double-free or
use-after-free is caught by the same check rather than dereferencing
released memory.

---

## Complete lifecycle of a KSP_KEY object

```mermaid
stateDiagram-v2
    [*] --> Allocated : KSP_CreatePersistedKey()

    Allocated --> Partial : always — nothing is generated at create

    Partial --> Modifiable : SetKeyProperty(LENGTH)
    Modifiable --> Partial : (can modify multiple times)
    Partial --> Generated : KSP_FinalizeKey()\n→ C_GenerateKeyPair

    Generated --> InUse : KSP_SignHash / KSP_Decrypt / KSP_ExportKey
    InUse --> Generated : (after each operation)

    Generated --> [*] : KSP_DeleteKey()\n→ C_DestroyObject × 2\n→ HeapFree

    Generated --> [*] : KSP_FreeKey()\n→ HeapFree (PKCS#11 object remains on token)
```

---

## Security countermeasures

### Non-exportable keys

All private and secret keys are created with:
```c
{ CKA_EXTRACTABLE, &bFalse, sizeof(bFalse) }  // FALSE
{ CKA_SENSITIVE,   &bTrue,  sizeof(bTrue)  }  // TRUE
```

This covers every family: RSA, ECDSA, ECDH, EdDSA private keys and AES /
HMAC secret keys. Attempting to export a private key → immediate
`NTE_NOT_SUPPORTED` (without any PKCS#11 call).

### The one deliberately extractable object

The shared secret produced by `KSP_SecretAgreement` is the single exception.
It is created as a **session object** with:

```c
{ CKA_TOKEN,       &bFalse, sizeof(bFalse) }  // never written to the token
{ CKA_SENSITIVE,   &bFalse, sizeof(bFalse) }
{ CKA_EXTRACTABLE, &bTrue,  sizeof(bTrue)  }  // so CKA_VALUE can be read
```

This is required by the contract: `NCryptDeriveKey` must hand the caller
raw key material, which means reading `CKA_VALUE` back. Three properties
bound the exposure:

- It never touches persistent storage (`CKA_TOKEN=FALSE`).
- `KSP_FreeSecret` destroys the object with `C_DestroyObject`.
- The buffer read from `CKA_VALUE` is zeroed with `SecureZeroMemory()`
  before being freed, on both the success and the buffer-too-small path.

### Imported public keys are session objects

`KSP_ImportKey` creates public key objects with `CKA_TOKEN=FALSE` and marks
the wrapper `bSessionObject = TRUE`, so `KSP_FreeKey` destroys them. Without
this, every import would leak an object into the session for the lifetime of
the process.

### No static link to softhsm2.dll

The DLL is loaded via `LoadLibrary` only, which avoids:
- Build-time dependency
- ABI compatibility issues between versions
- Unnecessary loading when SoftHSM2 is absent

### Sensitive memory zeroing

- PIN: `SecureZeroMemory()` after `C_Login()`
- ECDH shared secret: `SecureZeroMemory()` after copying to the caller's
  buffer, and also on the `NTE_BUFFER_TOO_SMALL` path
- Hash and signature buffers are **not** zeroed because they are not secret
- AES IVs are not secret and are not zeroed; the key material behind them
  never leaves SoftHSM2

---

## Logging and debugging

```mermaid
sequenceDiagram
    participant App as Application
    participant KSP as KSP (any function)
    participant Log as logging.c
    participant DBG as DebugView (Sysinternals)

    note over App: KSP_DEBUG=1 in the environment

    App->>KSP: Any call
    KSP->>Log: LOG_ENTER("KSP_SignHash")
    Log->>Log: g_bDebugEnabled == TRUE
    Log->>DBG: OutputDebugStringA("[SOFTHSM_KSP] KSP_SignHash: enter\n")

    KSP->>KSP: Processing...

    KSP->>Log: LOG_INFO("hPrivKey=0x%lX", hPrivKey)
    Log->>DBG: OutputDebugStringA("[SOFTHSM_KSP] hPrivKey=0x6\n")

    KSP->>Log: LOG_LEAVE("KSP_SignHash", ERROR_SUCCESS)
    Log->>DBG: OutputDebugStringA("[SOFTHSM_KSP] KSP_SignHash: leave status=0x00000000\n")
```

### Log message format

```
[SOFTHSM_KSP] <FunctionName>: enter
[SOFTHSM_KSP] <FunctionName>: <key>=<value>
[SOFTHSM_KSP] <FunctionName>: leave status=0x00000000
[SOFTHSM_KSP] <FunctionName>: ERROR status=0x80090009
```
