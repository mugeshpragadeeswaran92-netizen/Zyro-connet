# ZYRO Connect v2.5 — Encryption Architecture & Honest Security Status

> **Policy:** Never describe ZYRO Connect as "quantum-proof" or "unbreakable." All v2.5 post-quantum and MLS primitives use vetted MIT-licensed libraries (`@noble/post-quantum@0.8.0`, `@noble/hashes@2.5.1`, `@noble/ciphers@2.5.0`, `ts-mls@2.0.1`) — **implemented and tested, NOT yet independently third-party audited.**

## Honest Cryptographic Status Table

| Capability | Standard / Library | Platform Scope | Status |
| --- | --- | --- | --- |
| **Hybrid KEM (`X-Wing`)** | `X25519 + ML-KEM-768` (`@noble/post-quantum@0.8.0`) | Shared (`@zyro/shared`), API, Web/Node | **Implemented & Tested — Not Yet Independently Audited** |
| **Post-Quantum KEM** | NIST FIPS 203 `ML-KEM-768` (`@noble/post-quantum@0.8.0`) | Shared, API, Web/Node | **Implemented & Tested — Not Yet Independently Audited** |
| **Post-Quantum Signatures** | NIST FIPS 204 `ML-DSA-65` (`@noble/post-quantum@0.8.0`) | Shared, API, Web/Node | **Implemented & Tested — Not Yet Independently Audited** |
| **Hybrid KDF + AEAD** | `HKDF-SHA-384` + `AES-256-GCM` with canonical transcript AAD | Shared, API, Web/Node | **Implemented & Tested — Not Yet Independently Audited** |
| **Chunked Large-File AEAD** | Per-chunk monotonic counter nonce + SHA-384 finalization tag | Shared, API (`DriveManifestIntegrity`) | **Implemented & Tested — Not Yet Independently Audited** |
| **RFC 9420 MLS PQ Group Engine** | `ts-mls@2.0.1` (`MLS_256_XWING_AES256GCM_SHA256_MLDSA65`) | Node ESM verified (3-party FS/PCS/removal/replay) | **Implemented & Tested (ESM) — Not Yet Independently Audited** |
| **Key Transparency Log** | SHA-384 append-only hash-chained `KeyTransparencyLog` | PostgreSQL + API (`/api/pqc/transparency/verify`) | **Implemented & Tested — Not Yet Independently Audited** |
| **Conversation PQ No-Downgrade** | `ConversationSecurityPolicy` (`minSecurityRank = 300`) | API (`messaging.service.ts`) | **Implemented & Tested** |
| **Legacy v2.x Direct / Group / Media** | `ECDH P-256` + `HKDF-SHA-256` + `AES-256-GCM` | Web, Android (`MainActivity.kt`), iOS (`AppDelegate.swift`) | **Active Legacy Compatibility** *(NO FS/PCS on static ECDH)* |
| **Mobile Native PQC & MLS** | Shared Rust `openmls` + FIPS 203/204 via UniFFI / native plugins | Android / iOS | **Planned** *(current native bridges run classical P-256)* |
| **Independent 3rd-Party Crypto Audit** | External cryptographer review | All platforms | **Unsupported / Pending** |

## Architecture Diagram

```mermaid
flowchart LR
  subgraph Client["Client Devices (Web / Node / Mobile)"]
    A["X-Wing (X25519 + ML-KEM-768)"] --> K["HKDF-SHA-384"]
    K --> E["AES-256-GCM + Transcript AAD"]
    S["ML-DSA-65 Identity + Rotation Sig"] --> R["Device Registration / Rotation"]
    M["ts-mls RFC 9420 TreeKEM (FS + PCS)"] --> E
    F["Chunked AEAD (Unique Nonce/Chunk + SHA-384 Final Tag)"] --> D["User Google Drive (drive.file / appdata)"]
  end

  subgraph Server["ZYRO Backend (Zero Plaintext / Zero Keys)"]
    P["/api/pqc/* + Policy Engine (PQ_REQUIRED=300)"]
    KT["KeyTransparencyLog (SHA-384 Hash Chain)"]
    DR["/api/drive/* (OAuth PKCE + 1 GiB FOR UPDATE Quota)"]
    SEC["Admin Security Dashboard (No Plaintext / No Secrets)"]
  end

  R --> P
  P --> KT
  E --> P
  D --> DR
  P --> SEC
```

## Key Lifecycle & Limitations
- **No silent key regeneration:** Existing Android, iOS, and v2.5 PQ identities refuse silent overwrite.
- **No silent key substitution:** Rotating a registered `DevicePqcIdentity` requires a valid `ML-DSA-65` signature from the *previously registered* device key; unauthorized attempts return `403` and log a `CRITICAL` event.
- **Former group member retention:** Removing a member from MLS/groups cryptographically excludes them from all future epochs and new media keys, but cannot erase previously downloaded plaintext, ciphertext, or keys.
- **Recovery limitation:** If a user loses *every* authorized device *and* their user-held recovery secret, previously encrypted conversations and backups **cannot** be recovered.
