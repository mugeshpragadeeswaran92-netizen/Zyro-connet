# ZYRO Connect v2.6 — Encryption Architecture & Honest Security Status

**Organization:** Zyro Prints Private Limited  
**Policy:** Never describe ZYRO Connect as "quantum-proof" or "unbreakable." All v2.6 post-quantum and MLS primitives use vetted MIT-licensed libraries (`@noble/post-quantum@0.8.0`, `@noble/hashes@2.5.1`, `@noble/ciphers@2.5.0`, `ts-mls@2.0.1`) — **implemented and integration-tested, NOT yet independently third-party audited.**

## Honest Cryptographic Status Table

| Capability | Standard / Library | Platform Scope | Status |
| --- | --- | --- | --- |
| **Hybrid KEM (`X-Wing`)** | `X25519 + ML-KEM-768` (`@noble/post-quantum@0.8.0`) | Shared (`@zyro/shared`), API, Web (`ZyroApp` / `pqc-client`), Node | **Implemented & Integrated & Tested — Not Audited** |
| **Post-Quantum KEM** | NIST FIPS 203 `ML-KEM-768` (`@noble/post-quantum@0.8.0`) | Shared, API, Web, Node | **Implemented & Tested — Not Audited** |
| **Post-Quantum Signatures & Sender Auth** | NIST FIPS 204 `ML-DSA-65` (`signCanonicalMessageAuth`) | Shared, API (`messaging.service.ts`), Web (`pqc-client.ts`) | **Implemented & Integrated & Tested — Not Audited** |
| **Hybrid KDF + AEAD** | `HKDF-SHA-384` + `AES-256-GCM` with canonical transcript AAD | Shared, API, Web, Node | **Implemented & Integrated & Tested — Not Audited** |
| **Web Private Key Sealing** | Non-extractable Web Crypto `AES-256-GCM` master key in IndexedDB (`zyro_connect_pqc_v26`) | Web (`pqc-client.ts`) | **Implemented & Integrated — Not Hardware StrongBox Equivalent** |
| **RFC 9420 MLS PQ Group Engine** | `ts-mls@2.0.1` (`MLS_256_XWING_AES256GCM_SHA256_MLDSA65`) + `MlsGroupEpochState` | Shared (`mls.ts`), API (`/api/pqc/conversations/:id/mls/*`), Web (`ZyroApp`) | **Implemented & Integrated & Tested — Not Audited** |
| **Chunked Large-File AEAD + X-Wing DEK Wrap** | Per-chunk monotonic counter nonce + SHA-384 finalization tag + X-Wing DEK wrap | Shared, API (`drive.service.ts`), Web (`pqc-client.ts`) | **Implemented & Integrated & Tested — Not Audited** |
| **Key Transparency Log & Checkpoints** | SHA-384 serialized hash chain (`pg_advisory_xact_lock`) + ML-DSA-65 `KeyTransparencyCheckpoint` | PostgreSQL + API (`/api/pqc/transparency/verify`, `/checkpoint`) | **Implemented & Tested — Server-Controlled Key Model** |
| **Immutable Policy Ratchet** | `ConversationSecurityPolicy` (`HYBRID_PQ_REQUIRED` rank 300, `OWNER`/`ADMIN`-gated, row-locked) | API (`pqc.service.ts`, `messaging.service.ts`) + Web/Mobile fail-closed UI | **Implemented & Integrated & Tested** |
| **DM Per-Message Forward Secrecy (PQ Double Ratchet / PQXDH)** | Audited Signal PQXDH + Double Ratchet library | All platforms | **Not Implemented (v2.6 DM uses X-Wing per-message KEM + ML-DSA-65 auth without symmetric ratchet)** |
| **Mobile Native PQC & MLS** | Audited native Android/iOS ML-KEM/ML-DSA/MLS plugins | Flutter Android / iOS (`apps/mobile`) | **Blocked (No vetted native mobile PQC libs in offline SDK env) — Fails Closed (`CLASSICAL — NOT ALLOWED`)** |
| **Legacy v2.x Compatibility** | `ECDH P-256` + `HKDF-SHA-256` + `AES-256-GCM` | Web (legacy convs only), Android, iOS | **Active Legacy Profile (Forbidden when `HYBRID_PQ_REQUIRED`)** |
| **Independent 3rd-Party Crypto Audit** | External cryptographer review | All platforms | **Not Audited / Pending** |

## Architecture Diagram

```mermaid
flowchart LR
  subgraph WebClient["Web Browser (Next.js + Non-Extractable IDB Seal)"]
    A["X-Wing (X25519 + ML-KEM-768)"] --> K["HKDF-SHA-384"]
    K --> E["AES-256-GCM + Canonical Msg Auth (ML-DSA-65)"]
    M["ts-mls RFC 9420 TreeKEM (FS + PCS)"] --> E
    F["Chunked AEAD + X-Wing DEK Wrap + SHA-384 Manifest"] --> D["User Google Drive"]
  end

  subgraph MobileClient["Mobile (Flutter Android Keystore / iOS Keychain)"]
    MP["P-256 Native Bridge"] -->|If HYBRID_PQ_REQUIRED| BLOCK["FAIL CLOSED: CLASSICAL — NOT ALLOWED"]
  end

  subgraph Backend["NestJS + PostgreSQL (Zero Plaintext / Zero Keys)"]
    P["/api/pqc/* Immutable Policy + MLS Epoch Sync"]
    MSG["MessagingService (Preserves PQC/MLS Protocol + Verifies ML-DSA-65)"]
    KT["Serialized KT Log + Signed Checkpoint"]
    DR["/api/drive/* (appProperties + Size + X-Wing DEK Check)"]
  end

  E --> MSG
  M --> P
  P --> KT
  F --> DR
```
