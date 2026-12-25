# ZYRO Connect — V3 Post-Quantum Cryptography (PQC) Migration Architecture

## Honest Status Statement
**ZYRO Connect V2 is NOT post-quantum secure.** Active V2 traffic uses classical Web Crypto primitives (`ECDH P-256`, `HKDF-SHA-256`, `AES-256-GCM`). No post-quantum security certification is claimed until the V3 hybrid profiles are implemented with audited libraries and independently assessed.

## V2 Crypto-Agile Foundation (Implemented)
The shared registry in `packages/shared/src/crypto-agility.ts` and Prisma schema (`Message.envelopeVersion`, `Message.algorithm`, `Message.keyId`, `MediaAttachment.envelopeVersion`, `MediaAttachment.algorithm`) allow replacing cryptographic primitives without rebuilding messaging, storage, or routing infrastructure:

| Profile ID | Envelope Version | Status | Implemented | KEM / Wrap | KDF | AEAD / Sig |
| --- | --- | --- | --- | --- | --- | --- |
| `ECDH-P256+HKDF-SHA256+AES-256-GCM` | `2` | `ACTIVE_V2` | **Yes** | ECDH P-256 | HKDF-SHA-256 | AES-256-GCM |
| `SENDER-KEY-P256+HKDF-SHA256+AES-256-GCM` | `2` | `ACTIVE_V2` | **Yes** | ECDH P-256 wrap | HKDF-SHA-256 | AES-256-GCM |
| `MEDIA-AES-256-GCM+ECDH-P256-WRAP` | `2` | `ACTIVE_V2` | **Yes** | ECDH P-256 wrap | HKDF-SHA-256 | AES-256-GCM |
| `HYBRID-X25519-MLKEM768+HKDF-SHA384+AES-256-GCM` | `3` | `PLANNED_V3_PQC` | **No** | X25519 + ML-KEM-768 | HKDF-SHA-384 | AES-256-GCM |
| `ML-DSA-65-DETACHED-SIGNATURE` | `3` | `PLANNED_V3_PQC` | **No** | — | — | ML-DSA-65 |

## No-Downgrade Enforcement
- Both client and backend reject deprecated protocols (`zyro-group-envelope-v1`, `plaintext`, `none`, `rc4`, `aes-128-ecb`) and `envelopeVersion < 2`.
- Backend rejects unimplemented V3 PQC algorithm identifiers so clients cannot spoof PQ headers before libraries are deployed.
- `negotiateHighestAlgorithm()` selects the highest mutually supported *implemented* algorithm without silent downgrade.

## Planned V3 Migration Steps
1. Integrate an audited hybrid PQ library supporting **ML-KEM-768** (FIPS 203) + **X25519** and **ML-DSA-65** (FIPS 204) (e.g. `liboqs` WASM / native bindings or PQ-ready MLS implementation).
2. Add PQ public key columns (`pqKemKeyPub`, `pqSigKeyPub`) alongside existing device keys in `Device`.
3. Flip `implemented: true` only after interop, negative downgrade, and independent cryptographic review tests pass.
4. Migrate devices progressively with explicit key-change notifications; never downgrade a PQ-capable pair back to classical-only silently.
