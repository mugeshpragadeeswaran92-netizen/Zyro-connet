# ZYRO Connect — V2.4 → V2.5 → V3 Post-Quantum Migration Roadmap

## 1. Completed in v2.5
- Added real **MIT-licensed** NIST **FIPS 203 (`ML-KEM-768`)**, NIST **FIPS 204 (`ML-DSA-65`)**, and standardized **`X-Wing` (`X25519 + ML-KEM-768`)** in `packages/shared/src/pqc.ts`.
- Verified real 3-party **RFC 9420 MLS** (`ts-mls@2.0.1` `MLS_256_XWING_AES256GCM_SHA256_MLDSA65`) group lifecycle with forward secrecy, member removal exclusion, replay rejection, and post-compromise recovery (PCS).
- Added additive Prisma migration `20261225300000_v25_pqc_zero_knowledge` (zero drops, zero renames, zero data loss).
- Added dual-signature migration proof (`ecdsaMigrationSigB64` + `mlDsaSigB64`) linking existing v2.4 ECDSA P-256 device identities to new v2.5 PQ identities without silent substitution.
- Enforced fail-closed `HYBRID_PQ_REQUIRED` (`minSecurityRank = 300`) conversation policies in `messaging.service.ts`.

## 2. Preserved Legacy Compatibility
Existing v2.4 conversations default to `CLASSICAL_V2` (`minSecurityRank = 200`) until explicitly upgraded, ensuring zero disruption to existing Android, iOS, and web clients and historical messages.

## 3. Remaining V3 Steps Before Strong Production Claims
1. **Cross-platform native mobile PQC & MLS:** Integrate compiled Rust `openmls` + FIPS 203/204 via UniFFI / Flutter FFI on Android & iOS (blocked in this VM by Maven Central HTTP 429 and lack of macOS/Xcode).
2. **Independent cryptographic audit:** Commission external review of `packages/shared/src/pqc.ts`, `ts-mls` integration, key transparency proofs, and chunked file AEAD.
3. **Wire browser UI MLS state persistence:** Persist encrypted `ts-mls` client state inside non-extractable IndexedDB / Web Crypto wrappers for interactive web group sessions.
4. **Web refresh-token cookie migration:** Move web refresh tokens fully behind `HttpOnly; Secure; SameSite=Lax` cookies with CSRF double-submit protection alongside Bearer tokens for mobile clients.
5. **External transparency witness:** Periodically anchor `KeyTransparencyLog` SHA-384 head hashes outside the primary PostgreSQL database.
