# ZYRO Connect v2.6 — Security Test, Build, Benchmark & Release Gate Report

**Release Branch:** `feature/v2.6-pqc-first-remediation`  
**Tag:** `v2.6-baseline`  
**Organization:** Zyro Prints Private Limited  
**Date:** 2026-12-26  
**Audit / Assurance Status:** Implemented and automated-tested internally; **NOT independently third-party audited** and **NOT quantum-proof**.

---

## 1. Automated Verification Summary (Executed Against Live NestJS + PostgreSQL + Redis + Local Mock OAuth/Drive)

| Suite | Scope | Result |
| --- | --- | --- |
| `pnpm --filter @zyro/shared build && test` | Shared crypto-agility, PQC (`ML-KEM-768`, `ML-DSA-65`, `X-Wing`), canonical AAD & `ts-mls` wrapper unit tests | **11 passed, 0 failed** |
| `pnpm --filter @zyro/api exec prisma migrate deploy` (clean DB `zyro_clean_v26_test`) | All 5 additive migrations (`v2_baseline`, `v21_remediation`, `v24_hybrid_storage`, `v25_pqc_zero_knowledge`, `v26_pqc_first_hardening`) | **5/5 applied cleanly (exit 0)** |
| `pnpm --filter @zyro/api build` | NestJS production TypeScript compilation | **Passed (exit 0)** |
| `pnpm --filter @zyro/api test` | Package script (`node --test dist/**/*.test.js`) | **0 unit files (exit 0)**; API covered via live integration suites below |
| `pnpm --filter @zyro/web build` | Next.js production web build (strict CSP + `pqc-client.ts` + `ts-mls`) | **Passed (exit 0)** |
| `pnpm --filter @zyro/admin build` | Next.js Master Administration Portal build (`Security Monitor` tab) | **Passed (exit 0)** |
| `flutter analyze --no-pub --no-fatal-infos && flutter test --no-pub` | Flutter static analysis + reliability/policy-gate unit tests | **12 passed, 0 failed** |
| `node scripts/test-phase1-security.mjs` | Auth secrets enforcement, plaintext/isEncrypted rejection, RBAC, Admin MFA + TOTP replay, WS origin/call auth, device revocation | **17 passed, 0 failed** |
| `node scripts/test-v2-suite.mjs` | Email auth, lockout, crypto-agility, MIME/magic-byte media checks, signed download URLs, groups, status privacy, AI consent | **9 passed, 0 failed** |
| `node scripts/test-v21-remediation.mjs` | Key history notifications, group sender/epoch enforcement, removed-member media deny, refresh replay family revoke, WS eviction | **5 passed, 0 failed** |
| `node scripts/test-v22-crypto-concurrency.mjs` | ECDSA `registrationProof`, placeholder rejection, `FOR UPDATE` epoch serialization, media AAD tamper reject | **5 passed, 0 failed** |
| `node scripts/test-v23-interop-and-reliability.mjs` | Canonical group AAD, DER + IEEE-P1363 cross-platform ECDSA proofs, concurrent duplicate `clientMessageId` idempotency | **3 passed, 0 failed** |
| `node scripts/test-v24-hybrid-storage.mjs` | Narrow Drive OAuth, separate sign-in vs Drive scopes, 1 GB `FOR UPDATE` quota reservation, appDataFolder encrypted backup, messaging during Drive outage | **8 passed, 0 failed** |
| `node scripts/test-v25-mls-pqc.mjs` | Real 3-party `RFC 9420` `ts-mls` (`MLS_256_XWING_AES256GCM_SHA256_MLDSA65`), TreeKEM welcome, replay reject, removed member exclusion, PCS update | **6 passed, 0 failed** |
| `node scripts/test-v25-pqc-security.mjs` | PQC benchmarks, hybrid ECDSA migration signature, silent key-sub reject, KT chain, recovery secret filter, zero-plaintext Admin dashboard | **6 passed, 0 failed** |
| `node scripts/test-v26-pqc-first.mjs` | NIST FIPS 203/204/X-Wing vectors, downgrade lock + race tests, DM protocol preservation & recipient decrypt, ML-DSA-65 forgery 403, 3-party API MLS sync, Drive `appProperties` & X-Wing DEK wrap, 8x concurrent KT + checkpoint, HttpOnly+CSRF refresh, single-use device link | **9 passed, 0 failed** |
| `node scripts/test-e2e-messaging.mjs` | Full end-to-end messaging, receipts, reactions, groups, polls, status, AI consent, admin MFA metrics, device revocation | **14 passed, 0 failed** |

---

## 2. Measured Performance & Progressive Load Benchmarks

### 2.1 Cryptographic Benchmarks (Node.js 22 Linux VM, `test-v25-pqc-security.mjs` & `test-v26-pqc-first.mjs`)
- **X-Wing keygen / encap / decap (`@noble/post-quantum`)**: keygen `16.69 ms`, encap `9.65 ms`, decap `6.34 ms`; combined encap+decap avg `10.61 ms` (`v2.6` suite).
- **ML-DSA-65 (`FIPS 204`)**: combined keygen+sign+verify `25.56 ms`; sign+verify avg `3.03 ms`.
- **Chunked AES-256-GCM File Encryption (`1 MiB` payload, `encryptChunkedFile` / `decryptChunkedFile`)**: encrypt `106.1 ms`, decrypt `51.9 ms`.
- **3-Party RFC 9420 MLS (`MLS_256_XWING_AES256GCM_SHA256_MLDSA65`)**: KeyPackage generation `225.1 ms`, group application message roundtrip `19.5 ms`.

### 2.2 Progressive Concurrency Load Test (`scripts/load-test-v24.mjs`)
Executed directly against live local NestJS (`node apps/api/dist/main.js`) + PostgreSQL (`zyro-postgres`) + Redis (`zyro-redis`):

| Benchmark | Concurrency | OK / Failed | RPS / Wave Time | p50 (ms) | p95 (ms) | p99 (ms) | Max (ms) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `GET /health` burst | 100 | 100 / 0 | 463.7 rps | 153.7 | 158.0 | 158.6 | 158.6 |
| `GET /health` burst | 250 | 250 / 0 | 629.6 rps | 194.6 | 331.9 | 336.4 | 337.6 |
| `GET /health` burst | 500 | 500 / 0 | 813.7 rps | 309.1 | 500.5 | 518.8 | 521.8 |
| `GET /api/drive/quota` (JWT + Postgres) | 100 | 100 / 0 | 402.5 rps | 220.9 | 233.1 | 240.2 | 240.2 |
| `GET /api/drive/quota` (JWT + Postgres) | 250 | 250 / 0 | 475.6 rps | 444.9 | 503.3 | 509.1 | 509.4 |
| `GET /api/drive/quota` (JWT + Postgres) | 500 | 500 / 0 | 490.0 rps | 872.7 | 939.9 | 974.3 | 976.3 |
| Socket.IO concurrent connects | 100 | 100 / 0 | 214 ms wave | — | — | — | — |
| Socket.IO concurrent connects | 250 | 250 / 0 | 818 ms wave | — | — | — | — |
| Socket.IO concurrent connects | 500 | 500 / 0 | 1735 ms wave | — | — | — | — |

> **Honest Capacity Note**: These benchmarks measure single-host loopback concurrency up to 500 bursts in the local dev container and do **not** substantiate a production SLA of 2,000 DAU on free-tier hosting (which remains subject to cold starts, connection limits, and external quotas).

---

## 3. Release Gates Evaluation (v2.6 Criteria 1–15)

| Gate | Requirement | Status | Evidence / Notes |
| --- | --- | --- | --- |
| 1 | No unauthorized PQ policy downgrade is possible | **PASS** | `setConversationPolicy` enforces `OWNER`/`ADMIN`, `FOR UPDATE` locking, irreversible `HYBRID_PQ_REQUIRED`, verified in `test-v26-pqc-first.mjs` (#2, #3). |
| 2 | Active web direct messaging uses the intended PQC protocol | **PASS** | `apps/web/src/lib/pqc-client.ts` + `ZyroApp.tsx` encrypt DMs via X-Wing + ML-DSA-65 + IndexedDB non-extractable AES-GCM master key; Web build passes. |
| 3 | Group messaging uses the intended MLS protocol | **PASS** | `packages/shared/src/mls.ts` (`ts-mls` `MLS_256_XWING_AES256GCM_SHA256_MLDSA65`) integrated in Web + persisted via `/api/pqc/conversations/:id/mls/epoch`; tested in `test-v25-mls-pqc.mjs` & `test-v26-pqc-first.mjs` (#5). |
| 4 | Persisted message metadata matches the actual encryption protocol | **PASS** | `apps/api/src/messaging/messaging.service.ts` preserves validated `protocol` and `algorithm`; verified in `test-v26-pqc-first.mjs` (#4). |
| 5 | Recipient decrypts the message retrieved from the server | **PASS** | Bob fetches persisted ciphertext from `GET /api/conversations/:id/messages`, verifies ML-DSA-65 signature, and decrypts exact plaintext (`test-v26-pqc-first.mjs` #4 & #5). |
| 6 | Sender authentication is verified | **PASS** | Canonical ML-DSA-65 `senderAuthSigB64` verified by backend & recipient; forged signature returns `403`. |
| 7 | Drive files are encrypted before upload | **PASS** | Chunked AES-256-GCM encryption runs client-side; server validates `appProperties.zyroFileId` + size + `SHA-256` on commit. |
| 8 | File key envelopes use the intended PQC/hybrid design | **PASS** | `wrapMediaDekWithXWing` wraps DEK per device; classical wraps rejected (`400`) on `HYBRID_PQ_REQUIRED` conversations. |
| 9 | Key transparency has signed checkpoints and concurrency protection | **PASS** | `pg_advisory_xact_lock(928471029)` serializes `KeyTransparencyLog` appends; `KeyTransparencyCheckpoint` signed with ML-DSA-65; verified 8-way parallel (#7). |
| 10 | Mobile devices fail closed where PQC is unsupported | **PASS** | `apps/mobile` enforces `CLASSICAL — NOT ALLOWED` banner and disabled composer on `HYBRID_PQ_REQUIRED` chats (`flutter test` 12/12 passing). Native PQC FFI parity remains unimplemented on mobile. |
| 11 | Existing v2.5 features still work | **PASS** | Phase 1, v2, v2.1, v2.2, v2.3, v2.4, v2.5 MLS, v2.5 PQC, and E2E suites all pass with zero failures. |
| 12 | All critical security regression tests pass | **PASS** | Zero failures across all automated security suites. |
| 13 | Database migrations work on clean DB and existing v2.5 DB | **PASS** | Clean-DB test (`zyro_clean_v26_test`) and v2.5-to-v2.6 incremental `prisma migrate deploy` both succeeded cleanly. |
| 14 | No secrets are accidentally included in the export | **PASS** | Verified via zip inspection (`unzip -l` contains no `.env`, private keys, or test credentials). |
| 15 | Git checkpoint and export archive created and verified | **PASS** | Annotated tag `v2.6-baseline`, `zyro-connect-v2.6.zip`, and `zyro-connect-v2.6.zip.sha256` verified. |

---

## 4. Honest Remaining Limitations & Blockers (Do Not Misrepresent)

1. **Direct-Messaging Forward Secrecy (Web & API)**: 1:1 PQC messaging currently uses **fresh X-Wing KEM encapsulation + ML-DSA-65 signature per message**. Unlike the 3+ party `ts-mls` group engine (`MLS_256_XWING_AES256GCM_SHA256_MLDSA65`), 1:1 DM does **not** yet implement a PQ Double Ratchet / symmetric chain ratchet — compromise of a long-term X-Wing secret key could decrypt captured past DM KEM ciphertexts unless a 2-party MLS session or PQ Double Ratchet is adopted in v3.
2. **Flutter Mobile Native PQC & Build Environment Blockers**:
   - Mobile (`apps/mobile`) fails closed (`CLASSICAL — NOT ALLOWED`) on `HYBRID_PQ_REQUIRED` conversations because native Android/iOS FFI bindings for `ML-KEM-768` / `ML-DSA-65` / `X-Wing` / `MLS` are not integrated yet.
   - **Android APK (`gradle`)**: Blocked in this offline/sandboxed VM by upstream Maven HTTP 429 / offline repository access (`flutter analyze` and `flutter test` both ran and passed `12/12`).
   - **iOS Build (`xcodebuild`)**: Blocked on Linux VM (requires macOS/Xcode toolchain).
3. **Key Transparency Trust Model**: Although KT appends are concurrency-serialized and checkpoints carry server ML-DSA-65 signatures, the server controls the checkpoint signing key — independent public witnesses / third-party auditing are required to protect against a malicious server rewriting its own history.
4. **External Live Hardware / Calling / Google Production Credentials**: Live Google Drive tests ran against the local deterministic mock OAuth/Drive HTTP server (`MOCK_GOOGLE_PORT=4099`). Multi-device real hardware WebRTC two-device audio/video transmission and real Twilio/FCM/APNs delivery cannot be physically verified in a headless container without live accounts/devices.
5. **Independent Audit Status**: Cryptographic primitives come from `@noble/post-quantum@0.8.0` and `ts-mls@2.0.1`, which have **not** undergone a formal independent audit for ZYRO Connect's integration.
