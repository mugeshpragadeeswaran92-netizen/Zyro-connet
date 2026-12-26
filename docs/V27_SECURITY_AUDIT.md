# ZYRO Connect V2.7 — Security Audit Remediation & Completion Report

**Date**: 2026-12-26  
**Branch**: `feature/v2.7-remediation-and-completion`  
**Tag**: `v2.7-baseline`  
**Baseline Preserved**: `v2.6-baseline` (`c9776fe`), `main`, `feature/v2.4-zero-cost-hybrid-storage`, `feature/v2.5-pqc-zero-knowledge-storage`, `feature/v2.6-pqc-first-remediation` remain untouched.

---

## 1. Honest Component & Security Status Matrix

Every claim below distinguishes **Implemented & Tested**, **Integrated (Pending Live External Env)**, **Blocked**, and **Not Independently Audited**. No claims of "quantum-proof", "unbreakable", or external audit certification are made.

| Component | Status | Evidence / Blocker |
| --- | --- | --- |
| **Part 1.1 `packages/shared/src/pqc.ts`** | **Implemented & Tested** | Mandatory `unwrapMediaDekWithXWing` non-empty constant-time AAD & `PQC_ALGORITHM_ID` check before decapsulation, `envelopeVersion` check in `decryptHybridEnvelope`, `decapsulateXWing` key length check, constant-time SHA-384 final tag check in `decryptChunkedFile`, 32 KiB sliced `bytesToBase64`, and `ZYROBIN1` binary chunking helpers (`@zyro/shared` 12/12 + `test-v27-remediation.mjs` 5/5). |
| **Part 1.2 `packages/shared/src/mls.ts`** | **Implemented & Tested** | Replaced `unsafeTestingAuthenticationService` with `createZyroMlsAuthenticationService` pinning peer `ML-DSA-65` public keys; rejected `mls_public_message` carrying `applicationMessage`; zeroed consumed MLS secrets (`zeroOutUint8Array`); switched wire `KeyPackage` to RFC 9420 binary and `RatchetTree` to narrow `{b64}/{u64}` codec (zero untrusted `__zyroMap/__zyroBi` JSON revivers). |
| **Part 1.3 `apps/web/src/lib/pqc-client.ts`** | **Implemented & Tested** | Fail-closed missing `senderAuthSigB64` / sender ML-DSA-65 pubkey on both DM & MLS decrypt; eliminated silent MLS welcome/commit swallow + prevented fork creation when `serverEpochs.length > 0`; required non-empty `algorithm`/`aadEncoding` on Drive unwrap; streaming `File.slice()` into compact `ZYROBIN1` binary format; guarded empty `recipientDevices`; persisted `registeredOnServer` retry flag. |
| **Part 1.4 `apps/api/src/pqc/` & `config.ts`** | **Implemented & Tested** | Removed insecure `JWT_ACCESS_SECRET`/hardcoded fallback in `getKtCheckpointKeyPair()`, enforcing `ZYRO_KT_CHECKPOINT_SEED` (>=32 bytes) on production boot (`apps/api` security unit tests 9/9 + `test-v27-remediation.mjs`); added ML-DSA-65 `senderMlsSigB64` check, `OWNER`/`ADMIN` role enforcement on non-`DIRECT` membership commits, and `409` monotonic epoch protection in `commitMlsEpoch`; required `ecdsaMigrationSigB64` on legacy `signingKeyPub` devices; blocked device-level downgrade (`403`); isolated per-reporter `DriveManifestVerificationReport` rows via migration `20261226100000_v27_remediation`. |
| **Part 1.5 Repo Hygiene & CI** | **Implemented & Tested** | Moved `infra/.github/workflows/ci.yml` to `.github/workflows/ci.yml` with `ZYRO_KT_CHECKPOINT_SEED` and V2.7 test suites; converted duplicate 1.12 MB `zyro-logo.png` files into ~32 KB `.webp` and ~27 KB `.avif` assets; consolidated `.env.v24.example` into `.env.example`. |
| **Part 2.2 Continuous 2-Party PQ Ratchet** | **Implemented & Tested** | Enabled RFC 9420 MLS (`MLS_256_XWING_AES256GCM_SHA256_MLDSA65`) on 1:1 `DIRECT` conversations when both peers have `keyPackageB64`, enforced strict `groupEpoch` on `DIRECT` MLS submissions (`messaging.service.ts`), wired `advanceMlsRatchetPcs` self-update commit & "Rotate Session Keys (PCS Epoch)" UI control (`test-v27-features.mjs`: compromised Epoch 1 state rejected on Epoch 2 message). |
| **Part 2.4 Web Modular UI, Voice Notes & WebRTC ICE Recovery** | **Implemented & Built** | Extracted `CallOverlay.tsx` and `ChatModals.tsx` + `EcosystemPanels.tsx` into `next/dynamic(..., { ssr: false })` lazy chunks (Web Route `/` First Load JS: `258 kB`); added `MediaRecorder` client-encrypted `VOICE` note uploads via `ZYROBIN1` (`test-v27-features.mjs`); added `pc.oniceconnectionstatechange` -> `pc.restartIce()` recovery. Live two-device WebRTC media calls were **not** executed in this single-VM sandbox. |
| **Part 2.5 On-Device Privacy-Preserving Scam Shield** | **Implemented & Tested** | Upgraded `packages/shared/src/scam.ts` and `apps/mobile/lib/services/scam_shield.dart` + wired warning banners into `apps/mobile/lib/screens/conversation_screen.dart` for local seed-phrase theft, remote-access social engineering, valid Punycode/Cyrillic homoglyphs, Bidi overrides, and brand lookalikes with `analyzedOnDevice: true, externalTransmission: false`. |
| **Part 2.3 Real Google Drive Verification** | **Integrated (Pending Live Env)** | Mock OAuth/Drive tests pass (`test-v24-hybrid-storage.mjs` 8/8, `test-v26-pqc-first.mjs` 9/9). Interactive [`scripts/verify-real-drive.mjs`](file:///home/antigravity/zyro-connect/scripts/verify-real-drive.mjs) script added, but **not executed against a real Google Account** because no live OAuth credentials exist in this VM (`LIVE_GOOGLE_DRIVE_UNCONFIGURED`). |
| **Part 2.1 Native Mobile PQC / APK / iOS Builds** | **Blocked (Offline VM)** | `flutter analyze --no-pub --no-fatal-infos` + `flutter test --no-pub` pass (**13/13**), and mobile enforces `CLASSICAL — NOT ALLOWED` fail-closed behavior on `HYBRID_PQ_REQUIRED`. Native PQC bindings & APK/iOS builds remain **BLOCKED** here (`repo1.maven.org` HTTP 429, `crates.io` HTTP 403, no macOS/Xcode). |
| **Third-Party Cryptographic Audit** | **Not Independently Audited** | Uses upstream `@noble/post-quantum@0.8.0`, `@noble/hashes@2.5.1`, `@noble/ciphers@2.5.0`, and `ts-mls@2.0.1` (`MLS_256_XWING_AES256GCM_SHA256_MLDSA65`), but ZYRO Connect's end-to-end protocol wiring and mobile/backend surfaces have not undergone an independent third-party audit. |

---

## 2. Executed Build & Test Verification Results (Latest Run)

| Suite / Command | Result |
| --- | --- |
| `pnpm --filter @zyro/shared build && pnpm --filter @zyro/shared test` | **12 passed, 0 failed** |
| `pnpm --filter @zyro/api build && pnpm --filter @zyro/api test` | **9 passed, 0 failed** |
| `env -u NODE_ENV pnpm --filter @zyro/web build` | **Exit 0** (First Load JS `/`: `258 kB`; warnings only on optional `ts-mls` ciphers `@hpke/chacha20poly1305` / `@hpke/dhkem-x448`) |
| `env -u NODE_ENV pnpm --filter @zyro/admin build` | **Exit 0** (First Load JS `/`: `109 kB`) |
| Clean DB Prisma `migrate deploy` (`zyro_clean_v27_test`) | **Exit 0** — all 6 migrations applied cleanly |
| `flutter analyze --no-pub --no-fatal-infos && flutter test --no-pub` | **Exit 0** — **13 passed, 0 failed** (`0` analyzer errors/warnings) |
| `node scripts/test-phase1-security.mjs` | **17 passed, 0 failed** |
| `node scripts/test-v2-suite.mjs` | **9 passed, 0 failed** |
| `node scripts/test-v21-remediation.mjs` | **5 passed, 0 failed** |
| `node scripts/test-v22-crypto-concurrency.mjs` | **5 passed, 0 failed** |
| `node scripts/test-v23-interop-and-reliability.mjs` | **3 passed, 0 failed** |
| `node scripts/test-v24-hybrid-storage.mjs` | **8 passed, 0 failed** |
| `node scripts/test-v25-mls-pqc.mjs` | **6 passed, 0 failed** |
| `node scripts/test-v25-pqc-security.mjs` | **6 passed, 0 failed** |
| `node scripts/test-v26-pqc-first.mjs` | **9 passed, 0 failed** |
| `node scripts/test-v27-remediation.mjs` | **5 passed, 0 failed** |
| `node scripts/test-v27-features.mjs` | **4 passed, 0 failed** |
| `node scripts/test-v271-audit-remediation.mjs` | **6 passed, 0 failed** |
| `node scripts/test-e2e-messaging.mjs` | **14 passed, 0 failed** |

---

## 3. V2.7.1 Audit Remediation & Hardening (`feature/v2.7.1-audit-remediation` — Tag `v2.7.1-baseline`)

Scoped remediation derived from the independent v2.7 source-code audit (`T-01` through `T-10`):

| ID | Audit Finding | Fix & Verified Evidence |
| --- | --- | --- |
| **T-01 (AUD-001)** | Admin PQC dashboard lacked `@RequireMfa()` | Added `@RequireMfa()` to `GET /api/pqc/admin/security-dashboard` in `apps/api/src/pqc/pqc.controller.ts`. `test-v271-audit-remediation.mjs` confirms valid `SUPER_ADMIN` JWT with `mfaVerified: false` returns `403`, and `mfaVerified: true` returns `200`. |
| **T-02 (AUD-002)** | Untrusted `__zyroU8` reviver fallback in `joinMlsGroupFromWelcome()` | Removed `ratchetTreeJson.includes('__zyroU8') ? deserializeMlsJson(...)` completely from `packages/shared/src/mls.ts` and rejected `__zyroU8`/`__zyroMap`/`__zyroSet`/`__zyroBi`/`__zyroUndef` inside `deserializeRatchetTreeSafe()`. Verified in `@zyro/shared` unit tests (`14/14`) & `test-v271-audit-remediation.mjs`. |
| **T-03 (AUD-003)** | Permissive `requireDirectoryMatch = false` default & empty `trustedPeers` | Changed default `requireDirectoryMatch = true` in `createZyroMlsAuthenticationService()` and `getMlsContext()`, and made `ensureMlsGroupSession()` & `decryptMlsGroupMessageFromApi()` in `apps/web/src/lib/pqc-client.ts` fail closed when `trustedPeers` is missing/empty. Confirmed KeyPackage `ML-DSA-65` pinning in `test-v26-pqc-first.mjs` and `shared.test.ts`. |
| **T-04 (AUD-004)** | Null `groupEpoch` on 2-party MLS `DIRECT` messages | Updated `apps/api/src/messaging/messaging.service.ts` `sendMessage()` to persist `lockedEpoch` whenever `conv.type !== ConversationType.DIRECT \|\| protocol === MLS_PQC_CIPHER_SUITE`. Verified via `test-v271-audit-remediation.mjs` (`POST` & `GET /messages` both return `groupEpoch: 1`). |
| **T-05 (AUD-005)** | Split Drive token secret names & silent `MFA_ENCRYPTION_KEY` fallback | Standardized on `OAUTH_TOKEN_ENCRYPTION_KEY` across `drive-crypto.util.ts`, `config.ts`, `.env.example`, and `.github/workflows/ci.yml` (explicit deprecation warning if legacy `ZYRO_DRIVE_TOKEN_SECRET` used; eliminated silent `MFA_ENCRYPTION_KEY` fallback; enforced `>= 32`-char secret when `GOOGLE_CLIENT_ID` is set in production). Verified in `apps/api` security tests (`10/10`). |
| **T-06 (AUD-006)** | Unauthenticated `ZYROBIN1` binary header metadata | Added canonical SHA-384 metadata digest (`computeBinaryManifestMetaHashSha384` covering `version`, `fileName`, `mimeType`, `chunkSizeBytes`, `totalPlaintextBytes`) into `computeFinalTagSha384Hex` and asserted exact `totalPlaintextBytes` in `decryptBinaryChunkedFile()`. Verified tampered header fields throw in `@zyro/shared` & `test-v271-audit-remediation.mjs`. |
| **T-07 (AUD-007)** | Premature `VERIFIED` status from self-reported manifest | Updated `recordDriveManifestIntegrity()` in `apps/api/src/pqc/pqc.service.ts` to always store `CLIENT_REPORTED` initially (`verifiedAt = null`) and promote to `VERIFIED` only upon explicit owner verification backed by committed server-verified Drive metadata (`uploadedBytes === sizeBytes && driveFileId && sha256`). |
| **T-08 (AUD-009)** | Repeated KT checkpoint keygen under advisory lock | Cached derived `ML-DSA-65` keypair in memory in `PqcService.getKtCheckpointKeyPair()` keyed by SHA-256 of `ZYRO_KT_CHECKPOINT_SEED`. |
| **T-09 (AUD-008)** | `'unsafe-eval'` in Next.js production CSP | Restricted `'unsafe-eval'` to non-production builds in `next.config.js` and added per-request nonce `middleware.ts` + dynamic `headers()` propagation in `layout.tsx` across both `apps/web` and `apps/admin`. Verified live HTTP CSP headers (`script-src 'self' 'nonce-...' 'strict-dynamic'`, zero `'unsafe-eval'`) and Next.js `<script nonce="...">` injection. |
| **T-10 (AUD-010)** | Debug keystore signing on Android `release` build | Replaced `signingConfigs.getByName("debug")` in `apps/mobile/android/app/build.gradle.kts` with optional env-var release keystore configuration (`ZYRO_ANDROID_KEYSTORE_*`), never falling back to debug keys. *(Native APK compilation remains blocked offline by Maven 429.)* |

### Latest V2.7.1 Verification Summary
- `@zyro/shared` build & unit tests: **14 passed, 0 failed**
- `@zyro/api` build & unit tests: **10 passed, 0 failed**
- `@zyro/web` production build + live `next start` CSP check: **Exit 0** (`ƒ Middleware 34.4 kB`, First Load JS `/`: `259 kB`, `'nonce-...' 'strict-dynamic'`)
- `@zyro/admin` production build + live `next start` CSP check: **Exit 0** (`ƒ Middleware 34.1 kB`, First Load JS `/`: `109 kB`, `'nonce-...' 'strict-dynamic'`)
- Clean PostgreSQL `prisma migrate deploy` (`zyro_clean_v271_test`): **6/6 migrations applied cleanly**
- Flutter (`flutter analyze --no-pub --no-fatal-infos && flutter test --no-pub`): **13 passed, 0 failed** (`0` errors/warnings; 2 deprecation `info`s)
- Live API suites: **97/97 passed, 0 failed** (`test-phase1-security` 17/17, `test-v2-suite` 9/9, `test-v21-remediation` 5/5, `test-v22-crypto-concurrency` 5/5, `test-v23-interop-and-reliability` 3/3, `test-v24-hybrid-storage` 8/8, `test-v25-mls-pqc` 6/6, `test-v25-pqc-security` 6/6, `test-v26-pqc-first` 9/9, `test-v27-remediation` 5/5, `test-v27-features` 4/4, `test-v271-audit-remediation` 6/6, `test-e2e-messaging` 14/14).
- `pnpm audit --prod`: **4 advisories (2 high, 2 moderate)** — all 4 (`1117015`, `1124252`, `1130709`, `1139510`) are transitive in `next > postcss` (Next.js build toolchain only; zero runtime `@zyro/api` or `@zyro/shared` advisories).

