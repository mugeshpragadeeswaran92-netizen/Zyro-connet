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
| `node scripts/test-e2e-messaging.mjs` | **14 passed, 0 failed** |
