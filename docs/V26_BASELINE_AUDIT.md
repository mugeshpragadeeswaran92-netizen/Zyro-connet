# ZYRO Connect v2.6 — Phase Zero Security & Architecture Baseline Audit

**Organization:** Zyro Prints Private Limited  
**Baseline Audited:** `v2.5` (`feature/v2.5-pqc-zero-knowledge-storage`, commit `1985916`, tag `v2.5-baseline`)  
**Audit Date:** 2026-12-26  
**Scope:** End-to-end cryptographic wiring across `packages/shared`, `apps/api`, `apps/web`, `apps/admin`, `apps/mobile`, Prisma schema/migrations, Google Drive zero-knowledge storage, Key Transparency, recovery, and auth session handling.

---

## Executive Summary

ZYRO Connect v2.5 introduced real cryptographic primitives in `packages/shared/src/pqc.ts` (`@noble/post-quantum` ML-KEM-768, ML-DSA-65, X-Wing) and `ts-mls@2.0.1`, plus backend schema models (`DevicePqcIdentity`, `KeyTransparencyLog`, `ConversationSecurityPolicy`, `DriveManifestIntegrity`, `RecoveryMetadata`, `SecurityMonitorEvent`).

However, **Phase Zero source inspection identified 12 active critical/high/medium vulnerabilities** where the live messaging, Drive, web, mobile, and session paths either continue using classical P-256, overwrite submitted PQC protocol metadata, permit unauthorized policy downgrades, or lack key-transparency/Drive-commit verification.

> **Disclosure:** No component in v2.5 or v2.6 claims independent third-party cryptographic audit status or "quantum-proof" guarantees.

---

## Audit Findings Matrix

### Finding V26-001 (P0 / CRITICAL): Conversation Security Policy Unauthorized Downgrade
- **File & Lines:** `apps/api/src/pqc/pqc.service.ts:315-343` (`setConversationPolicy`)
- **Exploit Scenario:** Any ordinary conversation `MEMBER` (or `MEMBER` in a group) calls `PUT /api/pqc/conversations/:conversationId/policy` with `{ "securityProfile": "CLASSICAL_V2" }` on a conversation already protected by `HYBRID_PQ_REQUIRED`. Because the server only checks membership (`conversationMember.findUnique`) without checking role (`OWNER`/`ADMIN`), locking policy downgrades, checking row locks, or validating participant device PQ capabilities, a malicious or compromised member silently downgrades the entire conversation back to classical P-256.
- **Root Cause:** Missing authorization role check, missing immutable `HYBRID_PQ_REQUIRED` ratchet guard, missing transaction/`FOR UPDATE` lock against concurrent policy races, missing participant `DevicePqcIdentity` verification, and missing security audit event.
- **Required Correction:** Lock the `Conversation` row inside `prisma.$transaction`; restrict policy mutations on multi-party groups to `OWNER`/`ADMIN` (or verified DM participants only for *upgrades*); make `HYBRID_PQ_REQUIRED` irreversible (reject any attempt to lower `minSecurityRank` below existing rank or switch away from `HYBRID_PQ_REQUIRED`); verify all members' non-revoked devices hold active `DevicePqcIdentity` before enabling `HYBRID_PQ_REQUIRED`; reject unsupported cipher suites; record `DOWNGRADE_REJECTED` / `POLICY_UPGRADED` in `SecurityMonitorEvent`.
- **Regression Test:** `scripts/test-v26-pqc-first.mjs` — ordinary group member downgrade rejected (`403`), non-member rejected (`403`), former member rejected (`403`), concurrent downgrade vs upgrade race blocked, classical envelope rejected after PQC enforcement, spoofed algorithm identifier rejected.

---

### Finding V26-002 (P0 / CRITICAL): Protocol & Algorithm Metadata Overwrite + MLS Group Block in `sendMessage`
- **File & Lines:** `apps/api/src/messaging/messaging.service.ts:893-905` and `940-953` (`sendMessage`), plus `editMessage` (`1015-1028`)
- **Exploit Scenario:** When a client submits a real PQC message (`protocol: "zyro-hybrid-xwing-hkdf384-aes256gcm-v2.5"`, `algorithm: "HYBRID-X25519-MLKEM768+HKDF-SHA384+AES-256-GCM"`) or an RFC 9420 MLS message (`protocol: "MLS_256_XWING_AES256GCM_SHA256_MLDSA65"`), `messaging.service.ts` lines 894-905 unconditionally overwrite `protocol` with `DIRECT_E2EE_PROTOCOL` (`e2ee-ecdh-p256-aes256gcm-v1`) or `GROUP_E2EE_PROTOCOL` (`e2ee-sender-key-v1`), and lines 901-904 may persist mismatched algorithm defaults. Additionally, lines 940-953 enforce classical `groupKeyEnvelope` existence on ALL private groups, blocking pure MLS PQC group messages.
- **Root Cause:** Hardcoded Phase 1 protocol constants left intact after v2.5 schema and `pqc.service` additions.
- **Required Correction:** Preserve the strictly validated `(protocol, algorithm, envelopeVersion)` tuple from `CRYPTO_PROFILE_REGISTRY`; enforce protocol-algorithm pair consistency; validate sender cryptographic signature (`senderAuthSigB64` verified against sender's active `DevicePqcIdentity.mlDsa65PublicKeyB64`) over canonical envelope context; permit MLS group messages (`MLS_256_XWING_AES256GCM_SHA256_MLDSA65`) with active epoch checks (`MlsGroupEpochState`) without requiring legacy `groupKeyEnvelope` records; apply strict ciphertext/protocol checks on edits.
- **Regression Test:** `scripts/test-v26-pqc-first.mjs` — Alice sends PQC message via `POST /api/messaging/messages`, Bob fetches persisted row via `GET /api/messaging/conversations/:id/messages`, verifies persisted `protocol`/`algorithm`/`envelopeVersion`, verifies Alice's ML-DSA-65 signature, decrypts retrieved ciphertext, and confirms exact plaintext match. Tampered protocol/senderId/conversationId fails verification.

---

### Finding V26-003 (P0 / CRITICAL): Active Web Messaging Uses Classical ECDH P-256 Instead of PQC / MLS
- **File & Lines:** `apps/web/src/components/ZyroApp.tsx:43-55, 140, 245-268, 428-571`; `apps/web/src/components/AuthScreen.tsx:56-70`; `apps/web/src/lib/e2ee.ts:1-200`; `apps/web/src/lib/media-crypto.ts:1-189`
- **Exploit Scenario:** Although `@zyro/shared` implements FIPS 203 ML-KEM-768, FIPS 204 ML-DSA-65, X-Wing, and `ts-mls`, the live Next.js application (`AuthScreen.tsx` and `ZyroApp.tsx`) still generates only P-256 keys, wraps direct messages with static ECDH P-256, wraps group sender keys with classical ECDH P-256, and wraps media DEKs with static ECDH P-256. No PQC registration occurs during web login/OTP/device-link, and no ML-DSA-65 sender authentication signature accompanies messages.
- **Root Cause:** Web UI was never migrated from v2.3 `e2ee.ts`/`media-crypto.ts` to `@zyro/shared` PQC & MLS engines.
- **Required Correction:** Build `apps/web/src/lib/pqc-client.ts` backed by IndexedDB key/session/MLS storage (`apps/web/src/lib/idb.ts`), wire PQC identity generation + server registration (`POST /api/pqc/device-identity`) into `AuthScreen.tsx`, upgrade `ZyroApp.tsx` direct messaging to X-Wing + HKDF-SHA-384 + AES-256-GCM + ML-DSA-65 sender signature authentication, upgrade group messaging to `ts-mls` (`MLS_256_XWING_AES256GCM_SHA256_MLDSA65`) with epoch persistence, and enforce fail-closed blocking (`"CLASSICAL — NOT ALLOWED"`) when `HYBRID_PQ_REQUIRED` cannot be met. Also display real identity verification and protocol status badges.
- **Regression Test:** Automated E2E + Playwright/API integration verifying Web PQC identity registration, PQC message encryption/signature/decryption, MLS 3-member group chat, and fail-closed UI/API rejection of classical fallback.

---

### Finding V26-004 (P0 / HIGH): Lack of Sender Cryptographic Authentication (Reliance on AAD Strings)
- **File & Lines:** `apps/web/src/lib/e2ee.ts`, `apps/api/src/messaging/messaging.service.ts:960-990`
- **Exploit Scenario:** Direct messages encrypted with static ECDH shared secret allowed a compromised backend or recipient device identity spoofing without detached signature verification bound to `(protocolVersion, conversationId, senderDeviceId, recipientOrGroupContext, clientMessageId, kemCiphertext, nonce, ciphertext, policyVersion)`. Note: static ECDH also lacks per-message forward secrecy; AAD alone cannot authenticate the sender against the recipient themselves or server key substitution.
- **Root Cause:** No ML-DSA-65 detached signature in the message envelope and no server/recipient signature verification.
- **Required Correction:** Sign canonical message envelope payloads using sender's FIPS 204 ML-DSA-65 private key, store signature metadata (`senderAuthSigB64`), verify on server before persisting (preventing sender spoofing at ingestion) and verify on recipient client against TOFU/Key Transparency pinned `mlDsa65PublicKeyB64` before trusting/decrypting. Document honestly that while ML-DSA-65 + X-Wing protects confidentiality against HNDL and authenticates sender per-message, full Signal Double Ratchet/PQXDH forward secrecy requires stateful ratchet sessions on DM (whereas MLS groups use epoch ratcheting).

---

### Finding V26-005 (P0 / CRITICAL): Google Drive Upload Commit Trusts Unverified File IDs & Classical Media Wrapping
- **File & Lines:** `apps/api/src/drive/drive.service.ts:668-719` (`commitEncryptedUpload`), `741-840` (`shareAndDistributeFileKeys`); `apps/web/src/lib/media-crypto.ts:35-189`
- **Exploit Scenario:**
  1. `commitEncryptedUpload` only verifies `meta.sizeBytes === file.sizeBytes` and ignores `meta.appProperties?.zyroFileId` and `meta.appProperties?.zyroSha256`. A client could pass an arbitrary pre-existing `driveFileId` of the same byte size from their Drive without uploading the expected ciphertext.
  2. `shareAndDistributeFileKeys` requires `parseStrictPublicP256Jwk(senderPublicKeyJwk)`, preventing X-Wing PQC wrapped DEKs (`HYBRID-X25519-MLKEM768+HKDF-SHA384+AES-256-GCM`) from being distributed for Drive files in `HYBRID_PQ_REQUIRED` conversations.
  3. Web `media-crypto.ts` encrypts files as a single blob with classical P-256 wrapping rather than chunked AES-256-GCM with per-chunk AAD (`fileId`, `chunkIndex`, `version`, `conversationId`) + SHA-384 final manifest tag + X-Wing DEK wrap.
- **Root Cause:** Drive pipeline remained on v2.4 schema/P-256 helpers while v2.5 added `DriveManifestIntegrity` separately.
- **Required Correction:** Verify `appProperties.zyroFileId === file.id` and `appProperties.zyroSha256` during `commitEncryptedUpload`; separate `CLIENT_REPORTED` vs `DRIVE_VERIFIED` status; support and enforce X-Wing PQC DEK wrapping in `shareAndDistributeFileKeys` (rejecting classical media wrap when conversation policy is `HYBRID_PQ_REQUIRED`); upgrade web media upload to `encryptChunkedFile`/`decryptChunkedFile` + authenticated manifest + Drive integrity verification.
- **Regression Test:** `scripts/test-v26-pqc-first.mjs` — commit with mismatched `appProperties.zyroFileId` rejected, chunk modification/reordering/truncation rejected, unauthorized download rejected, revoked member blocked from new envelopes, X-Wing wrapped DEK decrypted by authorized device only.

---

### Finding V26-006 (P1 / HIGH): Key Transparency Chain Serialization Race & No Signed Checkpoints
- **File & Lines:** `apps/api/src/pqc/pqc.service.ts:193-250` (`registerOrRotatePqcIdentity`), `271-294` (`verifyTransparencyChain`)
- **Exploit Scenario:** Concurrent `registerOrRotatePqcIdentity` requests for two different users lock only their respective `"Device"` rows (`SELECT id FROM "Device" WHERE id = ... FOR UPDATE`), not the global `KeyTransparencyLog` head. Under concurrent load, two transactions read the same `lastEntry.entryHash`, causing either unique constraint crashes (`prevEntryHash` collision / `sequenceNo` skew) or a forked chain where `prevEntryHash` does not match `sequenceNo - 1`. Furthermore, there are no signed checkpoints for lightweight consistency proofs.
- **Root Cause:** Per-device lock instead of global append serialization, and no `KeyTransparencyCheckpoint` model.
- **Required Correction:** Acquire PostgreSQL transaction advisory lock `pg_advisory_xact_lock(...)` inside `registerOrRotatePqcIdentity` before reading `lastEntry` and inserting into `KeyTransparencyLog`; add additive `KeyTransparencyCheckpoint` table with canonical signed head checkpoints (`sequenceNo`, `headHash`, `checkpointSigB64`, signer key fingerprint); expose verification endpoints and document honestly in `docs/THREAT_MODEL.md` that a server holding its own DB could rewrite history unless clients pin/gossip checkpoints out-of-band.
- **Regression Test:** Concurrent 10-device registration test verifies zero sequence gaps/forks, linear hash continuity, and valid checkpoint verification; simulated DB row tampering is detected.

---

### Finding V26-007 (P1 / HIGH): Web Refresh Tokens Stored in `localStorage` & Missing Cookie CSRF Binding
- **File & Lines:** `apps/web/src/lib/api.ts:9-48`; `apps/api/src/auth/auth.controller.ts:107-125`; `apps/api/src/auth/auth.service.ts:720-782`
- **Exploit Scenario:** The web client stores both `zyro_access_token` and `zyro_refresh_token` in `localStorage`, making long-lived refresh credentials directly readable via any XSS vector despite CSP headers. `/api/auth/refresh` and `/api/auth/logout` read the refresh token from JSON body instead of an `HttpOnly; SameSite=Lax` (`Secure` in HTTPS/prod) cookie paired with CSRF token protection.
- **Root Cause:** Shared token helper built for Bearer JSON clients without web cookie mode.
- **Required Correction:** Issue `HttpOnly`, `SameSite=Lax` (`Secure` in production) refresh cookie (`zyro_rt`) + non-secret double-submit CSRF cookie (`zyro_csrf`) on web auth flows while preserving JSON Bearer refresh compatibility for native mobile/CLI tests when cookie is absent; require matching `x-zyro-csrf` header whenever cookie-based refresh/logout is used; stop writing `zyro_refresh_token` to `localStorage` in web app.
- **Regression Test:** Refresh via cookie without CSRF header fails (`403`), refresh with valid cookie + CSRF succeeds and rotates `zyro_rt`, replay of old cookie revokes session family.

---

### Finding V26-008 (P1 / MEDIUM): Device Link QR Flow Missing Single-Use Completion Endpoint & Replay Rejection
- **File & Lines:** `apps/api/src/auth/auth.service.ts:837-861`; `apps/api/src/auth/auth.controller.ts:165-182`
- **Exploit Scenario:** `approveDeviceLink` marks `approvedAt` and `approvedByUserId`, and `DeviceLinkRequest` has an `expiresAt`, but there is no dedicated single-use `consume`/`complete` binding with an ephemeral PQC-capable device proof (`consumedAt`) and replay rejection test ensuring a previously used or expired QR token cannot link a second device.
- **Root Cause:** Incomplete linking state machine (`create -> approve` without audited single-use `consume`).
- **Required Correction:** Add explicit `consumedAt` lifecycle and `POST /api/auth/device-link/complete` verifying expiration, approval, single-use atomicity (`UPDATE ... WHERE consumedAt IS NULL`), and logging security audit events (`DEVICE_LINK_APPROVED`, `DEVICE_LINK_CONSUMED`, `DEVICE_LINK_REPLAY_REJECTED`).

---

### Finding V26-009 (P1 / HIGH): Flutter Mobile Lacks PQC Primitives and Silently Uses Classical P-256 Only
- **File & Lines:** `apps/mobile/lib/services/native_crypto.dart`; `apps/mobile/lib/screens/conversation_screen.dart:48-100`; `apps/mobile/android/app/src/main/kotlin/com/zyro/zyro_connect/MainActivity.kt`; `apps/mobile/ios/Runner/AppDelegate.swift`
- **Exploit Scenario:** Flutter mobile uses native Android Keystore / iOS Keychain P-256 ECDH+ECDSA bridges with no ML-KEM-768 / ML-DSA-65 / X-Wing / MLS implementation. Currently it does not inspect `ConversationSecurityPolicy` (`minSecurityRank >= 300` / `HYBRID_PQ_REQUIRED`) and fails to block transmission/decryption or display `"CLASSICAL — NOT ALLOWED"`.
- **Root Cause:** V2.5 PQC enforcement was not propagated to Flutter mobile UI or capability negotiation.
- **Required Correction:** Because audited native Dart/Android/iOS ML-KEM/ML-DSA/MLS bindings are not installed in this offline/SDK-constrained environment (and custom native cryptography is explicitly forbidden), implement strict capability detection (`supportsHybridPqc = false`, `securityRankCap = 200`), block sending/decrypting on any conversation requiring `HYBRID_PQ_REQUIRED` (`minSecurityRank >= 300`), show clear `"CLASSICAL — NOT ALLOWED"` fail-closed banner, and test fail-closed gating in `flutter test`. Report mobile PQC parity honestly as **Blocked on vetted native PQ/MLS library bindings** (fail-closed enforced).

---

### Finding V26-010 (P1 / MEDIUM): Admin Portal Lacks Security Monitoring UI & PQ Policy Visibility
- **File & Lines:** `apps/admin/src/app/page.tsx:1-470`
- **Exploit Scenario:** Backend `/api/pqc/admin/security-dashboard` provides aggregate failed auth, device revocations, downgrade rejections, key changes, corrupted backups, and storage integrity failures, but `apps/admin/src/app/page.tsx` never queries or renders it, leaving security administrators without visibility or alerts.
- **Root Cause:** v2.5 dashboard endpoint added on backend only.
- **Required Correction:** Add a dedicated `Security Monitor` tab in `apps/admin/src/app/page.tsx` displaying security alerts, downgrade attempts, key transparency head, revocation counts, storage integrity failures, crypto profile compatibility matrix, explicit confirmation prompts on destructive moderation actions, and explicit non-access banner confirming zero plaintext/keys/secrets visibility.

---

### Finding V26-011 (P1 / MEDIUM): MLS Epoch State Not Persisted/Authorized in Messaging Backend
- **File & Lines:** `apps/api/src/messaging/messaging.service.ts:908-954`, `apps/api/prisma/schema.prisma`
- **Exploit Scenario:** Group epoch checks rely only on `GroupKeyEnvelope` (classical sender keys) and `conversation.groupEpoch`, without dedicated `MlsGroupEpochState` tracking for RFC 9420 MLS Welcome/Commit transcripts, preventing reliable server epoch validation and replay rejection across MLS clients and page reloads.
- **Root Cause:** `ts-mls` tests in v2.5 ran standalone in scripts without backend persistence endpoints.
- **Required Correction:** Add additive `MlsGroupEpochState` model + `/api/pqc/conversations/:id/mls/*` endpoints for atomic epoch commit/welcome storage, stale-epoch/replay rejection, and client synchronization.

---

### Finding V26-012 (P2 / LOW): Tablet File Preview Download Error on Chat `file://` Links & Packaging Hygiene
- **File & Lines:** Workspace screenshot `photo-20261226-114748-4meox9.jpg`
- **Outcome Requirement:** When creating the final `zyro-connect-v2.6.zip`, verify archive integrity (`unzip -t`), generate `.sha256`, exclude secrets/`.env`/`node_modules`/build artifacts, attach it as a project resource, and provide clean instructions without relying on broken `file:///` preview taps.

---

## Summary Priority Action Plan
1. Create git backup bundle + branch `feature/v2.6-pqc-first-remediation`.
2. Apply additive v2.6 Prisma migration (`KeyTransparencyCheckpoint`, `MlsGroupEpochState`, `Message` sender signature metadata, `DeviceLinkRequest` consumption/audit fields, `DriveManifestIntegrity` verification split).
3. Remediate all P0 backend bugs (`pqc.service.ts`, `messaging.service.ts`, `drive.service.ts`, `auth.controller.ts`/`auth.service.ts`).
4. Wire real PQC + MLS + Chunked Drive + HttpOnly CSRF auth into Next.js web (`apps/web`).
5. Wire Security Monitor into Admin (`apps/admin`) and Fail-Closed PQ Gating into Flutter (`apps/mobile`).
6. Run full regression, NIST vector, concurrency, E2E, load benchmark, and build suites; produce final honest release report and `zyro-connect-v2.6.zip`.
