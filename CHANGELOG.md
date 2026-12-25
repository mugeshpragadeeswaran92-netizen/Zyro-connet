# Changelog — ZYRO Connect

## V2.1 (2026-12-25)
- **Crypto Evaluation & Key Binding**: Documented live npm audit of `@signalapp/libsignal-client`, `@privacyresearch/libsignal-protocol-typescript`, `openmls`, `ts-mls`, and `libsodium-wrappers` (`docs/CRYPTO_PROTOCOL_EVALUATION.md`). Added `Device.identityKeyFingerprint`, `identityKeyVersion`, `registrationProof`, `preKeyBundleJson`, `keyVerifiedAt`, `DeviceKeyHistory`, `POST /users/devices/:deviceId/verify-key`, and web TOFU key-change warning banner.
- **Media Security Remediation**: Fixed removed-member access via stale `MediaKeyEnvelope` rows (now requires current active conversation membership), verified sender device public key match (blocks key substitution), validated recipient membership & device ownership, rejected duplicate `recipientDeviceId`, bound signed URLs to `deviceId`, and made distribution & deletion (with envelope cleanup & clamped quota) atomic via `prisma.$transaction`.
- **Group Encryption Remediation**: Enforced sender key identity match, duplicate/stale/skipped epoch rejection, complete active recipient-device distribution coverage, strict `groupEpoch === conv.groupEpoch` equality + sender envelope presence on message send, atomic add/remove/distribute transactions with `GroupAuditEvent` logging, and purged envelopes for removed members.
- **WebSocket Security**: Replaced global `presence:update` broadcasts with privacy-filtered peer delivery (`onlineStatusVisibility`, `lastSeenVisibility`, `BlockedUser`), added live room eviction (`evictUserFromConversation`) and revoked-device disconnect (`forceDisconnectDevice`), Redis event rate limits, and payload size caps.
- **Auth & Operations**: Added Twilio & MSG91 SMS adapter (`apps/api/src/auth/sms.provider.ts`), `Session.familyId` + `previousRefreshTokenHash` replay detection (revokes full session family on reuse), and `GlobalExceptionFilter` for safe errors + structured JSON logs.
- **Web Security**: Added strict CSP and security headers in `apps/web/next.config.js` and `apps/admin/next.config.js`, IndexedDB `VersionError` recovery, and TOFU peer key pinning.
- **Flutter Mobile**: Added native `AndroidKeyStore` (`AES-256-GCM`) bridge in `MainActivity.kt`, native iOS Keychain bridge in `AppDelegate.swift`, `ZyroSecureKeyStore` + offline outbox (`secure_store.dart`), and real `ConversationScreen` history view.
- **Migrations & Tests**: Added `20261225100000_v21_remediation` migration and `scripts/test-v21-remediation.mjs` (wired into CI).

## V2 (2026-12-25)
- **Database & Migrations**: Added versioned Prisma baseline migration (`20261225000000_v2_baseline`), `MediaKeyEnvelope`, `GroupAuditEvent`, `PasswordResetToken`, `NotificationPreference`, `AiUsageLog`, `CommunityJoinRequest`, `SystemAnnouncement`, and crypto-agility fields (`envelopeVersion`, `algorithm`, `keyId`).
- **Media Security (Fixed Critical IDOR)**: Enforced owner/conversation/envelope ACLs on `GET /api/ecosystem/media/:id`, encrypted-only uploads, MIME/extension allowlist, executable/HTML/SVG magic-byte rejection, SHA-256 verification, per-user storage quota, short-lived HMAC-signed download URLs, deletion endpoint, and browser-side AES-256-GCM encryption (`apps/web/src/lib/media-crypto.ts`).
- **Auth & Reliability**: Added email registration (`POST /auth/register`), logout session revocation (`POST /auth/logout`), password reset request/confirm, 5-attempt brute-force lockout, and composer preservation until server acceptance.
- **Groups & Delivery**: Added role changes, ownership transfer, invite regeneration/join (rotating `groupEpoch`), group soft deletion, `GroupAuditEvent` history, and `message:delivered` / `POST /conversations/:id/delivered`.
- **Social, AI & Admin**: Fixed status privacy enforcement (`SELECTED`/`EXCLUDE` returning 403 on unauthorized view/react), fixed unauthorized channel post error status to 403, added community join requests/approvals, channel post reactions, AI rate limiting + `AiUsageLog`, and admin suspicious activity/announcements/groups endpoints.
- **Crypto-Agility & V3 PQC Readiness**: Added `packages/shared/src/crypto-agility.ts` with no-downgrade enforcement and reserved V3 PQC profiles (`ML-KEM-768`, `ML-DSA-65`, `HKDF-SHA-384`, explicitly marked `implemented: false`).
- **Flutter Mobile**: Upgraded to multi-screen V2 shell with OTP/email auth, discovery, calls, status, communities/channels, ZYRO AI consent, notifications, theme toggle, device revocation, widget test, and scaffolded Android/iOS runners.
- **CI & Verification**: Expanded CI workflow and added `scripts/test-v2-suite.mjs`.

## v0.2 Phase 1 (2026-12-25 — commit `0470cf0`)
- Enforced encrypted-only private messaging; rejected `plaintextContent` and `zyro-group-envelope-v1`.
- Implemented epoch-rotated `e2ee-sender-key-v1` group encryption.
- Replaced `localStorage` private keys with non-extractable IndexedDB `CryptoKey` handles.
- Removed hardcoded JWT fallback secrets and default admin passwords; enforced mandatory production startup validation.
- Added RFC 6238 TOTP admin MFA with AES-256-GCM encrypted secrets, replay protection, and single-use backup codes.
- Hardened WebSocket CORS allowlist, typing membership authorization, call participant verification, and live device revocation checks.

## v0.1.0 (baseline — commit `31677e1`)
- Initial monorepo archive import.
