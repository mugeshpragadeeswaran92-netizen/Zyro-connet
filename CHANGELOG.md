# Changelog — ZYRO Connect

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
