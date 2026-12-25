# ZYRO Connect V2.4 — Compatibility, Risk & Migration Report

## 1. Protected V2.3 Baseline Record
- **Branch preserved unmodified:** `main` at commit `c8c779f5444d09b9d2f5a394c6e4249cc6fbe3e7` (tag `v2.3-baseline`).
- **Complete repository backup bundle:** `/home/antigravity/zyro-connect-v2.3-backup.bundle` (verified via `git bundle verify`).
- **Active V2.4 branch:** `feature/v2.4-zero-cost-hybrid-storage`.
- **Tracked V2.3 files:** `178`.
- **Existing V2.3 migrations:** `20261225000000_v2_baseline`, `20261225100000_v21_remediation` (47 Prisma models preserved untouched).
- **Preserved architecture:** NestJS 11, PostgreSQL, Prisma 6, Redis (optional fallback), Socket.IO 4, Next.js 15, Flutter, Admin Portal, existing `MediaAttachment` local/MinIO fallback, and all V2.3 E2EE/auth/device-identity/group protocols.

## 2. Additive-Only Migration Plan (`20261225200000_v24_hybrid_storage`)
Zero `DROP TABLE`, zero `DROP COLUMN`, zero `RENAME`, zero `ALTER TABLE` on any existing V2.3 table.
New tables created:
- `GoogleAccountLink` (separate Sign-In identity vs Drive authorization + AES-256-GCM encrypted refresh token)
- `DriveOAuthState` (DB-backed PKCE S256 verifier, single-use `stateHash`, `nonceHash`, TTL — removes mandatory Redis dependency for OAuth)
- `DriveFileRecord` (user-owned Drive file metadata, upload lifecycle, resumable session URI encrypted at rest)
- `DriveFileKeyEnvelope` (per-recipient-device wrapped AES-256-GCM file key)
- `DriveFilePermission` (Google account share ledger for revocation on group member removal)
- `StorageQuotaReservation` (atomic 1 GB quota preflight reservation under PostgreSQL `FOR UPDATE` row lock)
- `ChatBackupManifest` (versioned `drive.appdata` backup metadata with duplicate prevention; zero decryption keys stored)
- `QuotaAlertEvent` (`WARN_80`, `WARN_95`, `LIMIT_100`, `DRIVE_EXHAUSTED`)
- `PersistentJobQueue` (DB-backed retry/cleanup/revocation queue — removes mandatory Redis queue requirement)

## 3. Compatibility & Risk Matrix
| Area | Change | Risk | Mitigation |
| --- | --- | --- | --- |
| Auth & E2EE | Unchanged; `DriveModule` isolated under `/api/drive/*` | Low | Zero modifications to `auth/`, `messaging/`, `users/`, `ecosystem/`, `e2ee.ts`, or `native_crypto.dart`. |
| Existing Media | `MediaAttachment` preserved as fallback | Low | Local/MinIO routes continue working identically during V2.4 rollout. |
| OAuth Tokens | Stored encrypted (AES-256-GCM) | Medium (key loss invalidates refresh tokens) | Dedicated `OAUTH_TOKEN_ENCRYPTION_KEY` (or HKDF subkey of `MFA_ENCRYPTION_KEY`), strict `redactOAuthSecrets` log filtering. |
| Drive Scopes | Narrow `drive.file` + `drive.appdata` only | Low | `assertNarrowScopes` rejects unrestricted `drive` scope with `400`. |
| Quota Races | Concurrent uploads | Medium | Serialized via `SELECT id FROM "User" WHERE id = $1 FOR UPDATE` inside `prisma.$transaction`. |
| Group Removal | Removed member previously downloaded ciphertext | Inherent E2EE limit | Future access & `DriveFileKeyEnvelope` revoked immediately; remote Drive revoke retried via `PersistentJobQueue`. Previously downloaded bytes cannot be erased remotely. |
| Backup Keys | Client-side PBKDF2-SHA-256 + AES-256-GCM | Low | Server explicitly rejects requests containing `backupKey`, `decryptionKey`, `passphrase`, `privateKey`, etc. |
| Drive Outage | Google API unavailable or quota exhausted | Medium | Decoupled from PostgreSQL/Socket.IO; text messaging continues unaffected while uploads degrade gracefully to `503`/`507`. |

## 4. Rollback Plan
1. Checkout `main` (`v2.3-baseline`) or restore from `/home/antigravity/zyro-connect-v2.3-backup.bundle`.
2. Because migration `20261225200000_v24_hybrid_storage` is strictly additive, V2.3 application code runs unchanged even with the V2.4 tables present.
3. No V2.3 user records, messages, or keys are modified or deleted.
