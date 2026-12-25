# ZYRO Connect V2.4 — Google OAuth, Drive Integration, 1 GB Quota & Backup Guide

## 1. Google Cloud Console Setup (No Billing Required)
1. Create a Google Cloud project **without attaching a billing account**.
2. Enable **Google Drive API** (free standard tier quotas).
3. Configure OAuth Consent Screen:
   - App name: `ZYRO Connect`
   - Scopes (narrow ONLY — NEVER request `https://www.googleapis.com/auth/drive`):
     - `openid`, `email`, `profile` (for separate Sign-In account linking)
     - `https://www.googleapis.com/auth/drive.file` (per-file app-created encrypted media)
     - `https://www.googleapis.com/auth/drive.appdata` (private encrypted chat backups)
4. Create OAuth 2.0 Web/Mobile Client ID and configure redirect URIs.
5. Set environment variables (see `.env.v24.example`):
   - `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `OAUTH_TOKEN_ENCRYPTION_KEY` (32-byte hex).

## 2. Independent Authorization Lifecycle
- `POST /api/drive/oauth/start` (`purpose: "SIGN_IN"` or `"DRIVE_CONNECT"`, `consentAccepted: true` required for Drive): generates DB-backed single-use `state`, `nonce`, and PKCE `S256` challenge.
- `POST /api/drive/oauth/callback`: atomically consumes `state`, exchanges code with `code_verifier`, stores AES-256-GCM encrypted refresh token in `GoogleAccountLink`, never returns or logs tokens.
- `GET /api/drive/status`: returns linked email, `driveStatus` (`DISCONNECTED` | `CONNECTED` | `EXPIRED` | `REVOKED` | `QUOTA_EXHAUSTED`), scopes, and consent timestamp.
- `POST /api/drive/disconnect`: calls Google token revoke endpoint and clears encrypted refresh token locally.

## 3. Application 1 GB Quota & Atomic Reservations
- Strict limit: `1,073,741,824` bytes (`1 GiB`) per user via `ZYRO_USER_QUOTA_BYTES`.
- Counted: user-owned `COMMITTED` `UPLOADED_MEDIA`, `SAVED_FILE`, `ENCRYPTED_BACKUP`.
- **Excluded:** received/viewed files, temporary upload fragments (`PENDING`/`RESUMING`), aborted uploads, other users' files.
- Concurrent uploads serialize under `SELECT id FROM "User" WHERE id = $1 FOR UPDATE` inside `prisma.$transaction`, reserving quota via `StorageQuotaReservation` (1-hour TTL).
- `POST /api/drive/quota/cleanup` expires abandoned reservations and marks stalled fragments `ABORTED`.
- Alerts recorded in `QuotaAlertEvent` at `80%`, `95%`, `100%`, and `DRIVE_EXHAUSTED`.

## 4. Encrypted Chat Backups (`drive.appdata`)
- Client encrypts conversation history + media refs using `apps/web/src/lib/drive-backup-crypto.ts` (PBKDF2-SHA-256 310,000 iterations + AES-256-GCM + canonical AAD `["zyro-backup-aad-v1", userId, schemaVersion, backupVersion]`).
- Upload encrypted blob via `/api/drive/uploads/init` (`category: "ENCRYPTED_BACKUP"` → `driveArea: "APP_DATA"`), then commit and call `POST /api/drive/backups`.
- Server **explicitly rejects** any field named `backupKey`, `decryptionKey`, `passphrase`, `privateKey`, `rawKey`, `masterKey`, or `encryptionKey`.
- Duplicates prevented via unique `(userId, contentSha256)` and `(userId, idempotencyKey)`.
- Verify integrity via `POST /api/drive/backups/:id/verify`; mismatched hashes/sizes mark the manifest `CORRUPTED` and block restore.

## 5. Operational Logical PostgreSQL Backups
- Create encrypted backup (off-user operational storage):
  `DATABASE_URL=... BACKUP_PASSPHRASE=... bash scripts/backup-db-encrypted.sh ./backup.sql.enc`
- Verify & restore to a clean target database:
  `DATABASE_URL=... BACKUP_PASSPHRASE=... bash scripts/restore-db-encrypted.sh ./backup.sql.enc`
