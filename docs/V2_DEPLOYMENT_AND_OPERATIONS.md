# ZYRO Connect V2 — Production Deployment, Operations & Recovery Guide

**Organization:** ZYRO PRIVATE LIMITED

## 1. Mandatory Production Secrets (Never Commit!)
Inject these via your secret manager (AWS Secrets Manager, GCP Secret Manager, Vault, or Kubernetes Secrets):
- `NODE_ENV=production`
- `JWT_ACCESS_SECRET` — >= 32 random chars (distinct from refresh secret)
- `JWT_REFRESH_SECRET` — >= 32 random chars
- `MFA_ENCRYPTION_KEY` — 64 hex chars (32 bytes) for AES-256-GCM encryption of TOTP secrets
- `CORS_ORIGINS` — explicit comma-separated HTTPS origins (no `*` wildcards)
- `DATABASE_URL` — PostgreSQL 16 TLS connection string
- `REDIS_URL` — Redis 7 authenticated TLS connection string
- `DEV_ALLOW_TEST_OTP=false` (startup fails if `true` in production)

## 2. Database Migrations (Versioned)
Apply versioned migrations on a clean or existing database:
```bash
pnpm --filter @zyro/api exec prisma migrate deploy
```
The V2 baseline migration lives at `apps/api/prisma/migrations/20261225000000_v2_baseline/migration.sql`.

## 3. External Service Integration Keys (Documented Configuration)
| Service | Env Variables | Current Status |
| --- | --- | --- |
| SMS OTP | `SMS_PROVIDER=twilio|msg91`, `TWILIO_*` or `MSG91_*` | Config adapter ready; requires live credentials |
| Push (Android/iOS) | `FCM_PROJECT_ID`, `FCM_CLIENT_EMAIL`, `FCM_PRIVATE_KEY`, `APNS_*` | Config fields documented; requires live Firebase/Apple certs |
| Object Storage | `STORAGE_DRIVER=s3`, `S3_ENDPOINT`, `S3_BUCKET`, `S3_ACCESS_KEY`, `S3_SECRET_KEY` | Local encrypted store active; S3/MinIO driver configured via Compose profile `media` |
| WebRTC TURN | `TURN_URL`, `TURN_USERNAME`, `TURN_CREDENTIAL` | Coturn config at `infra/coturn/turnserver.conf` (Compose profile `rtc`) |
| External AI | `AI_PROVIDER=openai_compatible`, `AI_API_BASE_URL`, `AI_API_KEY`, `AI_MODEL` | Consent-gated provider hook + local fallback active |

## 4. TLS, Reverse Proxy & Domain Setup
- Terminate TLS 1.2/1.3 at Caddy/Nginx/Cloudflare in front of API (`:4000`), Web (`:3000`), and Admin (`:3001`).
- Forward `Upgrade` and `Connection` headers for Socket.IO WebSockets.
- Enforce strict Content-Security-Policy (CSP), HSTS, and `X-Content-Type-Options: nosniff`.

## 5. Backups, Monitoring & Rollback
- **PostgreSQL backup**: daily `pg_dump -Fc` encrypted with KMS/age to off-site object storage; verify restore monthly onto a staging DB.
- **Health endpoint**: `GET /health` verifies PostgreSQL (`SELECT 1`) and Redis (`PING`).
- **Rollback**: deploy previous tagged container image; revert incompatible schema migrations via explicit compensating migration (never drop encrypted message tables in production).
