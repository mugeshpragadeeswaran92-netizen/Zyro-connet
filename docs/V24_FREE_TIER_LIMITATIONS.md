# ZYRO Connect V2.4 — Zero-Cost Infrastructure Evaluation & Free-Tier Limitations

> **Policy:** ₹0 monthly infrastructure expenditure. No credit card, no auto-upgrade, no paid fallback.
> These are **capacity targets**, NOT vendor uptime or 2,000 DAU SLAs.

## 1. Current Verified Free-Tier Limits (Checked December 2026)

| Component | Free Candidate | Official Free Limits (Dec 2026) | Can Host Existing Stack Unchanged? | Honest Limitation / Bottleneck |
| --- | --- | --- | --- | --- |
| **Static Web / Admin UI** | **Cloudflare Pages Free** | Unlimited static requests, 500 builds/month (`developers.cloudflare.com/pages/platform/limits/`) | **Yes** (static export `next build` with `output: 'export'`; dynamic SSR/Functions count toward Workers Free `100,000 req/day`, `10 ms CPU/invocation`). | Next.js SSR features require static export or staying inside Workers Free `100k req/day`. |
| **Serverless API / Realtime** | **Cloudflare Workers Free** | `100,000 req/day`, `10 ms CPU/invocation` | **NO.** NestJS + stateful **Socket.IO** + Prisma native engine cannot run unchanged on Workers Free. Persistent WebSockets require **Durable Objects** (paid plan `$5/mo`). | **Major ₹0 blocker for always-on Socket.IO.** Requires either self-hosted/always-free container (e.g., Oracle Cloud Always Free / home/founder VM) or a stateless REST + polling rewrite. |
| **PostgreSQL** | **Neon Free** | `100 CU-hours/month` per project, `1 GB` storage per project, scales to zero after 5 min, up to 2 CU, no credit card (`neon.com/pricing`). | **Yes** (Prisma PostgreSQL driver works directly with pooled `DATABASE_URL`). | **Critical math:** At `0.25 CU`, `100 CU-hours = 400 awake hours/month` (~55% of a 730-hour month). Always-on 24/7 messaging for 2,000 DAU **will exhaust Neon Free compute hours** unless traffic is bursty and scales to zero. `1 GB` DB fills fast if plaintext/bloat is stored (mitigated by keeping media on user Drive). |
| **Media & Encrypted Backups** | **User-owned Google Drive** (`drive.file` + `drive.appdata`) | Since May 2026: **5 GB free by default** (up to **15 GB** with verified phone number) shared across Drive, Gmail & Photos. | **Yes** via isolated `DriveModule`. | **Do NOT claim every user has an extra 1 GB free.** ZYRO enforces a **1 GB application-level allowance**, not a guaranteed Google Drive allocation. Users with full Drive receive `507 QUOTA_EXHAUSTED` cleanly. |
| **Push Notifications** | **Firebase Cloud Messaging (FCM Spark)** | Free on Spark plan, no per-message charge (`firebase.google.com/pricing`), subject to throttling & message lifetime. | **Yes** (Android/iOS/Web Push rail). | No analytics/BigQuery export or Cloud Functions on Spark without Blaze billing. |
| **CI/CD & Source Control** | **GitHub Free** | Public repos free CI minutes; private repos `2,000 min/month`. | **Yes** (`infra/.github/workflows/ci.yml`). | Keep workflow fast; heavy Android/Docker builds consume private minutes. |
| **Redis / MinIO / S3 / Paid SMS / Paid AI** | Optional / Eliminated as mandatory | N/A | **Replaced safely:** `DriveOAuthState` + `PersistentJobQueue` live in PostgreSQL; `RedisService` already degrades cleanly to in-memory TTL for single-node dev. | Without Redis pub/sub adapter, Socket.IO runs single-instance only (horizontal multi-node scaling requires Redis or Postgres `LISTEN/NOTIFY`). Paid SMS OTP & paid AI APIs remain strictly disabled unless founder supplies credentials. |

## 2. Reality Check for 2,000 DAU at ₹0/month
1. **Always-on Socket.IO + 24/7 Neon Free Postgres conflict:** Free serverless Postgres (`100 CU-hours/mo`) is designed for bursty/idle workloads, not continuous 24/7 WebSocket heartbeats keeping DB compute awake.
2. **No-Billing Guardrails:**
   - Never attach a billing account or credit card to Neon Free, Cloudflare Free, Firebase Spark, or Google Cloud Console.
   - Keep `GOOGLE_DRIVE_API_BASE_URL`, `FCM_*`, and `SMS_*` strictly opt-in; never configure paid auto-failover.
   - Monitor DB storage (`< 800 MB` alert before Neon `1 GB` cap), connection counts, and `QuotaAlertEvent` rows (`80%`, `95%`, `100%`).
   - Run daily encrypted logical backups via `scripts/backup-db-encrypted.sh` stored separately from user accounts.
3. **Portable Migration Path:** Because NestJS + Prisma + `DriveModule` + `PersistentJobQueue` rely only on standard PostgreSQL and HTTP, moving to a low-cost VPS or different free provider requires changing only `.env` (`DATABASE_URL`, `CORS_ORIGINS`), zero product rewrite.
