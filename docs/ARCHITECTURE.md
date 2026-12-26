# ZYRO Connect v2.6 — System Architecture

**Organization:** Zyro Prints Private Limited  
**Infrastructure Target:** ₹0 / month zero-cost architecture (free tiers + open-source + user-owned Google Drive)

## High-Level Topology

```mermaid
flowchart TB
  Web["Next.js 15 Web / PWA\n(@zyro/shared PQC + ts-mls + Sealed IDB)"]
  Admin["Master Admin Portal\n(MFA + Security Monitor Dashboard)"]
  Mobile["Flutter Mobile (Android / iOS)\n(Native P-256 Keystore/Keychain + Fail-Closed PQ Gating)"]

  Web -->|HTTPS REST + HttpOnly Cookie + Socket.IO| API["NestJS API Gateway"]
  Admin -->|HTTPS REST + MFA JWT| API
  Mobile -->|HTTPS REST + Bearer JWT + Socket.IO| API

  API --> PG["PostgreSQL + Prisma\n(Additive v2.6 Schema, Advisories, MLS Epochs, KT)"]
  API --> RD["Redis (Rate Limit / Presence / WS Adapter)"]
  Web -->|Client-Encrypted Chunked Blobs via OAuth PKCE| GD["User-Owned Google Drive\n(drive.file & drive.appdata)"]
  API -.->|Metadata / appProperties Check| GD
```

## Key Architectural Guarantees (v2.6)

1. **PQC-First Encrypted Delivery (`apps/api`, `apps/web`):**
   - Private conversations enforce encrypted payloads (`plaintextContent` always rejected).
   - Validated PQC (`zyro-hybrid-xwing-hkdf384-aes256gcm-v2.5`) and MLS (`MLS_256_XWING_AES256GCM_SHA256_MLDSA65`) protocol & algorithm headers are persisted verbatim without classical overwrite.
   - Detached FIPS 204 ML-DSA-65 signatures authenticate canonical message context on server ingestion and recipient decryption.
2. **Immutable Security Policy (`HYBRID_PQ_REQUIRED`):**
   - Conversation policy upgrades are row-locked, role-checked (`OWNER`/`ADMIN` for groups), validated against all members' active PQC keys, and permanently irreversible once `HYBRID_PQ_REQUIRED`.
3. **Zero-Knowledge User-Owned Storage:**
   - Media & backups are chunk-encrypted client-side with unique random 256-bit DEKs wrapped per device via X-Wing and stored on the user's own Google Drive (`1 GiB` app quota enforced in PostgreSQL).
4. **Honest Free-Tier Scaling & Capacity Notes:**
   - Local development and CI benchmark on single-node PostgreSQL 16 + Redis 7.
   - Production zero-cost tiers (e.g., Neon Free PostgreSQL, Cloudflare Pages, Firebase FCM, user Google Drive) impose provider limits on storage, compute hours, concurrent WebSocket connections, and Drive API quotas; 2,000 DAU is a design/capacity target requiring free-tier quota awareness, not a SLA guarantee.
