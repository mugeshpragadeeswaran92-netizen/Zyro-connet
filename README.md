# ZYRO Connect — Connect Beyond Boundaries.

A privacy-first, end-to-end encrypted messaging and communication monorepo part of the **ZYRO technology ecosystem**.

![ZYRO Connect Logo](assets/brand/zyro-connect-logo.png)

## Monorepo Architecture

| Path | Stack | Purpose |
|------|-------|---------|
| `apps/api` | NestJS 11, Prisma, PostgreSQL 16, Redis 7, Socket.IO, Swagger | Backend REST API, real-time WebSockets, WebRTC signaling, RBAC Admin API |
| `apps/web` | Next.js 15, React 19, TypeScript, Tailwind CSS, PWA, IndexedDB, Web Crypto | Responsive desktop/mobile web app & installable PWA with client-side E2EE |
| `apps/admin` | Next.js 15, React 19, Tailwind CSS | Separate RBAC-protected Master Administration Portal (zero E2EE plaintext access) |
| `apps/mobile` | Flutter 3.50, Dart 3.14 | Android & iOS mobile app connected to the shared NestJS backend |
| `packages/shared` | TypeScript | Shared types, country codes, 11-language i18n (incl. Tamil, Tanglish, Urdu RTL), local Scam Shield heuristics, safety number formatter |
| `infra/` | Docker Compose, Coturn, GitHub Actions | Local Postgres/Redis/MinIO/Coturn & CI pipeline |
| `docs/` | Markdown | Architecture, Threat Model, Encryption Protocol, Windows Setup, Deployment, Legal/Privacy templates, Known Limitations |

## Quick Start (Local Development)

```bash
# 1. Start PostgreSQL & Redis via Docker
pnpm infra:up

# 2. Install workspace dependencies
pnpm install

# 3. Push database schema, generate Prisma client, and seed dev data
cp .env.example .env
cp .env apps/api/.env
pnpm db:generate
pnpm db:push
pnpm db:seed

# 4. Build shared package & start services
pnpm build:shared
pnpm dev:api      # http://localhost:4000 (OpenAPI: /api/docs)
pnpm dev:web      # http://localhost:3000
pnpm dev:admin    # http://localhost:3001
```

## Verification Tests

```bash
pnpm test           # Unit tests (@zyro/shared scam shield, safety numbers, i18n/RTL)
pnpm test:e2e       # End-to-end two-user E2EE messaging, idempotency, AI consent & admin boundary tests
```

## Documentation Index

- [Architecture & Scalability](docs/ARCHITECTURE.md)
- [Security Threat Model](docs/THREAT_MODEL.md)
- [Encryption Implementation](docs/ENCRYPTION.md)
- [Windows Local Setup Guide](docs/WINDOWS_SETUP.md)
- [Deployment, Android/iOS Builds & App Store Checklist](docs/DEPLOYMENT.md)
- [Legal & Privacy Policy Framework (India DPDP Ready)](docs/LEGAL_PRIVACY.md)
- [Known Limitations & External Credentials](docs/KNOWN_LIMITATIONS.md)
