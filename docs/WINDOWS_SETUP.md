# Local Setup Guide for Windows (PowerShell & WSL2)

## Prerequisites
- **Docker Desktop for Windows** (with WSL2 backend enabled)
- **Node.js 22 LTS** and **pnpm** (`corepack enable` or `npm i -g pnpm`)
- **Git for Windows**
- *(Optional for mobile builds)* **Flutter 3.x** + **Android Studio**

## Steps

```powershell
# 1. Unzip or clone zyro-connect and enter the folder
cd zyro-connect

# 2. Copy environment templates
Copy-Item .env.example .env
Copy-Item .env.example apps\api\.env

# 3. Start PostgreSQL and Redis
pnpm infra:up

# 4. Install dependencies & initialize DB
pnpm install
pnpm db:generate
pnpm db:push
pnpm db:seed

# 5. Build shared package
pnpm build:shared

# 6. Run backend, web, and admin in separate terminals
pnpm dev:api      # http://localhost:4000 (Swagger: /api/docs)
pnpm dev:web      # http://localhost:3000
pnpm dev:admin    # http://localhost:3001
```

## Development Credentials
- **Admin Portal** (`http://localhost:3001`): Set `SEED_ADMIN_EMAIL` and a strong `SEED_ADMIN_PASSWORD` in `.env` (in production also set `ALLOW_ADMIN_BOOTSTRAP=true`). No default credentials are shipped. TOTP MFA enrollment is required on first login.
- **Web App OTP**: Shown inside the UI banner when `DEV_ALLOW_TEST_OTP=true` and `NODE_ENV=development`.
