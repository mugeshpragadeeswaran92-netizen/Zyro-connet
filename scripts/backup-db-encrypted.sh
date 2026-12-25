#!/usr/bin/env bash
# ZYRO Connect V2.4 — Encrypted Logical PostgreSQL Backup (AES-256-CBC + PBKDF2)
# Usage: DATABASE_URL=... BACKUP_PASSPHRASE=... bash scripts/backup-db-encrypted.sh [output_file.sql.enc]
set -euo pipefail

: "${DATABASE_URL:?DATABASE_URL is required}"
: "${BACKUP_PASSPHRASE:?BACKUP_PASSPHRASE is required (never commit or log)}"

OUT="${1:-./zyro-db-backup-$(date -u +%Y%m%dT%H%M%SZ).sql.enc}"
TMP_SQL="$(mktemp)"
trap 'rm -f "$TMP_SQL"' EXIT

if command -v pg_dump >/dev/null 2>&1; then
  pg_dump --no-owner --no-privileges "$DATABASE_URL" > "$TMP_SQL"
elif [[ -n "${PG_DOCKER_CONTAINER:-}" ]]; then
  docker exec "$PG_DOCKER_CONTAINER" pg_dump --no-owner --no-privileges "$DATABASE_URL" > "$TMP_SQL"
else
  echo "ERROR: pg_dump not found (install postgresql-client or set PG_DOCKER_CONTAINER)." >&2
  exit 1
fi

openssl enc -aes-256-cbc -pbkdf2 -iter 200000 -salt -in "$TMP_SQL" -out "$OUT" -pass env:BACKUP_PASSPHRASE
sha256sum "$OUT" > "${OUT}.sha256"
echo "BACKUP_OK: $OUT ($(wc -c < "$OUT") bytes)"
