#!/usr/bin/env bash
# ZYRO Connect V2.4 — Encrypted Logical PostgreSQL Restore & Verification
# Usage: DATABASE_URL=... BACKUP_PASSPHRASE=... bash scripts/restore-db-encrypted.sh <backup.sql.enc>
set -euo pipefail

: "${DATABASE_URL:?DATABASE_URL is required (use a clean target database!)}"
: "${BACKUP_PASSPHRASE:?BACKUP_PASSPHRASE is required}"
IN="${1:?Path to encrypted .sql.enc backup is required}"

if [[ -f "${IN}.sha256" ]]; then
  sha256sum -c "${IN}.sha256"
fi

TMP_SQL="$(mktemp)"
trap 'rm -f "$TMP_SQL"' EXIT

openssl enc -d -aes-256-cbc -pbkdf2 -iter 200000 -in "$IN" -out "$TMP_SQL" -pass env:BACKUP_PASSPHRASE

if command -v psql >/dev/null 2>&1; then
  psql "$DATABASE_URL" -v ON_ERROR_STOP=1 < "$TMP_SQL" >/dev/null
elif [[ -n "${PG_DOCKER_CONTAINER:-}" ]]; then
  docker exec -i "$PG_DOCKER_CONTAINER" psql "$DATABASE_URL" -v ON_ERROR_STOP=1 < "$TMP_SQL" >/dev/null
else
  echo "ERROR: psql not found (install postgresql-client or set PG_DOCKER_CONTAINER)." >&2
  exit 1
fi

echo "RESTORE_OK: $IN -> target database"
