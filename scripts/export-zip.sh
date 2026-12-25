#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/zyro-connect-export.zip"
rm -f "$OUT"
cd "$ROOT/.."
zip -r "$OUT" zyro-connect \
  -x "*/node_modules/*" \
  -x "*/.next/*" \
  -x "*/dist/*" \
  -x "*/build/*" \
  -x "*/.dart_tool/*" \
  -x "*/.env" \
  -x "*/storage/*" \
  -x "*.zip"
echo "Exported archive: $OUT ($(du -h "$OUT" | cut -f1))"
