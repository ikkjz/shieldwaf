#!/usr/bin/env bash
# 本地备份加密/脱敏恢复演练：只使用临时合成数据，不连接服务器、不读取真实密钥。
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${1:-$ROOT/dist/shieldwafd-linux-amd64}"
if [[ ! -x "$BIN" ]]; then
  echo "缺少可执行文件: $BIN" >&2
  exit 2
fi

WORK="$(mktemp -d)"
cleanup() { rm -rf "$WORK"; }
trap cleanup EXIT

DATA="$WORK/data"
RESTORED="$WORK/restored"
mkdir -p "$DATA"
cat > "$DATA/settings.json" <<'JSON'
{"federation_token":"drill-only-plain-secret","site_name":"backup-drill"}
JSON
printf '0123456789abcdef0123456789abcdef' > "$DATA/secret.key"
printf 'drill-only-admin-token' > "$DATA/token"
chmod 600 "$DATA/settings.json" "$DATA/secret.key" "$DATA/token"

export SHIELDWAF_BACKUP_PASSPHRASE="drill-only-passphrase"
"$BIN" backup-create --data-dir "$DATA" --out "$WORK/backup.swb"
"$BIN" backup-restore --archive "$WORK/backup.swb" --data-dir "$RESTORED"
"$BIN" backup-export-masked --data-dir "$DATA" --out "$WORK/masked.json"

cmp "$DATA/settings.json" "$RESTORED/settings.json"
cmp "$DATA/secret.key" "$RESTORED/secret.key"
cmp "$DATA/token" "$RESTORED/token"

if grep -Eq 'drill-only-(plain-secret|admin-token)' "$WORK/backup.swb"; then
  echo "加密备份中出现明文合成密钥" >&2
  exit 1
fi
if grep -Eq 'drill-only-(plain-secret|admin-token)' "$WORK/masked.json"; then
  echo "脱敏导出中出现明文合成密钥" >&2
  exit 1
fi

echo "[backup-drill] encrypted create/restore and masked export passed"
