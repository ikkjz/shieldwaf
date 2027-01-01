#!/usr/bin/env bash
# ShieldWAF 本地验收/打包脚本：只在云电脑执行，不连接远程服务器。
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1], encoding="utf-8"))["versions"])' "$ROOT/plugin/shieldwaf/info.json")"
DIST="$ROOT/dist"

echo "[local-check] version=$VERSION"

cd "$ROOT/go"
echo "[local-check] gofmt"
UNFORMATTED="$(gofmt -l .)"
if [[ -n "$UNFORMATTED" ]]; then
  echo "$UNFORMATTED"
  echo "[local-check] FAIL: 存在未格式化 Go 文件" >&2
  exit 1
fi

echo "[local-check] go vet"
go vet ./...

echo "[local-check] go test"
go test -count=1 ./...

cd "$ROOT"
echo "[local-check] python compile"
python3 -m py_compile \
  plugin/shieldwaf/nginx_sidecar.py \
  plugin/shieldwaf/test_nginx_sidecar.py \
  plugin/shieldwaf/shieldwaf_main.py   plugin/shieldwaf/shieldwaf_menu.py   plugin/shieldwaf/test_shieldwaf_menu.py   plugin/shieldwaf/test_plugin_manifest.py   plugin/shieldwaf/test_index_response.py \
  plugin/shieldwaf/test_whitelist_payload.py \
  plugin/shieldwaf/test_path_template_settings.py \
  plugin/shieldwaf/test_secret_scan_settings.py \
  plugin/shieldwaf/test_api_rate_preview.py \
  scripts/build_plugin.py \
  scripts/check_ui_js.py
python3 plugin/shieldwaf/test_nginx_sidecar.py
python3 plugin/shieldwaf/test_whitelist_payload.py
python3 plugin/shieldwaf/test_path_template_settings.py
python3 plugin/shieldwaf/test_secret_scan_settings.py
python3 plugin/shieldwaf/test_api_rate_preview.py
python3 plugin/shieldwaf/test_shieldwaf_menu.py
python3 plugin/shieldwaf/test_plugin_manifest.py
python3 plugin/shieldwaf/test_index_response.py
python3 scripts/check_ui_js.py

echo "[local-check] bash syntax"
bash -n install.sh
bash -n plugin/shieldwaf/shieldwaf.sh
bash -n plugin/shieldwaf/install.sh
bash -n plugin/shieldwaf/uninstall.sh
bash -n scripts/local_check.sh
bash -n scripts/backup_restore_drill.sh

echo "[local-check] build linux/amd64"
mkdir -p "$DIST"
(
  cd "$ROOT/go"
  GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build \
    -trimpath -ldflags "-s -w -X main.Version=$VERSION" \
    -o "$DIST/shieldwafd-linux-amd64" .
)
"$DIST/shieldwafd-linux-amd64" version
bash scripts/backup_restore_drill.sh "$DIST/shieldwafd-linux-amd64"

echo "[local-check] package plugin"
python3 scripts/build_plugin.py

echo "[local-check] OK: $DIST/shieldwaf-bt-plugin-$VERSION-linux-amd64.zip"
