#!/bin/bash
# ShieldWAF 宝塔插件安装脚本（v2.0：Go 核心 shieldwafd + 宝塔 Python 插件壳）
# 兼容「导入插件 zip 安装」与手工执行两种方式。
set -e

PLUGIN_DIR="$(cd "$(dirname "$0")" && pwd)"
SW_HOME="/www/server/shieldwaf"
DATA_DIR="$SW_HOME/data"
LOG_DIR="$SW_HOME/logs"
SERVICE="/etc/systemd/system/shieldwafd.service"

say()  { echo "[ShieldWAF] $*"; }
warn() { echo "[ShieldWAF][WARN] $*" >&2; }
die()  { warn "$*"; exit 1; }

case "${1:-}" in
  ""|--check) ;;
  *) die "用法：bash install.sh [--check]" ;;
esac

[ "$(uname -s)" = Linux ] || die "宝塔插件仅支持 Linux"
case "$(uname -m)" in
  x86_64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) die "不支持的 CPU 架构" ;;
esac
for cmd in python3 sha256sum install mktemp; do
  command -v "$cmd" >/dev/null 2>&1 || die "缺少命令：$cmd"
done
for f in shieldwafd shieldwaf_main.py shieldwaf_ui.html shieldwaf.sh shieldwaf_menu.py info.json icon.svg \
         nginx_sidecar.py sidecar.env.example globe_map.json KWAF-MAP-NOTICE.txt; do
  [ -f "$PLUGIN_DIR/$f" ] || die "插件包缺少文件：$f"
done
PLUGIN_VERSION="$(python3 - "$PLUGIN_DIR" "$ARCH" <<'PY'
import json
import re
import sys
from pathlib import Path

root = Path(sys.argv[1])
try:
    version = json.loads((root / 'info.json').read_text(encoding='utf-8'))['versions']
    if not isinstance(version, str) or not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', version):
        raise ValueError('插件版本格式无效')
    with (root / 'shieldwafd').open('rb') as binary:
        header = binary.read(64)
    machine = {'amd64': 62, 'arm64': 183}[sys.argv[2]]
    if (len(header) != 64 or header[:7] != b'\x7fELF\x02\x01\x01'
            or int.from_bytes(header[16:18], 'little') not in (2, 3)
            or int.from_bytes(header[18:20], 'little') != machine):
        raise ValueError('核心不是与当前主机架构匹配的 Linux ELF')
except (KeyError, OSError, ValueError, TypeError) as exc:
    sys.exit(str(exc))
print(version)
PY
)" || die "插件包预检失败"
if [ "${1:-}" = --check ]; then
  say "静态预检通过：$PLUGIN_VERSION linux/$ARCH；未执行核心、未写入系统"
  exit 0
fi
[ "$(id -u)" -eq 0 ] || die "安装需要 root；可用 --check 先做静态预检"

STAGED="$(mktemp -d)"
trap 'rm -rf -- "$STAGED"' EXIT
install -m 755 "$PLUGIN_DIR/shieldwafd" "$STAGED/shieldwafd"
ACTUAL_VERSION="$("$STAGED/shieldwafd" version)" || die "核心版本命令无法运行"
[ "$ACTUAL_VERSION" = "shieldwafd $PLUGIN_VERSION" ] || die "核心版本与插件元数据不一致"

mkdir -p "$SW_HOME" "$DATA_DIR" "$LOG_DIR"
chmod 700 "$SW_HOME"

# 1) 更新已验证版本的核心；备份失败则不替换。
NEW_SHA="$(sha256sum < "$STAGED/shieldwafd")"
OLD_SHA=""
if [ -f "$SW_HOME/shieldwafd" ]; then
  OLD_SHA="$(sha256sum < "$SW_HOME/shieldwafd")"
fi
if [ "$NEW_SHA" != "$OLD_SHA" ]; then
  if [ -f "$SW_HOME/shieldwafd" ]; then
    BACKUP="$(mktemp "$SW_HOME/shieldwafd.bak.XXXXXXXX")"
    cp -p "$SW_HOME/shieldwafd" "$BACKUP"
    say "已备份旧核心：$BACKUP"
  fi
  install -m 755 "$STAGED/shieldwafd" "$SW_HOME/shieldwafd.new"
  mv -f "$SW_HOME/shieldwafd.new" "$SW_HOME/shieldwafd"
  say "已安装 $ACTUAL_VERSION"
else
  say "shieldwafd 已是最新，跳过"
fi

# 2) 插件文件
for f in shieldwaf_main.py shieldwaf_ui.html shieldwaf.sh shieldwaf_menu.py info.json icon.svg \
        nginx_sidecar.py sidecar.env.example globe_map.json KWAF-MAP-NOTICE.txt; do
  [ -f "$PLUGIN_DIR/$f" ] && cp -f "$PLUGIN_DIR/$f" "$SW_HOME/$f"
done
chmod 755 "$SW_HOME/shieldwaf_menu.py" 2>/dev/null || true
chmod 700 "$SW_HOME/shieldwaf.sh" 2>/dev/null || true
chmod 644 "$SW_HOME/nginx_sidecar.py" 2>/dev/null || true
[ -f "$SW_HOME/shieldwaf.sh" ] && ln -sf "$SW_HOME/shieldwaf.sh" /usr/bin/shieldwaf 2>/dev/null || true

# 2b) Nginx sidecar 集成模板与文档（仅分发，不自动改写 Nginx 配置、不 reload）
SIDECAR_DST="$SW_HOME/sidecar"
mkdir -p "$SIDECAR_DST"
for src in "$PLUGIN_DIR/nginx-sidecar" "$PLUGIN_DIR/../deploy/nginx-sidecar"; do
  if [ -d "$src" ]; then
    cp -af "$src/." "$SIDECAR_DST/" 2>/dev/null || true
    break
  fi
done
[ -f "$SW_HOME/sidecar.env.example" ] && cp -n "$SW_HOME/sidecar.env.example" "$SIDECAR_DST/sidecar.env.example" 2>/dev/null || true
[ -f "$PLUGIN_DIR/NGINX_SIDECAR.md" ] && cp -f "$PLUGIN_DIR/NGINX_SIDECAR.md" "$SIDECAR_DST/NGINX_SIDECAR.md" 2>/dev/null || true
chmod 644 "$SIDECAR_DST"/* 2>/dev/null || true

# 2c) 宝塔左侧菜单「ShieldWAF」（软件商店卡片只认云端插件，本地插件点卡片会报
#     「该插件已不存在或者已被删除」；注入左侧菜单 + /shieldwaf 路由才是和官方 WAF 插件一样的入口）
if [ "${SHIELDWAF_NO_MENU:-0}" != "1" ] && [ -d /www/server/panel ] && [ -f "$SW_HOME/shieldwaf_menu.py" ]; then
  MENU_OUT="$(python3 "$SW_HOME/shieldwaf_menu.py" apply --no-restart 2>&1 || true)"
  case "$MENU_OUT" in
    *'"ok": true'*|*'"ok":true'*)
      say "已注入宝塔左侧菜单「ShieldWAF」（面板会重启一次后生效）"
      # 不在本脚本里同步重启面板：导入插件时重启会打断面板的安装响应，改为 3 秒后后台重启
      if command -v nohup >/dev/null 2>&1; then
        nohup bash -c 'sleep 3; (/etc/init.d/bt restart || bt restart) >/dev/null 2>&1' >/dev/null 2>&1 &
      fi
      ;;
    *)
      warn "左侧菜单注入未完成（不影响核心功能）：$MENU_OUT"
      warn "可手动执行：python3 $SW_HOME/shieldwaf_menu.py apply"
      ;;
  esac
fi

# 3) 版本标记（与 plugin/info.json、Go Version 保持一致）
echo "$PLUGIN_VERSION" > "$SW_HOME/VERSION"

# 4) systemd 服务
if [ -d /run/systemd/system ]; then
  if [ ! -e "$SERVICE" ]; then
    cat > "$SERVICE" <<EOF
[Unit]
Description=ShieldWAF Web Application Firewall
After=network.target
Wants=network.target

[Service]
Type=simple
WorkingDirectory=$SW_HOME
Environment=SHIELDWAF_HOME=$SW_HOME
ExecStart=$SW_HOME/shieldwafd run
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable shieldwafd >/dev/null
  fi
  say "保留现有服务运行状态；审核配置后再手工启动或重启 shieldwafd"
else
  warn "未检测到 systemd，可用 shieldwaf start 手工启动"
fi

say "安装完成：$SW_HOME"
say "测试建议：先在隔离站点配置 loopback sidecar，观察正常业务后再启用拦截；安装不会接管 80/443 或重载 Nginx。"
