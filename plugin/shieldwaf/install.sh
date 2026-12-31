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

mkdir -p "$SW_HOME" "$DATA_DIR" "$LOG_DIR"
chmod 700 "$SW_HOME"

# 1) 核心二进制（zip 内自带 linux-amd64；若目标机器是 arm64 可替换 shieldwafd 后重装）
if [ -f "$PLUGIN_DIR/shieldwafd" ]; then
  chmod 755 "$PLUGIN_DIR/shieldwafd" 2>/dev/null || true
  NEW_SHA="$(sha256sum "$PLUGIN_DIR/shieldwafd" | awk '{print $1}')"
  OLD_SHA=""
  [ -f "$SW_HOME/shieldwafd" ] && OLD_SHA="$(sha256sum "$SW_HOME/shieldwafd" | awk '{print $1}')"
  if [ "$NEW_SHA" != "$OLD_SHA" ]; then
    [ -f "$SW_HOME/shieldwafd" ] && cp -a "$SW_HOME/shieldwafd" "$SW_HOME/shieldwafd.bak.$(date +%Y%m%d%H%M%S)" || true
    install -m 755 "$PLUGIN_DIR/shieldwafd" "$SW_HOME/shieldwafd.new"
    mv -f "$SW_HOME/shieldwafd.new" "$SW_HOME/shieldwafd"
    say "已安装 shieldwafd（$("$SW_HOME/shieldwafd" version 2>/dev/null || echo unknown)）"
  else
    say "shieldwafd 已是最新，跳过"
  fi
else
  warn "插件包内没有 shieldwafd 二进制，请从 Release 下载对应架构文件放到 $SW_HOME/shieldwafd"
fi

# 2) 插件文件
for f in shieldwaf_main.py shieldwaf_ui.html shieldwaf.sh info.json icon.svg; do
  [ -f "$PLUGIN_DIR/$f" ] && cp -f "$PLUGIN_DIR/$f" "$SW_HOME/$f"
done
chmod 700 "$SW_HOME/shieldwaf.sh" 2>/dev/null || true
[ -f "$SW_HOME/shieldwaf.sh" ] && ln -sf "$SW_HOME/shieldwaf.sh" /usr/bin/shieldwaf 2>/dev/null || true

# 3) 版本标记
echo "2.0.0" > "$SW_HOME/VERSION"

# 4) systemd 服务
if [ -d /run/systemd/system ]; then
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
  systemctl daemon-reload || true
  systemctl enable shieldwafd >/dev/null 2>&1 || true
  say "systemd 服务已安装：systemctl start shieldwafd"
else
  warn "未检测到 systemd，可用 shieldwaf start 手工启动"
fi

say "安装完成：$SW_HOME"
say "下一步：宝塔面板 → 软件商店 → ShieldWAF → 概览点「接管 80 / 443」，再到「站点」页设置 拦截 / 观察 / 关闭"
