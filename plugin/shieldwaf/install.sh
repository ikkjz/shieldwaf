#!/bin/bash
# ShieldWAF 宝塔插件安装脚本（兼容「导入插件 zip 安装」与手工执行两种方式）。
# 安装目录：/www/server/shieldwaf（代码 + 数据 + 日志），systemd 服务名 shieldwafd。
set -e

PLUGIN_DIR="$(cd "$(dirname "$0")" && pwd)"
SW_HOME="/www/server/shieldwaf"
DATA_DIR="$SW_HOME/data"
LOG_DIR="$SW_HOME/logs"
SERVICE="/etc/systemd/system/shieldwafd.service"
PY="$(command -v python3 || true)"

say()  { echo "[ShieldWAF] $*"; }
warn() { echo "[ShieldWAF][WARN] $*" >&2; }

if [ -z "$PY" ]; then
  echo "[ShieldWAF] 未找到 python3，无法安装" >&2
  exit 1
fi
PY_VER="$($PY -c 'import sys;print(sys.version_info[0]*100+sys.version_info[1])')"
if [ "$PY_VER" -lt 307 ]; then
  echo "[ShieldWAF] 需要 Python 3.7+，当前：$($PY -V 2>&1)" >&2
  exit 1
fi

mkdir -p "$SW_HOME" "$DATA_DIR" "$LOG_DIR"
chmod 700 "$SW_HOME"

# 1) 代码（app/ 与 scripts/），保留用户数据
rm -rf "$SW_HOME/app.new"
cp -a "$PLUGIN_DIR/app" "$SW_HOME/app.new"
rm -rf "$SW_HOME/app"
mv "$SW_HOME/app.new" "$SW_HOME/app"
mkdir -p "$SW_HOME/scripts"
cp -a "$PLUGIN_DIR"/scripts/. "$SW_HOME/scripts/" 2>/dev/null || true

# 2) 插件文件
for f in shieldwaf_main.py shieldwaf_ui.html shieldwaf.sh info.json icon.svg; do
  [ -f "$PLUGIN_DIR/$f" ] && cp -f "$PLUGIN_DIR/$f" "$SW_HOME/$f"
done
chmod 700 "$SW_HOME/shieldwaf.sh" 2>/dev/null || true
[ -f "$SW_HOME/shieldwaf.sh" ] && ln -sf "$SW_HOME/shieldwaf.sh" /usr/bin/shieldwaf 2>/dev/null || true

# 3) 版本标记（便于面板判断是否已安装）
echo "1.0.0" > "$SW_HOME/VERSION"

# 4) systemd 服务（若系统有 systemd）
if [ -d /run/systemd/system ] && [ ! -f "$SERVICE" ]; then
  cat > "$SERVICE" <<EOF
[Unit]
Description=ShieldWAF Web Application Firewall
After=network.target
Wants=network.target

[Service]
Type=simple
WorkingDirectory=$SW_HOME
Environment=SHIELDWAF_HOME=$SW_HOME
Environment=PYTHONUNBUFFERED=1
ExecStart=$PY -m app.cli run
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload || true
  systemctl enable shieldwafd >/dev/null 2>&1 || true
  say "systemd 服务已安装：systemctl start shieldwafd"
else
  warn "未检测到 systemd（或服务已存在），可用 shieldwaf start 手工启动"
fi

say "安装完成：$SW_HOME"
say "下一步：宝塔面板 → 软件商店 → ShieldWAF → 站点管理里选择「拦截 / 观察」，然后按提示「接管 80/443」"
