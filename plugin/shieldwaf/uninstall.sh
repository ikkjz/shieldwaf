#!/bin/bash
# ShieldWAF 卸载脚本：停止服务 → 还原 Nginx 站点配置 → 删除程序文件。
# 默认保留数据目录（/www/server/shieldwaf/data）与日志，便于事后审计；加 --purge 一并删除。
set -u

SW_HOME="/www/server/shieldwaf"
SERVICE="/etc/systemd/system/shieldwafd.service"
PURGE=0
[ "${1:-}" = "--purge" ] && PURGE=1

if [ -f "$SW_HOME/shieldwaf.sh" ]; then
  bash "$SW_HOME/shieldwaf.sh" restore >/dev/null 2>&1 || true
fi
if [ -d /run/systemd/system ]; then
  systemctl stop shieldwafd >/dev/null 2>&1 || true
  systemctl disable shieldwafd >/dev/null 2>&1 || true
  rm -f "$SERVICE"
  systemctl daemon-reload >/dev/null 2>&1 || true
else
  pkill -f "shieldwafd" >/dev/null 2>&1 || true
fi
command -v nginx >/dev/null 2>&1 && (nginx -s reload >/dev/null 2>&1 || true)
rm -f /usr/bin/shieldwaf

if [ "$PURGE" -eq 1 ]; then
  rm -rf "$SW_HOME"
  echo "[ShieldWAF] 已卸载并清除数据"
else
  rm -rf "$SW_HOME/app" "$SW_HOME/scripts" "$SW_HOME/shieldwaf_main.py" "$SW_HOME/shieldwaf.sh" "$SW_HOME/shieldwaf_ui.html"
  echo "[ShieldWAF] 已卸载程序文件，保留数据目录：$SW_HOME/data"
fi
