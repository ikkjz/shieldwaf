#!/bin/bash
# ShieldWAF 命令行：shieldwaf <命令>，不带参数进入菜单。
# 命令：start stop restart status takeover restore emergency logs
set -u

SW_HOME="${SHIELDWAF_HOME:-/www/server/shieldwaf}"
PID_FILE="$SW_HOME/data/shieldwafd.pid"
PY="$(command -v python3 || true)"
cd "$SW_HOME" 2>/dev/null || true
export SHIELDWAF_HOME="$SW_HOME"

svc() {  # 优先 systemd，没有 systemctl 时退化为 pid 文件
  if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    systemctl "$1" shieldwafd
    return $?
  fi
  case "$1" in
    start)   nohup "$PY" -m app.cli run >> "$SW_HOME/logs/daemon.log" 2>&1 & echo "started pid $!" ;;
    stop)    "$PY" -m app.cli stop >/dev/null 2>&1 || { [ -f "$PID_FILE" ] && kill "$(cat "$PID_FILE")" 2>/dev/null; } ;;
    restart) "$0" stop; sleep 1; "$0" start ;;
    is-active) "$PY" -m app.cli status >/dev/null 2>&1 && echo active || { echo inactive; return 3; } ;;
  esac
}

nginx_reload() {
  if command -v nginx >/dev/null 2>&1; then nginx -s reload >/dev/null 2>&1 || nginx -t; fi
}

takeover() {
  "$PY" -m app.cli takeover || return 1
  nginx_reload
  svc start
  echo "[ShieldWAF] 已接管 80/443：Nginx 已改到回环端口，shieldwafd 正在对外服务"
}

restore() {
  svc stop >/dev/null 2>&1 || true
  "$PY" -m app.cli restore || return 1
  nginx_reload
  echo "[ShieldWAF] 已还原 Nginx 直连端口（WAF 不再拦截流量）"
}

case "${1:-menu}" in
  start)    svc start ;;
  stop)     svc stop ;;
  restart)  svc restart ;;
  status)   "$PY" -m app.cli status ;;
  takeover) takeover ;;
  restore|emergency) restore ;;
  logs)     tail -n 200 "$SW_HOME/logs/daemon.log" 2>/dev/null ;;
  *)
    echo "ShieldWAF 菜单"
    echo "  1) 状态        status"
    echo "  2) 启动        start"
    echo "  3) 停止        stop"
    echo "  4) 重启        restart"
    echo "  5) 接管 80/443 takeover"
    echo "  6) 应急还原    emergency"
    echo "  q) 退出"
    printf "请输入编号: "
    read -r choice
    case "$choice" in
      1) "$0" status ;; 2) "$0" start ;; 3) "$0" stop ;; 4) "$0" restart ;;
      5) "$0" takeover ;; 6) "$0" emergency ;; *) exit 0 ;;
    esac
    ;;
esac
