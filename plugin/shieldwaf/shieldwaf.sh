#!/bin/bash
# ShieldWAF 命令行（v2.0：调用 Go 核心 shieldwafd）。shieldwaf <命令>，不带参数进入菜单。
# 命令：start stop restart status takeover restore emergency logs
#       sidecar-enable sidecar-disable sidecar-guide（v2.1 增量：Nginx sidecar 集成）
set -u

# 先解析脚本自身绝对目录，避免后续 cd 到 SW_HOME 后相对路径失效
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" 2>/dev/null && pwd || echo .)"

SW_HOME="${SHIELDWAF_HOME:-/www/server/shieldwaf}"
BIN="$SW_HOME/shieldwafd"
export SHIELDWAF_HOME="$SW_HOME"
cd "$SW_HOME" 2>/dev/null || true

# ---- Nginx sidecar 集成（本地渲染/备份/回滚辅助；不自动改写宝塔 vhost）----
SIDECAR_DIR="${SHIELDWAF_SIDECAR_DIR:-$SW_HOME/sidecar}"
SIDECAR_BACKUP_DIR="${SHIELDWAF_NGINX_BACKUP_DIR:-/www/server/panel/vhost/nginx/.shieldwaf-sidecar-backup}"
PY_HELPER="$SCRIPT_DIR/nginx_sidecar.py"
[ -f "$PY_HELPER" ] || PY_HELPER="$SW_HOME/nginx_sidecar.py"
SIDECAR_DOC="$SIDECAR_DIR/README.md"
[ -f "$SIDECAR_DOC" ] || SIDECAR_DOC="$SCRIPT_DIR/../deploy/nginx-sidecar/README.md"

svc() {
  if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    systemctl "$1" shieldwafd
    return $?
  fi
  case "$1" in
    start)   nohup "$BIN" run >> "$SW_HOME/logs/daemon.log" 2>&1 & echo "started pid $!" ;;
    stop)    "$BIN" stop >/dev/null 2>&1 || pkill -f "$BIN run" >/dev/null 2>&1 ;;
    restart) "$0" stop; sleep 1; "$0" start ;;
    is-active) "$BIN" status >/dev/null 2>&1 && echo active || { echo inactive; return 3; } ;;
  esac
}

nginx_bin() {
  if command -v nginx >/dev/null 2>&1; then command -v nginx; return 0; fi
  # 宝塔面板的 Nginx 不在 PATH 里，按默认路径兜底
  local cand
  for cand in /www/server/nginx/sbin/nginx /usr/local/nginx/sbin/nginx /usr/sbin/nginx /usr/local/openresty/nginx/sbin/nginx; do
    [ -x "$cand" ] && { echo "$cand"; return 0; }
  done
  return 1
}

nginx_reload() {
  local nb
  nb="$(nginx_bin)" || { echo "[ShieldWAF][WARN] 未找到 nginx 命令，请手动 nginx -s reload"; return 0; }
  if ! "$nb" -s reload >/dev/null 2>&1; then "$nb" -t || true; fi
  return 0
}

takeover() {
  "$BIN" takeover "$@" || return 1
  nginx_reload
  svc start
  echo "[ShieldWAF] 已接管 80/443：Nginx 已改到回环端口，shieldwafd 正在对外服务"
}

restore() {
  svc stop >/dev/null 2>&1 || true
  "$BIN" restore || return 1
  nginx_reload
  echo "[ShieldWAF] 已还原 Nginx 直连端口（WAF 不再拦截流量）"
  sidecar_restore_hint
}

# ---------------------------------------------------------------------------
# sidecar 集成：默认只渲染/提示，不碰宝塔 vhost、不 reload、不重启服务
# ---------------------------------------------------------------------------

sidecar_py() {
  if [ ! -f "$PY_HELPER" ]; then
    echo "[ShieldWAF][ERROR] 未找到 nginx_sidecar.py（期望：$PY_HELPER）" >&2
    return 1
  fi
  python3 "$PY_HELPER" "$@"
}

sidecar_guide() {
  echo "[ShieldWAF] Nginx sidecar 集成指引（公网 80/443 仍由宝塔 Nginx 监听）"
  echo "  文档: $SIDECAR_DOC"
  echo "  渲染产物目录: $SIDECAR_DIR"
  echo "  vhost 备份目录: $SIDECAR_BACKUP_DIR"
  echo ""
  echo "  最小步骤："
  echo "    1) shieldwaf sidecar-enable            # 仅渲染片段/环境变量到 $SIDECAR_DIR"
  echo "    2) 人工复制内部源站 server、注入公网 location（见文档 §4）"
  echo "    3) 配置 systemd EnvironmentFile 后人工启动/重启 shieldwafd"
  echo "    4) nginx -t 通过后再 nginx -s reload"
  echo "  回滚：shieldwaf sidecar-disable --apply --restore-vhost <vhost> --reload"
  echo ""
  echo "  注意：这仍有 Nginx->WAF->源站内部一跳；真正 inline 需 OpenResty/Lua 或 C 模块。"
  echo "  sidecar 默认绑定 127.0.0.1:18081、TRUST_PROXY=true；HTTP-only 源站建议显式"
  echo "  SHIELDWAF_UPSTREAM_SCHEME=http，详见文档 §3、§10。"
}

sidecar_enable() {
  local passthrough=()
  while [ $# -gt 0 ]; do
    case "$1" in
      --apply)
        # 渲染产物写入插件自己的 staging 目录本身就是本地操作；
        # --apply 仅表示确认执行，不代表修改宝塔 vhost 或 reload。
        shift
        ;;
      -h|--help)
        sidecar_guide
        return 0
        ;;
      *) passthrough+=("$1"); shift ;;
    esac
  done

  mkdir -p "$SIDECAR_DIR" || { echo "[ShieldWAF][ERROR] 无法创建 $SIDECAR_DIR" >&2; return 1; }
  if ! sidecar_py render-all --outdir "$SIDECAR_DIR" "${passthrough[@]+"${passthrough[@]}"}"; then
    return 1
  fi

  # 附带参考文件（安装布局下与脚本同目录或 sidecar 目录）
  local src
  for src in "$SCRIPT_DIR/sidecar.env.example" "$SCRIPT_DIR/nginx-sidecar/README.md" \
             "$SCRIPT_DIR/nginx-sidecar/shieldwaf-sidecar.conf.example"; do
    [ -f "$src" ] && cp -n "$src" "$SIDECAR_DIR/" 2>/dev/null || true
  done

  echo ""
  echo "[ShieldWAF] sidecar 渲染完成，未修改任何宝塔 vhost，也未 reload Nginx。"
  echo "[ShieldWAF] 下一步（需人工确认）："
  echo "  1) 阅读 $SIDECAR_DIR/README.md（或 $SIDECAR_DOC）§4：复制内部源站 server，"
  echo "     公网 server 保留 80/443 与证书，把业务 location 代理到 127.0.0.1:18081；"
  echo "  2) 配置 $SIDECAR_DIR/sidecar.env 到 systemd drop-in（EnvironmentFile），"
  echo "     人工 systemctl restart shieldwafd；sidecar 默认仅绑定 127.0.0.1:18081，"
  echo "     仍建议用防火墙限制外部访问；"
  echo "  3) nginx -t 通过后再 nginx -s reload；"
  echo "  4) 按文档 §9 验证拦截/观察、HTTPS SNI、WebSocket、上传与真实 IP。"
  return 0
}

sidecar_disable() {
  local apply=0 reload=0 restore_vhost=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --apply) apply=1; shift ;;
      --reload) reload=1; shift ;;
      --restore-vhost) restore_vhost="${2:-}"; shift 2 ;;
      --restore-vhost=*) restore_vhost="${1#*=}"; shift ;;
      -h|--help)
        echo "用法: shieldwaf sidecar-disable [--apply] [--restore-vhost <vhost.conf>] [--reload]"
        echo "默认 dry-run：只列出将清理的受管文件与可恢复备份，不写任何文件。"
        return 0
        ;;
      *) echo "[ShieldWAF][WARN] 未知参数: $1" >&2; shift ;;
    esac
  done

  echo "[ShieldWAF] sidecar-disable（apply=$apply reload=$reload）"
  echo "  受管生成目录: $SIDECAR_DIR"
  echo "  vhost 备份目录: $SIDECAR_BACKUP_DIR"

  if [ "$apply" -ne 1 ]; then
    sidecar_py clean-generated --outdir "$SIDECAR_DIR" || return 1
    if [ -n "$restore_vhost" ]; then
      sidecar_py restore --file "$restore_vhost" --backup-dir "$SIDECAR_BACKUP_DIR" || return 1
    else
      echo "[ShieldWAF] 未指定 --restore-vhost；如需恢复原 vhost，请加："
      echo "  shieldwaf sidecar-disable --apply --restore-vhost /www/server/panel/vhost/nginx/<域名>.conf"
    fi
    echo "[ShieldWAF] dry-run 完成，未修改文件。确认后加 --apply；reload 需显式 --reload。"
    return 0
  fi

  if [ -n "$restore_vhost" ]; then
    sidecar_py restore --file "$restore_vhost" --backup-dir "$SIDECAR_BACKUP_DIR" --apply || return 1
  else
    echo "[ShieldWAF] 未恢复 vhost（未指定 --restore-vhost）。原始 vhost 不会被删除；"
    echo "  如需回滚，请从 $SIDECAR_BACKUP_DIR 手工恢复或带 --restore-vhost 重跑。"
  fi

  sidecar_py clean-generated --outdir "$SIDECAR_DIR" --apply || return 1

  if [ "$reload" -eq 1 ]; then
    sidecar_py reload --apply || return 1
  else
    echo "[ShieldWAF] 未 reload。确认配置后执行：nginx -t && nginx -s reload"
  fi
  return 0
}

sidecar_restore_hint() {
  # restore（takeover 回滚）后，仅提示 sidecar 残留；默认不自动清理。
  if [ -d "$SIDECAR_DIR" ] || [ -d "$SIDECAR_BACKUP_DIR" ]; then
    echo "[ShieldWAF] 检测到 sidecar 产物/备份：$SIDECAR_DIR 或 $SIDECAR_BACKUP_DIR"
    echo "[ShieldWAF] 如需撤销 sidecar 注入：shieldwaf sidecar-disable（先 dry-run）"
    if [ "${SHIELDWAF_SIDECAR_AUTO_ROLLBACK:-0}" = "1" ]; then
      echo "[ShieldWAF] SHIELDWAF_SIDECAR_AUTO_ROLLBACK=1，执行受管文件清理（不删原始 vhost）"
      if [ -n "${SHIELDWAF_SIDECAR_RESTORE_VHOST:-}" ]; then
        sidecar_disable --apply --restore-vhost "$SHIELDWAF_SIDECAR_RESTORE_VHOST" || true
      else
        sidecar_disable --apply || true
      fi
    fi
  fi
}

case "${1:-menu}" in
  start)    svc start ;;
  stop)     svc stop ;;
  restart)  svc restart ;;
  status)   "$BIN" status ;;
  config-check|check-config) "$BIN" config-check ;;
  takeover) shift; takeover "$@" ;;
  restore|emergency) restore ;;
  sidecar-enable|sidecar_enable) shift; sidecar_enable "$@" ;;
  sidecar-disable|sidecar_disable) shift; sidecar_disable "$@" ;;
  sidecar-guide|sidecar_guide) sidecar_guide ;;
  logs)     tail -n 200 "$SW_HOME/logs/daemon.log" 2>/dev/null ;;
  menu)     shift; python3 "$SW_HOME/shieldwaf_menu.py" "${@:-status}" ;;
  *)
    echo "ShieldWAF 菜单"
    echo "  1) 状态        status"
    echo "  2) 启动        start"
    echo "  3) 停止        stop"
    echo "  4) 重启        restart"
    echo "  5) 接管 80/443 takeover"
    echo "  6) 应急还原    emergency"
    echo "  7) Nginx sidecar 集成（不抢占 80/443）"
    echo "  8) 撤销 sidecar（dry-run 回滚）"
    echo "  9) 宝塔左侧菜单       menu"
    echo "  q) 退出"
    printf "请输入编号: "
    read -r choice
    case "$choice" in
      1) "$0" status ;; 2) "$0" start ;; 3) "$0" stop ;; 4) "$0" restart ;;
      5) "$0" takeover ;; 6) "$0" emergency ;;
      7) "$0" sidecar-enable ;; 8) "$0" sidecar-disable ;; *) exit 0 ;;
    esac
    ;;
esac
