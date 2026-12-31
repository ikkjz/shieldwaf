"""命令行入口：python -m app.cli <命令>"""
from __future__ import annotations

import json
import sys
import time
import urllib.error
import urllib.request
from typing import Any

from . import config


def _admin(method: str, path: str, payload: dict[str, Any] | None = None, timeout: float = 20) -> dict[str, Any]:
    token = ""
    try:
        token = config.TOKEN_FILE.read_text(encoding="utf-8").strip()
    except OSError:
        pass
    url = f"http://{config.ADMIN_HOST}:{config.ADMIN_PORT}{path}"
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(url, data=data, method=method,
                                 headers={"X-Waf-Token": token, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        try:
            return json.loads(exc.read().decode("utf-8"))
        except Exception:  # noqa: BLE001
            return {"ok": False, "error": f"HTTP {exc.code}"}
    except (urllib.error.URLError, OSError) as exc:
        return {"ok": False, "error": f"无法连接管理接口（{'已启动？' if False else ''}{exc}）"}


def cmd_run(args: list[str]) -> int:
    from . import store
    from .daemon import run_daemon

    store.init_db()
    http_port = int(args[0]) if args else None
    daemon = run_daemon(http_port=http_port)
    print(f"shieldwafd 已启动：HTTP :{daemon.http_port}  HTTPS :{daemon.https_port if daemon.https_server else '-'}  "
          f"管理 API :{daemon.admin_port}  token={daemon.token[:6]}…", flush=True)
    try:
        daemon.wait()
    finally:
        daemon.stop()
    return 0


def cmd_status(_: list[str]) -> int:
    health = _admin("GET", "/api/health", timeout=5)
    if not health.get("ok"):
        print(f"stopped: {health.get('error', '未运行')}")
        return 1
    ov = _admin("GET", "/api/overview")
    print(f"shieldwafd {ov.get('version')} 运行中，已运行 {ov.get('uptime')} 秒")
    print(f"  站点 {ov.get('sites_total')} 个，受保护 {ov.get('sites_protected')} 个，已接管 {ov.get('taken_over')} 个")
    print(f"  规则 {ov.get('rules_enabled')}/{ov.get('rules_total')} 启用")
    print(f"  今日事件 {ov.get('events_today')}，拦截 {ov.get('blocked_today')}，封禁中 IP {ov.get('bans_active')}")
    print(f"  统计 {ov.get('stats')}")
    return 0


def cmd_stop(_: list[str]) -> int:
    res = _admin("POST", "/api/shutdown", {})
    print("stopped" if res.get("ok") else res.get("error"))
    return 0 if res.get("ok") else 1


def cmd_ban(args: list[str]) -> int:
    if not args:
        print("用法: ban <ip> [minutes] [reason]")
        return 2
    ip = args[0]
    minutes = int(args[1]) if len(args) > 1 else 60
    reason = " ".join(args[2:]) or "manual"
    res = _admin("POST", "/api/bans/add", {"ip": ip, "minutes": minutes, "reason": reason})
    print(json.dumps(res, ensure_ascii=False))
    return 0 if res.get("ok") else 1


def cmd_unban(args: list[str]) -> int:
    if not args:
        print("用法: unban <ip>")
        return 2
    res = _admin("POST", "/api/bans/remove", {"ip": args[0]})
    print(json.dumps(res, ensure_ascii=False))
    return 0 if res.get("ok") else 1


def cmd_simulate(args: list[str]) -> int:
    url = args[0] if args else "/"
    res = _admin("POST", "/api/simulate", {"method": "GET", "url": url})
    v = res.get("verdict") or {}
    if v:
        print(f"{v.get('action', '?').upper()}  规则={v.get('rule_id') or '-'}  {v.get('name') or ''}")
        for m in v.get("matches") or []:
            print(f"  - {m['rule_id']}  [{m['category']}]  {m['name']}")
    else:
        print(json.dumps(res, ensure_ascii=False))
    return 0


def cmd_sites(_: list[str]) -> int:
    res = _admin("GET", "/api/sites")
    if not res.get("ok"):
        print(res.get("error"))
        return 1
    for s in res.get("sites", []):
        print(f"{s['host']:<32} mode={s['mode']:<8} ssl={'yes' if s['ssl'] else 'no ':<3} taken_over={'yes' if s['taken_over'] else 'no'}")
    return 0


def cmd_takeover(_: list[str]) -> int:
    from . import nginx_scan

    res = nginx_scan.takeover()
    print(json.dumps(res, ensure_ascii=False, indent=2))
    print("接下来：nginx -s reload 让回环端口监听生效，然后启动 shieldwafd")
    return 0


def cmd_restore(_: list[str]) -> int:
    from . import nginx_scan

    print(json.dumps(nginx_scan.restore(), ensure_ascii=False))
    print("接下来：nginx -s reload")
    return 0


def cmd_events(args: list[str]) -> int:
    res = _admin("GET", f"/api/events?limit={args[0] if args else 20}")
    for e in res.get("events", []):
        print(f"{time.strftime('%m-%d %H:%M:%S', time.localtime(e['ts']))} {e['ip']:<15} {e['action']:<7} {e['rule_id'] or '-':<12} {e['path'][:70]}")
    return 0


COMMANDS = {"run": cmd_run, "status": cmd_status, "stop": cmd_stop, "ban": cmd_ban, "unban": cmd_unban,
            "simulate": cmd_simulate, "sites": cmd_sites, "takeover": cmd_takeover, "restore": cmd_restore,
            "events": cmd_events}


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in ("-h", "--help"):
        print("用法: python -m app.cli <" + "|".join(COMMANDS) + "> [参数]")
        return 0
    cmd, args = argv[0], argv[1:]
    fn = COMMANDS.get(cmd)
    if fn is None:
        print(f"未知命令: {cmd}")
        return 2
    return fn(args)


if __name__ == "__main__":
    raise SystemExit(main())
