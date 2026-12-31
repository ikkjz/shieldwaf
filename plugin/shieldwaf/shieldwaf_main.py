"""ShieldWAF 宝塔插件后端（面板调用入口）。

宝塔面板约定：插件目录 `plugin/shieldwaf/`，本文件内 `class shieldwaf_main(object)`，
面板通过 `/plugin?action=a&name=shieldwaf&s=<方法名>` 调用这里的方法；
`index()` 返回插件页面 HTML。本文件只做参数转发，实际逻辑在 `app/`（守护进程 + 管理 API，仅监听 127.0.0.1 并要求 token）。
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import urllib.error
import urllib.request

PLUGIN_DIR = os.path.dirname(os.path.abspath(__file__))
VERSION_FALLBACK = "1.0.0"


# --------------------------------------------------------------------------- 路径/配置

def _sw_home() -> str:
    env = os.environ.get("SHIELDWAF_HOME")
    if env:
        return env
    if os.path.isfile("/www/server/shieldwaf/shieldwafd") or os.path.isdir("/www/server/shieldwaf/data"):
        return "/www/server/shieldwaf"
    return PLUGIN_DIR


def _admin_base() -> str:
    host = os.environ.get("SHIELDWAF_ADMIN_HOST") or "127.0.0.1"
    port = os.environ.get("SHIELDWAF_ADMIN_PORT") or "8789"
    return "http://%s:%s" % (host, port)


def _token() -> str:
    path = os.environ.get("SHIELDWAF_TOKEN_FILE") or os.path.join(_sw_home(), "data", "token")
    try:
        with open(str(path), "r", encoding="utf-8") as fh:
            return fh.read().strip()
    except OSError:
        return ""


def _api(method: str, path: str, payload=None, timeout: float = 30):
    url = _admin_base() + path
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"X-Waf-Token": _token(), "Content-Type": "application/json"}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        try:
            return json.loads(exc.read().decode("utf-8"))
        except Exception:  # noqa: BLE001
            return {"ok": False, "error": "HTTP %s" % exc.code}
    except Exception as exc:  # noqa: BLE001 - 守护进程未启动时仍返回可读错误
        return {"ok": False, "error": "ShieldWAF 核心未运行或无法连接：%s" % exc}


def _out(res, ok_msg: str = "操作成功"):
    if isinstance(res, dict) and res.get("ok"):
        out = {"status": True, "msg": ok_msg}
        for k, v in res.items():
            if k != "ok":
                out[k] = v
        return out
    msg = (res or {}).get("error") if isinstance(res, dict) else "未知错误"
    return {"status": False, "msg": msg or "操作失败"}


def _g(get, key: str, default: str = "") -> str:
    if isinstance(get, dict):
        val = get.get(key, default)
    else:
        val = default
    if val is None:
        return ""
    return str(val)


def _data(get) -> dict:
    """前端把复杂对象放在 `data` 这个 JSON 字符串参数里。"""
    raw = _g(get, "data", "")
    if not raw:
        return {}
    try:
        obj = json.loads(raw)
        return obj if isinstance(obj, dict) else {}
    except ValueError:
        return {}


def _script_path() -> str:
    for base in ("/www/server/shieldwaf/shieldwaf.sh", os.path.join(PLUGIN_DIR, "shieldwaf.sh")):
        if os.path.isfile(base):
            return base
    return os.path.join(PLUGIN_DIR, "shieldwaf.sh")


def _run_script(action: str, timeout: int = 60):
    path = _script_path()
    if not os.path.isfile(path):
        return {"status": False, "msg": "未找到 shieldwaf.sh（插件未正确安装？）"}
    try:
        proc = subprocess.run(["bash", path, action], capture_output=True, text=True, timeout=timeout,
                              errors="replace")
        return {"status": proc.returncode == 0, "msg": (proc.stdout or proc.stderr or "").strip()[-2000:],
                "code": proc.returncode}
    except Exception as exc:  # noqa: BLE001
        return {"status": False, "msg": "%s: %s" % (type(exc).__name__, exc)}


# --------------------------------------------------------------------------- 插件主类

class shieldwaf_main(object):
    """宝塔面板插件入口类（类名必须是 <插件名>_main）。"""

    # ---- 页面 ----

    def index(self, get=None):
        for base in (os.path.join(_sw_home(), "shieldwaf_ui.html"), os.path.join(PLUGIN_DIR, "shieldwaf_ui.html")):
            if os.path.isfile(base):
                with open(base, "r", encoding="utf-8") as fh:
                    html = fh.read()
                break
        else:
            return "<h3>ShieldWAF 界面文件缺失（shieldwaf_ui.html）</h3>"
        token = ""
        try:
            import public  # type: ignore  # 宝塔面板内置模块
            token = public.get_csrf_sess_html_token_value() or ""
        except Exception:  # noqa: BLE001
            token = ""
        try:
            with open(os.path.join(PLUGIN_DIR, "info.json"), "r", encoding="utf-8") as fh:
                version = json.load(fh).get("versions", VERSION_FALLBACK)
        except Exception:  # noqa: BLE001
            version = VERSION_FALLBACK
        return (html.replace("__SW_CSRF__", token).replace("__SW_VERSION__", version)
                    .replace("__SW_PLUGIN__", "shieldwaf"))

    # ---- 概览 ----

    def get_overview(self, get=None):
        return _out(_api("GET", "/api/overview"), "查询成功")

    def get_stats(self, get=None):
        hours = _g(get, "hours", "24") or "24"
        return _out(_api("GET", "/api/stats?hours=%s" % hours), "查询成功")

    def health(self, get=None):
        res = _api("GET", "/api/health", timeout=5)
        ok = bool(isinstance(res, dict) and res.get("ok"))
        return {"status": ok, "msg": "运行中" if ok else "未运行", "health": res}

    # ---- 站点 ----

    def get_sites(self, get=None):
        return _out(_api("GET", "/api/sites"), "查询成功")

    def set_site_mode(self, get=None):
        host = _g(get, "host")
        mode = _g(get, "mode")
        return _out(_api("POST", "/api/sites/mode", {"host": host, "mode": mode}), "已更新站点模式")

    # ---- 事件 ----

    def get_events(self, get=None):
        qs = []
        for key in ("limit", "ip", "rule", "action", "host"):
            val = _g(get, key)
            if val:
                qs.append("%s=%s" % (key, urllib.request.quote(val)))
        return _out(_api("GET", "/api/events" + ("?" + "&".join(qs) if qs else "")), "查询成功")

    def export_events(self, get=None):
        qs = []
        for key in ("limit", "ip", "rule", "action", "host"):
            val = _g(get, key)
            if val:
                qs.append("%s=%s" % (key, urllib.request.quote(val)))
        url = _admin_base() + "/api/export/events" + ("?" + "&".join(qs) if qs else "")
        req = urllib.request.Request(url, headers={"X-Waf-Token": _token()})
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                return {"status": True, "msg": "导出成功", "csv": resp.read().decode("utf-8")}
        except Exception as exc:  # noqa: BLE001
            return {"status": False, "msg": "导出失败：%s" % exc}

    # ---- 封禁 ----

    def get_bans(self, get=None):
        return _out(_api("GET", "/api/bans"), "查询成功")

    def add_ban(self, get=None):
        payload = {"ip": _g(get, "ip"), "minutes": int(_g(get, "minutes", "60") or 60), "reason": _g(get, "reason", "manual")}
        return _out(_api("POST", "/api/bans/add", payload), "已封禁")

    def remove_ban(self, get=None):
        return _out(_api("POST", "/api/bans/remove", {"ip": _g(get, "ip")}), "已解封")

    # ---- 规则 ----

    def get_rules(self, get=None):
        return _out(_api("GET", "/api/rules"), "查询成功")

    def save_rule(self, get=None):
        payload = _data(get)
        return _out(_api("POST", "/api/rules/save", payload), "规则已保存")

    def delete_rule(self, get=None):
        return _out(_api("POST", "/api/rules/delete", {"rule_id": _g(get, "rule_id")}), "规则已删除")

    def test_rule(self, get=None):
        payload = _data(get)
        return _out(_api("POST", "/api/rules/test", payload), "测试完成")

    # ---- 设置 ----

    def get_settings(self, get=None):
        return _out(_api("GET", "/api/settings"), "查询成功")

    def save_settings(self, get=None):
        payload = _data(get)
        return _out(_api("POST", "/api/settings", payload), "设置已保存")

    # ---- 白名单 ----

    def get_whitelist(self, get=None):
        return _out(_api("GET", "/api/whitelist"), "查询成功")

    def add_whitelist(self, get=None):
        payload = {"kind": _g(get, "kind"), "value": _g(get, "value"), "note": _g(get, "note")}
        return _out(_api("POST", "/api/whitelist/add", payload), "已加入白名单")

    def delete_whitelist(self, get=None):
        try:
            item_id = int(_g(get, "id", "0") or 0)
        except ValueError:
            item_id = 0
        return _out(_api("POST", "/api/whitelist/delete", {"id": item_id}), "已移除")

    # ---- v2.1：大屏 / 旁路镜像 / 多机联防 / TLS 指纹 / 规则包在线同步 ----

    def get_screen(self, get=None):
        return _out(_api("GET", "/api/screen"), "查询成功")

    def get_mirror(self, get=None):
        return _out(_api("GET", "/api/mirror"), "查询成功")

    def mirror_test(self, get=None):
        return _out(_api("POST", "/api/mirror/test", {}), "已发送测试请求")

    def get_federation(self, get=None):
        return _out(_api("GET", "/api/federation"), "查询成功")

    def federation_ping(self, get=None):
        return _out(_api("POST", "/api/federation/ping", {}), "已发送心跳")

    def get_tlsfp(self, get=None):
        return _out(_api("GET", "/api/tlsfp"), "查询成功")

    def rulepack_sync(self, get=None):
        return _out(_api("POST", "/api/rulepacks/sync", {}), "规则包已同步")

    # ---- 演练 / 重载 ----

    def simulate(self, get=None):
        payload = _data(get)
        return _out(_api("POST", "/api/simulate", payload), "演练完成")

    def reload_rules(self, get=None):
        return _out(_api("POST", "/api/reload", {}), "已重新加载")

    # ---- 服务与应急 ----

    def emergency_stop(self, get=None):
        return _run_script("restore", timeout=90)

    def service_control(self, get=None):
        action = _g(get, "action", "status") or "status"
        if action not in ("start", "stop", "restart", "status", "takeover", "restore"):
            return {"status": False, "msg": "不支持的操作：%s" % action}
        return _run_script(action, timeout=90)
