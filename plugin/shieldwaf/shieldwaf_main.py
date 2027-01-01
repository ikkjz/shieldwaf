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
import urllib.parse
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


def _event_query(get) -> str:
    params = {}
    for key in ("limit", "ip", "rule", "action", "host", "category", "status", "since", "until", "country", "uri", "exact_uri", "ua"):
        val = _g(get, key)
        if val:
            params[key] = val
    return "?" + urllib.parse.urlencode(params) if params else ""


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


def _run_script_args(args, timeout: int = 60):
    path = _script_path()
    if not os.path.isfile(path):
        return {"status": False, "msg": "未找到 shieldwaf.sh（插件未正确安装？）"}
    try:
        proc = subprocess.run(["bash", path] + list(args), capture_output=True, text=True,
                              timeout=timeout, errors="replace")
        return {"status": proc.returncode == 0, "msg": (proc.stdout or proc.stderr or "").strip()[-4000:],
                "code": proc.returncode}
    except Exception as exc:  # noqa: BLE001
        return {"status": False, "msg": "%s: %s" % (type(exc).__name__, exc)}


def _run_script(action: str, timeout: int = 60):
    return _run_script_args([action], timeout=timeout)


def _truthy(val: str) -> bool:
    return str(val or "").lower() in ("1", "true", "yes", "on")


def _sidecar_guide_text() -> str:
    """读取随插件分发的 sidecar 文档；找不到时返回内置摘要。"""
    candidates = [
        os.path.join(_sw_home(), "sidecar", "README.md"),
        os.path.join(PLUGIN_DIR, "nginx-sidecar", "README.md"),
        os.path.join(PLUGIN_DIR, "..", "..", "deploy", "nginx-sidecar", "README.md"),
    ]
    for path in candidates:
        try:
            if os.path.isfile(path):
                with open(path, "r", encoding="utf-8") as fh:
                    return fh.read()[:20000]
        except OSError:
            continue
    return (
        "Nginx sidecar 集成：宝塔 Nginx 继续监听公网 80/443，"
        "通过 proxy_pass 转发到本机 WAF sidecar（默认 127.0.0.1:18081），"
        "WAF 检测后回源到内部 Nginx（127.0.0.1:18080/18443）。\n"
        "注意：仍有 Nginx->WAF->源站内部一跳；真正 inline 需 OpenResty/Lua 或 C 模块。\n"
        "命令行：shieldwaf sidecar-enable（仅渲染）、shieldwaf sidecar-disable（默认 dry-run）、"
        "shieldwaf sidecar-guide。\n"
        "完整文档见 deploy/nginx-sidecar/README.md。"
    )


def _html_response(html: str):
    """把页面 HTML 包成面板能直接返回的响应。

    宝塔面板的 `/<插件>/index.html` 走 `panel_other` 的 `stype == 'html'` 分支：
    只有插件 index() 返回 flask.Response（或插件目录里有 templates/index.html）才会原样输出，
    返回纯 str 时面板会回 {"status": false, "msg": "PLUGIN_NOT_TEMPLATE"}（指定模板不存在!）。
    """
    try:
        from flask import Response  # type: ignore  # 面板环境里有 flask
        return Response(html, mimetype="text/html")
    except Exception:  # noqa: BLE001
        return html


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
            return _html_response("<h3>ShieldWAF 界面文件缺失（shieldwaf_ui.html）</h3>")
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
        three_js = ""
        for cand in (os.path.join(_sw_home(), "three.min.js"), os.path.join(PLUGIN_DIR, "three.min.js")):
            if os.path.isfile(cand):
                try:
                    with open(cand, "r", encoding="utf-8") as fh:
                        three_js = fh.read()
                    break
                except Exception:  # noqa: BLE001
                    three_js = ""
        html = (html.replace("__SW_CSRF__", token).replace("__SW_VERSION__", version)
                    .replace("__SW_PLUGIN__", "shieldwaf"))
        if "__SW_THREE_JS__" in html:
            # 先替换 three.js 占位符，再做其它替换，避免库内文本被误改
            html = html.replace("__SW_THREE_JS__", three_js)
        return _html_response(html)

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
        return _out(_api("GET", "/api/events" + _event_query(get)), "查询成功")

    def get_event_report(self, get=None):
        return _out(_api("GET", "/api/event-report" + _event_query(get)), "查询成功")

    def export_events(self, get=None):
        url = _admin_base() + "/api/export/events" + _event_query(get)
        req = urllib.request.Request(url, headers={"X-Waf-Token": _token()})
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                return {"status": True, "msg": "导出成功", "csv": resp.read().decode("utf-8")}
        except urllib.error.HTTPError as exc:
            try:
                return _out(json.load(exc))
            except (ValueError, OSError):
                return {"status": False, "msg": "导出失败：HTTP %s" % exc.code}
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

    def reset_behavior_seq(self, get=None):
        return _out(_api("POST", "/api/behavior-seq/reset", {}), "序列检测状态已清空")

    # ---- 白名单 ----

    def get_whitelist(self, get=None):
        return _out(_api("GET", "/api/whitelist"), "查询成功")

    def add_whitelist(self, get=None):
        payload = {"kind": _g(get, "kind"), "value": _g(get, "value"), "note": _g(get, "note")}
        # 结构化字段豁免由前端放在 data JSON 中；合并到旧版简单 ip/path/rule 参数。
        data = _data(get)
        for key in ("path_prefix", "path", "param_name", "field_name", "location",
                    "rule_id", "rule", "value_pattern"):
            if key in data and data[key] is not None:
                payload[key] = data[key]
        if "note" in data and data["note"]:
            payload["note"] = data["note"]
        return _out(_api("POST", "/api/whitelist/add", payload), "已加入白名单")

    def delete_whitelist(self, get=None):
        try:
            item_id = int(_g(get, "id", "0") or 0)
        except ValueError:
            item_id = 0
        return _out(_api("POST", "/api/whitelist/delete", {"id": item_id}), "已移除")

    def export_whitelist(self, get=None):
        return _out(_api("GET", "/api/whitelist/export"), "导出成功")

    def import_whitelist(self, get=None):
        data = _data(get)
        replace = _truthy(_g(get, "replace")) or bool(data.get("replace"))
        payload = dict(data)
        payload["replace"] = replace
        return _out(_api("POST", "/api/whitelist/import", payload), "导入完成")

    def reset_whitelist_hits(self, get=None):
        return _out(_api("POST", "/api/whitelist/hits/reset", {}), "命中统计已清空")

    def get_whitelist_audit(self, get=None):
        limit = _g(get, "limit", "100") or "100"
        return _out(_api("GET", "/api/audit?limit=%s" % urllib.request.quote(limit)), "查询成功")

    def validate_rule_id(self, get=None):
        kind = _g(get, "kind")
        rule_id = _g(get, "rule_id")
        value = _g(get, "value")
        qs = []
        if kind:
            qs.append("kind=" + urllib.request.quote(kind))
        if rule_id:
            qs.append("rule_id=" + urllib.request.quote(rule_id))
        if value:
            qs.append("value=" + urllib.request.quote(value))
        suffix = ("?" + "&".join(qs)) if qs else ""
        return _out(_api("GET", "/api/rules/validate" + suffix), "校验完成")

    def rotate_admin_token(self, get=None):
        return _out(_api("POST", "/api/admin/token/rotate", {}), "Token 已轮换")

    # ---- v2.1：大屏 / 旁路镜像 / 多机联防 / TLS 指纹 / 规则包在线同步 ----

    def get_screen(self, get=None):
        return _out(_api("GET", "/api/screen"), "查询成功")

    def get_globe_map(self, get=None):
        for directory in (PLUGIN_DIR, _sw_home()):
            path = os.path.join(directory, "globe_map.json")
            try:
                with open(path, encoding="utf-8") as fh:
                    return {"status": True, "map": json.load(fh)}
            except FileNotFoundError:
                continue
            except (OSError, ValueError):
                return {"status": False, "msg": "地球地图资源无法读取"}
        return {"status": False, "msg": "地球地图资源缺失，请检查插件包"}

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

    # ---- v2.33：OWASP CRS（Coraza）第二层规则引擎 ----

    def get_crs(self, get=None):
        return _out(_api("GET", "/api/crs/status"), "查询成功")

    def reload_crs(self, get=None):
        return _out(_api("POST", "/api/crs/reload", {}), "CRS 规则引擎已重新加载")

    # ---- 演练 / 重载 ----

    def simulate(self, get=None):
        payload = _data(get)
        return _out(_api("POST", "/api/simulate", payload), "演练完成")

    def api_rate_preview(self, get=None):
        payload = _data(get)
        return _out(_api("POST", "/api/api-rate/preview", payload), "API 配额试算完成")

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

    # ---- Nginx sidecar 集成（v2.1 增量）----
    # 只做本地配置渲染/备份指引与受管文件清理；不自动改写宝塔 vhost、
    # 不连接远程服务器、不自动 reload（reload 需显式传 reload=1 且脚本内先 nginx -t）。

    def get_sidecar_guide(self, get=None):
        return {"status": True, "msg": "sidecar 集成指引", "guide": _sidecar_guide_text()}

    def enable_sidecar(self, get=None):
        args = ["sidecar-enable"]
        for key, flag in (("waf_port", "--waf-port"), ("body_limit", "--body-limit"),
                          ("http_port", "--http-port"), ("https_port", "--https-port"),
                          ("server_name", "--server-name")):
            val = _g(get, key)
            if val:
                args += [flag, val]
        if _truthy(_g(get, "with_https")):
            args.append("--with-https")
        if _truthy(_g(get, "no_ws")):
            args.append("--no-ws")
        return _run_script_args(args, timeout=120)

    def disable_sidecar(self, get=None):
        args = ["sidecar-disable"]
        if _truthy(_g(get, "apply")):
            args.append("--apply")
        if _truthy(_g(get, "reload")):
            args.append("--reload")
        restore_vhost = _g(get, "restore_vhost")
        if restore_vhost:
            args += ["--restore-vhost", restore_vhost]
        return _run_script_args(args, timeout=120)


    # ---- v2.34：监控 / 情报 / 地域 / 爬虫 / 编排 / 护网 / 木马查杀 / 配置导入导出 / 支持 ----

    def get_enhance(self, get=None):
        return _out(_api("GET", "/api/enhance"), "查询成功")

    def get_latency_series(self, get=None):
        minutes = _g(get, "minutes", "1440") or "1440"
        return _out(_api("GET", "/api/latency/series?minutes=%s" % minutes), "查询成功")

    def get_threat_intel(self, get=None):
        return _out(_api("GET", "/api/threat-intel"), "查询成功")

    def import_threat_intel(self, get=None):
        return _out(_api("POST", "/api/threat-intel/import", {"text": _g(get, "text")}), "已导入")

    def sync_threat_intel(self, get=None):
        return _out(_api("POST", "/api/threat-intel/sync", {}, timeout=120), "已同步")

    def clear_threat_intel(self, get=None):
        return _out(_api("POST", "/api/threat-intel/clear", {}), "已清空")

    def get_idc(self, get=None):
        return _out(_api("GET", "/api/idc"), "查询成功")

    def import_idc(self, get=None):
        return _out(_api("POST", "/api/idc/import", {"text": _g(get, "text")}), "已导入")

    def sync_idc(self, get=None):
        return _out(_api("POST", "/api/idc/sync", {}, timeout=180), "已同步")

    def clear_idc(self, get=None):
        return _out(_api("POST", "/api/idc/clear", {}), "已清空")

    def get_province(self, get=None):
        return _out(_api("GET", "/api/province"), "查询成功")

    def reload_province(self, get=None):
        payload = {"file": _g(get, "file")}
        return _out(_api("POST", "/api/province/reload", payload, timeout=120), "已重新加载")

    def get_sensitive(self, get=None):
        return _out(_api("GET", "/api/sensitive"), "查询成功")

    def test_sensitive(self, get=None):
        return _out(_api("POST", "/api/sensitive/test", {"text": _g(get, "text")}), "测试完成")

    def get_compose_rules(self, get=None):
        return _out(_api("GET", "/api/compose-rules"), "查询成功")

    def save_compose_rules(self, get=None):
        raw = _g(get, "rules", "")
        if raw:
            return _out(_api("POST", "/api/compose-rules/save", {"rules": raw}), "已保存")
        payload = _data(get)
        return _out(_api("POST", "/api/compose-rules/save", payload), "已保存")

    def test_compose_rule(self, get=None):
        payload = _data(get)
        return _out(_api("POST", "/api/compose-rules/test", payload), "测试完成")

    def get_bots(self, get=None):
        return _out(_api("GET", "/api/bots"), "查询成功")

    def get_waiting_room(self, get=None):
        return _out(_api("GET", "/api/waiting-room"), "查询成功")

    def reset_waiting_room(self, get=None):
        return _out(_api("POST", "/api/waiting-room/reset", {}), "已重置")

    def get_hw(self, get=None):
        return _out(_api("GET", "/api/hw"), "查询成功")

    def enable_hw(self, get=None):
        minutes = _g(get, "minutes", "60") or "60"
        try:
            minutes = int(minutes)
        except ValueError:
            minutes = 60
        return _out(_api("POST", "/api/hw/enable", {"minutes": minutes}), "护网模式已开启")

    def disable_hw(self, get=None):
        return _out(_api("POST", "/api/hw/disable", {}), "护网模式已关闭")

    def get_ai_status(self, get=None):
        return _out(_api("GET", "/api/ai/status"), "查询成功")

    def ai_summarize(self, get=None):
        hours = _g(get, "hours", "24") or "24"
        try:
            hours = int(hours)
        except ValueError:
            hours = 24
        return _out(_api("POST", "/api/ai/summarize", {"hours": hours}, timeout=60), "研判完成")

    def get_webshell_last(self, get=None):
        return _out(_api("GET", "/api/webshell/last"), "查询成功")

    def scan_webshell(self, get=None):
        payload = {}
        path = _g(get, "path")
        if path:
            payload["path"] = path
        max_files = _g(get, "max_files")
        if max_files:
            try:
                payload["max_files"] = int(max_files)
            except ValueError:
                pass
        return _out(_api("POST", "/api/webshell/scan", payload, timeout=180), "扫描完成")

    def quarantine_webshell(self, get=None):
        return _out(_api("POST", "/api/webshell/quarantine", {"path": _g(get, "path")}), "已隔离")

    def export_config(self, get=None):
        return _out(_api("POST", "/api/config/export", {}), "导出完成")

    def import_config(self, get=None):
        raw = _g(get, "config", "")
        mode = _g(get, "mode", "merge") or "merge"
        if not raw:
            return {"status": False, "msg": "缺少 config（导出的 JSON 文本）"}
        try:
            data = json.loads(raw)
        except ValueError as exc:
            return {"status": False, "msg": "config 不是合法 JSON：%s" % exc}
        if not isinstance(data, dict):
            return {"status": False, "msg": "config 必须是 JSON 对象"}
        payload = {"data": data.get("export", data) if isinstance(data.get("export"), dict) else data, "mode": mode}
        return _out(_api("POST", "/api/config/import", payload, timeout=120), "导入完成")

    def get_support(self, get=None):
        return _out(_api("GET", "/api/support"), "查询成功")

    def support_bundle(self, get=None):
        return _out(_api("POST", "/api/support/bundle", {}, timeout=60), "诊断包已生成")

    def list_support_bundles(self, get=None):
        return _out(_api("GET", "/api/support/bundles"), "查询成功")

    def download_support_bundle(self, get=None):
        name = _g(get, "name")
        if not name:
            return {"status": False, "msg": "缺少 name"}
        url = _admin_base() + "/api/support/bundle/download?name=" + name
        req = urllib.request.Request(url, headers={"X-Waf-Token": _token()}, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                return {"status": True, "msg": "已下载", "name": name, "content": resp.read().decode("utf-8", "replace")}
        except Exception as exc:  # noqa: BLE001
            return {"status": False, "msg": "下载失败：%s" % exc}


    # ---- v2.35：UA/URL 黑名单、虚拟补丁工厂、影子/灰度/熔断、CRS 在线、技术栈裁剪、集群、社区仓库、冲突检测 ----

    def get_lists(self, get=None):
        return _out(_api("GET", "/api/lists"), "查询成功")

    def save_lists(self, get=None):
        payload = _data(get)
        return _out(_api("POST", "/api/lists/save", payload), "名单已保存")

    def get_patches(self, get=None):
        return _out(_api("GET", "/api/patches"), "查询成功")

    def save_patch(self, get=None):
        raw = _g(get, "patch", "")
        if not raw:
            return {"status": False, "msg": "缺少 patch（虚拟补丁 JSON）"}
        try:
            patch = json.loads(raw)
        except ValueError as exc:
            return {"status": False, "msg": "patch 不是合法 JSON：%s" % exc}
        return _out(_api("POST", "/api/patches/save", {"patch": patch}), "补丁已保存并构建")

    def build_patch(self, get=None):
        return _out(_api("POST", "/api/patches/build", {"id": _g(get, "id")}), "已重新构建")

    def delete_patch(self, get=None):
        return _out(_api("POST", "/api/patches/delete", {"id": _g(get, "id")}), "已删除")

    def toggle_patch(self, get=None):
        payload = {"id": _g(get, "id")}
        if _g(get, "enabled") != "":
            payload["enabled"] = _g(get, "enabled") in ("1", "true", "True")
        if _g(get, "shadow") != "":
            payload["shadow"] = _g(get, "shadow") in ("1", "true", "True")
        return _out(_api("POST", "/api/patches/toggle", payload), "已切换")

    def replay_patch(self, get=None):
        return _out(_api("POST", "/api/patches/replay", {"id": _g(get, "id")}), "回放完成")

    def get_shadow(self, get=None):
        return _out(_api("GET", "/api/shadow"), "查询成功")

    def save_shadow(self, get=None):
        payload = _data(get)
        return _out(_api("POST", "/api/shadow/save", payload), "已保存")

    def get_crs_online(self, get=None):
        return _out(_api("GET", "/api/crs/online"), "查询成功")

    def crs_online_sync(self, get=None):
        return _out(_api("POST", "/api/crs/online/sync", {}, timeout=120), "已同步")

    def get_stack(self, get=None):
        return _out(_api("GET", "/api/stack"), "查询成功")

    def get_cluster(self, get=None):
        return _out(_api("GET", "/api/cluster"), "查询成功")

    def save_cluster(self, get=None):
        payload = _data(get)
        return _out(_api("POST", "/api/cluster/save", payload), "集群配置已保存")

    def cluster_overview(self, get=None):
        return _out(_api("GET", "/api/cluster/overview", timeout=30), "查询成功")

    def cluster_push(self, get=None):
        return _out(_api("POST", "/api/cluster/push_policy", {}, timeout=60), "已下发")

    def get_conflicts(self, get=None):
        return _out(_api("GET", "/api/conflicts"), "查询成功")

    def get_repo(self, get=None):
        return _out(_api("GET", "/api/rulepacks/repo"), "查询成功")

    def repo_sync(self, get=None):
        return _out(_api("POST", "/api/rulepacks/repo/sync", {}, timeout=60), "仓库索引已同步")

    def repo_install(self, get=None):
        return _out(_api("POST", "/api/rulepacks/repo/install", {"name": _g(get, "name")}, timeout=60), "已安装")
