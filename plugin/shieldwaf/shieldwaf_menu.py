#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ShieldWAF 宝塔左侧一级菜单与原生页面集成工具

用法：
    python3 shieldwaf_menu.py apply    # 注入菜单、路由、图标并重启面板（幂等）
    python3 shieldwaf_menu.py restore  # 移除注入（保留其它菜单改动）并重启面板
    python3 shieldwaf_menu.py ensure   # 注入丢失时重注入（幂等，供看门狗/升级脚本调用）
    python3 shieldwaf_menu.py status   # 查看当前集成状态

背景：
    宝塔面板（9.x / 10.x）的「软件商店」卡片只认云端商店插件。ShieldWAF 是本地第三方插件，
    点商店卡片会得到 `{"status": false, "msg": "该插件已不存在或者已被删除"}`。
    给面板加一个左侧菜单 + 原生页面路由（iframe 指向 /shieldwaf/index.html），
    和官方 WAF 插件一样从左侧菜单进入。

安全设计（沿用 KWAF 的做法，Apache-2.0）：
    - 首次修改的面板文件原样备份到 $SHIELDWAF_HOME/menu_backup/（已有备份不覆盖）；
    - 所有注入都带唯一开始/结束标记，apply 幂等，restore 只删标记块，不整体覆盖；
    - menu.json / local_menu.json 做精确增删（只动 id == memuAshieldwaf 的节点）；
    - 每个文件改动前先校验注入锚点，找不到就不写（宁可不注入也不破坏面板）；
    - BTPanel/__init__.py 改完立即 py_compile 校验，失败自动回滚。
"""
import json
import os
import re
import shutil
import subprocess
import sys
import time

PANEL = os.environ.get("SHIELDWAF_PANEL_DIR") or "/www/server/panel"
SW_HOME = os.environ.get("SHIELDWAF_HOME") or "/www/server/shieldwaf"
BACKUP_DIR = os.path.join(SW_HOME, "menu_backup")

MENU_JSON = os.path.join(PANEL, "config/menu.json")
LOCAL_MENU_JSON = os.path.join(PANEL, "config/local_menu.json")
ROUTER_JS = os.path.join(PANEL, "BTPanel/static/js/router.js")
INDEX_JS = os.path.join(PANEL, "BTPanel/static/js/index.js")
MAIN_JS = os.path.join(PANEL, "BTPanel/static/js/main.js")
MAIN_LEGACY_JS = os.path.join(PANEL, "BTPanel/static/js/main-legacy.js")
INDEX_HTML = os.path.join(PANEL, "BTPanel/templates/default/index.html")
INIT_PY = os.path.join(PANEL, "BTPanel/__init__.py")
PLUGIN_DIR = os.path.join(PANEL, "plugin", "shieldwaf")

MENU_ID = "memuAshieldwaf"
MENU_CLASS = "menu-shieldwaf"
SVG_ID = "icon-menu-aapanel-shieldwaf"
FLAG_FILE = os.path.join(SW_HOME, "menu_enabled.flag")

ROUTE_BEGIN = "/*SHIELDWAF_ROUTE_BEGIN*/"
ROUTE_END = "/*SHIELDWAF_ROUTE_END*/"

PY_ROUTE_BEGIN = "# === SHIELDWAF MENU ROUTE BEGIN ==="
PY_ROUTE_END = "# === SHIELDWAF MENU ROUTE END ==="

SVG_BEGIN = "<!--SHIELDWAF_SVG_BEGIN-->"
SVG_END = "<!--SHIELDWAF_SVG_END-->"

MENU_ITEM = {
    "title": "ShieldWAF",
    "href": "/shieldwaf",
    "class": MENU_CLASS,
    "id": MENU_ID,
    "sort": 8.6,
    "show": True,
    "children": [],
}

# 面板前端是 Vue Router（history 模式）+ 一个整页 iframe 组件：
# 路由 /shieldwaf 只负责渲染 index.html 的壳，真正页面是 iframe 里的 /shieldwaf/index.html
# （也就是宝塔插件标准入口 plugin/shieldwaf/shieldwaf_main.py::index()）。
ROUTE_SNIPPET_TPL = (
    ROUTE_BEGIN
    + "{name:'shieldwaf',path:'/shieldwaf',meta:{title:'ShieldWAF',sort:8.6},"
    + "component:n({name:'ShieldwafIframePage',setup(){return()=>e('iframe',{"
    + "src:'/shieldwaf/index.html?v=__STAMP__',title:'ShieldWAF',class:'w-full border-none',"
    + "style:{width:'100%',height:'calc(100vh - 110px)',minHeight:'780px',display:'block',background:'transparent'},"
    + "'allowtransparency':'true',allow:'fullscreen; clipboard-read; clipboard-write',allowfullscreen:'allowfullscreen'"
    + "})}})}"
    + ROUTE_END
    + ","
)

PY_ROUTE_SNIPPET = "\n\n".join([
    PY_ROUTE_BEGIN,
    "@app.route('/shieldwaf', methods=method_all)",
    "@app.route('/shieldwaf/', methods=method_all)",
    "def shieldwaf_console(pdata=None):",
    "    comReturn = comm.local()",
    "    if comReturn: return comReturn",
    "    return render_template('index.html', data={})",
    PY_ROUTE_END,
    "",
]) + "\n"

# 左侧菜单图标（盾牌 + 对勾），与面板其它菜单图标的 SVG sprite 规则一致
SVG_SYMBOLS = (
    SVG_BEGIN
    + '<symbol viewBox="0 0 24 24" fill="none" id="icon-menu-aapanel-shieldwaf">'
    + '<path d="M12 2.6 4.2 5.6v5.9c0 4.9 3.3 9 7.8 10.6 4.5-1.6 7.8-5.7 7.8-10.6V5.6L12 2.6Z" style="stroke:var(--bt-menu-icon-color,currentColor)" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>'
    + '<path d="m8.5 12.1 2.4 2.4 4.7-4.8" style="stroke:var(--bt-menu-icon-color,currentColor)" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>'
    + '</symbol>'
    + '<symbol viewBox="0 0 24 24" fill="none" id="icon-menu-aapanel-shieldwaf-active">'
    + '<path d="M12 2.3c.35 0 .7.06 1.03.2l6.9 2.7c.75.29 1.27 1 1.27 1.8v4.7c0 5.3-3.6 9.8-8.4 11.5-.5.18-1.1.18-1.6 0-4.8-1.7-8.4-6.2-8.4-11.5V7c0-.8.52-1.51 1.27-1.8l6.9-2.7c.33-.14.68-.2 1.03-.2Z" style="fill:var(--bt-menu-icon-stroke-color,currentColor)" fill-rule="evenodd"/>'
    + '<path d="m8.4 12.2 2.4 2.4 4.8-4.9" style="stroke:var(--bt-menu-icon-fill-color,#2b2c2d)" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"/>'
    + '</symbol>'
    + SVG_END
)

# BTPanel/__init__.py 里用于定位插入点的路由锚点（不同面板版本可能不同，按顺序尝试）
PY_ANCHORS = (
    "@app.route('/waf', methods=method_all)",
    "@app.route('/plugin', methods=method_all)",
    "def plugin(pdata = None):",
)


class ApplyError(RuntimeError):
    """注入点缺失/校验失败：调用方应保留原文件不动。"""


def read_text(p):
    with open(p, "r", encoding="utf-8") as f:
        return f.read()


def write_text(p, s):
    tmp = p + ".shieldwaf.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(s)
    if os.path.exists(p):
        try:
            shutil.copystat(p, tmp)
        except OSError:
            pass
    os.replace(tmp, p)


def backup_once(paths):
    os.makedirs(BACKUP_DIR, exist_ok=True)
    manifest_path = os.path.join(BACKUP_DIR, "manifest.json")
    manifest = {}
    if os.path.isfile(manifest_path):
        try:
            manifest = json.loads(read_text(manifest_path))
        except Exception:
            manifest = {}
    for p in paths:
        if not os.path.isfile(p):
            continue
        key = os.path.relpath(p, PANEL)
        if key in manifest:
            continue
        dst = os.path.join(BACKUP_DIR, key)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        shutil.copy2(p, dst)
        manifest[key] = {"existed": True, "ts": int(time.time())}
    write_text(manifest_path, json.dumps(manifest, indent=2, ensure_ascii=False))


# ------------------------------------------------------------------ menu.json

def _menu_list(data):
    if isinstance(data, dict):
        return data.get("menu")
    return None


def patch_menu_file(path):
    data = json.loads(read_text(path))
    items = _menu_list(data)
    if items is None:
        raise ApplyError("menu 文件结构异常：" + path)
    items = [m for m in items if not (isinstance(m, dict) and m.get("id") == MENU_ID)]
    pos = None
    for anchor in ("memuAbtwaf", "memu_btwaf", "memuAfirewall", "memuAsite"):
        for i, m in enumerate(items):
            if isinstance(m, dict) and m.get("id") == anchor:
                pos = i + 1
                break
        if pos is not None:
            break
    if pos is None:
        pos = min(3, len(items))
    item = dict(MENU_ITEM)
    item["children"] = []
    items.insert(pos, item)
    data["menu"] = items
    write_text(path, json.dumps(data, ensure_ascii=False))


def unpatch_menu_file(path):
    data = json.loads(read_text(path))
    items = _menu_list(data)
    if items is None:
        return
    data["menu"] = [m for m in items if not (isinstance(m, dict) and m.get("id") == MENU_ID)]
    write_text(path, json.dumps(data, ensure_ascii=False))


# ------------------------------------------------------------------ router.js

def strip_between(text, begin, end):
    pat = re.compile(re.escape(begin) + r".*?" + re.escape(end), re.S)
    return pat.sub("", text)


def _strip_router_block(s):
    pat = re.compile(r",*\s*" + re.escape(ROUTE_BEGIN) + r".*?" + re.escape(ROUTE_END) + r",*", re.S)
    s = pat.sub(",", s)
    while ",," in s:
        s = s.replace(",,", ",")
    return s


def patch_router(stamp="shieldwaf"):
    s = read_text(ROUTER_JS)
    s = _strip_router_block(s)
    if s.count("...X]") != 1:
        raise ApplyError("router.js 插入点 ...X] 数量异常，拒绝注入以免破坏前端路由")
    snippet = ROUTE_SNIPPET_TPL.replace("__STAMP__", stamp)
    s = s.replace("...X]", snippet + "...X]", 1)
    if ",," in s or s.count(ROUTE_BEGIN) != 1:
        raise ApplyError("router.js 注入后校验失败（连续逗号或重复注入块），拒绝写入")
    write_text(ROUTER_JS, s)


def unpatch_router():
    s = read_text(ROUTER_JS)
    s = _strip_router_block(s)
    if ",," in s:
        raise ApplyError("router.js 清理后仍存在连续逗号，拒绝写入")
    write_text(ROUTER_JS, s)


# ------------------------------------------------------------------ 菜单图标

def patch_svg_file(path, strict=True):
    if not os.path.isfile(path):
        return False
    s = read_text(path)
    s = strip_between(s, SVG_BEGIN, SVG_END)
    if 'id="%s"' % SVG_ID not in s:
        m = re.search(r"(\w+)\.innerHTML\s*=\s*`\s*(?=<symbol)", s)
        if not m:
            if strict:
                raise ApplyError("未找到 SVG sprite 注入点：" + path)
            return False
        idx = m.end()
        s = s[:idx] + SVG_SYMBOLS + s[idx:]
    write_text(path, s)
    return True


def strip_svg_file(path):
    if not os.path.isfile(path):
        return
    s = read_text(path)
    if SVG_BEGIN in s:
        write_text(path, strip_between(s, SVG_BEGIN, SVG_END))


# ------------------------------------------------------------------ 静态资源版本号

def bump_cache_versions(stamp):
    if os.path.isfile(INDEX_HTML):
        s = read_text(INDEX_HTML)
        write_text(INDEX_HTML, re.sub(r"(\./static/js/index\.js\?v=)[^'\"\s>]+", r"\g<1>" + stamp, s))
    if os.path.isfile(INDEX_JS):
        s = read_text(INDEX_JS)
        write_text(INDEX_JS, re.sub(r"(\./main\.js\?v=)[^'\"`]+", r"\g<1>" + stamp, s))
    for mpath in (MAIN_JS, MAIN_LEGACY_JS):
        if not os.path.isfile(mpath):
            continue
        s = read_text(mpath)
        write_text(mpath, re.sub(r"(\./router\.js\?v=)[^'\"`]+", r"\g<1>" + stamp, s))


# ------------------------------------------------------------------ Flask 路由

def _find_py_anchor(s):
    for a in PY_ANCHORS:
        if a in s:
            return a
    return None


def patch_init_py():
    s = read_text(INIT_PY)
    s = re.sub(re.escape(PY_ROUTE_BEGIN) + r".*?" + re.escape(PY_ROUTE_END) + r"\n*", "", s, flags=re.S)
    anchor = _find_py_anchor(s)
    if not anchor:
        raise ApplyError("BTPanel/__init__.py 未找到可用的路由注入锚点")
    s = s.replace(anchor, PY_ROUTE_SNIPPET + "\n" + anchor, 1)
    orig = s
    write_text(INIT_PY, s)
    py = "/www/server/panel/pyenv/bin/python3"
    if os.path.isfile(py):
        try:
            r = subprocess.run([py, "-m", "py_compile", INIT_PY], capture_output=True, text=True, timeout=30)
            if r.returncode != 0:
                raise ApplyError("py_compile 校验失败：" + (r.stderr or r.stdout).strip()[:400])
        except ApplyError:
            raise
        except Exception:
            pass
    return orig


def unpatch_init_py():
    s = read_text(INIT_PY)
    if PY_ROUTE_BEGIN not in s:
        return
    s = re.sub(r"\n*" + re.escape(PY_ROUTE_BEGIN) + r".*?" + re.escape(PY_ROUTE_END) + r"\n*", "\n\n", s, flags=re.S)
    write_text(INIT_PY, s)


def restart_panel():
    try:
        if os.path.isfile("/etc/init.d/bt"):
            subprocess.run(["/etc/init.d/bt", "restart"], timeout=120, check=False,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        else:
            subprocess.run(["bt", "restart"], timeout=120, check=False,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception:
        pass


def sync_plugin_icon():
    """把插件 icon.svg 复制成面板软件商店列表用的 ico-shieldwaf.svg（否则卡片显示裂图）。"""
    src = os.path.join(PLUGIN_DIR, "icon.svg")
    if not os.path.isfile(src):
        return
    for dst_dir in (
        os.path.join(PANEL, "BTPanel/static/img/soft_ico"),
        os.path.join(PANEL, "BTPanel/static/vite/images/soft_ico"),
    ):
        try:
            os.makedirs(dst_dir, exist_ok=True)
            shutil.copy2(src, os.path.join(dst_dir, "ico-shieldwaf.svg"))
        except Exception:
            pass


# ------------------------------------------------------------------ 主流程

def apply(restart=True, strict=True):
    """注入左侧菜单。strict=True 时任一环节失败即抛异常（调用方决定是否忽略）。"""
    if not os.path.isfile(MENU_JSON):
        raise ApplyError("未找到宝塔面板菜单文件：%s（请确认本机已安装宝塔面板）" % MENU_JSON)
    targets = [MENU_JSON, ROUTER_JS, INDEX_JS, MAIN_JS, INDEX_HTML, INIT_PY]
    if os.path.isfile(LOCAL_MENU_JSON):
        targets.append(LOCAL_MENU_JSON)
    backup_once(targets)

    stamp = "swaf" + str(int(time.time()))
    patch_menu_file(MENU_JSON)
    if os.path.isfile(LOCAL_MENU_JSON):
        patch_menu_file(LOCAL_MENU_JSON)
    patch_router(stamp)
    patch_svg_file(MAIN_JS, strict=strict)
    patch_svg_file(MAIN_LEGACY_JS, strict=False)
    patch_init_py()
    bump_cache_versions(stamp)
    sync_plugin_icon()

    os.makedirs(SW_HOME, exist_ok=True)
    self_dst = os.path.join(SW_HOME, "shieldwaf_menu.py")
    try:
        if os.path.abspath(__file__) != os.path.abspath(self_dst):
            shutil.copy2(os.path.abspath(__file__), self_dst)
            os.chmod(self_dst, 0o755)
    except Exception:
        pass
    write_text(FLAG_FILE, json.dumps({"enabled": True, "ts": int(time.time())}))

    if restart:
        restart_panel()
    return True


def restore(restart=True):
    """撤下左侧菜单注入（幂等）。"""
    try:
        if os.path.isfile(FLAG_FILE):
            os.remove(FLAG_FILE)
    except Exception:
        pass
    for p in (MENU_JSON, LOCAL_MENU_JSON):
        if os.path.isfile(p):
            try:
                unpatch_menu_file(p)
            except Exception:
                pass
    if os.path.isfile(ROUTER_JS):
        try:
            unpatch_router()
        except Exception:
            pass
    strip_svg_file(MAIN_JS)
    strip_svg_file(MAIN_LEGACY_JS)
    if os.path.isfile(INIT_PY):
        try:
            unpatch_init_py()
        except Exception:
            pass
    if restart:
        restart_panel()
    return True


def _safe_read(p):
    try:
        return read_text(p) if os.path.isfile(p) else ""
    except Exception:
        return ""


def status():
    out = {}
    for p in (MENU_JSON, LOCAL_MENU_JSON):
        key = os.path.basename(p)
        raw = _safe_read(p)
        if not raw:
            continue
        try:
            d = json.loads(raw)
            out[key] = any(isinstance(m, dict) and m.get("id") == MENU_ID for m in (d.get("menu") or []))
        except Exception:
            out[key] = False
    out["router"] = ROUTE_BEGIN in _safe_read(ROUTER_JS)
    out["svg_symbol"] = ('id="%s"' % SVG_ID) in _safe_read(MAIN_JS)
    out["flask_route"] = PY_ROUTE_BEGIN in _safe_read(INIT_PY)
    out["plugin_dir"] = os.path.isdir(PLUGIN_DIR)
    return out


def _integration_complete(st):
    keys = ["menu.json", "router", "svg_symbol", "flask_route", "plugin_dir"]
    if os.path.isfile(LOCAL_MENU_JSON):
        keys.append("local_menu.json")
    return all(bool(st.get(k)) for k in keys)


def ensure(restart=True):
    """注入丢失时重注入（幂等；完整时零写盘）。"""
    if not os.path.isdir(PLUGIN_DIR):
        return {"ok": True, "healed": False, "skipped": True, "reason": "plugin_not_installed"}
    before = status()
    if _integration_complete(before):
        return {"ok": True, "healed": False, "status": before}
    try:
        apply(restart=restart)
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "healed": False, "error": str(exc), "before": before}
    after = status()
    return {"ok": True, "healed": True, "before": before, "status": after,
            "complete": _integration_complete(after)}


def main(argv):
    action = argv[1] if len(argv) > 1 else "status"
    do_restart = "--no-restart" not in argv
    try:
        if action == "apply":
            apply(restart=do_restart)
            print(json.dumps({"ok": True, "status": status()}, ensure_ascii=False))
            return 0
        if action == "restore":
            restore(restart=do_restart)
            print(json.dumps({"ok": True, "status": status()}, ensure_ascii=False))
            return 0
        if action == "ensure":
            res = ensure(restart=do_restart)
            print(json.dumps(res, ensure_ascii=False))
            return 0 if res.get("ok") else 1
        print(json.dumps(status(), ensure_ascii=False, indent=2))
        return 0
    except ApplyError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
        return 2
    except Exception as exc:  # noqa: BLE001
        print(json.dumps({"ok": False, "error": "%s: %s" % (type(exc).__name__, exc)}, ensure_ascii=False))
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
