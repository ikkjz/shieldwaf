#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ShieldWAF 宝塔左侧一级菜单与原生页面集成工具

用法：
    python3 shieldwaf_menu.py apply    # 注入菜单 / 路由并重启面板（幂等）
    python3 shieldwaf_menu.py restore  # 移除注入（保留其它菜单改动）并重启面板
    python3 shieldwaf_menu.py ensure   # 注入丢失时重注入（幂等）
    python3 shieldwaf_menu.py status   # 查看当前集成状态

背景：
    宝塔「软件商店」卡片只认云端商店插件，ShieldWAF 是本地第三方插件，
    点商店卡片会得到 {"status": false, "msg": "该插件已不存在或者已被删除"}。
    这里给面板加一个左侧菜单「ShieldWAF」+ /shieldwaf 路由（iframe 指向 /shieldwaf/index.html）。

适配两种前端：
  - 10.x 新前端（编译后的 Vue bundle，BTPanel/static/js/*.js）：
      menu.json 加菜单项（侧边栏由 menu.json 生成），在 bundle 里补一条 /shieldwaf 路由
      （复用官方 WAF 的 iframe 组件），并把 /shieldwaf 加入 iframe 映射表；
      Flask 路由 /shieldwaf → 302 /shieldwaf/index.html（直接访问 / 硬刷新也能进）。
  - 9.x 旧前端（BTPanel/static/js/router.js + main.js SVG sprite）：
      在原 router.js 里插入路由块 + 在 main.js 插 SVG 图标（同 KWAF 的做法）。
  两种前端都会补上 Flask 路由，任一路径失效时 http://<面板>/shieldwaf/index.html 仍可直连。

安全设计：
  - 首次修改的面板文件原样备份到 $SHIELDWAF_HOME/menu_backup/（已有备份不覆盖）；
  - 所有注入带唯一标记，apply 幂等、restore 只删标记块；
  - 注入锚点找不到就跳过该文件（宁可不注入也不破坏面板），并如实报告；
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

# 旧前端（9.x）标记
ROUTE_BEGIN = "/*SHIELDWAF_ROUTE_BEGIN*/"
ROUTE_END = "/*SHIELDWAF_ROUTE_END*/"
SVG_BEGIN = "<!--SHIELDWAF_SVG_BEGIN-->"
SVG_END = "<!--SHIELDWAF_SVG_END-->"
# 新前端（10.x 编译后 bundle）标记
SPA_ROUTE_BEGIN = "/*SHIELDWAF_SPA_ROUTE_BEGIN*/"
SPA_ROUTE_END = "/*SHIELDWAF_SPA_ROUTE_END*/"
SPA_IFRAME_BEGIN = "/*SHIELDWAF_SPA_IFRAME_BEGIN*/"
SPA_IFRAME_END = "/*SHIELDWAF_SPA_IFRAME_END*/"
# Flask 路由标记
PY_ROUTE_BEGIN = "# === SHIELDWAF MENU ROUTE BEGIN ==="
PY_ROUTE_END = "# === SHIELDWAF MENU ROUTE END ==="

MENU_ITEM = {
    "title": "ShieldWAF",
    "href": "/shieldwaf",
    "class": MENU_CLASS,
    "id": MENU_ID,
    "sort": 8.6,
    "show": True,
    "children": [],
}

# 旧前端 Vue Router 的路由片段（10.x 用 bundle 注入，见 patch_spa）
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

# Flask 路由：/shieldwaf → 302 到插件标准入口 /shieldwaf/index.html
PY_ROUTE_SNIPPET = "\n\n".join([
    PY_ROUTE_BEGIN,
    "@app.route('/shieldwaf', methods=method_all)",
    "@app.route('/shieldwaf/', methods=method_all)",
    "def shieldwaf_console(pdata=None):",
    "    comReturn = comm.local()",
    "    if comReturn: return comReturn",
    "    return redirect('/shieldwaf/index.html', 302)",
    PY_ROUTE_END,
    "",
]) + "\n"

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

# BTPanel/__init__.py 里用于定位插入点的路由锚点
PY_ANCHORS = (
    "@app.route('/waf', methods=method_all)",
    "@app.route('/plugin', methods=method_all)",
    "def plugin(pdata = None):",
)

SITE_URL = "/shieldwaf/index.html"
WAF_IFRAME_MAP = '[["/waf","/btwaf/index"]]'


class ApplyError(RuntimeError):
    """注入点缺失/校验失败。"""


def read_text(p):
    # newline="" 保留原文件的换行符，避免在 Windows 上把 LF 写成 CRLF
    with open(p, "r", encoding="utf-8", newline="") as f:
        return f.read()


def write_text(p, s):
    tmp = p + ".shieldwaf.tmp"
    with open(tmp, "w", encoding="utf-8", newline="") as f:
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
    """menu.json 有两种历史格式：{"version":..,"menu":[...]} 或直接 [...]。"""
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        return data.get("menu")
    return None


def patch_menu_file(path):
    raw = read_text(path)
    data = json.loads(raw)
    items = _menu_list(data)
    if items is None:
        raise ApplyError("menu 文件结构无法识别：" + path)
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
    if isinstance(data, list):
        out = items
    else:
        data["menu"] = items
        out = data
    write_text(path, _dump_like(raw, out))


def _dump_like(raw, obj):
    """按原文件的排版风格写回（原来带缩进就继续带缩进）。"""
    pretty = chr(10) in raw
    if pretty:
        return json.dumps(obj, ensure_ascii=False, indent=2)
    return json.dumps(obj, ensure_ascii=False)


def unpatch_menu_file(path):
    raw = read_text(path)
    data = json.loads(raw)
    items = _menu_list(data)
    if items is None:
        return
    items = [m for m in items if not (isinstance(m, dict) and m.get("id") == MENU_ID)]
    if isinstance(data, list):
        out = items
    else:
        data["menu"] = items
        out = data
    write_text(path, _dump_like(raw, out))


# ------------------------------------------------------------------ 旧前端（9.x）

def strip_between(text, begin, end):
    pat = re.compile(re.escape(begin) + r".*?" + re.escape(end), re.S)
    return pat.sub("", text)


def _strip_router_block(s):
    # 只去掉「标记块 + 它自己带的那个尾逗号」，不动上下文，restore 才能还原原文
    pat = re.compile(r"[ 	]*" + re.escape(ROUTE_BEGIN) + r".*?" + re.escape(ROUTE_END) + r"[ 	]*,?", re.S)
    return pat.sub("", s)


def patch_router(stamp="shieldwaf"):
    s = read_text(ROUTER_JS)
    s = _strip_router_block(s)
    if s.count("...X]") != 1:
        raise ApplyError("router.js 插入点 ...X] 数量异常，拒绝注入")
    snippet = ROUTE_SNIPPET_TPL.replace("__STAMP__", stamp)
    s = s.replace("...X]", snippet + "...X]", 1)
    if ",," in s or s.count(ROUTE_BEGIN) != 1:
        raise ApplyError("router.js 注入后校验失败，拒绝写入")
    write_text(ROUTER_JS, s)


def unpatch_router():
    if not os.path.isfile(ROUTER_JS):
        return
    s = read_text(ROUTER_JS)
    if ROUTE_BEGIN not in s:
        return
    s = _strip_router_block(s)
    if ",," in s:
        raise ApplyError("router.js 清理后仍存在连续逗号，拒绝写入")
    write_text(ROUTER_JS, s)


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


# ------------------------------------------------------------------ 新前端（10.x 编译后 bundle）

def _static_js_dirs():
    return (os.path.join(PANEL, "BTPanel/static/js"),
            os.path.join(PANEL, "BTPanel/static/vite/js"))


def _iter_static_js():
    """遍历面板前端 JS（跳过 -legacy 老浏览器包）。"""
    for d in _static_js_dirs():
        if not os.path.isdir(d):
            continue
        try:
            names = sorted(os.listdir(d))
        except OSError:
            continue
        for name in names:
            if name.endswith(".js") and "-legacy" not in name:
                p = os.path.join(d, name)
                if os.path.isfile(p):
                    yield p


# 10.x 侧边栏路由表所在的 bundle 里，官方 WAF 路由长这样：
#   wafRoutes={name:"waf",path:"/waf",meta:{sort:8,title:"WAF",icon:"waf"},component:()=>__vitePreload(()=>import("./index86.js?v=1700000000"),__vite__mapDeps([]),import.meta.url)}
WAF_ROUTE_RE = re.compile(
    r'wafRoutes=\{name:"waf",path:"/waf",meta:\{[^{}]*\},component:\(\)=>__vitePreload\(\(\)=>import\("([^"]+)"\),'
    r'__vite__mapDeps\(\[\]\),import\.meta\.url\)\}'
)
ROUTES_ARRAY_ANCHOR = "routes=[...rolesRoutes]"


def _spa_route_snippet(spec):
    return (SPA_ROUTE_BEGIN
            + ',{name:"shieldwaf",path:"/shieldwaf",meta:{sort:9,title:"ShieldWAF",icon:"waf"},'
            + 'component:()=>__vitePreload(()=>import("%s"),__vite__mapDeps([]),import.meta.url)}' % spec
            + SPA_ROUTE_END)


def _strip_marks(s, begin, end):
    return re.sub(re.escape(begin) + r".*?" + re.escape(end), "", s, flags=re.S)


def _patch_spa_route(s):
    s = _strip_marks(s, SPA_ROUTE_BEGIN, SPA_ROUTE_END)
    if ROUTES_ARRAY_ANCHOR not in s:
        raise ApplyError("未找到侧边栏路由数组锚点 routes=[...rolesRoutes]")
    m = WAF_ROUTE_RE.search(s)
    if not m:
        raise ApplyError("未找到官方 WAF 路由定义（wafRoutes=...）")
    s = s.replace(ROUTES_ARRAY_ANCHOR,
                  "routes=[...rolesRoutes%s]" % _spa_route_snippet(m.group(1)), 1)
    if s.count(SPA_ROUTE_BEGIN) != 1:
        raise ApplyError("侧边栏路由注入后校验失败，拒绝写入")
    return s


def _patch_spa_iframe(s):
    s = _strip_marks(s, SPA_IFRAME_BEGIN, SPA_IFRAME_END)
    if WAF_IFRAME_MAP not in s:
        raise ApplyError('未找到官方 WAF 的 iframe 映射表 [["/waf","/btwaf/index"]]')
    if s.count(WAF_IFRAME_MAP) != 1:
        raise ApplyError("iframe 映射表出现多次，拒绝写入")
    new_map = ('[["/waf","/btwaf/index"]' + SPA_IFRAME_BEGIN
               + ',["/shieldwaf","%s"]' % SITE_URL + SPA_IFRAME_END + ']')
    s = s.replace(WAF_IFRAME_MAP, new_map, 1)
    if s.count(SPA_IFRAME_BEGIN) != 1:
        raise ApplyError("iframe 映射注入后校验失败，拒绝写入")
    return s


def patch_spa():
    """在 10.x 编译后的前端 bundle 里补路由 / iframe 映射。返回 {"route":路径, "iframe":路径}。"""
    done = {"route": None, "iframe": None}
    for p in _iter_static_js():
        try:
            s = read_text(p)
        except Exception:
            continue
        want_route = (ROUTES_ARRAY_ANCHOR in s) or (SPA_ROUTE_BEGIN in s)
        want_iframe = (WAF_IFRAME_MAP in s) or (SPA_IFRAME_BEGIN in s)
        if not (want_route or want_iframe):
            continue
        changed = False
        if want_route and not done["route"]:
            try:
                write_text(p, _patch_spa_route(s))
                done["route"] = p
                changed = True
            except ApplyError:
                pass
        if want_iframe and not done["iframe"]:
            try:
                write_text(p, _patch_spa_iframe(s))
                done["iframe"] = p
                changed = True
            except ApplyError:
                pass
        if done["route"] and done["iframe"]:
            break
        _ = changed
    return done


def unpatch_spa():
    for p in _iter_static_js():
        try:
            s = read_text(p)
        except Exception:
            continue
        if SPA_ROUTE_BEGIN in s or SPA_ROUTE_END in s:
            write_text(p, _strip_marks(s, SPA_ROUTE_BEGIN, SPA_ROUTE_END))
        if SPA_IFRAME_BEGIN in s or SPA_IFRAME_END in s:
            s = read_text(p) if False else s
            s = _strip_marks(s, SPA_IFRAME_BEGIN, SPA_IFRAME_END)
            write_text(p, s)


# ------------------------------------------------------------------ 静态资源版本号（旧前端）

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
        if "./router.js?v=" in s:
            write_text(mpath, re.sub(r"(\./router\.js\?v=)[^'\"`]+", r"\g<1>" + stamp, s))


# ------------------------------------------------------------------ Flask 路由

def _find_py_anchor(s):
    for a in PY_ANCHORS:
        if a in s:
            return a
    return None


def patch_init_py():
    s = read_text(INIT_PY)
    orig = s
    s = re.sub(re.escape(PY_ROUTE_BEGIN) + r".*?" + re.escape(PY_ROUTE_END) + r"\n*", "", s, flags=re.S)
    anchor = _find_py_anchor(s)
    if not anchor:
        raise ApplyError("BTPanel/__init__.py 未找到可用的路由注入锚点")
    s = s.replace(anchor, PY_ROUTE_SNIPPET + "\n" + anchor, 1)
    write_text(INIT_PY, s)
    py = "/www/server/panel/pyenv/bin/python3"
    if os.path.isfile(py):
        try:
            r = subprocess.run([py, "-m", "py_compile", INIT_PY], capture_output=True, text=True, timeout=30)
        except Exception:
            r = None
        if r is not None and r.returncode != 0:
            write_text(INIT_PY, orig)
            raise ApplyError("py_compile 校验失败，已回滚：" + (r.stderr or r.stdout).strip()[:300])


def unpatch_init_py():
    if not os.path.isfile(INIT_PY):
        return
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

def apply(restart=True):
    """注入左侧菜单。返回本次做了什么；menu.json 写不进去才抛 ApplyError。"""
    if not os.path.isfile(MENU_JSON):
        raise ApplyError("未找到宝塔面板菜单文件：%s（请确认本机已安装宝塔面板）" % MENU_JSON)
    targets = [MENU_JSON, ROUTER_JS, INDEX_JS, MAIN_JS, INDEX_HTML, INIT_PY]
    if os.path.isfile(LOCAL_MENU_JSON):
        targets.append(LOCAL_MENU_JSON)
    backup_once(targets)

    stamp = "swaf" + str(int(time.time()))
    report = {"menu": None, "flask": None, "spa": None, "legacy": None, "errors": []}

    patch_menu_file(MENU_JSON)
    report["menu"] = MENU_JSON
    if os.path.isfile(LOCAL_MENU_JSON):
        try:
            patch_menu_file(LOCAL_MENU_JSON)
        except Exception as exc:  # noqa: BLE001
            report["errors"].append("local_menu.json: %s" % exc)

    # 1) Flask 路由：/shieldwaf → 302 /shieldwaf/index.html
    if os.path.isfile(INIT_PY):
        try:
            patch_init_py()
            report["flask"] = INIT_PY
        except Exception as exc:  # noqa: BLE001
            report["errors"].append("flask: %s" % exc)

    # 2) 10.x 新前端（编译后 bundle）：补 /shieldwaf 路由 + iframe 映射
    spa = patch_spa()
    report["spa"] = spa
    if spa["route"] or spa["iframe"]:
        if not (spa["route"] and spa["iframe"]):
            report["errors"].append("spa: 只注入了 %s" % json.dumps(spa, ensure_ascii=False))

    # 3) 9.x 旧前端（router.js + main.js SVG sprite）；找不到文件就跳过
    legacy = {"router": False, "svg": False}
    if os.path.isfile(ROUTER_JS):
        try:
            patch_router(stamp)
            legacy["router"] = True
        except Exception as exc:  # noqa: BLE001
            report["errors"].append("router: %s" % exc)
        try:
            legacy["svg"] = bool(patch_svg_file(MAIN_JS, strict=False))
            patch_svg_file(MAIN_LEGACY_JS, strict=False)
        except Exception as exc:  # noqa: BLE001
            report["errors"].append("svg: %s" % exc)
        if legacy["router"] or legacy["svg"]:
            bump_cache_versions(stamp)
        report["legacy"] = legacy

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
    return report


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
    try:
        unpatch_router()
    except Exception:
        pass
    strip_svg_file(MAIN_JS)
    strip_svg_file(MAIN_LEGACY_JS)
    try:
        unpatch_spa()
    except Exception:
        pass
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
            out[key] = any(isinstance(m, dict) and m.get("id") == MENU_ID for m in (_menu_list(d) or []))
        except Exception:
            out[key] = False
    out["flask_route"] = PY_ROUTE_BEGIN in _safe_read(INIT_PY)
    out["plugin_dir"] = os.path.isdir(PLUGIN_DIR)
    # 新前端（10.x）
    spa_route = False
    spa_iframe = False
    for p in _iter_static_js():
        s = _safe_read(p)
        if SPA_ROUTE_BEGIN in s and SPA_IFRAME_BEGIN in s:
            spa_route = SPA_ROUTE_BEGIN in s
            spa_iframe = SPA_IFRAME_BEGIN in s
            break
        if SPA_ROUTE_BEGIN in s:
            spa_route = True
        if SPA_IFRAME_BEGIN in s:
            spa_iframe = True
    out["spa_route"] = spa_route
    out["spa_iframe"] = spa_iframe
    out["legacy_router"] = ROUTE_BEGIN in _safe_read(ROUTER_JS)
    out["legacy_svg"] = ('id="%s"' % SVG_ID) in _safe_read(MAIN_JS)
    return out


def _integration_complete(st):
    base = bool(st.get("menu.json")) and bool(st.get("flask_route")) and bool(st.get("plugin_dir"))
    new_ui = bool(st.get("spa_route")) and bool(st.get("spa_iframe"))
    old_ui = bool(st.get("legacy_router"))
    if os.path.isfile(LOCAL_MENU_JSON) and not st.get("local_menu.json"):
        return False
    return base and (new_ui or old_ui)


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
            report = apply(restart=do_restart)
            print(json.dumps({"ok": True, "report": report, "status": status()}, ensure_ascii=False))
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
