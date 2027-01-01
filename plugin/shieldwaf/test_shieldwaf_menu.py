#!/usr/bin/env python3
"""验证宝塔左侧菜单注入（shieldwaf_menu.py）在模拟面板目录上的行为。

覆盖两种面板前端：
  - 10.x：config/menu.json 是 {"version":..,"menu":[...]}，前端是编译后的 bundle
          （utils-lib.js 里有 routes=[...rolesRoutes] 与 wafRoutes=...，index86.js 里有 WAF iframe 映射）；
  - 9.x ：config/menu.json 是纯数组，前端是 router.js（...X] 插入点）+ main.js 的 SVG sprite。

断言：apply 幂等、restore 还原原文、锚点缺失时拒绝写入。
"""
from __future__ import annotations

import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path

PLUGIN_DIR = Path(__file__).resolve().parent

MENU_ITEMS = [
    {"title": "首页", "href": "/", "class": "menu_home", "id": "memuA", "sort": 1, "show": True, "children": []},
    {"title": "网站", "href": "/site", "class": "menu_web", "id": "memuAsite", "sort": 2, "show": True, "children": []},
    {"title": "安全", "href": "/firewall", "class": "menu_firewall", "id": "memuAfirewall", "sort": 6, "show": True,
     "children": []},
    {"title": "WAF", "href": "/btwaf/index", "class": "menu_btwaf", "id": "memu_btwaf", "sort": 7, "show": True,
     "children": []},
    {"title": "设置", "href": "/config", "class": "menu_set", "id": "memuAconfig", "sort": 12, "show": True,
     "children": []},
]

INIT_PY_ANCHOR = (
    "@app.route('/waf', methods=method_all)\n"
    "def waf(pdata=None):\n"
    "    return 'x'\n"
)

# 10.x 前端 bundle 的最小片段（结构照抄宝塔 10.0.2 的 utils-lib.js / index86.js）
UTILS_LIB_10 = (
    'xtermRoutes={name:"xterm",path:"/xterm",meta:{sort:15,title:"t",icon:"xterm"},component:()=>x},'
    'wafRoutes={name:"waf",path:"/waf",meta:{sort:8,title:"WAF",icon:"waf"},'
    'component:()=>__vitePreload(()=>import("./index86.js?v=1784084493"),__vite__mapDeps([]),import.meta.url)},'
    'modules=Object.assign({"../modules/waf.ts":wafRoutes}),rolesRoutes=[],routes=[...rolesRoutes],more=1;'
)
INDEX86_10 = (
    'const D=[["/waf","/btwaf/index"]],G=1;'
    'const x=()=>V.value=D.filter(e=>-1!==e.indexOf(C.value))[0]||[];'
)

ROUTER_JS_9 = "const routes=[{name:'home',path:'/home'},/*expand*/...X]"
MAIN_JS_9 = (
    "export function init(){const e=document.getElementById('sprite');"
    "e.innerHTML=`<symbol id=\"icon-menu-aapanel-home\" viewBox=\"0 0 24 24\"></symbol>`}"
)
INDEX_HTML_9 = '<script src="./static/js/index.js?v=1.0.0"></script>'


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


class _Base(unittest.TestCase):
    NEW_UI = True

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.panel = root / "panel"
        self.home = root / "shieldwaf"
        self._build_panel(self.panel)
        os.environ["SHIELDWAF_PANEL_DIR"] = str(self.panel)
        os.environ["SHIELDWAF_HOME"] = str(self.home)
        spec = importlib.util.spec_from_file_location(
            "shieldwaf_menu_under_test_%s" % self.__class__.__name__, PLUGIN_DIR / "shieldwaf_menu.py")
        self.mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.mod)

    def tearDown(self) -> None:
        os.environ.pop("SHIELDWAF_PANEL_DIR", None)
        os.environ.pop("SHIELDWAF_HOME", None)
        self.tmp.cleanup()

    def _build_panel(self, panel: Path) -> None:
        _write(panel / "plugin/shieldwaf/icon.svg", "<svg></svg>")
        _write(panel / "BTPanel/__init__.py", INIT_PY_ANCHOR)
        _write(panel / "BTPanel/templates/default/index.html", INDEX_HTML_9)
        if self.NEW_UI:
            _write(panel / "config/menu.json",
                   json.dumps({"version": "10.0.0", "menu": MENU_ITEMS}, ensure_ascii=False, indent=2))
            _write(panel / "BTPanel/static/js/utils-lib.js", UTILS_LIB_10)
            _write(panel / "BTPanel/static/js/index86.js", INDEX86_10)
        else:
            _write(panel / "config/menu.json", json.dumps(MENU_ITEMS, ensure_ascii=False, indent=2))
            _write(panel / "BTPanel/static/js/router.js", ROUTER_JS_9)
            _write(panel / "BTPanel/static/js/main.js", MAIN_JS_9)
            _write(panel / "BTPanel/static/js/index.js", 'import("./main.js?v=1.0.0")')

    def _read(self, rel: str) -> str:
        return (self.panel / rel).read_text(encoding="utf-8")

    # ---------------------------------------------------------------- 公共断言

    def test_menu_item_inserted_and_removed(self) -> None:
        before = json.loads(self._read("config/menu.json"))
        self.mod.apply(restart=False)
        self.mod.apply(restart=False)
        after = json.loads(self._read("config/menu.json"))
        after_items = after["menu"] if isinstance(after, dict) else after
        before_items = before["menu"] if isinstance(before, dict) else before
        ids = [m["id"] for m in after_items]
        self.assertEqual(ids.count(self.mod.MENU_ID), 1)
        self.assertEqual(ids.index(self.mod.MENU_ID), ids.index("memu_btwaf") + 1)
        self.assertEqual(len(after_items), len(before_items) + 1)
        self.assertTrue(after_items[ids.index(self.mod.MENU_ID)]["show"])
        self.assertEqual(after_items[ids.index(self.mod.MENU_ID)]["title"], "ShieldWAF")

        self.mod.restore(restart=False)
        restored = json.loads(self._read("config/menu.json"))
        restored_items = restored["menu"] if isinstance(restored, dict) else restored
        self.assertEqual(len(restored_items), len(before_items))
        self.assertNotIn(self.mod.MENU_ID, [m["id"] for m in restored_items])

    def test_flask_route_added_and_removed(self) -> None:
        self.mod.apply(restart=False)
        self.mod.apply(restart=False)
        raw = self._read("BTPanel/__init__.py")
        self.assertEqual(raw.count(self.mod.PY_ROUTE_BEGIN), 1)
        self.assertIn("@app.route('/shieldwaf', methods=method_all)", raw)
        self.assertIn("redirect('/shieldwaf/index.html', 302)", raw)
        self.assertIn("@app.route('/waf', methods=method_all)", raw)  # 原路由还在
        self.mod.restore(restart=False)
        self.assertEqual(self._read("BTPanel/__init__.py").strip(), INIT_PY_ANCHOR.strip())


class NewUi10Tests(_Base):
    """宝塔 10.x 新前端（编译后 Vue bundle）。"""

    NEW_UI = True

    def test_bundle_route_and_iframe_map(self) -> None:
        self.mod.apply(restart=False)
        self.mod.apply(restart=False)

        utils = self._read("BTPanel/static/js/utils-lib.js")
        self.assertEqual(utils.count(self.mod.SPA_ROUTE_BEGIN), 1)
        self.assertIn('name:"shieldwaf",path:"/shieldwaf"', utils)
        self.assertIn('import("./index86.js?v=1784084493")', utils)  # 复用官方 WAF 的 iframe 组件
        self.assertIn("routes=[...rolesRoutes/*SHIELDWAF_SPA_ROUTE_BEGIN*/", utils)

        comp = self._read("BTPanel/static/js/index86.js")
        self.assertEqual(comp.count(self.mod.SPA_IFRAME_BEGIN), 1)
        self.assertIn('["/shieldwaf","/shieldwaf/index.html"]', comp)
        self.assertIn('["/waf","/btwaf/index"]', comp)  # 官方 WAF 的映射还在

        st = self.mod.status()
        self.assertTrue(st["menu.json"] and st["flask_route"] and st["plugin_dir"])
        self.assertTrue(st["spa_route"] and st["spa_iframe"])

        self.mod.restore(restart=False)
        self.assertEqual(self._read("BTPanel/static/js/utils-lib.js"), UTILS_LIB_10)
        self.assertEqual(self._read("BTPanel/static/js/index86.js"), INDEX86_10)
        self.assertFalse(self.mod.status()["spa_route"])

    def test_missing_spa_anchor_is_skipped_not_fatal(self) -> None:
        # 面板换了前端写法：找不到 routes=[...rolesRoutes] / WAF 映射 → 跳过，但 menu.json + Flask 路由仍写入
        _write(self.panel / "BTPanel/static/js/utils-lib.js", "const routes=[];")
        _write(self.panel / "BTPanel/static/js/index86.js", "const D=[];")
        report = self.mod.apply(restart=False)
        self.assertIsNone(report["spa"]["route"])
        self.assertIsNone(report["spa"]["iframe"])
        self.assertEqual(json.loads(self._read("config/menu.json"))["menu"].count(
            next(m for m in json.loads(self._read("config/menu.json"))["menu"]
                 if m["id"] == self.mod.MENU_ID)), 1)
        self.assertIn(self.mod.PY_ROUTE_BEGIN, self._read("BTPanel/__init__.py"))
        self.assertFalse(self.mod.status()["spa_route"])

    def test_bad_route_anchor_does_not_corrupt_bundle(self) -> None:
        broken = 'routes=[...rolesRoutes],wafRoutes={name:"other"}'
        _write(self.panel / "BTPanel/static/js/utils-lib.js", broken)
        with self.assertRaises(self.mod.ApplyError):
            self.mod._patch_spa_route(broken)
        self.assertEqual(self._read("BTPanel/static/js/utils-lib.js"), broken)


class LegacyUi9Tests(_Base):
    """宝塔 9.x 旧前端（router.js + main.js SVG sprite）。"""

    NEW_UI = False

    def test_router_and_svg_patched(self) -> None:
        self.mod.apply(restart=False)
        self.mod.apply(restart=False)
        router = self._read("BTPanel/static/js/router.js")
        self.assertEqual(router.count(self.mod.ROUTE_BEGIN), 1)
        self.assertIn("path:'/shieldwaf'", router)
        main_js = self._read("BTPanel/static/js/main.js")
        self.assertEqual(main_js.count('id="icon-menu-aapanel-shieldwaf"'), 1)
        st = self.mod.status()
        self.assertTrue(st["legacy_router"] and st["legacy_svg"])
        self.assertEqual(json.loads(self._read("config/menu.json")).__len__(), len(MENU_ITEMS) + 1)

        self.mod.restore(restart=False)
        self.assertEqual(self._read("BTPanel/static/js/router.js"), ROUTER_JS_9)
        self.assertEqual(self._read("BTPanel/static/js/main.js"), MAIN_JS_9)

    def test_refuses_to_patch_when_anchor_missing(self) -> None:
        _write(self.panel / "BTPanel/static/js/router.js", "const routes=[]")
        with self.assertRaises(self.mod.ApplyError):
            self.mod.patch_router("swaf1")
        self.assertEqual(self._read("BTPanel/static/js/router.js"), "const routes=[]")


if __name__ == "__main__":
    unittest.main()
