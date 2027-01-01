#!/usr/bin/env python3
"""验证宝塔左侧菜单注入（shieldwaf_menu.py）在模拟面板目录上的行为：

- apply 幂等：连续两次只留一个路由块 / 一个菜单节点 / 一个 SVG sprite；
- restore 能完全恢复原文件内容；
- 缺少注入锚点时拒绝写入（不破坏面板文件）。
"""
from __future__ import annotations

import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path

PLUGIN_DIR = Path(__file__).resolve().parent

MENU_JSON = {
    "menu": [
        {"id": "memuAhome", "title": "首页"},
        {"id": "memuAsite", "title": "网站"},
        {"id": "memuAbtwaf", "title": "Nginx防火墙"},
        {"id": "memuAlast", "title": "其它"},
    ]
}

ROUTER_JS = (
    "const routes=[{name:'home',path:'/home'},{name:'site',path:'/site'},"
    "/*expand*/...X]"
)


def _main_js() -> str:
    return (
        "export function init(){const e=document.getElementById('sprite');"
        "e.innerHTML=`<symbol id=\"icon-menu-aapanel-home\" viewBox=\"0 0 24 24\"></symbol>`}"
    )


INIT_PY = (
    "from flask import request\n\n"
    "@app.route('/waf', methods=method_all)\n"
    "def waf(pdata=None):\n"
    "    return 'x'\n"
)

INDEX_HTML = '<script src="./static/js/index.js?v=1.0.0"></script>'
INDEX_JS = 'import("./main.js?v=1.0.0")'


def _build_panel(root: Path) -> None:
    (root / "config").mkdir(parents=True, exist_ok=True)
    (root / "config/menu.json").write_text(json.dumps(MENU_JSON, ensure_ascii=False), encoding="utf-8")
    (root / "config/local_menu.json").write_text(json.dumps(MENU_JSON, ensure_ascii=False), encoding="utf-8")
    js = root / "BTPanel/static/js"
    js.mkdir(parents=True, exist_ok=True)
    (js / "router.js").write_text(ROUTER_JS, encoding="utf-8")
    (js / "main.js").write_text(_main_js(), encoding="utf-8")
    (js / "index.js").write_text(INDEX_JS, encoding="utf-8")
    tpl = root / "BTPanel/templates/default"
    tpl.mkdir(parents=True, exist_ok=True)
    (tpl / "index.html").write_text(INDEX_HTML, encoding="utf-8")
    (root / "BTPanel/__init__.py").write_text(INIT_PY, encoding="utf-8")
    (root / "plugin/shieldwaf").mkdir(parents=True, exist_ok=True)
    (root / "plugin/shieldwaf/icon.svg").write_text("<svg></svg>", encoding="utf-8")


class ShieldwafMenuTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.panel = root / "panel"
        self.home = root / "shieldwaf"
        _build_panel(self.panel)
        os.environ["SHIELDWAF_PANEL_DIR"] = str(self.panel)
        os.environ["SHIELDWAF_HOME"] = str(self.home)
        spec = importlib.util.spec_from_file_location("shieldwaf_menu_under_test", PLUGIN_DIR / "shieldwaf_menu.py")
        self.mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.mod)

    def tearDown(self) -> None:
        os.environ.pop("SHIELDWAF_PANEL_DIR", None)
        os.environ.pop("SHIELDWAF_HOME", None)
        self.tmp.cleanup()

    def _read(self, rel: str) -> str:
        return (self.panel / rel).read_text(encoding="utf-8")

    def test_apply_is_idempotent_and_restore_cleans_up(self) -> None:
        origins = {rel: self._read(rel) for rel in (
            "BTPanel/static/js/main.js", "config/menu.json")}
        self.mod.apply(restart=False)
        self.mod.apply(restart=False)

        menu = json.loads(self._read("config/menu.json"))
        ids = [m["id"] for m in menu["menu"]]
        self.assertEqual(ids.count(self.mod.MENU_ID), 1)
        # 插到 memuAbtwaf 之后（和官方 WAF 相邻）
        self.assertEqual(ids.index(self.mod.MENU_ID), ids.index("memuAbtwaf") + 1)
        self.assertLess(ids.index(self.mod.MENU_ID), ids.index("memuAlast"))

        router = self._read("BTPanel/static/js/router.js")
        self.assertEqual(router.count(self.mod.ROUTE_BEGIN), 1)
        self.assertIn("path:'/shieldwaf'", router)
        self.assertIn("/shieldwaf/index.html?v=swaf", router)

        raw_init = self._read("BTPanel/__init__.py")
        self.assertEqual(raw_init.count(self.mod.PY_ROUTE_BEGIN), 1)
        self.assertIn("@app.route('/shieldwaf', methods=method_all)", raw_init)

        main_js = self._read("BTPanel/static/js/main.js")
        self.assertEqual(main_js.count('id="icon-menu-aapanel-shieldwaf"'), 1)

        st = self.mod.status()
        self.assertTrue(st["menu.json"] and st["local_menu.json"] and st["router"]
                        and st["svg_symbol"] and st["flask_route"] and st["plugin_dir"])

        self.mod.restore(restart=False)
        self.assertEqual(self._read("BTPanel/static/js/main.js"), origins["BTPanel/static/js/main.js"])
        self.assertNotIn(self.mod.MENU_ID, json.loads(self._read("config/menu.json"))["menu"][0].get("id", ""))
        self.assertEqual(len(json.loads(self._read("config/menu.json"))["menu"]), len(MENU_JSON["menu"]))
        self.assertNotIn(self.mod.ROUTE_BEGIN, self._read("BTPanel/static/js/router.js"))
        self.assertEqual(self._read("BTPanel/__init__.py").strip(), INIT_PY.strip())

    def test_refuses_to_patch_when_anchor_missing(self) -> None:
        (self.panel / "BTPanel/static/js/router.js").write_text("const routes=[]", encoding="utf-8")
        with self.assertRaises(self.mod.ApplyError):
            self.mod.patch_router("swaf1")
        # 文件保持原样
        self.assertEqual(self._read("BTPanel/static/js/router.js"), "const routes=[]")

    def test_restore_on_clean_panel_is_noop(self) -> None:
        self.mod.restore(restart=False)
        self.assertEqual(self._read("BTPanel/static/js/router.js"), ROUTER_JS)
        self.assertEqual(json.loads(self._read("config/menu.json")), MENU_JSON)


if __name__ == "__main__":
    unittest.main()
