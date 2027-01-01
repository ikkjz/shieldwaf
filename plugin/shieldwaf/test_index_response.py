#!/usr/bin/env python3
"""验证插件首页 index() 的返回类型。

宝塔面板 `/<插件>/index.html` 走 panel_other 的 `stype == 'html'` 分支：
只有当 index() 返回 flask.Response（或插件自带 templates/index.html）时面板才原样输出，
返回纯 str 会得到 {"status": false, "msg": "PLUGIN_NOT_TEMPLATE"}（指定模板不存在!）。
"""
from __future__ import annotations

import importlib.util
import sys
import types
import unittest
from pathlib import Path

PLUGIN_DIR = Path(__file__).resolve().parent


def _load():
    spec = importlib.util.spec_from_file_location("shieldwaf_main_idx_test", PLUGIN_DIR / "shieldwaf_main.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class FakeResponse:
    def __init__(self, body="", mimetype=None, **kwargs):
        self.body = body
        self.mimetype = mimetype
        self.kwargs = kwargs


class IndexResponseTests(unittest.TestCase):
    def setUp(self) -> None:
        self._saved = sys.modules.get("flask")

    def tearDown(self) -> None:
        if self._saved is None:
            sys.modules.pop("flask", None)
        else:
            sys.modules["flask"] = self._saved

    def test_returns_flask_response_when_flask_present(self) -> None:
        fake = types.ModuleType("flask")
        fake.Response = FakeResponse
        sys.modules["flask"] = fake

        mod = _load()
        res = mod.shieldwaf_main().index()
        self.assertIsInstance(res, FakeResponse)
        self.assertEqual(res.mimetype, "text/html")
        self.assertIn("ShieldWAF", res.body)
        self.assertNotIn("__SW_CSRF__", res.body)
        self.assertNotIn("__SW_PLUGIN__", res.body)
        self.assertIn("var PLUGIN = \"shieldwaf\"", res.body)

    def test_falls_back_to_str_without_flask(self) -> None:
        sys.modules["flask"] = None  # 让 from flask import Response 抛 ImportError
        try:
            import flask  # noqa: F401
        except Exception:
            pass
        sys.modules.pop("flask", None)

        mod = _load()
        res = mod.shieldwaf_main().index()
        # 没有 flask 时（本地测试/独立运行）退化成普通字符串，不抛异常
        self.assertIsInstance(res, str)
        self.assertIn("ShieldWAF", res)


if __name__ == "__main__":
    unittest.main()
