#!/usr/bin/env python3
"""验证插件设置页的自定义路径模板 JSON 会原样转发给管理 API。"""
from __future__ import annotations

import importlib.util
import json
import unittest
from pathlib import Path

PLUGIN_DIR = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("shieldwaf_main", PLUGIN_DIR / "shieldwaf_main.py")
shieldwaf_main = importlib.util.module_from_spec(spec)
spec.loader.exec_module(shieldwaf_main)


class PathTemplateSettingsTests(unittest.TestCase):
    def test_custom_rules_are_forwarded_as_json_string(self) -> None:
        captured = {}

        def fake_api(method, path, payload=None, timeout=30):
            captured["method"] = method
            captured["path"] = path
            captured["payload"] = payload
            return {"ok": True}

        shieldwaf_main._api = fake_api
        handler = shieldwaf_main.shieldwaf_main()
        rules = '[{"id":"slug","pattern":"^/users/[^/]+","template":"/users/{slug}"}]'
        result = handler.save_settings({"data": json.dumps({"api_path_custom_rules": rules})})

        self.assertTrue(result["status"])
        self.assertEqual("POST", captured["method"])
        self.assertEqual("/api/settings", captured["path"])
        self.assertEqual(rules, captured["payload"]["api_path_custom_rules"])


if __name__ == "__main__":
    unittest.main()
