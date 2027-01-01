#!/usr/bin/env python3
"""验证宝塔插件后端把结构化字段豁免表单转发到 Go 管理 API。"""
from __future__ import annotations

import importlib.util
import json
import unittest
from pathlib import Path

PLUGIN_DIR = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("shieldwaf_main", PLUGIN_DIR / "shieldwaf_main.py")
shieldwaf_main = importlib.util.module_from_spec(spec)
spec.loader.exec_module(shieldwaf_main)


class WhitelistPayloadTests(unittest.TestCase):
    def setUp(self) -> None:
        self.captured = None

        def fake_api(method, path, payload=None, timeout=30):
            self.captured = (method, path, payload)
            return {"ok": True}

        shieldwaf_main._api = fake_api
        self.handler = shieldwaf_main.shieldwaf_main()

    def test_structured_field_data_is_merged(self) -> None:
        get = {
            "kind": "field",
            "data": json.dumps({
                "location": "json",
                "path_prefix": "/api/article",
                "field_name": "user.content",
                "rule_id": "RCE-020",
                "value_pattern": "^safe-",
                "note": "服务端消毒后的字段",
            }),
        }
        result = self.handler.add_whitelist(get)
        self.assertTrue(result["status"])
        method, path, payload = self.captured
        self.assertEqual("POST", method)
        self.assertEqual("/api/whitelist/add", path)
        self.assertEqual("field", payload["kind"])
        self.assertEqual("json", payload["location"])
        self.assertEqual("/api/article", payload["path_prefix"])
        self.assertEqual("user.content", payload["field_name"])
        self.assertEqual("RCE-020", payload["rule_id"])
        self.assertEqual("^safe-", payload["value_pattern"])

    def test_legacy_simple_payload_remains_compatible(self) -> None:
        result = self.handler.add_whitelist({
            "kind": "ip",
            "value": "10.0.0.0/8",
            "note": "内网",
        })
        self.assertTrue(result["status"])
        _, _, payload = self.captured
        self.assertEqual({"kind": "ip", "value": "10.0.0.0/8", "note": "内网"}, payload)


if __name__ == "__main__":
    unittest.main()
