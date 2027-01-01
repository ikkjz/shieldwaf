#!/usr/bin/env python3
"""API 配额只读试算动作转发测试。"""
from __future__ import annotations

import importlib.util
import json
import unittest
from pathlib import Path

PLUGIN_DIR = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("shieldwaf_main", PLUGIN_DIR / "shieldwaf_main.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class APIRatePreviewTests(unittest.TestCase):
    def test_preview_payload_is_posted_to_admin_api(self) -> None:
        captured = {}

        def fake_api(method, path, payload=None, timeout=30):
            captured["method"] = method
            captured["path"] = path
            captured["payload"] = payload
            return {"ok": True, "matched": True, "dimension": "/api/users/{id}"}

        module._api = fake_api
        handler = module.shieldwaf_main()
        result = handler.api_rate_preview({
            "data": json.dumps({
                "method": "GET",
                "path": "/api/users/123",
                "status": 401,
                "count_mode": "response",
            })
        })
        self.assertTrue(result["status"])
        self.assertEqual("POST", captured["method"])
        self.assertEqual("/api/api-rate/preview", captured["path"])
        self.assertEqual("/api/users/123", captured["payload"]["path"])
        self.assertEqual("response", captured["payload"]["count_mode"])
        self.assertEqual("/api/users/{id}", result["dimension"])


if __name__ == "__main__":
    unittest.main()
