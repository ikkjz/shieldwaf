#!/usr/bin/env python3
"""验证响应凭据扫描设置由插件保存逻辑原样转发。"""
from __future__ import annotations

import importlib.util
import json
import unittest
from pathlib import Path

PLUGIN_DIR = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("shieldwaf_main", PLUGIN_DIR / "shieldwaf_main.py")
shieldwaf_main = importlib.util.module_from_spec(spec)
spec.loader.exec_module(shieldwaf_main)


class SecretScanSettingsTests(unittest.TestCase):
    def test_secret_scan_fields_are_forwarded(self) -> None:
        captured = {}

        def fake_api(method, path, payload=None, timeout=30):
            captured["method"] = method
            captured["path"] = path
            captured["payload"] = payload
            return {"ok": True}

        shieldwaf_main._api = fake_api
        handler = shieldwaf_main.shieldwaf_main()
        data = {
            "secret_scan_enabled": "1",
            "secret_scan_action": "redact",
            "secret_scan_types": "aws,github,jwt,bearer,private_key",
            "secret_scan_limit": "1048576",
            "secret_scan_hosts": "example.com,*.api.example.com",
            "secret_scan_site_rules": '[{"id":"api-redact","hosts":["api.example.com"],"action":"redact"}]',
        }
        result = handler.save_settings({"data": json.dumps(data)})

        self.assertTrue(result["status"])
        self.assertEqual("POST", captured["method"])
        self.assertEqual("/api/settings", captured["path"])
        for key, value in data.items():
            self.assertEqual(value, captured["payload"][key])


if __name__ == "__main__":
    unittest.main()
