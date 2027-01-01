#!/usr/bin/env python3
"""打包清单自检：build_plugin.py 打进 zip 的插件文件，必须都被 plugin/shieldwaf/install.sh 安装到 $SW_HOME。

（v2.37.1 的教训：shieldwaf_menu.py 进了 zip，却漏在 install.sh 的拷贝清单里，
  结果装完 /www/server/shieldwaf/shieldwaf_menu.py 不存在，菜单注入静默跳过。）
"""
from __future__ import annotations

import ast
import re
import unittest
from pathlib import Path

PLUGIN_DIR = Path(__file__).resolve().parent
ROOT = PLUGIN_DIR.parents[1]


def _plugin_files():
    src = (ROOT / "scripts" / "build_plugin.py").read_text(encoding="utf-8")
    tree = ast.parse(src)
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == "PLUGIN_FILES":
                    return list(ast.literal_eval(node.value))
    raise AssertionError("build_plugin.py 里找不到 PLUGIN_FILES")


class PluginManifestTests(unittest.TestCase):
    def setUp(self) -> None:
        self.install_sh = (PLUGIN_DIR / "install.sh").read_text(encoding="utf-8")
        self.files = _plugin_files()

    def test_install_sh_copies_every_packaged_file(self) -> None:
        # 取 install.sh 里「拷贝到 $SW_HOME」那一段循环的 for 列表
        m = re.search(r"for f in ([^\n]+(?:\n[ \t]+[^\n]+)*?); do\n\s*\[ -f \"\$PLUGIN_DIR/\$f\" \] && cp -f", self.install_sh)
        self.assertIsNotNone(m, "install.sh 里找不到拷贝循环")
        copy_list = set(m.group(1).replace("\\", " ").split())
        # 这几个只留在插件目录（install/uninstall 给面板调用；three.min.js 由 index() 从插件目录读）
        dir_only = {"install.sh", "uninstall.sh", "three.min.js"}
        missing = [n for n in self.files if n not in copy_list and n not in dir_only]
        self.assertEqual(missing, [], "打包了但 install.sh 没拷贝：" + ", ".join(missing))

    def test_install_sh_requires_every_packaged_file(self) -> None:
        m = re.search(r"for f in ([^\n]+(?:\n[ \t]+[^\n]+)*?); do\n\s*\[ -f \"\$PLUGIN_DIR/\$f\" \] \|\| die", self.install_sh)
        self.assertIsNotNone(m, "install.sh 里找不到预检循环")
        req = set(m.group(1).replace("\\", " ").split())
        # 预检里可以少（three.min.js / globe_map.json 是可选大文件），但核心文件必须在
        for key in ("shieldwaf_main.py", "shieldwaf.sh", "info.json", "shieldwaf_menu.py"):
            self.assertIn(key, req)

    def test_menu_script_is_in_package_and_installed(self) -> None:
        self.assertIn("shieldwaf_menu.py", self.files)
        self.assertIn("shieldwaf_menu.py", self.install_sh)
        self.assertTrue((PLUGIN_DIR / "shieldwaf_menu.py").is_file())


if __name__ == "__main__":
    unittest.main()
