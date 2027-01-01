#!/usr/bin/env python3
"""nginx_sidecar.py 渲染函数的离线单元测试。"""
import importlib.util
import json
import shutil
import tempfile
from pathlib import Path
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location(
    "nginx_sidecar", Path(__file__).with_name("nginx_sidecar.py")
)
assert SPEC and SPEC.loader
mod = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mod)


def test_render_env_trusted_cidrs_and_real_ip_header():
    env = mod.render_env(
        trusted_cidrs="198.51.100.0/24, 2001:db8::/32",
        real_ip_header="CF-Connecting-IP",
    )
    assert "SHIELDWAF_REAL_IP_HEADER=CF-Connecting-IP" in env
    assert "SHIELDWAF_TRUSTED_PROXY_CIDRS=198.51.100.0/24, 2001:db8::/32" in env


def test_render_env_empty_cidrs_is_commented():
    env = mod.render_env()
    active = [line for line in env.splitlines()
              if line.startswith("SHIELDWAF_TRUSTED_PROXY_CIDRS=")]
    assert active == []
    assert "# SHIELDWAF_TRUSTED_PROXY_CIDRS=198.51.100.0/24" in env


def test_public_location_overwrites_xff_by_default():
    conf = mod.render_location()
    assert "proxy_set_header X-Forwarded-For   $remote_addr;" in conf
    assert "WAF 仅信任直连对端" in conf


def test_public_location_append_mode():
    conf = mod.render_location(xff_overwrite=False)
    assert "proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;" in conf


def test_backup_restore_roundtrip():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        vhost = root / "example.conf"
        backup_dir = root / "backups"
        original = "server { listen 80; server_name example.com; }\n"
        vhost.write_text(original, encoding="utf-8")

        backup = mod.backup_file(str(vhost), str(backup_dir))
        assert Path(backup).is_file()
        assert mod.list_backups(str(vhost), str(backup_dir))

        vhost.write_text("server { listen 80; server_name changed; }\n", encoding="utf-8")
        rc = mod.restore_file(str(vhost), str(backup_dir), None, apply=True)
        assert rc == 0
        assert vhost.read_text(encoding="utf-8") == original


def test_backup_identity_and_same_second_restore():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        a, b = (root / folder / "site.conf" for folder in ("a", "b"))
        for target in (a, b):
            target.parent.mkdir()
        directory = str(root / "backups")
        a.write_bytes(b"a-first")
        b.write_bytes(b"b-first")
        with patch.object(mod.time, "strftime", return_value="20270101000000"):
            first = mod.backup_file(str(a), directory)
            a.write_bytes(b"a-second")
            latest = mod.backup_file(str(a), directory)
            unrelated = mod.backup_file(str(b), directory)
        a.write_bytes(b"live")
        assert mod.list_backups(str(a), directory) == [latest, first]
        assert mod.restore_file(str(a), directory, str(unrelated), apply=True) == 1
        assert mod.restore_file(str(a), directory, None, apply=False) == 0
        assert a.read_bytes() == b"live"
        assert mod.restore_file(str(a), directory, None, apply=True) == 0
        assert a.read_bytes() == b"a-second"
        assert mod.restore_file(str(a), directory, str(first), apply=True) == 0
        assert a.read_bytes() == b"a-first"


def test_restore_rejects_tampered_backup_and_keeps_live_file():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        target = root / "site.conf"
        target.write_bytes(b"backup")
        directory = str(root / "backups")
        backup = mod.backup_file(str(target), directory)
        backup.write_bytes(b"damaged")
        target.write_bytes(b"live")
        for apply in (False, True):
            assert mod.restore_file(str(target), directory, None, apply=apply) == 1
            assert target.read_bytes() == b"live"
        assert sorted(p.name for p in root.iterdir()) == ["backups", "site.conf"]


def test_atomic_restore_failure_keeps_live_file():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        target = root / "site.conf"
        target.write_bytes(b"backup")
        directory = str(root / "backups")
        mod.backup_file(str(target), directory)
        target.write_bytes(b"live")
        with patch.object(mod.os, "replace", side_effect=PermissionError("locked")):
            try:
                mod.restore_file(str(target), directory, None, apply=True)
            except PermissionError:
                assert target.read_bytes() == b"live"
            else:
                raise AssertionError("expected replacement failure")
        assert sorted(p.name for p in root.iterdir()) == ["backups", "site.conf"]


def test_restore_reads_legacy_manifest():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        target = root / "site.conf"
        target.write_bytes(b"live")
        directory = root / "backups"
        directory.mkdir()
        backup = directory / "site.conf.bak.20270101000000"
        backup.write_bytes(b"legacy")
        record = {"original": str(target.resolve()), "backup": f"backups/{backup.name}",
                  "sha256": mod._sha256(backup)}
        (directory / mod.BACKUP_MANIFEST).write_text(json.dumps(record) + "\n", encoding="utf-8")
        assert mod.restore_file(str(target), str(directory), None, apply=True) == 0
        assert target.read_bytes() == b"legacy"


def test_reload_aborts_without_nginx():
    with patch.object(mod.shutil, "which", return_value=None), \
         patch.object(mod.subprocess, "run", side_effect=AssertionError("unexpected reload")):
        assert mod.guarded_reload(apply=True, restore_vhost=None, backup_dir="unused") == 1


def test_syntax_check_rendered_fragments():
    if not shutil.which("nginx"):
        print("skip test_syntax_check_rendered_fragments: nginx not installed")
        return
    rc = mod.syntax_check()
    assert rc == 0


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
            print(f"ok {name}")
