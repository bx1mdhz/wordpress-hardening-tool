"""Tests for the WordPress Hardening Tool v1.

Uses a dummy WordPress folder built in a temp dir — no live site is touched.
"""
import os
import stat
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))

from backup import BackupManager  # noqa: E402
from fixer import Fixer, all_snippets  # noqa: E402
from scanner import scan_local  # noqa: E402


@pytest.fixture
def wp(tmp_path):
    """A dummy vulnerable WordPress folder (same shape as create_demo_wp.py)."""
    root = tmp_path / "wp"
    (root / "wp-content" / "themes" / "twentytwentyfour").mkdir(parents=True)
    (root / "wp-content" / "uploads").mkdir(parents=True)
    (root / "wp-content" / "mu-plugins").mkdir(parents=True)
    (root / "wp-includes").mkdir(parents=True)
    (root / "index.php").write_text("<?php // WordPress\n")
    (root / "xmlrpc.php").write_text("<?php // XML-RPC\n")
    (root / "readme.html").write_text("<html>WordPress 6.7.12</html>\n")
    (root / ".htaccess").write_text("# WordPress\n")
    (root / "wp-config.php").write_text(
        "<?php\ndefine('DB_NAME', 'demo');\ndefine('WP_DEBUG', true);\n"
        "/* That's all, stop editing! Happy publishing. */\n")
    (root / "wp-config.php.bak").write_text("<?php define('DB_NAME', 'demo');\n")
    (root / "wp-content" / "themes" / "twentytwentyfour" / "functions.php").write_text(
        "<?php\n// Theme functions\n")
    (root / "wp-includes" / "version.php").write_text("<?php $wp_version = '6.7.12';\n")
    loose = root / "wp-content" / "uploads" / "loose.txt"
    loose.write_text("demo\n")
    os.chmod(loose, 0o666)
    os.chmod(root / "wp-config.php", 0o644)
    return root


def _check(scan, check_id):
    return next(c for c in scan.checks if c.id == check_id)


def test_scan_finds_all_problems(wp):
    scan = scan_local(wp)
    assert scan.score < 50, f"vulnerable dummy should score low, got {scan.score}"
    assert len(scan.checks) == 10
    for cid in ["xmlrpc", "version", "readme", "headers", "wpconfig",
                "permissions", "login", "directory_listing", "debug",
                "file_editing"]:
        assert not _check(scan, cid).passed, f"{cid} should fail on dummy"
    assert _check(scan, "headers").weight == 15
    assert _check(scan, "wpconfig").weight == 15


def test_score_is_100_minus_weights(wp):
    scan = scan_local(wp)
    assert scan.score == 0 or scan.score == 100 - sum(
        c.weight for c in scan.failed)


def test_scan_missing_directory_raises(tmp_path):
    with pytest.raises(ValueError):
        scan_local(tmp_path / "does-not-exist")


def test_fix_headers(wp):
    fixer = Fixer(wp)
    backup_id, actions = fixer.apply_fix("headers")
    assert backup_id
    assert _check(scan_local(wp), "headers").passed
    htaccess = (wp / ".htaccess").read_text()
    for h in ["Strict-Transport-Security", "X-Frame-Options",
              "X-Content-Type-Options", "Referrer-Policy", "Permissions-Policy"]:
        assert h in htaccess
    # Idempotent: second run changes nothing.
    before = (wp / ".htaccess").read_text()
    fixer.apply_fix("headers")
    assert (wp / ".htaccess").read_text() == before


def test_fix_readme_moves_to_backup_not_delete(wp):
    fixer = Fixer(wp)
    backup_id, _ = fixer.apply_fix("readme")
    assert not (wp / "readme.html").exists()
    assert (wp / ".hardening-backups" / backup_id / "files" / "readme.html").exists()
    assert _check(scan_local(wp), "readme").passed


def test_fix_debug_and_file_editing(wp):
    fixer = Fixer(wp)
    fixer.apply_fix("debug")
    fixer.apply_fix("file_editing")
    cfg = (wp / "wp-config.php").read_text()
    assert "define('WP_DEBUG', false)" in cfg
    assert "define('DISALLOW_FILE_EDIT', true)" in cfg
    scan = scan_local(wp)
    assert _check(scan, "debug").passed
    assert _check(scan, "file_editing").passed


def test_fix_wpconfig_removes_backup_copy_and_locks_mode(wp):
    fixer = Fixer(wp)
    fixer.apply_fix("wpconfig")
    assert not (wp / "wp-config.php.bak").exists()
    assert stat.S_IMODE((wp / "wp-config.php").stat().st_mode) == 0o600
    assert _check(scan_local(wp), "wpconfig").passed


def test_fix_login_creates_mu_plugin(wp):
    fixer = Fixer(wp)
    fixer.apply_fix("login")
    plugin = wp / "wp-content" / "mu-plugins" / "hardening-login-limit.php"
    assert plugin.exists()
    assert "too_many_attempts" in plugin.read_text()
    assert _check(scan_local(wp), "login").passed


def test_fix_xmlrpc_and_version(wp):
    fixer = Fixer(wp)
    fixer.apply_fix("xmlrpc")
    fixer.apply_fix("version")
    scan = scan_local(wp)
    assert _check(scan, "xmlrpc").passed
    assert _check(scan, "version").passed
    functions = (wp / "wp-content" / "themes" / "twentytwentyfour" / "functions.php").read_text()
    assert "xmlrpc_enabled" in functions
    assert "wp_generator" in functions


def test_fix_all_reaches_100(wp):
    scan_before = scan_local(wp)
    assert scan_before.score < 50
    fixer = Fixer(wp)
    backup_id, actions = fixer.apply_all([c.id for c in scan_before.failed])
    assert backup_id and actions
    scan_after = scan_local(wp)
    assert scan_after.score == 100, \
        f"expected 100 after fix-all, got {scan_after.score}: " \
        f"{[c.id for c in scan_after.failed]}"


def test_undo_restores_original_files(wp):
    original_htaccess = (wp / ".htaccess").read_text()
    original_config = (wp / "wp-config.php").read_text()
    original_mode = stat.S_IMODE((wp / "wp-config.php").stat().st_mode)
    score_before = scan_local(wp).score

    fixer = Fixer(wp)
    backup_id, _ = fixer.apply_all(
        [c.id for c in scan_local(wp).failed])
    assert scan_local(wp).score == 100

    actions = BackupManager(wp).restore(backup_id)
    assert actions
    assert (wp / ".htaccess").read_text() == original_htaccess
    assert (wp / "wp-config.php").read_text() == original_config
    assert stat.S_IMODE((wp / "wp-config.php").stat().st_mode) == original_mode
    assert (wp / "readme.html").exists(), "readme.html must come back on undo"
    assert (wp / "wp-config.php.bak").exists(), "wp-config.php.bak must come back"
    assert not (wp / "wp-content" / "mu-plugins" / "hardening-login-limit.php").exists()
    assert scan_local(wp).score == score_before


def test_backup_list(wp):
    fixer = Fixer(wp)
    backup_id, _ = fixer.apply_fix("headers")
    backups = BackupManager(wp).list_backups()
    assert any(b["backup_id"] == backup_id for b in backups)
    assert backups[0]["notes"] == "Before fix: headers"


def test_restore_unknown_backup_raises(wp):
    with pytest.raises(ValueError):
        BackupManager(wp).restore("20990101_000000")


def test_snippets_contain_all_files():
    snippets = all_snippets()
    assert set(snippets) == {".htaccess", "wp-config.php", "functions.php"}
    assert "Strict-Transport-Security" in snippets[".htaccess"]
    assert "xmlrpc.php" in snippets[".htaccess"]
    assert "DISALLOW_FILE_EDIT" in snippets["wp-config.php"]
    assert "wp_generator" in snippets["functions.php"]
    assert "xmlrpc_enabled" in snippets["functions.php"]


def test_unknown_fix_raises(wp):
    with pytest.raises(ValueError):
        Fixer(wp).apply_fix("not-a-check")
