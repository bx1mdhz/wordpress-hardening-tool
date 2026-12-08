#!/usr/bin/env python3
"""Fixes for the WordPress Hardening Tool.

Every fix:
  1. takes a timestamped backup first (via BackupManager),
  2. only edits files inside the WordPress root the user gave,
  3. is idempotent (running it twice changes nothing the second time),
  4. can be undone with BackupManager.restore().

No exploit code, no attack features. Only use on a site you own or
have written permission to change.
"""
import os
import re
import stat
from pathlib import Path

from backup import BackupManager

TOOL_MARK = "WordPress Hardening Tool"

# ---------------------------------------------------------------------------
# Snippet text (also used for the manual / Hostinger copy-paste page)
# ---------------------------------------------------------------------------

HTACCESS_HEADERS = """# Security headers
<IfModule mod_headers.c>
    Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains" env=HTTPS
    Header always set X-Frame-Options "SAMEORIGIN"
    Header always set X-Content-Type-Options "nosniff"
    Header always set Referrer-Policy "strict-origin-when-cross-origin"
    Header always set Permissions-Policy "geolocation=(), microphone=(), camera=()"
</IfModule>"""

HTACCESS_XMLRPC = """# Block XML-RPC
<Files xmlrpc.php>
    Require all denied
</Files>"""

HTACCESS_NO_INDEXES = "Options -Indexes"

WPCONFIG_BLOCK = """define('DISALLOW_FILE_EDIT', true);
define('WP_DEBUG', false);
define('WP_DEBUG_DISPLAY', false);
define('WP_DEBUG_LOG', false);"""

FUNCTIONS_BLOCK = """// Hide the WordPress version
remove_action('wp_head', 'wp_generator');
add_filter('the_generator', '__return_empty_string');
// Disable XML-RPC
add_filter('xmlrpc_enabled', '__return_false');"""

LOGIN_LIMIT_PLUGIN = """<?php
/**
 * Plugin Name: Hardening Tool - Login Limit
 * Description: Limits login attempts (5 tries per 15 minutes per IP).
 *              Created by the WordPress Hardening Tool. Delete this file
 *              to remove the limit. Defensive only.
 */
add_filter('authenticate', function ($user, $username, $password) {
    if (empty($username)) {
        return $user;
    }
    $ip = $_SERVER['REMOTE_ADDR'] ?? 'unknown';
    $key = 'ht_login_' . md5($ip . '|' . strtolower($username));
    $tries = (int) get_transient($key);
    if ($tries >= 5) {
        return new WP_Error('too_many_attempts',
            'Too many login attempts. Please try again in 15 minutes.');
    }
    return $user;
}, 30, 3);

add_action('wp_login_failed', function ($username) {
    $ip = $_SERVER['REMOTE_ADDR'] ?? 'unknown';
    $key = 'ht_login_' . md5($ip . '|' . strtolower($username));
    $tries = (int) get_transient($key);
    set_transient($key, $tries + 1, 15 * MINUTE_IN_SECONDS);
});

add_action('wp_login', function ($username) {
    $ip = $_SERVER['REMOTE_ADDR'] ?? 'unknown';
    $key = 'ht_login_' . md5($ip . '|' . strtolower($username));
    delete_transient($key);
});
"""


def htaccess_snippet():
    return "\n\n".join([HTACCESS_HEADERS, HTACCESS_XMLRPC, HTACCESS_NO_INDEXES])


def wpconfig_snippet():
    return WPCONFIG_BLOCK


def functions_snippet():
    return FUNCTIONS_BLOCK


def all_snippets():
    return {
        ".htaccess": htaccess_snippet(),
        "wp-config.php": wpconfig_snippet(),
        "functions.php": functions_snippet(),
    }


# ---------------------------------------------------------------------------
# File helpers (marker blocks keep edits idempotent and removable)
# ---------------------------------------------------------------------------

def _upsert_htaccess_block(text, name, content):
    start = f"# BEGIN {TOOL_MARK} - {name}"
    end = f"# END {TOOL_MARK} - {name}"
    block = f"{start}\n{content}\n{end}"
    if start in text:
        pattern = re.compile(re.escape(start) + r".*?" + re.escape(end),
                             re.DOTALL)
        return pattern.sub(block, text, count=1)
    if text and not text.endswith("\n"):
        text += "\n"
    return text + "\n" + block + "\n"


def _upsert_php_block(text, name, content):
    """Insert a /* BEGIN ... */ block into a PHP file, before the
    'That's all, stop editing!' line in wp-config.php when present."""
    start = f"/* BEGIN {TOOL_MARK} - {name} */"
    end = f"/* END {TOOL_MARK} - {name} */"
    block = f"{start}\n{content}\n{end}"
    if start in text:
        pattern = re.compile(re.escape(start) + r".*?" + re.escape(end),
                             re.DOTALL)
        return pattern.sub(block, text, count=1)
    marker = "/* That's all, stop editing!"
    if marker in text:
        return text.replace(marker, block + "\n\n" + marker, 1)
    if text and not text.endswith("\n"):
        text += "\n"
    return text + "\n" + block + "\n"


def _write(path: Path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _read(path: Path):
    try:
        return path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""


def _find_functions_php(root: Path):
    themes = root / "wp-content" / "themes"
    if themes.is_dir():
        for theme in sorted(themes.iterdir()):
            fp = theme / "functions.php"
            if fp.is_file():
                return fp
    return None


# ---------------------------------------------------------------------------
# Fixer
# ---------------------------------------------------------------------------

# Files each fix touches (relative to the WP root). Used for the backup.
FIX_FILES = {
    "xmlrpc": [".htaccess", "__functions__"],
    "version": ["__functions__"],
    "readme": ["readme.html"],
    "headers": [".htaccess"],
    "wpconfig": ["wp-config.php", "wp-config.php.bak", "wp-config.php.old",
                 "wp-config.php~", "wp-config.php.save", "wp-config.php.orig",
                 ".env", "debug.log"],
    "permissions": ["wp-config.php"],
    "login": ["wp-content/mu-plugins/hardening-login-limit.php"],
    "directory_listing": [".htaccess"],
    "debug": ["wp-config.php"],
    "file_editing": ["wp-config.php"],
}


def _resolve_files(root: Path, check_id):
    """Replace the __functions__ placeholder with the real theme file."""
    out = []
    for rel in FIX_FILES.get(check_id, []):
        if rel == "__functions__":
            fp = _find_functions_php(root)
            if fp is not None:
                out.append(str(fp.relative_to(root)))
        else:
            out.append(rel)
    return out


class Fixer:
    def __init__(self, wp_root):
        self.root = Path(wp_root).expanduser()
        if not self.root.is_dir():
            raise ValueError(f"Not a directory: {wp_root}")
        self.backups = BackupManager(self.root)

    def apply_fix(self, check_id):
        """Backup first, then apply one fix. Returns (backup_id, actions)."""
        if check_id not in FIX_FILES:
            raise ValueError(f"Unknown fix: {check_id}")
        files = _resolve_files(self.root, check_id)
        moved = ["readme.html"] if check_id == "readme" else []
        modes = {}
        if check_id == "permissions":
            modes = self._collect_modes()
        backup_id = self.backups.create(files, notes=f"Before fix: {check_id}",
                                        moved=moved, modes=modes)
        actions = self._do_fix(check_id)
        return backup_id, actions

    def apply_all(self, check_ids):
        """One backup for all fixes, then apply them in order."""
        files = []
        for cid in check_ids:
            for rel in _resolve_files(self.root, cid):
                if rel not in files:
                    files.append(rel)
        modes = self._collect_modes() if "permissions" in check_ids else {}
        moved = ["readme.html"] if "readme" in check_ids else []
        backup_id = self.backups.create(
            files, notes="Before fix-all: " + ", ".join(check_ids),
            moved=moved, modes=modes)
        actions = []
        for cid in check_ids:
            actions.extend(self._do_fix(cid))
        return backup_id, actions

    # -- the actual edits --------------------------------------------------
    def _do_fix(self, check_id):
        root = self.root
        actions = []
        if check_id == "xmlrpc":
            ht = root / ".htaccess"
            _write(ht, _upsert_htaccess_block(_read(ht), "XML-RPC", HTACCESS_XMLRPC))
            actions.append("Blocked xmlrpc.php in .htaccess")
            fp = _find_functions_php(root)
            if fp is not None:
                _write(fp, _upsert_php_block(_read(fp), "XML-RPC + Version",
                                             FUNCTIONS_BLOCK))
                actions.append(f"Disabled XML-RPC in {fp.name}")
            else:
                actions.append("No theme functions.php found — .htaccess block applied only")
        elif check_id == "version":
            fp = _find_functions_php(root)
            if fp is not None:
                _write(fp, _upsert_php_block(_read(fp), "XML-RPC + Version",
                                             FUNCTIONS_BLOCK))
                actions.append(f"Hidden WordPress version in {fp.name}")
            else:
                actions.append("No theme functions.php found — copy the functions.php "
                               "snippet manually (see Snippets page)")
        elif check_id == "readme":
            # The file was already MOVED into the backup by BackupManager.
            actions.append("Moved readme.html into the backup (restorable)")
        elif check_id == "headers":
            ht = root / ".htaccess"
            _write(ht, _upsert_htaccess_block(_read(ht), "Security Headers",
                                              HTACCESS_HEADERS))
            actions.append("Added 5 security headers to .htaccess")
        elif check_id == "wpconfig":
            for name in ["wp-config.php.bak", "wp-config.php.old", "wp-config.php~",
                         "wp-config.php.save", "wp-config.php.orig",
                         ".env", "debug.log"]:
                # Moved into the backup by BackupManager only if listed;
                # backup copies were snapshotted, now remove the live ones.
                p = root / name
                if p.exists():
                    p.unlink()
                    actions.append(f"Removed exposed copy {name} (kept in backup)")
            cfg = root / "wp-config.php"
            if cfg.exists():
                os.chmod(cfg, 0o600)
                actions.append("Set wp-config.php to mode 600")
        elif check_id == "permissions":
            changed = 0
            for dirpath, dirnames, filenames in os.walk(root):
                d = Path(dirpath)
                if ".hardening-backups" in d.parts:
                    dirnames[:] = []
                    continue
                dirnames[:] = [x for x in dirnames if x != ".hardening-backups"]
                for name in dirnames:
                    p = d / name
                    try:
                        if stat.S_IMODE(p.stat().st_mode) != 0o755:
                            os.chmod(p, 0o755)
                            changed += 1
                    except OSError:
                        pass
                for name in filenames:
                    p = d / name
                    try:
                        if stat.S_IMODE(p.stat().st_mode) != 0o644:
                            os.chmod(p, 0o644)
                            changed += 1
                    except OSError:
                        pass
            cfg = root / "wp-config.php"
            if cfg.exists():
                os.chmod(cfg, 0o600)
            actions.append(f"Set safe permissions on {changed} paths "
                           "(files 644, directories 755, wp-config.php 600)")
        elif check_id == "login":
            plugin = root / "wp-content" / "mu-plugins" / "hardening-login-limit.php"
            _write(plugin, LOGIN_LIMIT_PLUGIN)
            actions.append("Created login-limit mu-plugin (5 tries / 15 min)")
        elif check_id == "directory_listing":
            ht = root / ".htaccess"
            _write(ht, _upsert_htaccess_block(_read(ht), "No Indexes",
                                              HTACCESS_NO_INDEXES))
            actions.append("Added 'Options -Indexes' to .htaccess")
        elif check_id == "debug":
            cfg = root / "wp-config.php"
            if cfg.exists():
                text = _read(cfg)
                new = re.sub(
                    r"define\s*\(\s*['\"]WP_DEBUG['\"]\s*,\s*true\s*\)",
                    "define('WP_DEBUG', false)", text, flags=re.IGNORECASE)
                if new == text:
                    new = _upsert_php_block(
                        text, "Debug Off",
                        "define('WP_DEBUG', false);\n"
                        "define('WP_DEBUG_DISPLAY', false);")
                _write(cfg, new)
                actions.append("Set WP_DEBUG to false in wp-config.php")
            else:
                actions.append("wp-config.php not found — nothing changed")
        elif check_id == "file_editing":
            cfg = root / "wp-config.php"
            if cfg.exists():
                text = _read(cfg)
                if "DISALLOW_FILE_EDIT" not in text:
                    _write(cfg, _upsert_php_block(
                        text, "File Editing Off",
                        "define('DISALLOW_FILE_EDIT', true);"))
                actions.append("Set DISALLOW_FILE_EDIT to true in wp-config.php")
            else:
                actions.append("wp-config.php not found — nothing changed")
        return actions

    def _collect_modes(self):
        """Record current modes of every file/dir (except backups) so a
        permissions fix can be undone exactly."""
        modes = {}
        for dirpath, dirnames, filenames in os.walk(self.root):
            d = Path(dirpath)
            if ".hardening-backups" in d.parts:
                dirnames[:] = []
                continue
            dirnames[:] = [x for x in dirnames if x != ".hardening-backups"]
            for name in dirnames + filenames:
                p = d / name
                try:
                    modes[str(p.relative_to(self.root))] = stat.S_IMODE(p.stat().st_mode)
                except OSError:
                    pass
        return modes
