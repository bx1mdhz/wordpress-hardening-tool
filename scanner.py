#!/usr/bin/env python3
"""Passive scanner for the WordPress Hardening Tool.

Defensive only: reads files / fetches public pages, never attacks anything.
Only scan a site you own or have written permission to test.

Checks (10, weights sum to 100 for a local scan):
    xmlrpc, version, readme, headers, wpconfig, permissions,
    login, directory_listing, debug, file_editing
"""
import os
import re
import stat
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

import requests

CHECK_DEFS = [
    {
        "id": "xmlrpc", "title": "XML-RPC enabled",
        "title_fr": "XML-RPC activé",
        "severity": "MEDIUM", "weight": 10,
        "fix": "Block xmlrpc.php in .htaccess and disable it in functions.php.",
    },
    {
        "id": "version", "title": "WordPress version exposed",
        "title_fr": "Version WordPress exposée",
        "severity": "MEDIUM", "weight": 10,
        "fix": "Remove the wp_generator tag and hide the version in functions.php.",
    },
    {
        "id": "readme", "title": "readme.html present",
        "title_fr": "readme.html présent",
        "severity": "LOW", "weight": 5,
        "fix": "Move readme.html into a backup (never delete it permanently).",
    },
    {
        "id": "headers", "title": "Missing security headers",
        "title_fr": "En-têtes de sécurité manquants",
        "severity": "HIGH", "weight": 15,
        "fix": "Add HSTS, X-Frame-Options, X-Content-Type-Options, "
               "Referrer-Policy and Permissions-Policy to .htaccess.",
    },
    {
        "id": "wpconfig", "title": "wp-config.php exposed / too open",
        "title_fr": "wp-config.php exposé / trop ouvert",
        "severity": "HIGH", "weight": 15,
        "fix": "Remove wp-config backup copies and set wp-config.php to 600.",
    },
    {
        "id": "permissions", "title": "File permissions too open",
        "title_fr": "Permissions de fichiers trop ouvertes",
        "severity": "MEDIUM", "weight": 10,
        "fix": "Set files to 644, directories to 755, wp-config.php to 600.",
    },
    {
        "id": "login", "title": "No login brute-force protection",
        "title_fr": "Pas de protection contre les attaques par force brute",
        "severity": "MEDIUM", "weight": 10,
        "fix": "Install the built-in login-limit mu-plugin (5 tries / 15 min).",
    },
    {
        "id": "directory_listing", "title": "Directory listing enabled",
        "title_fr": "Listage des dossiers activé",
        "severity": "MEDIUM", "weight": 10,
        "fix": "Add 'Options -Indexes' to .htaccess.",
    },
    {
        "id": "debug", "title": "WP_DEBUG enabled",
        "title_fr": "WP_DEBUG activé",
        "severity": "MEDIUM", "weight": 10,
        "fix": "Set WP_DEBUG to false in wp-config.php.",
    },
    {
        "id": "file_editing", "title": "File editing enabled in admin",
        "title_fr": "Édition de fichiers activée dans l'admin",
        "severity": "LOW", "weight": 5,
        "fix": "Define DISALLOW_FILE_EDIT as true in wp-config.php.",
    },
]

REQUIRED_HEADERS = [
    "Strict-Transport-Security",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
]

WP_CONFIG_BACKUPS = [
    "wp-config.php.bak", "wp-config.php.old", "wp-config.php~",
    "wp-config.php.save", "wp-config.php.orig", ".env", "debug.log",
]


@dataclass
class CheckResult:
    id: str
    title: str
    title_fr: str
    severity: str
    weight: int
    passed: bool
    evidence: str
    fix: str
    applicable: bool = True

    def to_dict(self):
        return asdict(self)


@dataclass
class ScanResult:
    target: str
    target_type: str  # "local" or "url"
    score: int
    checks: list = field(default_factory=list)
    created_at: str = ""

    def to_dict(self):
        return {
            "target": self.target,
            "target_type": self.target_type,
            "score": self.score,
            "created_at": self.created_at,
            "checks": [c.to_dict() for c in self.checks],
        }

    @property
    def failed(self):
        return [c for c in self.checks if c.applicable and not c.passed]

    @property
    def passed_count(self):
        return sum(1 for c in self.checks if c.applicable and c.passed)


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _def(check_id):
    return next(d for d in CHECK_DEFS if d["id"] == check_id)


def _make(check_id, passed, evidence, applicable=True):
    d = _def(check_id)
    return CheckResult(
        id=d["id"], title=d["title"], title_fr=d["title_fr"],
        severity=d["severity"], weight=d["weight"],
        passed=passed, evidence=evidence, fix=d["fix"],
        applicable=applicable,
    )


def _score(checks):
    applicable = [c for c in checks if c.applicable]
    total = sum(c.weight for c in applicable)
    if total == 0:
        return 100
    deducted = sum(c.weight for c in applicable if not c.passed)
    return max(0, round(100 * (1 - deducted / total)))


def _read(path):
    try:
        return Path(path).read_text(encoding="utf-8", errors="ignore")
    except (OSError, UnicodeError):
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
# Local scan
# ---------------------------------------------------------------------------

def scan_local(path):
    root = Path(path).expanduser()
    if not root.is_dir():
        raise ValueError(f"Not a directory: {path}")
    htaccess = _read(root / ".htaccess")
    wpconfig = _read(root / "wp-config.php")
    functions_php = _find_functions_php(root)
    functions_text = _read(functions_php) if functions_php else ""
    checks = []

    # xmlrpc
    xmlrpc_blocked = ("xmlrpc.php" in htaccess and "BEGIN WordPress Hardening Tool" in htaccess) \
        or "xmlrpc_enabled" in functions_text
    checks.append(_make("xmlrpc", xmlrpc_blocked,
                        "xmlrpc.php is blocked / disabled." if xmlrpc_blocked
                        else "xmlrpc.php exists and is not blocked."))

    # version exposed
    version_hidden = ("wp_generator" in functions_text
                      or "the_generator" in functions_text)
    checks.append(_make("version", version_hidden,
                        "Version hidden (wp_generator removed)." if version_hidden
                        else "No wp_generator removal found in functions.php — "
                             "WordPress exposes its version by default."))

    # readme.html
    readme = root / "readme.html"
    checks.append(_make("readme", not readme.exists(),
                        "readme.html not present." if not readme.exists()
                        else "readme.html is present and publicly readable."))

    # security headers (in .htaccess for a local install)
    missing = [h for h in REQUIRED_HEADERS if h not in htaccess]
    checks.append(_make("headers", not missing,
                        "All 5 security headers are in .htaccess." if not missing
                        else f"Missing headers in .htaccess: {', '.join(missing)}"))

    # wp-config.php exposed / too open
    backup_copies = [n for n in WP_CONFIG_BACKUPS if (root / n).exists()]
    wpconfig_path = root / "wp-config.php"
    mode = None
    if wpconfig_path.exists():
        mode = stat.S_IMODE(wpconfig_path.stat().st_mode)
    too_open = mode is not None and bool(mode & 0o077)
    problems = []
    if backup_copies:
        problems.append(f"backup copies present: {', '.join(backup_copies)}")
    if too_open:
        problems.append(f"wp-config.php mode is {oct(mode)} (should be 600)")
    if wpconfig_path.exists() and not problems:
        evidence = "wp-config.php is 600 and no backup copies found."
    elif not wpconfig_path.exists():
        evidence = "wp-config.php not found in this folder."
        problems = []
    else:
        evidence = "; ".join(problems)
    checks.append(_make("wpconfig", not problems, evidence))

    # file permissions
    offenders = []
    for dirpath, dirnames, filenames in os.walk(root):
        d = Path(dirpath)
        if ".hardening-backups" in d.parts:
            dirnames[:] = []
            continue
        dirnames[:] = [x for x in dirnames if x != ".hardening-backups"]
        for name in dirnames:
            p = d / name
            try:
                m = stat.S_IMODE(p.stat().st_mode)
            except OSError:
                continue
            if m & 0o002 or m == 0o777:
                offenders.append(f"{p.relative_to(root)}/ ({oct(m)})")
        for name in filenames:
            p = d / name
            try:
                m = stat.S_IMODE(p.stat().st_mode)
            except OSError:
                continue
            if m & 0o002 or m in (0o777, 0o666):
                offenders.append(f"{p.relative_to(root)} ({oct(m)})")
        if len(offenders) > 20:
            break
    checks.append(_make("permissions", not offenders,
                        "No world-writable files or directories found." if not offenders
                        else f"Too-open paths: {', '.join(offenders[:8])}"
                             + (f" (+{len(offenders) - 8} more)" if len(offenders) > 8 else "")))

    # login protection
    mu_plugin = root / "wp-content" / "mu-plugins" / "hardening-login-limit.php"
    login_ok = mu_plugin.exists() or "limit-login" in htaccess.lower() \
        or "limit-login" in wpconfig.lower()
    checks.append(_make("login", login_ok,
                        "Login-limit protection present." if login_ok
                        else "No login brute-force protection found."))

    # directory listing
    listing_off = "Options -Indexes" in htaccess
    checks.append(_make("directory_listing", listing_off,
                        "'Options -Indexes' is in .htaccess." if listing_off
                        else "Directory listing is not disabled in .htaccess."))

    # debug
    debug_on = bool(re.search(
        r"define\s*\(\s*['\"]WP_DEBUG['\"]\s*,\s*true\s*\)", wpconfig, re.IGNORECASE))
    checks.append(_make("debug", not debug_on,
                        "WP_DEBUG is off / not enabled." if not debug_on
                        else "WP_DEBUG is set to true in wp-config.php."))

    # file editing in admin
    editing_off = bool(re.search(
        r"define\s*\(\s*['\"]DISALLOW_FILE_EDIT['\"]\s*,\s*true\s*\)",
        wpconfig, re.IGNORECASE))
    checks.append(_make("file_editing", editing_off,
                        "DISALLOW_FILE_EDIT is true." if editing_off
                        else "DISALLOW_FILE_EDIT is not set in wp-config.php."))

    return ScanResult(
        target=str(root), target_type="local",
        score=_score(checks), checks=checks, created_at=_now(),
    )


# ---------------------------------------------------------------------------
# URL scan (passive only — no changes are ever made to a remote site)
# ---------------------------------------------------------------------------

def scan_url(url, timeout=10):
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    url = url.rstrip("/")
    session = requests.Session()
    session.headers.update({"User-Agent": "WP-Hardening-Tool/1.0 (defensive scan)"})
    checks = []

    def _get(path):
        try:
            return session.get(url + path, timeout=timeout, allow_redirects=True)
        except requests.RequestException:
            return None

    home = _get("/")
    home_text = home.text if home is not None else ""
    home_headers = home.headers if home is not None else {}

    # headers
    missing = [h for h in REQUIRED_HEADERS if h not in home_headers]
    checks.append(_make("headers", not missing,
                        "All 5 security headers present." if not missing
                        else f"Missing headers: {', '.join(missing)}"))

    # version exposed (meta generator)
    gen = re.search(r'<meta[^>]+name=["\']generator["\'][^>]*>',
                    home_text, re.IGNORECASE)
    checks.append(_make("version", not gen,
                        "No generator meta tag found." if not gen
                        else f"Version exposed: {gen.group(0)[:120]}"))

    # readme.html
    readme = _get("/readme.html")
    checks.append(_make("readme", not (readme is not None and readme.status_code == 200),
                        "readme.html not publicly accessible."
                        if not (readme is not None and readme.status_code == 200)
                        else "readme.html is publicly accessible (HTTP 200)."))

    # xmlrpc
    xmlrpc = _get("/xmlrpc.php")
    checks.append(_make("xmlrpc",
                        not (xmlrpc is not None and xmlrpc.status_code in (200, 405)),
                        "xmlrpc.php is not reachable."
                        if not (xmlrpc is not None and xmlrpc.status_code in (200, 405))
                        else f"xmlrpc.php responds with HTTP {xmlrpc.status_code}."))

    # wp-config.php exposed over HTTP
    cfg = _get("/wp-config.php")
    checks.append(_make("wpconfig",
                        not (cfg is not None and cfg.status_code == 200
                             and "DB_NAME" in (cfg.text or "")),
                        "wp-config.php is not exposed over HTTP."
                        if not (cfg is not None and cfg.status_code == 200)
                        else "wp-config.php returned HTTP 200 — check it immediately."))

    # directory listing
    listing = _get("/wp-content/uploads/")
    listed = (listing is not None and listing.status_code == 200
              and ("Index of" in (listing.text or "")
                   or "Parent Directory" in (listing.text or "")))
    checks.append(_make("directory_listing", not listed,
                        "No directory listing on /wp-content/uploads/." if not listed
                        else "Directory listing is enabled on /wp-content/uploads/."))

    # Not testable remotely — mark not applicable so they do not lower the score.
    for cid, note in [
        ("permissions", "Cannot check file permissions remotely — check on the server."),
        ("login", "Cannot check login protection remotely — check on the server."),
        ("debug", "Cannot check WP_DEBUG remotely — check wp-config.php on the server."),
        ("file_editing", "Cannot check DISALLOW_FILE_EDIT remotely — check wp-config.php."),
    ]:
        checks.append(_make(cid, True, note, applicable=False))

    # Keep the auditor's check order for display.
    order = [d["id"] for d in CHECK_DEFS]
    checks.sort(key=lambda c: order.index(c.id))
    return ScanResult(target=url, target_type="url",
                      score=_score(checks), checks=checks, created_at=_now())
