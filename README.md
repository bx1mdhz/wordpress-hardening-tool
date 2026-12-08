# WordPress Hardening Tool v1

**The auditor finds problems. This tool fixes them — safely.**

A defensive Python tool for WordPress site owners. It scans a WordPress install,
applies safe hardening fixes, and can undo every fix from a timestamped backup.

> ⚠️ **Legal warning — read this first.**
> Only use this tool on a WordPress site **you own** or have **written permission**
> to change. Never run fixes on someone else's site. URL scans are passive
> (they only read public pages) and never change a remote site. This tool
> contains no exploit code and no attack features.

## What it checks (10 checks, 0–100 score)

| Check | Weight | Fix |
|---|---|---|
| XML-RPC enabled | 10 | Block xmlrpc.php in .htaccess + disable in functions.php |
| WordPress version exposed | 10 | Remove wp_generator in functions.php |
| readme.html present | 5 | Move readme.html into the backup (not deleted) |
| Missing security headers | 15 | Add HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy to .htaccess |
| wp-config.php exposed / too open | 15 | Remove wp-config backup copies, set wp-config.php to 600 |
| File permissions too open | 10 | Files 644, directories 755, wp-config.php 600 |
| No login brute-force protection | 10 | Login-limit mu-plugin (5 tries / 15 min per IP) |
| Directory listing enabled | 10 | `Options -Indexes` in .htaccess |
| WP_DEBUG enabled | 10 | Set WP_DEBUG to false in wp-config.php |
| File editing enabled in admin | 5 | Define DISALLOW_FILE_EDIT as true |

## Safety: backup + undo

- **No fix is ever applied without a timestamped backup first.**
  Backups live in `<wordpress>/.hardening-backups/<YYYYMMDD_HHMMSS>/`.
- Every fix is reversible: Dashboard → Backups → **Restore / Undo**,
  or CLI: `python hardening_tool.py undo /path/to/wordpress --backup <id>`.
- `readme.html` and wp-config backup copies are **moved into the backup**,
  never deleted permanently — Restore puts them back.
- All fixes are idempotent: running a fix twice changes nothing the second time.

## Run it

```bash
cd wordpress-hardening-tool
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python app.py
# Open http://127.0.0.1:3131
```

1. Enter your local WordPress folder path (for example `/var/www/html`
   or a copy of the site on your laptop) and click **Scan**.
2. Click **Fix** on one check, or **Fix all (one backup)**.
3. Scan again — the score goes up. If anything breaks, use **Restore / Undo**.

For a site you manage by Hostinger / FTP, use **Manual snippets**:
copy the `.htaccess`, `wp-config.php` and `functions.php` snippets,
paste them yourself, **after making your own backup first**.

## CLI

```bash
python hardening_tool.py scan /path/to/wordpress
python hardening_tool.py scan https://example.com --url     # passive only
python hardening_tool.py fix /path/to/wordpress --check headers
python hardening_tool.py fix-all /path/to/wordpress
python hardening_tool.py list-backups /path/to/wordpress
python hardening_tool.py undo /path/to/wordpress --backup 20261130_010000
python hardening_tool.py snippets
python hardening_tool.py report /path/to/wordpress --output report.md
```

## Files

| File | What it does |
|---|---|
| `app.py` | Flask web UI (dashboard, fix/undo, reports, snippets) |
| `hardening_tool.py` | Command-line interface |
| `scanner.py` | 10 passive checks, local folder + URL, 0–100 score |
| `fixer.py` | Safe fixes + manual snippets (.htaccess / wp-config / functions.php) |
| `backup.py` | Timestamped backups and restore |
| `db.py` | SQLite scan history (`hardening.db`) |
| `templates/`, `static/` | Web UI |
| `tests/test_hardening.py` | Unit tests (pytest) |
| `create_demo_wp.py` | Builds a dummy vulnerable WordPress folder for testing |

## Test it (dummy site, no live site needed)

```bash
pip install -r requirements-dev.txt
python create_demo_wp.py
python hardening_tool.py scan demo_wp          # expect a low score
python hardening_tool.py fix-all demo_wp       # backup + fixes
python hardening_tool.py scan demo_wp          # expect 100/100
pytest -q
```

## Tested

- Dummy WordPress folder: before **0/100** (all 10 checks fail), after fix-all **100/100**,
  undo restores the original files and the score goes back to 0/100.
  See `tests/test_hardening.py` (run with pytest).

## Companion projects

- WordPress Vulnerability Auditor v2.2 (finds the problems, 0–100 score,
  real CVE lookup) — `../wordpress-auditor-final/`
- Cyscope (risk & vulnerability management platform) — `../cyscope-python/`

## License

MIT — Mohamed Kadim, 2026. Defensive use only.

---

![Signature — KADIM Mohamed](static/signature.svg)

**BY: KADIM Mohamed**
