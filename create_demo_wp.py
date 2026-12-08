#!/usr/bin/env python3
"""Build a dummy vulnerable WordPress folder for testing.

Creates demo_wp/ with the vulnerable conditions the scanner looks for:
readme.html, XML-RPC unblocked, no security headers, WP_DEBUG true,
world-writable files, wp-config.php at 644 with a .bak copy, no login
protection, directory listing allowed, file editing allowed.

Run:  python create_demo_wp.py [path]
"""
import os
import sys
from pathlib import Path

ROOT = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).parent / "demo_wp"


def main():
    if ROOT.exists():
        import shutil
        shutil.rmtree(ROOT)
    (ROOT / "wp-content" / "themes" / "twentytwentyfour").mkdir(parents=True)
    (ROOT / "wp-content" / "uploads").mkdir(parents=True)
    (ROOT / "wp-content" / "mu-plugins").mkdir(parents=True)
    (ROOT / "wp-includes").mkdir(parents=True)

    (ROOT / "index.php").write_text("<?php // WordPress\n", encoding="utf-8")
    (ROOT / "xmlrpc.php").write_text("<?php // XML-RPC\n", encoding="utf-8")
    (ROOT / "readme.html").write_text(
        "<html><body>WordPress 6.7.12</body></html>\n", encoding="utf-8")
    (ROOT / ".htaccess").write_text("# WordPress\n", encoding="utf-8")
    (ROOT / "wp-config.php").write_text(
        "<?php\ndefine('DB_NAME', 'demo');\n"
        "define('WP_DEBUG', true);\n"
        "/* That's all, stop editing! Happy publishing. */\n",
        encoding="utf-8")
    (ROOT / "wp-config.php.bak").write_text(
        "<?php define('DB_NAME', 'demo');\n", encoding="utf-8")
    (ROOT / "wp-content" / "themes" / "twentytwentyfour" / "functions.php").write_text(
        "<?php\n// Theme functions\n", encoding="utf-8")
    (ROOT / "wp-content" / "themes" / "twentytwentyfour" / "style.css").write_text(
        "/*\nTheme Name: Twenty Twenty-Four\nVersion: 1.0\n*/\n", encoding="utf-8")
    (ROOT / "wp-includes" / "version.php").write_text(
        "<?php $wp_version = '6.7.12';\n", encoding="utf-8")

    loose = ROOT / "wp-content" / "uploads" / "loose.txt"
    loose.write_text("demo\n", encoding="utf-8")
    os.chmod(loose, 0o666)
    os.chmod(ROOT / "wp-config.php", 0o644)
    print(f"Demo WordPress folder created at {ROOT}")


if __name__ == "__main__":
    main()
