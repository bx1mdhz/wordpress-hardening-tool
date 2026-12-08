#!/usr/bin/env python3
"""WordPress Hardening Tool v1 — command line.

Usage:
    python hardening_tool.py scan /path/to/wordpress
    python hardening_tool.py scan https://example.com --url
    python hardening_tool.py fix /path/to/wordpress --check headers
    python hardening_tool.py fix-all /path/to/wordpress
    python hardening_tool.py undo /path/to/wordpress --backup 20261130_010000
    python hardening_tool.py list-backups /path/to/wordpress
    python hardening_tool.py snippets
    python hardening_tool.py report /path/to/wordpress --output report.md

Defensive / legal only: only use on a site you own or have written
permission to change. Every fix takes a backup first.
"""
import argparse
import json
import sys
from pathlib import Path

from backup import BackupManager
from fixer import Fixer, all_snippets
from scanner import scan_local, scan_url


def _print_scan(scan):
    print(f"Target : {scan.target} ({scan.target_type})")
    print(f"Score  : {scan.score}/100")
    print(f"Date   : {scan.created_at}")
    print("-" * 70)
    for c in scan.checks:
        status = "n/a" if not c.applicable else ("PASS" if c.passed else "FAIL")
        print(f"[{status:4}] {c.title} ({c.severity}, -{c.weight})")
        print(f"       {c.evidence}")
        if not c.passed and c.applicable:
            print(f"       Fix: {c.fix}")
    print("-" * 70)
    failed = scan.failed
    print(f"{scan.passed_count} passed, {len(failed)} failed.")


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="WordPress Hardening Tool — defensive use only.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Scan a local folder or a URL")
    p_scan.add_argument("target")
    p_scan.add_argument("--url", action="store_true",
                        help="Treat target as a URL (passive scan only)")
    p_scan.add_argument("--json", help="Save the scan result as JSON")

    p_fix = sub.add_parser("fix", help="Apply one fix (backup first)")
    p_fix.add_argument("path")
    p_fix.add_argument("--check", required=True)

    p_all = sub.add_parser("fix-all", help="Apply all failing fixes (one backup)")
    p_all.add_argument("path")

    p_undo = sub.add_parser("undo", help="Restore a backup")
    p_undo.add_argument("path")
    p_undo.add_argument("--backup", required=True)

    p_list = sub.add_parser("list-backups", help="List backups for a folder")
    p_list.add_argument("path")

    sub.add_parser("snippets", help="Print manual fix snippets")

    p_rep = sub.add_parser("report", help="Scan and save a Markdown report")
    p_rep.add_argument("path")
    p_rep.add_argument("--output", default="hardening-report.md")

    args = parser.parse_args(argv)

    if args.command == "scan":
        scan = scan_url(args.target) if args.url else scan_local(args.target)
        _print_scan(scan)
        if args.json:
            Path(args.json).write_text(
                json.dumps(scan.to_dict(), indent=2), encoding="utf-8")
            print(f"JSON saved to {args.json}")
    elif args.command == "fix":
        fixer = Fixer(args.path)
        backup_id, actions = fixer.apply_fix(args.check)
        print(f"Backup created: {backup_id}")
        for a in actions:
            print(f" - {a}")
        _print_scan(scan_local(args.path))
    elif args.command == "fix-all":
        scan = scan_local(args.path)
        failed = [c.id for c in scan.failed]
        if not failed:
            print("Nothing to fix — all checks already pass.")
            return 0
        fixer = Fixer(args.path)
        backup_id, actions = fixer.apply_all(failed)
        print(f"Backup created: {backup_id}")
        for a in actions:
            print(f" - {a}")
        _print_scan(scan_local(args.path))
    elif args.command == "undo":
        actions = BackupManager(args.path).restore(args.backup)
        print(f"Backup {args.backup} restored:")
        for a in actions:
            print(f" - {a}")
        _print_scan(scan_local(args.path))
    elif args.command == "list-backups":
        for b in BackupManager(args.path).list_backups():
            print(f"{b['backup_id']}  {b['created_at']}  {b['notes']}")
            print(f"    files: {', '.join(b['files'])}")
    elif args.command == "snippets":
        for name, text in all_snippets().items():
            print(f"\n===== {name} =====\n{text}")
    elif args.command == "report":
        scan = scan_local(args.path)
        lines = [f"# WordPress Hardening Report", "",
                 f"- **Target:** {scan.target}",
                 f"- **Score:** {scan.score}/100",
                 f"- **Date:** {scan.created_at}", "",
                 "| Check | Status | Evidence | Fix |",
                 "|---|---|---|---|"]
        for c in scan.checks:
            status = "n/a" if not c.applicable else ("PASS" if c.passed else "FAIL")
            lines.append(f"| {c.title} | {status} | {c.evidence} | {c.fix} |")
        Path(args.output).write_text("\n".join(lines), encoding="utf-8")
        print(f"Report saved to {args.output} — score {scan.score}/100")
    return 0


if __name__ == "__main__":
    sys.exit(main())
