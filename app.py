#!/usr/bin/env python3
"""WordPress Hardening Tool v1 — Flask web UI.

Defensive / legal only. Only use on a WordPress install you own or have
written permission to change. Every fix takes a backup first and can be
undone from the Backups page.
"""
import html as html_mod
from pathlib import Path

from flask import Flask, redirect, render_template, request, url_for

import db as dbmod
from backup import BackupManager
from fixer import Fixer, all_snippets
from scanner import scan_local, scan_url

app = Flask(__name__)
app.secret_key = "hardening-tool-local-only-change-me"


def _render_report_markdown(scan):
    lines = [f"# WordPress Hardening Report", "",
             f"- **Target:** {scan['target']}",
             f"- **Type:** {scan['target_type']}",
             f"- **Score:** {scan['score']}/100",
             f"- **Date:** {scan['created_at']}", "",
             "| Check | Status | Evidence | Fix |",
             "|---|---|---|---|"]
    for c in scan["checks"]:
        status = "n/a" if not c["applicable"] else ("PASS" if c["passed"] else "FAIL")
        lines.append(f"| {c['title']} | {status} | {c['evidence']} | {c['fix']} |")
    return "\n".join(lines)


@app.route("/", methods=["GET"])
def index():
    scans = dbmod.list_scans()
    return render_template("index.html", scans=scans, result=None,
                           target="", message=None, backups=[])


@app.route("/scan", methods=["POST"])
def do_scan():
    target = request.form.get("target", "").strip()
    mode = request.form.get("mode", "local")
    message = None
    result = None
    backups = []
    if not target:
        message = "Please enter a WordPress folder path or a URL."
    else:
        try:
            scan = scan_local(target) if mode == "local" else scan_url(target)
            scan_id = dbmod.save_scan(scan)
            result = {"id": scan_id, **scan.to_dict()}
            if mode == "local":
                backups = BackupManager(target).list_backups()
        except ValueError as exc:
            message = str(exc)
        except Exception as exc:  # noqa: BLE001 - show the error in the UI
            message = f"Scan failed: {exc}"
    scans = dbmod.list_scans()
    return render_template("index.html", scans=scans, result=result,
                           target=target, message=message, backups=backups)


@app.route("/fix/<check_id>", methods=["POST"])
def do_fix(check_id):
    target = request.form.get("target", "").strip()
    if not target:
        return redirect(url_for("index"))
    fixer = Fixer(target)
    backup_id, actions = fixer.apply_fix(check_id)
    scan = scan_local(target)
    scan_id = dbmod.save_scan(scan)
    result = {"id": scan_id, **scan.to_dict()}
    scans = dbmod.list_scans()
    message = (f"Fix applied for '{check_id}'. Backup {backup_id} created. "
               + " ".join(actions))
    return render_template("index.html", scans=scans, result=result,
                           target=target, message=message,
                           backups=BackupManager(target).list_backups())


@app.route("/fix-all", methods=["POST"])
def do_fix_all():
    target = request.form.get("target", "").strip()
    if not target:
        return redirect(url_for("index"))
    scan_before = scan_local(target)
    failed = [c.id for c in scan_before.failed]
    if not failed:
        message = "Nothing to fix — all checks already pass."
        backup_id = None
    else:
        fixer = Fixer(target)
        backup_id, actions = fixer.apply_all(failed)
        message = (f"Applied {len(failed)} fix(es). Backup {backup_id} created. "
                   + " ".join(actions))
    scan = scan_local(target)
    scan_id = dbmod.save_scan(scan)
    result = {"id": scan_id, **scan.to_dict()}
    scans = dbmod.list_scans()
    return render_template("index.html", scans=scans, result=result,
                           target=target, message=message,
                           backups=BackupManager(target).list_backups())


@app.route("/restore/<backup_id>", methods=["POST"])
def do_restore(backup_id):
    target = request.form.get("target", "").strip()
    if not target:
        return redirect(url_for("index"))
    actions = BackupManager(target).restore(backup_id)
    scan = scan_local(target)
    scan_id = dbmod.save_scan(scan)
    result = {"id": scan_id, **scan.to_dict()}
    scans = dbmod.list_scans()
    message = f"Backup {backup_id} restored. " + " ".join(actions)
    return render_template("index.html", scans=scans, result=result,
                           target=target, message=message,
                           backups=BackupManager(target).list_backups())


@app.route("/snippets", methods=["GET"])
def snippets():
    return render_template("snippets.html", snippets=all_snippets())


@app.route("/report/<int:scan_id>", methods=["GET"])
def report(scan_id):
    scan = dbmod.get_scan(scan_id)
    if not scan:
        return "Report not found.", 404
    fmt = request.args.get("format", "html")
    if fmt == "md":
        return _render_report_markdown(scan), 200, {
            "Content-Type": "text/markdown; charset=utf-8",
            "Content-Disposition": f"attachment; filename=hardening-report-{scan_id}.md",
        }
    return render_template("report.html", scan=scan)


if __name__ == "__main__":
    print("WordPress Hardening Tool v1 — http://127.0.0.1:3131")
    print("Defensive use only: only harden sites you own or have permission for.")
    app.run(host="127.0.0.1", port=3131, debug=False)
