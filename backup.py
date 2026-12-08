#!/usr/bin/env python3
"""Backup / restore for the WordPress Hardening Tool.

Rule: NO fix is ever applied without a timestamped backup first.
A backup lives in <wp-root>/.hardening-backups/<backup_id>/ and contains:
  - files/   : copies of every file the fix touched (or moved)
  - manifest.json : what existed, its mode, what was moved, mode changes

Restore puts every file back exactly as it was, deletes files the fix
created, and restores the recorded file modes.
"""
import hashlib
import json
import os
import shutil
import stat
from datetime import datetime, timezone
from pathlib import Path

BACKUPS_DIRNAME = ".hardening-backups"


def _now_id():
    return datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")


def _sha256(path: Path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


class BackupManager:
    def __init__(self, wp_root):
        self.root = Path(wp_root).expanduser()
        self.backups_root = self.root / BACKUPS_DIRNAME

    # -- create ------------------------------------------------------------
    def create(self, files, notes="", moved=None, modes=None):
        """Snapshot `files` (paths relative to the WP root).

        `moved`   : relative paths that will be MOVED into the backup
                    (e.g. readme.html) instead of copied.
        `modes`   : {relative path: octal mode int} recorded before a
                    permissions fix, so restore can put modes back.
        Returns the backup_id (timestamp, unique).
        """
        self.backups_root.mkdir(parents=True, exist_ok=True)
        backup_id = _now_id()
        dest = self.backups_root / backup_id
        counter = 1
        while dest.exists():  # two backups in the same second
            backup_id = f"{_now_id()}_{counter}"
            dest = self.backups_root / backup_id
            counter += 1
        files_dir = dest / "files"
        files_dir.mkdir(parents=True)
        moved = set(moved or [])
        manifest = {
            "backup_id": backup_id,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "notes": notes,
            "files": {},
            "modes": {str(k): v for k, v in (modes or {}).items()},
        }
        for rel in files:
            src = self.root / rel
            entry = {"existed": src.exists(), "moved": rel in moved, "mode": None}
            if src.exists():
                entry["mode"] = stat.S_IMODE(src.stat().st_mode)
                if src.is_file():
                    entry["sha256"] = _sha256(src)
                    target = files_dir / rel
                    target.parent.mkdir(parents=True, exist_ok=True)
                    if rel in moved:
                        shutil.move(str(src), str(target))
                    else:
                        shutil.copy2(str(src), str(target))
            manifest["files"][rel] = entry
        (dest / "manifest.json").write_text(
            json.dumps(manifest, indent=2), encoding="utf-8")
        return backup_id

    # -- list / load -------------------------------------------------------
    def list_backups(self):
        if not self.backups_root.is_dir():
            return []
        out = []
        for d in sorted(self.backups_root.iterdir(), reverse=True):
            manifest_path = d / "manifest.json"
            if not d.is_dir() or not manifest_path.exists():
                continue
            try:
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            out.append({
                "backup_id": manifest.get("backup_id", d.name),
                "created_at": manifest.get("created_at", ""),
                "notes": manifest.get("notes", ""),
                "files": list(manifest.get("files", {}).keys()),
            })
        return out

    def _load_manifest(self, backup_id):
        manifest_path = self.backups_root / backup_id / "manifest.json"
        if not manifest_path.exists():
            raise ValueError(f"Backup not found: {backup_id}")
        return json.loads(manifest_path.read_text(encoding="utf-8"))

    # -- restore -----------------------------------------------------------
    def restore(self, backup_id):
        """Restore a backup. Returns a list of human-readable actions taken."""
        dest = self.backups_root / backup_id
        manifest = self._load_manifest(backup_id)
        files_dir = dest / "files"
        actions = []
        for rel, entry in manifest.get("files", {}).items():
            target = self.root / rel
            saved = files_dir / rel
            if entry.get("existed"):
                if saved.exists():
                    target.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(str(saved), str(target))
                    actions.append(f"Restored {rel}")
                if entry.get("mode") is not None:
                    try:
                        os.chmod(target, entry["mode"])
                    except OSError:
                        pass
            else:
                # The fix created this file — remove it.
                if target.exists():
                    if target.is_dir():
                        shutil.rmtree(target)
                    else:
                        target.unlink()
                    actions.append(f"Removed created file {rel}")
        # Restore recorded file modes (permissions fix).
        for rel, mode in manifest.get("modes", {}).items():
            target = self.root / rel
            if target.exists():
                try:
                    os.chmod(target, int(mode))
                except OSError:
                    pass
                actions.append(f"Restored mode {oct(int(mode))} on {rel}")
        return actions
