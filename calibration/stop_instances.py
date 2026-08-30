#!/usr/bin/env python3
"""Stop all instances started by spawn_instances.py (reads instances_manifest.json)."""
from __future__ import annotations

import json
import signal
import sys
from pathlib import Path

MANIFEST_PATH = Path(__file__).with_name("blind_rollouts") / "instances_manifest.json"


def main() -> int:
    if not MANIFEST_PATH.exists():
        print("no manifest found; nothing to stop", file=sys.stderr)
        return 0

    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    for record in manifest:
        pid = record["pid"]
        try:
            import os

            os.kill(pid, signal.SIGTERM)
            print(f"stopped pid {pid} (run {record['run']})")
        except OSError as exc:
            print(f"could not stop pid {pid} (run {record['run']}): {exc}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
