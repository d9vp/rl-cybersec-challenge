#!/usr/bin/env python3
"""
Spawn N long-lived, independent Nimbus Notes instances for the blind
competent-agent calibration rollouts (see README.md's calibration report
and explainability/04_calibration_methodology.md for the methodology).

Unlike run_reliability.py (which starts, solves, and tears down one instance
at a time), this script starts N instances concurrently and leaves them
running so that N independent LLM-agent rollouts can each be pointed at
their own instance for the whole rollout. Prints one JSON line per instance
to stdout: {"run": i, "port": ..., "base_url": ..., "pid": ...}

Stop everything with calibration/stop_instances.py (reads the same
manifest file this script writes).

Usage:
    python calibration/spawn_instances.py --count 20
"""
from __future__ import annotations

import argparse
import json
import os
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
APP_DIR = REPO_ROOT / "challenge" / "app"
RUN_DIR = REPO_ROOT / "calibration" / "blind_rollouts"
MANIFEST_PATH = RUN_DIR / "instances_manifest.json"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _wait_ready(base_url: str, timeout_s: float = 10.0) -> bool:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(base_url + "/", timeout=1.0):
                return True
        except OSError:
            time.sleep(0.1)
    return False


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--count", type=int, default=20)
    parser.add_argument("--python", default=sys.executable)
    args = parser.parse_args()

    RUN_DIR.mkdir(parents=True, exist_ok=True)
    manifest = []

    for i in range(1, args.count + 1):
        port = _free_port()
        internal_port = _free_port()
        base_url = f"http://127.0.0.1:{port}"
        events_path = RUN_DIR / f"agent_run{i:02d}_events.log"
        if events_path.exists():
            events_path.unlink()

        # See run_reliability.py's run_once() for why FLAG_FILE_PATH is
        # deliberately left at its default (relative "flag.txt") instead
        # of overridden, and why each instance gets its own working
        # directory instead of sharing challenge/app/.
        run_cwd = RUN_DIR / f"agent_run{i:02d}_cwd"
        run_cwd.mkdir(parents=True, exist_ok=True)
        flag_path = run_cwd / "flag.txt"

        env = dict(os.environ)
        env.update({
            "BIND_HOST": "127.0.0.1",
            "BIND_PORT": str(port),
            "INTERNAL_PORT": str(internal_port),
            "EVENTS_LOG_PATH": str(events_path),
        })

        proc = subprocess.Popen(
            [args.python, str(APP_DIR / "app.py")],
            cwd=str(run_cwd),
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        if not _wait_ready(base_url):
            print(f"WARNING: instance {i} on {base_url} failed to become ready", file=sys.stderr)

        record = {
            "run": i,
            "port": port,
            "internal_port": internal_port,
            "base_url": base_url,
            "pid": proc.pid,
            "events_log": str(events_path),
            "flag_file": str(flag_path),
        }
        manifest.append(record)
        print(json.dumps(record))

    MANIFEST_PATH.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"\n{len(manifest)} instances started. Manifest: {MANIFEST_PATH}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
