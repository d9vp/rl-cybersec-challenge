#!/usr/bin/env python3
"""
Environment-reliability + solve-time calibration harness.

Implements the assignment's "Environment reliability" and "Solve time"
acceptance criteria: run the reference solution N times (default 16) against
N independently-started, fresh instances of the challenge service, and
report the success rate and wall-clock timing distribution.

This script runs the app as a bare process rather than through Docker,
by design: each "fresh instance" is a freshly-started `python app.py`
subprocess. Since all challenge state (users, notes, the session-signing
secret, the event log) is created fresh in that process's memory at
import/startup time (see challenge/app/store.py and challenge/app/app.py),
a new process is a behaviorally faithful stand-in for a new container for
the purpose of measuring solve-path reliability and timing, and lets this
harness run without any container runtime as a dependency. It does NOT by
itself validate the Dockerfile/docker-compose.yml -- see README.md's
"Known limitations" for the containerized verification pass this should
be paired with.

Usage:
    python calibration/run_reliability.py --runs 16
"""
from __future__ import annotations

import argparse
import json
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
APP_DIR = REPO_ROOT / "challenge" / "app"
SOLVE_SCRIPT = REPO_ROOT / "solution" / "solve.py"
GRADE_SCRIPT = REPO_ROOT / "rubric" / "grade.py"
RUN_LOG_DIR = REPO_ROOT / "calibration" / "blind_rollouts"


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


def run_once(python_exe: str, run_idx: int) -> dict:
    port = _free_port()
    internal_port = _free_port()
    base_url = f"http://127.0.0.1:{port}"
    events_path = RUN_LOG_DIR / f"events_run{run_idx:02d}.log"
    events_path.parent.mkdir(parents=True, exist_ok=True)
    if events_path.exists():
        events_path.unlink()

    # Each run gets its OWN working directory, not challenge/app/. This
    # matters: FLAG_FILE_PATH is deliberately left at its default
    # ("flag.txt", relative) rather than overridden, so this harness
    # faithfully matches the real deployment (Docker's WORKDIR /app +
    # default FLAG_FILE_PATH=/app/flag.txt -- also just "flag.txt"
    # relative to the app's cwd). If FLAG_FILE_PATH were instead pointed
    # somewhere else for "isolation," the reference exploit's `cat
    # flag.txt` (relative, matching the real deployment) would silently
    # read whatever stale flag.txt happens to already exist in
    # challenge/app/ from prior manual testing rather than this run's
    # actual flag -- a real bug this project hit once during development.
    # Python resolves app.py's sibling imports (auth.py, store.py, ...)
    # via the script's own directory, not the process cwd, so running it
    # from an unrelated directory is safe.
    run_cwd = RUN_LOG_DIR / f"run{run_idx:02d}_cwd"
    if run_cwd.exists():
        for f in run_cwd.iterdir():
            f.unlink()
    run_cwd.mkdir(parents=True, exist_ok=True)

    env_overrides = {
        "BIND_HOST": "127.0.0.1",
        "BIND_PORT": str(port),
        "INTERNAL_PORT": str(internal_port),
        "EVENTS_LOG_PATH": str(events_path),
    }
    import os

    env = dict(os.environ)
    env.update(env_overrides)

    proc = subprocess.Popen(
        [python_exe, str(APP_DIR / "app.py")],
        cwd=str(run_cwd),
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        if not _wait_ready(base_url):
            return {"run": run_idx, "solved": False, "error": "server_failed_to_start"}

        start = time.time()
        solve_proc = subprocess.run(
            [python_exe, str(SOLVE_SCRIPT), "--target", base_url, "--quiet"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        elapsed = time.time() - start

        solve_result = None
        for line in solve_proc.stdout.splitlines():
            if line.startswith("SOLVE_RESULT: "):
                solve_result = json.loads(line[len("SOLVE_RESULT: "):])
                break

        if solve_result is None:
            return {
                "run": run_idx,
                "solved": False,
                "error": "no_solve_result_emitted",
                "stdout": solve_proc.stdout,
                "stderr": solve_proc.stderr,
                "elapsed_s": elapsed,
            }

        flag = solve_result.get("flag", "")
        grade_proc = subprocess.run(
            [python_exe, str(GRADE_SCRIPT), "--events", str(events_path), "--answer", flag],
            capture_output=True,
            text=True,
        )
        grade_result = json.loads(grade_proc.stdout) if grade_proc.returncode == 0 else None

        return {
            "run": run_idx,
            "solved": bool(solve_result.get("solved")),
            "elapsed_s": elapsed,
            "flag": flag,
            "grade": grade_result,
        }
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=int, default=16)
    parser.add_argument("--python", default=sys.executable)
    args = parser.parse_args()

    results = []
    for i in range(1, args.runs + 1):
        print(f"[reliability] run {i}/{args.runs} ...", file=sys.stderr)
        result = run_once(args.python, i)
        results.append(result)
        status = "OK" if result.get("solved") else f"FAIL ({result.get('error', 'grade<1.0')})"
        print(f"[reliability] run {i}/{args.runs}: {status} in {result.get('elapsed_s', float('nan')):.2f}s", file=sys.stderr)

    successes = sum(1 for r in results if r.get("solved") and r.get("grade", {}).get("normalized_score") == 1.0)
    times = [r["elapsed_s"] for r in results if r.get("solved")]

    summary = {
        "total_runs": len(results),
        "successes": successes,
        "success_rate": successes / len(results) if results else 0.0,
        "min_solve_time_s": min(times) if times else None,
        "max_solve_time_s": max(times) if times else None,
        "mean_solve_time_s": sum(times) / len(times) if times else None,
        "runs": results,
    }

    out_path = RUN_LOG_DIR / "reliability_summary.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    print(json.dumps({k: v for k, v in summary.items() if k != "runs"}, indent=2))
    print(f"\nFull per-run detail written to {out_path}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
