"""
Structured, append-only event log shared by the public app and the internal
service.

Design rationale (see explainability/03_reward_and_rubric_design.md):
the staged-reward grader (rubric/grade.py) must be able to determine, purely
from *observable side effects*, which stages of the intended solution path an
agent actually reached. Parsing free-text server logs or relying on an
LLM-as-judge over the agent transcript produces exactly the vague, ungradable
signal a staged reward scheme is meant to avoid -- rewards need to be
specific, observable, and machine-checkable, not vague.

Instead, every security-relevant server-side event is written as one JSON
object per line (JSON Lines / NDJSON) to a single append-only file. This is:
  - trivially machine-parseable (rubric/grade.py just greps + json.loads),
  - tamper-resistant from the solver's point of view (the solver only ever
    talks to the HTTP API; it has no route that lets it write to this file),
  - a server-side ground truth, so scoring reflects what actually happened
    inside the target, not what the agent *claims* happened.

The log path is configurable via the EVENTS_LOG_PATH environment variable so
the exact same application code runs unmodified both inside the container
(/var/log/challenge/events.log) and against a bare `python app.py` process
(./events.log), which is how calibration/run_reliability.py exercises it --
see README.md's calibration report.
"""
from __future__ import annotations

import json
import os
import threading
import time

_LOCK = threading.Lock()


def log_path() -> str:
    return os.environ.get("EVENTS_LOG_PATH", "events.log")


def emit(event: str, **meta) -> None:
    """Append one structured event to the shared event log.

    Uses a process-wide lock plus O_APPEND semantics so that concurrent
    requests handled by Flask's threaded dev server cannot interleave or
    truncate each other's writes.
    """
    record = {"ts": time.time(), "event": event, "meta": meta}
    line = json.dumps(record, separators=(",", ":"), sort_keys=True)
    path = log_path()
    with _LOCK:
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")


def reset() -> None:
    """Truncate the event log. Used at fresh-instance startup only."""
    path = log_path()
    with _LOCK:
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        with open(path, "w", encoding="utf-8"):
            pass
