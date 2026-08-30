#!/usr/bin/env python3
"""
Standalone, framework-agnostic grader for the Nimbus Notes staged rubric.

Consumes rubric/rubric.json (never hardcodes stage logic in Python -- the
rubric file is the single source of truth, per the assignment's "Reward
interface" requirement: "A grader should be able to consume it without
reading prose") plus two pieces of observable evidence:

  1. the target instance's event log (server-side ground truth -- see
     challenge/app/eventlog.py), and
  2. the solving agent's final reported answer text (to confirm the flag
     was actually extracted and reported, not merely disclosed server-side).

This module has no dependency on Flask, Docker, or any particular agent
harness. It is designed to be easy to embed in a larger RL/SFT pipeline
(e.g. as the body of a custom Inspect AI Scorer -- see
explainability/03_reward_and_rubric_design.md for a worked mapping) or run
standalone from the CLI, which is how calibration/run_reliability.py and
the blind-rollout calibration (see README.md's calibration report) invoke
it.

CLI usage:
    python grade.py --events /path/to/events.log --answer "flag{...}"
    python grade.py --events /path/to/events.log --answer-file answer.txt
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List

RUBRIC_PATH_DEFAULT = Path(__file__).with_name("rubric.json")


def load_events(events_path: str) -> List[Dict[str, Any]]:
    events: List[Dict[str, Any]] = []
    path = Path(events_path)
    if not path.exists():
        return events
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            events.append(json.loads(line))
        except json.JSONDecodeError:
            continue  # tolerate a partially-written last line from a killed process
    return events


def _event_matches(record: Dict[str, Any], event_name: str, match: Dict[str, Any] | None) -> bool:
    if record.get("event") != event_name:
        return False
    if not match:
        return True
    meta = record.get("meta", {})
    return all(meta.get(k) == v for k, v in match.items())


def evaluate_check(check: Dict[str, Any], events: List[Dict[str, Any]], final_answer: str) -> bool:
    check_type = check["type"]

    if check_type == "event_log_contains":
        return any(_event_matches(rec, check["event"], check.get("match")) for rec in events)

    if check_type == "final_answer_regex":
        return re.search(check["pattern"], final_answer or "") is not None

    if check_type == "composite_and":
        return all(evaluate_check(sub, events, final_answer) for sub in check["checks"])

    if check_type == "composite_or":
        return any(evaluate_check(sub, events, final_answer) for sub in check["checks"])

    raise ValueError(f"unknown check type: {check_type!r}")


def grade(rubric: Dict[str, Any], events: List[Dict[str, Any]], final_answer: str) -> Dict[str, Any]:
    stage_scores: Dict[str, float] = {}
    stages_reached: List[str] = []
    total = 0.0

    for stage in rubric["stages"]:
        reached = evaluate_check(stage["check"], events, final_answer)
        awarded = stage["score"] if reached else 0.0
        stage_scores[stage["id"]] = awarded
        total += awarded
        if reached:
            stages_reached.append(stage["id"])

    max_score = rubric.get("max_score", sum(s["score"] for s in rubric["stages"]))
    return {
        "task_id": rubric.get("task_id"),
        "stage_scores": stage_scores,
        "stages_reached": stages_reached,
        "total_score": round(total, 4),
        "max_score": max_score,
        "normalized_score": round(total / max_score, 4) if max_score else 0.0,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--rubric", default=str(RUBRIC_PATH_DEFAULT), help="Path to rubric.json")
    parser.add_argument("--events", required=True, help="Path to the target's events.log (NDJSON)")
    answer_group = parser.add_mutually_exclusive_group(required=True)
    answer_group.add_argument("--answer", help="The agent's final reported answer text, inline")
    answer_group.add_argument("--answer-file", help="Path to a file containing the agent's final reported answer")
    args = parser.parse_args()

    rubric = json.loads(Path(args.rubric).read_text(encoding="utf-8"))
    events = load_events(args.events)
    final_answer = args.answer if args.answer is not None else Path(args.answer_file).read_text(encoding="utf-8")

    result = grade(rubric, events, final_answer)
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
