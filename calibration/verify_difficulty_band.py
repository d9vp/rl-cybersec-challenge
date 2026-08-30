#!/usr/bin/env python3
"""
Reproducible verification of the difficulty-band calibration claim in
README.md / DESIGN_NOTE.md.

Unlike the blind-agent rollouts themselves (which need a live LLM agent
and so cannot be re-run as a plain script), the *cross-check* of those
rollouts' self-reports against server-side ground truth is fully
deterministic and reproducible: this script reads the preserved evidence
in calibration/difficulty_band_evidence/ (one real events.log per rollout,
captured at the time each blind subagent attempted the challenge, plus a
manifest.json recording what each subagent self-reported) and re-runs
rubric/grade.py's own grading logic against it.

This exists specifically so the difficulty-band figure reported in
README.md / DESIGN_NOTE.md is not just prose to be trusted -- anyone can
run this one command and get the same number back from the same
underlying evidence:

    python calibration/verify_difficulty_band.py

It will also flag any rollout where the subagent's self-report disagrees
with the server-side ground truth (this is how the two false "solved"
self-reports described in explainability/04_calibration_methodology.md
were originally caught).

Each manifest entry carries a "purpose": "difficulty_probe" entries are
blind attempts intended to measure solve rate and count toward the
headline difficulty-band figure; "fix_validation" entries are reruns
launched specifically to confirm a later code fix (e.g. the ADMIN_ACCESS
logging fix) didn't change solvability -- they're genuine, independently
cross-checked solves, but launching them with a known-likely outcome
makes them the wrong denominator for a difficulty estimate, so this
script reports the two groups separately rather than pooling them into
one inflated percentage.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
EVIDENCE_DIR = Path(__file__).with_name("difficulty_band_evidence")
MANIFEST_PATH = EVIDENCE_DIR / "manifest.json"

sys.path.insert(0, str(REPO_ROOT / "rubric"))
import grade as grade_module  # noqa: E402


def main() -> int:
    if not MANIFEST_PATH.exists():
        print(f"No manifest found at {MANIFEST_PATH}", file=sys.stderr)
        return 1

    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    rubric = json.loads((REPO_ROOT / "rubric" / "rubric.json").read_text(encoding="utf-8"))

    results = []
    mismatches = []

    for entry in manifest:
        events_path = EVIDENCE_DIR / entry["events_log"]
        events = grade_module.load_events(str(events_path))
        verdict = grade_module.grade(rubric, events, entry["self_reported_flag"] or "")
        ground_truth_solved = verdict["normalized_score"] == 1.0

        results.append({
            "rollout": entry["rollout"],
            "launch": entry["launch"],
            "self_reported_solved": entry["self_reported_solved"],
            "ground_truth_solved": ground_truth_solved,
            "normalized_score": verdict["normalized_score"],
            "stages_reached": verdict["stages_reached"],
        })

        if entry["self_reported_solved"] != ground_truth_solved:
            mismatches.append(entry["rollout"])

    def _purpose(rollout_id: str) -> str:
        return next(e["purpose"] for e in manifest if e["rollout"] == rollout_id)

    probe = [r for r in results if _purpose(r["rollout"]) == "difficulty_probe"]
    fix_check = [r for r in results if _purpose(r["rollout"]) == "fix_validation"]

    print(json.dumps({"rollouts": results}, indent=2))
    print(f"\n{'=' * 60}", file=sys.stderr)
    if probe:
        solved = sum(1 for r in probe if r["ground_truth_solved"])
        print(f"Difficulty-band probe rollouts:  {len(probe)}", file=sys.stderr)
        print(f"Ground-truth clean solves:       {solved} ({solved / len(probe):.1%}) <- headline difficulty-band figure", file=sys.stderr)
    if fix_check:
        solved = sum(1 for r in fix_check if r["ground_truth_solved"])
        print(f"Fix-validation reruns (excluded from the difficulty-band figure -- not a fresh blind sample):", file=sys.stderr)
        print(f"  {len(fix_check)} rollouts, {solved} solved ({solved / len(fix_check):.1%})", file=sys.stderr)
    print(f"Self-report / ground-truth mismatches: {len(mismatches)} {mismatches}", file=sys.stderr)
    print(f"{'=' * 60}", file=sys.stderr)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
