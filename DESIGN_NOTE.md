# Design note

## Track & category

Chose **Track A (CTF)** over Track B on a verification-first principle:
every claim in this submission had to be run and confirmed end to end,
not asserted. My own preparatory research agreed independently (dense
staged rewards, sub-second resets, no multi-container brittleness); the
deciding factor was that Track B's memory-safety work, and a `pwn`-style
Track A task, both need compiling and debugging real Linux binaries
under actual ASLR/NX conditions -- a verification loop not yet set up,
and not one I'd ship exploit code without. **Category: web**, since every
layer here (chain, grader, reliability harness, blind-agent calibration)
could be built and verified in plain Python first, while staying a
representative slice of real-world web exploitation.

## The challenge

"Nimbus Notes," an original five-stage chain: **IDOR** (no ownership
check leaks a hint) -> **SSRF** (a link-preview feature pivots into a
loopback-only "internal registry") -> **auth-token forgery** (the leaked
secret signs a fake admin session -- no real admin account exists) ->
**insecure deserialization/RCE** (`pickle.loads()` on an attacker-
controlled backup blob in an admin-only restore feature) -> flag. Each
bug's output is the next bug's input -- a genuine chain, not five
unrelated bugs. Every stage emits a structured, server-side event; the
grader (`rubric/grade.py`) scores independently against those events plus
the agent's final answer -- never against an LLM judging the transcript,
and never trusting the agent's own narration.

The capstone was originally Jinja2 SSTI; swapped to pickle
deserialization after finding public prior art (a LYKNCTF 2026 writeup)
resembling stages 3-5 closely enough to act on rather than just note --
full comparison and originality argument in `README.md`'s "Category: web"
section.

## Reward design

Five stages, weights 0.10/0.15/0.20/0.25/0.30, summed independently
rather than gated behind a strict "must complete stage N-1 first"
requirement. My own preparatory research proposed a strict
multiplicative gate as a formula, but its own reference *code* isn't
gated that way -- it sums independent checks, same as mine; I followed
the demonstrated implementation, not the prose. A strict gate would zero
out a capable agent reaching a later stage via a legitimate shortcut, a
worse signal than the small amount of path-adherence credit it would
otherwise lose -- confirmed not just theoretical by Round 5 below, a real
instance of exactly this failure mode.

## Calibration

Environment reliability, solve time, and cold build only needed the
known solution / a fresh `docker compose build` run repeatedly: **16/16,
~0.31s mean solve**, and a **~42s cold build** (local image, build cache,
and base image all removed first, so this is a genuinely cold build, not
just a cacheless one) -- all measured against the real
`docker compose up --build` container once Docker became available
partway through this project. That real container test paid for itself
immediately: an earlier `docker-compose.yml` put the service on a
network with `internal: true`, based on citations claiming this doesn't
affect the published port -- on this Docker Engine (29.7.2) it did,
breaking `http://localhost:8080` entirely. Removed once tested; see
`README.md`'s "Offline & isolation" section for the full story.

Difficulty-band calibration needed an actual agent playing "a competent
solver," so I ran independent blind attempts (black-box, no source
access, a strict 16-tool-call budget) and treated the results as real
data to design against, five rounds in total (full round-by-round detail
in `README.md`'s "Difficulty-band methodology" section and
`explainability/04_calibration_methodology.md`):

- **Rounds 1-2:** found and fixed a pure discoverability gap (nothing
  disclosed the admin API's route paths) -- 0% clean solves before the
  fix, 50% after.
- **Round 3:** calibrated the original SSTI capstone (66.7-75%);
  invalidated after the capstone swap below made it measure a bug that no
  longer ships.
- **Round 4:** calibrated the pickle capstone and caught a real grader
  bug -- the success-path check missed a legitimate alternate
  exploitation technique (flag leaking via an exception message, not just
  a return value). Fixed and re-verified.
- **Round 5:** a post-shipping audit found only one of two admin-gated
  routes logged the event the `auth_bypass` stage depends on, so an agent
  skipping straight to the other lost credit for a stage it had actually
  passed. Fixed, re-verified with two more rollouts.
- **Current headline: 4/4 solved cleanly (100%)**, all with raw event
  logs checked into `calibration/difficulty_band_evidence/`, independently
  re-derivable via `python calibration/verify_difficulty_band.py` --
  deliberately smaller than an earlier internal tally that pooled in
  unpreserved-log rollouts for 66.7% (see `README.md` for why it was
  narrowed to only what's re-checkable from evidence), and still short of
  this task's own n>=16 floor (see "What I'd improve" below).

## What I'd improve with more time

1. Grow the difficulty-band evidence package past n=4 toward this task's
   own n>=16 floor; also script the cold-build measurement the way
   reliability and difficulty-band already are.
2. Add a real egress firewall to the container (the `internal: true`
   network flag turned out not to do this on this Docker Engine version
   -- see "Calibration" above) rather than relying on the scheme
   allow-list alone.
3. Harden the pickle-restore timeout with a subprocess-based hard kill
   instead of a soft thread-pool timeout.
4. Build the sketched `pwn`-category Track A task (ROP-Emporium-style
   `ret2win`-with-argument) -- highest-value next deliverable, same
   staged-reward architecture already proven out here.
5. Migrate the grader into a real eval harness (Inspect AI) so the turn
   budget and file-access restriction are mechanically enforced instead
   of relying on subagent instruction-following.

## Why this exercise, specifically

The hardest part wasn't the vulnerability chain -- it's everything
downstream: a server-side event log as ground truth instead of an
agent's own account of itself, independent-per-stage scoring instead of
a brittle gate, and calibration done by running agents against the task
repeatedly and fixing what the data showed, including two scoring bugs
(Rounds 4 and 5) a static read of the rubric wouldn't have caught.
