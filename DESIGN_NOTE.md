# Design note

## Track & category

Chose **Track A (CTF)** over Track B on a verification-first principle:
every claim in this submission had to be run and confirmed end to end,
not asserted. My own pre-assignment research pointed the same way
independently (dense staged rewards, sub-second resets, no
multi-container brittleness); the deciding factor was that Track B's
memory-safety work, and a `pwn`-style Track A task, both need compiling
and debugging real Linux binaries under actual ASLR/NX conditions -- a
verification loop not yet set up, and not one I'd ship exploit code
without. **Category: web**, since every layer here (chain, grader,
reliability harness, blind-agent calibration) could be built and
verified in plain Python first, while staying a representative slice of
real-world web exploitation.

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

The capstone was originally Jinja2 SSTI; I swapped it to pickle
deserialization after finding public prior art (a LYKNCTF 2026 writeup)
whose chain shape resembled stages 3-5 closely enough to act on rather
than just note. See `README.md`'s "Category: web" section for the full
comparison and why stages 1-4 (and the app, story, and every concrete
detail) were already original before that swap.

## Reward design

Five stages, weights 0.10/0.15/0.20/0.25/0.30, summed independently
rather than gated behind a strict "must complete stage N-1 first"
requirement. My own pre-assignment research proposed a strict
multiplicative gate as a formula; its own reference *code* isn't gated
that way -- it sums independent checks, same as mine. I followed the
demonstrated implementation, not the prose formula: a strict gate would
zero out a capable agent reaching a later stage via a legitimate
shortcut, a worse signal than the small amount of path-adherence credit
it would otherwise lose.

## Calibration

Environment reliability and solve time only needed the known solution
run repeatedly against fresh instances: **16/16, ~0.31s mean**, measured
against the real `docker compose up --build` container once Docker
became available partway through this project. That real container test
paid for itself immediately: an earlier `docker-compose.yml` put the
service on a network with `internal: true`, based on citations claiming
this doesn't affect the published port -- on this Docker Engine (29.7.2)
it did, breaking `http://localhost:8080` entirely. Removed once tested;
see `README.md`'s "Offline & isolation" section for the full story.

Difficulty-band calibration needed an actual agent playing "a competent
solver," so I ran independent blind attempts (black-box, no source
access, a strict 16-tool-call budget) and treated the results as real
data to design against, five rounds in total (full round-by-round
detail, including two rounds that each caught a real bug via testing
rather than code review alone, is in `README.md`'s "Difficulty-band
methodology" section):

- **Rounds 1-2** found and fixed a pure discoverability gap (nothing
  disclosed the admin API's route paths, so capable agents got stuck at
  an identical dead end regardless of skill) -- 0% clean solves before
  the fix, 50% after.
- **Round 3** calibrated the original SSTI capstone (9 rollouts,
  66.7-75% clean-solve); invalidated and redone from scratch after the
  capstone swap below made it measure a bug that no longer ships.
- **Round 4** calibrated the pickle capstone and, in the process,
  surfaced a real grader bug: the success-path check missed a legitimate
  alternate exploitation technique (a flag leaking through an exception
  message instead of a clean return value). Fixed, then re-verified with
  fresh rollouts. **Result: 4/4 solved cleanly (100%)**, all with raw
  event logs checked into `calibration/difficulty_band_evidence/` and
  independently re-derivable via
  `python calibration/verify_difficulty_band.py`. An earlier internal
  tally also folded in 5 additional rollouts verified manually at the
  time (2 solves, 3 non-solves) for a pooled 66.7%, but their raw logs
  were never preserved -- the headline here now counts only what's
  independently re-derivable from checked-in evidence, a smaller but
  fully reproducible number (see `README.md`'s "Difficulty-band
  methodology" section for the full reasoning).
- **Round 5** audited which admin-gated routes actually emit the event
  backing the `auth_bypass` stage and found only one of the two did --
  so an agent efficient enough to skip that one route entirely could
  solve the full chain yet lose credit for a stage it had, by
  construction, already passed. Fixed, and re-verified with two more
  rollouts (tagged `purpose: fix_validation` in the manifest, reported
  separately from the n=4 figure above -- confirming a known fix isn't a
  blind difficulty sample).

## What I'd improve with more time

1. Grow the difficulty-band evidence package past n=4 toward the
   assignment's own n>=16 floor.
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
(Rounds 4 and 5) that a static read of the rubric wouldn't have caught.
