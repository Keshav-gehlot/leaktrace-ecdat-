# Sprint 1 retrospective: LeakTrace + ECDAT

**Sprint 1:** [start date: team to confirm] – 9 Jan 2027 · **Committed:** US-01 – US-09 (37 story points) · **Done:** 9 of 9 stories, plus US-10 (8 points) pulled in from Sprint 2 · **Tests:** 123 of 123 passing (26 of them for the evidence-renewal planner and its SLH-DSA signatures, started early from Sprint 3).

> Fill the team discussion below in your own words at the retrospective meeting; the items here are what the repository and run logs show.

## What went well
- **Vertical slice first.** The whole chain (receipt → log → witnessed head → proof → key release) works end to end in one command, so the demo shows the critical features together rather than separately.
- **Tests that can fail.** Every module was checked by planting bugs and re-running the tests (47 planted, 47 caught). Weak tests were found this way and fixed; two planted changes turned out not to change behaviour and are recorded as such.
- **Standards over invention.** RFC 9162 for the log and CycloneDX 1.6 for the CBOM, with the CBOM validated against the official schema.
- **Continuous integration** on three Python versions from the first commit; the main branch stayed green.
- **ECDAT checks LeakTrace itself.** It flagged the Ed25519 placeholder, we replaced it with ML-DSA-65 and ML-KEM-768 (US-10, checked against NIST's ACVP test vectors), and the self-scan now finds no quantum-vulnerable algorithm.

## What did not go well
- **Parameter sets not decided.** The code supports ML-DSA-65/ML-KEM-768 and ML-DSA-87/ML-KEM-1024; the team still has to choose which pair the paper reports.
- **Protocol research is blocked.** The embedding protocol, accusation-time opening and security games need full reading of papers we could not obtain and an applied cryptographer's review.
- **Topic acceptance still pending** from faculty.
- **Review date moved** from 23–30 Jan to 9 Jan, which compressed the sprint.
- **ECDAT accuracy not yet measured fairly.** The seeded set was written alongside the rules; it is a regression floor only.
- **Scrum records.** [Team: note here how complete the MS Planner board and OneNote stand-ups are.]

## Actions for Sprint 2
| Action | Owner | Done when |
|---|---|---|
| Decide the parameter sets (65/768 or 87/1024) and state the reason in the paper | Team | Decision recorded in AUTOPILOT.md |
| Evidence-dependency map and deadline-driven renewal planner (NOVELTY.md §7) | [Member] | Test for a record left uncovered at a deadline passes |
| Split log, witnesses and gate into services with persistent state; integration tests | [Member] | Restart test and integration tests pass (TRL 4) |
| ECDAT vs IBM CBOMkit on independent code, with 95% CIs | [Member] | Comparison table in the paper |
| Web console for Screens 3–6 | [Member] | Console demo with the same checks |
| Ask the supervisor for an applied-cryptographer reviewer | [Member] | Reviewer named |
| Keep daily stand-ups in OneNote every working day | Scrum Master | No missing days in Sprint 2 |
| CodeCarbon baseline on the team laptop | [Member] | Baseline row logged before Review 2 |
