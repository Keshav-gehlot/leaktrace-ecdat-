# Sprint 1 retrospective: LeakTrace + ECDAT

**Sprint 1:** [start date: team to confirm] – 9 Jan 2027 · **Committed:** US-01 – US-09 (37 story points) · **Done:** 9 of 9 stories · **Tests:** 78 of 78 passing.

> Fill the team discussion below in your own words at the retrospective meeting; the items here are what the repository and run logs show.

## What went well
- **Vertical slice first.** The whole chain (receipt → log → witnessed head → proof → key release) works end to end in one command, so the demo shows the critical features together rather than separately.
- **Tests that can fail.** Every module was checked by planting bugs and re-running the tests (22 planted, 22 caught). One weak test was found this way and fixed.
- **Standards over invention.** RFC 9162 for the log and CycloneDX 1.6 for the CBOM, with the CBOM validated against the official schema.
- **Continuous integration** on three Python versions from the first commit; the main branch stayed green.
- **ECDAT checks LeakTrace itself** and found the Ed25519 placeholder, which makes the Sprint 2 priority concrete.

## What did not go well
- **Post-quantum signatures not started.** Ed25519 is still a placeholder, so NFR-05 is not met.
- **Protocol research is blocked.** The embedding protocol, accusation-time opening and security games need full reading of papers we could not obtain and an applied cryptographer's review.
- **Topic acceptance still pending** from faculty.
- **Review date moved** from 23–30 Jan to 9 Jan, which compressed the sprint.
- **ECDAT accuracy not yet measured fairly.** The seeded set was written alongside the rules; it is a regression floor only.
- **Scrum records.** [Team: note here how complete the MS Planner board and OneNote stand-ups are.]

## Actions for Sprint 2
| Action | Owner | Done when |
|---|---|---|
| pqcore: ML-DSA-65 and ML-KEM-768 with FIPS 203/204 test vectors; replace the placeholder | [Member] | Self-scan shows no quantum-vulnerable algorithm in LeakTrace |
| Split log, witnesses and gate into services with persistent state; integration tests | [Member] | Restart test and integration tests pass (TRL 4) |
| ECDAT vs IBM CBOMkit on independent code, with 95% CIs | [Member] | Comparison table in the paper |
| Web console for Screens 3–6 | [Member] | Console demo with the same checks |
| Ask the supervisor for an applied-cryptographer reviewer | [Member] | Reviewer named |
| Keep daily stand-ups in OneNote every working day | Scrum Master | No missing days in Sprint 2 |
| CodeCarbon baseline on the team laptop | [Member] | Baseline row logged before Review 2 |
