# Sprint 1 retrospective: LeakTrace + ECDAT

**Sprint 1:** [start date: team to confirm] – 9 Jan 2027 · **Committed:** US-01 – US-09 (37 story points) · **Done:** 9 of 9 stories, plus US-10 (8 points) pulled in from Sprint 2 · **Tests:** 1441 of 1441 passing (many for work started early from Sprints 2 and 3).

> Fill the team discussion below in your own words at the retrospective meeting; the items here are what the repository and run logs show.

## What went well
- **Vertical slice first.** The whole chain (receipt → log → witnessed head → proof → key release) works end to end in one command, so the demo shows the critical features together rather than separately.
- **Refusals are tested, not only successes.** Each check in the gate, the witnesses and the server has a test in which it must say no.
- **Standards over invention.** RFC 9162 for the log and CycloneDX 1.6 for the CBOM, with the CBOM validated against the official schema.
- **Continuous integration** on three Python versions (four since 22 Dec, plus built programs for Windows, Linux, macOS and Android) from the first commit; the main branch stayed green.
- **ECDAT checks LeakTrace itself.** It flagged the Ed25519 placeholder, we replaced it with ML-DSA-65 and ML-KEM-768 (US-10, checked against NIST's ACVP test vectors), and the self-scan now finds no quantum-vulnerable algorithm.

## What did not go well
- **Parameter sets decided late.** The code first defaulted to ML-DSA-65/ML-KEM-768; on 20 Dec the team chose ML-DSA-87/ML-KEM-1024 with SLH-DSA-SHA2-256s (all NIST category 5) for the paper, and the defaults, demo and documents were changed the same day.
- **Protocol research is blocked.** The embedding protocol, accusation-time opening and security games need full reading of papers we could not obtain and an applied cryptographer's review.
- **Topic acceptance still pending** from faculty.
- **Review date moved** from 23–30 Jan to 9 Jan, which compressed the sprint.
- **ECDAT accuracy not yet measured fairly.** The seeded set was written alongside the rules; it is a regression floor only. On CBOMkit's own tests ECDAT found 169 of 409 items at first sight, CBOMkit 388.
- **Scrum records.** [Team: note here how complete the MS Planner board and OneNote stand-ups are.]

## Actions for Sprint 2
| Action | Owner | Done when |
|---|---|---|
| State in the paper why category 5 was chosen (long evidence lifetime) | Team | Sentence in the paper's design section |
| Evidence-dependency map and deadline-driven renewal planner (NOVELTY.md §7): built early, to be accepted | [Member] | Test for a record left uncovered at a deadline passes |
| Split log, witnesses and gate into services with persistent state; integration tests: server, witnesses and apps keep their state and run as separate programs since 22 Dec, the validation in the laboratory is open | [Member] | Restart test and integration tests pass (TRL 4) |
| ECDAT vs IBM CBOMkit on code labelled by a second person, with 95% CIs | [Member] | Comparison table in the paper |
| Web console for Screens 3–6: built early, to be accepted | [Member] | Console demo with the same checks |
| Ask the supervisor for an applied-cryptographer reviewer | [Member] | Reviewer named |
| Keep daily stand-ups in OneNote every working day | Scrum Master | No missing days in Sprint 2 |
| CodeCarbon baseline on the team laptop | [Member] | Baseline row logged before Review 2 |
