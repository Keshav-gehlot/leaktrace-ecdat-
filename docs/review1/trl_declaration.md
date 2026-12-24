# TRL declaration: LeakTrace + ECDAT (Review 1)

**Declared level: TRL 3, Proof of Concept** (laboratory: team machine and CI runner, synthetic data, run only by the team).

A level is claimed only with the evidence for it and every level below it.

| Level | What must be shown | Evidence | Met |
|---|---|---|---|
| TRL 1 Basic research | Literature survey; principles the product relies on | `docs/REFERENCES.md` (checked references, base papers, gap), `docs/NOVELTY.md` (prior-art searches, closest work, kill criterion) | Yes |
| TRL 2 Concept formulation | Vision, HLD and LLD, product backlog with user stories and acceptance criteria, UI design, feasibility check | `functional.md` §1, `architecture.md`, `product_backlog.csv` (45 stories with acceptance criteria), `ui_design.md`; feasibility shown by the Sprint 1 build | Yes |
| TRL 3 Proof of concept | Sprint 1 MVP showing the critical features on the team's machine; functional tests passing | Live demo `python -m leaktrace.demo` (key released once, wrapped to the recipient with ML-KEM-1024; 9 attacks refused; self-scan with signed CBOM finds no quantum-vulnerable algorithm); `test_cases.md`: 774 test cases, 1441 of 1441 runs passing; ML-KEM/ML-DSA/SLH-DSA checked against NIST ACVP vectors; CI green | Yes |
| TRL 4 Lab validation | All modules integrated as services; integration tests | Not yet: the server, witnesses and device apps run as separate programs with stored state and are tested together in CI, but the watermark is only a research prototype and nothing was tried outside the laboratory | No (Sprint 2 target) |

**Critical features demonstrated:** signed release receipts; append-only log with inclusion and consistency proofs; witnesses refusing rollback and forks; key release only against witnessed evidence, with a named reason for every refusal; cryptographic inventory as a signed, schema-valid CycloneDX 1.6 CBOM.

**Not claimed:** a security proof for the post-quantum design (the ML-DSA/ML-KEM implementations come from the `cryptography` library and were not audited by the team); leak attribution by watermark (a research prototype for Word files exists; it is not reviewed, not in the product, and one person can remove the mark); any accuracy figure for ECDAT beyond the seeded regression set.
