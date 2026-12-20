# LeakTrace + ECDAT — project brief

Working title: **"Evidence That Outlives Its Cryptography"**.

ECDAT = **Enterprise Cryptographic Discovery and Analysis Tool** (write the name out in full in docs).

## In one line
LeakTrace binds every document release to verifiable, tamper-evident evidence (signed receipts, an append-only Merkle log, receipt-bound watermarks) built on post-quantum cryptography; ECDAT discovers and inventories the cryptography a system actually uses.

## Structure
Keep LeakTrace and ECDAT as **separable modules**.

## Build order
1. **Vertical slice first:** document ID → per-session signed receipt → append-only Merkle log with inclusion and consistency proofs and k-of-n witnesses → a key-release gate that refuses unless the proofs verify.
2. **pqcore:** ML-KEM-1024, ML-DSA-87 (NIST category 5; Keshav, 20 Dec 2026, replacing the earlier 768/65 choice), SLH-DSA-SHA2-256s for renewal, AES-256-GCM, HKDF-SHA-256, with test vectors traceable to FIPS 203 / FIPS 204 and the RFCs (use liboqs or pqcrypto if they install).
3. **Receipt-bound watermarking:** Tardos codes + error-correcting code, with a decoder that can answer "inconclusive".
4. **ECDAT scanner** over source code, binaries and containers, with seeded ground truth, precision/recall, and a signed CycloneDX CBOM.
5. First ECDAT scan run against LeakTrace itself.
6. SLH-DSA renewal records.

## Dates
- Topic needs faculty acceptance.
- **SRM Review 1: 9 Jan 2027** (moved from 23–30 Jan), product-oriented, TRL 2–3. Needs the Sprint 1 MVP demo (receipt → log → proof → key release, plus one CBOM scan) and the documents in docs/review1/.

## Status (2 Dec 2026)
- As of 3 Dec 2026: Python package `leaktrace` with an RFC 9162 Merkle log (inclusion and consistency proofs, 27 tests), CI workflow, AUTOPILOT.md queue, docs/NOVELTY.md (v2) and docs/paper/SUBMISSION_CHECKLIST.md. Not built yet: receipts, witnesses, pqcore, key-release gate, watermarking, ECDAT.
- Target publication venue not chosen yet: the agent will propose a Q1/Q2 venue and ask Keshav to confirm.

## Rules
- Always call the project **LeakTrace**; never write its old competition code anywhere.

## Publication standard
Written to the standard of a Q1/Q2 venue reviewer. Acceptance can never be guaranteed; the aim is that nothing a careful reviewer could reject it for is left unfixed.
- Keep a submission checklist for the target venue: template and page limit; anonymisation if double-blind; novelty against the closest prior work; complete related work; threat model and assumptions; reproducible methodology; baselines; statistics (95% CIs, effect sizes, repeated runs); threats to validity and limitations; ethics and legal statement; data and code availability; publication-quality figures; verified references.
- Never invent or embellish results, numbers, citations or novelty. Unmeasured results stay as marked placeholders; unverified citations become [CITATION NEEDED].
- A paper is not "submission-ready" while any placeholder, unverified citation, unrun experiment or synthetic-only result presented as final remains.
- Never commit secrets, credentials or raw/private datasets.

## Source of this brief
Compiled on 2 Dec 2026 (IST) from the project briefs Keshav gave the nightly build agents and from the repository state checked that night. Update this file when the plan changes.

## References, base paper and gap
See [REFERENCES.md](REFERENCES.md): checked references, the base paper(s), and the research gap this work targets.
