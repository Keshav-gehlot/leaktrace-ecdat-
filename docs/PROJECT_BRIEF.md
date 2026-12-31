# LeakTrace + ECDAT — project brief

Title of the paper: **"How Many Copies Did You Compare? Leak Accusations Whose Error Covers the Whole Search"** (since 24 Dec 2026).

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

## Status (23 Dec 2026)
- Built (1576 test runs pass with PostgreSQL, MongoDB and a browser connected): RFC 9162 Merkle log (SHA-384 default); ML-DSA-87-signed receipts; signed tree heads with k-of-n witness cosigning; key-release gate with ML-KEM-1024 key wrap; pqcore (ML-DSA, ML-KEM, SLH-DSA, HKDF, AES-GCM) checked against NIST ACVP vectors; renewal planner + deadline-soundness verifier (synthetic experiment only); LeakWatch (public web watch that reads chosen sites on a schedule, device agent); reading of PDF, Office, Access, OpenDocument, pictures (with Tesseract), saved mails and zips; central server (SQLite/PostgreSQL) with role-based file sharing, recipient-signed opens, evidence renewal on the administrator's dates, a SOC side with alerts, and a privacy notice with withdrawal, own data and erasure (docs/PRIVACY.md); device apps for Windows, Linux, macOS and Android (docs/INSTALL.md); installers for Windows, Linux and macOS; documents shared with roles, groups and people until a date; key requests signed in the browser and answered by the gate after witnesses signed; work accounts (Gmail, Drive, IMAP) that people connect themselves; internal mail for sending files; documents to look at only; sealed documents and mail that the server cannot read alone; hints at rewritten and translated text; codes that lead from a photo of a look-only page back to the look; links with which people without an account hand in a copy; signed automatic updates (waiting for the project's key); forensic workspaces in the console (evidence timeline, attribution graph, cryptographic inventory, audit); Review 1 demo; ECDAT for source code, compiled programs and container images with a signed CycloneDX 1.6 CBOM and the end dates of the final NIST IR 8547. All modules: docs/MODULES.md.
- Experimental and off by default: personal copies, whose wording differs from person to person (`personal.py`); a lead, never proof, not reviewed.
- Only a research prototype: the client-side watermark for Word files and its opening for an accusation (`lettermark.py`, `opening.py`); not adopted, not reviewed, not used by the server. Not done: a comparison of ECDAT with IBM CBOMkit on independently labelled code (a first one on CBOMkit's own tests: docs/ECDAT_VS_CBOMKIT.md).
- Research open: choice of the client-side embedding protocol, accusation-time opening, security games and proof (needs an applied cryptographer's review). Paper draft 5 pages full / 5 condensed, no experiments. Queue and run log: AUTOPILOT.md.
- Target venue: first the workshop IEEE WIFS 2027, then a longer version to IEEE TIFS (alternative IEEE TDSC).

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
