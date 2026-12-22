# LeakTrace + ECDAT — project guide for Claude

Read this first in every session. Details live in the linked files; this page says what the
project is, what is decided, what is built, what is open, and the rules.

## 1. What the project is
- **Who:** M.Tech Cybersecurity & Digital Forensics major project, SRMIST, team of three
 (Keshav Gehlot and two teammates). Guide: Dr. M. Jeyaselvi. Never write teammates' names or
  register numbers into this repo.
- **Name:** always "LeakTrace". Never write the project's old competition code anywhere.
- **Working paper title:** "Evidence That Outlives Its Cryptography: Forward-Non-Frameable Leak
  Attribution and Inventory-Driven Evidence Renewal". Review 0 deck title: "Leak Attribution with
  Inventory-Driven Evidence Renewal – Integrating LeakTrace and the Cryptographic Discovery and
  Analysis Tool". Do not change the title without Keshav.
- **Two separable modules:**
  - **LeakTrace:** binds every document release to tamper-evident evidence (signed receipts,
    an append-only Merkle log cosigned by witnesses, a key-release gate, later a per-recipient
    watermark) on post-quantum cryptography, and finds leaked copies (LeakWatch).
  - **ECDAT** = Enterprise Cryptographic Discovery and Analysis Tool (write it out in docs):
    finds the cryptography a system uses and writes a signed CycloneDX 1.6 CBOM.
- **Brief:** docs/PROJECT_BRIEF.md. **References and gap:** docs/REFERENCES.md.

## 2. Dates
- **SRM Major Project Review 1: 9 Jan 2027**, product-oriented, target TRL 3 (MVP demo +
  documents in docs/review1/). Faculty acceptance of the topic is still pending.
- Paper target: **IEEE TIFS** (Q1, rolling; alternative IEEE TDSC). IEEE venues only.

## 3. Novelty (candidate claim, NOT proven) — docs/NOVELTY.md (v4, read §8 first)
- **Part A (headline): forward non-frameability.** An accusation that verifies at time T
  implies the accused really received the leaked copy, even if every public-key primitive used
  at release is broken later. Relies only on hash collision resistance (SHA-384) and a witness
  quorum at release (n witnesses, k signatures, f Byzantine, 2k − n > f).
- **Part B (secondary): inventory-driven, dependency-aware evidence renewal.** ECDAT's CBOM says
  which evidence depends on which algorithm; a planner re-anchors only those records under
  SLH-DSA before each algorithm's deadline ("deadline soundness"). The idea itself is public
  advice and is **not claimed**; the mechanism, its proof and measurements are. For our own
  receipts a planner that skips the scan does equally well once it has a fixed table of the
  primitives inside each scheme (NOVELTY.md §8.2).
- **Not novel (cite, don't claim):** proof-gated key release (Ryan 2017; Li et al. TIFS 2024),
  ledger watermark commitments (Frattolillo; Chen 2026), asymmetric Tardos fingerprinting
  (Charpentier 2011; Kiayias 2015; Bianchi–Piva 2014), PQ receipts/logs, long-term
  timestamping (RFC 4998; Wathīqa IETF draft), CBOM format.
- **Kill criterion:** a paper that already defines accusation soundness after a later break of
  the public-key primitives. A search never proves novelty: always say "candidate".
- Closest work still to read in full: Kiayias 2015, Chen 2026, Wathīqa -02, Li et al. 2024,
  Dilly & Martina SBSeg 2026 (part B), Rial et al. 2010, LIME (Backes et al. TDSC 2015),
  "Cryptographic Migration with Implicit Dependencies" (ACM 2026).

## 4. Decisions (do not change without asking Keshav)
- **Cryptography = NIST category 5:** ML-DSA-87 signatures, ML-KEM-1024 key wrap
  (+ HKDF-SHA-256 + AES-256-GCM bound to the receipt), SLH-DSA-SHA2-256s for renewal
  (`slh-dsa==0.2.5`, LGPL-3.0), SHA-384 log hash. Category 3 sets stay supported and tested.
  All checked against NIST ACVP vectors (20 Dec 2026).
- **Threat model (4 Dec 2026):** client-side watermark embedding; the distributor may be
  malicious at release. Server-side embedding rejected; Shamir escrow only as a later optional
  layer for accusation-time opening. The embedding protocol must keep the fingerprint hidden
  after the legacy public-key break (Bianchi–Piva 2014 and Charpentier 2011 both fail this as
  published: docs/paper/EMBEDDING_PROTOCOL.md).
- **testmark.py is TEST-ONLY** (server-side mark for trying the flow). Never evidence, never in
  the paper. A finding on someone's device is evidence to weigh, not proof they leaked.
- **LeakWatch is part of LeakTrace**, not a separate tool. Public sources only, robots.txt, no
  login, never read encrypted chats or personal mail; device agent only on
  organisation-managed devices after employees are told (docs/paper/LEGAL_NOTES.md §2.1).
- **Paper rules:** references from 2021 or later (older only as the original source of an
  algorithm/standard, marked `% original source, kept` in the .bib); full version ≤ 11 pages,
  condensed 7–8 from the same source (`\ifshortversion`); AI use disclosed in Acknowledgments;
  author list is Keshav's decision.
- **Paper conventions** (same as the CROSSWITNESS paper): every number from a macro in
  docs/paper/results_defaults.tex that prints "not measured" until a script fills
  docs/paper/generated/; register in docs/paper/FILLING_RESULTS.md; red [SYNTHETIC] stamp on
  synthetic results; dated VERIFICATION_/INTERNAL_REVIEW_/CLAIM_AUDIT_ records, never
  overwritten.

## 5. What is built (src/)
| File | What it does |
|---|---|
| `leaktrace/merkle.py` | RFC 9162 Merkle log, inclusion + consistency proofs, SHA-384 default (SHA-256 selectable) |
| `leaktrace/receipts.py` | per-session signed release receipts in the log; `verify_logged`; optional acknowledgement signed by the recipient (`acknowledge`, `verify_acknowledged`). Without it a receipt is no evidence about a person |
| `leaktrace/witness.py` | signed tree heads, k-of-n witness cosigning, refuses rollback and forks, keeps equivocation evidence |
| `leaktrace/gate.py` | key-release gate: receipt signature, known document, witnessed head, index in tree, inclusion proof, recipient acknowledgement; wraps the key with ML-KEM only to the key the recipient named |
| `leaktrace/pqcore.py` | ML-DSA, ML-KEM, SLH-DSA, HKDF, AES-GCM wrappers + ACVP vectors |
| `leaktrace/renewal.py` | renewal planner + deadline-soundness verifier; dependencies hashed into the chain and compared with the record's own; synthetic experiments |
| `leaktrace/inventory.py` | evidence-dependency map: `depends_on(record)`, CBOM refs including primitives inside a scheme, effective deadlines; refuses unmapped algorithms |
| `leaktrace/anchor.py` | hash chain over tree heads + pins from before a break (W3); backdated re-signed records refused |
| `leaktrace/accusation.py` | bias vector + threshold committed in the log before release; integer Tardos scoring; codeword must match what the recipient signed; computed bound on naming an innocent; segments from several dealers |
| `leaktrace/embedding.py` | CANDIDATE client-side delivery protocol for a malicious distributor (EMBEDDING_PROTOCOL.md, direction 5): not adopted, not reviewed, no watermark |
| `leaktrace/extract.py` | text of PDF, Word, PowerPoint, Excel, Access, OpenDocument, RTF, HTML and text files, old formats included; type by content, never by name; hostile input ends in `Unreadable`; no OCR. Used by the server, the agent and the public scan |
| `leaktrace/leakwatch.py` | text fingerprints (winnowed k-grams), public-only crawler, findings logged before accusation; `python -m leaktrace.leakwatch scan` |
| `leaktrace/agent.py` | low-power device agent (sync folders, Downloads, Desktop; fingerprints only; skips on battery; idle priority on Windows/Linux) |
| `leaktrace/central.py` | central server + DB (SQLite or PostgreSQL): person accounts, devices, documents, signed releases, findings, per-person timeline, witness cosigning, role-based file sharing (encrypted at rest), SOC side |
| `leaktrace/console.html` | web console served at `/` by central.py (admin, person, SOC, receipt check) |
| `leaktrace/cli.py` | `leaktrace` command; `leaktrace start` = server + console in one step; `scripts/build_windows.ps1` builds release/leaktrace.exe |
| `leaktrace/testmark.py` | TEST-ONLY per-person invisible mark |
| `leaktrace/demo.py` | Review 1 demo: release → log → witnesses → key release, 9 refused attacks, ECDAT self-scan |
| `ecdat/` | source scanner (Python, C/C++, Java, Go), seeded ground truth, signed CycloneDX 1.6 CBOM |

Central server roles: **admin** (env `LEAKTRACE_ADMIN_TOKEN`) manages accounts, devices,
documents, roles; **person tokens** open files their role allows (every open a signed receipt,
every refusal logged); **role `soc`** gets `/soc/*` routes (alerts, timelines,
identify, integrity; read-only except adding case notes), every SOC lookup logged on the analyst's own timeline; **device tokens**
for agents. API list: docstring at the top of `central.py`.

## 6. How to run and test
Windows (Command Prompt), from this folder:
```bat
.venv\Scripts\activate.bat
python -m pytest -q            :: all tests must pass (367 on 22 Dec 2026)
python scripts\smoke.py        :: end-to-end check, must end "ALL PASS"
python -m leaktrace.demo       :: Review 1 demo
```
First-time setup and PowerShell/scheduled-task steps: WINDOWS.md. Full manual walkthrough
(server, people, sharing, SOC, agent, public scan, test-only identify): TESTING.md.
CI (.github/workflows/ci.yml): Python 3.10/3.12/3.13/3.14 on Linux, Windows, and the central
tests on PostgreSQL 16. Push to main only when CI is green.

Review 1 numbers come from the tests: after adding tests, map each new test in
`scripts/review1_testcases.py` (CASES) and run it to regenerate docs/review1/test_cases.md, then
update the counts in docs/review1/*.md and re-export the .docx files with pandoc
(command in AUTOPILOT.md / the nightly-run notes).

## 7. Open work (AUTOPILOT.md is the queue; work it in order)
- **Research (blocks the watermark):** choose the client-side embedding protocol (direction 5 is written and prototyped; it needs
  about 1,000 to 6,000 readable blocks per document; simulated pages carry enough with
  letter shifts, real photos are not measured yet: `scripts/page_capacity.py`; Word and PowerPoint files keep
  such shifts, slides and small tables hold few of them: `scripts/format_capacity.py`); design the
  accusation-time opening protocol; security games for a distributor corrupted from the start;
  bounded-compromise threat model (W2); game-based definitions and proof sketch.
- **Code:** receipt-bound watermark (Tardos + ECC, decoder may answer "inconclusive"); renewal
  records and anchor pins stored by the central server and witnesses; real NIST IR 8547
  deadlines; ECDAT over binaries/containers and the IBM CBOMkit baseline.
- **Product:** recognise a table copy whose columns were removed or moved (extract.py + leakwatch.py; 0.42 and 0.22
  on the test table, 0.5 needed); OCR for scans and screenshots; Android work-profile agent; key store instead of seed files; key request and
  inventory screens in the console; mail/Drive DLP adapter (US-21).
- **Paper:** draft is 6 pages full / 6 condensed, Section III drafted, one small proposition proved
  (wrong accusations, unreviewed), main proof pending, synthetic experiments only; readiness "draft".
- **Blocked on Keshav:** faculty acceptance; an applied cryptographer to review the
  non-frameability proof; Android build + test phone for the mobile agent.

## 8. Rules
- Never commit secrets, keys, `.env`, `leaktrace-keys/`, `*.db`, raw/private data.
- Never commit teammates' names, register numbers, signatures or stand-up records: the Review 1
  forms and deck with those are built outside the repo and sent to Keshav directly.
- This folder also holds Keshav's own files: never `git add -A` / `git add .`; add files by name.
- Never plant faults or deliberately break code to test the tests; test refusal and edge cases
  directly.
- Never invent results, numbers, citations or novelty. Unknown = "not measured" or
  [CITATION NEEDED]. Never call an AI reading a peer review.
- Ask before deleting anything. Never force-push or rewrite history.
- Keep code lean: reuse what is here, stdlib first, no new dependency without a reason.
