# Functional document: LeakTrace + ECDAT (Sprint 1)

Every requirement traces to the user stories it comes from (see `product_backlog.csv`) and to the test cases that check it (see `test_cases.md`). Status is for the end of Sprint 1.

## 1. Product vision (recap from Review 0)
**For** organisations that share confidential documents (boards, legal teams, research groups) **who** need to prove who received what when a document leaks, **LeakTrace** is an evidence system that logs every release as a signed, witnessed receipt and releases the decryption key only against that evidence. **Unlike** access-control or DRM systems, whose logs the operator can edit, its evidence can be checked by anyone without trusting the operator, and it is being built to stay valid after today's public-key cryptography is broken. **ECDAT** inventories the cryptography a code base uses, so that migration to post-quantum algorithms can be planned and checked, starting with LeakTrace itself.

## 2. Modules and parameters

| Module | Main algorithm | Parameters (Sprint 1 values) |
|---|---|---|
| Transparency log | RFC 9162 Merkle tree, inclusion and consistency proofs | Hash SHA-384 by default (SHA-256 selectable for RFC 9162 interoperability); leaf prefix 0x00, node prefix 0x01 |
| Receipts | Domain-separated, length-prefixed encoding; signature | ML-DSA-87 (FIPS 204), signature fields ≤ 8192 bytes; ID fields ≤ 1024 bytes; 64-bit time and index |
| Witnessing | Signed tree heads; cosign only after a consistency check | n witnesses, quorum k, faulty f with 2k − n > f (demo: n = 3, k = 2) |
| Key-release gate | Five ordered checks | k from the witness set; document keys AES-256 |
| ECDAT scanner | Comment/docstring blanking, then per-line rules | 44 algorithm rules; 4 languages; compiled programs, archives and container images; source files ≤ 2 MB |
| CBOM writer | CycloneDX 1.6, canonical-JSON signature | Spec 1.6; ML-DSA-87 detached signature |

## 3. Functional requirements

| ID | Requirement | Stories | Tests | Status |
|---|---|---|---|---|
| FR-01 | The system shall sign a receipt binding document ID, session ID, release time and log index for every release. | US-01 | TC for US-01 | Done |
| FR-02 | The system shall reject a receipt whose fields or signature were changed, or that was signed by another key. | US-01, US-06 | US-01 AC2–3; US-06 AC2 | Done |
| FR-03 | The system shall append each receipt to an append-only Merkle log and return its index. | US-01, US-02 | US-02 AC1 | Done |
| FR-04 | The system shall produce and verify inclusion proofs for any entry in any tree size. | US-02 | US-02 AC1–3 | Done |
| FR-05 | The system shall produce and verify consistency proofs between two tree sizes and detect rewritten history. | US-03 | US-03 AC1–3 | Done |
| FR-06 | The log operator shall sign tree heads containing size, root and time. | US-04 | US-04 AC1–3 | Done |
| FR-07 | A witness shall cosign a tree head only after verifying the operator signature and consistency with the last head it cosigned; it shall refuse rollbacks and forks and keep conflicting heads as evidence. | US-05 | US-05 AC1–3 | Done |
| FR-08 | The system shall accept a tree head as witnessed only with at least k distinct, known, valid cosignatures. | US-05, US-06 | US-05 AC4–5; US-06 AC4 | Done |
| FR-09 | The gate shall release a document key only if the receipt signature verifies, the document is known, the tree head is witnessed, the receipt index is inside the tree, the inclusion proof verifies and, for a wrapped key, the recipient acknowledged this release and named the delivery key. | US-06 | US-06 AC1–6 | Done |
| FR-10 | The gate shall report the first failed check by name. | US-06 | US-06 AC7 | Done |
| FR-11 | ECDAT shall scan Python, C/C++, Java and Go source and report file, line and algorithm for each use, ignoring comments and Python docstrings. | US-07 | US-07 AC1–3 | Done |
| FR-12 | ECDAT shall classify each algorithm as quantum-vulnerable, classically broken or ok, with its primitive and NIST category where known. | US-07 | US-07 AC4 | Done |
| FR-13 | ECDAT shall compute precision and recall against a ground-truth list. | US-07 | US-07 AC5 | Done |
| FR-14 | ECDAT shall write a CycloneDX 1.6 CBOM with one component per algorithm and every occurrence as evidence, and sign it. | US-08 | US-08 AC1–5 | Done |
| FR-15 | One command shall demonstrate the full flow, nine refused attacks and a self-scan. | US-09 | US-09 AC1–4 | Done |
| FR-16 | Receipts, tree heads and cosignatures shall use ML-DSA-87; released keys shall be wrapped with ML-KEM-1024 (NIST category 5). | US-10, US-11 | US-10 AC1–3; US-11 AC3 | Done (20 Dec 2026, 4e377bc) |
| FR-17 | Log, witness and gate shall persist state and expose an HTTP API. | US-12 | — | Sprint 2; log and witnesses done early (`central.py`, `leaktrace cosign`), the gate keeps its requests in the database since 23 Dec 2026 (`keyrequests.py`) |
| FR-18 | A web console shall let owners release documents, verify receipts and request keys. | US-13 | US-13 AC1–7 | Done early (23 Dec 2026); in the browser only over https or on the server's own computer |
| FR-19 | ECDAT shall scan binaries and container images. | US-15 | US-15 AC1–3 | Done early (22 Dec 2026); packed programs are not seen, and "contains" is reported apart from "uses" |
| FR-20 | Each recipient copy shall carry a receipt-bound fingerprint with a decoder that can answer "inconclusive". | US-16, US-18 | US-16 AC2, AC4; US-18 AC4 | Research prototype for Word files, not in the product: not reviewed, and one person can remove the mark |
| FR-21 | Nothing a person or device does shall be recorded before that person agreed to the current notice; withdrawing shall be as easy and stop it at once. | US-30 | US-30 AC1–3 | Done early (22 Dec 2026) |
| FR-22 | A person shall see, export, correct and have erased what is recorded about them, and the log shall still verify afterwards. | US-30 | US-30 AC4–5 | Done early |
| FR-26 | The log's state shall be held by a store outside the server, so that a rewritten or rolled-back log is noticed and a receipt can say since when it existed. | US-32 | US-32 AC1–3 | Prototype; the server has not yet been connected to the hosted accounts |
| FR-23 | An app for Windows, Linux, macOS and Android shall check agreed folders in the background, also after a restart, and report matching files only. | US-31 | US-31 AC1–4 | Prototype; built, installed, updated and removed in CI on Windows, Linux and macOS; the macOS window is not driven |
| FR-24 | A copy handed in as a file, photo, saved mail or zip shall be matched, and the security team told without personal data in the message. | US-21, US-28 | US-21 AC1–2; US-28 AC6 | Done early; photos need Tesseract on the server |
| FR-37 | People without an account shall be able to hand in a copy through a link, and get to see nothing else. | US-21 | US-21 AC4 | Prototype; not yet run behind a public address |
| FR-25 | Receipts shall be renewed before the administrator's date for any algorithm they depend on. | US-17 | US-17 AC1–3 | Prototype on the server; NIST's dates (IR 8547) are offered, the decision is the administrator's |
| FR-27 | Everybody shall have an address inside LeakTrace to send files; a protected document shall reach only people who may open it and leave a receipt. | US-33 | US-33 AC1–4 | Prototype; works only inside LeakTrace, not encrypted from end to end |
| FR-28 | Timeline, relationships, cryptographic inventory and audit shall show stored records only, each with the result of its check, and shall say when they show only part of a long log. | US-34 | US-34 AC1–6 | Prototype |
| FR-29 | Chosen public sites, pages and searches shall be read on a schedule under each site's rules, and a copy found there logged and kept. | US-35 | US-35 AC1–5 | Prototype; tried on one real site by hand, the web search only against a stand-in |
| FR-30 | A document shall be shared with roles, groups or single people, each until a date or without an end. | US-27 | US-27 AC6–7 | Prototype |
| FR-31 | Work accounts that a person connects shall be read only, and only sent mail and Drive files that outsiders get shall be opened. | US-36 | US-36 AC1–5 | Prototype; mail tried on a real Dovecot server, Google only against a stand-in |
| FR-32 | Installed programs shall update themselves to a version whose signature they checked, and to nothing else. | US-37 | US-37 AC1–6 | Prototype; built, installed and updated in CI; the project's key exists since 24 Dec 2026; switched on once it is on GitHub |
| FR-33 | A document shall be shown without handing out the file, and a photo of a page shall lead back to the look it was taken at. | US-38 | US-38 AC1–6 | Prototype; a screen can still be photographed; the code was measured on simulated photos only (`docs/LOOK_ONLY_CODES.md`) |
| FR-34 | Text that says the same as a protected document in other words shall give a hint, kept apart from findings. | US-39 | US-39 AC1–5 | Prototype; six languages, weak for Dutch and for translations; measured in `docs/REWORDED_TEXT.md` |
| FR-35 | Copies shall differ in wording from person to person, so that a found copy gives a lead. | US-40 | US-40 AC1–8 | Experimental, off by default: counting proven and machine-checked, not reviewed, simulated recipients only, removed by rewriting |
| FR-36 | Documents and mail shall be protected so that the server cannot read them alone. | US-41 | US-41 AC1–7 | Prototype, off by default; server and witness together can open a document |
| FR-38 | The device apps shall open documents with the person's own keys and check the server's keys, its log and the person's receipts themselves. | US-44 | US-44 AC1–7 | Prototype; the phone was tried on an emulator only; a server that showed the device another log from the first day is not noticed |
| FR-39 | A copy on a public page shall be followed until it is gone, with a request to the site and a proof the site can check. | US-45 | US-45 AC1–5 | Prototype; no request was sent to a real site; the proof needs witnesses the site trusts |
| FR-40 | The server shall make encrypted backups that can be restored, and show how long requests take and which failed. | US-46 | US-46 AC1–4 | Prototype; tried with SQLite only; off until it is configured |

## 4. Non-functional requirements

| ID | Requirement | Stories | How it is checked | Status |
|---|---|---|---|---|
| NFR-01 Security | No key is released without a logged, witnessed receipt; every check can fail on its own. | US-06 | One test per refusal | Met |
| NFR-02 Integrity | Any edit to a receipt, tree head or CBOM is detected. | US-01, US-04, US-08 | Tamper tests | Met |
| NFR-03 Standards | Merkle proofs follow RFC 9162; CBOM validates against CycloneDX 1.6. | US-02, US-08 | RFC vector tests; schema validation test with a failing control | Met |
| NFR-04 Crypto-agility | Signature algorithm swappable without changing receipts, witnesses or gate. | US-10 | `Signer` interface and `VERIFIERS` table | Met: Ed25519 swapped for ML-DSA (65, then 87) without changing receipts, witnesses or gate |
| NFR-05 Post-quantum readiness | No quantum-vulnerable algorithm in LeakTrace's own CBOM. | US-10 | ECDAT self-scan | Met: self-scan finds no quantum-vulnerable algorithm (20 Dec 2026) |
| NFR-06 Determinism | Same input gives the same CBOM (serial number derived from content). | US-08 | Determinism test | Met |
| NFR-07 Performance | Proof size and verification grow with log(n). | US-02 | By construction (RFC 9162); measurement in Sprint 2 | Design met; not measured |
| NFR-08 Reproducibility | One command builds, tests and demonstrates; CI on Python 3.10, 3.12, 3.13, 3.14. | US-09 | GitHub Actions | Met |
| NFR-09 Privacy | The log holds only salted hashes of what concerns a person, so details can be erased; tests use synthetic data only. | US-01, US-30 | US-30 tests; `docs/PRIVACY.md` | Met in the prototype; the notice text has had no legal review |
| NFR-10 Sustainability | Carbon use measured with CodeCarbon (offline, India grid). | — | `carbon/emissions.csv` | Set up; baseline due at Review 2 |
| NFR-11 Availability | Nobody can hold up the server for everybody else: each person, device and address has a share of requests, and the database a time limit. | US-46 | `tests/test_ops.py`, `tests/test_services.py` | Met on one computer; behind the internet the proxy has to limit addresses |
