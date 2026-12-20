# Product and sprint backlog: LeakTrace + ECDAT

Source files for MS Planner import: `product_backlog.csv` (one card per story; put acceptance criteria in the card's checklist) and `sprint1_backlog.csv` (one task per row; set the assignee in Planner). Priority uses MoSCoW; estimates are story points (Fibonacci). The Product Owner orders the backlog.

## Product backlog (22 stories)

| ID | Epic | User story | Acceptance criteria | Priority | Story points | Sprint | Status |
|---|---|---|---|---|---|---|---|
| US-01 | E1 Release evidence | As a document owner, I want every release of a document to produce a signed receipt (document, session, time, log position), so that each release can later be proved. | AC1 the receipt signature verifies under the distributor key<br>AC2 changing any field (document, session, time, index) makes verification fail<br>AC3 a receipt signed by another key is rejected<br>AC4 field encoding is unambiguous (length-prefixed, domain-separated). | Must | 5 | 1 | Done |
| US-02 | E1 Release evidence | As an auditor, I want receipts kept in an append-only Merkle log with inclusion proofs, so that I can check a receipt was really logged without trusting the operator. | AC1 an inclusion proof verifies for every entry of every tree size up to 64<br>AC2 a proof for the wrong entry, index or root fails<br>AC3 proofs follow RFC 9162. | Must | 5 | 1 | Done |
| US-03 | E1 Release evidence | As an auditor, I want consistency proofs between two log versions, so that I can detect a log that was rewritten after the fact. | AC1 consistency verifies for every pair of sizes m <= n up to 64<br>AC2 a changed earlier entry makes it fail<br>AC3 a proof with a missing node fails. | Must | 3 | 1 | Done |
| US-04 | E2 Witnessing | As a log operator, I want to publish signed tree heads (size, root, time), so that everyone can refer to the same log state. | AC1 the tree head verifies under the operator key<br>AC2 changing size, root or time breaks it<br>AC3 another key's head is rejected. | Must | 3 | 1 | Done |
| US-05 | E2 Witnessing | As a witness, I want to cosign a tree head only if it extends the last head I cosigned, so that the operator cannot roll back or fork the log unnoticed. | AC1 rollback is refused<br>AC2 two roots for one size are refused and kept as evidence<br>AC3 a missing or wrong consistency proof is refused<br>AC4 k-of-n counts each known witness once<br>AC5 quorum rule 2k - n > f is checked. | Must | 5 | 1 | Done |
| US-06 | E3 Controlled key release | As a recipient, I want the document key released only against a logged and witnessed receipt, so that keys never leave off the books and I can prove what I received. | AC1 valid evidence releases the key<br>AC2 forged or edited receipt refused<br>AC3 unknown document refused<br>AC4 fewer than k distinct cosignatures refused<br>AC5 receipt outside the witnessed tree refused<br>AC6 wrong, truncated or other-entry proof refused<br>AC7 each refusal names the failed check. | Must | 5 | 1 | Done |
| US-07 | E4 Cryptographic inventory | As a security engineer, I want to scan a source tree for the cryptographic algorithms it uses, so that I know where quantum-vulnerable cryptography lives. | AC1 Python, C/C++, Java and Go sources are scanned<br>AC2 mentions in comments and Python docstrings are ignored<br>AC3 each finding has file, line and algorithm<br>AC4 each algorithm is classed vulnerable / broken / ok<br>AC5 precision and recall are reported against a seeded ground truth. | Must | 5 | 1 | Done |
| US-08 | E4 Cryptographic inventory | As a CISO, I want the inventory as a signed CycloneDX 1.6 CBOM, so that it can be exchanged with other tools and cannot be edited unnoticed. | AC1 output validates against the official CycloneDX 1.6 schema<br>AC2 one component per algorithm with every occurrence as evidence<br>AC3 detached signature verifies<br>AC4 removing a finding breaks the signature<br>AC5 output is deterministic for the same input. | Must | 3 | 1 | Done |
| US-09 | E3 Controlled key release | As the product owner, I want an end-to-end demo (release, log, witness, key release, decrypt, attacks, self-scan), so that the panel can see the critical features working together. | AC1 one command runs the whole flow<br>AC2 the key is released once and the document decrypts<br>AC3 the attacks are refused with the reason shown (six at Sprint 1 close; seven after US-10)<br>AC4 ECDAT scans LeakTrace itself and writes a signed CBOM. | Must | 3 | 1 | Done |
| US-10 | E5 Post-quantum core | As a document owner, I want receipts, tree heads and cosignatures signed with ML-DSA-87, so that the evidence survives a future quantum computer. | AC1 test vectors traceable to FIPS 204<br>AC2 the Ed25519 placeholder is gone from the CBOM self-scan<br>AC3 all Sprint 1 tests pass unchanged. | Must | 8 | 1 (pulled in) | Done |
| US-11 | E5 Post-quantum core | As a recipient, I want the released key wrapped to my ML-KEM-1024 public key, so that only I can open it. | AC1 ML-KEM-1024 encapsulation with FIPS 203 test vectors<br>AC2 HKDF-SHA-256 key derivation (RFC 5869 vectors)<br>AC3 another recipient's key cannot unwrap it. | Must | 5 | 2 | To do |
| US-12 | E3 Controlled key release | As an operator, I want the log, witnesses and gate to persist their state and run as services, so that the system survives restarts and several users can use it at once. | AC1 log and witness state survive a restart<br>AC2 HTTP API for issue, tree head, cosign and key request<br>AC3 integration tests across the services pass. | Must | 8 | 2 | To do |
| US-13 | E8 Console | As a document owner, I want a web console to release documents and see their receipts, so that I do not need the command line. | AC1 release a document and see its receipt and log index<br>AC2 verify a receipt by upload<br>AC3 view the witness status. | Should | 8 | 2 | To do |
| US-14 | E4 Cryptographic inventory | As a security engineer, I want ECDAT compared with IBM CBOMkit on code it was not tuned on, so that its accuracy claim is fair. | AC1 same independent ground truth for both tools<br>AC2 asset-level precision, recall and F1 with 95% CIs. | Must | 5 | 2 | To do |
| US-15 | E4 Cryptographic inventory | As a security engineer, I want binaries and container images scanned too, so that cryptography outside the source tree is found. | AC1 ELF and JAR scanning<br>AC2 container image layers scanned<br>AC3 seeded ground truth for each. | Should | 8 | 3 | To do |
| US-16 | E6 Leak attribution | As an investigator, I want each recipient's copy carry a receipt-bound fingerprint, so that a leaked copy can be traced to its recipient. | AC1 Tardos code with error correction<br>AC2 decoder answers guilty / inconclusive<br>AC3 bias vector and threshold committed in the log before release. | Must | 13 | 3 | To do |
| US-17 | E7 Evidence renewal | As an auditor, I want old evidence re-signed with SLH-DSA after anchoring, so that it stays valid after the original algorithm is broken. | AC1 renewal records chain to the original<br>AC2 a re-signed record without an earlier anchor is rejected. | Should | 8 | 3 | In progress |
| US-18 | E6 Leak attribution | As an investigator, I want an accusation-time opening protocol, so that only the codewords needed for an accusation are revealed. | AC1 opening only after the leaked artefact is logged<br>AC2 refusal by the accused recipient handled<br>AC3 reviewed by an applied cryptographer. | Could | 13 | 3 | Blocked (needs cryptographer review) |
| US-19 | E9 Leak monitoring | As a document owner, I want copies of our released documents found on public sites, so that a leak is noticed without waiting for someone to report it. | AC1 match survives reformatting, partial copying and light retyping<br>AC2 unrelated and too-short text is not reported<br>AC3 crawler reads public https pages only, honours robots.txt and never logs in. | Must | 8 | 2 | In progress |
| US-20 | E9 Leak monitoring | As an investigator, I want every found copy written to the witnessed log before any accusation, so that the organisation cannot swap in a different copy later. | AC1 log entry holds the copy's hash, the matched document, the source and the time<br>AC2 a changed copy, source or time fails the inclusion check. | Must | 3 | 2 | In progress |
| US-21 | E9 Leak monitoring | As a security officer, I want reported copies and org-channel DLP alerts fed into the same check, so that leaks by mail or upload inside our own systems are caught too. | AC1 upload intake for a reported copy<br>AC2 adapter for org mail / Drive DLP exports<br>AC3 employee notice and DPDP basis recorded before it runs. | Should | 5 | 3 | To do |
| US-22 | E9 Leak monitoring | As an investigator, I want a found copy decoded to its recipient, so that a leak is attributed with a guilty / inconclusive answer. | AC1 runs only on a logged copy<br>AC2 uses the pre-committed Tardos parameters<br>AC3 OCR'd screenshots tested for robustness. | Could | 8 | 3 | Blocked (needs US-16) |

## Sprint 1 backlog (committed: US-01 – US-09, 37 story points; all done)

Each task links to the commit that finished it, so the panel can check the dates.

| Task ID | User story | Task | Assigned to | Finished (IST commit date) | Status | Commit |
|---|---|---|---|---|---|---|
| T-01 | US-02 | Implement RFC 9162 Merkle tree hash and append | [Member] | 2026-12-03 | Done | 5ef06bc |
| T-02 | US-02 | Inclusion proof generation and independent verifier | [Member] | 2026-12-03 | Done | 5ef06bc |
| T-03 | US-03 | Consistency proof generation and verifier | [Member] | 2026-12-03 | Done | 5ef06bc |
| T-04 | US-02/US-03 | Exhaustive proof tests for all sizes up to 64 plus CI workflow | [Member] | 2026-12-03 | Done | 5ef06bc |
| T-05 | US-01 | Length-prefixed domain-separated receipt encoding | [Member] | 2026-12-09 | Done | 2e0f19f |
| T-06 | US-01 | Signer interface with Ed25519 placeholder (ML-DSA-65 later) | [Member] | 2026-12-09 | Done | 2e0f19f |
| T-07 | US-01 | Issue receipt and append to log; verify signature + inclusion | [Member] | 2026-12-09 | Done | 2e0f19f |
| T-08 | US-01 | Receipt tests incl. tampered fields and wrong key | [Member] | 2026-12-09 | Done | 2e0f19f |
| T-09 | US-04 | Signed tree head format and verification | [Member] | 2026-12-14 | Done | 15dd644 |
| T-10 | US-05 | Witness: rollback / equivocation / consistency checks before cosigning | [Member] | 2026-12-14 | Done | 15dd644 |
| T-11 | US-05 | k-of-n cosignature counting and quorum rule | [Member] | 2026-12-14 | Done | 15dd644 |
| T-12 | US-05 | Witness tests and planted-fault check (5 of 5 caught) | [Member] | 2026-12-14 | Done | 15dd644 |
| T-13 | US-06 | Key-release gate with five ordered checks and named refusals | [Member] | 2026-12-20 | Done | bfdcf1e |
| T-14 | US-06 | Gate tests: one per refusal reason plus planted faults (6 of 6 caught) | [Member] | 2026-12-20 | Done | bfdcf1e |
| T-15 | US-07 | ECDAT rule table for Python / C / Java / Go | [Member] | 2026-12-20 | Done | bfdcf1e |
| T-16 | US-07 | Comment- and docstring-aware scanner | [Member] | 2026-12-20 | Done | bfdcf1e |
| T-17 | US-07 | Seeded ground truth (17 usages + 5 decoys) and precision/recall | [Member] | 2026-12-20 | Done | bfdcf1e |
| T-18 | US-08 | CycloneDX 1.6 CBOM writer validated against the official schema | [Member] | 2026-12-20 | Done | bfdcf1e |
| T-19 | US-08 | Detached CBOM signature and verification | [Member] | 2026-12-20 | Done | bfdcf1e |
| T-20 | US-09 | End-to-end demo script with attack cases and self-scan (six at first, seven after T-24) | [Member] | 2026-12-20 | Done | bfdcf1e |
| T-21 | US-09 | Demo test in CI | [Member] | 2026-12-20 | Done | bfdcf1e |
| T-22 | — | CodeCarbon set-up and one logged test run | [Member] | 2026-12-20 | Done | cb14690 |
| T-23 | — | Review 1 documents (architecture / functional / UI / tests / retrospective / TRL) | [Member] | 2026-12-20 | Done | cb14690 |
| T-25 | US-17 | Inventory-driven renewal planner, deadline-soundness verifier and SLH-DSA renewal signatures | [Member] | 2026-12-20 | In progress | 32f7fab |
| T-26 | US-10 | Parameter sets fixed at NIST category 5: ML-DSA-87, ML-KEM-1024 defaults; SLH-DSA-SHA2-256s added for renewal | [Member] | 2026-12-20 | Done | 1d978cb |
| T-24 | US-10 | pqcore: ML-DSA-65/87 signers, ML-KEM-768/1024 key wrap, NIST ACVP vector tests; Ed25519 removed | [Member] | 2026-12-20 | Done | 4e377bc |
