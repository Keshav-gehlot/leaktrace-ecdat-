# AUTOPILOT – LeakTrace + ECDAT

"Evidence That Outlives Its Cryptography". LeakTrace and ECDAT (Enterprise Cryptographic Discovery and Analysis Tool) stay separable modules.

**Target venue:** proposed IEEE Transactions on Information Forensics and Security (Q1) or Computers & Security (Q1) – BLOCKED: needs Keshav – confirm target venue (topic still needs faculty acceptance)
**Readiness:** draft – Merkle log foundation only; no experiments, no paper text yet
**Novelty (candidate):** forward non-frameability – leak accusations stay sound after release-time public-key crypto is broken. See docs/NOVELTY.md
**Next milestone:** SRM Review I, 23–30 Jan 2027: working receipt → log → proof → key-release demo + one CBOM scan

## Queue
- [x] Append-only Merkle log with RFC 9162 inclusion + consistency proofs, exhaustive tests, CI
- [ ] Novelty check: read Charpentier 2011, Kiayias 2015, Bianchi–Piva 2014, Chen 2026 in full; IACR ePrint/DBLP + citation chase; drop or keep the claim in docs/NOVELTY.md
- [ ] Write the formal definition of forward non-frameability (game-based) and a proof sketch
- [ ] Pre-committed accusation: commit Tardos bias vector + threshold in the log before release; public score recomputation; tests that a tuned p/threshold is rejected
- [ ] Per-session signed receipts (document ID, session, time, log index) – Ed25519 placeholder behind an interface, swapped for ML-DSA-65 once pqcore lands
- [ ] pqcore: ML-KEM-768, ML-DSA-65, AES-256-GCM, HKDF-SHA-256 with test vectors traceable to FIPS 203/204 and RFC 5869 (liboqs/pqcrypto if they install)
- [ ] Signed tree heads + k-of-n witness cosigning (witness verifies consistency before signing)
- [ ] Key-release gate: refuse unless receipt signature, inclusion proof and k-of-n witnessed tree head all verify; negative tests per failure
- [ ] End-to-end demo script for SRM Review I (receipt → log → proof → key release)
- [ ] ECDAT scanner v0: source-tree scan with seeded ground truth, precision/recall
- [ ] ECDAT signed CycloneDX CBOM output; first scan against LeakTrace itself
- [ ] Receipt-bound watermarking (Tardos + ECC; decoder can answer "inconclusive")
- [ ] SLH-DSA renewal records for long-lived evidence
- [ ] Paper skeleton (LaTeX) following docs/paper/SUBMISSION_CHECKLIST.md

## Blockers
- BLOCKED: needs Keshav – threat-model choice in docs/NOVELTY.md §3: (i) distributor trusted at release, or (ii) add post-quantum client-side embedding
- BLOCKED: needs Keshav – faculty acceptance of the topic — whole paper track
- BLOCKED: needs Keshav – confirm target venue — Target venue line above

## Run log
- 2026-12-03 (on request): Prior-art check on the LeakTrace novelty. Proof-gated key release (accountable decryption), ledger watermark commitments and non-frameable Tardos fingerprinting are all published, so the old gap was dropped. New candidate novelty: forward non-frameability (docs/NOVELTY.md); 12 references added. Skills: research-integrity principles. Next: full-text check of the 4 closest papers.
- 2026-12-03 (research run): Created Python package `leaktrace` with an RFC 9162 Merkle log (`src/leaktrace/merkle.py`): leaf/node hashing with domain separation, recursive proof generation, iterative verifiers from RFC 9162 §2.1.3.2/§2.1.4.2 implemented independently. 27 tests: exhaustive inclusion + consistency agreement for every size up to 40, tamper/forgery and history-rewrite rejection, bad-parameter handling. Added CI (Python 3.10/3.12/3.13). Skills: engineering:testing-strategy. Next: signed receipts. Blockers: venue + faculty acceptance.
