# AUTOPILOT – LeakTrace + ECDAT

"Evidence That Outlives Its Cryptography". LeakTrace and ECDAT (Enterprise Cryptographic Discovery and Analysis Tool) stay separable modules.

**Target venue:** proposed IEEE Transactions on Information Forensics and Security (Q1) or Computers & Security (Q1) – BLOCKED: needs Keshav – confirm target venue (topic still needs faculty acceptance)
**Readiness:** draft – Merkle log foundation only; no experiments, no paper text yet
**Next milestone:** SRM Review I, 23–30 Jan 2027: working receipt → log → proof → key-release demo + one CBOM scan

## Queue
- [x] Append-only Merkle log with RFC 9162 inclusion + consistency proofs, exhaustive tests, CI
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
- BLOCKED: needs Keshav – faculty acceptance of the topic — whole paper track
- BLOCKED: needs Keshav – confirm target venue — Target venue line above

## Run log
- 2026-12-03 (research run): Created Python package `leaktrace` with an RFC 9162 Merkle log (`src/leaktrace/merkle.py`): leaf/node hashing with domain separation, recursive proof generation, iterative verifiers from RFC 9162 §2.1.3.2/§2.1.4.2 implemented independently. 27 tests: exhaustive inclusion + consistency agreement for every size up to 40, tamper/forgery and history-rewrite rejection, bad-parameter handling. Added CI (Python 3.10/3.12/3.13). Skills: engineering:testing-strategy. Next: signed receipts. Blockers: venue + faculty acceptance.
