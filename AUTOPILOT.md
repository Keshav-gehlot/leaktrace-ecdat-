# AUTOPILOT – LeakTrace + ECDAT

"Evidence That Outlives Its Cryptography". LeakTrace and ECDAT (Enterprise Cryptographic Discovery and Analysis Tool) stay separable modules.

**Target venue:** IEEE Transactions on Information Forensics and Security (TIFS, Q1, rolling; IEEEtran journal, 10-pt double column; ≤13 pages first submission / ≤16 revised, all references included; abstract 150–250 words; single-anonymized review, no anonymisation; EDICS required) – rules in docs/paper/IEEE_AUTHOR_GUIDELINES.md (read 4 Dec 2026); alternative IEEE TDSC. Length: full ≤11 pages + condensed 7–8-page version (PAPER_LENGTH_PLAN.md).
**Readiness:** draft – Merkle log foundation only; no experiments, no paper text yet
**Novelty (candidate):** forward non-frameability – leak accusations stay sound after release-time public-key crypto is broken. See docs/NOVELTY.md (v2, includes external assessment)
**Working title:** Evidence That Outlives Its Cryptography: Forward-Non-Frameable Leak Attribution and Inventory-Driven Evidence Renewal
**Next milestone:** SRM Review I, 23–30 Jan 2027: working receipt → log → proof → key-release demo + one CBOM scan

## Queue
- [ ] DECIDED by Keshav (4 Dec 2026): option (ii), client-side embedding, is the primary architecture; distributor may be malicious at release. Option (i) rejected. Shamir escrow is NOT the fix (only possible optional layer for accusation-time opening, with verifiable shares, distributed generation, MPC accusation, limited disclosure)
- [ ] Choose the client-side embedding protocol (read Bianchi–Piva 2014, Bianchi–Piva–Shullani 2015, Charpentier 2011 in full) and show its release transcript keeps the fingerprint hidden after the legacy public-key break (lattice-based HE or information-theoretic hiding)
- [ ] Design the accusation-time opening protocol: commitments in the witnessed log, opening only after the leaked artefact is logged, only the needed codewords, and what happens if a guilty recipient refuses to open
- [ ] Rewrite the security games and proof plan for a distributor corrupted from the start (paper Section III draft done 4 Dec 2026; proof pending, needs adversarial review by an applied cryptographer)
- [x] Append-only Merkle log with RFC 9162 inclusion + consistency proofs, exhaustive tests, CI
- [ ] Novelty check: read in full Wathīqa (-02), Li et al. TIFS 2024, Bianchi–Piva 2014, Charpentier 2011, Kiayias 2015, Chen 2026; IACR ePrint/DBLP/IEEE Xplore citation chase; keep or drop the claim in docs/NOVELTY.md
- [ ] Write the bounded-compromise threat model (NOVELTY.md §5 W2) and witness quorum (n, k, f; 2k − n > f)
- [ ] Write the game-based definitions: assignment integrity, receipt integrity, attribution soundness; proof sketch
- [ ] Fix hash parameters for binding commitments (W1): pick and justify SHA-384/SHA3-384 or document the SHA-256 margin
- [ ] Pre-committed accusation: commit Tardos bias vector + threshold in the log before release; public score recomputation; tests that a tuned p/threshold is rejected
- [ ] Per-session signed receipts (document ID, session, time, log index) – Ed25519 placeholder behind an interface, swapped for ML-DSA-65 once pqcore lands
- [ ] pqcore: ML-KEM-768, ML-DSA-65, AES-256-GCM, HKDF-SHA-256 with test vectors traceable to FIPS 203/204 and RFC 5869 (liboqs/pqcrypto if they install)
- [ ] Signed tree heads + k-of-n witness cosigning (witness verifies consistency before signing)
- [ ] Key-release gate: refuse unless receipt signature, inclusion proof and k-of-n witnessed tree head all verify; negative tests per failure
- [ ] End-to-end demo script for SRM Review I (receipt → log → proof → key release)
- [ ] ECDAT scanner v0: source-tree scan with seeded ground truth, precision/recall
- [ ] ECDAT signed CycloneDX CBOM output; first scan against LeakTrace itself
- [ ] Receipt-bound watermarking with client-side embedding (Tardos + ECC; decoder can answer "inconclusive")
- [ ] SLH-DSA renewal records for long-lived evidence
- [ ] Temporal anchoring before renewal (W3): hash-chain anchoring of tree heads; tests that a post-break re-signed record without an earlier anchor is rejected
- [ ] ECDAT baseline: run IBM CBOMkit on the same seeded ground truth; asset-level precision/recall/F1
- [ ] Integration experiment: CBOM finds legacy dependency → affected evidence → renewal → independent verifier
- [ ] Paper skeleton (LaTeX) following docs/paper/SUBMISSION_CHECKLIST.md

## Blockers
- BLOCKED: needs Keshav – threat-model choice in docs/NOVELTY.md §3: (i) distributor trusted at release, or (ii) add post-quantum client-side embedding
- BLOCKED: needs Keshav – faculty acceptance of the topic — whole paper track

## Run log
- 2026-12-03 (on request): Folded in Keshav's external novelty assessment. NOVELTY.md v2 adds Wathīqa as the closest competitor, narrows the claim to the recipient-specific attribution chain, splits the property into three, and fixes W1–W5 (hash margin, bounded compromise, temporal anchoring, witness quorum, probabilistic attribution). PROJECT_BRIEF.md state corrected. 6 references added (checked). Next: full-text reading of the closest papers.
- 2026-12-03 (on request): Prior-art check on the LeakTrace novelty. Proof-gated key release (accountable decryption), ledger watermark commitments and non-frameable Tardos fingerprinting are all published, so the old gap was dropped. New candidate novelty: forward non-frameability (docs/NOVELTY.md); 12 references added. Skills: research-integrity principles. Next: full-text check of the 4 closest papers.
- 2026-12-03 (research run): Created Python package `leaktrace` with an RFC 9162 Merkle log (`src/leaktrace/merkle.py`): leaf/node hashing with domain separation, recursive proof generation, iterative verifiers from RFC 9162 §2.1.3.2/§2.1.4.2 implemented independently. 27 tests: exhaustive inclusion + consistency agreement for every size up to 40, tamper/forgery and history-rewrite rejection, bad-parameter handling. Added CI (Python 3.10/3.12/3.13). Skills: engineering:testing-strategy. Next: signed receipts. Blockers: venue + faculty acceptance.
