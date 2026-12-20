# Verification record, 20 Dec 2026

Written by the drafting session (Claude Code). It is not a review: it records what a program checked and how each check can fail. Nothing here was checked by a person outside the project.

| Claim | Checked against | How the check can fail | Result |
|---|---|---|---|
| ML-KEM-768/1024 key generation matches FIPS 203 | NIST ACVP keyGen vectors, vsId 42 (`tests/fixtures/acvp/pq_vectors.json`, source URLs and SHA-256 inside; `scripts/fetch_acvp.py`) | any byte of ek or dk differs | 25/25 per set |
| ML-DSA-65/87 key generation matches FIPS 204 | NIST ACVP keyGen vectors, vsId 42 | any byte of pk differs | 25/25 per set |
| ML-DSA-65/87 verification matches FIPS 204 | NIST ACVP sigVer vectors (valid and modified cases both present) | a verdict differs from `testPassed` | 15/15 per set |
| Wrap applies the FIPS 203 encapsulation-key check | NIST ACVP encapDecap key-check vectors | a malformed key is accepted or a valid one refused | 10/10 per set |
| SLH-DSA-SHA2-128s/192s/256s (library `slh-dsa` 0.2.5) matches FIPS 205 | NIST ACVP SLH-DSA keyGen, sigVer (external, pure, with context) and deterministic sigGen vectors (`tests/fixtures/acvp/slh_vectors.json`, sources and SHA-256 inside) | a public key, verdict or signature differs | keyGen 10/10, sigVer 14/14, sigGen 3/3 per set |
| Renewal soundness checker | `tests/test_renewal.py` (20 tests) | a planted planner or verifier fault leaves the suite green | 12/12 planted faults caught |
| HKDF-SHA-256 is RFC 5869 | RFC 5869 test case 1 OKM, computed by the library and by an independent stdlib implementation | OKM differs | pass |
| Key wrap binds parameter set, KEM ciphertext and receipt body | `tests/test_pqcore.py` (5 tamper cases, relabelled set, unknown set, KEK binding) | unwrap succeeds on a changed field | pass |
| No quantum-vulnerable algorithm left in LeakTrace | ECDAT self-scan (`test_no_classical_signature_left_in_leaktrace`, demo step 7) | a rule with `quantum=True` matches LeakTrace's source | pass; ECDAT's rules are a seeded regression set, not a complete scanner |
| The tests have power | 9 planted faults in pqcore (plus 22 earlier in receipts, witness, gate, ECDAT) | a planted fault leaves the suite green | 31/31 caught; 2 further pqcore changes were behaviour-neutral and are not counted |
| All counts in docs/review1 and the deck | `scripts/review1_testcases.py` (JUnit XML of the run at the commit named in test_cases.md); demo output in `docs/review1/ui/demo_output.txt` | prose disagrees with the generated file | checked by hand on 20 Dec 2026; no program gate |

Not claimed: the security of the `cryptography`/OpenSSL implementations (not audited by the team); any proof of forward non-frameability; that category 5 is necessary (the choice of ML-DSA-87 / ML-KEM-1024 / SLH-DSA-SHA2-256s is Keshav's decision of 20 Dec 2026, not a result).
