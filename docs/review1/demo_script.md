# Live demo script (about 4 minutes)

Before the review: `pip install -e ".[dev]"` on the demo laptop, run `pytest -q` once (all pass; tests that need PostgreSQL, MongoDB, Tesseract or a C compiler are skipped where these are missing), and keep a recording of the demo as a backup in case the projector laptop fails.

1. `pytest -q` → all passed (1516 test runs with everything installed). *Every acceptance criterion of Sprint 1 has a test. The post-quantum code is also checked against NIST's official ML-KEM, ML-DSA and SLH-DSA test vectors.*
2. `python -m leaktrace.demo --out out/`, then walk through the seven steps:
   - [3] receipt at a log index. *The release is now public evidence.*
   - [4] tree head cosigned by 2 of 3 witnesses. *One witness is offline and it still works; the quorum is 2.*
   - [5] key released **wrapped to Alice** with ML-KEM-1024; she unwraps it and the document decrypts. Someone else holding the wrapped key cannot open it (refusal 1).
   - [6] eight more refusals, each with its reason. *Forged receipt, edited receipt, too few witnesses, a validly signed receipt that was never logged, a logged release Alice never signed, delivery to a key Alice did not name, a rolled-back log, a forked log.*
   - [7] ECDAT scans our own code and finds no quantum-vulnerable algorithm. *Every signature is ML-DSA-87 and every released key is wrapped with ML-KEM-1024 (renewal uses SLH-DSA-SHA2-256s). Before 20 Dec it flagged our Ed25519 placeholder; that is how we knew what to replace.*
     *The scan also lists SHA-1 as broken in `renewal.py`: that entry exists so the renewal planner can recognise and re-hash old evidence that used SHA-1. LeakTrace never creates new evidence with it.*
3. `python -m ecdat tests/fixtures/ecdat_seeded -o cbom.json --sign` → 17 findings, 10 algorithms, 3 quantum-vulnerable. Open `cbom.json` to show one component with its occurrences.
4. Likely panel questions: *Why not a blockchain?* (architecture §3: logarithmic proofs, no consensus cost, witnesses stop forks). *Is it post-quantum now?* (Yes for signatures and key wrapping since 20 Dec: ML-DSA-87 and ML-KEM-1024. The security proof is still open.) *How accurate is ECDAT?* (On CBOMkit's own tests it found 169 of 409 items at first sight, CBOMkit 388; now 335 after we added rules with those files in view. Neither is an accuracy figure for unseen code: that needs code labelled by somebody else.)
5. If there is time, open the console (`leaktrace start`): Overview, Evidence timeline, Attribution graph, Cryptographic inventory, Audit. *Every line is a stored record, and "verified" is a check made while the page loads.*
