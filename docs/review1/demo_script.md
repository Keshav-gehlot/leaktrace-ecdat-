# Live demo script (about 4 minutes)

Before the review: `pip install -e ".[dev]"` on the demo laptop, run `pytest -q` once (78 passed), and keep a recording of the demo as a backup in case the projector laptop fails.

1. `pytest -q` → "78 passed". *Every acceptance criterion has a test; we planted 22 bugs and the tests caught all 22.*
2. `python -m leaktrace.demo --out out/`, then walk through the seven steps:
   - [3] receipt at a log index. *The release is now public evidence.*
   - [4] tree head cosigned by 2 of 3 witnesses. *One witness is offline and it still works; the quorum is 2.*
   - [5] key released, document decrypts.
   - [6] six refusals, each with its reason. *Forged receipt, edited receipt, too few witnesses, a validly signed receipt that was never logged, a rolled-back log, a forked log.*
   - [7] ECDAT finds Ed25519 in our own code. *That is our placeholder; replacing it with ML-DSA-65 is Sprint 2.*
3. `python -m ecdat tests/fixtures/ecdat_seeded -o cbom.json --sign` → 17 findings, 10 algorithms, 3 quantum-vulnerable. Open `cbom.json` to show one component with its occurrences.
4. Likely panel questions: *Why not a blockchain?* (architecture §3: logarithmic proofs, no consensus cost, witnesses stop forks). *Is it post-quantum now?* (No: placeholder, flagged by our own scanner, Sprint 2.) *How accurate is ECDAT?* (Seeded set only so far; fair comparison with IBM CBOMkit in Sprint 2.)
