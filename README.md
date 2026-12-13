# LeakTrace + ECDAT

Research project. See [docs/PROJECT_BRIEF.md](docs/PROJECT_BRIEF.md) for the plan, dates and status.

## Code (research prototype)

```bash
pip install -e ".[dev]"
pytest -q
```

- `src/leaktrace/merkle.py`: append-only Merkle log with RFC 9162 inclusion and consistency proofs.
- `src/leaktrace/witness.py`: signed tree heads and k-of-n witness cosigning. A witness cosigns a head only after checking the operator signature and a consistency proof from the last head it cosigned, so it refuses rollbacks and forks and keeps two different roots for one size as equivocation evidence; `verify_witnessed` needs k distinct known witnesses. Gossip, availability and recovery are not built yet.
- `src/leaktrace/receipts.py`: per-session signed release receipts (document ID, session ID, time, log index), appended to the log and checked with `verify_logged` (signature + inclusion proof). Ed25519 is a classical placeholder behind a signer interface until ML-DSA-65 lands; it is not post-quantum.
