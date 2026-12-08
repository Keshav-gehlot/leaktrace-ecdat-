# LeakTrace + ECDAT

Research project. See [docs/PROJECT_BRIEF.md](docs/PROJECT_BRIEF.md) for the plan, dates and status.

## Code (research prototype)

```bash
pip install -e ".[dev]"
pytest -q
```

- `src/leaktrace/merkle.py`: append-only Merkle log with RFC 9162 inclusion and consistency proofs.
- `src/leaktrace/receipts.py`: per-session signed release receipts (document ID, session ID, time, log index), appended to the log and checked with `verify_logged` (signature + inclusion proof). Ed25519 is a classical placeholder behind a signer interface until ML-DSA-65 lands; it is not post-quantum.
