# LeakTrace + ECDAT

Research project. See [docs/PROJECT_BRIEF.md](docs/PROJECT_BRIEF.md) for the plan, dates and status.

## Code (research prototype)

```bash
pip install -e ".[dev]"
pytest -q
python -m leaktrace.demo --out out/      # Review 1 end-to-end demo
python -m ecdat <dir> -o cbom.json --sign  # ECDAT scan of any source tree
```

- `src/leaktrace/merkle.py`: append-only Merkle log with RFC 9162 inclusion and consistency proofs.
- `src/leaktrace/witness.py`: signed tree heads and k-of-n witness cosigning. A witness cosigns a head only after checking the operator signature and a consistency proof from the last head it cosigned, so it refuses rollbacks and forks and keeps two different roots for one size as equivocation evidence; `verify_witnessed` needs k distinct known witnesses. Gossip, availability and recovery are not built yet.
- `src/leaktrace/receipts.py`: per-session signed release receipts (document ID, session ID, time, log index), appended to the log and checked with `verify_logged` (signature + inclusion proof). Ed25519 is a classical placeholder behind a signer interface until ML-DSA-65 lands; it is not post-quantum.
- `src/leaktrace/gate.py`: key-release gate. Hands out a document key only if the receipt signature verifies, the document is known, the tree head is witnessed by k of n, the receipt index is inside that tree and the inclusion proof places this receipt there. Each refusal names the failed check. Keys are not yet wrapped to the recipient (ML-KEM-768 comes with pqcore).
- `src/leaktrace/leakwatch.py`: LeakWatch, the leak-monitoring part of LeakTrace. Finds copies of released documents in text (winnowed character k-grams; survives reformatting, excerpts and light retyping), crawls public https pages only with robots.txt honoured and no login, and writes each found copy's hash, source and time into the log before any accusation. Encrypted chats and personal mail are out of scope (docs/paper/LEGAL_NOTES.md §2.1).
- `src/leaktrace/agent.py`: LeakWatch device agent for organisation-managed laptops and desktops. Watches cloud-sync folders (which upload automatically), Downloads and Desktop for copies of protected documents using fingerprints only. Low power: reads only changed files, skips cycles on battery, lowest CPU priority, sleeps to stay under 5% of one core, writes only when it finds something. Cannot see browser uploads, chats or mail. Run: `python -m leaktrace.agent --prints prints.json --outbox findings.jsonl --once`.
- `src/leaktrace/central.py`: central server and database (SQLite). Person accounts, enrolled devices, documents, releases and findings; every change is also a Merkle-log entry, so an edited or deleted row is detected (`verify_log`). `GET /accounts/<id>/timeline` shows everything about one person. Device agents sync findings to it with `--server` and queue them while offline. Run: `LEAKTRACE_ADMIN_TOKEN=<long secret> python -m leaktrace.central --db leaktrace.db`. A finding on someone's device is evidence to weigh, not proof they leaked; naming a leaker needs the watermark decode (US-16).
- `src/leaktrace/demo.py`: the Review 1 demo: receipt → log → witnessed head → proof → key release → decrypt, six refused attacks, then an ECDAT scan of LeakTrace itself.
- `src/ecdat/`: ECDAT v0, a source-code scanner (Python, C/C++, Java, Go) that ignores comments and Python docstrings, classifies each algorithm as quantum-vulnerable, classically broken or ok, and writes a CycloneDX 1.6 CBOM (checked against the official schema in the tests) with a detached Ed25519 signature. The seeded test set in `tests/fixtures/ecdat_seeded` scores precision 1.0 and recall 1.0, but it was written alongside the rules, so it is a regression floor, not an evaluation; the comparison with IBM CBOMkit on independent code is still to do. Binaries and containers are not scanned yet. A file that names algorithms in code strings (such as ECDAT's own rule table) is reported too.
