# How Keshav tests it

Everything runs on one laptop. Use three terminals. Python 3.10+.

## 0. Install and run the automatic tests
```bash
git clone https://github.com/Keshav-gehlot/leaktrace-ecdat- && cd leaktrace-ecdat-
python -m venv .venv && . .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pytest -q                                            # all tests should pass
python -m leaktrace.demo                             # Review 1 demo: receipt → log → witnesses → key release
```

## 1. Start the central server (terminal 1)
```bash
export LEAKTRACE_ADMIN_TOKEN=$(python -c "import secrets;print(secrets.token_urlsafe(24))")
export LEAKTRACE_TESTMARK_KEY=test-only-key          # enables the TEST-ONLY leaker mark
echo $LEAKTRACE_ADMIN_TOKEN                          # copy it to the other terminals
python -m leaktrace.central --db leaktrace.db --k 1
```
PostgreSQL instead of SQLite: `pip install -e ".[postgres]"` and `--db postgresql://user@host/dbname`.

## 2. Set up people, a document and a witness (terminal 2)
```bash
export LEAKTRACE_ADMIN_TOKEN=<token from terminal 1>
S=http://127.0.0.1:8750; H="Authorization: Bearer $LEAKTRACE_ADMIN_TOKEN"
curl -s -H "$H" -d '{"name":"Alice","role":"finance"}' $S/accounts         # -> account_id 1
curl -s -H "$H" -d '{"name":"Bob"}' $S/accounts                             # -> account_id 2
python - <<'PY' > doc.txt
import random; r=random.Random(1); print(" ".join("".join(r.choice(["ka","ri","to","men","sa","lo"]) for _ in range(3)) for _ in range(400)))
PY
python -c "import json;print(json.dumps({'doc_id':'DOC-A','title':'Q4 budget','text':open('doc.txt').read()}))" > doc.json
curl -s -H "$H" -d @doc.json $S/documents
```
Release one copy per person (with `text`, each copy carries the test-only mark):
```bash
python -c "import json;print(json.dumps({'doc_id':'DOC-A','account_id':2,'session_id':'s-bob','text':open('doc.txt').read()}))" > rel.json
curl -s -H "$H" -d @rel.json $S/releases | python -c "import json,sys;open('bob_copy.txt','w').write(json.load(sys.stdin)['marked_text'])"
```
Witness cosigning (one witness, matches `--k 1`), then the key-release check:
```bash
python - <<'PY'
import os
from leaktrace.agent import _http
from leaktrace.central import cosign_remote
from leaktrace.pqcore import MLDSASigner
from leaktrace.witness import Witness
S, T = "http://127.0.0.1:8750", os.environ["LEAKTRACE_ADMIN_TOKEN"]
http = lambda m, p, b: _http(S, T, m, p, b)
w = MLDSASigner(seed=b"w" * 32)
http("POST", "/witnesses", {"alg": w.alg, "public_key": w.public_key().hex(), "label": "w1"})
witness = Witness(w, bytes.fromhex(http("GET", "/log/key", None)["public_key"]))
print(cosign_remote(S, witness, http))                       # {'accepted': True}
rel = [e for e in http("GET", "/accounts/2/timeline", None) if e["kind"] == "document.released"][0]
req = http("GET", f"/releases/{rel['log_index']}/request", None)
print("gate inputs ready: receipt, head of size", req["sth"]["tree_size"], "with", len(req["cosignatures"]), "cosignature(s)")
PY
```
(The full witness → gate flow runs in `tests/test_central.py::test_full_flow_receipt_witnesses_gate_over_http`.)

## 3. Device agent on a "laptop" (terminal 3)
```bash
curl -s -H "$H" -d '{"account_id":2,"label":"bob-laptop"}' $S/devices     # copy "token"
export LEAKTRACE_DEVICE_TOKEN=<token>
mkdir -p ~/OneDrive && cp bob_copy.txt ~/OneDrive/notes.txt
python -m leaktrace.agent --server http://127.0.0.1:8750 --outbox queue.jsonl --root ~/OneDrive --once --run-on-battery
```
Expected: `{"read": 1, ..., "findings": 1}`.

## 4. Public scan
```bash
echo "https://example.org/" > urls.txt
python -m leaktrace.leakwatch scan --urls urls.txt --server http://127.0.0.1:8750
```
Expected: `{"urls": 1, "findings": 0}` (example.org does not hold the document).

## 5. Who leaked it? (test-only)
```bash
python -c "import json;t=open('bob_copy.txt').read().split(' ');print(json.dumps({'doc_id':'DOC-A','text':' '.join(t[100:200])}))" > leak.json
curl -s -H "$H" -d @leak.json $S/identify        # -> {"accounts": [2], "method": "test-only mark, not evidence"}
curl -s -H "$H" $S/accounts/2/timeline | python -m json.tool
```
Bob's timeline shows: account created, document released (signed receipt), device enrolled, copy found on his OneDrive, copy identified by the test-only mark.

## What this does NOT show
- The test-only mark is made by the server, so the organisation could plant it. It is gone after retyping, OCR or stripping invisible characters. It is not the paper's design and not evidence.
- A copy on someone's device shows the file was there, not that they leaked it.
- The agent cannot see browser uploads, WhatsApp or other encrypted apps, and runs only on organisation-managed devices after employees are told (docs/paper/LEGAL_NOTES.md §2.1).
