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

## 2a. The same flow with the `leaktrace` command
`pip install -e .` puts a `leaktrace` command on the PATH. Tokens come from the environment,
never from flags. Continue in terminal 2 after section 2 (server running with `--k 1`):
```bash
export LEAKTRACE_ADMIN_TOKEN=<token from terminal 1>
S=http://127.0.0.1:8750
leaktrace release --server $S --doc DOC-A --account 1 --out receipt.json   # -> {"log_index": N}
leaktrace cosign  --server $S --keys wkeys --name w2 --register            # a witness checks the log grew and cosigns
leaktrace trust   --server $S --out trust.json                             # pin the public keys once
leaktrace request --server $S --index N --out request.json                 # N from the release line
leaktrace verify  --trust trust.json --request request.json --k 1          # VALID ... (exit 0)
```
Things that must fail (each prints INVALID or REFUSED and exits 1):
```bash
leaktrace verify --trust trust.json --request request.json --k 2           # quorum of 2 not met
sed -i 's/"DOC-A"/"DOC-B"/' request.json && leaktrace verify --trust trust.json --request request.json --k 1
                                                                           # receipt signature does not verify
leaktrace trust --server http://127.0.0.1:9999 --out trust.json            # another server: refused (or no connection)
```
A person opens a file their role allows (every open is a signed, logged release):
```bash
export LEAKTRACE_TOKEN=$(curl -s -X POST -H "Authorization: Bearer $LEAKTRACE_ADMIN_TOKEN" $S/accounts/1/token | python -c "import json,sys;print(json.load(sys.stdin)['token'])")
leaktrace open --server $S --doc DOC-A --out alice.txt                     # alice.txt + alice.txt.receipt.json
```
LeakWatch public scan: `leaktrace scan --server $S --urls urls.txt` (one https URL per line).
`verify` needs no server: it checks the receipt signature, the k-of-n witnessed head, the index
and the inclusion proof against `trust.json`, so a server that later swaps its keys fails it.
The witness keeps its last cosigned head in `wkeys/w2.head.json` and refuses a rollback or a
second root for the same size on the next run.

## 2b. Role-based file sharing
```bash
python -c "import json;print(json.dumps({'doc_id':'DOC-F','title':'Finance plan','text':open('doc.txt').read(),'roles':['finance']}))" > fin.json
curl -s -H "$H" -d @fin.json $S/documents
TA=$(curl -s -H "$H" -X POST $S/accounts/1/token | python -c "import json,sys;print(json.load(sys.stdin)['token'])")   # Alice, finance
TB=$(curl -s -H "$H" -X POST $S/accounts/2/token | python -c "import json,sys;print(json.load(sys.stdin)['token'])")   # Bob, no role
curl -s -H "Authorization: Bearer $TA" $S/files                    # lists DOC-F
curl -s -H "Authorization: Bearer $TA" $S/files/DOC-F | head -c 200; echo   # 200, file + signed receipt
curl -s -H "Authorization: Bearer $TB" $S/files/DOC-F               # 403: your role may not open this document
curl -s -H "$H" -d '{"role":"finance"}' $S/accounts/2/role          # give Bob the finance role
curl -s -H "Authorization: Bearer $TB" $S/files                    # now lists DOC-F
```
Bob's timeline now shows the refusal, the role change and anything he opens.

## 2c. SOC side
```bash
SAM=$(curl -s -H "$H" -d '{"name":"Sam","role":"soc"}' $S/accounts | python -c "import json,sys;print(json.load(sys.stdin)['account_id'])")
TS=$(curl -s -H "$H" -X POST $S/accounts/$SAM/token | python -c "import json,sys;print(json.load(sys.stdin)['token'])")
curl -s -H "Authorization: Bearer $TS" $S/soc/alerts | python -m json.tool     # Bob's refused access, findings
curl -s -H "Authorization: Bearer $TS" $S/soc/accounts/2/timeline | python -m json.tool
curl -s -H "Authorization: Bearer $TS" $S/soc/integrity                        # {"log_ok": true, ...}
curl -s -H "Authorization: Bearer $TS" -d '{"name":"Eve"}' $S/accounts           # 401: SOC cannot administer
curl -s -H "$H" $S/soc/alerts                                                  # 403: admin key is not a SOC key
curl -s -H "$H" $S/accounts/$SAM/timeline | python -m json.tool                # Sam's own lookups are logged
```

## 3. Device agent on a "laptop" (terminal 3)
```bash
curl -s -H "$H" -d '{"account_id":2,"label":"bob-laptop"}' $S/devices     # copy "token"
export LEAKTRACE_DEVICE_TOKEN=<token>
mkdir -p ~/OneDrive && cp bob_copy.txt ~/OneDrive/notes.txt
python -m leaktrace.agent --server http://127.0.0.1:8750 --outbox queue.jsonl --root ~/OneDrive --once --run-on-battery
```
Expected: `{"read": 1, ..., "findings": 1}`. The agent reads PDF, Word, PowerPoint, Excel, Access,
OpenDocument, RTF, HTML and text files, whatever their name says; `unreadable` counts the ones it could not
open (password-protected, damaged, `.xlsb`). Try it: register a Word file in the console, save it as PDF into
the watched folder, and run the command again.

What is recognised, and what is not:

| Copy | Recognised? |
|---|---|
| Same content saved in another of these formats | yes, including the old `.doc`, `.ppt`, `.xls` and `.mdb` |
| Table with columns removed or moved, or rows sorted | yes, when at least two columns are left: 0.94 to 1.00 on the test table, 0.5 is needed |
| Table with dates or numbers written another way (29/03/2026, 1,234.50) | weaker: 0.67 on the test table |
| One column of a table alone | no |
| Table in an old PowerPoint file (`.ppt`) with columns changed | no: the file does not say which cells share a row |
| Scanned pages, photos, screenshots, text drawn as shapes, numbers inside charts | no, there is no OCR |
| Password-protected files, archives, `.xlsb`, PowerPoint 95 and older | no; the console and the log say why |
| Word 95 files in a non-Western alphabet | no, and there is no warning |

A match is a lead, not proof. A different table can match too when only common columns are left: customer and
item alone matched another order list of 300 rows about the same customers (0.83).

The test-only mark goes into plain text files only. Office and PDF files are handed out byte for byte, so
opening one is logged but a copy of it cannot be tied to a person.

Run it as a low-priority background service (Linux systemd user unit / macOS launchd agent).
The token goes in its own owner-only file, never in the unit; use absolute paths:
```bash
umask 077; echo "$LEAKTRACE_DEVICE_TOKEN" > ~/.leaktrace-token
python -m leaktrace.agent --server https://lt.example.org --token-file ~/.leaktrace-token \
  --outbox ~/.leaktrace-queue.jsonl --print-service systemd > ~/.config/systemd/user/leaktrace-agent.service
systemctl --user daemon-reload && systemctl --user enable --now leaktrace-agent   # Nice=19, idle I/O, CPUQuota=5%
# macOS: --print-service launchd > ~/Library/LaunchAgents/org.leaktrace.agent.plist
#        launchctl load ~/Library/LaunchAgents/org.leaktrace.agent.plist        # Nice 19, LowPriorityIO
```
Windows: scheduled task, see WINDOWS.md. On battery the agent skips its cycle (Windows, macOS
via `pmset`, Linux via sysfs).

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

## 6. Web console
Open http://127.0.0.1:8750/ (or run `leaktrace start` instead of section 1) and sign in with the admin token:
- add a person and a document, release it, save the receipt;
- upload that receipt under "Verify a receipt": signature and log pass, the witness line passes after `leaktrace cosign`;
- "New token" for a person, sign out, sign in with it: only the files of that role are listed; report a copy;
- sign in with a `soc` person's token: the report and refusals are alerts; add a case note.

## 7. Renewal, anchoring and the inventory
```bash
python scripts/integration_experiment.py             # must end "ALL PASS"
```

## What this does NOT show
- The test-only mark is made by the server, so the organisation could plant it. It is gone after retyping, OCR or stripping invisible characters. It is not the paper's design and not evidence.
- A copy on someone's device shows the file was there, not that they leaked it.
- The agent cannot see browser uploads, WhatsApp or other encrypted apps, and runs only on organisation-managed devices after employees are told (docs/paper/LEGAL_NOTES.md §2.1).
