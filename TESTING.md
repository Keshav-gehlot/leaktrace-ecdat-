# How Keshav tests it

To try the built programs (exe, apk) without Python, use docs/INSTALL.md instead of this page.

Everything here runs on one laptop. Use three terminals. Python 3.10+.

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
Nobody is recorded before the privacy notice exists and they agreed to it (docs/PRIVACY.md):
```bash
curl -s -H "$H" -d '{"organisation":"Example Org","contact":"privacy@example.org"}' $S/privacy/policy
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
leaktrace open --server $S --doc DOC-F --out alice.txt                     # REFUSED: the privacy notice has to be answered first
leaktrace notice --server $S                                               # read it
leaktrace notice --server $S --answer agreed                               # or: declined, withdrawn
leaktrace open --server $S --doc DOC-F --out alice.txt                     # alice.txt + alice.txt.receipt.json
leaktrace keys --server $S --keys alicekeys                                # her own signing and delivery keys, enrolled once
leaktrace open --server $S --doc DOC-F --out alice.txt --keys alicekeys    # signed by her too; the copy comes encrypted
```
Only the last form is evidence about Alice. Compare the key ID it prints with her in person once: the server
could otherwise enrol a key of its own under her name. (DOC-F is made in section 2b; do that first.)

Hand in copies seen elsewhere, one file or a whole export folder:
```bash
leaktrace report --server $S --source "mail DLP export" exports/           # .eml, .msg, .zip and every readable file type
```
Public web pages once from this computer: `leaktrace scan --server $S --urls urls.txt` (one https URL per line; `--follow 20` also follows links on each site). On a schedule: section 4.
`verify` needs no server: it checks the receipt signature, the k-of-n witnessed head, the index
and the inclusion proof against `trust.json`, so a server that later swaps its keys fails it.
The witness keeps its state in `wkeys/w2.state.json`: the log key it pinned on its first run, the
last head it cosigned, and any two conflicting heads it caught. It refuses a changed log key, a
rollback, or a second root for the same size (and keeps both signed heads as evidence).

### Encrypted key files
By default the server's and witness's keys are plain owner-only files. To encrypt them, stop the
server, then set a passphrase (12 characters or more) and convert the folder once:
```bash
read -rs LEAKTRACE_KEY_PASSPHRASE && export LEAKTRACE_KEY_PASSPHRASE       # typed, not in shell history
leaktrace protect-keys --keys leaktrace-keys                               # encrypted: distributor, log, master
leaktrace serve --db leaktrace.db --k 1                                    # same keys, same database
```
Starting without the passphrase, or with a wrong one, must stop with a message and must not create
new keys. **Keep the passphrase safe:** without it the stored files cannot be decrypted and the
server cannot sign as itself again. Use one passphrase per key folder. Copies of the old plain key
files in backups stay readable, so delete those yourself.

## 2b. Role-based file sharing
```bash
python -c "import json;print(json.dumps({'doc_id':'DOC-F','title':'Finance plan','text':open('doc.txt').read(),'roles':['finance']}))" > fin.json
curl -s -H "$H" -d @fin.json $S/documents
TA=$(curl -s -H "$H" -X POST $S/accounts/1/token | python -c "import json,sys;print(json.load(sys.stdin)['token'])")   # Alice, finance
TB=$(curl -s -H "$H" -X POST $S/accounts/2/token | python -c "import json,sys;print(json.load(sys.stdin)['token'])")   # Bob, no role
LEAKTRACE_TOKEN=$TA leaktrace notice --server $S --answer agreed; LEAKTRACE_TOKEN=$TB leaktrace notice --server $S --answer agreed
curl -s -H "Authorization: Bearer $TA" $S/files                    # lists DOC-F
curl -s -H "Authorization: Bearer $TA" $S/files/DOC-F | head -c 200; echo   # 200, file + signed receipt
curl -s -H "Authorization: Bearer $TB" $S/files/DOC-F               # 403: this document is not shared with you
curl -s -H "$H" -d '{"role":"finance"}' $S/accounts/2/role          # give Bob the finance role
curl -s -H "Authorization: Bearer $TB" $S/files                    # now lists DOC-F
```
Bob's timeline now shows the refusal, the role change and anything he opens.

Until a time, and through a group:
```bash
END=$(python -c "import time;print(int(time.time())+60)")
curl -s -H "$H" -d "{\"kind\":\"person\",\"who\":\"2\",\"ends\":$END}" $S/documents/DOC-F/access    # Bob, for one minute
GID=$(curl -s -H "$H" -d '{"name":"Audit team"}' $S/groups | python -c "import json,sys;print(json.load(sys.stdin)['group_id'])")
curl -s -H "$H" -d '{"account_id":2}' $S/groups/$GID/members
curl -s -H "$H" -d "{\"kind\":\"group\",\"who\":\"$GID\"}" $S/documents/DOC-F/access
curl -s -H "$H" $S/documents/DOC-F/access                          # who may open it, and until when
```

**Key request in the console:** let a witness run (`leaktrace cosign --server $S --keys w1 --name w1 --register --every 10`), sign in as
Alice, open **Key requests**, make keys, ask for DOC-F. The request waits, then turns "Ready"; **Get the key and open** saves the document.
Stop the witness and ask again: the request stays "Waiting for the witnesses".

**Work accounts:** need a Google client or a mail server, see [docs/SERVICES.md](docs/SERVICES.md#google-mail-and-drive-accounts). To see a finding,
connect your own work account, send a registered document to an address outside your domains, and press **Look now**.

## 2c. SOC side
```bash
SAM=$(curl -s -H "$H" -d '{"name":"Sam","role":"soc"}' $S/accounts | python -c "import json,sys;print(json.load(sys.stdin)['account_id'])")
TS=$(curl -s -H "$H" -X POST $S/accounts/$SAM/token | python -c "import json,sys;print(json.load(sys.stdin)['token'])")
LEAKTRACE_TOKEN=$TS leaktrace notice --server $S --answer agreed
curl -s -H "Authorization: Bearer $TS" $S/soc/alerts | python -m json.tool     # Bob's refused access, findings
curl -s -H "Authorization: Bearer $TS" $S/soc/accounts/2/timeline | python -m json.tool
curl -s -H "Authorization: Bearer $TS" $S/soc/integrity                        # {"log_ok": true, ...}
curl -s -H "Authorization: Bearer $TS" -d '{"name":"Eve"}' $S/accounts           # 401: SOC cannot administer
curl -s -H "$H" $S/soc/alerts                                                  # 403: admin key is not a SOC key
curl -s -H "$H" $S/accounts/$SAM/timeline | python -m json.tool                # Sam's own lookups are logged
```
Alerts can also be sent to a chat or incident webhook: set `LEAKTRACE_ALERT_URL=https://...` before starting the
server. The message names the document ID and the alert number, never a person, file or place.

## 3. Device agent on a "laptop" (terminal 3)
```bash
curl -s -H "$H" -d '{"account_id":2,"label":"bob-laptop"}' $S/devices     # copy "token"
export LEAKTRACE_DEVICE_TOKEN=<token>
LEAKTRACE_TOKEN=$LEAKTRACE_DEVICE_TOKEN leaktrace notice --server http://127.0.0.1:8750 --answer agreed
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
| Photos, screenshots (PNG, JPEG) and scanned PDFs | only when handed in on the server or found by the public scan, and only with Tesseract installed there; on the test page 0.99, blurred and tilted 0.85, at 60 dots per inch 0.69. Never on people's devices |
| HEIC and WebP pictures, text drawn as shapes, numbers inside charts | no |
| Files in a saved mail (`.eml`, `.msg`) or a zip | only when handed in or found on a public page; the device app does not open them |
| Password-protected files, other archives, `.xlsb`, PowerPoint 95 and older | no; the console and the log say why |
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
leaktrace scan --urls urls.txt --server http://127.0.0.1:8750
```
Expected: `{"urls": 1, "findings": 0, "not_read": 0}` (example.org does not hold the document).

On a schedule: console, **Evidence Management**, **Public web**, or
```bash
curl -s -H "$H" -d '{"kind":"site","address":"https://example.org","pages":10,"hours":24,"terms_checked":true}' $S/web
curl -s -H "$H" $S/web      # the list, each last visit with the reasons for pages that were not read, and pages that hold a copy now
```
The first visit starts at once. To see a finding, put a page with the text of a registered document on a public https site of
your own (for example GitHub Pages) and add its address.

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
- sign in with a `soc` person's token: the report and refusals are alerts; add a case note;
- "Privacy notice" (admin) sets who is responsible and how long data is kept; a person sees the notice at sign-in,
  and "See my data" and requests under their files; "Requests" (admin) shows what is due;
- "Evidence renewal" (admin): enter a date for each algorithm, then renew the receipts that end within the margin.
  The end dates of NIST IR 8547 can be taken over with one button; whether they fit your organisation is your decision.

## 6a. LeakTrace mail
Give two people a token each (section 2b) and use the second person's token here:
```bash
export LEAKTRACE_TOKEN=...                                   # a person's token, not the admin's
leaktrace mail --server $S --people                          # the address book
leaktrace mail --server $S --to alice@leaktrace.internal --subject "Figures" --text "Here they are" --file figures.csv
leaktrace mail --server $S                                   # the inbox; --read ID --save FOLDER gets the files
```
Expected: a protected document sent to somebody whose role does not include it is refused with the reason, and the try is on
the sender's timeline. Saving a protected file makes a signed receipt. Addresses work only inside this server.

## 6b. The four workspaces
Sign in as administrator or with a `soc` person's token: **Evidence Timeline**, **Attribution Graph**, **Cryptographic
Inventory**, **Audit Workspace**.
- New events are "Pending" until the witnesses signed (`leaktrace cosign`, section 2a), then "Verified".
- Click an event, a node or an algorithm: the panel names the log entry it comes from and links to what belongs to it.
- **Audit Workspace**, **Checks**, **Check the whole log**: tests every record; the result is itself an entry in the log.
- To see a failure, change a value in a *copy* of the database with any SQLite program and start a server on the copy.

## 6c. ECDAT on programs and images
```bash
python -m ecdat PROGRAM_OR_FOLDER -o cbom.json               # .exe, .dll, ELF, .jar, .apk, certificates, source code
docker save IMAGE -o image.tar && python -m ecdat image.tar  # a container image
```
"contains" means the algorithm's code or tables are inside, not that the program uses it.

## 6d. The letter mark (research prototype, not in the product)
```bash
python scripts/lettermark_experiment.py --runs 4             # about 15 seconds; needs numpy, pillow, opencv-python-headless
```
Made-up text and simulated recipients: two leakers who mix their copies are named, a copy without its character spacing
names nobody. It is a test result, never a finding about a person.

## 6e. Only look, sealed, personal copies, rewritten text
Steps for the first three: docs/INSTALL.md, sections 8, 12 and 13. What to look for:
- **Only look:** no **Save** button, the person's name and a code across every page, and nothing opens after the end date. Take a screenshot in the browser and hand it in: the
  Evidence Timeline names the look it was taken at. In the desktop app on Windows and on the phone the screenshot is empty or refused.
- **Sealed document:** without a running witness the key request stays "waiting"; opening it directly is refused.
- **Documents in the app, on a computer and a phone:** a file opens with keys made on that device; with a changed witness key it is refused.
- **Receipts in the app:** every opened document is listed as "In the log". Now stop the server, put back an older copy of its database and start it: at the next check
  the app shows "What is wrong with the server" in red and opens nothing until you choose that the administrator has explained it.
- **My keys:** save a backup on one device, bring it to another: sealed mail sent before opens there too. A wrong passphrase brings nothing.
- **Notifications:** send the person a message; within one check the computer or phone says "New mail in LeakTrace", without a name or subject.
- **See my data, Ask the organisation:** the request appears in the console under Privacy, and its answer in the app.
- **Phone code on a computer:** with a JDK installed, `LEAKTRACE_TEST_BC=bcprov-jdk18on-1.83.jar pytest tests/test_phone_crypto.py` (the jar is on Maven Central).
- **Sealed only:** adding a document in the console is refused, `leaktrace add --sealed` works.
- **Sealed mail:** the administrator's copy of the database holds no readable text of it.
- **Personal copy:** two people get different wordings; comparing one person's copy fits that person only. Copy the text into a new file first: it still fits.
  Mix two copies of a document with 111 places or more sentence by sentence: both people are named together. Now compare any other file: "not compared". With real people: docs/PERSONAL_TEST.md.
  The proof: `python scripts/personal_proof.py` (needs Coq for its first part).
- **Rewritten text:** hand in a rewrite of a document of 150 words or more, or a translation with its names and numbers. A hint appears in the Evidence Timeline, no finding.
- **Link for people without an account:** open it in a private window, hand in a copy, and see the finding about a minute later. The page itself never says whether it matched.

## 6f. A database changed from outside
```bash
python scripts/dba_check.py "postgresql://user@localhost:5432/postgres"
```
It makes a test database of its own, changes 24 things behind the server's back, one after the other, and says who notices. No line may say "nobody".
On SQLite by hand: change a person's `role` in `leaktrace.db` with any database program, then run `leaktrace records`. It names the row, and the person's files stay closed.

## 6g. Evidence package and witnesses that compare notes
```bash
leaktrace trust --server $S
leaktrace package --server $S --finding N              # administrator's or security team's token; or: --doc DOC-A
leaktrace verify --package finding-N.ltp --k 1         # stop the server first, if you like: it is not needed
mkdir shared && leaktrace cosign --server $S --keys w1 --name w1 --share shared --compare shared
```
Change one letter in the package's `entries.jsonl` and check again: point 1 fails, and point 3 names the entry even if the list of parts is made to fit.

## 7. Renewal, anchoring and the inventory
```bash
python scripts/integration_experiment.py             # must end "ALL PASS"
```

## What this does NOT show
- The test-only mark is made by the server, so the organisation could plant it. It is gone after retyping, OCR or stripping invisible characters. It is not the paper's design and not evidence.
- A copy on someone's device shows the file was there, not that they leaked it.
- The agent cannot see browser uploads, WhatsApp or other encrypted apps, and runs only on organisation-managed devices after employees are told (docs/paper/LEGAL_NOTES.md §2.1).
