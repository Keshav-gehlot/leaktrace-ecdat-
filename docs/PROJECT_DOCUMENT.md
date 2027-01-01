# LeakTrace + ECDAT: complete project document

**Title of the paper:** How Many Copies Did You Compare? Leak Accusations Whose Error Covers the Whole Search

M.Tech Cybersecurity & Digital Forensics, major project, SRMIST. Keshav Gehlot and two teammates. Guide: Dr. M. Jeyaselvi.

**As of 27 December 2026.** LeakTrace is a working test version and a research project (declared maturity: TRL 3), not a finished product. This document says for every part whether it runs today, is only planned, or is not proven.

## 1. In short

**The problem.** An organisation gives a confidential document to several people, and later a copy turns up where it should not be. Who had received it? Can that be shown years later, when nobody trusts the server's administrator, and when the signatures of today may have been broken?

**LeakTrace** does three things:

1. It records every handing over of a document as a signed receipt in a log that can only grow. Independent witnesses sign the log too, so nobody can change it unnoticed.
2. It looks for copies on people's computers and phones, on public web pages, in connected work accounts and in what people hand in. For a public copy it writes the request to remove it and watches whether it disappears.
3. It keeps the evidence checkable without the server, and renews it before an algorithm under it becomes unsafe.

**ECDAT**, the *Enterprise Cryptographic Discovery and Analysis Tool*, finds out which cryptography a system really uses. LeakTrace uses that list to decide which evidence must be renewed, and when.

**What it does not do.** LeakTrace shows that a copy exists and who had received the document. It does not prove who leaked it.

| | State on 27 December 2026 |
|---|---|
| Server, web console, command line | working |
| Apps for Windows, macOS, Linux and Android, with installers | working; Android tried on an emulator only, programs not signed by a known publisher |
| Tests | 1,576 test runs in 865 test cases, all passed |
| Database | 41 tables, in SQLite or PostgreSQL; 24 more are designed |
| Naming a person by a mark in their copy | experimental, off by default, not reviewed |
| Main security proof of the paper | open |
| Novelty | a candidate claim, not confirmed (section 11) |

## 2. The parts and who uses them

![The parts of LeakTrace](diagrams/parts.png)

| Part | What it is | Who uses it |
|---|---|---|
| **LeakTrace Server** | one program on one computer: documents, rules, log, findings | the administrator starts it |
| **Web console** | the pages the server shows in a browser | administrator, every person, security team |
| **LeakTrace Agent** | the app on computers and phones: checks agreed folders, opens documents, has LeakTrace's mail, checks the server | every person who agreed to the notice |
| **Witness** | a small program that signs the log only if it has just grown | an independent person or department |
| **ECDAT** | the scanner for cryptography | whoever looks after the systems |

**Roles**

| Role | May | May not |
|---|---|---|
| Administrator | manage people, devices, documents, shares, the privacy notice and renewal | read other people's mail in the console |
| Person | open what is shared with them, ask for keys, send mail, see and take their own data | see anybody else's records |
| Security team (`soc`) | see alerts and timelines, investigate, close cases, make evidence packages | manage people or documents; every look at a person is logged |
| Device | report a match for its own person, fetch fingerprints | see document text through fingerprints |

## 3. Architecture

### 3.1 What runs today

![What runs today](diagrams/today.svg)

Everything inside the green frame is one Python program. It needs no other software: without further settings its database is a single file.

| Layer | Modules | Task |
|---|---|---|
| Interfaces | `console.html`, `web/`, `chain3d.html`, `cli.py`, `device_app.py`, `android/` | console, 3D view of the log, command line, apps |
| Server | `central.py`, `sharing.py`, `keyrequests.py`, `mail.py`, `viewer.py`, `privacy.py`, `workspaces.py` | who may do what, documents, mail, notice, forensic views |
| Evidence | `merkle.py`, `receipts.py`, `witness.py`, `gate.py`, `records.py`, `package.py`, `verify.py`, `pins.py` | receipts, log, witnesses, key release, evidence package |
| Finding copies | `leakwatch.py`, `extract.py`, `ocr.py`, `agent.py`, `webwatch.py`, `connect.py`, `handin.py`, `reworded.py`, `screencode.py`, `takedown.py`, `notice.py` | reading files and comparing them; getting public copies removed |
| Cryptography | `pqcore.py`, `keystore.py`, `sealed.py`, `network.py` | signatures, key wrapping, sealed documents, device link |
| Renewal and ECDAT | `inventory.py`, `renewal.py`, `anchor.py`, `evidence.py`, `ecdat/` | which evidence depends on what, and its renewal |
| Research | `accusation.py`, `embedding.py`, `lettermark.py`, `opening.py`, `wording.py`, `personal.py` | marks in copies; not evidence |

The full list with the state of each module is in `docs/MODULES.md`.

### 3.2 Where it is going

![Target architecture](architecture/system.svg)

Copper dashed frames are **planned, not built**. The plan splits the one program into parts and keeps one rule: PostgreSQL is the authority on *relations* (which finding belongs to which document), but never on whether evidence is *genuine*.

| Technology | Decision | Reason |
|---|---|---|
| PostgreSQL | the centre | already supported; one order of writes, which the log needs |
| FastAPI | replaces the built-in web server after Review 1 | several processes; all existing addresses stay |
| Redis | queues and counters only | never the only copy of anything |
| Object store (S3) | for files; SeaweedFS proposed, not tried yet | files leave the database, evidence can be locked against deletion |
| MongoDB | outside store for hashes of the log | out of the administrator's reach, if somebody else owns the account |
| Cassandra | not now | 10,000 devices would make about 6 requests a second |

| Step | Work | State |
|---|---|---|
| 0 | changes made directly in the database are noticed | **done** |
| 1 | faster log | **done** |
| 2 | FastAPI, several processes | after Review 1 |
| 3 | evidence package and offline check **done**; tables for releases, findings and cases | partly |
| 4 to 8 | object store, queues, daily renewal planning, separate key keeper, load test | open |

## 4. How it works

### 4.1 The life of a document

1. **Add it.** The server encrypts the document and makes a *fingerprint*: numbers calculated from short pieces of the text.
2. **Decide who may open it:** a role, a group or one person, with or without an end date, to save or only to look at.
3. **Open it.** Every opening gives a signed receipt: which document, which session, when. A refused try is recorded too.
4. **Record it.** The receipt goes into the log.
5. **Have it witnessed.** Until enough witnesses signed, the console shows "Pending".
6. **Look for copies** by comparing fingerprints.
7. **Follow up.** A match becomes a *finding*, and the security team gets an alert.
8. **Keep it valid.** The evidence is signed again before an algorithm under it ends.

### 4.2 Five ways to open a document

| Way | What the person gets | Good for |
|---|---|---|
| Open and save | the file, and a receipt signed by the server | everyday documents |
| Only look | pages as pictures with their name and a code; no file | documents that should not stay behind |
| Key request | the key, after the person and enough witnesses signed | a receipt the person signed too |
| Sealed | like a key request, but the server has only half of the key | documents the server's operator should not read |
| Personal copy (experimental) | the document in a wording of their own | a lead to whose copy was leaked |

### 4.3 Releasing a key

![How a document key is released](diagrams/opening.png)

The gate makes six checks in a fixed order and names the first one that fails:

![The six checks of the gate](review1/diagrams/lld_gate_flow.png)

### 4.4 Finding a copy

LeakTrace takes the letters and digits of a text, ignores spaces, punctuation and capitals, and turns short overlapping pieces into numbers. If at least half of a file's numbers belong to a protected document, it is a match. Renamed, converted and shortened copies are therefore found. Tables are also compared by which values stand in the same row.

| Where | How often | Limits it keeps |
|---|---|---|
| Computers: Downloads, Documents, Desktop, cloud folders | about every 30 minutes, not on battery | the comparison happens on the device; only matches are reported |
| Android: Download and Documents | about every hour | the same |
| Public web pages the administrator chose | as set | never signs in, follows `robots.txt` |
| Work mail and Google Drive | about every 15 minutes | only accounts people connect themselves; only what goes to outsiders is opened |
| LeakTrace's own mail | with every message | sealed messages cannot be compared |
| Copies people hand in | when somebody does | also with a link for people without an account |

It reads PDF, Word, PowerPoint, Excel, Access, OpenDocument, RTF, web and text files, old Office formats included. Photos and scans need the program Tesseract on the server.

Text in other words is not a match. The server gives a *hint* instead, in six languages, and for translations by names and numbers.

### 4.5 Getting a public copy removed

| Step | Who | What happens |
|---|---|---|
| 1. Found | LeakTrace | the page is kept encrypted, the finding goes into the log |
| 2. Request | administrator | chooses the basis (the site's rules, EU, US or Indian law), reads the text and confirms its statements |
| 3. Proof | LeakTrace | adds a file with which the site can check that text of the page was registered earlier (section 11.6) |
| 4. Sent | administrator | sends it through the site's report page; LeakTrace never sends it by itself |
| 5. Watched | LeakTrace | shows when the copy is gone, and starts a new finding if it comes back |
| 6. More copies | administrator | gets search words, taken only from text that is public already |

![Copies on public pages and how far their removal is](review1/ui/22_removal.png)

### 4.6 The same steps in the target architecture

These four pictures belong to the plan of section 3.2. Today the API, the keeper and the worker are one program, and Redis and the object store do not exist. The order of the steps is the same.

**A person opens a document**

![A person opens a document](architecture/flow_release.svg)

**A copy is found and becomes evidence**

![A copy becomes evidence](architecture/flow_finding.svg)

**An algorithm comes to its end**

![An algorithm ends](architecture/flow_renewal.svg)

**Somebody's data is erased**

![Data is erased](architecture/flow_erasure.svg)

## 5. Database design

### 5.1 The rules behind it

1. **The database knows relations, not truth.** Whether evidence is genuine comes from signatures, the log and the witnesses. That check can be made without the database.
2. **The log comes first.** Every important act becomes one numbered row in `events`. The log entry is a salted SHA-384 hash of it.
3. **Every row the server acts on carries a mark**, made with a key that is not in the database. The server does not act on a row whose mark does not fit, and tells the security team.
4. **Erasing works although the log only grows.** The details and the salt are deleted; the entry stays, and the log still checks.

### 5.2 How to read the diagrams

They were drawn from a real PostgreSQL 16 database. A solid frame is a table in use today (41). A **dashed frame marked "planned"** is designed and tested as a schema, but not used by the program yet (24). `→` marks a column that points to another table, `?` one that may be empty, underlined names are the key.

### 5.3 The evidence core

`events` is the centre. `heads` holds the signed states of the log, `cosignatures` the witnesses' signatures on them, and `renewals` the later signatures on old evidence.

![The evidence core](architecture/er_core.svg)

### 5.4 People, documents and access

![People, documents and access](architecture/er_people_documents.svg)

### 5.5 Where copies are looked for, and mail

![Where copies are looked for, and mail](architecture/er_places.svg)

### 5.6 Cryptography, inventory and renewal

![Cryptography, inventory and renewal](architecture/er_crypto.svg)

### 5.7 Personal copies and sealed documents

![Personal copies and sealed documents](architecture/er_personal.svg)

### 5.8 What somebody with the database's password can do

`scripts/dba_check.py` makes 24 changes behind the server's back, such as moving a release to another person or changing a role. It runs on every push. The server notices 23 of them itself. Only a witness notices the last one: the newest records removed together with every signed state over them, which looks like an older backup. So **run at least one witness, and keep hashes of the log outside**.

They can still read what is not encrypted, and delete everything.

All 65 tables with their columns are in Appendix A. The SQL is in `docs/architecture/schema.sql`, the database users and their rights in `docs/architecture/roles.sql`.

## 6. Cryptography

| Purpose | Algorithm | Standard |
|---|---|---|
| Signatures of people, server, log and witnesses | ML-DSA-87 | FIPS 204 |
| Key sent to a person | ML-KEM-1024, HKDF-SHA-256, AES-256-GCM | FIPS 203, RFC 5869, SP 800-38D |
| Documents, mail and found pages at rest | AES-256-GCM, one key for each file | SP 800-38D |
| Log | hash tree with SHA-384 | RFC 9162 (structure) |
| Renewed evidence, signature on updates | SLH-DSA-SHA2-256s | FIPS 205 |
| Link between apps and server | TLS 1.3 with a separate key for each device | RFC 8446 |

These are the sets of NIST's highest security category (5). The post-quantum functions are checked against NIST's own test vectors. The project uses existing libraries and invents no algorithm.

**Two families on purpose.** ML-DSA and ML-KEM rest on lattice problems, SLH-DSA only on hash functions. If the first family is ever broken, the renewed evidence does not fall with it. A new quantum algorithm against structured lattice problems was published on 30 November 2026. NIST said on 3 December that it "remains confident" in its post-quantum standards, and announced a faster timetable for ending the older algorithms.

![Which key is where](architecture/crypto.svg)

## 7. ECDAT and evidence renewal

![ECDAT and what LeakTrace does with its result](diagrams/ecdat.svg)

ECDAT writes a *Cryptography Bill of Materials* (CBOM): a signed list of the algorithms found, where they were found, which ones quantum computers threaten, and when NIST ends their use.

```bash
python -m ecdat FOLDER -o cbom.json --sign
```

Renewal then works like this: each receipt says which algorithms it rests on. When one of them nears its end date, LeakTrace puts the affected receipts into one hash tree and signs its top once with SLH-DSA. Receipts that are already too late are shown as *lapsed*; they are never quietly renewed.

## 8. What is deployed where

![What is deployed where](diagrams/deployment.svg)

**LeakTrace is not hosted on the internet.** It is made to run inside an organisation. On 24 December 2026 this exists:

| Place | What is there | State |
|---|---|---|
| GitHub, public repository | code, documents, tests, build of all programs | in use |
| One Windows laptop | server, one witness, the app, a made-up sample contract | installed on 24 December for testing; the app is waiting for its owner's answer to the privacy notice |
| Neon (hosted PostgreSQL) | an empty project | not connected: needs its connection string |
| Cloudflare D1 | an empty database for hashes of the log | not connected: needs a token |
| MongoDB Atlas, Resend, Google, Firecrawl | nothing yet | built, tried against a local MongoDB and stand-ins only |
| Android phone | nothing yet | tried on an emulator only |

**On the server's computer**

| What | Where |
|---|---|
| Programs (Windows) | `%LOCALAPPDATA%\Programs\LeakTrace` |
| Database, keys, settings (Windows) | `%LOCALAPPDATA%\LeakTrace` |
| The same on macOS and Linux | `~/.local/share/LeakTrace` |
| Console | `http://127.0.0.1:8750`, this computer only; for others behind an HTTPS proxy |
| Devices | port 8751, in the organisation's network |
| Hand-in page | port 8752, this computer only until a public address is set |

**Back up the data folder and keep it private.** Whoever has it can read every document and message that is not sealed. Without the key folder in it, nobody can open the stored files or continue the log.

**Optional online services**, switched on in `services.txt`:

| Service | Used for | Gets to see |
|---|---|---|
| Neon | the database, instead of a file | everything in the database, names included; shared files stay encrypted |
| Cloudflare D1, MongoDB Atlas | proof outside the server of what the log looked like | hashes only |
| Resend | alert mails | the address, a document ID, an alert number |
| Google or a mail server | looking for copies in work accounts | that LeakTrace reads these accounts |
| Firecrawl | web search | the words searched for |

### From a push to every device

![From a push to every device](diagrams/pipeline.svg)

This is built and tested, but **not switched on yet**: the signing key was made on 24 December 2026 and has to be put on GitHub first. From then on, whoever can push to `main` decides what runs on every device, so that right needs protection.

## 9. Installing LeakTrace

The complete guide is `docs/INSTALL.md`. Until the first signed version is published on GitHub, the installers come from the project team.

### 9.1 Installers

| File | Runs on | How to install |
|---|---|---|
| `LeakTrace-Setup.exe` | Windows 10/11, 64-bit | double-click; at "Windows protected your PC" choose **More info**, **Run anyway** |
| `LeakTrace-arm64.pkg` | Mac with Apple silicon | double-click, then **System Settings**, **Privacy & Security**, **Open Anyway** |
| `leaktrace-agent_amd64.deb`, `leaktrace-server_amd64.deb` | Ubuntu 22.04, Debian 12 or newer | `sudo apt install ./leaktrace-agent_amd64.deb` |
| `leaktrace-agent.x86_64.rpm`, `leaktrace-server.x86_64.rpm` | Fedora and similar | `sudo dnf install ./leaktrace-agent.x86_64.rpm` |
| `LeakTrace-Agent.apk` | Android 8 or newer, 64-bit | copy to the phone, open it, allow the installation |

The warnings appear because the programs are not signed by a known publisher. There is no version for Intel Macs or iPhones.

### 9.2 The server

1. Open **LeakTrace Server**. If the firewall asks, allow **private networks**.
2. The console opens in the browser. On Windows and a Mac you are signed in as the administrator; on Linux paste the admin token from the server's window. Start **LeakTrace Server** once more to open the console again.
3. **System Settings**, **Privacy**: enter organisation and contact. No device can connect before that.
4. **System Settings**, **People**: add people. **Evidence Management**, **Add a document**: add a document and share it.
5. Start a witness, or every record stays "Pending". In PowerShell, in the folder of `leaktrace.exe`:

```powershell
$env:LEAKTRACE_ADMIN_TOKEN = "PASTE-THE-ADMIN-TOKEN"
```

```powershell
.\leaktrace.exe cosign --server http://127.0.0.1:8750 --keys "$env:LOCALAPPDATA\LeakTrace-Witness" --name w1 --register --every 30
```

Leave that window open. After a restart, run the second line again without `--register`. A witness is independent only when somebody else runs it on another computer.

### 9.3 A computer or a phone

1. In the console: **System Settings**, **Devices**, choose the person, **Add device**, **Copy code**. The code works like a password and is shown once.
2. On the computer, open **LeakTrace Agent** and paste the code. On a phone, scan the QR code; it must be on the same Wi-Fi.
3. Read the privacy notice and answer it. Nothing is checked before the person agrees.
4. On Android, also allow access to files.
5. To stop: open the app, **Stop and withdraw**.

### 9.4 From the source code

This needs Python 3.10 or newer; the device link needs 3.13.

```bash
git clone https://github.com/Keshav-gehlot/leaktrace-ecdat-.git
```

```bash
cd leaktrace-ecdat- && pip install -e ".[dev]"
```

```bash
python scripts/smoke.py
```

```bash
leaktrace start
```

`python scripts/smoke.py` must end with "ALL PASS". `python -m leaktrace.demo` shows the Review 1 demonstration, and `pytest -q` runs the tests.

### 9.5 Updating and removing

Run a newer installer on top; nobody has to enrol again. Removing the app stops the checks and withdraws the person's agreement. The server's database and keys stay on the computer, because they are evidence.

## 10. What people see

**The console: overview**

![Overview](review1/ui/07_overview.png)

**Evidence Timeline:** what happened, in order. Every line is a stored record.

![Evidence Timeline](review1/ui/08_timeline.png)

**Attribution Graph:** which documents, people, receipts and findings belong together.

![Attribution Graph](review1/ui/09_graph.png)

**Cryptographic Inventory:** which algorithms are in use, and until when.

![Cryptographic Inventory](review1/ui/10_inventory.png)

**Audit Workspace:** every entry of the log with the result of its check.

![Audit Workspace](review1/ui/12_audit.png)

**The app on a computer**

![The app on a computer](review1/ui/21_app_pages.png)

**The app on a phone**

![The app on a phone](review1/ui/13_phone.png)

All pictures show made-up people and documents.

### The programming interface

The server answers ordinary web requests with JSON. The complete list is at the top of `src/leaktrace/central.py`.

| Group | Examples | Who |
|---|---|---|
| People, devices, documents | `/accounts`, `/devices`, `/documents`, `/groups` | administrator |
| Opening files | `/files`, `/files/<id>/view`, `/key-requests` | person |
| Findings | `/findings`, `/findings/reported`, `/web` | device, person, administrator |
| Security team | `/soc/alerts`, `/soc/cases/<n>`, `/soc/integrity` | role `soc` |
| Forensic workspaces | `/forensics/records`, `/forensics/graph`, `/forensics/package` | administrator, `soc` |
| Log and witnesses | `/log`, `/log/key`, `/witnesses`, `/verify` | anyone; checked by signatures |
| Renewal | `/evidence`, `/evidence/policy`, `/evidence/renew` | administrator |
| Privacy | `/notice`, `/me/data`, `/me/requests`, `/privacy/policy` | everybody, administrator |
| Mail | `/mail`, `/mail/people` | person, device |

## 11. Novelty: what is new, and what is not

**Status: a candidate claim, not a proven one.** Searches can show that something was done before. They can never show that nothing was. The closest papers still have to be read in full, and no outside expert has judged the claim. The full record, with every search and every correction, is `docs/NOVELTY.md`.

### 11.1 The goal, and what can be claimed about it

The goal is easy to say: **find out who leaked a document, find it wherever it was uploaded, and get it removed.** That goal is not new. Services sell it today for photos and video. For documents, one group of services marks each person's copy, and another finds leaked files and has them removed. The study of them is `docs/COMPETITORS.md`.

What we did not find on their pages is an answer that somebody *else* can check **all the way**. The closest service, TraceReceipt, signs its results, so anyone can see that nothing was changed since. But the signature only shows that the service said so. If it named the wrong person, the signature would be just as valid. A site that gets a takedown request has to believe the sender as well. So the research question is:

*Who received the copy that leaked, where is it now, and how does it get removed, so that somebody who trusts neither us nor our server can check each answer, even years later?*

| Step | What LeakTrace does | What an outsider can check | Claimed as new? |
|---|---|---|---|
| Who | signed receipts; personal copies, each in its own wording (experimental) | the rule was fixed before release, the person signed for the copy, and how many files were compared until one fitted | **counted comparisons**; candidate A |
| Where | reads chosen public pages, devices and work accounts; keeps the page | the page as it was, in the log | no |
| Remove | writes the request, follows the page, notices when the copy comes back | the site checks that its text was registered earlier | candidate C |
| For years | renews evidence before its algorithms end | no record was left without cover | mostly known from archive standards; candidate B, very thin |

**Gaps found in LeakRemover, DoveRunner and more than ten other services** ("not stated" on the pages read; we did not test them):

| Gap | LeakTrace's answer |
|---|---|
| Each half is sold for text documents, nobody found who joins them. A gap in the market, not a research claim | all four steps, as prototypes |
| A signed result shows what the service said, not that it is right | rule in a witnessed log beforehand, signature of the person |
| Wrong names are measured on test files, or stated for one scan. Nobody outside learns how many scans there were | with an honest witness, at most 1 in 1,000 documents for any number of compared files, and an outsider can count them; proven by machine, not reviewed yet |
| When two people mix their copies, the services tested for it name nobody | names one of up to three, in long documents, in simulation |
| A site cannot check a takedown request | a proof that opens only what is on the page |
| Nothing on accusations that must hold for years | post-quantum signatures, witnesses, renewal |

These services are clearly ahead in the places they search, in speed, and in marks that survive photos and screenshots.

### 11.2 What already exists and is not claimed

| Building block | Already published by |
|---|---|
| Marking each copy, searching the web, takedown notices | commercial services, see `docs/COMPETITORS.md` |
| A key is released only against a logged proof | Ryan 2017; Cheval et al., IEEE EuroS&P 2023 |
| A commitment to a watermark in a public ledger | Frattolillo 2020 to 2025; Chen et al. 2026 |
| Fingerprinting codes that protect against a framing distributor | Pfitzmann and Schunter 1996; Charpentier et al. 2011; Bianchi and Piva 2014; Kiayias et al. 2015 |
| The same without computational assumptions, with a trusted arbiter | Kurosawa and Desmedt 1998; Safavi-Naini and Wang 2000 |
| Tamper-evident logs, witnesses | Crosby and Wallach 2009; Syta et al. 2016; RFC 9162 |
| Text fingerprints; showing chosen parts of a hashed text | Schleimer et al. 2003; salted hash trees |
| Signed results of a trace that anyone can check | TraceReceipt, since November 2026 |
| Collusion of photographed screens, for pictures | Chen et al., arXiv 2607.23553, 2026 |
| Renewing old evidence, with end dates for algorithms and a check for missed ones | RFC 4998; RFC 5698; ETSI TS 119 511; Wathīqa Internet-Draft 2026 |
| Lists of cryptography (CBOM) | CycloneDX; IBM CBOMkit |
| The advice to list each record's algorithms and renew in time | public guidance pages |

Joining known parts is engineering, not novelty. The claim has to rest on what follows.

### 11.3 The paper's main claim: counted comparisons

Compare one found file with everybody's copies, and a good rule names an innocent person once in 1,000 files. Compare 1,000 files, and it is likely to happen. Whoever shows only the file that fitted has a convincing accusation against somebody who did nothing. The accuser usually owns the document and runs the software, so the count cannot be left to them.

**The mechanism.** Only a witness knows the wordings, so the server cannot compare alone. The witness gives each found file the document's next number and signs it. The number has to stand in the log before the witness compares. The later the number, the more has to fit. A match is shown together with every try before it, also those where nothing fitted.

**What holds.** As long as the witness is honest, in at most 1 of 1,000 documents is anybody ever named whose copy was not used, alone or beside others, for any number of files, also if each file is made from all answers before. The Coq proof checker accepts the counting. An outsider with the witness's key can recount every try.

| Simulated: nobody leaked, files compared | One rule for every file: documents that name an innocent person, of 1,000 | Counted |
|---|---|---|
| 1 | 0 | 0 |
| 10 | 7 | 0 |
| 100 | 70 | 0 |
| 1,000 | 490 | 0 |

**Why somebody else has to count.** An owner who can compare alone tests many files and starts the official procedure only with the one that fitted. To everybody else that looks exactly like one single comparison. So logs, witnesses and time stamps alone do not help, and the paper proves it.

**Why not simply one very strict rule?** It works up to a number of hidden files that has to be guessed beforehand. To find two people who mix their copies it needs 185 marked places for a million hidden files and 273 for a million million, from the first file on. Counting needs 111 for the first ten files and 179 after more than a thousand.

**What could be new:** an error limit that covers the whole search, against an accuser who is the opponent, together with a count that somebody outside can check. In the papers, patents and products read so far we did not find it. Committing a rule beforehand, getting stricter with each test, logs and witnesses are known, and are cited.

**What is missing:** a cryptographer who checks that the program really is the game in the proof, full texts behind paywalls, and real people. A witness that works together with the accuser can compare without a number. Details: `docs/COUNTED_COMPARISONS.md`.

**The claim is dropped** if a paper, patent or product turns up in which the accuser cannot hide how many copies they compared, and the stated error covers all of them.

### 11.4 Candidate A, for a later paper: an accusation that stays sound ("forward non-frameability")

Leak cases can reach a court years after the release. Most protocols that protect a recipient from being framed rest on public-key assumptions. If those fail, an accuser could forge the old records, and the accusation no longer proves anything.

**The property.** If an accusation still checks at some later time, the accused person really did receive the copy that leaked, even if every public-key method used at release has been broken since. It may rest only on:

- the hash function (SHA-384), and
- enough honest witnesses at the time of release: of *n* witnesses *k* must sign, at most *f* are dishonest, and 2*k* − *n* > *f*.

It is split into three parts, because each one says less than people expect:

| Part | Shows | Does not show |
|---|---|---|
| Assignment integrity | this mark was set aside for this person before release | that they received it |
| Receipt integrity | this person received this copy | that they leaked it |
| Attribution soundness | the leaked copy supports an accusation with a stated chance of error | that a certain person acted |

**What could be new:** the definition of an accusation that stays sound after such a break, without one fully trusted party, and a construction that meets it. In the papers checked so far we did not find one.

**What is missing:** the main proof, its review by a cryptographer, and a mark that survives in real life. The protocol needs roughly 1,000 to 6,000 marked places in a document, and retyping the text removes the mark.

**The claim is dropped** if a paper turns up that already defines soundness of an accusation after a later break of the public-key methods.

### 11.5 Candidate B, for a later paper: renewal driven by a cryptographic inventory

**The mechanism.** An inventory says which evidence rests on which algorithm, also on algorithms *inside* others. A planner renews only that evidence, chooses the kind of renewal for each record, and follows open deadlines through the whole chain. A checker confirms *deadline soundness*: no record was left without cover at any end date.

**What could be new is little.** Archive standards have demanded renewal before an algorithm's end date for years, and RFC 5698 describes the check for a missed date. *Deadline soundness* is that rule, and is not claimed as new. Left over are algorithms a record does **not** name, because they sit inside another one or in the software that made it, and labels that cannot be removed unnoticed.

A first comparison on a made-up archive (300 records, 3 runs, invented end dates; records made with an algorithm that had already ended are left out):

| Strategy | Renewal links made | Signatures | Records ever without cover |
|---|---|---|---|
| No renewal | 0 | 0 | 285 |
| Everything every 3 years, hashed again | 2,312 | 8 | 57 |
| Everything every year, hashed again | 6,729 | 24 | 0 |
| Everything, but only in the year before an algorithm ends | 812 | 3 | 0 |
| **Driven by the inventory** | **512** | **3** | **0** |

The last two rows are the fair comparison: a plain list of end dates already protects every record with the same three signatures. The inventory saves about a third of the renewals here, and that share follows from the made-up mix of records.

**An honest result against us.** For LeakTrace's own receipts, a planner without any scan does just as well, once it has a small fixed table of what is inside each algorithm. The scan earns its place only for records that do not say what they rest on. We still need a real archive of that kind; without one, part B is an engineering section of the paper and not a contribution.

### 11.6 Candidate C: a removal request the site can check

False takedown requests with fake "originals" are a known problem: one analysis in the Lumen database found 33,988 of them. A site cannot see who had a text first. For a confidential document the owner cannot simply show the original.

**The mechanism.** The log holds one hash for each document, over all its text fingerprints. A request opens only the fingerprints that stand on the public page. The site computes them itself, and sees that this passage was registered, and when the witnesses saw it. It learns the size of the document, but not its title, its other text or who received it. It works for parts of a document and for changed layouts.

| Measured on public English texts, with simulated changes | Result |
|---|---|
| Size of the proof | 46 KB for 500 words, 140 KB for 50,000, without signatures |
| Copies with changed words that still get a proof | all 66 with up to 3% changed, 51 with 10% |
| Pages with other text | none reached the limit, except texts that quote each other |

**What could be new:** the definition of what a site may conclude, a proof of it, and a study with people who handle such requests. The parts are known.

**What it does not show:** who owns the text, or who uploaded it. It also needs witnesses the site trusts, and none exists today.

### 11.7 The closest work

| Work | Close to | Difference, as far as it was read |
|---|---|---|
| Kuribayashi and Funabiki 2019 | counted comparisons | a server answers yes or no and limits requests; no error over all of them, no public count |
| Opal, arXiv 2612.20280 (Dec 2026) | counted comparisons | counts the sessions of a dishonest owner who proves that an AI model is theirs, broken-off ones too; the owner can still test alone before the first one. No fingerprinting, no public count |
| Registry for agent skills, arXiv 2611.40028 (Nov 2026) | counted comparisons | the same structure (hidden tests, counted attempts, one error for all) for admitting AI skills; no leaks, no codes, and the party that tests is trusted |
| STAR, arXiv 1901.10875 (2019) | counted comparisons | makes statistical tests auditable, but trusts the owner of the data. In a leak case the owner is the one who tests |
| Wathīqa, IETF Internet-Draft, 2026 | A and B | keeps *data* authentic across algorithms, not an accusation against a person. The newest version is not read yet |
| Dilly and Martina, SBSeg 2026 | B | moves old signatures under post-quantum timestamps; in the abstract no inventory decides what is renewed. Not read in full |
| Charpentier et al. 2011; Bianchi and Piva 2014 | A | protect the recipient, but with public-key methods that a later break would undo |
| Backes et al. (LIME), IEEE TDSC 2015 | A | tracks who passed data on among dishonest parties. Not read in full |
| "Zk-SNARK for String Match", arXiv 2505.13964 | C | proves that a secret string stands in a public text; no date, exact strings only |
| Timestamps attached to takedown notices | C | show that a whole file existed; a changed or partial copy does not fit |
| Grover et al., IEEE PKIA 2026; IBM CBOMkit | ECDAT | finding cryptography. ECDAT claims no novelty there |

### 11.8 The team's six gaps today

The gaps on the Review 0 slides were checked again. Full table and text ready to use: `docs/PROJECT_STATEMENT.md`.

| Gap | Still true? | Wording that holds |
|---|---|---|
| G1 Marks are not evidence | narrower | A signed result shows what a service decided, not that it is right |
| G2 Collusion under recapture | only for text | No proven limit on naming an innocent person was found for text that is both mixed and recaptured |
| G3 Logs need trust | a requirement, the remedy is known | Independent witnesses sign the log |
| G4 Single-layer crypto discovery | no, several tools do it | Inventories do not say which stored evidence depends on what they find |
| G5 Found is not executed | partly answered by others | ECDAT separates "calls" from "contains"; it never runs a program |
| G6 Evidence ages | no, archive standards link both | Algorithms a record does not name are missed |

### 11.9 What has to happen before anybody says "novel"

1. Read the closest papers in full.
2. Have an applied cryptographer check the counted comparisons first, because that proof is written. Then finish the main proof of candidate A.
3. Measure the mark on real photos and prints.
4. Compare candidate B with products built on RFC 5698 and ETSI TS 119 511, and find an archive whose records do not name their algorithms. Without one, B is an engineering section.
5. Find witnesses that hosting companies would trust, and ask people who handle takedown requests whether the proof helps them.
6. Freeze the experiment plan before the final measurements.

The paper goes first to the workshop IEEE WIFS 2027 (six pages in 2026; the deadline is not announced yet), then in a longer version to IEEE Transactions on Information Forensics and Security. It was rebuilt on 24 December 2026 around counted comparisons. Its recipients, photos and scans are simulated, no cryptographer has checked it, and it is not ready to be submitted.

## 12. Security: against whom does it help?

| Somebody who | Can | Cannot |
|---|---|---|
| has the database's password | read what is not encrypted, delete everything | change evidence, names, rights or keys unnoticed |
| runs the server | read ordinary documents and mail; write new false entries | change the log that witnesses signed; read sealed documents alone |
| runs the server **and** a witness | open sealed documents | forge the signature of a person who keeps their own key |
| steals a copy | keep and share it | make the receipt disappear |
| wants to leak on purpose | retype the text, use a private device, remove marks | undo that the document was handed to them |
| can push to `main` on GitHub, or has the update key | decide what runs on every device, once updates are on | hide it: the push and the version stay visible |

**Can an innocent person be framed?**

- A finding on somebody's device is no proof: a file can be put there.
- A receipt that only the server signed supports an investigation, not an accusation. Only a receipt the person signed with their own key is solid evidence that they received the document. The key's number has to be compared with that person outside LeakTrace once, because a dishonest server could enter a key of its own under their name.
- The console and the evidence package never say "leaked it".

The complete threat model is `docs/THREAT_MODEL.md`. It is a draft and was not reviewed by a cryptographer.

## 13. Privacy and law

- Nothing is recorded from a device before its person read the notice and agreed. **Stop and withdraw** ends it at once.
- Files that do not match are never reported. LeakTrace does not read chats, received mail, browsing, passwords or typing.
- People can see and take their data, and ask for correction or erasure.
- Findings are kept for 365 days and receipts for 1,095 days unless the administrator sets other times.
- The notice follows the EU's GDPR and India's DPDP Act 2023 with its Rules of 2025. **No lawyer has reviewed it.** It exists in English only.
- An organisation in the EU needs its own legal ground and a data protection impact assessment before it uses this on staff.

Details and what only the organisation can do: `docs/PRIVACY.md`.

## 14. Tests and measurements

How each claim is tested and what would refute it: [METHODOLOGY.md](METHODOLOGY.md).

| Check | Result |
|---|---|
| Automated tests | 1,576 of 1,576 runs passed, in 865 test cases, with PostgreSQL, MongoDB and a browser connected |
| On every push | Python 3.10, 3.12, 3.13 and 3.14 on Linux; Windows; PostgreSQL 16; the phone's cryptography; the machine-checked proof |
| Programs | built, installed, used, updated and removed by machine on Windows, macOS and Linux; the app used on an emulated Android phone |
| Post-quantum functions | agree with NIST's test vectors |
| Changes in the database | 24 kinds tried, none unnoticed by server and witness together |

Found and fixed on 24 December 2026: on macOS the background check sometimes ended for good while an installer replaced the app. The program had to load a part of itself in the moment its file was missing. It now loads these parts first, stops a check when it is replaced, and goes on with the new version.

**What was measured** (test data or simulation, no real organisation):

| Question | Result |
|---|---|
| New signed state of a log with 222,000 entries | 0.014 ms for the root, before the change about 190 ms |
| ECDAT on CBOMkit's own test files, 409 items | 169 in the first run, 335 after rules were added with those files in view; CBOMkit 388 |
| English text rewritten freely, not used for tuning | noticed in 142 of 150; hint at a wrong document in 2 of 150 |
| Code on a look-only page, simulated photo of the whole page | found in 8 of 8 |
| Personal copies: one person leaks | named from 32 places on, about 1,800 words |
| Personal copies: two people mix theirs | always found from 111 places on, about 6,300 words; three people from 379 |
| Personal copies: somebody named whose copy was not used, alone or beside others | at most 1 document in 1,000, for any number of compared files (counting proven by machine, not reviewed) |
| Nobody leaked, 1,000 files compared, simulated | one rule for every file names an innocent person in 490 of 1,000 documents, counted comparisons in 0 |

## 15. Limits, and what comes next

| Limit | What helps, and what stays open |
|---|---|
| It cannot prove who leaked a file | a personal copy can point to one person's copy; that is a lead. Rewriting the text removes it |
| It does not see private devices, chats or places behind a sign-in | on purpose; people can hand in what they saw there |
| It misses much rewritten and translated text | hints, which can be wrong |
| Whoever runs the server reads ordinary documents | sealed documents and mail |
| An end date does not take back a saved copy | "only look"; a screen can still be photographed |
| Windows, macOS and Android warn at the first start | needs a publisher's certificate |
| Android blocks unknown makers from January 2027 on, country by country | register the app: `docs/SIGNING.md` |

**Next**

| When | What | Who |
|---|---|---|
| Now | put the update key on GitHub, publish the first signed version | team |
| Before Review 1 (9 January 2027; another project paper says 23 to 30 January) | faculty acceptance, names and signatures in the forms, try the app on a real phone | team |
| After Review 1 | FastAPI and the new tables (section 3.2) | team |
| For the paper | read the closest work, finish the proof, real photos and prints, an outside archive | team and a cryptographer |
| Before real use | a lawyer's review, also of the removal requests, witnesses that hosting companies trust, the notice in Indian languages, a publisher's certificate | outside experts |

## 16. Where everything is

| You look for | File |
|---|---|
| Installing and using it | `docs/INSTALL.md`, `docs/SERVICES.md` |
| How it works, in plain words | `docs/HOW_IT_WORKS.md` |
| Every module and its state | `docs/MODULES.md` |
| Database, architecture, implementation plan | `docs/architecture/` |
| Novelty, references | `docs/NOVELTY.md`, `docs/REFERENCES.md` |
| Paper and experiment plan | `docs/paper/` |
| Threat model, privacy | `docs/THREAT_MODEL.md`, `docs/PRIVACY.md` |
| Review 1 documents | `docs/review1/` |
| Trying every function by hand | `TESTING.md` |
| Code | `src/leaktrace/`, `src/ecdat/`, `android/`, `scripts/`, `tests/`, `proofs/` |

## 17. Words

| Word | Meaning |
|---|---|
| CBOM | Cryptography Bill of Materials: a list of the cryptography in a system |
| Cosignature | a witness's signature on a state of the log |
| Finding | a match between a file somewhere and a protected document; a lead, not proof |
| Fingerprint | numbers calculated from pieces of a text, used to recognise copies |
| Gate | the part that releases a document key only after six checks |
| Log, hash tree | a list that can only grow; one short hash stands for all of it |
| Pin | a hash of the log kept at another company |
| Post-quantum | made to withstand quantum computers |
| Receipt | the signed record that a document was handed over |
| Sealed | encrypted so that the server alone cannot read it |
| Witness | an independent program that signs the log only if it has just grown |

## 18. Main references

- NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), August 2024.
- NIST IR 8547, Transition to Post-Quantum Cryptography Standards, final, October 2026. doi:10.6028/NIST.IR.8547
- NIST statement on recent research, 3 December 2026. https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security
- RFC 9162, Certificate Transparency Version 2.0, 2021. RFC 4998, Evidence Record Syntax, 2007.
- S. A. Crosby, D. S. Wallach, "Efficient Data Structures for Tamper-Evident Logging", USENIX Security, 2009.
- G. Tardos, "Optimal probabilistic fingerprint codes", Journal of the ACM, 2008. doi:10.1145/1346330.1346335
- E. Syta et al., "Keeping Authorities 'Honest or Bust' with Decentralized Witness Cosigning", IEEE S&P, 2016. doi:10.1109/SP.2016.38
- A. Charpentier et al., "An Asymmetric Fingerprinting Scheme Based on Tardos Codes", Information Hiding, 2011. doi:10.1007/978-3-642-24178-9_4
- T. Bianchi, A. Piva, "TTP-Free Asymmetric Fingerprinting Based on Client Side Embedding", IEEE TIFS, 2014. doi:10.1109/TIFS.2014.2340581
- M. Backes, N. Grimm, A. Kate, "Data Lineage in Malicious Environments", IEEE TDSC, 2015. doi:10.1109/TDSC.2015.2399296
- M. D. Ryan, "Making Decryption Accountable", SPW, 2017. doi:10.1007/978-3-319-71075-4_11
- V. Cheval, J. Moreira, M. Ryan, "Automatic Verification of Transparency Protocols", IEEE EuroS&P, 2023. doi:10.1109/EuroSP57164.2023.00016
- M. Alhemeiri, "Post-Quantum Evidence Records with Algorithm Agility (Wathīqa Profile)", IETF Internet-Draft, 2026.
- "A Post-Quantum Evidence Layer for Incremental Migration of Legacy Digital Signature Systems" (Dilly and Martina), SBSeg, 2026. doi:10.5753/sbseg.2026.27116
- B. Hess, "The Anatomy of Cryptography Bills of Materials", 2026. doi:10.1007/978-3-032-28946-9_1

The full list, and how each entry was checked, is `docs/REFERENCES.md`.

## Appendix A. Every table of the database

Written from PostgreSQL's own catalogue. 41 tables are in use, 24 are planned. The key is **bold**; `?` means the column may be empty.

### People and access

| Table | State | Columns | Refers to |
|---|---|---|---|
| `accounts` | built | **id**, name, role, created_at | - |
| `devices` | built | **id**, account_id, label, token_hash, enrolled_at, revoked, last_seen? | account_id → accounts |
| `recipient_keys` | built | **key_id**, account_id, alg, public_key, kem_alg, kem_key, added_at | account_id → accounts |
| `user_tokens` | built | **id**, account_id, token_hash, issued_at, revoked | account_id → accounts |
| `logins` | built | **token_hash**, account_id, ends | account_id → accounts |
| `notice_answers` | built | **who**, version, answer, at | - |
| `people_groups` | built | **id**, name, created_at | - |
| `group_members` | built | **group_id**, **account_id**, ends? | account_id → accounts<br>group_id → people_groups |

### Documents and release

| Table | State | Columns | Refers to |
|---|---|---|---|
| `documents` | built | **doc_id**, title, prints, registered_at | - |
| `document_contents` | planned | **doc_id**, object_id, salt, content_tag, registered | doc_id → documents<br>object_id → objects<br>registered → events |
| `document_roles` | built | **doc_id**, **role** | doc_id → documents |
| `shares` | built | **doc_id**, **kind**, **who**, ends?, look_only | doc_id → documents |
| `files` | built | **doc_id**, filename, wrapped_key, ciphertext | doc_id → documents |
| `rewrites` | built | **doc_id**, prints | doc_id → documents |
| `objects` | planned | **object_id**, bucket, sha384, size, wrapped_key?, key_id?, locked_until?, created_at, shredded_at? | key_id → key_versions |
| `releases` | planned | **idx**, doc_id?, account_id?, device_id?, session_id?, way, signed_by_person, signing_key | account_id → accounts<br>device_id → devices<br>doc_id → documents<br>idx → events<br>signing_key → key_versions |
| `key_requests` | built | **idx**, account_id, doc_id, asked_at, times, last_at? | account_id → accounts<br>idx → events (kept by the program)<br>doc_id → documents (kept by the program) |
| `look_sessions` | planned | **account_id**, **doc_id**, **session_id**, release, last_at | account_id → accounts<br>doc_id → documents<br>release → releases |

### Evidence log

| Table | State | Columns | Refers to |
|---|---|---|---|
| `events` | built | **idx**, at, kind, account_id?, device_id?, doc_id?, detail, entry, salt?, erased | account_id → accounts (kept by the program)<br>device_id → devices (kept by the program)<br>doc_id → documents (kept by the program) |
| `heads` | built | **tree_size**, sth | - |
| `cosignatures` | built | **tree_size**, **key_id**, cosig | tree_size → heads<br>key_id → witnesses (kept by the program) |
| `witnesses` | built | **key_id**, alg, public_key, label | - |
| `log_nodes` | planned | **level**, **position**, hash | - |
| `verifications` | planned | **verification_id**, subject, tree_size, name, result, why, program, checked_at | subject → events<br>tree_size → heads |
| `evidence_packages` | planned | **package_id**, object_id, case_id?, tree_size, made_by?, logged | case_id → cases<br>logged → events<br>made_by → accounts<br>object_id → objects<br>tree_size → heads |
| `package_entries` | planned | **package_id**, **idx** | idx → events<br>package_id → evidence_packages |

### Findings and cases

| Table | State | Columns | Refers to |
|---|---|---|---|
| `findings` | planned | **idx**, doc_id?, seen_in, strength, containment?, object_id?, seen_at | doc_id → documents<br>idx → events<br>object_id → objects |
| `finding_people` | planned | **finding**, **account_id**, **relation**, basis? | account_id → accounts<br>basis → events<br>finding → findings |
| `cases` | planned | **case_id**, title, status, opened, closed? | closed → events<br>opened → events |
| `case_findings` | planned | **case_id**, **finding** | case_id → cases<br>finding → findings |

### Cryptography and renewal (ECDAT)

| Table | State | Columns | Refers to |
|---|---|---|---|
| `algorithms` | planned | **algorithm**, kind, ends_on?, basis | - |
| `algorithm_parts` | planned | **algorithm**, **part** | algorithm → algorithms<br>part → algorithms |
| `key_versions` | planned | **key_id**, purpose, version, algorithm, public_key?, held_in, state, active_from?, retired_at? | algorithm → algorithms |
| `crypto_scans` | planned | **scan_id**, target, cbom, signing_key, logged, scanned_at | cbom → objects<br>logged → events<br>signing_key → key_versions |
| `crypto_assets` | planned | **scan_id**, **bom_ref**, name, algorithm?, places | algorithm → algorithms<br>scan_id → crypto_scans |
| `crypto_dependencies` | planned | **scan_id**, **bom_ref**, **depends_on** | scan_id, bom_ref → crypto_assets<br>scan_id, depends_on → crypto_assets |
| `evidence_algorithms` | planned | **idx**, **link**, **algorithm**, **role** | algorithm → algorithms<br>idx → events |
| `renewals` | built | **idx**, **seq**, link | idx → events (kept by the program) |
| `renewal_runs` | planned | **run_id**, because_of, due_on, state, hash?, signing_key?, root?, renewed, lapsed, logged? | because_of → algorithms<br>hash → algorithms<br>logged → events<br>signing_key → key_versions |

### Where copies are looked for

| Table | State | Columns | Refers to |
|---|---|---|---|
| `watches` | built | **id**, kind, address, pages, hours, added_at, started, finished?, result? | - |
| `web_pages` | built | **watch**, **url**, checked, hits, seen, against | watch → watches |
| `web_copies` | built | **idx**, url, kind, wrapped_key, ciphertext | idx → events (kept by the program) |
| `connections` | built | **id**, account_id, kind, address, parts, secret, state, added_at, checked, trouble, broken, opened, found, ended? | account_id → accounts |
| `connected_items` | built | **connection**, **part**, **item**, at, what, hits, todo | connection → connections (kept by the program) |
| `hand_in_links` | built | **id**, name, secret_hash, created_at, ends?, ended, received, last? | - |
| `hand_in_waiting` | built | **id**, link, at, sealed, tries | link → hand_in_links |

### Personal copies and sealed documents

| Table | State | Columns | Refers to |
|---|---|---|---|
| `personal_docs` | built | **doc_id**, sealed, params_idx, dealers, made_at | doc_id → documents<br>params_idx → events (kept by the program) |
| `personal_draws` | built | **id**, doc_id, account_id?, key_id, asked_at, receipt? | account_id → accounts<br>doc_id → personal_docs<br>receipt → events (kept by the program)<br>key_id → recipient_keys (kept by the program) |
| `personal_shares` | built | **draw**, **segment**, commitment, pads, share | draw → personal_draws |
| `personal_copies` | built | **id**, doc_id, sha384, source, found, at | doc_id → personal_docs |
| `personal_answers` | built | **copy**, **draw**, **segment**, opened | copy → personal_copies<br>draw → personal_draws |
| `personal_fits` | built | **copy**, **draw**, idx | idx → events (kept by the program)<br>copy → personal_copies (kept by the program)<br>draw → personal_draws (kept by the program) |
| `personal_groups` | built | **copy**, draws, alike, slips, signed | copy → personal_copies |
| `witness_boxes` | built | **key_id**, alg, public_key, signature | key_id → witnesses (kept by the program) |
| `sealed_docs` | built | **doc_id**, halves | doc_id → documents |
| `sealed_halves` | built | **request**, **witness**, wrapped | request → key_requests (kept by the program)<br>witness → witness_boxes (kept by the program) |

### LeakTrace's own mail

| Table | State | Columns | Refers to |
|---|---|---|---|
| `mailboxes` | built | **account_id**, address, password | account_id → accounts |
| `mails` | built | **id**, sender, at, wrapped_key, ciphertext, in_sent | sender → accounts |
| `mail_to` | built | **mail**, **account_id**, read_at?, gone | account_id → accounts<br>mail → mails |
| `mail_files` | built | **mail**, **n**, size, sha384, doc_ids, note, ciphertext | mail → mails |

### Work and settings

| Table | State | Columns | Refers to |
|---|---|---|---|
| `settings` | built | **name**, value | - |
| `outbox` | planned | **id**, queue, body, created_at, not_before, tries, done_at? | - |
| `idempotency_keys` | planned | **who**, **key**, request, status?, answer?, ends_at | - |
| `telemetry` | planned | **device_id**, **at**, **kind**, value | device_id → devices (kept by the program) |
| `schema_migrations` | planned | **version**, applied_at, sha384 | - |
