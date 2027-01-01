# LeakTrace + ECDAT — project guide for Claude

Read this first in every session. Details live in the linked files; this page says what the
project is, what is decided, what is built, what is open, and the rules.

**Then read CONTEXT.md:** the working memory: what is being done right now, what was found, what waits. Read it again after a
summary or a restart, or when a fact is missing; update it before long runs, after decisions and results, and before a session
ends. It is public like everything here, so nothing private goes in.

## 1. What the project is
- **Who:** M.Tech Cybersecurity & Digital Forensics major project, SRMIST, team of three
 (Keshav Gehlot and two teammates). Guide: Dr. M. Jeyaselvi. Never write teammates' names or
  register numbers into this repo.
- **Name:** always "LeakTrace". Never write the project's old competition code anywhere.
- **Paper title (Keshav, 24 Dec 2026):** "How Many Copies Did You Compare? Leak Accusations Whose Error Covers the Whole Search". Review 0 deck title, unchanged: "Leak Attribution with
  Inventory-Driven Evidence Renewal – Integrating LeakTrace and the Cryptographic Discovery and
  Analysis Tool". Do not change either without Keshav.
- **Two separable modules:**
  - **LeakTrace:** binds every document release to tamper-evident evidence (signed receipts,
    an append-only Merkle log cosigned by witnesses, a key-release gate, later a per-recipient
    watermark) on post-quantum cryptography, and finds leaked copies (LeakWatch).
  - **ECDAT** = Enterprise Cryptographic Discovery and Analysis Tool (write it out in docs):
    finds the cryptography a system uses and writes a signed CycloneDX 1.6 CBOM.
- **Everything in one document (for people, dated 27 Dec 2026):** docs/PROJECT_DOCUMENT.md, with a PDF beside it (built by `scripts/document_copies.py`).
- **Methodology (1 Jan 2027):** docs/METHODOLOGY.md: what would refute each claim, the outcomes to report, rules for every experiment. Read it before running or reporting one.
- **Brief:** docs/PROJECT_BRIEF.md. **References and gap:** docs/REFERENCES.md.

## 2. Dates
- **SRM Major Project Review 1: 9 Jan 2027**, product-oriented, target TRL 3 (MVP demo +
  documents in docs/review1/). Faculty acceptance of the topic is still pending.
- Paper target: first **IEEE WIFS 2027** (Lille, 6–10 Dec 2027; deadline not announced; six pages in 2026), then a longer version to **IEEE TIFS**
  (alternative IEEE TDSC). IEEE venues only.

## 3. Novelty (candidate claim, NOT proven) — docs/NOVELTY.md (v7, read §11, then §10)
- **The paper's only main claim (Keshav, 24 Dec 2026): counted comparisons.** A leak accusation whose error limit covers every file ever compared, with a number an outsider can check.
  Closest: Kuribayashi and Funabiki 2019; STAR 2019; since Dec 2026 also Opal (arXiv 2612.20280), which counts a dishonest owner's sessions but not what the owner tries alone. Parts A and B below are kept for a later paper (docs/paper/later/), part C is in the product.
- **Keshav's direction, 24 Dec 2026:** the main point is who leaked a document, where it was uploaded, and getting it removed. As a goal this is sold
  already (docs/COMPETITORS.md: LeakRemover, DoveRunner, EchoMark, TraceReceipt with signed receipts), so the claim is that **nobody has to believe the service or our server**. The team's problem statement and gaps G1–G6, checked, with text to use: docs/PROJECT_STATEMENT.md. Order and title: decided, see above.
- **Part C (new candidate): a removal request the site can check.** A passage of the page was registered in a witnessed log earlier, shown without the rest of the
  document, its title or its recipients; also for partial and reformatted copies. Known parts, no proof written, needs witnesses hosts trust.
- **Part A (later paper): forward non-frameability.** An accusation that verifies at time T
  implies the accused really received the leaked copy, even if every public-key primitive used
  at release is broken later. Relies only on hash collision resistance (SHA-384) and a witness
  quorum at release (n witnesses, k signatures, f Byzantine, 2k − n > f).
- **Part B (secondary): inventory-driven, dependency-aware evidence renewal.** ECDAT's CBOM says
  which evidence depends on which algorithm; a planner re-anchors only those records under
  SLH-DSA before each algorithm's deadline ("deadline soundness"). The idea is public
  advice, and checking for a missed deadline is RFC 5698 Appendix A.1 (2009; ETSI TS 119 511 requires it): **neither is claimed** (NOVELTY.md §9.6). Left: algorithms a record does not name, bound labels. For our own
  receipts a planner that skips the scan does equally well once it has a fixed table of the
  primitives inside each scheme (NOVELTY.md §8.2).
- **Not novel (cite, don't claim):** proof-gated key release (Ryan 2017; Cheval et al. EuroS&P 2023),
  ledger watermark commitments (Frattolillo; Chen 2026), asymmetric Tardos fingerprinting
  (Charpentier 2011; Kiayias 2015; Bianchi–Piva 2014), PQ receipts/logs, long-term
  timestamping (RFC 4998; Wathīqa IETF draft), CBOM format.
- **Kill criterion (A):** a paper that already defines accusation soundness after a later break of
  the public-key primitives. A search never proves novelty: always say "candidate".
- Closest work still to read in full: Kiayias 2015, Chen 2026, Wathīqa -02, Li et al. 2024,
  Dilly & Martina SBSeg 2026 (part B), Rial et al. 2010, LIME (Backes et al. TDSC 2015),
  "Cryptographic Migration with Implicit Dependencies" (ACM 2026).

## 4. Decisions (do not change without asking Keshav)
- **Cryptography = NIST category 5:** ML-DSA-87 signatures, ML-KEM-1024 key wrap
  (+ HKDF-SHA-256 + AES-256-GCM bound to the receipt), SLH-DSA-SHA2-256s for renewal
  (`slh-dsa==0.2.5`, LGPL-3.0), SHA-384 log hash. Category 3 sets stay supported and tested.
  All checked against NIST ACVP vectors (20 Dec 2026).
- **Threat model (4 Dec 2026):** client-side watermark embedding; the distributor may be
  malicious at release. Server-side embedding rejected; Shamir escrow only as a later optional
  layer for accusation-time opening. The embedding protocol must keep the fingerprint hidden
  after the legacy public-key break (Bianchi–Piva 2014 and Charpentier 2011 both fail this as
  published: docs/paper/EMBEDDING_PROTOCOL.md).
- **testmark.py is TEST-ONLY** (server-side mark for trying the flow). Never evidence, never in
  the paper. A finding on someone's device is evidence to weigh, not proof they leaked.
- **LeakWatch is part of LeakTrace**, not a separate tool. On the public web: public sources only,
  robots.txt, no login. Never read encrypted chats or personal mail. Work accounts (mail, Drive) only since Keshav's request of
  23 Dec 2026: off until the notice says so, connected by each person themself, only what goes to outsiders is opened; device agent only on
  organisation-managed devices after employees are told (docs/paper/LEGAL_NOTES.md §2.1).
- **Paper rules:** references from 2021 or later (older only as the original source of an
  algorithm/standard, marked `% original source, kept` in the .bib); full version ≤ 11 pages,
  six-page WIFS version from the same source (`\ifshortversion`); AI use disclosed in Acknowledgments;
  author list is Keshav's decision.
- **Paper conventions** (same as the CROSSWITNESS paper): every number from a macro in
  docs/paper/results_defaults.tex that prints "not measured" until a script fills
  docs/paper/generated/; register in docs/paper/FILLING_RESULTS.md; red [SYNTHETIC] stamp on
  synthetic results; dated VERIFICATION_/INTERNAL_REVIEW_/CLAIM_AUDIT_ records, never
  overwritten.

## 5. What is built (src/)
| File | What it does |
|---|---|
| `leaktrace/merkle.py` | RFC 9162 Merkle log, inclusion + consistency proofs, SHA-384 default (SHA-256 selectable) |
| `leaktrace/records.py` | marks (HMAC-SHA-384 under the server's key) on every row the server acts on and on every log row, digests of the tables in the log; a row without a fitting mark counts for nothing; hourly check, `leaktrace records [--accept]`. New writes to these tables go through `records.put/change/drop`, never through SQL of their own |
| `leaktrace/package.py`, `verify.py` | evidence package (.ltp, a zip): log entries with proofs, heads, chain, keys, renewals, found copy; `leaktrace package`, `pins`, `verify --package`. `verify.py` trusts only trust.json and pins.json, must not import the server, and never says "genuine": ten points, passed / failed / not checked |
| `leaktrace/receipts.py` | per-session signed release receipts in the log; `verify_logged`; optional acknowledgement signed by the recipient (`acknowledge`, `verify_acknowledged`). Without it a receipt is no evidence about a person |
| `leaktrace/witness.py` | signed tree heads, k-of-n witness cosigning, refuses rollback and forks, keeps equivocation evidence |
| `leaktrace/witness_state.py` | witness memory across runs: pinned log key, last head, fork evidence; saved before a cosignature leaves; notes for the other witnesses (`cosign --share --compare`) |
| `leaktrace/keystore.py` | key files, encrypted when `LEAKTRACE_KEY_PASSPHRASE` is set; `leaktrace protect-keys` converts a folder |
| `leaktrace/gate.py` | key-release gate: receipt signature, known document, witnessed head, index in tree, inclusion proof, recipient acknowledgement; wraps the key with ML-KEM only to the key the recipient named |
| `leaktrace/pqcore.py` | ML-DSA, ML-KEM, SLH-DSA, HKDF, AES-GCM wrappers + ACVP vectors |
| `leaktrace/renewal.py` | renewal planner + deadline-soundness verifier; dependencies hashed into the chain and compared with the record's own; synthetic experiments |
| `leaktrace/inventory.py` | evidence-dependency map: `depends_on(record)`, CBOM refs including primitives inside a scheme, effective deadlines; refuses unmapped algorithms |
| `leaktrace/anchor.py` | hash chain over tree heads + pins from before a break (W3); backdated re-signed records refused |
| `leaktrace/accusation.py` | bias vector + threshold committed in the log before release; integer Tardos scoring; codeword must match what the recipient signed; computed bound on naming an innocent; segments from several dealers |
| `leaktrace/embedding.py`, `lettermark.py`, `opening.py` | CANDIDATE client-side delivery protocol for a malicious distributor (EMBEDDING_PROTOCOL.md, direction 5), a letter mark in Word files, and its opening for an accusation: not adopted, not reviewed, never used by the server, never evidence |
| `leaktrace/extract.py` | text of PDF, Word, PowerPoint, Excel, Access, OpenDocument, RTF, HTML and text files, old formats included; type by content, never by name; hostile input ends in `Unreadable`. Used by the server, the agent and the public scan; saved mails (.eml, .msg) and zips are opened only when somebody hands them in or a public page offers them |
| `leaktrace/ocr.py` | text in PNG, JPEG and scanned PDFs through the Tesseract program, if installed; server and public scan only, never on people's devices |
| `leaktrace/leakwatch.py` | text fingerprints (winnowed k-grams) and, for tables, pairs of values in one row in any order; `match_inside` also finds one passage of about 90 words or more inside a longer page |
| `leaktrace/webwatch.py` | LeakWatch's public web watch: sites, pages and (with a Firecrawl key) searches read on a schedule; https only, never signed in, robots.txt by RFC 9309, pauses, no private addresses, files opened in a process of their own (`leaktrace read`); a copy is logged once, the page kept encrypted, `web.gone` when it is no longer there; console tab "Public web", `/web`, once by hand with `leaktrace scan` |
| `leaktrace/takedown.py`, `notice.py`, `web/takedown.js` | removal of public copies: state of each copy from found to gone or back, request text for four legal bases (a person confirms and sends, never the server), search words only from public text; `document.committed` = salted hash tree over a document's fingerprints in the log; proof and its check at the site: `leaktrace verify --notice` (must not import the server); measured by `scripts/notice_experiment.py`. Shows earlier registration, never ownership or who uploaded |
| `leaktrace/agent.py` | low-power device agent (sync folders, Downloads, Desktop; fingerprints only; skips on battery; idle priority on Windows/Linux) |
| `leaktrace/device.py`, `device_app.py`, `device_look.py`, `network.py` | the device app around the agent: enrolment code, notice first, background process, stop and withdraw; documents, receipts, own keys, mail, own data, the system's notifications (no names, no titles); window for Windows, Linux and macOS; TLS 1.3 with a key per device (needs Python 3.13) |
| `android/` | the Android app (Chaquopy, same Python code: only the files listed in `app/build.gradle.kts` are packed; hourly job; Download and Documents only). `phone_crypto.py` stands in for the `cryptography` package there and calls `Crypto.java` (Bouncy Castle; ML-DSA, ML-KEM); `Vault.java` locks the person's keys with Android's key store. `tests/test_phone_crypto.py` runs all of it on a computer when `LEAKTRACE_TEST_BC` names Bouncy Castle's jar |
| `leaktrace/connect.py`, `web/accounts.js` | live work accounts: Gmail and Drive (OAuth, read-only) and any IMAP server; mail sent outside and Drive files open to outsiders are matched, nothing else is opened; the permission is encrypted and given back when it ends; every 15 minutes; Google tried against a stand-in only |
| `leaktrace/sharing.py` | shares of a document with a role, a group or one person, each with or without an end; tables `shares`, `people_groups`, `group_members` |
| `leaktrace/keyrequests.py`, `web/keys.js`, `web/keyrequests.js` | key requests: signed in the browser with the person's own ML-DSA-87 key (`web/pq.min.js` = @noble/post-quantum 0.8.1, built by `scripts/bundle_pq.sh`), released by the gate after k witnesses signed; "only way" switch; the page comes from the server, so against a dishonest server it is no evidence |
| `leaktrace/viewer.py`, `screencode.py` | documents a person may only look at: pages as pictures with their name and a code, no file leaves the server; a photo or typed code leads to the look (a lead; simulated photos only: docs/LOOK_ONLY_CODES.md) |
| `leaktrace/fetch.py`, `wire.py` | opens documents and sealed mail with a person's own keys on their own device (desktop app, phone, command line), backs the keys up under a passphrase and brings them to another device; refuses a changed key. `wire.py` = formats shared with the server: nothing the app uses may import `central.py`, because the app is packed without the server's pages |
| `leaktrace/watch.py` | the apps check the server: keys noted at first contact (`server.json`), the log only continues, every own receipt is in it; a mismatch is kept as evidence and stops opening until the person settles it. Blind to a server that lied from the first contact |
| `leaktrace/handin.py`, `web/handin.*` | links for people without an account to hand in a copy; public only on a port of its own (`LEAKTRACE_HAND_IN_URL`) that serves nothing else; never says whether it matched |
| `leaktrace/reworded.py` | hint (never a finding) at texts that say the same in other words (six languages; Dutch weak) and at translations by names and numbers (most are missed); handed-in files and public pages only; measured in docs/REWORDED_TEXT.md |
| `leaktrace/wording.py`, `personal.py`, `web/personal.js` | EXPERIMENTAL, off by default: personal copies, each in a wording of its own, drawn by witnesses; finds one, two or three people who mix theirs (111 places for two, 379 for three, 160 for one of two alone); everybody named has to explain what the others cannot (`accusation.explained`, since 26 Dec 2026; older documents keep their logged rule). The counting is proven and machine-checked for any number of files (`proofs/`, `scripts/personal_proof.py`, docs/PERSONAL_COPIES_PROOF.md), not reviewed. A lead, never proof; not the adoption of direction 5; not forward non-frameable (ML-KEM channel) |
| `leaktrace/looks.py` | counted comparisons (docs/COUNTED_COMPARISONS.md): the witness numbers and signs every compared file, the number stands in the log before there is a result, the rule gets stricter (`accusation.stage`), `verify.py` recounts. **The paper's main claim, a candidate** (docs/NOVELTY.md §11); `scripts/search_experiment.py`, `looks_cost.py` (cost), `leak_formats_experiment.py` (real files, simulated photos) |
| `leaktrace/sealed.py` | sealed documents (half of the key with a witness, which runs the gate itself) and sealed mail (to the people's own keys); off until the notice says so; `sealed_only` makes the server refuse everything else |
| `leaktrace/update.py`, `scripts/update_key.py` | automatic updates after a push to main: list of files signed with SLH-DSA, checked on every device; off until Keshav makes the key (docs/INSTALL.md, Updates). Publisher signing prepared, never run: docs/SIGNING.md |
| `scripts/build_installers.py`, `scripts/installer/`, `scripts/installer_e2e.py` | installers for Windows (Inno Setup), macOS (.pkg) and Linux (.deb, .rpm), built and installed, updated and removed in CI |
| `leaktrace/privacy.py` | terms and privacy notice (GDPR, DPDP Act and Rules), consent per version, own data, requests, erasure that leaves the log intact; docs/PRIVACY.md |
| `leaktrace/evidence.py` | renewal of the server's receipts under SLH-DSA on dates the administrator enters |
| `leaktrace/ops.py` | running a server (docs/OPERATIONS.md, readiness audit: docs/PRODUCTION_READINESS.md): encrypted backup and restore, daily once the notice names it, `/health`, `/ops` (times per kind of request), a share of requests for each person, device and address, one JSON line per fault or slow request, never with names |
| `leaktrace/alerts.py` | message to a webhook (`LEAKTRACE_ALERT_URL`) or by mail through Resend for a new finding, without personal data |
| `leaktrace/pins.py` | pins of the anchor chain at Cloudflare D1 and MongoDB, about hourly; `verify_receipt` and the console use them; all optional services and their settings: docs/SERVICES.md |
| `leaktrace/mail.py` | addresses and mailboxes inside LeakTrace; protected documents reach only people who may open them; ordinary mail is not end-to-end encrypted (sealed mail: `sealed.py`) |
| `leaktrace/workspaces.py`, `web/` | forensic workspaces (`/forensics/*`, admin and `soc`): stored records only, four states (verified, pending, failed, historical), "recorded" is never shown as "verified"; fonts, Lucide icons, anime.js, Cytoscape.js, all served locally |
| `leaktrace/chain3d.html`, `three/` | the log in 3D at `/3d` (Three.js r181 from npm, unchanged files; models from `scripts/blender_log.py`) |
| `leaktrace/central.py` | central server + DB (SQLite or PostgreSQL): person accounts, devices, documents, signed releases, findings, per-person timeline, witness cosigning, role-based file sharing (encrypted at rest), SOC side |
| `leaktrace/console.html` | web console served at `/` by central.py (admin, person, SOC, receipt check) |
| `leaktrace/cli.py` | `leaktrace` command; `leaktrace start` = server + console in one step; `keys` and `open --keys` = opens signed by the person; `report` hands in files; `scripts/build_apps.py` builds the programs, `.github/workflows/build.yml` builds and drives them on Windows, Linux, macOS and an Android emulator |
| `leaktrace/testmark.py` | TEST-ONLY per-person invisible mark |
| `leaktrace/demo.py` | Review 1 demo: release → log → witnesses → key release, 9 refused attacks, ECDAT self-scan |
| `ecdat/` | source scanner (Python, C/C++, Java, Go), compiled programs and archives (`binary.py`), container images (`image.py`), NIST IR 8547 end dates (`nist.py`), signed CycloneDX 1.6 CBOM; `scripts/compare_cbomkit.py` |

Look of every interface ("Obsidian Evidence", Keshav's brief of 22 Dec 2026): palette and motion in `web/look.css`, `device_look.py` and `android/…/Ui.java`; status is always icon + word + colour; motion stops when the system asks for less.

Central server roles: **admin** (env `LEAKTRACE_ADMIN_TOKEN`) manages accounts, devices,
documents, roles; **person tokens** open files their role allows (every open a signed receipt,
every refusal logged); **role `soc`** gets `/soc/*` routes (alerts, timelines,
identify, integrity; read-only except adding case notes and starting a check of the whole log), every SOC lookup logged on the analyst's own timeline; **device tokens**
for agents, which also show their person's own documents and mail. `/web` is for admin, and read-only for `soc`. API list: docstring at the top of `central.py`. People and devices get 403 `needs_notice`
until they agreed to the current privacy notice; a policy change is a new version and asks again.

## 6. How to run and test
Windows (Command Prompt), from this folder:
```bat
.venv\Scripts\activate.bat
python -m pytest -q            :: all tests must pass (1191 on 28 Dec 2026, and 3 more of the window since 29 Dec; 1576 with PostgreSQL, MongoDB, a browser and Bouncy Castle's jar for the phone tests)
python scripts\smoke.py        :: end-to-end check, must end "ALL PASS"
python -m pip install -e ".[dev,browser]"
set LEAKTRACE_TEST_BROWSER=chrome
python -m pytest -q tests/test_pages.py   :: opens every page of the console in Chrome, without a window; run it after every change to console.html or web/
python -m leaktrace.demo       :: Review 1 demo
```
Built programs (exe, apk) without Python: docs/INSTALL.md. First-time setup and PowerShell/scheduled-task steps: WINDOWS.md. Full manual walkthrough
(server, people, sharing, SOC, agent, public scan, test-only identify): TESTING.md.
CI (.github/workflows/ci.yml): Python 3.10/3.12/3.13/3.14 on Linux, Windows, the central
tests on PostgreSQL 16, and every page of the console in Chrome. Push to main only when CI is green.

Review 1 numbers come from the tests: after adding tests, map each new test in
`scripts/review1_testcases.py` (CASES) and run it to regenerate docs/review1/test_cases.md, then
update the counts in docs/review1/*.md **and in the slides, handbook and validation form** (docs/review1/submission/, edited
in place: they have no Markdown source; slides 5, 6, 11, 13, 14, 15 and 17 hold numbers) and rebuild the other Word files, the guide and the
project PDF with `python scripts/document_copies.py`. The generator refuses criteria that are not in the backlog.

## 7. Open work (AUTOPILOT.md is the queue; work it in order)
- **Research (blocks the watermark):** choose the client-side embedding protocol (direction 5 is written and prototyped; it needs
  about 1,000 to 6,000 readable blocks per document; simulated pages carry enough with
  letter shifts, real photos are not measured yet: `scripts/page_capacity.py`; a prototype for Word files names simulated
  leakers, and removing the character spacing defeats it: `scripts/lettermark_experiment.py`; Word and PowerPoint files keep
  such shifts, slides and small tables hold few of them: `scripts/format_capacity.py`); design the
  accusation-time opening protocol; security games for a distributor corrupted from the start;
  bounded-compromise threat model (W2); game-based definitions and proof sketch.
- **Code:** the watermark in the product (only the research prototype exists; needs direction 5 adopted and reviewed); ECDAT against IBM CBOMkit on independently labelled code (first run: docs/ECDAT_VS_CBOMKIT.md).
- **Architecture (docs/architecture/, 23 Dec 2026; Keshav's go-ahead to fill the gaps the same day):** PostgreSQL = authority on relations, never on whether evidence is genuine. Steps 0 (marks and digests, `records.py`) and 1 (fast log) are done, and of step 3 the evidence package with its offline verifier; the new relation tables and step 4 onwards are open; step 2 replaces the web server and waits until after Review 1.
- **Product:** the server tried on the real Neon, Resend, D1 and Atlas accounts (keys are Keshav's to make); programs signed by a known publisher; HSM/KMS option for the key store; connected accounts tried
  with a real Google client, Microsoft 365 and shared drives; notice in Indian
  languages and a lawyer's review of it; the app tried on real phones and a real Mac; personal copies tried with real people (docs/PERSONAL_TEST.md); the update key put on GitHub (made 24 Dec 2026, Keshav holds it; never ask for its content); the Android app registered with Google,
  which blocks unknown makers from 2027 on, country by country (docs/SIGNING.md).
- **Paper:** rebuilt 24 Dec 2026 around counted comparisons, full and six-page version from one source; counting machine-checked, step to the protocol by hand and unreviewed;
  simulated recipients only. Open: cryptographer's review, real photos and prints, people. The old draft waits in docs/paper/later/.
- **Blocked on Keshav:** faculty acceptance; an applied cryptographer to review the
  non-frameability proof; a real phone to try the Android app on.

## 8. Rules
- Never commit secrets, keys, `.env`, `leaktrace-keys/`, `*.db`, raw/private data.
- Never commit teammates' names, register numbers, signatures or stand-up records: the Review 1
  forms and deck with those are built outside the repo and sent to Keshav directly.
- This folder also holds Keshav's own files: never `git add -A` / `git add .`; add files by name.
- Never plant faults or deliberately break code to test the tests; test refusal and edge cases
  directly.
- Never invent results, numbers, citations or novelty. Unknown = "not measured" or
  [CITATION NEEDED]. Never call an AI reading a peer review.
- Ask before deleting anything. Never force-push or rewrite history.
- Keep code lean: reuse what is here, stdlib first, no new dependency without a reason.
