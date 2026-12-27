# LeakTrace + ECDAT: list of modules

As of 26 December 2026: 55 LeakTrace modules and 6 ECDAT modules in Python, the web console, the 3D page and the Android app.
Python files are in `src/leaktrace/` and `src/ecdat/`.

**Status:** *Working* = built and covered by the automated tests. *Research* = works as a prototype for the paper, on
synthetic data, not reviewed by a cryptographer. *Candidate* = not adopted. *Test only* = never evidence.

## 1. Proof of who received a document
| No. | Module | What it does | Status |
|---|---|---|---|
| 1 | `merkle.py` | Append-only log: later changes to an entry show | Working |
| 2 | `records.py` | A mark on every row the server acts on, so that a change made in the database behind its back is noticed and has no effect | Working |
| 3 | `package.py`, `verify.py` | One file with the evidence behind a finding or a document, and the check of it without the server and its database | Working |
| 4 | `receipts.py` | Signed receipt for every document handed over; the receiver can sign too | Working |
| 5 | `witness.py` | Independent witnesses co-sign the log and refuse a rolled-back or forked one | Working |
| 6 | `gate.py` | Gives out a document key only against a valid, logged and witnessed receipt | Working |
| 7 | `pqcore.py` | Post-quantum cryptography: ML-DSA, ML-KEM, SLH-DSA, checked with NIST test vectors | Working |
| 8 | `keystore.py` | Keeps the server's and witnesses' key files, encrypted under a passphrase | Working |
| 9 | `witness_state.py` | What a witness remembers between runs, so that it cannot be led to sign a fork | Working |
| 10 | `pins.py` | Keeps a hash of the log at Cloudflare D1 and MongoDB, outside the server | Working; not yet run with the real accounts |

## 2. Finding leaked copies
| No. | Module | What it does | Status |
|---|---|---|---|
| 11 | `leakwatch.py` | Text fingerprints and table matching; also finds a passage inside a longer page | Working |
| 12 | `extract.py` | Reads text from PDF, Word, PowerPoint, Excel, Access, OpenDocument, RTF, web and text files | Working |
| 13 | `ocr.py` | Reads text in photos, screenshots and scanned PDFs (needs Tesseract) | Working |
| 14 | `agent.py` | Background check of chosen folders on a device | Working |
| 15 | `alerts.py` | Tells the security team about a finding by chat webhook or mail (Resend) | Working; no real mail sent yet |
| 16 | `webwatch.py` | Reads chosen public sites, pages and search results on a schedule, by each site's rules, and keeps the page where a copy was found | Working; web search not yet run with a real key |
| 17 | `connect.py` | Reads the sent mail and Drive files of work accounts that people connect themselves, and opens only what goes to outsiders | Working on a real mail server; not yet run with a real Google account |
| 18 | `reworded.py` | Hint at texts that say the same in other words, in six languages, and at translations, for handed-in files and public pages ([measured](REWORDED_TEXT.md)) | Working; a hint, never a finding; weak for Dutch and for translations |
| 19 | `screencode.py` | The code on a page that may only be looked at, and finding it again in a photo ([measured](LOOK_ONLY_CODES.md)) | Working on simulated photos; no real phone tried |
| 20 | `handin.py`, `web/handin.html` | Links with which people without an account hand in a copy, and the page behind them | Working; not yet run behind a public address |

## 3. Server, web pages and command line
| No. | Module | What it does | Status |
|---|---|---|---|
| 21 | `central.py` | Central server and database (SQLite or PostgreSQL/Neon): people, roles, devices, files, findings, security team | Working; not yet run on Neon |
| 22 | `cli.py` | The `leaktrace` command; `leaktrace start` starts everything | Working |
| 23 | `mail.py` | LeakTrace's own mail and addresses for sending files; checks files before delivery | Working inside LeakTrace only |
| 24 | `workspaces.py` | Evidence timeline, attribution graph, cryptographic inventory and audit, each fact with its source record | Working |
| 25 | `privacy.py` | Terms and privacy notice for the EU and India, consent, own data, erasure | Working; no legal review |
| 26 | `sharing.py` | Who may open what: shares with roles, groups and single people, each with or without an end | Working |
| 27 | `keyrequests.py` | Key requests: signed by the person, released by the gate only after witnesses have signed the log | Working |
| 28 | `viewer.py` | Shows a document as pictures with the person's name, so that no file leaves the server | Working; a screen can be photographed |
| 29 | `fetch.py`, `wire.py` | Opens documents and sealed mail with keys that stay on the person's device, for the apps and the command line, and backs the keys up; the message formats the server and these programs share | Working |
| 30 | `sealed.py` | Documents and mail that the server cannot read alone: half of each key lies with a witness | Working; not reviewed by a cryptographer |
| 31 | `update.py` | Installs a new version after its signature was checked | Working in tests; the project's signing key is made, but not on GitHub yet |
| W1 | `console.html`, `web/` | Web console for administrator, people and security team, with the four workspaces | Working |
| W3 | `web/keys.js`, `web/keyrequests.js`, `web/accounts.js` | The person's keys in the browser (post-quantum, library `@noble/post-quantum`), the key request screen and the work accounts | Working; the library is not independently audited |
| W2 | `chain3d.html` | The log in 3D (Three.js, models made with Blender by `scripts/blender_log.py`) | Working |

## 4. Apps on people's devices
| No. | Module | What it does | Status |
|---|---|---|---|
| 32 | `device.py` | Shared core of all apps: connect, ask for agreement, check, withdraw | Working |
| 33 | `device_app.py`, `device_look.py` | Window app for Windows, Linux and macOS (`LeakTrace-Agent.exe`) and its look and motion | Working; the window was not tried on a Mac |
| 34 | `network.py` | Encrypted link between apps and server (TLS 1.3, one key per device) | Working |
| 35 | `watch.py` | The apps check the server: keys noted at first contact, the log only grows, every own receipt is in it | Working |
| I1 | `scripts/installer/`, `scripts/build_installers.py` | Installers for Windows, macOS and Linux; removing the app withdraws the person's agreement | Working, tried by machine on all three; not signed by a known publisher |
| A1 | `android/` | Android app (`LeakTrace-Agent.apk`), same core. `phone_crypto.py` and `Crypto.java` give it the post-quantum cryptography (Bouncy Castle), `Vault.java` locks the person's keys | Working on an emulator; not tried on a real phone |

## 5. ECDAT: Enterprise Cryptographic Discovery and Analysis Tool
| No. | Module | What it does | Status |
|---|---|---|---|
| 36 | `ecdat/scan.py` | Searches Python, C/C++, Java and Go source code for cryptography | Working |
| 37 | `ecdat/rules.py` | The rules that say which code means which algorithm | Working |
| 38 | `ecdat/binary.py` | Looks into compiled programs, Java and Android archives, certificates and keys | Working; packed programs are not seen |
| 39 | `ecdat/image.py` | Looks into container images as the running container sees them | Working |
| 40 | `ecdat/nist.py` | End dates from the final NIST IR 8547 | Working |
| 41 | `ecdat/cbom.py` | Writes the inventory as a signed CycloneDX 1.6 CBOM | Working |

## 6. Keeping evidence valid when algorithms age
| No. | Module | What it does | Status |
|---|---|---|---|
| 42 | `inventory.py` | Which evidence depends on which algorithm | Research |
| 43 | `renewal.py` | Plans and checks renewal before an algorithm's end date | Research |
| 44 | `anchor.py` | Hash chain that shows evidence existed before an algorithm was broken | Research |
| 45 | `evidence.py` | Runs the renewal on the server with the administrator's dates | Working |

## 7. Naming the person behind a leak
| No. | Module | What it does | Status |
|---|---|---|---|
| 46 | `accusation.py` | Scoring rule fixed before release; limits the chance of naming an innocent person | Research |
| 47 | `embedding.py` | Marking a copy on the receiver's side, for a distributor that may cheat | Candidate |
| 48 | `lettermark.py` | A mark made of letters moved by 0.07 mm in a Word file | Research, candidate |
| 49 | `opening.py` | Opens the mark after a leak: only what passes is shown, and anybody can repeat the check | Research, candidate |
| 50 | `wording.py` | A mark made of words: "for example" in one copy, "for instance" in another | Research, candidate |
| 51 | `personal.py` | Personal copies on the server, with witnesses who draw the wordings; finds one, two or three people who mix theirs; off by default | Experimental, a lead and never proof; counting proven in `proofs/`, not reviewed |
| 52 | `testmark.py` | Invisible mark per person, only for trying the flow | Test only |

## 8. Demo and self-check
| No. | Module | What it does | Status |
|---|---|---|---|
| 53 | `demo.py` | Review 1 demonstration with nine refused attacks | Working |
| 54 | `smoke.py` | One command that checks the whole system | Working |

## Added on 24 December 2026: getting public copies removed
| No. | Module | What it does | Status |
|---|---|---|---|
| 55 | `takedown.py` | Follows each public copy from found to gone, writes the request to the site, makes the proof, suggests search words for more copies | Working; no request sent to a real site yet |
| 56 | `notice.py` | The proof itself and its check on the site's own computer (`leaktrace verify --notice`) | Working; not reviewed |

## Added on 24 December 2026: counted comparisons
| No. | Module | What it does | Status |
|---|---|---|---|
| 57 | `looks.py` | A signed number for every file that is compared with personal copies, in the log before there is a result, so that nobody can hide how often they tried ([COUNTED_COMPARISONS.md](COUNTED_COMPARISONS.md)) | Working; the counting is proven, not reviewed. The paper's main candidate |

## Added on 26 December 2026: running a server
| No. | Module | What it does | Status |
|---|---|---|---|
| 58 | `ops.py` | Encrypted backups that are opened again before they count, restore, daily backups, how long requests take, one line for each fault ([OPERATIONS.md](OPERATIONS.md)) | Working; SQLite only, off until configured; restore never practised after a real loss |

## Not built yet
- A per-person watermark that counts as evidence. Personal copies are in the product as an experiment: their counting is proven ([PERSONAL_COPIES_PROOF.md](PERSONAL_COPIES_PROOF.md)), but nobody outside the
  project has reviewed them, real photos and prints are not measured, and rewriting the text removes the mark. So LeakTrace
  still shows that a copy exists and who had received the document, not who leaked it.
- A fair comparison of ECDAT with IBM CBOMkit on code labelled by somebody else. A first comparison on CBOMkit's own
  tests is in [ECDAT_VS_CBOMKIT.md](ECDAT_VS_CBOMKIT.md).
- Programs signed by a known publisher: the build is ready for it, a certificate is missing ([SIGNING.md](SIGNING.md)). An iPhone app.
