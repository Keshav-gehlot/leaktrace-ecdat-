# LeakTrace + ECDAT: list of modules

As of 22 December 2026: 27 LeakTrace modules and 3 ECDAT modules in Python, two web pages and the Android app.
Python files are in `src/leaktrace/` and `src/ecdat/`.

**Status:** *Working* = built and covered by the automated tests. *Research* = works as a prototype for the paper, on
synthetic data, not reviewed by a cryptographer. *Candidate* = not adopted. *Test only* = never evidence.
*In progress* = being built now.

## 1. Proof of who received a document
| No. | Module | What it does | Status |
|---|---|---|---|
| 1 | `merkle.py` | Append-only log: later changes to an entry show | Working |
| 2 | `receipts.py` | Signed receipt for every document handed over; the receiver can sign too | Working |
| 3 | `witness.py` | Independent witnesses co-sign the log and refuse a rolled-back or forked one | Working |
| 4 | `gate.py` | Gives out a document key only against a valid, logged and witnessed receipt | Working |
| 5 | `pqcore.py` | Post-quantum cryptography: ML-DSA, ML-KEM, SLH-DSA, checked with NIST test vectors | Working |
| 6 | `pins.py` | Keeps a hash of the log at Cloudflare D1 and MongoDB, outside the server | Working; not yet run with the real accounts |

## 2. Finding leaked copies
| No. | Module | What it does | Status |
|---|---|---|---|
| 7 | `leakwatch.py` | Text fingerprints, table matching and the scan of public web pages | Working |
| 8 | `extract.py` | Reads text from PDF, Word, PowerPoint, Excel, Access, OpenDocument, RTF, web and text files | Working |
| 9 | `ocr.py` | Reads text in photos, screenshots and scanned PDFs (needs Tesseract) | Working |
| 10 | `agent.py` | Background check of chosen folders on a device | Working |
| 11 | `alerts.py` | Tells the security team about a finding by chat webhook or mail (Resend) | Working; no real mail sent yet |

## 3. Server, web pages and command line
| No. | Module | What it does | Status |
|---|---|---|---|
| 12 | `central.py` | Central server and database (SQLite or PostgreSQL/Neon): people, roles, devices, files, findings, security team | Working; not yet run on Neon |
| 13 | `cli.py` | The `leaktrace` command; `leaktrace start` starts everything | Working |
| 14 | `mail.py` | LeakTrace's own mail and addresses for sending files; checks files before delivery | In progress |
| 15 | `privacy.py` | Terms and privacy notice for the EU and India, consent, own data, erasure | Working; no legal review |
| W1 | `console.html` | Web console for administrator, people and security team | Working |
| W2 | `chain3d.html` | The log in 3D (Three.js) | Working |

## 4. Apps on people's devices
| No. | Module | What it does | Status |
|---|---|---|---|
| 16 | `device.py` | Shared core of all apps: connect, ask for agreement, check, withdraw | Working |
| 17 | `device_app.py` | Window app for Windows, Linux and macOS (`LeakTrace-Agent.exe`) | Working; the window was not tried on a Mac |
| 18 | `network.py` | Encrypted link between apps and server (TLS 1.3, one key per device) | Working |
| A1 | `android/` | Android app (`LeakTrace-Agent.apk`), same core | Working on an emulator; not tried on a real phone |

## 5. ECDAT: Enterprise Cryptographic Discovery and Analysis Tool
| No. | Module | What it does | Status |
|---|---|---|---|
| 19 | `ecdat/scan.py` | Searches Python, C/C++, Java and Go source code for cryptography | Working |
| 20 | `ecdat/rules.py` | The rules that say which code means which algorithm | Working |
| 21 | `ecdat/cbom.py` | Writes the inventory as a signed CycloneDX 1.6 CBOM | Working |

## 6. Keeping evidence valid when algorithms age
| No. | Module | What it does | Status |
|---|---|---|---|
| 22 | `inventory.py` | Which evidence depends on which algorithm | Research |
| 23 | `renewal.py` | Plans and checks renewal before an algorithm's end date | Research |
| 24 | `anchor.py` | Hash chain that shows evidence existed before an algorithm was broken | Research |
| 25 | `evidence.py` | Runs the renewal on the server with the administrator's dates | Working |

## 7. Naming the person behind a leak
| No. | Module | What it does | Status |
|---|---|---|---|
| 26 | `accusation.py` | Scoring rule fixed before release; limits the chance of naming an innocent person | Research |
| 27 | `embedding.py` | Marking a copy on the receiver's side, for a distributor that may cheat | Candidate |
| 28 | `testmark.py` | Invisible mark per person, only for trying the flow | Test only |

## 8. Demo and self-check
| No. | Module | What it does | Status |
|---|---|---|---|
| 29 | `demo.py` | Review 1 demonstration with nine refused attacks | Working |
| 30 | `smoke.py` | One command that checks the whole system | Working |

## Not built yet
- The real per-person watermark that survives in a leaked copy, and the protocol that opens it for an accusation. Until
  then LeakTrace shows that a copy exists and who had received the document, not who leaked it.
- ECDAT for compiled programs and containers, and the comparison with IBM CBOMkit.
- The final NIST end dates for old algorithms.
