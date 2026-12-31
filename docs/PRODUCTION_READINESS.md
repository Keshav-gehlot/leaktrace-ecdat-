# How ready LeakTrace is for real use

Audit of 26 December 2026 against the 32 points of Keshav's checklist; points 18 and 29 updated on 28 December 2026, points 5, 8, 11, 12 and 30 on 31 December 2026. **LeakTrace is ready for a demo and a small trial inside one organisation. It is not ready for production.**
What stands in the way is listed first. Running a server: [OPERATIONS.md](OPERATIONS.md).

**How the statuses are used.** *Verified*: a test, a measurement or a run on this version shows it. *Needs work*: something is missing. *Not applicable*: this design does not have the part.
*Unverified*: it is in the code or prepared, but nobody has tried it where it counts. Nothing here was tried on a hosted server or with real users, and no load was put on anybody's live system.

## What stands in the way
1. No cryptographer has reviewed the methods, no lawyer the notice, and no outsider has tested the security.
2. Programs are not signed by a known publisher, and automatic updates are off until the signing key is on GitHub.
3. The apps were tried on test machines and an emulated phone, never on people's own phones and Macs.
4. Neon, Resend, Cloudflare, MongoDB Atlas and Google were never tried with real accounts.

## Findings
| Priority | Where | What was found | Effect | State |
|---|---|---|---|---|
| P1 | server | No backup of any kind | A lost disk takes the log, the evidence and the signing keys, for good | **Fixed:** encrypted backup and restore, daily if switched on. `tests/test_ops.py` |
| P1 | accusation rule | An accuser with one helper could get an innocent person named beside that helper, in 8 to 13 of 100 documents within ten files | An innocent person in a report | **Fixed** for new documents: everybody named has to explain what the others cannot. Older documents keep the rule in their log |
| P1 | device app on Windows | While one process replaces a state file, Windows refuses the other one for a moment; the app took that for an empty file and could write the file anew without the device's code | The device loses its connection and has to be enrolled again. Seen in CI only as a failed read in the test script, never as a lost code | **Fixed:** the app waits and tries again, and writes over nothing it could not read. `tests/test_device.py` |
| P2 | server | No request times, faults only as loose text | A slow or failing server goes unnoticed | **Fixed:** times per kind of request, one JSON line per fault or slow request, `GET /health` |
| P2 | `/soc/alerts` | Sent every alert at once | Grows without limit | **Fixed:** 2,000 at a time; the console shows 100 and loads more |
| P2 | server | No limit on the number of all requests from one address | One signed-in person can slow the server for everybody | **Fixed on 28 December 2026:** 600 a minute for each person, device and address ([OPERATIONS.md](OPERATIONS.md)). `tests/test_ops.py`. Behind a proxy, requests without a sign-in have to be limited there |
| P1 | console, Timeline and Audit | In a log of more than 2,000 entries both searched only the newest 2,000 records and said "No event fits these filters", although older ones did. The panels of a person or document and the overview counted only those, the administrator could not reach older cases, and a saved list did not say which part of the log it covers | An investigator can take an unfinished search for a finished one | **Fixed on 30 December 2026:** a person, a document and the cases are looked for in the whole log. A page that shows only the newest records says so, and so does a saved list. `tests/test_workspaces.py`; the pages were walked through in a browser, as administrator and as analyst |
| P1 | console, signing out | The page only hid what it had shown. Names, addresses, documents and records of the person before stayed in it until the window was closed, also after somebody else signed in | The next person at a shared computer could read them with the browser's own tools | **Fixed on 31 December 2026:** signing out and withdrawing load the page anew. `tests/test_pages.py` |
| P2 | `/forensics/*` | Eight people at once waited 0.7 to 1.5 seconds with 20,000 entries | Slow for a security team | **Fixed on 30 December 2026:** 0.04 to 0.21 seconds if they open the same page, because they share one answer that is begun after they asked. Eight different pages: 0.6 seconds (was 1.2). `tests/test_workspaces.py` |
| P2 | updates | There is no automatic way back from a bad version | A bad version stays until the next one | **Open**, on purpose: going back would let somebody bring back a known fault. CI installs, updates and removes each version before it is published |
| P3 | start | The first scan of the server's own cryptography takes about 10 seconds | The evidence page waits for it right after a start | Runs in the background when the server starts |
| P2 (was P3) | PostgreSQL | A time limit for connecting, none for a lock or a query. This table first said that a stuck query holds one request. That was wrong: all requests share one connection | One stuck query, or a table locked by somebody else, holds the whole server | **Fixed on 28 December 2026:** 30 seconds for a lock, 5 minutes for a statement, a lost connection is noticed. `tests/test_services.py`, on PostgreSQL 16. Tried once by hand on Linux with the line cut: status 503 after 76 seconds, normal again as soon as the line was back. **Since 1 January 2027** a connection pooler that stays connected and never answers is given up after 5.5 minutes. In the tests a stand-in plays the pooler; tried once by hand with PgBouncer 1.22 (transaction mode) on Linux, frozen between two requests and in the middle of a change |
| P3 | `/accounts`, a person's timeline | Whole lists in one answer | 10,000 people: 4 ms and 0.8 MB. 20,000 events of one person: 33 ms and 2.8 MB | **Left whole on purpose:** scripts and a person's copy of their own data need all of it. What was slow is the page, 2.3 seconds in a browser with 10,000 people. Since 30 December 2026 it shows 100 rows at a time and finds the others by words: 0.2 seconds |
| P3 | Pillow 13.0.0 | CVE-2026-137940: a division by -1 in `ImageMath` crashes the program | None here: our only division there is by 20 or more | No fixed version was named yet; check again |

## The 32 points
| # | Point | Status | Evidence or what is missing | Next |
|---|---|---|---|---|
| 1 | Redis caching | Not applicable | One process; most requests take 1 to 3 ms with 20,000 entries. A second store would add a place for stale rights | Measure again with a real load |
| 2 | Debounced search | Unverified | Search waits 140 ms after the last key; no test for it | |
| 3 | Lazy images | Not applicable | The console shows no lists of pictures; pages of look-only documents load one by one | |
| 4 | WebP | Not applicable | One picture, already WebP; everything else is SVG or fonts | |
| 5 | Paged lists | Verified | Alerts and the log come in parts, the console shows 100 people, devices or shares at a time (`tests/test_pages.py`, in a browser); `/accounts` and a person's timeline stay whole, see the findings | |
| 6 | No N+1 queries | Verified | 1 to 19 queries per request, measured on 16 addresses (`scripts/load_check.py`) | |
| 7 | Brotli | Needs work | Answers are not compressed; the largest is 776 KB. Harmless on one computer | Let the proxy do it |
| 8 | Loading states | Unverified | Built in the console, looked at in a browser. `tests/test_pages.py` waits until each page has loaded, but does not look at what is shown until then | |
| 9 | Optimistic updates | Not applicable | Left out on purpose: the console must not show something as recorded before it is | |
| 10 | No layout shifts | Unverified | Not measured | Measure in a browser |
| 11 | Responsive | Unverified | No page is wider than a screen of 390 points (`tests/test_pages.py`, in Chromium); not checked on real phones | |
| 12 | Empty states | Verified | Every page of a server without people and documents opens and says something (`tests/test_pages.py`) | |
| 13 | Page transitions | Unverified | Built; motion stops when the system asks for less | |
| 14 | Argon2id | Needs work | Passwords use scrypt (N=2^15, r=8, p=3) with a salt: sound, but not what the list names | Keshav's decision; changing means converting stored passwords |
| 15 | Keys on the server only | Verified | Service keys come from `services.txt` or the environment; no secret-looking string found in tracked files (four common patterns, not a full scan) | Turn on GitHub's secret scanning |
| 16 | Roles | Verified | `tests/test_central.py`, `test_console.py`: wrong role gets 403, refusals are logged | |
| 17 | No SQL injection | Unverified | Values are always bound; only fixed table and column names are put into SQL text. Read, not attacked | Outside security test |
| 18 | Rate limits | Verified | Password sign-in, handed-in copies and all requests per person, device and address (`tests/test_ops.py`) | Behind the internet, a limit per address in the proxy, too |
| 19 | Secure cookies | Not applicable | No cookies; tokens go in a header and are stored as hashes | |
| 20 | Many servers | Not applicable | One server writes the log, on purpose: two writers could fork it | |
| 21 | Job queue | Not applicable | A few background tasks inside the server; open alerts stay in a queue and are tried three times | Later, if work piles up |
| 22 | Stateless servers | Not applicable | See 20 | |
| 23 | Load balancing | Not applicable | See 20 | |
| 24 | Circuit breakers | Unverified | Outside services have time limits, and the server works without them; no breaker | |
| 25 | Idempotency keys | Needs work | A signed session is used once, and alert mails carry a key; adding a person or document twice is not covered | |
| 26 | Backups | Verified | Made, opened again and restored in tests, SQLite only. Not tried with a real lost disk; off until configured | Switch it on; practise one restore |
| 27 | Structured logs | Verified | One JSON line per fault or slow request, without names (`tests/test_ops.py`) | |
| 28 | OpenTelemetry | Needs work | Not built. With one process, the request times show the same | Only with several services |
| 29 | Time limits | Verified | 60 seconds for a silent connection, limits on calls to outside services, on PostgreSQL locks, statements and answers (`tests/test_services.py`) | |
| 30 | Integration tests | Verified | CI runs the server on SQLite and PostgreSQL, opens every page of the console in Chrome (since 31 December 2026) and drives the programs on Windows, Linux, macOS and an Android emulator | |
| 31 | Automatic way back | Needs work | See the finding on updates | |
| 32 | 95th percentile | Verified | **System Settings, Server**; `tests/test_ops.py`. Nobody is warned when it rises | A limit that sends an alert |

## Measured
[SYNTHETIC] 200 people, 300 documents, 20,000 log entries, SQLite, 4 virtual cores

| Request | Status | Half (ms) | 95 of 100 (ms) | 95 of 100, 8 at once (ms) | Answer (KB) | Queries | Half with a tenth of the entries (ms) |
|---|---|---|---|---|---|---|---|
| `/health` | 200 | 0.6 | 0.9 | 9.0 | 0.0 | 1 | 0.6 |
| `/accounts` | 200 | 1.0 | 1.2 | 17.1 | 20.7 | 3 | 1.1 |
| `/documents` | 200 | 1.8 | 2.0 | 30.6 | 55.9 | 4 | 1.9 |
| `/devices` | 200 | 0.6 | 0.8 | 8.4 | 0.0 | 1 | 0.6 |
| `/log/head` | 200 | 0.8 | 0.9 | 10.1 | 9.6 | 5 | 0.7 |
| `/forensics/state` | 200 | 0.6 | 0.7 | 8.6 | 0.0 | 1 | 0.6 |
| `/forensics/records` | 200 | 74.4 | 87.3 | 214.0 | 775.7 | 13 | 42.9 |
| `/forensics/audit` | 200 | 39.3 | 40.6 | 95.6 | 0.8 | 11 | 4.1 |
| `/forensics/documents` | 200 | 47.0 | 50.7 | 108.8 | 122.5 | 9 | 39.4 |
| `/forensics/graph` | 200 | 89.4 | 91.4 | 213.5 | 163.9 | 17 | 44.8 |
| `/forensics/crypto` | 200 | 14.4 | 14.9 | 35.6 | 15.3 | 19 | 2.2 |
| `/accounts/1/timeline` | 200 | 0.9 | 1.1 | 19.5 | 11.7 | 2 | 0.7 |
| `/personal` | 200 | 0.8 | 0.9 | 14.4 | 0.1 | 4 | 0.9 |
| `/chain?last=400` | 200 | 0.9 | 1.0 | 20.9 | 7.0 | 4 | 0.9 |
| `/soc/alerts` | 200 | 11.6 | 12.2 | 137.0 | 405.1 | 11 | 7.8 |
| `/ops` | 200 | 0.9 | 1.0 | 11.0 | 2.1 | 1 | 0.8 |

The server itself counted 896 requests and 0 faults.

Made-up people and documents on one virtual machine, 30 December 2026, no network between browser and server: `python scripts/load_check.py 20000`. This is a check for slow spots, not a promise.

## Changing to this version
1. Nothing has to be converted: this version changes no table, and old documents keep their rule.
2. Personal copies need more marked places than before: 111 for two people who mix (was 83), 379 for three (was 204).
3. Backups stay off until somebody switches them on. Switching them on changes the privacy notice, so everybody is asked again.

**Way back:** see "When a new version does not work" in [OPERATIONS.md](OPERATIONS.md). Documents set up with the new rule cannot be judged by an older version. **Remaining risks** are the open findings and the four points at the top.
