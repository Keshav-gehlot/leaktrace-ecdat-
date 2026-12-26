# How ready LeakTrace is for real use

Audit of 26 December 2026 against the 32 points of Keshav's checklist. **LeakTrace is ready for a demo and a small trial inside one organisation. It is not ready for production.**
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
| P2 | server | No request times, faults only as loose text | A slow or failing server goes unnoticed | **Fixed:** times per kind of request, one JSON line per fault or slow request, `GET /health` |
| P2 | `/soc/alerts` | Sent every alert at once | Grows without limit | **Fixed:** 2,000 at a time; the console shows 100 and loads more |
| P2 | server | No limit on the number of all requests from one address | One signed-in person can slow the server for everybody | **Open.** On one computer the risk is small; behind the internet the proxy has to do it |
| P2 | `/forensics/*` | Eight people at once wait 1 to 2.4 seconds with 20,000 entries | Slow for a security team | **Open.** Fast enough for one or two people |
| P2 | updates | There is no automatic way back from a bad version | A bad version stays until the next one | **Open**, on purpose: going back would let somebody bring back a known fault. CI installs, updates and removes each version before it is published |
| P3 | start | The first scan of the server's own cryptography takes about 10 seconds | The evidence page waits for it right after a start | Runs in the background when the server starts |
| P3 | PostgreSQL | A time limit for connecting, none for a single query | A stuck query holds one request | Open |
| P3 | `/accounts`, a person's timeline | Whole lists in one answer | 21 KB with 200 people; matters from many thousands | Open |
| P3 | Pillow 13.0.0 | CVE-2026-137940: a division by -1 in `ImageMath` crashes the program | None here: our only division there is by 20 or more | No fixed version was named yet; check again |

## The 32 points
| # | Point | Status | Evidence or what is missing | Next |
|---|---|---|---|---|
| 1 | Redis caching | Not applicable | One process; most requests take about 4 ms with 20,000 entries. A second store would add a place for stale rights | Measure again with a real load |
| 2 | Debounced search | Unverified | Search waits 140 ms after the last key; no test for it | |
| 3 | Lazy images | Not applicable | The console shows no lists of pictures; pages of look-only documents load one by one | |
| 4 | WebP | Not applicable | One picture, already WebP; everything else is SVG or fonts | |
| 5 | Paged lists | Needs work | Alerts and the log are bounded; accounts and timelines are not | Page them before thousands of people |
| 6 | No N+1 queries | Verified | 1 to 19 queries per request, measured on 16 addresses (`scripts/load_check.py`) | |
| 7 | Brotli | Needs work | Answers are not compressed; the largest is 776 KB. Harmless on one computer | Let the proxy do it |
| 8 | Loading states | Unverified | Built in the console, looked at in a browser, no test | |
| 9 | Optimistic updates | Not applicable | Left out on purpose: the console must not show something as recorded before it is | |
| 10 | No layout shifts | Unverified | Not measured | Measure in a browser |
| 11 | Responsive | Unverified | Narrow layout exists; not checked on real phones | |
| 12 | Empty states | Unverified | Built in the lists; no test | |
| 13 | Page transitions | Unverified | Built; motion stops when the system asks for less | |
| 14 | Argon2id | Needs work | Passwords use scrypt (N=2^15, r=8, p=3) with a salt: sound, but not what the list names | Keshav's decision; changing means converting stored passwords |
| 15 | Keys on the server only | Verified | Service keys come from `services.txt` or the environment; no secret-looking string found in tracked files (four common patterns, not a full scan) | Turn on GitHub's secret scanning |
| 16 | Roles | Verified | `tests/test_central.py`, `test_console.py`: wrong role gets 403, refusals are logged | |
| 17 | No SQL injection | Unverified | Values are always bound; only fixed table and column names are put into SQL text. Read, not attacked | Outside security test |
| 18 | Rate limits | Needs work | Password sign-in and handed-in copies are limited, other requests are not | Proxy, or a limit per person |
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
| 29 | Time limits | Verified | 60 seconds for a silent connection, limits on calls to outside services. Not for single PostgreSQL queries | See P3 |
| 30 | Integration tests | Verified | CI runs the server on SQLite and PostgreSQL and drives the programs on Windows, Linux, macOS and an Android emulator | |
| 31 | Automatic way back | Needs work | See the finding on updates | |
| 32 | 95th percentile | Verified | **System Settings, Server**; `tests/test_ops.py`. Nobody is warned when it rises | A limit that sends an alert |

## Measured
The final table follows; a first run was made while other programs used the computer.

## Changing to this version
1. Nothing has to be converted: this version changes no table, and old documents keep their rule.
2. Personal copies need more marked places than before: 111 for two people who mix (was 83), 379 for three (was 204).
3. Backups stay off until somebody switches them on. Switching them on changes the privacy notice, so everybody is asked again.

**Way back:** see "When a new version does not work" in [OPERATIONS.md](OPERATIONS.md). Documents set up with the new rule cannot be judged by an older version. **Remaining risks** are the open findings and the four points at the top.
