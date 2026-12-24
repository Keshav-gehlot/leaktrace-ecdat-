# LeakTrace architecture 3: implementation specification

Proposal of 23 December 2026, for approval before any code is written. Part 1 is the [database schema](1_ER_DIAGRAM.md), part 2 the [system architecture](2_SYSTEM_ARCHITECTURE.md).

## 1. Rules for the whole change

- Every existing path of the API, every stored record and every installed app keeps working.
- Everything that counts as evidence goes through the log first, in one transaction with its relation rows.
- An offline check never opens a database connection.
- Redis, the object store and Cassandra can each be missing: LeakTrace then works slower or without that feature, never with weaker evidence.
- No new cryptography. The algorithms and libraries stay as they are.

## 2. PostgreSQL

**Schema:** [schema.sql](schema.sql), 24 new tables, one view and the rules that protect the log. It is the first numbered migration. `schema_migrations` records each file that was run, with its hash.

**Three database users** instead of one:

| User | Rights |
|---|---|
| owner | changes the schema; used only while updating |
| `lt_app` | reads and writes, but may not change or delete `events`, `heads`, `cosignatures` or `witnesses`. Erasure goes through one function, `empty_entry`, which can only empty a record |
| `lt_read` | reads for reports; no sign-in keys, wrapped keys or mail |

They are in [roles.sql](roles.sql). I tested them on PostgreSQL 16: every forbidden change was refused, and emptying a record worked.

**Connections:** a pool of 10 for each API process instead of today's one shared connection. A statement may take 15 seconds.

**One writer for the log:** a transaction lock (`pg_advisory_xact_lock`) replaces locking the whole table. Inside it: take the next number, write the entry, write the relation rows, update `log_nodes`, write the outbox.

**Catching up:** a process that sees a longer log reads only the new entries. Today it reads all of them again.

**Index:** `events(account_id, idx DESC)`. It cut the lookup of a person's 100 newest records among 222,000 from 6.8 ms to 0.9 ms.

**Backups:** daily, kept for 35 days at most, because an erased file key lives on in them. This number is a proposal; the privacy notice has to name it.

## 3. REST API with FastAPI

- **Same paths.** The existing routes, about 95 of them, move over unchanged, because installed apps call them. New routes come beside them.
- **Three listeners, as today:** main (8750), devices (8751) and hand-in (8752). I tried the device link: FastAPI's web server uvicorn 0.58 carries TLS 1.3 with a key for each device, and refused a wrong key. It has no setting for this, so the TLS context is set in code, and a test must guard it at every update.
- **Ordinary functions, not `async`,** because the evidence code is synchronous. Several processes use several cores.
- **Errors** stay `{"error": "reason"}`. 401 not signed in, 403 not allowed (logged), `needs_notice` before the notice is agreed to, 409 already done, 413 too big, 429 too often.
- **Sending twice:** a request with an `Idempotency-Key` is carried out once. The same key with other content is refused.
- **Files** may be sent and fetched as a plain stream. The old JSON form stays for installed apps.
- **The description** at `/openapi.json` needs the administrator's token.

New routes:

| Route | Who | Does |
|---|---|---|
| `GET /releases?doc=&person=&before=` | administrator, security team | releases by relation |
| `GET /findings?doc=&seen_in=&strength=&before=` | administrator, security team | findings with the reasons for each name |
| `POST /cases`, `GET /cases`, `GET /cases/{id}` | security team | cases |
| `POST /cases/{id}/findings`, `POST /cases/{id}/status` | security team | add a finding, change the status; each is a log entry |
| `POST /evidence/packages` → 202 and a number | security team | order a package for a case |
| `GET /evidence/packages/{id}`, `…/file` | security team | state, and the file; every download is logged |
| `GET /evidence/affected?algorithm=` | administrator | what rests on an algorithm |
| `POST /evidence/renewals` → 202, `GET /evidence/renewals` | administrator | plan or start a renewal, see earlier ones |
| `POST /inventory/scans`, `GET /inventory/scans` | administrator, ECDAT | hand in a signed CBOM, list them |
| `GET /inventory/scans/{id}?compare={id}` | administrator, security team | an inventory, or what changed |
| `GET /keys`, `POST /keys/{purpose}/next` | administrator | numbers and states of keys; put a prepared key into use |
| `GET /verifications?record=` | administrator, security team | earlier checks of a record, as notes |
| `PUT /documents/{id}/content`, `GET /files/{id}/content` | as today | a file as a stream |
| `GET /health` | anyone on the server's computer | is it running, are the stores there |

Every list returns at most 100 rows and a mark for the next page.

## 4. Redis queues

**The outbox in PostgreSQL is the queue. Redis is the doorbell.** A job is written in the same transaction as its cause, then its number goes into a Redis stream. Without Redis, workers look into the outbox every few seconds.

| Queue | Job holds | Tries | Then |
|---|---|---|---|
| `match` | object number | 5 | compare with the fingerprints, log a finding |
| `web` | watch number | 3 | read public pages |
| `accounts` | connection number | 3 | read work accounts that people connected |
| `package` | package number | 3 | build an evidence package |
| `inventory` | scan number | 3 | fill the index tables from a CBOM |
| `renewal` | run number | 3 | renew evidence; one run at a time |
| `pins` | state of the log | until done | send the chain value to the outside stores |
| `alert` | entry number | 5 | tell the security team |
| `purge` | - | daily | erase what is past its keeping time |

- A job can run twice after a crash. Each worker therefore checks first whether the result is already there.
- A job whose worker died is taken over after 5 minutes. After the last try it stays in the outbox as failed, and the console shows it.
- **Counters:** sign-in tries, requests a minute, hand-ins for each link. If Redis is missing, sign-in tries are counted in PostgreSQL, so the protection never drops out.
- **Never in Redis:** names, texts, file contents, keys, sign-in keys in the clear.
- Redis 8 can be used under the AGPLv3; Valkey is a compatible program under the BSD licence. LeakTrace would use only commands that both have.

## 5. Evidence storage

**MinIO is no longer an option.** Its public repository was archived on 25 April 2026, and its maker publishes no more ready-made programs or security fixes. LeakTrace should speak the S3 interface and let the organisation choose.

| Store | Licence | Write-once lock, according to its own documentation |
|---|---|---|
| **SeaweedFS (proposed)** | Apache 2.0 | yes, also against its administrator |
| Ceph | - (not checked) | yes; meant for several machines |
| RustFS | Apache 2.0 | yes |
| Garage | - (not checked) | **no** |

I have read about these locks, not tried them. Step 4 begins with trying to delete a locked file as the store's administrator. The lock works through the S3 interface: whoever holds the disks can still destroy data, but not change it unnoticed.

| Bucket | Content | Locked |
|---|---|---|
| `documents` | registered files | no, they can be removed |
| `evidence` | copies as they were found | until the keeping time ends |
| `packages` | evidence packages | until the keeping time ends |
| `inventory` | signed CBOM files | as long as evidence refers to them |
| `checkpoints` | signed states of the log, witnesses' signatures, renewals | 10 years, no personal data |

- **Writing:** the file goes to the store first, the database row second. A file without a row is removed after a day.
- **Encryption:** before it leaves the server, with a key for each file. The store sees a random number as the name.
- **Size:** 24 MB for each file, as today. Larger files need encryption in pieces, for which I would use an existing library, not write one.
- **One-computer edition:** a folder instead of S3, without a lock.

### The evidence package

One file that somebody without LeakTrace's database can check:

| Part | Content |
|---|---|
| `manifest.json` | what is inside, with SHA-384 of each part |
| `entries.jsonl` | the log entries with their content, salt and proof of place |
| `log/` | signed state of the log, witnesses' signatures, the hash chain |
| `renewals/` | every renewal of these entries |
| `inventory/` | the CBOM a renewal refers to |
| `copies/` | the found copy, if the case needs it |
| `READ_ME.txt` | what this package shows and what it cannot show |

As built, `log/chain.json` holds the hash chain and `keys.json` the public keys. The package can be encrypted to one person's own key (`--to`). Making one goes into the log. Then:

```bash
leaktrace verify --package finding-12.ltp --trust trust.json --pins pins.json --k 2
```

`trust.json` holds the public keys, noted once at the beginning. `pins.json` is read from the outside stores directly (`leaktrace pins`). The verifier checks in this order:

1. every part matches the manifest,
2. every key in the package is one from `trust.json`,
3. every entry matches its content and its place in the log,
4. enough witnesses signed that state,
5. each receipt carries the server's signature,
6. and, separately, the person's, with a key that was compared with that person,
7. person and document match the entry that binds them,
8. each renewal was made in time, by the server's dates or by one's own (`--dates`),
9. the outside pins fit the hash chain and cover the receipts,
10. the found copy is the file the finding was made with.

Each point ends as *passed*, *failed* or *not checked*, with the reason. There is no overall "genuine". The package says what was left out of it. The last line always reads: "This shows who received the document. It does not show who leaked it."

## 6. ECDAT

1. ECDAT scans a program, a container image or source code and signs its inventory (CycloneDX 1.6). This can run on the build server after each change.
2. `POST /inventory/scans` checks the signature against a key the administrator entered before, stores the file, and logs its hash.
3. A worker fills `crypto_scans`, `crypto_assets` and `crypto_dependencies`.
4. End dates come from NIST IR 8547 or from the administrator. The source stands beside each date.
5. Every day a worker reads `affected_evidence`. For evidence whose algorithm ends within the margin it plans a renewal.
6. The renewal reads the algorithms from each record itself, signs once for the whole batch, and logs the run.
7. Evidence that is too late is shown as *lapsed*. It is never quietly renewed.

**An honest limit for the paper:** for LeakTrace's own receipts, a fixed table of what is inside each algorithm does as well as a scan, as measured earlier. The scan is worth its effort for programs around LeakTrace and for records from elsewhere. "Database-aware evidence lifecycle management" is a description of this design, not a claim of novelty. I have not searched the literature for it.

## 7. Order of work

Each step can be used by itself, and the next one starts only when "done when" is true.

| Step | Work | Done when |
|---|---|---|
| **0** | Close the gap: bind person and document to each release, compare tables with the log, fingerprints and sign-in keys in the log | **done, 24 December 2026:** `scripts/dba_check.py` prints no "nobody", and runs on every push |
| **1** | Keep the hash tree's inner nodes; read only new entries; index | **done, 24 December 2026:** a new state of a log with 222,000 entries takes 0.014 ms and gives the same roots. The connection pool was tried, was slower, and belongs to step 2 |
| **2** | FastAPI with the same paths, several processes | all existing tests pass on both servers, and a phone with the old app still works |
| **3** | New relation tables, cases, evidence package, offline verifier | **package and verifier done, 24 December 2026:** the verifier passes a good package with the database switched off, and names the fault in each changed one (`tests/test_package.py`). The relation tables are open; a case is still a finding with its notes |
| **4** | Object store | old files moved and compared; a locked file cannot be deleted through the store |
| **5** | Outbox, Redis, workers | no job is lost when Redis or a worker is stopped in the middle |
| **6** | ECDAT tables and daily renewal planning | an end date set today leads to the right renewals, and a removed index row does not hide one |
| **7** | Keeper as a program of its own; Docker files for the whole set | the API process cannot read a private key |
| **8** | Load test on the finished system | decide about Cassandra and the token cache with figures |

**Before Review 1 on 9 January I would do only steps 0 and 1.** They correct the evidence and the biggest slowdown, and they do not touch what the demonstration shows. Step 2 replaces the whole web server and should not happen just before a review.

**When Cassandra would come in:** more than about 2,000 signs of life a second for days, or servers in several regions. 2,000 is my proposal, about a third of what PostgreSQL managed here in the slowest way of writing. The table is ready (`telemetry`), and only it would move.

## 8. Decisions for you

| Question | My proposal |
|---|---|
| Keep SQLite for the edition on one computer? | Yes. It needs no installation, and the demonstration uses it. PostgreSQL is then the authority wherever an organisation really runs LeakTrace. The database rules and the workers exist only there |
| ML-KEM-1024 and SHA-384, or ML-KEM-768 and SHA-256 as in your text? | Keep category 5 as you decided |
| How much before Review 1? | Steps 0 and 1 |
| Which object store? | SeaweedFS, after the test in step 4 |

## 9. Not checked yet

- FastAPI was tried only as a small prototype, not with LeakTrace's real work.
- No object store and no Cassandra has been run.
- Whether destroying a key counts as erasure under GDPR and the DPDP Act is a question for a lawyer.
- Since step 0 the log grows by two entries for each opening instead of one.
- Checking the marks costs time: the list of files went from 319 to 258 a second with 16 people at once on PostgreSQL, a sign-in check from 933 to 653. These are single runs on a shared test machine that varied a lot between runs.

## Sources

- MinIO: [github.com/minio/minio](https://github.com/minio/minio) ("no longer maintained"); archive date from [the Open Lakehouse wiki](https://openlakehouse.io/wiki/MinIO)
- SeaweedFS: [S3 Object Lock and Retention](https://github.com/seaweedfs/seaweedfs/wiki/S3-Object-Lock-and-Retention)
- Ceph: [Version and Object Lock](https://ceph.io/en/news/blog/2025/rgw-deep-dive-3)
- RustFS: [Object Lock](https://docs.rustfs.com/en/administration/data/object/object-lock), [licence](https://docs.rustfs.com/en/developer/license)
- Garage: [S3 compatibility](https://garagehq.deuxfleurs.fr/documentation/reference-manual/s3-compatibility)
- Redis: [licences](https://redis.io/legal/licenses); Valkey: [repository](https://github.com/valkey-io/valkey)
