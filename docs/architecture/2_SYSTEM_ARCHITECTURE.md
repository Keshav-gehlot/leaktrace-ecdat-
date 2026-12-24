# LeakTrace architecture 2: services, data flow and cryptographic boundaries

Proposal of 23 December 2026, for approval before any code is written. Part 1 is the [database schema](1_ER_DIAGRAM.md), part 3 the [implementation specification](3_IMPLEMENTATION_SPEC.md).

## 1. The picture

![Services and stores](system.svg)

Copper dashed frames are planned. Everything else exists today, in one program.

| Service | Does | May touch | Must never |
|---|---|---|---|
| REST API (FastAPI) | checks who is asking and what they may do, writes one transaction for each request | PostgreSQL, Redis, the object store, the keeper | hold a private key, or keep something in memory that the next request needs |
| Keeper | holds the private keys; signs receipts and states of the log, unwraps file keys, runs the release gate | its key files or a key service | be reachable from the network |
| Workers | matching, public web, connected accounts, packages, inventory, renewal, pins | PostgreSQL, Redis, the object store, the keeper | write evidence any other way than through the log |
| PostgreSQL | relations, log entries, the list of open work | - | decide what is genuine |
| Redis | wake-up calls and counters | - | hold the only copy of anything, or a name, a text or a key |
| Object store | encrypted files | - | see a key |
| Witnesses | check that the log only grew, then sign its state | their own memory | run on the server's computer |
| Pins | keep the log's chain value at another company | - | be owned by the server's administrator alone |
| Offline verifier | checks an evidence package | the package, pinned keys, pins | open a database connection |

**Honest limit of the keeper:** whoever takes over the API can still *ask* it to sign. It stops the theft of keys, not their misuse while the attacker is inside. The witnesses are what limits misuse.

## 2. Event flows

### A person opens a document

![Release](flow_release.svg)

The receipt contains its own place in the log, so it is signed inside the transaction. One writer at a time gives the log one order; this is also why the log can never live in a database that settles order later.

### A copy is found and becomes evidence

![Finding](flow_finding.svg)

If Redis is down, the job waits in the outbox and a worker finds it there. Nothing is lost.

### An algorithm comes to its end

![Renewal](flow_renewal.svg)

PostgreSQL only *finds* the candidates. What a record rests on is read from the record itself, because a changed row in an index table must not keep evidence from being renewed.

### Somebody's data is erased

![Erasure](flow_erasure.svg)

Write-once storage and the right to erasure pull in opposite directions. The way out: only ciphertext is locked, every object has its own key, and erasing destroys that key. Two conditions: database backups must have an end date, because they hold old keys, and a lawyer must confirm that this counts as erasure.

## 3. Cryptographic boundaries

![Keys](crypto.svg)

| Purpose | Algorithm | Note |
|---|---|---|
| Signatures of people, server, log, witnesses | ML-DSA-87 | NIST category 5 |
| Key sent to a person | ML-KEM-1024, HKDF-SHA-256, AES-256-GCM | bound to the receipt |
| Files at rest | AES-256-GCM | one key for each file, wrapped by the master key |
| Log and hash chain | SHA-384 | |
| Renewal | SLH-DSA-SHA2-256s | rests on hash functions only |
| Link to devices | TLS 1.3 with a key for each device | |

**The text you pasted names ML-KEM-768 and SHA-256.** I kept ML-KEM-1024 and SHA-384, because you decided on category 5 and this changes only when you say so. The smaller sets still work and are tested.

## 4. Who decides whether evidence is genuine?

Not the database. A verdict needs five things, and none of them is read from PostgreSQL on trust:

1. the signature of the person and of the server on the receipt,
2. the proof that the entry is in the log,
3. the signatures of enough witnesses on that state of the log,
4. the renewals, each made before the algorithm under it ended,
5. pins read from the other companies directly, for evidence older than a break of an algorithm.

### What a dishonest database administrator can do

On 23 December 2026 eight of twelve changes went unnoticed, among them a release moved to another person. **Step 0 of the plan closed this on 24 December.** `scripts/dba_check.py` makes each change on a fresh copy of a test database behind the server's back, and asks the server's own check and a witness that had seen the log before. It runs on every push and fails when a line says "nobody".

| Changed in the database | The server's own check | A witness that saw the log before | Noticed by |
|---|---|---|---|
| A record's text and its hash together | fails | refuses | server and witness |
| A record's text | fails | signs again | server |
| A record's time | fails | signs again | server |
| A release moved to another person | fails | signs again | server |
| A release moved to another document | fails | signs again | server |
| A release and the entry that names its person | fails | signs again | server |
| A finding about a person made up and added | fails | refuses | server and witness |
| The newest records removed | fails | refuses | server and witness |
| The newest records and every signed head over them removed | passes | refuses | witness |
| A person's role | fails | signs again | server |
| A person's name | fails | signs again | server |
| Who may open a document | fails | signs again | server |
| The same, in the table that older versions used | fails | signs again | server |
| A share that was taken back put in again, with its old mark | fails | signs again | server |
| A share removed | fails | signs again | server |
| A person put into a group | fails | signs again | server |
| A document's title | fails | signs again | server |
| A document's fingerprints | fails | signs again | server |
| A made-up sign-in key for a person | fails | signs again | server |
| A person's password | fails | signs again | server |
| A person's own signing key | fails | signs again | server |
| A witness of one's own | fails | signs again | server |
| A consent that was never given | fails | signs again | server |
| The rule that documents leave by key request only | fails | signs again | server |

One line needs a witness: whoever removes the newest releases together with every signed head over them leaves a database that is simply older. The server alone cannot tell that from a backup that was put back. **Run at least one witness, and pin the log outside.**

### How the gap was closed

| Gap | What LeakTrace does now |
|---|---|
| Release moved | a second log entry says whom each copy went to. The check compares the row with it and with the receipt. A signature counts only when the key belongs to the person the log names |
| Roles, names, titles, shares, groups, fingerprints, keys, passwords, consents, settings | each row carries a mark made with the server's key, which is not in the database. The server does not act on a row without a fitting mark |
| Rows removed, or old ones put back with their old mark | the log entry of every change carries a digest over the whole table |
| Entries made up and added to the log | log records carry the server's mark too |

The server checks everything once an hour, and at once when it meets a row without a fitting mark. What it finds goes into the log, to the security team and into the Audit workspace. `leaktrace records` lists it on the server's computer. After looking, the administrator can accept the tables as they are with `--accept`; that is logged. A changed log record can never be accepted.

**What this does not cover:** the marks are the server's own, so they prove nothing to an outsider and nothing against whoever has the server's keys. The list of public pages to watch, open key requests and the tables of the experimental personal copies carry no marks. Releases from before this change show "The log does not say whom this copy went to", unless the person signed.

### What stays possible, whatever we build

- **A false new record.** Whoever controls the server and its keys can write a new, wrong entry, and the witnesses sign it, because they check only that the log grew. Only the person's own signature protects against this.
- **A wrong key for a person.** The server could enrol a key of its own under somebody's name. The key's number has to be compared with the person outside LeakTrace.
- **Leaving something out.** A package proves what is in it. It cannot prove that nothing else exists.
- **Destruction.** The administrator can delete everything. Witnesses and pins then show that something is missing, not what it was.

## 5. What each database is for

| Store | Decision | Reason, measured here on 23 December 2026 |
|---|---|---|
| **PostgreSQL** | yes, the centre | already in use; 5,667 single-row and 125,700 batched event rows a second on this machine |
| **Redis** | yes, for queues and counters, and it can be switched off | shared counters are needed as soon as the API runs in several processes. A token cache about doubled the rate of the token check in a prototype, but the check is not the slow part |
| **Object store** | yes, for files | a 20 MB file took 276 ms through PostgreSQL and 132 ms through SQLite |
| **MongoDB** | only as an outside pin store, as today | flexible analysis results fit into PostgreSQL's JSONB. A second main database would mean two places that must agree about evidence. At another company it does something PostgreSQL cannot: it is out of the administrator's reach |
| **Cassandra** | not now; only for devices' signs of life | a device asks about every 30 minutes, so 10,000 devices make 5.6 requests a second. It has no single order of writes, so it must never hold the log |
| **Vector database** | no | the hints at reworded text work without one |

**The biggest slowdown was not a database.** With 222,000 log entries, each new state of the log took about 190 ms, because the server worked out the whole hash tree again. Since step 1 it keeps the finished inner nodes: a new root takes 0.014 ms and a proof with its check 0.05 ms at the same size. The nodes stay in memory and are built from the entries at the start, in 0.4 s, so the planned table `log_nodes` is not needed yet.

**More connections did not help.** Eight extra PostgreSQL connections for reading made the list of files slower with 16 people at once (177 instead of 319 a second before the change, 170 with them). The server's threads wait for Python, not for the database. Several connections make sense only with several processes, which is step 2.

These are figures from one 4-core test machine with synthetic data. They support the order of the work, not a promise about a real installation.
