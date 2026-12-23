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

### What a dishonest database administrator can do today

I tried it. `scripts/dba_check.py` changes a test database behind the server's back and asks the server's own check, and a witness that had seen the log before.

| Changed in the database | The server's log check | A witness that saw the log before | Noticed by |
|---|---|---|---|
| A record's text | fails | signs again | server |
| A record's time | fails | signs again | server |
| A record's text and its hash together | passes | refuses | witness |
| The newest records removed | passes | refuses | witness |
| **A release moved to another person** | passes | signs again | **nobody** |
| **A release moved to another document** | passes | signs again | **nobody** |
| A person's role | passes | signs again | **nobody** |
| A person's name | passes | signs again | **nobody** |
| Who may open a document | passes | signs again | **nobody** |
| A document's title | passes | signs again | **nobody** |
| A document's fingerprints | passes | signs again | **nobody** |
| A made-up sign-in key for a person | passes | signs again | **nobody** |

**The log itself holds. What stands beside it does not.** Eight of twelve changes go unnoticed, and the two about releases are serious: the evidence view shows the moved release as intact, under the wrong person. The receipt names the document but not the person, and the check never compares the row with it.

**A made-up sign-in key** lets the administrator open files in somebody's name. The receipts then lack that person's own signature. This is why a release without the person's signature must never support an accusation, whatever the database says.

### What closes the gap (step 0 of the plan)

| Gap | Change |
|---|---|
| Release moved | a second log entry binds person, device and document to each receipt; the check compares the row with both. For signed releases, the key must belong to that person |
| Roles, shares, names, titles | they are already in the log when they change; a new check works out today's state from the log and compares it with the tables |
| Fingerprints | the hash of the fingerprints goes into the entry "document registered" |
| Sign-in keys | the hash of each key goes into the entry "key issued"; a key without an entry is refused |

Releases made before this change cannot be bound afterwards. They will be shown as "person not bound by the log", unless the person signed.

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

**The biggest slowdown is not a database.** With 222,000 log entries, each new state of the log takes about 190 ms, because the server works out the whole hash tree again. At 22,000 entries it is about 17 ms. Storing the finished inner nodes (table `log_nodes`) brings it down to a few reads, and no other database would help.

These are figures from one 4-core test machine with synthetic data. They support the order of the work, not a promise about a real installation.
