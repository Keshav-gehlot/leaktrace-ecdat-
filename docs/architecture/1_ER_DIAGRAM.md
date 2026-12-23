# LeakTrace architecture 1: database schema and relationships

Proposal of 23 December 2026, for approval before any code is written. Part 2 is the [system architecture](2_SYSTEM_ARCHITECTURE.md), part 3 the [implementation specification](3_IMPLEMENTATION_SPEC.md).

## The rule behind the schema

1. **PostgreSQL is the authority on relations:** which finding belongs to which document, person, case and algorithm.
2. **It is never the authority on whether evidence is genuine.** That comes from signatures, the log and the witnesses, checked without this database. A table that repeats such a result is a note of it, never an input to a check.

## How to read the diagrams

- A solid frame is a table that exists and is in use today (41 tables). A **dashed frame marked "planned"** is new (24 tables). Nothing existing is changed or removed.
- Every diagram is drawn by `scripts/schema_diagram.py` from a real PostgreSQL 16 database, after it ran the server's own tables and then [schema.sql](schema.sql). So they show what the database accepted.
- `→` marks a column that points to another table, `?` one that may be empty, underlined names are the key. A crow's foot means "many", a circle "may be none".
- A dotted line is a relation that the program keeps but the database does not enforce today.

All columns of all 65 tables are listed in [tables.md](tables.md).

## 1. The evidence core

![The evidence core](er_core.svg)

**`events` is the centre.** Every important act becomes one numbered entry of the log first. The new tables `releases`, `findings`, `cases` and `renewal_runs` point to the entry they come from and can be made again from it. They exist so that a question such as "who had received this document?" needs one indexed lookup instead of reading all entries.

| Relation | Kind | Meaning |
|---|---|---|
| documents → releases | one to many | one document goes to many people, and to one person several times |
| accounts → releases | one to many | one person opens many documents |
| events → releases, findings | one to at most one | each of these rows stands for exactly one log entry |
| findings ↔ accounts, through `finding_people` | many to many | why a name stands beside a finding |
| cases ↔ findings, through `case_findings` | many to many | one case collects findings, and a finding can matter in two cases |
| events ↔ algorithms, through `evidence_algorithms` | many to many | which evidence rests on which algorithm |
| events → renewals | one to many | the same evidence can be renewed again and again |
| heads → cosignatures ← witnesses | many to many | which witness signed which state of the log |

**What `finding_people` may say.** The database accepts only these reasons: *found on their device*, *had received it*, *handed it in*, *look code points to*, *personal copy used*, *one of several personal copies*. There is no value for "leaked it", because no record in LeakTrace shows that.

## 2. Cryptography, inventory and renewal

![Cryptography, inventory and renewal](er_crypto.svg)

- `algorithms` holds each algorithm with its end date and where that date comes from. `algorithm_parts` says what is inside a scheme: if SHAKE256 ends, ML-DSA-87 ends with it.
- `crypto_scans`, `crypto_assets` and `crypto_dependencies` are the searchable index of ECDAT's inventory files. The signed file itself is kept as it came.
- An asset whose algorithm ECDAT could not name keeps an empty `algorithm` and is shown as unknown, never as safe.
- `key_versions` holds public keys, states and where the private half is kept. No column can hold a private key.
- The view `affected_evidence` answers "what must be renewed, and because of what?".

## 3. People, documents and access

![People, documents and access](er_people_documents.svg)

## 4. Where copies are looked for, and mail

![Where copies are looked for, and mail](er_places.svg)

## 5. Personal copies and sealed documents (experimental)

![Personal copies and sealed documents](er_personal.svg)

## 6. All tables on one page

![All tables](er_all.svg)

## How this differs from the nine tables you proposed

| Proposed | Here | Why |
|---|---|---|
| documents | `documents` + `document_contents` + `objects` | today's table stays as it is; the file moves out of the database |
| recipients | `accounts` + `recipient_keys` | a person can have several keys over time |
| fingerprints for each recipient | `documents.prints` for each **document**; `personal_copies` for people | the fingerprint recognises the document, whoever has it. A mark for each person exists only as the experimental personal copies |
| decryption_events | `releases` | the server sees that it handed out a file or a key. It does not see what happens on somebody's computer, so a column "decrypted at" would claim too much |
| evidence with verification_status | `events` + `verifications` | a result belongs to one check at one time by one program version. One status column would look like a fact about the evidence |
| crypto_inventory | `crypto_scans`, `crypto_assets`, `crypto_dependencies` | an algorithm can sit inside another one |
| key_versions | `key_versions` | the same idea |
| evidence_renewals | `renewals` (exists) + `renewal_runs` | one signature renews many records |
| audit_events with a hash chain | `events` + `heads` + `cosignatures` (exist) | the hash tree does what the chain does, proves one entry without showing the others, and other people's signatures hold it |

## Checked

`schema.sql` was run on PostgreSQL 16.
On a copy of a test database with 1,060 entries, new accounts, releases and the erasure of a person still worked with the new rules switched on.
Changing, deleting or skipping a log entry was refused, and so was a finding without its log entry. The figures come from test data, not from a real organisation.
