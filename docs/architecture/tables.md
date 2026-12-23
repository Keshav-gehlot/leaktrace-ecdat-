# Every table

Written by `scripts/schema_diagram.py` from PostgreSQL's own catalogue. Do not edit by hand.

41 tables are built and in use, 24 are planned (`schema.sql`). A key is underlined in the diagrams and **bold** here; `?` means it may be empty.

## People and access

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

## Documents and release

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

## Evidence log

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

## Findings and cases

| Table | State | Columns | Refers to |
|---|---|---|---|
| `findings` | planned | **idx**, doc_id?, seen_in, strength, containment?, object_id?, seen_at | doc_id → documents<br>idx → events<br>object_id → objects |
| `finding_people` | planned | **finding**, **account_id**, **relation**, basis? | account_id → accounts<br>basis → events<br>finding → findings |
| `cases` | planned | **case_id**, title, status, opened, closed? | closed → events<br>opened → events |
| `case_findings` | planned | **case_id**, **finding** | case_id → cases<br>finding → findings |

## Cryptography and renewal (ECDAT)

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

## Where copies are looked for

| Table | State | Columns | Refers to |
|---|---|---|---|
| `watches` | built | **id**, kind, address, pages, hours, added_at, started, finished?, result? | - |
| `web_pages` | built | **watch**, **url**, checked, hits, seen, against | watch → watches |
| `web_copies` | built | **idx**, url, kind, wrapped_key, ciphertext | idx → events (kept by the program) |
| `connections` | built | **id**, account_id, kind, address, parts, secret, state, added_at, checked, trouble, broken, opened, found, ended? | account_id → accounts |
| `connected_items` | built | **connection**, **part**, **item**, at, what, hits, todo | connection → connections (kept by the program) |
| `hand_in_links` | built | **id**, name, secret_hash, created_at, ends?, ended, received, last? | - |
| `hand_in_waiting` | built | **id**, link, at, sealed, tries | link → hand_in_links |

## Personal copies and sealed documents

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

## LeakTrace's own mail

| Table | State | Columns | Refers to |
|---|---|---|---|
| `mailboxes` | built | **account_id**, address, password | account_id → accounts |
| `mails` | built | **id**, sender, at, wrapped_key, ciphertext, in_sent | sender → accounts |
| `mail_to` | built | **mail**, **account_id**, read_at?, gone | account_id → accounts<br>mail → mails |
| `mail_files` | built | **mail**, **n**, size, sha384, doc_ids, note, ciphertext | mail → mails |

## Work and settings

| Table | State | Columns | Refers to |
|---|---|---|---|
| `settings` | built | **name**, value | - |
| `outbox` | planned | **id**, queue, body, created_at, not_before, tries, done_at? | - |
| `idempotency_keys` | planned | **who**, **key**, request, status?, answer?, ends_at | - |
| `telemetry` | planned | **device_id**, **at**, **kind**, value | device_id → devices (kept by the program) |
| `schema_migrations` | planned | **version**, applied_at, sha384 | - |
