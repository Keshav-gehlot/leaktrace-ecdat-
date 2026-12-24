# Architecture document: LeakTrace + ECDAT (Sprint 1)

**Project:** LeakTrace + ECDAT (Enterprise Cryptographic Discovery and Analysis Tool) · **Review:** Review 1, 9 Jan 2027 · **Code:** `bfdcf1e` and later on `main`

## 1. Purpose and scope
LeakTrace gives every release of a confidential document a piece of evidence that can be checked later and cannot be quietly removed: a signed receipt in an append-only, witnessed log. The key that opens the document is released only against that evidence. ECDAT finds the cryptography a code base actually uses and reports it as a signed Cryptography Bill of Materials (CBOM), so that quantum-vulnerable algorithms (including LeakTrace's own) can be found and replaced.

Sprint 1 built the evidence chain end to end (receipt → log → witnessed tree head → inclusion proof → key release) and ECDAT v0 for source code. The post-quantum core was pulled in from Sprint 2. Evidence renewal and the scan of compiled programs and containers were started early and exist as prototypes. The receipt-bound watermark is planned for Sprint 3 and shown dashed in the diagram.

## 2. High-level design (HLD)

![High-level design](diagrams/hld.png)

| Component | Responsibility | Sprint 1 status |
|---|---|---|
| Document encryption | Encrypts each document with AES-256-GCM; the document ID is bound as associated data | Built (demo) |
| Receipt issuer | Signs a receipt (document, session, time, log index) for every release and appends it to the log | Built (`receipts.py`) |
| Transparency log | Append-only Merkle tree (RFC 9162) with inclusion and consistency proofs | Built (`merkle.py`) |
| Log operator | Signs tree heads (size, root, time) | Built (`witness.py`) |
| Witnesses | Cosign a tree head only if it extends the last head they cosigned; refuse rollback and fork; keep equivocation evidence | Built (`witness.py`) |
| Key-release gate | Releases a document key only if six checks pass; names the failed check otherwise | Built (`gate.py`) |
| ECDAT scanner | Finds algorithm use in Python, C/C++, Java and Go source, skipping comments and docstrings | Built (`ecdat/scan.py`, `rules.py`) |
| CBOM writer | CycloneDX 1.6 CBOM, validated against the official schema, with a detached signature | Built (`ecdat/cbom.py`) |
| pqcore | ML-DSA-87 signatures, ML-KEM-1024 key wrapping, SLH-DSA-SHA2-256s renewal, HKDF-SHA-256 | Built (`pqcore.py`), pulled in from Sprint 2 |
| Receipt-bound watermark | Tardos fingerprint codes with error correction; decoder may answer "inconclusive" | Sprint 3; research prototype for Word files (`accusation.py`, `embedding.py`, `lettermark.py`, `opening.py`), not used by the server |
| Evidence renewal | SLH-DSA re-signing after hash-chain anchoring | Prototype (`renewal.py`, `anchor.py`, `inventory.py`), started early |
| Central server and web console | Accounts, releases, role-based files, SOC side; one page served by the server | Prototype (`central.py`, `console.html`), started early |
| Privacy notice and rights | Notice before recording, withdrawal, own data, erasure that leaves the log intact | Prototype (`privacy.py`, `docs/PRIVACY.md`), started early |
| Device apps | Background check of agreed folders on Windows, Linux, macOS and Android; TLS 1.3 with a key per device; installers for Windows, Linux and macOS | Prototype (`device.py`, `device_app.py`, `network.py`, `android/`, `scripts/installer/`), started early |
| Reported copies and alerts | Files, photos, saved mails and zips handed in; message to a webhook without personal data | Prototype (`extract.py`, `ocr.py`, `alerts.py`), started early |
| Public web watch | Chosen sites, pages and searches read on a schedule, by each site's rules; found pages kept encrypted | Prototype (`webwatch.py`), started early |
| Removal of public copies | Follows each copy until it is gone; writes the request to the site, with a proof the site checks itself | Prototype (`takedown.py`, `notice.py`), no request sent to a real site yet |
| Connected work accounts | Sent mail and shared Drive files of accounts that people connect themselves; read-only, and only what goes to outsiders is opened | Prototype (`connect.py`), started early |
| Sharing and key requests | Shares with roles, groups and people, with an end; a document key asked for with the person's own signature and released by the gate after witnesses signed | Prototype (`sharing.py`, `keyrequests.py`, `web/keys.js`), started early |
| Internal mail | Addresses and mailboxes inside LeakTrace; protected documents reach only people who may open them | Prototype (`mail.py`), started early |
| Forensic workspaces | Evidence timeline, attribution graph, cryptographic inventory and audit from stored records, each with the result of its check | Prototype (`workspaces.py`, `web/`), started early |
| Proof outside the server | Hash chain of the log given to stores of other companies; optional hosted database and alert mails (`docs/SERVICES.md`); the log in 3D | Prototype (`pins.py`, `chain3d.html`), started early |
| Binary / container scanning | Compiled programs, Java and Android archives, container images | Prototype (`ecdat/binary.py`, `ecdat/image.py`), started early |

**Trust assumptions (Sprint 1).** The distributor may be malicious at release time (threat model decided 4 Dec 2026). The log operator may try to roll back or fork the log; at least k of the n witnesses are honest, with 2k − n > f for f faulty witnesses. The gate is trusted to hold document keys and releases each key wrapped to the recipient's ML-KEM-1024 key, so only that recipient can open it. Signatures are ML-DSA-87 (FIPS 204) behind a `Signer` interface; ML-DSA-87, ML-KEM-1024 and SLH-DSA-SHA2-256s are the parameter sets the paper reports (NIST category 5, decided 20 Dec 2026).

## 3. Design alternatives considered

| Decision | Alternatives compared | Criteria | Chosen and why |
|---|---|---|---|
| Evidence store | (a) Merkle transparency log, RFC 9162 · (b) public or permissioned blockchain · (c) simple hash chain · (d) database with an audit table | Proof size, checking without trusting the operator, cost, standardisation | **(a)**: logarithmic inclusion and consistency proofs, no consensus or fees, an IETF standard. (c) needs the whole chain to prove one entry; (d) relies on the operator; (b) adds consensus cost without a need for one once witnesses exist. |
| Stopping a lying operator | (a) k-of-n witness cosigning · (b) one trusted timestamp authority (RFC 3161) · (c) gossip between clients only | Single point of trust, detection of forks, availability | **(a)**: no single party can fork the log unnoticed, and it tolerates witnesses going offline. (b) is one point of trust; (c) only detects forks after the fact. |
| Signature algorithm | (a) ML-DSA-87 (FIPS 204) · (b) SLH-DSA (FIPS 205) · (c) Ed25519 · (d) FN-DSA/Falcon | Quantum resistance, signature size, speed, standard status | **(a) target, (c) placeholder now**: ML-DSA-87 is standardised and fast with mid-size signatures. SLH-DSA is kept for long-lived renewal because it relies only on hash functions, at the cost of large signatures. Ed25519 sits behind the interface until pqcore lands. |
| Key release | (a) gate that checks the evidence · (b) DRM server with access lists · (c) hand keys out directly | Can a key leave without a logged release? | **(a)**: a key cannot leave without a logged, witnessed receipt. (b) and (c) leave no checkable trail. |
| ECDAT detection | (a) comment-aware pattern rules per line · (b) full data-flow analysis (CodeQL-style) · (c) binary-only scanning | Languages covered in Sprint 1, effort, false positives from comments | **(a) for v0**: four languages in one sprint, and comments and docstrings are blanked first. (b) is more precise but costs one analyser per language; it is the Sprint 2 comparison point (IBM CBOMkit). (c) was added early as a second way (`binary.py`, `image.py`), not instead of (a). |
| Inventory format | (a) CycloneDX 1.6 CBOM · (b) in-house JSON | Interoperability, schema validation | **(a)**: CycloneDX 1.6 has a cryptographic-asset component type, and the output is validated against its official schema in the tests. |
| Language | (a) Python with the `cryptography` library · (b) Rust · (c) Go | Prototyping speed, maintained crypto libraries, team skills | **(a)** for Sprints 1–2. Proof checking is cheap, so performance-critical parts can move later if measurements show a need. |

## 4. Low-level design (LLD)

### 4.1 Modules, types and functions
![Module design](diagrams/lld_modules.png)

### 4.2 Data formats
All multi-field structures use a fixed domain-separation tag followed by each field as a 4-byte big-endian length plus its bytes, so two different structures never share an encoding.

| Structure | Signed bytes | Notes |
|---|---|---|
| Receipt | `"leaktrace/receipt/v1" ‖ alg ‖ key_id ‖ document_id ‖ session_id ‖ u64 issued_at ‖ u64 log_index` | Log entry = body ‖ signature; key_id = SHA-384(alg ‖ 0x00 ‖ public key) (SHA-256 until 21 Dec 2026); ID fields ≤ 1024 bytes |
| Merkle leaf / node | leaf = SHA-384(0x00 ‖ entry); node = SHA-384(0x01 ‖ left ‖ right) | RFC 9162 §2.1 structure; SHA-384 instead of SHA-256 for the quantum collision margin (SHA-256 still selectable) |
| Signed tree head | `STH tag ‖ alg ‖ key_id ‖ root ‖ u64 tree_size ‖ u64 timestamp` | Signed by the log operator |
| Cosignature | `COSIG tag ‖ STH body ‖ STH signature` | Signed by each witness; counted once per known key |
| CBOM signature | ML-DSA-87 over canonical JSON (sorted keys, no spaces) | Stored next to the CBOM as `<cbom>.sig.json` |

### 4.3 Key-release sequence
![Key-release sequence](diagrams/seq_release.png)

### 4.4 Gate decision
![Gate decision](diagrams/lld_gate_flow.png)

The checks run in a fixed order and the first failure is returned as `GateRefused.reason`, so each check can be tested on its own (test cases TC for US-06).

### 4.5 ECDAT pipeline
![ECDAT pipeline](diagrams/lld_ecdat.png)

Each of the 44 rules maps a pattern to an algorithm, its CycloneDX primitive, a planning class (quantum-vulnerable, classically broken, ok) and, where the parameter set is visible, the NIST post-quantum security category.

## 5. Deployment (Sprint 1)
Laboratory only: one Python 3.10+ process on a team laptop or a CI runner, synthetic data, no network services. `python -m leaktrace.demo` runs every component in one process. Sprint 2 splits the log, witnesses and gate into HTTP services with persistent state (US-12), which is the step to TRL 4.

## 6. Known limitations
- Signatures are ML-DSA-87 (FIPS 204) since 20 Dec 2026 (`src/leaktrace/pqcore.py`); released keys are wrapped to the recipient with ML-KEM-1024 + HKDF-SHA-256 + AES-256-GCM; renewal batches are signed with SLH-DSA-SHA2-256s. All three are NIST category 5, the sets the paper reports (team decision, 20 Dec 2026). ML-DSA-65 / ML-KEM-768 remain supported.
- The demo keeps everything in memory. The central server keeps its log in SQLite or PostgreSQL, and `leaktrace cosign` keeps a witness's last head; the gate still keeps no record of what it released.
- ECDAT's seeded test set was written alongside its rules, so its precision and recall of 1.0 is a regression floor, not an accuracy result. On CBOMkit's own rule tests ECDAT found 169 of 409 items at first sight and CBOMkit 388; after rules written with those files in view ECDAT finds 335 (`docs/ECDAT_VS_CBOMKIT.md`). A file that names algorithms in code strings, such as ECDAT's own rule table, is reported too.
- The security proofs for attribution (forward non-frameability) are not done and need review by an applied cryptographer.

## 7. Reproduce
```bash
pip install -e ".[dev]"
pytest -q                                   # 1415 test runs with PostgreSQL and MongoDB
python -m leaktrace.demo --out out/         # end-to-end demo
python -m ecdat <dir> -o cbom.json --sign   # inventory of any source tree
dot -Tpng -Gdpi=200 docs/review1/diagrams/hld.dot -o docs/review1/diagrams/hld.png   # diagrams (Graphviz)
```
