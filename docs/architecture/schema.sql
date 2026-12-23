-- LeakTrace: planned additions to the PostgreSQL schema (docs/architecture/3_IMPLEMENTATION_SPEC.md).
-- PROPOSAL, not part of the product yet. It runs on a database that today's server made (src/leaktrace/central.py, _TABLES) and
-- changes none of its tables, only adds. Checked with PostgreSQL 16: python scripts/schema_diagram.py
--
-- Two rules for everything below:
--   1. PostgreSQL is the authority on RELATIONS: which finding belongs to which document, person, case and algorithm.
--   2. It is never the authority on whether evidence is GENUINE. That comes only from the signatures, the log and the witnesses,
--      checked from an evidence package without this database. Every table that repeats such a result says so.

BEGIN;

CREATE TABLE schema_migrations(
  version     INTEGER PRIMARY KEY,
  applied_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  sha384      TEXT NOT NULL);                                   -- of the migration file that was run

-- ---------------------------------------------------------------- encrypted files, outside the database
CREATE TABLE objects(
  object_id    UUID PRIMARY KEY DEFAULT gen_random_uuid(),       -- also the object's name in the store: says nothing about its content
  bucket       TEXT NOT NULL CHECK (bucket IN ('documents', 'evidence', 'packages', 'inventory', 'checkpoints')),
  sha384       BYTEA NOT NULL CHECK (octet_length(sha384) = 48), -- of the ciphertext, so the store can be checked without a key
  size         BIGINT NOT NULL CHECK (size >= 0),
  wrapped_key  BYTEA,                                            -- the object's own AES-256-GCM key under the master key; NULL = shredded
  key_id       TEXT,                                             -- which master key wrapped it
  locked_until TIMESTAMPTZ,                                      -- write-once lock in the store, if any
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
  shredded_at  TIMESTAMPTZ,
  CHECK ((wrapped_key IS NULL) = (shredded_at IS NOT NULL)));

-- ---------------------------------------------------------------- keys: numbers and states, never a private key
CREATE TABLE algorithms(
  algorithm   TEXT PRIMARY KEY,                                  -- 'ML-DSA-87', 'SHA-384', ...
  kind        TEXT NOT NULL CHECK (kind IN ('signature', 'kem', 'hash', 'cipher', 'mac', 'kdf', 'protocol', 'other')),
  ends_on     DATE,                                              -- not to be relied on from this day; NULL = no date set
  basis       TEXT NOT NULL DEFAULT 'not set'                    -- where the date comes from: 'NIST IR 8547', 'administrator', ...
              CHECK (ends_on IS NULL OR basis <> 'not set'));

CREATE TABLE algorithm_parts(                                    -- ML-DSA-87 contains SHAKE256: if a part ends, the whole ends
  algorithm   TEXT NOT NULL REFERENCES algorithms(algorithm),
  part        TEXT NOT NULL REFERENCES algorithms(algorithm),
  PRIMARY KEY (algorithm, part), CHECK (algorithm <> part));

CREATE TABLE key_versions(
  key_id      TEXT PRIMARY KEY,                                  -- SHA-384 of algorithm and public key, as in the receipts
  purpose     TEXT NOT NULL CHECK (purpose IN ('distributor', 'log', 'renewal', 'inventory', 'master', 'device-link')),
  version     INTEGER NOT NULL CHECK (version > 0),
  algorithm   TEXT NOT NULL REFERENCES algorithms(algorithm),
  public_key  BYTEA,                                             -- NULL for symmetric keys
  held_in     TEXT NOT NULL,                                     -- 'key file', 'KMS', 'HSM': where the private half is, never the half itself
  state       TEXT NOT NULL CHECK (state IN ('planned', 'active', 'retired', 'compromised')),
  active_from TIMESTAMPTZ, retired_at TIMESTAMPTZ,
  UNIQUE (purpose, version));
CREATE UNIQUE INDEX one_active_key ON key_versions(purpose) WHERE state = 'active';
ALTER TABLE objects ADD FOREIGN KEY (key_id) REFERENCES key_versions(key_id);

-- ---------------------------------------------------------------- what a log entry is about, as real relations
-- events (built) stays the one place that everything is written to first. These rows are made in the same transaction, and every one
-- can be made again from the entry it names. ON DELETE is not needed: events are never deleted, only emptied.
CREATE TABLE document_contents(                                  -- which content a document ID stands for
  doc_id      TEXT PRIMARY KEY REFERENCES documents(doc_id),
  object_id   UUID NOT NULL UNIQUE REFERENCES objects(object_id),
  salt        BYTEA NOT NULL CHECK (octet_length(salt) = 32),
  content_tag BYTEA NOT NULL CHECK (octet_length(content_tag) = 48), -- SHA-384 over salt and content; also in the entry 'document.registered'
  registered  BIGINT NOT NULL UNIQUE REFERENCES events(idx));

CREATE TABLE releases(                                           -- a copy, or the key to it, went to a person
  idx         BIGINT PRIMARY KEY REFERENCES events(idx),
  doc_id      TEXT REFERENCES documents(doc_id),
  account_id  INTEGER REFERENCES accounts(id),                   -- NULL after erasure
  device_id   INTEGER REFERENCES devices(id),
  session_id  TEXT,
  way         TEXT NOT NULL CHECK (way IN ('open', 'look', 'key-request', 'sealed', 'personal', 'mail', 'administrator')),
  signed_by_person BOOLEAN NOT NULL,                             -- without it, a receipt says only what this server claims
  signing_key TEXT NOT NULL REFERENCES key_versions(key_id));
CREATE INDEX releases_person ON releases(account_id, idx DESC);
CREATE INDEX releases_document ON releases(doc_id, idx DESC);
CREATE UNIQUE INDEX one_signed_release ON releases(account_id, doc_id, session_id) WHERE signed_by_person;

CREATE TABLE findings(                                           -- a copy was seen somewhere: a lead, never a verdict
  idx         BIGINT PRIMARY KEY REFERENCES events(idx),
  doc_id      TEXT REFERENCES documents(doc_id),
  seen_in     TEXT NOT NULL CHECK (seen_in IN ('device', 'public-web', 'mail', 'drive', 'handed-in', 'look-only-picture')),
  strength    TEXT NOT NULL CHECK (strength IN ('match', 'passage', 'hint')),  -- a hint is never treated as a finding
  containment REAL CHECK (containment BETWEEN 0 AND 1),
  object_id   UUID REFERENCES objects(object_id),                -- the page or file as it was found, encrypted
  seen_at     TIMESTAMPTZ NOT NULL);
CREATE INDEX findings_document ON findings(doc_id, idx DESC);

CREATE TABLE finding_people(                                     -- why a name stands beside a finding. No value means "leaked it"
  finding     BIGINT NOT NULL REFERENCES findings(idx),
  account_id  INTEGER NOT NULL REFERENCES accounts(id),
  relation    TEXT NOT NULL CHECK (relation IN ('found-on-their-device', 'had-received-it', 'handed-it-in', 'look-code-points-to',
                                                'personal-copy-used', 'one-of-several-personal-copies')),
  basis       BIGINT REFERENCES events(idx),                     -- the entry that says so
  PRIMARY KEY (finding, account_id, relation));
CREATE INDEX finding_people_person ON finding_people(account_id);

CREATE TABLE cases(
  case_id     INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  title       TEXT NOT NULL,
  status      TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'investigating', 'closed')),
  opened      BIGINT NOT NULL REFERENCES events(idx),
  closed      BIGINT REFERENCES events(idx),
  CHECK ((status = 'closed') = (closed IS NOT NULL)));
CREATE TABLE case_findings(
  case_id     INTEGER NOT NULL REFERENCES cases(case_id),
  finding     BIGINT NOT NULL REFERENCES findings(idx),
  PRIMARY KEY (case_id, finding));

-- ---------------------------------------------------------------- ECDAT
CREATE TABLE crypto_scans(
  scan_id     INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  target      TEXT NOT NULL,                                     -- 'leaktrace-server 1.4', 'image sha256:...'
  cbom        UUID NOT NULL REFERENCES objects(object_id),       -- the signed CycloneDX 1.6 file: the original, these tables are its index
  signing_key TEXT NOT NULL REFERENCES key_versions(key_id),
  logged      BIGINT NOT NULL UNIQUE REFERENCES events(idx),
  scanned_at  TIMESTAMPTZ NOT NULL);
CREATE TABLE crypto_assets(
  scan_id     INTEGER NOT NULL REFERENCES crypto_scans(scan_id),
  bom_ref     TEXT NOT NULL,
  name        TEXT NOT NULL,
  algorithm   TEXT REFERENCES algorithms(algorithm),             -- NULL = ECDAT could not tell; shown as unknown, never as safe
  places      JSONB NOT NULL DEFAULT '[]',                       -- files and lines
  PRIMARY KEY (scan_id, bom_ref));
CREATE INDEX crypto_assets_algorithm ON crypto_assets(algorithm);
CREATE TABLE crypto_dependencies(
  scan_id     INTEGER NOT NULL,
  bom_ref     TEXT NOT NULL,
  depends_on  TEXT NOT NULL,
  PRIMARY KEY (scan_id, bom_ref, depends_on),
  FOREIGN KEY (scan_id, bom_ref) REFERENCES crypto_assets(scan_id, bom_ref),
  FOREIGN KEY (scan_id, depends_on) REFERENCES crypto_assets(scan_id, bom_ref));

-- ---------------------------------------------------------------- evidence that outlives its cryptography
CREATE TABLE evidence_algorithms(                                -- which evidence rests on which algorithm, for finding it fast
  idx         BIGINT NOT NULL REFERENCES events(idx),
  link        INTEGER NOT NULL DEFAULT 0,                        -- 0 = as first signed, n = renewal n (table renewals)
  algorithm   TEXT NOT NULL REFERENCES algorithms(algorithm),
  role        TEXT NOT NULL CHECK (role IN ('signature', 'acknowledgement', 'hash', 'renewal')),
  PRIMARY KEY (idx, link, algorithm, role));                     -- the verifier reads this from the record itself, never from here
CREATE INDEX evidence_algorithms_algorithm ON evidence_algorithms(algorithm, idx);

CREATE TABLE renewal_runs(
  run_id      INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  because_of  TEXT NOT NULL REFERENCES algorithms(algorithm),
  due_on      DATE NOT NULL,
  state       TEXT NOT NULL CHECK (state IN ('planned', 'signing', 'done', 'failed')),
  hash        TEXT REFERENCES algorithms(algorithm),
  signing_key TEXT REFERENCES key_versions(key_id),
  root        BYTEA,                                             -- of the batch that was signed
  renewed     INTEGER NOT NULL DEFAULT 0,
  lapsed      INTEGER NOT NULL DEFAULT 0,                        -- too late: these are shown as lapsed, never quietly renewed
  logged      BIGINT REFERENCES events(idx),
  CHECK (state <> 'done' OR (logged IS NOT NULL AND root IS NOT NULL)));

CREATE TABLE verifications(                                      -- what a check said and when. For display. Never read by a verifier
  verification_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  subject     BIGINT NOT NULL REFERENCES events(idx),
  tree_size   BIGINT NOT NULL REFERENCES heads(tree_size),       -- the signed state of the log that it was checked against
  name        TEXT NOT NULL,
  result      TEXT NOT NULL CHECK (result IN ('passed', 'failed', 'not-checked')),
  why         TEXT NOT NULL DEFAULT '',
  program     TEXT NOT NULL,                                     -- version of the verifier
  checked_at  TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE INDEX verifications_subject ON verifications(subject, checked_at DESC);

CREATE TABLE evidence_packages(                                  -- files that somebody without this database can check
  package_id  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  object_id   UUID NOT NULL REFERENCES objects(object_id),
  case_id     INTEGER REFERENCES cases(case_id),
  tree_size   BIGINT NOT NULL REFERENCES heads(tree_size),
  made_by     INTEGER REFERENCES accounts(id),
  logged      BIGINT NOT NULL UNIQUE REFERENCES events(idx));
CREATE TABLE package_entries(
  package_id  UUID NOT NULL REFERENCES evidence_packages(package_id),
  idx         BIGINT NOT NULL REFERENCES events(idx),
  PRIMARY KEY (package_id, idx));

-- ---------------------------------------------------------------- speed and work, no evidence
CREATE TABLE log_nodes(                                          -- finished inner nodes of the hash tree, so a proof needs log(n) reads
  level       SMALLINT NOT NULL CHECK (level > 0),
  position    BIGINT NOT NULL CHECK (position >= 0),
  hash        BYTEA NOT NULL CHECK (octet_length(hash) = 48),
  PRIMARY KEY (level, position));                                -- can be thrown away and made again from events
CREATE TABLE outbox(                                             -- work to hand to Redis, written in the transaction that causes it
  id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  queue       TEXT NOT NULL,
  body        JSONB NOT NULL,                                    -- numbers and IDs only: no names, no text, no keys
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  not_before  TIMESTAMPTZ NOT NULL DEFAULT now(),
  tries       INTEGER NOT NULL DEFAULT 0,
  done_at     TIMESTAMPTZ);
CREATE INDEX outbox_open ON outbox(not_before) WHERE done_at IS NULL;
CREATE TABLE idempotency_keys(                                   -- the same request sent twice is done once
  who         TEXT NOT NULL, key TEXT NOT NULL,
  request     BYTEA NOT NULL CHECK (octet_length(request) = 48), -- its hash: another request under the same key is refused
  status      SMALLINT, answer JSONB,
  ends_at     TIMESTAMPTZ NOT NULL,
  PRIMARY KEY (who, key));
CREATE TABLE look_sessions(                                      -- today in the memory of the one server process
  account_id  INTEGER NOT NULL REFERENCES accounts(id),
  doc_id      TEXT NOT NULL REFERENCES documents(doc_id),
  session_id  TEXT NOT NULL,
  release     BIGINT NOT NULL REFERENCES releases(idx),
  last_at     TIMESTAMPTZ NOT NULL,
  PRIMARY KEY (account_id, doc_id, session_id));

CREATE TABLE telemetry(                                          -- devices' signs of life; NOT evidence; Cassandra's place if it ever grows out of here
  device_id   INTEGER NOT NULL,
  at          TIMESTAMPTZ NOT NULL,
  kind        TEXT NOT NULL,
  value       JSONB NOT NULL DEFAULT '{}',
  PRIMARY KEY (device_id, at, kind)) PARTITION BY RANGE (at);    -- one part for each month; old months are dropped whole

-- ---------------------------------------------------------------- for the console and the renewal planner
CREATE VIEW affected_evidence AS                                 -- evidence whose newest protection rests on an algorithm with an end
  SELECT e.idx, e.link, e.algorithm AS rests_on, a.algorithm AS because_of, a.ends_on
  FROM evidence_algorithms e
  JOIN (SELECT idx, max(link) AS link FROM evidence_algorithms GROUP BY idx) newest USING (idx, link)
  JOIN (SELECT algorithm AS whole, algorithm FROM algorithms UNION SELECT algorithm, part FROM algorithm_parts) p ON p.whole = e.algorithm
  JOIN algorithms a ON a.algorithm = p.algorithm
  WHERE a.ends_on IS NOT NULL;

-- ---------------------------------------------------------------- guard rails
-- They stop mistakes and a stolen password of the program. They do NOT stop the database's administrator, who can switch them off.
-- That is why nothing here counts as proof.
CREATE FUNCTION guard_events() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'DELETE' OR TG_OP = 'TRUNCATE' THEN RAISE EXCEPTION 'log entries are never deleted'; END IF;
  IF TG_OP = 'INSERT' THEN
    IF NEW.idx <> COALESCE((SELECT max(idx) + 1 FROM events), 0) THEN RAISE EXCEPTION 'log entry % leaves a gap or takes a place twice', NEW.idx; END IF;
  ELSIF NOT (NEW.idx = OLD.idx AND NEW.kind = OLD.kind AND NEW.at = OLD.at AND NEW.erased = 1
             AND (OLD.erased = 0 OR OLD.kind = 'document.released')          -- a receipt is emptied in two steps
             AND NEW.detail = '{}' AND NEW.salt IS NULL AND NEW.account_id IS NULL AND NEW.device_id IS NULL AND NEW.doc_id IS NULL
             AND (NEW.entry = OLD.entry OR OLD.kind = 'document.released')) THEN
    RAISE EXCEPTION 'a log entry can only be emptied, not changed';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER events_guard BEFORE INSERT OR UPDATE OR DELETE ON events FOR EACH ROW EXECUTE FUNCTION guard_events();
CREATE TRIGGER events_guard_all BEFORE TRUNCATE ON events FOR EACH STATEMENT EXECUTE FUNCTION guard_events();

COMMIT;
