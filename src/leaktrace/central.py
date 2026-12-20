"""Central LeakTrace server: one database where everything is logged per person.

Every event (account created, device enrolled, document registered, document
released to a person, copy found on a device or on a public site) is
- a row in the database, tied to the person's account where there is one, and
- an entry in the Merkle log, rebuilt from the database on start, so a
  deleted or edited row no longer matches the log root the witnesses signed.

Releases are signed receipts (receipts.issue) written into this same log, so
the key-release gate can check a person's receipt against a head of the
central log that k of n witnesses cosigned (`release_request`).

A person's timeline (`GET /accounts/<id>/timeline`) lists what they received
and every finding on their enrolled devices. That is evidence for an
investigator to weigh, not a verdict: a copy on someone's laptop or in their
sync folder shows the file was there, not that they leaked it. Naming a leaker
needs the client-side recipient watermark (US-16). Until then, `testmark` gives
a TEST-ONLY server-side mark so the flow can be tried; it is not evidence.

Database: SQLite file by default, PostgreSQL when the path is a
`postgresql://` URL (needs `pip install -e ".[postgres]"`).

HTTP API (stdlib only; put it behind TLS, e.g. a reverse proxy):
  admin token (env LEAKTRACE_ADMIN_TOKEN, header "Authorization: Bearer <t>"):
    POST /accounts              {"name", "role"}           -> {"account_id"}
    POST /devices               {"account_id", "label"}    -> {"device_id", "token"} (token shown once)
    POST /devices/<id>/revoke
    POST /documents             {"doc_id", "title", "text"}
    POST /releases              {"doc_id", "account_id", "session_id", "text"?}
                                -> {"log_index", "receipt", "marked_text"? (test-only mark)}
    GET  /releases/<log_index>/request   receipt + witnessed head + cosignatures + inclusion proof
    POST /witnesses             {"alg", "public_key", "label"}
    POST /findings/public       {"doc_id", "source", "sha384", "containment", "seen_at"}
    POST /identify              {"doc_id", "text"}  -> {"accounts", "method": "test-only mark"}
    GET  /accounts/<id>/timeline
  admin or device token:
    GET  /prints                fingerprints only, never document text
  device token:
    POST /findings              {"doc_id", "sha384", "path", "containment", "seen_at"}
  anyone (witnesses check signatures, not tokens):
    GET  /log                   {"size", "root"}
    GET  /log/key               the log's signing public key (witnesses pin it once)
    GET  /log/head              latest signed tree head + cosignatures
    GET  /log/consistency?first=<m>&second=<n>
    POST /log/cosign            {"tree_size", "cosignature"}  (must verify against a registered witness)
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import sqlite3
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from . import testmark
from .gate import ReleaseRequest
from .leakwatch import Index
from .merkle import MerkleLog
from .receipts import Receipt, issue, key_id
from .witness import Cosignature, SignedTreeHead, sign_tree_head, verify_witnessed

TAG = b"leaktrace/central/event/v1"
MAX_BODY = 4 * 1024 * 1024

_TABLES = """
CREATE TABLE IF NOT EXISTS accounts(id {pk}, name TEXT NOT NULL UNIQUE,
  role TEXT NOT NULL DEFAULT '', created_at BIGINT NOT NULL);
CREATE TABLE IF NOT EXISTS devices(id {pk}, account_id INTEGER NOT NULL REFERENCES accounts(id),
  label TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE, enrolled_at BIGINT NOT NULL,
  revoked INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS documents(doc_id TEXT PRIMARY KEY, title TEXT NOT NULL,
  prints TEXT NOT NULL, registered_at BIGINT NOT NULL);
CREATE TABLE IF NOT EXISTS events(idx BIGINT PRIMARY KEY, at BIGINT NOT NULL, kind TEXT NOT NULL,
  account_id INTEGER, device_id INTEGER, doc_id TEXT, detail TEXT NOT NULL, entry {blob} NOT NULL);
CREATE INDEX IF NOT EXISTS events_account ON events(account_id);
CREATE TABLE IF NOT EXISTS witnesses(key_id TEXT PRIMARY KEY, alg TEXT NOT NULL,
  public_key TEXT NOT NULL, label TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS heads(tree_size BIGINT PRIMARY KEY, sth TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS cosignatures(tree_size BIGINT NOT NULL REFERENCES heads(tree_size),
  key_id TEXT NOT NULL, cosig TEXT NOT NULL, PRIMARY KEY (tree_size, key_id));
"""


class CentralError(ValueError):
    pass


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


# --- JSON forms of the signed objects -------------------------------------------
def sth_json(s: SignedTreeHead) -> dict:
    return {"tree_size": s.tree_size, "root": s.root.hex(), "timestamp": s.timestamp, "alg": s.alg,
            "key_id": s.key_id.hex(), "signature": s.signature.hex()}


def sth_from(d: dict) -> SignedTreeHead:
    return SignedTreeHead(int(d["tree_size"]), bytes.fromhex(d["root"]), int(d["timestamp"]), str(d["alg"]),
                          bytes.fromhex(d["key_id"]), bytes.fromhex(d["signature"]))


def cosig_json(c: Cosignature) -> dict:
    return {"alg": c.alg, "key_id": c.key_id.hex(), "signature": c.signature.hex()}


def cosig_from(d: dict) -> Cosignature:
    return Cosignature(str(d["alg"]), bytes.fromhex(d["key_id"]), bytes.fromhex(d["signature"]))


def receipt_json(r: Receipt) -> dict:
    return {"document_id": r.document_id.decode(), "session_id": r.session_id.decode(), "issued_at": r.issued_at,
            "log_index": r.log_index, "alg": r.alg, "key_id": r.key_id.hex(), "signature": r.signature.hex()}


def receipt_from(d: dict) -> Receipt:
    return Receipt(d["document_id"].encode(), d["session_id"].encode(), int(d["issued_at"]), int(d["log_index"]),
                   d["alg"], bytes.fromhex(d["key_id"]), bytes.fromhex(d["signature"]))


# --- database: SQLite or PostgreSQL behind the same five calls --------------------
class _DB:
    def __init__(self, path: str | Path) -> None:
        self.pg = str(path).startswith(("postgresql://", "postgres://"))
        if self.pg:
            import psycopg  # optional dependency: pip install -e ".[postgres]"
            self.conn = psycopg.connect(str(path), autocommit=True)
            self.integrity = (psycopg.IntegrityError,)
            ddl = _TABLES.format(pk="SERIAL PRIMARY KEY", blob="BYTEA")
            for stmt in filter(str.strip, ddl.split(";")):
                self.conn.execute(stmt)
        else:
            self.conn = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None)
            self.conn.execute("PRAGMA foreign_keys = ON")
            self.integrity = (sqlite3.IntegrityError,)
            self.conn.executescript(_TABLES.format(pk="INTEGER PRIMARY KEY", blob="BLOB"))

    def q(self, sql: str, params: tuple = ()) -> list[tuple]:
        if self.pg:
            sql = sql.replace("?", "%s")
        cur = self.conn.execute(sql, params)
        return cur.fetchall() if cur.description else []

    def insert(self, sql: str, params: tuple) -> int:
        if self.pg:
            return self.q(sql + " RETURNING id", params)[0][0]
        return self.conn.execute(sql, params).lastrowid

    def begin(self) -> None:
        # One writer at a time: the log index must match the events row order.
        self.q("BEGIN" if self.pg else "BEGIN IMMEDIATE")
        if self.pg:
            self.q("LOCK TABLE events IN EXCLUSIVE MODE")


class Central:
    def __init__(self, path: str | Path, clock=time.time, distributor=None, log_signer=None,
                 testmark_key: bytes | None = None) -> None:
        self.db = _DB(path)
        self.clock = clock
        self.distributor, self.log_signer, self.testmark_key = distributor, log_signer, testmark_key
        self.lock = threading.Lock()
        self.log = self._load_log()

    def _load_log(self) -> MerkleLog:
        log = MerkleLog()
        for (entry,) in self.db.q("SELECT entry FROM events ORDER BY idx"):
            log.append(bytes(entry))
        return log

    # --- the one write path: every change is an event in the DB and the log ---
    def _append(self, kind: str, entry: bytes, detail: dict, account_id=None, device_id=None, doc_id=None,
                appended: bool = False) -> int:
        idx = self.log.size - 1 if appended else self.log.size
        self.db.q("INSERT INTO events VALUES (?,?,?,?,?,?,?,?)",
                  (idx, int(self.clock()), kind, account_id, device_id, doc_id, json.dumps(detail), entry))
        if not appended:
            self.log.append(entry)
        return idx

    def _event(self, kind: str, detail: dict, account_id=None, device_id=None, doc_id=None) -> int:
        body = json.dumps({"kind": kind, "at": int(self.clock()), "account_id": account_id, "device_id": device_id,
                           "doc_id": doc_id, "detail": detail}, sort_keys=True, separators=(",", ":"))
        return self._append(kind, TAG + body.encode(), detail, account_id, device_id, doc_id)

    def _tx(self, fn):
        with self.lock:
            self.db.begin()
            size = self.log.size
            try:
                out = fn()
            except Exception:
                self.db.q("ROLLBACK")
                if self.log.size != size:
                    self.log = self._load_log()
                raise
            self.db.q("COMMIT")
            return out

    def verify_log(self) -> bool:
        """True if the stored events still produce the in-memory log root."""
        fresh = self._load_log()
        return fresh.size == self.log.size and fresh.root() == self.log.root()

    # --- accounts and devices ---
    def create_account(self, name: str, role: str = "") -> int:
        if not name.strip():
            raise CentralError("name required")

        def go():
            try:
                aid = self.db.insert("INSERT INTO accounts(name, role, created_at) VALUES (?,?,?)",
                                     (name, role, int(self.clock())))
            except self.db.integrity as e:
                raise CentralError("account exists") from e
            self._event("account.created", {"name": name, "role": role}, account_id=aid)
            return aid
        return self._tx(go)

    def _account(self, account_id: int) -> None:
        if not self.db.q("SELECT 1 FROM accounts WHERE id=?", (account_id,)):
            raise CentralError("no such account")

    def enrol_device(self, account_id: int, label: str) -> tuple[int, str]:
        token = secrets.token_urlsafe(32)

        def go():
            self._account(account_id)
            did = self.db.insert("INSERT INTO devices(account_id, label, token_hash, enrolled_at) VALUES (?,?,?,?)",
                                 (account_id, label, _token_hash(token), int(self.clock())))
            self._event("device.enrolled", {"label": label}, account_id=account_id, device_id=did)
            return did
        return self._tx(go), token

    def revoke_device(self, device_id: int) -> None:
        def go():
            row = self.db.q("SELECT account_id FROM devices WHERE id=?", (device_id,))
            if not row:
                raise CentralError("no such device")
            self.db.q("UPDATE devices SET revoked=1 WHERE id=?", (device_id,))
            self._event("device.revoked", {}, account_id=row[0][0], device_id=device_id)
        self._tx(go)

    def device_for_token(self, token: str) -> tuple[int, int] | None:
        row = self.db.q("SELECT id, account_id FROM devices WHERE token_hash=? AND revoked=0", (_token_hash(token),))
        return (row[0][0], row[0][1]) if row else None

    # --- documents and releases ---
    def register_document(self, doc_id: str, title: str, text: str) -> None:
        ix = Index()
        ix.register(doc_id, text)

        def go():
            try:
                self.db.q("INSERT INTO documents VALUES (?,?,?,?)",
                          (doc_id, title, json.dumps(ix.export()[doc_id]), int(self.clock())))
            except self.db.integrity as e:
                raise CentralError("document exists") from e
            self._event("document.registered", {"title": title}, doc_id=doc_id)
        self._tx(go)

    def _document(self, doc_id: str) -> None:
        if not self.db.q("SELECT 1 FROM documents WHERE doc_id=?", (doc_id,)):
            raise CentralError("no such document")

    def prints(self) -> dict[str, list[int]]:
        return {d: json.loads(p) for d, p in self.db.q("SELECT doc_id, prints FROM documents")}

    def record_release(self, doc_id: str, account_id: int, session_id: str) -> Receipt:
        """Issue the signed receipt into the central log, under the person's account."""
        if self.distributor is None:
            raise CentralError("server has no distributor signing key")

        def go():
            self._document(doc_id)
            self._account(account_id)
            r = issue(self.log, self.distributor, doc_id.encode(), session_id.encode(), int(self.clock()))
            self._append("document.released", r.entry(), {"session_id": session_id, "receipt": receipt_json(r)},
                         account_id=account_id, doc_id=doc_id, appended=True)
            return r
        return self._tx(go)

    def release_copy(self, doc_id: str, account_id: int, session_id: str, text: str) -> tuple[Receipt, str]:
        """Release with a TEST-ONLY mark in the person's copy (see testmark)."""
        if not self.testmark_key:
            raise CentralError("server has no test-only mark key")
        r = self.record_release(doc_id, account_id, session_id)
        return r, testmark.embed(text, self.testmark_key, doc_id, account_id)

    def recipients(self, doc_id: str) -> list[int]:
        return [a for (a,) in self.db.q("SELECT DISTINCT account_id FROM events WHERE kind='document.released' "
                                        "AND doc_id=? ORDER BY account_id", (doc_id,))]

    def identify(self, doc_id: str, text: str) -> list[int]:
        """TEST-ONLY: accounts whose server-side mark is in the leaked text; logged on their timelines."""
        if not self.testmark_key:
            raise CentralError("server has no test-only mark key")
        self._document(doc_id)
        hits = testmark.identify(text, self.testmark_key, doc_id, self.recipients(doc_id))
        digest = hashlib.sha384(text.encode()).hexdigest()

        def go():
            for a in hits:
                self._event("finding.identified", {"method": "test-only mark, not evidence", "sha384": digest},
                            account_id=a, doc_id=doc_id)
        self._tx(go)
        return hits

    # --- findings ---
    @staticmethod
    def _finding(f: dict) -> dict:
        try:
            out = {"sha384": str(f["sha384"]), "containment": float(f["containment"]), "seen_at": int(f["seen_at"])}
        except (KeyError, TypeError, ValueError) as e:
            raise CentralError("finding needs sha384, containment, seen_at") from e
        if len(out["sha384"]) != 96 or not 0 <= out["containment"] <= 1:
            raise CentralError("bad finding")
        return out

    def device_finding(self, device_id: int, account_id: int, f: dict) -> int:
        detail = self._finding(f) | {"path": str(f.get("path", ""))[:1024]}

        def go():
            self._document(f.get("doc_id", ""))
            return self._event("finding.device", detail, account_id=account_id, device_id=device_id,
                               doc_id=f["doc_id"])
        return self._tx(go)

    def public_finding(self, f: dict) -> int:
        detail = self._finding(f) | {"source": str(f.get("source", ""))[:2048]}

        def go():
            self._document(f.get("doc_id", ""))
            return self._event("finding.public", detail, doc_id=f["doc_id"])
        return self._tx(go)

    def timeline(self, account_id: int) -> list[dict]:
        self._account(account_id)
        rows = self.db.q("SELECT idx, at, kind, device_id, doc_id, detail FROM events "
                         "WHERE account_id=? ORDER BY idx", (account_id,))
        return [{"log_index": i, "at": at, "kind": k, "device_id": d, "doc_id": doc, "detail": json.loads(det)}
                for i, at, k, d, doc, det in rows]

    # --- witnesses ---
    def add_witness(self, alg: str, public_key: bytes, label: str) -> str:
        kid = key_id(alg, public_key).hex()

        def go():
            try:
                self.db.q("INSERT INTO witnesses VALUES (?,?,?,?)", (kid, alg, public_key.hex(), label))
            except self.db.integrity as e:
                raise CentralError("witness exists") from e
            self._event("witness.added", {"key_id": kid, "alg": alg, "label": label})
        self._tx(go)
        return kid

    def witness_keys(self) -> dict[bytes, tuple[str, bytes]]:
        return {bytes.fromhex(k): (a, bytes.fromhex(p)) for k, a, p in
                self.db.q("SELECT key_id, alg, public_key FROM witnesses")}

    def head(self) -> SignedTreeHead:
        """Latest signed tree head; signs a new one if the log grew."""
        if self.log_signer is None:
            raise CentralError("server has no log signing key")
        with self.lock:
            row = self.db.q("SELECT sth FROM heads ORDER BY tree_size DESC LIMIT 1")
            if row and json.loads(row[0][0])["tree_size"] == self.log.size:
                return sth_from(json.loads(row[0][0]))
            sth = sign_tree_head(self.log, self.log_signer, int(self.clock()))
            self.db.q("INSERT INTO heads VALUES (?,?)", (sth.tree_size, json.dumps(sth_json(sth))))
            return sth

    def _stored_head(self, tree_size: int) -> SignedTreeHead:
        row = self.db.q("SELECT sth FROM heads WHERE tree_size=?", (tree_size,))
        if not row:
            raise CentralError("no head of that size")
        return sth_from(json.loads(row[0][0]))

    def add_cosignature(self, tree_size: int, c: Cosignature) -> None:
        sth = self._stored_head(tree_size)
        known = self.witness_keys()
        if c.key_id not in known or not verify_witnessed(sth, self.log_signer.public_key(), [c],
                                                         {c.key_id: known[c.key_id]}, 1):
            raise CentralError("cosignature does not verify against a registered witness")
        self.db.q("INSERT INTO cosignatures VALUES (?,?,?) ON CONFLICT DO NOTHING",
                  (tree_size, c.key_id.hex(), json.dumps(cosig_json(c))))

    def cosignatures(self, tree_size: int) -> list[Cosignature]:
        return [cosig_from(json.loads(c)) for (c,) in
                self.db.q("SELECT cosig FROM cosignatures WHERE tree_size=?", (tree_size,))]

    def witnessed_head(self, k: int) -> tuple[SignedTreeHead, list[Cosignature]]:
        """Largest head that k registered witnesses cosigned."""
        for (ts,) in self.db.q("SELECT tree_size FROM heads ORDER BY tree_size DESC"):
            sth, cos = self._stored_head(ts), self.cosignatures(ts)
            if verify_witnessed(sth, self.log_signer.public_key(), cos, self.witness_keys(), k):
                return sth, cos
        raise CentralError(f"no head cosigned by {k} witnesses yet")

    def release_request(self, log_index: int, k: int) -> ReleaseRequest:
        """Everything the key-release gate needs for one person's receipt."""
        row = self.db.q("SELECT detail FROM events WHERE idx=? AND kind='document.released'", (log_index,))
        if not row:
            raise CentralError("no release at that index")
        r = receipt_from(json.loads(row[0][0])["receipt"])
        sth, cos = self.witnessed_head(k)
        if r.log_index >= sth.tree_size:
            raise CentralError("release not yet covered by a witnessed head")
        return ReleaseRequest(r, sth, cos, self.log.inclusion_proof(r.log_index, sth.tree_size))


def make_server(central: Central, admin_token: str, host: str = "127.0.0.1", port: int = 0,
                k: int = 1) -> ThreadingHTTPServer:
    if len(admin_token) < 16:
        raise CentralError("admin token must be at least 16 characters")

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):  # no request bodies or tokens in stderr
            pass

        def _send(self, code: int, obj) -> None:
            data = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _token(self) -> str:
            h = self.headers.get("Authorization", "")
            return h[7:] if h.startswith("Bearer ") else ""

        def _admin(self) -> bool:
            return hmac.compare_digest(self._token().encode(), admin_token.encode())

        def _body(self) -> dict:
            n = int(self.headers.get("Content-Length", "0"))
            if n > MAX_BODY:
                raise CentralError("body too large")
            try:
                obj = json.loads(self.rfile.read(n) or b"{}")
            except json.JSONDecodeError as e:
                raise CentralError("body must be JSON") from e
            if not isinstance(obj, dict):
                raise CentralError("body must be a JSON object")
            return obj

        def _route(self, method: str):
            u = urlsplit(self.path)
            parts, qs = [p for p in u.path.split("/") if p], parse_qs(u.query)
            # open routes: witnesses are checked by signature
            if method == "GET" and parts == ["log"]:
                return {"size": central.log.size, "root": central.log.root().hex()}
            if method == "GET" and parts == ["log", "key"]:
                s = central.log_signer
                return {"alg": s.alg, "public_key": s.public_key().hex()}
            if method == "GET" and parts == ["log", "head"]:
                sth = central.head()
                return {"sth": sth_json(sth), "cosignatures": [cosig_json(c) for c in central.cosignatures(sth.tree_size)]}
            if method == "GET" and parts == ["log", "consistency"]:
                first, second = int(qs["first"][0]), int(qs["second"][0])
                if not 0 < first <= second <= central.log.size:
                    raise CentralError("bad range")
                return {"proof": [p.hex() for p in central.log.consistency_proof(first, second)]}
            if method == "POST" and parts == ["log", "cosign"]:
                b = self._body()
                central.add_cosignature(int(b["tree_size"]), cosig_from(b["cosignature"]))
                return {"accepted": True}
            admin = self._admin()
            dev = None if admin else central.device_for_token(self._token())
            if (dev or admin) and method == "GET" and parts == ["prints"]:
                return central.prints()
            if dev and method == "POST" and parts == ["findings"]:
                return {"log_index": central.device_finding(dev[0], dev[1], self._body())}
            if not admin:
                return 401, {"error": "unauthorised"}
            b = self._body() if method == "POST" else {}
            if method == "POST" and parts == ["accounts"]:
                return {"account_id": central.create_account(str(b.get("name", "")), str(b.get("role", "")))}
            if method == "POST" and parts == ["devices"]:
                did, tok = central.enrol_device(int(b.get("account_id", 0)), str(b.get("label", "")))
                return {"device_id": did, "token": tok}
            if method == "POST" and len(parts) == 3 and parts[0] == "devices" and parts[2] == "revoke":
                central.revoke_device(int(parts[1]))
                return {"revoked": True}
            if method == "POST" and parts == ["documents"]:
                central.register_document(str(b.get("doc_id", "")), str(b.get("title", "")), str(b.get("text", "")))
                return {"registered": True}
            if method == "POST" and parts == ["releases"]:
                args = (str(b.get("doc_id", "")), int(b.get("account_id", 0)), str(b.get("session_id", "")))
                if "text" in b:
                    r, marked = central.release_copy(*args, str(b["text"]))
                    return {"log_index": r.log_index, "receipt": receipt_json(r), "marked_text": marked,
                            "mark": "test-only, not evidence"}
                r = central.record_release(*args)
                return {"log_index": r.log_index, "receipt": receipt_json(r)}
            if method == "GET" and len(parts) == 3 and parts[0] == "releases" and parts[2] == "request":
                req = central.release_request(int(parts[1]), k)
                return {"receipt": receipt_json(req.receipt), "sth": sth_json(req.sth),
                        "cosignatures": [cosig_json(c) for c in req.cosignatures],
                        "inclusion_proof": [p.hex() for p in req.inclusion_proof]}
            if method == "POST" and parts == ["witnesses"]:
                return {"key_id": central.add_witness(str(b.get("alg", "")), bytes.fromhex(str(b.get("public_key", ""))),
                                                      str(b.get("label", "")))}
            if method == "POST" and parts == ["findings", "public"]:
                return {"log_index": central.public_finding(b)}
            if method == "POST" and parts == ["identify"]:
                return {"accounts": central.identify(str(b.get("doc_id", "")), str(b.get("text", ""))),
                        "method": "test-only mark, not evidence"}
            if method == "GET" and len(parts) == 3 and parts[0] == "accounts" and parts[2] == "timeline":
                return central.timeline(int(parts[1]))
            return 404, {"error": "not found"}

        def _handle(self, method: str) -> None:
            try:
                out = self._route(method)
            except (CentralError, ValueError, KeyError) as e:
                return self._send(400, {"error": str(e)})
            if isinstance(out, tuple):
                return self._send(*out)
            self._send(200, out)

        def do_GET(self):
            self._handle("GET")

        def do_POST(self):
            self._handle("POST")

    return ThreadingHTTPServer((host, port), Handler)


def cosign_remote(server: str, witness, http) -> dict:
    """Run by a witness operator: fetch the head, check it extends the last one
    this witness cosigned, cosign, send back. `http(method, path, body)` -> JSON."""
    sth = sth_from(http("GET", "/log/head", None)["sth"])
    proof: list[bytes] = []
    last = witness.latest
    if last is not None and 0 < last.tree_size < sth.tree_size:
        res = http("GET", f"/log/consistency?first={last.tree_size}&second={sth.tree_size}", None)
        proof = [bytes.fromhex(p) for p in res["proof"]]
    c = witness.cosign(sth, proof)
    return http("POST", "/log/cosign", {"tree_size": sth.tree_size, "cosignature": cosig_json(c)})


def _seed(folder: Path, name: str) -> bytes:
    """32-byte ML-DSA seed, created once and kept owner-only.
    ponytail: a file for the pilot; use an HSM or KMS before production."""
    import os
    folder.mkdir(mode=0o700, exist_ok=True)
    f = folder / f"{name}.seed"
    if not f.exists():
        fd = os.open(f, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as out:
            out.write(secrets.token_bytes(32))
    return f.read_bytes()


def main(argv: list[str] | None = None) -> None:
    import argparse
    import os

    from .pqcore import MLDSASigner
    ap = argparse.ArgumentParser(description="LeakTrace central server")
    ap.add_argument("--db", default="leaktrace.db", help="SQLite file or postgresql:// URL")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8750)
    ap.add_argument("--k", type=int, default=1, help="witness cosignatures the gate needs")
    ap.add_argument("--keys", default="leaktrace-keys", help="folder for the signing-key seeds (created 0700)")
    a = ap.parse_args(argv)
    token = os.environ.get("LEAKTRACE_ADMIN_TOKEN", "")
    mark = os.environ.get("LEAKTRACE_TESTMARK_KEY", "")
    central = Central(a.db, distributor=MLDSASigner(seed=_seed(Path(a.keys), "distributor")),
                      log_signer=MLDSASigner(seed=_seed(Path(a.keys), "log")),
                      testmark_key=mark.encode() or None)
    srv = make_server(central, token, a.host, a.port, a.k)
    print(f"LeakTrace central on http://{a.host}:{srv.server_address[1]} (db {a.db})")
    srv.serve_forever()


if __name__ == "__main__":
    main()
