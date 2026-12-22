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

Files may be of any type; the ones LeakWatch can recognise again are listed in extract.py.

HTTP API (stdlib only; put it behind TLS, e.g. a reverse proxy):
  admin token (env LEAKTRACE_ADMIN_TOKEN, header "Authorization: Bearer <t>"):
    GET  /accounts, GET /documents   lists for the console (no file contents, no tokens)
    POST /accounts              {"name", "role"}           -> {"account_id"}
    POST /devices               {"account_id", "label"}    -> {"device_id", "token"} (token shown once)
    POST /devices/<id>/revoke
    POST /documents             {"doc_id", "title", "text" | "content_b64" + "filename", "roles": [...]}
                                -> {"registered", "fingerprinted", "note"}; note says why LeakWatch cannot find copies of it
    POST /documents/<id>/roles  {"roles": [...]}        who may open it (matched against account roles)
    POST /accounts/<id>/role    {"role"}
    POST /accounts/<id>/token   -> {"token"} a person's own sign-in key (shown once)
    POST /accounts/<id>/revoke  revoke that person's sign-in keys
    POST /releases              {"doc_id", "account_id", "session_id", "text"?}
                                -> {"log_index", "receipt", "marked_text"? (test-only mark)}
    GET  /releases/<log_index>/request   receipt + witnessed head + cosignatures + inclusion proof
    POST /witnesses             {"alg", "public_key", "label"}
    POST /findings/public       {"doc_id", "source", "sha384", "containment", "seen_at"}
    POST /identify              {"doc_id", "text" | "content_b64"}  -> {"accounts", "method": "test-only mark"}
    GET  /accounts/<id>/timeline
  person token (role-based file sharing; every open is a signed, logged release,
  every refusal is logged on the person's timeline):
    GET  /files                 files this person's role may open
    GET  /files/<doc_id>        -> {"filename", "content_b64", "receipt"}; 403 if the role may not
    POST /findings/reported     {"text" | "content_b64", "source"}  report a copy seen elsewhere (admin token too)
                                -> {"matches", "unreadable"?}
  SOC analyst token (a person token whose account role is "soc"; cannot manage
  accounts, roles, documents or files, and only adds case notes, never changes
  or removes anything; every lookup is logged on the analyst's own timeline):
    GET  /soc/alerts?since=<log_index>   findings, identifications and refused access, newest last, with case status
    POST /soc/cases/<log_index>  {"status": "open" | "investigating" | "closed", "note"}  case note on one alert
    GET  /soc/accounts
    GET  /soc/accounts/<id>/timeline
    POST /soc/identify          {"doc_id", "text" | "content_b64"}
    GET  /soc/integrity         log check, size, root, latest signed head and its cosignatures
  admin or device token:
    GET  /prints                fingerprints only, never document text; a device gets the finer ones for tables
                                only for documents its person may open or was given
  device token:
    POST /findings              {"doc_id", "sha384", "path", "containment", "seen_at"}
  anyone (witnesses check signatures, not tokens):
    GET  /                      web console (a static page; it asks for a token)
    POST /verify                {"receipt"}  each check on a receipt, by name
  any valid token:
    GET  /whoami                {"kind": "admin" | "soc" | "person" | "device"}
    GET  /log                   {"size", "root"}
    GET  /log/key               the log's signing public key (witnesses pin it once)
    GET  /trust                 public keys of the distributor, the log and every witness (pin once)
    GET  /log/head              latest signed tree head + cosignatures
    GET  /log/consistency?first=<m>&second=<n>
    POST /log/cosign            {"tree_size", "cosignature"}  (must verify against a registered witness)
"""

from __future__ import annotations

import base64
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

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import testmark
from .extract import Unreadable, is_plain, text_of
from .gate import ReleaseRequest
from .leakwatch import Index
from .merkle import MerkleLog, verify_inclusion
from .receipts import KEY_ID_LEN, Receipt, issue, key_id, verify_signature
from .witness import Cosignature, SignedTreeHead, sign_tree_head, verify_witnessed

TAG = b"leaktrace/central/event/v1"
MAX_BODY = 4 * 1024 * 1024
MAX_UPLOAD = 32 * 1024 * 1024   # requests that carry a file: 24 MB before base64
CONSOLE = Path(__file__).with_name("console.html")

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
CREATE TABLE IF NOT EXISTS user_tokens(id {pk}, account_id INTEGER NOT NULL REFERENCES accounts(id),
  token_hash TEXT NOT NULL UNIQUE, issued_at BIGINT NOT NULL, revoked INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS document_roles(doc_id TEXT NOT NULL REFERENCES documents(doc_id), role TEXT NOT NULL,
  PRIMARY KEY (doc_id, role));
CREATE TABLE IF NOT EXISTS files(doc_id TEXT PRIMARY KEY REFERENCES documents(doc_id), filename TEXT NOT NULL,
  wrapped_key {blob} NOT NULL, ciphertext {blob} NOT NULL);
CREATE TABLE IF NOT EXISTS witnesses(key_id TEXT PRIMARY KEY, alg TEXT NOT NULL,
  public_key TEXT NOT NULL, label TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS heads(tree_size BIGINT PRIMARY KEY, sth TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS cosignatures(tree_size BIGINT NOT NULL REFERENCES heads(tree_size),
  key_id TEXT NOT NULL, cosig TEXT NOT NULL, PRIMARY KEY (tree_size, key_id));
"""


class CentralError(ValueError):
    pass


class AccessDenied(PermissionError):
    pass


def _seal(key: bytes, plaintext: bytes, aad: bytes) -> bytes:
    nonce = secrets.token_bytes(12)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, aad)


def _open(key: bytes, sealed: bytes, aad: bytes) -> bytes:
    return AESGCM(key).decrypt(sealed[:12], sealed[12:], aad)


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
                 testmark_key: bytes | None = None, master_key: bytes | None = None) -> None:
        self.db = _DB(path)
        self.clock = clock
        self.distributor, self.log_signer, self.testmark_key = distributor, log_signer, testmark_key
        self.master_key = master_key   # 32 bytes; wraps each file's own AES-256-GCM key
        self.lock = threading.Lock()
        self.log = self._load_log()
        self._refuse_legacy_key_ids()

    def _refuse_legacy_key_ids(self) -> None:
        """Key IDs moved from SHA-256 to SHA-384 on 21 Dec 2026 (receipts.key_id). Records made
        before then carry 32-byte IDs that no longer verify, so the gate would refuse every
        old release with no reason given; stop here with one instead."""
        ids = [k for (k,) in self.db.q("SELECT key_id FROM witnesses")]
        ids += [json.loads(s)["key_id"] for (s,) in self.db.q("SELECT sth FROM heads")]
        ids += [json.loads(d)["receipt"]["key_id"] for (d,) in
                self.db.q("SELECT detail FROM events WHERE kind='document.released'")]
        if any(len(k) != 2 * KEY_ID_LEN for k in ids):
            raise CentralError("database made before key IDs moved to SHA-384 (21 Dec 2026): "
                               "its receipts and tree heads no longer verify; start a new database")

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
    def register_document(self, doc_id: str, title: str, text: str = "", roles: list[str] | tuple = (),
                          content: bytes | None = None, filename: str = "") -> str:
        """Register a document: fingerprints for LeakWatch (from its text) and, when the
        server has a master key, the file itself encrypted at rest for role-based sharing.
        Returns why LeakWatch cannot recognise copies of it, or "" when it can."""
        if content is None:
            content = text.encode()
        note = ""
        if not text:
            try:
                text = text_of(content)
            except Unreadable as e:   # still shared and logged
                note = str(e)
        ix = Index()
        try:
            ix.register(doc_id, text)
            prints = ix.export()[doc_id]
        except ValueError:
            if not content:
                raise
            prints, note = [], note or "it has too little text"
        roles = sorted({str(x).strip() for x in roles if str(x).strip()})

        def go():
            try:
                self.db.q("INSERT INTO documents VALUES (?,?,?,?)",
                          (doc_id, title, json.dumps(prints), int(self.clock())))
            except self.db.integrity as e:
                raise CentralError("document exists") from e
            for role in roles:
                self.db.q("INSERT INTO document_roles VALUES (?,?)", (doc_id, role))
            if self.master_key:
                file_key = secrets.token_bytes(32)
                self.db.q("INSERT INTO files VALUES (?,?,?,?)",
                          (doc_id, filename or f"{doc_id}.txt", _seal(self.master_key, file_key, doc_id.encode()),
                           _seal(file_key, content, doc_id.encode())))
            self._event("document.registered", {"title": title, "roles": roles, "fingerprinted": bool(prints)},
                        doc_id=doc_id)
        self._tx(go)
        return note

    # --- role-based sharing ---
    def set_roles(self, doc_id: str, roles: list[str]) -> None:
        roles = sorted({str(x).strip() for x in roles if str(x).strip()})

        def go():
            self._document(doc_id)
            self.db.q("DELETE FROM document_roles WHERE doc_id=?", (doc_id,))
            for role in roles:
                self.db.q("INSERT INTO document_roles VALUES (?,?)", (doc_id, role))
            self._event("document.roles", {"roles": roles}, doc_id=doc_id)
        self._tx(go)

    def set_account_role(self, account_id: int, role: str) -> None:
        def go():
            self._account(account_id)
            self.db.q("UPDATE accounts SET role=? WHERE id=?", (role, account_id))
            self._event("account.role", {"role": role}, account_id=account_id)
        self._tx(go)

    def issue_user_token(self, account_id: int) -> str:
        token = secrets.token_urlsafe(32)

        def go():
            self._account(account_id)
            self.db.insert("INSERT INTO user_tokens(account_id, token_hash, issued_at) VALUES (?,?,?)",
                           (account_id, _token_hash(token), int(self.clock())))
            self._event("user.token_issued", {}, account_id=account_id)
        self._tx(go)
        return token

    def revoke_user_tokens(self, account_id: int) -> None:
        def go():
            self._account(account_id)
            self.db.q("UPDATE user_tokens SET revoked=1 WHERE account_id=?", (account_id,))
            self._event("user.tokens_revoked", {}, account_id=account_id)
        self._tx(go)

    def user_for_token(self, token: str) -> int | None:
        row = self.db.q("SELECT account_id FROM user_tokens WHERE token_hash=? AND revoked=0", (_token_hash(token),))
        return row[0][0] if row else None

    def _allowed(self, account_id: int, doc_id: str) -> bool:
        return bool(self.db.q("SELECT 1 FROM accounts a JOIN document_roles r ON r.role = a.role "
                              "WHERE a.id=? AND r.doc_id=? AND a.role <> ''", (account_id, doc_id)))

    def files_for(self, account_id: int) -> list[dict]:
        rows = self.db.q("SELECT d.doc_id, d.title, f.filename FROM documents d JOIN files f ON f.doc_id = d.doc_id "
                         "JOIN document_roles r ON r.doc_id = d.doc_id JOIN accounts a ON a.role = r.role "
                         "WHERE a.id=? AND a.role <> '' ORDER BY d.doc_id", (account_id,))
        return [{"doc_id": d, "title": t, "filename": f} for d, t, f in rows]

    def fetch_file(self, account_id: int, doc_id: str, session_id: str) -> tuple[Receipt, str, bytes]:
        """Role check, then a signed release receipt, then the person's copy (with the
        test-only mark in text files when that key is set). A refusal is logged too."""
        self._account(account_id)
        self._document(doc_id)
        if not self._allowed(account_id, doc_id):
            self._tx(lambda: self._event("access.denied", {"session_id": session_id},
                                         account_id=account_id, doc_id=doc_id))
            raise AccessDenied("your role may not open this document")
        row = self.db.q("SELECT filename, wrapped_key, ciphertext FROM files WHERE doc_id=?", (doc_id,))
        if not row or not self.master_key:
            raise CentralError("no stored file for this document")
        filename, wrapped, sealed = row[0][0], bytes(row[0][1]), bytes(row[0][2])
        content = _open(_open(self.master_key, wrapped, doc_id.encode()), sealed, doc_id.encode())
        r = self.record_release(doc_id, account_id, session_id)
        if self.marks(content):
            content = testmark.embed(content.decode("utf-8"), self.testmark_key, doc_id, account_id).encode()
        return r, filename, content

    def marks(self, content: bytes) -> bool:
        """Whether an opened copy carries the test-only mark: plain UTF-8 text only. Adding
        characters inside a PDF, RTF or Office file would damage it."""
        try:
            return bool(self.testmark_key) and is_plain(content) and bool(content.decode("utf-8"))
        except UnicodeDecodeError:
            return False

    def _document(self, doc_id: str) -> None:
        if not self.db.q("SELECT 1 FROM documents WHERE doc_id=?", (doc_id,)):
            raise CentralError("no such document")

    def accounts(self) -> list[dict]:
        return [{"account_id": i, "name": n, "role": r} for i, n, r in
                self.db.q("SELECT id, name, role FROM accounts ORDER BY id")]

    def documents(self) -> list[dict]:
        roles: dict[str, list[str]] = {}
        for d, r in self.db.q("SELECT doc_id, role FROM document_roles ORDER BY role"):
            roles.setdefault(d, []).append(r)
        return [{"doc_id": d, "title": t, "roles": roles.get(d, [])} for d, t in
                self.db.q("SELECT doc_id, title FROM documents ORDER BY doc_id")]

    def prints(self, account_id: int | None = None) -> dict[str, list[int]]:
        """Fingerprints of every document. A person's device gets the table pairs (the negative ones,
        see leakwatch.pairs) only of documents that person may open or was given: whoever knows one
        cell of a row could use them to test guesses about the others."""
        found = {d: json.loads(p) for d, p in self.db.q("SELECT doc_id, prints FROM documents")}
        if account_id is None:
            return found
        return {d: p if self._allowed(account_id, d) or account_id in self.recipients(d) else [x for x in p if x >= 0]
                for d, p in found.items()}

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

    def identify(self, doc_id: str, found: str | bytes) -> list[int]:
        """TEST-ONLY: accounts whose server-side mark is in the leaked text; logged on their timelines."""
        if not self.testmark_key:
            raise CentralError("server has no test-only mark key")
        self._document(doc_id)
        text = found if isinstance(found, str) else text_of(found)
        hits = testmark.identify(text, self.testmark_key, doc_id, self.recipients(doc_id))
        digest = hashlib.sha384(found.encode() if isinstance(found, str) else found).hexdigest()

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

    def reported_copy(self, reporter: int | None, content: bytes, source: str) -> tuple[list[str], str]:
        """A copy somebody saw and handed in (US-21). It goes through the same match as the
        crawler; only its hash is kept. A match is an unattributed finding: the reporter is
        named in the detail, never as the account the finding is about. Returns the documents it
        matches and, when the file could not be read, why."""
        why, hits = "", []
        try:
            hits = Index.load(self.prints()).match(text_of(content))
        except Unreadable as e:
            why = str(e)
        sha, source = hashlib.sha384(content).hexdigest(), source[:2048]

        def go():
            self._event("report.received", {"sha384": sha, "source": source, "matches": len(hits)}
                        | ({"unreadable": why} if why else {}), account_id=reporter)
            for m in hits:
                self._event("finding.reported", {"sha384": sha, "containment": round(m.containment, 3), "source": source,
                                                 "seen_at": int(self.clock()), "reported_by": reporter}, doc_id=m.doc_id)
        self._tx(go)
        return [m.doc_id for m in hits], why

    def verify_receipt(self, r: Receipt, k: int) -> list[dict]:
        """Every check on a receipt, by name, so a person sees which one failed."""
        checks = [("receipt signature verifies", self.distributor is not None
                   and verify_signature(r, self.distributor.public_key()))]
        leaf = self.log._h(b"\x00" + r.entry())
        logged = 0 <= r.log_index < self.log.size and verify_inclusion(
            leaf, r.log_index, self.log.size, self.log.inclusion_proof(r.log_index), self.log.root())
        checks.append(("receipt is in the log at its index", logged))
        try:
            size = self.witnessed_head(k)[0].tree_size
        except CentralError:
            size = 0
        checks.append((f"covered by a head that {k} witness(es) cosigned", logged and r.log_index < size))
        return [{"check": name, "ok": bool(ok)} for name, ok in checks]

    # --- SOC side: investigators, separate from admins and from ordinary users ---
    SOC_ROLE = "soc"
    ALERT_KINDS = ("finding.device", "finding.public", "finding.reported", "finding.identified", "access.denied")
    CASE_STATUS = ("open", "investigating", "closed")

    def is_soc(self, account_id: int) -> bool:
        return bool(self.db.q("SELECT 1 FROM accounts WHERE id=? AND role=?", (account_id, self.SOC_ROLE)))

    def _soc_view(self, analyst: int, what: str, target=None) -> None:
        """Every SOC lookup lands on the analyst's own timeline: who looked at what, when."""
        self._tx(lambda: self._event("soc.viewed", {"what": what, "target": target}, account_id=analyst))

    def soc_alerts(self, analyst: int, since: int = -1) -> list[dict]:
        self._soc_view(analyst, "alerts", since)
        marks = ",".join("?" * len(self.ALERT_KINDS))
        rows = self.db.q(f"SELECT e.idx, e.at, e.kind, e.account_id, a.name, e.device_id, e.doc_id, e.detail "
                         f"FROM events e LEFT JOIN accounts a ON a.id = e.account_id "
                         f"WHERE e.kind IN ({marks}) AND e.idx > ? ORDER BY e.idx", (*self.ALERT_KINDS, since))
        cases = self._cases()
        return [{"log_index": i, "at": at, "kind": k, "account_id": acc, "name": n, "device_id": d, "doc_id": doc,
                 "detail": json.loads(det), "status": cases[i][-1]["status"] if i in cases else "open",
                 "notes": cases.get(i, [])} for i, at, k, acc, n, d, doc, det in rows]

    def _cases(self) -> dict[int, list[dict]]:
        out: dict[int, list[dict]] = {}
        for at, analyst, det in self.db.q("SELECT at, account_id, detail FROM events WHERE kind='soc.case' ORDER BY idx"):
            d = json.loads(det)
            out.setdefault(d["alert"], []).append({"at": at, "analyst": analyst, "status": d["status"], "note": d["note"]})
        return out

    def soc_case(self, analyst: int, alert: int, status: str, note: str) -> int:
        """Add a case note. Notes are log events: they are added, never edited."""
        if status not in self.CASE_STATUS:
            raise CentralError("status must be open, investigating or closed")
        row = self.db.q("SELECT kind FROM events WHERE idx=?", (alert,))
        if not row or row[0][0] not in self.ALERT_KINDS:
            raise CentralError("no such alert")
        return self._tx(lambda: self._event("soc.case", {"alert": alert, "status": status, "note": note[:2048]},
                                            account_id=analyst))

    def soc_accounts(self, analyst: int) -> list[dict]:
        self._soc_view(analyst, "accounts")
        return self.accounts()

    def soc_timeline(self, analyst: int, account_id: int) -> list[dict]:
        self._soc_view(analyst, "timeline", account_id)
        return self.timeline(account_id)

    def soc_identify(self, analyst: int, doc_id: str, found: str | bytes) -> list[int]:
        self._soc_view(analyst, "identify", doc_id)
        return self.identify(doc_id, found)

    def soc_integrity(self, analyst: int) -> dict:
        self._soc_view(analyst, "integrity")
        row = self.db.q("SELECT tree_size FROM heads ORDER BY tree_size DESC LIMIT 1")
        return {"log_ok": self.verify_log(), "size": self.log.size, "root": self.log.root().hex(),
                "latest_signed_head": row[0][0] if row else None,
                "cosignatures": len(self.cosignatures(row[0][0])) if row else 0}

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

    def trust(self) -> dict:
        """Public keys a verifier pins once (`leaktrace trust`): distributor, log, witnesses."""
        d, s = self.distributor, self.log_signer
        return {"distributor": None if d is None else {"alg": d.alg, "public_key": d.public_key().hex()},
                "log": None if s is None else {"alg": s.alg, "public_key": s.public_key().hex()},
                "witnesses": [{"key_id": k.hex(), "alg": a, "public_key": p.hex()}
                              for k, (a, p) in sorted(self.witness_keys().items())]}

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

        def _page(self) -> None:
            data = CONSOLE.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; "
                             "style-src 'unsafe-inline'; connect-src 'self'; img-src data:; "
                             "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.end_headers()
            self.wfile.write(data)

        def _token(self) -> str:
            h = self.headers.get("Authorization", "")
            return h[7:] if h.startswith("Bearer ") else ""

        def _admin(self) -> bool:
            return hmac.compare_digest(self._token().encode(), admin_token.encode())

        def _body(self, limit: int = MAX_BODY) -> dict:
            n = int(self.headers.get("Content-Length", "0"))
            if n > limit:
                raise CentralError("body too large")
            try:
                obj = json.loads(self.rfile.read(n) or b"{}")
            except json.JSONDecodeError as e:
                raise CentralError("body must be JSON") from e
            if not isinstance(obj, dict):
                raise CentralError("body must be a JSON object")
            return obj

        @staticmethod
        def _found(b: dict) -> str | bytes:
            return base64.b64decode(b["content_b64"]) if "content_b64" in b else str(b.get("text", ""))

        def _route(self, method: str):
            u = urlsplit(self.path)
            parts, qs = [p for p in u.path.split("/") if p], parse_qs(u.query)
            # open routes: witnesses are checked by signature
            if method == "GET" and parts == ["log"]:
                return {"size": central.log.size, "root": central.log.root().hex()}
            if method == "GET" and parts == ["log", "key"]:
                s = central.log_signer
                return {"alg": s.alg, "public_key": s.public_key().hex()}
            if method == "GET" and parts == ["trust"]:
                return central.trust()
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
            if method == "POST" and parts == ["verify"]:
                r = self._body().get("receipt")
                if not isinstance(r, dict):
                    raise CentralError("receipt must be a JSON object")
                return {"checks": central.verify_receipt(receipt_from(r), k)}
            admin = self._admin()
            dev = None if admin else central.device_for_token(self._token())
            user = None if admin or dev else central.user_for_token(self._token())
            if method == "GET" and parts == ["whoami"] and (admin or dev or user):
                return {"kind": "admin" if admin else "device" if dev else "soc" if central.is_soc(user) else "person"}
            if user and parts and parts[0] == "soc":
                if not central.is_soc(user):
                    return 403, {"error": "SOC team only"}
                if method == "GET" and parts == ["soc", "alerts"]:
                    return central.soc_alerts(user, int(qs.get("since", ["-1"])[0]))
                if method == "GET" and parts == ["soc", "accounts"]:
                    return central.soc_accounts(user)
                if method == "GET" and len(parts) == 4 and parts[1] == "accounts" and parts[3] == "timeline":
                    return central.soc_timeline(user, int(parts[2]))
                if method == "POST" and parts == ["soc", "identify"]:
                    b = self._body(MAX_UPLOAD)
                    return {"accounts": central.soc_identify(user, str(b.get("doc_id", "")), self._found(b)),
                            "method": "test-only mark, not evidence"}
                if method == "POST" and len(parts) == 3 and parts[1] == "cases":
                    b = self._body()
                    return {"log_index": central.soc_case(user, int(parts[2]), str(b.get("status", "")), str(b.get("note", "")))}
                if method == "GET" and parts == ["soc", "integrity"]:
                    return central.soc_integrity(user)
                return 404, {"error": "not found"}
            if parts and parts[0] == "soc":
                return 403, {"error": "SOC team only"}   # the admin key and device keys are not SOC keys
            if user and method == "GET" and parts == ["files"]:
                return central.files_for(user)
            if user and method == "GET" and len(parts) == 2 and parts[0] == "files":
                try:
                    r, name, content = central.fetch_file(user, parts[1], qs.get("session", [secrets.token_hex(8)])[0])
                except AccessDenied as e:
                    return 403, {"error": str(e)}
                return {"filename": name, "content_b64": base64.b64encode(content).decode(),
                        "receipt": receipt_json(r),
                        "mark": "test-only, not evidence" if central.marks(content) else None}
            if (user or admin) and method == "POST" and parts == ["findings", "reported"]:
                b = self._body(MAX_UPLOAD)
                found = self._found(b)
                hits, why = central.reported_copy(user, found.encode() if isinstance(found, str) else found,
                                                  str(b.get("source", "")))
                # a person learns that their report matched, not which protected document it was
                return {"matches": len(hits)} | ({"doc_ids": hits} if admin else {}) | ({"unreadable": why} if why else {})
            if (dev or admin) and method == "GET" and parts == ["prints"]:
                return central.prints(dev[1] if dev else None)
            if dev and method == "POST" and parts == ["findings"]:
                return {"log_index": central.device_finding(dev[0], dev[1], self._body())}
            if not admin:
                return 401, {"error": "unauthorised"}
            if method == "GET" and parts == ["accounts"]:
                return central.accounts()
            if method == "GET" and parts == ["documents"]:
                return central.documents()
            upload = parts in (["documents"], ["identify"])
            b = self._body(MAX_UPLOAD if upload else MAX_BODY) if method == "POST" else {}
            if method == "POST" and parts == ["accounts"]:
                return {"account_id": central.create_account(str(b.get("name", "")), str(b.get("role", "")))}
            if method == "POST" and parts == ["devices"]:
                did, tok = central.enrol_device(int(b.get("account_id", 0)), str(b.get("label", "")))
                return {"device_id": did, "token": tok}
            if method == "POST" and len(parts) == 3 and parts[0] == "devices" and parts[2] == "revoke":
                central.revoke_device(int(parts[1]))
                return {"revoked": True}
            if method == "POST" and parts == ["documents"]:
                content = base64.b64decode(b["content_b64"]) if "content_b64" in b else None
                note = central.register_document(str(b.get("doc_id", "")), str(b.get("title", "")), str(b.get("text", "")),
                                                 list(b.get("roles", [])), content, str(b.get("filename", "")))
                return {"registered": True, "fingerprinted": not note, "note": note}
            if method == "POST" and len(parts) == 3 and parts[0] == "documents" and parts[2] == "roles":
                central.set_roles(parts[1], list(b.get("roles", [])))
                return {"roles": sorted(set(b.get("roles", [])))}
            if method == "POST" and len(parts) == 3 and parts[0] == "accounts" and parts[2] == "role":
                central.set_account_role(int(parts[1]), str(b.get("role", "")))
                return {"role": b.get("role", "")}
            if method == "POST" and len(parts) == 3 and parts[0] == "accounts" and parts[2] == "token":
                return {"token": central.issue_user_token(int(parts[1]))}
            if method == "POST" and len(parts) == 3 and parts[0] == "accounts" and parts[2] == "revoke":
                central.revoke_user_tokens(int(parts[1]))
                return {"revoked": True}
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
                return {"accounts": central.identify(str(b.get("doc_id", "")), self._found(b)),
                        "method": "test-only mark, not evidence"}
            if method == "GET" and len(parts) == 3 and parts[0] == "accounts" and parts[2] == "timeline":
                return central.timeline(int(parts[1]))
            return 404, {"error": "not found"}

        def _handle(self, method: str) -> None:
            try:
                out = self._route(method)
            except (CentralError, ValueError, KeyError, TypeError) as e:
                return self._send(400, {"error": str(e)})
            if isinstance(out, tuple):
                return self._send(*out)
            self._send(200, out)

        def do_GET(self):
            if urlsplit(self.path).path == "/":
                return self._page()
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
        fd = os.open(f, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)  # binary: no CRLF on Windows
        with os.fdopen(fd, "wb") as out:
            out.write(secrets.token_bytes(32))
    return f.read_bytes()


def central_from_folder(db: str, keys: Path) -> Central:
    """The server object with its signing and master keys from a key folder."""
    import os

    from .pqcore import MLDSASigner
    return Central(db, distributor=MLDSASigner(seed=_seed(keys, "distributor")),
                   log_signer=MLDSASigner(seed=_seed(keys, "log")),
                   testmark_key=os.environ.get("LEAKTRACE_TESTMARK_KEY", "").encode() or None,
                   master_key=_seed(keys, "master"))


def main(argv: list[str] | None = None) -> None:
    import argparse
    import os

    ap = argparse.ArgumentParser(description="LeakTrace central server")
    ap.add_argument("--db", default="leaktrace.db", help="SQLite file or postgresql:// URL")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8750)
    ap.add_argument("--k", type=int, default=1, help="witness cosignatures the gate needs")
    ap.add_argument("--keys", default="leaktrace-keys", help="folder for the signing-key seeds (created 0700)")
    a = ap.parse_args(argv)
    token = os.environ.get("LEAKTRACE_ADMIN_TOKEN", "")
    central = central_from_folder(a.db, Path(a.keys))
    srv = make_server(central, token, a.host, a.port, a.k)
    print(f"LeakTrace central on http://{a.host}:{srv.server_address[1]} (db {a.db})")
    srv.serve_forever()


if __name__ == "__main__":
    main()
