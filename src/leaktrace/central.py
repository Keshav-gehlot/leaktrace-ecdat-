"""Central LeakTrace server: one database where everything is logged per person.

Every event (account created, device enrolled, document registered, document
released to a person, copy found on a device or on a public site) is
- a row in SQLite, tied to the person's account where there is one, and
- an entry in the Merkle log, rebuilt from the database on start, so a
  deleted or edited row no longer matches the log root the witnesses signed.

A person's timeline (`GET /accounts/<id>/timeline`) lists what they received
and every finding on their enrolled devices. That is evidence for an
investigator to weigh, not a verdict: a copy on someone's laptop or in their
sync folder shows the file was there, not that they leaked it, and the
recipient watermark decode (US-16) is still needed to name a leaker.

HTTP API (stdlib only; put it behind TLS, e.g. a reverse proxy, in any
deployment):
  admin token (env LEAKTRACE_ADMIN_TOKEN, header "Authorization: Bearer <t>"):
    POST /accounts              {"name", "role"}           -> {"account_id"}
    POST /devices               {"account_id", "label"}    -> {"device_id", "token"} (token shown once)
    POST /devices/<id>/revoke
    POST /documents             {"doc_id", "title", "text"}
    POST /releases              {"doc_id", "account_id", "session_id"}
    POST /findings/public       {"doc_id", "source", "sha384", "containment", "seen_at"}
    GET  /accounts/<id>/timeline
  device token (issued at enrolment):
    GET  /prints                fingerprints only, never document text
    POST /findings              {"doc_id", "sha384", "path", "containment", "seen_at"}
  anyone:
    GET  /log                   {"size", "root"}

ponytail: SQLite + http.server is enough for one organisation's pilot; move to
PostgreSQL and a production web framework when several sites or many
concurrent devices need it.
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

from .leakwatch import Index
from .merkle import MerkleLog

TAG = b"leaktrace/central/event/v1"
MAX_BODY = 4 * 1024 * 1024

SCHEMA = """
CREATE TABLE IF NOT EXISTS accounts(id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE,
  role TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS devices(id INTEGER PRIMARY KEY,
  account_id INTEGER NOT NULL REFERENCES accounts(id), label TEXT NOT NULL,
  token_hash TEXT NOT NULL UNIQUE, enrolled_at INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS documents(doc_id TEXT PRIMARY KEY, title TEXT NOT NULL,
  prints TEXT NOT NULL, registered_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS events(idx INTEGER PRIMARY KEY, at INTEGER NOT NULL, kind TEXT NOT NULL,
  account_id INTEGER, device_id INTEGER, doc_id TEXT, detail TEXT NOT NULL, entry BLOB NOT NULL);
CREATE INDEX IF NOT EXISTS events_account ON events(account_id);
"""


class CentralError(ValueError):
    pass


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class Central:
    def __init__(self, path: str | Path, clock=time.time) -> None:
        self.db = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None)
        self.db.execute("PRAGMA foreign_keys = ON")
        self.db.executescript(SCHEMA)
        self.clock = clock
        self.lock = threading.Lock()
        self.log = MerkleLog()
        for (entry,) in self.db.execute("SELECT entry FROM events ORDER BY idx"):
            self.log.append(bytes(entry))

    # --- the one write path: every change is an event in the DB and the log ---
    def _event(self, kind: str, detail: dict, account_id=None, device_id=None, doc_id=None) -> int:
        at = int(self.clock())
        body = json.dumps({"kind": kind, "at": at, "account_id": account_id, "device_id": device_id,
                           "doc_id": doc_id, "detail": detail}, sort_keys=True, separators=(",", ":"))
        entry = TAG + body.encode()
        idx = self.log.size
        self.db.execute("INSERT INTO events VALUES (?,?,?,?,?,?,?,?)",
                        (idx, at, kind, account_id, device_id, doc_id, json.dumps(detail), entry))
        self.log.append(entry)
        return idx

    def _tx(self, fn):
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            size = self.log.size
            try:
                out = fn()
            except Exception:
                self.db.execute("ROLLBACK")
                self._rebuild_log(size)
                raise
            self.db.execute("COMMIT")
            return out

    def _rebuild_log(self, size: int) -> None:
        if self.log.size != size:
            self.log = MerkleLog()
            for (entry,) in self.db.execute("SELECT entry FROM events ORDER BY idx"):
                self.log.append(bytes(entry))

    def verify_log(self) -> bool:
        """True if the stored events still produce the in-memory log root."""
        fresh = MerkleLog()
        for (entry,) in self.db.execute("SELECT entry FROM events ORDER BY idx"):
            fresh.append(bytes(entry))
        return fresh.size == self.log.size and fresh.root() == self.log.root()

    # --- operations ---
    def create_account(self, name: str, role: str = "") -> int:
        if not name.strip():
            raise CentralError("name required")

        def go():
            try:
                cur = self.db.execute("INSERT INTO accounts(name, role, created_at) VALUES (?,?,?)",
                                      (name, role, int(self.clock())))
            except sqlite3.IntegrityError as e:
                raise CentralError("account exists") from e
            self._event("account.created", {"name": name, "role": role}, account_id=cur.lastrowid)
            return cur.lastrowid
        return self._tx(go)

    def _account(self, account_id: int) -> None:
        if not self.db.execute("SELECT 1 FROM accounts WHERE id=?", (account_id,)).fetchone():
            raise CentralError("no such account")

    def enrol_device(self, account_id: int, label: str) -> tuple[int, str]:
        token = secrets.token_urlsafe(32)

        def go():
            self._account(account_id)
            cur = self.db.execute("INSERT INTO devices(account_id, label, token_hash, enrolled_at) VALUES (?,?,?,?)",
                                  (account_id, label, _token_hash(token), int(self.clock())))
            self._event("device.enrolled", {"label": label}, account_id=account_id, device_id=cur.lastrowid)
            return cur.lastrowid
        return self._tx(go), token

    def revoke_device(self, device_id: int) -> None:
        def go():
            row = self.db.execute("SELECT account_id FROM devices WHERE id=?", (device_id,)).fetchone()
            if not row:
                raise CentralError("no such device")
            self.db.execute("UPDATE devices SET revoked=1 WHERE id=?", (device_id,))
            self._event("device.revoked", {}, account_id=row[0], device_id=device_id)
        self._tx(go)

    def device_for_token(self, token: str) -> tuple[int, int] | None:
        row = self.db.execute("SELECT id, account_id FROM devices WHERE token_hash=? AND revoked=0",
                              (_token_hash(token),)).fetchone()
        return (row[0], row[1]) if row else None

    def register_document(self, doc_id: str, title: str, text: str) -> None:
        ix = Index()
        ix.register(doc_id, text)

        def go():
            try:
                self.db.execute("INSERT INTO documents VALUES (?,?,?,?)",
                                (doc_id, title, json.dumps(ix.export()[doc_id]), int(self.clock())))
            except sqlite3.IntegrityError as e:
                raise CentralError("document exists") from e
            self._event("document.registered", {"title": title}, doc_id=doc_id)
        self._tx(go)

    def _document(self, doc_id: str) -> None:
        if not self.db.execute("SELECT 1 FROM documents WHERE doc_id=?", (doc_id,)).fetchone():
            raise CentralError("no such document")

    def prints(self) -> dict[str, list[int]]:
        return {d: json.loads(p) for d, p in self.db.execute("SELECT doc_id, prints FROM documents")}

    def record_release(self, doc_id: str, account_id: int, session_id: str) -> int:
        def go():
            self._document(doc_id)
            self._account(account_id)
            return self._event("document.released", {"session_id": session_id},
                               account_id=account_id, doc_id=doc_id)
        return self._tx(go)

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
        rows = self.db.execute("SELECT idx, at, kind, device_id, doc_id, detail FROM events "
                               "WHERE account_id=? ORDER BY idx", (account_id,))
        return [{"log_index": i, "at": at, "kind": k, "device_id": d, "doc_id": doc, "detail": json.loads(det)}
                for i, at, k, d, doc, det in rows]


def make_server(central: Central, admin_token: str, host: str = "127.0.0.1", port: int = 0) -> ThreadingHTTPServer:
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
            parts = [p for p in self.path.split("?")[0].split("/") if p]
            if method == "GET" and parts == ["log"]:
                return {"size": central.log.size, "root": central.log.root().hex()}
            dev = central.device_for_token(self._token())
            if dev and method == "GET" and parts == ["prints"]:
                return central.prints()
            if dev and method == "POST" and parts == ["findings"]:
                return {"log_index": central.device_finding(dev[0], dev[1], self._body())}
            if not self._admin():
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
                return {"log_index": central.record_release(str(b.get("doc_id", "")), int(b.get("account_id", 0)),
                                                            str(b.get("session_id", "")))}
            if method == "POST" and parts == ["findings", "public"]:
                return {"log_index": central.public_finding(b)}
            if method == "GET" and len(parts) == 3 and parts[0] == "accounts" and parts[2] == "timeline":
                return central.timeline(int(parts[1]))
            return 404, {"error": "not found"}

        def _handle(self, method: str) -> None:
            try:
                out = self._route(method)
            except (CentralError, ValueError) as e:
                return self._send(400, {"error": str(e)})
            if isinstance(out, tuple):
                return self._send(*out)
            self._send(200, out)

        def do_GET(self):
            self._handle("GET")

        def do_POST(self):
            self._handle("POST")

    return ThreadingHTTPServer((host, port), Handler)


def main(argv: list[str] | None = None) -> None:
    import argparse
    import os
    ap = argparse.ArgumentParser(description="LeakTrace central server")
    ap.add_argument("--db", default="leaktrace.db")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8750)
    a = ap.parse_args(argv)
    token = os.environ.get("LEAKTRACE_ADMIN_TOKEN", "")
    srv = make_server(Central(a.db), token, a.host, a.port)
    print(f"LeakTrace central on http://{a.host}:{srv.server_address[1]} (db {a.db})")
    srv.serve_forever()


if __name__ == "__main__":
    main()
