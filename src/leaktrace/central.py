"""Central LeakTrace server: one database where everything is logged per person.

Every event (account created, device enrolled, document registered, document
released to a person, copy found on a device or on a public site) is
- a row in the database, tied to the person's account where there is one, and
- an entry in the Merkle log, rebuilt from the database on start, so a
  deleted or edited row no longer matches the log root the witnesses signed.
  The entry holds a salted hash of the row, never the row itself: personal data
  can be erased (row and salt go, the entry stays) without breaking the log.

Nobody's data is recorded before they saw and agreed to the organisation's
privacy notice (privacy.py): devices and people get 403 `needs_notice` until
then, again after every change of the notice, and after they withdraw.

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
    GET  /forensics/records[?before=N&doc=&person=&cases=1] | /records/<n> | /documents | /graph[?doc=|person=] | /crypto | /cbom | /audit
                                for the administrator and role "soc": every record with the result of its check (workspaces.py)
    POST /forensics/check       every check over the whole log; the result is an entry in the log itself
    POST /forensics/package     {"finding": n or "doc": id, "person", "copy", "to"}   evidence that is checked without this server (package.py)
    POST /accounts              {"name", "role", "address"?}  -> {"account_id"}; the address is made from the name if not given
    POST /accounts/<id>/address {"address"}                a person's address in LeakTrace's own mail (mail.py)
    GET  /mail-domain, POST /mail-domain {"domain"}        what the addresses end in
    POST /devices               {"account_id", "label"}    -> {"device_id", "token", "code"?, "qr"?} (shown once; the code
                                is what the person pastes into the app, "qr" the same as rows of 0 and 1)
    POST /devices/<id>/revoke
    POST /documents             {"doc_id", "title", "text" | "content_b64" + "filename", "roles": [...]}
                                -> {"registered", "fingerprinted", "note"}; note says why LeakWatch cannot find copies of it
    POST /documents/<id>/roles  {"roles": [...]}        the roles that may open it, without an end
    /connections                                      live work mail and Drive accounts (connect.py)
    /key-requests, /me/keys                            sign for a document and get its key after the witnesses signed (keyrequests.py)
    /sealed                                            documents the server cannot open alone (sealed.py)
    /personal                                          EXPERIMENTAL: personal copies, and comparing a leaked one (personal.py)
    /groups, /documents/<id>/access                     share with roles, groups and people, until a date (sharing.py)
    POST /accounts/<id>/role    {"role"}
    POST /accounts/<id>/token   -> {"token"} a person's own sign-in key (shown once)
    POST /accounts/<id>/revoke  revoke that person's sign-in keys and password
    POST /releases              {"doc_id", "account_id", "session_id", "text"?}
                                -> {"log_index", "receipt", "marked_text"? (test-only mark)}
    GET  /releases/<log_index>/request   receipt + witnessed head + cosignatures + inclusion proof
    POST /witnesses             {"alg", "public_key", "label"}
    POST /findings/public       {"doc_id", "source", "sha384", "containment", "seen_at", "passage"?}
    GET  /web                   the watch list for public web pages, each last visit, and where copies stand now (webwatch.py;
                                also for role "soc")
    POST /web                   {"kind": "page" | "site" | "search", "address", "pages", "hours", "terms_checked"} -> {"id"}
    POST /web/<id>/check, POST /web/<id>/remove
    GET  /web/copies/<log_index>  the page as it was when the copy was found (also for role "soc"; every look is logged)
    POST /web/copies/<log_index>/phrases | notice | sent | closed | compare
                                getting a found copy removed, and looking for more of them (takedown.py)
    POST /identify              {"doc_id", "text" | "content_b64"}  -> {"accounts", "method": "test-only mark"}
    GET  /accounts/<id>/timeline
  person token (role-based file sharing; every open is a signed, logged release,
  every refusal is logged on the person's timeline):
    GET  /files                 files this person's role may open
    GET  /files/<doc_id>        -> {"filename", "content_b64", "receipt"}; 403 if the role may not
    GET  /files/<doc_id>/view?page=<n>&session=<id>   one page as a picture with the person's name on it (viewer.py)
    POST /me/keys               {"alg", "public_key", "kem_alg", "kem_key", "signature"}  enrol one's own public keys
    POST /files/<doc_id>        {"session_id", "issued_at", "ack"}  the same open, signed by the person too; the copy
                                comes back encrypted to their own delivery key (`leaktrace open --keys`)
    POST /findings/reported     {"text" | "content_b64", "source"}  report a copy seen elsewhere (admin token too)
                                -> {"matches", "unreadable"?}
  SOC analyst token (a person token whose account role is "soc"; cannot manage
  accounts, roles, documents or files, and only adds case notes, never changes
  or removes anything; every lookup is logged on the analyst's own timeline):
    GET  /soc/alerts?since=<log_index>&before=<log_index>   findings, identifications and refused access, newest last, 2,000 at a time, with case status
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
  person or device token, LeakTrace's own mail (mail.py; nobody else, not the administrator either, can read a message here):
    GET  /mail?box=inbox|sent&before=<id>   -> {"address", "unread", "messages"}; GET /mail/unread -> {"unread"}
    GET  /mail/people           the address book
    POST /mail                  {"to": [addresses], "subject", "text", "files": [{"name", "content_b64"}]}  -> {"id"}; 403 when it
                                holds a protected document that somebody it is addressed to may not open
    GET  /mail/<id>             -> the message, and marks it as read
    GET  /mail/<id>/files/<n>   -> {"filename", "content_b64", "receipts"}; signed receipts for protected documents in it
    POST /mail/<id>/delete      out of one's own mail
  person token: POST /me/password {"new", "old"?}, POST /logout
  person or device token (these work before the notice is agreed to, and after withdrawing):
    GET  /notice                the terms and privacy notice, and this token's current answer to it
    POST /notice/answer         {"version", "answer": "agreed" | "declined" | "withdrawn"}
    GET  /me/data               everything recorded about this person, as JSON
    POST /me/requests           {"kind": "access" | "correct" | "erase" | "object" | "complaint", "text"}
  admin token, privacy:
    GET  /privacy/policy, POST /privacy/policy   who is responsible, legal grounds, how long data is kept (privacy.py)
    GET  /privacy/requests      requests people made, with the date an answer is due
    POST /privacy/requests/<log_index>  {"reply"}   close one with an answer the person can read
    POST /accounts/<id>/erase   {"now"?}  erase a person: what is past its keeping time (with now: everything)
    GET  /devices               devices with their notice answer and last contact
  admin token, evidence renewal (evidence.py) and pins outside the server (pins.py):
    GET  /evidence              ECDAT's inventory, the date of each algorithm, until when the receipts hold, outside pins
    GET  /update, /update/<file> newest signed version of the programs, for devices (update.py); GET /updates its state, for the admin
    GET  /chain?last=N          kinds of the newest entries, signed heads, who holds them: data of the 3D view at /3d
    POST /evidence/policy       {"dates": {"ML-DSA-87": "YYYY-MM-DD", ...}, "cbom"?, "nist"?: true, "otherwise"?: "YYYY-MM-DD"}
                                the administrator's dates; the last two fill in what "dates" leaves out
    POST /evidence/renew        {"margin_days"}  re-anchor the receipts that end within the margin, and only those
  anyone (witnesses check signatures, not tokens):
    GET  /                      web console (a static page; it asks for a token)
    POST /verify                {"receipt"}  each check on a receipt, by name
    POST /login                 {"code"} -> {"token"}: the administrator, by the link LeakTrace Server opens (works once)
    POST /login                 {"address", "password"} -> {"token", "ends"}: a person token for 12 hours
  any valid token:
    GET  /whoami                {"kind": "admin" | "soc" | "person" | "device"}
    GET  /log                   {"size", "root"}
    GET  /log/key               the log's signing public key (witnesses pin it once)
    GET  /health                {"ok": true} if the server and its database answer; no sign-in
    GET  /ops                   how long each kind of request took, faults, the last backup, for the admin (ops.py)
    GET  /trust                 public keys of the distributor, the log and every witness (pin once)
    GET  /log/head              latest signed tree head + cosignatures
    GET  /log/consistency?first=<m>&second=<n>
    GET  /log/proof?index=<i>&size=<n>   that entry i is in the log's first n entries (watch.py: a device checks its own receipts)
    POST /log/cosign            {"tree_size", "cosignature", "seen": {"at", "signature"}}  (must verify against a registered
                                witness; `seen` is the witness's own time, for takedown.py)
"""

from __future__ import annotations

import base64
import contextlib
import functools
import hashlib
import hmac
import inspect
import json
import os
import re
import secrets
import shutil
import sqlite3
import sys
import threading
import time
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

import segno
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import alerts, connect, evidence, handin, keyrequests, mail, ocr, ops, personal, pins, privacy, records, reworded, screencode, sealed, sharing, takedown, testmark, update, viewer, webwatch, workspaces
from .extract import Unreadable, inside, is_plain, text_of
from .gate import ReleaseRequest
from .keystore import seed as _seed
from .leakwatch import Index
from .merkle import MerkleLog, verify_inclusion
from .network import link_key
from .pqcore import KEM, wrap
from .receipts import (KEY_ID_LEN, VERIFIERS, Acknowledgement, Receipt, ReceiptError, issue, key_id, verify_acknowledged,
                       verify_signature)
from .wire import MAX_SKEW, AccessDenied, CentralError, _open, _seal, ack_from, ack_json, cosig_from, cosig_json, enrol_message, entry_bytes, receipt_from, receipt_json, sth_from, sth_json  # noqa: F401
from .witness import Cosignature, SignedTreeHead, sign_tree_head, verify_seen, verify_witnessed

VIEW_SECONDS = 12 * 3600      # after that, looking at a document again leaves a new receipt
MAX_BODY = 4 * 1024 * 1024
MAX_UPLOAD = 32 * 1024 * 1024   # requests that carry a file: 24 MB before base64
# PostgreSQL: how long to wait for a lock, and how long one statement may work. The second is generous, because a start reads the whole log
LOCK_WAIT, WORK = "30s", "5min"
# seconds: for a new connection, for an answer (PostgreSQL itself gives up after WORK, so a longer silence comes from something in between),
# and how long nobody tries again after a connection failed
CONNECT, SILENCE, PAUSE = 15, 330, 5
CONSOLE = Path(__file__).with_name("console.html")
VIEW = CONSOLE.with_name("chain3d.html")
KINDS_OF_FILE = {".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".woff2": "font/woff2",
                 ".webp": "image/webp", ".glb": "model/gltf-binary"}
# the pages and what they are made of: a fixed list, read once, so no request can name another file
PAGES = {"/": CONSOLE, "/3d": VIEW} | {"/" + f.relative_to(CONSOLE.parent).as_posix(): f for d in ("web", "three") for f in sorted(CONSOLE.with_name(d).rglob("*"))
                                       if f.suffix in KINDS_OF_FILE}
PAGES["/hand-in"] = PAGES.pop("/web/handin.html")
HAND_IN = {"/": PAGES["/hand-in"]} | {p: PAGES[p] for p in ("/hand-in", *("/web/" + f for f in ("handin.js", "look.css", "look.js", "icons.js", "anime.umd.min.js", "geist.woff2", "jetbrains-mono.woff2")))}

_TABLES = """
CREATE TABLE IF NOT EXISTS accounts(id {pk}, name TEXT NOT NULL UNIQUE,
  role TEXT NOT NULL DEFAULT '', created_at BIGINT NOT NULL, tag TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS devices(id {pk}, account_id INTEGER NOT NULL REFERENCES accounts(id),
  label TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE, enrolled_at BIGINT NOT NULL,
  revoked INTEGER NOT NULL DEFAULT 0, last_seen BIGINT, tag TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS recipient_keys(
  key_id TEXT PRIMARY KEY, account_id INTEGER NOT NULL REFERENCES accounts(id), alg TEXT NOT NULL, public_key {blob} NOT NULL,
  kem_alg TEXT NOT NULL, kem_key {blob} NOT NULL, added_at BIGINT NOT NULL, tag TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS renewals(idx INTEGER NOT NULL, seq INTEGER NOT NULL, link TEXT NOT NULL, PRIMARY KEY(idx, seq));
CREATE TABLE IF NOT EXISTS settings(name TEXT PRIMARY KEY, value TEXT NOT NULL, tag TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS notice_answers(who TEXT PRIMARY KEY, version TEXT NOT NULL, answer TEXT NOT NULL, at BIGINT NOT NULL, tag TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS documents(doc_id TEXT PRIMARY KEY, title TEXT NOT NULL,
  prints TEXT NOT NULL, registered_at BIGINT NOT NULL, tag TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS events(idx BIGINT PRIMARY KEY, at BIGINT NOT NULL, kind TEXT NOT NULL,
  account_id INTEGER, device_id INTEGER, doc_id TEXT, detail TEXT NOT NULL, entry {blob} NOT NULL,
  salt {blob}, erased INTEGER NOT NULL DEFAULT 0, state TEXT, tag TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS events_person ON events(account_id, idx DESC);
DROP INDEX IF EXISTS events_account;
CREATE TABLE IF NOT EXISTS user_tokens(id {pk}, account_id INTEGER NOT NULL REFERENCES accounts(id),
  token_hash TEXT NOT NULL UNIQUE, issued_at BIGINT NOT NULL, revoked INTEGER NOT NULL DEFAULT 0, tag TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS document_roles(doc_id TEXT NOT NULL REFERENCES documents(doc_id), role TEXT NOT NULL,
  PRIMARY KEY (doc_id, role));
CREATE TABLE IF NOT EXISTS shares(doc_id TEXT NOT NULL REFERENCES documents(doc_id), kind TEXT NOT NULL, who TEXT NOT NULL, ends BIGINT,
  look_only INTEGER NOT NULL DEFAULT 0, tag TEXT NOT NULL DEFAULT '', PRIMARY KEY (doc_id, kind, who));
CREATE TABLE IF NOT EXISTS rewrites(doc_id TEXT PRIMARY KEY REFERENCES documents(doc_id), prints {blob} NOT NULL);
CREATE TABLE IF NOT EXISTS key_requests(idx BIGINT PRIMARY KEY, account_id INTEGER NOT NULL REFERENCES accounts(id), doc_id TEXT NOT NULL,
  asked_at BIGINT NOT NULL, times INTEGER NOT NULL DEFAULT 0, last_at BIGINT);
CREATE TABLE IF NOT EXISTS personal_docs(doc_id TEXT PRIMARY KEY REFERENCES documents(doc_id), sealed {blob} NOT NULL, params_idx BIGINT NOT NULL,
  dealers TEXT NOT NULL, made_at BIGINT NOT NULL);
CREATE TABLE IF NOT EXISTS personal_draws(id {pk}, doc_id TEXT NOT NULL REFERENCES personal_docs(doc_id), account_id INTEGER REFERENCES accounts(id),
  key_id TEXT NOT NULL, asked_at BIGINT NOT NULL, receipt BIGINT);
CREATE TABLE IF NOT EXISTS personal_shares(draw INTEGER NOT NULL REFERENCES personal_draws(id), segment INTEGER NOT NULL, commitment TEXT NOT NULL,
  pads {blob} NOT NULL, share TEXT NOT NULL, PRIMARY KEY (draw, segment));
CREATE TABLE IF NOT EXISTS personal_copies(id {pk}, doc_id TEXT NOT NULL REFERENCES personal_docs(doc_id), sha384 TEXT NOT NULL, source TEXT NOT NULL,
  found TEXT NOT NULL, at BIGINT NOT NULL);
CREATE TABLE IF NOT EXISTS personal_answers(copy INTEGER NOT NULL REFERENCES personal_copies(id), draw INTEGER NOT NULL REFERENCES personal_draws(id),
  segment INTEGER NOT NULL, opened TEXT NOT NULL, PRIMARY KEY (copy, draw, segment));
CREATE TABLE IF NOT EXISTS personal_fits(copy INTEGER NOT NULL, draw INTEGER NOT NULL, idx BIGINT NOT NULL, PRIMARY KEY (copy, draw));
CREATE TABLE IF NOT EXISTS personal_groups(copy INTEGER PRIMARY KEY REFERENCES personal_copies(id), draws TEXT NOT NULL, alike INTEGER NOT NULL, slips INTEGER NOT NULL, signed TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS witness_boxes(key_id TEXT PRIMARY KEY, alg TEXT NOT NULL, public_key {blob} NOT NULL, signature {blob} NOT NULL);
CREATE TABLE IF NOT EXISTS sealed_docs(doc_id TEXT PRIMARY KEY REFERENCES documents(doc_id), halves TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sealed_halves(request BIGINT NOT NULL, witness TEXT NOT NULL, wrapped TEXT NOT NULL, PRIMARY KEY (request, witness));
CREATE TABLE IF NOT EXISTS hand_in_links(id {pk}, name TEXT NOT NULL, secret_hash TEXT NOT NULL UNIQUE, created_at BIGINT NOT NULL, ends BIGINT,
  ended INTEGER NOT NULL DEFAULT 0, received INTEGER NOT NULL DEFAULT 0, last BIGINT, tag TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS hand_in_waiting(id {pk}, link INTEGER NOT NULL REFERENCES hand_in_links(id), at BIGINT NOT NULL, sealed {blob} NOT NULL,
  tries INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS people_groups(id {pk}, name TEXT NOT NULL UNIQUE, created_at BIGINT NOT NULL, tag TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS group_members(group_id INTEGER NOT NULL REFERENCES people_groups(id),
  account_id INTEGER NOT NULL REFERENCES accounts(id), ends BIGINT, tag TEXT NOT NULL DEFAULT '', PRIMARY KEY (group_id, account_id));
CREATE TABLE IF NOT EXISTS files(doc_id TEXT PRIMARY KEY REFERENCES documents(doc_id), filename TEXT NOT NULL,
  wrapped_key {blob} NOT NULL, ciphertext {blob} NOT NULL, tag TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS mailboxes(account_id INTEGER PRIMARY KEY REFERENCES accounts(id), address TEXT NOT NULL UNIQUE,
  password TEXT NOT NULL DEFAULT '', tag TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS logins(token_hash TEXT PRIMARY KEY, account_id INTEGER NOT NULL REFERENCES accounts(id), ends BIGINT NOT NULL, tag TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS mails(id BIGINT PRIMARY KEY, sender INTEGER NOT NULL REFERENCES accounts(id), at BIGINT NOT NULL,
  wrapped_key {blob} NOT NULL, ciphertext {blob} NOT NULL, in_sent INTEGER NOT NULL DEFAULT 1, tag TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS mail_to(mail BIGINT NOT NULL REFERENCES mails(id), account_id INTEGER NOT NULL REFERENCES accounts(id),
  read_at BIGINT, gone INTEGER NOT NULL DEFAULT 0, tag TEXT NOT NULL DEFAULT '', PRIMARY KEY (mail, account_id));
CREATE INDEX IF NOT EXISTS mail_to_account ON mail_to(account_id);
CREATE TABLE IF NOT EXISTS mail_files(mail BIGINT NOT NULL REFERENCES mails(id), n INTEGER NOT NULL, size BIGINT NOT NULL,
  sha384 TEXT NOT NULL, doc_ids TEXT NOT NULL, note TEXT NOT NULL, ciphertext {blob} NOT NULL, PRIMARY KEY (mail, n));
CREATE TABLE IF NOT EXISTS watches(id {pk}, kind TEXT NOT NULL, address TEXT NOT NULL, pages INTEGER NOT NULL, hours INTEGER NOT NULL,
  added_at BIGINT NOT NULL, started BIGINT NOT NULL DEFAULT 0, finished BIGINT, result TEXT, UNIQUE (kind, address));
CREATE TABLE IF NOT EXISTS web_pages(watch INTEGER NOT NULL REFERENCES watches(id), url TEXT NOT NULL, checked BIGINT NOT NULL DEFAULT 0,
  hits TEXT NOT NULL DEFAULT '{{}}', seen TEXT NOT NULL DEFAULT '{{}}', against TEXT NOT NULL DEFAULT '', PRIMARY KEY (watch, url));
CREATE TABLE IF NOT EXISTS connections(id TEXT PRIMARY KEY, account_id INTEGER NOT NULL REFERENCES accounts(id), kind TEXT NOT NULL,
  address TEXT NOT NULL, parts TEXT NOT NULL, secret {blob} NOT NULL, state TEXT NOT NULL, added_at BIGINT NOT NULL, checked BIGINT NOT NULL DEFAULT 0,
  trouble TEXT NOT NULL DEFAULT '', broken INTEGER NOT NULL DEFAULT 0, opened INTEGER NOT NULL DEFAULT 0, found INTEGER NOT NULL DEFAULT 0, ended BIGINT, tag TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS connected_items(connection TEXT NOT NULL, part TEXT NOT NULL, item TEXT NOT NULL, at BIGINT NOT NULL,
  what TEXT NOT NULL, hits TEXT NOT NULL DEFAULT '{{}}', todo INTEGER NOT NULL DEFAULT 1, PRIMARY KEY (connection, part, item));
CREATE TABLE IF NOT EXISTS web_copies(idx BIGINT PRIMARY KEY, url TEXT NOT NULL, kind TEXT NOT NULL,
  wrapped_key {blob} NOT NULL, ciphertext {blob} NOT NULL);
CREATE TABLE IF NOT EXISTS witnesses(key_id TEXT PRIMARY KEY, alg TEXT NOT NULL,
  public_key TEXT NOT NULL, label TEXT NOT NULL, tag TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS heads(tree_size BIGINT PRIMARY KEY, sth TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS cosignatures(tree_size BIGINT NOT NULL REFERENCES heads(tree_size),
  key_id TEXT NOT NULL, cosig TEXT NOT NULL, PRIMARY KEY (tree_size, key_id));
"""


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class DatabaseGone(ConnectionError):
    """The database cannot be reached right now. Nothing was stored; the client can try again."""


def db_name(path: str | Path) -> str:
    """The database for people to read: never the user or password in a postgresql:// address."""
    u = urlsplit(str(path))
    return f"PostgreSQL at {u.hostname or 'this computer'}" if u.scheme in ("postgresql", "postgres") else str(path)


# --- database: SQLite or PostgreSQL behind the same calls -------------------------
@functools.cache
def _patient():
    """psycopg's connection with a limit for every answer, and the error that says it was reached. A connection pooler can stay
    connected and never pass an answer on: the library would wait for ever, and with it everybody, because all share the connection."""
    import psycopg  # optional dependency: pip install -e ".[postgres]"
    if "timeout" not in inspect.signature(psycopg.Connection.wait).parameters:
        raise ValueError(f"psycopg {psycopg.__version__} is too old for this server; run: pip install -e \".[postgres]\"")

    class Silence(psycopg.OperationalError):
        pass

    class Patient(psycopg.Connection):
        patience: float | None = None       # seconds; None: as long as it takes

        def wait(self, gen, *args, **more):
            started, more = time.monotonic(), {"timeout": self.patience, **more}
            try:
                return super().wait(gen, *args, **more)
            except psycopg.OperationalError as e:
                if more["timeout"] is None or time.monotonic() - started < more["timeout"]:
                    raise           # an answer, though not a good one
                self.close()        # the right answer may still come, and must not be taken for the next one
                raise Silence("no answer") from e
    return Patient, Silence


class _DB:
    def __init__(self, path: str | Path) -> None:
        # one connection for all requests: a call has it alone, and a transaction keeps it to its end,
        # so nobody reads work that is only half stored. Eight more for reading were tried on 23 Dec 2026 and made
        # the server slower: its threads wait for Python, not for the database
        self.path, self.in_tx, self.mine = str(path), False, threading.RLock()
        self.pg = self.path.startswith(("postgresql://", "postgres://"))
        if self.pg:
            self.connection, self.silence = _patient()
            import psycopg
            self.gone, self.integrity, self.again = psycopg.OperationalError, (psycopg.IntegrityError,), 0.0
            self._connect()
            self.conn.patience = CONNECT        # a pooler can do the sign-in itself; does PostgreSQL answer, too?
            with self._asked():
                self.conn.execute("SELECT 1")
            self.conn.patience = None
            ddl = _TABLES.format(pk="SERIAL PRIMARY KEY", blob="BYTEA")
            for stmt in filter(str.strip, ddl.split(";")):
                self.conn.execute(stmt)
            self._limit()       # not before: a new index on a large table may take its time
        else:
            self.conn = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None)
            self.conn.execute("PRAGMA foreign_keys = ON")
            self.conn.execute("PRAGMA secure_delete = ON")      # what is erased is overwritten in the file too
            self.integrity = (sqlite3.IntegrityError,)
            self.conn.executescript(_TABLES.format(pk="INTEGER PRIMARY KEY", blob="BLOB"))

    def _connect(self) -> None:
        if time.monotonic() < self.again:       # all who waited for the attempt that failed hear it now, not after one more attempt each
            raise DatabaseGone(f"{db_name(self.path)} cannot be reached; try again")
        host = urlsplit(self.path).hostname
        # a database on another computer is only spoken to encrypted, unless its address says otherwise
        tls = {} if host in (None, "localhost", "127.0.0.1", "::1") or "sslmode=" in self.path else {"sslmode": "require"}
        try:        # no prepared statements: a connection pooler in between may not know them
            self.conn = self.connection.connect(self.path, autocommit=True, prepare_threshold=None, connect_timeout=CONNECT,
                                        keepalives_idle=30, keepalives_interval=10, keepalives_count=3, tcp_user_timeout=60_000, **tls)
        except self.gone as e:      # its text can repeat the address
            self.again = time.monotonic() + PAUSE
            raise DatabaseGone(f"{db_name(self.path)} cannot be reached ({type(e).__name__})") from None

    @contextlib.contextmanager
    def _asked(self):
        """PostgreSQL's errors about a connection that is lost or a statement that took too long, in words for whoever asked."""
        try:
            yield
        except self.gone as e:
            raise DatabaseGone(f"the database did not answer ({type(e).__name__}); try again") from None

    def _limit(self) -> None:
        """One connection serves everybody, so a statement that never ends would stop the whole server."""
        self.conn.patience = CONNECT        # a setting is answered at once, or something in between is stuck
        try:
            with self._asked():
                self.conn.execute(f"SET lock_timeout='{LOCK_WAIT}'; SET statement_timeout='{WORK}'")
        except DatabaseGone:
            self.conn.close()
            self.again = time.monotonic() + PAUSE
            raise
        self.conn.patience = SILENCE

    def q(self, sql: str, params: tuple = ()) -> list[tuple]:
        with self.mine:
            return self._q(sql, params)

    def _q(self, sql: str, params: tuple) -> list[tuple]:
        if not self.pg:
            cur = self.conn.execute(sql, params)
            return cur.fetchall() if cur.description else []
        sql = sql.replace("?", "%s")
        try:
            cur = self.conn.execute(sql, params)
        except self.gone as e:      # hosted databases close connections that were idle for some minutes
            # anything but a first read may have been stored, so it is not repeated; after a long silence nothing is
            if isinstance(e, self.silence) or not self.conn.closed or self.in_tx or not sql.startswith(("SELECT", "BEGIN")):
                raise DatabaseGone(f"the database did not answer ({type(e).__name__}); try again") from None
            self._connect()
            self._limit()
            with self._asked():
                cur = self.conn.execute(sql, params)
        return cur.fetchall() if cur.description else []

    def many(self, sql: str, rows: list[tuple]) -> None:
        """The same change for many rows, without one trip to the database for each."""
        with self.mine:
            if self.pg:
                with self._asked(), self.conn.cursor() as cur:
                    for i in range(0, len(rows), 1000):         # the limit for an answer is for each thousand
                        cur.executemany(sql.replace("?", "%s"), rows[i:i + 1000])
            else:
                self.conn.executemany(sql, rows)

    @contextlib.contextmanager
    def snapshot(self):
        """Several reads that see one and the same moment, whatever another server writes meanwhile."""
        with self.mine:
            if self.in_tx:
                yield
                return
            self.q("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY" if self.pg else "BEGIN")
            self.in_tx = True
            try:
                yield
            finally:
                self.in_tx = False
                with contextlib.suppress(DatabaseGone):         # a connection that broke has ended it already
                    self.q("ROLLBACK")

    def insert(self, sql: str, params: tuple) -> int:
        if self.pg:
            return self.q(sql + " RETURNING id", params)[0][0]
        with self.mine:
            return self.conn.execute(sql, params).lastrowid

    def begin(self) -> None:
        # One writer at a time: the log index must match the events row order.
        self.mine.acquire()
        try:
            self.q("BEGIN" if self.pg else "BEGIN IMMEDIATE")
        except BaseException:
            self.mine.release()
            raise
        self.in_tx = True
        if self.pg:         # the limits again, in the same trip: a session behind a connection pooler keeps no settings
            # the third is for a pooler that forgot us: it would keep this transaction, and the table locked, for ever
            self.q(f"SET LOCAL lock_timeout='{LOCK_WAIT}'; SET LOCAL statement_timeout='{WORK}'; "
                   f"SET LOCAL idle_in_transaction_session_timeout='{WORK}'; LOCK TABLE events IN EXCLUSIVE MODE")

    def commit(self) -> None:
        self.q("COMMIT")
        self.in_tx = False
        self.mine.release()

    def rollback(self) -> None:
        if not self.in_tx:
            return
        try:
            self.q("ROLLBACK")
        except DatabaseGone:        # the database did it when the connection broke
            pass
        finally:
            self.in_tx = False
            self.mine.release()


class Central:
    def __init__(self, path: str | Path, clock=time.time, distributor=None, log_signer=None,
                 testmark_key: bytes | None = None, master_key: bytes | None = None, renewer=None, sealed_before: bool = False) -> None:
        self.db = _DB(path)
        self.clock = clock
        self.distributor, self.log_signer, self.testmark_key = distributor, log_signer, testmark_key
        self.master_key = master_key   # 32 bytes; wraps each file's own AES-256-GCM key
        self.renewer = renewer         # SLH-DSA; signs evidence renewals (evidence.py)
        self.lock = threading.Lock()
        self.pages = workspaces.Together()
        self.alert = None              # called with (kind, document, log index) for each new finding: alerts.webhook
        self._to_alert: list[tuple[str, str, int]] = []
        self.stores: list = []         # where the log's hash chain is pinned outside this server (pins.py)
        self.pins: dict[str, list] = {}         # store: the pins it held when last asked
        self.pin_trouble: dict[str, str] = {}
        self.times = ops.Times(__doc__)  # how long requests take, for the administrator
        self.quota = ops.Quota()         # how many of them one person, device or address may send
        self.backups: dict = {"at": 0, "folder": "", "trouble": ""}      # ops.keep
        self.services: list[str] = []  # other companies this server gives personal data or document IDs to
        self.views: dict[tuple, tuple[float, int]] = {}     # (person, document, session) that looks at pages now: since when, log entry
        self.rewrites = None                # reworded.index: which documents it holds, and the index
        self.updates = None                 # update.Relay: newest version of the programs, or None when switched off
        self.device_urls: list[str] = []    # where devices reach this server; empty: no enrolment codes
        self.link_secret: bytes | None = None   # for the listener without a certificate (network.py)
        self.tries: dict[str, tuple[int, float]] = {}   # address: wrong passwords so far, and when the next try may be (mail.py)
        self.web_key = ""              # Firecrawl's API key, for the web search (webwatch.py)
        self.web_wake, self.web_running = threading.Event(), set()
        self.google: tuple[str, str] | None = None      # live accounts (connect.py): OAuth client, mail server, where the console is
        self.imap_host = self.console_url = self.hand_in_url = ""
        self.hand_in_wake = threading.Event()
        self.google_web, self.imap = connect.web, None
        self.oauth: dict[str, tuple] = {}               # questions to Google that wait for their answer
        self.accounts_wake, self.accounts_running = threading.Event(), set()
        self._refuse_personal_data_in_log()
        self.records = records.Records(self)            # roles, rights, names and keys: nobody but this server changes them unnoticed
        records.add_columns(self)
        sharing.add_look_only(self)
        self.log = self._load_log()
        self._refuse_legacy_key_ids()
        self._correct_times()
        # tags came on 24 Dec 2026: a database from before gets them once. `sealed`: that already happened with these keys
        if master_key and self.log.size and not sealed_before and not self.db.q("SELECT 1 FROM events WHERE tag<>'' LIMIT 1"):
            sharing.move_old_roles(self)
            self.records.accept(first=True)
        mail.give_missing(self)

    def _correct_times(self) -> None:
        """Until 23 Dec 2026 the clock was read twice for an entry. When a second ended in between, the row says one second
        more than its entry, and the check of the log fails although nobody changed anything. Such rows get the time that
        their entry proves, once; the log itself stays as it is, and a new entry says which rows they were."""
        if self.db.q("SELECT 1 FROM settings WHERE name='entry_times'"):
            return

        def go() -> None:
            late = [idx for idx, at, kind, a, d, doc, det, entry, salt, state in self.db.q(
                        "SELECT idx, at, kind, account_id, device_id, doc_id, detail, entry, salt, state FROM events WHERE salt IS NOT NULL AND erased=0")
                    if self._entry(bytes(salt), kind, at - 1, a, d, doc, json.loads(det), state) == bytes(entry)]
            for idx in late:
                self.db.q("UPDATE events SET at=at-1 WHERE idx=?", (idx,))
                row, = self.db.q("SELECT idx, at, kind, account_id, device_id, doc_id, detail, entry, salt, erased, state FROM events WHERE idx=?", (idx,))
                self.db.q("UPDATE events SET tag=? WHERE idx=?", (self.records.entry_tag(*row), idx))
            if late:
                self._event("log.times_corrected", {"entries": late})
            self.db.q("DELETE FROM settings WHERE name='entry_times'")
            self.db.q("INSERT INTO settings(name, value) VALUES ('entry_times', 'checked')")
        self._tx(go)

    def _refuse_personal_data_in_log(self) -> None:
        """Until 22 Dec 2026 log entries held names and file paths in the clear, which can never be erased."""
        try:
            self.db.q("SELECT salt, erased FROM events LIMIT 1")
            self.db.q("SELECT last_seen FROM devices LIMIT 1")
        except Exception as e:
            raise CentralError("database made before personal data was taken out of the log (22 Dec 2026): "
                               "nobody's data could be erased from it; start a new database") from e

    def _refuse_legacy_key_ids(self) -> None:
        """Key IDs moved from SHA-256 to SHA-384 on 21 Dec 2026 (receipts.key_id). Records made
        before then carry 32-byte IDs that no longer verify, so the gate would refuse every
        old release with no reason given; stop here with one instead."""
        ids = [k for (k,) in self.db.q("SELECT key_id FROM witnesses")]
        ids += [json.loads(s)["key_id"] for (s,) in self.db.q("SELECT sth FROM heads")]
        ids += [json.loads(d)["receipt"]["key_id"] for (d,) in
                self.db.q("SELECT detail FROM events WHERE kind='document.released' AND erased=0")]
        if any(len(k) != 2 * KEY_ID_LEN for k in ids):
            raise CentralError("database made before key IDs moved to SHA-384 (21 Dec 2026): "
                               "its receipts and tree heads no longer verify; start a new database")

    def _load_log(self, log: MerkleLog | None = None) -> MerkleLog:
        """The log from its stored entries; with ``log``: only the entries after the ones it holds."""
        log = log or MerkleLog()
        for kind, entry, gone in self.db.q("SELECT kind, entry, erased FROM events WHERE idx>=? ORDER BY idx", (log.size,)):
            (log.append_leaf if gone and kind == "document.released" else log.append)(bytes(entry))
        return log

    def _catch_up(self) -> None:
        """Another server on the same database, or a command beside this one, may have written meanwhile."""
        stored = self.db.q("SELECT COALESCE(MAX(idx), -1) FROM events")[0][0] + 1
        if stored < self.log.size:
            raise CentralError(f"the log in the database ends at {stored} entries, but this server has already seen {self.log.size}. Nothing more is "
                               "written, so that this stays visible. After putting back an older copy of the database, start the server again")
        if stored > self.log.size:
            self._load_log(self.log)
            self.records.newest = None

    # --- the one write path: every change is an event in the DB and the log ---
    def _append(self, kind: str, entry: bytes, detail: dict, account_id=None, device_id=None, doc_id=None,
                appended: bool = False, salt: bytes | None = None, at: int | None = None, state: str | None = None) -> int:
        idx = self.log.size - 1 if appended else self.log.size
        row = (idx, int(self.clock()) if at is None else at, kind, account_id, device_id, doc_id, json.dumps(detail), entry, salt, 0, state)
        self.db.q("INSERT INTO events(idx, at, kind, account_id, device_id, doc_id, detail, entry, salt, erased, state, tag) "
                  "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", (*row, self.records.entry_tag(*row)))
        if not appended:
            self.log.append(entry)
        return idx

    def _event(self, kind: str, detail: dict, account_id=None, device_id=None, doc_id=None, everything: bool = False) -> int:
        salt, at = secrets.token_bytes(32), int(self.clock())       # read once: the row must say the time that is in the entry
        state = self.records.state(everything)          # what the tables say after this change (records.py)
        entry = self._entry(salt, kind, at, account_id, device_id, doc_id, detail, state)
        index = self._append(kind, entry, detail, account_id, device_id, doc_id, salt=salt, at=at, state=state)
        if self.alert and kind in alerts.WHERE:
            self._to_alert.append((kind, doc_id, index))
        return index

    _entry = staticmethod(entry_bytes)

    def _tx(self, fn):
        with self.lock:
            size = self.log.size
            self._to_alert.clear()
            try:
                self.db.begin()
                self._catch_up()
                size = self.log.size
                self.records.begin()
                out = fn()
                self.records.finish()
                self.db.commit()
            except Exception:
                self.db.rollback()
                self.records.newest = None
                self.log.forget_from(size)
                raise
            for a in self._to_alert:        # only what is really stored
                self.alert(*a)
            return out

    def verify_log(self) -> bool:
        """True if the stored entries still produce the log root, every row still matches its entry,
        and every erased row is named by an erasure that is itself in the log."""
        with self.lock, self.db.snapshot():
            try:
                self._catch_up()        # what another server on this database wrote is no fault
            except CentralError:
                return False
            fresh = self._load_log()
            if fresh.size != self.log.size or fresh.root() != self.log.root():
                return False
            erased, named, went = set(), set(), {}
            for row in self.db.q("SELECT idx, at, kind, account_id, device_id, doc_id, detail, entry, salt, erased, state, tag FROM events ORDER BY idx"):
                idx, at, kind, a, d, doc, det, entry, salt, gone, state, tag = row
                detail = json.loads(det)
                if self.master_key and not self.records.fits(self.records.entry_tag(*row[:-1]), tag):
                    return False        # written by somebody who does not have this server's keys
                if gone:
                    pass
                elif kind == "document.released":     # the entry is the signed receipt itself
                    r = receipt_from(detail["receipt"])
                    if r.entry() != bytes(entry) or r.document_id != (doc or "").encode() or r.session_id != detail["session_id"].encode():
                        return False
                    went[idx] = (a, doc)
                elif kind in personal.RAW:
                    if personal.record(self, kind, doc, detail) != (bytes(entry), detail):
                        return False
                elif (salt is None or self._entry(bytes(salt), kind, at, a, d, doc, detail, state) != bytes(entry)):
                    return False
                elif kind == "release.person" and went.get(detail["release"], (a, doc)) != (a, doc):
                    return False
                if gone:
                    erased.add(idx)
                if kind == "privacy.erased" and not gone:
                    named.update(detail["entries"])
            # a head that was signed over more entries, or over others, than there are now
            if any(n > fresh.size or fresh.root(n) != sth_from(json.loads(s)).root for n, s in self.db.q("SELECT tree_size, sth FROM heads")):
                return False
            return erased <= named

    # --- accounts and devices ---
    def create_account(self, name: str, role: str = "", address: str = "") -> int:
        if not name.strip():
            raise CentralError("name required")

        def go():
            try:
                aid = self.records.put("accounts", name=name, role=role, created_at=int(self.clock()))
            except self.db.integrity as e:
                raise CentralError("account exists") from e
            self._event("account.created", {"name": name, "role": role, "address": mail.give(self, aid, name, address)}, account_id=aid)
            return aid
        return self._tx(go)

    def _account(self, account_id: int) -> None:
        if not self.db.q("SELECT 1 FROM accounts WHERE id=?", (account_id,)):
            raise CentralError("no such account")

    def _living(self, account_id: int) -> None:
        """Somebody who was erased gets nothing new."""
        self._account(account_id)
        if self.db.q("SELECT name FROM accounts WHERE id=?", (account_id,))[0][0] == f"erased {account_id}":
            raise CentralError("this person was erased")

    def enrol_device(self, account_id: int, label: str) -> tuple[int, str]:
        token = secrets.token_urlsafe(32)

        def go():
            self._living(account_id)
            did = self.records.put("devices", account_id=account_id, label=label, token_hash=_token_hash(token), enrolled_at=int(self.clock()))
            self._event("device.enrolled", {"label": label}, account_id=account_id, device_id=did)
            return did
        return self._tx(go), token

    def revoke_device(self, device_id: int) -> None:
        def go():
            row = self.db.q("SELECT account_id FROM devices WHERE id=?", (device_id,))
            if not row:
                raise CentralError("no such device")
            self.records.change("devices", {"id": device_id}, revoked=1)
            self._event("device.revoked", {}, account_id=row[0][0], device_id=device_id)
        self._tx(go)

    def device_for_token(self, token: str) -> tuple[int, int] | None:
        row = self.records.read("devices", "token_hash=? AND revoked=0", (_token_hash(token),))
        if row:
            self.db.q("UPDATE devices SET last_seen=? WHERE id=?", (int(self.clock()), row[0]["id"]))
        return (row[0]["id"], row[0]["account_id"]) if row else None

    # --- documents and releases ---
    def register_document(self, doc_id: str, title: str, text: str = "", roles: list[str] | tuple = (),
                          content: bytes | None = None, filename: str = "", prints: list | None = None, also=lambda: None) -> str:
        """Register a document: fingerprints for LeakWatch (from its text) and, when the
        server has a master key, the file itself encrypted at rest for role-based sharing.
        Returns why LeakWatch cannot recognise copies of it, or "" when it can. ``prints``: the
        fingerprints made elsewhere, for a file the server cannot read (sealed.py)."""
        if content is None:
            content = text.encode()
        if prints is None and self.master_key and sealed.only(self):
            raise CentralError("this server takes sealed documents only; add the file from your own computer: leaktrace add --sealed")
        note, made = "", prints
        if not text and made is None:
            try:
                text = text_of(content, ocr=True)
            except Unreadable as e:   # still shared and logged
                note = str(e)
        ix = Index()
        try:
            if made is None:
                ix.register(doc_id, text)
                prints = ix.export()[doc_id]
        except ValueError:
            if not content:
                raise
            prints, note = [], note or "it has too little text"
        roles = sorted({str(x).strip() for x in roles if str(x).strip()})
        pairs = reworded.prints(text if made is None else "", reworded.key(self)) if self.master_key else b""

        def go():
            try:
                self.records.put("documents", doc_id=doc_id, title=title, prints=json.dumps(prints), registered_at=int(self.clock()))
            except self.db.integrity as e:
                raise CentralError("document exists") from e
            sharing.set_roles(self, doc_id, roles)
            if self.master_key:
                file_key = secrets.token_bytes(32)
                self.records.put("files", doc_id=doc_id, filename=filename or f"{doc_id}.txt", wrapped_key=_seal(self.master_key, file_key, doc_id.encode()),
                                 ciphertext=_seal(file_key, content, doc_id.encode()))
                self.db.q("INSERT INTO rewrites(doc_id, prints) VALUES (?,?)", (doc_id, pairs))
            self._event("document.registered", {"title": title, "roles": roles, "fingerprinted": bool(prints)}
                        | ({"sealed": True} if made is not None else {"sha384": hashlib.sha384(content).hexdigest()} if content else {}),
                        doc_id=doc_id)
            also()
        self._tx(go)
        return note

    # --- sharing (sharing.py) ---
    def set_roles(self, doc_id: str, roles: list[str]) -> None:
        roles = sorted({str(x).strip() for x in roles if str(x).strip()})

        def go():
            self._document(doc_id)
            sharing.set_roles(self, doc_id, roles)
            self._event("document.roles", {"roles": roles}, doc_id=doc_id)
        self._tx(go)

    def set_account_role(self, account_id: int, role: str) -> None:
        def go():
            self._living(account_id)
            self.records.change("accounts", {"id": account_id}, role=role)
            self._event("account.role", {"role": role}, account_id=account_id)
        self._tx(go)

    def issue_user_token(self, account_id: int) -> str:
        token = secrets.token_urlsafe(32)

        def go():
            self._living(account_id)
            self.records.put("user_tokens", account_id=account_id, token_hash=_token_hash(token), issued_at=int(self.clock()))
            self._event("user.token_issued", {}, account_id=account_id)
        self._tx(go)
        return token

    def revoke_user_tokens(self, account_id: int) -> None:
        def go():
            self._account(account_id)
            self.records.change("user_tokens", {"account_id": account_id}, revoked=1)
            mail.lock_out(self, account_id)
            self._event("user.tokens_revoked", {}, account_id=account_id)
        self._tx(go)

    def user_for_token(self, token: str) -> int | None:
        row = self.records.read("user_tokens", "token_hash=? AND revoked=0", (_token_hash(token),))
        return row[0]["account_id"] if row else mail.account_for(self, token)

    def _allowed(self, account_id: int, doc_id: str) -> bool:
        return not sharing.refusal(self, account_id, doc_id)

    def files_for(self, account_id: int) -> list[dict]:
        return sharing.files_for(self, account_id)

    def fetch_file(self, account_id: int, doc_id: str, session_id: str) -> tuple[Receipt, str, bytes]:
        """Access check, then a signed release receipt, then the person's copy (with the
        test-only mark in text files when that key is set). A refusal is logged too."""
        filename, content = self._stored(account_id, doc_id, session_id)
        r = self.record_release(doc_id, account_id, session_id)
        if self.marks(content):
            content = testmark.embed(content.decode("utf-8"), self.testmark_key, doc_id, account_id).encode()
        return r, filename, content

    def enrol_keys(self, account_id: int, alg: str, public_key: bytes, kem_alg: str, kem_key: bytes, signature: bytes) -> str:
        """Take a person's own public keys; the private ones never leave their computer.

        Whoever runs this server could enrol a key of their own under somebody's name. A receipt is
        evidence about a person only as far as this enrolment was witnessed outside the server:
        compare the key ID with the person (receipts.py)."""
        if alg not in VERIFIERS or kem_alg not in KEM or len(kem_key) != KEM[kem_alg][2]:
            raise CentralError("unknown key type")
        if not VERIFIERS[alg](public_key, enrol_message(alg, public_key, kem_alg, kem_key), signature):
            raise CentralError("the signature over the keys does not verify")
        kid = key_id(alg, public_key).hex()

        def go():
            self._account(account_id)
            if self.db.q("SELECT 1 FROM recipient_keys WHERE key_id=?", (kid,)):
                raise CentralError("this key is already enrolled")
            self.records.put("recipient_keys", key_id=kid, account_id=account_id, alg=alg, public_key=public_key, kem_alg=kem_alg, kem_key=kem_key,
                             added_at=int(self.clock()))
            self._event("keys.enrolled", {"key_id": kid, "delivery_key_id": key_id(kem_alg, kem_key).hex()}, account_id=account_id)
        self._tx(go)
        return kid

    def recipient_keys(self, account_id: int | None = None) -> dict[bytes, tuple[str, bytes]]:
        """Enrolled signing keys, as gate.KeyReleaseGate and accusation.judge take them."""
        return {bytes.fromhex(r["key_id"]): (r["alg"], bytes(r["public_key"])) for r in
                self.records.read("recipient_keys", *(("account_id=?", (account_id,)) if account_id is not None else ()))}

    def fetch_signed(self, account_id: int, doc_id: str, session_id: str, issued_at: int,
                     ack: Acknowledgement) -> tuple[Receipt, str, dict]:
        """Like fetch_file, for a person with their own keys: their signature over this very release is
        inside the receipt, and the copy comes back encrypted to the delivery key they named."""
        public_key, kem_alg, kem_key = self.acknowledged_with(account_id, issued_at, ack)
        filename, content = self._stored(account_id, doc_id, session_id)
        r = self.record_release(doc_id, account_id, session_id, issued_at, ack, public_key)
        key = secrets.token_bytes(32)
        w = wrap(kem_key, key, r.body(), kem_alg)
        return r, filename, {"alg": w.alg, "kem_ciphertext": w.kem_ciphertext.hex(), "nonce": w.nonce.hex(),
                             "ciphertext": w.ciphertext.hex(),
                             "content_b64": base64.b64encode(_seal(key, content, r.body())).decode()}

    def acknowledged_with(self, account_id: int, issued_at: int, ack: Acknowledgement) -> tuple[bytes, str, bytes]:
        """The enrolled keys an acknowledgement names: signing key, kind of delivery key, delivery key."""
        row = self.records.read("recipient_keys", "key_id=? AND account_id=?", (ack.key_id.hex(), account_id))
        if not row:
            raise CentralError("that signing key is not enrolled for you")
        if abs(issued_at - int(self.clock())) > MAX_SKEW:
            raise CentralError("your computer's clock differs too much from the server's")
        public_key, kem_alg, kem_key = bytes(row[0]["public_key"]), row[0]["kem_alg"], bytes(row[0]["kem_key"])
        if ack.delivery_key_id != key_id(kem_alg, kem_key):
            raise CentralError("the acknowledgement names another delivery key")
        return public_key, kem_alg, kem_key

    def view_page(self, account_id: int, doc_id: str, session_id: str, page: int, width: int = 0) -> dict:
        """One page as a picture with the person's name on it (viewer.py); the first one of a session leaves a receipt.
        ``width``: of the picture, for a program that cannot make it smaller itself."""
        if not viewer.ready():
            raise CentralError("this server cannot show pages: the extra packages for it are missing (docs/SERVICES.md)")
        session = "view:" + session_id
        filename, content = self._stored(account_id, doc_id, session, look=True)
        try:
            picture, pages, shown_as, note = viewer.draw(content, filename, page)
        except viewer.CannotShow as e:
            raise CentralError(str(e)) from e
        now, mine = self.clock(), (account_id, doc_id, session_id)
        self.views = {k: v for k, v in self.views.items() if now - v[0] < VIEW_SECONDS}
        if mine not in self.views:
            self.views[mine] = now, self.record_release(doc_id, account_id, session)
        receipt = self.views[mine][1]
        index = receipt.log_index
        name = self.db.q("SELECT name FROM accounts WHERE id=?", (account_id,))[0][0]
        png = viewer.stamp(picture, *viewer.labels(name, account_id, now, index, screencode.code(self.master_key, index)), width)
        return {"page": page, "pages": pages, "png_b64": base64.b64encode(png).decode(), "shown_as": shown_as, "note": note, "log_index": index, "receipt": receipt_json(receipt),
                "ends": sharing.access(self, account_id, doc_id, look=True).get(doc_id)}

    def _stored(self, account_id: int, doc_id: str, session_id: str, held: bool = False, look: bool = False) -> tuple[str, bytes]:
        """The stored file, if this person may open it now; a refusal is logged. `held`: for a key request; `look`: to show its pages."""
        self._account(account_id)
        self._document(doc_id)
        if why := sharing.refusal(self, account_id, doc_id, look):
            self._tx(lambda: self._event("access.denied", {"session_id": session_id, "why": why},
                                         account_id=account_id, doc_id=doc_id))
            raise AccessDenied({"ended": "your access to this document has ended", "look only": "you may look at this document in the console, but not save it"}
                               .get(why, "this document is not shared with you"))
        if not held and keyrequests.only_way(self):
            raise CentralError("documents are given out only after the witnesses signed: open it in the app, or use Key requests in the console")
        if not held and not look and personal.on(self, doc_id):
            raise CentralError("this document is given out as personal copies. Open it on a computer with: leaktrace open --keys")
        if not held and sealed.on(self, doc_id):
            raise CentralError("this document is sealed: the server cannot open it alone. Use Key requests in the console, or: leaktrace open --keys")
        return self.kept_file(doc_id)

    def kept_file(self, doc_id: str) -> tuple[str, bytes]:
        """The document itself, for the server's own work; nothing is checked or logged here."""
        row = self.db.q("SELECT filename, wrapped_key, ciphertext FROM files WHERE doc_id=?", (doc_id,))
        if not row or not self.master_key:
            raise CentralError("no stored file for this document")
        filename, wrapped, kept = row[0][0], bytes(row[0][1]), bytes(row[0][2])
        return filename, _open(_open(self.master_key, wrapped, doc_id.encode()), kept, doc_id.encode())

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
        where = mail.addresses(self)
        return [{"account_id": i, "name": n, "role": r, "address": where.get(i, "")} for i, n, r in
                self.db.q("SELECT id, name, role FROM accounts ORDER BY id")]

    def documents(self) -> list[dict]:
        shared = sharing.shares(self)
        return [{"doc_id": d, "title": t, "shared": shared.get(d, []), "roles": [s["who"] for s in shared.get(d, []) if s["kind"] == "role" and not s["ended"]]} for d, t in
                self.db.q("SELECT doc_id, title FROM documents ORDER BY doc_id")]

    def prints_of(self, doc_id: str) -> list[int]:
        row = self.db.q("SELECT prints FROM documents WHERE doc_id=?", (doc_id,))
        if not row:
            raise CentralError("no such document")
        return json.loads(row[0][0])

    def prints(self, account_id: int | None = None) -> dict[str, list[int]]:
        """Fingerprints of every document. A person's device gets the table pairs (the negative ones,
        see leakwatch.pairs) only of documents that person may open or was given: whoever knows one
        cell of a row could use them to test guesses about the others."""
        found = {d: json.loads(p) for d, p in self.db.q("SELECT doc_id, prints FROM documents")}
        if account_id is None:
            return found
        open_now = {d for d, end in sharing.access(self, account_id).items() if end is None or end > self.clock()}
        return {d: p if d in open_now or account_id in self.recipients(d) else [x for x in p if x >= 0]
                for d, p in found.items()}

    def record_release(self, doc_id: str, account_id: int, session_id: str, issued_at: int | None = None,
                       ack: Acknowledgement | None = None, recipient_key: bytes = b"", also=None) -> Receipt:
        """Issue the signed receipt into the central log, under the person's account; `also` runs in the same transaction."""
        if self.distributor is None:
            raise CentralError("server has no distributor signing key")

        def go():
            self._document(doc_id)
            self._living(account_id)
            if ack and any(json.loads(d)["session_id"] == session_id for (d,) in self.db.q(
                    "SELECT detail FROM events WHERE kind='document.released' AND account_id=? AND doc_id=?", (account_id, doc_id))):
                raise CentralError("this session was already used")     # one signature, one release
            try:
                r = issue(self.log, self.distributor, doc_id.encode(), session_id.encode(),
                          int(self.clock()) if issued_at is None else issued_at, ack, recipient_key)
            except ReceiptError as e:
                raise CentralError(str(e)) from e
            self._append("document.released", r.entry(), {"session_id": session_id, "receipt": receipt_json(r)},
                         account_id=account_id, doc_id=doc_id, appended=True)
            # the receipt names no person unless they signed it, so the log says in an entry of its own whom it went to
            self._event("release.person", {"release": r.log_index}, account_id=account_id, doc_id=doc_id)
            if also:
                also(r)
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
                                        "AND doc_id=? AND account_id IS NOT NULL ORDER BY account_id", (doc_id,))]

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

    # --- privacy: notice, answers, a person's own data, erasure, retention (privacy.py) ---
    def set_policy(self, given: dict) -> list[str]:
        try:
            p = privacy.policy_from(given)
        except (TypeError, ValueError) as e:
            raise CentralError(str(e)) from e

        def go():
            self.records.set("privacy", json.dumps(p))
            self._event("privacy.policy", {"policy": p, "version": privacy.notice(p)["version"]})
            connect.policy_changed(self, p)
        self._tx(go)
        return self.warnings(p)

    def warnings(self, p: dict) -> list[str]:
        named = p["recipients"].lower()
        return privacy.warnings(p) + [
            f"{s} is set up on this server, but the notice does not name it under \"Others who see the data\". Add it, "
            "and say under \"Sent to other countries\" where it keeps the data."
            for s in self.services if s.split(" (")[0].lower() not in named]

    def policy(self) -> dict | None:
        value = self.records.setting("privacy")
        return json.loads(value) if value else None

    def notice(self, account_id: int, device_id: int | None = None, p: dict | None = None) -> dict:
        p = p or self.policy()
        if p is None:
            raise CentralError("the organisation has not filled in its privacy notice yet")
        row = self.records.read("notice_answers", "who=?", (self._who(account_id, device_id),))
        n = privacy.notice(p)
        return n | {"answer": row[0]["answer"] if row and row[0]["version"] == n["version"] else ""}

    @staticmethod
    def _who(account_id: int, device_id: int | None) -> str:
        return f"account:{account_id}" if device_id is None else f"device:{device_id}"

    def answer_notice(self, account_id: int, device_id: int | None, version: str, answer: str) -> int:
        """Keep the answer. Agreeing needs the current version, so nobody agrees to words they did not see."""
        if answer not in privacy.ANSWERS:
            raise CentralError("answer must be agreed, declined or withdrawn")
        current = self.notice(account_id, device_id)["version"]
        if answer == "agreed" and version != current:
            raise CentralError("the notice has changed; read the new one first")

        def go():
            who = self._who(account_id, device_id)
            self.records.drop("notice_answers", who=who)
            self.records.put("notice_answers", who=who, version=current, answer=answer, at=int(self.clock()))
            if device_id is None and answer != "agreed":
                connect.end(self, "the person did not agree to the privacy notice", account_id)
            return self._event("notice.answered", {"version": current, "answer": answer}, account_id=account_id,
                               device_id=device_id)
        return self._tx(go)

    def notice_ok(self, account_id: int, device_id: int | None = None) -> bool:
        p = self.policy()
        return p is not None and self.notice(account_id, device_id, p)["answer"] == "agreed"

    def devices(self) -> list[dict]:
        return [{"device_id": d, "label": label, "account_id": a, "name": n, "revoked": bool(r), "last_seen": seen,
                 "answer": self.notice(a, d)["answer"] if self.policy() else ""} for d, label, a, n, r, seen in
                self.db.q("SELECT d.id, d.label, d.account_id, a.name, d.revoked, d.last_seen FROM devices d "
                          "JOIN accounts a ON a.id = d.account_id ORDER BY d.id")]

    def enrolment_code(self, device_id: int, token: str) -> str | None:
        """What a person pastes into the app: server addresses, device token and, without a certificate, the link key."""
        if not self.device_urls:
            return None
        code: dict = {"u": self.device_urls, "t": token}
        if self.link_secret:
            code |= {"i": f"device-{device_id}", "k": link_key(self.link_secret, f"device-{device_id}").hex()}
        return base64.urlsafe_b64encode(json.dumps(code, separators=(",", ":")).encode()).decode().rstrip("=")

    def my_data(self, account_id: int) -> dict:
        """A person's own copy (GDPR Articles 15 and 20, DPDP Act section 11)."""
        self._account(account_id)
        (name, role, made), = self.db.q("SELECT name, role, created_at FROM accounts WHERE id=?", (account_id,))
        return {"name": name, "role": role, "created_at": made,
                "devices": [{k: d[k] for k in ("device_id", "label", "revoked", "last_seen", "answer")}
                            for d in self.devices() if d["account_id"] == account_id],
                "events": self.timeline(account_id), "mail": mail.mine(self, account_id), "connected_accounts": connect.mine(self, account_id), **sharing.mine(self, account_id),
                "not_included": "notes the security team wrote about an open case; ask the contact in the notice"}

    def privacy_request(self, account_id: int, kind: str, text: str = "") -> int:
        if kind not in privacy.REQUESTS:
            raise CentralError("kind must be one of " + ", ".join(privacy.REQUESTS))
        return self._tx(lambda: self._event("privacy.request", {"kind": kind, "text": text[:2048]}, account_id=account_id))

    def privacy_requests(self) -> list[dict]:
        done = {json.loads(d)["request"]: json.loads(d)["reply"] for (d,) in
                self.db.q("SELECT detail FROM events WHERE kind='privacy.reply' AND erased=0")}
        return [{"log_index": i, "at": at, "due": at + privacy.REPLY_DAYS * 86400, "account_id": a, "name": n,
                 "reply": done.get(i), **json.loads(det)} for i, at, a, n, det in
                self.db.q("SELECT e.idx, e.at, e.account_id, a.name, e.detail FROM events e JOIN accounts a "
                          "ON a.id = e.account_id WHERE e.kind='privacy.request' AND e.erased=0 ORDER BY e.idx")]

    def reply_request(self, index: int, reply: str) -> int:
        row = self.db.q("SELECT account_id FROM events WHERE idx=? AND kind='privacy.request' AND erased=0", (index,))
        if not row or not reply.strip():
            raise CentralError("no such request, or an empty reply")
        return self._tx(lambda: self._event("privacy.reply", {"request": index, "reply": reply[:2048]},
                                            account_id=row[0][0]))

    def _wipe(self, rows: list[int], why: str) -> int:
        """Remove details, salt and the link to a person; the log entries stay and say nothing any more."""
        personal.wiped(self, rows)
        for i in rows:
            (at, kind, entry), = self.db.q("SELECT at, kind, entry FROM events WHERE idx=?", (i,))
            if kind == "document.released":
                # a receipt is logged as it is; its leaf hash (over an unpredictable signature) is enough to rebuild the log
                entry = self.log.leaf_hash(bytes(entry))
                self.db.q("DELETE FROM renewals WHERE idx=?", (i,))
            self.db.q("UPDATE events SET account_id=NULL, device_id=NULL, doc_id=NULL, detail='{}', entry=?, salt=NULL, erased=1, state=NULL, tag=? "
                      "WHERE idx=?", (entry, self.records.entry_tag(i, at, kind, None, None, None, "{}", entry, None, 1, None), i))
            self.db.q("DELETE FROM web_copies WHERE idx=?", (i,))
            self.db.q("DELETE FROM key_requests WHERE idx=?", (i,))
            self.db.q("DELETE FROM sealed_halves WHERE request=?", (i,))
        if rows:
            self._event("privacy.erased", {"entries": rows, "why": why}, everything=True)       # the entry with the newest digests may be gone
        return len(rows)

    def _expired(self, account_id: int | None = None) -> list[int]:
        """Rows about people that are past their keeping time. Alerts under investigation, and the notes on
        them, stay until the case is closed."""
        p, now = self.policy(), int(self.clock())
        if p is None:
            return []
        held = {alert for alert, notes in self._cases().items() if notes[-1]["status"] == "investigating"}
        held |= {i for i, d in self.db.q("SELECT idx, detail FROM events WHERE kind='soc.case' AND erased=0")
                 if json.loads(d)["alert"] in held}
        sql = "SELECT idx, at, kind FROM events WHERE erased=0 AND (account_id IS NOT NULL OR kind IN ('finding.public', 'report.received', 'finding.reported', 'takedown.prepared', 'takedown.sent', 'takedown.closed', 'hint.reworded', 'personal.compared'))"
        rows = self.db.q(sql + (" AND account_id=?" if account_id else "") + " ORDER BY idx", (account_id,) if account_id else ())
        return [i for i, at, kind in rows if i not in held
                and at + 86400 * p["evidence_days" if kind in ("document.released", "release.person") else "keep_days"] <= now]

    def purge(self) -> int:
        """Erase what is past its keeping time; the server runs this at start and once a day."""
        def go():
            p = self.policy()
            if p:
                mail.expire(self, p["keep_days"])
            return self._wipe(self._expired(), "keeping time over")
        return self._tx(go)

    def erase_account(self, account_id: int, now: bool = False) -> dict:
        """Forget a person: name, role, sign-in keys and devices at once, and the events that are past
        their keeping time, or all of them with `now`. The rest goes when `purge` reaches it."""
        def go():
            self._account(account_id)
            devices = [d for (d,) in self.db.q("SELECT id FROM devices WHERE account_id=?", (account_id,))]
            rows = self._expired(account_id)
            if now:
                rows = [i for i, a, d in self.db.q("SELECT idx, account_id, detail FROM events WHERE erased=0 ORDER BY idx")
                        if a == account_id or self._names(json.loads(d), account_id)]
            mail.forget(self, account_id, now)
            sharing.forget(self, account_id)
            keyrequests.forget(self, account_id)
            personal.forget(self, account_id)
            connect.end(self, "erasure of a person", account_id)
            self.records.change("accounts", {"id": account_id}, name=f"erased {account_id}", role="")
            self.records.change("user_tokens", {"account_id": account_id}, revoked=1)
            self.records.change("devices", {"account_id": account_id}, revoked=1, label="erased", last_seen=None)
            self.records.drop("recipient_keys", account_id=account_id)
            for who in [self._who(account_id, None), *(self._who(account_id, d) for d in devices)]:
                self.records.drop("notice_answers", who=who)
            # the events that hold the name itself go in every case
            named = [i for (i,) in self.db.q("SELECT idx FROM events WHERE account_id=? AND erased=0 AND kind IN "
                                             "('account.created', 'account.address', 'device.enrolled') ORDER BY idx", (account_id,))]
            erased = self._wipe(sorted({*rows, *named}), "erasure of a person")
            left = self.db.q("SELECT COUNT(*) FROM events WHERE account_id=? AND erased=0", (account_id,))[0][0]
            return {"erased": erased, "left_until_their_keeping_time": left}
        return self._tx(go)

    @staticmethod
    def _names(detail: dict, account_id: int) -> bool:
        """Whether an event about somebody else points to this person: they handed a copy in, or were to get a refused mail."""
        return detail.get("reported_by") == account_id or (isinstance(detail.get("to"), list) and account_id in detail["to"])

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
        detail = self._finding(f) | {"source": str(f.get("source", ""))[:2048]} | ({"passage": True} if f.get("passage") is True else {})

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

    def reported_copy(self, reporter: int | None, content: bytes, source: str, apart: dict | None = None, via: dict = {}) -> tuple[list[str], str]:
        """A copy somebody saw and handed in (US-21). It goes through the same match as the
        crawler; only its hash is kept. A match is an unattributed finding: the reporter is
        named in the detail, never as the account the finding is about. Returns the documents it
        matches and, when some of it could not be read, why. `apart`: what another process already read in it, and
        `via` the link it came with, for a copy from somebody without an account (handin.py)."""
        hints: dict[str, tuple[float, str, bool]] = {}
        read: list[tuple[bytes, str]] = []
        best, why = self.compare(content, time.monotonic() + 120, passages=True, hints=hints, read=read, apart=apart)
        codes, shown = None if apart else screencode.issued(self), {view: sha for sha, views in (apart or {"views": []})["views"] for view in views}           # a photo of a page that somebody could only look at
        end = time.monotonic() + 60
        for part, text in read if codes else ():
            for view in screencode.find(text, codes) or (screencode.read(part, codes, end - time.monotonic()) if ocr.is_picture(part) else ()):
                shown.setdefault(view, hashlib.sha384(part).hexdigest())
        hits = sorted(best.items(), key=lambda b: -b[1][0])
        sha, source = hashlib.sha384(content).hexdigest(), source[:2048]

        def go():
            self._event("report.received", {"sha384": sha, "source": source, "matches": len(hits)} | via
                        | ({"codes": len(shown)} if shown else {}) | ({"unreadable": why} if why else {}), account_id=reporter)
            for doc_id, (close, part_sha) in hits:
                self._event("finding.reported", {"sha384": part_sha, "containment": round(close, 3), "source": source,
                                                 "seen_at": int(self.clock()), "reported_by": reporter} | via
                            | ({"inside": sha} if part_sha != sha else {}), doc_id=doc_id)
            for doc_id, (share, part_sha, translated) in hints.items():
                self._event("hint.reworded", {"sha384": part_sha, "share": round(share, 3)} | ({"translated": True} if translated else {}) | {"source": source, "seen_at": int(self.clock()),
                                              "reported_by": reporter} | via | ({"inside": sha} if part_sha != sha else {}), doc_id=doc_id)
            for view, part_sha in shown.items():
                who, doc_id = self.db.q("SELECT account_id, doc_id FROM events WHERE idx=?", (view,))[0]
                self._event("finding.screen", {"sha384": part_sha, "view": view, "source": source, "seen_at": int(self.clock()), "reported_by": reporter}
                            | via | ({"inside": sha} if part_sha != sha else {}), account_id=who, doc_id=doc_id)
        self._tx(go)
        hits += [(d, ()) for d in dict.fromkeys(self.db.q("SELECT doc_id FROM events WHERE idx=?", (v,))[0][0] for v in shown) if d not in best]
        return [doc_id for doc_id, _ in hits], why

    def compare(self, content: bytes, end: float, passages: bool = False, hints: dict | None = None,
                read: list | None = None, apart: dict | None = None) -> tuple[dict[str, tuple[float, str]], str]:
        """Protected documents in a file somebody gave the server, each with how closely it matches and the
        hash of the part that did, and why some of it could not be read. The files in a mail or archive
        are compared one by one, until time.monotonic() passes `end`. With `passages`, one long passage is
        enough: somebody can hand in a web page or a thread with the copy in the middle of it. `hints` is filled
        with the documents it may only be a rewrite of (reworded.py), `read` with every part and its text. With `apart`
        (webwatch.read_apart) the file itself is not opened here."""
        best: dict[str, tuple[float, str]] = {}
        failed, parts = [apart["why"]] if apart and apart["why"] else [], [] if apart else inside(content)
        index, rewrites = Index.load(self.prints()), reworded.index(self) if hints is not None else None

        def texts():
            yield from apart["parts"] if apart else ()
            for part in parts:
                try:
                    if isinstance(part, Unreadable):
                        raise part
                    if time.monotonic() > end:           # photos take seconds each
                        raise Unreadable("reading it all took too long")
                    if read is not None:
                        read.append((part, ""))
                    text = text_of(part, ocr=True)
                    if read is not None:
                        read[-1] = part, text
                except Unreadable as e:
                    failed.append(str(e))
                else:
                    yield text, hashlib.sha384(part).hexdigest()
        for text, sha in texts():
            for m in (index.match_inside if passages else index.match)(text):
                best[m.doc_id] = max(best.get(m.doc_id, (0, "")), (m.containment, sha))
            if hints is not None and rewrites:
                for d, share, translated in rewrites.possible(text):
                    hints[d] = max(hints.get(d, (0, "", False)), (share, sha, translated))
        for d in best.keys() & (hints or {}).keys():
            del hints[d]
        why = ", ".join(dict.fromkeys(failed))
        if failed and len(parts) > 1:
            why = f"{len(failed)} of the {len(parts)} parts of this file were not read ({why})"
        return best, why

    def went_to(self, index: int) -> int | None:
        """The person the log names for a release; None when it names nobody (made before 24 Dec 2026, or erased)."""
        row = self.db.q("SELECT account_id, detail, salt, at, doc_id, device_id, state, entry FROM events WHERE kind='release.person' AND erased=0 AND idx=?", (index + 1,))
        if not row:
            return None
        a, det, salt, at, doc, dev, state, entry = row[0]
        fits = json.loads(det)["release"] == index and self._entry(bytes(salt), "release.person", at, a, dev, doc, json.loads(det), state) == bytes(entry)
        return a if fits else None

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
        # without the person's own signature a receipt says only what this server claims
        person = self.went_to(r.log_index) if logged else None
        checks.append(("the log says whom it went to", person is not None))
        checks.append(("the person signed for it with an enrolled key", verify_acknowledged(r, self.recipient_keys(person))))
        dated = evidence.check_receipt(self, r)
        if dated is not None:
            checks.append(("its algorithms are still trusted, or it was renewed in time", dated[0]))
        outside = pins.check_receipt(self, r)
        if outside is not None:
            checks.append((outside[1], outside[0]))
        return [{"check": name, "ok": bool(ok)} for name, ok in checks]

    # --- SOC side: investigators, separate from admins and from ordinary users ---
    SOC_ROLE = "soc"
    ALERT_KINDS = ("personal.fits", "personal.together", "finding.device", "finding.public", "finding.mail", "finding.drive", "finding.reported", "finding.screen", "finding.identified", "hint.reworded", "access.denied", "mail.blocked", "key.refused", "records.broken")
    CASE_STATUS = ("open", "investigating", "closed")

    def is_soc(self, account_id: int) -> bool:
        return bool(self.records.read("accounts", "id=? AND role=?", (account_id, self.SOC_ROLE)))

    def _soc_view(self, analyst: int, what: str, target=None) -> None:
        """Every SOC lookup lands on the analyst's own timeline: who looked at what, when."""
        self._tx(lambda: self._event("soc.viewed", {"what": what, "target": target}, account_id=analyst))

    AT_ONCE = 2000          # alerts in one answer

    def soc_alerts(self, analyst: int, since: int = -1, before: int | None = None) -> list[dict]:
        """The newest AT_ONCE alerts after ``since``, oldest first. Older ones: ask again with the first one's number as ``before``."""
        self._soc_view(analyst, "alerts", since)
        marks = ",".join("?" * len(self.ALERT_KINDS))
        rows = self.db.q(f"SELECT e.idx, e.at, e.kind, e.account_id, a.name, e.device_id, e.doc_id, e.detail "
                         f"FROM events e LEFT JOIN accounts a ON a.id = e.account_id "
                         f"WHERE e.kind IN ({marks}) AND e.erased=0 AND e.idx > ? AND e.idx < ? ORDER BY e.idx DESC LIMIT ?",
                         (*self.ALERT_KINDS, since, self.log.size if before is None else before, self.AT_ONCE))[::-1]
        cases = self._cases()
        return [{"log_index": i, "at": at, "kind": k, "account_id": acc, "name": n, "device_id": d, "doc_id": doc,
                 "detail": json.loads(det), "status": cases[i][-1]["status"] if i in cases else "open",
                 "notes": cases.get(i, [])} for i, at, k, acc, n, d, doc, det in rows]

    def _cases(self) -> dict[int, list[dict]]:
        out: dict[int, list[dict]] = {}
        for at, analyst, det in self.db.q("SELECT at, account_id, detail FROM events WHERE kind='soc.case' AND erased=0 ORDER BY idx"):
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

    def chain(self, k: int, last: int = 400) -> dict:
        """The newest entries as kinds only, the signed heads over them and who holds them: for the 3D view."""
        start = max(0, self.log.size - max(1, min(last, 2000)))
        heads = []
        for n, (size, at) in enumerate(self.db.q("SELECT h.tree_size, h.sth FROM heads h ORDER BY h.tree_size"), 1):
            if size > start:
                heads.append({"size": size, "at": json.loads(at)["timestamp"], "held": [s for s, ps in self.pins.items() if any(p.length == n for p in ps)],
                              "witnesses": self.db.q("SELECT COUNT(*) FROM cosignatures WHERE tree_size=?", (size,))[0][0]})
        return {"size": self.log.size, "start": start, "k": k, "heads": heads,
                "kinds": [x for (x,) in self.db.q("SELECT kind FROM events WHERE idx >= ? ORDER BY idx", (start,))],
                "renewed": [x for (x,) in self.db.q("SELECT DISTINCT idx FROM renewals WHERE idx >= ? ORDER BY idx", (start,))],
                "stores": [s.name for s in self.stores]}

    def soc_integrity(self, analyst: int) -> dict:
        self._soc_view(analyst, "integrity")
        row = self.db.q("SELECT tree_size FROM heads ORDER BY tree_size DESC LIMIT 1")
        return {"log_ok": self.verify_log(), "records_ok": not self.records.check(), "size": self.log.size, "root": self.log.root().hex(),
                "latest_signed_head": row[0][0] if row else None,
                "cosignatures": len(self.cosignatures(row[0][0])) if row else 0}

    # --- witnesses ---
    def add_witness(self, alg: str, public_key: bytes, label: str) -> str:
        kid = key_id(alg, public_key).hex()

        def go():
            try:
                self.records.put("witnesses", key_id=kid, alg=alg, public_key=public_key.hex(), label=label)
            except self.db.integrity as e:
                raise CentralError("witness exists") from e
            self._event("witness.added", {"key_id": kid, "alg": alg, "label": label})
        self._tx(go)
        return kid

    def trust(self) -> dict:
        """Public keys a verifier pins once (`leaktrace trust`): distributor, log, renewals, witnesses."""
        d, s, r = self.distributor, self.log_signer, self.renewer
        return {"distributor": None if d is None else {"alg": d.alg, "public_key": d.public_key().hex()},
                "log": None if s is None else {"alg": s.alg, "public_key": s.public_key().hex()},
                "renewal": None if r is None else {"alg": r.alg, "public_key": r.public_key().hex()},
                "witnesses": [{"key_id": k.hex(), "alg": a, "public_key": p.hex()}
                              for k, (a, p) in sorted(self.witness_keys().items())]}

    def witness_keys(self) -> dict[bytes, tuple[str, bytes]]:
        return {bytes.fromhex(r["key_id"]): (r["alg"], bytes.fromhex(r["public_key"])) for r in self.records.read("witnesses")}

    def head(self) -> SignedTreeHead:
        """Latest signed tree head; signs a new one if the log grew."""
        if self.log_signer is None:
            raise CentralError("server has no log signing key")

        def go():       # in a transaction: two servers on one database must not sign the same size twice
            row = self.db.q("SELECT sth FROM heads ORDER BY tree_size DESC LIMIT 1")
            if row and json.loads(row[0][0])["tree_size"] == self.log.size:
                return sth_from(json.loads(row[0][0]))
            sth = sign_tree_head(self.log, self.log_signer, int(self.clock()))
            self.db.q("INSERT INTO heads VALUES (?,?)", (sth.tree_size, json.dumps(sth_json(sth))))
            return sth
        return self._tx(go)

    def _stored_head(self, tree_size: int) -> SignedTreeHead:
        row = self.db.q("SELECT sth FROM heads WHERE tree_size=?", (tree_size,))
        if not row:
            raise CentralError("no head of that size")
        return sth_from(json.loads(row[0][0]))

    def add_cosignature(self, tree_size: int, c: Cosignature, seen: dict | None = None) -> None:
        """`seen`: the witness's own time for this head and its signature on that (Witness.seen). The first one stays."""
        sth = self._stored_head(tree_size)
        known = self.witness_keys()
        if c.key_id not in known or not verify_witnessed(sth, self.log_signer.public_key(), [c],
                                                         {c.key_id: known[c.key_id]}, 1):
            raise CentralError("cosignature does not verify against a registered witness")
        extra = {}
        if seen is not None:
            at, signature = int(seen["at"]), bytes.fromhex(str(seen["signature"]))
            if not verify_seen(sth, known[c.key_id], c.key_id, at, signature):
                raise CentralError("the witness's time does not verify")
            extra = {"seen": {"at": at, "signature": signature.hex()}}
        self.db.q("INSERT INTO cosignatures VALUES (?,?,?) ON CONFLICT DO NOTHING",
                  (tree_size, c.key_id.hex(), json.dumps(cosig_json(c) | extra)))

    def cosignatures(self, tree_size: int) -> list[Cosignature]:
        return [cosig_from(json.loads(c)) for (c,) in
                self.db.q("SELECT cosig FROM cosignatures WHERE tree_size=?", (tree_size,))]

    def witnessed_head(self, k: int) -> tuple[SignedTreeHead, list[Cosignature]]:
        """Largest head that k registered witnesses cosigned."""
        for (ts,) in self.db.q("SELECT tree_size FROM cosignatures GROUP BY tree_size HAVING COUNT(*) >= ? ORDER BY tree_size DESC", (k,)):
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


SIGN_IN_FOR = 600       # seconds an administrator's sign-in link works


def sign_in_code(admin_token: str, at: int | None = None, nonce: str = "") -> str:
    """For the link that opens the console signed in as the administrator: works once and for ten minutes. Whoever has the admin
    token can make one without asking the server, so the token itself is never sent to whatever answers on that port."""
    head = f"{int(time.time()) if at is None else at}.{nonce or secrets.token_hex(16)}"
    return f"{head}.{hmac.new(admin_token.encode(), b'leaktrace/console-sign-in/v1' + bytes(1) + head.encode(), hashlib.sha384).hexdigest()}"


def make_server(central: Central, admin_token: str | None, host: str = "127.0.0.1", port: int = 0,
                k: int = 1, public: bool = False) -> ThreadingHTTPServer:
    """`admin_token` None: no admin and no console on this listener (used for the one devices reach).
    `public`: only the page for people without an account who hand in a copy (handin.py)."""
    if admin_token is not None and len(admin_token) < 16:
        raise CentralError("admin token must be at least 16 characters")
    born = int(time.time())                 # links from before are refused: whether they were used is not known any more
    links: dict[str, int] = {}              # sign-in links that were used, until they are too old anyway
    links_lock = threading.Lock()

    def by_link(code: str) -> dict:
        at, nonce, _ = (code.split(".") + ["", "", ""])[:3]
        now = int(time.time())
        if admin_token is not None and re.fullmatch(r"\d{1,12}", at) and max(born, now - SIGN_IN_FOR) <= int(at) <= now and hmac.compare_digest(
                sign_in_code(admin_token, int(at), nonce or "-").encode(), code.encode()):
            with links_lock:
                for old in [c for c, t in links.items() if now - t > SIGN_IN_FOR]:
                    del links[old]
                if code not in links:
                    links[code] = int(at)
                    return {"token": admin_token}
        raise CentralError("this sign-in link was used already or is too old")

    class Handler(BaseHTTPRequestHandler):
        timeout = 60        # seconds without a byte: nobody can hold a connection open for ever

        def log_message(self, *a):  # no request bodies or tokens in stderr
            pass

        def _send(self, code: int, obj) -> None:
            self.said = code
            data = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")       # a browser would keep opened documents and mail on the disk, for anybody who uses it next
            self.send_header("X-Content-Type-Options", "nosniff")
            if code == 429 and "wait" in obj:
                self.send_header("Retry-After", str(obj["wait"]))
            self.end_headers()
            self.wfile.write(data)

        def _file(self, file: Path) -> None:
            with file.open("rb") as f:
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(os.fstat(f.fileno()).st_size))
                self.end_headers()
                shutil.copyfileobj(f, self.wfile)

        def _page(self, file: Path) -> None:
            data = file.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", KINDS_OF_FILE[file.suffix])
            self.send_header("Content-Length", str(len(data)))
            # scripts: files from here and the page's own blocks, named by their hash, so nothing slipped into the page can run
            own = " ".join(f"'sha256-{base64.b64encode(hashlib.sha256(s).digest()).decode()}'" for s in re.findall(rb"<script(?: type=.\w+.)?>(.*?)</script>", data.replace(b"\r\n", b"\n"), re.S)
                           ) if file.suffix == ".html" else ""
            self.send_header("Content-Security-Policy", f"default-src 'none'; script-src 'self' {own}; "
                             "style-src 'self' 'unsafe-inline'; connect-src 'self'; font-src 'self'; img-src 'self' data:; "
                             "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.end_headers()
            self.wfile.write(data)

        def _token(self) -> str:
            h = self.headers.get("Authorization", "")
            return h[7:] if h.startswith("Bearer ") else ""

        def _admin(self) -> bool:
            return admin_token is not None and hmac.compare_digest(self._token().encode(), admin_token.encode())

        def _body(self, limit: int = MAX_BODY) -> dict:
            n = int(self.headers.get("Content-Length", "0"))
            if n < 0:           # read(-1) would take in whatever comes, without an end
                raise CentralError("bad Content-Length")
            if n > limit:
                raise CentralError("body too large")
            try:
                obj = json.loads(self.rfile.read(n) or b"{}")
            except (json.JSONDecodeError, RecursionError) as e:
                raise CentralError("body must be JSON") from e
            if not isinstance(obj, dict):
                raise CentralError("body must be a JSON object")
            return obj

        def _too_many(self, who) -> tuple | None:
            """The answer for a person, a device or an address that sent more than its share. This computer has no limit: a proxy in
            front speaks for everybody from here, so it has to count itself."""
            wait = 0 if str(who).startswith("127.") else central.quota.wait(who)
            if not wait:
                return None
            left = min(int(self.headers.get("Content-Length", "0")), MAX_UPLOAD)
            while left > 0 and (part := self.rfile.read(min(left, 1 << 16))):       # read what was sent, so the client gets this answer and not a reset
                left -= len(part)
            return 429, {"error": f"Too many requests in a short time. Try again in {wait} second{'s' * (wait != 1)}.", "wait": wait}

        @staticmethod
        def _found(b: dict) -> str | bytes:
            return base64.b64decode(b["content_b64"]) if "content_b64" in b else str(b.get("text", ""))

        def _route(self, method: str):
            u = urlsplit(self.path)
            parts, qs = [unquote(p) for p in u.path.split("/") if p], parse_qs(u.query)       # an ID may hold a space or a slash
            if parts[:1] == ["hand-in"]:
                return handin.route(central, not public and self._admin(), method, parts[1:], self._token(), self._body, lambda: self._body(MAX_UPLOAD))
            if public:
                return 404, {"error": "not found"}
            token, admin = self._token(), self._admin()
            dev = central.device_for_token(token) if token and not admin else None
            user = central.user_for_token(token) if token and not admin and not dev else None
            if not admin and (busy := self._too_many(("device", dev[0]) if dev else ("person", user) if user else self.client_address[0])):
                return busy
            # open routes: witnesses are checked by signature
            if method == "GET" and parts == ["log"]:
                return {"size": central.log.size, "root": central.log.root().hex()}
            if method == "GET" and parts == ["log", "key"]:
                s = central.log_signer
                return {"alg": s.alg, "public_key": s.public_key().hex()}
            if method == "GET" and parts == ["health"]:
                central.db.q("SELECT 1")            # a database that is gone answers with 503
                return {"ok": True}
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
            if method == "GET" and parts == ["log", "proof"]:
                index, size = int(qs["index"][0]), int(qs["size"][0])
                if not 0 <= index < size <= central.log.size:
                    raise CentralError("bad range")
                return {"proof": [p.hex() for p in central.log.inclusion_proof(index, size)]}
            if method == "POST" and parts == ["log", "cosign"]:
                b = self._body()
                central.add_cosignature(int(b["tree_size"]), cosig_from(b["cosignature"]), b.get("seen"))
                return {"accepted": True}
            if method == "POST" and parts == ["verify"]:
                r = self._body().get("receipt")
                if not isinstance(r, dict):
                    raise CentralError("receipt must be a JSON object")
                return {"checks": central.verify_receipt(receipt_from(r), k)}
            if method == "POST" and parts == ["login"]:
                b = self._body()
                if "code" in b:
                    return by_link(str(b["code"]))
                return mail.login(central, str(b.get("address", "")), str(b.get("password", "")))
            if method == "GET" and parts == ["whoami"] and (admin or dev or user):
                return {"kind": "admin" if admin else "device" if dev else "soc" if central.is_soc(user) else "person"}
            if dev or user:
                me = (dev[1], dev[0]) if dev else (user, None)
                if method == "GET" and parts == ["notice"]:
                    return central.notice(*me)
                if method == "POST" and parts == ["notice", "answer"]:
                    b = self._body()
                    return {"log_index": central.answer_notice(*me, str(b.get("version", "")), str(b.get("answer", "")))}
                if user and method == "POST" and parts == ["logout"]:
                    mail.logout(central, self._token())
                    return {"signed_out": True}
                if method == "GET" and parts == ["me", "data"]:
                    return central.my_data(me[0])
                if method == "POST" and parts == ["me", "requests"]:
                    b = self._body()
                    return {"log_index": central.privacy_request(me[0], str(b.get("kind", "")), str(b.get("text", "")))}
                if dev and method == "GET" and parts[:1] == ["update"] and len(parts) < 3:      # says nothing about a person
                    newest = central.updates
                    if len(parts) == 1:
                        return {"update": newest.look() if newest else None}
                    return (newest.file(parts[1]) if newest else None) or (404, {"error": "no such update"})
                if not central.notice_ok(*me):
                    self._body(MAX_UPLOAD)   # read what was sent, so the client gets this answer and not a reset
                    return 403, {"error": "read and answer the privacy notice first", "needs_notice": True}
            if (dev or user) and parts[:1] == ["mail"]:
                return mail.route(central, *me, method, parts[1:], qs, lambda: self._body(MAX_UPLOAD))
            if user and method == "POST" and parts == ["me", "password"]:
                b = self._body()
                mail.set_password(central, user, str(b.get("new", "")), str(b.get("old", "")), self._token())
                return {"saved": True}
            if parts[:1] == ["forensics"]:
                if not admin and not (user and central.is_soc(user)):
                    return (403 if user or dev else 401), {"error": "administrator and SOC team only"}
                return workspaces.route(central, k, None if admin else user, method, parts[1:], qs, self._body)
            if parts[:1] == ["web"]:
                if not admin and not (user and central.is_soc(user)):
                    return (403 if user or dev else 401), {"error": "administrator and SOC team only"}
                return webwatch.route(central, admin, None if admin else user, method, parts[1:], self._body, k)
            if user and parts and parts[0] == "soc":
                if not central.is_soc(user):
                    return 403, {"error": "SOC team only"}
                if method == "GET" and parts == ["soc", "alerts"]:
                    return central.soc_alerts(user, int(qs.get("since", ["-1"])[0]), int(qs["before"][0]) if "before" in qs else None)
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
            person = user or (dev[1] if dev else None)      # the desktop app opens documents for the person it was enrolled for
            if (person or admin) and parts[:1] == ["key-requests"]:
                return keyrequests.route(central, k, None if admin else person, method, parts[1:], self._body)
            if parts[:1] == ["sealed"]:
                return sealed.route(central, admin, method, parts[1:], lambda: self._body(MAX_UPLOAD if admin else 1 << 16))
            if parts[:1] == ["personal"] and (user or admin or parts[1:] == ["witness"] or dev and parts[2:] == ["ask"]):
                return personal.route(central, admin, bool(user and central.is_soc(user)), person, method, parts[1:],
                                      lambda: self._body(MAX_UPLOAD if parts[-1] == "compare" else 1 << 20), self._found)
            if (user or admin) and parts[:1] == ["connections"]:
                return connect.route(central, None if admin else user, method, parts[1:], self._body)
            if person and method == "GET" and parts == ["me", "keys"]:
                return [{"key_id": i, "alg": a, "kem_alg": ka, "delivery_key_id": key_id(ka, bytes(kk)).hex(), "added_at": at} for i, a, ka, kk, at in
                        central.db.q("SELECT key_id, alg, kem_alg, kem_key, added_at FROM recipient_keys WHERE account_id=? ORDER BY added_at", (person,))]
            if person and method == "GET" and parts == ["files"]:
                return central.files_for(person)
            if person and method == "GET" and len(parts) == 3 and parts[::2] == ["files", "view"]:
                return central.view_page(person, parts[1], str(qs.get("session", [secrets.token_hex(8)])[0])[:80], int(qs.get("page", ["1"])[0]), int(qs.get("width", ["0"])[0]))
            if user and method == "GET" and len(parts) == 2 and parts[0] == "files":
                r, name, content = central.fetch_file(user, parts[1], qs.get("session", [secrets.token_hex(8)])[0])
                return {"filename": name, "content_b64": base64.b64encode(content).decode(),
                        "receipt": receipt_json(r),
                        "mark": "test-only, not evidence" if central.marks(content) else None}
            if person and method == "POST" and parts == ["me", "keys"]:
                b = self._body()
                return {"key_id": central.enrol_keys(person, str(b["alg"]), bytes.fromhex(b["public_key"]), str(b["kem_alg"]),
                                                     bytes.fromhex(b["kem_key"]), bytes.fromhex(b["signature"]))}
            if person and method == "POST" and len(parts) == 2 and parts[0] == "files":
                b = self._body()
                r, name, package = central.fetch_signed(person, parts[1], str(b["session_id"]), int(b["issued_at"]), ack_from(b["ack"]))
                return {"filename": name, "receipt": receipt_json(r), "sealed": package}
            if (user or dev or admin) and method == "POST" and parts == ["findings", "reported"]:
                b = self._body(MAX_UPLOAD)
                found = self._found(b)
                hits, why = central.reported_copy(dev[1] if dev else user, found.encode() if isinstance(found, str) else found,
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
            if method == "GET" and parts == ["mail-domain"]:
                return {"domain": mail.domain(central)}
            if parts[:1] == ["groups"] or (parts[:1] == ["documents"] and parts[2:3] == ["access"]):
                return sharing.route(central, method, parts, self._body)
            if method == "GET" and parts == ["documents"]:
                return central.documents()
            if method == "GET" and parts == ["devices"]:
                return central.devices()
            if method == "GET" and parts == ["privacy", "policy"]:
                p = central.policy()
                return {"policy": p, "warnings": central.warnings(p) if p else [], "notice": privacy.notice(p) if p else None}
            if method == "GET" and parts == ["evidence"]:
                return evidence.status(central) | {"outside": pins.report(central)}
            if method == "GET" and parts == ["ops"]:
                return central.times.show() | {"backups": central.backups | {"allowed": bool((central.policy() or {}).get("backups")), "keep": ops.KEEP, "postgresql": central.db.pg}}
            if method == "GET" and parts == ["updates"]:
                return central.updates.state() if central.updates else {"on": False}
            if method == "GET" and parts == ["chain"]:
                return central.chain(k, int(qs.get("last", ["400"])[0]))
            if method == "GET" and parts == ["privacy", "requests"]:
                return central.privacy_requests()
            upload = parts in (["documents"], ["identify"], ["evidence", "policy"])
            b = self._body(MAX_UPLOAD if upload else MAX_BODY) if method == "POST" else {}
            if method == "POST" and parts == ["accounts"]:
                return {"account_id": central.create_account(str(b.get("name", "")), str(b.get("role", "")), str(b.get("address", "")))}
            if method == "POST" and len(parts) == 3 and parts[0] == "accounts" and parts[2] == "address":
                return {"address": mail.set_address(central, int(parts[1]), str(b.get("address", "")))}
            if method == "POST" and parts == ["mail-domain"]:
                return {"domain": mail.set_domain(central, str(b.get("domain", "")))}
            if method == "POST" and parts == ["devices"]:
                did, tok = central.enrol_device(int(b.get("account_id", 0)), str(b.get("label", "")))
                code = central.enrolment_code(did, tok)
                if not code:
                    return {"device_id": did, "token": tok}
                code = "leaktrace:" + code
                rows = ["".join("1" if x else "0" for x in row) for row in segno.make(code, error="l").matrix]
                return {"device_id": did, "token": tok, "code": code, "qr": rows}
            if method == "POST" and parts == ["evidence", "policy"]:
                return evidence.configure(central, b["dates"], b.get("cbom"), b.get("nist") is True, str(b.get("otherwise", "")))
            if method == "POST" and parts == ["evidence", "renew"]:
                return evidence.renew(central, int(b["margin_days"]))
            if method == "POST" and parts == ["privacy", "policy"]:
                return {"warnings": central.set_policy(b)}
            if method == "POST" and len(parts) == 3 and parts[:2] == ["privacy", "requests"]:
                return {"log_index": central.reply_request(int(parts[2]), str(b.get("reply", "")))}
            if method == "POST" and len(parts) == 3 and parts[0] == "accounts" and parts[2] == "erase":
                return central.erase_account(int(parts[1]), b.get("now") is True)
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
            started, self.said, self.number = time.perf_counter(), 200, secrets.token_hex(6)
            try:
                self._answer(method)
            finally:
                central.times.add(method, self.path, self.said, time.perf_counter() - started, self.number)

        def _answer(self, method: str) -> None:
            try:
                out = self._route(method)
            except DatabaseGone as e:
                return self._send(503, {"error": str(e)})
            except PermissionError as e:
                return self._send(403, {"error": str(e)})
            except (CentralError, ValueError, KeyError, TypeError) as e:
                return self._send(400, {"error": str(e)})
            except Exception:       # a fault of the server: say so, and leave the details in its own window
                traceback.print_exc()
                return self._send(500, {"error": "the server had a fault; its window says more", "request": self.number})
            if isinstance(out, Path):
                return self._file(out)
            if isinstance(out, tuple):
                return self._send(*out)
            self._send(200, out)

        def do_GET(self):
            page = (HAND_IN if public else PAGES).get(urlsplit(self.path).path)
            if page and (public or admin_token is not None):
                return self._page(page)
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
    c, at = witness.cosign(sth, proof), int(time.time())
    return http("POST", "/log/cosign", {"tree_size": sth.tree_size, "cosignature": cosig_json(c), "seen": {"at": at, "signature": witness.seen(sth, at).hex()}})


def central_from_folder(db: str, keys: Path) -> Central:
    """The server object with its signing and master keys from a key folder."""
    from .pqcore import MLDSASigner, SLHDSASigner
    marked = keys / "records-sealed"        # outside the database: otherwise somebody could make it look like an old one and get everything accepted
    central = Central(db, sealed_before=marked.exists(), distributor=MLDSASigner(seed=_seed(keys, "distributor")),
                      log_signer=MLDSASigner(seed=_seed(keys, "log")),
                      testmark_key=os.environ.get("LEAKTRACE_TESTMARK_KEY", "").encode() or None,
                      master_key=_seed(keys, "master"),
                      renewer=SLHDSASigner(seeds=(_seed(keys, "renewal-1"), _seed(keys, "renewal-2"), _seed(keys, "renewal-3"))))
    marked.touch()
    central.alert = alerts.from_env(os.environ)
    central.stores = pins.from_env(os.environ)
    central.web_key = os.environ.get("LEAKTRACE_FIRECRAWL_KEY", "").strip()
    connect.from_env(central, os.environ)
    if share := os.environ.get("LEAKTRACE_REQUESTS_PER_MINUTE", "").strip():
        if not share.isdecimal():
            raise ValueError("LEAKTRACE_REQUESTS_PER_MINUTE must be a whole number; 0 switches the limit off")
        central.quota = ops.Quota(int(share))
    central.hand_in_url = os.environ.get("LEAKTRACE_HAND_IN_URL", "").strip()
    if central.hand_in_url and not central.hand_in_url.startswith(("https://", "http://127.0.0.1", "http://localhost")):
        raise ValueError("LEAKTRACE_HAND_IN_URL must start with https://, because people send files to it")
    if os.environ.get("LEAKTRACE_UPDATES", "").strip().lower() not in ("off", "no", "0"):
        central.updates = update.Relay(keys.absolute().parent / "leaktrace-updates")
    host = urlsplit(db).hostname if central.db.pg else None
    if host and host not in ("localhost", "127.0.0.1", "::1"):
        central.services.append(("Neon" if host.endswith(".neon.tech") else host) + " (stores the whole database)")
    if os.environ.get("LEAKTRACE_RESEND_KEY"):
        central.services.append("Resend (sends the alert mails)")
    return central


def keep_to_times(central: Central, every: float = 86400) -> None:
    """Erase what is past its keeping time now and once a day, pin the log outside once an hour, and look at
    the public pages and connected accounts that are due."""
    records.keep(central)
    pins.keep(central)
    webwatch.keep(central)
    takedown.keep(central)
    connect.keep(central)
    handin.keep(central)
    threading.Thread(target=evidence.own_inventory, daemon=True).start()       # ready before the first look at it

    def loop():
        while True:
            try:
                central.purge()
            except Exception as e:      # say so and try again tomorrow: this must never end quietly
                print(f"erasing data past its keeping time failed: {e!r}", file=sys.stderr)
            time.sleep(every)
    threading.Thread(target=loop, daemon=True).start()


def main(argv: list[str] | None = None) -> None:
    import argparse

    ap = argparse.ArgumentParser(description="LeakTrace central server")
    ap.add_argument("--db", default=os.environ.get("LEAKTRACE_DB") or "leaktrace.db",
                    help="SQLite file or postgresql:// URL; better in LEAKTRACE_DB, because other programs can read arguments")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8750)
    ap.add_argument("--k", type=int, default=1, help="witness cosignatures the gate needs")
    ap.add_argument("--keys", default="leaktrace-keys", help="folder for the signing-key seeds (created 0700)")
    ap.add_argument("--public-url", action="append", default=[],
                    help="https address of this server for devices, behind a proxy with a certificate")
    a = ap.parse_args(argv)
    token = os.environ.get("LEAKTRACE_ADMIN_TOKEN", "")
    central = central_from_folder(a.db, Path(a.keys))
    central.device_urls = a.public_url
    srv = make_server(central, token, a.host, a.port, a.k)
    central.console_url = central.console_url or f"http://127.0.0.1:{srv.server_address[1]}"
    keep_to_times(central)
    ops.keep(central, a.db, Path(a.keys))
    print(f"LeakTrace central on http://{a.host}:{srv.server_address[1]} (db {db_name(a.db)})")
    srv.serve_forever()


if __name__ == "__main__":
    main()
