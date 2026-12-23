"""LeakTrace's own mail: every person gets an address, and files travel inside the server.

An address (asha.rao@leaktrace.internal) works only between the people of one LeakTrace server.
Nothing goes out to the internet and nothing comes in from it, so a file sent this way never
lies at a mail company. `.internal` is a name ending that is reserved for private use.

What makes it more than a mailbox:
- before a message is delivered, its text and every file, also inside zips and attached mails,
  are compared with the protected documents. If somebody it is addressed to may not open one of
  them, nothing is delivered and the try is on record;
- saving a file that holds a protected document gives the same signed receipt as opening the
  document itself, so a later leak investigation knows who got a copy by mail;
- who sent what to whom, with the hash of each file, is in the tamper-evident log.

Messages and files are encrypted in the database, each with a key of its own under the server's
master key. That is not end-to-end encryption: the server has to read a file to compare it, and
whoever runs the server computer could read the mail too. The privacy notice says so. A sealed
message (sealed.py) is the other choice: the server cannot read it, and so cannot compare it. In the
program nobody but the sender and the people addressed can open a message, not even the
administrator or the security team.

A file that cannot be read (a photo without OCR, a password-protected file) is delivered with a
note saying that it was not checked. A short quotation inside a long text of one's own is not
recognised either (leakwatch.Index.match).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import itertools
import json
import re
import secrets
import threading
import time
import unicodedata

from . import central as _central          # the two modules import each other; used at call time only
from . import keyrequests, sealed, sharing
from .device import safe_name

DOMAIN = "leaktrace.internal"
MAX_TO, MAX_FILES, MAX_TEXT, PAGE = 50, 20, 100_000, 100
QUOTA = 1 << 30                 # bytes of files one person may have lying in other people's mail
SIGNED_IN = 12 * 3600           # seconds until a sign-in with a password ends
MIN_PASSWORD = 15
_LOCAL = re.compile(r"[a-z0-9](?:[a-z0-9._-]{0,62}[a-z0-9])?")
_NAME = re.compile(r"(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z0-9]")
_ONE = threading.Lock()         # one password check at a time: each takes 32 MB of memory on purpose


# --- addresses ---
def domain(c) -> str:
    row = c.db.q("SELECT value FROM settings WHERE name='mail_domain'")
    return row[0][0] if row else DOMAIN


def set_domain(c, name: str) -> str:
    name = name.strip().lower().lstrip("@")
    if not _NAME.fullmatch(name):
        raise ValueError("that is not a name such as company.internal")

    def go():
        c.db.q("DELETE FROM settings WHERE name='mail_domain'")
        c.db.q("INSERT INTO settings VALUES ('mail_domain', ?)", (name,))
        c._event("mail.domain", {"domain": name})
    c._tx(go)
    return name


def _free(c, name: str) -> str:
    """An unused address made from a person's name: Asha Rao -> asha.rao, the next one asha.rao2."""
    plain = unicodedata.normalize("NFKD", name).encode("ascii", "ignore").decode().lower()
    base = re.sub(r"[^a-z0-9]+", ".", plain).strip(".")[:50].strip(".") or "person"
    taken = {a for (a,) in c.db.q("SELECT address FROM mailboxes")}
    return next(x for x in itertools.chain([base], (f"{base}{n}" for n in itertools.count(2))) if x not in taken)


def give(c, account_id: int, name: str, wanted: str = "") -> str:
    """The first address of a new person; runs inside the caller's transaction."""
    local = _local(c, wanted) if wanted.strip() else _free(c, name)
    if c.db.q("SELECT 1 FROM mailboxes WHERE address=?", (local,)):
        raise ValueError(f"somebody already has the address {local}@{domain(c)}")
    c.db.q("INSERT INTO mailboxes(account_id, address) VALUES (?,?)", (account_id, local))
    return local


def give_missing(c) -> None:
    """People added before LeakTrace had mail get their address when the server starts."""
    sql = ("SELECT a.id, a.name FROM accounts a LEFT JOIN mailboxes m ON m.account_id = a.id "
           "WHERE m.account_id IS NULL ORDER BY a.id")
    if any(n != f"erased {i}" for i, n in c.db.q(sql)):
        c._tx(lambda: [c._event("account.address", {"address": give(c, i, n)}, account_id=i)
                       for i, n in c.db.q(sql) if n != f"erased {i}"])


def _local(c, address: str) -> str:
    """The part before the @ of an address on this server."""
    local, at, rest = address.strip().lower().partition("@")
    if at and rest != domain(c):
        raise ValueError(f"{address.strip()[:200]} is not an address of this LeakTrace. Its mail stays inside: addresses end in @{domain(c)}")
    if not _LOCAL.fullmatch(local):
        raise ValueError("an address has letters a to z, digits, dots, - and _ before the @")
    return local


def set_address(c, account_id: int, address: str) -> str:
    local = _local(c, address)

    def go():
        if not c.db.q("SELECT 1 FROM mailboxes WHERE account_id=?", (account_id,)):
            raise ValueError("no such person")
        if c.db.q("SELECT 1 FROM mailboxes WHERE address=? AND account_id<>?", (local, account_id)):
            raise ValueError(f"somebody already has the address {local}@{domain(c)}")
        c.db.q("UPDATE mailboxes SET address=? WHERE account_id=?", (local, account_id))
        c._event("account.address", {"address": local}, account_id=account_id)
    c._tx(go)
    return f"{local}@{domain(c)}"


def addresses(c) -> dict[int, str]:
    end = domain(c)
    return {i: f"{a}@{end}" for i, a in c.db.q("SELECT account_id, address FROM mailboxes")}


def people(c) -> list[dict]:
    """The address book: everybody with an address."""
    end = domain(c)
    return [{"name": n, "address": f"{a}@{end}"} for n, a in c.db.q(
        "SELECT a.name, m.address FROM mailboxes m JOIN accounts a ON a.id = m.account_id ORDER BY a.name")]


def keys_of(c, to: list[str]) -> list[dict]:
    """The public keys people have enrolled, for sealing a message to them."""
    out, end = [], domain(c)
    for local in dict.fromkeys(_local(c, x) for x in to if x.strip()):
        row = c.db.q("SELECT m.account_id, a.name FROM mailboxes m JOIN accounts a ON a.id = m.account_id WHERE m.address=?", (local,))
        if not row:
            raise ValueError(f"nobody here has the address {local}@{end}")
        out.append({"name": row[0][1], "address": f"{local}@{end}", "keys": [
            {"key_id": k, "alg": alg, "public_key": bytes(p).hex(), "kem_alg": kem_alg, "kem_key": bytes(kem).hex()} for k, alg, p, kem_alg, kem in
            c.db.q("SELECT key_id, alg, public_key, kem_alg, kem_key FROM recipient_keys WHERE account_id=? ORDER BY added_at, key_id", (row[0][0],))]})
    return out


# --- signing in with the address ---
def _hash(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(unicodedata.normalize("NFKC", password).encode(), salt=salt, n=1 << 15, r=8, p=3, maxmem=64 << 20, dklen=32)


def _fits(password: str, stored: str) -> bool:
    salt, _, want = (stored or "00$").partition("$")       # an unknown address takes as long as a known one
    return hmac.compare_digest(_hash(password, bytes.fromhex(salt)), bytes.fromhex(want))


def set_password(c, account_id: int, new: str, old: str = "", token: str = "") -> None:
    """Choose a password. Somebody who signed in with the old one has to give it again; a sign-in
    token from the administrator is enough, so a forgotten password can be replaced."""
    row = c.db.q("SELECT address, password FROM mailboxes WHERE account_id=?", (account_id,))
    if not row:
        raise ValueError("you have no address yet")
    local, stored = row[0]
    if len(new) < MIN_PASSWORD:
        raise ValueError(f"take at least {MIN_PASSWORD} characters; four or five unrelated words are good")
    if len(new) > 256 or len(set(new)) < 6 or local in new.lower():
        raise ValueError("take another password: not your address, and not the same few characters again")
    with _ONE:
        if stored and c.db.q("SELECT 1 FROM logins WHERE token_hash=?", (_central._token_hash(token),)) and not _fits(old, stored):
            raise PermissionError("your old password is wrong")
        salt = secrets.token_bytes(16)
        hashed = f"{salt.hex()}${_hash(new, salt).hex()}"

    def go():
        c.db.q("UPDATE mailboxes SET password=? WHERE account_id=?", (hashed, account_id))
        c.db.q("DELETE FROM logins WHERE account_id=? AND token_hash<>?", (account_id, _central._token_hash(token)))
        c._event("user.password_set", {}, account_id=account_id)
    c._tx(go)


def login(c, address: str, password: str) -> dict:
    """Address and password for a token that ends by itself. Wrong tries make the next one wait."""
    try:
        local = _local(c, address)
    except ValueError:
        local = ""
    with _ONE:
        now = c.clock()
        tries, until = c.tries.get(local, (0, 0))
        if until > now:
            raise PermissionError(f"too many wrong tries; try again in {int(until - now) // 60 + 1} minutes")
        row = c.db.q("SELECT account_id, password FROM mailboxes WHERE address=? AND password<>''", (local,))
        if not _fits(password[:256], row[0][1] if row else ""):
            c.tries.pop(local, None)
            if len(c.tries) >= 10_000:
                c.tries.pop(next(iter(c.tries)))
            c.tries[local] = (tries + 1, now + min(60 * 2 ** (tries - 4), 900) if tries >= 4 else 0)
            raise PermissionError("the address or the password is wrong")
        c.tries.pop(local, None)
    token, ends = secrets.token_urlsafe(32), int(now) + SIGNED_IN
    c.db.q("INSERT INTO logins VALUES (?,?,?)", (_central._token_hash(token), row[0][0], ends))
    return {"token": token, "ends": ends}


def account_for(c, token: str) -> int | None:
    row = c.db.q("SELECT account_id FROM logins WHERE token_hash=? AND ends>?", (_central._token_hash(token), int(c.clock())))
    return row[0][0] if row else None


def logout(c, token: str) -> None:
    c.db.q("DELETE FROM logins WHERE token_hash=?", (_central._token_hash(token),))


def lock_out(c, account_id: int) -> None:
    """End every sign-in of a person; a new password needs a new token from the administrator."""
    c.db.q("DELETE FROM logins WHERE account_id=?", (account_id,))
    c.db.q("UPDATE mailboxes SET password='' WHERE account_id=?", (account_id,))


# --- messages ---
SEALED = ("This message is sealed: only you can open it, with your own keys. Open it in the console, or with: "
          "leaktrace mail --read NUMBER --keys FOLDER")


def _aad(mail: int, n: int | str) -> bytes:
    return f"leaktrace/mail/{mail}/{n}".encode()


def send(c, me: int, to: list[str], subject: str, text: str, files: list[tuple[str, bytes]], shut_mail: dict | None = None) -> int:
    """Check and deliver a message to everybody, or to nobody. Returns its number, which is its log entry.
    ``shut_mail``: a sealed message instead of subject, text and files."""
    if not c.master_key:
        raise ValueError("this server has no key to store files with")
    if not c.db.q("SELECT 1 FROM mailboxes WHERE account_id=?", (me,)):
        raise ValueError("you have no address yet")
    subject, ids = " ".join(subject.split())[:200], {}
    for local in dict.fromkeys(_local(c, x) for x in to if x.strip()):
        row = c.db.q("SELECT m.account_id, a.name FROM mailboxes m JOIN accounts a ON a.id = m.account_id WHERE m.address=?", (local,))
        if not row:
            raise ValueError(f"nobody here has the address {local}@{domain(c)}")
        ids[row[0][0]] = row[0][1]
    if not 1 <= len(ids) <= MAX_TO:
        raise ValueError(f"a message needs 1 to {MAX_TO} addresses")
    if len(files) > MAX_FILES or len(text) > MAX_TEXT:
        raise ValueError(f"a message carries at most {MAX_FILES} files and {MAX_TEXT} characters")
    envelope = None
    if shut_mail is not None:
        envelope, data = sealed.check_mail(c, me, ids, shut_mail)
        subject, text, files = "Sealed message", SEALED, [("sealed", data)]
    elif sealed.only(c):
        raise ValueError("this server delivers sealed messages only")
    if not text.strip() and not files:
        raise ValueError("write something or attach a file")
    lying = c.db.q("SELECT COALESCE(SUM(f.size), 0) FROM mail_files f JOIN mails m ON m.id = f.mail WHERE m.sender=?", (me,))[0][0]
    if int(lying) + sum(len(d) for _, d in files) > QUOTA:
        raise ValueError("your sent files take up the space you have; delete old messages from Sent first")

    end, refused, parts = time.monotonic() + 120, [], []
    for name, data in [("The message", text.encode()), *((safe_name(n), d) for n, d in files)]:
        best, why = c.compare(data, end) if data and not envelope else ({}, "sealed: the server cannot read it" if envelope else "")
        sha = hashlib.sha384(data).hexdigest()
        parts.append((name, data, sha, sorted(best), why))
        for doc, (close, _) in best.items():
            shut = [a for a in ids if not c._allowed(a, doc)]
            if shut:
                refused.append((name, doc, shut, {"sha384": sha, "containment": round(close, 3), "to": shut}))
    if refused:
        c._tx(lambda: [c._event("mail.blocked", detail, account_id=me, doc_id=doc) for _, doc, _, detail in refused])
        who = ", ".join(dict.fromkeys(ids[a] for _, _, shut, _ in refused for a in shut))
        what = ", ".join(dict.fromkeys(name for name, *_ in refused))
        raise PermissionError(f"Not sent. {what} contains a protected document that {who} may not open. "
                              "This is on record. If it should be allowed, ask your administrator.")
    body, attached = parts[0], parts[1:]

    def go():
        mail = c._event("mail.sent", {"to": len(ids), "files": [
            {"sha384": sha, "size": len(d), "doc_ids": docs} for _, d, sha, docs, _ in attached]} | ({"sealed": True} if envelope else {}), account_id=me)
        key = secrets.token_bytes(32)
        inner = {"subject": subject, "text": text, "doc_ids": body[3], "names": [n for n, *_ in attached]} | ({"sealed": envelope} if envelope else {})
        c.db.q("INSERT INTO mails(id, sender, at, wrapped_key, ciphertext) VALUES (?,?,?,?,?)",
               (mail, me, int(c.clock()), _central._seal(c.master_key, key, _aad(mail, "key")),
                _central._seal(key, json.dumps(inner).encode(), _aad(mail, "text"))))
        for n, (_, data, sha, docs, why) in enumerate(attached):
            c.db.q("INSERT INTO mail_files VALUES (?,?,?,?,?,?,?)",
                   (mail, n, len(data), sha, json.dumps(docs), why, _central._seal(key, data, _aad(mail, n))))
        for a in ids:
            c.db.q("INSERT INTO mail_to(mail, account_id) VALUES (?,?)", (mail, a))
            c._event("mail.received", {"mail": mail}, account_id=a)
        return mail
    return c._tx(go)


def _row(c, me: int, mail: int) -> tuple[tuple, bool, bytes]:
    """(sender, at, ciphertext), whether it is in this person's inbox, and the message key. Others get "no such message"."""
    row = c.db.q("SELECT sender, at, ciphertext, wrapped_key, in_sent FROM mails WHERE id=?", (mail,))
    got = bool(c.db.q("SELECT 1 FROM mail_to WHERE mail=? AND account_id=? AND gone=0", (mail, me)))
    if not row or not (got or (row[0][0] == me and row[0][4])):
        raise ValueError("no such message")
    return row[0][:3], got, _central._open(c.master_key, bytes(row[0][3]), _aad(mail, "key"))


def _message(c, me: int, mail: int) -> dict:
    (sender, at, sealed), got, key = _row(c, me, mail)
    inner, where = json.loads(_central._open(key, bytes(sealed), _aad(mail, "text"))), addresses(c)
    names = dict(c.db.q("SELECT id, name FROM accounts WHERE id=? OR id IN (SELECT account_id FROM mail_to WHERE mail=?)", (sender, mail)))
    person = lambda a: {"name": names[a], "address": where.get(a, "")}
    files = c.db.q("SELECT n, size, sha384, doc_ids, note FROM mail_files WHERE mail=? ORDER BY n", (mail,))
    read = c.db.q("SELECT read_at FROM mail_to WHERE mail=? AND account_id=? AND gone=0", (mail, me))
    p = c.policy()
    return {"id": mail, "at": at, "from": person(sender), "subject": inner["subject"], "text": inner["text"],
            "to": [person(a) for (a,) in c.db.q("SELECT account_id FROM mail_to WHERE mail=? ORDER BY account_id", (mail,))],
            "files": [{"n": n, "name": inner["names"][n], "size": size, "sha384": sha, "protected": docs != "[]", "note": note}
                      for n, size, sha, docs, note in files if not inner.get("sealed")],
            "unread": got and read[0][0] is None, "deleted_on": at + 86400 * p["keep_days"] if p else None,
            "doc_ids": inner["doc_ids"], "sealed": inner.get("sealed")}


def box(c, me: int, which: str = "inbox", before: int | None = None) -> list[dict]:
    """The newest messages, or the ones before message number `before`; without their text."""
    if which not in ("inbox", "sent"):
        raise ValueError("box must be inbox or sent")
    sql = ("SELECT mail FROM mail_to WHERE account_id=? AND gone=0 AND mail<? ORDER BY mail DESC" if which == "inbox"
           else "SELECT id FROM mails WHERE sender=? AND in_sent=1 AND id<? ORDER BY id DESC")
    out = [_message(c, me, m) for (m,) in c.db.q(f"{sql} LIMIT {PAGE}", (me, c.log.size if before is None else before))]
    return [{k: v for k, v in m.items() if k not in ("text", "doc_ids")} | {"sealed": bool(m["sealed"])} for m in out]


def unread(c, me: int) -> int:
    return c.db.q("SELECT COUNT(*) FROM mail_to WHERE account_id=? AND gone=0 AND read_at IS NULL", (me,))[0][0]


def _receive(c, me: int, mail: int, docs: list[str], what: str) -> list[dict]:
    """Signed receipts for the protected documents in something this person now gets; access is
    checked again, because it can have ended since the message was sent."""
    for doc in docs:
        if why := sharing.refusal(c, me, doc):
            c._tx(lambda: c._event("access.denied", {"mail": mail, "why": why}, account_id=me, doc_id=doc))
            raise PermissionError("you may no longer open the protected document in this message")
        if keyrequests.only_way(c):
            raise PermissionError(f"this holds the protected document {doc}, which is given out only after the witnesses signed: "
                                  "use Key requests in the console")
    return [_central.receipt_json(c.record_release(doc, me, f"mail-{mail}-{what}-{secrets.token_hex(8)}")) for doc in docs]


def _with_content(c, me: int, m: dict) -> dict:
    """A sealed message with what only the person's own program can open."""
    if m["sealed"]:
        _, _, key = _row(c, me, m["id"])
        data = c.db.q("SELECT ciphertext FROM mail_files WHERE mail=? AND n=0", (m["id"],))[0][0]
        m["sealed"]["content_b64"] = base64.b64encode(_central._open(key, bytes(data), _aad(m["id"], 0))).decode()
    return m


def read(c, me: int, mail: int) -> dict:
    m = _message(c, me, mail)
    docs = m.pop("doc_ids")
    if m["unread"]:
        _receive(c, me, mail, docs, "text")
        c.db.q("UPDATE mail_to SET read_at=? WHERE mail=? AND account_id=?", (int(c.clock()), mail, me))
    return _with_content(c, me, m)


def file(c, me: int, device: int | None, mail: int, n: int) -> dict:
    (_, _, sealed), _, key = _row(c, me, mail)
    row = c.db.q("SELECT sha384, doc_ids, ciphertext FROM mail_files WHERE mail=? AND n=?", (mail, n))
    if not row:
        raise ValueError("no such file")
    sha, docs = row[0][0], json.loads(row[0][1])
    receipts = _receive(c, me, mail, docs, str(n))
    if not docs:
        c._tx(lambda: c._event("mail.file_saved", {"mail": mail, "sha384": sha}, account_id=me, device_id=device))
    return {"filename": json.loads(_central._open(key, bytes(sealed), _aad(mail, "text")))["names"][n],
            "content_b64": base64.b64encode(_central._open(key, bytes(row[0][2]), _aad(mail, n))).decode(), "receipts": receipts}


def _drop(c, mails: list[int]) -> None:
    for m in mails:
        for table, column in (("mail_files", "mail"), ("mail_to", "mail"), ("mails", "id")):
            c.db.q(f"DELETE FROM {table} WHERE {column}=?", (m,))


def _drop_unowned(c) -> None:
    _drop(c, [m for (m,) in c.db.q("SELECT id FROM mails m WHERE in_sent=0 AND NOT EXISTS "
                                   "(SELECT 1 FROM mail_to t WHERE t.mail = m.id AND t.gone=0)")])


def delete(c, me: int, mail: int) -> None:
    """Out of this person's mail; gone from the server when nobody has it any more."""
    _row(c, me, mail)

    def go():
        c.db.q("UPDATE mail_to SET gone=1 WHERE mail=? AND account_id=?", (mail, me))
        c.db.q("UPDATE mails SET in_sent=0 WHERE id=? AND sender=?", (mail, me))
        _drop_unowned(c)
    c._tx(go)


# --- keeping times, erasure, a person's own copy (called by central.py inside its transactions) ---
def expire(c, keep_days: int) -> None:
    now = int(c.clock())
    c.db.q("DELETE FROM logins WHERE ends<=?", (now,))
    _drop(c, [m for (m,) in c.db.q("SELECT id FROM mails WHERE at<=?", (now - 86400 * keep_days,))])


def forget(c, account_id: int, now: bool) -> None:
    """Erase a person's address and mailbox. What they sent stays with those who got it until its time is over, or goes too with `now`."""
    c.db.q("DELETE FROM logins WHERE account_id=?", (account_id,))
    c.db.q("DELETE FROM mailboxes WHERE account_id=?", (account_id,))
    c.db.q("DELETE FROM mail_to WHERE account_id=?", (account_id,))
    c.db.q("UPDATE mails SET in_sent=0 WHERE sender=?", (account_id,))
    if now:
        _drop(c, [m for (m,) in c.db.q("SELECT id FROM mails WHERE sender=?", (account_id,))])
    _drop_unowned(c)


def mine(c, me: int) -> dict:
    ids = [m for (m,) in c.db.q("SELECT mail FROM mail_to WHERE account_id=? AND gone=0 UNION "
                                "SELECT id FROM mails WHERE sender=? AND in_sent=1 ORDER BY 1", (me, me))]
    return {"address": addresses(c).get(me, ""), "messages": [_with_content(c, me, _message(c, me, m)) for m in ids]}


# --- the HTTP routes under /mail, for a person's token and for their devices ---
def route(c, me: int, device: int | None, method: str, parts: list[str], qs: dict, body):
    if method == "GET" and not parts:
        before = qs.get("before")
        return {"address": addresses(c).get(me, ""), "unread": unread(c, me),
                "messages": box(c, me, qs.get("box", ["inbox"])[0], int(before[0]) if before else None)}
    if method == "GET" and parts == ["unread"]:
        return {"unread": unread(c, me)}
    if method == "GET" and parts == ["people"]:
        return {"people": people(c), "sealed": sealed.allowed(c), "sealed_only": sealed.only(c)}
    if method == "GET" and parts == ["keys"]:
        return {"people": keys_of(c, qs.get("to", [""])[0].split(","))}
    if method == "POST" and not parts:
        b = body()
        if "sealed" in b:
            return {"id": send(c, me, [str(x) for x in b.get("to", [])], "", "", [], b["sealed"])}
        files = [(str(f["name"]), base64.b64decode(f["content_b64"], validate=True)) for f in b.get("files", [])]
        return {"id": send(c, me, [str(x) for x in b.get("to", [])], str(b.get("subject", "")), str(b.get("text", "")), files)}
    if method == "GET" and len(parts) == 1:
        return read(c, me, int(parts[0]))
    if method == "POST" and len(parts) == 2 and parts[1] == "delete":
        delete(c, me, int(parts[0]))
        return {"deleted": True}
    if method == "GET" and len(parts) == 3 and parts[1] == "files":
        return file(c, me, device, int(parts[0]), int(parts[2]))
    return 404, {"error": "not found"}
