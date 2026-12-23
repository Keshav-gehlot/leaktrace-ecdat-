"""Live work accounts: the mail a person sends and the Drive files they share, compared with the protected documents.

Off until the administrator switches it on in the privacy notice (`accounts` and `work_domains` in
privacy.py); that makes a new notice, which everybody is asked to read. After that each person decides
for themself whether to connect their own work account, and can disconnect it at any time.

What is looked at, and nothing else (docs/PRIVACY.md, docs/paper/LEGAL_NOTES.md section 2.1):

    mail    messages sent after the account was connected. First only who they go to; a message is opened
            only if it goes to somebody outside the work domains. Mail that was received is never opened.
    Drive   the list of files the person owns, with who can open them; a file is opened only if somebody
            outside the work domains, or anyone with the link, can open it.

A match is a log entry with the document, how much of it, a hash, the time and the domains outside.
The message or file itself is not kept. LeakTrace can read, never write or delete: Google gives it the
two read-only permissions, and a mailbox is opened with EXAMINE (RFC 3501).

    GET  /connections                   a person: their accounts and what they can connect; the administrator: everybody's
    POST /connections/google            {"parts": ["mail", "drive"]} -> {"url"}: where Google asks the person
    POST /connections/google/finish     {"code", "state"}, what Google sent the browser back with
    POST /connections/mailbox           {"address", "password"}: any other mail server, with an app password
    POST /connections/<id>/check        look now
    POST /connections/<id>/remove       the person or the administrator

Settings (services.txt, docs/SERVICES.md):

    LEAKTRACE_GOOGLE_CLIENT_ID, LEAKTRACE_GOOGLE_CLIENT_SECRET   an OAuth client of the organisation
    LEAKTRACE_CONSOLE_URL       address of the console as people type it, if it is not on this computer
    LEAKTRACE_IMAP_HOST         the organisation's mail server, for accounts that are not at Google
"""

from __future__ import annotations

import base64
import email
import email.policy
import email.utils
import hashlib
import json
import re
import secrets
import ssl
import sys
import threading
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from typing import Callable, Iterator, Mapping, Sequence
from urllib.parse import quote, urlencode, urlsplit

from . import webwatch
from .extract import Unreadable
from .leakwatch import Index

PARTS = ("mail", "drive")
SCOPES = {"mail": "https://www.googleapis.com/auth/gmail.readonly", "drive": "https://www.googleapis.com/auth/drive.readonly"}
SIGN_IN, TOKEN, REVOKE = "https://accounts.google.com/o/oauth2/v2/auth", "https://oauth2.googleapis.com/token", "https://oauth2.googleapis.com/revoke"
GMAIL, DRIVE = "https://gmail.googleapis.com/gmail/v1/users/me", "https://www.googleapis.com/drive/v3"
EVERY = 900             # seconds between two looks at one account
AT_ONCE = 200           # messages and files opened in one look; the rest waits for the next
ANSWER_WITHIN = 600     # seconds between the click and Google's answer
OVERLAP = 600           # Gmail is asked again for the last minutes, so that nothing falls between two looks
MAX_BYTES = webwatch.MAX_BYTES
STOPPED = "paused until you have answered the current privacy notice"
OFFICE = "application/vnd.openxmlformats-officedocument."
EXPORT = {"application/vnd.google-apps.document": OFFICE + "wordprocessingml.document",
          "application/vnd.google-apps.spreadsheet": OFFICE + "spreadsheetml.sheet",
          "application/vnd.google-apps.presentation": OFFICE + "presentationml.presentation"}
# whole domains that belong to nobody's organisation; one exact address there is allowed, for a test
PUBLIC_MAIL = frozenset("gmail.com googlemail.com outlook.com hotmail.com live.com msn.com yahoo.com yahoo.co.in yahoo.in ymail.com icloud.com "
                        "me.com mac.com aol.com proton.me protonmail.com pm.me gmx.com gmx.de gmx.net web.de mail.com rediffmail.com "
                        "zohomail.com zohomail.in yandex.com yandex.ru mail.ru qq.com 163.com fastmail.com tutanota.com tuta.com".split())
Web = Callable[[str, str, Mapping[str, str], "bytes | None", int], "tuple[int, bytes]"]


class Refused(ValueError):
    """This message or file cannot be read; go on with the next."""


class Later(Exception):
    """The service is away or asks for a pause: go on at the next look."""


class Ended(Exception):
    """The person or the service took the permission back."""


# --- whose accounts ---------------------------------------------------------------------
def domains(text: str) -> list[str]:
    """'example.org, asha@gmail.com' as a list; ValueError for what is neither, and for public mail services."""
    out = [d for d in re.split(r"[\s,;]+", text.lower()) if d]
    for d in out:
        host = d.rsplit("@", 1)[-1]
        if not re.fullmatch(r"([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z0-9]", host) or d.count("@") > 1 or d.startswith("@"):
            raise ValueError(f"'{d}' is neither a domain such as example.org nor an address")
        if d in PUBLIC_MAIL:
            raise ValueError(f"{d} is for private accounts. Name your organisation's own domain, or single test addresses")
    return list(dict.fromkeys(out))


def ours(address: str, work: Sequence[str]) -> bool:
    address = address.strip().lower()
    return address in work or address.rsplit("@", 1)[-1] in [d for d in work if "@" not in d]


def outside(addresses: Sequence[str], work: Sequence[str]) -> list[str]:
    """The domains, never the names, of people who are not in the organisation."""
    return sorted({a.lower().rsplit("@", 1)[-1][:255] for a in addresses if "@" in a and not a.endswith("@") and not ours(a, work)})


def recipients(headers: Sequence[str]) -> list[str]:
    """The addresses in To, Cc and Bcc. A header the parser gives up on (it then names nobody) is searched for them."""
    found = [a for _, a in email.utils.getaddresses(list(headers))]
    return [a for a in found if a] if all(found) else re.findall(r"[^\s<>,;:\"()]+@[A-Za-z0-9.-]+[A-Za-z0-9]", " ".join(headers))


def _switched_on(c) -> tuple[list[str], list[str]]:
    p = c.policy() or {}
    return list(p.get("accounts") or []), domains(p.get("work_domains") or "")


# --- the network ------------------------------------------------------------------------
class _Stay(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a):         # a token must not travel on to another address
        return None


def web(method: str, url: str, headers: Mapping[str, str], body: bytes | None = None, limit: int = MAX_BYTES) -> tuple[int, bytes]:
    req = urllib.request.Request(url, body, dict(headers), method=method)
    try:
        with urllib.request.build_opener(_Stay).open(req, timeout=60) as r:
            data = r.read(limit + 1)
            if len(data) > limit:
                raise Refused("larger than 24 MB")
            return r.status, data
    except urllib.error.HTTPError as e:
        return e.code, e.read(65536)
    except OSError as e:
        raise Later(f"{urlsplit(url).hostname} could not be reached") from e


def _form(web: Web, url: str, fields: Mapping[str, str]) -> tuple[int, dict]:
    status, data = web("POST", url, {"Content-Type": "application/x-www-form-urlencoded"}, urlencode(fields).encode(), 65536)
    try:
        got = json.loads(data or b"{}")
    except ValueError:
        got = {}
    return status, got if isinstance(got, dict) else {}


class Google:
    """One account at Google. The access token stays in memory and is asked for anew at each look."""

    def __init__(self, client: tuple[str, str], refresh: str, web: Web) -> None:
        self.client, self.refresh, self.web, self.access = client, refresh, web, ""

    def _sign_in(self) -> None:
        status, got = _form(self.web, TOKEN, {"grant_type": "refresh_token", "refresh_token": self.refresh,
                                              "client_id": self.client[0], "client_secret": self.client[1]})
        if got.get("error") == "invalid_grant":
            raise Ended("Google ended this connection. Connect the account again")
        if status != 200 or not got.get("access_token"):
            raise Later(f"Google did not give access (answer {status})")
        self.access = str(got["access_token"])

    def get(self, url: str, limit: int = MAX_BYTES) -> bytes | None:
        """The answer; None if the thing is not there any more."""
        for again in (True, False):
            if not self.access:
                self._sign_in()
            status, data = self.web("GET", url, {"Authorization": f"Bearer {self.access}"}, None, limit)
            if status == 200:
                return data
            if status == 401 and again:
                self.access = ""
                continue
            break
        reason = data[:4000].decode("utf-8", "replace")
        if status == 404:
            return None
        if status == 429 or status >= 500 or "ateLimitExceeded" in reason:
            raise Later("Google asks for a pause")
        if "insufficient" in reason.lower() or "accessNotConfigured" in reason or "SERVICE_DISABLED" in reason:
            raise Later("the Gmail or Drive interface is not switched on in the organisation's Google project, or its permission is missing")
        raise Refused(f"Google refused it (answer {status})")

    def json(self, url: str) -> dict:
        data = self.get(url)
        if data is None:
            raise Later("Google did not know the address")
        return json.loads(data)


# --- what is new, and what is in it -------------------------------------------------------
# Each source gives `news(state)`: pages of (new items, state to go on from), and
# `read(item, what)`: the bytes to compare (None: not to be opened, or gone) and what to write down about it.
Item = "tuple[str, dict]"


class GmailSent:
    kind, renews = "finding.mail", False

    def __init__(self, google: Google, work: Sequence[str], clock: Callable[[], float]) -> None:
        self.google, self.work, self.clock = google, work, clock

    def start(self) -> dict:
        return {"since": int(self.clock())}

    def news(self, state: dict) -> Iterator[tuple[list, dict]]:
        now, page = int(self.clock()), ""
        while True:
            q = {"q": f"in:sent after:{state['since']}", "maxResults": 500, "fields": "messages/id,nextPageToken"} | ({"pageToken": page} if page else {})
            got = self.google.json(f"{GMAIL}/messages?{urlencode(q)}")
            page = got.get("nextPageToken", "")
            yield [(m["id"], {}) for m in got.get("messages", [])], state if page else {"since": max(state["since"], now - OVERLAP)}
            if not page:
                return

    def read(self, item: str, what: dict) -> tuple[bytes | None, dict]:
        where = f"{GMAIL}/messages/{quote(item, safe='')}"
        head = self.google.get(where + "?format=metadata&metadataHeaders=To&metadataHeaders=Cc&metadataHeaders=Bcc&fields=payload/headers,internalDate,sizeEstimate")
        if head is None:
            return None, {}
        got = json.loads(head)
        to = recipients([h["value"] for h in got.get("payload", {}).get("headers", []) if h["name"].lower() in ("to", "cc", "bcc")])
        if not (away := outside(to, self.work)):
            return None, {}
        if int(got.get("sizeEstimate", 0)) > MAX_BYTES:
            raise Refused("larger than 24 MB")
        raw = self.google.get(where + "?format=raw&fields=raw", 2 * MAX_BYTES)
        return raw and base64.urlsafe_b64decode(json.loads(raw)["raw"] + "=="), {"outside": away[:20], "sent_at": int(got.get("internalDate", 0)) // 1000}


class ImapSent:
    """The \\Sent folder of a mail server, opened read-only."""
    kind, renews = "finding.mail", False

    def __init__(self, box, work: Sequence[str]) -> None:
        self.box, self.work, self.validity = box, work, ""

    def _open(self) -> tuple[str, int]:
        """UIDVALIDITY and the next number of the folder with sent mail."""
        status, lines = self.box.list()
        found = {}
        for line in lines or []:
            raw = (line[0] + b" " + line[1] if isinstance(line, tuple) else line or b"").decode("ascii", "replace")
            if m := re.match(r'\(([^)]*)\) (?:"[^"]*"|NIL) (.+)$', raw):
                found[m[2]] = m[1].lower()
        names = [n for n, flags in found.items() if "\\sent" in flags.split()] or \
                [n for n in found if n.strip('"').lower().rsplit("/", 1)[-1].rsplit(".", 1)[-1] in ("sent", "sent items", "sent mail", "sent messages")]
        if not names:
            raise Later("the mailbox has no folder for sent mail")
        name = names[0] if names[0].startswith('"') else f'"{names[0]}"'
        status, _ = self.box.select(name, readonly=True)
        if status != "OK":
            raise Later("the folder for sent mail could not be opened")
        validity = (self.box.response("UIDVALIDITY")[1] or [b"0"])[0]
        after = (self.box.response("UIDNEXT")[1] or [None])[0]
        if after is None:
            last = self.box.uid("SEARCH", None, "ALL")[1][0].split()
            after = int(last[-1]) + 1 if last else 1
        return validity.decode(), int(after)

    def start(self) -> dict:
        validity, after = self._open()
        return {"validity": validity, "next": after}

    def news(self, state: dict) -> Iterator[tuple[list, dict]]:
        validity, after = self._open()
        if validity != state["validity"]:       # the server numbered everything anew: old numbers mean nothing now
            yield [], {"validity": validity, "next": after}
            return
        _, got = self.box.uid("SEARCH", None, f"UID {state['next']}:*")
        numbers = sorted(int(n) for n in (got[0] or b"").split() if int(n) >= state["next"])       # `*` gives the last one in any case
        yield [(f"{validity}.{n}", {}) for n in numbers], {"validity": validity, "next": max([after, *(n + 1 for n in numbers)])}

    def _fetch(self, number: str, what: str) -> tuple[bytes, bytes]:
        status, got = self.box.uid("FETCH", number, what)
        for part in got or []:
            if isinstance(part, tuple):
                return part[0], part[1]
        return b"", b""

    def read(self, item: str, what: dict) -> tuple[bytes | None, dict]:
        number = item.rsplit(".", 1)[-1]
        info, head = self._fetch(number, "(RFC822.SIZE BODY.PEEK[HEADER.FIELDS (TO CC BCC DATE)])")
        if not head:
            return None, {}
        h = email.message_from_bytes(head, policy=email.policy.compat32)
        if not (away := outside(recipients([str(v) for f in ("to", "cc", "bcc") for v in h.get_all(f, [])]), self.work)):
            return None, {}
        if (size := re.search(rb"RFC822\.SIZE (\d+)", info)) and int(size[1]) > MAX_BYTES:
            raise Refused("larger than 24 MB")
        try:
            sent = int(email.utils.parsedate_to_datetime(str(h["date"])).timestamp())
        except (TypeError, ValueError, OverflowError):
            sent = 0
        return self._fetch(number, "(BODY.PEEK[])")[1] or None, {"outside": away[:20], "sent_at": sent}


class DriveShared:
    kind, renews = "finding.drive", True        # a file can change, or be shared with more people, after it was looked at
    FIELDS = "id,name,mimeType,size,ownedByMe,trashed,permissions(type,emailAddress,domain)"

    def __init__(self, google: Google, work: Sequence[str]) -> None:
        self.google, self.work = google, work

    def start(self) -> dict:
        """Changes count from now on; what is there already is listed once (`list` holds the page to go on with)."""
        return {"changes": self.google.json(f"{DRIVE}/changes/startPageToken")["startPageToken"], "list": ""}

    def _seen(self, f: Mapping) -> tuple[str, dict]:
        if f.get("trashed") or not f.get("ownedByMe"):
            return f["id"], {"reach": "gone"}
        shared, reach = f.get("permissions", []), "inside"
        away = outside([p.get("emailAddress") or "x@" + p.get("domain", "") for p in shared if p.get("type") in ("user", "group", "domain")], self.work)
        if any(p.get("type") == "anyone" for p in shared):
            reach = "anyone"
        elif away:
            reach = "outside"
        return f["id"], {"reach": reach} if reach == "inside" else {
            "reach": reach, "outside": away[:20], "name": f.get("name", "")[:300], "type": f.get("mimeType", ""), "size": int(f.get("size", 0))}

    def news(self, state: dict) -> Iterator[tuple[list, dict]]:
        while state["list"] is not None:
            q = {"q": "'me' in owners and trashed=false", "pageSize": 1000, "fields": f"nextPageToken,files({self.FIELDS})"} | (
                {"pageToken": state["list"]} if state["list"] else {})
            try:
                got = self.google.json(f"{DRIVE}/files?{urlencode(q)}")
            except Refused:                     # page tokens of a list get too old: start the list again next time
                if not state["list"]:
                    raise
                yield [], state | {"list": ""}
                return
            state = state | {"list": got.get("nextPageToken")}
            yield [self._seen(f) for f in got.get("files", [])], state
        while True:
            q = {"pageToken": state["changes"], "pageSize": 1000, "includeRemoved": "true",
                 "fields": f"nextPageToken,newStartPageToken,changes(fileId,removed,file({self.FIELDS}))"}
            got = self.google.json(f"{DRIVE}/changes?{urlencode(q)}")
            state = state | {"changes": got.get("nextPageToken") or got["newStartPageToken"]}
            yield [(ch["fileId"], {"reach": "gone"}) if ch.get("removed") or not ch.get("file") else self._seen(ch["file"])
                   for ch in got.get("changes", []) if ch.get("fileId")], state
            if not got.get("nextPageToken"):
                return

    def read(self, item: str, what: dict) -> tuple[bytes | None, dict]:
        if what.get("reach") not in ("anyone", "outside"):
            return None, {}
        if what["type"].startswith("application/vnd.google-apps.") and what["type"] not in EXPORT:
            return None, {}                     # a folder, form, map or shortcut
        if what["size"] > MAX_BYTES:
            raise Refused("larger than 24 MB")
        where = f"{DRIVE}/files/{quote(item, safe='')}"
        data = self.google.get(f"{where}/export?{urlencode({'mimeType': EXPORT[what['type']]})}" if what["type"] in EXPORT else where + "?alt=media")
        return data, {"path": what["name"], "reach": what["reach"], "outside": what["outside"]}


# --- one look at one account --------------------------------------------------------------
def _imap(c):
    import imaplib
    if not c.imap_host:
        raise Later("no mail server is set up here any more")
    host, _, port = c.imap_host.partition(":")
    try:
        return imaplib.IMAP4_SSL(host, int(port or 993), ssl_context=ssl.create_default_context(), timeout=60)
    except (OSError, imaplib.IMAP4.error) as e:
        raise Later("the mail server could not be reached") from e


def _box(c, address: str, password: str):
    import imaplib
    box = c.imap(c) if c.imap else _imap(c)
    try:
        box.login(address, password)
    except imaplib.IMAP4.error as e:
        raise Ended("the mail server refused the address or app password. Connect the account again") from e
    return box


def _secret(c, cid: str, sealed: bytes) -> str:
    from .central import _open
    return _open(c.master_key, bytes(sealed), f"leaktrace/connection/{cid}".encode()).decode()


def _sources(c, address: str, kind: str, secret: str, parts: Sequence[str], work: Sequence[str]) -> tuple[dict, Callable[[], None]]:
    if kind == "mailbox":
        box = _box(c, address, secret)

        def leave():
            try:
                box.logout()
            except Exception:       # it was only to say goodbye
                pass
        return {"mail": ImapSent(box, work)}, leave
    if not c.google:
        raise Later("Google is not set up on this server any more")
    google = Google(c.google, secret, c.google_web)
    return {p: GmailSent(google, work, c.clock) if p == "mail" else DriveShared(google, work) for p in parts}, lambda: None


def _may(c, cid: str, part: str) -> bool:
    """Asked before every single message and file: nothing more is read once the person, the notice or the administrator ended it."""
    row = c.db.q("SELECT account_id, parts FROM connections WHERE id=? AND ended IS NULL", (cid,))
    return bool(row) and part in row[0][1].split() and c.notice_ok(row[0][0])


def look(c, cid: str) -> dict:
    """What is new in one account, compared with the protected documents. Returns the counts of this look."""
    out, why = {"opened": 0, "found": 0}, ""
    row = c.db.q("SELECT account_id, kind, address, parts, secret, state FROM connections WHERE id=? AND ended IS NULL", (cid,))
    if not row:
        return out
    account, kind, address, parts, secret, state = row[0]
    on, work = _switched_on(c)
    parts, state, over = [p for p in parts.split() if p in on], json.loads(state), False
    leave: Callable[[], None] = lambda: None
    try:
        if not parts or not ours(address, work):
            raise Later("paused: the privacy notice does not allow this account any more")
        if not c.notice_ok(account):            # nothing is read before the person has seen the current notice
            raise Later(STOPPED)
        sources, leave = _sources(c, address, kind, _secret(c, cid, secret), parts, work)
        for part, source in sources.items():
            for items, after in source.news(state.get(part) or source.start()):
                state[part] = after
                if not _queue(c, cid, part, items, source.renews, state):
                    raise Later(STOPPED)
            if part == "mail":      # messages do not change: their numbers are kept only until Gmail can no longer give them twice
                c.db.q("DELETE FROM connected_items WHERE connection=? AND part='mail' AND todo=0 AND at < ?", (cid, int(c.clock()) - 2 * 86400))
        rows, missed = c.db.q("SELECT part, item, what, hits FROM connected_items WHERE connection=? AND todo=1 AND part IN (?,?) ORDER BY at, item LIMIT ?",
                              (cid, parts[0], parts[-1], AT_ONCE)), {}
        index = Index.load(c.prints()) if rows else None
        for part, item, what, hits in rows:
            if not _may(c, cid, part):
                raise Later(STOPPED)
            source, before, now, whole = sources[part], json.loads(hits), {}, True
            try:
                data, about = source.read(item, json.loads(what))
                about = {} if data is None else about
                if data:
                    out["opened"] += 1
                    texts, trouble = webwatch._read_apart(data)
                    now = webwatch.best(index, texts)
                    whole = not trouble
                    if trouble:
                        missed[trouble] = missed.get(trouble, 0) + 1
            except (Refused, Unreadable) as e:
                about, whole = {}, False
                missed[str(e)] = missed.get(str(e), 0) + 1
            except (Later, Ended):
                raise
            except Exception as e:          # one odd message must not hold up the others: it goes to the end of the queue
                c.db.q("UPDATE connected_items SET at=? WHERE connection=? AND part=? AND item=?", (int(c.clock()) + 1, cid, part, item))
                raise Later(f"one message or file could not be handled ({type(e).__name__}); it is tried again") from e
            out["found"] += _write(c, cid, account, part, item, source, before, now, whole, about, address)
        if missed:
            why = "; ".join(f"{n} not read: {w}" for w, n in sorted(missed.items(), key=lambda x: -x[1])[:3])
    except (Later, Refused) as e:
        why = str(e)
    except Ended as e:
        why, over = str(e), True
    finally:
        leave()
    c.db.q("UPDATE connections SET checked=?, trouble=?, broken=?, opened=opened+?, found=found+? WHERE id=?",
           (int(c.clock()), why[:500], int(over), out["opened"], out["found"], cid))
    return out | ({"why": why} if why else {})


def _queue(c, cid: str, part: str, items: list, renews: bool, state: dict) -> bool:
    """Remember what has to be looked at together with where to go on, so that a stop in between loses nothing.
    False if the account was disconnected in the meantime: then nothing is written down."""
    def go():
        if not _may(c, cid, part):
            return False
        for item, what in items:
            if renews and what["reach"] in ("inside", "gone") and not c.db.q(
                    "SELECT 1 FROM connected_items WHERE connection=? AND part=? AND item=?", (cid, part, item)):
                continue                        # nobody outside can open it, and nobody could before
            c.db.q("INSERT INTO connected_items(connection, part, item, at, what) VALUES (?,?,?,?,?) ON CONFLICT(connection, part, item) DO "
                   + ("UPDATE SET what=excluded.what, todo=1" if renews else "NOTHING"), (cid, part, item, int(c.clock()), json.dumps(what)))
        c.db.q("UPDATE connections SET state=? WHERE id=?", (json.dumps(state), cid))
        return True
    return c._tx(go)


def _write(c, cid: str, account: int, part: str, item: str, source, before: dict, now: dict, whole: bool, about: dict, address: str) -> int:
    """Log what is new, and what is no longer there. Returns how many findings were new."""
    def go():
        # the person may have disconnected while the file was read
        if not c.db.q("SELECT 1 FROM connections WHERE id=? AND ended IS NULL", (cid,)):
            return 0
        hits, new = {}, 0
        for doc, (m, sha) in now.items():
            if doc in before and not (before[doc][1] == "outside" and about.get("reach") == "anyone"):
                hits[doc] = before[doc]
                continue
            i = c._event(source.kind, {"sha384": sha, "containment": round(m.containment, 3), "seen_at": int(c.clock()), "account": address, **about}
                         | ({"passage": True} if m.passage else {}), account_id=account, doc_id=doc)
            hits[doc], new = [i, about.get("reach", "")], new + 1
        for doc in before.keys() - now.keys():
            if not whole:                       # it could not be read this time, so nothing is known
                hits[doc] = before[doc]
            elif source.renews:
                c._event("drive.closed", {"finding": before[doc][0], "why": "the file no longer holds it" if about else "people outside can no longer open the file"},
                         account_id=account, doc_id=doc)
        if source.renews and not hits:
            c.db.q("DELETE FROM connected_items WHERE connection=? AND part=? AND item=?", (cid, part, item))
        else:
            c.db.q("UPDATE connected_items SET todo=0, hits=?, what='{}' WHERE connection=? AND part=? AND item=?", (json.dumps(hits), cid, part, item))
        return new
    return c._tx(go)


# --- connecting and disconnecting -----------------------------------------------------------
def _ready(c, parts: Sequence[str]) -> list[str]:
    from .central import CentralError
    on, work = _switched_on(c)
    if not c.master_key or not parts or any(p not in on for p in parts):
        raise CentralError("your organisation has not switched this on")
    return work


def ask_google(c, me: int, parts: Sequence[str]) -> str:
    """The address at Google where the person is asked. `state` and the PKCE verifier (RFC 7636) stay here: the
    answer counts once, only from the same person, and only within some minutes."""
    from .central import CentralError
    parts = [p for p in PARTS if p in parts]
    _ready(c, parts)
    if not c.google:
        raise CentralError("Google is not set up on this server")
    now = c.clock()
    c.oauth = {s: w for s, w in c.oauth.items() if w[3] > now and w[0] != me}
    state, verifier = secrets.token_urlsafe(32), secrets.token_urlsafe(64)
    c.oauth[state] = (me, verifier, parts, now + ANSWER_WITHIN)
    proof = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    return SIGN_IN + "?" + urlencode({"client_id": c.google[0], "redirect_uri": c.console_url + "/", "response_type": "code",
                                      "scope": " ".join(["openid", "email", *(SCOPES[p] for p in parts)]), "access_type": "offline", "prompt": "consent",
                                      "state": state, "code_challenge": proof, "code_challenge_method": "S256"})


def _claims(token: str, client: str) -> dict:
    """Who signed in. The token comes straight from Google over TLS, so its signature needs no second check
    (OpenID Connect Core 3.1.3.7, step 6)."""
    try:
        body = token.split(".")[1]
        got = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    except (IndexError, ValueError):
        return {}
    ok = got.get("aud") == client and got.get("iss") in ("https://accounts.google.com", "accounts.google.com") and got.get("email_verified") is True
    return got if ok else {}


def finish_google(c, me: int, code: str, state: str) -> dict:
    from .central import CentralError
    who, verifier, parts, until = c.oauth.pop(state, (None, "", [], 0))
    if who != me or until <= c.clock():
        raise CentralError("this answer from Google is too old or belongs to somebody else. Start again")
    work = _ready(c, parts)
    status, got = _form(c.google_web, TOKEN, {"grant_type": "authorization_code", "code": code, "client_id": c.google[0], "client_secret": c.google[1],
                                              "redirect_uri": c.console_url + "/", "code_verifier": verifier})
    if status != 200 or not got.get("refresh_token"):
        raise CentralError("Google did not accept the answer. Start again")
    address = str(_claims(str(got.get("id_token", "")), c.google[0]).get("email", "")).lower()
    allowed = [p for p in parts if SCOPES[p] in str(got.get("scope", "")).split()]
    why = ("Google did not say which account this is" if not address else
           f"{address} is not a work account of this organisation. Nothing was read" if not ours(address, work) else
           "you did not tick the permission to read, so there is nothing to connect" if not allowed else _taken(c, me, address))
    if why:
        if not c.db.q("SELECT 1 FROM connections WHERE address=? AND ended IS NULL", (address,)):      # Google would end that connection too
            _form(c.google_web, REVOKE, {"token": got["refresh_token"]})
        raise CentralError(why)
    return _store(c, me, "google", address, allowed, got["refresh_token"], work)


def connect_mailbox(c, me: int, address: str, password: str) -> dict:
    from .central import CentralError
    address = address.strip().lower()
    work = _ready(c, ["mail"])
    if not c.imap_host:
        raise CentralError("no mail server is set up here")
    if not re.fullmatch(r"[a-z0-9.!#$&'+/=?^_`|~-]+@[a-z0-9.-]+", address):      # it goes into a command to the mail server as it is
        raise CentralError("this is not a mail address")
    if not password or not password.isascii() or not password.isprintable():
        raise CentralError("an app password has only plain letters, digits and signs")
    if not ours(address, work):
        raise CentralError("this is not a work address of this organisation. Do not connect a private account")
    if why := _taken(c, me, address):
        raise CentralError(why)
    return _store(c, me, "mailbox", address, ["mail"], password, work)


def _taken(c, me: int, address: str) -> str:
    other = c.db.q("SELECT 1 FROM connections WHERE address=? AND account_id<>? AND ended IS NULL", (address, me))
    return "somebody else has connected this account" if other else ""


def _store(c, me: int, kind: str, address: str, parts: Sequence[str], secret: str, work: Sequence[str]) -> dict:
    """Try the account once, then keep the permission encrypted. Connecting the same account again goes on where it stopped."""
    from .central import CentralError, _seal
    old = c.db.q("SELECT id, state FROM connections WHERE account_id=? AND address=? AND kind=? AND ended IS NULL", (me, address, kind))
    cid, state = (old[0][0], json.loads(old[0][1])) if old else (secrets.token_hex(12), {})
    try:
        sources, leave = _sources(c, address, kind, secret, parts, work)
        try:
            state = {p: state.get(p) or s.start() for p, s in sources.items()}
        finally:
            leave()
    except (Later, Ended, Refused) as e:
        raise CentralError(str(e)) from None
    sealed = _seal(c.master_key, secret.encode(), f"leaktrace/connection/{cid}".encode())

    def go():
        c.db.q("DELETE FROM connections WHERE id=?", (cid,))
        c.db.q("INSERT INTO connections(id, account_id, kind, address, parts, secret, state, added_at) VALUES (?,?,?,?,?,?,?,?)",
               (cid, me, kind, address, " ".join(parts), sealed, json.dumps(state), int(c.clock())))
        c._event("account.connected", {"address": address, "reads": list(parts), "at": kind}, account_id=me)
    c._tx(go)
    c.accounts_wake.set()
    return {"id": cid, "address": address, "parts": list(parts)}


def end(c, why: str, account_id: int | None = None, cid: str | None = None) -> int:
    """Inside a transaction: stop reading at once. Google is told right after, by the background work."""
    rows = c.db.q("SELECT id, account_id, kind, address FROM connections WHERE ended IS NULL"
                  + (" AND account_id=?" if account_id is not None else "") + (" AND id=?" if cid else ""),
                  tuple(x for x in (account_id, cid) if x is not None))
    for i, account, kind, address in rows:
        c.db.q("DELETE FROM connected_items WHERE connection=?", (i,))
        if kind == "google":
            c.db.q("UPDATE connections SET ended=?, address='', state='{}' WHERE id=?", (int(c.clock()), i))
        else:
            c.db.q("DELETE FROM connections WHERE id=?", (i,))
        c._event("account.disconnected", {"address": address, "why": why}, account_id=account)
    if rows:
        c.accounts_wake.set()
    return len(rows)


def policy_changed(c, p: Mapping) -> None:
    """Inside a transaction: accounts the new notice no longer allows are disconnected."""
    on, work = p.get("accounts") or [], domains(p.get("work_domains") or "")
    for cid, address, parts, state in c.db.q("SELECT id, address, parts, state FROM connections WHERE ended IS NULL"):
        left = [x for x in parts.split() if x in on]
        if not left or not ours(address, work):
            end(c, "the organisation changed the privacy notice", cid=cid)
        elif " ".join(left) != parts:
            # where it stopped is forgotten too: what happens while it is switched off is never read later
            c.db.q("UPDATE connections SET parts=?, state=? WHERE id=?", (" ".join(left), json.dumps({k: v for k, v in json.loads(state).items() if k in left}), cid))
            for gone in set(parts.split()) - set(left):
                c.db.q("DELETE FROM connected_items WHERE connection=? AND part=?", (cid, gone))


def give_back(c) -> None:
    """Tell Google that ended permissions are not needed any more, then forget them. Tried for three days."""
    for cid, secret, ended in c.db.q("SELECT id, secret, ended FROM connections WHERE ended IS NOT NULL"):
        try:
            done = _form(c.google_web, REVOKE, {"token": _secret(c, cid, secret)})[0] in (200, 400)       # 400: Google does not know it any more
        except Later:
            done = False
        if done or ended + 3 * 86400 < c.clock():
            c.db.q("DELETE FROM connections WHERE id=?", (cid,))


# --- what people and the administrator see ----------------------------------------------------
def report(c, me: int | None) -> dict:
    on, work = _switched_on(c)
    rows = c.db.q("SELECT x.id, x.account_id, a.name, x.kind, x.address, x.parts, x.added_at, x.checked, x.trouble, x.broken, x.opened, x.found, "
                  "(SELECT COUNT(*) FROM connected_items i WHERE i.connection = x.id AND i.todo=1) FROM connections x JOIN accounts a ON a.id = x.account_id "
                  "WHERE x.ended IS NULL" + ("" if me is None else " AND x.account_id=?") + " ORDER BY x.added_at, x.id", () if me is None else (me,))
    return {"on": on, "domains": work, "google": bool(c.google), "mailbox": bool(c.imap_host), "every": EVERY,
            "connections": [{"id": i, "account_id": a, "name": n, "at": k, "address": ad, "reads": p.split(), "added_at": added, "checked": checked or None,
                             "trouble": t, "broken": bool(b), "opened": o, "found": f, "waiting": w} for i, a, n, k, ad, p, added, checked, t, b, o, f, w in rows]} | (
        {"return_address": c.console_url + "/"} if me is None else {})


def mine(c, account_id: int) -> list[dict]:
    return [{k: x[k] for k in ("address", "at", "reads", "added_at", "checked", "opened", "found")} for x in report(c, account_id)["connections"]]


def route(c, me: int | None, method: str, parts: list[str], body: Callable[[], dict]):
    """`me` is None for the administrator, who can see and end connections but not make any."""
    from .central import CentralError
    if method == "GET" and not parts:
        return report(c, me)
    if method != "POST":
        return 404, {"error": "not found"}
    b = body()
    if me is not None and parts == ["google"]:
        return {"url": ask_google(c, me, [str(p) for p in b.get("parts", [])])}
    try:
        if me is not None and parts == ["google", "finish"]:
            return finish_google(c, me, str(b.get("code", "")), str(b.get("state", "")))
        if me is not None and parts == ["mailbox"]:
            return connect_mailbox(c, me, str(b.get("address", "")), str(b.get("password", "")))
    except (Later, Ended) as e:
        raise CentralError(str(e)) from None
    if len(parts) == 2 and parts[1] in ("check", "remove"):
        if not c.db.q("SELECT 1 FROM connections WHERE id=? AND ended IS NULL" + ("" if me is None else " AND account_id=?"), (parts[0],) + (() if me is None else (me,))):
            raise CentralError("no such connection")
        if parts[1] == "remove":
            c._tx(lambda: end(c, "disconnected by the " + ("administrator" if me is None else "person"), cid=parts[0]))
        else:
            c.db.q("UPDATE connections SET checked=0 WHERE id=?", (parts[0],))
            c.accounts_wake.set()
        return {"done": True}
    return 404, {"error": "not found"}


def from_env(c, env: Mapping[str, str]) -> None:
    client, secret = (env.get(f"LEAKTRACE_GOOGLE_CLIENT_{x}", "").strip() for x in ("ID", "SECRET"))
    if bool(client) != bool(secret):
        raise ValueError("Google needs both LEAKTRACE_GOOGLE_CLIENT_ID and LEAKTRACE_GOOGLE_CLIENT_SECRET")
    c.google = (client, secret) if client else None
    url = env.get("LEAKTRACE_CONSOLE_URL", "").strip().rstrip("/")
    u = urlsplit(url)
    if url and not (u.scheme == "https" and u.hostname or u.scheme == "http" and u.hostname in ("localhost", "127.0.0.1")):
        raise ValueError("LEAKTRACE_CONSOLE_URL must start with https://, or name this computer")
    c.console_url = url
    c.imap_host = env.get("LEAKTRACE_IMAP_HOST", "").strip()
    if c.imap_host and not re.fullmatch(r"[A-Za-z0-9.-]+(:\d{1,5})?", c.imap_host):
        raise ValueError("LEAKTRACE_IMAP_HOST must be a server name such as imap.example.org")


def due(c) -> list[str]:
    return [i for i, checked, broken in c.db.q("SELECT id, checked, broken FROM connections WHERE ended IS NULL ORDER BY checked, id")
            if (checked == 0 or not broken and checked + EVERY <= c.clock()) and i not in c.accounts_running]


def keep(c, every: float = 60) -> None:
    """Look at the accounts that are due, for as long as the server runs."""
    pool = ThreadPoolExecutor(4, "accounts")

    def one(cid: str) -> None:
        try:
            look(c, cid)
        except Exception as e:              # say so and go on with the next. No address: this is the server's own output
            print(f"looking at a connected account failed: {type(e).__name__}", file=sys.stderr)
            c.db.q("UPDATE connections SET checked=?, trouble=? WHERE id=?", (int(c.clock()), "something went wrong here; it is tried again", cid))
        finally:
            c.accounts_running.discard(cid)

    def loop() -> None:
        while True:
            c.accounts_wake.wait(every)
            c.accounts_wake.clear()
            try:
                give_back(c)
                for cid in due(c):
                    c.accounts_running.add(cid)
                    pool.submit(one, cid)
            except Exception as e:
                print(f"the list of connected accounts could not be read: {type(e).__name__}", file=sys.stderr)
    threading.Thread(target=loop, daemon=True, name="accounts").start()
