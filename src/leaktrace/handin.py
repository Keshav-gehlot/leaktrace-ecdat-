"""Links with which people without an account can hand in a copy they came across: a customer, a former colleague, a
security researcher, the operator of a site.

LeakTrace cannot look into private devices, chats or places behind a sign-in, and must not. People can. The administrator
makes a link for a purpose, gives it out, and ends it when it is no longer needed. Whoever has the link can hand in a file,
a photo, text, or the code below a page somebody photographed, and can do nothing else.

What such a person learns: that it arrived. Not whether it matched, because then anybody with a link could test what the
organisation protects. For the same reason the answer comes at once and the comparison later, one file after another.
What is kept about them: nothing. No name, no network address; only what they write themselves about where they saw it.
What they send is held encrypted until it is compared, then deleted; its hash stays in the log (Central.reported_copy).
It comes from strangers, so a process of its own reads it, and a file that breaks its reader twice is given up.

    GET  /hand-in/links                       for the administrator: the links, and what came in with each
    POST /hand-in/links                       {"name", "ends"?}   answers the address, once
    POST /hand-in/links/<id>/end
    GET  /hand-in/about                       with the link's secret: whose link this is, and until when
    POST /hand-in                             with the link's secret: {"text" | "content_b64", "source"}

People outside cannot reach the console, and should not. With LEAKTRACE_HAND_IN_URL set, `leaktrace start` opens a second
door on this computer that has only this page (port 8752, or LEAKTRACE_HAND_IN_PORT), for an https proxy or tunnel to lead to.
"""

from __future__ import annotations

import base64
import binascii
import secrets
import sys
import threading
import time
from collections import defaultdict, deque

from . import screencode
from .extract import Unreadable

PER_HOUR = 30               # copies with one link; a leak can be many photos
WAITING = 60                # copies of all links that are not compared yet
AT_ONCE = threading.BoundedSemaphore(4)     # uploads being taken in
TIMES = 2                   # a file that ends the server this often is not tried again
_lately: dict[tuple[int, int], deque] = defaultdict(deque)


def _error(text: str):
    from .central import CentralError
    return CentralError(text)


def _aad(link: int) -> bytes:
    return f"leaktrace/hand-in/{link}".encode()


def _address(c, secret: str) -> str:
    """The secret stands after the '#': a browser does not send that part, so it is in no server's or proxy's list of visits."""
    return (c.hand_in_url or c.console_url).rstrip("/") + "/hand-in#" + secret


def add(c, name: str, ends) -> dict:
    from . import sharing
    from .central import _token_hash
    name = " ".join(name.split())
    if not 0 < len(name) <= 120:
        raise _error("give the link a name of at most 120 letters, for example who it is for")
    if c.policy() is None:
        raise _error("first say under Privacy who runs this server; the page for people outside names it")
    if not c.master_key:
        raise _error("this server has no key to hold what is handed in")
    ends, secret, now = sharing._end(c, ends), secrets.token_urlsafe(32), int(c.clock())

    def go():
        i = c.records.put("hand_in_links", name=name, secret_hash=_token_hash(secret), created_at=now, ends=ends)
        c._event("handin.link", {"link": i, "name": name, "ends": ends})
        return i
    i = c._tx(go)
    return {"link": i, "address": _address(c, secret)}


def end(c, link: int) -> None:
    def go():
        rows = c.db.q("SELECT name FROM hand_in_links WHERE id=? AND ended=0", (link,))
        if not rows:
            raise _error("no such link, or it has ended")
        c.records.change("hand_in_links", {"id": link}, ended=1)
        c._event("handin.ended", {"link": link, "name": rows[0][0]})
    c._tx(go)


def links(c) -> dict:
    now = int(c.clock())
    return {"links": [{"link": i, "name": n, "created_at": at, "ends": ends, "state": "ended" if over else "expired" if ends and ends <= now else "open",
                       "received": got, "last": last, "waiting": c.db.q("SELECT count(*) FROM hand_in_waiting WHERE link=?", (i,))[0][0]}
                      for i, n, at, ends, over, got, last in c.db.q("SELECT id, name, created_at, ends, ended, received, last FROM hand_in_links ORDER BY id DESC")],
            "address": _address(c, "").rstrip("#"), "outside": bool(c.hand_in_url)}


def _link(c, secret: str) -> tuple[int, str, int | None] | None:
    from .central import _token_hash
    # through records.read: a link that somebody wrote into the database by hand does not work
    rows = c.records.read("hand_in_links", "secret_hash=? AND ended=0 AND (ends IS NULL OR ends>?)", (_token_hash(secret), int(c.clock()))) if secret else []
    return (rows[0]["id"], rows[0]["name"], rows[0]["ends"]) if rows else None


def take(c, secret: str, body) -> tuple[int, dict]:
    """Something handed in: held until `work` compares it. `body` reads what was sent; that happens only for a link that works."""
    link = _link(c, secret)
    if link is None:
        return 403, {"error": "This link does not work any more. Ask whoever gave it to you for a new one."}
    busy = 429, {"error": "Too much came in at the same time. Please try again in an hour."}
    now, seen = time.monotonic(), _lately[id(c), link[0]]
    while seen and seen[0] < now - 3600:
        seen.popleft()
    if len(seen) >= PER_HOUR or c.db.q("SELECT count(*) FROM hand_in_waiting WHERE tries<=?", (TIMES,))[0][0] >= WAITING or not AT_ONCE.acquire(blocking=False):
        return busy
    try:
        b = body()
        try:
            content = base64.b64decode(b["content_b64"], validate=True) if "content_b64" in b else str(b.get("text", "")).encode()
        except (binascii.Error, TypeError, ValueError):
            raise _error("the file did not arrive whole") from None
        if not content.strip():
            raise _error("choose a file, or write the text or the code")
        seen.append(now)
        from .central import _seal
        at = int(c.clock())
        blob = _seal(c.master_key, str(b.get("source", ""))[:2000].replace("\0", " ").encode() + b"\0" + content, _aad(link[0]))

        def go():
            c.db.q("INSERT INTO hand_in_waiting(link, at, sealed) VALUES(?,?,?)", (link[0], at, blob))
            c.db.q("UPDATE hand_in_links SET received=received+1, last=? WHERE id=?", (at, link[0]))
        c._tx(go)
    finally:
        AT_ONCE.release()
    c.hand_in_wake.set()
    return 200, {"received": True}


def work(c) -> int:
    """Compare what is waiting, oldest first. Returns how many. One that cannot be decrypted stays where it is and holds up nobody."""
    from cryptography.exceptions import InvalidTag
    from .central import _open
    from .webwatch import read_apart
    done = last = 0
    while rows := c.db.q("SELECT w.id, w.link, w.sealed, w.tries, l.name FROM hand_in_waiting w JOIN hand_in_links l ON l.id = w.link WHERE w.id>? ORDER BY w.id LIMIT 1", (last,)):
        i, link, blob, tries, name = rows[0]
        last = i
        c.db.q("UPDATE hand_in_waiting SET tries=tries+1 WHERE id=?", (i,))
        try:
            source, _, content = _open(c.master_key, bytes(blob), _aad(link)).partition(b"\0")
        except InvalidTag:
            if tries < TIMES:
                print(f"copy {i} that was handed in cannot be decrypted: it was damaged, or the server has another key", file=sys.stderr)
            continue
        try:
            if tries >= TIMES:
                raise Unreadable("reading it ended the server twice")
            apart = read_apart(content, screencode.issued(c))
        except Unreadable as e:
            apart = {"parts": [], "why": str(e), "views": []}
        c.reported_copy(None, content, source.decode(), apart=apart, via={"link": link, "via": name})
        c.db.q("DELETE FROM hand_in_waiting WHERE id=?", (i,))
        done += 1
    return done


def keep(c, every: float = 60) -> None:
    """Compare what is handed in for as long as the server runs."""
    def loop() -> None:
        while True:
            try:
                work(c)
            except Exception as e:              # say so and try again later. No content: this is the server's own output
                print(f"a copy that was handed in could not be compared yet: {type(e).__name__}", file=sys.stderr)
            c.hand_in_wake.wait(every)
            c.hand_in_wake.clear()
    threading.Thread(target=loop, daemon=True, name="hand in").start()


def route(c, admin: bool, method: str, parts: list[str], secret: str, body, upload):
    """`parts` is what follows /hand-in. `upload` reads a body with a file in it."""
    if method == "POST" and not parts:
        return take(c, secret, upload)
    if method == "GET" and parts == ["about"]:
        if (link := _link(c, secret)) is None:
            return 403, {"error": "This link does not work any more. Ask whoever gave it to you for a new one."}
        p = c.policy() or {}
        return {"organisation": p.get("organisation", ""), "contact": p.get("contact", ""), "ends": link[2], "keep_days": p.get("keep_days")}
    if not admin:
        return 401, {"error": "unauthorised"}
    if method == "GET" and parts == ["links"]:
        return links(c)
    if method == "POST" and parts == ["links"]:
        b = body()
        return add(c, str(b.get("name", "")), b.get("ends"))
    if method == "POST" and len(parts) == 3 and parts[0] == "links" and parts[2] == "end":
        end(c, int(parts[1]))
        return {"ended": True}
    return 404, {"error": "not found"}
