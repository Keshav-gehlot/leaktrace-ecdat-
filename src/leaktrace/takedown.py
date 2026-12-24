"""Getting a copy that was found on a public page removed, and looking for more of them.

What happens to each copy is a chain of log entries: found, request written, request sent, and then either the page stops
showing it (webwatch.py sees that by itself) or the site refuses. A copy that comes back on the same page is a new finding
that names the old one. LeakTrace never sends a request: it writes one, a person reads it, signs it and sends it, because the
statements in it are that person's, under the laws named below, one of them under penalty of perjury.

The laws ask for different things, so there are four forms. Checked on 24 Dec 2026:
  eu    Regulation (EU) 2022/2065 (Digital Services Act), Article 16(2)(a) to (d)
  us    17 U.S.C. 512(c)(3)(A)(i) to (vi): copyright only
  in    Copyright Rules, 2013 (India), rule 75(2)(a) to (f): copyright only, with a promise to sue within 21 days
  site  no law: the site's own terms, for confidential documents nobody has registered a right in
They are templates and no legal advice.

With each request goes a proof the site can check itself (notice.py). It never holds the document's name or text beyond what is
on the page, nor who received the document.

More copies: a web search tells the search service what one is looking for. So the words come only from the text that is on the
public page already, never from the rest of the document.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import sys
import threading
import time
from collections.abc import Collection, Mapping
from datetime import datetime, timezone

from . import personal, webwatch, wording
from .leakwatch import K, QUOTED, WINDOW, _hash, normalise
from .merkle import MerkleLog
from .notice import FORMAT, KIND, SALT, leaf, passage
from .wire import CentralError, cosig_json, sth_json

LAWS = ("site", "eu", "us", "in")
KINDS = ("takedown.prepared", "takedown.sent", "takedown.closed")
RESULTS = ("refused", "withdrawn")
WORDS, PHRASES, LONGEST = 9, 5, 180       # of one search: its words, how many of them, characters


# --- the fingerprints in the log -----------------------------------------------------------
def _key(c, doc_id: str) -> bytes:
    if not c.master_key:
        raise CentralError("this needs the server's master key")
    return hmac.digest(c.master_key, b"leaktrace/notice/v1\0" + doc_id.encode(), "sha384")


def _tree(key: bytes, prints: Collection[int]) -> tuple[MerkleLog, dict[int, tuple[int, bytes]]]:
    """The hash tree, and where each fingerprint stands in it, with its salt. The order says nothing: it follows the salts."""
    rows = sorted((hmac.digest(key, p.to_bytes(8, "big"), "sha384")[:SALT], p) for p in prints if p >= 0)
    tree = MerkleLog()
    for salt, p in rows:
        tree.append(leaf(p, salt))
    return tree, {p: (i, salt) for i, (salt, p) in enumerate(rows)}


def _name(key: bytes) -> str:
    """Stands for the document in the entry, which is shown to strangers: they cannot tell from it which document it is."""
    return hmac.digest(key, b"name", "sha384")[:24].hex()


def commit(c) -> int:
    """Log the root for every document that has none yet. Returns how many there were."""
    if not c.master_key:
        return 0
    done = {json.loads(d)["name"] for (d,) in c.db.q("SELECT detail FROM events WHERE kind=? AND erased=0", (KIND,))}
    new = 0
    for (doc_id,) in c.db.q("SELECT doc_id FROM documents ORDER BY registered_at, doc_id"):
        key = _key(c, doc_id)
        if _name(key) in done:
            continue
        tree, _ = _tree(key, c.prints_of(doc_id))
        if tree.size:
            c._tx(lambda: c._event(KIND, {"name": _name(key), "root": tree.root().hex(), "count": tree.size, "k": K, "window": WINDOW}))
            new += 1
    return new


def keep(c, every: float = 60) -> None:
    def loop() -> None:
        while True:
            try:
                commit(c)
            except Exception as e:
                print(f"logging the documents' fingerprints failed: {type(e).__name__}", file=sys.stderr)
            time.sleep(every)
    threading.Thread(target=loop, daemon=True, name="fingerprints").start()


def _finding(c, index: int) -> tuple[str, str, int]:
    row = c.db.q("SELECT kind, doc_id, detail, at FROM events WHERE idx=? AND erased=0", (index,))
    if not row or row[0][0] != "finding.public" or not row[0][1]:
        raise CentralError("no such copy on a public page")
    return row[0][1], str(json.loads(row[0][2]).get("source", "")), row[0][3]


def _page(c, index: int) -> tuple[list[str], str]:
    """The texts of the page as it was kept, and its hash."""
    kept = webwatch.kept(c, index)
    if kept is None:
        raise CentralError("no copy of this page is kept")
    kind, data = kept
    return [t for t, _ in webwatch.texts(webwatch.Reply(200, data, {"content-type": kind}))[0]], hashlib.sha384(data).hexdigest()


def _covering(c, index: int, k: int):
    """The earliest state of the log that holds this entry and that k witnesses signed with their own time; else with fewer."""
    raw: dict[int, list[dict]] = {}
    for n, cosig in c.db.q("SELECT tree_size, cosig FROM cosignatures WHERE tree_size>? ORDER BY tree_size", (index,)):
        raw.setdefault(n, []).append(json.loads(cosig))
    for enough in (lambda cs: sum("seen" in x for x in cs) >= k, lambda cs: len(cs) >= k):
        for n, cs in raw.items():
            if enough(cs):
                return c._stored_head(n), cs
    sth = c.head()
    return sth, [cosig_json(x) for x in c.cosignatures(sth.tree_size)]


def proof(c, index: int, k: int = 1) -> tuple[bytes | None, str]:
    """The proof for the page of this finding, or why there is none."""
    doc_id, _, _ = _finding(c, index)
    key = _key(c, doc_id)
    row = [r for r in c.db.q("SELECT idx, at, detail, salt, state FROM events WHERE kind=? AND erased=0 ORDER BY idx", (KIND,)) if json.loads(r[2])["name"] == _name(key)]
    if not row:
        return None, "the document's fingerprints are not in the log yet; try again in a minute"
    idx, at, detail, salt, state = row[0]
    detail = json.loads(detail)
    prints = {p for p in c.prints_of(doc_id) if p >= 0}
    tree, where = _tree(key, prints)
    if (tree.root().hex(), tree.size) != (detail["root"], detail["count"]):
        raise CentralError("the document's fingerprints are not the ones in the log: somebody changed them")
    try:
        texts, page = _page(c, index)
    except CentralError as e:
        return None, str(e)
    share, found = max((passage(t, prints) for t in texts), key=lambda x: x[0], default=(0.0, set()))
    if share < QUOTED:
        return None, "the text on the page was changed too much for a proof"
    sth, cosignatures = _covering(c, idx, k)
    rows = sorted((where[p][0], p, where[p][1]) for p in found)
    return json.dumps({
        "format": FORMAT, "page_sha384": page,
        "entry": {"idx": idx, "at": at, "detail": detail, "salt": bytes(salt).hex(), "proof": [p.hex() for p in c.log.inclusion_proof(idx, sth.tree_size)]} | ({"state": state} if state else {}),
        "head": sth_json(sth), "cosignatures": cosignatures, "keys": {x: v for x, v in c.trust().items() if x in ("log", "witnesses")},
        "opened": [[i, f"{p:016x}", s.hex()] for i, p, s in rows], "path": [h.hex() for h in tree.multiproof([i for i, _, _ in rows])]}).encode(), ""


# --- the request ---------------------------------------------------------------------------
def _day(t: float) -> str:
    return datetime.fromtimestamp(t, timezone.utc).strftime("%d %B %Y, %H:%M UTC")


def write(law: str, url: str, found_at: int, given: Mapping[str, str], proof_name: str = "") -> str:
    """The request as text. `given`: name, organisation, email, address, work, why."""
    g = {x: " ".join(str(given.get(x, "")).split())[:2000] for x in ("name", "organisation", "email", "address", "work", "why")}
    missing = [x for x in ("name", "email", "work", "why", *(["address"] if law in ("us", "in") else [])) if not g[x]]
    if law not in LAWS:
        raise ValueError("law must be one of " + ", ".join(LAWS))
    if missing:
        raise ValueError("still missing: " + ", ".join(missing))
    who = "\n".join(x for x in (g["name"], g["organisation"], g["address"], g["email"]) if x)
    where = f"{url}\n(seen there on {_day(found_at)})"
    parts = {
        "site": ("Request to remove a confidential document", [
            ("What this is about", g["work"]), ("Where it is", where), ("Why it should be removed", g["why"]),
            ("Our request", "Please remove the page or the file and tell us when it is done. If your terms of use give a reason to remove it, please apply them."), ("Contact", who)]),
        "eu": ("Notice of illegal content under Article 16 of Regulation (EU) 2022/2065 (Digital Services Act)", [
            ("Exact location", where), ("What it is", g["work"]), ("Why it is illegal content", g["why"]), ("Who sends this notice", who),
            ("Statement", "I believe in good faith that the information and allegations in this notice are accurate and complete.")]),
        "us": ("Notification of claimed infringement under 17 U.S.C. 512(c)(3)", [
            ("Copyrighted work", g["work"]), ("Material to be removed, and where it is", where), ("Why it infringes", g["why"]), ("Contact", who),
            ("Statements", "I have a good faith belief that use of the material in the manner complained of is not authorized by the copyright owner, its agent, or the law.\n"
             "The information in this notification is accurate, and under penalty of perjury, I am authorized to act on behalf of the owner of an exclusive right that is allegedly infringed.")]),
        "in": ("Complaint under section 52(1)(c) of the Copyright Act, 1957 and rule 75 of the Copyright Rules, 2013", [
            ("Description of the work", g["work"]), ("Ownership, and why the copy infringes and is not covered by section 52 or any other act the Act permits", g["why"]),
            ("Location of the storage", where), ("Person who uploaded it", "Not known to us."),
            ("Undertaking", "I undertake to file an infringement suit in the competent court against the person responsible for the upload, and to produce the orders of the "
             "competent court having jurisdiction, within twenty-one days from the receipt of this notice."), ("Complainant", who)])}
    title, sections = parts[law]
    if proof_name:
        sections.insert(-1, ("Proof you can check yourself", f"The attached file {proof_name} shows that text on this page was registered in a witnessed log, and when. You need no other part of the "
                             f"document for that. With LeakTrace installed: leaktrace verify --notice {proof_name} --page SAVED-PAGE --trust trust.json --k 1\n"
                             "Put into trust.json the keys the witnesses publish themselves. The ones in our file are only our word.\n"
                             "It does not show who uploaded the page."))
    return "\n\n".join([title, *(f"{h}\n{t}" for h, t in sections), f"Signed: {g['name']}"]) + "\n"


def notice(c, index: int, given: Mapping, k: int = 1) -> dict:
    """Write the request. Its text holds the sender's name and address, so the server keeps only its hash."""
    if given.get("statements") is not True:
        raise ValueError("read the statements in the request and confirm that they are true; you are the one who signs them")
    _, url, at = _finding(c, index)
    law = str(given.get("law", ""))
    data, why = proof(c, index, k)
    name = f"proof-{index}.json" if data else ""
    text = write(law, url, at, given, name)
    c._tx(lambda: c._event("takedown.prepared", {"finding": index, "law": law, "sha384": hashlib.sha384(text.encode()).hexdigest()}
                           | ({"proof": hashlib.sha384(data).hexdigest()} if data else {})))
    return {"text": text, "filename": f"request-{index}.txt", "proof": data.decode() if data else None, "proof_name": name, "no_proof": why}


def sent(c, index: int, to: str) -> None:
    _finding(c, index)
    to = " ".join(str(to).split())[:200]
    if not to:
        raise ValueError("say where the request was sent")
    c._tx(lambda: c._event("takedown.sent", {"finding": index, "to": to}))


def close(c, index: int, result: str) -> None:
    _finding(c, index)
    if result not in RESULTS:
        raise ValueError("result must be refused or withdrawn")
    c._tx(lambda: c._event("takedown.closed", {"finding": index, "result": result}))


def places(c) -> list[dict]:
    """Every public page a copy was found on, and how far its removal is: up, prepared, sent, refused, withdrawn or gone."""
    out: dict[int, dict] = {}
    first: dict[tuple, int] = {}         # the running finding for one document on one page
    same: dict[int, int] = {}            # a later finding of the same copy -> the first one
    for idx, at, kind, doc_id, detail in c.db.q("SELECT idx, at, kind, doc_id, detail FROM events WHERE erased=0 AND kind IN "
                                                "('finding.public', 'web.gone', 'takedown.prepared', 'takedown.sent', 'takedown.closed') ORDER BY idx"):
        d = json.loads(detail)
        if kind == "finding.public":
            page = (doc_id, d.get("source", ""))
            old = first.get(page)
            if old is not None and out[old]["state"] != "gone":
                same[idx] = old
                continue
            first[page] = idx
            out[idx] = {"finding": idx, "doc_id": doc_id, "url": page[1], "found_at": at, "state": "up", "since": at, "to": "", "back_from": old, "checked_at": None}
            if old is not None:
                out[old]["back_as"] = idx
            continue
        p = out.get(same.get(d.get("finding"), d.get("finding")))
        if p is None or p["state"] == "gone":
            continue
        p["state"] = {"web.gone": "gone", "takedown.prepared": "prepared", "takedown.sent": "sent"}.get(kind) or d["result"]
        p["since"] = at
        if kind == "takedown.sent":
            p["to"], p["sent_at"] = d["to"], at
    kept = {i for (i,) in c.db.q("SELECT idx FROM web_copies")}
    for url, checked, hits in c.db.q("SELECT url, checked, hits FROM web_pages WHERE hits <> '{}'"):
        for i in json.loads(hits).values():
            if (p := out.get(same.get(i, i))) and p["state"] != "gone":
                p["checked_at"] = max(checked, p["checked_at"] or 0)
    told = {d for (d,) in c.db.q("SELECT doc_id FROM personal_docs")}
    for p in out.values():
        p["kept"], p["personal"] = p["finding"] in kept, p["doc_id"] in told
    return sorted(out.values(), key=lambda p: (p["state"] == "gone", -p["finding"]))


# --- more copies ---------------------------------------------------------------------------
_PRIVATE = re.compile(r"@|https?:|www\.|(?:\d[\s().-]?){7,}")      # addresses and long numbers are not sent to a search service


def phrases(c, index: int) -> list[str]:
    """Stretches of the public page that are the document's own words, for a search in quotation marks."""
    doc_id, _, _ = _finding(c, index)
    prints = set(c.prints_of(doc_id))
    others = {p for (d,) in c.db.q("SELECT doc_id FROM documents WHERE doc_id<>?", (doc_id,)) for p in c.prints_of(d)}
    swapped: set[str] = set()
    if personal.on(c, doc_id):           # these words differ from copy to copy, so they would find only one person's
        swapped = {normalise(w) for p in wording.places(c.kept_file(doc_id)[1]) for w in (p.here, p.other)} - {""}
    text = max(_page(c, index)[0], key=lambda t: passage(t, prints)[0], default="")
    words = text.split()
    plain = [normalise(w) for w in words]
    s, starts, at = "".join(plain), [], 0
    for w in plain:
        starts.append(at)
        at += len(w)
    starts.append(at)
    hashes = [_hash(s[i:i + K]) for i in range(len(s) - K + 1)]
    chosen = sorted({min(range(i, i + WINDOW), key=hashes.__getitem__) for i in range(len(hashes) - WINDOW + 1)})
    good: list[tuple[float, int]] = []
    first = 0
    for i in range(len(words) - WORDS + 1):
        while first < len(chosen) and chosen[first] < starts[i]:
            first += 1
        inside = []
        for p in chosen[first:]:
            if p + K > starts[i + WORDS]:
                break
            inside.append(hashes[p])
        phrase, mine = " ".join(words[i:i + WORDS]), plain[i:i + WORDS]
        if len(inside) < 3 or not prints.issuperset(inside) or others.issuperset(inside) or len(set(mine)) < WORDS - 2 or len(phrase) > LONGEST \
                or _PRIVATE.search(phrase) or any(w in "".join(mine) for w in swapped):
            continue
        good.append((sum(min(len(w), 12) for w in mine), i))
    if not good:
        return []
    part = max(1, -(-(good[-1][1] - good[0][1] + 1) // PHRASES))      # one from each part of the text: a copy can be a piece of it
    best: dict[int, tuple[float, int]] = {}
    for score, i in good:
        n = (i - good[0][1]) // part
        if n not in best or score > best[n][0]:
            best[n] = (score, i)
    return [re.sub(r"[\"“”]", "", " ".join(words[i:i + WORDS])).strip() for _, (_, i) in sorted(best.items())]


def compare(c, index: int) -> dict:
    """Hold the kept page against the wording of each person's copy (personal.py)."""
    doc_id, url, _ = _finding(c, index)
    kept = webwatch.kept(c, index)
    if kept is None:
        raise CentralError("no copy of this page is kept")
    return personal.compare(c, None, doc_id, kept[1], url)


def route(c, index: int, what: str, b: Mapping, k: int):
    if what == "phrases":
        return {"phrases": phrases(c, index), "search": bool(c.web_key)}
    if what == "notice":
        return notice(c, index, b, k)
    if what == "compare":
        return compare(c, index)
    if what in ("sent", "closed"):
        sent(c, index, b.get("to", "")) if what == "sent" else close(c, index, str(b.get("result", "")))
        return {"done": True}
    return 404, {"error": "not found"}
