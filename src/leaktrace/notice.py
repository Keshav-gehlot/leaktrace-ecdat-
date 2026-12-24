"""The proof that goes with a request to take a page down (takedown.py makes it), and its check by the site that gets the request.

    leaktrace verify --notice proof.json --page saved-page.html --trust trust.json --k 1 --uploaded 2026-12-20

A site that is asked to remove something cannot see whether the sender had the text before the page did: false requests rest on
copies with an earlier date written on them. This proof shows it for a confidential document, without showing the document.

When a document is registered, the server puts one hash into its witnessed log: the root of a hash tree over the document's
fingerprints (leakwatch.py), each with a salt of its own. The proof opens only fingerprints that stand on the public page, so
the site can work them out itself. Of the others it learns how many there are, and no guess about them can be tested, because
their salts stay secret. The witnesses say with their own clocks when they saw the log that holds the root.

It says nothing about who owns the text, who uploaded it, or who received the document. The check needs neither the server nor
its database, and believes nothing the file says about itself: the keys come from the person who checks.
"""

from __future__ import annotations

import json
from collections.abc import Collection, Mapping

from .leakwatch import K, MIN_PRINTS, PASSAGE, QUOTED, WINDOW, _in_order
from .merkle import DEFAULT_HASHER, verify_inclusion, verify_multiproof
from .verify import FAILED, OPEN, PASSED, WRONG, _when, clean
from .wire import cosig_from, entry_bytes, sth_from
from .witness import verify_seen, verify_tree_head, verify_witnessed

FORMAT = "leaktrace-notice/1"
KIND = "document.committed"
TAG = b"leaktrace/notice/print/v1"
SALT = 32
MOST = 8 << 20          # bytes of a proof
LARGEST = 200_000       # fingerprints, about 100,000 words: a heap of all sorts of text agrees with pages it has nothing to do with
LAST = "This shows that text of the page was registered before. It does not show who owns the text or who put the page online."


def leaf(print_: int, salt: bytes) -> bytes:
    return TAG + salt + print_.to_bytes(8, "big")


def passage(text: str, known: Collection[int]) -> tuple[float, set[int]]:
    """The stretch of a text that agrees best with these fingerprints: the share of it that does, and the fingerprints in it."""
    order = _in_order(text)
    if len(order) < MIN_PRINTS:
        return 0.0, set()
    size, there = min(PASSAGE, len(order)), [p in known for p in order]
    now = most = sum(there[:size])
    at = 0
    for i in range(size, len(order)):
        now += there[i] - there[i - size]
        if now > most:
            most, at = now, i - size + 1
    return most / size, {p for p in order[at:at + size] if p in known}


def check(proof: Mapping, texts: list[str] | None, trust: Mapping | None = None, k: int = 1, uploaded: float | None = None) -> dict:
    """`texts`: what the page says, read by the person who checks. `trust`: the public keys they noted (`leaktrace trust`)."""
    points, opened, sth = [], set(), None

    def point(name: str, result: str, why: str) -> None:
        points.append({"name": name, "result": result, "why": why})
    try:
        if proof["format"] != FORMAT:
            raise ValueError("another format")
        sth, e, detail = sth_from(proof["head"]), proof["entry"], proof["entry"]["detail"]
        entry = entry_bytes(bytes.fromhex(e["salt"]), KIND, int(e["at"]), None, None, None, detail, e.get("state"))
        rows = {int(i): (int(p, 16), bytes.fromhex(s)) for i, p, s in proof["opened"]}
        if (detail["k"], detail["window"]) != (K, WINDOW) or len(rows) != len(proof["opened"]) or any(len(s) != SALT for _, s in rows.values()):
            raise ValueError("other fingerprints")
        good = verify_inclusion(DEFAULT_HASHER(b"\0" + entry), int(e["idx"]), sth.tree_size, [bytes.fromhex(p) for p in e["proof"]], sth.root) and verify_multiproof(
            {i: DEFAULT_HASHER(b"\0" + leaf(*row)) for i, row in rows.items()}, int(detail["count"]), [bytes.fromhex(p) for p in proof["path"]], bytes.fromhex(detail["root"]))
        if good:
            opened = {p for p, _ in rows.values()}
        count = int(detail["count"])
        point("Registration", FAILED if not good else PASSED if count <= LARGEST else OPEN,
              "the fingerprints shown are not the ones that were registered" if not good else
              f"{len(opened)} fingerprints belong to a document of about {max(1, round(count / 200)) * 100:,} words that is entry {int(e['idx'])} of the log" +
              ("" if count <= LARGEST else ". That is so much text that parts of it fit pages it has nothing to do with"))
    except WRONG:
        point("Registration", FAILED, "the file is damaged or is not such a proof")
        return {"points": points, "last": LAST}

    keys = {}
    try:
        log = trust and trust["log"]
        keys = {bytes.fromhex(w["key_id"]): (w["alg"], bytes.fromhex(w["public_key"])) for w in (trust or {}).get("witnesses", ())}
        if not log:
            point("Log", OPEN, "you gave no keys to compare with (trust.json)")
        else:
            point("Log", *((PASSED, "signed with the key you noted") if verify_tree_head(sth, bytes.fromhex(log["public_key"])) else (FAILED, "not signed with the key you noted")))
    except WRONG:
        point("Log", OPEN, "your trust.json cannot be read")
        log = None
    seen: dict[bytes, int] = {}
    try:
        cos = [cosig_from(c) for c in proof["cosignatures"]]
        if not log or not keys:
            point("Witnesses", OPEN, "you gave no witness keys to compare with")
        elif verify_witnessed(sth, bytes.fromhex(log["public_key"]), cos, keys, k):
            point("Witnesses", PASSED, f"at least {k} of the witnesses you know signed this state of the log")
            for raw, c in zip(proof["cosignatures"], cos):
                if raw.get("seen") and c.key_id in keys and verify_seen(sth, keys[c.key_id], c.key_id, int(raw["seen"]["at"]), bytes.fromhex(raw["seen"]["signature"])):
                    seen[c.key_id] = int(raw["seen"]["at"])
        else:
            point("Witnesses", FAILED, f"fewer than {k} of the witnesses you know signed this state of the log")
    except WRONG:
        point("Witnesses", FAILED, "the witnesses' signatures cannot be read")

    if texts is None:
        point("Page", OPEN, "you gave no copy of the page")
    else:
        share, there = max((passage(t, opened) for t in texts), key=lambda x: x[0], default=(0.0, set()))
        point("Page", PASSED if share >= QUOTED and opened else FAILED,
              f"{share:.0%} of a stretch of the page is text of the registered document" if there and opened else "none of the registered text stands on this page")

    # of the k earliest witnesses at least one is honest if fewer than k are not, so the text was there by the time of the k-th
    if len(seen) >= k and points[0]["result"] == PASSED:
        by = sorted(seen.values())[k - 1]
        text = f"registered no later than {_when(by)}, by the witnesses' own clocks"
        if uploaded is None:
            point("Date", OPEN, text + ". Compare this with the time the page was uploaded")
        else:
            point("Date", PASSED if by < uploaded else FAILED, text + (", before the upload" if by < uploaded else ", which is not before the upload"))
    else:
        point("Date", OPEN, f"the sender's log says {_when(sth.timestamp)}, but too few witnesses you know confirmed the time")
    return {"points": points, "last": LAST}


def load(data: bytes) -> dict:
    try:
        if len(data) > MOST or not isinstance(got := json.loads(data), dict):
            raise ValueError
        return got
    except (ValueError, RecursionError):
        raise ValueError("this is not a proof file") from None


def text(report: Mapping) -> str:
    return "\n".join([f"{p['result'].upper():<12} {p['name']}: {clean(p['why'], 300)}" for p in report["points"]] + ["", report["last"]])
