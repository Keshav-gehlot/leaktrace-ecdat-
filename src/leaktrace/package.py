"""Evidence packages: one file with everything somebody needs to check a finding, or a document's releases, without this
server and its database (docs/architecture/3_IMPLEMENTATION_SPEC.md, section 5). verify.py is the other side.

What goes in: the log entries concerned with their content, salt and proof of place; the newest state of the log with the
witnesses' signatures; the hash chain over all states for the outside pins; the public keys; the renewals with the
inventory and dates behind them; the found copy, if it is kept and asked for. Entries hold names and session data, so
a package is personal data: it is made for a finding or a document, never for the whole log, it can be encrypted to the
investigator's own key, and making one goes into the log.

A server can leave something out, and no check can find that. So the package says itself what was left out and why.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import re
import zipfile

from . import evidence, personal, pins, webwatch
from .pqcore import wrap
from .sealed import wrapped_json
from .verify import FORMAT, LAST, SEAL_TAG, SEALED
from .wire import CentralError, _seal, cosig_json, sth_json

PERSONAL = ("personal.fits", "personal.together")
MOST = 4000             # entries in one package: receipts with two signatures are about 20 KB each
README = f"""LeakTrace evidence package

What it holds
  manifest.json          the parts with their SHA-384, and what was left out
  entries.jsonl          the entries of the log, one in each line, with the proof of their place in it
  keys.json              public keys. Do not trust them: the check uses the keys that you noted yourself
  log/head.json          the state of the log that all proofs lead to, with the witnesses' signatures
  log/chain.json         the hash chain over all states of the log, for the pins held outside the server
  personal/match.json    for a match with personal copies: the wording that was found, and what the witnesses opened
  renewals/, inventory/  the renewals of the receipts, and the algorithms and end dates behind them, if there are any
  copies/                the copy as it was found, if it is in the package. IT IS A FILE FROM OUTSIDE: open it with care

How to check it, on any computer with LeakTrace, without the server:
  leaktrace verify --package THIS_FILE --trust trust.json --pins pins.json --k 2
  trust.json: the public keys, noted once with `leaktrace trust` and compared with the people who run the server and the witnesses
  pins.json:  read from the outside stores with `leaktrace pins`, by somebody who does not run the server

What it cannot show
  It does not show who passed a copy on. A copy can be stolen, shared or found on somebody's device for other reasons.
  Where a copy was found is the server's statement.
  A receipt without the person's own signature is the server's statement, too.
  The package cannot prove that nothing else exists. manifest.json says what was left out.

{LAST}
"""


def _rows(c, where: str, args: tuple) -> list[tuple]:
    return [(*r[:5], json.loads(r[5]), *r[6:]) for r in
            c.db.q(f"SELECT idx, kind, account_id, device_id, doc_id, detail, salt, at, state FROM events WHERE erased=0 AND {where} ORDER BY idx", args)]


def _copies(n: int) -> str:
    return f"{n} {'copy' if n == 1 else 'copies'} of the document"


def _choose(c, finding: int | None, doc: str, person: int | None) -> tuple[list[tuple], list[str], str]:
    """The entries that belong to it, and what is left out."""
    left, rows, end = [], [], c.log.size
    if finding is not None:
        rows = _rows(c, "idx=?", (finding,))
        if not rows or rows[0][1] not in c.ALERT_KINDS:
            raise CentralError("no such finding, or its content was erased")
        doc, end = rows[0][4] or "", finding
        rows += [r for r in _rows(c, "kind IN ('soc.case', 'web.gone', 'takedown.prepared', 'takedown.sent', 'takedown.closed') AND idx>?", (finding,)) if finding in (r[5].get("alert"), r[5].get("finding"))]
    if not doc and finding is None:
        raise CentralError("choose a finding or a document")
    released = _rows(c, "kind IN ('document.released', 'release.person') AND doc_id=?", (doc,)) if doc else []
    if doc and finding is None and not released and not c.db.q("SELECT 1 FROM documents WHERE doc_id=?", (doc,)):
        raise CentralError("no such document")
    copies = [r for r in released if r[1] == "document.released"]
    if later := [r for r in copies if r[0] > end]:
        left.append(f"{_copies(len(later))} handed over after the finding")
    if person is not None and (others := [r for r in copies if r[0] <= end and r[2] != person]):
        n = len({r[2] for r in others})
        left.append(f"{_copies(len(others))} handed to {n} other {'person' if n == 1 else 'people'}")
    if gone := c.db.q("SELECT COUNT(*) FROM events WHERE kind='document.released' AND erased=1 AND idx<?", (end,))[0][0]:
        left.append(f"{gone} erased record{'s' * (gone > 1)} of copies, of this or another document: the keeping time was over, or the person was erased")
    keep = {r[0] for r in copies if r[0] <= end and person in (None, r[2])}
    rows += [r for r in released if r[0] in keep or (r[1] == "release.person" and r[5].get("release") in keep)]
    people = {r[2] for r in rows if r[1] in ("document.released", "release.person") and r[2] is not None}
    if finding is not None and rows[0][2] is not None:
        people.add(rows[0][2])          # on whose device it was found
    rows += _rows(c, "kind='document.registered' AND doc_id=?", (doc,)) if doc else []
    for a in sorted(people):
        rows += _rows(c, "kind IN ('account.created', 'keys.enrolled') AND account_id=?", (a,))
    if finding is not None and rows[0][1] in PERSONAL:      # the rule, and every comparison there was, also those that led to nobody
        rows += _rows(c, "kind IN ('personal.rule', 'personal.look') AND doc_id=?", (doc,))
        rows += [r for r in _rows(c, "kind='personal.compared' AND doc_id=?", (doc,)) if r[5]["copy"] == rows[0][5]["copy"]]
    rows += _rows(c, "kind='evidence.policy'", ())[-1:]
    rows += [r for r in _rows(c, "kind='evidence.renewed'", ()) if keep & set(r[5].get("entries", ()))]
    if len(rows) > MOST:
        raise CentralError(f"this would be {len(rows)} entries, more than {MOST}: choose one person")
    return sorted({r[0]: r for r in rows}.values()), left, doc


def _head(c, k: int, need: int):
    """The newest state that enough witnesses signed, if it covers everything; else the newest one."""
    try:
        sth, cos = c.witnessed_head(k)
        if sth.tree_size >= need:
            return sth, cos
    except CentralError:
        pass
    sth = c.head()
    return sth, c.cosignatures(sth.tree_size)


def make(c, k: int, finding: int | None = None, doc: str = "", person: int | None = None, copy: bool = False, to: int | None = None, by: int | None = None) -> dict:
    """`to`: encrypt it to this person's delivery key. `by`: the member of the security team who asks; None: the administrator."""
    if c.log_signer is None:
        raise CentralError("server has no log signing key")
    line = lambda o: json.dumps(o, sort_keys=True, ensure_ascii=False).encode()     # noqa: E731
    parts: dict[str, bytes] = {"READ_ME.txt": README.encode()}
    if copy and finding is not None:
        got = webwatch.copy(c, finding, by)                 # logged by itself; before the state of the log is taken
        parts[f"copies/{got['filename']}"] = base64.b64decode(got["content_b64"])
    # no lock: the log only grows, so a proof that leads to one state stays right
    rows, left, doc = _choose(c, finding, doc, person)
    c.head()                             # so that the newest entries are covered by a signed state, too
    sth, cos = _head(c, k, rows[-1][0] + 1)
    proof = lambda i, n: [p.hex() for p in c.log.inclusion_proof(i, n)]         # noqa: E731
    out, receipts = [], []
    match = next((r for r in rows if r[0] == finding and r[1] in PERSONAL), None)
    if match:
        rule, compared = personal.evidence(c, doc, match[5]["copy"])
        parts["personal/match.json"] = line(compared)
    for idx, kind, account, device, d, detail, salt, at, state in rows:
        e = {"idx": idx, "kind": kind, "proof": proof(idx, sth.tree_size)}
        if kind == "document.released":     # the entry is the receipt; the person stands in the entry after it
            e["detail"] = {"receipt": detail["receipt"]}
            receipts.append(idx)
        elif kind == "personal.rule":       # these two are entries of their own, too
            e["detail"] = {"rule": rule}
        elif kind == "personal.look":       # what other files said is not needed, and is not shown
            e["detail"] = {"look": detail["look"], "part": detail["segment"]}
        else:
            e |= {"at": at, "account_id": account, "device_id": device, "doc_id": d, "detail": detail, "salt": bytes(salt).hex()} | ({"state": state} if state else {})
        out.append(line(e))
    parts["entries.jsonl"] = b"\n".join(out) + b"\n"
    parts["log/head.json"] = line({"sth": sth_json(sth), "cosignatures": [cosig_json(x) for x in cos]})
    sizes, covering = [n for (n,) in c.db.q("SELECT tree_size FROM heads ORDER BY tree_size")], {}
    for i in receipts:
        at = next((p for p, n in enumerate(sizes) if n > i), None)
        if at is not None:
            covering[str(i)] = {"position": at, "sth": sth_json(c._stored_head(sizes[at])), "proof": proof(i, sizes[at])}
    parts["log/chain.json"] = line({"digests": [x.hex() for x in pins._digests(c)], "covering": covering})
    signers = {json.loads(line_)["detail"]["key_id"] for line_ in out if json.loads(line_)["kind"] == "keys.enrolled"}
    parts["keys.json"] = line(c.trust() | {"people": [
        {"key_id": r["key_id"], "account_id": r["account_id"], "alg": r["alg"], "public_key": bytes(r["public_key"]).hex()}
        for r in c.records.read("recipient_keys") if r["key_id"] in signers]})
    conf = evidence.configured(c)
    if conf and receipts:
        parts["inventory/policy.json"] = json.dumps(conf, sort_keys=True).encode()      # the bytes whose hash is in the log
        links: dict[str, list] = {}
        for i, link in c.db.q("SELECT idx, link FROM renewals ORDER BY idx, seq"):
            if i in covering or i in receipts:
                links.setdefault(str(i), []).append(json.loads(link))
        if links:
            parts["renewals/links.json"] = line(links)
    parts["manifest.json"] = json.dumps({
        "format": FORMAT, "made_at": int(c.clock()), "about": {"finding": finding, "document": doc or None, "person": person}, "left_out": left,
        "parts": {n: hashlib.sha384(b).hexdigest() for n, b in sorted(parts.items())}}, indent=1, ensure_ascii=False).encode()
    f = io.BytesIO()
    with zipfile.ZipFile(f, "w", zipfile.ZIP_DEFLATED) as z:
        for n, b in sorted(parts.items()):
            z.writestr(zipfile.ZipInfo(n, (1980, 1, 1, 0, 0, 0)), b, zipfile.ZIP_DEFLATED)
    data = f.getvalue()
    if to is not None:
        data = _to(c, to, data)
    sha = hashlib.sha384(data).hexdigest()
    index = c._tx(lambda: c._event("package.made", {"finding": finding, "person": person, "count": len(rows), "copy": any(n.startswith("copies/") for n in parts),
                                                    "encrypted_for": to, "sha384": sha}, account_id=by, doc_id=doc or None))
    name = f"finding-{finding}" if finding is not None else re.sub(r"[^\w.-]+", "_", doc)[:80]
    return {"filename": f"{name}.ltp", "content_b64": base64.b64encode(data).decode(), "sha384": sha, "log_index": index, "entries": len(rows), "left_out": left}


def _to(c, person: int, data: bytes) -> bytes:
    boxes = c.records.read("recipient_keys", "account_id=?", (person,))
    if not boxes:
        raise CentralError("this person has no keys of their own yet, so nothing can be encrypted to them")
    box, key = max(boxes, key=lambda r: r["added_at"]), os.urandom(32)
    head = json.dumps(wrapped_json(wrap(bytes(box["kem_key"]), key, SEAL_TAG, box["kem_alg"]))).encode()
    return SEALED + len(head).to_bytes(4, "big") + head + _seal(key, data, SEAL_TAG + head)
