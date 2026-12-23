"""Key requests: a person signs for a document, the witnesses see the release in the log, and only then the key goes out.

The person's browser (web/keyrequests.js) or their own program signs an acknowledgement with keys the server never
had. The server logs the signed receipt and holds the document. When enough witnesses have cosigned a log head
that covers the receipt, gate.KeyReleaseGate checks everything again and wraps the key to the delivery key the
person named. So no key leaves this path without a release that outsiders have seen.

    GET  /me/keys                       the keys this person has enrolled
    GET  /key-requests                  a person: their own; the administrator: everybody's, and whether it is the only way
    POST /key-requests                  {"doc_id", "session_id", "issued_at", "ack"}  -> {"request", "receipt"}
    POST /key-requests/<n>/release      {}  -> {"filename", "receipt", "sealed"}; 409 while a check is still open
    POST /key-requests/policy           {"only_way": true}   administrator: documents leave the server in this way only

A request can be collected TIMES times (a download can break) within OPEN_FOR seconds, while the person's access lasts.
The administrator's own `POST /releases` stays possible in every case, and is logged like every release.
"""

from __future__ import annotations

import base64
import json
import secrets

from . import personal, sealed
from .gate import REASONS, GateRefused, KeyReleaseGate, ReleaseRequest
from .witness import verify_witnessed

TIMES = 3
OPEN_FOR = 7 * 86400
SHOWN = 50
WAITING = REASONS[2:4]      # these two pass by themselves when the witnesses have signed; every other failure is final


HALF = "no witness has given its half of the key yet"


class NotYet(Exception):
    """A check is still open: ask again later."""


def _central():
    from . import central
    return central


def only_way(c) -> bool:
    return bool(c.db.q("SELECT 1 FROM settings WHERE name='key_requests_only' AND value='yes'"))


def set_only_way(c, on: bool, k: int) -> None:
    if on and len(c.witness_keys()) < k:
        raise _central().CentralError(f"add {k} witness(es) first: without them nobody could open anything")

    def go():
        c.db.q("DELETE FROM settings WHERE name='key_requests_only'")
        c.db.q("INSERT INTO settings VALUES ('key_requests_only', ?)", ("yes" if on else "no",))
        c._event("key.policy", {"only_way": on})
    c._tx(go)


def ask(c, account_id: int, doc_id: str, session_id: str, issued_at: int, ack) -> dict:
    """The person's signature becomes a logged receipt. Nothing of the document goes out yet."""
    public_key, _, _ = c.acknowledged_with(account_id, issued_at, ack)
    c._stored(account_id, doc_id, session_id, held=True)
    draw = personal.draw_for(c, account_id, doc_id, ack.mark_commitment)

    def go(r):
        if draw is not None:        # one draw, one opening
            c.db.q("UPDATE personal_draws SET receipt=? WHERE id=?", (r.log_index, draw))
        c.db.q("INSERT INTO key_requests(idx, account_id, doc_id, asked_at) VALUES (?,?,?,?)", (r.log_index, account_id, doc_id, int(c.clock())))
    r = c.record_release(doc_id, account_id, session_id, issued_at, ack, public_key, also=go)
    return {"request": r.log_index, "receipt": _central().receipt_json(r)}


def _presented(c, idx: int, k: int) -> ReleaseRequest:
    """The receipt with the best head there is: one that enough witnesses signed, else the newest."""
    m = _central()
    r = m.receipt_from(json.loads(c.db.q("SELECT detail FROM events WHERE idx=?", (idx,))[0][0])["receipt"])
    try:
        sth, cos = c.witnessed_head(k)
        if r.log_index >= sth.tree_size:
            raise m.CentralError("not covered yet")
    except m.CentralError:
        sth = c.head()
        cos = c.cosignatures(sth.tree_size)
    return ReleaseRequest(r, sth, cos, c.log.inclusion_proof(r.log_index, sth.tree_size))


def _gate(c, doc_id: str, k: int, key: bytes) -> KeyReleaseGate:
    return KeyReleaseGate(c.distributor.public_key(), c.log_signer.public_key(), c.witness_keys(), k, {doc_id.encode(): key},
                          recipient_keys=c.recipient_keys())


def _over(c, asked_at: int, times: int) -> str:
    return "used" if times >= TIMES else "expired" if c.clock() >= asked_at + OPEN_FOR else ""


def status(c, k: int, account_id: int | None = None) -> list[dict]:
    """Each request with what the gate finds right now, newest first."""
    from .sharing import refusal
    where, args = ("WHERE r.account_id=? ", (account_id,)) if account_id is not None else ("", ())
    out = []
    for idx, account, name, doc, asked, times, last in c.db.q(
            "SELECT r.idx, r.account_id, a.name, r.doc_id, r.asked_at, r.times, r.last_at FROM key_requests r JOIN accounts a ON a.id = r.account_id "
            + where + f"ORDER BY r.idx DESC LIMIT {SHOWN}", args):
        req = _presented(c, idx, k)
        steps, open_ = [], False
        for reason, ok in _gate(c, doc, k, b"").steps(req):
            state = "passed" if ok else "waiting" if reason in WAITING else "failed"
            steps.append({"check": reason, "state": state})
            open_ = open_ or not ok
        steps += [{"check": r, "state": "not reached"} for r in REASONS[len(steps):6]]
        if sealed.on(c, doc):
            there = bool(sealed.halves(c, idx))
            steps.append({"check": HALF, "state": "passed" if there else "not reached" if open_ else "waiting"})
            open_ = open_ or not there
        ended = _over(c, asked, times) or refusal(c, account, doc)
        known = c.witness_keys()
        signed = sum(verify_witnessed(req.sth, c.log_signer.public_key(), [x], {x.key_id: known[x.key_id]}, 1) for x in req.cosignatures if x.key_id in known)
        out.append({"request": idx, "account_id": account, "name": name, "doc_id": doc, "asked_at": asked, "times": times, "times_left": max(0, TIMES - times),
                    "last_at": last, "ends": asked + OPEN_FOR, "steps": steps, "signed": signed, "needed": k,
                    "state": ended or ("ready" if not open_ else "failed" if any(s["state"] == "failed" for s in steps) else "waiting")})
    return out


def release(c, account_id: int, idx: int, k: int) -> dict:
    """The gate decides. Its refusals are logged, except that the witnesses have not signed yet."""
    m = _central()
    row = c.db.q("SELECT doc_id, asked_at, times FROM key_requests WHERE idx=? AND account_id=?", (idx, account_id))
    if not row:
        raise m.CentralError("you have no such request")
    doc, asked, times = row[0]
    if over := _over(c, asked, times):
        raise m.CentralError({"used": f"this key was already collected {TIMES} times; ask again", "expired": "this request is too old; ask again"}[over])
    filename, content = c._stored(account_id, doc, f"request-{idx}", held=True)
    req = _presented(c, idx, k)
    (alg, kem_key), = c.db.q("SELECT kem_alg, kem_key FROM recipient_keys WHERE key_id=? AND account_id=?", (req.receipt.ack.key_id.hex(), account_id))
    if personal.on(c, doc):
        content = personal.copy_for(c, doc, idx)
    extra = {}
    if sealed.on(c, doc):
        extra = {"halves": sealed.halves(c, idx)}
    key = secrets.token_bytes(32)
    try:
        w = _gate(c, doc, k, key).release_wrapped(req, bytes(kem_key), alg)
    except GateRefused as e:
        if e.reason in WAITING:
            raise NotYet(e.reason) from None
        c._tx(lambda: c._event("key.refused", {"request": idx, "why": e.reason}, account_id=account_id, doc_id=doc))
        raise m.AccessDenied(f"the key was refused: {e.reason}") from None

    if extra.get("halves") == []:       # a sealed document: the server's half alone opens nothing
        raise NotYet(HALF)

    def go():       # counted again inside: two requests at the same moment must not both be the last one
        n = c.db.q("SELECT times FROM key_requests WHERE idx=?", (idx,))[0][0]
        if n >= TIMES:
            raise m.CentralError("this key was already collected; ask again")
        c.db.q("UPDATE key_requests SET times=?, last_at=? WHERE idx=?", (n + 1, int(c.clock()), idx))
        c._event("key.released", {"request": idx, "time": n + 1, "head": req.sth.tree_size, "witnesses": len(req.cosignatures)}, account_id=account_id, doc_id=doc)
    c._tx(go)
    body = req.receipt.body()
    return extra | {"filename": filename, "receipt": m.receipt_json(req.receipt), "sealed": {
        "alg": w.alg, "kem_ciphertext": w.kem_ciphertext.hex(), "nonce": w.nonce.hex(), "ciphertext": w.ciphertext.hex(),
        "content_b64": base64.b64encode(m._seal(key, content, body)).decode()}}


def forget(c, account_id: int) -> None:
    c.db.q("DELETE FROM sealed_halves WHERE request IN (SELECT idx FROM key_requests WHERE account_id=?)", (account_id,))
    c.db.q("DELETE FROM key_requests WHERE account_id=?", (account_id,))


def route(c, k: int, me: int | None, method: str, parts: list[str], body) -> dict | list | tuple:
    """`me` is None for the administrator."""
    if method == "GET" and not parts:
        return {"requests": status(c, k, me), "only_way": only_way(c), "needed": k, "witnesses": len(c.witness_keys())}
    if method == "POST" and me is None and parts == ["policy"]:
        on = body().get("only_way")
        if not isinstance(on, bool):
            raise _central().CentralError("only_way must be true or false")
        set_only_way(c, on, k)
        return {"only_way": on}
    if method == "POST" and me is not None and not parts:
        b = body()
        return ask(c, me, str(b["doc_id"]), str(b["session_id"]), int(b["issued_at"]), _central().ack_from(b["ack"]))
    if method == "POST" and me is not None and len(parts) == 2 and parts[1] == "release":
        body()
        try:
            return release(c, me, int(parts[0]), k)
        except NotYet as e:
            return 409, {"error": "not yet: " + str(e), "waiting": True}
    return 404, {"error": "not found"}
