"""Files and mail that the server cannot open alone.

Sealed documents. The owner's own program encrypts the file and splits its key in two: one half goes to the server, the
other to the witnesses, encrypted to their keys. Each half alone says nothing about the key. When somebody opens the
document, a witness runs the same checks as gate.py on its own computer, with the log key and the log head it signed
itself, and only then passes its half on, encrypted to the person's key. So whoever runs the server can no longer open
such a file quietly: they would have to invent a person, and that leaves a signed release in the log the witness keeps.
The server and a witness together can open it. A file that was added in the console was seen by the server once. The
fingerprints that find copies are kept by the server: whoever has them can check a guess at a passage, not read the text.

Sealed mail. The sender's program or browser encrypts text and files to the keys of the people addressed and signs the
whole. The server sees who writes to whom, when, and how much, but not what, so it cannot compare it with the protected
documents either. Both are off until the privacy notice says so.

A page in the browser comes from the server; a dishonest server could send another one. `leaktrace open --keys` and
`leaktrace mail --keys` do not have that weakness. Keys are remembered at first use, and a changed one is refused.

    GET  /sealed/witnesses        the delivery keys of the witnesses, signed by them (open to everybody)
    POST /sealed                  administrator's program: {"doc_id", "title", "roles", "filename", "prints", "content_b64", "half", "halves"}
    POST /sealed/witness          a witness, signed: {"want": "work"} or its half for one release
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import time

from .gate import GateRefused, KeyReleaseGate, ReleaseRequest
from .pqcore import KEM, PQError, Recipient, WrappedKey, wrap
from .receipts import VERIFIERS, _field, key_id

TAG = b"leaktrace/sealed/v1"
MAX_KEYS = 400                  # message keys in one mail
MAX_MAIL = 22 * 1024 * 1024     # files are in base64 inside it, and it goes to the server in base64 again


def _central():
    from . import central
    return central


def _wrong(text: str) -> Exception:
    return _central().CentralError(text)


def allowed(c) -> bool:
    return bool((c.policy() or {}).get("sealed"))


def only(c) -> bool:
    """Nothing new that the server could read: neither documents nor mail."""
    return allowed(c) and bool((c.policy() or {}).get("sealed_only"))


def wrapped_json(w: WrappedKey) -> dict:
    return {"alg": w.alg, "kem_ciphertext": w.kem_ciphertext.hex(), "nonce": w.nonce.hex(), "ciphertext": w.ciphertext.hex()}


def wrapped_from(d: dict) -> WrappedKey:
    return WrappedKey(str(d["alg"]), *(bytes.fromhex(d[f]) for f in ("kem_ciphertext", "nonce", "ciphertext")))


def _wrapped(d) -> dict:
    """Only the known fields, in the known form."""
    w = wrapped_from(d)
    if w.alg not in KEM or len(w.kem_ciphertext) != KEM[w.alg][3] or len(w.nonce) != 12 or len(w.ciphertext) != 48:
        raise _wrong("not a wrapped key")
    return wrapped_json(w)


# --- a sealed document: made by the owner's program, put together by the person's ---
def _half_for(doc_id: str, sha: bytes) -> bytes:
    return TAG + b"/half" + _field(doc_id.encode()) + _field(sha)


def box_message(alg: str, public_key: bytes) -> bytes:
    return TAG + b"/box" + _field(alg.encode()) + _field(hashlib.sha384(public_key).digest())


def seal(doc_id: str, content: bytes, boxes: dict[str, dict], known: dict[str, tuple[str, bytes]]) -> dict:
    """``boxes``: what the server says the witnesses' delivery keys are. ``known``: the witnesses this computer trusts (trust.json)."""
    good = {k: b for k, b in boxes.items() if k in known and VERIFIERS[known[k][0]](
        known[k][1], box_message(b["alg"], bytes.fromhex(b["public_key"])), bytes.fromhex(b["signature"]))}
    if not good:
        raise PQError("no witness you trust has sent its delivery key yet; let one run (leaktrace cosign) and try again")
    key, theirs = secrets.token_bytes(32), secrets.token_bytes(32)
    data = _central()._seal(key, content, TAG + doc_id.encode())
    where = _half_for(doc_id, hashlib.sha384(data).digest())
    return {"content_b64": base64.b64encode(data).decode(), "half": bytes(a ^ b for a, b in zip(key, theirs)).hex(),
            "halves": {k: wrapped_json(wrap(bytes.fromhex(b["public_key"]), theirs, where, b["alg"])) for k, b in good.items()}}


def join(doc_id: str, package: bytes, halves: list[dict], box: Recipient, body: bytes) -> bytes:
    """The document from what the server kept and a witness's half. ``body``: that of the receipt the halves are bound to."""
    d, why = json.loads(package), None
    for w in halves:
        try:
            theirs = box.unwrap(wrapped_from(w), body)
            return _central()._open(bytes(a ^ b for a, b in zip(bytes.fromhex(d["half"]), theirs, strict=True)), base64.b64decode(d["content_b64"]), TAG + doc_id.encode())
        except Exception as e:  # noqa: BLE001  (one witness's wrong half must not hide another's right one)
            why = e
    raise PQError("the halves do not open this document") from why


# --- the server's side ---
def on(c, doc_id: str) -> bool:
    return bool(c.db.q("SELECT 1 FROM sealed_docs WHERE doc_id=?", (doc_id,)))


def witnesses(c) -> dict:
    return {"witnesses": {k: {"alg": a, "public_key": bytes(p).hex(), "signature": bytes(s).hex()} for k, a, p, s in c.db.q("SELECT key_id, alg, public_key, signature FROM witness_boxes")}}


def add(c, b: dict) -> dict:
    if not allowed(c):
        raise _wrong("tick sealed files and mail in the privacy settings first: the notice has to tell people about them")
    doc_id, half, prints = str(b["doc_id"]).strip(), bytes.fromhex(b["half"]), b.get("prints") or []
    halves = {k: _wrapped(w) for k, w in b["halves"].items() if k in witnesses(c)["witnesses"]}
    if not doc_id or len(half) != 32 or not halves:
        raise _wrong("a sealed document needs an ID, the server's half and one for a witness of this server")
    if not isinstance(prints, list) or len(prints) > 200_000 or not all(isinstance(x, int) and 0 <= x < 1 << 64 for x in prints):
        raise _wrong("bad fingerprint")
    package = json.dumps({"content_b64": base64.b64encode(base64.b64decode(b["content_b64"], validate=True)).decode(), "half": half.hex()}).encode()
    c.register_document(doc_id, str(b.get("title", "")) or doc_id, roles=[str(r) for r in b.get("roles") or ()], content=package, filename=str(b.get("filename", "")), prints=prints,
                        also=lambda: c.db.q("INSERT INTO sealed_docs(doc_id, halves) VALUES (?,?)", (doc_id, json.dumps(halves))))
    return {"doc_id": doc_id, "witnesses": len(halves), "fingerprinted": bool(prints)}


def halves(c, request: int) -> list[dict]:
    return [json.loads(w) for (w,) in c.db.q("SELECT wrapped FROM sealed_halves WHERE request=? ORDER BY witness", (request,))]


def _work(c, witness: str, size: int) -> dict:
    from .keyrequests import OPEN_FOR
    out, size = [], min(size, c.log.size)
    for idx, doc, kept in c.db.q("SELECT r.idx, r.doc_id, s.halves FROM key_requests r JOIN sealed_docs s ON s.doc_id = r.doc_id WHERE r.idx < ? AND r.asked_at > ? "
                                 "AND r.idx NOT IN (SELECT request FROM sealed_halves WHERE witness=?) ORDER BY r.idx", (size, int(c.clock()) - OPEN_FOR, witness)):
        half = json.loads(kept).get(witness)
        r = json.loads(c.db.q("SELECT detail FROM events WHERE idx=?", (idx,))[0][0]).get("receipt")
        keys = r and c.db.q("SELECT alg, public_key, kem_alg, kem_key FROM recipient_keys WHERE key_id=?", (r["ack"]["key_id"],))
        if not half or not keys:
            continue
        alg, pub, kem_alg, kem = keys[0]
        sha = hashlib.sha384(base64.b64decode(json.loads(c.kept_file(doc)[1])["content_b64"])).hexdigest()
        out.append({"request": idx, "receipt": r, "proof": [p.hex() for p in c.log.inclusion_proof(idx, size)], "half": half, "sha384": sha,
                    "recipient": {"alg": alg, "public_key": bytes(pub).hex(), "kem_alg": kem_alg, "kem_key": bytes(kem).hex()}})
    return {"open": out, "distributor": c.trust()["distributor"]}


def _witness(c, b: dict) -> dict:
    from .personal import signed_by_witness
    who, (alg, public_key) = signed_by_witness(c, b, TAG)
    if b["want"] == "work":
        box, there = b["box"], c.db.q("SELECT public_key FROM witness_boxes WHERE key_id=?", (who,))
        kem = bytes.fromhex(box["public_key"])
        if not VERIFIERS[alg](public_key, box_message(box["alg"], kem), bytes.fromhex(box["signature"])) or box["alg"] not in KEM:
            raise _wrong("the delivery key is not signed by the witness")
        if not there:
            c.db.q("INSERT INTO witness_boxes(key_id, alg, public_key, signature) VALUES (?,?,?,?) ON CONFLICT DO NOTHING", (who, box["alg"], kem, bytes.fromhex(box["signature"])))
        return _work(c, who, int(b["size"]))
    if b["want"] == "half":
        n = int(b["request"])
        if not c.db.q("SELECT 1 FROM key_requests r JOIN sealed_docs s ON s.doc_id = r.doc_id WHERE r.idx=?", (n,)):
            raise _wrong("no such request")
        c._tx(lambda: c.db.q("INSERT INTO sealed_halves(request, witness, wrapped) VALUES (?,?,?) ON CONFLICT DO NOTHING", (n, who, json.dumps(_wrapped(b["wrapped"])))))
        return {"kept": True}
    raise _wrong("unknown request")


def route(c, admin: bool, method: str, parts: list[str], body) -> dict | tuple:
    if method == "GET" and parts == ["witnesses"]:
        return witnesses(c)
    if method == "POST" and parts == ["witness"]:
        return _witness(c, body())
    if admin and method == "POST" and not parts:
        return add(c, body())
    return 404, {"error": "not found"}


# --- run by the witness ---
def witness_turn(signer, box: Recipient, w, state: dict, save, send) -> tuple[int, list[str]]:
    """Give this witness's half for every release that passes the gate here. ``w``: the witness with the head it signed last.
    Returns how many halves were given, and why others were not. What was given stays in ``state``."""
    from .personal import post_signed
    kid = key_id(signer.alg, signer.public_key())
    post = lambda b: post_signed(signer, kid, b, send, TAG)
    mine = {"alg": box.alg, "public_key": box.public_key().hex(), "signature": signer.sign(box_message(box.alg, box.public_key())).hex()}
    work, given, refused = post({"want": "work", "box": mine, "size": w.latest.tree_size if w.latest else 0}), state.setdefault("given", []), []
    if work["open"] and state.setdefault("distributor", work["distributor"]) != work["distributor"]:
        return 0, ["the key this server signs receipts with has changed; nothing is given until somebody has looked into it"]
    own, done = w.cosign(w.latest) if work["open"] else None, 0
    for o in work["open"]:
        r, who = _central().receipt_from(o["receipt"]), o["recipient"]
        try:
            half = box.unwrap(wrapped_from(o["half"]), _half_for(r.document_id.decode(), bytes.fromhex(o["sha384"])))
            keys = {key_id(who["alg"], bytes.fromhex(who["public_key"])): (who["alg"], bytes.fromhex(who["public_key"]))}
            gate = KeyReleaseGate(bytes.fromhex(state["distributor"]["public_key"]), w.log_public_key, {kid: (signer.alg, signer.public_key())}, 1, {r.document_id: half}, recipient_keys=keys)
            out = gate.release_wrapped(ReleaseRequest(r, w.latest, [own], [bytes.fromhex(p) for p in o["proof"]]), bytes.fromhex(who["kem_key"]), who["kem_alg"])
        except (GateRefused, PQError) as e:
            refused.append(f"request {o['request']}: {e}")
            continue
        given.append({"at": int(time.time()), "document": r.document_id.decode(), "log_index": r.log_index, "key_id": r.ack.key_id.hex()})
        save(state)
        post({"want": "half", "request": o["request"], "wrapped": wrapped_json(out)})
        done += 1
    return done, refused


# --- sealed mail: run by the people's programs; web/keys.js does the same ---
def _mail_context(sender: bytes) -> bytes:
    return TAG + b"/mail" + _field(sender)


def _mail_signed(sender: bytes, data: bytes, keys: dict[str, dict]) -> bytes:
    parts = [_field(bytes.fromhex(k)) + hashlib.sha384(w["alg"].encode() + b"\x00" + b"".join(bytes.fromhex(w[f]) for f in ("kem_ciphertext", "nonce", "ciphertext"))).digest()
             for k, w in sorted(keys.items())]
    return _mail_context(sender) + hashlib.sha384(data).digest() + b"".join(parts)


def seal_mail(signer, boxes: list[tuple[str, bytes]], message: dict) -> dict:
    """``boxes``: (alg, key) of everybody who shall read it, the sender included."""
    kid, key = key_id(signer.alg, signer.public_key()), secrets.token_bytes(32)
    data = _central()._seal(key, json.dumps(message).encode(), _mail_context(kid))
    if len(data) > MAX_MAIL:
        raise PQError("too large to seal: a sealed message carries about 16 MB of files")
    where = _mail_context(kid) + hashlib.sha384(data).digest()
    keys = {key_id(alg, public).hex(): wrapped_json(wrap(public, key, where, alg)) for alg, public in boxes}
    return {"content_b64": base64.b64encode(data).decode(), "from": kid.hex(), "keys": keys, "signature": signer.sign(_mail_signed(kid, data, keys)).hex()}


def open_mail(box: Recipient, sent: dict, sender: tuple[str, bytes]) -> dict:
    """``sender``: the signing key the reader knows for that person."""
    kid, data = key_id(*sender), base64.b64decode(sent["content_b64"])
    if kid.hex() != sent["from"] or not VERIFIERS[sender[0]](sender[1], _mail_signed(kid, data, sent["keys"]), bytes.fromhex(sent["signature"])):
        raise PQError("this message is not signed by the person it seems to come from")
    mine = sent["keys"].get(key_id(box.alg, box.public_key()).hex())
    if not mine:
        raise PQError("this message was not sealed for these keys")
    return json.loads(_central()._open(box.unwrap(wrapped_from(mine), _mail_context(kid) + hashlib.sha384(data).digest()), data, _mail_context(kid)))


def check_mail(c, me: int, ids, b: dict) -> tuple[dict, bytes]:
    """What the server can check without reading: whose keys these are, and that everybody addressed has one."""
    if not allowed(c):
        raise ValueError("sealed mail is switched off here")
    keys, data = {str(k): _wrapped(w) for k, w in b["keys"].items()}, base64.b64decode(b["content_b64"], validate=True)
    row = c.db.q("SELECT alg, public_key FROM recipient_keys WHERE key_id=? AND account_id=?", (str(b["from"]), me))
    if not row or not VERIFIERS[row[0][0]](bytes(row[0][1]), _mail_signed(bytes.fromhex(b["from"]), data, keys), bytes.fromhex(b["signature"])):
        raise ValueError("this message is not signed with a key of yours")
    have = {a for a, alg, kem in c.db.q("SELECT account_id, kem_alg, kem_key FROM recipient_keys") if key_id(alg, bytes(kem)).hex() in keys}
    if missing := [n for a, n in ids.items() if a not in have]:
        raise ValueError(f"{', '.join(missing)} could not open this: it is not sealed for a key of theirs")
    if len(keys) > MAX_KEYS:
        raise ValueError("too many keys in one message")
    return {"from": str(b["from"]), "keys": keys, "signature": str(b["signature"])}, data
