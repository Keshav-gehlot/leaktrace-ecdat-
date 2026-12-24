"""Personal copies. EXPERIMENTAL: off by default, not reviewed by a cryptographer, a match is a lead and never proof.

Everybody who opens such a document gets it in a wording of their own (wording.py): "for example" here, "for instance" there.
When a copy is found, the wording in it is compared with who received which. The way there is the candidate in
docs/paper/EMBEDDING_PROTOCOL.md, direction 5, with the witnesses as dealers:

1. The administrator picks the places in the document. The server encrypts both wordings of each place under its own key and
   logs a hash of all that, and of the scoring rule, before anybody gets a copy.
2. A person asks with their own keys. A witness draws which wordings they get and tells the person; the server learns only that
   it happened. The person signs over the witness's commitment, and after the usual checks (gate.py) their own computer
   puts the document together (`leaktrace open --keys`).
3. A leaked copy is read by the server. Each witness compares it with what it drew, in private, and opens the draw of a
   person only when it fits. Then everybody can check the result against the log.

A server that acts alone cannot make up a match, as long as the person's computer knows the real witness: it learns a draw only
from a fit, the witness signs which key it sent the draw to, and it keeps the limits and the rule itself. A computer that has
never seen the witness believes the server about who that is. The server and a witness together can make one up, unless there are several witnesses who draw
(``dealers``). What the witnesses send travels through the server encrypted to the person's ML-KEM key, so unlike in the paper's
model the draw is hidden only as long as ML-KEM holds. Whoever swaps the wordings again, or rewrites the text, removes the mark.
People who compare their copies and mix them: from TWO places on, one of two still fits alone. A witness that draws alone also
compares two and three copies together: from PAIR places on two people, from THREE on three people are reported as a group, and
at least one copy of a reported group was used. docs/PERSONAL_COPIES_PROOF.md has the proofs, proofs/ the machine-checked part.
Once a draw was opened, or a group was reported, the server knows something about those draws. The witness never uses them against
anybody again for another file.

    GET  /personal                    administrator, soc: the documents, who has a copy, what was compared
    POST /personal/<doc>/places       administrator: {"own": [["wording", "other"], ...]}: what could be swapped; changes nothing
    POST /personal/<doc>              administrator: {"keep": [numbers], "own": ..., "dealers": 1}
    POST /personal/<doc>/compare      administrator, soc: {"content_b64" or "text", "source"}
    POST /personal/<doc>/ask          a person: {"key_id"} -> what the witnesses sent them, once it is there
    POST /personal/witness            a witness, signed: {"want": "work"} or an answer
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import time
from collections import defaultdict

from . import embedding, opening, sealed, sharing, wording
from .accusation import (GUILTY, P_ONE, SCALE, AccusationError, Parameters, Segment, by_chance, false_accusation_bound, group_bound, judge, mark_commitment, odds_for,
                         one_of_two, parameters, score, threshold_for, together)
from .extract import Unreadable, inside, text_of
from .lettermark import MarkError, Skeleton
from .pqcore import WrappedKey, wrap
from .receipts import VERIFIERS, _field
from .wire import MAX_SKEW, AccessDenied, CentralError, _open, _seal, receipt_from

TAG = b"leaktrace/personal/v1"
RATE = 1e-3                     # the chance of ever naming somebody whose copy it is not, for one document, as long as
RECEIPTS, COPIES = 100, 10      # at most so many copies are given out and so many files compared
LEAST = 32                      # places for each witness that draws
# Places from which people who mix their copies are found in at least 99.5 of 100 cases, whatever they do (proofs/Numbers.v). One witness draws.
PAIR, TWO, THREE = 83, 160, 204                 # two of them as a pair, one of the two alone, three of them as a group
RAW = ("personal.rule", "personal.package")     # logged as they are, not as a salted hash, so that a judge can use the proofs
MOST = 2000
USED = "used"                   # in place of an opened draw: known since another file, so it was not compared


def _wrong(text: str) -> Exception:
    return CentralError(text)


# --- what a document needs ---
def _params(d: dict) -> Parameters:
    return Parameters(d["document_id"].encode(), d["coalition"], (P_ONE // 2,) * d["places"], d["threshold"], bytes.fromhex(d["salt"]), d["segments"], d["faulty"],
                      tuple(d.get("odds", ())))


def _params_json(p: Parameters) -> dict:
    return {"document_id": p.document_id.decode(), "coalition": p.coalition, "places": len(p.bias), "threshold": p.threshold, "salt": p.salt.hex(),
            "segments": p.segments, "faulty": p.faulty} | ({"odds": list(p.odds)} if p.odds else {})


def _bound(p: Parameters) -> float:
    """The chance that ever anybody is reported for this document, alone or in a group, whose copy was not used."""
    return false_accusation_bound(p, 2 * RECEIPTS * COPIES) + group_bound(p, RECEIPTS, COPIES)


_pairs = lambda two: [[a.hex(), b.hex()] for a, b in two]
_back = lambda two: tuple((bytes.fromhex(a), bytes.fromhex(b)) for a, b in two)


def _release_json(r: opening.Release) -> dict:
    return {"skeleton": base64.b64encode(r.skeleton.data).decode(), "ciphertexts": _pairs(r.package.ciphertexts), "key_hashes": _pairs(r.package.key_hashes)}


def _release(doc_id: str, d: dict) -> opening.Release:
    return opening.Release(Skeleton(base64.b64decode(d["skeleton"]), len(d["ciphertexts"])),
                           embedding.Package(doc_id.encode(), _back(d["ciphertexts"]), _back(d["key_hashes"])), "wording")


def record(c, kind: str, doc_id: str) -> tuple[bytes, dict]:
    """What the log must hold for a document's rule or package (RAW), from what is stored."""
    d = _load(c, doc_id)
    entry = _params(d["params"]).entry() if kind == "personal.rule" else _release(doc_id, d["release"]).entry()
    return entry, {"places": d["params"]["places"], "dealers": d["dealers"], "experimental": True}


def on(c, doc_id: str) -> bool:
    return bool(c.db.q("SELECT 1 FROM personal_docs WHERE doc_id=?", (doc_id,)))


def _load(c, doc_id: str) -> dict:
    row = c.db.q("SELECT sealed, params_idx, dealers FROM personal_docs WHERE doc_id=?", (doc_id,))
    if not row or not c.master_key:
        raise _wrong("this document has no personal copies")
    d = json.loads(_open(c.master_key, bytes(row[0][0]), TAG + doc_id.encode()))
    return d | {"params_idx": row[0][1], "dealers": json.loads(row[0][2])}


def suggest(c, doc_id: str, own) -> dict:
    if sealed.on(c, doc_id):
        raise _wrong("this document is sealed: the server cannot read it")
    try:
        found = wording.places(c.kept_file(doc_id)[1], own)
    except MarkError as e:
        raise _wrong(str(e)) from e
    return {"places": [vars(p) for p in found], "needed": LEAST, "for_pair": PAIR, "for_two": TWO, "for_three": THREE, "witnesses": len(c.witness_keys())}


def switch_on(c, doc_id: str, keep: list[int], own, dealers: int = 1) -> dict:
    if not (c.policy() or {}).get("personal_copies"):
        raise _wrong("tick personal copies in the privacy settings first: the notice has to tell people about them")
    if on(c, doc_id):
        raise _wrong("this document has personal copies already; a new wording needs a new document")
    if dealers not in (1, 3, 5) or len(c.witness_keys()) < dealers:
        raise _wrong("1, 3 or 5 witnesses can draw the wordings, and so many must be registered")
    if sealed.on(c, doc_id):
        raise _wrong("this document is sealed: the server cannot read it, so it cannot change its wording")
    data = c.kept_file(doc_id)[1]
    try:
        there = {p.n for p in wording.places(data, own)}
        keep = sorted(there & set(keep))[:MOST]
        keep = keep[:len(keep) - len(keep) % dealers]
        if len(keep) < LEAST * dealers:
            raise _wrong(f"{len(keep)} places are too few: {LEAST * dealers} are needed. Keep more of them, or add wordings of your own")
        skeleton, versions = wording.prepare(data, keep, own)
    except MarkError as e:
        raise _wrong(str(e)) from e
    bias = [P_ONE // 2] * len(versions)
    package, keys = embedding.publish(doc_id.encode(), versions)
    release = opening.Release(skeleton, package, "wording")
    n, alone = len(bias), dealers == 1             # only a witness that draws alone holds whole copies and can compare them together
    params = parameters(doc_id.encode(), 1 + (n >= PAIR) + (n >= THREE) if alone else 1, bias, threshold_for(bias, RATE / 2 if alone else RATE, 2 * RECEIPTS * COPIES, dealers),
                        dealers, (dealers - 1) // 2, odds_for(RECEIPTS, COPIES, RATE / 2) if alone else ())
    kept = _seal(c.master_key, json.dumps({"params": _params_json(params), "release": _release_json(release), "keys": _pairs(keys)}).encode(),
                              TAG + doc_id.encode())
    drawn_by = [k.hex() for k in list(c.witness_keys())[:dealers]]

    def go():
        what = {"places": len(versions), "dealers": drawn_by, "experimental": True}
        idx = c._append("personal.rule", params.entry(), what, doc_id=doc_id)
        c._append("personal.package", release.entry(), what, doc_id=doc_id)
        c.db.q("INSERT INTO personal_docs(doc_id, sealed, params_idx, dealers, made_at) VALUES (?,?,?,?,?)",
               (doc_id, kept, idx, json.dumps(drawn_by), int(c.clock())))
    c._tx(go)
    return {"places": n, "bound": _bound(params), "leakers": params.coalition} | ({"one_of_two": one_of_two(n, params.threshold)} if alone and n >= TWO else {})


# --- a person's copy ---
def ask(c, account_id: int, doc_id: str, key: str) -> dict:
    """The draw for one person and one opening: asked for once, answered when the witnesses have drawn."""
    if not on(c, doc_id):
        from . import keyrequests           # the server only: the app has no such module
        c._document(doc_id)
        return {"personal": False, "sealed": sealed.on(c, doc_id), "by_request": keyrequests.only_way(c)}
    if why := sharing.refusal(c, account_id, doc_id):
        raise AccessDenied(f"you may not open this document: {why}")
    if not c.db.q("SELECT 1 FROM recipient_keys WHERE key_id=? AND account_id=?", (key, account_id)):
        raise _wrong("that signing key is not enrolled for you")
    d = _load(c, doc_id)

    def go():
        row = c.db.q("SELECT id FROM personal_draws WHERE doc_id=? AND account_id=? AND key_id=? AND receipt IS NULL", (doc_id, account_id, key))
        if row:
            return row[0][0]
        if c.db.q("SELECT COUNT(*) FROM personal_draws WHERE doc_id=?", (doc_id,))[0][0] >= RECEIPTS:
            raise _wrong(f"{RECEIPTS} personal copies of this document were given out already: with more, a wrong match would be too likely")
        n = c.db.insert("INSERT INTO personal_draws(doc_id, account_id, key_id, asked_at) VALUES (?,?,?,?)", (doc_id, account_id, key, int(c.clock())))
        c._event("personal.asked", {"draw": n}, account_id=account_id, doc_id=doc_id)
        return n
    n = c._tx(go)
    shares = c.db.q("SELECT segment, share FROM personal_shares WHERE draw=? ORDER BY segment", (n,))
    ready = len(shares) == d["params"]["segments"]
    keys = {k.hex(): v for k, v in c.witness_keys().items()}
    return {"personal": True, "draw": n, "ready": ready} | ({"params": d["params"], "shares": [json.loads(s) for _, s in shares], "dealers": d["dealers"],
        "witnesses": {k: {"alg": keys[k][0], "public_key": keys[k][1].hex()} for k in d["dealers"] if k in keys}} if ready else {})


def draw_for(c, account_id: int, doc_id: str, mark: bytes) -> int | None:
    """The draw that a person's signature commits to; None for a document without personal copies."""
    if not on(c, doc_id):
        return None
    for n in [n for (n,) in c.db.q("SELECT id FROM personal_draws WHERE doc_id=? AND account_id=? AND receipt IS NULL", (doc_id, account_id))]:
        parts = [bytes.fromhex(x) for (x,) in c.db.q("SELECT commitment FROM personal_shares WHERE draw=? ORDER BY segment", (n,))]
        if parts and mark == mark_commitment(parts):
            return n
    raise _wrong("this document is given out as personal copies. Open it on a computer with: leaktrace open --keys")


def copy_for(c, doc_id: str, receipt: int) -> bytes:
    """What the person's own program puts together: the document with gaps, both wordings encrypted, and the masked keys."""
    d = _load(c, doc_id)
    row = c.db.q("SELECT id FROM personal_draws WHERE receipt=?", (receipt,))
    if not row:
        raise _wrong("this request was made before the document got personal copies; ask again")
    pads = [_back(json.loads(_open(c.master_key, bytes(p), TAG + b"pads"))) for (p,) in
            c.db.q("SELECT pads FROM personal_shares WHERE draw=? ORDER BY segment", (row[0][0],))]
    return json.dumps(d["release"] | {"masked": _pairs(embedding.transfer(_back(d["keys"]), pads))}).encode()


# --- run by the person's program ---
def _context(doc_id: str, draw: int, segment: int) -> bytes:
    return TAG + b"/share" + _field(doc_id.encode()) + f"{draw}/{segment}".encode()


def _sent(where: bytes, kem_key: bytes, share: dict) -> bytes:
    """What a witness signs about a draw: also to whose key it went, so that a server in between cannot read it and pass it on."""
    return TAG + b"/sent" + _field(where) + _field(hashlib.sha384(kem_key).digest()) + json.dumps({k: share[k] for k in ("commitment", "wrapped", "sealed_b64")}, sort_keys=True,
                                                                        separators=(",", ":")).encode()


def receive(got: dict, doc_id: str, box, witnesses: dict[str, tuple[str, bytes]]) -> tuple[Parameters, list[embedding.Share], bytes]:
    """Open what the witnesses sent and check it. The last value is what the person signs. ``witnesses``: those this computer knows."""
    params, shares = _params(got["params"]), []
    if params.document_id != doc_id.encode() or len(got["shares"]) != params.segments or len(set(got["dealers"])) != params.segments:
        raise AccusationError("the draw is for another document")
    for j, (s, name) in enumerate(zip(got["shares"], got["dealers"])):
        where, w = _context(doc_id, got["draw"], j), s["wrapped"]
        if name not in witnesses or not VERIFIERS[witnesses[name][0]](witnesses[name][1], _sent(where, box.public_key(), s), bytes.fromhex(s["signature"])):
            raise AccusationError("a witness this computer knows did not send this draw to your key. Tell your administrator")
        key = box.unwrap(WrappedKey(w["alg"], *(bytes.fromhex(w[f]) for f in ("kem_ciphertext", "nonce", "ciphertext"))), where)
        d = json.loads(_open(key, base64.b64decode(s["sealed_b64"]), where))
        shares.append(embedding.Share(Segment(tuple(map(int, d["bits"])), bytes.fromhex(d["salt"])), tuple(map(bytes.fromhex, d["pads"]))))
    return params, shares, embedding.accept(params, shares, [bytes.fromhex(s["commitment"]) for s in got["shares"]])


def finish(content: bytes, doc_id: str, shares: list[embedding.Share]) -> bytes:
    d = json.loads(content)
    return _release(doc_id, d).finish(shares, _back(d["masked"]))


# --- a witness: draws, keeps what it drew, compares in private ---
def witness_state(folder, name: str, seed: bytes):
    """(what this witness drew so far, a function that saves it): a file only the holder of the witness's key can read."""
    from .keystore import replace_private
    path, key = folder / f"{name}.draws", hashlib.sha384(TAG + b"/state" + seed).digest()[:32]
    state = json.loads(_open(key, path.read_bytes(), TAG)) if path.exists() else {}
    return state, lambda s: replace_private(path, _seal(key, json.dumps(s).encode(), TAG))


def _signed(body: dict, tag: bytes = TAG) -> bytes:
    return tag + b"/witness" + json.dumps({k: v for k, v in body.items() if k != "signature"}, sort_keys=True, separators=(",", ":")).encode()


def post_signed(signer, key: bytes, body: dict, send, tag: bytes = TAG):
    body = body | {"witness": key.hex(), "at": int(time.time())}
    return send(body | {"signature": signer.sign(_signed(body, tag)).hex()})


def signed_by_witness(c, b: dict, tag: bytes = TAG) -> tuple[str, tuple[str, bytes]]:
    """(key ID, public key) of the registered witness who signed this request just now."""
    key = str(b.get("witness", ""))
    known = {k.hex(): v for k, v in c.witness_keys().items()}
    if key not in known or not VERIFIERS[known[key][0]](known[key][1], _signed(b, tag), bytes.fromhex(str(b.get("signature", "")))):
        raise AccessDenied("not signed by a registered witness")
    if abs(int(b["at"]) - c.clock()) > MAX_SKEW:
        raise CentralError("this computer's clock differs too much from the server's")
    return key, known[key]


def witness_turn(signer, key: bytes, state: dict, save, send) -> int:
    """One round of a witness's work; the number of things done. ``state`` is kept by ``save`` before anything leaves."""
    post = lambda body: post_signed(signer, key, body, send)
    work, done = post({"want": "work"}), 0
    rules, drawn, seen = (state.setdefault(k, {}) for k in ("rules", "drawn", "seen"))
    symbols = lambda text: [{"0": 0, "1": 1}.get(x) for x in text]

    def count(doc: str, text: str) -> None:      # counted here too: a server that may try any number of files would hit a fit in the end
        files = seen.setdefault(doc, [])
        if text not in files:
            if len(files) >= COPIES:
                raise AccusationError(f"{COPIES} files were compared for {doc} already; this witness compares no more")
            files.append(text)
            save(state)
    for w in work["draws"]:
        params, name = _params(w["params"]), f"{w['draw']}/{w['segment']}"
        doc = params.document_id.decode()
        # one rule for each document, and a strict one: with a weak rule, or a new one for each person, the server could learn a draw
        if doc not in rules and (params.bias != (P_ONE // 2,) * len(params.bias) or len(params.odds) > 2 or _bound(params) > RATE):
            raise AccusationError(f"the rule for {doc} is too weak; this witness draws nothing for it")
        if rules.setdefault(doc, params.commitment().hex()) != params.commitment().hex():
            raise AccusationError(f"the server changed the rule for {doc}; this witness draws nothing more for it")
        if name in drawn:
            continue
        if sum(d["document"] == doc for d in drawn.values()) >= RECEIPTS:
            raise AccusationError(f"{RECEIPTS} copies of {doc} were drawn already; this witness draws no more")
        pads, share, commitment = embedding.deal(params, w["segment"])
        drawn[name] = {"document": doc, "bits": "".join(map(str, share.segment.bits)), "salt": share.segment.salt.hex()}
        save(state)
        secret, where = secrets.token_bytes(32), _context(doc, w["draw"], w["segment"])
        wrapped = wrap(bytes.fromhex(w["kem_key"]), secret, where, w["kem_alg"])
        body = json.dumps(drawn[name] | {"pads": [p.hex() for p in share.pads]}).encode()
        sent = {"commitment": commitment.hex(), "sealed_b64": base64.b64encode(_seal(secret, body, where)).decode(),
                "wrapped": {"alg": wrapped.alg, "kem_ciphertext": wrapped.kem_ciphertext.hex(), "nonce": wrapped.nonce.hex(), "ciphertext": wrapped.ciphertext.hex()}}
        sent["signature"] = signer.sign(_sent(where, bytes.fromhex(w["kem_key"]), sent)).hex()
        post({"want": "draw", "draw": w["draw"], "segment": w["segment"], "pads": _pairs(pads), "share": sent})
        done += 1
    for w in work["compare"]:
        params, mine = _params(w["params"]), drawn.get(f"{w['draw']}/{w['segment']}")
        if not mine or rules.get(mine["document"]) != params.commitment().hex():
            continue
        segment = Segment(tuple(map(int, mine["bits"])), bytes.fromhex(mine["salt"]))
        used = mine.get("used", w["found"]) != w["found"]         # known to the server since another file: a fit with this one would prove nothing
        if used:
            got = segment.commitment(params, w["segment"])
        else:
            count(mine["document"], w["found"])
            got = opening.answer(params, w["segment"], segment, symbols(w["found"]))
        if isinstance(got, Segment):
            mine["used"] = w["found"]
            save(state)
        post({"want": "compared", "copy": w["copy"], "draw": w["draw"], "segment": w["segment"], "commitment": got.hex() if isinstance(got, bytes) else "",
              "opened": {"bits": mine["bits"], "salt": mine["salt"]} if isinstance(got, Segment) else None, "used": used})
        done += 1
    for w in work.get("together", ()):
        params, mine = _params(w["params"]), {n: drawn.get(f"{n}/0") for n in w["draws"]}
        doc = params.document_id.decode()
        if not params.odds or rules.get(doc) != params.commitment().hex() or any(
                not m or m["document"] != doc or m.get("used", w["found"]) != w["found"] for m in mine.values()):
            continue
        count(doc, w["found"])
        found, words = symbols(w["found"]), {n: tuple(map(int, m["bits"])) for n, m in mine.items()}
        alone = any(score(params.bias, x, found) > params.threshold for x in words.values())
        best = None if alone else together(params, words, found)
        if best:                                 # the answer says a little about every draw there is, so none of them is used for another file
            for m in drawn.values():
                if m["document"] == doc:
                    m.setdefault("used", w["found"])
            save(state)
        names, alike, slips = best or ((), 0, 0)
        post({"want": "together", "copy": w["copy"], "draws": list(names), "alike": alike, "slips": slips})
        done += 1
    return done


def _witness(c, b: dict) -> dict:
    key, _ = signed_by_witness(c, b)
    docs = {d: json.loads(w).index(key) for d, w in c.db.q("SELECT doc_id, dealers FROM personal_docs") if key in json.loads(w)}
    if b["want"] == "work":
        rules, out = {d: _load(c, d)["params"] for d in docs}, {"draws": [], "compare": [], "together": []}
        for n, d, alg, kem in c.db.q("SELECT p.id, p.doc_id, r.kem_alg, r.kem_key FROM personal_draws p JOIN recipient_keys r ON r.key_id = p.key_id WHERE p.receipt IS NULL"):
            if d in docs and not c.db.q("SELECT 1 FROM personal_shares WHERE draw=? AND segment=?", (n, docs[d])):
                out["draws"].append({"draw": n, "segment": docs[d], "params": rules[d], "kem_alg": alg, "kem_key": bytes(kem).hex()})
        for i, d, found in c.db.q("SELECT id, doc_id, found FROM personal_copies"):
            if d in docs:
                for (n,) in c.db.q("SELECT id FROM personal_draws WHERE doc_id=? AND receipt IS NOT NULL AND id NOT IN "
                                   "(SELECT draw FROM personal_answers WHERE copy=? AND segment=?)", (d, i, docs[d])):
                    out["compare"].append({"copy": i, "draw": n, "segment": docs[d], "params": rules[d], "found": found})
                if draws := _to_group(c, d, i, rules[d]):
                    out["together"].append({"copy": i, "draws": draws, "params": rules[d], "found": found})
        return out
    if b["want"] == "together":
        return _grouped(c, b, docs)
    draw, segment = int(b["draw"]), int(b["segment"])
    row = c.db.q("SELECT doc_id, account_id FROM personal_draws WHERE id=? AND account_id IS NOT NULL", (draw,))
    if not row or docs.get(row[0][0]) != segment:
        raise CentralError("that is not yours to draw or to compare")
    doc, account = row[0]
    if b["want"] == "draw":
        sent = {k: b["share"][k] for k in ("commitment", "wrapped", "sealed_b64", "signature")}
        pads, commitment = _back(b["pads"]), bytes.fromhex(sent["commitment"])
        p = _load(c, doc)["params"]
        if len(pads) != p["places"] // p["segments"] or any(len(x) != embedding.KEY_LEN for two in pads for x in two) or len(commitment) != 48:
            raise CentralError("the draw does not fit the document")
        c._tx(lambda: c.db.q("INSERT INTO personal_shares(draw, segment, commitment, pads, share) VALUES (?,?,?,?,?) ON CONFLICT DO NOTHING",
                             (draw, segment, commitment.hex(), _seal(c.master_key, json.dumps(b["pads"]).encode(), TAG + b"pads"), json.dumps(sent))))
        return {"kept": True}
    if b["want"] == "compared":
        copy, (committed,) = int(b["copy"]), c.db.q("SELECT commitment FROM personal_shares WHERE draw=? AND segment=?", (draw, segment))[0]
        if not c.db.q("SELECT 1 FROM personal_copies p, personal_draws d WHERE p.id=? AND p.doc_id=? AND d.id=? AND d.receipt IS NOT NULL", (copy, doc, draw)):
            raise CentralError("no such copy")
        opened, used = b.get("opened"), bool(b.get("used"))
        if opened and not used:
            s = Segment(tuple(map(int, opened["bits"])), bytes.fromhex(opened["salt"]))
            if s.commitment(_params(_load(c, doc)["params"]), segment).hex() != committed:
                raise CentralError("that is not what the witness committed to")
        elif b.get("commitment") != committed:
            raise CentralError("that is not what the witness committed to")

        def go():
            c.db.q("INSERT INTO personal_answers(copy, draw, segment, opened) VALUES (?,?,?,?) ON CONFLICT DO NOTHING",
                   (copy, draw, segment, USED if used else json.dumps({"bits": opened["bits"], "salt": opened["salt"]}) if opened else ""))
            if _fits(c, doc, copy, draw) and not c.db.q("SELECT 1 FROM personal_fits WHERE copy=? AND draw=?", (copy, draw)):
                idx = c._event("personal.fits", {"copy": copy, "draw": draw, "experimental": True}, account_id=account, doc_id=doc)
                c.db.q("INSERT INTO personal_fits(copy, draw, idx) VALUES (?,?,?)", (copy, draw, idx))
        c._tx(go)
        return {"kept": True}
    raise CentralError("unknown request")


def _to_group(c, doc: str, copy: int, params: dict) -> list[int]:
    """The draws to compare together with a copy: when every single one was compared, none fits, and it was not done yet."""
    if not params.get("odds") or c.db.q("SELECT 1 FROM personal_groups WHERE copy=?", (copy,)) or c.db.q("SELECT 1 FROM personal_fits WHERE copy=?", (copy,)):
        return []
    rows = c.db.q("SELECT d.id, a.opened FROM personal_draws d LEFT JOIN personal_answers a ON a.draw = d.id AND a.copy=? WHERE d.doc_id=? AND d.receipt IS NOT NULL ORDER BY d.id", (copy, doc))
    left = [n for n, opened in rows if opened == ""]
    return left if len(left) > 1 and all(opened is not None for _, opened in rows) else []


def _grouped(c, b: dict, docs: dict) -> dict:
    """A witness's answer about copies compared together. The draws stay closed, so this rests on the witness's signature, which is kept."""
    copy, draws, alike, slips = int(b["copy"]), sorted(map(int, b["draws"])), int(b["alike"]), int(b["slips"])
    row = c.db.q("SELECT doc_id FROM personal_copies WHERE id=?", (copy,))
    if not row or row[0][0] not in docs:
        raise CentralError("no such copy")
    doc = row[0][0]
    odds = _params(_load(c, doc)["params"]).odds
    account = {n: a for n, a in c.db.q("SELECT id, account_id FROM personal_draws WHERE doc_id=? AND receipt IS NOT NULL", (doc,))}
    if draws and (not 2 <= len(set(draws)) == len(draws) <= len(odds) + 1 or not set(draws) <= account.keys() or not 0 <= slips <= alike <= MOST
                  or by_chance(alike, slips, odds[len(draws) - 2])):
        raise CentralError("that group does not meet the rule for this document")

    def go():
        if not odds or c.db.q("SELECT 1 FROM personal_groups WHERE copy=?", (copy,)):
            return
        c.db.q("INSERT INTO personal_groups(copy, draws, alike, slips, signed) VALUES (?,?,?,?,?)", (copy, json.dumps(draws), alike, slips, json.dumps(b)))
        for a in sorted({account[n] for n in draws} - {None}):
            c._event("personal.together", {"copy": copy, "people": len(draws), "alike": alike, "slips": slips, "experimental": True}, account_id=a, doc_id=doc)
    c._tx(go)
    return {"kept": True}


# --- a leaked copy ---
def compare(c, by: int | None, doc_id: str, content: bytes, source: str) -> dict:
    d, sha = _load(c, doc_id), hashlib.sha384(content).hexdigest()
    texts, failed = [], []
    for part in inside(content):
        try:
            if isinstance(part, Unreadable):
                raise part
            texts.append(text_of(part, ocr=True))
        except Unreadable as e:
            failed.append(str(e))
    if not texts:
        raise _wrong("this file cannot be read: " + ", ".join(dict.fromkeys(failed)))
    found = _release(doc_id, d["release"]).read(_back(d["keys"]), "\n".join(texts))

    def go():
        row = c.db.q("SELECT id FROM personal_copies WHERE doc_id=? AND sha384=?", (doc_id, sha))
        if row:
            return row[0][0]
        if c.db.q("SELECT COUNT(*) FROM personal_copies WHERE doc_id=?", (doc_id,))[0][0] >= COPIES:
            raise _wrong(f"{COPIES} files were compared for this document already: with more, a wrong match would be too likely")
        n = c.db.insert("INSERT INTO personal_copies(doc_id, sha384, source, found, at) VALUES (?,?,?,?,?)",
                        (doc_id, sha, source[:2048], "".join("-" if x is None else str(x) for x in found), int(c.clock())))
        c._event("personal.compared", {"copy": n, "sha384": sha, "source": source[:2048], "read": len(found) - found.count(None), "of": len(found)}
                 | ({"reported_by": by} if by else {}), doc_id=doc_id)
        return n
    n = c._tx(go)
    return {"copy": n, "read": len(found) - found.count(None), "of": len(found)}


def _fits(c, doc_id: str, copy: int, draw: int) -> bool | None:
    """None while a witness has not answered. Everything is checked against the log again, as an outsider would."""
    d = _load(c, doc_id)
    params = _params(d["params"])
    answers = c.db.q("SELECT a.segment, a.opened, s.commitment FROM personal_answers a JOIN personal_shares s ON s.draw = a.draw AND s.segment = a.segment "
                     "WHERE a.copy=? AND a.draw=? ORDER BY a.segment", (copy, draw))
    if len(answers) != params.segments:
        return None
    parts = [Segment(tuple(map(int, json.loads(o)["bits"])), bytes.fromhex(json.loads(o)["salt"])) if o not in ("", USED) else bytes.fromhex(k) for _, o, k in answers]
    (receipt,), (found,) = (c.db.q(f"SELECT {what} FROM {table} WHERE id=?", (n,))[0] for what, table, n in
                            (("receipt", "personal_draws", draw), ("found", "personal_copies", copy)))
    r = receipt_from(json.loads(c.db.q("SELECT detail FROM events WHERE idx=?", (receipt,))[0][0])["receipt"])
    size = c.log.size
    verdict, _ = judge(params, d["params_idx"], c.log.inclusion_proof(d["params_idx"], size), r, size, c.log.root(size), parts,
                       [{"0": 0, "1": 1}.get(x) for x in found], c.recipient_keys(), trials=2 * RECEIPTS * COPIES, false_rate=RATE)
    return verdict == GUILTY


def overview(c) -> dict:
    out, names = [], dict(c.db.q("SELECT id, name FROM accounts"))
    for doc, title, made, dealers in c.db.q("SELECT p.doc_id, d.title, p.made_at, p.dealers FROM personal_docs p JOIN documents d ON d.doc_id = p.doc_id ORDER BY p.doc_id"):
        p = _load(c, doc)["params"]
        draws = c.db.q("SELECT id, account_id, receipt FROM personal_draws WHERE doc_id=? ORDER BY id", (doc,))
        copies = []
        for i, sha, source, found, at in c.db.q("SELECT id, sha384, source, found, at FROM personal_copies WHERE doc_id=? ORDER BY id DESC", (doc,)):
            by_person, used = defaultdict(set), {n for (n,) in c.db.q("SELECT draw FROM personal_answers WHERE copy=? AND opened=?", (i, USED))}
            for n, account, receipt in draws:
                if receipt is not None:
                    fits = _fits(c, doc, i, n)
                    by_person[account].add("fits" if fits else "waiting" if fits is None else "not compared" if n in used else "does not fit")
            group = c.db.q("SELECT draws, alike, slips FROM personal_groups WHERE copy=?", (i,))
            who = {n: a for n, a, _ in draws}
            copies.append({"copy": i, "sha384": sha, "source": source, "at": at, "read": len(found) - found.count("-"), "of": len(found),
                           "people": [{"account_id": a, "name": names.get(a, ""), "result": next(x for x in ("fits", "waiting", "not compared", "does not fit") if x in fs)} for a, fs in by_person.items()],
                           "together": {"waiting": bool(_to_group(c, doc, i, p)), "alike": group[0][1] if group else 0, "slips": group[0][2] if group else 0,
                                        "people": [{"account_id": a, "name": names.get(a, "")} for a in dict.fromkeys(who[n] for n in json.loads(group[0][0]))] if group else []}})
        out.append({"doc_id": doc, "title": title, "made_at": made, "places": p["places"], "needed": p["threshold"] / SCALE / 2 + p["places"] / p["segments"] / 2,
                    "changes": max(0, (p["places"] - p["threshold"] // SCALE - 1) // 2) if p["segments"] == 1 else None,
                    "dealers": len(json.loads(dealers)), "leakers": p["coalition"], "given_out": sum(r is not None for *_, r in draws),
                    "waiting": sum(a is not None and r is None for _, a, r in draws), "drawn": len(draws),
                    "most": RECEIPTS, "copies": copies, "most_copies": COPIES})
    return {"documents": out, "rate": RATE, "allowed": bool((c.policy() or {}).get("personal_copies")), "witnesses": len(c.witness_keys()), "experimental": True}


def _forget(c, draw: int) -> None:
    """The link from a draw to a person. The empty row stays: the error bound rests on how many copies were ever drawn."""
    for table in ("personal_answers", "personal_fits", "personal_shares"):
        c.db.q(f"DELETE FROM {table} WHERE draw=?", (draw,))
    c.db.q("UPDATE personal_draws SET account_id=NULL, key_id='', receipt=NULL WHERE id=?", (draw,))


def forget(c, account_id: int) -> None:
    for (n,) in c.db.q("SELECT id FROM personal_draws WHERE account_id=?", (account_id,)):
        _forget(c, n)


def wiped(c, rows: list[int]) -> None:
    """What goes together with log records whose keeping time is over."""
    for i in rows:
        for (kind, detail) in c.db.q("SELECT kind, detail FROM events WHERE idx=? AND kind IN ('document.released', 'personal.compared')", (i,)):
            if kind == "personal.compared":
                c.db.q("UPDATE personal_copies SET source='' WHERE id=?", (json.loads(detail)["copy"],))
            else:
                for (n,) in c.db.q("SELECT id FROM personal_draws WHERE receipt=?", (i,)):
                    _forget(c, n)


def route(c, admin: bool, soc: bool, me: int | None, method: str, parts: list[str], body, found) -> dict | tuple:
    if method == "POST" and parts == ["witness"]:
        return _witness(c, body())
    if me is not None and method == "POST" and len(parts) == 2 and parts[1] == "ask":
        return ask(c, me, parts[0], str(body().get("key_id", "")))
    if not admin and not soc:
        return 403, {"error": "administrator and SOC team only"}
    if method == "GET" and not parts:
        return overview(c)
    if method == "POST" and len(parts) == 2 and parts[1] == "compare":
        b = body()
        what = found(b)
        return compare(c, me, parts[0], what.encode() if isinstance(what, str) else what, str(b.get("source", "")))
    if admin and method == "POST" and parts and len(parts) < 3:
        b = body()
        own = [(str(x), str(y)) for x, y in b.get("own") or ()]
        if parts[1:] == ["places"]:
            return suggest(c, parts[0], own)
        if len(parts) == 1:
            return switch_on(c, parts[0], [int(n) for n in b.get("keep") or ()], own, int(b.get("dealers", 1)))
    return 404, {"error": "not found"}
