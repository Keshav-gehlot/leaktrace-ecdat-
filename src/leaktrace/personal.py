"""Personal copies. EXPERIMENTAL: off by default, not reviewed by a cryptographer, a match is a lead and never proof.

Everybody who opens such a document gets it in a wording of their own (wording.py): "for example" here, "for instance" there.
When a copy is found, the wording in it is compared with who received which. The way there is the candidate in
docs/paper/EMBEDDING_PROTOCOL.md, direction 5, with the witnesses as dealers:

1. The administrator picks the places in the document. The server encrypts both wordings of each place under its own key and
   logs a hash of all that, and of the scoring rule, before anybody gets a copy.
2. A person asks with their own keys. A witness draws which wordings they get and tells the person; the server learns only that
   it happened. The person signs over the witness's commitment, and after the usual checks (gate.py) their own computer
   puts the document together (`leaktrace open --keys`).
3. A leaked copy is read by the server. Each witness gives the reading a number, signs that, and waits until it stands in the
   log (looks.py). Then it compares it with what it drew, in private, and opens the draw of a person only when it fits. Then
   everybody can check the result against the log. The later the number, the more has to fit, so any number of files can be compared.

A server that acts alone cannot make up a match, as long as the person's computer knows the real witness: it learns a draw only
from a fit, the witness signs which key it sent the draw to, and it keeps the limits and the rule itself. A computer that has
never seen the witness believes the server about who that is. The server and a witness together can make one up, unless there are several witnesses who draw
(``dealers``). What the witnesses send travels through the server encrypted to the person's ML-KEM key, so unlike in the paper's
model the draw is hidden only as long as ML-KEM holds. Whoever swaps the wordings again, or rewrites the text, removes the mark.
People who compare their copies and mix them: from TWO places on, one of two still fits alone. A witness that draws alone also
compares two and three copies together. Everybody in a reported group has to explain places that the others cannot, so that nobody
innocent is named beside a leaker either, not even on purpose. From PAIR places on two people who mix whole copies are always found,
from THREE on three people. docs/PERSONAL_COPIES_PROOF.md has the proofs, proofs/ the machine-checked part.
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
from fractions import Fraction

from . import embedding, looks, opening, sealed, sharing, wording
from .accusation import (FIRST, GUILTY, P_ONE, SCALE, AccusationError, Parameters, Segment, false_accusation_bound, group_bound, judge, mark_commitment, meets,
                         one_of_two, parameters, params_from, params_json, passes, threshold_for, together, whole_bound)
from .extract import Unreadable, inside, text_of
from .lettermark import MarkError, Skeleton
from .looks import RATE, RECEIPTS, statement
from .merkle import DEFAULT_HASHER, verify_inclusion
from .pqcore import WrappedKey, wrap
from .receipts import VERIFIERS, _field
from .wire import MAX_SKEW, AccessDenied, CentralError, _open, _seal, receipt_from

TAG = b"leaktrace/personal/v1"
# One person, two, three in so many may pass by chance: for each of the first ten files, and after them (accusation.stage). For one, three or
# five witnesses who draw. proofs/Numbers.v adds the first line up, whole_bound all of them.
EARLY = {1: (4_000_000, 2 ** 30, 2 ** 36), 3: (7_000_000,), 5: (12_000_000,)}
LATER = {1: (10 ** 9, 2 ** 37, 2 ** 44), 3: (1_200_000_000,), 5: (2_000_000_000,)}
LEAST = 32                      # places for each witness that draws
# Places from which people who mix whole copies are found, whatever they do. One witness draws. PAIR and THREE: always, somebody alone or two or three
# of them together (proofs/Found.v). TWO: one of the two alone, in at least 99.5 of 100 cases (proofs/Numbers.v).
PAIR, TWO, THREE = 111, 160, 379
RAW = ("personal.rule", "personal.package", "personal.look")     # logged as they are, not as a salted hash, so that a judge can use the proofs
MOST = 2000
USED = "used"                   # in place of an opened draw: known since another file, so it was not compared


def _wrong(text: str) -> Exception:
    return CentralError(text)


# --- what a document needs ---
def rule(document_id: bytes, places: int, dealers: int = 1) -> Parameters:
    early, bias = EARLY[dealers], [P_ONE // 2] * places
    alone = dealers == 1            # only a witness that draws alone holds whole copies and can compare them together
    return parameters(document_id, 1 + (places >= PAIR) + (places >= THREE) if alone else 1, bias, threshold_for(bias, Fraction(dealers, early[0]), 1, dealers),
                      dealers, (dealers - 1) // 2, early[1:], LATER[dealers], alone)


def _bound(p: Parameters) -> float:
    """The chance that ever anybody is reported for this document, alone or in a group, whose copy was not used. A document from before
    24 Dec 2026 has a rule for ten files and no more."""
    return whole_bound(p, RECEIPTS) if p.later else false_accusation_bound(p, 2 * RECEIPTS * FIRST) + group_bound(p, RECEIPTS, FIRST)


_pairs = lambda two: [[a.hex(), b.hex()] for a, b in two]
_back = lambda two: tuple((bytes.fromhex(a), bytes.fromhex(b)) for a, b in two)


def _release_json(r: opening.Release) -> dict:
    return {"skeleton": base64.b64encode(r.skeleton.data).decode(), "ciphertexts": _pairs(r.package.ciphertexts), "key_hashes": _pairs(r.package.key_hashes)}


def _release(doc_id: str, d: dict) -> opening.Release:
    return opening.Release(Skeleton(base64.b64decode(d["skeleton"]), len(d["ciphertexts"])),
                           embedding.Package(doc_id.encode(), _back(d["ciphertexts"]), _back(d["key_hashes"])), "wording")


def record(c, kind: str, doc_id: str, detail: dict) -> tuple[bytes, dict]:
    """What the log must hold for a document's rule, package or counted comparison (RAW), from what is stored."""
    if kind == "personal.look":
        look = looks.look_from(detail["look"])
        fits = look.document_id == doc_id.encode() and look.reading == looks.reading_hash(detail["found"], bytes.fromhex(detail["salt"]))
        return look.entry() if fits else b"", detail
    d = _load(c, doc_id)
    entry = params_from(d["params"]).entry() if kind == "personal.rule" else _release(doc_id, d["release"]).entry()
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
    package, keys = embedding.publish(doc_id.encode(), versions)
    release = opening.Release(skeleton, package, "wording")
    n, params = len(versions), rule(doc_id.encode(), len(versions), dealers)
    kept = _seal(c.master_key, json.dumps({"params": params_json(params), "release": _release_json(release), "keys": _pairs(keys)}).encode(),
                              TAG + doc_id.encode())
    drawn_by = [k.hex() for k in list(c.witness_keys())[:dealers]]

    def go():
        what = {"places": len(versions), "dealers": drawn_by, "experimental": True}
        idx = c._append("personal.rule", params.entry(), what, doc_id=doc_id)
        c._append("personal.package", release.entry(), what, doc_id=doc_id)
        c.db.q("INSERT INTO personal_docs(doc_id, sealed, params_idx, dealers, made_at) VALUES (?,?,?,?,?)",
               (doc_id, kept, idx, json.dumps(drawn_by), int(c.clock())))
    c._tx(go)
    return {"places": n, "bound": _bound(params), "leakers": params.coalition} | ({"one_of_two": one_of_two(n, params.threshold)} if dealers == 1 and n >= TWO else {})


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
    params, shares = params_from(got["params"]), []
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
    return statement(body, tag)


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


def witness_turn(signer, key: bytes, w, state: dict, save, send) -> int:
    """One round of a witness's work; the number of things done. ``state`` is kept by ``save`` before anything leaves. ``w``: the witness
    with the head it signed last. A new comparison takes two rounds: first its number, and the result once the number is in that head."""
    post = lambda body: post_signed(signer, key, body, send)
    head = w.latest
    work, done = post({"want": "work", "size": head.tree_size if head else 0}), 0
    rules, drawn, seen, taken = (state.setdefault(k, {}) for k in ("rules", "drawn", "seen", "looks"))
    symbols, sent = lambda text: [{"0": 0, "1": 1}.get(x) for x in text], set()

    def number(params: Parameters, task: dict) -> int | None:
        """The number of the comparison this task belongs to; None as long as the log does not show it."""
        nonlocal done
        doc, text = params.document_id.decode(), task["found"]
        if len(text) != len(params.bias) or set(text) - set("01-"):
            raise AccusationError(f"the reading for {doc} does not fit the document")
        if not params.later:                      # a rule for ten files: counted here, a server that may try any number would hit a fit in the end
            files = seen.setdefault(doc, [])
            if text not in files:
                if len(files) >= FIRST:
                    raise AccusationError(f"{FIRST} files were compared for {doc} already; this witness compares no more")
                files.append(text)
                save(state)
            return 1
        mine = taken.setdefault(doc, [])
        kept = next((k for k in mine if k["found"] == text), None)
        if kept is None:
            look, salt = looks.take(signer, params.document_id, params.commitment(), text, looks.look_from(mine[-1]["look"]) if mine else None, int(time.time()))
            kept = {"look": look.json(), "salt": salt.hex(), "found": text}
            mine.append(kept)
            save(state)
        look, there = looks.look_from(kept["look"]), task.get("look")
        if there is None:
            if (doc, text) not in sent:           # once in a round; again in the next one if the server did not keep it
                post({"want": "look", "copy": task["copy"]} | kept)
                sent.add((doc, text))
                done += 1
            return None
        if "proof" not in there:
            return None
        if not verify_inclusion(DEFAULT_HASHER(b"\x00" + look.entry()), there["index"], head.tree_size, [bytes.fromhex(p) for p in there["proof"]], head.root, DEFAULT_HASHER):
            raise AccusationError(f"the server says that comparison {look.number} of {doc} is in the log, but it is not")
        return look.number
    for w in work["draws"]:
        params, name = params_from(w["params"]), f"{w['draw']}/{w['segment']}"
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
        given = {"commitment": commitment.hex(), "sealed_b64": base64.b64encode(_seal(secret, body, where)).decode(),
                 "wrapped": {"alg": wrapped.alg, "kem_ciphertext": wrapped.kem_ciphertext.hex(), "nonce": wrapped.nonce.hex(), "ciphertext": wrapped.ciphertext.hex()}}
        given["signature"] = signer.sign(_sent(where, bytes.fromhex(w["kem_key"]), given)).hex()
        post({"want": "draw", "draw": w["draw"], "segment": w["segment"], "pads": _pairs(pads), "share": given})
        done += 1
    for w in work["compare"]:
        params, mine = params_from(w["params"]), drawn.get(f"{w['draw']}/{w['segment']}")
        if not mine or rules.get(mine["document"]) != params.commitment().hex():
            continue
        segment = Segment(tuple(map(int, mine["bits"])), bytes.fromhex(mine["salt"]))
        used = mine.get("used", w["found"]) != w["found"]         # known to the server since another file: a fit with this one would prove nothing
        if used:
            got = segment.commitment(params, w["segment"])
        else:
            look = number(params, w)
            if look is None:
                continue
            got = opening.answer(params, w["segment"], segment, symbols(w["found"]), look)
        if isinstance(got, Segment):
            mine["used"] = w["found"]
            save(state)
        post({"want": "compared", "copy": w["copy"], "draw": w["draw"], "segment": w["segment"], "commitment": got.hex() if isinstance(got, bytes) else "",
              "opened": {"bits": mine["bits"], "salt": mine["salt"]} if isinstance(got, Segment) else None, "used": used})
        done += 1
    for w in work.get("together", ()):
        params, mine = params_from(w["params"]), {n: drawn.get(f"{n}/0") for n in w["draws"]}
        doc = params.document_id.decode()
        if not params.odds or rules.get(doc) != params.commitment().hex() or any(
                not m or m["document"] != doc or m.get("used", w["found"]) != w["found"] for m in mine.values()):
            continue
        look = number(params, w)
        if look is None:
            continue
        found, words = symbols(w["found"]), {n: tuple(map(int, m["bits"])) for n, m in mine.items()}
        alone = any(passes(params, 0, x, found, look) for x in words.values())
        best = None if alone else together(params, words, found, look)
        if best:                                 # the answer says a little about every draw there is, so none of them is used for another file
            for m in drawn.values():
                if m["document"] == doc:
                    m.setdefault("used", w["found"])
            save(state)
        names, alike, slips, own = best or ((), 0, 0, ())
        post({"want": "together", "copy": w["copy"], "draws": list(names), "alike": alike, "slips": slips, "own": list(own)} | (
            {"look": look, "commitments": [Segment(words[n], bytes.fromhex(mine[n]["salt"])).commitment(params, 0).hex() for n in names]} if params.later else {}))
        done += 1
    return done


def counted(c, doc: str) -> dict[tuple[int, str], tuple[int, dict]]:
    """(witness's part, reading) -> (place in the log, what is stored) of every counted comparison for a document."""
    rows = c.db.q("SELECT idx, detail FROM events WHERE kind='personal.look' AND doc_id=? ORDER BY idx", (doc,))
    return {(d["segment"], d["found"]): (i, d) for i, d in ((i, json.loads(x)) for i, x in rows)}


def _count(c, b: dict, docs: dict, key: tuple[str, bytes]) -> dict:
    """A witness gave a reading its number. Into the log with it, in the right order, before there is a result."""
    look, (row,) = looks.look_from(b["look"]), c.db.q("SELECT doc_id, found FROM personal_copies WHERE id=?", (int(b["copy"]),)) or [(None, None)]
    doc, found = row
    if doc not in docs or found != b["found"] or look.document_id != doc.encode() or look.reading != looks.reading_hash(found, bytes.fromhex(b["salt"])) or not looks.signed(look, key):
        raise CentralError("that number does not belong to this copy")
    if look.rule != params_from(_load(c, doc)["params"]).commitment():
        raise CentralError("that number was given under another rule")

    def go():
        there = counted(c, doc)
        if (docs[doc], found) in there:
            return
        mine = [looks.look_from(d["look"]) for (segment, _), (_, d) in there.items() if segment == docs[doc]]
        if look.number != len(mine) + 1 or look.previous != (mine[-1].digest() if mine else b""):
            raise CentralError("that is not this witness's next number")
        c._append("personal.look", look.entry(), {"look": look.json(), "salt": b["salt"], "found": found, "segment": docs[doc]}, doc_id=doc)
    c._tx(go)
    return {"kept": True}


def _witness(c, b: dict) -> dict:
    key, public = signed_by_witness(c, b)
    docs = {d: json.loads(w).index(key) for d, w in c.db.q("SELECT doc_id, dealers FROM personal_docs") if key in json.loads(w)}
    if b["want"] == "work":
        rules, out = {d: _load(c, d)["params"] for d in docs}, {"draws": [], "compare": [], "together": []}
        there, size = {d: counted(c, d) for d in docs}, min(int(b.get("size", 0)), c.log.size)

        def shown(d: str, found: str) -> dict:
            idx, _ = there[d].get((docs[d], found), (None, None))
            return {} if idx is None else {"look": {"index": idx} | ({"proof": [p.hex() for p in c.log.inclusion_proof(idx, size)]} if idx < size else {})}
        for n, d, alg, kem in c.db.q("SELECT p.id, p.doc_id, r.kem_alg, r.kem_key FROM personal_draws p JOIN recipient_keys r ON r.key_id = p.key_id WHERE p.receipt IS NULL"):
            if d in docs and not c.db.q("SELECT 1 FROM personal_shares WHERE draw=? AND segment=?", (n, docs[d])):
                out["draws"].append({"draw": n, "segment": docs[d], "params": rules[d], "kem_alg": alg, "kem_key": bytes(kem).hex()})
        for i, d, found in c.db.q("SELECT id, doc_id, found FROM personal_copies"):
            if d in docs:
                for (n,) in c.db.q("SELECT id FROM personal_draws WHERE doc_id=? AND receipt IS NOT NULL AND id NOT IN "
                                   "(SELECT draw FROM personal_answers WHERE copy=? AND segment=?)", (d, i, docs[d])):
                    out["compare"].append({"copy": i, "draw": n, "segment": docs[d], "params": rules[d], "found": found} | shown(d, found))
                if draws := _to_group(c, d, i, rules[d]):
                    out["together"].append({"copy": i, "draws": draws, "params": rules[d], "found": found} | shown(d, found))
        return out
    if b["want"] == "look":
        return _count(c, b, docs, public)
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
            if s.commitment(params_from(_load(c, doc)["params"]), segment).hex() != committed:
                raise CentralError("that is not what the witness committed to")
        elif b.get("commitment") != committed:
            raise CentralError("that is not what the witness committed to")

        def go():
            c.db.q("INSERT INTO personal_answers(copy, draw, segment, opened) VALUES (?,?,?,?) ON CONFLICT DO NOTHING",
                   (copy, draw, segment, USED if used else json.dumps({"bits": opened["bits"], "salt": opened["salt"]}) if opened else ""))
            if _fits(c, doc, copy, draw) and not c.db.q("SELECT 1 FROM personal_fits WHERE copy=? AND draw=?", (copy, draw)):
                numbers = [d["look"]["number"] for (_, text), (_, d) in counted(c, doc).items() if [(text,)] == c.db.q("SELECT found FROM personal_copies WHERE id=?", (copy,))]
                idx = c._event("personal.fits", {"copy": copy, "draw": draw, "experimental": True} | ({"number": max(numbers)} if numbers else {}), account_id=account, doc_id=doc)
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
    row = c.db.q("SELECT doc_id, found FROM personal_copies WHERE id=?", (copy,))
    if not row or row[0][0] not in docs:
        raise CentralError("no such copy")
    doc, found = row[0]
    params = params_from(_load(c, doc)["params"])
    look = _number(c, params, doc, docs[doc], found)
    if look is None or params.later and b.get("look") != look:
        raise CentralError("this comparison has no number in the log yet, or another one")
    odds = params.at(look)[1:] or params.odds
    account = {n: a for n, a in c.db.q("SELECT id, account_id FROM personal_draws WHERE doc_id=? AND receipt IS NOT NULL", (doc,))}
    if draws and (len(set(draws)) != len(draws) or not set(draws) <= account.keys() or not meets(params, look, len(draws), b)):
        raise CentralError("that group does not meet the rule for this document")
    if params.later and [x for n in b["draws"] for (x,) in c.db.q("SELECT commitment FROM personal_shares WHERE draw=? AND segment=0", (int(n),))] != b.get("commitments"):
        raise CentralError("that is not what the witness committed to")

    def go():
        if not odds or c.db.q("SELECT 1 FROM personal_groups WHERE copy=?", (copy,)):
            return
        c.db.q("INSERT INTO personal_groups(copy, draws, alike, slips, signed) VALUES (?,?,?,?,?)", (copy, json.dumps(draws), alike, slips, json.dumps(b)))
        for a in sorted({account[n] for n in draws} - {None}):
            c._event("personal.together", {"copy": copy, "people": len(draws), "alike": alike, "slips": slips, "experimental": True} | ({"number": look} if params.later else {}), account_id=a, doc_id=doc)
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
        if not d["params"].get("later") and c.db.q("SELECT COUNT(*) FROM personal_copies WHERE doc_id=?", (doc_id,))[0][0] >= FIRST:
            raise _wrong(f"{FIRST} files were compared for this document already, and its rule covers no more: a wrong match would be too likely")
        n = c.db.insert("INSERT INTO personal_copies(doc_id, sha384, source, found, at) VALUES (?,?,?,?,?)",
                        (doc_id, sha, source[:2048], "".join("-" if x is None else str(x) for x in found), int(c.clock())))
        c._event("personal.compared", {"copy": n, "sha384": sha, "source": source[:2048], "read": len(found) - found.count(None), "of": len(found)}
                 | ({"reported_by": by} if by else {}), doc_id=doc_id)
        return n
    n = c._tx(go)
    return {"copy": n, "read": len(found) - found.count(None), "of": len(found)}


def _number(c, params: Parameters, doc_id: str, segment: int, found: str) -> int | None:
    """The number of a comparison, as the witness signed it and the log holds it; None if there is none yet."""
    if not params.later:
        return 1
    row = counted(c, doc_id).get((segment, found))
    return looks.look_from(row[1]["look"]).number if row else None


def _fits(c, doc_id: str, copy: int, draw: int) -> bool | None:
    """None while a witness has not answered. Everything is checked against the log again, as an outsider would."""
    d = _load(c, doc_id)
    params = params_from(d["params"])
    answers = c.db.q("SELECT a.segment, a.opened, s.commitment FROM personal_answers a JOIN personal_shares s ON s.draw = a.draw AND s.segment = a.segment "
                     "WHERE a.copy=? AND a.draw=? ORDER BY a.segment", (copy, draw))
    if len(answers) != params.segments:
        return None
    parts = [Segment(tuple(map(int, json.loads(o)["bits"])), bytes.fromhex(json.loads(o)["salt"])) if o not in ("", USED) else bytes.fromhex(k) for _, o, k in answers]
    (receipt,), (found,) = (c.db.q(f"SELECT {what} FROM {table} WHERE id=?", (n,))[0] for what, table, n in
                            (("receipt", "personal_draws", draw), ("found", "personal_copies", copy)))
    r = receipt_from(json.loads(c.db.q("SELECT detail FROM events WHERE idx=?", (receipt,))[0][0])["receipt"])
    size, numbers = c.log.size, [_number(c, params, doc_id, j, found) for j in range(params.segments)]
    if None in numbers:             # a draw that was known already is not compared, so it needs no number
        return False
    verdict, _ = judge(params, d["params_idx"], c.log.inclusion_proof(d["params_idx"], size), r, size, c.log.root(size), parts,
                       [{"0": 0, "1": 1}.get(x) for x in found], c.recipient_keys(), trials=2 * RECEIPTS * FIRST, false_rate=RATE, looks=numbers if params.later else None)
    return verdict == GUILTY


def evidence(c, doc_id: str, copy: int) -> tuple[dict, dict]:
    """(the document's rule, what else somebody outside needs to check a match): the reading, and the opened draws or the witness's signed answer
    about a group. The numbers of the comparisons are entries of the log. Every other draw stays closed."""
    d, ((found, sha),) = _load(c, doc_id), c.db.q("SELECT found, sha384 FROM personal_copies WHERE id=?", (copy,))
    there, named, group = counted(c, doc_id), [], c.db.q("SELECT draws, signed FROM personal_groups WHERE copy=?", (copy,))
    receipt = lambda n: c.db.q("SELECT receipt FROM personal_draws WHERE id=?", (n,))[0][0]
    for (n,) in c.db.q("SELECT draw FROM personal_fits WHERE copy=? ORDER BY draw", (copy,)):
        rows = c.db.q("SELECT a.opened, s.commitment FROM personal_answers a JOIN personal_shares s ON s.draw = a.draw AND s.segment = a.segment WHERE a.copy=? AND a.draw=? "
                      "ORDER BY a.segment", (copy, n))
        if rows:
            named.append({"release": receipt(n), "parts": [json.loads(o) if o not in ("", USED) else {"commitment": k} for o, k in rows]})
    members = json.loads(group[0][0]) if group else []
    return d["params"], {"sha384": sha, "reading": found, "witnesses": d["dealers"], "named": named,
                         "salts": [there[j, found][1]["salt"] if (j, found) in there else None for j in range(len(d["dealers"]))],
                         "group": {"said": json.loads(group[0][1]), "releases": [receipt(n) for n in json.loads(group[0][1])["draws"]]} if members else None}


def overview(c) -> dict:
    out, names = [], dict(c.db.q("SELECT id, name FROM accounts"))
    for doc, title, made, dealers in c.db.q("SELECT p.doc_id, d.title, p.made_at, p.dealers FROM personal_docs p JOIN documents d ON d.doc_id = p.doc_id ORDER BY p.doc_id"):
        p, there = _load(c, doc)["params"], counted(c, doc)
        draws = c.db.q("SELECT id, account_id, receipt FROM personal_draws WHERE doc_id=? ORDER BY id", (doc,))
        copies = []
        for i, sha, source, found, at in c.db.q("SELECT id, sha384, source, found, at FROM personal_copies WHERE doc_id=? ORDER BY id DESC", (doc,)):
            by_person, used = defaultdict(set), {n for (n,) in c.db.q("SELECT draw FROM personal_answers WHERE copy=? AND opened=?", (i, USED))}
            for n, account, receipt in draws:
                if receipt is not None:
                    fits = _fits(c, doc, i, n)
                    by_person[account].add("fits" if fits else "waiting" if fits is None else "not compared" if n in used else "does not fit")
            group = c.db.q("SELECT draws, alike, slips FROM personal_groups WHERE copy=?", (i,))
            who, numbers = {n: a for n, a, _ in draws}, [d["look"]["number"] for (_, text), (_, d) in there.items() if text == found]
            copies.append({"copy": i, "number": max(numbers, default=None), "sha384": sha, "source": source, "at": at, "read": len(found) - found.count("-"), "of": len(found),
                           "people": [{"account_id": a, "name": names.get(a, ""), "result": next(x for x in ("fits", "waiting", "not compared", "does not fit") if x in fs)} for a, fs in by_person.items()],
                           "together": {"waiting": bool(_to_group(c, doc, i, p)), "each": bool(p.get("each")), "alike": group[0][1] if group else 0, "slips": group[0][2] if group else 0,
                                        "people": [{"account_id": a, "name": names.get(a, "")} for a in dict.fromkeys(who[n] for n in json.loads(group[0][0]))] if group else []}})
        out.append({"doc_id": doc, "title": title, "made_at": made, "places": p["places"], "needed": p["threshold"] / SCALE / 2 + p["places"] / p["segments"] / 2,
                    "changes": max(0, (p["places"] - p["threshold"] // SCALE - 1) // 2) if p["segments"] == 1 else None,
                    "dealers": len(json.loads(dealers)), "leakers": p["coalition"], "given_out": sum(r is not None for *_, r in draws),
                    "waiting": sum(a is not None and r is None for _, a, r in draws), "drawn": len(draws),
                    "most": RECEIPTS, "compared": max((d["look"]["number"] for _, d in there.values()), default=0), "copies": copies, "most_copies": None if p.get("later") else FIRST})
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
