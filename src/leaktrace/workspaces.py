"""What the forensic workspaces of the console show: evidence timeline, attribution graph,
cryptographic inventory and audit. For the administrator and the security team.

Nothing here is made up or remembered for show. Every line comes from a stored record and names it,
and every "verified" is the result of a check made while the page was asked for:

* verified    the stored record still gives its log entry, and the newest log head that enough
              witnesses signed covers it
* pending     the stored record fits its log entry, but no such head covers it yet
* failed      the stored record or the log no longer fits what was logged or signed
* historical  erased under the privacy notice: the log entry is there, its content is gone

Being recorded is therefore not the same as being verified. All functions but `check` only read;
`check` runs every test over the whole log and writes the result into the log, which is the
verification history. No secret and no private key ever leaves this module: keys are named by the
hash of their public half.
"""

from __future__ import annotations

import ast
import functools
import hashlib
import json
import threading
from concurrent.futures import Future
from pathlib import Path

from ecdat.nist import SOURCE, URL, transition, words

from . import evidence, package, personal, pins, sharing
from .inventory import depends_on
from .merkle import MerkleLog, verify_consistency, verify_inclusion
from .receipts import key_id, verify_acknowledged, verify_signature
from .witness import verify_tree_head, verify_witnessed

NEWEST = 2000            # records per answer; older ones are asked for with `before`
HEADS = 60

CATEGORY = {"document.registered": "registration", "document.roles": "sharing", "document.shared": "sharing",
            "document.unshared": "sharing", "group.created": "sharing", "group.deleted": "sharing", "group.member": "sharing", "group.member_left": "sharing",
            "document.released": "release", "release.person": "release", "package.made": "access", "records.sealed": "protection", "records.changed": "protection", "records.accepted": "protection", "records.broken": "verification",
            "finding.device": "attribution", "finding.public": "attribution", "finding.mail": "attribution", "finding.drive": "attribution", "drive.closed": "attribution", "finding.reported": "attribution", "finding.screen": "attribution", "finding.identified": "attribution", "hint.reworded": "attribution",
            "report.received": "attribution",
            "personal.rule": "protection", "personal.package": "protection", "personal.asked": "release", "personal.compared": "attribution", "personal.look": "attribution", "personal.fits": "attribution", "personal.together": "attribution", "audit.checked": "verification", "evidence.policy": "protection", "evidence.renewed": "protection",
            "keys.enrolled": "keys", "key.released": "release", "key.refused": "access", "key.policy": "protection", "witness.added": "keys", "user.token_issued": "keys", "user.password_set": "keys", "user.tokens_revoked": "keys",
            "access.denied": "access", "mail.file_saved": "access", "mail.blocked": "access", "web.gone": "attribution",
            "takedown.prepared": "investigation", "takedown.sent": "investigation", "takedown.closed": "investigation", "document.committed": "protection",
            "web.copy_opened": "access", "soc.viewed": "access", "soc.case": "investigation"}


def category(kind: str) -> str:
    return CATEGORY.get(kind) or {"mail": "mail", "privacy": "privacy", "notice": "privacy"}.get(kind.split(".")[0], "administration")


# ---- the basis of every "verified" ---------------------------------------------------------------------
class Basis:
    """How far this server's log can be trusted at this moment: rebuilt from the stored rows, not from memory,
    and held against every root that was ever signed."""

    def __init__(self, central, k: int) -> None:
        from .central import sth_from
        self.c, self.k = central, k
        with central.lock:
            rows = central.db.q("SELECT idx, kind, entry, erased FROM events ORDER BY idx")
            heads = central.db.q("SELECT tree_size, sth FROM heads ORDER BY tree_size")
            memory = central.log.copy()
            named = central.db.q("SELECT detail FROM events WHERE kind='privacy.erased' AND erased=0")
            went = central.db.q("SELECT account_id, doc_id, detail FROM events WHERE kind='release.person' AND erased=0")
        self.went = {json.loads(d)["release"]: (a, doc) for a, doc, d in went}      # release: whom and which document the log names for it
        self.erased = {i for (d,) in named for i in json.loads(d)["entries"]}
        self.heads = {n: sth_from(json.loads(s)) for n, s in heads}
        self.size = rows[-1][0] + 1 if rows else 0
        there = {r[0] for r in rows}
        self.missing = [i for i in range(self.size) if i not in there]
        whole = self.missing[0] if self.missing else self.size      # after a gap no root can be worked out
        leaves = [bytes(entry) if gone and kind == "document.released" else memory.leaf_hash(bytes(entry)) for _, kind, entry, gone in rows[:whole]]
        self.moved = set() if self.missing else {i for i, (x, y) in enumerate(zip(leaves, memory.leaves)) if x != y}
        self.log = memory                   # the same leaves give the same tree, which takes longer to build than to compare
        if leaves != memory.leaves:
            self.log = MerkleLog()
            for leaf in leaves:
                self.log.append_leaf(leaf)
        roots = {n: self.log.root(n) for n in self.heads if n <= whole}
        self.fitting = {n for n, r in roots.items() if r == self.heads[n].root}
        self.holes, last = [], 0            # (from, to): somewhere in there an entry is not the one that was signed
        for n in sorted(roots):
            if n in self.fitting:
                last = n
            elif self.signed(n) and not (self.holes and self.holes[-1][0] == last):
                self.holes.append((last, n))
        self.covered = 0                    # entries below this number are covered by a witnessed head
        for (n,) in central.db.q("SELECT tree_size FROM cosignatures GROUP BY tree_size HAVING COUNT(*) >= ? ORDER BY tree_size DESC", (k,)):
            if n in self.fitting and self.witnessed(n):
                self.covered = n
                break

    def signed(self, n: int) -> bool:
        return self.c.log_signer is not None and verify_tree_head(self.heads[n], self.c.log_signer.public_key())

    def witnessed(self, n: int) -> bool:
        return self.c.log_signer is not None and verify_witnessed(self.heads[n], self.c.log_signer.public_key(), self.c.cosignatures(n), self.c.witness_keys(), self.k)

    def own(self, row) -> str:
        """What is wrong with the record itself, "" if nothing: does it still give its log entry?"""
        idx, at, kind, account, device, doc, detail, entry, salt, gone, state, tag = row
        marks = self.c.records
        if self.c.master_key and not marks.fits(marks.entry_tag(idx, at, kind, account, device, doc, json.dumps(detail), entry, salt, gone, state), tag):
            return "This record was changed or added outside LeakTrace: it does not carry this server's own mark."
        if gone:
            return "" if idx in self.erased else "The content was removed, but no erasure in the log names this record."
        if kind == "document.released":
            from .central import receipt_from
            r = receipt_from(detail["receipt"])
            same = r.entry() == bytes(entry)
            if same and (r.document_id != (doc or "").encode() or self.went.get(idx, (account, doc)) != (account, doc)):
                return "This record names another person or another document than the log does."
        elif kind in personal.RAW:
            same = personal.record(self.c, kind, doc, detail) == (bytes(entry), detail)
        else:
            same = salt is not None and self.c._entry(bytes(salt), kind, at, account, device, doc, detail, state) == bytes(entry)
        return "" if same and idx not in self.moved else "The stored record no longer gives its log entry: it was changed after it was logged."

    def state(self, row) -> tuple[str, str]:
        idx, gone, wrong = row[0], row[9], self.own(row)
        if wrong:
            return "failed", wrong
        for lo, hi in self.holes:
            if lo <= idx < hi:
                return "failed", f"The log no longer gives the root that was signed over {hi} entries. The change lies between entries {lo} and {hi - 1}."
        if gone:
            return "historical", "Erased under the privacy notice. Its log entry is still there; its content can no longer be read or checked."
        if idx < self.covered:
            return "verified", f"Checked now: the stored record gives its log entry, and the log head over {self.covered} entries covers it. Enough witnesses signed that head ({self.k} needed)."
        if self.missing and idx > self.missing[0]:
            return "pending", f"The record gives its log entry, but entry {self.missing[0]} before it is missing, so no signed head can confirm its place."
        return "pending", f"The stored record gives its log entry. No log head signed by enough witnesses covers it yet ({self.k} needed)."


_ROW = "SELECT idx, at, kind, account_id, device_id, doc_id, detail, entry, salt, erased, state, tag FROM events"


def _rows(central, where: str = "", args: tuple = ()) -> list[tuple]:
    return [(*r[:6], json.loads(r[6]), *r[7:]) for r in central.db.q(f"{_ROW} {where}", args)]


def _of(doc: str, person: int, kinds: tuple = ()) -> tuple[str, tuple]:
    """The part of a query that keeps to one document, one person, or some kinds of records."""
    return ((" AND doc_id=?" if doc else "") + (" AND account_id=?" if person else "") + (f" AND kind IN ({','.join('?' * len(kinds))})" if kinds else ""),
            (*([doc] if doc else []), *([person] if person else []), *kinds))


def _people(central) -> dict[int, str]:
    return dict(central.db.q("SELECT id, name FROM accounts"))


def _shown(detail: dict) -> dict:
    """A record's detail without the long signature, which the record's own page shows."""
    d = {k: v for k, v in detail.items() if k not in ("receipt", "dates", "policy")}
    if "receipt" in detail:
        d["algorithm"], d["signed_by_person"] = detail["receipt"]["alg"], "ack" in detail["receipt"]
        d["looked"] = str(detail.get("session_id", "")).startswith("view:")
    return d


def _record(basis: Basis, row, names: dict, labels: dict) -> dict:
    idx, at, kind, account, device, doc, detail, *_ = row
    state, why = basis.state(row)
    also = detail.get("entries") or [detail[x] for x in ("alert", "request") if x in detail]
    return {"id": idx, "source": "events", "at": at, "kind": kind, "category": category(kind), "account_id": account, "name": names.get(account), "device_id": device,
            "device": labels.get(device), "doc_id": doc, "detail": _shown(detail), "state": state, "why": why, "related": also[:200]}


def _head(basis: Basis, n: int) -> dict:
    s, c = basis.heads[n], basis.c
    signed, fits = basis.signed(n), n in basis.fitting
    enough = signed and fits and basis.witnessed(n)
    state = "failed" if not signed or not fits else "verified" if enough else "pending"
    why = ("Its signature does not verify." if not signed else "An entry it covers is missing." if not fits and basis.missing and n > basis.missing[0]
           else "This log no longer gives the root that was signed." if not fits
           else f"The signature verifies, the log gives this root, and enough witnesses signed it ({basis.k} needed)." if enough
           else f"The signature verifies and the log gives this root. Not enough witnesses have signed it ({basis.k} needed).")
    names = dict(c.db.q("SELECT key_id, label FROM witnesses"))
    return {"id": n, "source": "heads", "at": s.timestamp, "kind": "log.head", "category": "verification", "root": s.root.hex(), "algorithm": s.alg, "key_id": s.key_id.hex(),
            "witnesses": sorted(names.get(x.key_id.hex(), "unknown") for x in c.cosignatures(n)), "state": state, "why": why, "signed": signed, "fits": fits}


def records(central, k: int, before: int | None = None, doc: str = "", person: int = 0, cases: bool = False) -> dict:
    """The newest records and signed heads, each with the result of its check. With a document, a person or `cases`: the newest
    records of those only, however far back they are. Nothing older than `start` was looked at."""
    basis, names = Basis(central, k), _people(central)
    labels = dict(central.db.q("SELECT id, label FROM devices"))
    end = basis.size if before is None else max(0, before)
    where, args = _of(doc, person, central.ALERT_KINDS if cases else ())
    rows = _rows(central, "WHERE idx < ?" + where + " ORDER BY idx DESC LIMIT ?", (end, *args, NEWEST))[::-1]
    start = rows[0][0] if len(rows) == NEWEST else 0
    out = [_record(basis, r, names, labels) for r in rows]
    heads = [] if where else [_head(basis, n) for n in sorted(basis.heads) if start < n <= end][-300:]
    cases = {a: notes[-1]["status"] for a, notes in central._cases().items()}
    for r in out:
        if r["kind"] in central.ALERT_KINDS and r["state"] != "historical":
            r["case"] = cases.get(r["id"], "open")
    whole = before is None and not where        # then the page's filters offer everybody and every document, also those the newest records say nothing about
    return {"size": basis.size, "k": k, "covered": basis.covered, "start": start, "records": out, "heads": heads, "missing": [i for i in basis.missing if start <= i < end][:200], "holes": basis.holes,
            "people": names if whole else {}, "docs": [d for (d,) in central.db.q("SELECT doc_id FROM documents ORDER BY doc_id")] if whole else []}


def record(central, k: int, idx: int) -> dict:
    """One record with every check that applies to it, what protects it, and what belongs to it."""
    from .central import CentralError, receipt_from
    rows = _rows(central, "WHERE idx=?", (idx,))
    if not rows:
        raise CentralError("no such record")
    basis, names, row = Basis(central, k), _people(central), rows[0]
    out = _record(basis, row, names, dict(central.db.q("SELECT id, label FROM devices")))
    kind, account, doc, detail, entry, gone = row[2], row[3], row[5], row[6], bytes(row[7]), row[9]
    leaf, n = entry if gone and kind == "document.released" else basis.log.leaf_hash(entry), basis.log.size
    logged = idx < n and verify_inclusion(leaf, idx, n, basis.log.inclusion_proof(idx), basis.log.root())
    checks = [("Its log entry is in the log at its number", logged, f"Inclusion proof over {n} entries." if logged else f"Entry {basis.missing[0]} before it is missing." if basis.missing else "")]
    if not gone:
        checks.insert(0, ("The stored record gives its log entry", not basis.own(row), "The entry is the signed receipt itself." if kind == "document.released" else
                          "The entry is the hashed rule, the hashed package or the signed number itself, computed again from what is stored." if kind in personal.RAW else "The entry is a hash over the record and a random salt."))
    hole = next((h for h in basis.holes if h[0] <= idx < h[1]), None)
    checks.append(("Every root that was signed still fits here", hole is None, "" if hole is None else f"The root signed over {hole[1]} entries does not fit any more."))
    checks.append(("A log head signed by enough witnesses covers it", idx < basis.covered, f"{k} needed. Covered so far: {basis.covered} of {basis.size} entries."))
    out |= {"leaf": leaf.hex(), "protection": [], "renewals": [], "receipt": None}
    if kind == "document.released" and not gone:
        r = receipt_from(detail["receipt"])
        for c in central.verify_receipt(r, k):
            if not c["check"].startswith(("receipt is in the log", "covered by a head")):
                checks.append((c["check"][0].upper() + c["check"][1:], c["ok"], ""))
        dates = (evidence.configured(central) or {}).get("dates", {})
        out["protection"] = [{"name": n, "role": role, "nist": words(n), "trusted_until": dates.get(n, "")} for n, role in sorted((_name(a), role) for a, role in depends_on(r))]
        for seq, link in central.db.q("SELECT seq, link FROM renewals WHERE idx=? ORDER BY seq", (idx,)):
            d = json.loads(link)
            out["renewals"].append({"seq": seq, "algorithm": _name(d["sign_alg"]), "hash": d["hash_alg"], "at": d["created"], "key_id": key_id(d["sign_alg"], bytes.fromhex(d["key"])).hex()})
        out["receipt"] = detail["receipt"]
    out["detail"] = {a: b for a, b in detail.items() if a != "receipt"}
    out["checks"] = [{"check": a, "ok": bool(b), "why": c} for a, b, c in checks]
    out["notes"] = central._cases().get(idx, [])
    near = "WHERE erased=0 AND idx<>? AND ((doc_id IS NOT NULL AND doc_id=?) OR (account_id IS NOT NULL AND account_id=? AND kind='document.released'))"
    out["near"] = [{"id": i, "at": at, "kind": kd, "doc_id": dc} for i, at, kd, dc in central.db.q(
        f"SELECT idx, at, kind, doc_id FROM events {near} ORDER BY idx DESC LIMIT 12", (idx, doc or "", account or 0))]
    return out


def documents(central) -> list[dict]:
    """The evidence register: each protected document, its fingerprint, and what is on record about it."""
    count = {}
    for doc, kind, n in central.db.q("SELECT doc_id, kind, COUNT(*) FROM events WHERE doc_id IS NOT NULL GROUP BY doc_id, kind"):
        count.setdefault(doc, {})[kind] = n
    first = dict(central.db.q("SELECT doc_id, idx FROM events WHERE kind='document.registered' AND doc_id IS NOT NULL"))
    kept, shared = {d for (d,) in central.db.q("SELECT doc_id FROM files")}, sharing.shares(central)
    own, shut = ({d for (d,) in central.db.q(f"SELECT doc_id FROM {t}")} for t in ("personal_docs", "sealed_docs"))
    out = []
    for doc, title, prints, at in central.db.q("SELECT doc_id, title, prints, registered_at FROM documents ORDER BY registered_at DESC, doc_id"):
        n, marks = count.get(doc, {}), json.loads(prints)
        out.append({"doc_id": doc, "title": title, "at": at, "shared": shared.get(doc, []), "record": first.get(doc), "stored": doc in kept, "personal": doc in own, "sealed": doc in shut, "marks": len(marks),
                    "fingerprint": hashlib.sha384(prints.encode()).hexdigest() if marks else "", "releases": n.get("document.released", 0),
                    "findings": sum(v for a, v in n.items() if a.startswith("finding.") and a != "finding.identified")})
    return out


# ---- the graph ---------------------------------------------------------------------------------------------
def graph(central, k: int, doc: str = "", person: int = 0, newest: int = 300) -> dict:
    """Documents, fingerprints, copies handed over, people, findings and log heads, joined by what is on record.
    An edge is `verified` only when the check behind it passed just now."""
    from .central import receipt_from
    basis, names = Basis(central, k), _people(central)
    nodes: dict[str, dict] = {}
    edges: list[dict] = []

    def node(i: str, type_: str, label: str, **more) -> str:
        nodes.setdefault(i, {"id": i, "type": type_, "label": label} | more)
        return i

    def edge(a: str, b: str, what: str, state: str, why: str, record: int | None = None) -> None:
        edges.append({"id": f"e{len(edges)}", "source": a, "target": b, "label": what, "state": state, "why": why, "record": record})
    docs = {d["doc_id"]: d for d in documents(central)}
    where, args = _of(doc, person)
    rows = _rows(central, "WHERE erased=0 AND doc_id IS NOT NULL AND kind IN ('document.released', 'finding.device', 'finding.public', 'finding.mail', 'finding.drive', 'finding.reported', 'finding.identified')"
                 + where + " ORDER BY idx DESC LIMIT ?", (*args, newest + 1))
    more, rows, keys = len(rows) > newest, rows[:newest], {}
    for r in central.records.read("recipient_keys"):        # person: their own keys, because somebody else's signature says nothing about them
        keys.setdefault(r["account_id"], {})[bytes.fromhex(r["key_id"])] = (r["alg"], bytes(r["public_key"]))
    key = central.distributor.public_key() if central.distributor else None

    def document(d: str) -> str:
        info = docs[d]
        i = node(f"doc:{d}", "document", d, title=info["title"], record=info["record"], releases=info["releases"], findings=info["findings"])
        if info["marks"] and f"print:{d}" not in nodes:
            f = node(f"print:{d}", "fingerprint", info["fingerprint"][:10], hash=info["fingerprint"], marks=info["marks"], doc_id=d)
            edge(i, f, "has the fingerprint", "structural", "Made from the document's text when it was registered.", info["record"])
        return i

    def who(a: int) -> str:
        return node(f"person:{a}", "recipient", names.get(a, f"account {a}"), account_id=a)
    for d in ([doc] if doc in docs else [] if doc or person else docs):
        document(d)
    if person in names:
        who(person)
    for row in rows:
        idx, at, kind, account, device, d, detail, *_ = row
        state, why = basis.state(row)
        base = {"record": idx, "at": at, "state": state, "why": why}
        if kind == "document.released":
            r = receipt_from(detail["receipt"])
            good = key is not None and verify_signature(r, key)
            if not good:
                state, why = "failed", "The server's signature on the receipt does not verify."
            c = node(f"copy:{idx}", "copy", f"Copy {idx}", **base | {"state": state, "why": why, "algorithm": r.alg})
            edge(document(d), c, "copy handed over", {"verified": "verified", "failed": "failed"}.get(state, "structural"), why, idx)
            signed = r.ack is not None and verify_acknowledged(r, keys.get(account, {}))
            edge(c, who(account), "received and signed by" if signed else "handed to",
                 "failed" if r.ack and not signed else state if signed and state in ("verified", "failed") else "structural",
                 "The person signed for this copy with a key that is on record." if signed else "The person's signature on the receipt does not verify." if r.ack
                 else "The server's own statement, which it wrote into the log together with the copy. The person did not sign for this copy." if idx in basis.went
                 else "The server's own statement. The log does not say whom this copy went to, and the person did not sign for it.", idx)
            if r.ack and r.ack.mark_commitment:
                m = node(f"mark:{r.ack.mark_commitment.hex()[:24]}", "watermark", r.ack.mark_commitment.hex()[:10], hash=r.ack.mark_commitment.hex())
                edge(c, m, "carries the committed mark", "verified" if signed and state == "verified" else "structural", "The person signed this commitment together with the receipt.", idx)
            if idx < basis.covered:
                h = node(f"head:{basis.covered}", "verification", f"Head {basis.covered}", size=basis.covered, state="verified", at=basis.heads[basis.covered].timestamp)
                edge(c, h, "covered by", "verified" if state == "verified" else "failed", "Signed by enough witnesses.", idx)
        elif kind == "finding.identified":
            f = node(f"finding:{idx}", "attribution", f"Test mark {idx}", **base, note="A test-only mark. It is never evidence.")
            edge(document(d), f, "test mark read in a copy", "attribution", "Test-only mark, not evidence.", idx)
            if account:
                edge(f, who(account), "names (test only)", "attribution", "Test-only mark, not evidence.", idx)
        else:
            f = node(f"finding:{idx}", "attribution", f"Finding {idx}", **base, kind=kind, containment=detail.get("containment"), place=detail.get("path") or detail.get("source", ""))
            document(d)
            share = f"{round(100 * detail.get('containment', 0))}% of the fingerprint"
            edge(f"print:{d}" if f"print:{d}" in nodes else f"doc:{d}", f, "found again: " + share, "failed" if state == "failed" else "attribution", why, idx)
            if account:
                edge(f, who(account), "on a device of", "attribution", "Where the copy was found. This does not say who passed it on.", idx)
            elif detail.get("reported_by") in names:
                edge(f, who(detail["reported_by"]), "handed in by", "structural", "This person reported the copy.", idx)
    return {"nodes": list(nodes.values()), "edges": edges, "more": more, "newest": newest}


# ---- cryptography -------------------------------------------------------------------------------------------
_CASE = {"aes-gcm": "AES-GCM", "hkdf": "HKDF", "scrypt": "scrypt"}


def _name(alg: str) -> str:
    """The inventory's way to write an algorithm: ml-dsa-87 -> ML-DSA-87, slh-dsa-sha2-256s -> SLH-DSA-SHA2-256s."""
    low = alg.lower()
    return _CASE.get(low) or (alg[:-1].upper() + alg[-1] if low.startswith("slh-dsa") else alg.upper())


def _family(name: str, primitive: str) -> str:
    if name.startswith(("ML-KEM", "ML-DSA", "SLH-DSA")):
        return "post-quantum"
    return {"ae": "symmetric", "block-cipher": "symmetric", "stream-cipher": "symmetric", "mac": "symmetric", "hash": "hash", "xof": "hash", "kdf": "key derivation"}.get(
        primitive, "public key, before post-quantum" if transition(name)["status"] == "ends" and name != "SHA-1" else primitive or "other")


@functools.cache                    # a source file does not change while the server runs
def _about(file: str) -> str:
    """The first sentence a source file of LeakTrace says about itself."""
    f = Path(__file__).parent / file
    if "/" in file or "\\" in file or f.suffix != ".py" or not f.is_file():
        return ""
    return (ast.get_docstring(ast.parse(f.read_text(encoding="utf-8"))) or "").split("\n\n")[0].replace("\n", " ")[:200]


def crypto(central, k: int) -> dict:
    """The inventory in force, what each algorithm is used for on this server right now, keys by their public hash, and dates."""
    conf, q = evidence.configured(central), central.db.q
    cbom, dates = (conf or {}).get("cbom") or evidence.own_inventory(), (conf or {}).get("dates", {})
    name = {c["bom-ref"]: c["name"] for c in cbom["components"]}
    inside = {name.get(d["ref"], d["ref"]): [name.get(r, r) for r in d.get("dependsOn", [])] for d in cbom.get("dependencies", ())}
    n = {t: q(f"SELECT COUNT(*) FROM {t}")[0][0] for t in ("files", "mails")}
    used: dict[str, list] = {}

    def use(alg: str, what: str, count: int) -> None:
        if count:
            used.setdefault(_name(alg), []).append({"what": what, "n": count})
    signed, sealed, rests = {}, 0, {}
    for idx, d in q("SELECT idx, detail FROM events WHERE kind='document.released' AND erased=0"):
        r = json.loads(d)["receipt"]
        signed[r["alg"]] = signed.get(r["alg"], 0) + 1
        algs = {_name(r["alg"]), "SHA-384"}
        if "ack" in r:
            sealed += 1
            signed["ack:" + r["ack"]["alg"]] = signed.get("ack:" + r["ack"]["alg"], 0) + 1
            algs.add(_name(r["ack"]["alg"]))
        for a in algs | {b for a in algs for b in inside.get(a, ())}:
            rests.setdefault(a, []).append(idx)
    for a, m in signed.items():
        use(a.removeprefix("ack:"), "receipts signed by their recipient" if a.startswith("ack:") else "receipts signed by this server", m)
    heads = q("SELECT COUNT(*) FROM heads")[0][0]
    if central.log_signer:
        use(central.log_signer.alg, "log heads signed", heads)
    for (c,) in q("SELECT cosig FROM cosignatures"):
        alg = _name(json.loads(c)["alg"])
        old = next((u for u in used.setdefault(alg, []) if u["what"] == "log heads signed by witnesses"), None)
        if old:
            old["n"] += 1
        else:
            use(alg, "log heads signed by witnesses", 1)
    use("SHA-384", "entries in the log", central.log.size)
    use("AES-GCM", "documents stored encrypted (AES-256-GCM)", n["files"])
    use("AES-GCM", "messages stored encrypted (AES-256-GCM)", n["mails"])
    for alg, m in q("SELECT kem_alg, COUNT(*) FROM recipient_keys GROUP BY kem_alg"):
        use(alg, "people's delivery keys", m)
    for a, what in (("AES-GCM", "copies sealed to a person's key (AES-256-GCM)"), ("HKDF", "copies sealed to a person's key"), ("SHA-256", "copies sealed to a person's key (inside HKDF)")):
        use(a, what, sealed)
    use("scrypt", "passwords stored as a scrypt value", q("SELECT COUNT(*) FROM mailboxes WHERE password<>''")[0][0])
    for (link,) in q("SELECT link FROM renewals"):
        a = _name(json.loads(link)["sign_alg"])
        old = next((u for u in used.setdefault(a, []) if u["what"] == "evidence renewals"), None)
        if old:
            old["n"] += 1
        else:
            use(a, "evidence renewals", 1)
    algorithms, files = [], {}
    for c in cbom["components"]:
        if c.get("type") != "cryptographic-asset":
            continue
        props = c.get("cryptoProperties", {}).get("algorithmProperties", {})
        places = [(o["location"], o.get("line")) for o in c.get("evidence", {}).get("occurrences", [])]
        for f, _ in places:
            files.setdefault(f, set()).add(c["name"])
        algorithms.append({"name": c["name"], "ref": c["bom-ref"], "primitive": props.get("primitive", ""), "parameter": props.get("parameterSetIdentifier", ""),
                           "family": _family(c["name"], props.get("primitive", "")), "nist": transition(c["name"]) | {"words": words(c["name"])}, "trusted_until": dates.get(c["name"], ""),
                           "built_on": inside.get(c["name"], []), "inside": sorted(a for a, b in inside.items() if c["name"] in b), "places": places[:100],
                           "used": used.get(c["name"], []), "evidence": len(rests.get(c["name"], ())), "records": sorted(rests.get(c["name"], ()), reverse=True)[:50]})
    return {"source": SOURCE, "url": URL, "own": not conf or cbom == evidence.own_inventory(), "configured": conf is not None, "made": cbom.get("metadata", {}).get("timestamp", ""), "algorithms": algorithms,
            "renewal": _renewal(central), "components": [{"name": f, "about": _about(f), "algorithms": sorted(a)} for f, a in sorted(files.items())], "keys": _keys(central),
            "history": [{"id": i, "at": at, "kind": kd} for i, at, kd in q("SELECT idx, at, kind FROM events WHERE erased=0 AND kind IN "
                                                                         "('evidence.policy', 'evidence.renewed', 'keys.enrolled', 'witness.added') ORDER BY idx DESC LIMIT 100")]}


def _renewal(central) -> dict:
    s = evidence.status(central)
    return {"configured": s["configured"], "receipts": s["receipts"], "renewed": s.get("renewed", 0), "lapsed": len(s.get("lapsed", ())), "until": s.get("trusted_until", {})}


def _keys(central) -> list[dict]:
    """Public halves only, named by their hash. `since`: the first record that shows the key at work, or its enrolment."""
    out, q = [], central.db.q
    first = q("SELECT MIN(at) FROM events WHERE kind='document.released'")[0][0]
    head = q("SELECT sth FROM heads ORDER BY tree_size LIMIT 1")
    for s, what, since in ((central.distributor, "Signs receipts", first), (central.log_signer, "Signs the log", json.loads(head[0][0])["timestamp"] if head else None), (central.renewer, "Renews evidence", q("SELECT MIN(at) FROM events WHERE kind='evidence.renewed'")[0][0])):
        if s is not None:
            out.append({"what": what, "algorithm": _name(s.alg), "key_id": key_id(s.alg, s.public_key()).hex(), "holder": "this server", "since": since, "record": None})
    enrolled = {json.loads(d)["key_id"]: (i, at) for i, at, d in q("SELECT idx, at, detail FROM events WHERE erased=0 AND kind IN ('witness.added', 'keys.enrolled')")}
    for kid, alg, label in q("SELECT key_id, alg, label FROM witnesses ORDER BY label"):
        out.append({"what": "Witness: signs log heads", "algorithm": _name(alg), "key_id": kid, "holder": label or "witness", "since": enrolled.get(kid, (None, None))[1], "record": enrolled.get(kid, (None,))[0]})
    for kid, account, person, alg, kem, kem_key, at in q("SELECT r.key_id, r.account_id, a.name, r.alg, r.kem_alg, r.kem_key, r.added_at FROM recipient_keys r JOIN accounts a ON a.id=r.account_id ORDER BY r.added_at"):
        for what, a, key in (("Signs for copies received", alg, kid), ("Opens copies sealed to it", kem, key_id(kem, bytes(kem_key)).hex())):
            out.append({"what": what, "algorithm": _name(a), "key_id": key, "holder": person, "account_id": account, "since": at, "record": enrolled.get(kid, (None,))[0]})
    if central.master_key:
        out.append({"what": "Wraps the key of each stored document and message", "algorithm": "AES-GCM", "key_id": "", "holder": "this server",
                    "since": q("SELECT MIN(at) FROM events WHERE kind='document.registered'")[0][0], "record": None})
    return out


# ---- audit ---------------------------------------------------------------------------------------------------
def audit(central, k: int) -> dict:
    """The signed heads as a chain, each checked against the one before it, the stores outside, and past checks."""
    basis = Basis(central, k)
    sizes = sorted(basis.heads)[-HEADS:]
    chain = []
    for a, n in zip([None, *sizes], sizes):
        h = _head(basis, n)
        h["follows"] = None if a is None or n > basis.log.size else verify_consistency(a, n, basis.heads[a].root, basis.heads[n].root, basis.log.consistency_proof(a, n))
        chain.append(h)
    past = [{"id": i, "at": at, "by": name or "administrator"} | {x: d.get(x) for x in ("ok", "records", "verified", "pending", "failed", "historical")}
            for i, at, name, d in ((i, at, name, json.loads(d)) for i, at, name, d in central.db.q(
                "SELECT e.idx, e.at, a.name, e.detail FROM events e LEFT JOIN accounts a ON a.id=e.account_id WHERE e.kind='audit.checked' AND e.erased=0 ORDER BY e.idx DESC LIMIT 50"))]
    return {"size": basis.size, "root": basis.log.root().hex(), "k": k, "covered": basis.covered, "witnesses": len(central.witness_keys()), "heads": chain, "earlier": len(basis.heads) - len(sizes),
            "outside": pins.report(central), "history": past}


def _where(tables: list[dict]) -> str:
    from .records import NAMES
    said = dict.fromkeys(NAMES.get(w["table"], w["table"]) + (f" ({w['row']})" if w["row"] else "") for w in tables)
    return "Changed outside LeakTrace: " + ", ".join(list(said)[:20]) + ". The server does not act on such rows."


def check(central, k: int, analyst: int | None = None) -> dict:
    """Every check over the whole log. The result goes into the log itself, with who asked for it."""
    basis = Basis(central, k)
    count, failed, changed = {"verified": 0, "pending": 0, "failed": 0, "historical": 0}, [], []
    for row in _rows(central, "ORDER BY idx"):
        state, why = basis.state(row)
        count[state] += 1
        if state == "failed":
            failed.append({"id": row[0], "why": why})
        if basis.own(row):
            changed.append(row[0])
    gaps, sizes = basis.missing, sorted(basis.heads)
    signatures, off = [n for n in sizes if not basis.signed(n)], [n for n in sizes if n not in basis.fitting]
    known, loose = central.witness_keys(), 0
    for n in sizes:
        loose += sum(1 for c in central.cosignatures(n) if not verify_witnessed(basis.heads[n], central.log_signer.public_key(), [c], known, 1))
    away = [o["store"] for o in pins.report(central) if not o["fits"]]
    receipts = [i for i, r in evidence._receipts(central).items() if central.distributor is None or not verify_signature(r, central.distributor.public_key())]
    tables = [w for w in central.records.check() if w["table"] != "events"]
    results = [
        {"check": "Every number from the first to the newest entry is there", "ok": not gaps, "why": f"{basis.size} entries, none missing." if not gaps else f"Missing: {gaps[:20]}"},
        {"check": "Every stored record gives its log entry", "ok": not changed, "why": f"{basis.size - len(gaps) - count['historical']} records compared with their hash; {count['historical']} are erased and named by an erasure."
         if not changed else f"{len(changed)} do not. Entries: {changed[:20]}"},
        {"check": "Names, roles, rights, groups, keys and settings are as this server wrote them", "ok": not tables,
         "why": "Each row carries the server's own mark, and each table gives the digest in the log." if not tables else _where(tables)},
        {"check": "The log gives every root that was signed", "ok": not off, "why": f"{len(sizes)} signed heads." if not off else f"Not the roots over {off[:20]} entries."},
        {"check": "Every signature on a log head verifies", "ok": not signatures, "why": f"{len(sizes)} signatures." if not signatures else f"Not for: {signatures[:20]}"},
        {"check": "Every witness signature verifies", "ok": not loose, "why": "Signatures of the witnesses on record." if not loose else f"{loose} do not."},
        {"check": "Every receipt carries this server's signature", "ok": not receipts, "why": "The key that signs receipts." if not receipts else f"Not for entries {receipts[:20]}"},
    ]
    if central.stores:
        results.append({"check": "The stores outside this server hold the same signed heads", "ok": not away, "why": ", ".join(s.name for s in central.stores) if not away else "Not at " + ", ".join(away)})
    ok = all(r["ok"] for r in results)
    detail = {"ok": ok, "records": basis.size, **count, "root": basis.log.root().hex()}
    idx = central._tx(lambda: central._event("audit.checked", detail, account_id=analyst))
    return {"ok": ok, "record": idx, "at": int(central.clock()), "counts": count, "covered": basis.covered, "size": basis.size, "failed": failed[:100], "results": results}


class Together:
    """Several people who ask for the same page at the same time get one answer. It is begun after the last of them asked, so
    "checked just now" holds for each of them; whoever asks once it is begun gets the next one."""

    def __init__(self) -> None:
        self.waiting: dict[tuple, Future] = {}
        self.door, self.work = threading.Lock(), threading.Lock()

    def get(self, page: tuple, make):
        with self.door:
            first = page not in self.waiting
            answer = self.waiting.setdefault(page, Future())
        if first:
            with self.work:             # one page after the other: all of them need the same processor and the same connection to the database
                with self.door:
                    del self.waiting[page]
                try:
                    answer.set_result(make())
                except BaseException as e:
                    answer.set_exception(e)
        return answer.result()


def route(central, k: int, analyst: int | None, method: str, parts: list[str], qs: dict, body=dict):
    """Requests under /forensics. analyst: the security team member who asks, whose look goes on their own timeline; None: the administrator."""
    def look(what: str, target=None) -> None:
        if analyst is not None:
            central._soc_view(analyst, what, target)
    one = lambda name, default="": qs.get(name, [default])[0]
    shared = lambda make, *of: central.pages.get((make, *of), lambda: make(central, *of))       # noqa: E731
    if method == "POST" and parts == ["check"]:
        return check(central, k, analyst)
    if method == "POST" and parts == ["package"]:
        b = body()
        number = lambda name: None if b.get(name) in (None, "") else int(b[name])       # noqa: E731
        return package.make(central, k, number("finding"), str(b.get("doc", "")), number("person"), bool(b.get("copy")),
                            analyst if b.get("to") == "me" else number("to"), analyst)
    if method != "GET":
        return 404, {"error": "not found"}
    if parts == ["state"]:      # says nothing about anybody, so it is not a look
        others = central.db.q("SELECT COUNT(*) FROM events WHERE NOT (kind='soc.viewed' AND account_id=?)", (analyst,))[0][0] if analyst is not None else central.log.size
        return {"size": central.log.size, "others": others, "signatures": central.db.q("SELECT COUNT(*) FROM cosignatures")[0][0]}
    if parts == ["records"]:
        doc, person = one("doc"), int(one("person", "0") or 0)
        look("timeline" if person else "records", person or doc or None)
        return shared(records, k, int(one("before")) if one("before") else None, doc, person, bool(one("cases")))
    if len(parts) == 2 and parts[0] == "records":
        look("record", int(parts[1]))
        return record(central, k, int(parts[1]))
    if parts == ["documents"]:
        look("documents")
        return shared(documents)
    if parts == ["graph"]:
        look("graph", one("doc") or one("person") or None)
        return shared(graph, k, one("doc"), int(one("person", "0")))
    if parts == ["crypto"]:
        look("cryptography")
        return shared(crypto, k)
    if parts == ["cbom"]:
        look("cryptography")
        return (evidence.configured(central) or {}).get("cbom") or evidence.own_inventory()
    if parts == ["audit"]:
        look("audit")
        return shared(audit, k)
    return 404, {"error": "not found"}
