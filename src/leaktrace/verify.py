"""Checks an evidence package without LeakTrace's server and without its database.

    leaktrace verify --package finding-12.ltp --trust trust.json --pins pins.json --k 2

A package (package.py) is a file somebody hands over, so nothing in it is believed: not its keys, not its summary,
not the names in it before the log entry with the name was checked. What counts comes from the person who checks:

    trust.json   the public keys, noted once at the beginning (`leaktrace trust`) and compared with the people who run
                 the server and the witnesses. `"people": {"<key ID>": "Asha"}` may be added by hand for keys that were
                 compared with their owners.
    pins.json    read from the outside stores directly (`leaktrace pins`), not from the server

Each point ends as passed, failed or not checked, with the reason. There is no overall "genuine", and the last line
always says what no package can show. Nothing in this file may import the server (tests/test_package.py runs it with
the server's modules blocked).
"""

from __future__ import annotations

import hashlib
import hmac
import io
import json
import struct
import time
import zipfile
from collections.abc import Mapping
from datetime import datetime, timezone

from .accusation import AccusationError, Segment, mark_commitment, meets, params_from, passes, whole_bound
from .anchor import Pin, check_anchored, extend, START
from .evidence import _plan, link_from
from .inventory import depends_on, evidence_origin
from .looks import RATE, RECEIPTS, check as check_looks, look_from, reading_hash, statement
from .merkle import verify_inclusion
from .pqcore import DSA_VERIFIERS, Recipient
from .receipts import VERIFIERS, key_id, verify_acknowledged, verify_signature
from .renewal import verify_chain
from .sealed import wrapped_from
from .wire import _open, cosig_from, entry_bytes, receipt_from, sth_from
from .witness import verify_tree_head, verify_witnessed

FORMAT = "leaktrace-package/1"
SEALED, SEAL_TAG = b"LTPS1\n", b"leaktrace/package/v1"
LAST = "This shows who received the document. It does not show who leaked it."
MAX_PART, MAX_ALL, MAX_PARTS = 64 << 20, 256 << 20, 64
PASSED, FAILED, OPEN = "passed", "failed", "not checked"
WRONG = (ValueError, KeyError, TypeError, AttributeError, IndexError, OverflowError, RecursionError, struct.error)


class NotAPackage(ValueError):
    pass


def unseal(data: bytes, box: Recipient) -> bytes:
    """A package that was encrypted to one person's delivery key."""
    try:
        size = int.from_bytes(data[len(SEALED):len(SEALED) + 4], "big")
        head = data[len(SEALED) + 4:len(SEALED) + 4 + size]
        return _open(box.unwrap(wrapped_from(json.loads(head)), SEAL_TAG), data[len(SEALED) + 4 + size:], SEAL_TAG + head)
    except Exception as e:
        raise NotAPackage("this package was encrypted to another key, or it is damaged") from e


def read(data: bytes) -> dict[str, bytes]:
    """The parts by name. Nothing is unpacked to the disk, and no part is opened by any other program."""
    if data.startswith(SEALED):
        raise NotAPackage("this package is encrypted to one person: give --keys with that person's key folder")
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            infos, parts, left = z.infolist(), {}, MAX_ALL
            if len(infos) > MAX_PARTS:
                raise NotAPackage("too many parts")
            for i in infos:
                if i.filename in parts:
                    raise NotAPackage(f"two parts have the same name: {clean(i.filename)}")
                with z.open(i) as f:
                    parts[i.filename] = f.read(min(MAX_PART, left) + 1)
                if len(parts[i.filename]) > min(MAX_PART, left):
                    raise NotAPackage("a part is too large")
                left -= len(parts[i.filename])
    except NotAPackage:
        raise
    except Exception as e:              # zipfile raises many kinds, from its own to zlib's
        raise NotAPackage("not an evidence package, or damaged") from e
    if "manifest.json" not in parts:
        raise NotAPackage("not an evidence package: it has no manifest.json")
    return parts


def clean(text, most: int = 200) -> str:
    """Text out of a package, safe for a terminal."""
    s = "".join(ch if ch.isprintable() else "\N{REPLACEMENT CHARACTER}" for ch in str(text)[:most])
    return s + "\N{HORIZONTAL ELLIPSIS}" if len(str(text)) > most else s


def number(kid: str) -> str:
    """The start of a key ID in groups, for comparing on the phone."""
    return " ".join(kid[i:i + 4] for i in range(0, 32, 4))


def _day(t: float) -> str:
    return datetime.fromtimestamp(t, timezone.utc).strftime("%d %b %Y")


def _when(t: float) -> str:
    try:
        return datetime.fromtimestamp(t, timezone.utc).strftime("%d %b %Y %H:%M:%S UTC")
    except (ValueError, OverflowError, OSError, TypeError):
        return "at an impossible time"


class _Check:
    def __init__(self, parts: dict[str, bytes], trust: Mapping, pins: list | None, k: int, now: int, dates: Mapping | None) -> None:
        self.parts, self.trust, self.pins, self.k, self.now, self.dates = parts, trust, pins, k, now, dates
        self.entries: dict[int, dict] = {}      # only what was found in the log: the later points build on nothing else
        self.receipts: dict = {}
        self.sth = self.keys = None
        self.points: list[dict] = []

    def json(self, name: str):
        if name not in self.parts:
            raise ValueError(f"{name} is missing")
        return json.loads(self.parts[name])

    def key(self, who: str) -> tuple[str, bytes] | None:
        """Always from the trust file, never from the package."""
        k = self.trust.get(who)
        return (k["alg"], bytes.fromhex(k["public_key"])) if k else None

    def point(self, name: str, fn) -> None:
        try:
            result, why = fn()
        except WRONG as e:
            result, why = FAILED, f"it cannot be read: {type(e).__name__}: {clean(e)}"
        self.points.append({"check": name, "result": result, "why": why})

    # 1
    def unchanged(self):
        listed = self.json("manifest.json")
        if listed.get("format") != FORMAT:
            return FAILED, f"another format: {clean(listed.get('format'))}"
        want, have = listed["parts"], {n: hashlib.sha384(b).hexdigest() for n, b in self.parts.items() if n != "manifest.json"}
        wrong = sorted(n for n in want.keys() | have.keys() if want.get(n) != have.get(n))
        if wrong:
            return FAILED, "changed, missing or added: " + ", ".join(clean(n) for n in wrong[:10])
        return PASSED, f"{len(have)} parts. Whoever changes a part can change this list too, so the next points count more"

    # 2
    def known_keys(self):
        given, wrong, unknown = self.json("keys.json"), [], []
        for who, name in (("distributor", "the server's key for receipts"), ("log", "the log's key"), ("renewal", "the key for renewals")):
            if given.get(who) is None:
                continue
            if not self.trust.get(who):
                unknown.append(name)
            elif {f: given[who].get(f) for f in ("alg", "public_key")} != {f: self.trust[who].get(f) for f in ("alg", "public_key")}:
                wrong.append(name)
        mine = {w["key_id"] for w in self.trust.get("witnesses", ())}
        extra = [w for w in given.get("witnesses", ()) if w["key_id"] not in mine]
        if wrong:
            return FAILED, "not the key you noted: " + ", ".join(wrong)
        if unknown:
            return OPEN, "your trust file does not have " + ", ".join(unknown)
        return PASSED, "they are the keys in your trust file" + (f"; {len(extra)} more witness(es) that you did not note are ignored" if extra else "")

    # 3
    def in_the_log(self):
        self.sth = sth_from(self.json("log/head.json")["sth"])
        if not self.key("log"):
            return OPEN, "your trust file has no key of the log"
        if not verify_tree_head(self.sth, self.key("log")[1]):
            return FAILED, "the signature on the state of the log does not verify"
        rows = [json.loads(line) for line in self.parts["entries.jsonl"].splitlines() if line.strip()]
        wrong = []
        for e in rows:
            i = e["idx"]
            try:
                if type(i) is not int or i in self.entries or not isinstance(e["detail"], dict):
                    raise ValueError
                if e["kind"] == "document.released":
                    r = receipt_from(e["detail"]["receipt"])
                    entry, ok = r.entry(), r.log_index == i
                elif e["kind"] in ("personal.rule", "personal.look"):
                    r, ok = None, True
                    entry = params_from(e["detail"]["rule"]).entry() if e["kind"] == "personal.rule" else look_from(e["detail"]["look"]).entry()
                else:
                    r, ok = None, True
                    entry = entry_bytes(bytes.fromhex(e["salt"]), e["kind"], e["at"], e["account_id"], e["device_id"], e["doc_id"], e["detail"], e.get("state"))
                if not ok or not verify_inclusion(hashlib.sha384(b"\x00" + entry).digest(), i, self.sth.tree_size, [bytes.fromhex(p) for p in e["proof"]], self.sth.root):
                    raise ValueError
            except WRONG:
                wrong.append(clean(i, 20))
                continue
            self.entries[i] = e
            if r:
                self.receipts[i] = r
        if wrong:
            return FAILED, "these entries are not in the log as they stand here: " + ", ".join(wrong[:20])
        if not rows:
            return FAILED, "the package holds no entries"
        return PASSED, f"{len(rows)} entries, in the log's state of {_when(self.sth.timestamp)} with {self.sth.tree_size} entries"

    # 4
    def witnessed(self):
        if self.sth is None:
            return FAILED, "there is no readable state of the log"
        keys = {bytes.fromhex(w["key_id"]): (w["alg"], bytes.fromhex(w["public_key"])) for w in self.trust.get("witnesses", ())}
        if not keys or not self.key("log"):
            return OPEN, "your trust file names no witness" if not keys else "your trust file has no key of the log"
        cos = [cosig_from(c) for c in self.json("log/head.json")["cosignatures"]]
        good = next((n for n in range(len(keys), 0, -1) if verify_witnessed(self.sth, self.key("log")[1], cos, keys, n)), 0)
        text = f"{good} of the {len(keys)} witnesses you noted signed this state of the log; you asked for {self.k}"
        return (PASSED if good >= self.k else FAILED), text

    # 5
    def server_signed(self):
        if not self.receipts:
            return OPEN, "the package holds no receipt"
        if not self.key("distributor"):
            return OPEN, "your trust file has no key for receipts"
        wrong = [i for i, r in self.receipts.items() if r.alg != self.key("distributor")[0] or not verify_signature(r, self.key("distributor")[1])]
        return (FAILED, f"it does not verify for entry {_list(wrong)}") if wrong else (PASSED, f"on all {len(self.receipts)} receipts")

    def owners(self) -> dict[str, int]:
        return {e["detail"]["key_id"]: e["account_id"] for e in self.entries.values() if e["kind"] == "keys.enrolled"}

    def person(self, i: int) -> int | None:
        e = self.entries.get(i + 1)
        return e["account_id"] if e and e["kind"] == "release.person" and e["detail"].get("release") == i else None

    def name(self, account: int | None) -> str:
        names = [e["detail"].get("name") for e in self.entries.values() if e["kind"] == "account.created" and e["account_id"] == account]
        return f"{clean(names[0], 80)} (person {account})" if account is not None and names else f"person {account}" if account is not None else "somebody the log does not name"

    # 6
    def person_signed(self):
        """One result for each receipt goes into self.signed: True, False (wrong) or None (cannot be said)."""
        self.signed: dict[int, bool | None] = {}
        people = {bytes.fromhex(p["key_id"]): (p["alg"], bytes.fromhex(p["public_key"])) for p in self.json("keys.json").get("people", ())}
        compared, owners = self.trust.get("people", {}), self.owners()
        without, wrong, ask = [], [], {}
        for i, r in self.receipts.items():
            if r.ack is None:
                without.append(i)
                continue
            kid = r.ack.key_id.hex()
            fits = verify_acknowledged(r, people) and owners.get(kid) == self.person(i) is not None
            self.signed[i] = False if not fits else True if kid in compared else None
            if not fits:
                wrong.append(i)
            elif kid not in compared:
                ask[kid] = self.name(owners[kid])
        if wrong:
            return FAILED, f"the signature does not verify, or it was made with another person's key: entry {_list(wrong)}"
        if not self.receipts:
            return OPEN, "the package holds no receipt"
        said = [f"entry {_list(without)}: the person did not sign, so this is only the server's statement"] if without else []
        said += [f"the signature fits a key that the server recorded for {who}. Compare it once with that person and add it to your trust file. Key ID: {number(kid)}"
                 for kid, who in list(ask.items())[:10]]
        return (OPEN, "; ".join(said)) if said else (PASSED, "with keys that you compared with their owners")

    # 7
    def bound(self):
        if not self.receipts:
            return OPEN, "the package holds no receipt"
        wrong, without = [], []
        for i, r in self.receipts.items():
            e = self.entries.get(i + 1)
            if e is None or e["kind"] != "release.person":
                without.append(i)
            elif e["detail"].get("release") != i or e["doc_id"] != r.document_id.decode() or e["account_id"] is None:
                wrong.append(i)
        if wrong:
            return FAILED, f"the entry that names the person does not belong to the receipt: entry {_list(wrong)}"
        if without:
            return OPEN, f"the package has no entry that says whom these copies went to: entry {_list(without)}. LeakTrace writes it since 24 Dec 2026"
        return PASSED, "for every receipt"

    # 8
    def renewed(self):
        if not self.receipts:
            return OPEN, "the package holds no receipt"
        if "inventory/policy.json" not in self.parts:
            return OPEN, "the server has no end dates for its algorithms"
        policy = self.json("inventory/policy.json")
        text = json.dumps(policy, sort_keys=True)
        if hashlib.sha384(text.encode()).hexdigest() not in [e["detail"].get("sha384") for e in self.entries.values() if e["kind"] == "evidence.policy"]:
            return FAILED, "the inventory and the dates are not the ones in the log"
        plan = _plan(policy["cbom"], dict(self.dates) if self.dates else policy["dates"])
        links = self.json("renewals/links.json") if "renewals/links.json" in self.parts else {}
        renewal = self.key("renewal")
        if links and not renewal:
            return OPEN, "your trust file has no key for renewals"
        wrong, times = [], 0
        for i, r in self.receipts.items():
            chain = [evidence_origin(r, r.entry(), r.issued_at, policy["cbom"])] + [link_from(d) for d in links.get(str(i), ())]
            times += len(chain) > 1
            ok, why = verify_chain(r.entry(), chain, self.now, plan, DSA_VERIFIERS, [renewal[1]] if renewal else [], depends_on(r))
            if not ok:
                wrong.append(f"entry {i}: {clean(why)}")
        by = "your dates" if self.dates else "the dates the server's administrator gave"
        return (FAILED, "; ".join(wrong[:10])) if wrong else (PASSED, f"{times} of {len(self.receipts)} receipts needed a renewal and got it in time, by {by}")

    # 9
    def outside(self):
        if self.pins is None:
            return OPEN, "no pins.json was given; read it from the outside stores with: leaktrace pins"
        log = self.key("log")
        if not log:
            return OPEN, "your trust file has no key of the log"
        mine = [p for p in self.pins if p.get("log") == key_id(*log).hex()]
        if not mine:
            return OPEN, "the pins are of another log" if self.pins else "the stores hold nothing yet"
        chain = self.json("log/chain.json")
        digests = [bytes.fromhex(d) for d in chain["digests"]]
        values = [START]
        for d in digests:
            values.append(extend(values[-1], d))
        pins = [Pin(clean(p["store"], 60), int(p["length"]), bytes.fromhex(p["value"]), int(p["held_since"])) for p in mine]
        if any(p.length < len(values) and values[p.length] != p.value for p in pins):
            return FAILED, "a store holds another history of this log than the package"
        without, first = [], None
        for i, r in self.receipts.items():
            c = chain["covering"].get(str(i))
            good = [p for p in pins if c and p.length < len(values) and check_anchored(
                r, sth_from(c["sth"]), [bytes.fromhex(x) for x in c["proof"]], digests, c["position"], [p], self.now + 1) is None]
            if not good:
                without.append(i)
                continue
            oldest = min(good, key=lambda p: p.held_since)
            first = oldest if first is None or oldest.held_since > first.held_since else first
        if without:
            return OPEN, f"no store holds the state of the log for entry {_list(without)} yet"
        if first is None:
            return OPEN, "the package holds no receipt"
        return PASSED, f"all of them at {first.holder} or another store, at the latest since {_day(first.held_since)}"

    # 10
    def copies(self):
        have = {n: hashlib.sha384(b).hexdigest() for n, b in self.parts.items() if n.startswith("copies/")}
        if not have:
            return OPEN, "the package holds no found copy"
        known = {h for e in self.entries.values() if e["kind"].startswith("finding.") for h in (e["detail"].get("sha384"), e["detail"].get("inside")) if h}
        wrong = [clean(n) for n, h in have.items() if h not in known]
        return (FAILED, "not the file the finding was made with: " + ", ".join(wrong)) if wrong else (PASSED, "it is the file the finding was made with")

    def of_kind(self, kind: str) -> list[tuple[int, dict]]:
        return [(i, e["detail"]) for i, e in sorted(self.entries.items()) if e["kind"] == kind]

    # 11, only for a match with personal copies
    def every_comparison(self):
        """Nobody can compare a thousand files and show the one that fitted: the number is signed before there is a result."""
        m, rules = self.json("personal/match.json"), self.of_kind("personal.rule")
        self.numbers = None
        if len(rules) != 1:
            return FAILED, "the log's entry with the rule for this document is missing"
        self.rule_at, self.rule = rules[0][0], params_from(rules[0][1]["rule"])
        if not self.rule.later:
            return OPEN, "this document's rule is from before comparisons were counted in the log"
        keys = {w["key_id"]: (w["alg"], bytes.fromhex(w["public_key"])) for w in self.trust.get("witnesses", ())}
        if unknown := [w for w in m["witnesses"] if w not in keys]:
            return OPEN, f"your trust file does not have the witness who compared: {number(unknown[0])}"
        if len(m["witnesses"]) != self.rule.segments or len(set(m["witnesses"])) != self.rule.segments:
            return FAILED, "the rule needs another number of witnesses"
        numbers = []
        for j, (kid, salt) in enumerate(zip(m["witnesses"], m["salts"])):
            looks = [look_from(d["look"]) for i, d in self.of_kind("personal.look") if d["look"]["witness"] == kid and i > self.rule_at]
            try:
                check_looks(looks, keys[kid], self.rule.document_id, self.rule.commitment())
            except AccusationError as e:
                return FAILED, clean(e)
            mine = reading_hash(m["reading"], bytes.fromhex(salt))
            if not (at := [x.number for x in looks if x.reading == mine]):
                return FAILED, "the witness gave no number to this wording"
            numbers.append(at[0])
            self.times = [x.at for x in looks]
        self.numbers = numbers
        t, most = max(numbers), len(self.times)
        return PASSED, f"this was comparison {t} for this document" + (f"; {t - 1} came before it" if t > 1 else "") + (f", {most - t} after it" if most > t else "") + (
            ". Each number was signed, and in the log, before there was a result. How the wording was read out of the file is the server's statement")

    # 12, too
    def match(self):
        self.named: list[dict] = []
        m = self.json("personal/match.json")
        if self.numbers is None:
            return FAILED if self.points[-1]["result"] == FAILED else OPEN, "without the number of the comparison nobody can say how much has to fit"
        if whole_bound(self.rule, RECEIPTS) > RATE:
            return FAILED, "the rule in the log lets too many wrong matches pass"
        if m["sha384"] not in [d.get("sha384") for _, d in self.of_kind("personal.compared")]:
            return FAILED, "the log does not say that this file was compared"
        found, t = [{"0": 0, "1": 1}.get(x) for x in m["reading"]], max(self.numbers)
        said = []
        for d in m["named"]:
            i, r = d["release"], self.receipts[d["release"]]
            parts = [Segment(tuple(map(int, p["bits"])), bytes.fromhex(p["salt"])) if "bits" in p else bytes.fromhex(p["commitment"]) for p in d["parts"]]
            if not self.rule_at < i or r.document_id != self.rule.document_id or r.ack is None or not hmac.compare_digest(r.ack.mark_commitment, mark_commitment(
                    [p.commitment(self.rule, j) if isinstance(p, Segment) else p for j, p in enumerate(parts)])):
                return FAILED, f"the opened wording is not the one that entry {clean(i, 20)} was signed for"
            if sum(isinstance(p, Segment) and passes(self.rule, j, p.bits, found, self.numbers[j]) for j, p in enumerate(parts)) <= self.rule.faulty:
                return FAILED, f"the copy of entry {i} does not fit well enough for comparison {t}"
            both = [(a, b) for j, p in enumerate(parts) if isinstance(p, Segment) for a, b in zip(p.bits, self.rule.part(found, j)) if b is not None]
            self.named.append({"entries": [i], "to": [self.name(self.person(i))], "agree": sum(a == b for a, b in both), "of": len(both)})
            said.append(f"the copy that {self.named[-1]['to'][0]} received fits: {self.named[-1]['agree']} of {len(both)} places agree")
        if g := m.get("group"):
            b, kid = g["said"], m["witnesses"][0]
            w = next(w for w in self.trust["witnesses"] if w["key_id"] == kid)
            if b["witness"] != kid or b["want"] != "together" or b["look"] != t or not VERIFIERS[w["alg"]](
                    bytes.fromhex(w["public_key"]), statement(b, b"leaktrace/personal/v1"), bytes.fromhex(b["signature"])):
                return FAILED, "the witness did not sign this answer about several copies"
            size = len(b["commitments"])
            if not meets(self.rule, t, size, b):
                return FAILED, f"these copies together do not fit well enough for comparison {t}"
            if len(set(g["releases"])) != size or any(self.receipts[i].ack is None or not self.rule_at < i or self.receipts[i].ack.mark_commitment != mark_commitment([bytes.fromhex(x)])
                                                      for i, x in zip(g["releases"], b["commitments"])):
                return FAILED, "the copies the witness named are not the ones shown here"
            who = [self.name(self.person(i)) for i in g["releases"]]
            self.named.append({"entries": g["releases"], "to": who, "agree": b["alike"] - b["slips"], "of": b["alike"]})
            said.append(f"the copies that {' and '.join(who)} received fit together" + (": each explains places that the others cannot" if self.rule.each else
                        ". At least one of them was used. This document's rule is from before 26 Dec 2026: it says nothing about any single one of these people, who may be innocent")
                        + ". The witness signed this and keeps the wordings closed, so nobody outside can check them")
        if not said:
            return FAILED, "the package names no copy"
        return PASSED, "; ".join(said) + (f". For comparison {t} the rule fixed in the log lets a wrong match pass so rarely that all comparisons of this document together, "
                                          f"however many there will be, " + ("name anybody whose copy was not used" if self.rule.each or not m.get("group") else "name only people whose copies were not used")
                                          + f" in at most 1 of {round(1 / RATE):,} documents")

    def run(self) -> dict:
        extra = (("Every comparison is counted", self.every_comparison), ("The match meets the rule", self.match)) if "personal/match.json" in self.parts else ()
        for name, fn in (("The parts are unchanged", self.unchanged), ("The keys are the ones you noted", self.known_keys),
                         ("Every entry is in the log", self.in_the_log), ("Enough witnesses signed the log", self.witnessed),
                         ("The server signed each receipt", self.server_signed), ("The person signed each receipt", self.person_signed),
                         ("The log says who received each copy", self.bound), ("The evidence was renewed in time", self.renewed),
                         ("Stores outside the server hold the log's state", self.outside), ("The found copy belongs to the finding", self.copies), *extra):
            self.point(name, fn)
        signed = getattr(self, "signed", {})
        return {"checks": self.points, "releases": [
            {"entry": i, "document": clean(r.document_id.decode(errors="replace")), "at": r.issued_at, "to": self.name(self.person(i)),
             "signed": {True: "signed with a key you compared", None: "signed, key not compared yet", False: "SIGNATURE WRONG"}[signed[i]] if i in signed else "not signed by the person"}
            for i, r in sorted(self.receipts.items())], "findings": [
            {"entry": i, "kind": clean(e["kind"], 60), "document": clean(e["doc_id"]), "at": e["at"], "place": clean(e["detail"].get("path") or e["detail"].get("source") or ""),
             "containment": e["detail"].get("containment")} for i, e in sorted(self.entries.items()) if e["kind"].startswith("finding.")],
            "documents": [{"entry": i, "document": clean(e["doc_id"]), "title": clean(e["detail"].get("title", "")), "sha384": clean(e["detail"].get("sha384", ""))}
                          for i, e in sorted(self.entries.items()) if e["kind"] == "document.registered"],
            "matches": getattr(self, "named", []), "left_out": self._left_out(), "last": LAST}

    def _left_out(self) -> list[str]:
        try:
            return [clean(x, 300) for x in self.json("manifest.json")["left_out"]][:20]
        except WRONG:
            return []


def _list(idx: list[int]) -> str:
    return ", ".join(map(str, idx[:10])) + (f" and {len(idx) - 10} more" if len(idx) > 10 else "")


def check(data: bytes, trust: Mapping, pins: list | None = None, k: int = 1, now: float | None = None, dates: Mapping | None = None) -> dict:
    """Every point with its result. Raises NotAPackage when there is nothing to check."""
    if k < 1:
        raise ValueError("at least one witness must have signed")
    return _Check(read(data), trust, pins, k, int(time.time() if now is None else now), dates).run() | {"sha384": hashlib.sha384(data).hexdigest()}


def text(report: dict) -> str:
    mark = {PASSED: "PASSED     ", FAILED: "FAILED     ", OPEN: "NOT CHECKED"}
    out = [f"SHA-384 of the package: {report['sha384']}", ""]
    out += [f"{mark[p['result']]}  {n}. {p['check']}: {p['why']}" for n, p in enumerate(report["checks"], 1)]
    for d in report["documents"]:
        out += ["", f"The document {d['document']}: {d['title']}" + (f"\n  SHA-384 of the file as it was added: {d['sha384']}" if d["sha384"] else "")]
    if report["releases"]:
        out += ["", "Copies handed over, as the log says:"]
        out += [f"  entry {r['entry']}: {r['document']} to {r['to']}, {_when(r['at'])}, {r['signed']}" for r in report["releases"]]
    if report["findings"]:
        out += ["", "Where a copy was found. This is the server's statement:"]
        out += [f"  entry {f['entry']}: {f['document']}, {_when(f['at'])}, {f['place'] or f['kind']}" for f in report["findings"]]
    if report["matches"]:
        out += ["", "The wording that was found fits:"]
        out += [f"  {'one of the copies' if len(m['to']) > 1 else 'the copy'} given to {' and '.join(m['to'])}: {m['agree']} of {m['of']} places agree" for m in report["matches"]]
    if report["left_out"]:
        out += ["", "Whoever made the package says it leaves out:"] + [f"  {x}" for x in report["left_out"]]
    out += ["", "A package proves what is in it. It cannot prove that nothing else exists.", report["last"]]
    return "\n".join(out)
