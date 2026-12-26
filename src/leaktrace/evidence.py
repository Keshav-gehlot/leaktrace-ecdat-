"""Evidence renewal on the central server: ECDAT's inventory joined to the receipts in the log.

The server keeps one inventory (a CycloneDX CBOM; its own source scanned by ECDAT unless the
administrator gives another) and one date per algorithm. From those it tells which receipts stop
being trustworthy when, and re-anchors only the ones that are due under one SLH-DSA signature.

    inventory + dates -> inventory.policy -> renewal.plan_and_renew -> links in the table "renewals"

* The dates are the administrator's decision. NIST's own end dates (ecdat/nist.py) are shown and
  filled in when asked for; an algorithm left without a date makes the plan fail instead of being
  guessed. NIST gives none for the algorithms LeakTrace itself uses.
* The first link of a receipt is never stored. It is computed from the receipt each time, so
  nobody can shorten its list of algorithms in the database.
* The root of each renewal batch goes into the log as an event, so the witnesses' next
  cosignature also fixes when the renewal was there. Without pins held outside the server
  (pins.py, optional) a renewal date is only as good as the witnesses.
* A receipt whose person was erased is gone, and so are its renewals.
* Renewal keeps a receipt verifiable. It cannot keep an old ciphertext secret.
"""

from __future__ import annotations

import dataclasses
import functools
import hashlib
import json
import threading
from datetime import date, datetime, timezone
from pathlib import Path

from ecdat.nist import end_date, words

from .inventory import UnmappedAlgorithm, depends_on, evidence_origin, map_record, policy
from .pqcore import DSA_VERIFIERS
from .renewal import HASHES, Link, RenewalError, plan_and_renew, trusted_until, verify_chain

DAY = 86400
RENEWAL_HASHES = ("SHA-384", "SHA3-384")     # the second only when the first has a date that is too near
_BYTES = ("digest", "prev", "root", "key", "signature")


def link_json(link: Link) -> dict:
    d = dataclasses.asdict(link) | {f: getattr(link, f).hex() for f in _BYTES}
    return d | {"extra_deps": sorted(map(list, link.extra_deps)), "proof": [p.hex() for p in link.proof]}


def link_from(d: dict) -> Link:
    return Link(**{**d, **{f: bytes.fromhex(d[f]) for f in _BYTES}, "extra_deps": frozenset(map(tuple, d["extra_deps"])),
                   "proof": tuple(bytes.fromhex(p) for p in d["proof"])})


_scanning = threading.Lock()


def own_inventory() -> dict:
    """ECDAT's scan of this very program (the built exe carries its source for this). It takes some seconds, so
    the server begins with it when it starts; whoever asks meanwhile waits for that scan instead of a second one."""
    with _scanning:
        return _own_inventory()


@functools.lru_cache(1)
def _own_inventory() -> dict:
    from ecdat.cbom import to_cyclonedx
    from ecdat.scan import scan
    return to_cyclonedx(scan(Path(__file__).parent), "LeakTrace")


def _seconds(day: str) -> int:
    try:
        return int(datetime.combine(date.fromisoformat(day), datetime.min.time(), timezone.utc).timestamp())
    except (TypeError, ValueError):
        raise RenewalError(f"not a date like 2035-12-31: {day!r}") from None


def _plan(cbom: dict, dates: dict[str, str]) -> dict[str, int]:
    """Effective end of trust per algorithm name, in Unix seconds."""
    names = {c["name"]: c["bom-ref"] for c in cbom["components"] if c.get("type") == "cryptographic-asset"}
    extra = {a: _seconds(d) for a, d in dates.items() if a in RENEWAL_HASHES and a not in names}
    unknown = sorted(set(dates) - set(names) - set(extra))
    if unknown:
        raise UnmappedAlgorithm(f"not in the inventory: {', '.join(unknown)}")
    return policy(cbom, {names[a]: _seconds(d) for a, d in dates.items() if a in names}) | extra


def configured(central) -> dict | None:
    value = central.records.setting("crypto")
    return json.loads(value) if value else None


def configure(central, dates: dict[str, str], cbom: dict | None = None, nist: bool = False, otherwise: str = "") -> dict:
    """Store the inventory and the dates. An algorithm without a date gets NIST's end date if ``nist``
    is set and there is one, else the date ``otherwise``. Refused if any receipt in the log rests on something the
    inventory does not list, or on an algorithm without a date."""
    cbom = cbom or own_inventory()
    try:
        # CycloneDX lets a component go without a reference; everything here names components by it
        cbom = cbom | {"components": [c if c.get("bom-ref") else c | {"bom-ref": f"leaktrace/component-{i}"} for i, c in enumerate(cbom["components"])]}
        for c in cbom["components"]:
            if c.get("type") == "cryptographic-asset" and not dates.get(c["name"]):
                day = (nist and end_date(c["name"])) or otherwise
                dates = dates | ({c["name"]: day} if day else {})
        plan = _plan(cbom, dates)
        for r in _receipts(central).values():
            map_record(r, cbom)
            trusted_until(evidence_origin(r, r.entry(), r.issued_at, cbom), plan)
    except (KeyError, TypeError, AttributeError) as e:
        raise RenewalError(f"not a usable CycloneDX inventory: {e!r}") from e
    value = {"cbom": cbom, "dates": dict(sorted(dates.items()))}
    text = json.dumps(value, sort_keys=True)

    def go():
        central.records.set("crypto", text)
        central._event("evidence.policy", {"dates": value["dates"], "sha384": hashlib.sha384(text.encode()).hexdigest()})
    central._tx(go)
    return status(central)


def _receipts(central, only: int | None = None) -> dict:
    from .central import receipt_from
    one, args = (" AND idx=?", (only,)) if only is not None else ("", ())
    return {i: receipt_from(json.loads(d)["receipt"]) for i, d in central.db.q(
        "SELECT idx, detail FROM events WHERE kind='document.released' AND erased=0" + one + " ORDER BY idx", args)}


def _archive(central, cbom: dict, only: int | None = None) -> tuple[dict, dict, dict]:
    """Per receipt: its chain of links, its bytes, and the algorithms it rests on, read from the receipt itself."""
    receipts = _receipts(central, only)
    chains = {i: [evidence_origin(r, r.entry(), r.issued_at, cbom)] for i, r in receipts.items()}
    one, args = (" WHERE idx=?", (only,)) if only is not None else ("", ())
    for i, text in central.db.q("SELECT idx, link FROM renewals" + one + " ORDER BY idx, seq", args):
        if i in chains:
            chains[i].append(link_from(json.loads(text)))
    return chains, {i: r.entry() for i, r in receipts.items()}, {i: depends_on(r) for i, r in receipts.items()}


# one signature covers a whole batch, so the same check comes back for every receipt in it
_VERIFIERS = {alg: functools.lru_cache(256)(fn) for alg, fn in DSA_VERIFIERS.items()}


def _check(central, chain, content, deps, plan, at: int) -> tuple[bool, str]:
    keys = [central.renewer.public_key()] if central.renewer else []
    return verify_chain(content, chain, at, plan, _VERIFIERS, keys, deps)


def status(central) -> dict:
    """Which algorithms the receipts rest on, until when, and how the receipts stand today."""
    conf = configured(central)
    if conf is None:
        cbom = own_inventory()
        return {"configured": False, "algorithms": _algorithms(cbom, {}), "receipts": len(_receipts(central))}
    plan, now = _plan(conf["cbom"], conf["dates"]), int(central.clock())
    chains, contents, deps = _archive(central, conf["cbom"])
    good = {i for i, c in chains.items() if _check(central, c, contents[i], deps[i], plan, now)[0]}
    # not only the newest link: an older hash that nothing has bound again ends the chain too
    ends = sorted({d for d in plan.values() if d > now})
    until: dict[str, int] = {}
    for i in good:
        end = next((e for e in ends if not _check(central, chains[i], contents[i], deps[i], plan, e)[0]), None)
        day = datetime.fromtimestamp(end, timezone.utc).date().isoformat() if end else "after the last date given"
        until[day] = until.get(day, 0) + 1
    return {"configured": True, "algorithms": _algorithms(conf["cbom"], conf["dates"]), "receipts": len(chains),
            "renewed": sum(len(c) > 1 for c in chains.values()), "lapsed": sorted(set(chains) - good),
            "trusted_until": dict(sorted(until.items()))}


def _algorithms(cbom: dict, dates: dict[str, str]) -> list[dict]:
    inside = {d["ref"]: d.get("dependsOn", []) for d in cbom.get("dependencies", ())}
    name = {c["bom-ref"]: c["name"] for c in cbom["components"]}
    return [{"name": c["name"], "date": dates.get(c["name"], ""), "nist": words(c["name"]), "built_on": [name.get(r, r) for r in inside.get(c["bom-ref"], ())]}
            for c in cbom["components"] if c.get("type") == "cryptographic-asset"]


def renew(central, margin_days: int) -> dict:
    """Re-anchor every receipt that stops being trusted within the margin; the others are left alone."""
    conf = configured(central)
    if conf is None:
        raise RenewalError("give the algorithms' dates first")
    if central.renewer is None:
        raise RenewalError("server has no renewal key")
    if not 0 <= margin_days <= 36500:
        raise RenewalError("margin must be between 0 and 36500 days")
    plan, now, margin = _plan(conf["cbom"], conf["dates"]), int(central.clock()), margin_days * DAY
    use = next((h for h in RENEWAL_HASHES if h in HASHES and plan.get(h, -1) > now + margin), None)
    if use is None:
        raise RenewalError("every hash the renewal could use ends within the margin; give SHA3-384 a later date if you trust it longer")

    def go():       # ponytail: the signature (some seconds) is made under the server's lock; one per run
        chains, contents, deps = _archive(central, conf["cbom"])
        before = {i: len(c) for i, c in chains.items()}
        got = plan_and_renew(chains, contents, plan, now, margin, central.renewer, use, evidence_deps=deps)
        for i in got.renewed:
            central.db.q("INSERT INTO renewals(idx, seq, link) VALUES (?,?,?)", (i, before[i], json.dumps(link_json(chains[i][-1]))))
        if got.renewed:
            last = chains[next(iter(got.renewed))][-1]
            central._event("evidence.renewed", {"entries": sorted(got.renewed), "root": last.root.hex(), "hash": use,
                                                "alg": central.renewer.alg, "key": central.renewer.public_key().hex()})
        return {"renewed": len(got.renewed), "lapsed": sorted(got.lapsed), "untouched": len(chains) - len(got.renewed) - len(got.lapsed)}
    return central._tx(go)


def check_receipt(central, receipt) -> tuple[bool, str] | None:
    """The renewal line of `verify_receipt`; None when no dates were given."""
    conf = configured(central)
    if conf is None:
        return None
    try:
        i = receipt.log_index
        chains, contents, deps = _archive(central, conf["cbom"], i)
        if contents.get(i) != receipt.entry():
            return False, "not in the log"
        return _check(central, chains[i], contents[i], deps[i], _plan(conf["cbom"], conf["dates"]), int(central.clock()))
    except ValueError as e:       # an algorithm nobody dated
        return False, str(e)
