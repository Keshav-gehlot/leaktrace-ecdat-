"""What a counted comparison costs, measured with the program's own server, log, witness, evidence package and outside check.

    python scripts/looks_cost.py FOLDER [files] [runs] [--write]        (1,000 files and 3 runs at a time: about 25 minutes)

[SYNTHETIC] Made-up text and people: PEOPLE recipients with keys of their own hold copies of one document with PLACES places. At the numbers in
MARKS the found file is a copy that one of them received. Every other file is the document with all its wordings thrown by chance: nobody's
copy, but with everything in it readable. So this also runs a long search through the real program, and says who was reported.
Server (SQLite) and witness run in one process, so no network is in the times. The runs share the machine. What a run measured is kept in FOLDER.
"""
from __future__ import annotations

import base64
import csv
import json
import os
import platform
import random
import sys
import tempfile
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
from leaktrace import keyrequests, looks, package, personal, verify, wording  # noqa: E402
from leaktrace.central import Central, enrol_message, receipt_from  # noqa: E402
from leaktrace.pqcore import MLDSASigner, Recipient, WrappedKey  # noqa: E402
from leaktrace.receipts import acknowledge, key_id  # noqa: E402
from leaktrace.wire import _open  # noqa: E402
from leaktrace.witness import Witness  # noqa: E402

OUT = ROOT / "docs" / "paper" / "generated"
PEOPLE, PLACES, MARKS, DOC = 100, personal.THREE, (1, 10, 100, 1000), "PLAN"
clock = time.perf_counter


def text(rng: random.Random) -> str:
    """One place that can be swapped in each sentence, between words that differ from sentence to sentence."""
    some = lambda: " ".join(rng.choice(("depot", "ledger", "harbour", "signal", "timber", "orchard", "copper", "lantern")) + str(rng.randrange(900)) for _ in range(5))
    return "\n\n".join(f"The {some()} {rng.choice(wording.PAIRS)[0]} {some()}." for _ in range(PLACES))


class Person:
    def __init__(self, c, n: int):
        self.c, self.sign, self.box = c, MLDSASigner(), Recipient()
        self.id, keys = c.create_account(f"Person {n}", "staff"), (self.sign.alg, self.sign.public_key(), self.box.alg, self.box.public_key())
        c.enrol_keys(self.id, *keys, self.sign.sign(enrol_message(*keys)))
        self.key = key_id(self.sign.alg, self.sign.public_key()).hex()
        personal.ask(c, self.id, DOC, self.key)

    def sign_for_it(self, server: bytes, witness: dict) -> None:
        got = personal.ask(self.c, self.id, DOC, self.key)
        _, self.shares, mark = personal.receive(got, DOC, self.box, witness)
        now = int(self.c.clock())
        self.request = keyrequests.ask(self.c, self.id, DOC, "s", now, acknowledge(self.sign, DOC.encode(), b"s", now, server, self.box.alg, self.box.public_key(), mark))["request"]

    def copy(self) -> bytes:
        got = keyrequests.release(self.c, self.id, self.request, 1)
        r, s = receipt_from(got["receipt"]), got["sealed"]
        key = self.box.unwrap(WrappedKey(s["alg"], *(bytes.fromhex(s[f]) for f in ("kem_ciphertext", "nonce", "ciphertext"))), r.body())
        return personal.finish(_open(key, base64.b64decode(s["content_b64"]), r.body()), DOC, self.shares)


def run(job) -> list[tuple]:
    """[(run, what, number of the comparison, value)]"""
    seed, files, kept = job
    if kept.exists():
        return [tuple(r) for r in json.loads(kept.read_text())]
    rng, out = random.Random(seed), []
    signer, server = MLDSASigner(), MLDSASigner()
    with tempfile.TemporaryDirectory() as tmp:
        c = Central(f"{tmp}/lt.db", distributor=server, log_signer=MLDSASigner(), master_key=os.urandom(32))
        c.set_policy({"organisation": "Example Org", "contact": "privacy@example.org", "personal_copies": True})
        c.add_witness(signer.alg, signer.public_key(), "w1")
        w, me, state = Witness(signer, c.log_signer.public_key()), key_id(signer.alg, signer.public_key()), {}

        def turn():
            personal.witness_turn(signer, me, w, state, lambda s: json.dumps(s), lambda b: personal.route(c, False, False, None, "POST", ["witness"], lambda: b, None))
            sth, last = c.head(), w.latest
            c.add_cosignature(sth.tree_size, w.cosign(sth, c.log.consistency_proof(last.tree_size, sth.tree_size) if last and last.tree_size < sth.tree_size else []))
        plain = text(rng)
        c.register_document(DOC, "Plan", plain, roles=["staff"])
        personal.switch_on(c, DOC, list(range(PLACES)), [])
        people = [Person(c, n) for n in range(PEOPLE)]
        turn()
        for p in people:
            p.sign_for_it(key_id(server.alg, server.public_key()), {me.hex(): (signer.alg, signer.public_key())})
        turn()
        leaks, (skeleton, versions) = {n: people[i].copy() for i, n in enumerate(MARKS)}, wording.prepare(plain.encode())
        first = second = 0.0
        since = 0
        for n in range(1, files + 1):
            found = leaks.get(n) or wording.assemble(skeleton, [rng.choice(v) for v in versions])
            t = clock()
            personal.compare(c, None, DOC, found, f"file {n}")
            turn()                      # the number, into the log, and a signature under the log that holds it
            t, first = clock(), first + clock() - t
            turn()                      # the comparison: everybody alone
            turn()                      # and in groups
            second, since = second + clock() - t, since + 1
            if n in MARKS:
                out += [(seed, "number_seconds", n, first / since), (seed, "compare_seconds", n, second / since)]
                first, second, since = 0.0, 0.0, 0
                finding = c.db.q("SELECT MAX(idx) FROM events WHERE kind='personal.fits'")[0][0]
                data = base64.b64decode(package.make(c, 1, finding=finding)["content_b64"])
                t = clock()
                got = {p["check"]: p for p in verify.check(data, c.trust(), None, 1)["checks"]}
                out += [(seed, "check_seconds", n, clock() - t), (seed, "package_bytes", n, len(data))]
                assert got["Every comparison is counted"]["result"] == got["The match meets the rule"]["result"] == "passed"
                assert f"comparison {n} for" in got["Every comparison is counted"]["why"]
        named = {a for (a,) in c.db.q("SELECT account_id FROM events WHERE kind IN ('personal.fits', 'personal.together')")}
        guilty = {people[i].id for i, n in enumerate(MARKS) if n <= files}
        out += [(seed, "leakers_reported", files, len(named & guilty)), (seed, "others_reported", files, len(named - guilty))]
        look = looks.look_from(state["looks"][DOC][-1]["look"])
        times = {"sign_seconds": lambda: looks.take(signer, DOC.encode(), look.rule, "01" * 102, look, 1), "verify_seconds": lambda: looks.signed(look, (signer.alg, signer.public_key()))}
        for what, fn in times.items():
            t = clock()
            for _ in range(200):
                fn()
            out.append((seed, what, files, (clock() - t) / 200))
        out += [(seed, "signature_bytes", files, len(look.signature)), (seed, "log_entry_bytes", files, len(look.entry()))]
    kept.write_text(json.dumps(out))
    return out


def main() -> int:
    folder, numbers, t = Path(sys.argv[1]), [int(a) for a in sys.argv[2:] if a.isdigit()], clock()
    files, runs = (numbers + [1000])[0], (numbers[1:] + [3])[0]
    folder.mkdir(parents=True, exist_ok=True)
    with ProcessPoolExecutor(min(3, runs)) as pool:
        rows = [r for part in pool.map(run, [(s, files, folder / f"looks-{PLACES}-{files}-{s}.json") for s in range(runs)]) for r in part]
    value = lambda what, n: [v for _, w, m, v in rows if (w, m) == (what, n)]
    mean = lambda what, n: sum(value(what, n)) / runs
    marks = [n for n in MARKS if n <= files]
    text_ = f"""# [SYNTHETIC] What a counted comparison costs

Generated by `scripts/looks_cost.py FOLDER {files} {runs} --write` on {platform.machine()}, {os.cpu_count()} virtual cores, Python {platform.python_version()}. The times are the program's own, the text and the
{PEOPLE} recipients are made up. {PLACES} places, so everybody is compared alone, in pairs and in threes. Means of {runs} runs of {files:,} files each, run at the same time.
Signatures: ML-DSA-87. Server and witness in one process, no network.

| Number of the comparison | To number it and log that (s) | To compare it (s) | Evidence package (KB) | Outside check of the package (s) |
|---|---|---|---|---|
""" + "\n".join(f"| {n:,} | {mean('number_seconds', n):.2f} | {mean('compare_seconds', n):.2f} | {mean('package_bytes', n) / 1000:,.0f} | {mean('check_seconds', n):.2f} |" for n in marks) + f"""

The two times are means over the files since the line before. Signing one look: {1000 * mean('sign_seconds', files):.2f} ms, checking one signature: {1000 * mean('verify_seconds', files):.2f} ms.
A look is {mean('log_entry_bytes', files):.0f} bytes in the log, and its signature {mean('signature_bytes', files):,.0f} bytes beside it.

**Who was reported.** In {runs} documents and {files * runs:,} comparisons: {sum(value('leakers_reported', files)):.0f} of the {len(marks) * runs} recipients whose copy was really found, and {sum(value('others_reported', files)):.0f} others.
"""
    if "--write" in sys.argv:
        with open(OUT / "looks_cost.csv", "w", newline="", encoding="utf-8") as f:
            csv.writer(f, lineterminator="\n").writerows([["run", "what", "number", "value"], *([r, w, n, f"{v:.6g}"] for r, w, n, v in rows)])
        (OUT / "looks_cost.md").write_text(text_, encoding="utf-8", newline="\n")
    print(text_, f"\n{clock() - t:.0f} s")
    return 0


if __name__ == "__main__":
    sys.exit(main())
