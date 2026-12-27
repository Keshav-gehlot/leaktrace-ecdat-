"""How long the server's own pages take with a year of made-up data in it. [SYNTHETIC], on this computer only.

    python scripts/load_check.py [events]          default 20,000 log entries

Fills a new SQLite database in a temporary folder with people, documents and log entries, starts the real server on 127.0.0.1 and asks for what
the console and the apps ask for, one after the other and then from eight sides at once. Prints for each request the time that half and that 95 of
100 took, the size of the answer and the number of database queries, and, at the end, what the server itself says (GET /ops).
A number that grows with the data stands out in the last columns: the same request with a tenth of the entries.
"""
from __future__ import annotations

import json
import os
import random
import sys
import tempfile
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
from leaktrace import evidence  # noqa: E402
from leaktrace.central import Central, make_server  # noqa: E402
from leaktrace.pqcore import MLDSASigner  # noqa: E402

ADMIN, PEOPLE, DOCS = "made-up-token-for-the-load-check", 200, 300
ASKED = ("/health", "/accounts", "/documents", "/devices", "/log/head", "/forensics/state", "/forensics/records", "/forensics/audit", "/forensics/documents", "/forensics/graph", "/forensics/crypto",
         "/accounts/1/timeline", "/personal", "/chain?last=400", "/soc/alerts", "/ops")


def fill(folder: str, events: int) -> Central:
    rng = random.Random(1)
    c = Central(f"{folder}/{events}.db", distributor=MLDSASigner(), log_signer=MLDSASigner(), master_key=os.urandom(32))
    c.set_policy({"organisation": "Example Org", "contact": "privacy@example.org"})
    for n in range(PEOPLE):
        c.create_account(f"Person {n}", rng.choice(("finance", "legal", "sales")))
    for n in range(DOCS):
        c.register_document(f"DOC-{n}", f"Document {n}", " ".join(f"word{rng.randrange(3000)}" for _ in range(300)), roles=["finance"])
    who = c.create_account("Analyst", c.SOC_ROLE)
    c.answer_notice(who, None, c.notice(who)["version"], "agreed")
    c.analyst = c.issue_user_token(who)
    todo = events - c.log.size
    while todo > 0:                     # many at a time: only the filling is made quicker by that, not what is measured
        def some():
            for _ in range(min(todo, 500)):
                c._event("access.denied", {"why": "role"}, account_id=1 + rng.randrange(PEOPLE), doc_id=f"DOC-{rng.randrange(DOCS)}")
        c._tx(some)
        todo -= 500
    return c


def measure(c: Central, rounds: int = 15) -> dict[str, tuple]:
    srv = make_server(c, ADMIN, k=1)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base, queries, plain = f"http://127.0.0.1:{srv.server_address[1]}", [0], c.db._q

    def counted(sql, params):
        queries[0] += 1
        return plain(sql, params)
    c.db._q = counted

    def get(path: str) -> tuple[float, int, int]:
        t = time.perf_counter()
        try:
            with urllib.request.urlopen(urllib.request.Request(base + path, headers={"Authorization": "Bearer " + (c.analyst if path.startswith("/soc") else ADMIN)}), timeout=60) as r:
                size, code = len(r.read()), r.status
        except urllib.error.HTTPError as e:
            size, code = 0, e.code
        return time.perf_counter() - t, size, code
    out = {}
    for path in ASKED:
        get(path)
        queries[0] = 0
        got = [get(path) for _ in range(rounds)]
        each = queries[0] / rounds
        with ThreadPoolExecutor(8) as pool:
            both = sorted(g[0] for g in pool.map(get, [path] * 40))
        took = sorted(g[0] for g in got)
        out[path] = (got[0][2], 1000 * took[len(took) // 2], 1000 * took[int(.95 * len(took))], 1000 * both[int(.95 * len(both))], got[0][1], each)
    out["ops"] = json.loads(urllib.request.urlopen(urllib.request.Request(base + "/ops", headers={"Authorization": "Bearer " + ADMIN})).read())
    srv.shutdown()
    return out


def main() -> int:
    events = int(next((a for a in sys.argv[1:] if a.isdigit()), 20000))
    evidence.own_inventory()            # the server does this when it starts, before anybody asks
    with tempfile.TemporaryDirectory() as tmp:
        few, many = (measure(fill(tmp, n)) for n in (events // 10, events))
    print(f"[SYNTHETIC] {PEOPLE} people, {DOCS} documents, {events:,} log entries, SQLite, {os.cpu_count()} virtual cores\n")
    print("| Request | Status | Half (ms) | 95 of 100 (ms) | 95 of 100, 8 at once (ms) | Answer (KB) | Queries | Half with a tenth of the entries (ms) |\n|---|---|---|---|---|---|---|---|")
    for path in ASKED:
        code, half, most, busy, size, each = many[path]
        print(f"| `{path}` | {code} | {half:.1f} | {most:.1f} | {busy:.1f} | {size / 1000:,.1f} | {each:.0f} | {few[path][1]:.1f} |")
    print(f"\nThe server itself counted {many['ops']['requests']} requests and {many['ops']['failed']} faults.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
