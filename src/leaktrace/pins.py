"""Pins held outside the server: a store of another company keeps the value of the anchor chain.

anchor.py explains why this matters: after a signature scheme breaks, anyone can sign an "old"
receipt, so a record counts only if its tree head was fixed by hash, before the break, somewhere
the accuser does not control. About once an hour the server signs its tree head, extends the hash
chain over all heads and gives the chain's length and value to each configured store. The store
writes its own time next to it. Reading the pins back also shows a log that was rewritten or
rolled back: its chain no longer gives the value the store holds.

    LEAKTRACE_CLOUDFLARE_D1      account ID / database ID of a Cloudflare D1 database
    LEAKTRACE_CLOUDFLARE_TOKEN   API token with the permission Account > D1 > Edit
    LEAKTRACE_MONGODB            mongodb+srv://... address of a MongoDB cluster

Only hashes leave the server: the log key's ID, a number and the chain value. No personal data.

What this does not give: whoever holds the store's password can still delete the store's rows. A
store counts as independent only if somebody other than the server's administrator owns that
account. A judge should read the pins from the store itself, not from this server.
"""

from __future__ import annotations

import json
import sys
import threading
import time
import urllib.request
from collections.abc import Callable, Mapping
from datetime import datetime, timezone

from .anchor import AnchorChain, Pin, check_anchored, head_digest

D1_URL = "https://api.cloudflare.com/client/v4/accounts/{}/d1/database/{}/query"
D1_SETUP = (
    "CREATE TABLE IF NOT EXISTS pins(log TEXT NOT NULL, length INTEGER NOT NULL, value TEXT NOT NULL, "
    "held_since INTEGER NOT NULL DEFAULT (unixepoch()), PRIMARY KEY(log, length))",
    "CREATE TRIGGER IF NOT EXISTS pins_keep BEFORE DELETE ON pins BEGIN SELECT RAISE(ABORT, 'pins are never deleted'); END",
    "CREATE TRIGGER IF NOT EXISTS pins_same BEFORE UPDATE ON pins BEGIN SELECT RAISE(ABORT, 'pins are never changed'); END",
)
D1_PUT = "INSERT OR IGNORE INTO pins(log, length, value) VALUES (?, ?, ?)"
D1_GET = "SELECT length, value, held_since FROM pins WHERE log = ? ORDER BY length"


def _post(url: str, body: bytes, headers: dict) -> bytes:
    req = urllib.request.Request(url, body, {"Content-Type": "application/json", "User-Agent": "LeakTrace", **headers})
    with urllib.request.urlopen(req, timeout=20) as r:      # noqa: S310 (fixed https address)
        return r.read()


class CloudflareD1:
    name = "Cloudflare D1"

    def __init__(self, where: str, token: str, post: Callable[[str, bytes, dict], bytes] = _post) -> None:
        account, _, database = where.partition("/")
        if not (account.isalnum() and database.replace("-", "").isalnum() and token):
            raise ValueError("LEAKTRACE_CLOUDFLARE_D1 must be ACCOUNT_ID/DATABASE_ID, with LEAKTRACE_CLOUDFLARE_TOKEN set")
        self.url, self.token, self.post, self.ready = D1_URL.format(account, database), token, post, False

    def _q(self, sql: str, *params: str) -> list[dict]:
        out = json.loads(self.post(self.url, json.dumps({"sql": sql, "params": list(params)}).encode(),
                                   {"Authorization": f"Bearer {self.token}"}))
        if not out.get("success"):
            raise OSError("Cloudflare D1 refused the query")
        return out["result"][0]["results"]

    def exchange(self, log: str, length: int, value: str) -> list[dict]:
        """Give the store the newest value, then read every pin it holds for this log."""
        if not self.ready:
            for sql in D1_SETUP:
                self._q(sql)
            self.ready = True
        self._q(D1_PUT, log, str(length), value)
        return self.read(log)

    def read(self, log: str) -> list[dict]:
        return self._q(D1_GET, log)


class MongoDB:
    name = "MongoDB"

    def __init__(self, address: str, connect=None) -> None:
        if not address.startswith(("mongodb://", "mongodb+srv://")):
            raise ValueError("LEAKTRACE_MONGODB must start with mongodb+srv:// or mongodb://")
        self.address, self.connect, self.pins = address, connect, None

    def _connected(self):
        if self.pins is None:
            if self.connect is None:
                from pymongo import MongoClient  # optional dependency: pip install -e ".[mongodb]"
                self.connect = MongoClient
            self.pins = self.connect(self.address, serverSelectionTimeoutMS=20000, appname="LeakTrace")["leaktrace"]["pins"]
        return self.pins

    def exchange(self, log: str, length: int, value: str) -> list[dict]:
        # the store's clock sets the time, and what is there already stays as it is
        now = {"$toLong": {"$divide": [{"$toLong": "$$NOW"}, 1000]}}
        self._connected().update_one({"_id": f"{log}/{length}"}, [{"$set": {
            "log": log, "length": length, "value": {"$ifNull": ["$value", value]}, "held_since": {"$ifNull": ["$held_since", now]}}}], upsert=True)
        return self.read(log)

    def read(self, log: str) -> list[dict]:
        return list(self._connected().find({"log": log}, {"_id": 0}).sort("length", 1))


def from_env(env: Mapping[str, str]) -> list:
    stores: list = []
    if where := env.get("LEAKTRACE_CLOUDFLARE_D1", "").strip():
        stores.append(CloudflareD1(where, env.get("LEAKTRACE_CLOUDFLARE_TOKEN", "").strip()))
    if address := env.get("LEAKTRACE_MONGODB", "").strip():
        stores.append(MongoDB(address))
    return stores


def fetch(stores: list, log: str) -> list[dict]:
    """The pins of one log, read from the stores directly by somebody who does not run the server (`leaktrace pins`)."""
    return [{"store": s.name, "log": log, "length": int(r["length"]), "value": str(r["value"]), "held_since": int(r["held_since"])}
            for s in stores for r in s.read(log)]


def _digests(central) -> list[bytes]:
    from .central import sth_from
    return [head_digest(sth_from(json.loads(s))) for (s,) in central.db.q("SELECT sth FROM heads ORDER BY tree_size")]


def exchange(central) -> None:
    """Pin the newest tree head with every store and remember what each of them holds."""
    if not central.stores or not central.log.size:
        return
    log = central.head().key_id.hex()       # signs a new head if the log grew
    chain = AnchorChain(_digests(central))
    for s in central.stores:
        try:
            rows = s.exchange(log, len(chain.digests), chain.value.hex())
            central.pins[s.name] = [Pin(s.name, int(r["length"]), bytes.fromhex(r["value"]), int(r["held_since"])) for r in rows]
            central.pin_trouble.pop(s.name, None)
        except Exception as e:      # the address and its password must not reach a log
            central.pin_trouble[s.name] = type(e).__name__ + (f" {e.code}" if hasattr(e, "code") else "")
            print(f"{s.name} could not be reached ({central.pin_trouble[s.name]}); trying again in an hour", file=sys.stderr)


def keep(central, every: float = 3600) -> None:
    def loop():
        while True:
            try:
                exchange(central)
            except Exception as e:
                print(f"pinning the log failed: {type(e).__name__}", file=sys.stderr)
            time.sleep(every if central.log.size else 60)       # a new server: pin its first entries soon
    if central.stores:
        threading.Thread(target=loop, daemon=True).start()


def _values(digests: list[bytes]) -> list[bytes]:
    chain = AnchorChain()
    out = [chain.value]
    for d in digests:
        chain._add(d)
        out.append(chain.value)
    return out


def report(central) -> list[dict]:
    """Per store: how many pins, since when, and whether they fit this server's log."""
    values = _values(_digests(central)) if central.stores else []
    out = []
    for s in central.stores:
        pins = central.pins.get(s.name, [])
        fits = all(p.length < len(values) and values[p.length] == p.value for p in pins)
        out.append({"store": s.name, "pins": len(pins), "first": min((p.held_since for p in pins), default=None),
                    "last": max((p.held_since for p in pins), default=None), "fits": fits, "trouble": central.pin_trouble.get(s.name, "")})
    return out


def check_receipt(central, receipt) -> tuple[bool, str] | None:
    """Has a store outside this server held the receipt's tree head, and since when? None: no store is set up."""
    if not central.stores:
        return None
    row = central.db.q("SELECT tree_size, (SELECT COUNT(*) FROM heads h WHERE h.tree_size < heads.tree_size) FROM heads "
                       "WHERE tree_size > ? ORDER BY tree_size LIMIT 1", (receipt.log_index,))
    no = (False, "held by a store outside this server")
    if not row or not 0 <= receipt.log_index < central.log.size:
        return no
    size, position = row[0]
    digests, pins = _digests(central), [p for held in central.pins.values() for p in held]
    proof, now = central.log.inclusion_proof(receipt.log_index, size), int(central.clock())
    good = [p for p in pins if check_anchored(receipt, central._stored_head(size), proof, digests, position, [p], now + 1) is None]
    if not good:
        return no
    first = min(good, key=lambda p: p.held_since)
    return True, f"held by {first.holder} outside this server since {datetime.fromtimestamp(first.held_since, timezone.utc):%d %b %Y}"
