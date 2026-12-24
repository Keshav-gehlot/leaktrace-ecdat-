"""What the server knows today (names, roles, rights, groups, keys, settings), kept so that somebody who has only the
database's password cannot change it unnoticed.

The log covers what happened. Beside it stand ordinary tables that say how things are now, and the server acts on them:
who has which role, who may open what, which sign-in keys count. Three marks protect them:

1. every row carries a tag, HMAC-SHA-384 over its content under a key made from the server's master key, which is not in
   the database. A row that was changed or made up elsewhere has no fitting tag, and the server does not act on it;
2. the log entry of every change carries a digest over the tags of the whole table. A row that was removed, or an old one
   put back with its old tag, no longer gives the newest digest;
3. every row of the log's own table carries such a tag too, so nobody can add an entry of their own to the log.

What was noticed goes into the log itself (`records.broken`) and to the security team. Only somebody with the server's keys
can say that the tables are right as they are now: `leaktrace records --accept`, which is logged as well.

This is a check by the server for its own operator. It proves nothing to an outsider and nothing against the server itself:
that is what the receipts, the person's own signature, the witnesses and the pins are for.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import sys
import threading

TAG = b"leaktrace/records/v1"
# table: (columns that name a row, other columns the tag covers). Columns left out hold nothing the server acts on
# (last seen, counters) or something that is sealed with the same name inside (a file's content).
KEPT = {        # with a digest in the log
    "accounts": (("id",), ("name", "role", "created_at")),
    "devices": (("id",), ("account_id", "label", "token_hash", "enrolled_at", "revoked")),
    "user_tokens": (("id",), ("account_id", "token_hash", "issued_at", "revoked")),
    "recipient_keys": (("key_id",), ("account_id", "alg", "public_key", "kem_alg", "kem_key", "added_at")),
    "witnesses": (("key_id",), ("alg", "public_key", "label")),
    "documents": (("doc_id",), ("title", "prints", "registered_at")),
    "files": (("doc_id",), ("filename",)),
    "shares": (("doc_id", "kind", "who"), ("ends", "look_only")),
    "people_groups": (("id",), ("name", "created_at")),
    "group_members": (("group_id", "account_id"), ("ends",)),
    "mailboxes": (("account_id",), ("address", "password")),
    "notice_answers": (("who",), ("version", "answer", "at")),
    "settings": (("name",), ("value",)),
    "hand_in_links": (("id",), ("name", "secret_hash", "created_at", "ends", "ended")),
}
OFTEN = {       # many rows that come and go: a tag only
    "logins": (("token_hash",), ("account_id", "ends")),
    "mails": (("id",), ("sender", "at")),
    "mail_to": (("mail", "account_id"), ()),
    "connections": (("id",), ("account_id", "kind", "address", "parts")),
}
COVERED = KEPT | OFTEN
START = {"revoked": 0, "ended": 0, "look_only": 0, "ends": None, "password": ""}       # what a column says when nothing is said
HOUSEKEEPING = ("entry_times", "version")           # settings that only keep the server from doing something twice
_BUT = {"settings": f"name NOT IN {HOUSEKEEPING}"}
NAMES = {"accounts": "people", "devices": "devices", "user_tokens": "sign-in keys", "recipient_keys": "people's own keys", "witnesses": "witnesses",
         "documents": "documents", "files": "file names", "shares": "who may open what", "document_roles": "who may open what", "people_groups": "groups",
         "group_members": "members of groups", "mailboxes": "addresses and passwords", "notice_answers": "answers to the privacy notice",
         "settings": "settings", "hand_in_links": "links for handing in", "logins": "sign-ins", "mails": "mail", "mail_to": "who got a mail",
         "connections": "connected accounts", "events": "log records"}
WHY = {"changed": "This row was changed or added outside LeakTrace. The server does not act on it.",
       "gone": "Rows of this table were removed, added or put back outside LeakTrace.",
       "forged": "These log records were changed or added outside LeakTrace."}


def _plain(value):
    return bytes(value).hex() if isinstance(value, (bytes, bytearray, memoryview)) else value


class Records:
    def __init__(self, central) -> None:
        self.c = central
        self.newest: dict[str, str] | None = None       # table: digest in the newest log entry that names it
        self.touched: set[str] = set()                  # tables written to in this transaction
        self.odd: set[str] = set()                      # what this transaction found wrong before it wrote
        self.look = threading.Event()                   # something did not fit while it was used: check everything soon
        self._key: tuple[bytes, bytes] | None = None

    # --- tags ---
    def _mac(self, what: list) -> str:
        master = self.c.master_key
        if not master:
            return ""           # a server without a key of its own (tests, demo) cannot protect anything here
        if self._key is None or self._key[0] != master:
            self._key = master, hmac.digest(master, TAG, "sha384")
        return hmac.digest(self._key[1], json.dumps(what, separators=(",", ":")).encode(), "sha384").hex()

    def tag(self, table: str, row: dict) -> str:
        keys, more = COVERED[table]
        return self._mac([table, *(_plain(row[x]) for x in keys + more)])

    def entry_tag(self, idx, at, kind, account, device, doc, detail: str, entry, salt, erased, state) -> str:
        return self._mac(["events", idx, at, kind, account, device, doc, detail, _plain(entry), _plain(salt), int(erased), state])

    def fits(self, tag: str, stored: str | None) -> bool:
        return hmac.compare_digest(tag, stored or "")

    # --- reading: rows without a fitting tag are not there ---
    def read(self, table: str, where: str = "", args: tuple = ()) -> list[dict]:
        keys, more = COVERED[table]
        out = []
        for *values, stored in self.c.db.q(f"SELECT {', '.join(keys + more)}, tag FROM {table}" + (f" WHERE {where}" if where else ""), args):
            row = dict(zip(keys + more, values))
            if self.fits(self.tag(table, row), stored):
                out.append(row)
            else:
                self.look.set()
        return out

    def setting(self, name: str) -> str | None:
        """A setting can forbid something, so one that is missing or changed must not count as "not set"."""
        rows = self.c.db.q(f"SELECT name, tag, CASE WHEN name=? THEN value END FROM settings WHERE {_BUT['settings']}", (name,))
        now = self._sum(t for _, t, _ in rows)
        if self.c.master_key and now != self._newest().get("settings", EMPTY):
            self.newest = None                  # another server may have changed them
            if now != self._newest().get("settings", EMPTY):
                self._stop()
        for n, tag, value in rows:
            if n == name:
                return value if self.fits(self.tag("settings", {"name": n, "value": value}), tag) else self._stop()
        return None

    def _stop(self):
        from .wire import CentralError
        self.look.set()
        raise CentralError("the server's settings were changed outside LeakTrace, so it stops here. "
                           "The administrator can see what changed with: leaktrace records")

    # --- writing ---
    def put(self, table: str, **row) -> int | None:
        """A new row. Returns its number where the database gives one."""
        self._touch(table)
        keys, more = COVERED[table]
        given = keys == ("id",) and "id" not in row
        full = {x: row[x] if x in row else START[x] for x in keys + more if not (given and x == "id")}
        full |= {x: v for x, v in row.items() if x not in full}         # columns the tag does not cover
        names = list(full)
        if not given:
            names, values = [*names, "tag"], [*full.values(), self.tag(table, full)]
        sql = f"INSERT INTO {table}({', '.join(names)}) VALUES ({', '.join('?' * len(names))})"
        if not given:
            self.c.db.q(sql, tuple(values))
            return None
        i = self.c.db.insert(sql, tuple(full.values()))
        self.c.db.q(f"UPDATE {table} SET tag=? WHERE id=?", (self.tag(table, full | {"id": i}), i))
        return i

    def change(self, table: str, where: dict, **to) -> None:
        """A row that was wrong before stays marked as wrong: a change by the server must not make it good."""
        self._touch(table)
        keys, more = COVERED[table]
        for *values, stored in self.c.db.q(f"SELECT {', '.join(keys + more)}, tag FROM {table} WHERE " + " AND ".join(f"{x}=?" for x in where), tuple(where.values())):
            row = dict(zip(keys + more, values))
            good = self.fits(self.tag(table, row), stored)
            if not good:
                self.odd.add(table)
            self.c.db.q(f"UPDATE {table} SET {', '.join(f'{x}=?' for x in to)}, tag=? WHERE " + " AND ".join(f"{x}=?" for x in keys),
                        (*to.values(), self.tag(table, row | {x: v for x, v in to.items() if x in row}) if good else "", *(row[x] for x in keys)))

    def drop(self, table: str, **where) -> None:
        self._touch(table)
        self.c.db.q(f"DELETE FROM {table} WHERE " + " AND ".join(f"{x}=?" for x in where), tuple(where.values()))

    def set(self, name: str, value: str) -> None:
        self.drop("settings", name=name)
        self.put("settings", name=name, value=value)

    # --- digests in the log ---
    def begin(self) -> None:
        self.touched, self.odd = set(), set()

    def _touch(self, table: str) -> None:
        """Before the first write of a transaction: is the table still what the log says? Otherwise the new digest would
        cover up what somebody did to it."""
        if table not in KEPT or table in self.touched or not self.c.master_key:
            return
        if self.c.db.pg:
            self.c.db.q(f"LOCK TABLE {table} IN EXCLUSIVE MODE")
        if self.digest(table) != self._newest().get(table, EMPTY):
            self.newest = None                  # as another server may have written it
            if self.digest(table) != self._newest().get(table, EMPTY):
                self.odd.add(table)
        self.touched.add(table)

    @staticmethod
    def _sum(tags) -> str:
        return hashlib.sha384("".join(sorted(tags)).encode()).hexdigest()

    def digest(self, table: str) -> str:
        # ponytail: reads every tag of the table for each change of it; sum them in parts when an organisation has 100,000 shares
        return self._sum(t for (t,) in self.c.db.q(f"SELECT tag FROM {table}" + (f" WHERE {_BUT[table]}" if table in _BUT else "")))

    def state(self, everything: bool = False) -> str | None:
        """For a log entry: the digests of the tables that changed since the entry before it."""
        names = sorted(KEPT) if everything else sorted(self.touched)
        if not names or not self.c.master_key:
            return None
        new = {t: self.digest(t) for t in names}
        self.newest = {**self._newest(), **new}
        self.touched = set()
        return json.dumps(new, separators=(",", ":"))

    def _newest(self) -> dict[str, str]:
        if self.newest is None:
            self.newest, before = {}, None
            while len(self.newest) < len(KEPT):
                rows = self.c.db.q("SELECT idx, state FROM events WHERE state IS NOT NULL AND erased=0" + ("" if before is None else " AND idx<?") + " ORDER BY idx DESC LIMIT 200",
                                   () if before is None else (before,))
                if not rows:
                    break
                for before, state in rows:
                    self.newest = json.loads(state) | self.newest
        return self.newest

    def finish(self) -> None:
        """The last step of every transaction: nothing that was written or found stays out of the log."""
        if self.odd:
            odd, self.odd = sorted(self.odd), set()
            self.c._event("records.broken", {"tables": odd})
        elif self.touched:
            self.c._event("records.changed", {"tables": sorted(self.touched)})

    # --- the whole check ---
    def check(self) -> list[dict]:
        """Everything that does not fit: [{table, row, why}]. Empty when all is as this server wrote it."""
        if not self.c.master_key:
            return []
        out = []
        with self.c.db.snapshot():
            self.newest = None
            for table, (keys, more) in COVERED.items():
                for *values, stored in self.c.db.q(f"SELECT {', '.join(keys + more)}, tag FROM {table}" + (f" WHERE {_BUT[table]}" if table in _BUT else "")):
                    if not self.fits(self.tag(table, row := dict(zip(keys + more, values))), stored):
                        # the hash of a sign-in key is no name for people
                        out.append({"table": table, "row": "" if keys == ("token_hash",) else " / ".join(str(row[x]) for x in keys), "why": WHY["changed"]})
                if table in KEPT and self.digest(table) != self._newest().get(table, EMPTY):
                    out.append({"table": table, "row": "", "why": WHY["gone"]})
            if self.c.db.q("SELECT 1 FROM document_roles LIMIT 1"):        # only a server from before 23 Dec 2026 wrote there
                out.append({"table": "document_roles", "row": "", "why": WHY["changed"]})
            forged = [r[0] for r in self.c.db.q("SELECT idx, at, kind, account_id, device_id, doc_id, detail, entry, salt, erased, state, tag FROM events ORDER BY idx")
                      if not self.fits(self.entry_tag(*r[:-1]), r[-1])]
        return out + [{"table": "events", "row": str(i), "why": WHY["forged"]} for i in forged]

    def note(self) -> list[dict]:
        """The check that runs by itself: something new goes into the log, and from there to the security team."""
        self.look.clear()
        wrong = self.check()
        if wrong:
            count: dict[str, int] = {}
            for w in wrong:
                count[w["table"]] = count.get(w["table"], 0) + 1
            said = self.c.db.q("SELECT kind, detail FROM events WHERE kind IN ('records.broken', 'records.accepted') AND erased=0 ORDER BY idx DESC LIMIT 1")
            detail = {"tables": sorted(count), "rows": count}
            if not said or said[0][0] != "records.broken" or json.loads(said[0][1]) != detail:
                self.c._tx(lambda: self.c._event("records.broken", detail))
        return wrong

    def accept(self, first: bool = False) -> int:
        """The administrator has looked: from here on the tables count as they are now. Needs the server's keys, so nobody can do
        it with the database's password. ``first``: a database from before these marks existed."""
        wrong = [] if first else self.check()

        def go():
            n = 0
            for table, (keys, more) in COVERED.items():
                rows = [dict(zip(keys + more, v)) for v in self.c.db.q(f"SELECT {', '.join(keys + more)} FROM {table}")]
                if rows:
                    self.c.db.many(f"UPDATE {table} SET tag=? WHERE " + " AND ".join(f"{x}=?" for x in keys), [(self.tag(table, r), *(r[x] for x in keys)) for r in rows])
                n += len(rows)
            if not first:
                self.c.db.q("DELETE FROM document_roles")
            else:       # the log's own rows: only here, because what is wrong with a log record can never be accepted
                self.c.db.many("UPDATE events SET tag=? WHERE idx=?", [(self.entry_tag(*r), r[0]) for r in self.c.db.q(
                    "SELECT idx, at, kind, account_id, device_id, doc_id, detail, entry, salt, erased, state FROM events")])
            self.touched = set(KEPT)
            self.c._event("records.sealed" if first else "records.accepted",
                          {"rows": n} if first else {"rows": n, "wrong": sorted({w["table"] for w in wrong})})
            return n
        return self.c._tx(go)


EMPTY = Records._sum(())


def add_columns(c) -> None:
    """Databases from before 24 Dec 2026 have no tags."""
    for table, column, kind in [(t, "tag", "TEXT NOT NULL DEFAULT ''") for t in (*COVERED, "events")] + [("events", "state", "TEXT")]:
        there = c.db.q("SELECT 1 FROM information_schema.columns WHERE table_name=? AND column_name=? AND table_schema=current_schema()"
                       if c.db.pg else "SELECT 1 FROM pragma_table_info(?) WHERE name=?", (table, column))
        if not there:
            c.db.q(f"ALTER TABLE {table} ADD COLUMN {column} {kind}")


def keep(c, every: float = 3600) -> None:
    """Check once an hour, and at once when a row without a fitting tag was met on the way."""
    def loop():
        while True:
            try:
                c.records.note()
            except Exception as e:      # say so and go on: this must never end quietly
                print(f"checking the records failed: {type(e).__name__}", file=sys.stderr)
            c.records.look.wait(every)
            c.records.look.clear()
            threading.Event().wait(2)       # many at once are one report
    threading.Thread(target=loop, daemon=True).start()
