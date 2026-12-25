"""Who may open which document: shared with a role, a group or one person, each until a date or without an end.

A share ends by itself: every opening asks `access`, and the server's clock decides. A time limit stops
new openings, also of mails and attachments that carry the document. It cannot take back a copy that
somebody already saved, and no share protects against a person who may open the document.
With `look_only` no file is handed out at all: the person sees the pages in the console (viewer.py).

    GET  /groups                              groups with their members
    POST /groups                              {"name"}
    POST /groups/<id>/members                 {"account_id", "ends"}   add, or change the end
    POST /groups/<id>/members/remove          {"account_id"}
    POST /groups/<id>/delete                  its shares end with it
    GET  /documents/<id>/access               the shares of one document
    POST /documents/<id>/access               {"kind": "role" | "group" | "person", "who", "ends", "look_only"?: true}   share, or change it
    POST /documents/<id>/access/remove        {"kind", "who"}
All for the administrator. `ends` is a time in seconds since 1970, or null for no end. Every change is an event in the log.
"""

from __future__ import annotations

KINDS = ("role", "group", "person")
LATEST = 253402300800      # the year 10000: beyond it a date cannot be written down any more


def move_old_roles(c) -> None:
    """Until 23 Dec 2026 a document was shared with roles only, in a table of their own."""
    if c.db.q("SELECT 1 FROM document_roles LIMIT 1"):
        c.db.begin()
        c.db.q("INSERT INTO shares(doc_id, kind, who) SELECT doc_id, 'role', role FROM document_roles r WHERE NOT EXISTS "
               "(SELECT 1 FROM shares s WHERE s.doc_id = r.doc_id AND s.kind = 'role' AND s.who = r.role)")
        c.db.q("DELETE FROM document_roles")
        c.db.commit()


def add_look_only(c) -> None:
    """Until 23 Dec 2026 every share let people save the file."""
    there = c.db.q("SELECT 1 FROM information_schema.columns WHERE table_name='shares' AND column_name='look_only' AND table_schema=current_schema()"
                   if c.db.pg else "SELECT 1 FROM pragma_table_info('shares') WHERE name='look_only'")
    if not there:
        c.db.q("ALTER TABLE shares ADD COLUMN look_only INTEGER NOT NULL DEFAULT 0")


def _error(text: str):
    from .wire import CentralError
    return CentralError(text)


def _end(c, ends) -> int | None:
    if ends is None or ends == "":
        return None
    if isinstance(ends, bool) or not isinstance(ends, int) or not c.clock() < ends < LATEST:
        raise _error("the end must be a time in the future")
    return ends


def access(c, account_id: int, doc_id: str | None = None, look: bool = False) -> dict[str, int | None]:
    """Until when this person may open each document that is or was shared with them; None: without an end.
    Shares that only let them look at it count only with `look`.
    A share through a group ends with the membership or the share, whichever comes first; of several shares the longest counts."""
    return _until(_shares_of(c, account_id, doc_id), look)


def _shares_of(c, account_id: int, doc_id: str | None = None) -> list[tuple[str, int | None, bool]]:
    """(document, end, look only) for every share that reaches this person."""
    # through records.read: a role, a membership or a share that somebody wrote into the database by hand counts for nothing
    mine = [("role", r["role"], None) for r in c.records.read("accounts", "id=? AND role<>''", (account_id,))] + [("person", str(account_id), None)]
    mine += [("group", str(m["group_id"]), m["ends"]) for m in c.records.read("group_members", "account_id=?", (account_id,))]
    until = {(kind, who): ends for kind, who, ends in mine}
    out, which, args = [], " OR ".join(["(kind=? AND who=?)"] * len(mine)), [x for kind, who, _ in mine for x in (kind, who)]
    for s in c.records.read("shares", f"({which})" + ("" if doc_id is None else " AND doc_id=?"), (*args, *([] if doc_id is None else [doc_id]))):
        out.append((s["doc_id"], min((e for e in (s["ends"], until[s["kind"], s["who"]]) if e is not None), default=None), bool(s["look_only"])))
    return out


def _until(shares: list[tuple], look: bool) -> dict[str, int | None]:
    out: dict[str, int | None] = {}
    for doc, end, only in shares:
        if look or not only:
            out[doc] = None if end is None or (doc in out and out[doc] is None) else max(end, out.get(doc) or 0)
    return out


def refusal(c, account_id: int, doc_id: str, look: bool = False) -> str:
    """"" when this person may open the document now (with `look`: look at it in the console), else why not."""
    mine = _shares_of(c, account_id, doc_id)

    def why(look: bool) -> str:
        ends = _until(mine, look)
        return "not shared" if doc_id not in ends else "" if ends[doc_id] is None or c.clock() < ends[doc_id] else "ended"
    return "look only" if why(look) and not look and not why(True) else why(look)


def files_for(c, account_id: int) -> list[dict]:
    """What a person sees under their files. One that ended stays in the list, so nobody has to wonder where it went."""
    mine = _shares_of(c, account_id)
    full, looks, now = _until(mine, False), _until(mine, True), c.clock()
    over = lambda ends, d: ends[d] is not None and ends[d] <= now       # noqa: E731
    only = {d: d not in full or (over(full, d) and not over(looks, d)) for d in looks}
    own, shut = ({d for (d,) in c.db.q(f"SELECT doc_id FROM {t}")} for t in ("personal_docs", "sealed_docs"))
    return [{"doc_id": d, "title": t, "filename": f, "ends": (looks if only[d] else full)[d], "ended": over(looks if only[d] else full, d), "look_only": only[d], "personal": d in own, "sealed": d in shut}
            for d, t, f in c.db.q("SELECT d.doc_id, d.title, f.filename FROM documents d JOIN files f ON f.doc_id = d.doc_id ORDER BY d.doc_id") if d in looks]


# --- documents ---
def shares(c) -> dict[str, list[dict]]:
    """The shares of every document that has any."""
    names = {"person": {str(i): n for i, n in c.db.q("SELECT id, name FROM accounts")},
             "group": {str(i): n for i, n in c.db.q("SELECT id, name FROM people_groups")}}
    now, out = c.clock(), {}
    for d, k, w, e, only in c.db.q("SELECT doc_id, kind, who, ends, look_only FROM shares ORDER BY kind DESC, who"):
        out.setdefault(d, []).append({"kind": k, "who": w, "name": names.get(k, {}).get(w, w), "ends": e, "ended": e is not None and e <= now,
                                      "look_only": bool(only)})
    return out


def set_roles(c, doc_id: str, roles: list[str]) -> None:
    """Exactly these roles, without an end; groups and people stay as they are."""
    c.records.drop("shares", doc_id=doc_id, kind="role")
    for role in roles:
        c.records.put("shares", doc_id=doc_id, kind="role", who=role)


def share(c, doc_id: str, kind: str, who: str, ends=None, look_only: bool = False) -> None:
    who, ends = _number(kind, who), _end(c, ends)

    def go():
        c._document(doc_id)
        if look_only and c.db.q("SELECT 1 FROM sealed_docs WHERE doc_id=?", (doc_id,)):
            raise _error("this document is sealed: the server cannot show its pages, so it can only be opened")
        name = _exists(c, kind, who)
        c.records.drop("shares", doc_id=doc_id, kind=kind, who=who)
        c.records.put("shares", doc_id=doc_id, kind=kind, who=who, ends=ends, look_only=int(look_only))
        c._event("document.shared", {"kind": kind, "who": who, **name, "ends": ends, "look_only": look_only}, account_id=int(who) if kind == "person" else None, doc_id=doc_id)
    c._tx(go)


def unshare(c, doc_id: str, kind: str, who: str) -> None:
    who = _number(kind, who)

    def go():
        c._document(doc_id)
        if not c.db.q("SELECT 1 FROM shares WHERE doc_id=? AND kind=? AND who=?", (doc_id, kind, who)):
            raise _error("it is not shared with them")
        name = _exists(c, kind, who)
        c.records.drop("shares", doc_id=doc_id, kind=kind, who=who)
        c._event("document.unshared", {"kind": kind, "who": who, **name}, account_id=int(who) if kind == "person" else None, doc_id=doc_id)
    c._tx(go)


def _number(kind: str, who: str) -> str:
    """One spelling for each group and person: "01" is stored as "1", which is what `access` looks for."""
    who = str(who).strip()
    return str(int(who)) if kind in ("group", "person") and who.isdecimal() else who


def _exists(c, kind: str, who: str) -> dict:
    """What the log may say about them beside `who`: the name of a group, never the name of a person."""
    if kind == "role" and who:          # a role is only a word: it may be shared with before anybody has it
        return {}
    if kind == "group" and who.isdecimal():
        return {"name": _group(c, int(who))}
    if kind == "person" and who.isdecimal():
        _person(c, int(who))
        return {}
    raise _error("share with a role, a group or a person")


def _person(c, account_id: int) -> None:
    c._living(account_id)


# --- groups ---
def _group(c, group: int) -> str:
    row = c.db.q("SELECT name FROM people_groups WHERE id=?", (group,))
    if not row:
        raise _error("no such group")
    return row[0][0]


def groups(c) -> list[dict]:
    now, members, docs = c.clock(), {}, {}
    for g, a, n, e in c.db.q("SELECT m.group_id, m.account_id, a.name, m.ends FROM group_members m JOIN accounts a ON a.id = m.account_id ORDER BY a.name"):
        members.setdefault(g, []).append({"account_id": a, "name": n, "ends": e, "ended": e is not None and e <= now})
    for d, w in c.db.q("SELECT doc_id, who FROM shares WHERE kind='group' ORDER BY doc_id"):
        docs.setdefault(int(w), []).append(d)
    return [{"group_id": g, "name": n, "members": members.get(g, []), "documents": docs.get(g, [])} for g, n in
            c.db.q("SELECT id, name FROM people_groups ORDER BY name")]


def make_group(c, name: str) -> int:
    name = " ".join(name.split())
    if not 0 < len(name) <= 80:
        raise _error("a group needs a name of at most 80 characters")

    def go():
        if c.db.q("SELECT 1 FROM people_groups WHERE name=?", (name,)):
            raise _error("there is a group with this name")
        g = c.records.put("people_groups", name=name, created_at=int(c.clock()))
        c._event("group.created", {"group": g, "name": name})
        return g
    return c._tx(go)


def add_member(c, group: int, account_id: int, ends=None) -> None:
    ends = _end(c, ends)

    def go():
        name = _group(c, group)
        _person(c, account_id)
        c.records.drop("group_members", group_id=group, account_id=account_id)
        c.records.put("group_members", group_id=group, account_id=account_id, ends=ends)
        c._event("group.member", {"group": group, "name": name, "ends": ends}, account_id=account_id)
    c._tx(go)


def remove_member(c, group: int, account_id: int) -> None:
    def go():
        if not c.db.q("SELECT 1 FROM group_members WHERE group_id=? AND account_id=?", (group, account_id)):
            raise _error("this person is not in the group")
        c.records.drop("group_members", group_id=group, account_id=account_id)
        c._event("group.member_left", {"group": group, "name": _group(c, group)}, account_id=account_id)
    c._tx(go)


def delete_group(c, group: int) -> None:
    def go():
        name = _group(c, group)
        c.records.drop("shares", kind="group", who=str(group))
        c.records.drop("group_members", group_id=group)
        c.records.drop("people_groups", id=group)
        c._event("group.deleted", {"group": group, "name": name})
    c._tx(go)


def forget(c, account_id: int) -> None:
    """Part of erasing a person."""
    c.records.drop("group_members", account_id=account_id)
    c.records.drop("shares", kind="person", who=str(account_id))


def mine(c, account_id: int) -> dict:
    """For a person's copy of their own data."""
    return {"groups": [{"name": n, "ends": e} for n, e in c.db.q(
        "SELECT g.name, m.ends FROM group_members m JOIN people_groups g ON g.id = m.group_id WHERE m.account_id=? ORDER BY g.name", (account_id,))],
        "shared_with_me": [{"doc_id": d, "ends": e, "look_only": bool(only)} for d, e, only in c.db.q(
            "SELECT doc_id, ends, look_only FROM shares WHERE kind='person' AND who=? ORDER BY doc_id", (str(account_id),))]}


def route(c, method: str, parts: list[str], body) -> dict | list | tuple:
    if method == "GET" and parts == ["groups"]:
        return groups(c)
    if method == "GET" and len(parts) == 3 and parts[::2] == ["documents", "access"]:
        c._document(parts[1])
        return shares(c).get(parts[1], [])
    if method == "POST":
        b = body()
        if parts == ["groups"]:
            return {"group_id": make_group(c, str(b.get("name", "")))}
        if len(parts) == 3 and parts[::2] == ["groups", "members"]:
            add_member(c, int(parts[1]), int(b["account_id"]), b.get("ends"))
            return {"saved": True}
        if len(parts) == 4 and parts[0] == "groups" and parts[2:] == ["members", "remove"]:
            remove_member(c, int(parts[1]), int(b["account_id"]))
            return {"removed": True}
        if len(parts) == 3 and parts[::2] == ["groups", "delete"]:
            delete_group(c, int(parts[1]))
            return {"deleted": True}
        if len(parts) == 3 and parts[::2] == ["documents", "access"]:
            share(c, parts[1], str(b.get("kind", "")), str(b.get("who", "")), b.get("ends"), b.get("look_only") is True)
            return {"saved": True}
        if len(parts) == 4 and parts[0] == "documents" and parts[2:] == ["access", "remove"]:
            unshare(c, parts[1], str(b.get("kind", "")), str(b.get("who", "")))
            return {"removed": True}
    return 404, {"error": "not found"}
