"""Documents shared with roles, groups and people, each until a date (sharing.py)."""
import pytest
from test_central import ADMIN, POLICY, dbpath  # noqa: F401 (dbpath is a fixture: SQLite and, if set up, PostgreSQL)
from test_leakwatch import synthetic_doc
from test_mail import Clock, http, kinds
from test_services import serve

from leaktrace import mail, sharing
from leaktrace.central import Central
from test_central import DIST, LOGK

DAY = 86400


@pytest.fixture
def c(dbpath):  # noqa: F811
    c = Central(dbpath, clock=Clock(), distributor=DIST, log_signer=LOGK, master_key=b"m" * 32)
    c.set_policy(POLICY)
    c.asha, c.ben, c.eve = (c.create_account(n, r) for n, r in (("Asha", "finance"), ("Ben", "sales"), ("Eve", "")))
    c.register_document("PLAN", "Plan", synthetic_doc(1), roles=["finance"])
    c.register_document("PRICES", "Prices", synthetic_doc(2))
    return c


def opens(c, who, doc="PLAN"):
    try:
        c.fetch_file(who, doc, f"s-{c.log.size}")
        return True
    except PermissionError:
        return False


def test_one_person_may_open_a_document_until_a_time(c):
    t = int(c.clock())
    assert not opens(c, c.eve)
    sharing.share(c, "PLAN", "person", c.eve, t + DAY)
    assert opens(c, c.eve) and not opens(c, c.ben)
    assert c.files_for(c.eve) == [{"doc_id": "PLAN", "title": "Plan", "filename": "PLAN.txt", "ends": t + DAY, "ended": False, "look_only": False, "personal": False, "sealed": False}]
    c.clock.now = t + DAY - 1
    assert opens(c, c.eve)
    c.clock.now = t + DAY                                                  # nobody has to do anything at that moment
    assert not opens(c, c.eve) and c.files_for(c.eve)[0]["ended"]
    assert c.timeline(c.eve)[-1]["detail"]["why"] == "ended"
    with pytest.raises(PermissionError, match="has ended"):
        c.fetch_file(c.eve, "PLAN", "again")
    sharing.share(c, "PLAN", "person", c.eve)                              # a new end, or none, opens it again
    assert opens(c, c.eve) and c.files_for(c.eve)[0]["ends"] is None and c.verify_log()


def test_a_group_opens_its_documents_to_its_members_only(c):
    g = sharing.make_group(c, "  Audit   2027 ")
    sharing.share(c, "PRICES", "group", g)
    assert not opens(c, c.ben, "PRICES")
    sharing.add_member(c, g, c.ben)
    assert opens(c, c.ben, "PRICES") and not opens(c, c.eve, "PRICES") and not opens(c, c.ben)
    assert sharing.groups(c) == [{"group_id": g, "name": "Audit 2027", "documents": ["PRICES"],
                                  "members": [{"account_id": c.ben, "name": "Ben", "ends": None, "ended": False}]}]
    sharing.remove_member(c, g, c.ben)
    assert not opens(c, c.ben, "PRICES") and c.files_for(c.ben) == []
    sharing.add_member(c, g, c.ben)
    sharing.delete_group(c, g)
    assert not opens(c, c.ben, "PRICES") and sharing.groups(c) == [] and c.documents()[1]["shared"] == []
    # the log says what happened, and names no person outside their own records
    assert [e for e in kinds(c, c.ben) if e.startswith("group")] == ["group.member", "group.member_left", "group.member"]
    h = sharing.make_group(c, "Audit 2027")                                # the same name again is another group
    sharing.add_member(c, h, c.ben)
    assert not opens(c, c.ben, "PRICES")


def test_the_earlier_end_counts_inside_a_group_and_the_longest_share_overall(c):
    t, g = int(c.clock()), sharing.make_group(c, "Auditors")
    sharing.add_member(c, g, c.eve, t + 5 * DAY)
    sharing.share(c, "PLAN", "group", g, t + 9 * DAY)
    assert sharing.access(c, c.eve) == {"PLAN": t + 5 * DAY}
    sharing.share(c, "PLAN", "group", g, t + 2 * DAY)
    assert sharing.access(c, c.eve) == {"PLAN": t + 2 * DAY}
    sharing.share(c, "PLAN", "person", c.eve, t + 3 * DAY)
    assert sharing.access(c, c.eve) == {"PLAN": t + 3 * DAY}
    c.set_account_role(c.eve, "finance")                                   # the role has no end
    assert sharing.access(c, c.eve) == {"PLAN": None}
    c.set_account_role(c.eve, "")
    c.clock.now = t + 4 * DAY
    assert not opens(c, c.eve)


def test_shares_that_make_no_sense_are_refused(c):
    t, g = int(c.clock()), sharing.make_group(c, "A")
    for kind, who, ends in (("role", "", None), ("role", "  ", None), ("group", 99, None), ("group", "x", None), ("person", 99, None), ("person", "-1", None),
                            ("team", "x", None), ("role", "x", t), ("role", "x", t - 1), ("role", "x", "soon"), ("role", "x", True), ("role", "x", 1.5), ("role", "x", 10 ** 15)):
        with pytest.raises(ValueError):
            sharing.share(c, "PLAN", kind, who, ends)
    with pytest.raises(ValueError):
        sharing.share(c, "NONE", "role", "x")
    for name in ("", "  ", "A", "x" * 81):
        with pytest.raises(ValueError):
            sharing.make_group(c, name)
    for call in (lambda: sharing.unshare(c, "PLAN", "role", "sales"), lambda: sharing.add_member(c, 99, c.ben), lambda: sharing.add_member(c, g, 99),
                 lambda: sharing.add_member(c, g, c.ben, t), lambda: sharing.remove_member(c, g, c.ben), lambda: sharing.delete_group(c, 99)):
        with pytest.raises(ValueError):
            call()
    assert c.documents()[0]["shared"] == [{"kind": "role", "who": "finance", "name": "finance", "ends": None, "ended": False, "look_only": False}]


def test_mail_follows_the_end_of_a_share(c):
    t = int(c.clock())
    c.answer_notice(c.asha, None, c.notice(c.asha, None)["version"], "agreed")
    with pytest.raises(PermissionError, match="Ben may not open"):
        mail.send(c, c.asha, ["ben"], "", "", [("plan.txt", synthetic_doc(1).encode())])
    sharing.share(c, "PLAN", "person", c.ben, t + DAY)
    m = mail.send(c, c.asha, ["ben"], "", "", [("plan.txt", synthetic_doc(1).encode())])
    assert mail.file(c, c.ben, None, m, 0)
    c.clock.now = t + 2 * DAY
    with pytest.raises(PermissionError, match="no longer"):
        mail.file(c, c.ben, None, m, 0)
    assert c.timeline(c.ben)[-1]["detail"]["why"] == "ended"


def test_a_device_gets_table_pairs_only_while_the_share_lasts(c):
    t, rows = int(c.clock()), "\n".join(f"part-{i},{i * 37}.50,{i * 11}" for i in range(60))
    c.register_document("TABLE", "Table", rows)
    pairs = [x for x in c.prints()["TABLE"] if x < 0]
    assert pairs and not [x for x in c.prints(c.eve)["TABLE"] if x < 0]
    sharing.share(c, "TABLE", "person", c.eve, t + DAY)
    assert [x for x in c.prints(c.eve)["TABLE"] if x < 0] == pairs
    c.clock.now = t + DAY
    assert not [x for x in c.prints(c.eve)["TABLE"] if x < 0]


def test_an_erased_person_leaves_groups_and_shares(c):
    g = sharing.make_group(c, "Auditors")
    sharing.add_member(c, g, c.eve)
    sharing.share(c, "PLAN", "person", c.eve)
    assert c.my_data(c.eve)["groups"] == [{"name": "Auditors", "ends": None}]
    assert c.my_data(c.eve)["shared_with_me"] == [{"doc_id": "PLAN", "ends": None, "look_only": False}]
    c.erase_account(c.eve, now=True)
    assert sharing.groups(c)[0]["members"] == [] and [s["kind"] for s in c.documents()[0]["shared"]] == ["role"]
    assert not any(e["detail"].get("who") == str(c.eve) for a in (c.asha, c.ben) for e in c.timeline(a)) and c.verify_log()
    for call in (lambda: sharing.add_member(c, g, c.eve), lambda: sharing.share(c, "PLAN", "person", c.eve)):
        with pytest.raises(ValueError, match="erased"):
            call()


def test_a_database_with_roles_only_is_taken_over(dbpath):  # noqa: F811
    c = Central(dbpath, clock=Clock(), distributor=DIST, log_signer=LOGK, master_key=b"m" * 32)
    asha = c.create_account("Asha", "finance")
    c.register_document("PLAN", "Plan", synthetic_doc(1))
    for role in ("board", "finance"):                                      # as servers before 23 Dec 2026 stored it
        c.db.q("INSERT INTO document_roles VALUES (?,?)", ("PLAN", role))
    assert not opens(c, asha)
    c.db.q("UPDATE events SET tag=''")                                     # they knew nothing of marks either
    for _ in range(2):                                                     # and again at the next start
        c = Central(dbpath, clock=Clock(), distributor=DIST, log_signer=LOGK, master_key=b"m" * 32)
        assert opens(c, asha) and c.documents()[0]["roles"] == ["board", "finance"]
    c.set_roles("PLAN", ["board"])
    c = Central(dbpath, clock=Clock(), distributor=DIST, log_signer=LOGK, master_key=b"m" * 32)
    assert not opens(c, asha) and c.documents()[0]["roles"] == ["board"]


def test_sharing_over_http_is_for_the_administrator(c):
    t, token = int(c.clock()), c.issue_user_token(c.ben)
    c.answer_notice(c.ben, None, c.notice(c.ben, None)["version"], "agreed")
    with serve(c) as url:
        def admin(path, body=None):
            code, out = http(url, ADMIN, "POST" if body is not None else "GET", path, body)
            assert code == 200, out
            return out
        g = admin("/groups", {"name": "Auditors"})["group_id"]
        admin(f"/groups/{g}/members", {"account_id": c.ben, "ends": t + DAY})
        admin("/documents/PLAN/access", {"kind": "group", "who": g, "ends": None})
        assert [(s["kind"], s["name"], s["ends"]) for s in admin("/documents/PLAN/access")] == [("role", "finance", None), ("group", "Auditors", None)]
        assert [f["ends"] for f in http(url, token, "GET", "/files")[1]] == [t + DAY]
        assert http(url, token, "GET", "/files/PLAN")[0] == 200
        for method, path, body in (("GET", "/groups", None), ("POST", "/groups", {"name": "Mine"}), ("POST", f"/groups/{g}/members", {"account_id": c.ben}),
                                   ("GET", "/documents/PLAN/access", None), ("POST", "/documents/PRICES/access", {"kind": "person", "who": c.ben})):
            assert http(url, token, method, path, body)[0] == 401
        admin(f"/groups/{g}/members/remove", {"account_id": c.ben})
        assert http(url, token, "GET", "/files/PLAN") == (403, {"error": "this document is not shared with you"})
        admin("/documents/PLAN/access/remove", {"kind": "group", "who": g})
        admin(f"/groups/{g}/delete", {})
        assert admin("/groups") == [] and http(url, ADMIN, "GET", "/documents/NONE/access")[0] == 400
        assert http(url, ADMIN, "POST", f"/groups/{g}/rename", {})[0] == 404
