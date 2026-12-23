"""Hints that a text may be a rewrite of a protected document (reworded.py)."""
import json
import sqlite3

import pytest
from test_central import DIST, LOGK, POLICY, dbpath  # noqa: F401 (a fixture: SQLite and, if set up, PostgreSQL)
from test_leakwatch import synthetic_doc
from test_mail import Clock

from leaktrace import leakwatch, reworded
from leaktrace.central import Central

KEY = b"k" * 32
PLAN = """The Kaveri plant in Hosur will stop making the A17 inverter at the end of March 2027, because the supplier Tessel Magnetics has
raised the price of the ferrite core from 412 to 655 rupees. Production of the smaller A12 inverter moves to the Pune plant, where Farida
Merchant takes over the night shift with 38 technicians. We tell the dealers in Nagpur and Surat on 9 February, before the auditors from
Brightwell arrive. The remaining stock of 7,300 units is sold to Lotus Rail for 51 million rupees, and the warranty reserve grows by
4 million. The board wants the rumour about a merger with Orbit Drives denied until the regulator has answered. Legal has prepared a
letter for the union, whose spokesman Devraj Pillai asked for guarantees after the strike in Coimbatore last summer."""
REWRITE = """From April 2027 onward nobody at Kaveri's Hosur site builds the A17 inverter any longer. The reason: Tessel Magnetics, the supplier,
now asks 655 rupees for each ferrite core instead of 412. Pune gets the little A12 inverter, and its night shift, 38 technicians strong,
answers to Farida Merchant in future. Dealers around Nagpur and Surat hear of it on 9 February, so that they know before Brightwell sends
its auditors. Lotus Rail buys what is left, 7,300 units, paying 51 million rupees; another 4 million go into the warranty reserve. Until
there is an answer from the regulator, the board has any merger with Orbit Drives denied as a rumour. A letter to the union is ready at
Legal, since Devraj Pillai, its spokesman, demanded guarantees following last summer's Coimbatore strike."""
OTHER = """Our plant in Hosur made more inverters this year than ever, and the suppliers delivered on time. The night shift was praised by the
auditors, who looked at the warranty reserve and at the stock. Dealers asked for a cheaper model with a better fan. The board will discuss
in summer whether a second hall is worth its price, and the union wants to talk about the canteen. Technicians from Pune visited us twice
to learn how the new soldering line works, and we sent them home with a box of spare parts and a long list of things that went wrong at
the start: loose cables, a missing key, and a robot that stopped whenever somebody opened the door to the yard. A regulator came by, too."""


@pytest.fixture
def c(dbpath):  # noqa: F811
    c = Central(dbpath, clock=Clock(), distributor=DIST, log_signer=LOGK, master_key=b"m" * 32)
    c.set_policy(POLICY)
    c.asha = c.create_account("Asha", "finance")
    c.register_document("PLAN", "Plan", PLAN)
    c.register_document("NOTE", "Note", synthetic_doc(1))
    return c


def kinds(c, doc="PLAN"):
    return [(k, json.loads(d)) for k, d in c.db.q("SELECT kind, detail FROM events WHERE doc_id=? AND kind<>'document.registered' ORDER BY idx", (doc,))]


def test_a_rewrite_is_no_match_but_a_possible_rewrite():
    letters = leakwatch.Index()
    letters.register("PLAN", PLAN)
    assert letters.match_inside(REWRITE) == []                              # that is the gap this module is for
    index = reworded.Index({"PLAN": reworded.prints(PLAN, KEY), "NOTE": reworded.prints(synthetic_doc(1), KEY)}, KEY)
    assert [d for d, _ in index.possible(REWRITE)] == ["PLAN"] and index.possible(OTHER) == []
    assert [d for d, _ in index.possible(OTHER + "\n" + REWRITE + "\n" + OTHER)] == ["PLAN"]
    assert index.closest(PLAN)["PLAN"] == 1


def test_short_texts_and_other_languages_are_not_judged():
    german = ("Das Werk in Hosur baut den Wechselrichter A17 ab April nicht mehr, weil der Lieferant Tessel Magnetics den Preis für den Kern "
              "erhöht hat, und die Händler in Nagpur und Surat erfahren es am 9. Februar. ") * 4
    assert reworded.prints(PLAN[:300], KEY) == reworded.prints(german, KEY) == reworded.prints("", KEY) == b""
    index = reworded.Index({"PLAN": reworded.prints(PLAN, KEY), "EMPTY": b""}, KEY)
    assert index.closest(PLAN[:300]) == index.closest(german) == index.closest("") == {}


def test_what_is_kept_cannot_be_read_without_the_key():
    one, two = reworded._numbers(reworded.prints(PLAN, KEY)), reworded._numbers(reworded.prints(PLAN, b"x" * 32))
    assert one[0] == two[0] and not set(one[1 + one[0]:]) & set(two[1 + two[0]:])
    assert reworded.Index({"PLAN": reworded.prints(PLAN, KEY)}, b"x" * 32).possible(PLAN) == []


def test_a_file_that_is_handed_in_gives_a_hint_not_a_finding(c):
    assert c.reported_copy(c.asha, REWRITE.encode(), "https://example.org/post") == ([], "")
    [(kind, d)] = kinds(c)
    assert kind == "hint.reworded" and d["share"] >= reworded.THRESHOLD and d["reported_by"] == c.asha and "containment" not in d
    assert [a["kind"] for a in c.soc_alerts(c.create_account("Sam", "soc"))] == ["hint.reworded"]
    assert c.reported_copy(c.asha, PLAN.encode(), "") == (["PLAN"], "")     # a real copy is a finding, without a hint beside it
    assert [k for k, _ in kinds(c)] == ["hint.reworded", "finding.reported"]
    c.reported_copy(c.asha, OTHER.encode(), "")
    assert len(kinds(c)) == 2 and c.verify_log()


def test_hints_are_shown_apart_and_send_no_message(c):
    from leaktrace import alerts, workspaces
    sent = []
    c.alert = lambda *a: sent.append(a)
    c.reported_copy(c.asha, REWRITE.encode(), "")
    assert sent == [] and "hint.reworded" not in alerts.WHERE
    [r] = [r for r in workspaces.records(c, 1)["records"] if r["kind"] == "hint.reworded"]
    assert r["category"] == "attribution" and r["case"] == "open"
    assert next(d for d in workspaces.documents(c) if d["doc_id"] == "PLAN")["findings"] == 0
    assert not any("hint" in str(e) for e in workspaces.graph(c, 1)["edges"])


def test_hints_go_when_their_keeping_time_ends(c):
    c.reported_copy(c.asha, REWRITE.encode(), "https://example.org/somebody")
    c.clock.now += 86400 * 400
    c.purge()
    assert "example.org" not in json.dumps(kinds(c)) and c.verify_log()


def test_devices_never_get_the_pairs(c):
    assert all(set(p) == {x for x in p if -(1 << 64) - 1 <= x < 1 << 64} for p in c.prints(c.asha).values())
    held = set(reworded._numbers(bytes(c.db.q("SELECT prints FROM rewrites WHERE doc_id='PLAN'")[0][0])))
    assert held and not held & set(c.prints()["PLAN"])


def test_documents_from_before_are_read_once(tmp_path):
    path = tmp_path / "old.db"
    Central(path, distributor=DIST, log_signer=LOGK, master_key=b"m" * 32).register_document("PLAN", "Plan", PLAN)
    db = sqlite3.connect(path)
    db.executescript("DROP TABLE rewrites;")
    db.close()
    c = Central(path, distributor=DIST, log_signer=LOGK, master_key=b"m" * 32)
    assert [d for d, _ in reworded.index(c).possible(REWRITE)] == ["PLAN"]
    assert c.db.q("SELECT COUNT(*) FROM rewrites") == [(1,)]
    assert reworded.index(c) is reworded.index(c)                           # kept, not built for every page
    c.register_document("NEXT", "Next", synthetic_doc(3))
    assert set(reworded.index(c).docs) >= {"PLAN"} and c.rewrites[0] == {"PLAN", "NEXT"}
    assert reworded.index(Central(tmp_path / "open.db", distributor=DIST, log_signer=LOGK)) is None
