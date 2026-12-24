"""Privacy notice, consent, a person's own data, erasure and retention (privacy.py, central.py)."""
import json

import pytest

from leaktrace import privacy
from leaktrace.central import Central, CentralError

from test_central import ADMIN, DIST, LOGK, POLICY, SHA, agree, call, server  # noqa: F401 (server is a fixture)
from test_central import central, dbpath  # noqa: F401 (fixtures)
from test_leakwatch import synthetic_doc

DAY = 86400


@pytest.fixture
def aged(dbpath):  # noqa: F811
    """A server whose clock the test moves, with Alice, her laptop, one release and one finding."""
    now = [1766300000]
    c = Central(dbpath, clock=lambda: now[0], distributor=DIST, log_signer=LOGK, master_key=b"m" * 32)
    c.set_policy(POLICY | {"keep_days": 400, "evidence_days": 1000})
    c.register_document("DOC-A", "Q4", synthetic_doc(1), ["finance"])
    alice = c.create_account("Alice Example", "finance")
    dev, _ = c.enrol_device(alice, "Alices laptop")
    c.fetch_file(alice, "DOC-A", "s1")
    idx = c.device_finding(dev, alice, {"doc_id": "DOC-A", "sha384": SHA, "path": "Downloads/pay list.txt",
                                        "containment": 0.9, "seen_at": 1})
    return c, now, alice, idx


def stored(c):
    return json.dumps([[str(x) for x in r] for t in ("events", "accounts", "devices", "notice_answers", "settings")
                       for r in c.db.q(f"SELECT * FROM {t}")])


# --- the notice ---
def test_the_notice_names_everything_both_laws_ask_for():
    n = privacy.notice(privacy.policy_from(POLICY | {"officer": "Dana, dpo@example.org"}))
    text = privacy.as_text(n)
    for must in ("Example Org", "privacy@example.org", "dpo@example.org",            # who is responsible
                 "Article 6(1)(f)", "Digital Personal Data Protection Act 2023",     # legal ground
                 "its name and folder", "in the background",                         # what is recorded, and how
                 "365 days", "1095 days", "Sent to other countries: no",             # keeping time, transfers
                 "stop at any time", "corrected or erased", "object",                # rights
                 "data protection authority of your country", "Data Protection Board of India",
                 "not proof", "decided automatically", "I am 18 or older"):
        assert must in text + n["agree"], must
    assert not {"India", "GDPR"} & set(privacy.as_text(privacy.notice(privacy.policy_from(POLICY | {"regions": ["eu"]}))).split()) - {"GDPR"}


def test_a_changed_policy_is_a_new_version_and_a_bad_one_is_refused():
    a = privacy.policy_from(POLICY)
    assert privacy.notice(a)["version"] == privacy.notice(privacy.policy_from(POLICY))["version"]
    assert privacy.notice(a)["version"] != privacy.notice(a | {"keep_days": 30})["version"]
    for bad in ({}, {"organisation": "X"}, POLICY | {"keep_days": 0}, POLICY | {"keep_days": "soon"},
                POLICY | {"regions": ["us"]}, POLICY | {"colour": "red"}):
        with pytest.raises(ValueError):
            privacy.policy_from(bad)


def test_the_organisation_is_warned_about_weak_settings():
    w = " ".join(privacy.warnings(privacy.policy_from(POLICY | {"keep_days": 90, "basis_eu": "your consent"})))
    assert "rule 8(3)" in w and "EDPB" in w and "impact assessment" in w and "officer" in w


# --- nothing without agreement ---
def test_nobody_is_recorded_before_agreeing_or_after_withdrawing(central, server):  # noqa: F811
    central.master_key = b"m" * 32
    central.records.accept(first=True)
    a = call(server, "/accounts", ADMIN, "POST", {"name": "Alice", "role": "finance"})[1]["account_id"]
    call(server, "/documents", ADMIN, "POST", {"doc_id": "DOC-A", "title": "Q4", "text": synthetic_doc(1), "roles": ["finance"]})
    dev = call(server, "/devices", ADMIN, "POST", {"account_id": a, "label": "laptop"})[1]["token"]
    person = call(server, f"/accounts/{a}/token", ADMIN, "POST", {})[1]["token"]
    finding = {"doc_id": "DOC-A", "sha384": SHA, "path": "x", "containment": 0.9, "seen_at": 1}

    def tries():
        return [call(server, "/prints", dev)[0], call(server, "/findings", dev, "POST", finding)[0],
                call(server, "/files", person)[0], call(server, "/files/DOC-A", person)[0]]
    assert tries() == [403] * 4
    code, got = call(server, "/prints", dev)
    assert got["needs_notice"] is True
    assert call(server, "/notice/answer", dev, "POST", {"version": "old", "answer": "agreed"})[0] == 400     # unseen words
    assert call(server, "/notice/answer", dev, "POST", {"version": "", "answer": "maybe"})[0] == 400
    agree(server, dev)
    assert tries()[:2] == [200, 200] and tries()[2:] == [403, 403]       # each device and each sign-in answers for itself
    agree(server, person)
    assert tries() == [200] * 4
    assert call(server, "/notice/answer", dev, "POST", {"version": "", "answer": "withdrawn"})[0] == 200
    assert tries() == [403, 403, 200, 200]
    call(server, "/privacy/policy", ADMIN, "POST", POLICY | {"keep_days": 500})
    assert tries() == [403] * 4                                          # new words: everybody is asked again
    kinds = [e["detail"]["answer"] for e in call(server, f"/accounts/{a}/timeline", ADMIN)[1] if e["kind"] == "notice.answered"]
    assert kinds == ["agreed", "agreed", "withdrawn"]                    # proof of what was answered, and when


def test_without_a_policy_nobody_can_be_enrolled_into_anything(tmp_path):
    c = Central(tmp_path / "c.db", distributor=DIST, log_signer=LOGK)
    a = c.create_account("Alice")
    assert not c.notice_ok(a)
    with pytest.raises(CentralError, match="privacy notice"):
        c.answer_notice(a, None, "", "agreed")


# --- a person's rights ---
def test_a_person_gets_their_data_and_an_answer_to_a_request(server):  # noqa: F811
    a = call(server, "/accounts", ADMIN, "POST", {"name": "Alice"})[1]["account_id"]
    b = call(server, "/accounts", ADMIN, "POST", {"name": "Bob"})[1]["account_id"]
    dev = call(server, "/devices", ADMIN, "POST", {"account_id": a, "label": "laptop"})[1]["token"]
    call(server, "/devices", ADMIN, "POST", {"account_id": b, "label": "bobs"})
    code, mine = call(server, "/me/data", dev)                           # also before agreeing
    assert code == 200 and mine["name"] == "Alice" and [d["label"] for d in mine["devices"]] == ["laptop"]
    assert "bobs" not in json.dumps(mine) and dev not in json.dumps(mine)
    idx = call(server, "/me/requests", dev, "POST", {"kind": "erase", "text": "please"})[1]["log_index"]
    assert call(server, "/me/requests", dev, "POST", {"kind": "money"})[0] == 400
    [r] = call(server, "/privacy/requests", ADMIN)[1]
    assert (r["kind"], r["name"], r["reply"]) == ("erase", "Alice", None) and r["due"] - r["at"] == 30 * DAY
    assert call(server, "/privacy/requests", dev)[0] == 403
    call(server, f"/privacy/requests/{idx}", ADMIN, "POST", {"reply": "done"})
    assert call(server, "/privacy/requests", ADMIN)[1][0]["reply"] == "done"
    assert call(server, "/me/data", dev)[1]["events"][-1]["detail"]["reply"] == "done"


def test_erasing_a_person_leaves_no_trace_and_an_intact_log(aged):
    c, _, alice, _ = aged
    size, root = c.log.size, c.log.root()
    before = stored(c)
    assert "Alice Example" in before and "pay list" in before
    assert b"Alice" not in b"".join(bytes(e) for (e,) in c.db.q("SELECT entry FROM events"))      # never in the log itself
    out = c.erase_account(alice, now=True)
    assert out["left_until_their_keeping_time"] == 0
    after = stored(c)
    for trace in ("Alice", "pay list", "laptop", SHA):
        assert trace not in after
    assert c.log.size == size + 1 and c.log.root() != root and c.verify_log()
    assert c.recipients("DOC-A") == [] and c.timeline(alice) == []
    assert not c.db.q("SELECT 1 FROM devices WHERE revoked=0")


def test_erasure_without_now_waits_for_the_keeping_time(aged):
    c, now, alice, _ = aged
    out = c.erase_account(alice)
    assert out["left_until_their_keeping_time"] == 3 and "Alice" not in stored(c)      # the release, whom it went to, and the finding
    now[0] += 401 * DAY
    assert c.purge() == 1 and "pay list" not in stored(c)
    now[0] += 600 * DAY
    assert c.purge() == 2 and c.purge() == 0 and c.verify_log()


def test_an_open_investigation_keeps_what_it_needs(aged):
    c, now, _, idx = aged
    soc = c.create_account("Sam", "soc")
    c.soc_case(soc, idx, "investigating", "asked IT")
    now[0] += 401 * DAY
    c.purge()
    assert "pay list" in stored(c) and "asked IT" in stored(c)
    c.soc_case(soc, idx, "closed", "harmless")
    c.purge()
    assert "pay list" not in stored(c) and "asked IT" not in stored(c) and c.verify_log()


def test_hidden_or_edited_rows_do_not_pass_as_erased(aged):
    c, _, alice, idx = aged
    assert c.verify_log()
    (det,), = c.db.q("SELECT detail FROM events WHERE idx=?", (idx,))
    c.db.q("UPDATE events SET detail=? WHERE idx=?", (det.replace("pay list", "holiday"), idx))
    assert not c.verify_log()
    c.db.q("UPDATE events SET detail='{}', salt=NULL, account_id=NULL, erased=1 WHERE idx=?", (idx,))
    assert not c.verify_log()                                             # no erasure in the log names this row


def test_a_database_with_names_in_its_log_is_refused(tmp_path):
    import sqlite3
    db = sqlite3.connect(tmp_path / "old.db")
    db.executescript("CREATE TABLE events(idx BIGINT PRIMARY KEY, at BIGINT, kind TEXT, account_id INTEGER, device_id INTEGER,"
                     "doc_id TEXT, detail TEXT, entry BLOB)")
    db.close()
    with pytest.raises(CentralError, match="22 Dec 2026"):
        Central(tmp_path / "old.db")
