"""Somebody with the database's password but without the server's keys: what they change is noticed, and does nothing."""
import json
from pathlib import Path

import pytest
from test_central import DIST, LOGK, dbpath  # noqa: F401
from test_leakwatch import synthetic_doc
from test_privacy import POLICY

from leaktrace import keyrequests, mail, records, sharing, workspaces
from leaktrace.central import Central, CentralError, _token_hash, central_from_folder, enrol_message
from leaktrace.cli import main
from leaktrace.pqcore import MLDSASigner, Recipient
from leaktrace.receipts import acknowledge, key_id

KEY = b"m" * 32


def start(path, **more):
    return Central(path, clock=lambda: 1766300000, distributor=DIST, log_signer=LOGK, master_key=KEY, **more)


@pytest.fixture
def c(dbpath):  # noqa: F811
    c = start(dbpath)
    c.set_policy(POLICY)
    c.asha, c.ben = c.create_account("Asha", "finance"), c.create_account("Ben", "sales")
    c.register_document("PLAN", "The plan", synthetic_doc(1), ["finance"])
    c.register_document("LIST", "The list", synthetic_doc(2), ["finance"])
    c.release = c.record_release("PLAN", c.asha, "s1").log_index
    assert c.records.check() == [] and c.verify_log()
    return c


def tables(c):
    return {w["table"] for w in c.records.check()}


def test_a_changed_role_or_share_opens_nothing_and_is_noticed(c):
    assert not sharing.refusal(c, c.asha, "PLAN") and sharing.refusal(c, c.ben, "PLAN")
    c.db.q("UPDATE accounts SET role='finance' WHERE id=?", (c.ben,))
    assert sharing.refusal(c, c.ben, "PLAN") and tables(c) == {"accounts"}
    c.db.q("UPDATE accounts SET role='sales' WHERE id=?", (c.ben,))
    assert c.records.check() == []                                           # as it was: nothing to report
    c.db.q("INSERT INTO shares(doc_id, kind, who) VALUES ('PLAN', 'role', 'sales')")
    assert sharing.refusal(c, c.ben, "PLAN") and tables(c) == {"shares"}


def test_made_up_keys_and_sign_ins_are_not_accepted(c):
    c.db.q("INSERT INTO user_tokens(account_id, token_hash, issued_at) VALUES (?,?,0)", (c.asha, _token_hash("made up")))
    c.db.q("INSERT INTO logins(token_hash, account_id, ends) VALUES (?,?,?)", (_token_hash("sign-in"), c.asha, 2**40))
    c.db.q("INSERT INTO devices(account_id, label, token_hash, enrolled_at) VALUES (?,'x',?,0)", (c.asha, _token_hash("device")))
    assert c.user_for_token("made up") is None and c.user_for_token("sign-in") is None and c.device_for_token("device") is None
    good = c.issue_user_token(c.ben)
    assert c.user_for_token(good) == c.ben
    c.db.q("UPDATE user_tokens SET account_id=? WHERE token_hash=?", (c.asha, _token_hash(good)))     # my own key, for somebody else
    assert c.user_for_token(good) is None and {"user_tokens", "logins", "devices"} <= tables(c)


def test_a_password_put_into_the_database_lets_nobody_in(c):
    mail.set_password(c, c.ben, "correct horse battery staple")
    where = mail.addresses(c)
    assert mail.login(c, where[c.ben], "correct horse battery staple")["token"]
    c.db.q("UPDATE mailboxes SET password=(SELECT password FROM mailboxes WHERE account_id=?) WHERE account_id=?", (c.ben, c.asha))
    with pytest.raises(PermissionError):
        mail.login(c, where[c.asha], "correct horse battery staple")


def test_somebody_elses_signing_key_is_not_taken_for_a_person(c):
    s = MLDSASigner()
    c.db.q("INSERT INTO recipient_keys(key_id, account_id, alg, public_key, kem_alg, kem_key, added_at) VALUES (?,?,?,?,'ML-KEM-1024',?,0)",
           (key_id(s.alg, s.public_key()).hex(), c.asha, s.alg, s.public_key(), b"x" * 1568))
    c.db.q("INSERT INTO witnesses(key_id, alg, public_key, label) VALUES (?,?,?,'mine')", (key_id(s.alg, s.public_key()).hex(), s.alg, s.public_key().hex()))
    assert c.recipient_keys() == {} and c.witness_keys() == {} and tables(c) == {"recipient_keys", "witnesses"}


def test_a_changed_or_removed_setting_stops_the_server(c):
    keyrequests.set_only_way(c, True, 0)
    row = c.db.q("SELECT value, tag FROM settings WHERE name='key_requests_only'")[0]
    c.db.q("UPDATE settings SET value='no' WHERE name='key_requests_only'")
    with pytest.raises(CentralError, match="leaktrace records"):
        keyrequests.only_way(c)
    c.db.q("DELETE FROM settings WHERE name='key_requests_only'")            # and one that is not there is not taken for "not set"
    with pytest.raises(CentralError, match="leaktrace records"):
        keyrequests.only_way(c)
    c.db.q("INSERT INTO settings(name, value, tag) VALUES ('key_requests_only', ?, ?)", row)
    assert keyrequests.only_way(c)


def test_removed_rows_and_old_rows_put_back_are_noticed(c):
    keep = c.db.q("SELECT doc_id, kind, who, ends, look_only, tag FROM shares WHERE doc_id='PLAN'")[0]
    sharing.unshare(c, "PLAN", "role", "finance")
    c.db.q("INSERT INTO shares(doc_id, kind, who, ends, look_only, tag) VALUES (?,?,?,?,?,?)", keep)    # a genuine row of yesterday
    [w] = c.records.check()
    assert w["table"] == "shares" and "put back" in w["why"]
    sharing.share(c, "LIST", "role", "sales")                                # a change by the server does not cover it up
    [(tables_,)] = c.db.q("SELECT detail FROM events WHERE kind='records.broken'")
    assert json.loads(tables_) == {"tables": ["shares"]}
    assert c.verify_log()                                                     # the log itself was not touched


def test_a_changed_row_is_not_made_good_by_a_change_of_the_server(c):
    c.db.q("UPDATE accounts SET name='Somebody else' WHERE id=?", (c.ben,))
    c.set_account_role(c.ben, "finance")
    assert sharing.refusal(c, c.ben, "PLAN") and tables(c) == {"accounts"}
    c.records.accept()                                                       # the administrator has looked at it
    assert c.records.check() == [] and not sharing.refusal(c, c.ben, "PLAN")
    assert json.loads(c.db.q("SELECT detail FROM events WHERE kind='records.accepted'")[0][0])["wrong"] == ["accounts"]


def test_titles_fingerprints_and_file_names_are_covered(c):
    for sql in ("UPDATE documents SET title='Another' WHERE doc_id='PLAN'", "UPDATE documents SET prints='[]' WHERE doc_id='LIST'", "UPDATE files SET filename='x.exe'"):
        before = len(c.records.check())
        c.db.q(sql)
        assert len(c.records.check()) > before


def test_a_release_moved_to_another_person_or_document_is_noticed(c, dbpath):  # noqa: F811
    assert c.went_to(c.release) == c.asha
    row = c.db.q("SELECT account_id, doc_id FROM events WHERE idx=?", (c.release,))[0]
    for sql, value in (("account_id", c.ben), ("doc_id", "LIST")):
        c.db.q(f"UPDATE events SET {sql}=? WHERE idx=?", (value, c.release))
        assert not c.verify_log() and tables(c) == {"events"}
        c.db.q("UPDATE events SET account_id=?, doc_id=? WHERE idx=?", (*row, c.release))
    assert c.verify_log()
    c.db.q("UPDATE events SET account_id=? WHERE idx IN (?,?)", (c.ben, c.release, c.release + 1))       # both entries
    assert not c.verify_log() and c.went_to(c.release) is None


def test_the_log_binds_the_person_even_for_somebody_with_the_servers_keys(c):
    """The marks are the server's own. What it wrote into the log it cannot take back once a witness has seen it."""
    row = list(c.db.q("SELECT idx, at, kind, account_id, device_id, doc_id, detail, entry, salt, erased, state FROM events WHERE idx=?", (c.release,))[0])
    row[3] = c.ben
    c.db.q("UPDATE events SET account_id=?, tag=? WHERE idx=?", (c.ben, c.records.entry_tag(*row), c.release))
    assert not c.verify_log()


def test_nobody_else_can_add_to_the_log(c, dbpath):  # noqa: F811
    size, salt = c.log.size, b"s" * 32
    entry = c._entry(salt, "finding.device", 5, c.ben, None, "PLAN", {"sha384": "0" * 96})          # everything about it is right, but the mark
    c.db.q("INSERT INTO events(idx, at, kind, account_id, doc_id, detail, entry, salt) VALUES (?,5,'finding.device',?,'PLAN',?,?,?)",
           (size, c.ben, json.dumps({"sha384": "0" * 96}), entry, salt))
    assert not start(dbpath).verify_log() and tables(c) == {"events"}


def test_what_is_found_goes_to_the_security_team_once(c):
    sent = []
    c.alert = lambda *a: sent.append(a)
    assert c.records.note() == [] and not sent
    c.db.q("UPDATE accounts SET role='soc' WHERE id=?", (c.ben,))
    assert not c.is_soc(c.ben)
    assert c.records.look.is_set()                                           # met on the way: the check comes at once
    for _ in range(3):
        assert c.records.note()
    assert [k for k, *_ in sent] == ["records.broken"] and c.verify_log()
    c.db.q("UPDATE documents SET title='x' WHERE doc_id='PLAN'")
    c.records.note()
    assert len(sent) == 2                                                    # something new is said again


def test_the_newest_digest_survives_erasing_the_entry_that_held_it(c):
    c.set_account_role(c.ben, "board")
    c.erase_account(c.ben, now=True)
    assert c.records.check() == [] and c.verify_log()
    start_again = Central(c.db.path, distributor=DIST, log_signer=LOGK, master_key=KEY)
    assert start_again.records.check() == []


def test_a_database_from_before_gets_its_marks_once(dbpath, tmp_path):  # noqa: F811
    c = start(dbpath)
    a = c.create_account("Asha", "finance")
    size = c.log.size
    c.db.q("UPDATE events SET tag=''")
    c.db.q("UPDATE accounts SET tag=''")
    again = start(dbpath)
    assert again.log.size == size + 1 and again.records.check() == [] and again.verify_log() and again.is_soc(a) is False
    assert again.db.q("SELECT kind FROM events ORDER BY idx DESC LIMIT 1") == [("records.sealed",)]
    assert start(dbpath).log.size == size + 1
    # but only once: otherwise removing all marks would make every change good
    again.db.q("UPDATE events SET tag=''")
    again.db.q("UPDATE accounts SET role='board', tag=''")
    late = start(dbpath, sealed_before=True)
    assert late.log.size == size + 1 and {"accounts", "events"} <= tables(late) and not late.verify_log()


def test_the_marker_is_kept_beside_the_keys(tmp_path):
    db, keys = str(tmp_path / "c.db"), tmp_path / "keys"
    c = central_from_folder(db, keys)
    c.create_account("Asha", "finance")
    assert (keys / "records-sealed").exists()
    c.db.q("UPDATE events SET tag=''")
    c.db.q("UPDATE accounts SET role='board', tag=''")
    c.db.conn.close()
    assert "accounts" in tables(central_from_folder(db, keys))


def test_a_failed_change_leaves_table_log_and_digest_together(c):
    size = c.log.size
    with pytest.raises(CentralError):
        c.create_account("Asha")                                             # the name is taken
    with pytest.raises(CentralError):
        c.set_account_role(999, "x")
    assert c.log.size == size and c.records.check() == [] and c.create_account("Cem") and c.records.check() == []


def test_two_servers_on_one_database_know_each_others_changes(c, dbpath):  # noqa: F811
    other = start(dbpath)
    other.set_account_role(c.ben, "finance")
    assert not sharing.refusal(c, c.ben, "PLAN") and c.records.check() == []
    keyrequests.set_only_way(other, True, 0)
    assert keyrequests.only_way(c)
    c.set_account_role(c.ben, "sales")
    assert other.records.check() == [] and other.create_account("Cem") and c.records.check() == []


def test_every_write_to_a_protected_table_goes_through_the_records():
    """A statement that writes there by itself would leave a row without its mark, and the server would refuse it later."""
    import re
    own = {"records.py"}
    fine = re.compile(r"UPDATE devices SET last_seen|UPDATE hand_in_links SET received|UPDATE mails SET in_sent|UPDATE mail_to SET (read_at|gone)|UPDATE connections SET (checked|state)|DELETE FROM connections"
                      r"|settings.{0,40}(entry_times|version)|DELETE FROM (logins|mails|mail_to|document_roles)|SELECT doc_id, 'role', role FROM document_roles")
    for f in Path(records.__file__).parent.glob("*.py"):
        for line in f.read_text(encoding="utf-8").splitlines():
            if f.name not in own and re.search(rf"(INSERT INTO|UPDATE|DELETE FROM) ({'|'.join(records.COVERED)}|events)\b", line) and not fine.search(line):
                assert f.name == "central.py" and "events" in line, (f.name, line.strip())


def test_a_command_beside_the_running_server_and_the_server_know_each_other(c, dbpath, tmp_path):  # noqa: F811
    beside = start(dbpath)
    beside.records.accept()
    assert c.create_account("Cem") and c.verify_log() and c.records.check() == []


def test_a_log_that_got_shorter_stops_all_writing(c):
    c.db.q("DELETE FROM events WHERE idx>=?", (c.log.size - 2,))
    size = c.log.size
    with pytest.raises(CentralError, match="already seen"):
        c.create_account("Cem")
    assert c.log.size == size and not c.verify_log()


def test_signed_heads_that_do_not_fit_the_log_are_noticed(c, dbpath):  # noqa: F811
    c.record_release("PLAN", c.asha, "s2")
    c.head()
    assert c.verify_log()
    c.db.q("DELETE FROM events WHERE idx>=?", (c.log.size - 2,))             # the newest release, which changed no table
    assert not start(dbpath).verify_log()


def test_the_evidence_view_does_not_show_a_moved_release_as_intact(c):
    assert next(r for r in workspaces.records(c, 0)["records"] if r["id"] == c.release)["state"] != "failed"
    c.db.q("UPDATE events SET account_id=? WHERE idx=?", (c.ben, c.release))
    r = next(r for r in workspaces.records(c, 1)["records"] if r["id"] == c.release)
    assert r["state"] == "failed" and "outside LeakTrace" in r["why"]
    assert {e["state"] for e in workspaces.graph(c, 1, "PLAN")["edges"] if e["record"] == c.release} <= {"failed", "structural"}


def test_the_check_of_the_whole_log_names_the_tables(c):
    assert workspaces.check(c, 1)["ok"]
    c.db.q("UPDATE accounts SET role='board' WHERE id=?", (c.ben,))
    out = workspaces.check(c, 1)
    [line] = [r for r in out["results"] if r["check"].startswith("Names, roles")]
    assert not out["ok"] and not line["ok"] and "people" in line["why"]


def test_a_signature_counts_for_the_person_the_log_names_only(c):
    s, box = MLDSASigner(), Recipient()
    c.enrol_keys(c.ben, s.alg, s.public_key(), box.alg, box.public_key(), s.sign(enrol_message(s.alg, s.public_key(), box.alg, box.public_key())))
    ack = acknowledge(s, b"PLAN", b"x", int(c.clock()), key_id(DIST.alg, DIST.public_key()), box.alg, box.public_key())
    r = c.record_release("PLAN", c.asha, "x", int(c.clock()), ack, s.public_key())        # Ben's key under a copy for Asha
    checks = {x["check"]: x["ok"] for x in c.verify_receipt(r, 1)}
    assert checks["the log says whom it went to"] and not checks["the person signed for it with an enrolled key"]


def test_the_command_lists_and_accepts(tmp_path, capsys):
    db, keys = str(tmp_path / "c.db"), str(tmp_path / "keys")
    c = central_from_folder(db, Path(keys))
    a = c.create_account("Asha", "finance")
    assert main(["records", "--db", db, "--keys", keys]) == 0 and "as this server wrote it" in capsys.readouterr().out
    c.db.q("UPDATE accounts SET role='board' WHERE id=?", (a,))
    assert main(["records", "--db", db, "--keys", keys]) == 1 and "people 1" in capsys.readouterr().out
    assert main(["records", "--db", db, "--keys", keys, "--accept"]) == 0
    assert main(["records", "--db", db, "--keys", keys]) == 0 and c.create_account("Ben") and c.records.check() == []
    with pytest.raises(SystemExit, match="no server keys"):
        main(["records", "--db", db, "--keys", str(tmp_path / "other")])
