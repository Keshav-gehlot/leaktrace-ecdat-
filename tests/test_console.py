import base64
import json
import threading
import urllib.request

import pytest

from leaktrace.central import Central, CentralError, cosign_remote, make_server
from leaktrace.cli import main
from leaktrace.witness import Witness

from test_central import ADMIN, DIST, LOGK, POLICY, W1, agree, call, dbpath, open_central  # noqa: F401 (dbpath is a fixture)
from test_leakwatch import synthetic_doc


@pytest.fixture
def site(tmp_path):
    c = Central(tmp_path / "c.db", distributor=DIST, log_signer=LOGK, master_key=bytes(32))
    c.set_policy(POLICY)
    srv = make_server(c, ADMIN, k=1)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    ids = {n: c.create_account(n, r) for n, r in (("Alice", "finance"), ("Bob", "sales"), ("Sam", "soc"))}
    tokens = {n: c.issue_user_token(i) for n, i in ids.items()}
    c.register_document("DOC-A", "Q4 budget", synthetic_doc(1), ["finance"])
    agree(f"http://127.0.0.1:{srv.server_address[1]}", *tokens.values())
    yield c, f"http://127.0.0.1:{srv.server_address[1]}", ids, tokens
    srv.shutdown()
    srv.server_close()


def test_console_page_is_served_with_a_strict_policy_and_no_data(site):
    with urllib.request.urlopen(site[1] + "/") as r:
        page = r.read().decode()
        assert r.headers["Content-Type"].startswith("text/html")
        assert "default-src 'none'" in r.headers["Content-Security-Policy"]
    assert "Release a document" in page and "DOC-A" not in page and "innerHTML" not in page


def test_whoami_and_lists_follow_the_token(site):
    _, url, _, tok = site
    assert call(url, "/whoami", ADMIN)[1] == {"kind": "admin"}
    assert call(url, "/whoami", tok["Sam"])[1] == {"kind": "soc"}
    assert call(url, "/whoami", tok["Alice"])[1] == {"kind": "person"}
    assert call(url, "/whoami", "wrong")[0] == 401
    assert call(url, "/documents", ADMIN)[1] == [{"doc_id": "DOC-A", "title": "Q4 budget", "roles": ["finance"],
                                                      "shared": [{"kind": "role", "who": "finance", "name": "finance", "ends": None, "ended": False, "look_only": False}]}]
    assert [a["name"] for a in call(url, "/accounts", ADMIN)[1]] == ["Alice", "Bob", "Sam"]
    for path in ("/accounts", "/documents"):
        assert call(url, path, tok["Sam"])[0] == call(url, path, tok["Alice"])[0] == 401


def test_uploaded_receipt_is_checked_line_by_line(site):
    c, url, ids, _ = site
    receipt = call(url, "/releases", ADMIN, "POST",
                   {"doc_id": "DOC-A", "account_id": ids["Alice"], "session_id": "s"})[1]["receipt"]

    def verdict(r):
        return [x["ok"] for x in call(url, "/verify", "", "POST", {"receipt": r})[1]["checks"]]
    assert verdict(receipt) == [True, True, False, False]   # nobody has cosigned yet, and Alice did not sign for it
    c.add_witness(W1.alg, W1.public_key(), "w1")
    cosign_remote(url, Witness(W1, LOGK.public_key()), lambda m, p, b: call(url, p, ADMIN, m, b)[1])
    assert verdict(receipt) == [True, True, True, False]
    assert verdict({**receipt, "document_id": "DOC-B"}) == [False, False, False, False]
    assert verdict({**receipt, "log_index": 0}) == [False, False, False, False]
    assert verdict({**receipt, "log_index": 10**6}) == [False, False, False, False]
    for bad in ({}, {"receipt": "x"}, {"receipt": {"alg": 1}}, {"receipt": {**receipt, "key_id": None}},
                {"receipt": {**receipt, "log_index": -1}}):
        assert call(url, "/verify", "", "POST", bad)[0] == 400


def test_reported_copy_is_matched_logged_and_not_blamed_on_the_reporter(site):
    c, url, ids, tok = site
    copy = synthetic_doc(1)[200:1500]
    body = {"content_b64": base64.b64encode(copy.encode()).decode(), "source": "forum post"}
    assert call(url, "/findings/reported", tok["Bob"], "POST", body) == (200, {"matches": 1})   # no document name
    assert call(url, "/findings/reported", ADMIN, "POST",
                {"text": synthetic_doc(9), "source": "x"})[1] == {"matches": 0, "doc_ids": []}
    alerts = [a for a in call(url, "/soc/alerts", tok["Sam"])[1] if a["kind"] == "finding.reported"]
    assert len(alerts) == 1 and alerts[0]["account_id"] is None and alerts[0]["doc_id"] == "DOC-A"
    assert alerts[0]["detail"]["reported_by"] == ids["Bob"] and alerts[0]["detail"]["source"] == "forum post"
    assert [e["kind"] for e in c.timeline(ids["Bob"])][-1] == "report.received"
    stored = c.db.q("SELECT detail FROM events WHERE kind IN ('finding.reported', 'report.received')")
    assert all(copy[:40] not in d for (d,) in stored) and c.verify_log()
    assert call(url, "/findings/reported", "", "POST", body)[0] == 401


def test_soc_case_notes_are_added_in_order_and_logged(site):
    c, url, ids, tok = site
    assert call(url, "/files/DOC-A", tok["Bob"])[0] == 403
    alert = call(url, "/soc/alerts", tok["Sam"])[1][0]
    assert alert["status"] == "open" and alert["notes"] == []
    path = f"/soc/cases/{alert['log_index']}"
    for status, note in (("investigating", "asked Bob"), ("closed", "wrong link")):
        assert call(url, path, tok["Sam"], "POST", {"status": status, "note": note})[0] == 200
    alert = call(url, "/soc/alerts", tok["Sam"])[1][0]
    assert alert["status"] == "closed" and [n["note"] for n in alert["notes"]] == ["asked Bob", "wrong link"]
    assert [e["kind"] for e in c.timeline(ids["Sam"])].count("soc.case") == 2 and c.verify_log()


def test_case_notes_need_a_real_alert_a_known_status_and_a_soc_token(site):
    _, url, _, tok = site
    call(url, "/files/DOC-A", tok["Bob"])
    at = call(url, "/soc/alerts", tok["Sam"])[1][0]["log_index"]
    assert call(url, f"/soc/cases/{at}", tok["Sam"], "POST", {"status": "guilty"})[0] == 400
    assert call(url, "/soc/cases/0", tok["Sam"], "POST", {"status": "open"})[0] == 400      # not an alert
    assert call(url, "/soc/cases/999", tok["Sam"], "POST", {"status": "open"})[0] == 400
    for t in (tok["Alice"], ADMIN):
        assert call(url, f"/soc/cases/{at}", t, "POST", {"status": "open"})[0] == 403


def test_reports_and_case_notes_survive_a_restart(dbpath):  # noqa: F811
    c = open_central(dbpath)
    sam = c.create_account("Sam", "soc")
    c.register_document("DOC-A", "t", synthetic_doc(1))
    assert c.reported_copy(None, synthetic_doc(1).encode(), "mail") == (["DOC-A"], "")
    at = c.soc_alerts(sam)[0]["log_index"]
    c.soc_case(sam, at, "closed", "done")
    assert open_central(dbpath).soc_alerts(sam)[0]["status"] == "closed"
    with pytest.raises(CentralError):
        c.soc_case(sam, at, "deleted", "")


def test_start_keeps_its_keys_and_serves_only_this_machine(tmp_path, monkeypatch, capsys):
    """`leaktrace start` twice on one folder: same admin token, same log."""
    import leaktrace.central as central
    seen = []

    class Stops:
        server_address = ("127.0.0.1", 1)

        def serve_forever(self):
            raise KeyboardInterrupt

    def fake(c, token, host, port, k):
        assert host == "127.0.0.1"
        if not seen:
            c.create_account("Alice")
        seen.append((token, c.log.root()))
        c.db.conn.close()
        return Stops()
    monkeypatch.setattr(central, "make_server", fake)
    for _ in range(2):
        assert main(["start", "--home", str(tmp_path / "lt"), "--no-browser", "--no-devices"]) == 0
    assert seen[0] == seen[1] and len(seen[0][0]) == 64
    assert seen[0][0] in capsys.readouterr().out


def test_launcher_runs_the_other_entry_points(tmp_path):
    (tmp_path / "a.py").write_text("import hashlib\nhashlib.md5(b'x')\n")
    assert main(["ecdat", str(tmp_path), "-o", str(tmp_path / "cbom.json")]) == 0
    assert json.loads((tmp_path / "cbom.json").read_text())["components"][0]["name"] == "MD5"
