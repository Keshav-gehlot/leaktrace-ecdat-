"""What a device notes about its server, and what it does when the server no longer fits (watch.py)."""
import json

import pytest
from test_central import DIST, LOGK, POLICY
from test_fetch import TEXT, net  # noqa: F401  (the fixture)

from leaktrace import network, watch
from leaktrace.central import Central
from leaktrace.device import Refused
from leaktrace.pqcore import MLDSASigner
from leaktrace.wire import sth_from
from leaktrace.witness import verify_tree_head

pytestmark = pytest.mark.skipif(not network.supported(), reason="the device listener needs Python 3.13")
DOC = "PLAN / 1"


def answers(app, **other):
    """The app asks the real server, but some answers are replaced: what a dishonest server could send."""
    real = app.call

    def call(method, path, body=None, timeout=20, into=None):
        got = real(method, path, body, timeout, into)
        for name, change in other.items():
            if path.split("?")[0] == "/" + name.replace("_", "/"):
                got = change(got)
        return got
    app.call = call


def test_the_log_is_followed_and_every_receipt_is_looked_up_once(net):
    app = net.app["Asha"]
    assert app.watch() == "" and watch.state(app.home)["receipts"] == []
    _, first = app.open_document(DOC)
    [r] = watch.state(app.home)["receipts"]
    assert (r["number"], r["doc_id"], r["in_log"]) == (first, DOC, False)         # noted, not checked yet
    assert app.watch() == "" and watch.state(app.home)["receipts"][0]["in_log"] is True
    asked = []
    answers(app, log_proof=lambda got: asked.append(1) or got)
    _, second = app.open_document(DOC)
    net.create_account("Somebody", "hr")
    assert app.watch() == "" == app.watch()
    s = watch.state(app.home)
    assert [x["number"] for x in s["receipts"]] == [second, first] and all(x["in_log"] for x in s["receipts"]) and len(asked) == 1
    assert s["entries"] == net.log.size and s["at"]


def test_the_background_check_looks_too_and_says_so(net, tmp_path):
    app = net.app["Asha"]
    (tmp_path / "folder").mkdir()
    s = app.check([tmp_path / "folder"], power=lambda: False, sleep=lambda x: None)
    assert s["state"] == "running" and s["log"] == "" and watch.state(app.home)["entries"]
    answers(app, trust=lambda got: got | {"log": {"alg": "ml-dsa-87", "public_key": "00"}})
    s = app.check([tmp_path / "folder"], power=lambda: False, sleep=lambda x: None)
    assert s["state"] == "running" and "other signing keys" in s["log"]            # the checks of the folders go on


@pytest.mark.parametrize("which", ["distributor", "log"])
def test_a_server_with_another_key_opens_nothing(net, which):
    app = net.app["Asha"]
    app.open_document(DOC)
    new = MLDSASigner()
    answers(app, trust=lambda got: got | {which: {"alg": new.alg, "public_key": new.public_key().hex()}})
    logged = net.log.size
    with pytest.raises(watch.Trouble, match="other signing keys"):
        app.open_document(DOC)
    with pytest.raises(watch.Trouble):
        app.page(DOC, "s", 1, 600)
    assert net.log.size == logged                                                   # nothing was signed for
    seen = json.loads((app.home / "server.json").read_text())["trouble"]["evidence"]
    assert seen["keys_shown"][which]["public_key"] == new.public_key().hex() != seen["keys_noted"][which]["public_key"]


def test_a_key_the_person_did_not_note_cannot_sign_a_receipt(net):
    """Before, the app believed whatever key the server showed at that moment, so it could have signed with any."""
    app, other = net.app["Asha"], MLDSASigner()
    app.watch()
    net.distributor = other
    with pytest.raises(ValueError):
        app.open_document(DOC)


def other_log(tmp_path, entries: int):
    """A second log with the same keys: what a server could show if it kept two."""
    c = Central(tmp_path / "other.db", distributor=DIST, log_signer=LOGK, master_key=bytes(32))
    c.set_policy(POLICY)
    while c.log.size < entries:
        c.create_account(f"P{c.log.size}", "hr")
    return c


def swap(app, c):
    """From now on the device is answered from the other log."""
    from leaktrace.wire import sth_json
    real = app.call

    def call(method, path, body=None, timeout=20, into=None):
        if path == "/log/head":
            return {"sth": sth_json(c.head()), "cosignatures": []}
        args = {k: int(v) for k, _, v in (x.partition("=") for x in path.partition("?")[2].split("&")) if v.isdigit()}
        if path.startswith("/log/consistency"):
            return {"proof": [p.hex() for p in c.log.consistency_proof(args["first"], args["second"])]}
        if path.startswith("/log/proof"):
            return {"proof": [p.hex() for p in c.log.inclusion_proof(args["index"], args["size"])]}
        return real(method, path, body, timeout, into)
    app.call = call


@pytest.mark.parametrize("more, says", [(-2, "entries are missing"), (0, "not a continuation"), (5, "not a continuation")])
def test_another_log_is_noticed_and_leaves_evidence(net, tmp_path, more, says):
    app = net.app["Asha"]
    app.watch()
    swap(app, other_log(tmp_path, net.log.size + more))
    assert says in app.watch()
    seen = json.loads((app.home / "server.json").read_text())["trouble"]["evidence"]
    old, new = sth_from(seen["state_noted"]), sth_from(seen["state_shown"])
    assert all(verify_tree_head(s, LOGK.public_key()) for s in (old, new)) and old.root != new.root     # both signed by the server itself
    app.call = type(app).call.__get__(app)                                          # the right log again
    assert says in app.watch()                                                      # does not go away by itself
    with pytest.raises(watch.Trouble):
        app.open_document(DOC)


def test_a_receipt_that_is_not_in_the_log_is_noticed(net):
    app = net.app["Asha"]
    app.open_document(DOC)
    [(path, r)] = watch.receipts(app.home)
    path.write_text(json.dumps(r | {"session_id": "another"}))                      # as if the server had handed out one it did not log
    assert "is not in the server's log" in app.watch()


def test_a_receipt_beyond_the_end_of_the_log_is_noticed(net):
    app = net.app["Asha"]
    app.open_document(DOC)
    [(path, r)] = watch.receipts(app.home)
    path.write_text(json.dumps(r | {"log_index": net.log.size + 50}))
    assert "is not in the server's log" in app.watch()


def test_a_state_that_the_noted_key_did_not_sign_is_refused(net):
    app = net.app["Asha"]
    app.watch()
    answers(app, log_head=lambda got: {"sth": got["sth"] | {"timestamp": got["sth"]["timestamp"] + 1}})
    assert "not signed with the key" in app.watch()


def test_after_it_was_explained_the_device_starts_anew_and_keeps_the_old_receipts(net, tmp_path):
    app = net.app["Asha"]
    app.open_document(DOC)
    app.watch()
    swap(app, other_log(tmp_path, 3))
    assert "entries are missing" in app.watch()
    old = watch.settle(app.home)
    assert json.loads((old / "server.json").read_text())["trouble"]["evidence"]["state_shown"]
    assert app.watch() == ""
    s = watch.state(app.home)
    assert s["trouble"] == "" and [r["in_log"] for r in s["receipts"]] == [None]


def test_a_damaged_note_is_not_replaced_in_silence(net):
    app = net.app["Asha"]
    app.watch()
    (app.home / "server.json").write_text("{")
    assert "damaged" in app.watch() and "damaged" in watch.state(app.home)["trouble"]
    with pytest.raises(watch.Trouble):
        app.open_document(DOC)


def test_pages_that_were_looked_at_and_mail_files_leave_receipts_too(net, tmp_path):
    ben, plan = net.app["Ben"], tmp_path / "plan.txt"
    plan.write_text(TEXT)
    to = next(p["address"] for p in ben.people() if p["name"] == "Ben")
    net.app["Asha"].send_mail([to], "The plan", "", [("plan.txt", plan)])
    assert ben.mail_file(ben.mail()["messages"][0]["id"], 0) == ("plan.txt", TEXT.encode())
    [r] = watch.state(ben.home)["receipts"]
    assert r["doc_id"] == DOC and ben.watch() == "" and watch.state(ben.home)["receipts"][0]["in_log"]
    got = ben.page(DOC, "one-session", 1, 600)
    r, _ = watch.state(ben.home)["receipts"]
    assert r["number"] == got["log_index"] and "receipt" not in got
    assert ben.watch() == "" and watch.state(ben.home)["receipts"][0]["in_log"]


def test_the_proof_route_answers_within_the_log_only(net):
    app = net.app["Asha"]
    size = net.log.size
    assert app.call("GET", f"/log/proof?index=0&size={size}")["proof"]
    for bad in (f"index={size}&size={size}", f"index=0&size={size + 9}", "index=-1&size=2"):
        with pytest.raises(Refused):
            app.call("GET", "/log/proof?" + bad)


def test_documents_open_when_keys_go_out_only_after_the_witnesses_signed(net):
    from leaktrace import keyrequests
    keyrequests.set_only_way(net, True, 1)
    said = []
    content, index = net.app["Asha"].open_document(DOC, said.append)
    assert content == TEXT.encode() and "only after the witnesses signed" in said[0]
    assert net.app["Asha"].watch() == "" and watch.state(net.app["Asha"].home)["receipts"][0]["number"] == index
