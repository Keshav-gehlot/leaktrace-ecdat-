"""Opening documents and sealed mail in the desktop app, with keys that stay on the computer (fetch.py, device.py)."""
import base64
import io
import json
import shutil
import subprocess
import sys
import threading

import pytest
from test_central import ADMIN, DIST, LOGK, POLICY, W1, call
from test_leakwatch import synthetic_doc
from test_sealed import BOX

from leaktrace import device_app, fetch, network, sealed, sharing
from leaktrace.central import Central, CentralError, make_server, receipt_from
from leaktrace.device import Device, Refused
from leaktrace.receipts import verify_signature
from leaktrace.witness import Witness

pytestmark = pytest.mark.skipif(not network.supported(), reason="the device listener needs Python 3.13")
TEXT = synthetic_doc(3)


@pytest.fixture
def net(tmp_path, monkeypatch):
    """A server that allows sealing, one witness that signs whenever somebody waits, and Asha's and Ben's computers."""
    c = Central(tmp_path / "c.db", distributor=DIST, log_signer=LOGK, master_key=bytes(32))
    c.set_policy(POLICY | {"sealed": True})
    c.link_secret = b"s" * 32
    c.console, devices = make_server(c, ADMIN), make_server(c, None)
    network.use_tls(devices, c.link_secret)
    c.device_urls = [f"https://127.0.0.1:{devices.server_address[1]}"]
    c.url = f"http://127.0.0.1:{c.console.server_address[1]}"
    for s in (c.console, devices):
        threading.Thread(target=s.serve_forever, daemon=True).start()
    c.add_witness(W1.alg, W1.public_key(), "w1")
    w, state = Witness(W1, LOGK.public_key()), {}

    def witness(_=None):
        sth = c.head()
        size = w.latest.tree_size if w.latest else 0
        c.add_cosignature(sth.tree_size, w.cosign(sth, c.log.consistency_proof(size, sth.tree_size) if size else []))
        sealed.witness_turn(W1, BOX[W1], w, state, lambda s: None, lambda b: json.loads(json.dumps(sealed.route(c, False, "POST", ["witness"], lambda: b))))
    c.witness = witness
    monkeypatch.setattr(fetch, "pause", witness)
    c.who, c.app, c.token = {}, {}, {}
    for name in ("Asha", "Ben"):
        c.who[name] = c.create_account(name, "finance")
        got = call(c.url, "/devices", ADMIN, "POST", {"account_id": c.who[name], "label": "laptop"})[1]
        c.app[name], c.token[name] = Device(tmp_path / name), got["token"]
        c.app[name].agree(c.app[name].enrol(got["code"])["version"])
    c.register_document("PLAN / 1", "Plan", TEXT, roles=["finance"], filename="plan.txt")
    yield c
    for s in (c.console, devices):
        s.shutdown()
        s.server_close()


def released(c, who):
    return [e["detail"] for e in c.timeline(c.who[who]) if e["kind"] == "document.released"]


def test_the_app_signs_with_keys_of_its_own_and_keeps_the_receipt(net):
    app = net.app["Asha"]
    assert [d["doc_id"] for d in app.documents()] == ["PLAN / 1"] and not app.keys.exists()
    content, index = app.open_document("PLAN / 1")
    assert content == TEXT.encode()
    r = receipt_from(json.loads((app.home / "receipts" / f"{index}.json").read_text()))
    assert r.log_index == index and r.ack and verify_signature(r, DIST.public_key())
    [(key,)] = net.db.q("SELECT key_id FROM recipient_keys WHERE account_id=?", (net.who["Asha"],))
    assert r.ack.key_id.hex() == key
    app.open_document("PLAN / 1")                                               # the same keys again, another receipt
    assert len(net.db.q("SELECT 1 FROM recipient_keys")) == 1 and len(list((app.home / "receipts").iterdir())) == 2


def test_a_sealed_document_opens_in_the_app_once_a_witness_helps(net):
    net.witness()
    known = {k: (w["alg"], bytes.fromhex(w["public_key"])) for k, w in ((W["key_id"], W) for W in net.trust()["witnesses"])}
    parts = sealed.seal("SEAL", b"for few eyes", sealed.witnesses(net)["witnesses"], known)
    sealed.add(net, {"doc_id": "SEAL", "title": "Sealed", "roles": ["finance"], "filename": "s.txt", "prints": []} | parts)
    said = []
    assert net.app["Ben"].open_document("SEAL", said.append)[0] == b"for few eyes"
    assert "Waiting for a witness" in said[0]
    assert next(d for d in net.app["Ben"].documents() if d["doc_id"] == "SEAL")["sealed"]


@pytest.mark.parametrize("change", ["another session", "another document", "content"])
def test_an_answer_that_is_not_what_was_signed_for_opens_nothing(net, change):
    app = net.app["Asha"]
    app.make_keys()
    first = {}

    def http(method, path, body):
        got = app.call(method, path, body)
        if path.startswith("/files/"):
            if change == "another session":
                got = first.setdefault("got", got)                              # an old answer again
            elif change == "another document":
                got["receipt"]["document_id"] = "OTHER"
            else:
                data = base64.b64decode(got["sealed"]["content_b64"])
                got["sealed"]["content_b64"] = base64.b64encode(data[:-1] + bytes([data[-1] ^ 1])).decode()
        return got
    if change == "another session":
        assert fetch.open_document(http, app.keys, "PLAN / 1")[1] == TEXT.encode()
    with pytest.raises(fetch.Refusal):
        fetch.open_document(http, app.keys, "PLAN / 1")


def test_the_app_needs_nothing_of_the_server_s_program(net, tmp_path):
    """The installed app is packed without the server's pages, so loading central.py there would fail."""
    todo = """
import sys
from pathlib import Path
for name in ("central", "mail", "handin", "webwatch", "keyrequests", "workspaces"):
    sys.modules["leaktrace." + name] = None          # as if the server's program were not there
from leaktrace import fetch, personal, sealed        # personal and sealed documents too
from leaktrace.device import Device
app = Device(Path(sys.argv[1]))
print(app.open_document("PLAN / 1")[0])
to = next(p["address"] for p in app.people() if p["name"] == "Asha")
print(app.read_mail(app.send_mail([to], "To myself", "sealed words", [], seal=True))["text"])
"""
    shutil.copytree(net.app["Asha"].home, tmp_path / "copy")
    r = subprocess.run([sys.executable, "-c", todo, str(tmp_path / "copy")], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0 and "sealed words" in r.stdout, r.stdout + r.stderr


def test_a_page_to_look_at_comes_in_the_width_asked_for(net):
    pytest.importorskip("pypdfium2")
    from PIL import Image
    net.register_document("LOOK", "Look", TEXT)
    sharing.share(net, "LOOK", "person", net.who["Ben"], look_only=True)
    app = net.app["Ben"]
    got = app.page("LOOK", "s1", 1, 700)
    assert Image.open(io.BytesIO(base64.b64decode(got["png_b64"]))).width == 700 and got["pages"] >= 1
    assert [r["session_id"] for r in released(net, "Ben")] == ["view:s1"]
    with pytest.raises(Refused, match="look at"):
        app.open_document("LOOK")
    with pytest.raises(Refused):
        net.app["Asha"].page("LOOK", "s1", 1, 700)
    assert not device_app.hide_from_screenshots(None) or device_app.os.name == "nt"     # no promise where there is no such switch


def test_a_device_gets_no_more_than_its_person_and_no_other_rights(net):
    t = net.token["Asha"]
    for method, path, body in (("GET", "/files/PLAN%20%2F%201", None), ("GET", "/personal", None), ("POST", "/personal/PLAN", {"keep": []}),
                               ("GET", "/connections", None), ("GET", "/soc/alerts", None), ("GET", "/accounts", None), ("GET", "/forensics/audit", None)):
        assert call(net.url, path, t, method, body)[0] in (401, 403), path
    assert call(net.url, "/key-requests/policy", t, "POST", {"only_way": True})[0] == 404
    assert call(net.url, "/key-requests", t)[1]["requests"] == []
    net.register_document("OTHER", "Not for finance", synthetic_doc(9), roles=["board"])
    assert [d["doc_id"] for d in net.app["Asha"].documents()] == ["PLAN / 1"]
    with pytest.raises(Refused):
        net.app["Asha"].open_document("OTHER")
    call(net.url, "/notice/answer", t, "POST", {"version": "", "answer": "withdrawn"})
    assert call(net.url, "/files", t)[0] == 403                                 # nothing without the person's agreement


def test_sealed_mail_from_app_to_app(net, tmp_path):
    asha, ben = net.app["Asha"], net.app["Ben"]
    assert asha.mail_forms() == (True, False)
    note = tmp_path / "note.txt"
    note.write_text("the file")
    with pytest.raises(ValueError, match="Ben has no keys yet"):
        asha.send_mail(["ben"], "Terms", "Only for you", [("note.txt", note)], seal=True)
    before = asha.send_mail(["ben"], "Hello", "readable", [])
    ben.make_keys()
    n = asha.send_mail(["ben"], "Terms", "Only for you", [("note.txt", note)], seal=True)
    assert "Only for you" not in json.dumps(ben.call("GET", f"/mail/{n}"))
    m = ben.read_mail(n)
    assert (m["subject"], m["text"], base64.b64decode(m["files"][0]["content_b64"])) == ("Terms", "Only for you", b"the file")
    assert asha.read_mail(n)["text"] == "Only for you" and ben.read_mail(before)["text"] == "readable"
    # sealed to other keys than this computer has: said, not crashed
    other = Device(tmp_path / "second laptop")
    got = call(net.url, "/devices", ADMIN, "POST", {"account_id": net.who["Ben"], "label": "second"})[1]
    other.agree(other.enrol(got["code"])["version"])
    assert other.read_mail(n)["sealed"]                                         # no keys here yet: the server's own words
    other.make_keys()
    assert "cannot open it" in other.read_mail(n)["text"]


def test_a_new_key_of_somebody_known_is_not_used_quietly(net, tmp_path):
    asha, ben = net.app["Asha"], net.app["Ben"]
    ben.make_keys()
    asha.send_mail(["ben"], "One", "text", [], seal=True)
    fetch.enrol(ben._slow, tmp_path / "somebody else's keys")
    with pytest.raises(fetch.Refusal, match="has a new key"):
        asha.send_mail(["ben"], "Two", "text", [], seal=True)
    assert len(net.db.q("SELECT 1 FROM mails")) == 1
    new = json.loads((asha.keys / "new-key.json").read_text())["key"]
    for wrong in ("", "00" * 48, new[:20]):
        with pytest.raises(fetch.Refusal, match="no such key"):
            asha.accept_key(wrong)
    asha.accept_key(new)
    asha.send_mail(["ben"], "Two", "text", [], seal=True)
    assert len(net.db.q("SELECT 1 FROM mails")) == 2
    with pytest.raises(fetch.Refusal, match="no such key"):
        asha.accept_key(new)


# --- only sealed ---
def test_a_server_that_takes_sealed_things_only(net):
    with pytest.raises(ValueError, match="when sealing is allowed"):
        net.set_policy(POLICY | {"sealed_only": True})
    old = net.policy()
    net.set_policy(POLICY | {"sealed": True, "sealed_only": True})
    assert "sealed form only" in json.dumps(net.notice(net.who["Asha"], None)) and not old.get("sealed_only")
    with pytest.raises(CentralError, match="sealed documents only"):
        net.register_document("OPEN", "Open", TEXT, content=TEXT.encode())
    with pytest.raises(CentralError, match="sealed documents only"):
        net.register_document("OPEN", "Open", TEXT)
    asha, ben = net.app["Asha"], net.app["Ben"]
    for app in (asha, ben):
        app.agree(app.notice()["version"])                                      # it is a new notice
        app.make_keys()
    assert asha.mail_forms() == (True, True)
    with pytest.raises(Refused, match="sealed messages only"):
        asha.send_mail(["ben"], "Hello", "readable", [])
    assert asha.send_mail(["ben"], "Hello", "shut", [], seal=True)
    assert asha.open_document("PLAN / 1")[0] == TEXT.encode()                   # what was there before stays


# --- the same person's keys on another device ---
PHRASE = "a long enough phrase"


def second(net, tmp_path, name="Asha"):
    """Another device of the same person."""
    got = call(net.url, "/devices", ADMIN, "POST", {"account_id": net.who[name], "label": "second"})[1]
    app = Device(tmp_path / f"{name}-second")
    app.agree(app.enrol(got["code"])["version"])
    return app


def sealed_for(net, who):
    to = next(p["address"] for p in net.app["Ben"].people() if p["name"] == who)
    return net.app["Ben"].send_mail([to], "Before", "sealed words", [], seal=True)


def test_a_backup_brings_the_keys_to_a_new_device(net, tmp_path):
    first = net.app["Asha"]
    first.make_keys()
    mail = sealed_for(net, "Asha")
    new = second(net, tmp_path)
    assert new.read_mail(mail)["text"] != "sealed words"                        # these keys are not here yet
    name, content = first.back_up_keys(PHRASE)
    assert name.startswith("leaktrace-keys-") and not any((first.keys / f"{n}.seed").read_bytes().hex() in content for n in fetch.SEEDS)
    assert "signs with them" in new.bring_keys(content, PHRASE)
    assert new.read_mail(mail)["text"] == "sealed words"
    assert new.open_document("PLAN / 1")[0] == TEXT.encode()
    assert len(net.db.q("SELECT 1 FROM recipient_keys WHERE account_id=?", (net.who["Asha"],))) == 1     # still one pair


def test_a_device_with_keys_keeps_them_and_also_opens_for_the_others(net, tmp_path):
    first, new = net.app["Asha"], second(net, tmp_path)
    first.make_keys()
    old = sealed_for(net, "Asha")
    new.make_keys()
    own = fetch.my_keys(new.keys)[0].public_key()
    assert "goes on signing with its own" in new.bring_keys(first.back_up_keys(PHRASE)[1], PHRASE)
    assert new.read_mail(old)["text"] == "sealed words"
    assert fetch.my_keys(new.keys)[0].public_key() == own
    with pytest.raises(fetch.Refusal, match="already"):
        new.bring_keys(first.back_up_keys(PHRASE)[1], PHRASE)


def test_somebody_else_s_keys_are_not_taken(net, tmp_path):
    net.app["Ben"].make_keys()
    kept, asha = net.app["Ben"].back_up_keys(PHRASE)[1], net.app["Asha"]
    with pytest.raises(Refused, match="already enrolled"):
        asha.bring_keys(kept, PHRASE)
    assert not asha.keys.exists()


@pytest.mark.parametrize("change, says", [
    (lambda b: b, "passphrase is not right"), (lambda b: b | {"key_id": "00" * 48}, "passphrase is not right"), (lambda b: b | {"rounds": 1000}, "not a backup"),
    (lambda b: b | {"rounds": 10**9}, "not a backup"), (lambda b: b | {"version": 9}, "not a backup"), (lambda b: b | {"salt": "x"}, "not a backup"), (lambda b: [], "not a backup")])
def test_a_file_that_is_no_backup_or_a_wrong_passphrase_brings_nothing(net, tmp_path, change, says):
    net.app["Asha"].make_keys()
    kept, new = json.loads(net.app["Asha"].back_up_keys(PHRASE)[1]), second(net, tmp_path)
    with pytest.raises(fetch.Refusal, match=says):
        new.bring_keys(json.dumps(change(kept)), "not the right one at all")
    assert not new.keys.exists()
    with pytest.raises(fetch.Refusal, match="not a backup"):
        new.bring_keys(b"\x00\x01", PHRASE)


def test_a_short_passphrase_makes_no_backup(net):
    with pytest.raises(fetch.Refusal, match="12 characters"):
        net.app["Asha"].back_up_keys("short")
