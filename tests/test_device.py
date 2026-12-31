"""The app core that the desktop and Android apps share (device.py), over the real network listener (network.py)."""
import base64
import json
import socket
import ssl
import subprocess
import sys
import threading
import time

from pathlib import Path

import pytest

from leaktrace import network
from leaktrace.central import Central, make_server
from leaktrace.device import Device, Refused, default_roots, read_code, request

from test_central import ADMIN, DIST, LOGK, POLICY, call
from test_leakwatch import synthetic_doc

pytestmark = pytest.mark.skipif(not network.supported(), reason="the device listener needs Python 3.13")
FAST = {"power": lambda: False, "sleep": lambda s: None}


@pytest.fixture
def net(tmp_path):
    """Console listener, device listener, Alice's enrolment code and a Downloads folder with one copy in it."""
    c = Central(tmp_path / "c.db", distributor=DIST, log_signer=LOGK, master_key=bytes(32))
    c.set_policy(POLICY)
    c.link_secret = b"s" * 32
    console, devices = make_server(c, ADMIN), make_server(c, None)
    network.use_tls(devices, c.link_secret)
    c.device_urls = [f"https://127.0.0.1:{devices.server_address[1]}"]
    for s in (console, devices):
        threading.Thread(target=s.serve_forever, daemon=True).start()
    alice = c.create_account("Alice")
    c.register_document("DOC-A", "Q4", synthetic_doc(1))
    code = call(f"http://127.0.0.1:{console.server_address[1]}", "/devices", ADMIN, "POST",
                {"account_id": alice, "label": "laptop"})[1]["code"]
    down = tmp_path / "Downloads"
    down.mkdir()
    (down / "copy.txt").write_text(synthetic_doc(1))
    (down / "own.txt").write_text(synthetic_doc(50))
    yield c, alice, code, Device(tmp_path / "app"), down
    for s in (console, devices):
        s.shutdown()
        s.server_close()


def found(c, alice):
    return [e["detail"] for e in c.timeline(alice) if e["kind"] == "finding.device"]


def test_nothing_is_checked_until_the_notice_is_agreed_to(net):
    c, alice, code, app, down = net
    n = app.enrol(code)
    assert n["version"] and not app.agreed
    assert app.check([down], **FAST)["state"] == "stopped" and found(c, alice) == []
    app.agree(n["version"])
    assert app.check([down], **FAST)["last"]["findings"] == 1
    [f] = found(c, alice)
    assert f["path"] == "Downloads/copy.txt" and str(down.parent) not in json.dumps(f)      # no user folder
    assert "own.txt" not in json.dumps([e for e in c.timeline(alice)])                      # other files are not reported


def test_a_person_hands_in_what_they_came_across(net, tmp_path):
    c, alice, code, app, down = net
    version = app.enrol(code)["version"]
    with pytest.raises(Refused):
        app.hand_in(synthetic_doc(1), [], "a chat")                        # nothing before the notice is agreed to
    app.agree(version)
    with pytest.raises(ValueError):
        app.hand_in("  ", [], "a chat")
    assert "matches a protected document" in app.hand_in(synthetic_doc(1), [], "a group chat")
    assert "no copy" in app.hand_in("", [("own.txt", down / "own.txt")], "")
    broken = tmp_path / "broken.pdf"
    broken.write_bytes(b"%PDF-1.7 nothing behind it")
    said = app.hand_in("", [("broken.pdf", broken)], "")
    assert said.startswith("broken.pdf could not be checked") and "no copy" not in said     # unread is not clean
    seen = [(kind, json.loads(d), who) for kind, d, who in c.db.q(
        "SELECT kind, detail, account_id FROM events WHERE kind IN ('report.received','finding.reported') ORDER BY idx")]
    [(_, f, about)] = [x for x in seen if x[0] == "finding.reported"]
    assert about is None and f["reported_by"] == alice and f["source"] == "a group chat"    # a lead about nobody yet
    assert [who for kind, _, who in seen if kind == "report.received"] == [alice] * 3
    assert "own.txt" not in json.dumps([d for _, d, _ in seen])


def test_a_restart_reads_nothing_twice_and_a_new_document_is_picked_up(net):
    c, alice, code, app, down = net
    app.agree(app.enrol(code)["version"])
    app.check([down], **FAST)
    again = Device(app.home)
    assert again.check([down], **FAST)["last"]["read"] == 0
    c.register_document("DOC-B", "own", synthetic_doc(50))
    s = again.check([down], **FAST)
    assert s["last"]["read"] == 2 and s["found"] == 2                    # the copy already reported is not counted again
    assert [f["path"] for f in found(c, alice)] == ["Downloads/copy.txt", "Downloads/own.txt"]        # no doubles
    assert "copy.txt" not in (app.home / "checked.json").read_text()


def test_a_device_switched_off_during_a_check_reports_nothing_twice_and_misses_nothing(net):
    c, alice, code, app, down = net
    app.agree(app.enrol(code)["version"])
    (down / "zz.txt").write_text("Fwd: " + synthetic_doc(1))

    class Off(BaseException):
        pass

    def off(seconds):
        if found(c, alice):
            raise Off
    with pytest.raises(Off):
        app.check([down], power=lambda: False, sleep=off)
    assert len(found(c, alice)) == 1
    with (app.home / "queue.jsonl").open("a") as f:
        f.write('{"doc_id": "DOC-A", "sha')                              # and half a line in the queue
    assert Device(app.home).check([down], **FAST)["state"] == "running"
    assert sorted(f["path"] for f in found(c, alice)) == ["Downloads/copy.txt", "Downloads/zz.txt"]
    assert not (app.home / "queue.jsonl").exists()


def test_the_app_never_says_running_when_no_folder_can_be_read(net):
    _, _, code, app, down = net
    app.agree(app.enrol(code)["version"])
    assert app.check([], **FAST)["state"] == app.check([down / "gone"], **FAST)["state"] == "no folder can be read"
    assert app.check([down], **FAST)["state"] == "running"


def test_withdrawing_stops_everything_at_once_even_offline(net):
    c, alice, code, app, down = net
    app.agree(app.enrol(code)["version"])
    good = app.cfg["urls"]
    app._save(urls=["https://127.0.0.1:9"])
    (down / "new.txt").write_text("Fwd: " + synthetic_doc(1))
    assert app.check([down], **FAST)["state"] == "offline"
    assert app.stop() is False                                            # the server could not be told yet
    assert not app.agreed and not (app.home / "queue.jsonl").exists() and not (app.home / "checked.json").exists()
    app._save(urls=good)
    assert app.check([down], **FAST)["state"] == "stopped"                # tells the server, checks nothing
    assert app.cfg["unsent"] == "" and found(c, alice) == []
    assert [e["detail"]["answer"] for e in c.timeline(alice) if e["kind"] == "notice.answered"] == ["agreed", "withdrawn"]
    assert json.loads(app.my_data()[1])["name"] == "Alice"                               # rights still work
    app.ask("erase")
    assert c.privacy_requests()[0]["kind"] == "erase"


def test_a_finding_the_server_did_not_take_is_sent_again_soon(net, monkeypatch):
    c, alice, code, app, down = net
    app.agree(app.enrol(code)["version"])
    (down / "copy.txt").write_text(synthetic_doc(1))
    real = Device.call

    def restarting(self, method, path, *a, **k):
        if path == "/findings":
            raise ConnectionRefusedError("the server is starting again")
        return real(self, method, path, *a, **k)
    monkeypatch.setattr(Device, "call", restarting)
    out = app.check([down], **FAST)
    assert out["state"] == "offline" and "not be sent" in out["why"] and found(c, alice) == []     # "offline": the background process asks again after a minute
    monkeypatch.setattr(Device, "call", real)
    assert app.check([down], **FAST)["state"] == "running" and len(found(c, alice)) == 1


def test_withdrawing_in_the_middle_of_a_cycle_ends_it(net):
    c, alice, code, app, down = net
    for i in range(5):
        (down / f"c{i}.txt").write_text(synthetic_doc(1) + str(i))
    app.agree(app.enrol(code)["version"])
    out = app.check([down], power=lambda: False, sleep=lambda s: Device(app.home).stop())
    assert out["state"] == "stopped" and len(found(c, alice)) <= 1
    assert not (app.home / "checked.json").exists()


def test_a_changed_notice_is_shown_again_before_the_next_check(net):
    c, alice, code, app, down = net
    app.agree(app.enrol(code)["version"])
    c.set_policy(POLICY | {"keep_days": 700})
    assert app.check([down], **FAST)["state"] == "notice changed" and found(c, alice) == []
    assert app.check([down], **FAST)["state"] == "stopped"
    app.agree(app.notice()["version"])
    assert app.check([down], **FAST)["state"] == "running" and len(found(c, alice)) == 1


def test_a_removed_device_stops(net):
    c, _, code, app, down = net
    app.agree(app.enrol(code)["version"])
    c.revoke_device(1)
    assert app.check([down], **FAST)["state"] == "removed by the organisation" and not app.agreed


def test_the_device_listener_has_no_admin_and_no_console(net):
    c, _, code, _, _ = net
    e = read_code(code)
    for method, path in (("GET", "/accounts"), ("GET", "/devices"), ("GET", "/")):
        with pytest.raises(Refused) as no:
            request(c.device_urls[0], {**e, "token": ADMIN}, method, path)
        assert no.value.status in (401, 404)


def test_the_link_refuses_other_keys_plain_http_and_servers_with_a_certificate(net, tmp_path):
    c, _, code, _, _ = net
    e, url = read_code(code), c.device_urls[0]
    port = int(url.rsplit(":", 1)[1])
    for wrong in ({"key": "00" * 32}, {"id": "device-2"}, {"id": ""}):
        with pytest.raises(OSError):
            request(url, {**e, **wrong}, "GET", "/notice", timeout=5)
    with socket.create_connection(("127.0.0.1", port), 5) as s:
        s.sendall(b"GET /notice HTTP/1.0\r\n\r\n")
        try:
            answer = s.recv(100)
        except ConnectionResetError:
            answer = b""
        assert b"HTTP" not in answer
    # somebody else's server on the same network, with a certificate and no key: it must never see the token
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", tmp_path / "k", "-out",
                    tmp_path / "c", "-days", "2", "-subj", "/CN=127.0.0.1"], check=True, capture_output=True)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(tmp_path / "c", tmp_path / "k")
    got = []
    with socket.create_server(("127.0.0.1", 0)) as srv:
        def impostor():
            conn, _ = srv.accept()
            try:
                with ctx.wrap_socket(conn, server_side=True) as t:
                    got.append(t.recv(4096))
            except OSError:
                got.append(b"")
        t = threading.Thread(target=impostor)
        t.start()
        with pytest.raises(OSError):
            request(f"https://127.0.0.1:{srv.getsockname()[1]}", e, "GET", "/notice", timeout=5)
        t.join(5)
    assert got == [b""]


def test_a_silent_client_does_not_block_the_others(net):
    c, _, code, _, _ = net
    port = int(c.device_urls[0].rsplit(":", 1)[1])
    with socket.create_connection(("127.0.0.1", port)):                   # connects and says nothing
        assert request(c.device_urls[0], read_code(code), "GET", "/notice", timeout=5)["title"]


def test_codes_that_are_damaged_or_insecure_are_refused():
    def pack(**d):
        return base64.urlsafe_b64encode(json.dumps(d).encode()).decode()
    for bad in ("", "hello", pack(u=[], t="x"), pack(u=["http://192.168.1.4:1"], t="x"), pack(u=["https://a"], t=""),
                pack(u=["https://a"], t="x", i="d", k="abcd"), pack(u=["http://127.0.0.1:1"], t="x", i="d", k="00" * 32)):
        with pytest.raises(ValueError):
            read_code(bad)
    assert read_code("\n " + pack(u=["https://a.example/"], t="x")[:9] + "\n" + pack(u=["https://a.example/"], t="x")[9:])["urls"] == ["https://a.example"]


def test_app_files_are_owner_only_and_folders_that_are_missing_are_skipped(net):
    _, _, code, app, down = net
    app.enrol(code)
    if sys.platform != "win32":
        assert (app.home / "device.json").stat().st_mode & 0o077 == 0
    assert default_roots(down.parent) == [down]


def test_start_opens_both_listeners_and_the_code_works(tmp_path):
    """`leaktrace start` as people run it, in its own process."""
    p = subprocess.Popen([sys.executable, "-m", "leaktrace", "start", "--no-browser", "--home", str(tmp_path / "lt"), "--port", "0",
                          "--device-port", "0", "--address", "lt.example.org"], stdout=subprocess.PIPE, text=True)
    try:
        url, admin = [p.stdout.readline().split(": ", 1)[1].strip() for _ in range(2)]
        assert "https://lt.example.org:" in p.stdout.readline()
        url = url.rstrip("/")
        call(url, "/privacy/policy", admin, "POST", POLICY)
        a = call(url, "/accounts", admin, "POST", {"name": "Alice"})[1]["account_id"]
        code = call(url, "/devices", admin, "POST", {"account_id": a, "label": "phone"})[1]["code"]
        app = Device(tmp_path / "app")
        app.cfg = read_code(code)
        local = [u for u in app.cfg["urls"] if "127.0.0.1" in u]
        assert request(local[0], app.cfg, "GET", "/notice")["title"]
        assert call(url, "/devices", admin)[1][0]["last_seen"]
    finally:
        p.terminate()
        p.wait(10)


def test_the_background_process_never_undoes_a_withdrawal(net):
    """The window and the background process are two processes with their own copy of the settings."""
    _, _, code, window, _ = net
    window.agree(window.enrol(code)["version"])
    background = Device(window.home)
    assert background.agreed
    window.stop()
    background._save(unsent="")
    assert not background.agreed and not Device(window.home).agreed


def test_a_cycle_with_a_time_limit_is_continued_by_the_next(net):
    c, alice, code, app, down = net
    app.agree(app.enrol(code)["version"])
    assert app.check([down], limit=0, **FAST)["last"]["read"] == 0
    assert app.check([down], **FAST)["last"]["read"] == 2 and len(found(c, alice)) == 1


# --- desktop app: what surrounds the window (the window itself is driven in scripts/desktop_e2e.py) ---
def test_background_process_runs_once_and_ends_after_withdrawal(net, monkeypatch):
    import leaktrace.device_app as desk
    c, alice, code, app, down = net
    app.agree(app.enrol(code)["version"])
    monkeypatch.setattr(desk, "TICK", 0.01)
    monkeypatch.setattr(desk, "lowest_priority", lambda: None)
    monkeypatch.setattr(desk, "on_battery", lambda: True)
    monkeypatch.setattr(desk, "default_roots", lambda: [down])
    t = threading.Thread(target=desk.background, args=(app.home,))
    t.start()
    try:
        for _ in range(500):
            if app.status().get("state") == "waiting for mains power":
                break
            t.join(0.01)
        assert found(c, alice) == []                                      # on battery nothing is read
        assert desk.background(app.home) == 0                             # a second one leaves at once
        (app.home / "check-now").touch()                                  # the person asked: battery or not
        for _ in range(500):
            if found(c, alice):
                break
            t.join(0.01)
        assert len(found(c, alice)) == 1
    finally:
        Device(app.home).stop()
        t.join(10)
    assert not t.is_alive()


def test_a_server_that_was_away_for_a_moment_is_asked_again_soon(net, monkeypatch):
    import leaktrace.device_app as desk
    c, alice, code, app, down = net
    app.agree(app.enrol(code)["version"])
    monkeypatch.setattr(desk, "TICK", 0.01)
    monkeypatch.setattr(desk, "RETRY", 0.05)
    monkeypatch.setattr(desk, "lowest_priority", lambda: None)
    monkeypatch.setattr(desk, "on_battery", lambda: False)
    monkeypatch.setattr(desk, "default_roots", lambda: [down])
    asked, real = [], Device.check

    def check(self, *a, **k):
        asked.append(time.monotonic())
        return self.note(state="offline", why="") if len(asked) < 4 else real(self, *a, **k)
    monkeypatch.setattr(Device, "check", check)
    t = threading.Thread(target=desk.background, args=(app.home,))          # half an hour between two checks
    t.start()
    try:
        for _ in range(1000):
            if found(c, alice):
                break
            t.join(0.01)
        assert len(found(c, alice)) == 1 and len(asked) == 4
        assert asked[3] - asked[2] > asked[1] - asked[0]                    # less and less often
    finally:
        Device(app.home).stop()
        t.join(10)
    assert not t.is_alive()


def _built(desk, monkeypatch, tmp_path, app, down):
    """The background process as it runs in a built program, whose file the test can replace or remove."""
    exe, entries, started = tmp_path / "LeakTrace-Agent", [], []
    exe.write_bytes(b"version 1")
    monkeypatch.setattr(desk.sys, "frozen", True, raising=False)
    monkeypatch.setattr(desk.sys, "executable", str(exe))
    monkeypatch.setattr(desk, "TICK", 0.01)
    monkeypatch.setattr(desk.update, "GONE", 0.2)
    monkeypatch.setattr(desk, "lowest_priority", lambda: None)
    monkeypatch.setattr(desk, "default_roots", lambda: [down])
    monkeypatch.setattr(desk, "autostart", lambda on, cmd: entries.append(on))
    monkeypatch.setattr(desk, "launch", lambda *a: started.append(a))
    t = threading.Thread(target=desk.background, args=(app.home,), daemon=True)
    t.start()
    for _ in range(1000):
        if app.status().get("state"):
            break
        t.join(0.01)
    return exe, entries, started, t


def test_removing_the_program_is_a_withdrawal(net, monkeypatch, tmp_path):
    import leaktrace.device_app as desk
    c, alice, code, app, down = net
    app.agree(app.enrol(code)["version"])
    exe, entries, started, t = _built(desk, monkeypatch, tmp_path, app, down)
    exe.rename(tmp_path / "moved")
    time.sleep(0.05)
    (tmp_path / "moved").rename(exe)                                      # gone for a moment only: an update
    time.sleep(0.4)
    assert t.is_alive() and c.notice_ok(alice, 1)
    exe.unlink()
    t.join(20)
    assert not t.is_alive() and entries == [False] and started == []      # nothing starts it again
    assert not c.notice_ok(alice, 1) and not app.home.exists()            # the server knows, the token is gone


def test_an_updated_program_takes_over_in_the_background(net, monkeypatch, tmp_path):
    import leaktrace.device_app as desk
    c, alice, code, app, down = net
    app.agree(app.enrol(code)["version"])
    exe, entries, started, t = _built(desk, monkeypatch, tmp_path, app, down)
    (tmp_path / "new").write_bytes(b"version 2")
    (tmp_path / "new").replace(exe)
    t.join(20)
    assert not t.is_alive() and started == [("--background",)]
    assert c.notice_ok(alice, 1) and entries == []                        # an update is no withdrawal
    desk.only_one(app.home).close()                                       # and the way is free for the new one


def test_a_part_missing_during_an_update_does_not_end_the_checks(net, monkeypatch, tmp_path):
    """PyInstaller ends a program with SystemExit when it has to load a part of itself while its file is not there."""
    import leaktrace.device_app as desk
    c, alice, code, app, down = net
    app.agree(app.enrol(code)["version"])
    exe, real, hits = tmp_path / "LeakTrace-Agent", Device.check, []

    def new_version():
        (tmp_path / "new").write_bytes(b"version 2")
        (tmp_path / "new").replace(exe)

    def check(self, roots, *a, **k):
        if not (self.home / "break").exists():
            return real(self, roots, *a, **k)
        hits.append(1)
        if len(hits) == 1:                          # the file is there again at once: the same program goes on
            raise SystemExit("ERROR: the program appears to have been moved or deleted")
        exe.unlink()
        threading.Timer(0.05, new_version).start()
        raise SystemExit("ERROR: the program appears to have been moved or deleted")
    monkeypatch.setattr(Device, "check", check)
    exe, entries, started, t = _built(desk, monkeypatch, tmp_path, app, down)
    monkeypatch.setattr(desk.update, "GONE", 5)
    (app.home / "break").touch()
    for n in (1, 2):
        (app.home / "check-now").touch()
        for _ in range(500):
            if len(hits) == n:
                break
            time.sleep(0.01)
        assert len(hits) == n
        if n == 1:
            assert t.is_alive() and started == []
    t.join(20)
    assert not t.is_alive() and started == [("--background",)] and entries == []
    assert c.notice_ok(alice, 1)                                          # an update is no withdrawal


@pytest.mark.parametrize("damaged_first", [False, True])
def test_a_check_stops_when_the_program_is_replaced(net, monkeypatch, damaged_first):
    c, alice, code, app, down = net
    app.agree(app.enrol(code)["version"])
    from leaktrace import agent
    for i in range(4):
        (down / f"other-{i}.txt").write_text(f"file {i}")
    (down / "z-broken.pdf").write_bytes(b"%PDF-1.7 not a real one")
    read, real, walk = [], agent.text_of, agent.os.walk

    def text_of(data, *a):
        read.append(data)
        return real(data, *a)

    def in_order(*a, **k):                          # every file system has an order of its own
        for path, folders, names in walk(*a, **k):
            yield path, folders, sorted(names, key=lambda n: (n == "z-broken.pdf") != damaged_first)
    monkeypatch.setattr(agent, "text_of", text_of)
    monkeypatch.setattr(agent.os, "walk", in_order)
    asked = []
    monkeypatch.setattr(app, "watch", lambda: asked.append(1) or "")
    fast = {"power": lambda: False, "sleep": lambda s: None}
    stop = 1 if damaged_first else 2
    app.check([down], replaced=lambda: len(read) >= stop, **fast)
    assert len(read) == stop and not asked          # no further file, and nothing that would load more of the program
    app.check([down], **fast)                       # the new program goes on where the old one stopped
    # it reads the damaged file again: that may only have looked damaged, because a part of the old program was gone already
    total = len(list(down.iterdir())) + damaged_first
    assert asked and len(read) == total
    app.check([down], **fast)
    assert len(read) == total


def test_a_file_the_replaced_program_could_not_read_is_read_again(net, monkeypatch):
    c, alice, code, app, down = net
    app.agree(app.enrol(code)["version"])
    from leaktrace import agent
    (down / "one.txt").write_text("some text")
    for p in down.iterdir():
        if p.name != "one.txt":
            p.unlink()
    gone, real = [], agent.text_of

    def missing(data, *a):                          # a part of the program could not be loaded
        gone.append(1)
        raise agent.Unreadable("not now")
    fast = {"power": lambda: False, "sleep": lambda s: None}
    monkeypatch.setattr(agent, "text_of", missing)
    app.check([down], replaced=lambda: bool(gone), **fast)
    monkeypatch.setattr(agent, "text_of", real)
    assert app.check([down], **fast)["last"]["read"] == 1


def test_a_replaced_program_leaves_the_next_check_to_the_new_one(net, monkeypatch, tmp_path):
    import leaktrace.device_app as desk
    c, alice, code, app, down = net
    app.agree(app.enrol(code)["version"])
    checks, real = [], Device.check

    def check(self, roots, *a, **k):
        checks.append(list(roots))
        return real(self, roots, *a, **k)
    monkeypatch.setattr(Device, "check", check)
    exe, entries, started, t = _built(desk, monkeypatch, tmp_path, app, down)
    before = len(checks)
    (tmp_path / "new").write_bytes(b"version 2")
    (tmp_path / "new").replace(exe)
    (down / "second.txt").write_text(synthetic_doc(1))
    (app.home / "check-now").touch()
    t.join(20)
    assert not t.is_alive() and started == [("--background",)]
    assert len(checks) == before and (app.home / "check-now").exists()    # still asked for
    assert not [f for f in found(c, alice) if "second" in f["path"]]


def test_removing_the_program_right_after_an_update_is_a_withdrawal_too(net, monkeypatch, tmp_path):
    import leaktrace.device_app as desk
    c, alice, code, app, down = net
    app.agree(app.enrol(code)["version"])
    exe, entries, started, t = _built(desk, monkeypatch, tmp_path, app, down)
    monkeypatch.setattr(desk, "TICK", 0.1)
    (tmp_path / "new").write_bytes(b"version 2")
    (tmp_path / "new").replace(exe)
    time.sleep(0.3)                                                       # it saw the new file and waits for its end
    exe.unlink()
    t.join(20)
    assert not t.is_alive() and started == [] and entries == [False]
    assert not c.notice_ok(alice, 1) and not app.home.exists()


def test_the_uninstaller_withdraws_and_keeps_what_the_server_was_not_told(net, monkeypatch, tmp_path):
    import leaktrace.device_app as desk
    c, alice, code, app, down = net
    monkeypatch.setattr(desk, "autostart", lambda on, cmd: None)
    monkeypatch.setattr(desk, "home_dir", lambda: app.home)
    app.agree(app.enrol(code)["version"])
    real = app.cfg["urls"]
    app._save(urls=["http://127.0.0.1:9"])                                # the server cannot be reached
    (app.home / "address.json").unlink(missing_ok=True)
    assert desk.main(["--leave"]) == 0
    assert app.home.exists() and not app.agreed and app.cfg["unsent"] == "withdrawn"
    app._save(urls=real)
    assert desk.main(["--leave"]) == 0 and not app.home.exists() and not c.notice_ok(alice, 1)
    assert desk.main(["--leave"]) == 0                                    # nothing there: nothing to do


def test_sign_in_entry_is_added_and_removed(tmp_path, monkeypatch):
    import leaktrace.device_app as desk
    cmd = ["C:\\My Programs\\LeakTrace-Agent.exe" if sys.platform == "win32" else "/opt/my apps/LeakTrace-Agent", "--background"]
    if sys.platform == "win32":
        import winreg

        def entry():
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run") as k:
                try:
                    return winreg.QueryValueEx(k, "LeakTrace Agent")[0]
                except FileNotFoundError:
                    return ""
        if entry():
            pytest.skip("the real app is installed here")
    else:
        monkeypatch.setenv("HOME", str(tmp_path))
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))

        def entry():
            return "".join(p.read_text() for p in tmp_path.rglob("*leaktrace*agent*") if p.is_file())
    desk.autostart(True, cmd)
    assert cmd[0] in entry() and "--background" in entry()
    desk.autostart(False, cmd)
    desk.autostart(False, cmd)
    assert entry() == ""


def test_two_writers_of_one_state_file_do_not_disturb_each_other(tmp_path, monkeypatch):
    """The window and the background process keep their state in the same folder."""
    import threading
    failed = []

    def write(who):
        try:
            for i in range(150):
                Device(tmp_path)._write("status.json", {"who": who, "i": i})
        except OSError as e:
            failed.append(e)
    both = [threading.Thread(target=write, args=(w,)) for w in ("window", "background")]
    [t.start() for t in both]
    [t.join() for t in both]
    assert failed == [] and Device(tmp_path)._read("status.json")["i"] == 149
    assert [p.name for p in tmp_path.iterdir()] == ["status.json"]

    # Windows refuses to open a file for a moment while the other process puts a new one in its place
    me, real, refused = Device(tmp_path), Path.read_text, [3]
    me._write("device.json", {"token": "kept", "urls": []})

    def read(path, *a, **kw):
        if path.name == "device.json" and refused[0]:
            refused[0] -= 1
            raise PermissionError(13, "in use", str(path))
        return real(path, *a, **kw)
    monkeypatch.setattr(Path, "read_text", read)
    monkeypatch.setattr("leaktrace.watch.time.sleep", lambda s: None)
    me._save(agreed=True)
    assert refused == [0] and json.loads(real(tmp_path / "device.json")) == {"token": "kept", "urls": [], "agreed": True}
    refused[0] = 1000                   # refused for good: nothing is written over
    with pytest.raises(PermissionError):
        me._save(agreed=False)
    assert json.loads(real(tmp_path / "device.json")) == {"token": "kept", "urls": [], "agreed": True}
