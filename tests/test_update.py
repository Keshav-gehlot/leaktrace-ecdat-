"""Updates (update.py): what is accepted, what is refused, and how it gets from the source to the server and the devices."""
import hashlib
import http.server
import io
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from leaktrace import network, update
from leaktrace.central import Central, make_server
from leaktrace.pqcore import SLHDSASigner
from leaktrace.update import Relay, Tries, UpdateError, fits, number, read, sign

from test_central import ADMIN, DIST, LOGK, POLICY, call

SIGNER = SLHDSASigner(seeds=(b"a" * 32, b"b" * 32, b"c" * 32), deterministic=True)
KEY = SIGNER.public_key().hex()
OLD, NEW = "0.0.1.7", "0.0.1.12"
PROGRAM = b"the new installer " * 5000


def entry(content=PROGRAM):
    return {"sha384": hashlib.sha384(content).hexdigest(), "size": len(content)}


@pytest.fixture(scope="session")
def signed():
    """Signed once: it takes some seconds."""
    return {v: sign({"new.deb": entry()}, v, "c" * 40, "2026-12-23T10:00:00Z", SIGNER) for v in (OLD, NEW)}


def me(version=OLD, **more):
    return {"version": version, "commit": "d" * 40, "package": "new.deb", "key": KEY} | more


# --- the signed list ---
def test_a_signed_list_is_read_and_every_change_is_refused(signed):
    new = read(signed[NEW], KEY)
    assert new["version"] == NEW and new["files"]["new.deb"] == entry()
    other = SLHDSASigner(seeds=(b"x" * 32, b"y" * 32, b"z" * 32)).public_key().hex()
    good = signed[NEW]
    for bad, key in ((good, other), (good | {"list": good["list"].replace("1.12", "1.13")}, KEY), (good | {"signature": signed[OLD]["signature"]}, KEY),
                     (good | {"signature": ""}, KEY), (good | {"alg": "ml-dsa-87"}, KEY), ({}, KEY), (good | {"signature": "%%"}, KEY), ([], KEY)):
        with pytest.raises(UpdateError):
            read(bad, key)


@pytest.mark.parametrize("files", [{"../x": entry()}, {"a/b": entry()}, {".hidden": entry()}, {"x": {"sha384": "00", "size": 5}},
                                   {"x": entry() | {"size": 0}}, {"x": entry() | {"size": 10**12}}, {"x": {}}, ["x"]])
def test_a_list_with_odd_names_or_sizes_is_refused(files):
    text = json.dumps({"version": NEW, "commit": "", "made": "", "files": files})
    with pytest.raises(UpdateError):
        read({"list": text, "signature": ""}, None)


def test_only_a_higher_number_is_newer():
    new = {"version": NEW, "files": {"new.deb": entry()}}
    assert update.newer(new, me("0.0.1.7")) and update.newer(new, me("0.0.1.11"))
    for v in (NEW, "0.0.1.100", "0.0.2.1", "1.0"):       # numbers, not letters: .100 is higher than .12
        assert update.newer(new, me(v)) is None
    assert update.newer(new, me(package="other.rpm")) is None
    for v in ("", "1", "1.x", "1.2.3.4.5.6.7", "-1.2", None):
        with pytest.raises(UpdateError):
            number(v)


def test_what_the_installer_wrote_says_which_version_this_is(tmp_path, monkeypatch):
    monkeypatch.setattr(update, "MAC", tmp_path)
    exe = tmp_path / "LeakTrace-Agent.exe"
    assert update.installed() == {} and update.installed(exe) == {}      # from source, or without an installer
    facts = tmp_path / "LeakTrace-Agent.json"
    facts.write_text(json.dumps(me()))
    assert update.installed(exe) == me() == update.installed(tmp_path / "LeakTrace-Agent")
    assert update.able(me()) and not update.able(me(key="")) and not update.able({})
    for bad in ("", "[]", json.dumps({"version": "x"}), json.dumps(me(package="../../x"))):
        facts.write_text(bad)
        assert update.installed(exe) == {}


def test_a_failed_update_is_tried_less_and_less_often(tmp_path):
    t, now, gaps = Tries(tmp_path / "u"), 1_000_000.0, []
    assert t.may(NEW, now)
    for _ in range(6):
        t.count(NEW, now)
        assert not t.may(NEW, now + 599)
        assert t.may("0.0.1.13", now)                                    # the next version gets its own chance at once
        gap = next(g for g in (600, 2400, 9600, 38400, 86400) if t.may(NEW, now + g))
        gaps.append(gap)
        now += gap
    assert gaps == [600, 2400, 9600, 38400, 86400, 86400]
    (tmp_path / "u" / "tries.json").write_text("broken")
    assert t.may(NEW, now)


def test_the_key_script(tmp_path, monkeypatch, capsys):
    monkeypatch.syspath_prepend(str(Path(__file__).parent.parent / "scripts"))
    import update_key
    monkeypatch.delenv(update_key.NAME, raising=False)
    secret, beside, folder = tmp_path / "key.txt", tmp_path / "update.pub", tmp_path / "out"
    update_key.main(["new", str(secret)], beside)
    text = secret.read_text()
    assert text not in capsys.readouterr().out and (os.name == "nt" or secret.stat().st_mode & 0o777 == 0o600)
    with pytest.raises(SystemExit, match="there already"):
        update_key.main(["new", str(tmp_path / "second.txt")], beside)
    assert not (tmp_path / "second.txt").exists() and secret.read_text() == text
    folder.mkdir()
    (folder / "new.deb").write_bytes(PROGRAM)
    with pytest.raises(SystemExit, match="missing"):
        update_key.main(["sign", str(folder), NEW, "c" * 40], beside)
    monkeypatch.setenv(update_key.NAME, text)
    update_key.main(["sign", str(folder), NEW, "c" * 40], beside)
    new = read(json.loads((folder / "update.json").read_text()), beside.read_text().strip())
    assert new["version"] == NEW and new["files"] == {"new.deb": entry()}
    beside.write_text(KEY)
    with pytest.raises(SystemExit, match="does not belong"):
        update_key.main(["sign", str(folder), NEW, "c" * 40], beside)
    update_key.main(["android", str(tmp_path / "a.p12")])
    from cryptography.hazmat.primitives.serialization import pkcs12
    key, cert, _ = pkcs12.load_key_and_certificates((tmp_path / "a.p12").read_bytes(), update_key.PASSWORD)
    assert cert.public_key().public_numbers() == key.public_key().public_numbers() and cert.signature_hash_algorithm.name == "sha384"


# --- the server and its source ---
class Source:
    """Stands in for the place on GitHub where versions are published."""

    def __init__(self):
        self.files, self.asked, self.moved = {}, [], ""
        outer = self

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                name = self.path.rsplit("/", 1)[-1]
                outer.asked.append(name)
                if outer.moved:
                    self.send_response(302)
                    self.send_header("Location", outer.moved)
                    return self.end_headers()
                body = outer.files.get(name)
                self.send_response(200 if body is not None else 404)
                self.end_headers()
                self.wfile.write(body or b"")
        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}/"

    def publish(self, signed, content=PROGRAM):
        self.files = {"update.json": json.dumps(signed).encode(), "new.deb": content}


@pytest.fixture
def source():
    s = Source()
    yield s
    s.srv.shutdown()
    s.srv.server_close()


def test_the_server_fetches_a_newer_version_once(source, signed, tmp_path):
    source.publish(signed[NEW])
    r = Relay(tmp_path / "u", me(source=source.url))
    assert r.mine().read_bytes() == PROGRAM and r.mine() == tmp_path / "u" / "new.deb"
    assert source.asked == ["update.json", "new.deb"]                    # and not again within ten minutes
    s = r.state()
    assert (s["installed"], s["newest"], s["why"], s["able"]) == (OLD, NEW, "", True) and time.time() - s["looked_at"] < 60
    assert r.file("nothing.exe") is None
    assert Relay(tmp_path / "v", me(NEW, source=source.url)).mine() is None                      # it is this version already
    assert Relay(tmp_path / "w", me(key="", source=source.url)).mine() is None                   # built without an update key
    assert sorted(p.name for p in (tmp_path / "u").iterdir()) == ["new.deb"]


def test_an_older_list_does_not_replace_a_newer_one(source, signed, tmp_path):
    source.publish(signed[NEW])
    r = Relay(tmp_path / "u", me("0.0.1.1", source=source.url))
    r.look()
    source.publish(signed[OLD])
    r._next = 0
    assert r.look() == signed[NEW] and r.new["version"] == NEW


def test_a_changed_program_or_a_wrong_address_is_refused(source, signed, tmp_path):
    source.publish(signed[NEW], PROGRAM[:-1] + b"!")
    r = Relay(tmp_path / "u", me(source=source.url))
    with pytest.raises(UpdateError, match="announced hash"):
        r.mine()
    source.publish(signed[NEW], PROGRAM + b"more")
    with pytest.raises(UpdateError, match="larger than announced"):
        r.mine()
    assert list((tmp_path / "u").iterdir()) == []                        # nothing half-fetched stays
    forged = signed[NEW] | {"list": signed[NEW]["list"].replace(NEW, "0.0.1.99")}
    source.publish(forged)
    r = Relay(tmp_path / "v", me(source=source.url))
    assert r.look() is None and "signature" in r.why and r.mine() is None
    for url in ("http://example.org/", "ftp://127.0.0.1/", "file:///etc/"):
        r = Relay(tmp_path / "w", me(source=url))
        assert r.look() is None and "https only" in r.why
    source.moved = "http://127.0.0.1:1/elsewhere"
    r = Relay(tmp_path / "x", me(source=source.url))
    assert r.look() is None and "without https" in r.why


def test_nothing_published_yet_is_no_fault(source, tmp_path):
    r = Relay(tmp_path / "u", me(source=source.url))
    assert r.look() is None and r.mine() is None and r.file("new.deb") is None and "404" in r.why


# --- the way to the devices ---
@pytest.fixture
def linked(tmp_path, source):
    if not network.supported():
        pytest.skip("the device listener needs Python 3.13")
    from leaktrace.device import Device
    c = Central(tmp_path / "c.db", distributor=DIST, log_signer=LOGK, master_key=bytes(32))
    c.set_policy(POLICY)
    c.link_secret = b"s" * 32
    c.updates = Relay(tmp_path / "server", {"source": source.url})       # a server from source passes updates on, too
    console, devices = make_server(c, ADMIN), make_server(c, None)
    network.use_tls(devices, c.link_secret)
    c.device_urls = [f"https://127.0.0.1:{devices.server_address[1]}"]
    for s in (console, devices):
        threading.Thread(target=s.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{console.server_address[1]}"
    code = call(url, "/devices", ADMIN, "POST", {"account_id": c.create_account("Alice"), "label": "laptop"})[1]["code"]
    app = Device(tmp_path / "app")
    app.enrol(code)
    yield c, url, app
    for s in (console, devices):
        s.shutdown()
        s.server_close()


def test_a_device_gets_updates_from_its_server_only(linked, source, signed, tmp_path):
    c, url, app = linked
    folder = tmp_path / "app" / "update"
    assert update.from_server(app, me(), folder) is None                 # nothing published
    source.publish(signed[NEW])
    c.updates._next = 0
    path, got, version = update.from_server(app, me(), folder)           # no agreement needed: it says nothing about a person
    assert path.read_bytes() == PROGRAM and got == signed[NEW] and version == NEW
    asked = len(source.asked)
    assert update.from_server(app, me(), folder)[0] == path and len(source.asked) == asked       # kept, not fetched again
    assert update.from_server(app, me(NEW), folder) is None
    assert call(url, "/update", "wrong-token")[0] == 401 and call(url, "/update/new.deb", ADMIN)[0] == 404
    assert call(url, "/updates", ADMIN)[1]["newest"] == NEW and call(url, "/updates")[0] == 401


def test_a_device_does_not_trust_its_server(linked, source, signed, tmp_path):
    c, url, app = linked
    folder = tmp_path / "app" / "update"
    c.updates.look()
    c.updates.signed = signed[NEW] | {"list": signed[NEW]["list"].replace(NEW, "0.0.1.99")}      # a server that makes up a version
    c.updates._next = time.monotonic() + 100
    with pytest.raises(UpdateError, match="signature"):
        update.from_server(app, me(), folder)
    c.updates.signed, c.updates.new = signed[NEW], read(signed[NEW], KEY)
    for wrong in (PROGRAM[:-1] + b"!", PROGRAM + b"!" * 200_000):
        (tmp_path / "server" / "evil").write_bytes(wrong)
        c.updates.file = lambda name: tmp_path / "server" / "evil"
        with pytest.raises(UpdateError, match="whole"):
            update.from_server(app, me(), folder)
        assert not (folder / "new.deb").exists() and not (folder / "new.deb.part").exists()


def test_updates_can_be_switched_off(linked):
    c, url, app = linked
    c.updates = None
    assert update.from_server(app, me(), app.home / "update") is None
    assert call(url, "/updates", ADMIN)[1] == {"on": False}


def test_the_log_says_which_version_the_server_runs(tmp_path):
    c = Central(tmp_path / "c.db", distributor=DIST, log_signer=LOGK, master_key=bytes(32))
    update.record(c, {})
    assert c.log.size == 0                                               # run from source: nothing to say
    for v in (OLD, OLD, NEW, NEW):
        update.record(c, me(v))
    kinds = c.db.q("SELECT kind, detail FROM events ORDER BY idx")
    assert [k for k, _ in kinds] == ["server.version"] * 2
    assert [(json.loads(d)["before"], json.loads(d)["version"]) for _, d in kinds] == [("", OLD), (OLD, NEW)]


# --- the system's service on Linux and macOS ---
@pytest.fixture
def service(tmp_path, monkeypatch):
    if os.name == "nt":
        pytest.skip("Windows has no such service: its installer needs no rights")
    monkeypatch.setattr(update, "MAC", tmp_path)
    folder, exe, ran = tmp_path / "incoming", tmp_path / "leaktrace", []
    folder.mkdir()
    exe.write_bytes(b"old")
    (tmp_path / "leaktrace.json").write_text(json.dumps(me()))

    def run(cmd, **kw):
        ran.append((cmd[:-1], Path(cmd[-1]).read_bytes(), Path(cmd[-1]).name))
        return subprocess.CompletedProcess(cmd, 0, "", "")
    return folder, exe, ran, run


def drop(folder, tmp_path, signed, content=PROGRAM):
    f = tmp_path / "package"
    f.write_bytes(content)
    update.hand_over(f, signed, folder)


def test_the_service_installs_a_good_update_and_empties_its_folder(service, tmp_path, signed):
    folder, exe, ran, run = service
    drop(folder, tmp_path, signed[NEW])
    assert [p.suffix for p in folder.iterdir()] == [".update"]
    assert update.apply(folder, [exe], run) == 0
    assert ran == [(["dpkg", "-i"], PROGRAM, "new.deb")] and list(folder.iterdir()) == []


def test_the_service_refuses_everything_else(service, tmp_path, signed, capsys):
    folder, exe, ran, run = service
    drop(folder, tmp_path, signed[NEW], PROGRAM[:-1] + b"!")
    drop(folder, tmp_path, signed[NEW], PROGRAM + b"!")
    drop(folder, tmp_path, signed[NEW] | {"signature": signed[OLD]["signature"]})
    drop(folder, tmp_path, signed[OLD])                                  # the version that is there already
    secret = tmp_path / "shadow"
    secret.write_text("root only")
    (folder / "link.update").symlink_to(secret)
    os.mkfifo(folder / "pipe.update")
    (folder / "noise.update").write_bytes(os.urandom(4000))
    (folder / "empty.update").touch()
    assert update.apply(folder, [exe], run) == 1
    assert ran == [] and list(folder.iterdir()) == [] and secret.read_text() == "root only"
    said = capsys.readouterr().out
    assert said.count("refused") == 8 and "root only" not in said
    (tmp_path / "leaktrace.json").write_text(json.dumps(me(key="")))     # built without a key: nothing can be checked
    drop(folder, tmp_path, signed[NEW])
    assert update.apply(folder, [exe], run) == 1 and ran == []


def test_the_service_waits_for_another_installation(service, tmp_path, signed):
    folder, exe, ran, run = service
    answers = iter([2, 2, 0])

    def busy(cmd, **kw):
        run(cmd)
        return subprocess.CompletedProcess(cmd, code := next(answers), "", "dpkg frontend lock was locked by another process" if code else "")
    drop(folder, tmp_path, signed[NEW])
    assert update.apply(folder, [exe], busy, pause=0) == 0 and len(ran) == 3
    drop(folder, tmp_path, signed[NEW])
    fail = lambda cmd, **kw: subprocess.CompletedProcess(cmd, 1, "", "broken package")      # noqa: E731
    assert update.apply(folder, [exe], fail, pause=0) == 1 and list(folder.iterdir()) == []


def test_a_mac_gets_only_the_parts_it_has(tmp_path):
    import plistlib
    for programs, want in ((["leaktrace"], [0, 1]), (["LeakTrace-Agent"], [1, 0]), (["LeakTrace-Agent", "leaktrace"], [1, 1])):
        cmd = update._command(tmp_path / "LeakTrace-arm64.pkg", programs)
        assert cmd[:5] == ["installer", "-pkg", str(tmp_path / "LeakTrace-arm64.pkg"), "-target", "/"]
        assert [c["attributeSetting"] for c in plistlib.loads(Path(cmd[-1]).read_bytes())] == want
    assert update._command(tmp_path / "a.rpm", [])[:2] == ["rpm", "-U"]
    with pytest.raises(UpdateError):
        update._command(tmp_path / "a.exe", [])


def test_without_the_service_the_person_is_told(tmp_path, signed):
    with pytest.raises(UpdateError, match="by hand"):
        update.hand_over(tmp_path / "x", signed[NEW], tmp_path / "missing")


# --- the server goes on with the new version ---
def test_the_server_goes_on_with_the_new_program_and_its_options(tmp_path, monkeypatch):
    """The program file is replaced while a request is being answered: the answer is finished, then the new one starts."""
    exe, started = tmp_path / "leaktrace", []
    exe.write_bytes(b"1")
    monkeypatch.setattr(update.sys, "frozen", True, raising=False)
    monkeypatch.setattr(update.sys, "executable", str(exe))
    monkeypatch.setattr(update, "TICK", 0.01)
    monkeypatch.setattr(update, "SETTLE", 0.01)
    monkeypatch.setattr(update.os, "execve", lambda *a: started.append(a))
    monkeypatch.setenv("LEAKTRACE_FROM_FILE", "read again")
    answers = []

    class Slow(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            (tmp_path / "new").write_bytes(b"22")
            (tmp_path / "new").replace(exe)
            time.sleep(0.6)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"whole answer")
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Slow)
    import urllib.request
    t = threading.Thread(target=lambda: answers.append(urllib.request.urlopen(f"http://127.0.0.1:{srv.server_address[1]}/").read()))
    t.start()
    update.serve([srv], None, ["--port", "8750"], ["LEAKTRACE_FROM_FILE"])
    t.join(10)
    srv.server_close()
    [(program, args, env)] = started
    assert answers == [b"whole answer"] and program == str(exe) and args == [str(exe), "start"]
    assert json.loads(env["LEAKTRACE_RESUME"]) == {"options": ["--port", "8750"], "folder": os.getcwd()}
    assert "LEAKTRACE_FROM_FILE" not in env and env["PYINSTALLER_RESET_ENVIRONMENT"] == "1"


def test_a_resumed_server_keeps_its_options(tmp_path):
    """`leaktrace start` as the version before started it: same folder, same options, no second browser window."""
    env = os.environ | {"LEAKTRACE_RESUME": json.dumps({"options": ["--home", "data", "--port", "0", "--no-devices"], "folder": str(tmp_path)}),
                        "PYTHONPATH": str(Path(update.__file__).parent.parent), "PYTHONUNBUFFERED": "1", "LEAKTRACE_UPDATES": "off", "BROWSER": "false"}
    p = subprocess.Popen([sys.executable, "-m", "leaktrace", "start"], env=env, cwd=Path(update.__file__).parent, stdout=subprocess.PIPE, text=True)
    try:
        assert "http://127.0.0.1:" in p.stdout.readline()
        assert (tmp_path / "data" / "leaktrace.db").exists() and not (tmp_path / "data" / "leaktrace-updates").exists()
    finally:
        p.terminate()
        p.wait(10)
        p.stdout.close()


def test_the_device_app_waits_while_its_window_is_open(tmp_path, monkeypatch):
    import leaktrace.device_app as desk
    from leaktrace.device import Device
    given, dev = [], Device(tmp_path / "app")
    package = tmp_path / "new.deb"
    package.write_bytes(PROGRAM)
    monkeypatch.setattr(desk.update, "from_server", lambda d, me, folder: (package, {"list": ""}, NEW))
    monkeypatch.setattr(desk.update, "hand_over", lambda *a: given.append("service"))
    monkeypatch.setattr(desk.update, "setup_windows", lambda *a: given.append("setup"))
    window = desk.only_one(dev.home, "window.lock")
    assert desk.take_update(dev, me()) is False and given == [] and dev.status()["update"] == NEW
    window.close()
    assert desk.take_update(dev, me()) is (os.name == "nt") and len(given) == 1
    assert desk.take_update(dev, me()) is False and len(given) == 1      # it did not work at once: not again right away
    monkeypatch.setattr(desk.update, "from_server", lambda d, me, folder: None)
    assert desk.take_update(dev, me()) is False


def test_a_program_that_runs_is_recognised(tmp_path):
    f = tmp_path / "leaktrace.exe"
    assert not update.in_use(f)
    f.write_bytes(b"x")
    assert not update.in_use(f)
    assert fits(f, {"size": 1, "sha384": hashlib.sha384(b"x").hexdigest()}) and not fits(tmp_path / "no", entry())
    out = io.BytesIO()
    update._copy(io.BytesIO(b"12345"), out, 5)
    with pytest.raises(UpdateError):
        update._copy(io.BytesIO(b"123456"), io.BytesIO(), 5)
