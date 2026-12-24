"""Install LeakTrace with the installer for this system, use what it installed, and remove it again.

    python scripts/installer_e2e.py            (for build machines: it installs and removes LeakTrace for real)

Checks that the installed server passes its own end-to-end check, that the installed device app finds a copy in
the background, that installing again on top keeps it going, that server and app update themselves to a newer signed
version and go on, and that removing the program withdraws at the server, leaves no program behind, and keeps the
server's database. The newer version is built here, signed with a key made up for this run, and comes from this computer.
Without systemd (a container) the system's update service is started by this script instead; it says so.
"""
import http.server
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "scripts")]
import update_key  # noqa: E402

from leaktrace import update  # noqa: E402
from leaktrace.device import Device, default_roots  # noqa: E402

FILES = ROOT / "installers"
TEXT = " ".join(f"clause {i} the supplier shall deliver item {i * 7} before week {i % 50}" for i in range(120))
WINDOWS, MAC = sys.platform == "win32", sys.platform == "darwin"
if WINDOWS:
    HOME = Path(os.environ["LOCALAPPDATA"]) / "Programs" / "LeakTrace"
    MENU = Path(os.environ["APPDATA"]) / "Microsoft/Windows/Start Menu/Programs"
    AGENT, SERVER, SHOWN = HOME / "LeakTrace-Agent.exe", HOME / "leaktrace.exe", [MENU / "LeakTrace Agent.lnk", MENU / "LeakTrace Server.lnk"]
elif MAC:
    AGENT, SERVER = Path("/Applications/LeakTrace-Agent.app/Contents/MacOS/LeakTrace-Agent"), Path("/usr/local/bin/leaktrace")
    SHOWN = [Path("/Applications/LeakTrace Server.app/Contents/MacOS/open-server")]
else:
    AGENT, SERVER = Path("/opt/leaktrace/LeakTrace-Agent"), Path("/usr/bin/leaktrace")
    SHOWN = [Path(f"/usr/share/applications/leaktrace-{x}.desktop") for x in ("agent", "server")]


def run(*cmd, **more) -> None:
    subprocess.run([str(c) for c in cmd], check=True, **more)


def install() -> None:
    if WINDOWS:
        run(FILES / "LeakTrace-Setup.exe", "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", "/COMPONENTS=agent,server", f"/LOG={FILES / 'setup.log'}", timeout=300)
    elif MAC:
        run("sudo", "installer", "-pkg", next(FILES.glob("*.pkg")), "-target", "/")
    else:
        run("sudo", "dpkg", "-i", *FILES.glob("*.deb"))


def remove(env) -> None:
    if WINDOWS:
        run(HOME / "unins000.exe", "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", timeout=300, env=env)
    elif MAC:       # what dragging both apps to the Trash and emptying it does
        run("sudo", "rm", "-rf", "/Applications/LeakTrace-Agent.app", "/Applications/LeakTrace Server.app", SERVER)
    else:
        run("sudo", "dpkg", "-r", "leaktrace-agent", "leaktrace-server")


def end(server: subprocess.Popen) -> None:
    """Nothing may stay behind: on Windows a process that was left over would keep the build step open."""
    if WINDOWS:
        for name in ("LeakTrace-Agent.exe", "leaktrace.exe"):
            subprocess.run(["taskkill", "/F", "/T", "/IM", name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    server.terminate()
    server.wait(20)


def background(env) -> None:
    subprocess.Popen([str(AGENT), "--background"], env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def stop_background() -> None:
    if WINDOWS:
        subprocess.run(["taskkill", "/F", "/T", "/IM", "LeakTrace-Agent.exe"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    else:
        subprocess.run(["pkill", "-f", "LeakTrace-Agent --background"])
    time.sleep(2)


def newer_version(folder: Path) -> str:
    """Build installers with a higher number, sign them and offer them on this computer."""
    folder.mkdir()

    class Quiet(http.server.SimpleHTTPRequestHandler):
        def __init__(self, *a):
            super().__init__(*a, directory=str(folder))

        def log_message(self, *a):
            pass
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Quiet)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    address = f"http://127.0.0.1:{srv.server_address[1]}/"
    os.environ[update_key.NAME] = update_key.new()
    number = str(int(os.environ.get("GITHUB_RUN_NUMBER", "0")) + 1)
    public = update_key.public()
    run(sys.executable, ROOT / "scripts/build_installers.py", folder, 
        env=os.environ | {"GITHUB_RUN_NUMBER": number, "LEAKTRACE_UPDATE_PUBLIC": public, "LEAKTRACE_UPDATE_SOURCE": address}, stdout=subprocess.DEVNULL)
    version = ".".join([*update.installed(SERVER)["version"].split(".")[:-1], number])
    update_key.main(["sign", str(folder), version, "0" * 40], beside=folder / "none")       # not the project's own key
    for program in (AGENT, SERVER):         # the installed programs trust this run's key and look here instead of at GitHub
        facts = update._facts(program.resolve())
        text = json.dumps(json.loads(facts.read_text()) | {"key": public, "source": address})
        if WINDOWS:
            facts.write_text(text)
        else:
            subprocess.run(["sudo", "tee", str(facts)], input=text, text=True, check=True, stdout=subprocess.DEVNULL)
    return version


def by_hand(stop: threading.Event) -> None:
    """What systemd's path units do, for a computer without systemd."""
    while not stop.wait(1):
        for program, word in ((AGENT, "--apply-update"), (SERVER.resolve(), "apply-update")):
            if any((update.SPOOL / program.name).glob("*.update")):
                run("sudo", program, word)


def wait(what: str, test, seconds: float = 90):
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        if got := test():
            print("PASS", what, flush=True)
            return got
        time.sleep(1)
    raise SystemExit(f"FAIL {what}")


def main() -> None:
    install()
    print("installed", flush=True)
    missing = [str(p) for p in (AGENT, SERVER, *SHOWN) if not p.exists()]
    if missing:
        raise SystemExit(f"FAIL not installed: {missing}")
    print("PASS programs and menu entries are there", flush=True)
    run(SERVER, "smoke", timeout=300)

    tmp = Path(tempfile.mkdtemp())
    me = tmp / "me"
    for d in ("Downloads", "Documents", "Desktop"):
        (me / d).mkdir(parents=True)
    env = os.environ | {"HOME": str(me), "USERPROFILE": str(me), "LOCALAPPDATA": str(me / "local"), "XDG_CONFIG_HOME": str(me / "cfg")}
    where = me / "local" / "LeakTraceAgent" if WINDOWS else me / ".local/share/LeakTraceAgent"
    # On Windows an update closes the installed programs, the server too, so there the source answers the device
    server = [sys.executable, "-m", "leaktrace"] if WINDOWS else [str(SERVER)]
    errors = open(tmp / "server.txt", "w")
    options = ["start", "--no-browser", "--home", str(tmp / "server"), "--port", str(free_port()), "--device-port", str(free_port())]
    srv = subprocess.Popen([*server, *options], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=errors, text=True,
                           env=os.environ | {"PYTHONUNBUFFERED": "1"} | ({"PYTHONPATH": str(ROOT / "src")} if WINDOWS else {}))
    done = threading.Event()
    try:
        url = srv.stdout.readline().split(": ", 1)[1].strip().rstrip("/")
        admin = srv.stdout.readline().split(": ", 1)[1].strip()

        def api(path, body=None):
            req = urllib.request.Request(url + path, None if body is None else json.dumps(body).encode(), {"Authorization": f"Bearer {admin}"})
            for _ in range(40):         # a server that was just replaced starts again by itself: some seconds without an answer
                try:
                    with urllib.request.urlopen(req, timeout=20) as r:
                        return json.loads(r.read())
                except urllib.error.HTTPError:
                    raise
                except OSError:
                    time.sleep(1)
            raise SystemExit(f"FAIL the server does not answer: {path}")
        api("/privacy/policy", {"organisation": "Example Org", "contact": "privacy@example.org"})
        alice = api("/accounts", {"name": "Alice"})["account_id"]
        api("/documents", {"doc_id": "CONTRACT-1", "title": "Supply contract", "text": TEXT})
        (me / "Downloads" / "copy.txt").write_text(TEXT, encoding="utf-8")
        # the window is driven by desktop_e2e.py; here its two answers are given by hand
        person = Device(where)
        person.agree(person.enrol(api("/devices", {"account_id": alice, "label": "test computer"})["code"])["version"])

        def events(kind):
            return [e["detail"] for e in api(f"/accounts/{alice}/timeline") if e["kind"] == kind]
        def look():
            (where / "check-now").touch()       # also on battery
        look()
        background(env)
        wait("the installed device app finds the copy", lambda: events("finding.device"))
        assert default_roots(me), "no folders to check"

        install()                               # the same again, as an update does
        (me / "Documents" / "second.txt").write_text(TEXT + " end", encoding="utf-8")
        if WINDOWS:                             # the installer started it for the real user, not for this made-up one
            background(env)
        look()
        wait("checks go on after an update", lambda: len(events("finding.device")) == 2)

        version = newer_version(tmp / "newer")
        print("made version", version, flush=True)
        stop_background()
        srv.terminate()
        srv.wait(20)
        if not WINDOWS and not MAC and not Path("/run/systemd/system").is_dir():
            print("no systemd here: this script starts the update service", flush=True)
            threading.Thread(target=by_hand, args=(done,), daemon=True).start()
        # on Windows in a window of its own, as after a double-click: the installer sends Ctrl+C to the whole window
        srv = subprocess.Popen([str(SERVER), *options], stdin=subprocess.DEVNULL, stdout=errors, stderr=errors, env=env | {"PYTHONUNBUFFERED": "1"},
                               creationflags=subprocess.CREATE_NEW_CONSOLE if WINDOWS else 0)

        def runs(new: str) -> bool:
            return api("/updates")["installed"] == new
        wait("the server updates itself and goes on with its database", lambda: runs(version), 150)
        background(env)
        wait("the device app updates itself and goes on", lambda: person.status().get("version") == version, 150)
        (me / "Desktop" / "third.txt").write_text(TEXT + " third", encoding="utf-8")
        look()
        wait("the updated app finds the next copy", lambda: len(events("finding.device")) == 3)
        said = [r for r in api("/forensics/records")["records"] if r["kind"] == "server.version"]
        if version not in json.dumps(said):
            raise SystemExit(f"FAIL the log does not say which version runs: {said}")
        print("PASS the log says which version runs", flush=True)

        if MAC:
            run("open", "/Applications/LeakTrace Server.app")
            def console():
                try:
                    return urllib.request.urlopen("http://127.0.0.1:8750/", timeout=2).status == 200
                except OSError:
                    return False
            wait("the server's icon opens it", console)
            subprocess.run(["pkill", "-f", "/usr/local/bin/leaktrace$"])
        if not WINDOWS:
            srv_copy = subprocess.run(["pgrep", "-f", "LeakTrace-Agent --background"], capture_output=True, text=True).stdout.split()
            print("background processes before removing:", len(srv_copy), flush=True)
        remove(env)
        if WINDOWS:             # the uninstaller closed the server, after the app had told it; its database is read with the built program
            srv = subprocess.Popen([str(ROOT / "release" / SERVER.name), *options], stdin=subprocess.DEVNULL, stdout=errors, stderr=errors, env=env)
        wait("removing it withdraws at the server", lambda: any(d["answer"] == "withdrawn" for d in events("notice.answered")), 150)
        wait("nothing of it is left", lambda: not any(p.exists() for p in (AGENT, SERVER, *SHOWN)), 30)
        if MAC:
            run("sudo", "launchctl", "kickstart", "system/org.leaktrace.update")
        wait("the update service is gone, too", lambda: not (update.MAC if MAC else update.SPOOL).exists() if not WINDOWS else True, 60)
        wait("the device is forgotten", lambda: not (where / "device.json").exists(), 60)
        if not (tmp / "server" / "leaktrace.db").exists():
            raise SystemExit("FAIL the server's database is gone")
        print("PASS the server's database was kept\nALL PASS", flush=True)
    finally:
        done.set()
        end(srv)
        errors.close()
        said = [x for x in (tmp / "server.txt").read_text(errors="replace")[-3000:].splitlines() if "token" not in x.lower()]
        print("what the server said:", *said, sep="\n", flush=True)
        if not WINDOWS:
            print("background processes now:", subprocess.run(["pgrep", "-fl", "LeakTrace-Agent"], capture_output=True, text=True).stdout.strip() or "none", flush=True)
        print("what the device app said:", {k: v for k, v in Device(where).status().items() if k != "last"}, flush=True)


if __name__ == "__main__":
    main()
