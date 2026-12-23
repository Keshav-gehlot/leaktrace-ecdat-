"""Install LeakTrace with the installer for this system, use what it installed, and remove it again.

    python scripts/installer_e2e.py            (for build machines: it installs and removes LeakTrace for real)

Checks that the installed server passes its own end-to-end check, that the installed device app finds a copy in
the background, that installing again on top keeps it going, and that removing the program withdraws at the server,
leaves no program behind, and keeps the server's database.
"""
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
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
    srv = subprocess.Popen([*server, "start", "--no-browser", "--home", str(tmp / "server"), "--port", "0", "--device-port", "0"],
                           stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=errors, text=True,
                           env=os.environ | {"PYTHONUNBUFFERED": "1"} | ({"PYTHONPATH": str(ROOT / "src")} if WINDOWS else {}))
    try:
        url = srv.stdout.readline().split(": ", 1)[1].strip().rstrip("/")
        admin = srv.stdout.readline().split(": ", 1)[1].strip()

        def api(path, body=None):
            req = urllib.request.Request(url + path, None if body is None else json.dumps(body).encode(), {"Authorization": f"Bearer {admin}"})
            with urllib.request.urlopen(req, timeout=20) as r:
                return json.loads(r.read())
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
        wait("removing it withdraws at the server", lambda: any(d["answer"] == "withdrawn" for d in events("notice.answered")), 150)
        wait("nothing of it is left", lambda: not any(p.exists() for p in (AGENT, SERVER, *SHOWN)), 30)
        wait("the device is forgotten", lambda: not (where / "device.json").exists(), 60)
        if not (tmp / "server" / "leaktrace.db").exists():
            raise SystemExit("FAIL the server's database is gone")
        print("PASS the server's database was kept\nALL PASS", flush=True)
    finally:
        end(srv)
        errors.close()
        print("what the server said:", (tmp / "server.txt").read_text(errors="replace")[-1500:], flush=True)


if __name__ == "__main__":
    main()
