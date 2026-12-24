"""Temporary: repeat 'install again while the device app runs' and say what became of its background process."""
import json, os, subprocess, sys, tempfile, time, urllib.request
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import installer_e2e as e
from leaktrace import update
from leaktrace.device import Device
BUSY = int(os.environ.get("BUSY", "0"))
EARLY = bool(os.environ.get("EARLY")); SHIFT = float(os.environ.get("EARLY") or 0); STEP = 0.06
HEAD = [Path.home() / "Library/Logs/DiagnosticReports", Path("/Library/Logs/DiagnosticReports")]


def reports():
    return {p for d in HEAD if d.is_dir() for p in d.glob("*.ips")}


def procs():
    out = subprocess.run(["ps", "-axo", "pid,ppid,etime,stat,command"], capture_output=True, text=True).stdout
    return [" ".join(x.split()[:4]) for x in out.splitlines() if "LeakTrace-Agent" in x and "grep" not in x and "mac_diag" not in x]


def trial(n, key):
    facts = update._facts(e.AGENT.resolve())
    e.install()
    if not key:
        text = json.dumps(json.loads(facts.read_text()) | {"key": ""})
        subprocess.run(["sudo", "tee", str(facts)], input=text, text=True, check=True, stdout=subprocess.DEVNULL)
    tmp = Path(tempfile.mkdtemp()); me = tmp / "me"
    for d in ("Downloads", "Documents", "Desktop"):
        (me / d).mkdir(parents=True)
    env = os.environ | {"HOME": str(me), "USERPROFILE": str(me), "XDG_CONFIG_HOME": str(me / "cfg")}
    where = me / ".local/share/LeakTraceAgent"
    srv = subprocess.Popen([sys.executable, "-m", "leaktrace", "start", "--no-browser", "--home", str(tmp / "server"), "--port", str(e.free_port()), "--device-port", str(e.free_port())],
                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, env=os.environ | {"PYTHONUNBUFFERED": "1"})
    url = srv.stdout.readline().split(": ", 1)[1].strip().rstrip("/"); admin = srv.stdout.readline().split(": ", 1)[1].strip()

    def api(path, body=None):
        req = urllib.request.Request(url + path, None if body is None else json.dumps(body).encode(), {"Authorization": f"Bearer {admin}"})
        with urllib.request.urlopen(req, timeout=20) as r:
            return json.loads(r.read())
    api("/privacy/policy", {"organisation": "Example Org", "contact": "privacy@example.org"})
    alice = api("/accounts", {"name": "Alice"})["account_id"]
    api("/documents", {"doc_id": "CONTRACT-1", "title": "Supply contract", "text": e.TEXT})
    (me / "Downloads/copy.txt").write_text(e.TEXT, encoding="utf-8")
    for i in range(BUSY):          # a check that is still reading files while the app is replaced
        (me / f"Downloads/other-{i:04d}.txt").write_text(" ".join(f"w{i}x{j}" for j in range(20000)), encoding="utf-8")
    person = Device(where)
    person.agree(person.enrol(api("/devices", {"account_id": alice, "label": "t"})["code"])["version"])
    found = lambda: len([1 for x in api(f"/accounts/{alice}/timeline") if x["kind"] == "finding.device"])
    before = reports()
    (where / "check-now").touch()
    out = open(tmp / "old.txt", "w")
    old = subprocess.Popen([str(e.AGENT), "--background"], env=env, stdin=subprocess.DEVNULL, stdout=out, stderr=out)
    t = time.monotonic()
    if EARLY:                      # the app is replaced while its background process is still loading
        time.sleep(n * STEP + SHIFT)
    while not EARLY and found() < 1 and time.monotonic() - t < 90:
        time.sleep(0.2)
    print(f"trial {n}: first finding after {time.monotonic() - t:.1f}s, cycle ended: {person.status().get('state')}, old={old.poll()}", flush=True)
    t = time.monotonic(); e.install(); done = time.monotonic() - t
    (me / "Documents/second.txt").write_text(e.TEXT + " end", encoding="utf-8")
    (where / "check-now").touch()
    seen, last = [], None
    while time.monotonic() - t < 40 and found() < 2:
        now = (old.poll(), procs())
        if [now[0], [x.split()[0] for x in now[1]]] != last:
            last = [now[0], [x.split()[0] for x in now[1]]]; seen.append(f"{time.monotonic() - t:.1f}s old={now[0]} {now[1]}")
        time.sleep(0.5)
    ok = found() >= 2
    print(f"old process ended with {old.poll()}; state {person.status().get('state')} {person.status().get('why')}", flush=True)
    print(f"TRIAL {n} key={key} {'ok' if ok else 'LOST'} after {time.monotonic() - t:.0f}s (install took {done:.1f}s)", flush=True)
    if not ok:
        print(*seen, sep="\n"); print("old exit:", old.poll(), "said:", (tmp / "old.txt").read_text()[-1500:]); print("status:", {k: v for k, v in person.status().items() if k != "last"})
        subprocess.run("true || log show --last 3m --style compact --predicate 'eventMessage CONTAINS \"LeakTrace-Agent\" OR process == \"LeakTrace-Agent\"' | grep -iE 'kill|crash|exit|sign|invalid|denied|fault|abort|terminat' | cut -c1-260 | tail -40", shell=True)
        time.sleep(8)
    for p in sorted(reports() - before):
        body = p.read_text(errors="replace"); print("REPORT", p.name)
        try:
            j = json.loads(body.split("\n", 1)[1]); th = next((x for x in j["threads"] if x.get("triggered")), {})
            print(json.dumps({k: j.get(k) for k in ("procPath", "procLaunch", "captureTime", "parentProc", "exception", "termination", "asi")})[:1800])
            img = j["usedImages"]; print([f"{img[f['imageIndex']].get('name')}:{f.get('symbol')}" for f in th.get("frames", [])[:18]])
        except Exception as x:
            print(repr(x), body[:1500])
    e.stop_background(); srv.terminate(); srv.wait(20)
    return ok


if __name__ == "__main__":
    lost = [n for n in range(int(sys.argv[1])) if not trial(n, True)]
    print("LOST:", lost or "none")
