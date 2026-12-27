"""Drive the desktop agent the way a person does, against a real `leaktrace start` server.

    python scripts/desktop_e2e.py OUT [--agent PROGRAM] [--server PROGRAM]

Types the enrolment code and presses the buttons with real key presses, saves a screenshot of
every step in OUT, and asks the server what it received. Without --agent/--server the source is
run. Linux needs xdotool and ImageMagick (and Xvfb without a screen), Windows PowerShell only.
Everything happens in throw-away folders. On Windows the sign-in entry of the current user is
written and removed again, so do not run it where the real app is installed.
"""
import argparse
import base64
import io
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.request
import zipfile
from pathlib import Path

TITLE = "LeakTrace Agent"
TEXT = " ".join(f"clause {i} the supplier shall deliver item {i * 7} before week {i % 50}" for i in range(120))

PHRASE = "seven grey kites over the harbour"
FIGURES = "month,amount\nJanuary,10\nFebruary,12\n"


def ps(script: str) -> None:
    subprocess.run(["powershell", "-NoProfile", "-Command", script], check=True, timeout=60)


def windows() -> list[str]:
    """Titles and kinds of all visible windows (Windows only)."""
    import ctypes
    user, out = ctypes.windll.user32, []

    @ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)
    def each(w, _):
        title, kind = ctypes.create_unicode_buffer(200), ctypes.create_unicode_buffer(200)
        user.GetWindowTextW(ctypes.c_void_p(w), title, 200)
        user.GetClassNameW(ctypes.c_void_p(w), kind, 200)
        if user.IsWindowVisible(ctypes.c_void_p(w)) and title.value:
            out.append(f"{title.value} [{kind.value}]")
        return True
    user.EnumWindows(each, None)
    return out


def keys(*names: str, text: str = "", title: str = TITLE) -> None:
    """Send key presses (Tab, Return) or type text into the agent's window, or into a dialog of it."""
    if os.name == "nt":
        send = text or "".join({"Tab": "{TAB}", "shift+Tab": "+{TAB}", "Return": "{ENTER}", "Down": "{DOWN}"}[n] for n in names)
        # a file dialog can take many seconds the first time Windows shows one
        try:
            ps(f"$w = New-Object -ComObject WScript.Shell; $n = 0; while (-not $w.AppActivate('{title}')) {{ $n++; "
               f"if ($n -gt 60) {{ throw 'no window called {title}' }}; Start-Sleep -Milliseconds 500 }}; "
               f"Start-Sleep -Milliseconds 400; $w.SendKeys('{send}')")
        except subprocess.CalledProcessError:
            print("windows on the screen:", windows(), flush=True)
            raise
        return
    win = subprocess.run(["xdotool", "search", "--name", f"^{title}$"], check=True, capture_output=True, text=True).stdout.split()[-1]
    subprocess.run(["xdotool", "windowfocus", "--sync", win], check=True)
    subprocess.run(["xdotool", "type", "--delay", "4", text] if text else ["xdotool", "key", "--delay", "80", *names], check=True)


def kept_from_screenshots(title: str) -> bool:
    """Whether Windows leaves this window out of what screenshot tools get."""
    import ctypes
    user, how = ctypes.windll.user32, ctypes.c_uint(0)
    user.FindWindowW.restype = ctypes.c_void_p
    return bool(user.GetWindowDisplayAffinity(ctypes.c_void_p(user.FindWindowW(None, title)), ctypes.byref(how))) and how.value in (1, 0x11)


def shot(path: Path) -> None:
    if os.name == "nt":
        ps("Add-Type -AssemblyName System.Windows.Forms,System.Drawing; $b=[Windows.Forms.Screen]::PrimaryScreen.Bounds; "
           "$i=New-Object Drawing.Bitmap $b.Width,$b.Height; [Drawing.Graphics]::FromImage($i).CopyFromScreen(0,0,0,0,$i.Size); "
           f"$i.Save('{path}')")
    else:
        subprocess.run(["import", "-window", "root", str(path)], check=True)


def wait(what: str, test, seconds: float = 60):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        try:
            got = test()
        except PermissionError:         # Windows, while the app puts a new file in its place
            got = None
        if got:
            print("PASS", what, flush=True)
            return got
        time.sleep(0.5)
    raise SystemExit(f"FAIL {what}")


def mail_from_bob(api) -> tuple[str, int]:
    """A second person who writes to Alice before the app is started. Returns their token and the message."""
    bob = api(f"/accounts/{api('/accounts', {'name': 'Bob'})['account_id']}/token", {})["token"]
    api("/notice/answer", {"version": api("/notice", token=bob)["version"], "answer": "agreed"}, token=bob)
    body = {"to": ["alice"], "subject": "Figures", "text": "Here are the figures.",
            "files": [{"name": "figures.csv", "content_b64": base64.b64encode(FIGURES.encode()).decode()}]}
    return bob, api("/mail", body, token=bob)["id"]


def windows_takes(program: str) -> bool:
    """Whether Windows has noted this program as one that sends notifications. The message itself cannot be looked for: in the first hour of a
    new account, which is all this test machine ever has, Windows takes them and shows none ("quiet time")."""
    import winreg

    def keys_in(path: str) -> list[str]:
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, path) as k:
                return [winreg.EnumKey(k, i) for i in range(winreg.QueryInfoKey(k)[0])]
        except FileNotFoundError:
            return []
    signs, senders = r"Control Panel\NotifyIconSettings", keys_in(r"Software\Microsoft\Windows\CurrentVersion\Notifications\Settings")
    seen = {}
    for number in keys_in(signs):
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, f"{signs}\\{number}") as k:
            values = {name: value for name, value, _ in (winreg.EnumValue(k, i) for i in range(winreg.QueryInfoKey(k)[1]))}
        seen[number] = str(values.get("ExecutablePath", ""))
    windows_takes.saw = seen, senders
    return any(path.lower().endswith(program.lower()) and any(x.endswith(f"_{number}") for x in senders) for number, path in seen.items())


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("out", type=Path)
    ap.add_argument("--agent", type=Path)
    ap.add_argument("--server", type=Path)
    ap.add_argument("--plain", action="store_true", help="enrol over http on 127.0.0.1 (for a Python older than 3.13)")
    a = ap.parse_args()
    a.out.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp())
    me = tmp / "me"
    home = me / "local" / "LeakTraceAgent" if os.name == "nt" else me / ".local/share/LeakTraceAgent"
    for d in ("Downloads", "Documents", "Desktop", "AppData/Local", "AppData/Roaming"):
        (me / d).mkdir(parents=True)
    env = os.environ | {"HOME": str(me), "USERPROFILE": str(me), "LOCALAPPDATA": str(me / "local"),
                        "XDG_CONFIG_HOME": str(me / "cfg"), "PYTHONUNBUFFERED": "1"}
    server = [str(a.server.resolve())] if a.server else [sys.executable, "-m", "leaktrace"]
    agent = [str(a.agent.resolve())] if a.agent else [sys.executable, "-m", "leaktrace.device_app"]
    srv = subprocess.Popen([*server, "start", "--no-browser", "--home", str(tmp / "server"), "--port", "0", "--device-port", "0"],
                           stdout=subprocess.PIPE, text=True, env=os.environ | {"PYTHONUNBUFFERED": "1"})
    app = None
    try:
        url = srv.stdout.readline().split(": ", 1)[1].strip().rstrip("/")
        admin = srv.stdout.readline().split(": ", 1)[1].strip()

        def api(path, body=None, token=admin):
            req = urllib.request.Request(url + path, data=None if body is None else json.dumps(body).encode(),
                                         headers={"Authorization": f"Bearer {token}"})
            with urllib.request.urlopen(req, timeout=20) as r:
                return json.loads(r.read())
        # the public web watch opens files from strangers with this command, in a process of its own
        packed = io.BytesIO()
        with zipfile.ZipFile(packed, "w") as z:
            z.writestr("leak/contract.txt", TEXT)
        read = subprocess.run([*server, "read"], input=packed.getvalue(), capture_output=True, timeout=120, check=True)
        assert json.loads(read.stdout)["parts"][0][0].strip() == TEXT.strip(), read.stdout[:300]
        api("/privacy/policy", {"organisation": "Example Org", "contact": "privacy@example.org"})
        alice = api("/accounts", {"name": "Alice"})["account_id"]
        api("/documents", {"doc_id": "CONTRACT-1", "title": "Supply contract", "text": TEXT})
        api("/documents", {"doc_id": "PAPER-2", "title": "Board paper", "text": "Only for the board. " * 40})
        for doc, look in (("CONTRACT-1", False), ("PAPER-2", True)):
            api(f"/documents/{doc}/access", {"kind": "person", "who": alice, "look_only": look})
        bob, m = mail_from_bob(api)
        (me / "Downloads" / "copy of contract.txt").write_text("Fwd: see below\n" + TEXT, encoding="utf-8")
        (me / "Documents" / "shopping.txt").write_text("milk bread eggs " * 30, encoding="utf-8")
        got = api("/devices", {"account_id": alice, "label": "test laptop"})
        code = got.get("code", "")
        if a.plain:
            code = base64.urlsafe_b64encode(json.dumps({"u": [url], "t": got["token"]}).encode()).decode().rstrip("=")

        def events(kind):
            return [e["detail"] for e in api(f"/accounts/{alice}/timeline") if e["kind"] == kind]
        app = subprocess.Popen(agent, env=env)
        time.sleep(8 if a.agent else 3)
        shot(a.out / "1-code.png")
        keys(text=code)
        keys("Return")
        time.sleep(4)
        shot(a.out / "2-notice.png")
        if events("finding.device") or events("notice.answered"):
            raise SystemExit("FAIL something was recorded before the person agreed")
        print("PASS nothing is recorded while the notice is on the screen", flush=True)
        keys("Tab", "Return")                       # from "I do not agree" to "I am 18 or older and I agree"
        wait("the server has the agreement", lambda: [d for d in events("notice.answered") if d["answer"] == "agreed"])
        time.sleep(2)
        keys("Tab", "Tab", "Tab", "Return")         # past "Mail", "Documents" and "Hand in a copy" to "Check now": also on battery
        found = wait("the background process reports the copy", lambda: events("finding.device"), 90)
        if [f["path"] for f in found] != ["Downloads/copy of contract.txt"]:
            raise SystemExit(f"FAIL wrong findings: {found}")
        time.sleep(3)
        shot(a.out / "3-running.png")
        keys("shift+Tab", "Return")                 # "Hand in a copy"
        time.sleep(1.5)
        keys(text="a group chat")
        keys("Tab")
        keys(text=TEXT[:900])
        keys("Tab", "Return")                       # "Hand in"
        wait("the person hands in a text", lambda: [(r["matches"], r["source"]) for r in events("report.received")] == [(1, "a group chat")], 60)
        time.sleep(1.5)
        shot(a.out / "3e-hand-in.png")
        keys("Tab", "Tab", "Tab", "Return")         # past "Choose files" and "Remove files" to "Back"
        time.sleep(1.5)
        keys("shift+Tab", "Return")                 # before "Mail": "Light colours"
        time.sleep(1.5)
        shot(a.out / "3-light.png")
        keys("Return")                              # "Dark colours"
        time.sleep(1)
        keys("Tab", "Tab", "Return")                # "Documents"
        time.sleep(3)
        shot(a.out / "3f-documents.png")
        keys("Return")                              # the first one is chosen already
        time.sleep(3)
        keys("Return", title="Save the document")
        wait("the app signs for a document, opens it and saves it", lambda: (me / "CONTRACT-1.txt").exists() and (me / "CONTRACT-1.txt").read_text() == TEXT, 60)
        if not [e for e in events("document.released") if e.get("receipt", {}).get("ack")]:
            raise SystemExit("FAIL the receipt is not signed by the person")
        time.sleep(1.5)
        shot(a.out / "3g-opened.png")
        keys("Down", "Return")                      # the one that may only be looked at
        wait("the page is asked for", lambda: [e for e in events("document.released") if e["session_id"].startswith("view:")], 60)
        time.sleep(3)
        shot(a.out / "3h-look.png")
        if os.name == "nt" and not kept_from_screenshots("LeakTrace: Board paper"):
            raise SystemExit("FAIL the page can be taken in a screenshot")
        keys("Return", title="LeakTrace: Board paper")       # "Close"
        time.sleep(1)
        keys("Tab", "Tab", "Tab", "Return")         # past "Open" and "Back" to "Receipts"
        kept = home / "server.json"
        wait("the app finds its receipts in the server's log", lambda: len(json.loads(kept.read_text())["in_log"]) == 2, 30)
        time.sleep(2)
        shot(a.out / "3i-receipts.png")
        keys("Return")                              # the newest one is chosen already
        time.sleep(3)
        keys("Return", title="Save the receipt")
        wait("a receipt is saved", lambda: [json.loads(p.read_text())["log_index"] for p in me.glob("receipt-*.json")], 30)
        keys("Tab", "Tab", "Return")                # past "Save it" to "Back"
        time.sleep(3)
        keys("Tab", "Tab", "Tab", "Tab", "Return")  # to "My keys"
        time.sleep(1.5)
        keys(text=PHRASE)
        keys("Tab")
        keys(text=PHRASE)
        shot(a.out / "3j-keys.png")
        keys("Tab", "Return")                       # "Save a backup"
        time.sleep(4)
        keys("Return", title="Save the backup")
        [backup] = wait("the keys are saved under a passphrase", lambda: [json.loads(p.read_text()) for p in me.glob("leaktrace-keys-*.json")], 30)
        if (backup["kind"], backup["key_id"]) != ("leaktrace-keys", (home / "my-keys" / "enrolled").read_text().strip()):
            raise SystemExit("FAIL these are not the keys of this computer")
        keys("Tab", "Tab", "Return")                # past "Bring keys" to "Back"
        time.sleep(3)
        keys("Tab", "Tab", "Return")                # "Open", "Back"
        time.sleep(1.5)
        keys("Tab", "Tab", "Tab", "Tab", "Return")  # past "Mail", "Documents", "Hand in" and "Check now" to "See my data"
        time.sleep(3)
        shot(a.out / "3k-my-data.png")
        keys("Tab", "Tab", "Return")                # past "Back" and "Save everything" to "Ask the organisation"
        time.sleep(1.5)
        keys("Down", "Tab")                         # "Correct something that is wrong"
        keys(text="My name is Alicia")
        shot(a.out / "3l-ask.png")
        keys("Tab", "Return")                       # "Send"
        wait("the request arrives", lambda: [(r["kind"], r["text"]) for r in api("/privacy/requests")] == [("correct", "My name is Alicia")], 30)
        time.sleep(1.5)
        keys("Return")                              # "Back"
        time.sleep(1.5)
        keys("Return")                              # "Mail"
        time.sleep(3)
        shot(a.out / "3a-inbox.png")
        keys("Return")                              # the newest message is chosen already
        wait("the message is opened in the app", lambda: api("/mail/unread", token=got["token"])["unread"] == 0, 30)
        time.sleep(1)
        shot(a.out / "3b-message.png")
        keys("Tab", "Tab", "Tab", "Tab", "Return")  # Reply, Delete, Back, the list of files, "Save the file"
        time.sleep(3)
        keys("Return", title="Save the file")       # the name and folder it proposes
        wait("the attached file is saved whole", lambda: (me / "figures.csv").exists() and (me / "figures.csv").read_text() == FIGURES, 30)
        keys("shift+Tab", "shift+Tab", "shift+Tab", "shift+Tab", "Return")      # "Reply"
        time.sleep(1.5)
        keys(text="Thank you")
        shot(a.out / "3c-reply.png")
        keys("Tab", "Return")                       # "Send"
        back = wait("the answer arrives", lambda: api("/mail", token=bob)["messages"], 30)
        if (back[0]["subject"], api(f"/mail/{back[0]['id']}", token=bob)["text"]) != ("Re: Figures", "Thank you"):
            raise SystemExit(f"FAIL wrong answer: {back}")
        time.sleep(2)
        shot(a.out / "3d-sent.png")
        api("/mail", {"to": ["alice"], "subject": "One more", "text": "Hello again.", "files": []}, token=bob)
        (home / "check-now").touch()
        wait("the background process has news", lambda: [n[0] for n in json.loads((home / "status.json").read_text()).get("news", [])] == ["mail"], 60)
        if os.name == "nt":
            try:
                wait("Windows takes notifications from the app", lambda: windows_takes("LeakTrace-Agent.exe"), 15)
            except SystemExit:
                print("Windows knows:", windows_takes.saw, flush=True)
                raise
        time.sleep(3)
        shot(a.out / "3m-notification.png")         # what the system makes of it; Linux without a desktop shows nothing
        app.terminate()                             # closing the window must not stop the checks
        app.wait(20)
        (me / "Documents" / "second copy.txt").write_text(TEXT + " end", encoding="utf-8")
        (home / "check-now").touch()
        wait("checks go on without the window", lambda: len(events("finding.device")) == 2, 90)
        app = subprocess.Popen(agent, env=env)
        time.sleep(8 if a.agent else 3)
        keys("Tab", "Tab", "Tab", "Tab", "Tab", "Tab", "Return")   # "Stop and withdraw"
        wait("the server has the withdrawal", lambda: [d for d in events("notice.answered") if d["answer"] == "withdrawn"])
        time.sleep(3)
        shot(a.out / "4-stopped.png")
        (me / "Downloads" / "third copy.txt").write_text(TEXT + " more", encoding="utf-8")
        time.sleep(8)
        if len(events("finding.device")) != 2:
            raise SystemExit("FAIL something was recorded after the withdrawal")
        print("PASS nothing is recorded after the withdrawal\nALL PASS", flush=True)
    except BaseException:
        shot(a.out / "failed.png")
        raise
    finally:
        for p in (app, srv):
            if p:
                p.terminate()


if __name__ == "__main__":
    main()
