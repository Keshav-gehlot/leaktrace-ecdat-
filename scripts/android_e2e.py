"""Drive the Android app on an emulator or phone the way a person does, against a real `leaktrace start`.

    python scripts/android_e2e.py APP.apk OUT [NEWER.apk]

Needs adb with one connected emulator (10.0.2.2 is this computer as the emulator sees it) and
Python 3.13. Types the code, answers the notice, gives the file permission in the system's own
settings, checks what the server received, restarts the device, lets the app update itself to NEWER.apk (same signer, higher
number), and withdraws. Screenshots go to OUT.
"""
import http.server
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path

from desktop_e2e import FIGURES, TEXT, mail_from_bob, wait
from installer_e2e import free_port
from update_key import NAME, new
from update_key import main as update_key

APP = "org.leaktrace.agent"


def adb(*args: str, check: bool = True) -> str:
    return subprocess.run(["adb", *args], check=check, capture_output=True, text=True, timeout=300).stdout


def nodes() -> list[ET.Element]:
    for _ in range(5):
        out = adb("exec-out", "uiautomator", "dump", "/dev/tty", check=False)
        if "<hierarchy" in out:
            return list(ET.fromstring(out[out.index("<?xml"):out.rindex(">") + 1]).iter("node"))
        time.sleep(1)
    return []


def find(label: str = "", cls: str = ""):
    """The first with this text, or else one that contains it: "Back" is also part of "Save a backup"."""
    of = [n for n in nodes() if n.get("class", "").endswith(cls)]
    same = [n for n in of if n.get("text", "").lower() == label.lower()]
    return next(iter(same if label else of), None) or next((n for n in of if label and label.lower() in n.get("text", "").lower()), None)


def tap(label: str = "", cls: str = "", scroll: bool = True) -> None:
    high = int(re.findall(r"x(\d+)", adb("shell", "wm", "size"))[-1])
    for i in range(18):
        n = find(label, cls)
        if n is not None:
            x1, y1, x2, y2 = map(int, re.findall(r"\d+", n.get("bounds")))
            adb("shell", "input", "tap", str((x1 + x2) // 2), str((y1 + y2) // 2))
            time.sleep(1.5)
            return
        if scroll and i > 2:                                            # down the page, then up again; above a keyboard
            low, up = str(high * 55 // 100), str(high * 25 // 100)
            adb("shell", "input", "swipe", "150", *((low, "150", up) if i < 11 else (up, "150", low)))
        time.sleep(1)
    raise SystemExit(f"FAIL no {label or cls!r} on the screen: {[n.get('text') for n in nodes() if n.get('text')]}")


def type_in(text: str) -> None:
    """adb types key by key and can lose some on a slow emulator, where a person would paste; so look at the result."""
    for size in (60, 20, 5):
        tap(cls="EditText")
        adb("shell", "input", "keycombination", "113", "29")        # Ctrl+A, then Delete
        adb("shell", "input", "keyevent", "67")
        for i in range(0, len(text), size):
            adb("shell", "input", "text", text[i:i + size])
        time.sleep(1)
        got = find(cls="EditText").get("text")
        if got == text:
            return
        print(f"typing in pieces of {size} gave {len(got)} characters instead of {len(text)}", flush=True)
    raise SystemExit("FAIL the code cannot be typed")


def shot(path: Path) -> None:
    with path.open("wb") as f:
        subprocess.run(["adb", "exec-out", "screencap", "-p"], stdout=f, check=False, timeout=60)


def push(name: str, text: str, folder: str = "Download") -> None:
    p = Path(tempfile.mkdtemp()) / "f.txt"
    p.write_text(text, encoding="utf-8")
    for _ in range(30):         # the shared storage comes up some seconds after the phone says it has started
        got = subprocess.run(["adb", "push", str(p), f"/sdcard/{folder}/{name}"], capture_output=True, text=True, timeout=60)
        if got.returncode == 0:
            return
        time.sleep(2)
    raise SystemExit(f"FAIL cannot copy {name} to the phone: {got.stdout}{got.stderr}")


def access() -> str:
    return adb("shell", "appops", "get", APP, "MANAGE_EXTERNAL_STORAGE", check=False).strip().replace("\n", "; ")


def booted() -> bool:
    return adb("shell", "getprop", "sys.boot_completed", check=False).strip() == "1"


def version() -> str:
    return re.search(r"versionName=(\S+)", adb("shell", "dumpsys", "package", APP))[1]


def secure() -> bool:
    """Whether the window of the app on the screen has Android's mark "not in screenshots"."""
    windows = re.split(r"\n\s*Window #\d+ ", adb("shell", "dumpsys", "window", "windows"))
    return any(re.search(r"\bSECURE\b", w) for w in windows if w.partition("\n")[0].find(f"{APP}/") >= 0)


def offer(apk: str) -> str:
    """Publish a version on this computer, as the build does on GitHub; the address for the server."""
    folder = tempfile.mkdtemp()
    shutil.copy(apk, Path(folder) / "LeakTrace-Agent.apk")
    os.environ[NAME] = new()
    number = ".".join([*version().split(".")[:-1], str(int(version().split(".")[-1]) + 1)])
    update_key(["sign", folder, number, "0" * 40], beside=Path(folder) / "none")
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), lambda *a: http.server.SimpleHTTPRequestHandler(*a, directory=folder))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return f"http://127.0.0.1:{srv.server_address[1]}/"


def main(apk: str, out: Path, newer: str = "") -> None:
    out.mkdir(parents=True, exist_ok=True)
    start = [sys.executable, "-u", "-m", "leaktrace", "start", "--no-browser", "--home", tempfile.mkdtemp(), "--port", str(free_port()),
             "--device-port", str(free_port()), "--address", "10.0.2.2"]
    srv = subprocess.Popen(start, stdout=subprocess.PIPE, text=True, env=os.environ | {"LEAKTRACE_UPDATES": "off"})
    try:
        url = srv.stdout.readline().split(": ", 1)[1].strip().rstrip("/")
        admin = srv.stdout.readline().split(": ", 1)[1].strip()

        def api(path, body=None, token=admin):
            req = urllib.request.Request(url + path, data=None if body is None else json.dumps(body).encode(),
                                         headers={"Authorization": f"Bearer {token}"})
            with urllib.request.urlopen(req, timeout=20) as r:
                return json.loads(r.read())
        api("/privacy/policy", {"organisation": "Example Org", "contact": "privacy@example.org"})
        alice = api("/accounts", {"name": "Alice"})["account_id"]
        api("/documents", {"doc_id": "CONTRACT-1", "title": "Supply contract", "text": TEXT})
        api("/documents", {"doc_id": "PAPER-2", "title": "Board paper", "text": "Only for the board. " * 40})
        for doc, look in (("CONTRACT-1", False), ("PAPER-2", True)):
            api(f"/documents/{doc}/access", {"kind": "person", "who": alice, "look_only": look})
        device = api("/devices", {"account_id": alice, "label": "test phone"})
        code = device["code"]
        bob, _ = mail_from_bob(api)

        def events(kind):
            return [e["detail"] for e in api(f"/accounts/{alice}/timeline") if e["kind"] == kind]

        def answers():
            return [d["answer"] for d in events("notice.answered")]
        push("copy.txt", "Fwd: see below\n" + TEXT)
        push("shopping.txt", "milk bread eggs " * 30)
        adb("install", "-r", apk)
        adb("shell", "am", "start", "-W", "-n", f"{APP}/.MainActivity")
        type_in(code[:-9])
        tap("Continue", "Button")
        wait("a code that was not copied whole is refused where the person sees it", lambda: find("Copy the whole code again") is not None, 60)
        adb("shell", f"am start -W -a android.intent.action.VIEW -d '{code}'")          # what a camera app does with the QR code
        wait("a link fills in the code", lambda: any(n.get("text") == code for n in nodes()), 30)
        shot(out / "1-code.png")
        tap("Continue", "Button")
        wait("the notice pops up", lambda: find("I do not agree") is not None, 60)
        shot(out / "2-notice.png")
        sizes = []
        for label in ("I do not agree", "I am 18 or older and I agree"):
            x1, y1, x2, y2 = map(int, re.findall(r"\d+", find(label, "Button").get("bounds")))
            sizes.append((x2 - x1, y2 - y1))
        if sizes[0] != sizes[1]:
            raise SystemExit(f"FAIL the two answers are not equally large on the screen: {sizes}")
        print("PASS both answers are whole and equally large", flush=True)
        adb("shell", "input", "keyevent", "BACK")
        time.sleep(1)
        if find("I do not agree") is None or answers() or events("finding.device"):
            raise SystemExit("FAIL the notice can be skipped, or something was recorded before the answer")
        print("PASS the notice cannot be skipped and nothing is recorded meanwhile", flush=True)
        tap("I am 18 or older and I agree")
        wait("the server has the agreement", lambda: answers() == ["agreed"])
        if find("Allow", "Button") is not None and find("Allow access to files") is None:
            tap("Allow", "Button", scroll=False)            # Android's own question about notifications
        tap("Allow access to files", "Button")
        shot(out / "3-permission.png")
        tap("Allow access to manage all files")         # the row; its switch has another name on each Android version
        adb("shell", "input", "keyevent", "BACK")
        wait("the app says it is active", lambda: find("LeakTrace is active") is not None)
        tap("Check now", "Button")
        found = wait("the phone reports the copy", lambda: events("finding.device"), 120)
        if [f["path"] for f in found] != ["Download/copy.txt"]:
            raise SystemExit(f"FAIL wrong findings: {found}")
        time.sleep(4)
        shot(out / "4-active.png")
        for sign, picture in (("Light colours", "4-light.png"), ("Dark colours", "4-dark.png")):        # an icon: it has a description, no text
            n = next((n for n in nodes() if n.get("content-desc") == sign), None)
            if n is None:
                raise SystemExit(f"FAIL no button for {sign!r}")
            x1, y1, x2, y2 = map(int, re.findall(r"\d+", n.get("bounds")))
            adb("shell", "input", "tap", str((x1 + x2) // 2), str((y1 + y2) // 2))
            time.sleep(3)
            wait(f"the app goes on after the change to {sign.lower()}", lambda: find("LeakTrace is active") is not None, 30)
            shot(out / picture)

        tap("Mail (1 new)", "Button")
        wait("the message is in the inbox", lambda: find("New: Figures", "Button") is not None, 30)
        shot(out / "4a-inbox.png")
        tap("New: Figures", "Button")
        wait("the message is opened in the app", lambda: find("Here are the figures.") is not None, 30)
        if api("/mail/unread", token=device["token"])["unread"]:
            raise SystemExit("FAIL the message still counts as unread")
        shot(out / "4b-message.png")
        tap("Save figures.csv", "Button")
        wait("Android asks where the file goes", lambda: find("figures.csv", "EditText") is not None, 30)
        shot(out / "4c-save.png")
        tap("Save", "Button", scroll=False)
        wait("the attached file is saved whole", lambda: adb("shell", "cat", "/sdcard/Download/figures.csv", check=False).replace("\r", "") == FIGURES, 30)
        tap("Reply", "Button")
        tap("Message", "EditText")
        adb("shell", "input", "text", "Thank%syou")
        adb("shell", "input", "keyevent", "BACK")          # closes the keyboard
        time.sleep(1)
        shot(out / "4d-reply.png")
        tap("Send", "Button")
        back = wait("the answer arrives", lambda: api("/mail", token=bob)["messages"], 60)
        if (back[0]["subject"], api(f"/mail/{back[0]['id']}", token=bob)["text"]) != ("Re: Figures", "Thank you"):
            raise SystemExit(f"FAIL wrong answer: {back}")
        wait("the app shows what was sent", lambda: find("Re: Figures", "Button") is not None, 30)
        shot(out / "4e-sent.png")
        tap("Back", "Button")
        tap("Documents", "Button")
        wait("the phone lists the person's documents", lambda: find("Open Supply contract", "Button") is not None, 30)
        shot(out / "4g-documents.png")

        def save(name: str, what: str) -> str:
            """Android's own page asks where the file goes; what is in it, and away with it again: a copy in Download would be found."""
            wait(f"Android asks where {name} goes", lambda: find(name, "EditText") is not None, 90)
            full = find(name, "EditText").get("text")
            tap("Save", "Button", scroll=False)
            got = wait(what, lambda: adb("shell", "cat", f"/sdcard/Download/{full}", check=False).replace("\r", ""), 30)
            adb("shell", "rm", f"/sdcard/Download/{full}")
            return got
        tap("Open Supply contract", "Button")
        if save("CONTRACT-1", "the phone signs for a document, opens it and saves it") != TEXT:
            raise SystemExit("FAIL the document is not whole")
        if not [e for e in events("document.released") if e.get("receipt", {}).get("ack")]:
            raise SystemExit("FAIL the receipt is not signed by the person")
        wait("the app offers to show it", lambda: find("Open it in another app", "Button") is not None, 30)
        shot(out / "4i-opened.png")
        tap("Close", "Button", scroll=False)
        tap("Receipts", "Button")
        wait("the phone finds its receipt in the server's log", lambda: find("In the log", "Button") is not None, 60)
        shot(out / "4j-receipts.png")
        tap("Back", "Button")
        tap("My keys", "Button")
        for hint in ("Passphrase, 12", "The same once more"):
            tap(hint, "EditText")
            adb("shell", "input", "text", "seven-grey-kites")
        adb("shell", "input", "keyevent", "BACK")          # closes the keyboard
        time.sleep(1)
        shot(out / "4k-keys.png")
        tap("Save a backup", "Button")
        kept = json.loads(save("leaktrace-keys-", "the keys are saved under the passphrase"))
        if (kept["kind"], kept["version"]) != ("leaktrace-keys", 2) or find(kept["key_id"][:20]) is None:
            raise SystemExit("FAIL these are not the keys on the screen")
        tap("Back", "Button")
        wait("the phone lists the documents again", lambda: find("Look at Board paper", "Button") is not None, 30)
        if secure():
            raise SystemExit("FAIL this check would not notice a page without protection")
        tap("Look at Board paper", "Button")
        wait("the page is shown", lambda: any("Page 1 of 1 of Board paper" == n.get("content-desc") for n in nodes()), 60)
        if not [e for e in events("document.released") if e["session_id"].startswith("view:")]:
            raise SystemExit("FAIL looking left no receipt")
        if not secure():
            raise SystemExit("FAIL the page can be taken in a screenshot")
        print("PASS Android leaves the page out of screenshots", flush=True)
        shot(out / "4h-look-in-a-screenshot.png")
        adb("shell", "input", "keyevent", "BACK")
        wait("back to the list, and the protection ends", lambda: find("Look at Board paper", "Button") is not None and not secure(), 30)

        adb("shell", "input", "keyevent", "BACK")
        tap("See my data", "Button")
        wait("the person reads what is recorded", lambda: any("You got the document CONTRACT-1" in (n.get("text") or "") for n in nodes()), 60)
        shot(out / "4l-my-data.png")
        tap("Close", "Button", scroll=False)
        tap("Ask the organisation", "Button")
        tap("Correct something that is wrong", "Button")
        wait("a request arrives", lambda: [r["kind"] for r in api("/privacy/requests")] == ["correct"], 30)
        shot(out / "4m-ask.png")
        adb("shell", "input", "keyevent", "BACK")

        def background(what: str, count: int) -> None:
            def ran() -> bool:
                said.append(adb("shell", "cmd", "jobscheduler", "run", "-f", APP, "1", check=False).strip())
                time.sleep(5)
                return len(events("finding.device")) == count
            said: list[str] = []
            try:
                wait(what, ran, 180)
            except BaseException:
                print("Android said:", said[:1], said[-1:], "- found:", [f["path"] for f in events("finding.device")],
                      "- file access:", access(), "- the server knows:", api("/devices"), flush=True)
                adb("shell", "am", "start", "-W", "-n", f"{APP}/.MainActivity", check=False)
                time.sleep(6)
                raise
        adb("shell", "input", "keyevent", "HOME")
        push("second.txt", TEXT + " end", "Documents")
        api("/mail", {"to": ["alice"], "subject": "One more", "text": "Hello again.", "files": []}, token=bob)
        background("the background job reports a copy with the app closed", 2)

        def notes() -> list[str]:
            return re.findall(r"android\.(?:title|text)=\S+ \((.*)\)", adb("shell", "dumpsys", "notification", "--noredact", check=False))
        wait("Android tells the person about new mail", lambda: "New mail in LeakTrace" in notes(), 60)
        told = notes()
        if any("One more" in t or "Bob" in t for t in told):
            raise SystemExit(f"FAIL wrong notifications: {told}")
        adb("shell", "am", "start", "-W", "-n", f"{APP}/.MainActivity")
        # what "Share" in a chat app does; the page opens although the app was on its mail page
        adb("shell", f"am start -W -a android.intent.action.SEND -t text/plain -n {APP}/.MainActivity --es android.intent.extra.TEXT '{TEXT}'")
        wait("text shared from another app is on the hand-in page", lambda: find("Hand in a copy") is not None, 30)
        shot(out / "4f-hand-in.png")
        if events("report.received"):
            raise SystemExit("FAIL sharing alone handed it in")
        tap("Hand in", "Button")
        wait("the person hands it in", lambda: [r["matches"] for r in events("report.received")] == [1], 60)
        wait("the app says what came out", lambda: any("matches a protected document" in (n.get("text") or "") for n in nodes()), 30)
        for _ in range(4):
            time.sleep(2)
            if find("LeakTrace is active") is None:
                adb("shell", "input", "keyevent", "BACK")
        tap("Allow automatic updates", "Button")
        tap("Allow from this source")
        wait("the person allows updates once", lambda: "allow" in adb("shell", "appops", "get", APP, "REQUEST_INSTALL_PACKAGES", check=False), 30)
        adb("shell", "input", "keyevent", "BACK")
        wait("the app does not ask for it again", lambda: find("Mail", "Button") is not None and find("Allow automatic updates") is None, 30)
        adb("shell", "input", "keyevent", "HOME")
        print("file access before the restart:", access(), flush=True)
        adb("shell", "svc", "power", "reboot", check=False)     # as with the power button; "adb reboot" is like pulling the battery
        time.sleep(20)
        adb("wait-for-device")
        wait("the phone has restarted", booted, 240)
        time.sleep(25)
        print("file access after the restart:", access(), flush=True)
        push("third.txt", TEXT + " third")
        background("the background job is still there after a restart, without opening the app", 3)
        count = 3
        if newer:
            before = version()
            srv.terminate()
            srv.wait(20)
            srv = subprocess.Popen(start, stdout=subprocess.PIPE, text=True, env=os.environ | {"LEAKTRACE_UPDATE_SOURCE": offer(newer)})
            srv.stdout.readline()
            def updated() -> bool:
                adb("shell", "cmd", "jobscheduler", "run", "-f", APP, "1", check=False)
                time.sleep(8)
                return version() != before
            wait("the app updates itself in the background, without a question", updated, 240)
            print("version", before, "->", version(), "- file access:", access(), flush=True)
            push("after.txt", TEXT + " after")
            background("the new version goes on by itself: same agreement, same job", 4)
            count = 4
        adb("shell", "cmd", "statusbar", "expand-notifications")
        time.sleep(2)
        shot(out / "5-notification.png")
        adb("shell", "cmd", "statusbar", "collapse")
        adb("shell", "am", "start", "-W", "-n", f"{APP}/.MainActivity")
        tap("Stop and withdraw", "Button")
        wait("the server has the withdrawal", lambda: answers()[-1] == "withdrawn")
        wait("the app says it is not running", lambda: find("LeakTrace is not running") is not None)
        shot(out / "6-stopped.png")
        push("fourth.txt", TEXT + " fourth")
        answer = subprocess.run(["adb", "shell", "cmd", "jobscheduler", "run", "-f", APP, "1"], capture_output=True, text=True, timeout=60)
        time.sleep(8)
        if len(events("finding.device")) != count or "Could not find job" not in answer.stdout + answer.stderr:
            raise SystemExit(f"FAIL still active after the withdrawal: {answer.stdout}{answer.stderr}")
        print("PASS the job is gone and nothing is recorded after the withdrawal\nALL PASS", flush=True)
    except BaseException:
        shot(out / "failed.png")
        log = adb("logcat", "-d", "-t", "3000", check=False)
        (out / "logcat.txt").write_text(log, encoding="utf-8")
        # also into the build log, which is easier to reach than the screenshots
        print("On the screen:", [(n.get("class", "").rsplit(".", 1)[-1], n.get("bounds"), n.get("text")[:1500])
                                 for n in nodes() if n.get("text")], flush=True)
        print("Notifications:", re.findall(r"android\.(?:title|text)=\S+ \((.*)\)", adb("shell", "dumpsys", "notification", "--noredact", check=False)), flush=True)
        print("\n".join([x for x in log.splitlines() if re.search(r"leaktrace|python|chaquo|FATAL|PackageInstaller", x, re.I) and not re.search("NodeInfoDumper|executeRunCommand", x)][-60:]), flush=True)
        raise
    finally:
        srv.terminate()


if __name__ == "__main__":
    main(sys.argv[1], Path(sys.argv[2]), *sys.argv[3:])
