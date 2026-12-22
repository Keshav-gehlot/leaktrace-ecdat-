"""LeakTrace Agent: the desktop app a person runs on their own computer (Windows, macOS, Linux).

A window takes the enrolment code, shows the terms and privacy notice, and later shows what the
app does and has recorded, with buttons to stop, to see one's data and to ask for its erasure.
After "I agree" a background process checks the folders the notice names and starts again at
sign-in. When the organisation changes its notice, the background process opens the window again
and checks nothing until the new notice is agreed to.

    LeakTrace-Agent                 the window
    LeakTrace-Agent --background    the background process (started by the window and at sign-in)
"""

from __future__ import annotations

import argparse
import json
import os
import queue
import subprocess
import sys
import threading
import time
from pathlib import Path

from leaktrace.agent import lowest_priority, on_battery
from leaktrace.device import Device, Refused, default_roots
from leaktrace.privacy import as_text

EVERY = 30 * 60      # seconds between background checks
TICK = 2.0           # how soon the background process notices "Check now" or a withdrawal


def home_dir() -> Path:
    base = os.environ.get("LOCALAPPDATA") if os.name == "nt" else None
    return Path(base or Path.home() / ".local" / "share") / "LeakTraceAgent"


def command(*args: str) -> list[str]:
    """How to start this program again, built or from source."""
    return [sys.executable, *([] if getattr(sys, "frozen", False) else ["-m", "leaktrace.device_app"]), *args]


# --- start at sign-in: a normal, visible entry in the system's own list, removed on withdrawal ---
def autostart(on: bool, cmd: list[str]) -> None:
    if os.name == "nt":
        import winreg
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run") as key:
            if on:
                winreg.SetValueEx(key, "LeakTrace Agent", 0, winreg.REG_SZ, subprocess.list2cmdline(cmd))
            else:
                try:
                    winreg.DeleteValue(key, "LeakTrace Agent")
                except FileNotFoundError:
                    pass
        return
    if sys.platform == "darwin":
        import plistlib
        path = Path.home() / "Library/LaunchAgents/org.leaktrace.agent.plist"
        data = plistlib.dumps({"Label": "org.leaktrace.agent", "ProgramArguments": cmd, "RunAtLoad": True})
    else:
        path = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "autostart/leaktrace-agent.desktop"
        line = " ".join('"' + c.replace("\\", "\\\\").replace('"', '\\"') + '"' for c in cmd)
        data = f"[Desktop Entry]\nType=Application\nName=LeakTrace Agent\nExec={line}\n".encode()
    if on:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    else:
        path.unlink(missing_ok=True)


def launch(*args: str) -> None:
    """Start this program as its own process that outlives this one."""
    env = os.environ | {"PYINSTALLER_RESET_ENVIRONMENT": "1"}      # a built program must unpack itself afresh
    how = ({"creationflags": subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP} if os.name == "nt"
           else {"start_new_session": True})
    subprocess.Popen(command(*args), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                     close_fds=True, env=env, **how)


def only_one(home: Path):
    """An open, locked file while this is the only background process; None when another one runs.
    The system drops the lock when the process ends, however it ends."""
    f = open(home / "background.lock", "a+b")
    try:
        if os.name == "nt":
            import msvcrt
            f.seek(0)
            msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        f.close()
        return None
    return f


def background(home: Path, every: float = EVERY) -> int:
    dev = Device(home)                  # makes the folder
    lock = only_one(home)
    if lock is None:
        return 0
    with lock:
        lowest_priority()
        now = home / "check-now"
        while dev.agreed:
            asked = now.exists()
            now.unlink(missing_ok=True)
            try:
                state = dev.check(default_roots(), power=(lambda: False) if asked else on_battery,
                                  sleep=(lambda s: None) if asked else time.sleep)["state"]
            except Exception as e:      # say what went wrong where the person can read it, and go on
                dev.note(state="error", why=repr(e))
                state = "error"
            if state == "notice changed":
                launch()
            end = time.monotonic() + every
            while time.monotonic() < end and dev.agreed and not now.exists():
                time.sleep(TICK)
        dev.check([])                   # tells the server about a withdrawal it has not heard of yet
    return 0


# --- the window ---
class Window:
    def __init__(self, home: Path) -> None:
        import tkinter as tk
        from tkinter import ttk
        self.tk, self.ttk = tk, ttk
        self.dev = Device(home)
        self.root = tk.Tk()
        self.root.title("LeakTrace Agent")
        self.root.minsize(560, 420)
        self.root.option_add("*Font", "TkDefaultFont")
        self.done: queue.Queue = queue.Queue()
        self.page = ttk.Frame(self.root, padding=20)
        self.page.pack(fill="both", expand=True)
        self.root.after(100, self._drain)
        if self.dev.agreed:
            autostart(True, command("--background"))      # also corrects the entry after the program was moved
            launch("--background")
            self.show_status()
        elif self.dev.enrolled:
            self.ask_again()
        else:
            self.show_code()

    # one worker thread per request, so the window never freezes; results come back through a queue
    def work(self, job, then) -> None:
        self.root.config(cursor="watch")

        def go():
            try:
                out = (job(), None)
            except (OSError, Refused, ValueError) as e:
                out = (None, str(e))
            self.done.put((then, out))
        threading.Thread(target=go, daemon=True).start()

    def _drain(self) -> None:
        while not self.done.empty():
            then, (value, error) = self.done.get()
            self.root.config(cursor="")
            then(value, error)
        self.root.after(100, self._drain)

    def clear(self, title: str) -> None:
        for w in self.page.winfo_children():
            w.destroy()
        self.ttk.Label(self.page, text=title, font=("TkDefaultFont", 14, "bold")).pack(anchor="w", pady=(0, 10))

    def line(self, text: str, **kw):
        w = self.ttk.Label(self.page, text=text, wraplength=520, justify="left", **kw)
        w.pack(anchor="w", pady=3)
        return w

    def buttons(self, *items) -> list:
        row, out = self.ttk.Frame(self.page), []
        row.pack(anchor="w", side="bottom", pady=(12, 0))
        for text, fn in items:
            b = self.ttk.Button(row, text=text, command=fn)
            b.bind("<Return>", lambda e, b=b: b.invoke())
            b.pack(side="left", padx=(0, 8))
            out.append(b)
        return out

    def text(self, body: str):
        box = self.ttk.Frame(self.page)
        t = self.tk.Text(box, wrap="word", height=18, width=74, relief="flat", padx=10, pady=8)
        bar = self.ttk.Scrollbar(box, command=t.yview)
        t.config(yscrollcommand=bar.set)
        t.insert("1.0", body)
        t.config(state="disabled")
        bar.pack(side="right", fill="y")
        t.pack(side="left", fill="both", expand=True)
        return box

    # --- pages ---
    def show_code(self, error: str = "") -> None:
        self.clear("Connect this computer")
        self.line("Paste the enrolment code your administrator gave you. You will read the terms and privacy notice "
                  "next. Nothing is checked or recorded before you agree to it.")
        entry = self.tk.Text(self.page, height=5, width=70, wrap="char")
        entry.pack(fill="x", pady=8)
        entry.focus_set()
        note = self.line(error, foreground="#a3271b")

        def go(_=None):
            code = entry.get("1.0", "end")
            note.config(text="Connecting…", foreground="")
            self.work(lambda: self.dev.enrol(code), then)
            return "break"

        def then(notice, error):
            if error:
                note.config(text=error, foreground="#a3271b")
            else:
                self.show_notice(notice)
        entry.bind("<Return>", go)
        entry.bind("<Tab>", lambda e: (e.widget.tk_focusNext().focus_set(), "break")[1])
        self.buttons(("Continue", go))

    def ask_again(self) -> None:
        """Enrolled but not agreed: stopped by the person, or the organisation has a new notice."""
        self.clear("LeakTrace is not running")
        self.line("Fetching the current notice…")
        # check() with nothing to check first tells the server about a withdrawal it has not heard of yet
        self.work(lambda: (self.dev.check([]), self.dev.notice())[1], lambda n, e: self.show_stopped(e) if e else self.show_notice(n))

    def show_notice(self, notice: dict) -> None:
        self.clear(notice["title"])
        no, yes = self.buttons((notice["decline"], lambda: answer(False)), (notice["agree"], lambda: answer(True)))
        self.text(as_text(notice)).pack(fill="both", expand=True)
        self.root.deiconify()
        self.root.lift()
        no.focus_set()                  # neither answer is preselected in favour of agreeing

        def answer(agreed: bool):
            no.config(state="disabled")
            yes.config(state="disabled")
            if agreed:
                self.work(lambda: self.dev.agree(notice["version"]), started)
            else:
                self.work(lambda: self.dev.stop("declined"), lambda v, e: self.show_stopped())

        def started(_, error):
            if error:
                self.show_stopped(error)
                return
            autostart(True, command("--background"))
            launch("--background")
            self.show_status()

    def show_stopped(self, error: str | None = None) -> None:
        autostart(False, [])
        self.clear("LeakTrace is not running")
        self.line("Nothing on this computer is checked or recorded. You can delete the program now.")
        self.line("What was recorded before is kept for the time in the notice, unless you ask for it to be erased.")
        if error:
            self.line(error, foreground="#a3271b")
        self.buttons(("Read the notice again", self.ask_again), ("See my data", self.show_data),
                     ("Ask for erasure", self.ask_erase), ("Use another code", self.show_code))[0].focus_set()

    def show_status(self) -> None:
        self.clear("LeakTrace is running in the background")
        org = next((s["text"][0] for s in self.dev.saved_notice().get("sections", [])[:1]), "")
        self.line(f"For: {org}")
        self.line("Folders: " + (", ".join(p.name for p in default_roots()) or "none found"))
        state = self.line("")
        said = self.line("")
        self.buttons(("Check now", lambda: self._check_now(said)), ("See my data", self.show_data),
                     ("Read the notice", lambda: self.show_text("Terms and privacy notice", as_text(self.dev.saved_notice()))),
                     ("Stop and withdraw", self.withdraw))[0].focus_set()

        def tick():
            if not state.winfo_exists():
                return
            if not self.dev.agreed:
                self.ask_again()
                return
            s = self.dev.status()
            last = s.get("last", {})
            when = time.strftime("%d %b %Y, %H:%M", time.localtime(s["at"])) if s.get("at") else "not yet"
            state.config(text=f"State: {s.get('state', 'starting')}. Last contact or check: {when}.\n"
                              f"Files read in the last check: {last.get('read', 0)}. Matching files reported so far: {s.get('found', 0)}."
                              + (f"\n{s['why']}" if s.get("why") else ""))
            self.root.after(1500, tick)
        tick()

    def _check_now(self, said) -> None:
        (self.dev.home / "check-now").touch()
        launch("--background")          # does nothing when it is already running
        said.config(text="A check was asked for. The state above changes when it ends.")

    def show_text(self, title: str, body: str) -> None:
        self.clear(title)
        self.buttons(("Back", self.back))[0].focus_set()
        self.text(body).pack(fill="both", expand=True)

    def back(self) -> None:
        self.show_status() if self.dev.agreed else self.show_stopped()

    def show_data(self) -> None:
        self.work(self.dev.my_data, lambda d, e: self.show_text("What is recorded about you", e or self._save_copy(d)))

    def _save_copy(self, data: dict) -> str:
        path = self.dev.home / "my-data.json"
        body = json.dumps(data, indent=2, ensure_ascii=False)
        path.write_text(body, encoding="utf-8")
        return f"A copy was saved to {path}\n\n{body}"

    def ask_erase(self) -> None:
        self.work(lambda: self.dev.ask("erase"), lambda v, e: self.show_text(
            "Erasure", e or "Your request was sent. You get an answer within the time in the notice; it appears under "
                            "\"See my data\"."))

    def withdraw(self) -> None:
        self.work(self.dev.stop, lambda told, e: self.show_stopped(
            e or (None if told else "The server could not be reached. It is told the next time you open this window.")))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="LeakTrace-Agent", description="LeakTrace device app")
    ap.add_argument("--background", action="store_true", help="check in the background (started by the window)")
    a = ap.parse_args(argv)
    if a.background:
        return background(home_dir())
    Window(home_dir()).root.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
