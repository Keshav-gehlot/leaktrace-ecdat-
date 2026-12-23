"""LeakTrace Agent: the desktop app a person runs on their own computer (Windows, macOS, Linux).

A window takes the enrolment code, shows the terms and privacy notice, and later shows what the
app does and has recorded, with buttons to stop, to see one's data and to ask for its erasure.
It also has LeakTrace's own mail: read, write, attach and save files. And it opens the person's
documents with keys that stay on this computer, so no page from the server is needed for that.
After "I agree" a background process checks the folders the notice names and starts again at
sign-in. When the organisation changes its notice, the background process opens the window again
and checks nothing until the new notice is agreed to.

    LeakTrace-Agent                 the window
    LeakTrace-Agent --background    the background process (started by the window and at sign-in)
    LeakTrace-Agent --leave         stop, withdraw and forget this device (the uninstaller runs it)

Removing the program is a withdrawal too: a background process whose program file is gone for a
minute does the same as --leave. When an update replaced the file, it starts the new one.
The background process also asks the person's server for updates (update.py) and installs them
while the window is closed.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import plistlib      # here and not where it is used: once the program is removed, nothing more can be loaded from it
import queue
import secrets
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

from leaktrace import update
from leaktrace.agent import lowest_priority, on_battery
from leaktrace.device import Device, Refused, default_roots, safe_name, save_from_mail
from leaktrace.privacy import as_text

EVERY = 30 * 60      # seconds between background checks
RETRY = 60           # seconds until the next check when the server did not answer; twice as long after each further one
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


def hide_from_screenshots(win) -> bool:
    """Windows can leave a window out of screenshots, recordings and shared screens. macOS and Linux offer a program like
    this no such switch. True when it is on. A camera sees the screen in any case."""
    if os.name != "nt":
        return False
    import ctypes
    from ctypes import wintypes
    user = ctypes.windll.user32
    user.GetAncestor.argtypes, user.GetAncestor.restype = (wintypes.HWND, wintypes.UINT), wintypes.HWND
    user.SetWindowDisplayAffinity.argtypes = (wintypes.HWND, wintypes.DWORD)
    win.update_idletasks()
    top = user.GetAncestor(win.winfo_id(), 2)
    return any(user.SetWindowDisplayAffinity(top, how) for how in (0x11, 1))    # left out, or black before Windows 10 2004


def only_one(home: Path, name: str = "background.lock"):
    """An open, locked file while this is the only background process (or window); None when another one runs.
    The system drops the lock when the process ends, however it ends."""
    f = open(home / name, "a+b")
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


def leave(home: Path, wait: float = 60, again: float = 15) -> int:
    """The program is being removed from this computer: end the checks, say so to the server, forget the device.
    ``again``: for how long to go on telling a server that does not answer."""
    autostart(False, [])
    if not home.is_dir():
        return 0
    dev = Device(home)
    told = not dev.enrolled or dev.stop()
    end = time.monotonic() + again
    while not told and time.monotonic() < end:
        time.sleep(min(3, again))
        told = dev.tell_stopped()
    end = time.monotonic() + wait
    while (lock := only_one(home)) is None and time.monotonic() < end:      # the background process notices within TICK
        time.sleep(0.5)
    if lock:
        lock.close()
    if told:            # otherwise the folder stays: a later start still has to tell the server
        shutil.rmtree(home, ignore_errors=True)
    return 0


def take_update(dev: Device, me: dict) -> bool:
    """Install a newer version if the server has one. True: this process must end now and is started again."""
    folder = dev.home / "update"
    got = update.from_server(dev, me, folder)
    if got is None:
        return False
    package, signed, version = got
    server = Path(sys.executable).with_name("leaktrace.exe")
    if os.name == "nt" and update.in_use(server):       # one installer brings both, and the server starts it when it is ready
        return False
    window = only_one(dev.home, "window.lock")
    if window is None:                                  # the person may be writing a message: wait until it is closed
        dev.note(update=version)
        return False
    window.close()
    tries = update.Tries(folder)
    if not tries.may(version):
        return False
    tries.count(version)
    if os.name == "nt":
        update.setup_windows(package, "--background", dict(os.environ))
        return True
    update.hand_over(package, signed)
    return False


def background(home: Path, every: float = EVERY) -> int:
    dev = Device(home)                  # makes the folder
    lock = only_one(home)
    if lock is None:
        return 0
    own, file, me, ask, away = update.Program(), "same", update.installed(), 0.0, 0
    if me:
        dev.note(version=me["version"], update="")
        try:                            # the installer of this version has done its work
            (home / "update" / me["package"]).unlink(missing_ok=True)
        except OSError:                 # Windows, while it is still ending: next time
            pass
    with lock:
        lowest_priority()
        now = home / "check-now"
        while dev.agreed and file == "same":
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
            away = away + 1 if state == "offline" else 0         # a server that restarts is back soon, one at the office only later
            end = time.monotonic() + (min(every, RETRY * 2 ** min(away - 1, 20)) if away else every)
            # The program's own file first: once it was replaced, this process may not be able to load the rest of itself,
            # and a file it could not read would count as checked. The new program does the check that was asked for.
            while dev.agreed and (file := own.state()) == "same" and (own.missing or time.monotonic() < end and not now.exists()):
                if update.able(me) and not own.missing and time.monotonic() >= ask:
                    ask = time.monotonic() + update.EVERY
                    try:
                        if take_update(dev, me):
                            return 0
                    except (OSError, ValueError, Refused) as e:     # no server or a damaged file: ask again later
                        dev.note(no_update=str(e))
                time.sleep(TICK)
        if file == "same":
            dev.check([])               # tells the server about a withdrawal it has not heard of yet
    if file == "updated":
        time.sleep(5 * TICK)            # until the new file is written to its end
        own = update.Program()
        while own.now() is None and own.state() != "removed":       # removed right after the update
            time.sleep(TICK)
        if own.now() is not None:
            launch("--background")
            return 0
        file = "removed"
    return leave(home, again=300) if file == "removed" else 0         # nobody waits for this process, so it can be patient


# --- the window ---
class Window:
    def __init__(self, home: Path) -> None:
        import tkinter as tk
        from tkinter import ttk

        from leaktrace import device_look as look
        if os.name == "nt":                 # draw in the screen's own pixels instead of being enlarged by Windows
            import ctypes
            try:
                ctypes.windll.shcore.SetProcessDpiAwareness(1)
            except (OSError, AttributeError):
                pass
        self.tk, self.ttk, self.kit = tk, ttk, look
        self.dev = Device(home)
        self.open = only_one(home, "window.lock")       # no update while the window is open
        self.root = tk.Tk()
        self.root.title("LeakTrace Agent")
        self.look = look.Look(self.root, light=(home / "light").exists())
        px = self.look.px
        self.root.geometry(f"{px(780)}x{px(610)}")
        self.root.minsize(px(700), px(540))
        self.turn = 0                   # counts the pages shown, so a late answer does not replace a newer page
        self.done: queue.Queue = queue.Queue()
        bar = tk.Frame(self.root, bg=self.c["bg"])
        bar.pack(fill="x", padx=px(28), pady=(px(20), 0))
        self.mark = tk.PhotoImage(master=self.root, width=px(26), height=px(26))
        tk.Label(bar, image=self.mark, bg=self.c["bg"], bd=0).pack(side="left")
        tk.Label(bar, text="LeakTrace", font=self.look.bold, bg=self.c["bg"], fg=self.c["ink"]).pack(side="left", padx=px(9))
        self.look.run(700, lambda t: self.look.mark(self.mark, self.c["bg"], t))
        self.icon = tk.PhotoImage(master=self.root, width=64, height=64)
        self.look.mark(self.icon, look.DARK["bg"])
        self.root.iconphoto(True, self.icon)
        self.other = look.Button(self.look, bar, "Dark colours" if self.c is look.LIGHT else "Light colours", self.turn_light)
        self.other.pack(side="right")
        self.stage = tk.Frame(self.root, bg=self.c["bg"])
        self.stage.pack(fill="both", expand=True, padx=px(28), pady=(px(12), px(22)))
        self.page = tk.Frame(self.stage, bg=self.c["bg"])
        self.root.after(100, self._drain)
        if self.dev.agreed:
            autostart(True, command("--background"))      # also corrects the entry after the program was moved
            launch("--background")
            self.show_status()
        elif self.dev.enrolled:
            self.ask_again()
        else:
            self.show_code()

    @property
    def c(self) -> dict:
        return self.look.c

    def turn_light(self) -> None:
        light = self.c is self.kit.DARK
        (self.dev.home / "light").touch() if light else (self.dev.home / "light").unlink(missing_ok=True)
        self.look.repaint(light)
        self.look.mark(self.mark, self.c["bg"])
        self.other.set(text="Dark colours" if light else "Light colours")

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

    def load(self, job, then) -> None:
        """work(), but forgotten when the person has gone to another page meanwhile."""
        turn = self.turn
        self.work(job, lambda v, e: then(v, e) if self.turn == turn else None)

    def _drain(self) -> None:
        while not self.done.empty():
            then, (value, error) = self.done.get()
            self.root.config(cursor="")
            then(value, error)
        self.root.after(100, self._drain)

    # --- the parts of a page ---
    def clear(self, title: str) -> None:
        """A new page comes up from below while its heading takes on its colour; the old one is gone at once."""
        self.turn += 1
        self.page.destroy()
        self.page = page = self.tk.Frame(self.stage, bg=self.c["bg"])
        page.place(x=0, y=0, relwidth=1, relheight=1)
        head = self.tk.Label(page, text=title, font=self.look.big, bg=self.c["bg"], fg=self.c["bg"], anchor="w", justify="left", wraplength=self.look.px(680))
        head.pack(fill="x", pady=(0, self.look.px(10)))
        far = self.look.px(22)

        def step(t):
            page.place_configure(y=round(far * (1 - t)))
            head.config(fg=self.kit.mix(self.c["bg"], self.c["ink"], t * 1.4))
        self.look.run(300, step)

    def line(self, text: str, parent=None, soft: bool = False, bad: bool = False, side: str = "top"):
        w = self.tk.Label(parent or self.page, text=text, bg=(parent or self.page)["bg"], fg=self.c["bad" if bad else "soft" if soft else "ink"], font=self.look.text,
                          wraplength=self.look.px(660), justify="left", anchor="w")
        w.pack(anchor="w", pady=self.look.px(4), side=side)
        return w

    def tell(self, w, text: str, bad: bool = False) -> None:
        """Change a line; its new text takes on its colour."""
        w.config(text=text)
        to = self.c["bad" if bad else "soft"]
        self.look.run(260, lambda t: w.config(fg=self.kit.mix(w["bg"], to, .25 + .75 * t)))
        if bad:
            self.look.shake(w)

    def buttons(self, *items) -> list:
        """(text, function) or (text, function, kind) from left to right at the foot of the page, in two rows if one is too short."""
        foot, out, left = self.tk.Frame(self.page, bg=self.c["bg"]), [], 0
        foot.pack(anchor="w", side="bottom", pady=(self.look.px(14), 0))
        for text, fn, *kind in items:
            b = self.kit.Button(self.look, foot, text, fn, *kind)
            left -= b.winfo_reqwidth() + self.look.px(5)
            if left < 0:                # the narrowest window has 644, and "Mail" can become "Mail (12 new)"
                row = self.tk.Frame(foot, bg=self.c["bg"])
                row.pack(anchor="w", pady=(self.look.px(5) if out else 0, 0))
                row.lower()             # behind the buttons, which are not its children
                left = self.look.px(560) - b.winfo_reqwidth()
            b.pack(in_=row, side="left", padx=(0, self.look.px(5)))
            out.append(b)
        return out

    def text(self, body: str, read=None):
        """A long text in a card. read: called with how far it has been scrolled, 0 to 1."""
        card = self.kit.Card(self.look, self.page, 6)
        box = card.put(self.tk.Frame(card, bg=self.c["card"]))
        t = self.tk.Text(box, wrap="word", height=8, width=40, relief="flat", bd=0, highlightthickness=0, padx=self.look.px(12), pady=self.look.px(8), font=self.look.text, bg=self.c["card"],
                         fg=self.c["ink"], insertbackground=self.c["accent"], selectbackground=self.c["fill"], selectforeground=self.c["on"], spacing1=self.look.px(2), spacing3=self.look.px(3))
        bar = self.ttk.Scrollbar(box, command=t.yview)

        def moved(a, b):
            bar.set(a, b)
            if read:
                read(1.0 if float(b) - float(a) > .999 else float(a) / (1 - (float(b) - float(a))))
        t.config(yscrollcommand=moved)
        t.insert("1.0", body)
        t.config(state="disabled")
        bar.pack(side="right", fill="y")
        t.pack(side="left", fill="both", expand=True)
        card.words = t
        return card

    def seal(self, on: bool) -> None:
        self.kit.Seal(self.look, self.page, on).pack(anchor="w", pady=(0, self.look.px(10)))

    # --- pages ---
    def show_code(self, error: str = "") -> None:
        self.clear("Connect this computer")
        self.line("Paste the enrolment code your administrator gave you. You will read the terms and privacy notice "
                  "next. Nothing is checked or recorded before you agree to it.", soft=True)
        card = self.kit.Card(self.look, self.page, 10, field=True)
        entry = card.put(self.tk.Text(card, height=6, width=40, wrap="char", relief="flat", bd=0, highlightthickness=0, font=self.look.data, bg=self.c["card"], fg=self.c["ink"],
                                      insertbackground=self.c["accent"], selectbackground=self.c["fill"], selectforeground=self.c["on"]), grow=True)
        card.pack(fill="x", pady=self.look.px(10))
        entry.focus_set()
        note = self.line(error, bad=True)

        def go(_=None):
            code = entry.get("1.0", "end")
            self.tell(note, "Connecting…")
            more.set(busy=True)
            self.work(lambda: self.dev.enrol(code), then)
            return "break"

        def then(notice, error):
            if error:
                more.set(busy=False)
                self.tell(note, error, bad=True)
            else:
                self.show_notice(notice)
        entry.bind("<Return>", go)
        entry.bind("<Tab>", lambda e: (more.focus_set(), "break")[1])
        more, = self.buttons(("Continue", go, "main"))

    def ask_again(self) -> None:
        """Enrolled but not agreed: stopped by the person, or the organisation has a new notice."""
        self.clear("LeakTrace is not running")
        self.line("Fetching the current notice…", soft=True)
        # check() with nothing to check first tells the server about a withdrawal it has not heard of yet
        self.work(lambda: (self.dev.check([]), self.dev.notice())[1], lambda n, e: self.show_stopped(e) if e else self.show_notice(n))

    def show_notice(self, notice: dict) -> None:
        self.clear(notice["title"])
        # both answers look the same, and neither is preselected in favour of agreeing
        no, yes = self.buttons((notice["decline"], lambda: answer(False)), (notice["agree"], lambda: answer(True)))
        far = self.kit.Progress(self.look, self.page)
        far.pack(fill="x", pady=(0, self.look.px(8)))
        self.text(as_text(notice), far.set).pack(fill="both", expand=True)
        self.root.deiconify()
        self.root.lift()
        no.focus_set()

        def answer(agreed: bool):
            for b in (no, yes):
                b.set(on=False)
            (yes if agreed else no).set(busy=True)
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
        self.seal(False)
        self.line("Nothing on this computer is checked or recorded. You can delete the program now.")
        self.line("What was recorded before is kept for the time in the notice, unless you ask for it to be erased.", soft=True)
        if error:
            self.line(error, bad=True)
        self.buttons(("Read the notice again", self.ask_again), ("See my data", self.show_data),
                     ("Ask for erasure", self.ask_erase), ("Use another code", self.show_code))[0].focus_set()

    def show_status(self) -> None:
        self.clear("LeakTrace is running")
        self.seal(True)
        org = next((s["text"][0] for s in self.dev.saved_notice().get("sections", [])[:1]), "")
        card = self.kit.Card(self.look, self.page, 18)
        grid = card.put(self.tk.Frame(card, bg=self.c["card"]), grow=True)
        grid.columnconfigure(1, weight=1)
        facts = {}
        for i, name in enumerate(("For", "Folders", "State", "Last contact or check", "Files read last time", "Matching files reported", "Version")):
            self.tk.Label(grid, text=name, font=self.look.text, bg=self.c["card"], fg=self.c["soft"], anchor="w").grid(row=i, column=0, sticky="nw", padx=(0, self.look.px(24)), pady=self.look.px(4))
            facts[name] = self.tk.Label(grid, font=self.look.data if i > 2 else self.look.text, bg=self.c["card"], fg=self.c["ink"], anchor="w", justify="left", wraplength=self.look.px(430))
            facts[name].grid(row=i, column=1, sticky="nw", pady=self.look.px(4))
        facts["For"].config(text=org)
        facts["Folders"].config(text=", ".join(p.name for p in default_roots()) or "none found")
        card.pack(fill="x")
        said = self.line("", soft=True)
        mail, *_ = self.buttons(("Mail", self.show_mail, "main"), ("Documents", self.show_documents), ("Hand in a copy", self.hand_in), ("Check now", lambda: self._check_now(said)),
                                ("See my data", self.show_data), ("Notice", lambda: self.show_text("Terms and privacy notice", as_text(self.dev.saved_notice()))),
                                ("Stop and withdraw", self.withdraw))
        mail.focus_set()
        self.load(self.dev.unread_mail, lambda n, e: mail.set(text=f"Mail ({n} new)") if n else None)
        shown: dict = {}

        def show(name: str, value) -> None:
            """A changed number runs to its new value, a changed word lights up."""
            old, shown[name] = shown.get(name), value
            if old == value:
                return
            w = facts[name]
            if isinstance(value, int):
                self.look.run(600, lambda t: w.config(text=f"{round((old or 0) + (value - (old or 0)) * t):,}"))
            else:
                w.config(text=value)
            if old is not None:
                self.look.run(1200, lambda t: w.config(fg=self.kit.mix(self.c["accent"], self.c["ink"], t)))

        def tick():
            if not card.winfo_exists():
                return
            if not self.dev.agreed:
                self.ask_again()
                return
            s = self.dev.status()
            last = s.get("last", {})
            show("State", s.get("state", "starting").capitalize() + (f". {s['why']}" if s.get("why") else ""))
            show("Last contact or check", time.strftime("%d %b %Y, %H:%M", time.localtime(s["at"])) if s.get("at") else "not yet")
            show("Files read last time", last.get("read", 0))
            show("Matching files reported", s.get("found", 0))
            show("Version", (s.get("version") or "not installed by an installer, so it does not update itself")
                 + (f". Version {s['update']} is ready: it is installed when you close this window" if s.get("update") else ""))
            self.root.after(1500, tick)
        tick()

    # --- LeakTrace's own mail ---
    def field(self, label: str, value: str = ""):
        row = self.tk.Frame(self.page, bg=self.c["bg"])
        row.pack(fill="x", pady=self.look.px(3))
        self.tk.Label(row, text=label, width=9, anchor="w", font=self.look.text, bg=self.c["bg"], fg=self.c["soft"]).pack(side="left")
        card = self.kit.Card(self.look, row, 9, field=True)
        entry = card.put(self.tk.Entry(card, relief="flat", bd=0, highlightthickness=0, font=self.look.text, bg=self.c["card"], fg=self.c["ink"], insertbackground=self.c["accent"],
                                       selectbackground=self.c["fill"], selectforeground=self.c["on"]), grow=True)
        entry.insert(0, value)
        card.pack(side="left", fill="x", expand=True)
        return entry

    def table(self, columns: tuple, open_one, wide: int = 1):
        """A list in a card, one line to choose; `wide` is the column that takes the space that is left."""
        card = self.kit.Card(self.look, self.page, 8)
        frame = card.put(self.tk.Frame(card, bg=self.c["card"]))
        rows = self.ttk.Treeview(frame, columns=[c for c, _ in columns], show="headings", height=6, selectmode="browse")
        for n, (title, width) in enumerate(columns):
            rows.heading(title, text=title, anchor="w")
            rows.column(title, width=self.look.px(width), stretch=n == wide)
        rows.tag_configure("new", font=self.look.bold)
        rows.tag_configure("over", background=self.c["lift"])
        bar = self.ttk.Scrollbar(frame, command=rows.yview)
        rows.config(yscrollcommand=bar.set)
        bar.pack(side="right", fill="y")
        rows.pack(side="left", fill="both", expand=True)

        def over(e):
            at = rows.identify_row(e.y) if e.type == self.tk.EventType.Motion else ""
            for i in rows.tag_has("over"):
                if i != at:
                    rows.item(i, tags=[t for t in rows.item(i, "tags") if t != "over"])
            if at and not rows.tag_has("over", at):
                rows.item(at, tags=[*rows.item(at, "tags"), "over"])
        rows.bind("<Return>", open_one)
        rows.bind("<Double-1>", open_one)
        rows.bind("<Motion>", over)
        rows.bind("<Leave>", over)
        return card, rows

    # --- documents ---
    def show_documents(self) -> None:
        self.clear("Documents")
        said = self.line("Fetching…", soft=True)
        files: list[dict] = []

        def open_one(_=None):
            if rows.selection():
                f = files[int(rows.selection()[0])]
                if f["ended"]:
                    self.tell(said, "Your time for this document is over.", bad=True)
                elif f["look_only"]:
                    self.look_at(f)
                else:
                    self._open_document(f, said, first)
        card, rows = self.table((("Document", 260), ("What you can do", 270), ("Until", 150)), open_one, 0)
        first, *_ = self.buttons(("Open", open_one, "main"), ("Back", self.back))
        card.pack(fill="both", expand=True, pady=(self.look.px(6), 0))

        def then(got, error):
            if error:
                self.tell(said, error, bad=True)
                return
            files.extend(got)
            self.tell(said, "This program opens documents itself, with keys that stay on this computer. Every opening leaves a receipt." if got
                      else "Nobody has shared a document with you.")
            for n, f in enumerate(got):
                how = "Over" if f["ended"] else "Look at it, not save it" if f["look_only"] else "Open; a witness has to help (sealed)" if f["sealed"] else "Open; your copy is worded for you" if f["personal"] else "Open and save"
                rows.insert("", "end", iid=str(n), values=(f["title"], how, time.strftime("%d %b %Y, %H:%M", time.localtime(f["ends"])) if f["ends"] is not None else "no end"))
            if got:
                rows.selection_set("0")
                rows.focus("0")
                rows.focus_set()
        self.load(self.dev.documents, then)

    def _open_document(self, f: dict, said, button) -> None:
        from tkinter import filedialog
        # asked first: from the signature on, the opening is on record
        path = filedialog.asksaveasfilename(parent=self.root, title="Save the document", initialfile=safe_name(f["filename"]), initialdir=str(Path.home()))
        if not path:
            return
        button.set(busy=True)
        self.tell(said, "Signing for it and fetching it…")
        turn = self.turn
        say = lambda text: self.done.put((lambda t, _: self.tell(said, t) if self.turn == turn else None, (text, None)))

        def job():
            content, index = self.dev.open_document(f["doc_id"], say)
            save_from_mail(Path(path), content)
            return f"Saved to {path}. Your receipt is log entry {index}."

        def then(result, error):
            button.set(busy=False)
            self.tell(said, error or result, bad=bool(error))
        self.load(job, then)

    def look_at(self, f: dict) -> None:
        """The pages in a window of their own. Nothing is saved, and the window is empty while another one is in front."""
        tk, px, session = self.tk, self.look.px, secrets.token_hex(12)
        win = tk.Toplevel(self.root, bg=self.c["bg"])
        win.title(f"LeakTrace: {f['title']}")
        wide = min(px(860), win.winfo_screenwidth() - px(60))
        win.geometry(f"{wide + px(20)}x{min(px(900), win.winfo_screenheight() - px(90))}")
        foot = tk.Frame(win, bg=self.c["bg"])
        foot.pack(side="bottom", fill="x", padx=px(12), pady=px(10))
        hidden = hide_from_screenshots(win)
        area = tk.Canvas(win, bg=self.c["bg"], highlightthickness=0)
        bar = self.ttk.Scrollbar(win, command=area.yview)
        area.config(yscrollcommand=bar.set)
        bar.pack(side="right", fill="y")
        area.pack(side="left", fill="both", expand=True)
        sheet = area.create_image(0, 0, anchor="nw")
        note = area.create_text(px(24), px(24), anchor="nw", width=wide - px(60), font=self.look.text, fill=self.c["soft"], text="Fetching the page…")
        back = self.kit.Button(self.look, foot, "Previous page", lambda: show(now[0] - 1))
        on = self.kit.Button(self.look, foot, "Next page", lambda: show(now[0] + 1), "main")
        shut = self.kit.Button(self.look, foot, "Close", win.destroy)
        for b in (back, on, shut):
            b.pack(side="left", padx=(0, px(6)))
        said = tk.Label(foot, font=self.look.text, bg=self.c["bg"], fg=self.c["soft"], anchor="w", justify="left", wraplength=px(460))
        said.pack(side="left", padx=px(8))
        now, keep = [1, 1], []

        def cover(_=None):
            """Whatever takes the front, such as a screenshot tool, gets an empty window."""
            try:
                front = win.focus_displayof() is not None
            except KeyError:        # one of Tk's own small windows
                front = True
            area.itemconfig(sheet, state="normal" if front else "hidden")
            if keep:
                area.itemconfig(note, text="" if front else "Hidden while another window is in front. Click here to go on.")

        def show(n: int):
            for b in (back, on):
                b.set(on=False)

            def then(p, error):
                if not win.winfo_exists():
                    return
                if error:
                    said.config(text=error, fg=self.c["bad"])
                    return
                keep[:] = [tk.PhotoImage(master=win, data=p["png_b64"])]
                area.itemconfig(sheet, image=keep[0])
                area.config(scrollregion=(0, 0, keep[0].width(), keep[0].height()))
                area.yview_moveto(0)
                now[:] = [p["page"], p["pages"]]
                back.set(on=now[0] > 1)
                on.set(on=now[0] < now[1])
                said.config(fg=self.c["soft"], text=" ".join(filter(None, (
                    f"Page {p['page']} of {p['pages']}.", p["note"], "Your name and a code are on it.", "This window is left out of screenshots." if hidden else ""))))
                cover()
                if p["ends"] is not None:
                    win.after(max(0, min(2 ** 31 - 1, int((p["ends"] - time.time()) * 1000))), win.destroy)
            self.work(lambda: self.dev.page(f["doc_id"], session, n, wide), then)
        for e in ("<FocusIn>", "<FocusOut>"):
            win.bind(e, lambda _: win.after(30, cover))
        for key, by in (("<Prior>", -1), ("<Next>", 1)):
            win.bind(key, lambda _, by=by: area.yview_scroll(by, "pages"))
        for key, by in (("<Up>", -1), ("<Down>", 1)):
            win.bind(key, lambda _, by=by: area.yview_scroll(by, "units"))
        area.config(yscrollincrement=px(40))
        area.bind("<MouseWheel>", lambda e: area.yview_scroll(-1 if e.delta > 0 else 1, "units"))
        area.bind("<Button-4>", lambda _: area.yview_scroll(-1, "units"))
        area.bind("<Button-5>", lambda _: area.yview_scroll(1, "units"))
        area.bind("<Button-1>", lambda _: win.focus_force())
        win.bind("<Escape>", lambda _: win.destroy())
        shut.focus_set()
        show(1)

    def show_mail(self, box: str = "inbox", before: int | None = None) -> None:
        self.clear("Inbox" if box == "inbox" else "Sent")
        said = self.line("Fetching…", soft=True)

        def open_one(_=None):
            if rows.selection():
                self.show_message(int(rows.selection()[0]), box)
        card, rows = self.table((("From" if box == "inbox" else "To", 150), ("Subject", 260), ("Files", 50), ("Time", 175)), open_one)
        other = ("Sent", lambda: self.show_mail("sent")) if box == "inbox" else ("Inbox", self.show_mail)
        *_, older, _ = self.buttons(("Open", open_one, "main"), ("Write", self.write), other, ("Older", lambda: self.show_mail(box, last[0])), ("Back", self.back))
        older.set(on=False)
        card.pack(fill="both", expand=True, pady=(self.look.px(6), 0))
        last = [0]

        def then(got, error):
            if error:
                self.tell(said, error, bad=True)
                return
            self.tell(said, f"Your address: {got['address']}. It works only inside LeakTrace." + ("" if got["messages"] else "\nNo messages."))
            for m in got["messages"]:
                who = m["from"]["name"] if box == "inbox" else ", ".join(p["name"] for p in m["to"])
                rows.insert("", "end", iid=str(m["id"]), tags=("new",) if m["unread"] else (), values=(
                    who, m["subject"] or "(no subject)", len(m["files"]) or "", time.strftime("%d %b %Y, %H:%M", time.localtime(m["at"]))))
                last[0] = m["id"]
            if len(got["messages"]) == 100:
                older.set(on=True)
            if got["messages"]:
                first = str(got["messages"][0]["id"])
                rows.selection_set(first)
                rows.focus(first)
                rows.focus_set()
        self.load(lambda: self.dev.mail(box, before), then)

    def show_message(self, mail: int, box: str) -> None:
        self.load(lambda: self.dev.read_mail(mail), lambda m, e: self.show_text("Mail", e) if e else self._message(m, box))

    def _message(self, m: dict, box: str) -> None:
        self.clear(m["subject"] or "(no subject)")
        who = lambda ps: ", ".join(f"{p['name']} <{p['address']}>" for p in ps)
        self.line(f"From: {who([m['from']])}\nTo: {who(m['to'])}\nSent: {time.strftime('%d %b %Y, %H:%M', time.localtime(m['at']))}", soft=True)
        again = m["subject"] if m["subject"].lower().startswith("re:") else f"Re: {m['subject']}"
        reply, *_ = self.buttons(("Reply", lambda: self.write(m["from"]["address"], again), "main"), ("Delete", lambda: self._delete(m, box), "danger"),
                                 ("Back", lambda: self.show_mail(box)))
        said = self.line("", soft=True, side="bottom")
        if m["files"]:
            row = self.tk.Frame(self.page, bg=self.c["bg"])
            row.pack(side="bottom", anchor="w", pady=(self.look.px(8), 0))
            pick = self.ttk.Combobox(row, state="readonly", width=44, font=self.look.text, values=[f"{f['name']} ({max(1, round(f['size'] / 1024)):,} KB)" for f in m["files"]])
            pick.pack(side="left", padx=(0, self.look.px(8)))
            self.kit.Button(self.look, row, "Save the file", lambda: self._save_file(m["id"], m["files"][pick.current()], said)).pack(side="left")

            def about(_=None):
                f = m["files"][pick.current()]
                self.tell(said, "Holds a protected document. Saving it is recorded like opening the document." if f["protected"]
                          else f"Not checked for protected documents: {f['note']}." if f["note"] else "")
            pick.bind("<<ComboboxSelected>>", about)
            pick.current(0)
            about()
        self.text(m["text"]).pack(fill="both", expand=True, pady=(self.look.px(6), 0))
        reply.focus_set()

    def _save_file(self, mail: int, f: dict, said) -> None:
        from tkinter import filedialog
        # asked before the file is fetched: fetching it is what gets recorded
        path = filedialog.asksaveasfilename(parent=self.root, title="Save the file", initialfile=f["name"], initialdir=str(Path.home()))
        if path:
            self.tell(said, "Fetching…")
            self.load(lambda: save_from_mail(Path(path), base64.b64decode(f["content_b64"]) if "content_b64" in f else self.dev.mail_file(mail, f["n"])[1]), lambda _, e: self.tell(said, e or f"Saved to {path}", bad=bool(e)))

    def _delete(self, m: dict, box: str) -> None:
        self.clear("Delete this message?")
        self.line(m["subject"] or "(no subject)")
        self.line("It leaves your mail only. The other people keep theirs.", soft=True)
        self.buttons(("Keep it", lambda: self._message(m, box)), ("Delete", lambda: self.load(
            lambda: self.dev.delete_mail(m["id"]), lambda _, e: self.show_text("Mail", e) if e else self.show_mail(box)), "danger"))[0].focus_set()

    def hand_in(self) -> None:
        """Something the person came across, for example in a chat: LeakTrace never looks there itself."""
        from tkinter import filedialog
        self.clear("Hand in a copy")
        files: list[Path] = []
        send, *_ = self.buttons(("Hand in", lambda: go(), "main"), ("Choose files", lambda: choose()), ("Remove files", lambda: choose(True)), ("Back", self.back))
        said = self.line("", soft=True, side="bottom")
        self.line("Choose files, or paste the text. The server compares it with the protected documents and does not keep it. That you handed it in, "
                  "a hash and what you write about where you saw it are recorded.", soft=True)
        where = self.field("Seen in", "")
        box = self.text("")
        body = box.words
        body.config(state="normal")
        box.field, box.now = True, self.c["edge"]
        body.bind("<FocusIn>", lambda _: box.glow(self.c["accent"]), add=True)
        body.bind("<FocusOut>", lambda _: box.glow(box.edge), add=True)
        body.bind("<Tab>", lambda e: (send.focus_set(), "break")[1])
        box.pack(fill="both", expand=True, pady=(self.look.px(8), 0))
        where.focus_set()

        def choose(clear: bool = False):
            if clear:
                files.clear()
            else:
                files.extend(Path(f) for f in filedialog.askopenfilenames(parent=self.root, title="Choose files") if Path(f) not in files)
            self.tell(said, "Files: " + ", ".join(f.name for f in files) if files else "")

        def go():
            send.set(busy=True)
            self.tell(said, "Comparing…")
            args = body.get("1.0", "end"), [(f.name, f) for f in files], where.get()
            self.load(lambda: self.dev.hand_in(*args), then)

        def then(result, error):
            send.set(busy=False)
            self.tell(said, error or result, bad=bool(error))
            if not error:
                files.clear()
                body.delete("1.0", "end")

    def write(self, to: str = "", subject: str = "") -> None:
        from tkinter import filedialog
        self.clear("Write a message")
        files: list[Path] = []
        names = self.field("To", to)
        row = self.tk.Frame(self.page, bg=self.c["bg"])
        row.pack(fill="x", pady=self.look.px(3))
        self.tk.Label(row, text="", width=9, font=self.look.text, bg=self.c["bg"]).pack(side="left")
        book = self.ttk.Combobox(row, state="readonly", values=[], width=48, font=self.look.text)
        book.set("Add from the address book")
        book.pack(side="left")
        about = self.field("Subject", subject)
        send, *_, seal, _ = self.buttons(("Send", lambda: go(), "main"), ("Attach files", lambda: attach()), ("Remove files", lambda: attach(True)),
                                         ("Seal it", lambda: sealing(not shut[0])), ("Cancel", self.show_mail))
        shut = [False]                  # sealed: only the people addressed can read it
        seal.set(on=False)
        said = self.line("", soft=True, side="bottom")
        box = self.text("")
        body = box.words
        body.config(state="normal")
        box.field, box.now = True, self.c["edge"]
        body.bind("<FocusIn>", lambda _: box.glow(self.c["accent"]), add=True)
        body.bind("<FocusOut>", lambda _: box.glow(box.edge), add=True)
        body.bind("<Tab>", lambda e: (send.focus_set(), "break")[1])
        box.pack(fill="both", expand=True, pady=(self.look.px(8), 0))
        (body if to else names).focus_set()

        def add(_=None):
            have = [x.strip() for x in names.get().split(",") if x.strip()]
            new = book.get().rsplit("<", 1)[-1].rstrip(">")
            if new not in have:
                names.delete(0, "end")
                names.insert(0, ", ".join([*have, new]))
            book.set("Add from the address book")
        book.bind("<<ComboboxSelected>>", add)
        self.load(self.dev.people, lambda ps, e: book.config(values=[f"{p['name']} <{p['address']}>" for p in ps or []]))

        def sealing(on: bool):
            shut[0] = on
            seal.set(text="Do not seal it" if on else "Seal it")
            self.tell(said, "Sealed: only the people addressed can read it. The server sees who writes to whom, but not what." if on else "")

        def forms(got, error):
            may, must = got or (False, False)
            seal.set(on=may and not must)
            if must:
                sealing(True)
        self.load(self.dev.mail_forms, forms)

        def attach(clear: bool = False):
            if clear:
                files.clear()
            else:
                files.extend(Path(f) for f in filedialog.askopenfilenames(parent=self.root, title="Attach files") if Path(f) not in files)
            self.tell(said, "Files: " + ", ".join(f.name for f in files) if files else "")

        def go():
            send.set(busy=True)
            self.tell(said, "Checking and sending…")
            args = ([x.strip() for x in names.get().replace(";", ",").split(",") if x.strip()], about.get(), body.get("1.0", "end").strip(), [(f.name, f) for f in files], shut[0])
            self.load(lambda: self.dev.send_mail(*args), then)

        def then(_, error):
            if error:                   # what was written stays, so it can be put right
                send.set(busy=False)
                self.tell(said, error, bad=True)
            else:
                self.show_mail("sent")

    def _check_now(self, said) -> None:
        (self.dev.home / "check-now").touch()
        launch("--background")          # does nothing when it is already running
        self.tell(said, "A check was asked for. The state above changes when it ends.")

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
    ap.add_argument("--leave", action="store_true", help="stop, withdraw and forget this device")
    ap.add_argument("--apply-update", action="store_true", help=argparse.SUPPRESS)      # run by the system's service, as root
    a = ap.parse_args(argv)
    if a.apply_update:
        return update.main()
    if a.leave:
        return leave(home_dir())
    if a.background:
        try:
            return background(home_dir())
        except Exception as e:      # nobody sees what a background process prints
            Device(home_dir()).note(state="error", why=repr(e))
            raise
    Window(home_dir()).root.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
