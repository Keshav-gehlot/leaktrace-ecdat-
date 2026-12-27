"""LeakWatch device agent: a low-power background check on organisation devices.

Runs on organisation-managed laptops/desktops (or a work profile), only after
employees have been told (docs/paper/LEGAL_NOTES.md section 2.1). It looks for
copies of protected documents appearing where they leave the organisation:
cloud-sync folders (Dropbox, OneDrive, Google Drive upload whatever lands
there), Downloads and Desktop, in PDF, Office, Access and text files (extract.py). It does NOT read network traffic, chats or mail,
and it cannot see a file uploaded through a browser or an encrypted app.

Light on the device by design:
- the device holds fingerprints only, never the protected documents;
- each cycle reads only files whose size or modification time changed;
- skips the cycle on battery (configurable), runs at the lowest CPU priority,
  and sleeps between files so it uses at most `duty` of one core;
- ignores files over `max_size` and judges a file by its first `max_chars` characters of text;
- writes to disk only when it has a finding (no state file churn, so no
  extra SSD wear); findings hold the file's hash, not its content.

This module is the checking itself and a command-line client. The apps people install
(device_app.py, android/) add enrolment, the privacy notice and withdrawal (device.py).

Usage (standalone): python -m leaktrace.agent --prints prints.json --outbox findings.jsonl [--once]
Usage (central):    LEAKTRACE_DEVICE_TOKEN=<token> python -m leaktrace.agent --server https://lt.example.org --outbox queue.jsonl
With a server, fingerprints come from GET /prints and each finding is sent to
POST /findings under the device's account; if the server cannot be reached the
finding waits in the outbox and is sent on the next cycle.
"""

from __future__ import annotations

import argparse
import hashlib
import html
import json
import os
import shlex
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path

from .extract import TYPES, Unreadable, text_of
from .leakwatch import Index
from .merkle import DEFAULT_HASHER

DEFAULT_DIRS = ["Downloads", "Desktop", "Dropbox", "OneDrive", "Google Drive"]


def pmset_on_battery(out: str) -> bool | None:
    """macOS `pmset -g batt` first line: "Now drawing from 'AC Power'" or "'Battery Power'"."""
    if "'Battery Power'" in out:
        return True
    if "'AC Power'" in out:
        return False
    return None


def on_battery() -> bool | None:
    """True on battery, False on mains, None if unknown (Windows, macOS, Linux)."""
    if os.name == "nt":
        import ctypes

        class _Status(ctypes.Structure):
            _fields_ = [("ACLineStatus", ctypes.c_ubyte), ("BatteryFlag", ctypes.c_ubyte),
                        ("BatteryLifePercent", ctypes.c_ubyte), ("SystemStatusFlag", ctypes.c_ubyte),
                        ("BatteryLifeTime", ctypes.c_ulong), ("BatteryFullLifeTime", ctypes.c_ulong)]
        s = _Status()
        if not ctypes.windll.kernel32.GetSystemPowerStatus(ctypes.byref(s)):
            return None
        return {0: True, 1: False}.get(s.ACLineStatus)   # 255 = unknown
    if sys.platform == "darwin":
        try:
            out = subprocess.run(["pmset", "-g", "batt"], capture_output=True, text=True, timeout=5, check=False).stdout
        except (OSError, subprocess.SubprocessError):
            return None
        return pmset_on_battery(out)
    supplies = Path("/sys/class/power_supply")
    if not supplies.is_dir():
        return None
    mains = [s for s in supplies.iterdir() if (s / "type").is_file() and (s / "type").read_text().strip() == "Mains"]
    if not mains:
        return None
    return not any((s / "online").is_file() and (s / "online").read_text().strip() == "1" for s in mains)


def lowest_priority() -> None:
    """Idle CPU priority so the agent never competes with the person's work."""
    if os.name == "nt":
        import ctypes
        IDLE_PRIORITY_CLASS = 0x40
        k32 = ctypes.windll.kernel32
        k32.SetPriorityClass(k32.GetCurrentProcess(), IDLE_PRIORITY_CLASS)
    elif hasattr(os, "nice"):
        os.nice(19)


@dataclass
class Agent:
    index: Index
    outbox: Path
    roots: list[Path]
    duty: float = 0.05                 # fraction of one core while scanning
    max_size: int = 24 * 1024 * 1024    # the largest file the central server registers
    max_chars: int = 512 * 1024
    run_on_battery: bool = False
    power: Callable[[], bool | None] = on_battery
    sleep: Callable[[float], None] = time.sleep
    clock: Callable[[], float] = time.monotonic
    seen: dict[str, tuple[int, int]] = field(default_factory=dict)
    upload: Callable[[dict], bool] | None = None   # True when the server accepted it
    go_on: Callable[[], bool] = lambda: True       # asked before each file: False once the person withdrew
    replaced: Callable[[], bool] = lambda: False   # an installer replaced this program: the new one goes on with the check

    def _candidates(self) -> Iterable[tuple[Path, Path]]:
        """(folder being watched, file in it)"""
        for root in self.roots:
            if not root.is_dir():
                continue
            for dirpath, dirnames, filenames in os.walk(root):
                dirnames[:] = [d for d in dirnames if not d.startswith(".")]
                for name in filenames:
                    if Path(name).suffix.lower() in TYPES:
                        yield root, Path(dirpath, name)

    def scan_once(self) -> dict[str, int]:
        stats = {"read": 0, "skipped": 0, "unreadable": 0, "findings": 0}
        if self.power() and not self.run_on_battery:
            stats["skipped_battery"] = 1
            return stats
        self._flush()
        for root, path in self._candidates():
            if self.replaced() or not self.go_on():
                break
            try:
                st = path.stat()
            except OSError:
                continue
            key, sig = hashlib.sha256(str(path).encode("utf-8", "replace")).hexdigest()[:32], (st.st_size, st.st_mtime_ns)
            if self.seen.get(key) == sig or st.st_size > self.max_size:
                stats["skipped"] += 1
                self.seen[key] = sig
                continue
            start = self.clock()
            try:
                with path.open("rb") as f:
                    data = f.read(self.max_size)
            except OSError:      # in use by another program, or not allowed right now: try again next time
                stats["locked"] = stats.get("locked", 0) + 1
                continue
            self.seen[key] = sig
            try:
                text = text_of(data, self.max_chars)
            except Unreadable:   # password-protected, damaged or an unknown format: counted, not judged
                if self.replaced():         # or only a part of the program was missing: the new one reads the file again
                    del self.seen[key]
                    break
                stats["unreadable"] += 1
                continue
            stats["read"] += 1
            for m in self.index.match(text):
                self._report(Path(root.name, path.relative_to(root)), data, m.doc_id, m.containment)
                stats["findings"] += 1
            busy = self.clock() - start
            self.sleep(busy * (1 / self.duty - 1))  # keep average CPU use at `duty`
        return stats

    def _report(self, path: Path, data: bytes, doc_id: str, containment: float) -> None:
        """`path` starts at the watched folder: the rest would name the person's user folder for no use."""
        rec = {"doc_id": doc_id, "sha384": DEFAULT_HASHER(data).hex(), "path": path.as_posix(),
               "seen_at": int(time.time()), "containment": round(containment, 3)}
        if self.upload and self._try(rec):
            return
        with self.outbox.open("a", encoding="utf-8") as f:
            f.write(json.dumps(rec) + "\n")

    def _try(self, rec: dict) -> bool:
        try:
            return bool(self.upload(rec))
        except OSError:
            return False

    def _flush(self) -> None:
        """Send findings that waited in the outbox while the server was unreachable."""
        if not self.upload or not self.outbox.exists():
            return
        pending = []
        for line in self.outbox.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                pending.append(json.loads(line))
            except ValueError:       # half a line: switched off while writing; its file is read again
                continue
        left = [r for r in pending if not self._try(r)]
        if left:
            self.outbox.write_text("".join(json.dumps(r) + "\n" for r in left), encoding="utf-8")
        else:
            self.outbox.unlink()

    def run(self, interval: float = 1800) -> None:
        while True:
            self.scan_once()
            self.sleep(interval)


def _http(server: str, token: str, method: str, path: str, body: dict | None = None, timeout: float = 20):
    u = urllib.parse.urlsplit(server)
    if u.scheme != "https" and (u.scheme, u.hostname) != ("http", "127.0.0.1"):
        raise SystemExit("server must be https (http only for 127.0.0.1 testing)")
    req = urllib.request.Request(server.rstrip("/") + path, method=method,
                                 data=None if body is None else json.dumps(body).encode(),
                                 headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
    for more in (True, True, True, True, False):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return json.loads(resp.read())
        except urllib.error.HTTPError as e:         # too much in a short time: the server says how long to wait
            wait = e.headers.get("Retry-After") or ""
            if e.code != 429 or not wait.isdecimal() or not more:
                raise
        time.sleep(min(int(wait), 30))


def service_file(kind: str, args: list[str]) -> str:
    """A user service that runs the agent at the lowest CPU and disk priority.
    The device token stays in a separate owner-only file (--token-file), never in the unit."""
    cmd = [sys.executable, "-m", "leaktrace.agent", *args]
    if kind == "systemd":   # ~/.config/systemd/user/leaktrace-agent.service
        return ("[Unit]\nDescription=LeakTrace device agent (organisation-managed device)\n\n"
                "[Service]\nExecStart=" + shlex.join(cmd) + "\nNice=19\nIOSchedulingClass=idle\n"
                "CPUQuota=5%\nRestart=on-failure\nRestartSec=300\n\n[Install]\nWantedBy=default.target\n")
    if kind == "launchd":   # ~/Library/LaunchAgents/org.leaktrace.agent.plist
        items = "".join(f"<string>{html.escape(c)}</string>" for c in cmd)
        return ('<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
                '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n<plist version="1.0"><dict>'
                "<key>Label</key><string>org.leaktrace.agent</string>"
                f"<key>ProgramArguments</key><array>{items}</array>"
                "<key>RunAtLoad</key><true/><key>KeepAlive</key><true/>"
                "<key>ProcessType</key><string>Background</string><key>LowPriorityIO</key><true/>"
                "<key>Nice</key><integer>19</integer></dict></plist>\n")
    raise ValueError("kind must be systemd or launchd")


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--prints", help="fingerprint file exported by the organisation (standalone mode)")
    ap.add_argument("--server", help="central server URL; token from env LEAKTRACE_DEVICE_TOKEN")
    ap.add_argument("--outbox", required=True, help="where findings are appended (JSON lines)")
    ap.add_argument("--root", action="append", help="folder to watch (repeatable)")
    ap.add_argument("--interval", type=float, default=1800, help="seconds between cycles")
    ap.add_argument("--once", action="store_true")
    ap.add_argument("--run-on-battery", action="store_true")
    ap.add_argument("--token-file", help="file holding the device token (owner-only); instead of the env variable")
    ap.add_argument("--print-service", choices=["systemd", "launchd"],
                    help="print a low-priority user service for these arguments and exit")
    a = ap.parse_args(argv)
    if a.print_service:
        rest, skip = [], False
        for x in (sys.argv[1:] if argv is None else argv):
            if skip or x.startswith("--print-service"):
                skip = x == "--print-service"   # its value is the next item
                continue
            rest.append(x)
        print(service_file(a.print_service, rest), end="")
        return
    lowest_priority()
    home = Path.home()
    roots = [Path(r) for r in a.root] if a.root else [home / d for d in DEFAULT_DIRS]
    upload = None
    if a.server:
        token = (Path(a.token_file).read_text(encoding="utf-8").strip() if a.token_file
                 else os.environ.get("LEAKTRACE_DEVICE_TOKEN", ""))
        prints = _http(a.server, token, "GET", "/prints")
        upload = lambda rec: "log_index" in _http(a.server, token, "POST", "/findings", rec)
    elif a.prints:
        prints = json.loads(Path(a.prints).read_text())
    else:
        raise SystemExit("give --prints or --server")
    agent = Agent(Index.load(prints), Path(a.outbox), roots, run_on_battery=a.run_on_battery, upload=upload)
    if a.once:
        print(json.dumps(agent.scan_once()))
    else:
        agent.run(a.interval)


if __name__ == "__main__":
    main()
