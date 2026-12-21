"""LeakWatch device agent: a low-power background check on organisation devices.

Runs on organisation-managed laptops/desktops (or a work profile), only after
employees have been told (docs/paper/LEGAL_NOTES.md section 2.1). It looks for
copies of protected documents appearing where they leave the organisation:
cloud-sync folders (Dropbox, OneDrive, Google Drive upload whatever lands
there), Downloads and Desktop. It does NOT read network traffic, chats or mail,
and it cannot see a file uploaded through a browser or an encrypted app.

Light on the device by design:
- the device holds fingerprints only, never the protected documents;
- each cycle reads only files whose size or modification time changed;
- skips the cycle on battery (configurable), runs at the lowest CPU priority,
  and sleeps between files so it uses at most `duty` of one core;
- reads at most `max_bytes` of a file and ignores files over `max_size`;
- writes to disk only when it has a finding (no state file churn, so no
  extra SSD wear); findings hold the file's hash, not its content.

Usage (standalone): python -m leaktrace.agent --prints prints.json --outbox findings.jsonl [--once]
Usage (central):    LEAKTRACE_DEVICE_TOKEN=<token> python -m leaktrace.agent --server https://lt.example.org --outbox queue.jsonl
With a server, fingerprints come from GET /prints and each finding is sent to
POST /findings under the device's account; if the server cannot be reached the
finding waits in the outbox and is sent on the next cycle.
"""

from __future__ import annotations

import argparse
import json
import os
import time
import urllib.request
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path

from .leakwatch import Index
from .merkle import DEFAULT_HASHER

TEXT_TYPES = {".txt", ".md", ".html", ".htm", ".csv", ".eml", ".json", ".xml", ".rtf"}
DEFAULT_DIRS = ["Downloads", "Desktop", "Dropbox", "OneDrive", "Google Drive"]


def on_battery() -> bool | None:
    """True on battery, False on mains, None if unknown (Windows and Linux)."""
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
    max_size: int = 5 * 1024 * 1024
    max_bytes: int = 512 * 1024
    run_on_battery: bool = False
    power: Callable[[], bool | None] = on_battery
    sleep: Callable[[float], None] = time.sleep
    clock: Callable[[], float] = time.monotonic
    seen: dict[str, tuple[int, int]] = field(default_factory=dict)
    upload: Callable[[dict], bool] | None = None   # True when the server accepted it

    def _candidates(self) -> Iterable[Path]:
        for root in self.roots:
            if not root.is_dir():
                continue
            for dirpath, dirnames, filenames in os.walk(root):
                dirnames[:] = [d for d in dirnames if not d.startswith(".")]
                for name in filenames:
                    if Path(name).suffix.lower() in TEXT_TYPES:
                        yield Path(dirpath, name)

    def scan_once(self) -> dict[str, int]:
        stats = {"read": 0, "skipped": 0, "findings": 0}
        if self.power() and not self.run_on_battery:
            stats["skipped_battery"] = 1
            return stats
        self._flush()
        for path in self._candidates():
            try:
                st = path.stat()
            except OSError:
                continue
            key, sig = str(path), (st.st_size, st.st_mtime_ns)
            if self.seen.get(key) == sig or st.st_size > self.max_size:
                stats["skipped"] += 1
                self.seen[key] = sig
                continue
            self.seen[key] = sig
            start = self.clock()
            try:
                with path.open("rb") as f:
                    data = f.read(self.max_bytes)
            except OSError:
                continue
            stats["read"] += 1
            for m in self.index.match(data.decode("utf-8", "ignore")):
                self._report(path, data, m.doc_id, m.containment)
                stats["findings"] += 1
            busy = self.clock() - start
            self.sleep(busy * (1 / self.duty - 1))  # keep average CPU use at `duty`
        return stats

    def _report(self, path: Path, data: bytes, doc_id: str, containment: float) -> None:
        rec = {"doc_id": doc_id, "sha384": DEFAULT_HASHER(data).hex(), "path": str(path),
               "seen_at": int(time.time()), "containment": round(containment, 3)}
        if self.upload and self._try(rec):
            return
        with self.outbox.open("a") as f:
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
        pending = [json.loads(x) for x in self.outbox.read_text().splitlines() if x.strip()]
        left = [r for r in pending if not self._try(r)]
        if left:
            self.outbox.write_text("".join(json.dumps(r) + "\n" for r in left))
        else:
            self.outbox.unlink()

    def run(self, interval: float = 1800) -> None:
        while True:
            self.scan_once()
            self.sleep(interval)


def _http(server: str, token: str, method: str, path: str, body: dict | None = None):
    if not server.startswith("https://") and not server.startswith("http://127.0.0.1"):
        raise SystemExit("server must be https (http only for 127.0.0.1 testing)")
    req = urllib.request.Request(server.rstrip("/") + path, method=method,
                                 data=None if body is None else json.dumps(body).encode(),
                                 headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read())


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--prints", help="fingerprint file exported by the organisation (standalone mode)")
    ap.add_argument("--server", help="central server URL; token from env LEAKTRACE_DEVICE_TOKEN")
    ap.add_argument("--outbox", required=True, help="where findings are appended (JSON lines)")
    ap.add_argument("--root", action="append", help="folder to watch (repeatable)")
    ap.add_argument("--interval", type=float, default=1800, help="seconds between cycles")
    ap.add_argument("--once", action="store_true")
    ap.add_argument("--run-on-battery", action="store_true")
    a = ap.parse_args(argv)
    lowest_priority()
    home = Path.home()
    roots = [Path(r) for r in a.root] if a.root else [home / d for d in DEFAULT_DIRS]
    upload = None
    if a.server:
        token = os.environ.get("LEAKTRACE_DEVICE_TOKEN", "")
        prints = _http(a.server, token, "GET", "/prints")
        upload = lambda rec: "log_index" in _http(a.server, token, "POST", "/findings", rec)  # noqa: E731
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
