"""Updates: an installed LeakTrace replaces itself with the newest version that passed every check.

    push to main -> GitHub builds, tests, signs and publishes it (.github/workflows/build.yml)
      -> the server asks GitHub every ten minutes and installs what is newer
      -> each device asks its own server, on its encrypted link; devices never contact GitHub

What is installed anywhere:
- a published version comes with a list of its files and their hashes, signed with SLH-DSA-SHA2-256s.
  Computers check it with the public key that their installer brought along. So neither GitHub's file
  store, nor the network, nor a LeakTrace server can slip in a program. Whoever can push to main can:
  that is the point of it, and the reason to guard that right;
- only a higher version number, so nobody can bring back an old version with a known fault;
- on Android the system does this check itself: it takes an update only from the same signer.

Installing needs the rights the installer had. Windows installs for one person, so the program starts
the installer itself. On Linux and macOS the files belong to root: the program puts the update into a
folder, and a small service of the system (apply) checks all of it again and installs it. That service
trusts nobody who can write to the folder.

A program that no installer put there (run from source, or from the zip) does not update itself.
LEAKTRACE_UPDATES=off in services.txt switches it off for the server and everybody's devices.
"""

from __future__ import annotations

import http.client
import base64
import hashlib
import json
import os
import plistlib
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from collections.abc import Callable
from pathlib import Path
from urllib.parse import urlsplit

TAG = b"leaktrace/update/v1\0"
ALG = "slh-dsa-sha2-256s"
SOURCE = "https://github.com/Keshav-gehlot/leaktrace-ecdat-/releases/latest/download/"
LIST = "update.json"
APK = "LeakTrace-Agent.apk"
EVERY = 600                     # seconds between two looks for a new version
TICK = 2.0
SETTLE = 10                     # seconds until a replaced program file is surely written to its end
GONE = 60                       # seconds without its program file until a program takes it as removed
BIGGEST = 300 * 2**20           # bytes of one installer
MAC = Path("/Library/Application Support/LeakTrace")
SPOOL = Path("/var/lib/leaktrace")
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,80}")


class UpdateError(ValueError):
    pass


def number(version: str) -> tuple[int, ...]:
    if not re.fullmatch(r"\d{1,9}(\.\d{1,9}){1,5}", str(version)):
        raise UpdateError("not a version number")
    return tuple(map(int, version.split(".")))


def sign(files: dict[str, dict], version: str, commit: str, made: str, signer) -> dict:
    """The signed list of one version. The exact text is signed, so nobody has to rebuild it to check it."""
    number(version)
    text = json.dumps({"version": version, "commit": commit, "made": made, "files": files}, sort_keys=True)
    return {"alg": ALG, "list": text, "signature": base64.b64encode(signer.sign(TAG + text.encode())).decode()}


def read(signed: dict, key: str | None) -> dict:
    """What a signed list says. `key` None: the caller does not install from it, or its system checks the signer."""
    try:
        text, signature = str(signed["list"]), base64.b64decode(signed["signature"], validate=True)
        if key is not None:
            from leaktrace.pqcore import DSA_VERIFIERS         # absolute: this file is also built as a program of its own
            if signed["alg"] != ALG or not DSA_VERIFIERS[ALG](bytes.fromhex(key), TAG + text.encode(), signature):
                raise UpdateError("the signature of this version is not valid")
        new = json.loads(text)
        number(new["version"])
        for name, f in new["files"].items():
            if not NAME.fullmatch(name) or not re.fullmatch(r"[0-9a-f]{96}", f["sha384"]) or not 0 < int(f["size"]) <= BIGGEST:
                raise UpdateError("the list of this version is damaged")
    except UpdateError:
        raise
    except (KeyError, TypeError, ValueError, AttributeError) as e:
        raise UpdateError("the list of this version is damaged") from e
    return new


def _facts(program: Path) -> Path:
    """Where the installer wrote what it installed: next to the program, on a Mac outside the app (its seal would break)."""
    return (MAC if sys.platform == "darwin" else program.parent) / (program.name.removesuffix(".exe") + ".json")


def installed(program: str | Path | None = None) -> dict:
    """version, commit, package (the file that updates it), key and source; {} when no installer put this program here."""
    if program is None and not getattr(sys, "frozen", False):
        return {}
    try:
        me = json.loads(_facts(Path(program or sys.executable).resolve()).read_text(encoding="utf-8"))
        number(me["version"])
        return me if NAME.fullmatch(me["package"]) else {}
    except (OSError, ValueError, KeyError, TypeError):
        return {}


def able(me: dict) -> bool:
    """Only a version built with an update key can check, and so take, an update."""
    return bool(me.get("key"))


def newer(new: dict, me: dict) -> dict | None:
    """The entry of the file that would update `me`, if this version is a newer one."""
    return new["files"].get(me["package"]) if number(new["version"]) > number(me["version"]) else None


def fits(path: Path, entry: dict) -> bool:
    try:
        if path.stat().st_size != entry["size"]:
            return False
        h = hashlib.sha384()
        with path.open("rb") as f:
            while part := f.read(1 << 20):
                h.update(part)
        return h.hexdigest() == entry["sha384"]
    except OSError:
        return False


class Tries:
    """An update that does not work is tried again after 10 minutes, then 40, and so on up to once a day."""

    def __init__(self, folder: Path) -> None:
        self.file = folder / "tries.json"

    def _read(self) -> dict:
        try:
            got = json.loads(self.file.read_text(encoding="utf-8"))
            return got if isinstance(got, dict) else {}
        except (OSError, ValueError):
            return {}

    def may(self, version: str, now: float | None = None) -> bool:
        was = self._read()
        n = int(was.get("n", 0))
        waited = (time.time() if now is None else now) - float(was.get("at", 0))
        return was.get("version") != version or not 0 <= waited < min(86400, EVERY * 4 ** (n - 1))

    def count(self, version: str, now: float | None = None) -> None:
        was = self._read()
        n = min(int(was.get("n", 0)), 9) + 1 if was.get("version") == version else 1
        self.file.parent.mkdir(parents=True, exist_ok=True)
        self.file.write_text(json.dumps({"version": version, "n": n, "at": time.time() if now is None else now}), encoding="utf-8")


# --- the server ---
class _SafeRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urlsplit(newurl).scheme != "https":
            raise UpdateError("the download was sent to an address without https")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _get(url: str, to: Path, limit: int) -> None:
    u = urlsplit(url)
    if u.scheme != "https" and not (u.scheme == "http" and u.hostname == "127.0.0.1"):
        raise UpdateError("updates come over https only")
    req = urllib.request.Request(url, headers={"User-Agent": "LeakTrace"})
    try:
        with urllib.request.build_opener(_SafeRedirects).open(req, timeout=30) as r, to.open("wb") as out:
            _copy(r, out, limit)
    except http.client.HTTPException as e:      # cut off in the middle: like no network, ask again later
        raise UpdateError(f"the download was cut off: {e!r}") from e


def _copy(source, out, limit: int) -> None:
    left = limit
    while part := source.read(1 << 16):
        left -= len(part)
        if left < 0:
            raise UpdateError("the download is larger than announced")
        out.write(part)


class Relay:
    """The server's copy of the newest version, for itself and for the devices that ask."""

    def __init__(self, folder: Path, me: dict | None = None) -> None:
        self.folder, self.me = folder, installed() if me is None else me
        self.source = str(self.me.get("source") or os.environ.get("LEAKTRACE_UPDATE_SOURCE") or SOURCE)
        self.signed: dict | None = None
        self.new: dict | None = None
        self.why, self.looked = "", 0.0
        self._next = 0.0
        self._asking, self._fetching = threading.Lock(), threading.Lock()

    def look(self) -> dict | None:
        """The newest signed list; GitHub is asked at most every ten minutes, whoever wants to know."""
        with self._asking:
            if time.monotonic() >= self._next:
                self._next = time.monotonic() + EVERY
                self.folder.mkdir(mode=0o700, parents=True, exist_ok=True)
                part = self.folder / "list.part"
                try:
                    _get(self.source + LIST, part, 1 << 20)
                    signed = json.loads(part.read_text(encoding="utf-8"))
                    new = read(signed, self.me.get("key") or None)
                    if self.new is None or number(new["version"]) > number(self.new["version"]):
                        self.signed, self.new = signed, new
                    self.why, self.looked = "", time.time()
                except (OSError, ValueError) as e:      # no network, or nothing published yet: ask again later
                    self.why = str(e)
                finally:
                    part.unlink(missing_ok=True)
            return self.signed

    def file(self, name: str) -> Path | None:
        """A file of the newest version, fetched once."""
        new = self.new if self.look() else None
        if new is None or name not in new["files"]:
            return None
        path = self.folder / name
        with self._fetching:
            if not fits(path, new["files"][name]):
                part = self.folder / (name + ".part")
                try:
                    _get(self.source + name, part, new["files"][name]["size"])
                    if not fits(part, new["files"][name]):
                        raise UpdateError(f"{name} does not have the announced hash")
                    os.replace(part, path)
                finally:
                    part.unlink(missing_ok=True)
        return path

    def mine(self) -> Path | None:
        """The installer that would update this server, if there is a newer version."""
        if not able(self.me) or not self.look() or not newer(self.new, self.me):
            return None
        return self.file(self.me["package"])

    def state(self) -> dict:
        return {"on": True, "installed": self.me.get("version", ""), "commit": self.me.get("commit", ""), "able": able(self.me),
                "newest": self.new["version"] if self.new else "", "made": self.new.get("made", "") if self.new else "",
                "looked_at": int(self.looked), "why": self.why}


def record(central, me: dict) -> None:
    """Note in the evidence log that the server now runs another version, so that later readers know which code wrote what."""
    if not me:
        return

    def go():
        row = central.db.q("SELECT value FROM settings WHERE name='version'")
        if not row or row[0][0] != me["version"]:
            central.db.q("DELETE FROM settings WHERE name='version'")
            central.db.q("INSERT INTO settings(name, value) VALUES ('version', ?)", (me["version"],))
            central._event("server.version", {"version": me["version"], "commit": str(me.get("commit", "")), "before": row[0][0] if row else ""})
    central._tx(go)


# --- the program that is running ---
class Program:
    """The file this process came from: is it still the same, was it updated, or was the program removed?"""

    def __init__(self) -> None:
        self.missing = 0.0
        self.mine = self.now()

    @staticmethod
    def now() -> tuple | None:
        if not getattr(sys, "frozen", False):
            return ()
        try:
            s = os.stat(sys.executable)
        except FileNotFoundError:
            return None
        return s.st_ino, s.st_mtime_ns, s.st_size

    def state(self) -> str:
        now = self.now()
        if now is None:         # an update can take the file away for a moment
            self.missing = self.missing or time.monotonic()
            return "removed" if time.monotonic() - self.missing >= GONE else "same"
        self.missing = 0.0
        return "same" if now == self.mine else "updated"


def in_use(program: Path) -> bool:
    """Windows does not let anybody write to a program that is running."""
    try:
        with program.open("r+b"):
            return False
    except FileNotFoundError:
        return False
    except OSError:
        return True


# Runs after the program has ended. It starts the program again in every case: if the installer failed, the old one.
# The pause lets the program end by itself: what the installer has to close gets a Ctrl+C, and so does everything else
# in the same console window. (`timeout` does not work without a keyboard, so `ping` does the waiting.)
_WINDOWS = """@echo off
ping -n 6 127.0.0.1 >nul
"%LEAKTRACE_SETUP%" /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /LOG="%~dp0install.log"
start "LeakTrace" /min "%LEAKTRACE_PROGRAM%" %LEAKTRACE_WORD%
"""


def setup_windows(package: Path, word: str, env: dict) -> None:
    """Install and start this program again with one word (`start` or `--background`). The caller ends at once."""
    import ctypes
    ctypes.windll.kernel32.SetDllDirectoryW(None)       # the installer must not load this program's libraries
    (package.parent / "install.cmd").write_text(_WINDOWS, encoding="ascii")
    env = env | {"LEAKTRACE_SETUP": str(package), "LEAKTRACE_PROGRAM": sys.executable, "LEAKTRACE_WORD": word, "PYINSTALLER_RESET_ENVIRONMENT": "1"}
    subprocess.Popen(["cmd.exe", "/d", "/c", "install.cmd"], cwd=package.parent, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                     stderr=subprocess.DEVNULL, close_fds=True, creationflags=subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP)


def spool() -> Path:
    return MAC / "incoming" if sys.platform == "darwin" else SPOOL / Path(sys.executable).name


def hand_over(package: Path, signed: dict, folder: Path | None = None) -> None:
    """Linux and macOS: give the update to the system's service. This program goes on and sees when its file is new."""
    folder = folder or spool()
    if not folder.is_dir():
        raise UpdateError("this installation cannot replace itself; install the new version by hand")
    name = secrets.token_hex(12)
    part = folder / f".{name}.part"
    try:
        with part.open("xb") as out, package.open("rb") as f:
            out.write(json.dumps(signed).encode() + b"\n")
            shutil.copyfileobj(f, out)
        part.chmod(0o644)
        part.rename(folder / f"{name}.update")
    finally:
        part.unlink(missing_ok=True)


def serve(servers: list, relay: Relay | None, argv: list[str], leave_out: list[str]) -> None:
    """Answer until somebody stops the server. When a newer version is there, finish what is being answered, and go on
    with that one: same database, keys and options. `leave_out`: settings read from services.txt, which is read again."""
    env = {k: v for k, v in os.environ.items() if k not in leave_out} | {
        "LEAKTRACE_RESUME": json.dumps({"options": argv, "folder": os.getcwd()})}
    then: list[Callable[[], None]] = []
    own = Program()

    def look() -> None:
        due, tries = 0.0, Tries(relay.folder) if relay else None
        while own.state() != "updated":
            if tries and time.monotonic() >= due:
                due = time.monotonic() + EVERY
                try:
                    package = relay.mine()
                    if package and tries.may(relay.new["version"]):
                        tries.count(relay.new["version"])
                        print(f"Version {relay.new['version']} is being installed. The server starts again by itself.", flush=True)
                        if os.name == "nt":
                            then.append(lambda: setup_windows(package, "start", env))
                            break
                        hand_over(package, relay.signed)
                except (OSError, ValueError) as e:
                    relay.why = str(e)
            time.sleep(TICK)
        else:
            time.sleep(SETTLE)
            then.append(lambda: os.execve(sys.executable, [sys.executable, "start"], env | {"PYINSTALLER_RESET_ENVIRONMENT": "1"}))
        for s in servers:
            s.shutdown()
    if getattr(sys, "frozen", False):
        threading.Thread(target=look, daemon=True).start()
    try:
        servers[0].serve_forever()
    except KeyboardInterrupt:
        return
    end = time.monotonic() + 30
    for t in threading.enumerate():
        if "process_request_thread" in t.name:
            t.join(max(0.0, end - time.monotonic()))
    for step in then:
        step()


# --- a person's device ---
def from_server(dev, me: dict, folder: Path) -> tuple[Path, dict, str] | None:
    """Ask the person's own server for a newer version and bring its installer here: (file, signed list, version)."""
    signed = dev.call("GET", "/update").get("update")
    if not signed:
        return None
    new = read(signed, me.get("key"))
    entry = newer(new, me)
    if not entry:
        return None
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / me["package"]
    if not fits(path, entry):
        part = path.with_name(path.name + ".part")
        try:
            dev.call("GET", "/update/" + me["package"], timeout=60, into=(part, entry["size"]))
            if not fits(part, entry):
                raise UpdateError("the update did not arrive whole")
            os.replace(part, path)
        finally:
            part.unlink(missing_ok=True)
    return path, signed, new["version"]


# --- the system's service on Linux and macOS, as root ---
def _command(package: Path, programs: list[str]) -> list[str]:
    if package.suffix == ".deb":
        return ["dpkg", "-i", str(package)]
    if package.suffix == ".rpm":        # its signature is the one checked in apply()
        return ["rpm", "-U", "--nosignature", str(package)]
    if package.suffix == ".pkg":        # only the parts that are there already
        choices = package.with_name("choices.plist")
        choices.write_bytes(plistlib.dumps([{"choiceIdentifier": part, "choiceAttribute": "selected", "attributeSetting": int(name in programs)}
                                            for part, name in (("agent", "LeakTrace-Agent"), ("server", "leaktrace"))]))
        return ["installer", "-pkg", str(package), "-target", "/", "-applyChoiceChangesXML", str(choices)]
    raise UpdateError(f"no way to install {package.name}")


def _take(found: Path, mine: list[dict], work: Path) -> Path:
    """Check one update in a folder that everybody can write to, on a copy that only root can change."""
    fd = os.open(found, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise UpdateError("not a file")
        try:
            signed = json.loads(f.readline(1 << 20))
        except ValueError as e:
            raise UpdateError("the list of this version is damaged") from e
        for me in mine:
            new = read(signed, me["key"])
            entry = newer(new, me)
            if entry:
                break
        else:
            raise UpdateError("not newer than what is installed")
        path = work / me["package"]
        with path.open("wb") as out:
            _copy(f, out, entry["size"])
    if not fits(path, entry):
        raise UpdateError(f"{path.name} does not have the announced hash")
    return path


def apply(folder: Path, programs: list[Path], run=subprocess.run, pause: float = 20) -> int:
    """Install the updates that lie in `folder`. Every file is taken out of it, whether it is good or not."""
    here = [p for p in programs if p.exists()]
    mine = [me for p in here if able(me := installed(p))]
    code = 0
    for found in sorted(folder.glob("*.update")):
        with tempfile.TemporaryDirectory(prefix="leaktrace-") as d:
            try:
                package = _take(found, mine, Path(d))
            except (OSError, ValueError) as e:
                print(f"refused: {e}", flush=True)
                code = 1
                continue
            finally:
                found.unlink(missing_ok=True)
            for _ in range(6):          # another installation can be running
                done = run(_command(package, [p.name for p in here]), capture_output=True, text=True, stdin=subprocess.DEVNULL)
                if done.returncode == 0 or "lock" not in done.stderr:
                    break
                time.sleep(pause)
            print("installed" if done.returncode == 0 else f"failed: {done.stderr[-500:]}", package.name, flush=True)
            code = code or done.returncode
            mine = [me for p in here if able(me := installed(p))]
    for old in folder.glob(".*.part"):          # left behind by a program that was ended while it wrote
        if time.time() - old.lstat().st_mtime > 86400:
            old.unlink(missing_ok=True)
    return code


def main(argv: list[str] | None = None) -> int:
    """What the system's service runs. macOS: also takes itself away when both apps are gone."""
    if sys.platform != "darwin":
        return apply(spool(), [Path(sys.executable)])
    programs = [Path("/Applications/LeakTrace-Agent.app/Contents/MacOS/LeakTrace-Agent"), Path("/usr/local/bin/leaktrace")]
    if any(p.exists() for p in programs):
        return apply(MAC / "incoming", programs)
    Path("/Library/LaunchDaemons/org.leaktrace.update.plist").unlink(missing_ok=True)
    shutil.rmtree(MAC, ignore_errors=True)
    subprocess.run(["launchctl", "bootout", "system/org.leaktrace.update"], check=False)
    return 0


if __name__ == "__main__":
    sys.exit(main())
