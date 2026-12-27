"""One device of one person: enrolment, the privacy notice, background checks, withdrawal.

Shared by the desktop app (device_app.py) and the Android app (android/), so both behave the
same. Standard library only, plus what extract.py reads files with; what fetch.py needs is
loaded when somebody opens a document or sealed mail.

Rules this file keeps:
- nothing is checked or sent before the person agreed to the current notice, and nothing after
  they withdraw, even when the server cannot be reached to tell it so;
- a finding holds the file's name below the checked folder, never its full path or contents;
- the token goes only to a server that proves it knows this device's key (network.py), or, for a
  server with a public name, one with a valid certificate;
- the server is checked too: its keys and its log must stay what this device noted (watch.py), or
  no document is opened;
- what is kept on the device: the enrolment, hashed names of files already checked, findings
  still waiting to be sent, the server's keys and last log state, and the person's own receipts.
  Withdrawing deletes the second and third.
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import json
import os
import re
import ssl
import threading
import time
from collections.abc import Callable
from pathlib import Path
from urllib.parse import quote, urlencode, urlsplit

from . import watch
from .agent import Agent
from .leakwatch import Index
from .network import client_context
from .privacy import data_as_text

MAX_MAIL = 23 * 1024 * 1024      # bytes of files in one message; the server takes 32 MB with base64 around it
DEFAULT_DIRS = ["Downloads", "Documents", "Desktop", "Dropbox", "OneDrive*", "Google Drive"]     # * as in "OneDrive - Company"


class Refused(Exception):
    """The server answered, but said no. `needs_notice` when the notice has to be answered (again)."""

    def __init__(self, status: int, body: dict) -> None:
        super().__init__(str(body.get("error", f"the server refused ({status})")))
        self.status, self.needs_notice, wait = status, bool(body.get("needs_notice")), body.get("wait")
        self.wait = min(wait, 30) if status == 429 and isinstance(wait, int) and wait > 0 else 0        # seconds until the server takes more


def read_code(code: str) -> dict:
    """The enrolment code an administrator hands out: server addresses, device name, link key, token."""
    try:
        raw = "".join(code.split()).removeprefix("leaktrace:")
        d = json.loads(base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4)))
        out = {"urls": [str(u).rstrip("/") for u in d["u"]], "token": str(d["t"]), "id": str(d.get("i", "")),
               "key": str(d.get("k", ""))}
        if len(bytes.fromhex(out["key"])) not in (0, 32):
            raise ValueError("bad key")
    except (ValueError, KeyError, TypeError) as e:
        raise ValueError("That is not a LeakTrace enrolment code. Copy the whole code again.") from e
    ok = [u for u in out["urls"] if u.startswith("https://") or (not out["key"] and u.startswith("http://127.0.0.1"))]
    if not ok or not out["token"]:
        raise ValueError("That enrolment code names no secure server address.")
    return out | {"urls": ok}


def safe_name(name: str) -> str:
    """A file name from somebody else, fit to be saved: no folders, no characters that hide the real
    ending, none that Windows refuses."""
    name = "".join(x for x in str(name).replace("\\", "/").rsplit("/", 1)[-1] if x.isprintable() and x not in '<>:"|?*').strip(" .")
    stem, dot, end = name.rpartition(".")
    if not dot or len(end) > 20:
        stem, dot, end = name, "", ""
    while len(stem.encode()) > 180:
        stem = stem[:-1]
    if re.fullmatch(r"(?i)con|prn|aux|nul|com\d|lpt\d", stem.split(".")[0].strip()):
        stem = "_" + stem
    return stem + dot + end or "file"


def save_from_mail(path: Path, content: bytes) -> None:
    """Windows then treats it like any file from elsewhere: Office opens it protected, programs ask first."""
    path.write_bytes(content)
    if os.name == "nt":
        try:
            Path(f"{path}:Zone.Identifier").write_text("[ZoneTransfer]\nZoneId=3\n", encoding="ascii")
        except OSError:         # a disk without such marks, for example a USB stick
            pass


def request(url: str, enrolment: dict, method: str, path: str, body: dict | None = None, timeout: float = 20,
            into: tuple[Path, int] | None = None) -> dict:
    """One JSON request. With a link key the server must know the same key; without one, the usual
    certificate authorities decide. Either way that is settled before the token is sent.
    `into`: the answer is a file; write it there, up to that many bytes."""
    u = urlsplit(url)
    if u.scheme == "http":
        conn = http.client.HTTPConnection(u.hostname, u.port or 80, timeout=timeout)
    else:
        key = bytes.fromhex(enrolment.get("key", ""))
        ctx = client_context(enrolment["id"], key) if key else ssl.create_default_context()
        conn = http.client.HTTPSConnection(u.hostname, u.port or 443, timeout=timeout, context=ctx)
    try:
        conn.request(method, u.path + path, None if body is None else json.dumps(body).encode(),
                     {"Authorization": f"Bearer {enrolment['token']}", "Content-Type": "application/json"})
        r = conn.getresponse()
        if into and r.status == 200:
            with into[0].open("wb") as f:
                left = into[1]
                while (part := r.read(min(1 << 16, left + 1))) and left >= 0:
                    f.write(part)
                    left -= len(part)
            return {}
        out = json.loads(r.read())
        if r.status != 200:
            raise Refused(r.status, out if isinstance(out, dict) else {})
        return out
    except (http.client.HTTPException, json.JSONDecodeError) as e:
        raise OSError(f"no usable answer from the server: {e}") from e
    finally:
        conn.close()


class Device:
    """State in one folder: device.json (enrolment and answer), notice.json, address.json, status.json,
    checked.json, queue.jsonl."""

    def __init__(self, home: str | Path) -> None:
        self.home = Path(home)
        self.home.mkdir(parents=True, exist_ok=True)
        self.cfg = self._read("device.json")

    def _read(self, name: str, must: bool = False) -> dict:
        """``must``: a file that is there and cannot be opened is an error, not an empty one, because its content would be written over."""
        try:
            got = json.loads(watch.text(self.home / name))
            return got if isinstance(got, dict) else {}
        except (FileNotFoundError, ValueError):
            return {}
        except OSError:
            if must:
                raise
            return {}

    def _write(self, name: str, data: dict) -> None:
        # the window and the background process write too, so each has a temporary file of its own
        tmp = self.home / f"{name}.{os.getpid()}-{threading.get_ident()}.new"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)     # it holds the token: owner only
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f)
            f.flush()
            os.fsync(f.fileno())         # or a power cut can leave an empty file, and with it a device that forgot its code
        for i in range(20):
            try:
                os.replace(tmp, self.home / name)
                return
            except PermissionError:         # Windows, while the other one is reading it
                if i == 19:
                    tmp.unlink(missing_ok=True)
                    raise
                time.sleep(0.05)

    def _save(self, **changes) -> None:
        self.cfg = self._read("device.json", must=True) | changes       # the other process may have written since: keep its answer
        self._write("device.json", self.cfg)

    @property
    def enrolled(self) -> bool:
        return bool(self.cfg.get("token"))

    @property
    def agreed(self) -> bool:
        """Read from disk each time: the window and the background process are two processes."""
        self.cfg = self._read("device.json")
        return self.enrolled and bool(self.cfg.get("agreed"))

    def _ask(self, url: str, *what) -> dict:
        """One request. A device that fetches much at once waits its turn instead of giving up."""
        for _ in range(4):
            try:
                return request(url, self.cfg, *what)
            except Refused as e:
                if not e.wait:
                    raise
                pause = e.wait
            time.sleep(pause)
        return request(url, self.cfg, *what)

    def call(self, method: str, path: str, body: dict | None = None, timeout: float = 20, into: tuple[Path, int] | None = None) -> dict:
        """Ask the server, at the address that worked last time first."""
        last: Exception = OSError("this device is not enrolled")
        best = self._read("address.json").get("url")
        for u in sorted(self.cfg.get("urls", []), key=lambda x: x != best):
            try:
                out = self._ask(u, method, path, body, timeout, into)
            except OSError as e:
                last = e
                continue
            if u != best:
                self._write("address.json", {"url": u})
            return out
        raise OSError(f"cannot reach the LeakTrace server ({last})")

    # --- what the person does ---
    def enrol(self, code: str) -> dict:
        """Take the code and fetch the notice; nothing is checked yet."""
        self.cfg = read_code(code) | {"agreed": ""}
        notice = self.notice()          # a code that leads nowhere is not kept
        self._write("device.json", self.cfg)
        return notice

    def notice(self) -> dict:
        n = self.call("GET", "/notice")
        self._write("notice.json", n)
        return n

    def saved_notice(self) -> dict:
        return self._read("notice.json")

    def agree(self, version: str) -> None:
        self.call("POST", "/notice/answer", {"version": version, "answer": "agreed"})
        self._save(agreed=version, unsent="")

    def stop(self, answer: str = "withdrawn") -> bool:
        """Decline or withdraw. Checks end now, also offline; True when the server knows it too."""
        self._save(agreed="", unsent=answer)
        for name in ("queue.jsonl", "checked.json"):
            (self.home / name).unlink(missing_ok=True)
        self.note(state="stopped")
        return self.tell_stopped()

    def tell_stopped(self) -> bool:
        if not self.cfg.get("unsent"):
            return True
        try:
            self.call("POST", "/notice/answer", {"version": "", "answer": self.cfg["unsent"]})
        except (OSError, Refused):
            return False
        self._save(unsent="")
        return True

    def my_data(self) -> tuple[str, str]:
        """Everything recorded about this person: in words, and whole as JSON."""
        d = self.call("GET", "/me/data", timeout=240)
        return data_as_text(d), json.dumps(d, indent=2, ensure_ascii=False)

    def ask(self, kind: str, text: str = "") -> None:
        self.call("POST", "/me/requests", {"kind": kind, "text": text})

    # --- documents, opened with keys that never leave this computer (fetch.py; on a phone with android/…/phone_crypto.py) ---
    @property
    def keys(self) -> Path:
        return self.home / "my-keys"

    def _slow(self, method: str, path: str, body: dict | None = None) -> dict:
        return self.call(method, path, body, timeout=240)

    def make_keys(self) -> None:
        """Once: the person's own keys, and their public half to the server."""
        from . import fetch
        if not (self.keys / "enrolled").exists():
            (self.keys / "enrolled").write_text(fetch.enrol(self._slow, self.keys) + "\n", encoding="utf-8")

    def key_id(self) -> str:
        """The ID of this device's own signing key, "" before it has one."""
        try:
            return (self.keys / "enrolled").read_text(encoding="utf-8").strip()
        except FileNotFoundError:
            return ""

    def back_up_keys(self, passphrase: str) -> tuple[str, str]:
        """(file name, content) of a backup of this device's own keys."""
        from . import fetch
        self.make_keys()
        kept = fetch.back_up(self.keys, passphrase)
        return f"leaktrace-keys-{kept['key_id'][:8]}.json", json.dumps(kept)

    def bring_keys(self, content: str | bytes, passphrase: str) -> str:
        """Keys from another device or a browser, on this one too. What came out, in words."""
        from . import fetch
        try:
            kept = json.loads(content)
        except ValueError:
            kept = None
        kid, own = fetch.bring(self._slow, self.keys, kept if isinstance(kept, dict) else {}, passphrase)
        if own:
            (self.keys / "enrolled").write_text(kid + "\n", encoding="utf-8")
            return "Your keys are on this device now. It signs with them and opens what was sealed for them."
        return "Added. This device goes on signing with its own keys, and also opens mail that was sealed for the ones you brought."

    def accept_key(self, key: str) -> None:
        from . import fetch
        fetch.accept_key(self.keys, key)

    def receipts(self) -> dict:
        """The person's receipts and the state of the server's log, checked just now if the server answers (watch.state)."""
        titles, away = {}, ""
        try:
            self.watch()
            titles = {d["doc_id"]: d["title"] for d in self.documents()}
        except (OSError, Refused) as e:
            away = f"{e}. "
        got = watch.state(self.home)
        for r in got["receipts"]:
            r["title"] = titles.get(r["doc_id"], r["doc_id"])
            r["state"] = {True: "In the log", False: "Not checked yet", None: "From before the server changed"}[r["in_log"]]
        if not got["trouble"]:
            got["says"] = away + (f"This device has checked the server's log itself since {watch.day(got['since'])}, last on {watch.day(got['at'])}: nothing in it was changed or removed." if got["at"]
                                  else "The server's log was not checked yet.")
        return got

    def settle(self) -> None:
        """The person had it explained why the server changed."""
        watch.settle(self.home)

    def documents(self) -> list[dict]:
        return self.call("GET", "/files")

    def page(self, doc: str, session: str, page: int, width: int) -> dict:
        """A page of a document that may only be looked at, as a picture."""
        watch.known(self._slow, self.home)
        got = self._slow("GET", f"/files/{quote(doc, safe='')}/view?" + urlencode({"page": page, "session": session, "width": width}))
        if "receipt" in got:            # an older server sends none
            watch.keep(self.home, got.pop("receipt"))
        return got

    def open_document(self, doc: str, say: Callable[[str], None] = lambda text: None) -> tuple[bytes, int]:
        """Sign for it, check what comes back, decrypt it here: the content and the number of the receipt, which is kept."""
        from . import fetch
        self.make_keys()
        got, content = fetch.open_document(self._slow, self.keys, doc, say, noted=self.home)
        return content, watch.keep(self.home, got["receipt"])

    def watch(self) -> str:
        """Check the server's keys, its log and the person's receipts in it. What does not fit, in words, or ""."""
        try:
            watch.look(self._slow, self.home)
        except watch.Trouble as e:
            return str(e)
        return ""

    # --- LeakTrace's own mail (mail.py on the server) ---
    def mail(self, box: str = "inbox", before: int | None = None) -> dict:
        return self.call("GET", f"/mail?box={box}" + (f"&before={before}" if before is not None else ""))

    def unread_mail(self) -> int:
        return self.call("GET", "/mail/unread")["unread"]

    def people(self) -> list[dict]:
        return self.call("GET", "/mail/people")["people"]

    def mail_forms(self) -> tuple[bool, bool]:
        """Whether messages can be sealed here, and whether they have to be."""
        got = self.call("GET", "/mail/people")
        return bool(got.get("sealed")), bool(got.get("sealed_only"))

    def send_mail(self, to: list[str], subject: str, text: str, files: list[tuple[str, Path]], seal: bool = False) -> int:
        """Sent once, to the one address of the server that answered just now: a second try could deliver it twice."""
        if sum(f.stat().st_size for _, f in files) > MAX_MAIL:
            raise ValueError("The files are too large together: at most 23 MB per message.")
        body = {"to": to, "subject": subject, "text": text,
                "files": [{"name": name, "content_b64": base64.b64encode(f.read_bytes()).decode()} for name, f in files]}
        if seal:
            from . import fetch
            self.make_keys()
            body = fetch.seal_mail(self._slow, self.keys, to, subject, text, [(name, f.read_bytes()) for name, f in files])
        self.unread_mail()
        try:
            return request(self._read("address.json")["url"], self.cfg, "POST", "/mail", body, timeout=240)["id"]
        except OSError as e:
            raise OSError(f"The connection broke while sending ({e}). Look under Sent before you send it again.") from e

    def hand_in(self, text: str, files: list[tuple[str, Path]], source: str) -> str:
        """Give the server something this person came across, so that it is compared with the protected documents. What came out, in words."""
        if not text.strip() and not files:
            raise ValueError("Choose a file or enter the text first.")
        if any(f.stat().st_size > MAX_MAIL for _, f in files):
            raise ValueError("One of the files is too large: at most 23 MB each.")
        matches, unread = 0, []
        for name, content in [("", text.encode())] * bool(text.strip()) + [(name, f.read_bytes()) for name, f in files]:
            got = self.call("POST", "/findings/reported", {"content_b64": base64.b64encode(content).decode(), "source": source.strip()[:2000]}, timeout=240)
            matches += got["matches"] > 0
            if got.get("unreadable"):
                unread.append(f"{name or 'The text'} could not be checked: {got['unreadable']}.")
        said = "Handed in. It matches a protected document; the security team can see it." if matches else (
            "Handed in. It is no copy of a protected document. If it may be a rewrite of one, the security team sees that.")
        return " ".join([said] * (matches > 0 or len(unread) < len(files) + bool(text.strip())) + unread)

    def read_mail(self, mail: int) -> dict:
        m = self._slow("GET", f"/mail/{int(mail)}")
        if m.get("sealed") and self.keys.is_dir():
            from . import fetch
            try:
                return fetch.unseal_mail(self._slow, self.keys, m)
            except ValueError as e:         # a Refusal, or it was sealed before this computer had keys
                m["text"] = f"This message is sealed, and this computer cannot open it: {e}."
        return m

    def mail_file(self, mail: int, n: int) -> tuple[str, bytes]:
        got = self.call("GET", f"/mail/{int(mail)}/files/{int(n)}", timeout=240)
        for r in got["receipts"]:
            watch.keep(self.home, r)
        return safe_name(got["filename"]), base64.b64decode(got["content_b64"])

    def delete_mail(self, mail: int) -> None:
        self.call("POST", f"/mail/{int(mail)}/delete", {})

    # --- the background cycle ---
    def note(self, **now) -> dict:
        """What the window shows about the background process."""
        s = self._read("status.json") | {"at": int(time.time())} | now
        self._write("status.json", s)
        return s

    def status(self) -> dict:
        return self._read("status.json")

    def _news(self, unread: list[int], docs: list[str], wrong: str) -> list[list[str]]:
        """[[kind, title, text], ...]: what the person was not told before. No names and no titles: a locked screen shows it too."""
        old = self._read("told.json")
        new, out = [d for d in docs if d not in old.get("docs", docs)], []       # nothing about what was there before the first check
        last = old.get("mail", 0)
        if fresh := [n for n in unread if n > last]:
            out.append(["mail", "New mail in LeakTrace", "A new message" if len(fresh) == 1 else f"{len(fresh)} new messages"])
        if new:
            out.append(["documents", "Shared with you in LeakTrace", "A new document" if len(new) == 1 else f"{len(new)} new documents"])
        if wrong and not old.get("wrong"):
            out.append(["server", "Look at LeakTrace", "The server does not fit what this device noted about it. No document is opened until you have looked."])
        self._write("told.json", {"mail": max([last, *unread]), "docs": docs, "wrong": bool(wrong)})
        return out

    def check(self, roots: list[str | Path], power: Callable[[], bool | None] | None = None,
              sleep: Callable[[float], None] = time.sleep, limit: float = float("inf"), replaced: Callable[[], bool] = lambda: False) -> dict:
        """One background cycle. Files already checked against the same documents are not read again, so a
        cycle that ends after `limit` seconds, or because the program was `replaced`, is continued by the next one."""
        if not self.agreed:
            self.tell_stopped()
            return self.note(state="stopped")
        self.note(news=[])               # what the last cycle found was told then
        try:
            prints = self.call("GET", "/prints")
        except Refused as e:
            if e.needs_notice:          # the organisation changed the notice: ask again, check nothing meanwhile
                self._save(agreed="")
                return self.note(state="notice changed")
            if e.status == 401:
                self._save(agreed="")
                return self.note(state="removed by the organisation")
            return self.note(state=f"server refused: {e}")
        except OSError as e:
            return self.note(state="offline", why=str(e))
        if not any(Path(r).is_dir() for r in roots):       # never say "running" while nothing can be checked
            return self.note(state="no folder can be read")
        digest = hashlib.sha256(json.dumps(prints, sort_keys=True).encode()).hexdigest()
        old = self._read("checked.json")
        sent = set(old.get("sent", []))

        def upload(rec: dict) -> bool:
            key = hashlib.sha256(f"{rec['doc_id']}\0{rec['sha384']}\0{rec['path']}".encode()).hexdigest()
            if key in sent:              # reported before; a new document made this file worth reading again
                return True
            try:
                self.call("POST", "/findings", rec)
            except Refused as e:
                if e.status == 400:      # the document is gone: sending it again will not help
                    return True
                raise OSError(str(e)) from e
            sent.add(key)                # kept at once: the device may be switched off before this cycle ends
            self._write("checked.json", {"prints": old.get("prints"), "seen": old.get("seen", {}), "sent": sorted(sent)})
            self.note(found=self.status().get("found", 0) + 1)
            return True

        end = time.monotonic() + limit
        agent = Agent(Index.load(prints), self.home / "queue.jsonl", [Path(r) for r in roots], sleep=sleep, upload=upload,
                      go_on=lambda: self.agreed and time.monotonic() < end, replaced=replaced,
                      seen={k: tuple(v) for k, v in old.get("seen", {}).items()} if old.get("prints") == digest else {})
        if power is not None:
            agent.power = power
        stats = agent.scan_once()
        if not self.agreed:              # withdrawn while this cycle ran
            for name in ("queue.jsonl", "checked.json"):
                (self.home / name).unlink(missing_ok=True)
            return self.note(state="stopped")
        self._write("checked.json", {"prints": digest, "seen": agent.seen, "sent": sorted(sent)})
        if replaced():
            return self.note(state="running", last=stats, why="")
        unread, news = self.status().get("unread", 0), []
        try:
            wrong = self.watch()
            self.note(log=wrong)
            unread = self.unread_mail()
            news = self._news([m["id"] for m in self.mail()["messages"] if m["unread"]], [d["doc_id"] for d in self.documents() if not d["ended"]], wrong)
        except (OSError, Refused):      # the next cycle looks again
            pass
        self.note(news=news)
        if stats.get("skipped_battery"):
            return self.note(unread=unread, state="waiting for mains power", last=stats, why="")
        if (self.home / "queue.jsonl").exists():        # the server went away in the middle: ask again soon, not at the next full cycle
            return self.note(unread=unread, state="offline", last=stats, why="a finding could not be sent yet")
        return self.note(unread=unread, state="running", last=stats, why="")


def _moved(home: Path) -> list[Path]:
    """Downloads, Documents and Desktop where this system really keeps them: on another disk, or under a local name."""
    if os.name == "nt":
        import winreg
        found = []
        if home != Path.home():         # the registry knows the folders of the person signed in, not of another one
            return found
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders") as key:
            for name in ("{374DE290-123F-4565-9164-39C4925E467B}", "Personal", "Desktop"):
                try:
                    found.append(Path(os.path.expandvars(str(winreg.QueryValueEx(key, name)[0]))))
                except OSError:
                    pass
        return found
    try:
        lines = (home / ".config" / "user-dirs.dirs").read_text(encoding="utf-8")
    except (OSError, ValueError):
        return []
    return [Path(p.replace("$HOME", str(home), 1)) for p in re.findall(r'^XDG_(?:DOWNLOAD|DOCUMENTS|DESKTOP)_DIR="([^"]+)"', lines, re.M)]


def default_roots(home: Path | None = None) -> list[Path]:
    home = home or Path.home()
    here = home.resolve()
    found = {p.resolve(): p for p in [*(p for d in DEFAULT_DIRS for p in sorted(home.glob(d))), *_moved(home)] if p.is_dir()}
    # never the whole home folder, which some systems name when there is no such folder, and nothing twice
    good = {r: p for r, p in found.items() if r != here and r not in here.parents}
    return [p for r, p in good.items() if not any(o in r.parents for o in good)]
