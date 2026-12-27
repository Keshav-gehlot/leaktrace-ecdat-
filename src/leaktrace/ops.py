"""Running the server: backups that were tried, how long requests take, and one line for each fault.

Backups. A lost disk takes the log, the evidence and the signing keys with it, and none of them can be made again. `leaktrace backup FILE`
writes the database and the key folder into one encrypted file, opens that file again and checks the log in it before it calls it a backup.
`leaktrace restore FILE --to FOLDER` unpacks one into a new folder. With LEAKTRACE_BACKUP_FOLDER and LEAKTRACE_BACKUP_PASSPHRASE set and the
switch in the privacy notice on, the server does it once a day and keeps the newest KEEP files. The switch is there because whatever was
erased stays in a backup until that file is gone, and people have to be told.

The format: scrypt for the key, then AES-256-GCM over pieces of PIECE bytes. Each piece is bound to its place and to whether it is the last one
(the STREAM construction of Hoang et al., CRYPTO 2015), so a shortened or reordered file is refused.

After a restore the log is shorter than the one the witnesses signed last. They refuse to sign it: to them it looks like a server that wants to
forget something. That is right, and only the people who run the witnesses can settle it (docs/OPERATIONS.md).

A database at PostgreSQL is not in the file, only the keys: the service that runs it has backups of its own.

Times. The server notes for each kind of request how long it took, in memory and without names, IDs or addresses: `GET /ops` for the administrator,
`GET /health` without a sign-in says only whether the server and its database answer. A request that failed with a fault or took longer than SLOW
seconds gives one line of JSON on standard error."""
from __future__ import annotations

import contextlib
import io
import json
import math
import os
import re
import secrets
import shutil
import sqlite3
import struct
import sys
import tarfile
import tempfile
import threading
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .keystore import MIN_PASSPHRASE, _kek

MAGIC, PIECE, KEEP, EVERY = b"leaktrace/backup/v1\n", 1 << 20, 7, 86400
NAME = re.compile(r"leaktrace-\d{8}-\d{6}\.ltb")
KEY_FILE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")      # every name that LeakTrace itself gives a file in the key folder
SLOW, NEWEST = 2.0, 1000


class BackupError(ValueError):
    pass


# --- the encrypted file ---
def _nonce(prefix: bytes, n: int, last: bool) -> bytes:
    return prefix + struct.pack(">I?", n, last)


class _Out(io.RawIOBase):
    def __init__(self, file, passphrase: bytes) -> None:
        salt, self.prefix, self.n, self.left, self.file = secrets.token_bytes(16), secrets.token_bytes(7), 0, bytearray(), file
        self.head, self.box = MAGIC + salt + self.prefix, AESGCM(_kek(passphrase, salt))
        file.write(self.head)

    def writable(self) -> bool:
        return True

    def write(self, data) -> int:
        self.left += data
        while len(self.left) > PIECE:           # one piece is always kept back, because the last one is marked
            self._piece(PIECE, False)
        return len(data)

    def _piece(self, size: int, last: bool) -> None:
        self.file.write(self.box.encrypt(_nonce(self.prefix, self.n, last), bytes(self.left[:size]), self.head))
        self.n += 1
        del self.left[:size]

    def finish(self) -> None:
        self._piece(len(self.left), True)


class _In(io.RawIOBase):
    def __init__(self, file, passphrase: bytes) -> None:
        self.head, self.file, self.n, self.left = file.read(len(MAGIC) + 23), file, 0, b""
        if len(self.head) != len(MAGIC) + 23 or not self.head.startswith(MAGIC):
            raise BackupError("this is not a LeakTrace backup")
        self.box, self.prefix = AESGCM(_kek(passphrase, self.head[-23:-7])), self.head[-7:]
        self.next = file.read(PIECE + 16)

    def readable(self) -> bool:
        return True

    def readinto(self, into) -> int:
        while not self.left and self.next:
            piece, self.next = self.next, self.file.read(PIECE + 16)
            try:
                self.left = self.box.decrypt(_nonce(self.prefix, self.n, not self.next), piece, self.head)
            except InvalidTag:
                raise BackupError("wrong passphrase, or the file was changed or cut off") from None
            self.n += 1
        n = min(len(into), len(self.left))
        into[:n], self.left = self.left[:n], self.left[n:]
        return n


def _phrase(passphrase: str) -> bytes:
    if len(passphrase) < MIN_PASSPHRASE:
        raise BackupError(f"the passphrase needs at least {MIN_PASSPHRASE} characters")
    return passphrase.encode()


# --- writing, unpacking, trying ---
def backup(db: str, keys: Path, to: Path, passphrase: str) -> dict:
    """Write one backup and try it. The server may keep running meanwhile. Files in the key folder that LeakTrace did not make, such as macOS's
    .DS_Store, are not taken in; ``left_out`` names them."""
    phrase, pg = _phrase(passphrase), db.startswith(("postgresql://", "postgres://"))
    if not any(keys.glob("master.seed*")):
        raise BackupError(f"there are no server keys in {keys}")
    if not pg and not Path(db).is_file():
        raise BackupError(f"there is no database at {db}")
    if to.exists():
        raise BackupError(f"{to} is there already")
    part, left_out = to.with_name(f"{to.name}.{secrets.token_hex(4)}.part"), []
    try:
        with tempfile.TemporaryDirectory(prefix="backup-", dir=keys.parent) as tmp, \
                os.fdopen(os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600), "wb") as file:
            out = _Out(file, phrase)
            with tarfile.open(fileobj=out, mode="w|") as tar:
                for f in sorted(keys.iterdir()):
                    if not f.is_file() or f.name.endswith(".tmp"):
                        continue
                    if KEY_FILE.fullmatch(f.name):
                        tar.add(f, f"leaktrace-keys/{f.name}")
                    else:
                        left_out.append(f.name)
                if not pg:                      # a copy of one moment, also while the server writes
                    copy = Path(tmp, "leaktrace.db")
                    with contextlib.closing(sqlite3.connect(db)) as source, contextlib.closing(sqlite3.connect(copy)) as target:
                        source.backup(target)
                    tar.add(copy, "leaktrace.db")
            out.finish()
            file.flush()
            os.fsync(file.fileno())
        said = check(part, passphrase, keys.parent)
        os.replace(part, to)
    finally:
        part.unlink(missing_ok=True)
    return {"file": str(to), "bytes": to.stat().st_size, "left_out": left_out, **said}


def restore(file: Path, to: Path, passphrase: str) -> None:
    """Unpack a backup into a folder that is new or empty. If that fails, nothing of it stays behind: half a server would look like a whole one."""
    new, phrase = not to.exists(), _phrase(passphrase)
    if not new and any(to.iterdir()):
        raise BackupError(f"{to} is not empty; choose a new folder, so that nothing is overwritten")
    try:
        _unpack(file, to, phrase)
    except BaseException:
        shutil.rmtree(to / "leaktrace-keys", ignore_errors=True)
        (to / "leaktrace.db").unlink(missing_ok=True)
        if new:
            with contextlib.suppress(OSError):
                to.rmdir()
        raise


def _unpack(file: Path, to: Path, phrase: bytes) -> None:
    with file.open("rb") as f:
        source = _In(f, phrase)
        to.mkdir(mode=0o700, parents=True, exist_ok=True)
        (to / "leaktrace-keys").mkdir(mode=0o700)
        try:
            with tarfile.open(fileobj=source, mode="r|") as tar:
                for m in tar:
                    folder, _, name = m.name.rpartition("/")
                    if not m.isfile() or not (m.name == "leaktrace.db" or folder == "leaktrace-keys" and KEY_FILE.fullmatch(name)):
                        raise BackupError(f"the backup holds something that does not belong there: {m.name!r}")
                    with os.fdopen(os.open(to / m.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600), "wb") as out:
                        shutil.copyfileobj(tar.extractfile(m), out)
        except tarfile.TarError as e:
            raise BackupError(f"the backup is damaged ({e})") from e
        while source.read(PIECE):               # to the last piece: a file that was cut off is found out here
            pass


def check(file: Path, passphrase: str, near: Path | None = None) -> dict:
    """Unpack a backup into a folder that is deleted again, and check the log and the marks of the records in it."""
    from .central import Central
    from .keystore import seed
    from .pqcore import MLDSASigner
    with tempfile.TemporaryDirectory(prefix="backup-", dir=near) as tmp:
        home = Path(tmp, "home")
        restore(file, home, passphrase)
        if not (home / "leaktrace.db").exists():
            return {"entries": None, "database": False}
        keys = home / "leaktrace-keys"
        c = Central(home / "leaktrace.db", sealed_before=(keys / "records-sealed").exists(), distributor=MLDSASigner(seed=seed(keys, "distributor")),
                    log_signer=MLDSASigner(seed=seed(keys, "log")), master_key=seed(keys, "master"))
        try:
            if not c.verify_log():
                raise BackupError("the log in this backup does not add up")
            return {"entries": c.log.size, "database": True, "changed_outside": len(c.records.check())}
        finally:
            c.db.conn.close()


def keep(c, db: str, keys: Path, every: float = EVERY, look: float = 600) -> threading.Thread | None:
    """Once a day, if the administrator asked for it in both places. What happened last is in c.backups."""
    folder, phrase = os.environ.get("LEAKTRACE_BACKUP_FOLDER", "").strip(), os.environ.get("LEAKTRACE_BACKUP_PASSPHRASE", "")
    if not folder:
        return None
    c.backups.update(folder=folder)
    try:
        _phrase(phrase)
    except BackupError as e:            # a server without backups is better than no server; it says so in its window and in the console
        c.backups["trouble"] = f"off: {e} (LEAKTRACE_BACKUP_PASSPHRASE in services.txt)"
        print(f"Backups are {c.backups['trouble']}", file=sys.stderr, flush=True)
        return None

    def loop() -> None:
        while True:
            daily(c, db, keys, Path(folder), phrase, every)
            time.sleep(look)
    t = threading.Thread(target=loop, daemon=True)
    t.start()
    return t


def daily(c, db: str, keys: Path, folder: Path, phrase: str, every: float = EVERY) -> dict | None:
    """One look: make a backup if the newest one is too old, then delete the oldest beyond KEEP. Only files with a name of its own are touched."""
    if not (c.policy() or {}).get("backups"):
        c.backups["trouble"] = "off: first switch backups on in the privacy notice"
        return None
    now = c.clock()
    try:
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        files = sorted(f for f in folder.iterdir() if NAME.fullmatch(f.name))
        said = None
        if not files or now - files[-1].stat().st_mtime >= every:
            to = folder / datetime.fromtimestamp(now, timezone.utc).strftime("leaktrace-%Y%m%d-%H%M%S.ltb")
            said = backup(db, keys, to, phrase)
            files.append(to)
            c.backups.update(at=int(now), **{k: v for k, v in said.items() if k != "file"})
        for old in files[:-KEEP]:
            old.unlink()
        c.backups["trouble"] = ""
        return said
    except (OSError, sqlite3.Error, ValueError) as e:       # said in the console and here, and tried again at the next look
        c.backups["trouble"] = f"the last backup failed: {e if isinstance(e, BackupError) else getattr(e, 'strerror', None) or type(e).__name__}"
        line("backup.failed", level="error", error=type(e).__name__)
        return None


# --- times and faults ---
def line(event: str, level: str = "info", **more) -> None:
    """One line of JSON for whatever collects the output. Never names, document IDs, addresses, tokens or the text of an error."""
    print(json.dumps({"at": datetime.now(timezone.utc).isoformat(timespec="milliseconds"), "level": level, "service": "leaktrace", "event": event, **more}),
          file=sys.stderr, flush=True)


class Quota:
    """How many requests one person, device or address may send: ``per_minute`` on average and half of that at once. Counted in memory only."""

    def __init__(self, per_minute: int = 600, clock=time.monotonic) -> None:
        self.rate, self.most, self.clock, self.lock, self.left = per_minute / 60, max(per_minute / 2, 1), clock, threading.Lock(), {}

    def wait(self, who) -> int:
        """Counts one request of ``who``. 0: it may go on; otherwise the whole seconds until the next one may."""
        if not self.rate:
            return 0
        with self.lock:
            now = self.clock()
            left, at = self.left.pop(who, (self.most, now))
            left = min(self.most, left + (now - at) * self.rate)
            self.left[who] = (left - (left >= 1), now)          # at the end, so the first is whoever was quiet the longest
            if len(self.left) > 10_000:
                del self.left[next(iter(self.left))]
            return 0 if left >= 1 else math.ceil((1 - left) / self.rate)


class Times:
    """How long the newest requests of each kind took, and how many failed."""

    def __init__(self, words: str) -> None:
        self.words = frozenset(re.findall(r"/([a-z][a-z-]*)", words))       # the fixed parts of the server's addresses; everything else is somebody's ID
        self.since, self.lock, self.kinds = time.time(), threading.Lock(), {}

    def kind(self, method: str, path: str) -> str:
        parts = path.partition("?")[0].strip("/").split("/")[:6]
        return method + " /" + "/".join(p if p in self.words else "*" if p else "" for p in parts)

    def add(self, method: str, path: str, status: int, seconds: float, number: str) -> None:
        """``number`` also stands in the answer to a request that failed, so that the two can be brought together."""
        kind = self.kind(method, path)
        with self.lock:
            if kind not in self.kinds and len(self.kinds) >= 500:
                kind = method + " other"
            k = self.kinds.setdefault(kind, {"count": 0, "refused": 0, "failed": 0, "took": deque(maxlen=NEWEST)})
            k["count"] += 1
            k["refused"] += 400 <= status < 500
            k["failed"] += status >= 500
            k["took"].append(seconds)
        if status >= 500 or seconds > SLOW:
            line("request.failed" if status >= 500 else "request.slow", "error" if status >= 500 else "warning", request=number, kind=kind, status=status, ms=round(1000 * seconds))

    def show(self) -> dict:
        with self.lock:
            kinds = {k: v | {"took": sorted(v["took"])} for k, v in self.kinds.items()}
        at = lambda took, share: round(1000 * took[max(0, math.ceil(share * len(took)) - 1)], 1)
        rows = [{"kind": k, "count": v["count"], "refused": v["refused"], "failed": v["failed"], "p50_ms": at(v["took"], .5), "p95_ms": at(v["took"], .95), "most_ms": round(1000 * v["took"][-1], 1)}
                for k, v in kinds.items()]
        return {"since": int(self.since), "requests": sum(r["count"] for r in rows), "failed": sum(r["failed"] for r in rows), "newest": NEWEST,
                "kinds": sorted(rows, key=lambda r: -r["p95_ms"])}
