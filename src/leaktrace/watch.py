"""What a person's own device remembers about its server, so that the server cannot quietly become another one.

At first contact the device notes the server's two signing keys. From then on, with every background check and before
every opening, it asks for the newest signed state of the log and checks here, not on the server, that

- the keys are still the ones it noted,
- the log only grew: the state seen last time is a beginning of the new one (RFC 9162 consistency proof),
- each receipt this person got is in the log (inclusion proof). Once is enough: a log that only grew still holds it.

What does not fit is written down with the server's own signatures as evidence, stays until the person settles it, and
no document is opened meanwhile. Two signed states that do not continue each other show by themselves that something is
wrong, to anybody who knows the log's key.

What this cannot see: a server that showed this device another log from the first day on. Witnesses that compare notes
(notes.py) are there for that. And it says that something changed, not why: an old backup looks the same as an attack.

Files in the device's folder: server.json, receipts/<log entry>.json, and after something was settled before-<time>/.
"""

from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path

from .merkle import DEFAULT_HASHER, verify_consistency, verify_inclusion

KEYS = ("distributor", "log")
WHAT_NOW = ("This can be an attack, a mistake, or an old backup that was put back. LeakTrace opens no document until this is settled. Save the evidence, and ask "
            "your administrator in another way than through LeakTrace.")


class Trouble(ValueError):
    """The server does not fit what this device noted about it."""


def text(path: Path) -> str:
    """The file's text. On Windows a file cannot be opened for a moment while another process puts a new one in its place."""
    for _ in range(20):
        try:
            return path.read_text(encoding="utf-8")
        except PermissionError:
            time.sleep(0.05)
    return path.read_text(encoding="utf-8")


def _read(folder: Path) -> dict:
    try:
        return json.loads(text(folder / "server.json"))
    except FileNotFoundError:
        return {}
    except ValueError as e:         # never start afresh in silence: that is what somebody would want who damaged it
        raise Trouble(f"what this device noted about its server is damaged ({folder / 'server.json'})") from e


def _write(path: Path, data: dict) -> None:
    tmp = path.with_name(f"{path.name}.{os.getpid()}-{threading.get_ident()}.new")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f)
        f.flush()
        os.fsync(f.fileno())
    for i in range(20):
        try:
            return os.replace(tmp, path)
        except PermissionError:     # Windows, while another process is reading it
            if i == 19:
                tmp.unlink(missing_ok=True)
                raise
            time.sleep(0.05)


def day(at: float) -> str:
    return time.strftime("%d %b %Y, %H:%M", time.localtime(at))


def _stop(folder: Path, kept: dict, why: str, evidence: dict) -> None:
    kept["trouble"] = {"why": why, "at": int(time.time()), "evidence": evidence | {"keys_noted": kept["keys"], "noted_at": kept["since"]}}
    _write(folder / "server.json", kept)
    raise Trouble(f"{why} {WHAT_NOW}")


def known(http, folder: Path) -> dict:
    """The server's keys as this device noted them; noted now if this is the first contact. Trouble when they changed."""
    kept = _read(folder)
    if t := kept.get("trouble"):
        raise Trouble(f"{t['why']} {WHAT_NOW}")
    shown = {k: v for k, v in http("GET", "/trust", None).items() if k in KEYS and v}
    if "keys" not in kept:
        kept |= {"keys": shown, "since": int(time.time())}
        _write(folder / "server.json", kept)
    elif shown != kept["keys"]:
        _stop(folder, kept, f"The server shows other signing keys than the ones this device noted on {day(kept['since'])}.", {"keys_shown": shown})
    return kept["keys"]


def receipts(folder: Path) -> list[tuple[Path, dict]]:
    """This person's receipts from the log being watched, oldest first."""
    found = [(p, json.loads(p.read_text(encoding="utf-8"))) for p in (folder / "receipts").glob("*.json")]
    return sorted(found, key=lambda x: x[1]["log_index"])


def look(http, folder: Path) -> dict:
    """One look at the server's log. What is noted now; Trouble when something does not fit; OSError without a server."""
    from .wire import receipt_from, sth_from
    from .witness import verify_tree_head
    keys, kept = known(http, folder), _read(folder)
    if "log" not in keys:
        return kept
    # read before the log is asked for: whatever is noted here by then must be in the state that comes
    mine, before = receipts(folder), kept.get("head")
    head = http("GET", "/log/head", None)["sth"]
    now = sth_from(head)
    if not verify_tree_head(now, bytes.fromhex(keys["log"]["public_key"])):
        _stop(folder, kept, "The newest state of the server's log is not signed with the key this device noted.", {"state_shown": head})
    if before:
        old, both = sth_from(before), {"state_noted": before, "state_shown": head}
        when = day(old.timestamp)
        if now.tree_size < old.tree_size:
            _stop(folder, kept, f"The server's log has {now.tree_size:,} entries. On {when} the server signed a state with {old.tree_size:,}, so entries are missing.", both)
        proof = [] if now.tree_size == old.tree_size else http("GET", f"/log/consistency?first={old.tree_size}&second={now.tree_size}", None)["proof"]
        if not verify_consistency(old.tree_size, now.tree_size, old.root, now.root, [bytes.fromhex(p) for p in proof]):
            _stop(folder, kept, f"The server's log is not a continuation of the state it signed on {when}: entries were changed or left out.", both | {"proof_shown": proof})
    done = set(kept.get("in_log", []))
    for path, r in mine:
        if r["log_index"] in done:
            continue
        i, proof = r["log_index"], []
        if i < now.tree_size:
            proof = http("GET", f"/log/proof?index={i}&size={now.tree_size}", None)["proof"]
        if not verify_inclusion(DEFAULT_HASHER(b"\x00" + receipt_from(r).entry()), i, now.tree_size, [bytes.fromhex(p) for p in proof], now.root):
            _stop(folder, kept, f"Your receipt with the number {i} is not in the server's log.", {"receipt": r, "state_shown": head, "proof_shown": proof})
        done.add(i)
    kept |= {"head": head, "at": int(time.time()), "in_log": sorted(done)}
    if not _read(folder).get("trouble"):        # found by the other process meanwhile
        _write(folder / "server.json", kept)
    return kept


def state(folder: Path) -> dict:
    """For the window: {"trouble", "at", "entries", "since", "receipts": [{"number", "doc_id", "at", "in_log", "path"}]}, newest receipt first.
    "in_log": True, False (not checked yet) or None (from before the person settled something)."""
    try:
        kept = _read(folder)
    except Trouble as e:
        kept = {"trouble": {"why": str(e)}}
    done = set(kept.get("in_log", []))
    here = [(p, r, r["log_index"] in done) for p, r in receipts(folder)]
    past = [(p, r, None) for d in folder.glob("before-*") for p, r in receipts(d)]
    return {"trouble": kept.get("trouble", {}).get("why", ""), "at": kept.get("at", 0), "since": kept.get("since", 0), "entries": kept.get("head", {}).get("tree_size", 0),
            "keys": kept.get("keys", {}), "receipts": [{"number": r["log_index"], "doc_id": r["document_id"], "at": r["issued_at"], "in_log": ok, "path": str(p)}
                                                       for p, r, ok in sorted(here + past, key=lambda x: (x[1]["issued_at"], x[1]["log_index"]), reverse=True)]}


def brief(folder: Path) -> str:
    """How it stands in a few words, without reading the receipts."""
    try:
        kept = _read(folder)
    except Trouble:
        return "What was noted about it is damaged"
    if "trouble" in kept:
        return "Does not fit what this device noted"
    if not kept.get("at"):
        return "not checked yet"
    n = len(kept.get("in_log", []))
    return "Nothing changed or removed" + (f", {n} receipt{'s' if n > 1 else ''} found" if n else "")


def keep(folder: Path, receipt: dict) -> int:
    """Write down a receipt this person got."""
    index = int(receipt["log_index"])
    (folder / "receipts").mkdir(exist_ok=True)
    _write(folder / "receipts" / f"{index}.json", receipt)
    return index


def settle(folder: Path) -> Path:
    """The person had it explained to them: note the server anew. What was noted before, the evidence and the old receipts stay, apart."""
    old = folder / f"before-{time.strftime('%Y%m%d-%H%M%S')}"
    old.mkdir()
    for name in ("server.json", "receipts"):
        if (folder / name).exists():
            os.replace(folder / name, old / name)
    return old
