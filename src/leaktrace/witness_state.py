"""A witness that remembers across runs: the log key it pinned, the last head it
cosigned, and any two conflicting heads it caught, all in one file replaced as a whole.

The file is written before a cosignature leaves the witness, so a crash can only
make it remember a head it did not send, never forget one it did.

Notes: a server can show one witness another log than the others. Each of them then sees a log
that only grows. So each witness can write a note with the newest head it signed to a place the
others can read, such as a shared folder or a web page, and read theirs. No note says anything
about people or documents.
"""

from __future__ import annotations

import json
import time
import urllib.request
from pathlib import Path

from .keystore import replace_private
from .receipts import VERIFIERS, key_id
from .wire import sth_from, sth_json
from .witness import NoteError, SignedTreeHead, Witness, WitnessError, verify_tree_head

NOTE = "leaktrace-note/1"
MOST = 1 << 20                  # bytes in a note
OLD = 2 * 86400                 # a note older than this says little


def _checked_head(d: dict, log_key: bytes, path: Path) -> SignedTreeHead:
    sth = sth_from(d)
    if not verify_tree_head(sth, log_key):   # edited file, or a head from another log
        raise WitnessError(f"{path} holds a head the pinned log key did not sign")
    return sth


def open_witness(folder: Path, name: str, signer, served_key: dict) -> Witness:
    """The named witness with its saved state. ``served_key`` is what GET /log/key says now:
    pinned on the first run, and required to stay the same on every later one."""
    path, old = folder / f"{name}.state.json", folder / f"{name}.head.json"
    alg, key = str(served_key["alg"]), bytes.fromhex(served_key["public_key"])
    latest, evidence, unproven, peers = None, [], [], {}
    try:
        if path.exists():
            d = json.loads(path.read_text(encoding="utf-8"))
            if (d["log_alg"], d["log_key"]) != (alg, key.hex()):
                raise WitnessError("the server's log key is not the one this witness pinned")
            latest = _checked_head(d["latest"], key, path) if d["latest"] else None
            evidence, unproven = ([(_checked_head(a, key, path), _checked_head(b, key, path)) for a, b in d.get(x, ())] for x in ("evidence", "unproven"))
            peers = dict(d.get("peers", {}))
        elif old.exists():   # written by versions before the key was pinned
            latest = _checked_head(json.loads(old.read_text(encoding="utf-8")), key, old)
    except (KeyError, TypeError, json.JSONDecodeError) as e:
        raise WitnessError(f"witness state in {folder} is damaged, not starting over: {e!r}") from e

    def save(w: Witness) -> None:
        state = {"log_alg": alg, "log_key": key.hex(), "latest": sth_json(w.latest) if w.latest else None,
                 "evidence": _pairs(w.evidence), "unproven": _pairs(w.unproven), "peers": w.peers}
        replace_private(path, (json.dumps(state, indent=2) + "\n").encode())

    w = Witness(signer, key, save=save)
    w.latest, w.evidence, w.unproven, w.peers = latest, evidence, unproven, peers
    return w


def _pairs(pairs) -> list:
    return [[sth_json(a), sth_json(b)] for a, b in pairs]


def _signed(body: dict) -> bytes:
    return NOTE.encode() + json.dumps(body, sort_keys=True, separators=(",", ":")).encode()


def note(w: Witness, name: str, now: float) -> bytes:
    """What this witness tells the others: its newest head, and any two histories it was shown."""
    body = {"format": NOTE, "witness": name, "at": int(now), "head": sth_json(w.latest), "evidence": _pairs(w.evidence),
            "alg": w.signer.alg, "public_key": w.signer.public_key().hex()}
    return (json.dumps(body | {"signature": w.signer.sign(_signed(body)).hex()}, indent=1) + "\n").encode()


def places(where: list[str], own: Path | None = None) -> list[str]:
    """The notes to read: a folder stands for every note in it but one's own."""
    out = []
    for x in where:
        if x.startswith("https://") or not Path(x).is_dir():
            out.append(x)
        else:
            out += [str(p) for p in sorted(Path(x).glob("*.note.json")) if own is None or p.resolve() != own.resolve()]
    return out


def _fetch(place: str) -> bytes:
    if place.startswith("https://"):
        with urllib.request.urlopen(urllib.request.Request(place, headers={"User-Agent": "LeakTrace"}), timeout=20) as r:  # noqa: S310 (https only)
            return r.read(MOST + 1)
    if "://" in place:
        raise NoteError("notes are read from files and https addresses only")
    with open(place, "rb") as f:
        return f.read(MOST + 1)


def compare(w: Witness, place: str, prove, now: float) -> str:
    """Read one note and compare it with this witness. Returns a line for people. NoteError and OSError say that the note was of no
    use; WitnessError that the log is not what it should be."""
    data = _fetch(place)
    try:
        d = json.loads(data[:MOST + 1]) if len(data) <= MOST else None
        body = {k: v for k, v in d.items() if k != "signature"}
        alg, key, at = str(d["alg"]), bytes.fromhex(d["public_key"]), int(d["at"])
        if d["format"] != NOTE or not VERIFIERS[alg](key, _signed(body), bytes.fromhex(d["signature"])):
            raise ValueError
        head, evidence = sth_from(d["head"]), [(sth_from(a), sth_from(b)) for a, b in d["evidence"]]
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        raise NoteError("not a note, or it was changed") from None
    kid = key_id(alg, key).hex()
    if w.peers.setdefault(place, kid) != kid:
        raise NoteError(f"signed with another key than the first note from there ({kid[:16]} instead of {w.peers[place][:16]})")
    if key == w.signer.public_key():
        raise NoteError("this is this witness's own note")
    w.compare(head, evidence, prove)
    ahead = head.tree_size - (w.latest.tree_size if w.latest else 0)
    who = "".join(ch for ch in str(d["witness"])[:60] if ch.isprintable())
    text = f"{who} (key {kid[:16]}) saw the same log" + (f", {abs(ahead)} entries {'further' if ahead > 0 else 'back'}" if ahead else "")
    age = now - at
    return text + (f". That note is {int(age // 86400)} days old: ask whether that witness still runs" if age > OLD else "")


def share(w: Witness, name: str, target: str) -> Path | None:
    """Write one's own note into a folder or a file."""
    if w.latest is None:
        return None
    path = Path(target)
    path = path / f"{name}.note.json" if path.is_dir() else path
    new = path.with_name(path.name + ".new")
    new.write_bytes(note(w, name, time.time()))
    new.replace(path)
    return path
