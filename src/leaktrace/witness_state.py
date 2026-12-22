"""A witness that remembers across runs: the log key it pinned, the last head it
cosigned, and any two conflicting heads it caught, all in one file replaced as a whole.

The file is written before a cosignature leaves the witness, so a crash can only
make it remember a head it did not send, never forget one it did.
"""

from __future__ import annotations

import json
from pathlib import Path

from .central import sth_from, sth_json
from .keystore import replace_private
from .witness import SignedTreeHead, Witness, WitnessError, verify_tree_head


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
    latest, evidence = None, []
    try:
        if path.exists():
            d = json.loads(path.read_text(encoding="utf-8"))
            if (d["log_alg"], d["log_key"]) != (alg, key.hex()):
                raise WitnessError("the server's log key is not the one this witness pinned")
            latest = _checked_head(d["latest"], key, path) if d["latest"] else None
            evidence = [(_checked_head(a, key, path), _checked_head(b, key, path)) for a, b in d["evidence"]]
        elif old.exists():   # written by versions before the key was pinned
            latest = _checked_head(json.loads(old.read_text(encoding="utf-8")), key, old)
    except (KeyError, TypeError, json.JSONDecodeError) as e:
        raise WitnessError(f"witness state in {folder} is damaged, not starting over: {e!r}") from e

    def save(w: Witness) -> None:
        state = {"log_alg": alg, "log_key": key.hex(), "latest": sth_json(w.latest) if w.latest else None,
                 "evidence": [[sth_json(a), sth_json(b)] for a, b in w.evidence]}
        replace_private(path, (json.dumps(state, indent=2) + "\n").encode())

    w = Witness(signer, key, save=save)
    w.latest, w.evidence = latest, evidence
    return w
