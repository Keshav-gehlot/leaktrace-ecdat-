"""Opening documents and sealed mail with a person's own keys, in the person's own program.

Used by the command line (`leaktrace open --keys`, `leaktrace mail --keys`) and by the desktop app. Nothing here comes
from the server but data: the program checks the receipt, remembers the witnesses and the other people's keys at their
first use, refuses a changed one, and decrypts on this computer. A page in the browser cannot promise that, because the
page itself comes from the server.

`http(method, path, body)` asks the server; it raises an OSError or something with a `status` or `code` when that fails.
"""

from __future__ import annotations

import base64
import json
import secrets
import time
import urllib.parse
from pathlib import Path

from cryptography.exceptions import InvalidTag

TRIES = 200
pause = time.sleep          # between two looks whether the witnesses have answered
NOBODY = "no witness has answered yet. Ask your administrator whether one is running, then try again"


class Refusal(ValueError):
    """What came back is not what was asked for, or cannot be opened here. Nothing was opened."""


def my_keys(folder: Path, make: bool = False):
    """A person's own keys: ML-DSA to sign for releases, ML-KEM to receive the copies."""
    from .central import _seed
    from .pqcore import MLDSASigner, Recipient
    if not make and not folder.is_dir():
        raise Refusal(f"no keys in {folder}; make them with: leaktrace keys --keys {folder}")
    return MLDSASigner(seed=_seed(folder, "sign")), Recipient(seed=_seed(folder, "receive-1") + _seed(folder, "receive-2"))


def enrol(http, folder: Path) -> str:
    """Make the keys if there are none, and tell the server their public half. Returns the key ID."""
    from .central import enrol_message
    from .receipts import key_id
    signer, box = my_keys(folder, make=True)
    keys = (signer.alg, signer.public_key(), box.alg, box.public_key())
    mine = key_id(*keys[:2]).hex()
    got = http("POST", "/me/keys", {"alg": keys[0], "public_key": keys[1].hex(), "kem_alg": keys[2], "kem_key": keys[3].hex(),
                                    "signature": signer.sign(enrol_message(*keys)).hex()})["key_id"]
    if got != mine:
        raise Refusal("the server enrolled a different key")
    return mine


def _not_yet(e: Exception) -> bool:
    return 409 in (getattr(e, "code", None), getattr(e, "status", None))


def _checked(got: dict, doc: str, session: str, now: int, ack, trust: dict, box) -> tuple:
    """The receipt and the content, if the receipt is for exactly what was signed."""
    from .central import _open, receipt_from
    from .pqcore import WrappedKey
    from .receipts import verify_signature
    r, w = receipt_from(got["receipt"]), got["sealed"]
    if (r.document_id, r.session_id, r.issued_at, r.ack) != (doc.encode(), session.encode(), now, ack) \
            or not verify_signature(r, bytes.fromhex(trust["public_key"])):
        raise Refusal("the receipt is not for the release you signed")
    try:
        key = box.unwrap(WrappedKey(w["alg"], *(bytes.fromhex(w[f]) for f in ("kem_ciphertext", "nonce", "ciphertext"))), r.body())
        return r, _open(key, base64.b64decode(w["content_b64"]), r.body())
    except InvalidTag:
        raise Refusal("the copy that came back was changed or is not for these keys") from None


def _sign(doc: str, signer, box, trust: dict, mark: bytes = b"") -> tuple[str, int, object]:
    from .receipts import acknowledge, key_id
    session, now = secrets.token_hex(16), int(time.time())
    return session, now, acknowledge(signer, doc.encode(), session.encode(), now, key_id(trust["alg"], bytes.fromhex(trust["public_key"])),
                                     box.alg, box.public_key(), mark)


def open_document(http, folder: Path, doc: str, say=lambda text: None) -> tuple[dict, bytes]:
    """Sign for exactly this release, check the receipt that comes back, decrypt the copy: (the server's answer, the content)."""
    from .central import ack_json
    from .receipts import key_id
    signer, box = my_keys(folder)
    path = "/" + urllib.parse.quote(doc, safe="")
    trust = http("GET", "/trust", None)["distributor"]
    draw = http("POST", f"/personal{path}/ask", {"key_id": key_id(signer.alg, signer.public_key()).hex()})
    if draw["personal"]:
        return _open_personal(http, folder, doc, path, signer, box, trust, draw, say)
    if draw.get("sealed"):
        from . import sealed
        say("This document is sealed. Waiting for a witness to give its half of the key…")
        got, r, package = _by_request(http, doc, signer, box, trust)
        return got, sealed.join(doc, package, got["halves"], box, r.body())
    session, now, ack = _sign(doc, signer, box, trust)
    got = http("POST", f"/files{path}", {"session_id": session, "issued_at": now, "ack": ack_json(ack)})
    return got, _checked(got, doc, session, now, ack, trust, box)[1]


def known_witnesses(folder: Path, shown: dict, say=lambda text: None) -> dict[str, tuple[str, bytes]]:
    """The witnesses this computer believes: those shown the first time, and what the owner added to the file since."""
    from .receipts import key_id
    path = folder / "witnesses.json"
    if not path.exists():
        path.write_text(json.dumps(shown, indent=1))
        say(f"First personal copy on this computer. These witnesses are trusted from now on: {', '.join(k[:16] for k in shown)}\n"
            "Compare them once with what your administrator tells you in another way.")
    known = {k: (w["alg"], bytes.fromhex(w["public_key"])) for k, w in json.loads(path.read_text()).items()}
    if new := [k for k in shown if k not in known]:
        raise Refusal(f"this computer does not know the witness {new[0][:16]}. Ask your administrator in another way whether it is real. If so, delete {path} and try again")
    if any(key_id(*w).hex() != k for k, w in known.items()):
        raise Refusal(f"{path} was damaged")
    return known


def _open_personal(http, folder: Path, doc: str, path: str, signer, box, trust: dict, draw: dict, say) -> tuple[dict, bytes]:
    """A copy in a wording of its own, put together here. The witnesses draw it and sign the log before anything comes."""
    from . import personal
    from .receipts import key_id
    say("This document is given out as personal copies (experimental): the wording of yours is slightly different from others.\nWaiting for the witnesses…")
    for left in range(TRIES, -1, -1):
        if draw["ready"]:
            break
        if not left:
            raise Refusal(NOBODY)
        pause(3)
        draw = http("POST", f"/personal{path}/ask", {"key_id": key_id(signer.alg, signer.public_key()).hex()})
    _, shares, mark = personal.receive(draw, doc, box, known_witnesses(folder, draw["witnesses"], say))
    got, _, package = _by_request(http, doc, signer, box, trust, mark)
    return got, personal.finish(package, doc, shares)


def _by_request(http, doc: str, signer, box, trust: dict, mark: bytes = b"") -> tuple:
    """Sign for a document, wait until the witnesses have signed the log and the gate opens: (answer, receipt, what the server held)."""
    from .central import ack_json
    session, now, ack = _sign(doc, signer, box, trust, mark)
    asked = http("POST", "/key-requests", {"doc_id": doc, "session_id": session, "issued_at": now, "ack": ack_json(ack)})
    for left in range(TRIES, -1, -1):
        try:
            got = http("POST", f"/key-requests/{asked['request']}/release", {})
            break
        except Exception as e:  # noqa: BLE001  (whatever `http` raises; only "not yet" is waited for)
            if not _not_yet(e):
                raise
            if not left:
                raise Refusal(NOBODY) from None
            pause(3)
    return (got, *_checked(got, doc, session, now, ack, trust, box))


# --- sealed mail ---
def known_people(folder: Path, shown: list[dict], say=lambda text: None) -> None:
    """Remember whose keys are whose. A key that is new for somebody this computer already knows is refused, not used."""
    path = folder / "people.json"
    known = json.loads(path.read_text()) if path.exists() else {}
    for p in shown:
        ids = [k["key_id"] for k in p["keys"]]
        if not ids:
            raise Refusal(f"{p['name']} has no keys yet; they make them in the desktop app, on the Key requests page or with: leaktrace keys")
        if p["address"] not in known:
            known[p["address"]] = ids
            say(f"First time with {p['address']}. Their key ID: {', '.join(i[:16] for i in ids)}. Compare it with them once in another way.")
        elif new := [i for i in ids if i not in known[p["address"]]]:
            raise Refusal(f"{p['address']} has a new key, {new[0][:16]}. Ask them whether they made it. If so, delete their line in {path} and try again")
    path.write_text(json.dumps(known, indent=1))


def _people(http, addresses: list[str]) -> list[dict]:
    return http("GET", "/mail/keys?" + urllib.parse.urlencode({"to": ",".join(addresses)}), None)["people"]


def seal_mail(http, folder: Path, to: list[str], subject: str, text: str, files: list[tuple[str, bytes]], say=lambda text: None) -> dict:
    """The body of a POST /mail that only the people addressed and the sender can read."""
    from . import sealed
    signer, box = my_keys(folder)
    people = _people(http, to)
    known_people(folder, people, say)
    boxes = [(box.alg, box.public_key()), *((k["kem_alg"], bytes.fromhex(k["kem_key"])) for p in people for k in p["keys"])]
    inner = {"subject": subject, "text": text, "files": [{"name": n, "content_b64": base64.b64encode(d).decode()} for n, d in files]}
    return {"to": to, "sealed": sealed.seal_mail(signer, boxes, inner)}


def unseal_mail(http, folder: Path, m: dict, say=lambda text: None) -> dict:
    """A sealed message as an ordinary one, opened and checked here."""
    from . import sealed
    people = _people(http, [m["from"]["address"]])
    key = next((k for k in people[0]["keys"] if k["key_id"] == m["sealed"]["from"]), None)
    if key is None:
        raise Refusal("the message is signed with a key that is not one of the sender's")
    known_people(folder, people, say)
    inner = sealed.open_mail(my_keys(folder)[1], m["sealed"], (key["alg"], bytes.fromhex(key["public_key"])))
    files = [{"n": n, "name": f["name"], "filename": f["name"], "content_b64": f["content_b64"], "size": len(f["content_b64"]) * 3 // 4, "protected": False,
              "note": "the message was sealed"} for n, f in enumerate(inner["files"])]
    return m | {"subject": inner["subject"], "text": inner["text"], "files": files}
