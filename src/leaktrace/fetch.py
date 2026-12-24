"""Opening documents and sealed mail with a person's own keys, in the person's own program.

Used by the command line (`leaktrace open --keys`, `leaktrace mail --keys`) and by the desktop app. Nothing here comes
from the server but data: the program checks the receipt, remembers the server's keys (watch.py), the witnesses and the
other people's keys at their first use, refuses a changed one, and decrypts on this computer. A page in the browser cannot promise that, because the
page itself comes from the server.

`http(method, path, body)` asks the server; it raises an OSError or something with a `status` or `code` when that fails.
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import time
import unicodedata
import urllib.parse
from pathlib import Path

from cryptography.exceptions import InvalidTag

TRIES = 200
pause = time.sleep          # between two looks whether the witnesses have answered
SEEDS = ("sign", "receive-1", "receive-2")
NOBODY = "no witness has answered yet. Ask your administrator whether one is running, then try again"


class Refusal(ValueError):
    """What came back is not what was asked for, or cannot be opened here. Nothing was opened."""


class NewKey(Refusal):
    """Somebody this device knows shows a key it has not seen before. Only the person can say whether that is right: accept_key()."""

    def __init__(self, folder: Path, file: str, who: str, entry, key: str, text: str) -> None:
        super().__init__(text)
        self.key = key
        (folder / "new-key.json").write_text(json.dumps({"file": file, "who": who, "entry": entry, "key": key}), encoding="utf-8")


def accept_key(folder: Path, key: str) -> None:
    """The person asked, in another way than through LeakTrace, and the key is right."""
    asked = folder / "new-key.json"
    new = json.loads(asked.read_text(encoding="utf-8")) if asked.exists() else {}
    if not key or new.get("key") != key:
        raise Refusal("there is no such key to accept; try again what you wanted to do")
    path = folder / new["file"]
    known = json.loads(path.read_text(encoding="utf-8"))
    known[new["who"]] = [*known[new["who"]], new["entry"]] if new["who"] in known else new["entry"]
    path.write_text(json.dumps(known, indent=1), encoding="utf-8")
    asked.unlink()


def my_keys(folder: Path, make: bool = False):
    """A person's own keys: ML-DSA to sign for releases, ML-KEM to receive the copies."""
    from .keystore import seed as _seed
    from .pqcore import MLDSASigner, Recipient
    if not make and not folder.is_dir():
        raise Refusal(f"no keys in {folder}; make them with: leaktrace keys --keys {folder}")
    return MLDSASigner(seed=_seed(folder, SEEDS[0])), Recipient(seed=_seed(folder, SEEDS[1]) + _seed(folder, SEEDS[2]))


def enrol(http, folder: Path) -> str:
    """Make the keys if there are none, and tell the server their public half. Returns the key ID."""
    return _enrol(http, *my_keys(folder, make=True))


def _enrol(http, signer, box) -> str:
    from .wire import enrol_message
    from .receipts import key_id
    keys = (signer.alg, signer.public_key(), box.alg, box.public_key())
    mine = key_id(*keys[:2]).hex()
    got = http("POST", "/me/keys", {"alg": keys[0], "public_key": keys[1].hex(), "kem_alg": keys[2], "kem_key": keys[3].hex(),
                                    "signature": signer.sign(enrol_message(*keys)).hex()})["key_id"]
    if got != mine:
        raise Refusal("the server enrolled a different key")
    return mine


# --- the same keys on another device: a file under a passphrase, which the browser reads and writes too (web/keys.js) ---
ROUNDS = 600_000
BACKUPS = {("leaktrace-keys", 2): ("sha512", "leaktrace/keys/v2/"),
           ("leaktrace-browser-keys", 1): ("sha256", "leaktrace/browser-keys/v1/")}         # written by the browser until December 2026; only read


def _lock_with(kind: tuple, passphrase: str, salt: bytes, rounds: int, kid: str) -> tuple:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    hash_, tag = BACKUPS[kind]
    return AESGCM(hashlib.pbkdf2_hmac(hash_, unicodedata.normalize("NFKC", passphrase).encode(), salt, rounds, 32)), (tag + kid).encode()


def back_up(folder: Path, passphrase: str) -> dict:
    """A person's keys as a file that only the passphrase opens."""
    from .keystore import MIN_PASSPHRASE
    from .keystore import seed as _seed
    from .receipts import key_id
    if len(passphrase) < MIN_PASSPHRASE:
        raise Refusal(f"the passphrase needs {MIN_PASSPHRASE} characters or more")
    signer = my_keys(folder)[0]
    kid, salt, nonce, (kind, version) = key_id(signer.alg, signer.public_key()).hex(), secrets.token_bytes(16), secrets.token_bytes(12), next(iter(BACKUPS))
    lock, aad = _lock_with((kind, version), passphrase, salt, ROUNDS, kid)
    data = lock.encrypt(nonce, b"".join(_seed(folder, n) for n in SEEDS), aad)
    return {"kind": kind, "version": version, "key_id": kid, "rounds": ROUNDS, "salt": salt.hex(), "nonce": nonce.hex(), "data": data.hex()}


def _more(folder: Path) -> list[Path]:
    """Keys brought from other devices, beside this one's own."""
    return sorted(p for p in (folder / "more").glob("*") if p.is_dir())


def bring(http, folder: Path, kept: dict, passphrase: str) -> tuple[str, bool]:
    """Take the keys out of a backup: (their ID, whether they are this device's own keys now). Where a device has keys
    already, both stay: it goes on signing with its own and can also open what was sent to the others."""
    from .keystore import put
    from .pqcore import MLDSASigner, Recipient
    from .receipts import key_id
    no = "this is not a backup of LeakTrace keys"
    try:
        kind, rounds, kid = (kept["kind"], kept["version"]), int(kept["rounds"]), str(kept["key_id"])
        if kind not in BACKUPS or not ROUNDS <= rounds <= 10_000_000:
            raise Refusal(no)
        lock, aad = _lock_with(kind, passphrase, bytes.fromhex(kept["salt"]), rounds, kid)
        seeds = lock.decrypt(bytes.fromhex(kept["nonce"]), bytes.fromhex(kept["data"]), aad)
    except InvalidTag:
        raise Refusal("the passphrase is not right, or the file was changed") from None
    except (KeyError, TypeError, ValueError) as e:
        raise e if isinstance(e, Refusal) else Refusal(no) from None
    signer, box = MLDSASigner(seed=seeds[:32]), Recipient(seed=seeds[32:])
    if len(seeds) != 96 or key_id(signer.alg, signer.public_key()).hex() != kid:
        raise Refusal("these keys are damaged")
    own = any(folder.glob("sign.seed*"))
    if own and kid in {key_id(s.alg, s.public_key()).hex() for s, _ in map(my_keys, [folder, *_more(folder)])}:
        raise Refusal("these keys are on this device already")
    if kid not in {k["key_id"] for k in http("GET", "/me/keys", None)}:
        _enrol(http, signer, box)           # refused when they are somebody else's; nothing was written until here
    to = folder / "more" / kid[:32] if own else folder
    for i, name in enumerate(SEEDS):
        put(to, name, seeds[32 * i:32 * i + 32])
    return kid, not own


def _not_yet(e: Exception) -> bool:
    return 409 in (getattr(e, "code", None), getattr(e, "status", None))


def _checked(got: dict, doc: str, session: str, now: int, ack, trust: dict, box) -> tuple:
    """The receipt and the content, if the receipt is for exactly what was signed."""
    from .wire import _open, receipt_from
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


def open_document(http, folder: Path, doc: str, say=lambda text: None, noted: Path | None = None) -> tuple[dict, bytes]:
    """Sign for exactly this release, check the receipt that comes back, decrypt the copy: (the server's answer, the content).
    `noted`: where this device keeps the server's keys, if not beside its own."""
    from . import watch
    from .wire import ack_json
    from .receipts import key_id
    signer, box = my_keys(folder)
    path = "/" + urllib.parse.quote(doc, safe="")
    trust = watch.known(http, noted or folder)["distributor"]       # not what it shows now: it could sign with any key then
    draw = http("POST", f"/personal{path}/ask", {"key_id": key_id(signer.alg, signer.public_key()).hex()})
    if draw["personal"]:
        return _open_personal(http, folder, doc, path, signer, box, trust, draw, say)
    if draw.get("sealed"):
        from . import sealed
        say("This document is sealed. Waiting for a witness to give its half of the key…")
        got, r, package = _by_request(http, doc, signer, box, trust)
        return got, sealed.join(doc, package, got["halves"], box, r.body())
    if draw.get("by_request"):
        say("Here documents are given out only after the witnesses signed the log. Waiting for them…")
        return _by_request(http, doc, signer, box, trust)[::2]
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
        raise NewKey(folder, path.name, new[0], shown[new[0]], new[0],
                     f"There is a new witness, {new[0][:16]}. Ask your administrator in another way whether it is real. Accept its key only then")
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
    from .wire import ack_json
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
            raise NewKey(folder, path.name, p["address"], new[0], new[0],
                         f"{p['name']} ({p['address']}) has a new key, {new[0][:16]}. Ask them in another way whether they made it, for example on a new device. Accept it only then")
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
    from .receipts import key_id
    people = _people(http, [m["from"]["address"]])
    key = next((k for k in people[0]["keys"] if k["key_id"] == m["sealed"]["from"]), None)
    if key is None:
        raise Refusal("the message is signed with a key that is not one of the sender's")
    known_people(folder, people, say)
    boxes = [my_keys(d)[1] for d in (folder, *_more(folder))]
    mine = next((b for b in boxes if key_id(b.alg, b.public_key()).hex() in m["sealed"]["keys"]), boxes[0])
    inner = sealed.open_mail(mine, m["sealed"], (key["alg"], bytes.fromhex(key["public_key"])))
    files = [{"n": n, "name": f["name"], "filename": f["name"], "content_b64": f["content_b64"], "size": len(f["content_b64"]) * 3 // 4, "protected": False,
              "note": "the message was sealed"} for n, f in enumerate(inner["files"])]
    return m | {"subject": inner["subject"], "text": inner["text"], "files": files}
