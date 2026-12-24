"""Key store: the 32-byte seeds behind the signing keys and the file master key.

With LEAKTRACE_KEY_PASSPHRASE set, each seed is stored encrypted (scrypt, then
AES-256-GCM bound to the key's name) in `<name>.seed.enc`. Without it, seeds are
plain owner-only files, which is enough for a laptop trial only.

On a phone the seeds are locked with a key that the phone's own key store never gives out (`guard`).

A key that exists but cannot be used is always an error, never replaced by a new
key: a new signing key would orphan every receipt, a new master key every file.

This protects a copied key folder or backup. It does not protect a running server
(the keys are in memory) or a weak passphrase; use an HSM or KMS for that.
"""

from __future__ import annotations

import os
import secrets
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

ENV = "LEAKTRACE_KEY_PASSPHRASE"
MAGIC = b"leaktrace/keystore/v1\n"
MIN_PASSPHRASE = 12
guard = None        # a phone sets (lock, unlock) here, each bytes -> bytes (android/app/src/main/python/bridge.py)


def _passphrase() -> bytes | None:
    p = os.environ.get(ENV, "")
    if p and len(p) < MIN_PASSPHRASE:
        raise SystemExit(f"{ENV} must be at least {MIN_PASSPHRASE} characters")
    return p.encode() or None


def _kek(passphrase: bytes, salt: bytes) -> bytes:
    return Scrypt(salt=salt, length=32, n=2**17, r=8, p=1).derive(passphrase)


def _encrypt(name: str, seed: bytes, passphrase: bytes) -> bytes:
    salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
    return MAGIC + salt + nonce + AESGCM(_kek(passphrase, salt)).encrypt(nonce, seed, MAGIC + name.encode())


def _decrypt(name: str, blob: bytes, passphrase: bytes) -> bytes:
    body = blob[len(MAGIC):]
    if not blob.startswith(MAGIC) or len(body) != 16 + 12 + 32 + 16:
        raise SystemExit(f"key {name}: not a LeakTrace key file")
    try:
        return AESGCM(_kek(passphrase, body[:16])).decrypt(body[16:28], body[28:], MAGIC + name.encode())
    except InvalidTag:
        raise SystemExit(f"key {name}: wrong passphrase, or the key file was changed") from None


def _create(path: Path, data: bytes) -> None:
    """Owner-only new file on disk; fails if it exists, so two starts cannot overwrite each other's key."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)  # binary: no CRLF on Windows
    with os.fdopen(fd, "wb") as out:
        out.write(data)
        out.flush()
        os.fsync(out.fileno())


def replace_private(path: Path, data: bytes) -> None:
    """Owner-only write that replaces the file as a whole: old or new content, never half."""
    tmp = path.with_name(f"{path.name}.{secrets.token_hex(4)}.tmp")
    try:
        _create(tmp, data)
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def seed(folder: Path, name: str) -> bytes:
    """The named seed, created on first use."""
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    plain, enc, held, passphrase = folder / f"{name}.seed", folder / f"{name}.seed.enc", folder / f"{name}.seed.phone", _passphrase()
    if held.exists():
        if guard is None:
            raise SystemExit(f"key {name} is locked by the phone it was made on")
        return guard[1](held.read_bytes())
    if enc.exists():
        if passphrase is None:
            raise SystemExit(f"key {name} is encrypted: set {ENV}")
        return _decrypt(name, enc.read_bytes(), passphrase)
    if plain.exists():
        if passphrase is not None:
            raise SystemExit(f"key {name} is still a plain file: run `leaktrace protect-keys --keys {folder}` first")
        value = plain.read_bytes()
        if len(value) != 32:
            raise SystemExit(f"key {name}: expected 32 bytes, found {len(value)}")
        return value
    value = secrets.token_bytes(32)
    put(folder, name, value)
    return value


def put(folder: Path, name: str, value: bytes) -> None:
    """Store a seed that is not there yet."""
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    passphrase = _passphrase()
    if guard is not None:
        _create(folder / f"{name}.seed.phone", guard[0](value))
    elif passphrase is None:
        _create(folder / f"{name}.seed", value)
    else:
        _create(folder / f"{name}.seed.enc", _encrypt(name, value, passphrase))


def protect(folder: Path) -> list[str]:
    """Encrypt every plain seed in the folder. A plain file goes only once its
    encrypted copy has been read back and decrypts to the same seed."""
    passphrase = _passphrase()
    if passphrase is None:
        raise SystemExit(f"set {ENV} first")
    if not folder.is_dir():
        raise SystemExit(f"no key folder at {folder}")
    done = []
    for plain in sorted(folder.glob("*.seed")):
        name, value = plain.stem, plain.read_bytes()
        enc = folder / f"{name}.seed.enc"
        if not enc.exists():   # present after an interrupted run: only check it below
            _create(enc, _encrypt(name, value, passphrase))
        if _decrypt(name, enc.read_bytes(), passphrase) != value:
            raise SystemExit(f"key {name}: {enc.name} holds a different key; nothing removed")
        plain.unlink()
        done.append(name)
    return done
