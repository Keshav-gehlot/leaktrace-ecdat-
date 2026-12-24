"""The part of the `cryptography` package that LeakTrace's shared files use, for the phone.

That package has no version for Android with ML-DSA and ML-KEM (looked up on 24 December 2026), so this file offers the same names
and hands the work to Crypto.java: Bouncy Castle and Android's own AES. With it pqcore.py, wire.py, sealed.py, fetch.py and
the others run on the phone unchanged. tests/test_phone_crypto.py runs the computer's own tests and NIST's vectors on it.

Import it before any of them. Private keys are kept as their seeds, which is all the shared files ever use.
"""

import secrets
import sys
from types import ModuleType

from java import jarray, jbyte, jclass

_java = jclass("org.leaktrace.agent.Crypto")


def _in(b) -> object:
    return jarray(jbyte)(bytes(b))


class InvalidSignature(Exception):
    pass


class InvalidTag(Exception):
    pass


def _key(kind: str, size: int, *raw: bytes):
    if any(len(b) != size for b in raw):
        raise ValueError(f"An {kind} key or seed of {size} bytes is needed")


def _mldsa(which: int, length: int) -> tuple[type, type]:
    class Public:
        def __init__(self, raw: bytes) -> None:
            _key("ML-DSA", length, raw)
            self._raw = bytes(raw)

        from_public_bytes = classmethod(lambda cls, raw: cls(raw))

        def public_bytes_raw(self) -> bytes:
            return self._raw

        def verify(self, signature: bytes, data: bytes, context: bytes | None = None) -> None:
            if not _java.dsaVerify(which, _in(self._raw), _in(data), _in(signature), _in(context or b"")):
                raise InvalidSignature

    class Private:
        def __init__(self, seed: bytes) -> None:
            _key("ML-DSA", 32, seed)
            self._seed = bytes(seed)

        from_seed_bytes = classmethod(lambda cls, seed: cls(seed))
        generate = classmethod(lambda cls: cls(secrets.token_bytes(32)))

        def public_key(self) -> Public:
            return Public(bytes(_java.dsaPublic(which, _in(self._seed))))

        def sign(self, data: bytes) -> bytes:
            return bytes(_java.dsaSign(which, _in(self._seed), _in(data)))
    return Private, Public


def _mlkem(which: int, length: int, ciphertext: int) -> tuple[type, type]:
    class Public:
        def __init__(self, raw: bytes) -> None:
            _key("ML-KEM", length, raw)
            self._raw = bytes(raw)

        from_public_bytes = classmethod(lambda cls, raw: cls(raw))

        def public_bytes_raw(self) -> bytes:
            return self._raw

        def encapsulate(self) -> tuple[bytes, bytes]:
            try:                        # Bouncy Castle checks the key here (FIPS 203 section 7.2)
                both = bytes(_java.kemMake(which, _in(self._raw)))
            except Exception as e:
                raise ValueError("this is no ML-KEM public key") from e
            return both[:32], both[32:]

    class Private:
        def __init__(self, seed: bytes) -> None:
            _key("ML-KEM", 64, seed)
            self._seed = bytes(seed)

        from_seed_bytes = classmethod(lambda cls, seed: cls(seed))
        generate = classmethod(lambda cls: cls(secrets.token_bytes(64)))

        def public_key(self) -> Public:
            return Public(bytes(_java.kemPublic(which, _in(self._seed))))

        def decapsulate(self, text: bytes) -> bytes:
            if len(text) != ciphertext:
                raise ValueError(f"An ML-KEM ciphertext of {ciphertext} bytes is needed")
            return bytes(_java.kemOpen(which, _in(self._seed), _in(text)))
    return Private, Public


class AESGCM:
    def __init__(self, key: bytes) -> None:
        if len(key) not in (16, 24, 32):
            raise ValueError("AESGCM key must be 128, 192, or 256 bits.")
        self._key = _in(key)

    def encrypt(self, nonce: bytes, data: bytes, associated_data: bytes | None) -> bytes:
        return bytes(_java.aesSeal(self._key, _in(nonce), _in(data), _in(associated_data or b"")))

    def decrypt(self, nonce: bytes, data: bytes, associated_data: bytes | None) -> bytes:
        got = _java.aesOpen(self._key, _in(nonce), _in(data), _in(associated_data or b""))
        if got is None:
            raise InvalidTag
        return bytes(got)


class SHA256:
    pass


class HKDF:
    def __init__(self, algorithm: SHA256, length: int, salt: bytes | None, info: bytes | None) -> None:
        if not isinstance(algorithm, SHA256):
            raise ValueError("only SHA-256 is offered here")
        self._rest = _in(salt or b""), _in(info or b""), length

    def derive(self, key_material: bytes) -> bytes:
        return bytes(_java.hkdf(_in(key_material), *self._rest))


class Scrypt:
    def __init__(self, **_) -> None:
        raise ValueError("a phone locks its keys itself and uses no passphrase for them")


def _install() -> None:
    dsa, kem = {}, {}
    for which, *rest in ((65, 1952), (87, 2592)):
        dsa[f"MLDSA{which}PrivateKey"], dsa[f"MLDSA{which}PublicKey"] = _mldsa(which, *rest)
    for which, *rest in ((768, 1184, 1088), (1024, 1568, 1568)):
        kem[f"MLKEM{which}PrivateKey"], kem[f"MLKEM{which}PublicKey"] = _mlkem(which, *rest)
    parts = {"exceptions": {"InvalidSignature": InvalidSignature, "InvalidTag": InvalidTag}, "hazmat.primitives.hashes": {"SHA256": SHA256},
             "hazmat.primitives.asymmetric.mldsa": dsa, "hazmat.primitives.asymmetric.mlkem": kem,
             "hazmat.primitives.ciphers.aead": {"AESGCM": AESGCM}, "hazmat.primitives.kdf.hkdf": {"HKDF": HKDF}, "hazmat.primitives.kdf.scrypt": {"Scrypt": Scrypt}}
    for path, names in parts.items():
        above = None
        full = "cryptography"
        for step in ("", *path.split(".")):
            full = f"{full}.{step}" if step else full
            here = sys.modules.setdefault(full, ModuleType(full))
            here.__path__ = []          # so that names below it are looked for, and not found if they are not here
            if above:
                setattr(above, step, here)
            above = here
        vars(above).update(names)


_install()
