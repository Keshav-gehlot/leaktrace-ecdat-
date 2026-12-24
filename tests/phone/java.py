"""Stands in for the `java` module that Chaquopy gives Python on a phone: the calls go to Harness.java on this computer's Java."""

import os
import subprocess
import threading

jbyte = "byte"
_lock = threading.Lock()
_run = subprocess.Popen(["java", "-cp", os.environ["LEAKTRACE_PHONE_CLASSES"], "Harness"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)


def jarray(kind):
    return bytes


class _Vault:
    """Android's key store is not here; this only shows that the app never writes a seed as it is."""
    lock = staticmethod(lambda b: b"locked" + bytes(x ^ 0x5A for x in b))
    unlock = staticmethod(lambda b: bytes(x ^ 0x5A for x in b[6:]))


class jclass:
    def __new__(cls, name: str):
        return _Vault if name.endswith(".Vault") else super().__new__(cls)

    def __init__(self, name: str) -> None:
        self.name = name

    def __getattr__(self, method: str):
        def call(*args):
            with _lock:
                _run.stdin.write(" ".join([method, *("x" + a.hex() if isinstance(a, bytes) else str(a) for a in args)]) + "\n")
                _run.stdin.flush()
                got = _run.stdout.readline().strip()
            if got.startswith("!") or not got:
                raise Exception(got)
            return bytes.fromhex(got[1:]) if got[0] == "x" else {"true": True, "false": False, "none": None}[got]
        return call
