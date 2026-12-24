"""Container images: what ``docker save`` or ``podman save`` writes, or an OCI layout (folder or tar).

Only the final file system counts, as a running container sees it: layers are read from the top, so
a file replaced or deleted by a later layer is not scanned. Nothing is started and nothing is
unpacked to disk. An image has to be saved first; ECDAT does not talk to a registry.
"""

from __future__ import annotations

import gzip
import io
import json
import re
import tarfile
import zlib
from pathlib import Path

from .binary import MAX_BYTES, TooLarge
from .scan import Finding, scan_content

MAX_UNPACKED = 8 << 30         # one layer; an image larger than that is refused, not half read


class NotAnImage(ValueError):
    pass


class _Folder:
    def __init__(self, root: Path) -> None:
        self.root = root

    def open(self, name: str):
        p = (self.root / name).resolve()
        if not p.is_relative_to(self.root.resolve()) or not p.is_file():
            raise NotAnImage(f"{name} is missing")
        return p.open("rb")


class _Tar:
    def __init__(self, path: Path) -> None:
        self.tar = tarfile.open(path)
        self.names = {m.name.removeprefix("./"): m for m in self.tar if m.isfile() or m.islnk() or m.issym()}

    def open(self, name: str):
        got = self.tar.extractfile(self.names[name]) if name in self.names else None
        if got is None:
            raise NotAnImage(f"{name} is missing")
        return got


def _json(store, name: str):
    with store.open(name) as f:
        return json.loads(f.read(8 << 20))


def _blob(digest: str) -> str:
    if not re.fullmatch(r"sha(256|512):[0-9a-f]{64,128}", digest):
        raise NotAnImage(f"not a digest: {digest[:80]!r}")
    return "blobs/" + digest.replace(":", "/")


def _layers(store) -> list[str]:
    """Layer files, lowest first."""
    try:
        manifest = _json(store, "manifest.json")       # docker save
        if len(manifest) != 1:
            raise NotAnImage(f"{len(manifest)} images in this file; save one at a time")
        return list(manifest[0]["Layers"])
    except NotAnImage as e:
        if "images in this file" in str(e):
            raise
    node = _json(store, "index.json")                  # OCI layout
    for _ in range(4):
        if "layers" in node:
            return [_blob(x["digest"]) for x in node["layers"]]
        usable = [m for m in node.get("manifests", ()) if (m.get("platform") or {}).get("os", "linux") != "unknown"]
        if len(usable) != 1:
            raise NotAnImage(f"{len(usable)} images in this layout; save one, for one processor")
        node = _json(store, _blob(usable[0]["digest"]))
    raise NotAnImage("no layers found")


class _Limited(io.RawIOBase):
    """Stops a compressed layer that unpacks without end."""

    def __init__(self, f) -> None:
        self.f, self.left = f, MAX_UNPACKED

    def readable(self) -> bool:
        return True

    def readinto(self, b) -> int:
        got = self.f.read(len(b))
        self.left -= len(got)
        if self.left < 0:
            raise NotAnImage("a layer unpacks to more than 8 GB")
        b[:len(got)] = got
        return len(got)


def _unpacked(f):
    head = f.read(4)
    f.seek(0)
    if head[:2] == b"\x1f\x8b":
        return gzip.GzipFile(fileobj=f)
    if head == b"\x28\xb5\x2f\xfd":
        try:
            from compression import zstd           # Python 3.14
        except ImportError:
            raise NotAnImage("this image is packed with zstd, which needs Python 3.14; save it with gzip") from None
        return zstd.ZstdFile(f)
    return f


def scan_image(path: str | Path, skipped: list[str] | None = None) -> list[Finding]:
    path = Path(path)
    out: list[Finding] = []
    seen: set[str] = set()         # files and links of the layers above
    closed: set[str] = set()       # what the layers above delete
    try:
        store = _Folder(path) if path.is_dir() else _Tar(path)
        for layer in reversed(_layers(store)):
            here, hides = set(), set()
            with store.open(layer) as raw, tarfile.open(fileobj=io.BufferedReader(_Limited(_unpacked(raw)), 1 << 20), mode="r|") as tar:
                for m in tar:
                    name = "/".join(p for p in m.name.split("/") if p not in ("", "."))
                    folder, _, base = name.rpartition("/")
                    if base == ".wh..wh..opq":
                        hides.add(folder)
                        continue
                    if base.startswith(".wh."):
                        hides.add(f"{folder}/{base[4:]}".lstrip("/"))
                        continue
                    parts = name.split("/")
                    above = {"/".join(parts[:i]) for i in range(len(parts) + 1)}
                    if above & seen or above & closed:     # a file in a folder's place hides the folder too
                        continue
                    if not m.isdir():
                        here.add(name)
                    if not m.isfile():     # a link leads to a file that is scanned under its own name
                        continue
                    if m.size > MAX_BYTES:
                        if skipped is not None:
                            skipped.append(name)
                        continue
                    try:
                        out.extend(scan_content(tar.extractfile(m).read(), name))
                    except TooLarge:
                        if skipped is not None:
                            skipped.append(name)
            seen |= here
            closed |= hides
    except (tarfile.TarError, KeyError, TypeError, AttributeError, EOFError, OSError, zlib.error, json.JSONDecodeError, UnicodeDecodeError) as e:
        raise NotAnImage(f"not a readable container image: {e!r}") from e
    return sorted(out, key=lambda f: (f.path, f.line, f.algorithm))


def looks_like_image(path: Path) -> bool:
    if path.is_dir():
        return (path / "oci-layout").is_file() and (path / "index.json").is_file()
    try:
        with tarfile.open(path) as t:
            for i, m in enumerate(t):
                if m.name.removeprefix("./") in ("manifest.json", "index.json", "oci-layout"):
                    return True
                if i > 5000:
                    break
    except (tarfile.TarError, OSError, EOFError, zlib.error):
        pass
    return False
