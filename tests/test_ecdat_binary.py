"""ECDAT on compiled programs, Java and Android code, keys, certificates and container images.

The programs are built here byte by byte, so what is inside them is known. That makes these
regression tests: they say nothing about how much is found in programs nobody has looked at."""
import gzip
import io
import json
import shutil
import struct
import subprocess
import tarfile
import zipfile
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

from ecdat import binary, nist
from ecdat.__main__ import main
from ecdat.binary import scan_bytes
from ecdat.cbom import to_cyclonedx
from ecdat.image import NotAnImage, looks_like_image, scan_image
from ecdat.rules import BY_NAME
from ecdat.scan import scan


def found(data: bytes, name: str = "") -> set[tuple[str, str]]:
    return {(h.algorithm, h.how) for _, h in scan_bytes(data, name)}


# ---- builders -------------------------------------------------------------------------------------

def elf(imported=(), defined=(), extra=b"", wide=True, order="<") -> bytes:
    names, table = b"\0", b"\0" * (24 if wide else 16)
    for n, section in [(n, 0) for n in imported] + [(n, 1) for n in defined]:
        at, names = len(names), names + n.encode() + b"\0"
        table += struct.pack(order + "IBBHQQ", at, 0x12, 0, section, 0, 0) if wide else struct.pack(order + "IIIBBH", at, 0, 0, 0x12, 0, section)
    head = 64 if wide else 52
    body = table + names + extra
    form, size = (order + "IIQQQQIIQQ", 64) if wide else (order + "10I", 40)
    sections = (b"\0" * size + struct.pack(form, 0, 11, 0, 0, head, len(table), 2, 0, 8, 24 if wide else 16)
                + struct.pack(form, 0, 3, 0, 0, head + len(table), len(names), 0, 0, 1, 0))
    ident = b"\x7fELF" + bytes((2 if wide else 1, 1 if order == "<" else 2, 1)) + b"\0" * 9
    top = struct.pack(order + ("HHIQQQIHHHHHH" if wide else "HHIIIIIHHHHHH"), 3, 62, 1, 0, 0, head + len(body), 0, head, 0, 0, size, 3, 2)
    return ident + top + body + sections


def pe(imported=(), extra=b"", wide=True) -> bytes:
    """One section, loaded at 0x1000 and stored at 0x200, with one import table."""
    step, form = (8, "<Q") if wide else (4, "<I")
    names, thunks, at = b"", b"", 40 + step * (len(imported) + 1)
    for n in imported:
        thunks += struct.pack(form, 0x1000 + at + len(names))
        names += b"\0\0" + n.encode() + b"\0"
    section = struct.pack("<5I", 0x1028, 0, 0, 0x1000 + at, 0x1028) + b"\0" * 20 + thunks + b"\0" * step + names + extra
    optional = struct.pack("<H", 0x20B if wide else 0x10B).ljust(112 if wide else 96, b"\0") + struct.pack("<4I", 0, 0, 0x1000, 40) + b"\0" * 112
    head = b"MZ".ljust(60, b"\0") + struct.pack("<I", 64) + b"PE\0\0" + struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, len(optional), 0) + optional
    head += b".text\0\0\0" + struct.pack("<4I", len(section), 0x1000, len(section), 0x200) + b"\0" * 16
    return head.ljust(0x200, b"\0") + section


def macho(imported=(), defined=()) -> bytes:
    names, table = b"\0", b""
    for n, sort in [(n, 0x01) for n in imported] + [(n, 0x0F) for n in defined]:
        table += struct.pack("<IBBHQ", len(names), sort, 0, 0, 0)
        names += b"_" + n.encode() + b"\0"
    at = 32 + 24
    command = struct.pack("<6I", 2, 24, at, len(table) // 16, at + len(table), len(names))
    return struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 0, 2, 1, 24, 0, 0) + command + table + names


def java_class(classes=(), strings=()) -> bytes:
    pool, n = b"", 1
    for tag, texts in ((7, classes), (8, strings)):
        for t in texts:
            pool += b"\1" + struct.pack(">H", len(t)) + t.encode() + bytes((tag,)) + struct.pack(">H", n)
            n += 2
    return b"\xca\xfe\xba\xbe\0\0\0\x41" + struct.pack(">H", n) + pool + b"\0" * 12


def dex(*texts) -> bytes:
    at, data, ids = 112 + 4 * len(texts), b"", b""
    for t in texts:
        ids += struct.pack("<I", at + len(data))
        data += bytes((len(t),)) + t.encode() + b"\0"
    return (b"dex\n035\0".ljust(56, b"\0") + struct.pack("<II", len(texts), 112)).ljust(112, b"\0") + ids + data


def zipped(**files) -> bytes:
    f = io.BytesIO()
    with zipfile.ZipFile(f, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in files.items():
            z.writestr(name.replace("__", "/"), data)
    return f.getvalue()


# ---- the constants ----------------------------------------------------------------------------------

@pytest.mark.parametrize("curve, b, prime", [
    (ec.SECP256R1(), binary.P256B, 2**256 - 2**224 + 2**192 + 2**96 - 1), (ec.SECP384R1(), binary.P384B, 2**384 - 2**128 - 2**96 + 2**32 - 1),
    (ec.SECP521R1(), binary.P521B, 2**521 - 1)], ids=["P-256", "P-384", "P-521"])
def test_curve_constants_fit_the_curve_the_library_uses(curve, b, prime):
    g = ec.derive_private_key(1, curve).public_key().public_numbers()
    assert (g.y ** 2 - g.x ** 3 + 3 * g.x) % prime == b


def test_computed_constants_are_the_published_ones():
    p = binary._primes(16)
    assert [binary._sbox()[i] for i in (0x00, 0x53, 0xFF)] == [0x63, 0xED, 0x16]                          # FIPS 197
    assert (binary._root_bits(2, 3, 32), binary._root_bits(2, 3, 64)) == (0x428A2F98, 0x428A2F98D728AE22)  # FIPS 180-4
    assert (binary._root_bits(p[8], 2, 64), binary._root_bits(p[8], 2, 64) & 0xFFFFFFFF) == (0xCBBB9D5DC1059ED8, 0xC1059ED8)
    assert binary._md5_t(2) == [0xD76AA478, 0xE8C7B756]                                                   # RFC 1321
    assert binary._keccak_rc()[1:4] == [0x8082, 0x800000000000808A, 0x8000000080008000]                   # FIPS 202
    assert binary._ref10(-121665 * pow(121666, -1, binary.P25519) % binary.P25519)[:2] == [-10913610, 13857413]
    forms = {(n, w): f for n, w, f in binary.constants()}
    assert struct.unpack("<2h", forms["ML-KEM", "transform table"][0][:4]) == (-1044, -758)
    assert struct.unpack("<2i", forms["ML-DSA", "transform table"][0][:8]) == (25847, -2608894)


@pytest.mark.parametrize("name, what, forms", binary.constants(), ids=lambda v: v if isinstance(v, str) else "")
def test_each_table_gives_its_algorithm_away_in_a_stripped_program(name, what, forms):
    for form in forms:
        assert (name, "contains") in found(elf(extra=b"\x90" * 100 + form + b"\x90" * 100))
        assert found(elf(extra=form[:len(form) // 4] + b"\xcc" * 100)) == set()     # not from a part of it


@pytest.mark.parametrize("name, parts", binary.in_code())
def test_constants_inside_the_instructions(name, parts):
    assert found(elf(extra=b"\x81\xc1".join(parts))) == {(name, "contains")}
    assert found(elf(extra=(b"\x90" * 7000).join(parts))) == set()   # far apart is no evidence
    assert found(elf(extra=b"".join(parts[:-1]))) == set()


# ---- function names -----------------------------------------------------------------------------------

@pytest.mark.parametrize("wide, order", [(True, "<"), (False, "<"), (True, ">"), (False, ">")])
def test_elf_tells_a_call_from_code_that_is_inside(wide, order):
    data = elf(["EVP_md5@OPENSSL_3.0.0", "RSA_sign", "qsort"], ["EVP_sha384"], wide=wide, order=order)
    assert found(data) == {("MD5", "calls"), ("RSA", "calls"), ("SHA-384", "contains")}


def test_windows_and_macos_programs():
    for wide in (True, False):
        assert found(pe(["EVP_aes_256_gcm", "DES_set_key", "ExitProcess"], wide=wide)) == {("AES-GCM", "calls"), ("DES", "calls")}
    one = macho(["CC_SHA256", "printf"], ["ED25519_sign"])
    assert found(one) == {("SHA-256", "calls"), ("Ed25519", "contains")}
    both = b"\xca\xfe\xba\xbe" + struct.pack(">I", 1) + struct.pack(">5I", 0x0100000C, 0, 64, len(one), 2)
    assert found(both.ljust(64, b"\0") + one) == found(one)          # several processors in one file


def test_an_algorithm_given_by_name_is_read_or_reported_as_open():
    assert found(pe(["BCryptOpenAlgorithmProvider"], "\0ECDSA_P384\0".encode("utf-16-le"))) == {("ECDSA", "calls")}
    assert found(elf(["EVP_MD_fetch"], extra=b"\0SHA3-256\0")) == {("SHA3-256", "calls")}
    assert found(elf(["EVP_MD_fetch"], extra=b"SHA3-256 is a word in a sentence")) == {("UNRESOLVED", "calls")}
    assert found(elf(["puts"], extra=b"\0SHA3-256\0")) == set()      # a name alone is no use of it


def test_go_programs_keep_their_package_names():
    text = b"\xff Go buildinf:" + b"crypto/internal/fips140/sha256.(*Digest).Write\0crypto/ed25519.Sign\0"
    assert found(elf(extra=text)) == {("SHA-256", "contains"), ("Ed25519", "contains")}
    assert found(elf(extra=text[14:])) == set()                      # the same words in another program


@pytest.mark.skipif(not shutil.which("gcc"), reason="needs a C compiler")
def test_a_real_compiler_and_a_real_library(tmp_path):
    (tmp_path / "a.c").write_text("extern const void *EVP_sha512(void); extern const void *EVP_MD_fetch(void *, const char *, const char *);\n"
                                  'int main(void) { return EVP_sha512() == EVP_MD_fetch(0, "MD5", 0); }\n')
    (tmp_path / "lib.c").write_text("const void *EVP_sha512(void) { return 0; }\nconst void *EVP_MD_fetch(void *a, const char *b, const char *c) { return a; }\n")
    built = subprocess.run("gcc -shared -fPIC lib.c -o libx.so && gcc a.c -o a ./libx.so && gcc -c lib.c -o lib.o && ar rcs lib.a lib.o",
                           shell=True, cwd=tmp_path, capture_output=True)
    if built.returncode:
        pytest.skip("this compiler does not build for Linux")
    got = {(f.path, f.algorithm, f.how) for f in scan(tmp_path) if f.how != "source"}
    made = tmp_path / "a"                                                         # Windows writes a.exe instead
    if made.exists() and made.read_bytes()[:4] == b"\x7fELF":
        assert got == {("a", "SHA-512", "calls"), ("a", "MD5", "calls"), ("libx.so", "SHA-512", "contains"),
                       ("lib.o", "SHA-512", "contains"), ("lib.a!lib.o", "SHA-512", "contains")}


# ---- Java, Android, archives ------------------------------------------------------------------------------

def test_java_and_android_classes():
    asks = java_class(["java/security/Signature", "javax/crypto/Cipher"], ["SHA256withECDSA", "AES/GCM/NoPadding", "hello"])
    assert found(asks) == {("ECDSA", "calls"), ("SHA-256", "calls"), ("AES-GCM", "calls")}
    assert found(java_class(["java/security/MessageDigest"], ["hello"])) == {("UNRESOLVED", "calls")}
    assert found(java_class(["java/lang/String"], ["SHA-256"])) == set()          # a text, but nobody asks for it
    assert found(java_class(["org/bouncycastle/crypto/digests/SHA1Digest"])) == {("SHA-1", "calls")}
    assert found(dex("Ljava/security/MessageDigest;", "MD5", "x")) == {("MD5", "calls")}


def test_archives_are_read_inside_archives_and_name_the_place():
    inner = zipped(com__Hash_class=java_class(["java/security/MessageDigest"], ["SHA-512"]))
    outer = zipped(lib__inner_jar=inner, readme_txt=b"SHA-256")
    assert [(p, h.algorithm) for p, h in scan_bytes(outer, "app.war")] == [("lib/inner_jar!com/Hash_class", "SHA-512")]
    deep = inner
    for _ in range(6):
        deep = zipped(next_zip=deep)
    assert found(deep) == set()                                      # not without end


def test_a_zip_bomb_is_left_closed():
    assert found(zipped(bomb=elf(["EVP_md5"], extra=b"\0" * 30_000_000))) == set()


def test_damaged_files_end_quietly():
    samples = [elf(["EVP_md5"], ["RSA_sign"]), pe(["EVP_md5"]), macho(["CC_MD5"]), java_class(["java/security/MessageDigest"], ["MD5"]),
               dex("Ljava/security/MessageDigest;", "MD5"), zipped(a=java_class(["java/security/MessageDigest"], ["MD5"])), b"!<arch>\nx".ljust(90, b"y")]
    for data in samples:
        for n in range(4, len(data), max(1, len(data) // 60)):
            list(scan_bytes(data[:n], "x"))
            list(scan_bytes(data[:n] + b"\xff" * 40 + data[n + 40:], "x"))


# ---- certificates and keys ----------------------------------------------------------------------------------

def certificate(key, digest) -> x509.Certificate:
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "test")])
    now = datetime.now(timezone.utc)
    return (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(1)
            .not_valid_before(now).not_valid_after(now + timedelta(days=1)).sign(key, digest))


def pem(key, encryption=ser.NoEncryption()) -> bytes:
    return key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, encryption)


def test_certificates_and_keys():
    r, e, d = rsa.generate_private_key(65537, 2048), ec.generate_private_key(ec.SECP256R1()), ed25519.Ed25519PrivateKey.generate()
    text = certificate(r, hashes.SHA384()).public_bytes(ser.Encoding.PEM)
    assert found(b"intermediate\n" + text) == {("RSA", "certificate"), ("SHA-384", "certificate")}
    assert found(certificate(e, hashes.SHA256()).public_bytes(ser.Encoding.DER), "site.crt") == {("ECDSA", "certificate"), ("SHA-256", "certificate")}
    assert found(certificate(d, None).public_bytes(ser.Encoding.PEM)) == {("Ed25519", "certificate")}
    assert found(pem(e)) == {("ECDSA", "key")} and found(d.public_key().public_bytes(ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo)) == {("Ed25519", "key")}
    [(_, hit)] = scan_bytes(b"\n\n" + pem(r, ser.BestAvailableEncryption(b"secret")))
    assert (hit.algorithm, hit.how) == ("UNRESOLVED", "key") and "line 3" in hit.detail   # says there is a key it cannot open
    assert pem(r).split(b"\n")[1].decode() not in repr(list(scan_bytes(pem(r))))          # never the key itself


# ---- container images ------------------------------------------------------------------------------------------

def layer(files: dict, packed=False) -> bytes:
    f = io.BytesIO()
    with tarfile.open(fileobj=f, mode="w") as t:
        for name, data in files.items():
            m = tarfile.TarInfo(name)
            if data is None:
                m.type = tarfile.DIRTYPE
            elif isinstance(data, str):
                m.type, m.linkname = tarfile.SYMTYPE, data
            else:
                m.size = len(data)
            t.addfile(m, io.BytesIO(data) if isinstance(data, bytes) else None)
    return gzip.compress(f.getvalue()) if packed else f.getvalue()


def docker_save(path, *layers, images=1):
    names = [f"blobs/sha256/{i:064x}" for i in range(len(layers))]
    files = dict(zip(names, layers)) | {"manifest.json": json.dumps([{"Config": "c", "Layers": names}] * images).encode()}
    path.write_bytes(layer(files))
    return path


BASE = {"usr": None, "usr/lib": None, "usr/lib/old.so": elf(["EVP_md5"]), "usr/lib/kept.so": elf(["EVP_sha384"]), "./app/a.py": b"import hashlib\nhashlib.sha1(b'')\n",
        "opt/x/one": elf(["RSA_sign"]), "opt/x/two": elf(["DSA_sign"]), "srv/d/deep": elf(["DH_new"])}
TOP = {"usr/lib/.wh.old.so": b"", "app/a.py": b"import hashlib\nhashlib.sha512(b'')\n", "opt/x/.wh..wh..opq": b"", "opt/x/new": elf(["EVP_rc4"]), "srv/d": "/elsewhere"}
EXPECTED = {("usr/lib/kept.so", "SHA-384"), ("app/a.py", "SHA-512"), ("opt/x/new", "RC4")}


@pytest.mark.parametrize("packed", [False, True])
def test_an_image_is_scanned_as_the_running_container_sees_it(tmp_path, packed):
    p = docker_save(tmp_path / "image.tar", layer(BASE, packed), layer(TOP, packed))
    assert looks_like_image(p) and {(f.path, f.algorithm) for f in scan_image(p)} == EXPECTED
    assert ("usr/lib/old.so", "MD5") in {(f.path, f.algorithm) for f in scan_image(docker_save(tmp_path / "one.tar", layer(BASE)))}


def test_oci_layout_as_a_folder_and_as_a_tar(tmp_path):
    import hashlib
    root = tmp_path / "oci"
    (root / "blobs/sha256").mkdir(parents=True)

    def blob(data: bytes) -> dict:
        h = hashlib.sha256(data).hexdigest()
        (root / "blobs/sha256" / h).write_bytes(data)
        return {"digest": "sha256:" + h}
    manifest = blob(json.dumps({"layers": [blob(layer(BASE, True)), blob(layer(TOP, True))]}).encode())
    (root / "oci-layout").write_text("{}")
    (root / "index.json").write_text(json.dumps({"manifests": [manifest | {"platform": {"os": "linux"}}, {"digest": "sha256:" + "0" * 64, "platform": {"os": "unknown"}}]}))
    assert looks_like_image(root) and {(f.path, f.algorithm) for f in scan_image(root)} == EXPECTED
    with tarfile.open(tmp_path / "oci.tar", "w") as t:
        t.add(root, ".")
    assert {(f.path, f.algorithm) for f in scan_image(tmp_path / "oci.tar")} == EXPECTED
    (root / "index.json").write_text(json.dumps({"manifests": [{"digest": "sha256:../../../etc/passwd"}]}))
    with pytest.raises(NotAnImage, match="not a digest"):
        scan_image(root)


def test_what_is_not_one_image_is_refused(tmp_path):
    with pytest.raises(NotAnImage, match="2 images"):
        scan_image(docker_save(tmp_path / "two.tar", layer(BASE), images=2))
    (tmp_path / "plain.tar").write_bytes(layer({"a.txt": b"x"}))
    assert not looks_like_image(tmp_path / "plain.tar")
    for data in (b"", b"not a tar", layer({"manifest.json": b"[{}]"}), layer({"manifest.json": b'[{"Layers": ["gone"]}]'}), layer({"manifest.json": b"\xff"})):
        (tmp_path / "bad.tar").write_bytes(data)
        with pytest.raises(NotAnImage):
            scan_image(tmp_path / "bad.tar")


# ---- the report ---------------------------------------------------------------------------------------------------

def test_the_report_says_how_it_was_seen_and_stays_valid(tmp_path):
    (tmp_path / "tool").write_bytes(elf(["EVP_md5"], ["RSA_sign"], extra=b"\0" * 9 + bytes(binary._sbox())))
    (tmp_path / "a.py").write_text("import hashlib\nhashlib.md5(b'')\n")
    doc = to_cyclonedx(scan(tmp_path), "t")
    md5 = {c["name"]: c for c in doc["components"]}["MD5"]
    assert md5["evidence"]["occurrences"] == [{"location": "a.py", "line": 2}, {"location": "tool", "additionalContext": "calls: EVP_md5"}]
    validation = pytest.importorskip("cyclonedx.validation.json")
    from cyclonedx.schema import SchemaVersion
    assert validation.JsonStrictValidator(SchemaVersion.V1_6).validate_str(json.dumps(doc)) is None


def test_every_name_a_program_can_give_has_a_class():
    names = {n for n, _ in binary.FUNCTIONS} | set(binary._NAMED.values()) | set(binary._GO_NAME.values()) | {n for n, _, _ in binary.constants()}
    assert names <= set(BY_NAME)


def test_the_command_line_takes_a_file_an_image_and_refuses_nothing_there(tmp_path, capsys):
    out = tmp_path / "cbom.json"
    (tmp_path / "tool.exe").write_bytes(pe(["RSA_sign"]))
    assert main([str(tmp_path / "tool.exe"), "-o", str(out)]) == 0
    assert "deprecated after 2030, disallowed after 2035" in capsys.readouterr().out
    assert main([str(docker_save(tmp_path / "i.tar", layer(BASE), layer(TOP))), "-o", str(out)]) == 0
    assert {c["name"] for c in json.loads(out.read_text())["components"]} == {a for _, a in EXPECTED}
    assert main([str(tmp_path / "missing"), "-o", str(out)]) == 2
    assert main([str(docker_save(tmp_path / "2.tar", layer(BASE), images=2)), "-o", str(out)]) == 2


def test_a_file_too_large_to_read_is_named(tmp_path, monkeypatch):
    monkeypatch.setattr("ecdat.scan.MAX_BINARY", 100)
    (tmp_path / "big.so").write_bytes(elf(["EVP_md5"]))
    skipped = []
    assert scan(tmp_path, skipped) == [] and skipped == ["big.so"]


# ---- NIST's dates ----------------------------------------------------------------------------------------------------

def test_nist_dates_are_those_of_the_report_and_nothing_is_guessed():
    for name in ("RSA", "ECDSA", "Ed25519", "ECDH", "DH"):
        assert nist.words(name) == "deprecated after 2030, disallowed after 2035" and nist.end_date(name) == "2036-01-01"
    assert nist.words("SHA-1") == "deprecated already, disallowed after 2030" and nist.end_date("SHA-1") == "2031-01-01"
    for name in ("ML-DSA-87", "ML-KEM-1024", "SLH-DSA-SHA2-256s", "SHA-384", "AES-GCM"):
        assert nist.words(name) == "no end date" and nist.end_date(name) is None
    for name in ("MD5", "X25519", "DSA", "HKDF", "something new"):
        assert nist.words(name) == "not in the report" and nist.end_date(name) is None
