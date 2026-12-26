"""Cryptography inside compiled files, keys and certificates. Standard library only (certificates
are read with ``cryptography``), nothing is executed and nothing is unpacked to disk.

What counts as evidence, strongest first; it is written into every finding:

  calls      a program imports the function from a library (ELF, PE, Mach-O symbol tables), a Java or
             Android class asks for the algorithm by name, or Windows CNG is given its name
  contains   the code itself is in the file: a function is exported or named in the symbol table, or
             the algorithm's own constants are there (S-box, round constants, curve constants). This
             finds statically linked and stripped programs. It does not show that the code ever runs
  certificate, key   the algorithm of a certificate or key file

What it cannot see: code that is packed or encrypted, AES that only uses the processor's AES
instructions, constants a compiler has split up, and an algorithm chosen at run time (reported as
UNRESOLVED where the call is visible). A library contains far more than its user calls.
"""

from __future__ import annotations

import functools
import io
import math
import re
import struct
import zipfile
import warnings
import zlib
from dataclasses import dataclass

from .rules import BY_NAME, RULES

MAX_BYTES = 256 << 20      # larger files are named in the report as not read
MAX_DEPTH = 4              # an archive in an archive in an archive
MAX_MEMBERS = 50_000
CLASS, DEX = b"\xca\xfe\xba\xbe", b"dex\n"


class TooLarge(ValueError):
    pass


@dataclass(frozen=True)
class Hit:
    algorithm: str
    how: str           # calls | contains | certificate | key
    detail: str        # function name, "constants", "SHA256withRSA", ...
    offset: int | None = None


# ---- constants, computed from the standards' own definitions ------------------------------------

def _primes(n: int) -> list[int]:
    out, k = [], 2
    while len(out) < n:
        if all(k % p for p in out):
            out.append(k)
        k += 1
    return out


def _root_bits(p: int, root: int, bits: int) -> int:
    """First ``bits`` bits of the fractional part of the square or cube root of p (FIPS 180-4)."""
    x = p << (root * bits)
    if root == 2:
        r = math.isqrt(x)
    else:
        lo, hi = 0, 1 << (bits + 8)
        while lo < hi:
            mid = (lo + hi + 1) // 2
            lo, hi = (mid, hi) if mid ** 3 <= x else (lo, mid - 1)
        r = lo
    return r & ((1 << bits) - 1)


def _sbox() -> list[int]:
    """FIPS 197: the inverse in GF(2^8), then the affine map."""
    exp, log, x = [0] * 255, [0] * 256, 1
    for i in range(255):
        exp[i], log[x] = x, i
        x ^= (x << 1) ^ (0x11B if x & 0x80 else 0)
        x &= 0xFF
    out = []
    for v in range(256):
        b = exp[-log[v] % 255] if v else 0
        out.append(functools.reduce(lambda a, r: a ^ (((b << r) | (b >> (8 - r))) & 0xFF), range(1, 5), b) ^ 0x63)
    return out


def _keccak_rc() -> list[int]:
    """FIPS 202, algorithm 5: the 24 round constants."""
    r, bits = 1, []
    for _ in range(255):
        bits.append(r & 1)
        r = (r << 1) ^ (0x171 if r & 0x80 else 0)
        r &= 0xFF
    return [sum(bits[(j + 7 * i) % 255] << (2 ** j - 1) for j in range(7)) for i in range(24)]


def _centred(x: int, q: int) -> int:
    x %= q
    return x - q if x > q // 2 else x


def _brv(i: int, bits: int) -> int:
    return int(format(i, f"0{bits}b")[::-1], 2)


P25519 = 2 ** 255 - 19
P256B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
P384B = 0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF
P521B = 0x51953EB9618E1C9A1F929A21A0B68540EEA2DA725B99B315F3B8B489918EF109E156193951EC7E937B1652C0BD3BB1BF073573DF883D2C34F1EF451FD46B503F00
DIGEST_INFO = {"SHA-1": "3021300906052b0e03021a05000414", "SHA-256": "3031300d060960864801650304020105000420",
               "SHA-384": "3041300d060960864801650304020205000430", "SHA-512": "3051300d060960864801650304020305000440"}


@functools.lru_cache(1)
def constants() -> tuple[tuple[str, str, tuple[bytes, ...]], ...]:
    """(algorithm, what it is, the byte strings any one of which gives it away)."""
    def words(values, size):       # as stored on little- and on big-endian machines
        return tuple(struct.pack(f"{e}{len(values)}{'I' if size == 4 else 'Q'}", *values) for e in "<>")

    def doubled(values, size):     # each 16 bytes twice, as OpenSSL lays them out for AVX2
        raw, = words(values, size)[:1]
        return (b"".join(raw[i:i + 16] * 2 for i in range(0, len(raw), 16)),)

    def curve(b, size):            # big-endian bytes, and 64-bit limbs lowest first
        return b.to_bytes(size, "big"), b.to_bytes((size + 7) // 8 * 8, "little")[:size]
    s, primes = _sbox(), _primes(80)
    inverse = [0] * 256
    for i, v in enumerate(s):
        inverse[v] = i
    twice = lambda x: (x << 1) ^ (0x11B if x & 0x80 else 0)
    te = [(twice(v) << 24 | v << 16 | v << 8 | twice(v) ^ v) & 0xFFFFFFFF for v in s[:16]]
    d = -121665 * pow(121666, -1, P25519) % P25519
    limbs = tuple(d >> (51 * i) & (2 ** 51 - 1) for i in range(5))
    kyber, dilithium = 3329, 8380417
    k256, k512 = [_root_bits(p, 3, 32) for p in primes[:16]], [_root_bits(p, 3, 64) for p in primes[:16]]
    return (
        ("AES", "S-box", (bytes(s), bytes(inverse))),
        ("AES", "round tables", words(te, 4) + words([(v >> 8 | v << 24) & 0xFFFFFFFF for v in te], 4)),
        ("SHA-256", "round constants", words(k256, 4) + doubled(k256, 4)),
        ("SHA-224", "start value", words([_root_bits(p, 2, 64) & 0xFFFFFFFF for p in primes[8:16]], 4)),
        ("SHA-512", "round constants", words(k512, 8) + doubled(k512, 8)),
        ("SHA-384", "start value", words([_root_bits(p, 2, 64) for p in primes[8:16]], 8)),
        ("MD5", "round constants", words(_md5_t(16), 4)),
        ("DES", "S-box (also in 3DES)", (bytes((14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7, 0, 15, 7, 4)),
                                         struct.pack("<6I", 0x02080800, 0x00080000, 0x02000002, 0x02080802, 0x02000000, 0x00080802))),
        ("SHA-3", "Keccak round constants", words(_keccak_rc()[:8], 8)),
        ("ChaCha20", "constant (also in Salsa20)", (b"expand 32-byte k",)),
        ("ECC P-256", "curve constant", curve(P256B, 32)),
        ("ECC P-384", "curve constant", curve(P384B, 48)),
        ("ECC P-521", "curve constant", curve(P521B, 66)),
        ("Ed25519", "curve constant", (d.to_bytes(32, "little"), struct.pack("<5Q", *limbs), struct.pack("<10i", *_ref10(d)))),
        *(("RSA", f"PKCS #1 signature prefix for {h}", (bytes.fromhex(x),)) for h, x in DIGEST_INFO.items()),
        ("ML-KEM", "transform table", (struct.pack("<16h", *(_centred(pow(17, _brv(i, 7), kyber) << 16, kyber) for i in range(16))),
                                       struct.pack("<16h", *(pow(17, _brv(i, 7), kyber) for i in range(16))))),
        ("ML-DSA", "transform table", (struct.pack("<15i", *(_centred(pow(1753, _brv(i, 8), dilithium) << 32, dilithium) for i in range(1, 16))),
                                       struct.pack("<15I", *(pow(1753, _brv(i, 8), dilithium) for i in range(1, 16))))),
    )


def _md5_t(n: int) -> list[int]:
    return [int(abs(math.sin(i + 1)) * 2 ** 32) for i in range(n)]     # RFC 1321


@functools.lru_cache(1)
def in_code() -> tuple[tuple[str, tuple[bytes, ...]], ...]:
    """Constants a compiler writes into the instructions instead of a table: looked for as all of
    them within a few kilobytes. SHA-512's are 64 bits long and carry SHA-256's in their upper half."""
    p = _primes(8)
    return (("SHA-1", tuple(struct.pack("<I", v) for v in (0x6ED9EBA1, 0x5A827999, 0x8F1BBCDC, 0xCA62C1D6))),
            ("MD5", tuple(struct.pack("<I", v) for v in _md5_t(8))),
            ("SHA-256", tuple(struct.pack("<I", _root_bits(v, 3, 32)) for v in p)),
            ("SHA-512", tuple(struct.pack("<Q", _root_bits(v, 3, 64)) for v in p)),
            ("ChaCha20", (b"te k", b"expa", b"nd 3", b"2-by")))


def _ref10(x: int) -> list[int]:
    """A field element as ten signed 26- and 25-bit digits, the form most Curve25519 code uses."""
    out = []
    for i in range(10):
        n = 25 if i % 2 else 26
        v = _centred(x, 1 << n)
        out.append(v)
        x = (x - v) >> n
    out[0] += 19 * x
    return out


def _by_constants(data: bytes) -> list[Hit]:
    out = [Hit(name, "contains", what, at) for name, what, forms in constants()
           for at in [min((p for p in map(data.find, forms) if p >= 0), default=-1)] if at >= 0]
    long_form = struct.pack("<Q", _root_bits(2, 3, 64))
    for name, (first, *rest) in in_code():
        at = data.find(first)
        while at >= 0:
            near = data[max(0, at - 6000):at + 6000]
            if all(k in near for k in rest) and not (name == "SHA-256" and data[at - 4:at + 4] == long_form):
                out.append(Hit(name, "contains", "constants in the code", at))
                break
            at = data.find(first, at + 1)
    return out


# ---- function names ------------------------------------------------------------------------------

def _names(*pairs) -> tuple[tuple[str, re.Pattern], ...]:
    return tuple((name, re.compile(rf"(?:{'|'.join(p)})\Z")) for name, *p in pairs)


# OpenSSL, BoringSSL, AWS-LC, libsodium, mbedTLS, wolfSSL, nettle, liboqs, CommonCrypto. More specific first.
FUNCTIONS = _names(
    ("AES-GCM", r"EVP_aes_\d+_gcm", r"EVP_aead_aes_\w*gcm\w*", r"mbedtls_gcm_\w+", r"wc_AesGcm\w+", r"crypto_aead_aes256gcm_\w+", r"nettle_gcm_aes\w+", r"CRYPTO_gcm128_\w+"),
    ("AES", r"EVP_aes_\w+", r"AES_(set_(en|de)crypt_key|(en|de)crypt|cbc_encrypt|ctr128_encrypt|ecb_encrypt)", r"mbedtls_aes_\w+", r"wc_Aes\w+", r"nettle_aes\w+"),
    ("ChaCha20-Poly1305", r"EVP_chacha20_poly1305", r"EVP_aead_x?chacha20_poly1305\w*", r"crypto_aead_x?chacha20poly1305_\w+", r"mbedtls_chachapoly_\w+", r"wc_ChaCha20Poly1305\w+"),
    ("ChaCha20", r"EVP_chacha20", r"mbedtls_chacha20_\w+", r"CRYPTO_chacha_20", r"crypto_stream_chacha20\w*"),
    ("SHA-224", r"(EVP_sha224|SHA224(_\w+)?|CC_SHA224(_\w+)?)", r"nettle_sha224_\w+"),
    ("SHA-256", r"(EVP_sha256|SHA256(_\w+)?|CC_SHA256(_\w+)?)", r"mbedtls_sha256\w*", r"wc_Sha256\w*", r"crypto_hash_sha256\w*", r"nettle_sha256_\w+"),
    ("SHA-384", r"(EVP_sha384|SHA384(_\w+)?|CC_SHA384(_\w+)?)", r"wc_Sha384\w*", r"nettle_sha384_\w+"),
    ("SHA-512", r"(EVP_sha512|SHA512(_\w+)?|CC_SHA512(_\w+)?)", r"mbedtls_sha512\w*", r"wc_Sha512\w*", r"crypto_hash_sha512\w*", r"nettle_sha512_\w+"),
    ("SHA3-256", r"EVP_sha3_256", r"wc_Sha3_256_\w+", r"nettle_sha3_256_\w+"),
    ("SHA3-384", r"EVP_sha3_384", r"wc_Sha3_384_\w+"),
    ("SHA3-512", r"EVP_sha3_512", r"wc_Sha3_512_\w+"),
    ("SHAKE-128", r"EVP_shake128", r"OQS_SHA3_shake128\w*"),
    ("SHAKE-256", r"EVP_shake256", r"OQS_SHA3_shake256\w*"),
    ("SHA-1", r"(EVP_sha1|SHA1(_\w+)?|CC_SHA1(_\w+)?)", r"mbedtls_sha1\w*", r"wc_Sha(Hash|Update|Final)?", r"nettle_sha1_\w+"),
    ("MD5", r"(EVP_md5|MD5(_\w+)?|CC_MD5(_\w+)?)", r"mbedtls_md5\w*", r"wc_Md5\w*", r"nettle_md5_\w+"),
    ("3DES", r"EVP_des_ede3?\w*", r"DES_ede3?_\w+", r"mbedtls_des3_\w+", r"wc_Des3\w*"),
    ("DES", r"EVP_des_\w+", r"DES_\w+", r"mbedtls_des_\w+", r"wc_Des_\w+"),
    ("RC4", r"EVP_rc4\w*", r"RC4(_\w+)?", r"wc_Arc4\w*"),
    ("Ed25519", r"ED25519_\w+", r"crypto_sign(_ed25519)?(_\w+)?", r"wc_ed25519_\w+", r"nettle_ed25519_\w+"),
    ("X25519", r"X25519(_\w+)?", r"crypto_(box|kx|scalarmult)(_\w+)?", r"wc_curve25519_\w+", r"nettle_curve25519_\w+"),
    ("ECDH", r"ECDH_\w+", r"mbedtls_ecdh_\w+", r"wc_ecc_shared_secret\w*"),
    ("ECDSA", r"(i2d_|d2i_)?ECDSA_\w+", r"EC_KEY_\w+", r"mbedtls_ecdsa_\w+", r"wc_ecc_(sign|verify|make_key)\w*"),
    ("DH", r"DH_\w+", r"mbedtls_dhm_\w+", r"wc_Dh\w+"),
    ("DSA", r"DSA_\w+", r"wc_Dsa\w+"),
    ("RSA", r"(i2d_|d2i_)?RSA_\w+", r"EVP_RSA_gen", r"EVP_PKEY_CTX_set_rsa_\w+", r"mbedtls_rsa_\w+", r"wc_(MakeRsaKey|Rsa\w+)"),
    ("PBKDF2", r"PKCS5_PBKDF2_HMAC(_SHA1)?", r"mbedtls_pkcs5_pbkdf2_\w+", r"wc_PBKDF2\w*", r"CCKeyDerivationPBKDF", r"nettle_pbkdf2_\w+"),
    ("HKDF", r"HKDF(_\w+)?", r"mbedtls_hkdf\w*", r"wc_HKDF\w*", r"crypto_kdf_hkdf_\w+", r"EVP_PKEY_CTX_set_hkdf_\w+"),
    ("scrypt", r"EVP_PBE_scrypt\w*", r"crypto_pwhash_scryptsalsa208sha256\w*"),
    ("Argon2", r"argon2\w*", r"crypto_pwhash(_argon2\w*)?"),
    *((f"ML-KEM-{n}", rf"OQS_KEM_ml_kem_{n}_\w+", rf"MLKEM{n}_\w+", rf"\w*ml_kem_{n}_\w+") for n in (512, 768, 1024)),
    *((f"ML-DSA-{n}", rf"OQS_SIG_ml_dsa_{n}_\w+", rf"MLDSA{n}_\w+", rf"\w*ml_dsa_{n}_\w+") for n in (44, 65, 87)),
)
# Functions that take the algorithm as an argument: its name is a text elsewhere in the file.
BY_ARGUMENT = re.compile(r"(EVP_(MD|CIPHER|SIGNATURE|KEYMGMT|KEM)_fetch|EVP_get_(digest|cipher)byname|EVP_PKEY_(CTX_new_from_name|Q_keygen)"
                         r"|gcry_(md|cipher)_open|BCryptOpenAlgorithmProvider|NCryptCreatePersistedKey|CCCrypt|CCHmac|SecKeyCreate\w+"
                         r"|Crypt(CreateHash|GenKey|DeriveKey))\Z")
_NAMED = {
    "RSA": "RSA", "RSA_SIGN": "RSA", "ECDSA": "ECDSA", "ECDSA_P256": "ECDSA", "ECDSA_P384": "ECDSA", "ECDSA_P521": "ECDSA", "EC": "ECDSA",
    "ECDH": "ECDH", "ECDH_P256": "ECDH", "ECDH_P384": "ECDH", "ECDH_P521": "ECDH", "DH": "DH", "DSA": "DSA", "ED25519": "Ed25519", "X25519": "X25519",
    "MD5": "MD5", "SHA1": "SHA-1", "SHA-1": "SHA-1", "SHA256": "SHA-256", "SHA-256": "SHA-256", "SHA2-256": "SHA-256", "SHA384": "SHA-384", "SHA-384": "SHA-384",
    "SHA2-384": "SHA-384", "SHA512": "SHA-512", "SHA-512": "SHA-512", "SHA2-512": "SHA-512", "SHA3-256": "SHA3-256", "SHA3-384": "SHA3-384", "SHA3-512": "SHA3-512",
    "AES": "AES", "3DES": "3DES", "DES": "DES", "DES-EDE3-CBC": "3DES", "RC4": "RC4", "CHACHA20-POLY1305": "ChaCha20-Poly1305",
    **{f"AES-{n}-GCM": "AES-GCM" for n in (128, 192, 256)}, **{f"AES-{n}-{m}": "AES" for n in (128, 192, 256) for m in ("CBC", "CTR", "ECB")},
    **{f"ML-KEM-{n}": f"ML-KEM-{n}" for n in (512, 768, 1024)}, **{f"ML-DSA-{n}": f"ML-DSA-{n}" for n in (44, 65, 87)},
}


def _function(name: str) -> str | None:
    return next((alg for alg, p in FUNCTIONS if p.match(name)), None)


def _named_texts(data: bytes) -> list[tuple[str, str, int]]:
    """Algorithm names that stand alone in the file, as 8-bit or as Windows' 16-bit text."""
    out = []
    for wide in (False, True):
        for text, alg in _NAMED.items():
            raw = text.encode("utf-16-le" if wide else "ascii")
            end = b"\0\0" if wide else b"\0"
            for form in {raw, raw if wide else text.lower().encode()}:
                at = data.find(end + form + end)
                if at >= 0:
                    out.append((alg, text, at + len(end)))
    return out


def _by_symbols(data: bytes, symbols: dict[str, str]) -> list[Hit]:
    out: dict[tuple[str, str], Hit] = {}
    open_question = None
    for name, how in sorted(symbols.items()):
        name = name.split("@")[0]
        alg = _function(name)
        if alg:
            out.setdefault((alg, how), Hit(alg, how, name))
        elif how == "calls" and BY_ARGUMENT.match(name):
            open_question = name
    if open_question:
        named = _named_texts(data)
        for alg, text, at in named:
            out.setdefault((alg, "calls"), Hit(alg, "calls", f'{open_question} and the text "{text}"', at))
        if not named:
            out["UNRESOLVED", "calls"] = Hit("UNRESOLVED", "calls", open_question)
    return list(out.values())


# ---- the three program formats: {function name: "calls" (imported) | "contains" (defined)} ------

def _text(data: bytes, at: int) -> str:
    end = data.find(b"\0", at, at + 512)
    return data[at:end].decode("latin-1") if 0 <= at < end else ""


def _elf(data: bytes) -> dict[str, str]:
    wide, order = data[4] == 2, "<" if data[5] == 1 else ">"
    shoff, = struct.unpack_from(order + ("Q" if wide else "I"), data, 40 if wide else 32)
    size, count = struct.unpack_from(order + "HH", data, 58 if wide else 46)
    out: dict[str, str] = {}
    sections = [struct.unpack_from(order + ("IIQQQQII" if wide else "8I"), data, shoff + i * size) for i in range(count)]
    for _, kind, _, _, at, length, link, _ in sections:
        if kind not in (2, 11) or link >= len(sections):     # symbol table, dynamic symbol table
            continue
        names, step = sections[link][4], 24 if wide else 16
        for p in range(at, min(at + length, len(data) - step + 1), step):
            name, = struct.unpack_from(order + "I", data, p)
            section, = struct.unpack_from(order + "H", data, p + (6 if wide else 14))
            if name:
                out[_text(data, names + name)] = "contains" if section else "calls"
    return out


def _pe(data: bytes) -> dict[str, str]:
    at, = struct.unpack_from("<I", data, 60)
    if data[at:at + 4] != b"PE\0\0":
        return {}
    count, optional = struct.unpack_from("<H", data, at + 6)[0], struct.unpack_from("<H", data, at + 20)[0]
    wide = struct.unpack_from("<H", data, at + 24)[0] == 0x20B
    tables, first = at + 24 + (112 if wide else 96), at + 24 + optional
    sections = [struct.unpack_from("<4I", data, first + 40 * i + 8) for i in range(count)]

    def where(rva: int) -> int:
        return next((rva - va + raw for size, va, rawsize, raw in sections if va <= rva < va + max(size, rawsize)), -1)
    out: dict[str, str] = {}
    exports, _, imports, _ = struct.unpack_from("<4I", data, tables)
    if exports and (e := where(exports)) >= 0:
        n, = struct.unpack_from("<I", data, e + 24)
        names = where(struct.unpack_from("<I", data, e + 32)[0])
        for i in range(min(n, 100_000) if names >= 0 else 0):
            out[_text(data, where(struct.unpack_from("<I", data, names + 4 * i)[0]))] = "contains"
    step, flag, form = (8, 1 << 63, "<Q") if wide else (4, 1 << 31, "<I")
    p = where(imports) if imports else -1
    while p >= 0 and any(entry := struct.unpack_from("<5I", data, p)):
        thunk = where(entry[0] or entry[4])
        while thunk >= 0 and (value := struct.unpack_from(form, data, thunk)[0]):
            if not value & flag:
                out[_text(data, where(value) + 2)] = "calls"
            thunk += step
        p += 20
    return out


def _macho(data: bytes, base: int = 0) -> dict[str, str]:
    magic = data[base:base + 4]
    if magic == CLASS:             # several processors in one file
        n, = struct.unpack_from(">I", data, 4)
        out: dict[str, str] = {}
        for i in range(min(n, 20)):
            at = struct.unpack_from(">5I", data, 8 + 20 * i)[2]
            if data[at:at + 4] != CLASS:       # a list in a list, or one that leads to itself
                out |= _macho(data, at)
        return out
    order = "<" if magic in (b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe") else ">"
    wide = magic in (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf")
    count, = struct.unpack_from(order + "I", data, base + 16)
    p, out = base + (32 if wide else 28), {}
    for _ in range(min(count, 10_000)):
        kind, size = struct.unpack_from(order + "II", data, p)
        if kind == 2:              # LC_SYMTAB
            symbols, n, names, _ = struct.unpack_from(order + "4I", data, p + 8)
            step = 16 if wide else 12
            for q in range(base + symbols, base + symbols + n * step, step):
                name, sort = struct.unpack_from(order + "IB", data, q)
                if name and not sort & 0xE0:       # not a debugging entry
                    out[_text(data, base + names + name).removeprefix("_")] = "contains" if sort & 0x0E else "calls"
        p += max(size, 8)
    return out


# ---- Go, Java, Android, .NET names ----------------------------------------------------------------

_GO = re.compile(rb"crypto/(?:internal/fips140(?:/v[\w.-]+)?/)?(aes/gcm|aes|des|dsa|ecdh|ecdsa|ed25519|hkdf|md5|mldsa|mlkem|pbkdf2|rc4|rsa|sha1|sha256|sha3|sha512)\.")
_GO_NAME = {"aes/gcm": "AES-GCM", "aes": "AES", "des": "DES", "dsa": "DSA", "ecdh": "ECDH", "ecdsa": "ECDSA", "ed25519": "Ed25519", "hkdf": "HKDF", "md5": "MD5",
            "mldsa": "ML-DSA", "mlkem": "ML-KEM", "pbkdf2": "PBKDF2", "rc4": "RC4", "rsa": "RSA", "sha1": "SHA-1", "sha256": "SHA-256", "sha3": "SHA-3", "sha512": "SHA-512"}


def _go(data: bytes) -> list[Hit]:
    seen: dict[str, Hit] = {}
    for m in _GO.finditer(data) if b"\xff Go buildinf:" in data else ():
        name = m[1].decode()
        seen.setdefault(name, Hit(_GO_NAME[name], "contains", f"Go package crypto/{name}", m.start()))
    return list(seen.values())


def _class(data: bytes) -> tuple[set[str], list[str]]:
    """(names of the classes used, text constants) of one compiled Java class."""
    count, = struct.unpack_from(">H", data, 8)
    texts, classes, strings, p, i = {}, [], [], 10, 1
    width = {3: 4, 4: 4, 5: 8, 6: 8, 7: 2, 8: 2, 9: 4, 10: 4, 11: 4, 12: 4, 15: 3, 16: 2, 17: 4, 18: 4, 19: 2, 20: 2}
    while i < count:
        tag = data[p]
        if tag == 1:
            n, = struct.unpack_from(">H", data, p + 1)
            texts[i] = data[p + 3:p + 3 + n].decode("utf-8", "replace")
            p += 3 + n
        else:
            if tag in (7, 8):
                (classes if tag == 7 else strings).append(struct.unpack_from(">H", data, p + 1)[0])
            p += 1 + width[tag]
        i += 2 if tag in (5, 6) else 1
    return {texts.get(c, "") for c in classes}, [texts.get(s, "") for s in strings]


def _dex(data: bytes) -> list[str]:
    """Every text of an Android program."""
    count, at = struct.unpack_from("<II", data, 56)
    out = []
    for i in range(min(count, 1_000_000)):
        p, = struct.unpack_from("<I", data, at + 4 * i)
        while data[p] & 0x80:      # length in characters, not needed: the text ends with a zero
            p += 1
        out.append(data[p + 1:data.index(b"\0", p + 1)].decode("utf-8", "replace"))
    return out


_JCA = re.compile(r"L?(java/security/(MessageDigest|Signature|KeyPairGenerator|KeyFactory)|javax/crypto/(Cipher|Mac|KeyGenerator|KeyAgreement|KEM|SecretKeyFactory));?\Z")
_BC = re.compile(r"L?org/bouncycastle/(?:crypto|pqc/crypto)/(?:\w+/)*(MD5|SHA1|SHA224|SHA256|SHA384|SHA512|SHA3|SHAKE|AES|DES|DESede|RC4|RSA|ECDSA|ECDH|Ed25519|X25519|DSA|DH|MLDSA|MLKEM|HKDF|ChaCha20Poly1305)"
                 r"(?:Digest|\w*Engine|\w*Signer|\w*Agreement|\w*BytesGenerator|\w*KeyPairGenerator|\w*Generator|\w*Extractor);?\Z")
_BC_NAME = {"SHA1": "SHA-1", "SHA224": "SHA-224", "SHA256": "SHA-256", "SHA384": "SHA-384", "SHA512": "SHA-512", "SHA3": "SHA-3", "SHAKE": "SHA-3", "DESede": "3DES",
            "MLDSA": "ML-DSA", "MLKEM": "ML-KEM", "ChaCha20Poly1305": "ChaCha20-Poly1305"}


def jca(name: str) -> list[str]:
    """Algorithms behind one Java name such as SHA256withRSA, by the source rules for getInstance."""
    return [r.algorithm for r in RULES if r.algorithm != "UNRESOLVED" and r.pattern.search(f'getInstance("{name}"')]


def _java(classes: set[str], strings: list[str]) -> list[Hit]:
    out = {m[1]: Hit(_BC_NAME.get(m[1], m[1]), "calls", f"Bouncy Castle {m[1]}") for c in classes for m in [_BC.match(c)] if m}
    if any(map(_JCA.match, classes)):
        found = {alg: Hit(alg, "calls", s) for s in reversed(strings) if 1 < len(s) < 60 for alg in jca(s)}
        out |= found or {"?": Hit("UNRESOLVED", "calls", "getInstance with a name that is not in this class")}
    return list(out.values())


# ---- keys and certificates -------------------------------------------------------------------------

_PEM = re.compile(rb"-----BEGIN ((?:TRUSTED )?CERTIFICATE|(?:RSA |EC |DSA |ENCRYPTED |OPENSSH )?PRIVATE KEY|(?:RSA )?PUBLIC KEY)-----.{20,20000}?-----END \1-----", re.S)
_SIGNED = (("RSA", "rsa"), ("ECDSA", "ecdsa"), ("Ed25519", "ed25519"), ("ML-DSA-", "ml-dsa"), ("SLH-DSA", "slh-dsa"), ("DSA", "dsa"))      # the longer names first


def _key_kind(key) -> str:
    name = type(key).__name__.lower().lstrip("_")
    if "mldsa" in name or "mlkem" in name:
        return re.sub(r".*ml(dsa|kem)(\d+).*", lambda m: f"ML-{m[1].upper()}-{m[2]}", name)
    return next((alg for part, alg in (("rsa", "RSA"), ("ed25519", "Ed25519"), ("x25519", "X25519"), ("ellipticcurve", "ECDSA"),
                                       ("ec", "ECDSA"), ("dsa", "DSA"), ("dh", "DH")) if part in name), "UNRESOLVED")


def _certificate(cert) -> list[Hit]:
    out = []
    try:
        out.append(Hit(_key_kind(cert.public_key()), "certificate", "public key"))
    except Exception:          # a key type the library does not know
        out.append(Hit("UNRESOLVED", "certificate", f"public key {cert.public_key_algorithm_oid.dotted_string}"))
    name = (cert.signature_algorithm_oid._name or "").lower()
    signed = next((alg for alg, part in _SIGNED if part in name), None)
    if signed == "ML-DSA-":
        signed = "ML-DSA-" + re.sub(r"\D", "", name)[-2:]
    out.append(Hit(signed if signed in BY_NAME else "UNRESOLVED", "certificate", f"signed with {name or cert.signature_algorithm_oid.dotted_string}"))
    try:
        digest = cert.signature_hash_algorithm
    except Exception:
        digest = None
    digest = {"md5": "MD5", "sha1": "SHA-1", "sha224": "SHA-224", "sha256": "SHA-256", "sha384": "SHA-384", "sha512": "SHA-512"}.get(getattr(digest, "name", ""))
    return out + ([Hit(digest, "certificate", f"signed with {name}")] if digest else [])


def _pem(data: bytes) -> list[Hit]:
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization as ser
    out: dict[tuple[str, str], Hit] = {}
    warnings.simplefilter("ignore")        # old certificates break rules that do not matter here
    for m in _PEM.finditer(data):
        kind, block, line = m[1].decode(), m[0], data.count(b"\n", 0, m.start()) + 1
        try:
            if "CERTIFICATE" in kind:
                hits = _certificate(x509.load_pem_x509_certificate(block.replace(b"TRUSTED ", b"")))
            elif "PUBLIC" in kind:
                hits = [Hit(_key_kind(ser.load_pem_public_key(block)), "key", "public key")]
            elif kind == "OPENSSH PRIVATE KEY":
                hits = [Hit(_key_kind(ser.load_ssh_private_key(block, None)), "key", "private key")]
            else:
                hits = [Hit(_key_kind(ser.load_pem_private_key(block, None)), "key", "private key")]
        except Exception as e:     # encrypted, damaged or of an unknown type: named, never guessed
            known = {"RSA PRIVATE KEY": "RSA", "EC PRIVATE KEY": "ECDSA", "DSA PRIVATE KEY": "DSA"}.get(kind, "UNRESOLVED")
            hits = [Hit(known, "certificate" if "CERT" in kind else "key", f"{kind.lower()} that could not be opened ({type(e).__name__})")]
        for h in hits:
            out.setdefault((h.algorithm, h.how), Hit(h.algorithm, h.how, f"{h.detail}, line {line}", m.start()))
    return list(out.values())


def _der_certificate(data: bytes) -> list[Hit]:
    from cryptography import x509
    try:
        return _certificate(x509.load_der_x509_certificate(data))
    except Exception:
        return []


# ---- one file -------------------------------------------------------------------------------------

def is_program(data: bytes) -> bool:
    return data[:4] in (b"\x7fELF", b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe") or data[:2] == b"MZ"


def _several_processors(data: bytes) -> bool:      # shares its first four bytes with Java classes
    return data[:4] == CLASS and len(data) > 8 and struct.unpack_from(">I", data, 4)[0] < 20


def scan_bytes(data: bytes, name: str = "", depth: int = 0):
    """Yield (path inside the file, Hit). ``path`` is empty for the file itself."""
    if len(data) > MAX_BYTES:
        raise TooLarge(name)
    try:
        if is_program(data) or _several_processors(data):
            read = _elf if data[:4] == b"\x7fELF" else _pe if data[:2] == b"MZ" else _macho
            try:
                symbols = read(data)
            except (struct.error, IndexError, OverflowError):
                symbols = {}       # damaged or deliberately odd tables: the constants are still looked for
            found = _by_symbols(data, symbols) + _by_constants(data) + _go(data)
            for hit in {(h.algorithm, h.how): h for h in reversed(found)}.values():
                yield "", hit
        elif data[:4] == CLASS:
            yield from (("", h) for h in _java(*_class(data)))
        elif data[:4] == DEX:
            texts = _dex(data)
            yield from (("", h) for h in _java(set(texts), texts))
        elif data[:4] == b"PK\x03\x04" and depth < MAX_DEPTH:
            yield from _zip(data, depth)
        elif data[:8] == b"!<arch>\n" and depth < MAX_DEPTH:
            yield from _ar(data, depth)
        elif data[:2] == b"\x30\x82" and name.lower().endswith((".der", ".cer", ".crt")):
            yield from (("", h) for h in _der_certificate(data))
        elif b"-----BEGIN " in data:
            yield from (("", h) for h in _pem(data))
    except (struct.error, IndexError, KeyError, ValueError, OverflowError, NotImplementedError, zipfile.BadZipFile) as e:
        if isinstance(e, TooLarge):
            raise
        return                     # not what its first bytes promised


def _zip(data: bytes, depth: int):
    """Java and Android programs, wheels and other zips, read in memory."""
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        for info in z.infolist()[:MAX_MEMBERS]:
            if info.is_dir() or info.flag_bits & 1 or not 0 < info.file_size <= MAX_BYTES or info.file_size > 1000 * max(info.compress_size, 1):
                continue           # encrypted, empty, too large, or a zip bomb
            try:
                inner = z.read(info)
            except (NotImplementedError, RuntimeError, zipfile.BadZipFile, EOFError, ValueError, zlib.error):
                continue
            for path, hit in scan_bytes(inner, info.filename, depth + 1):
                yield info.filename + ("!" + path if path else ""), hit


def _ar(data: bytes, depth: int):
    """Static libraries (.a, .lib)."""
    p, names = 8, b""
    while p + 60 <= len(data):
        label, size = data[p:p + 16].rstrip(), int(data[p + 48:p + 58])
        if size < 0:               # would go round for ever
            return
        body = data[p + 60:p + 60 + size]
        if label == b"//":
            names = body
        elif label not in (b"/", b"__.SYMDEF") and not re.match(rb"/[^\d]", label):     # lists of names, such as /SYM64/ and /<ECSYMBOLS>/
            if label.startswith(b"/"):
                label = names[int(label[1:]):].split(b"\n")[0]
            elif label.startswith(b"#1/"):
                n = int(label[3:])
                label, body = body[:n].rstrip(b"\0"), body[n:]
            title = label.rstrip(b"/").decode("latin-1")
            for path, hit in scan_bytes(body, title, depth + 1):
                yield title + ("!" + path if path else ""), hit
        p += 60 + size + size % 2
