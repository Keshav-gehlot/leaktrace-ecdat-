"""Detection rules: which source patterns mean which cryptographic algorithm.

Each rule is a regular expression matched against the source text after comments (and, for
Python, docstrings) have been blanked; a call may span lines. For Python, scan.py also matches
each call with its imports and constants resolved, so rules only need the full name
(``hashlib.md5(``) and not every way of importing it. Patterns name concrete API calls or
algorithm strings, not bare words, to keep false positives down.

``quantum`` is the planning class used in the CBOM report:
  vulnerable  - broken by a large quantum computer (Shor): RSA, ECC, DH, DSA, EdDSA
  broken      - already broken classically: MD5, SHA-1, DES, 3DES, RC4
  ok          - no known quantum break beyond Grover-type speed-ups at these sizes
  unknown     - the algorithm is chosen at run time (UNRESOLVED)
``level`` is the NIST post-quantum security category used in CycloneDX
(``nistQuantumSecurityLevel``): 0 for vulnerable or broken, None where the parameter set
is not visible from the call.

``UNRESOLVED`` marks a call that picks its algorithm at run time. It is reported so that a
person looks at it: a scanner that stays silent there reads as "no cryptography here".

These rules cover Python, C/C++, Java and Go source. Compiled programs, keys and certificates are
read by binary.py, which takes class and level of an algorithm from here (``BY_NAME``).
"""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    algorithm: str
    primitive: str          # CycloneDX 1.6 algorithmProperties.primitive
    quantum: str            # vulnerable | broken | ok | unknown
    level: int | None
    pattern: re.Pattern


def _r(algorithm, primitive, quantum, level, *alternatives):
    return Rule(algorithm, primitive, quantum, level, re.compile("|".join(alternatives)))


def _jca(names: str) -> str:
    """Java getInstance("..."): JCA algorithm names are case-insensitive."""
    return rf'getInstance\(\s*"(?i:{names})"'


def _made(classes: str) -> str:
    """Bouncy Castle's own classes: new AESEngine(...) or AESEngine.newInstance(...)."""
    return rf"\bnew\s+(?:[a-z][\w.]*\.)?(?:{classes})\(|\b(?:{classes})\.newInstance\("


def _key(names: str) -> str:
    """Java new SecretKeySpec(bytes, "AES")."""
    return rf'\bnew\s+SecretKeySpec\([^;"]*"(?i:{names})"\s*\)'


def _digest(names: str) -> str:
    """A digest chosen by name: Python hashlib.new, OpenSSL EVP_get_digestbyname / EVP_MD_fetch, or PyCryptodome's hashmod=SHA512."""
    return (rf"""\b(?:hashmod|digestmod|hmac_hash_module)\s*=\s*(?:\w+\.)*(?i:{names})\b(?!\s*\()|"""
            rf"""\bhashlib\.new\(\s*(?:name\s*=\s*)?["'](?i:{names})["']|\bEVP_get_digestbyname\(\s*"(?i:{names})\""""
            rf"""|\bEVP_MD_fetch\([^,()]*,\s*"(?i:{names})\"""")


def _jca_digest(sha: str) -> str:
    """The digest inside a JCA name: SHA-256, HmacSHA256, SHA256withRSA, PBKDF2WithHmacSHA256, HKDF-SHA256."""
    size = sha[-3:]
    return "|".join((_jca(rf"(PBKDF2with|HKDF-)?(Hmac)?{sha}(with\w+)?"), _key(rf"Hmac{sha}"),
                     *([rf"\bJWSAlgorithm\.[HREP]S{size}\b"] if size in ("256", "384", "512") else [])))


RULES: tuple[Rule, ...] = (
    _r("RSA", "pke", "vulnerable", 0,
       r"\brsa\.generate_private_key\(", r"\bRSA\.(generate|import_key|importKey|construct)\(",
       r"\bpadding\.(PKCS1v15|PSS|OAEP)\(", r"\b(pkcs1_15|PKCS1_v1_5|PKCS1_OAEP|PKCS1_PSS)\.new\(",
       r"\bRSA_(generate_key(_ex)?|sign|verify|public_encrypt|private_decrypt)\(", r"\bEVP_RSA_gen\(",
       r"\bEVP_PKEY_RSA(_PSS)?\b",
       r"\brsa\.(GenerateKey|(Sign|Verify|Encrypt|Decrypt)(PSS|PKCS1v15|OAEP))\(",
       r"\bx509\.(Parse|Marshal)PKCS1P(rivate|ublic)Key\(",
       r"\bJWSAlgorithm\.[RP]S(256|384|512)\b", r"\bRSA(Public|Private)Numbers\(", _made(r"RSA(Blinded|Blinding)?Engine|RSAKeyPairGenerator|RSADigestSigner|RSAKEM(Extractor|Generator)|RSASSA(Signer|Verifier)"),
       _jca(r"RSA(/[^\"]*)?|\w+withRSA(andMGF1)?|RSASSA-PSS")),
    _r("ECDSA", "signature", "vulnerable", 0,
       r"\bec\.ECDSA\(", r"\bec\.(generate|derive)_private_key\(", r"\bECC\.generate\((?![^)]*(?i:ed25519|ed448|curve25519|curve448))",
       r"\bEC_KEY_new(_by_curve_name)?\(", r"\bECDSA_(do_)?(sign|verify)\(", r"\bEVP_PKEY_EC\b",
       r"\becdsa\.(GenerateKey|Sign|SignASN1|Verify|VerifyASN1)\(",
       r"\bJWSAlgorithm\.ES(256K?|384|512)\b", _made(r"ECDSASigner|ECKeyPairGenerator|ECDSA(Signer|Verifier)"), _jca(r"(\w+with)?ECDSA(inP1363Format)?|EC")),
    _r("ECDH", "key-agree", "vulnerable", 0,
       r"\bec\.ECDH\(", r"\bECDH_compute_key\(", r"\becdh\.P(256|384|521)\(\)", _made(r"ECDHC?(Basic|Staged)?Agreement|ECIESKEM(Extractor|Generator)|ECDH(Encrypter|Decrypter)"), _jca(r"ECDH\w*")),
    _r("Ed25519", "signature", "vulnerable", 0,
       r"\bEd25519PrivateKey\.(generate|from_private_bytes)\(", r"\bEd25519PublicKey\.from_public_bytes\(",
       r"\bed25519\.(GenerateKey|NewKeyFromSeed|Sign|Verify)\(",
       r"\bEVP_PKEY_ED25519\b", r"\bECC\.generate\([^)]*(?i:ed25519)", _made(r"Ed25519(ctx|ph)?Signer|Ed25519KeyPairGenerator|Ed25519(Signer|Verifier)"), _jca("Ed25519|EdDSA")),   # JCA "EdDSA" may also be Ed448; same class
    _r("X25519", "key-agree", "vulnerable", 0,
       r"\bX25519PrivateKey\.generate\(", r"\bEVP_PKEY_X25519\b", r"\becdh\.X25519\(\)", r"\bECC\.generate\([^)]*(?i:curve25519)", _made(r"X25519(Agreement|KeyPairGenerator)"),
       _jca("X25519|XDH")),   # JCA "XDH" may also be X448; same class
    _r("DH", "key-agree", "vulnerable", 0,
       r"\bdh\.generate_parameters\(", r"\bDH_generate_key\(", r"\bDH(Public|Private|Parameter)Numbers\(", _made(r"DH(Basic)?(Agreement|KeyPairGenerator)"), _jca("DH|DiffieHellman")),
    _r("DSA", "signature", "vulnerable", 0,
       r"\bdsa\.generate_private_key\(", r"\bDSA_generate_key\(", r"\bDSA\.(generate|construct|import_key|importKey)\(", r"\bDSA(Public|Private|Parameter)Numbers\(",
       r"\bdsa\.(GenerateKey|GenerateParameters|Sign|Verify)\(", _made("DSASigner|DSAKeyPairGenerator"), _jca(r"(\w+with)?DSA(inP1363Format)?")),
    _r("AES-GCM", "ae", "ok", None,
       r"\bAESGCM\(", r"\bAES\.new\([^)]*MODE_GCM", r"\bEVP_aes_(128|192|256)_gcm\(",
       r"\bcipher\.NewGCM\(", _jca(r"AES(_\d+)?/GCM[^\"]*"),
       r"\bGCMBlockCipher(\.newInstance)?\(\s*(new\s+)?AES\w*Engine\b"),
    _r("AES", "block-cipher", "ok", None,
       r"\balgorithms\.AES(128|256)?\(", r"\bAES\.new\((?![^)]*MODE_GCM)", r"\bEVP_aes_(128|192|256)_(?!gcm)\w+\(", r"\bAES(CCM|SIV|OCB3|GCMSIV)\(",
       r"\baes\.NewCipher\(", _jca(r"AES(_\d+)?(/(?!GCM)[^\"]*)?"), _key("AES"),
       _made(r"AES(Fast|Light)?Engine|RijndaelEngine|AESWrap(Pad)?Engine"), r"\baes_key_(un)?wrap(_with_padding)?\(", r"\bciphermod\s*=\s*(\w+\.)*AES\b", r"\bAES\.MODE_(?!GCM)\w+"),
    _r("ChaCha20-Poly1305", "ae", "ok", None,
       r"\bChaCha20Poly1305\(", r"\bchacha20poly1305\.New\(", r"\bEVP_chacha20_poly1305\(", r"\bChaCha20_Poly1305\.new\(", _jca("ChaCha20-Poly1305")),
    _r("ChaCha20", "stream-cipher", "ok", None, r"\balgorithms\.ChaCha20\(", r"\bChaCha20\.new\(", r"\bEVP_chacha20\(", _made("ChaCha(7539)?Engine"), _jca("ChaCha20"), _key("ChaCha20")),
    _r("SHA-256", "hash", "ok", 2,
       r"\bhashlib\.sha256\(", r"\bhashes\.SHA256\(", r"\bEVP_sha256\(", r"\bSHA256\(",
       r"\bsha256\.(New\b|Sum256\()", r"\bSHA256(_Init|\.new)\(", _made("SHA256Digest"), _digest("sha-?256"), _jca_digest("SHA-?256")),
    _r("SHA-384", "hash", "ok", 4,
       r"\bhashlib\.sha384\(", r"\bhashes\.SHA384\(", r"\bEVP_sha384\(",
       r"\bsha512\.(New384\b|Sum384\()", r"\bSHA384\.new\(", _made("SHA384Digest"), _digest("sha-?384"), _jca_digest("SHA-?384")),
    _r("SHA-512", "hash", "ok", 5,
       r"\bhashlib\.sha512\(", r"\bhashes\.SHA512\(", r"\bEVP_sha512\(", r"\bsha512\.(New\b|Sum512\()",
       r"\bSHA512\.new\(", _made("SHA512Digest"), _digest("sha-?512"), _jca_digest("SHA-?512")),
    _r("SHA-224", "hash", "ok", None,
       r"\bhashlib\.sha224\(", r"\bhashes\.SHA224\(", r"\bEVP_sha224\(", r"\bsha256\.(New224\b|Sum224\()", r"\bSHA224\.new\(", _made("SHA224Digest"), _digest("sha-?224"), _jca_digest("SHA-?224")),
    *(_r(f"SHA3-{n}", "hash", "ok", level, rf"\bhashlib\.sha3_{n}\(", rf"\bhashes\.SHA3_{n}\(", rf"\bEVP_sha3_{n}\(", rf"\bsha3\.(New|Sum){n}\(",
         rf"\bSHA3_{n}\.new\(", _digest(f"sha3[-_]{n}"), _jca(rf"(Hmac)?SHA3-{n}(with\w+)?"))
      for n, level in ((224, None), (256, 2), (384, 4), (512, 5))),
    *(_r(f"SHAKE-{n}", "xof", "ok", level, rf"\bhashlib\.shake_{n}\(", rf"\bhashes\.SHAKE{n}\(", rf"\bEVP_shake{n}\(", rf"\bsha3\.(NewSHAKE|SumSHAKE){n}\(",
         rf"\bSHAKE{n}\.new\(", _digest(f"shake[-_]?{n}")) for n, level in ((128, 2), (256, 5))),
    _r("SHA-1", "hash", "broken", 0,
       r"\bhashlib\.sha1\(", r"\bhashes\.SHA1\(", r"\bEVP_sha1\(", r"\bsha1\.(New\b|Sum\()",
       r"\bSHA1(_Init|\.new)?\(", r"\bSHA\.new\(", _made("SHA1Digest"), _digest("sha-?1"), _jca_digest("SHA-?1")),
    _r("MD5", "hash", "broken", 0,
       r"\bhashlib\.md5\(", r"\bhashes\.MD5\(", r"\bEVP_md5\(", r"\bMD5\(", r"\bmd5\.(New\b|Sum\()",
       r"\bMD5(_Init|\.new)\(", _made("MD5Digest"), _digest("md5"), _jca_digest("MD5")),
    _r("3DES", "block-cipher", "broken", 0,
       r"\balgorithms\.TripleDES\(", r"\bDES3\.new\(", r"\bEVP_des_ede", r"\bdes\.NewTripleDESCipher\(", _made("DESede(Wrap)?Engine"), _key("DESede|TripleDES"),
       _jca(r"(DESede|TripleDES)(/[^\"]*)?")),
    _r("DES", "block-cipher", "broken", 0,
       r"\bDES\.new\(", r"\bEVP_des_(?!ede)\w+\(", r"\bdes\.NewCipher\(", _made("DESEngine"), _key("DES"), _jca(r"DES(/[^\"]*)?")),
    _r("RC4", "stream-cipher", "broken", 0,
       r"\balgorithms\.ARC4\(", r"\bARC4\.new\(", r"\bEVP_rc4\w*\(", r"\brc4\.NewCipher\(", _made("RC4Engine"), _key("RC4|ARCFOUR"), _jca("RC4|ARCFOUR")),
    _r("HKDF", "kdf", "ok", None, r"\bHKDF(Expand)?\(", r"\bEVP_PKEY_HKDF\b", r"\bhkdf\.(New|Extract|Expand|Key)\(", _made("HKDFBytesGenerator"), _jca(r"HKDF-\w+")),
    _r("PBKDF2", "kdf", "ok", None,
       r"\bhashlib\.pbkdf2_hmac\(", r"\bPBKDF2(HMAC)?\(", _made("PKCS5S2ParametersGenerator"), r"\bPKCS5_PBKDF2_HMAC\(", r"\bpbkdf2\.Key\(",
       _jca(r"PBKDF2with\w+")),
    _r("scrypt", "kdf", "ok", None, r"\bhashlib\.scrypt\(", r"\b[Ss]crypt\(", r"\bSCrypt\.generate\(", r"\bEVP_PBE_scrypt\(", r"\bscrypt\.Key\("),
    _r("Argon2", "kdf", "ok", None, r"\bArgon2(id|i|d)?\(", r"\bPasswordHasher\(", r"\bargon2(id?|d)_hash_\w+\(", r"\bargon2\.(IDKey|Key)\(", _made(r"Argon2BytesGenerator|Argon2Parameters\.Builder")),
    _r("ML-KEM-512", "kem", "ok", 1, r'["\']ML-KEM-512["\']', r"\bOQS_KEM_alg_ml_kem_512\b"),
    _r("ML-DSA-44", "signature", "ok", 2, r'["\']ML-DSA-44["\']', r"\bOQS_SIG_alg_ml_dsa_44\b", r"\bMLDSA44P(rivate|ublic)Key\b"),
    _r("ML-KEM-768", "kem", "ok", 3, r'["\']ML-KEM-768["\']', r"\bOQS_KEM_alg_ml_kem_768\b", r"\bMLKEM768P(rivate|ublic)Key\b", r"\bmlkem\.(GenerateKey|New(De|En)capsulationKey)768\("),
    _r("ML-KEM-1024", "kem", "ok", 5, r'["\']ML-KEM-1024["\']', r"\bOQS_KEM_alg_ml_kem_1024\b", r"\bMLKEM1024P(rivate|ublic)Key\b", r"\bmlkem\.(GenerateKey|New(De|En)capsulationKey)1024\("),
    _r("ML-DSA-65", "signature", "ok", 3, r'["\']ML-DSA-65["\']', r"\bOQS_SIG_alg_ml_dsa_65\b", r"\bMLDSA65P(rivate|ublic)Key\b"),
    _r("ML-DSA-87", "signature", "ok", 5, r'["\']ML-DSA-87["\']', r"\bOQS_SIG_alg_ml_dsa_87\b", r"\bMLDSA87P(rivate|ublic)Key\b"),
    _r("SLH-DSA-SHA2-128s", "signature", "ok", 1, r'["\']SLH-DSA-SHA2-128s["\']', r'["\']slh-dsa-sha2-128s["\']',
       r"\bslhdsa\.sha2_128s\b", r"\bOQS_SIG_alg_slh_dsa_pure_sha2_128s\b"),
    _r("SLH-DSA-SHA2-192s", "signature", "ok", 3, r'["\']SLH-DSA-SHA2-192s["\']', r'["\']slh-dsa-sha2-192s["\']',
       r"\bslhdsa\.sha2_192s\b", r"\bOQS_SIG_alg_slh_dsa_pure_sha2_192s\b"),
    _r("SLH-DSA-SHA2-256s", "signature", "ok", 5, r'["\']SLH-DSA-SHA2-256s["\']', r'["\']slh-dsa-sha2-256s["\']',
       r"\bslhdsa\.sha2_256s\b", r"\bOQS_SIG_alg_slh_dsa_pure_sha2_256s\b"),
    # the size or parameter set is not visible from these calls
    _r("SHA-3", "hash", "ok", None, _made("SHA3Digest|C?SHAKEDigest|KMAC|KeccakDigest"), r"\b(KMAC|cSHAKE)(128|256)\.new\("),
    _r("ML-KEM", "kem", "ok", None, _made(r"MLKEM(KeyPairGenerator|Extractor|Generator)"), _jca("ML-KEM")),
    _r("ML-DSA", "signature", "ok", None, _made(r"MLDSA(KeyPairGenerator|Signer)|HashMLDSASigner"), _jca("ML-DSA")),
    _r("SLH-DSA", "signature", "ok", None, _made(r"SLHDSA(KeyPairGenerator|Signer)|HashSLHDSASigner"), _jca("SLH-DSA")),
    _r("UNRESOLVED", "unknown", "unknown", None,
       r"\b(Cipher|Signature|MessageDigest|Mac|Key(PairGenerator|Generator|Agreement|Factory)|SecretKeyFactory|KEM|KDF)"
       r'\.getInstance\(\s*(?:(?!["\s])|"[^"\n]*"\s*\+)',
       r"""\bhashlib\.new\(\s*(?:name\s*=\s*)?(?:(?!["'\s]|name\s*=)|(?:"[^"\n]*"|'[^'\n]*')\s*\+)""", r'\bEVP_get_(digest|cipher)byname\(\s*(?!["\s])'),
)

# Seen only in compiled code, where the exact variant is not visible.
_BINARY_ONLY = tuple(Rule(name, primitive, quantum, level, re.compile("(?!)")) for name, primitive, quantum, level in (
    (f"ECC P-{n}", "other", "vulnerable", 0) for n in (256, 384, 521)))
BY_NAME: dict[str, Rule] = {r.algorithm: r for r in RULES + _BINARY_ONLY}
