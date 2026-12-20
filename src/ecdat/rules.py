"""Detection rules: which source patterns mean which cryptographic algorithm.

Each rule is a regular expression matched against one source line after comments (and,
for Python, docstrings) have been blanked. Patterns name concrete API calls or algorithm
strings, not bare words, to keep false positives down.

``quantum`` is the planning class used in the CBOM report:
  vulnerable  - broken by a large quantum computer (Shor): RSA, ECC, DH, DSA, EdDSA
  broken      - already broken classically: MD5, SHA-1, DES, 3DES, RC4
  ok          - no known quantum break beyond Grover-type speed-ups at these sizes
``level`` is the NIST post-quantum security category used in CycloneDX
(``nistQuantumSecurityLevel``): 0 for vulnerable or broken, None where the parameter set
is not visible from the call.

ponytail: v0 covers Python, C/C++, Java and Go source. Binaries and containers are later
queue items; add rules here, not code elsewhere.
"""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    algorithm: str
    primitive: str          # CycloneDX 1.6 algorithmProperties.primitive
    quantum: str            # vulnerable | broken | ok
    level: int | None
    pattern: re.Pattern


def _r(algorithm, primitive, quantum, level, *alternatives):
    return Rule(algorithm, primitive, quantum, level, re.compile("|".join(alternatives)))


RULES: tuple[Rule, ...] = (
    _r("RSA", "pke", "vulnerable", 0,
       r"\brsa\.generate_private_key\(", r"\bRSA\.(generate|import_key|importKey)\(",
       r"\bRSA_generate_key(_ex)?\(", r"\bEVP_PKEY_RSA\b", r"\brsa\.GenerateKey\(",
       r'getInstance\(\s*"RSA[/"]'),
    _r("ECDSA", "signature", "vulnerable", 0,
       r"\bec\.ECDSA\(", r"\bec\.generate_private_key\(", r"\bECC\.generate\(",
       r"\bEC_KEY_new(_by_curve_name)?\(", r"\becdsa\.(GenerateKey|Sign|SignASN1)\(",
       r'getInstance\(\s*"(SHA(256|384|512))?withECDSA"', r'getInstance\(\s*"EC"'),
    _r("Ed25519", "signature", "vulnerable", 0,
       r"\bEd25519PrivateKey\.(generate|from_private_bytes)\(", r"\bed25519\.GenerateKey\(",
       r"\bEVP_PKEY_ED25519\b", r'getInstance\(\s*"Ed25519"'),
    _r("X25519", "key-agree", "vulnerable", 0,
       r"\bX25519PrivateKey\.generate\(", r"\bEVP_PKEY_X25519\b", r"\becdh\.X25519\(\)"),
    _r("DH", "key-agree", "vulnerable", 0,
       r"\bdh\.generate_parameters\(", r"\bDH_generate_key\(", r'getInstance\(\s*"DH"'),
    _r("DSA", "signature", "vulnerable", 0,
       r"\bdsa\.generate_private_key\(", r"\bDSA_generate_key\(", r'getInstance\(\s*"DSA"'),
    _r("AES-GCM", "ae", "ok", None,
       r"\bAESGCM\(", r"\bAES\.new\([^)]*MODE_GCM", r"\bEVP_aes_(128|192|256)_gcm\(",
       r"\bcipher\.NewGCM\(", r'getInstance\(\s*"AES/GCM'),
    _r("AES", "block-cipher", "ok", None,
       r"\balgorithms\.AES\(", r"\bAES\.new\((?![^)]*MODE_GCM)", r"\bEVP_aes_(128|192|256)_(cbc|ctr|ecb)\(",
       r"\baes\.NewCipher\(", r'getInstance\(\s*"AES(/(CBC|CTR|ECB)[^"]*)?"'),
    _r("ChaCha20-Poly1305", "ae", "ok", None,
       r"\bChaCha20Poly1305\(", r"\bchacha20poly1305\.New\(", r"\bEVP_chacha20_poly1305\("),
    _r("SHA-256", "hash", "ok", 2,
       r"\bhashlib\.sha256\(", r"\bhashes\.SHA256\(", r"\bEVP_sha256\(", r"\bSHA256\(",
       r"\bsha256\.(New|Sum256)\(", r'getInstance\(\s*"SHA-256"'),
    _r("SHA-384", "hash", "ok", 4,
       r"\bhashlib\.sha384\(", r"\bhashes\.SHA384\(", r"\bEVP_sha384\(", r'getInstance\(\s*"SHA-384"'),
    _r("SHA-512", "hash", "ok", 5,
       r"\bhashlib\.sha512\(", r"\bhashes\.SHA512\(", r"\bEVP_sha512\(", r"\bsha512\.(New|Sum512)\(",
       r'getInstance\(\s*"SHA-512"'),
    _r("SHA-1", "hash", "broken", 0,
       r"\bhashlib\.sha1\(", r"\bhashes\.SHA1\(", r"\bEVP_sha1\(", r"\bsha1\.(New|Sum)\(",
       r'getInstance\(\s*"SHA-?1"'),
    _r("MD5", "hash", "broken", 0,
       r"\bhashlib\.md5\(", r"\bhashes\.MD5\(", r"\bEVP_md5\(", r"\bMD5\(", r"\bmd5\.(New|Sum)\(",
       r'getInstance\(\s*"MD5"'),
    _r("3DES", "block-cipher", "broken", 0,
       r"\balgorithms\.TripleDES\(", r"\bDES3\.new\(", r"\bEVP_des_ede3", r'getInstance\(\s*"DESede'),
    _r("DES", "block-cipher", "broken", 0,
       r"\bDES\.new\(", r"\bEVP_des_(cbc|ecb)\(", r'getInstance\(\s*"DES[/"]'),
    _r("RC4", "stream-cipher", "broken", 0,
       r"\balgorithms\.ARC4\(", r"\bARC4\.new\(", r"\bEVP_rc4\(", r"\brc4\.NewCipher\("),
    _r("HKDF", "kdf", "ok", None, r"\bHKDF\(", r"\bEVP_PKEY_HKDF\b", r"\bhkdf\.New\("),
    _r("PBKDF2", "kdf", "ok", None,
       r"\bhashlib\.pbkdf2_hmac\(", r"\bPBKDF2HMAC\(", r"\bPKCS5_PBKDF2_HMAC\(", r"\bpbkdf2\.Key\("),
    _r("ML-KEM-768", "kem", "ok", 3, r'["\']ML-KEM-768["\']', r"\bOQS_KEM_alg_ml_kem_768\b", r"\bMLKEM768P(rivate|ublic)Key\b"),
    _r("ML-KEM-1024", "kem", "ok", 5, r'["\']ML-KEM-1024["\']', r"\bOQS_KEM_alg_ml_kem_1024\b", r"\bMLKEM1024P(rivate|ublic)Key\b"),
    _r("ML-DSA-65", "signature", "ok", 3, r'["\']ML-DSA-65["\']', r"\bOQS_SIG_alg_ml_dsa_65\b", r"\bMLDSA65P(rivate|ublic)Key\b"),
    _r("ML-DSA-87", "signature", "ok", 5, r'["\']ML-DSA-87["\']', r"\bOQS_SIG_alg_ml_dsa_87\b", r"\bMLDSA87P(rivate|ublic)Key\b"),
    _r("SLH-DSA-SHA2-128s", "signature", "ok", 1, r'["\']SLH-DSA-SHA2-128s["\']', r'["\']slh-dsa-sha2-128s["\']',
       r"\bslhdsa\.sha2_128s\b", r"\bOQS_SIG_alg_slh_dsa_pure_sha2_128s\b"),
    _r("SLH-DSA-SHA2-192s", "signature", "ok", 3, r'["\']SLH-DSA-SHA2-192s["\']', r'["\']slh-dsa-sha2-192s["\']',
       r"\bslhdsa\.sha2_192s\b", r"\bOQS_SIG_alg_slh_dsa_pure_sha2_192s\b"),
    _r("SLH-DSA-SHA2-256s", "signature", "ok", 5, r'["\']SLH-DSA-SHA2-256s["\']', r'["\']slh-dsa-sha2-256s["\']',
       r"\bslhdsa\.sha2_256s\b", r"\bOQS_SIG_alg_slh_dsa_pure_sha2_256s\b"),
)
