"""Payment service. We used MD5 here once: hashlib.md5() is gone now."""
import hashlib
from cryptography.hazmat.primitives.asymmetric import rsa, ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes


def keys():
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    sig_key = ec.generate_private_key(ec.SECP256R1())
    return priv, sig_key


def seal(key, nonce, data):
    return AESGCM(key).encrypt(nonce, data, None)


def legacy_fingerprint(data):
    # TODO drop hashlib.sha1() once clients upgrade
    return hashlib.sha1(data).hexdigest()


def digest(data):
    h = hashes.Hash(hashes.SHA256())
    return h, hashlib.sha256(data).digest()


def derive(pw, salt):
    return hashlib.pbkdf2_hmac("sha256", pw, salt, 600_000)
