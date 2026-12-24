from Crypto.Cipher import AES, ChaCha20, ChaCha20_Poly1305
from Crypto.Hash import CMAC, KMAC256, SHA224, SHA512
from Crypto.Protocol.KDF import HKDF, PBKDF2, scrypt
from Crypto.PublicKey import DSA, ECC
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand
from cryptography.hazmat.primitives.keywrap import aes_key_wrap


def use(key, salt):
    ChaCha20.new(key=key)
    ChaCha20_Poly1305.new(key=key)
    CMAC.new(key, ciphermod=AES)
    KMAC256.new(key=key)
    SHA224.new()
    HKDF(key, 32, salt, hashmod=SHA512)
    PBKDF2(key, salt)
    scrypt(key, salt, 32, 2**14, 8, 1)
    DSA.generate(2048)
    ECC.generate(curve="Ed25519")
    ECC.generate(curve="P-256")
    ec.derive_private_key(1, ec.SECP256R1())
    aes_key_wrap(key, key)
    HKDFExpand(algorithm=None, length=32, info=b"")
    transcript(key)
