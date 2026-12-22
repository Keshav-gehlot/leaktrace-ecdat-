import hashlib
import hashlib as h
import hmac
from hashlib import md5
from hashlib import sha1 as quick
from Crypto.Cipher import AES as Block
from cryptography.hazmat.primitives import padding as sym
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.asymmetric import rsa as r

NAME = "sha512"


def run(key, data, chosen):
    md5(data)
    quick(data)
    h.sha256(data)
    hashlib.new("md5", data)
    hashlib.new(NAME, data)
    hashlib.new(chosen, data)
    hmac.new(key, data, hashlib.sha384)
    key.sign(data, padding.PKCS1v15(), None)
    sym.PKCS7(128)
    Block.new(key, Block.MODE_GCM)
    r.generate_private_key(
        public_exponent=65537, key_size=2048)


def shadow(quick, data):
    return data
