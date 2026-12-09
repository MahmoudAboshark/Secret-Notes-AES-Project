import os
import base64
import hashlib

from aes_gcm import encrypt as aes_encrypt


def generate_salt():
    return os.urandom(16)


def derive_key(password, salt):
    return hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=2**14,
        r=8,
        p=1,
        dklen=32,
        maxmem=64 * 1024 * 1024
    )


def encrypt_note(content, key):
    nonce = os.urandom(12)
    encrypted = aes_encrypt(key, nonce, content.encode("utf-8"))

    return (
        base64.b64encode(nonce).decode("utf-8"),
        base64.b64encode(encrypted).decode("utf-8")
    )