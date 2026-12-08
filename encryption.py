import os
import base64

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt


def generate_salt():
    return os.urandom(16)


def derive_key(password, salt):
    kdf = Scrypt(
        salt=salt,
        length=32,
        n=2**14,
        r=8,
        p=1
    )
    return kdf.derive(password.encode("utf-8"))


def encrypt_note(content, key):
    aes = AESGCM(key)
    nonce = os.urandom(12)

    encrypted = aes.encrypt(
        nonce,
        content.encode("utf-8"),
        None
    )

    return (
        base64.b64encode(nonce).decode("utf-8"),
        base64.b64encode(encrypted).decode("utf-8")
    )


def decrypt_note(nonce, ciphertext, key):
    aes = AESGCM(key)

    nonce_bytes = base64.b64decode(nonce)
    ciphertext_bytes = base64.b64decode(ciphertext)

    decrypted = aes.decrypt(
        nonce_bytes,
        ciphertext_bytes,
        None
    )

    return decrypted.decode("utf-8")