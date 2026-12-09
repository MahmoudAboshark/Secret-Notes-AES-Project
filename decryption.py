import base64

from aes_gcm import decrypt as aes_decrypt


def decrypt_note(nonce, ciphertext, key):
    nonce_bytes = base64.b64decode(nonce)
    ciphertext_bytes = base64.b64decode(ciphertext)

    decrypted = aes_decrypt(key, nonce_bytes, ciphertext_bytes)

    return decrypted.decode("utf-8")