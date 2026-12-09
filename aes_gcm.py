"""Pure-Python AES-256-GCM. Standard library only."""


# ------------- S-box

def _build_sbox():
    sbox = [0] * 256
    p = 1
    q = 1
    while True:
        p = p ^ ((p << 1) & 0xFF) ^ (0x1B if p & 0x80 else 0)
        p &= 0xFF

        q ^= (q << 1) & 0xFF        # Multiplicative Inverse
        q ^= (q << 2) & 0xFF
        q ^= (q << 4) & 0xFF
        q &= 0xFF
        if q & 0x80:
            q ^= 0x09

        x = q                       # Affine Transformation
        for shift in (1, 2, 3, 4):
            x ^= ((q << shift) | (q >> (8 - shift))) & 0xFF
        x ^= 0x63
        x &= 0xFF

        sbox[p] = x

        if p == 1:
            break

    sbox[0] = 0x63
    return sbox


SBOX = _build_sbox()

RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36, 0x6C, 0xD8, 0xAB, 0x4D]   # Round Constants
# Key Expansion Operation

def _xtime(a):
    a <<= 1
    if a & 0x100:
        a ^= 0x11B
    return a & 0xFF


def _expand_key(key):
    nk = len(key) // 4   # Key Size / 32
    nr = nk + 6          # num of rounds
    words = [list(key[4 * i:4 * i + 4]) for i in range(nk)]

    for i in range(nk, 4 * (nr + 1)):
        temp = list(words[i - 1])

        if i % nk == 0:
            temp = temp[1:] + temp[:1]
            temp = [SBOX[b] for b in temp]
            temp[0] ^= RCON[i // nk - 1]
        elif nk > 6 and i % nk == 4:
            temp = [SBOX[b] for b in temp]

        words.append([words[i - nk][j] ^ temp[j] for j in range(4)])

    return words, nr


def _add_round_key(state, round_key):
    for i in range(16):
        state[i] ^= round_key[i]


def _sub_bytes(state):
    for i in range(16):
        state[i] = SBOX[state[i]]


def _shift_rows(state):
    for row in range(1, 4):
        values = [state[row + 4 * col] for col in range(4)]
        values = values[row:] + values[:row]
        for col in range(4):
            state[row + 4 * col] = values[col]


def _mix_columns(state):
    for col in range(4):
        i = 4 * col
        a0, a1, a2, a3 = state[i], state[i + 1], state[i + 2], state[i + 3]
        state[i] = _xtime(a0) ^ (_xtime(a1) ^ a1) ^ a2 ^ a3
        state[i + 1] = a0 ^ _xtime(a1) ^ (_xtime(a2) ^ a2) ^ a3
        state[i + 2] = a0 ^ a1 ^ _xtime(a2) ^ (_xtime(a3) ^ a3)
        state[i + 3] = (_xtime(a0) ^ a0) ^ a1 ^ a2 ^ _xtime(a3)
        
class AES256:

    def __init__(self, key):
        if len(key) != 32:
            raise ValueError("AES-256 needs a 32-byte key")
        self._words, self._rounds = _expand_key(key)

    def _round_key(self, round_index):
        words = self._words[4 * round_index:4 * round_index + 4]
        return [byte for word in words for byte in word]

    def encrypt_block(self, block):
        state = list(block)
        _add_round_key(state, self._round_key(0))

        for round_index in range(1, self._rounds):
            _sub_bytes(state)
            _shift_rows(state)
            _mix_columns(state)
            _add_round_key(state, self._round_key(round_index))

        _sub_bytes(state)
        _shift_rows(state)
        _add_round_key(state, self._round_key(self._rounds))

        return bytes(state)
    
class InvalidTag(Exception):
    """Raised when the GCM authentication tag does not match."""


_R = 0xE1 << 120


def _gf_mult(x, y):
    """Multiplication in GF(2^128), the field GHASH works in."""
    result = 0
    v = y
    for i in range(128):
        if (x >> (127 - i)) & 1:
            result ^= v
        if v & 1:
            v = (v >> 1) ^ _R
        else:
            v >>= 1
    return result


def _ghash(h, aad, ciphertext):
    """GHASH(H, A, C): the value that becomes the authentication tag."""
    y = 0

    for data in (aad, ciphertext):
        padded = data + b"\x00" * ((16 - len(data) % 16) % 16)
        for i in range(0, len(padded), 16):
            block = int.from_bytes(padded[i:i + 16], "big")
            y = _gf_mult(y ^ block, h)

    lengths = (len(aad) * 8).to_bytes(8, "big") + (len(ciphertext) * 8).to_bytes(8, "big")
    y = _gf_mult(y ^ int.from_bytes(lengths, "big"), h)

    return y


def _counter_block(j0, counter):
    value = (int.from_bytes(j0, "big") & ~0xFFFFFFFF) | (counter & 0xFFFFFFFF)
    return value.to_bytes(16, "big")


def _ctr(cipher, j0, data):
    """GCM's counter mode: 2, 3, 4, ... after J0."""
    output = bytearray()
    counter = 2
    for i in range(0, len(data), 16):
        block = data[i:i + 16]
        keystream = cipher.encrypt_block(_counter_block(j0, counter))
        output.extend(b ^ k for b, k in zip(block, keystream))
        counter += 1
    return bytes(output)


def encrypt(key, nonce, plaintext, aad=b""):
    """Return ciphertext || tag, the same shape the cryptography library returns."""
    if len(nonce) != 12:
        raise ValueError("GCM nonce must be 12 bytes")

    cipher = AES256(key)
    h = int.from_bytes(cipher.encrypt_block(b"\x00" * 16), "big")  # \[H = AES_K(0^{128})]
    j0 = nonce + b"\x00\x00\x00\x01"  # nonce = 12 byte , + 4 byte to be 16 byte

    ciphertext = _ctr(cipher, j0, plaintext)

    s = _ghash(h, aad, ciphertext)  # GHASH
    tag_mask = int.from_bytes(cipher.encrypt_block(j0), "big")
    tag = (s ^ tag_mask).to_bytes(16, "big")  # [Tag = GHASH XOR AES_K(J0)]


    return ciphertext + tag


def decrypt(key, nonce, data, aad=b""):
    """Check the tag, then return the plaintext. Raises InvalidTag on any change."""
    if len(nonce) != 12:
        raise ValueError("GCM nonce must be 12 bytes")
    if len(data) < 16:  # Authentication Tag = 16 .. if = 16 this is an empty note and that's not be an error .
        raise InvalidTag("ciphertext is too short")

    ciphertext = data[:-16] # data is all bytes except final 16 bytes
    tag = data[-16:] # tag is final 16 bytes

    cipher = AES256(key)  # Same steps in Encrypt to confirm this data (h,j0,s) to confirm that tag is correct
    h = int.from_bytes(cipher.encrypt_block(b"\x00" * 16), "big")
    j0 = nonce + b"\x00\x00\x00\x01"

    s = _ghash(h, aad, ciphertext) 
    tag_mask = int.from_bytes(cipher.encrypt_block(j0), "big")
    expected = (s ^ tag_mask).to_bytes(16, "big")

    if expected != tag:
        raise InvalidTag("authentication tag mismatch")

    return _ctr(cipher, j0, ciphertext)