"""Loom-256: an experimental 256-bit SPN/ARX cipher with CTR-HMAC."""

import hashlib
import hmac
import secrets

BLOCK_SIZE = 32
NONCE_SIZE = 24
TAG_SIZE = 32
_ROUNDS = 16
_MASK = (1 << 64) - 1
_SBOX = (0xC, 5, 6, 0xB, 9, 0, 0xA, 0xD, 3, 0xE, 0xF, 8, 4, 7, 1, 2)
_INVERSE = tuple(_SBOX.index(i) for i in range(16))
_RC = tuple(hashlib.sha256(b"Loom-256/round/" + bytes([i])).digest() for i in range(_ROUNDS))


def _xor(left, right):
    return bytes(x ^ y for x, y in zip(left, right))


def _substitute(state, table):
    return bytes(table[x >> 4] << 4 | table[x & 15] for x in state)


def _diffuse(state, inverse=False):
    result = bytearray(BLOCK_SIZE)
    for i, value in enumerate(state):
        j = ((i // 8) - (i % 8)) % 4 * 8 + i % 8 if inverse else (
            ((i // 8) + (i % 8)) % 4 * 8 + i % 8
        )
        result[j] = value
    return bytes(result)


def _rot(word, count):
    return ((word << count) | (word >> (64 - count))) & _MASK


def _mix(state, inverse=False):
    words = [int.from_bytes(state[i:i + 8], "little") for i in range(0, BLOCK_SIZE, 8)]
    steps = [(0, 1, 13), (2, 3, 29), (0, 3, 37), (2, 1, 53)]
    for a, b, shift in reversed(steps) if inverse else steps:
        if inverse:
            words[b] = _rot(words[b], 64 - shift) ^ words[a]
            words[a] = (words[a] - words[b]) & _MASK
        else:
            words[a] = (words[a] + words[b]) & _MASK
            words[b] = _rot(words[b] ^ words[a], shift)
    return b"".join(word.to_bytes(8, "little") for word in words)


class Loom256:
    def __init__(self, key: bytes):
        if len(key) != BLOCK_SIZE:
            raise ValueError("expected a 32-byte Loom-256 key")
        self._round_keys = tuple(hmac.digest(key, rc, "sha256") for rc in _RC)
        self._whitening_key = hmac.digest(key, b"Loom-256/whitening", "sha256")

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != BLOCK_SIZE:
            raise ValueError("expected a 32-byte block")
        state = block
        for key in self._round_keys:
            state = _mix(_diffuse(_substitute(_xor(state, key), _SBOX)))
        return _xor(state, self._whitening_key)

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != BLOCK_SIZE:
            raise ValueError("expected a 32-byte block")
        state = _xor(block, self._whitening_key)
        for key in reversed(self._round_keys):
            state = _xor(_substitute(_diffuse(_mix(state, inverse=True), inverse=True), _INVERSE), key)
        return state


def _keys(key):
    if len(key) != BLOCK_SIZE:
        raise ValueError("expected a 32-byte master key")
    return (hmac.digest(key, b"Loom-256/CTR", "sha256"), hmac.digest(key, b"Loom-256/MAC", "sha256"))


def _ctr(key, nonce, data):
    cipher = Loom256(key)
    result = bytearray()
    for start in range(0, len(data), BLOCK_SIZE):
        stream = cipher.encrypt_block(nonce + (start // BLOCK_SIZE).to_bytes(8, "big"))
        result.extend(x ^ y for x, y in zip(data[start:start + BLOCK_SIZE], stream))
    return bytes(result)


def _tag(key, nonce, ciphertext, aad):
    mac = hmac.new(key, b"Loom-256/CTR-HMAC/v1" + nonce, "sha256")
    mac.update(len(aad).to_bytes(8, "big"))
    mac.update(aad)
    mac.update(ciphertext)
    return mac.digest()


def encrypt(key: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    """Return a fresh nonce, ciphertext, and HMAC tag."""
    encryption_key, mac_key = _keys(key)
    nonce = secrets.token_bytes(NONCE_SIZE)
    ciphertext = _ctr(encryption_key, nonce, plaintext)
    return nonce + ciphertext + _tag(mac_key, nonce, ciphertext, aad)


def decrypt(key: bytes, sealed: bytes, aad: bytes = b"") -> bytes:
    encryption_key, mac_key = _keys(key)
    if len(sealed) < NONCE_SIZE + TAG_SIZE:
        raise ValueError("invalid ciphertext length")
    nonce, ciphertext, tag = sealed[:NONCE_SIZE], sealed[NONCE_SIZE:-TAG_SIZE], sealed[-TAG_SIZE:]
    if not hmac.compare_digest(tag, _tag(mac_key, nonce, ciphertext, aad)):
        raise ValueError("authentication failed")
    return _ctr(encryption_key, nonce, ciphertext)
