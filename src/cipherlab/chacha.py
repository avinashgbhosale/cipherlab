"""ChaCha20-Poly1305 AEAD as specified in RFC 8439."""

import hmac
import struct

_MASK = (1 << 32) - 1
_MAX_COUNTER = _MASK
_P = (1 << 130) - 5
_CONSTANT = struct.unpack("<4I", b"expand 32-byte k")


def _rotate(value, bits):
    return ((value << bits) | (value >> (32 - bits))) & _MASK


def _quarter(state, a, b, c, d):
    state[a] = (state[a] + state[b]) & _MASK
    state[d] = _rotate(state[d] ^ state[a], 16)
    state[c] = (state[c] + state[d]) & _MASK
    state[b] = _rotate(state[b] ^ state[c], 12)
    state[a] = (state[a] + state[b]) & _MASK
    state[d] = _rotate(state[d] ^ state[a], 8)
    state[c] = (state[c] + state[d]) & _MASK
    state[b] = _rotate(state[b] ^ state[c], 7)


def chacha20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    if len(key) != 32 or len(nonce) != 12 or not 0 <= counter <= _MAX_COUNTER:
        raise ValueError("expected a 32-byte key, uint32 counter, and 12-byte nonce")
    initial = (*_CONSTANT, *struct.unpack("<8I", key), counter, *struct.unpack("<3I", nonce))
    state = list(initial)
    for _ in range(10):
        for indices in (
            (0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),
            (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14),
        ):
            _quarter(state, *indices)
    return struct.pack("<16I", *((x + y) & _MASK for x, y in zip(state, initial)))


def poly1305(key: bytes, data: bytes) -> bytes:
    if len(key) != 32:
        raise ValueError("expected a 32-byte one-time Poly1305 key")
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:], "little")
    acc = 0
    for offset in range(0, len(data), 16):
        block = int.from_bytes(data[offset:offset + 16] + b"\x01", "little")
        acc = (acc + block) * r % _P
    return ((acc + s) % (1 << 128)).to_bytes(16, "little")


def _xor_stream(key, nonce, data):
    if len(data) > _MAX_COUNTER * 64:
        raise ValueError("message exceeds ChaCha20 counter space")
    result = bytearray()
    for offset in range(0, len(data), 64):
        stream = chacha20_block(key, offset // 64 + 1, nonce)
        result.extend(x ^ y for x, y in zip(data[offset:offset + 64], stream))
    return bytes(result)


def _mac_input(aad, ciphertext):
    return (
        aad + bytes(-len(aad) % 16) + ciphertext + bytes(-len(ciphertext) % 16)
        + struct.pack("<QQ", len(aad), len(ciphertext))
    )


def encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    """Return ciphertext followed by its tag; never reuse a nonce with a key."""
    one_time_key = chacha20_block(key, 0, nonce)[:32]
    ciphertext = _xor_stream(key, nonce, plaintext)
    return ciphertext + poly1305(one_time_key, _mac_input(aad, ciphertext))


def decrypt(key: bytes, nonce: bytes, sealed: bytes, aad: bytes = b"") -> bytes:
    one_time_key = chacha20_block(key, 0, nonce)[:32]
    if len(sealed) < 16 or len(sealed) - 16 > _MAX_COUNTER * 64:
        raise ValueError("invalid ciphertext length")
    ciphertext, tag = sealed[:-16], sealed[-16:]
    expected = poly1305(one_time_key, _mac_input(aad, ciphertext))
    if not hmac.compare_digest(tag, expected):
        raise ValueError("authentication failed")
    return _xor_stream(key, nonce, ciphertext)
