"""RFC 7748 X25519 Montgomery ladder, for education only."""

import hmac
import secrets

_P = (1 << 255) - 19
_BASE_POINT = b"\x09" + bytes(31)


def _swap(bit, a, b):
    delta = -bit & (a ^ b)
    return a ^ delta, b ^ delta


def x25519(scalar: bytes, u_coordinate: bytes) -> bytes:
    if len(scalar) != 32 or len(u_coordinate) != 32:
        raise ValueError("expected a 32-byte scalar and coordinate")
    k = int.from_bytes(scalar, "little")
    k = (k & ((1 << 254) - 8)) | (1 << 254)
    u = (int.from_bytes(u_coordinate, "little") & ((1 << 255) - 1)) % _P
    x2, z2, x3, z3, swap = 1, 0, u, 1, 0
    for i in range(254, -1, -1):
        bit = (k >> i) & 1
        x2, x3 = _swap(swap ^ bit, x2, x3)
        z2, z3 = _swap(swap ^ bit, z2, z3)
        swap = bit
        a, b = (x2 + z2) % _P, (x2 - z2) % _P
        aa, bb = a * a % _P, b * b % _P
        e = (aa - bb) % _P
        da, cb = (x3 - z3) * a % _P, (x3 + z3) * b % _P
        x3 = pow(da + cb, 2, _P)
        z3 = u * pow(da - cb, 2, _P) % _P
        x2 = aa * bb % _P
        z2 = e * (aa + 121665 * e) % _P
    x2, _ = _swap(swap, x2, x3)
    z2, _ = _swap(swap, z2, z3)
    return (x2 * pow(z2, _P - 2, _P) % _P).to_bytes(32, "little")


def public_key(private_key: bytes) -> bytes:
    return x25519(private_key, _BASE_POINT)


def generate_keypair() -> tuple[bytes, bytes]:
    private_key = secrets.token_bytes(32)
    return public_key(private_key), private_key


def exchange(private_key: bytes, peer_public_key: bytes) -> bytes:
    shared = x25519(private_key, peer_public_key)
    if hmac.compare_digest(shared, bytes(32)):
        raise ValueError("X25519 produced an all-zero shared secret")
    return shared
