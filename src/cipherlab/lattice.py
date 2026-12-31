"""Educational module-LWE KEM following the FIPS 203 ML-KEM-768 design."""

import hashlib
import hmac
import secrets

_N, _Q, _K = 256, 3329, 3
_DU, _DV = 10, 4
_POLY_BYTES = _N * 12 // 8
_VECTOR_BYTES = _K * _POLY_BYTES
PUBLIC_KEY_SIZE = _VECTOR_BYTES + 32
PRIVATE_KEY_SIZE = _VECTOR_BYTES + PUBLIC_KEY_SIZE + 64
CIPHERTEXT_SIZE = (_K * _DU + _DV) * _N // 8
_SHA3_256 = lambda data: hashlib.sha3_256(data).digest()
_SHA3_512 = lambda data: hashlib.sha3_512(data).digest()


def _reverse7(index):
    return int(f"{index:07b}"[::-1], 2)


_ZETAS = tuple(pow(17, _reverse7(i), _Q) for i in range(128))
_GAMMAS = tuple(pow(17, 2 * _reverse7(i) + 1, _Q) for i in range(128))
_INV_128 = pow(128, -1, _Q)


def _ntt(poly):
    out = list(poly)
    k = 1
    length = 128
    while length >= 2:
        for start in range(0, _N, 2 * length):
            zeta = _ZETAS[k]
            k += 1
            for j in range(start, start + length):
                term = zeta * out[j + length]
                out[j + length] = (out[j] - term) % _Q
                out[j] = (out[j] + term) % _Q
        length //= 2
    return out


def _inverse_ntt(poly):
    out = list(poly)
    k = 127
    length = 2
    while length <= 128:
        for start in range(0, _N, 2 * length):
            zeta = _ZETAS[k]
            k -= 1
            for j in range(start, start + length):
                a, b = out[j], out[j + length]
                out[j] = (a + b) % _Q
                out[j + length] = (zeta * (b - a)) % _Q
        length *= 2
    return [(coefficient * _INV_128) % _Q for coefficient in out]


def _multiply_ntt(left, right):
    out = []
    for i, gamma in enumerate(_GAMMAS):
        a, b = left[2 * i:2 * i + 2]
        c, d = right[2 * i:2 * i + 2]
        out.extend(((a * c + b * d * gamma) % _Q, (a * d + b * c) % _Q))
    return out


def _dot(left, right):
    products = [_multiply_ntt(a, b) for a, b in zip(left, right)]
    return [sum(column) % _Q for column in zip(*products)]


def _add(a, b):
    return [(x + y) % _Q for x, y in zip(a, b)]


def _pack(poly, bits):
    value = sum(coefficient << (i * bits) for i, coefficient in enumerate(poly))
    return value.to_bytes(_N * bits // 8, "little")


def _unpack(encoded, bits):
    value = int.from_bytes(encoded, "little")
    mask = (1 << bits) - 1
    return [(value >> (i * bits)) & mask for i in range(_N)]


def _encode_vector(vector):
    return b"".join(_pack(poly, 12) for poly in vector)


def _decode_vector(data):
    vector = [_unpack(data[i:i + _POLY_BYTES], 12) for i in range(0, _VECTOR_BYTES, _POLY_BYTES)]
    if any(coefficient >= _Q for poly in vector for coefficient in poly):
        raise ValueError("noncanonical polynomial encoding")
    return vector


def _compress(poly, bits):
    scale = 1 << bits
    return [((x * scale + _Q // 2) // _Q) % scale for x in poly]


def _decompress(poly, bits):
    return [(x * _Q + (1 << (bits - 1))) >> bits for x in poly]


def _sample_ntt(seed):
    xof = hashlib.shake_128(seed)
    out = []
    consumed = 0
    end = 3 * _N
    while True:
        stream = xof.digest(end)
        for offset in range(consumed, end, 3):
            a, b, c = stream[offset:offset + 3]
            for value in (a | ((b & 15) << 8), (b >> 4) | (c << 4)):
                if value < _Q:
                    out.append(value)
                    if len(out) == _N:
                        return out
        consumed, end = end, end * 2


def _matrix(seed):
    return [[_sample_ntt(seed + bytes((column, row))) for column in range(_K)] for row in range(_K)]


def _noise(seed, nonce):
    sampled = hashlib.shake_256(seed + bytes([nonce])).digest(_N // 2)
    return [
        ((nibble & 3).bit_count() - (nibble >> 2).bit_count()) % _Q
        for byte in sampled for nibble in (byte & 15, byte >> 4)
    ]


def _pke_keygen(seed):
    expanded = _SHA3_512(seed + bytes([_K]))
    rho, sigma = expanded[:32], expanded[32:]
    matrix = _matrix(rho)
    secret = [_ntt(_noise(sigma, i)) for i in range(_K)]
    error = [_ntt(_noise(sigma, i + _K)) for i in range(_K)]
    public = [_add(_dot(row, secret), noise) for row, noise in zip(matrix, error)]
    return _encode_vector(public) + rho, _encode_vector(secret)


def _pke_encrypt(public_key, message, coins):
    public = _decode_vector(public_key[:_VECTOR_BYTES])
    matrix = _matrix(public_key[_VECTOR_BYTES:])
    ephemeral = [_ntt(_noise(coins, i)) for i in range(_K)]
    error = [_noise(coins, i + _K) for i in range(_K)]
    u = [_add(_inverse_ntt(_dot(col, ephemeral)), noise) for col, noise in zip(zip(*matrix), error)]
    msg_poly = _decompress(_unpack(message, 1), 1)
    v = _add(_add(_inverse_ntt(_dot(public, ephemeral)), _noise(coins, 2 * _K)), msg_poly)
    return b"".join(_pack(_compress(poly, _DU), _DU) for poly in u) + _pack(_compress(v, _DV), _DV)


def _pke_decrypt(secret_key, ciphertext):
    secret = _decode_vector(secret_key)
    poly_bytes = _N * _DU // 8
    u = [
        _ntt(_decompress(_unpack(ciphertext[i * poly_bytes:(i + 1) * poly_bytes], _DU), _DU))
        for i in range(_K)
    ]
    v = _decompress(_unpack(ciphertext[_K * poly_bytes:], _DV), _DV)
    product = _inverse_ntt(_dot(secret, u))
    return _pack(_compress([(x - y) % _Q for x, y in zip(v, product)], 1), 1)


def _keygen(d, z):
    public, secret = _pke_keygen(d)
    return public, secret + public + _SHA3_256(public) + z


def generate_keypair() -> tuple[bytes, bytes]:
    """Return (encapsulation key, decapsulation key)."""
    return _keygen(secrets.token_bytes(32), secrets.token_bytes(32))


def _encapsulate(public_key, message):
    material = _SHA3_512(message + _SHA3_256(public_key))
    return _pke_encrypt(public_key, message, material[32:]), material[:32]


def encapsulate(public_key: bytes) -> tuple[bytes, bytes]:
    """Return (ciphertext, shared secret)."""
    if len(public_key) != PUBLIC_KEY_SIZE:
        raise ValueError("invalid encapsulation key length")
    return _encapsulate(public_key, secrets.token_bytes(32))


def decapsulate(private_key: bytes, ciphertext: bytes) -> bytes:
    if len(private_key) != PRIVATE_KEY_SIZE or len(ciphertext) != CIPHERTEXT_SIZE:
        raise ValueError("invalid decapsulation key or ciphertext length")
    secret = private_key[:_VECTOR_BYTES]
    public = private_key[_VECTOR_BYTES:-64]
    digest, rejection_seed = private_key[-64:-32], private_key[-32:]
    if not hmac.compare_digest(digest, _SHA3_256(public)):
        raise ValueError("invalid decapsulation key hash")
    message = _pke_decrypt(secret, ciphertext)
    material = _SHA3_512(message + digest)
    expected = _pke_encrypt(public, message, material[32:])
    fallback = hashlib.shake_256(rejection_seed + ciphertext).digest(32)
    mask = -int(hmac.compare_digest(ciphertext, expected))
    return bytes((real & mask) | (reject & ~mask) for real, reject in zip(material[:32], fallback))
