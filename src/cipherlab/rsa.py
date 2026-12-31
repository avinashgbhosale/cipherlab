"""Educational RSA-OAEP using SHA-256 and MGF1 (RFC 8017)."""

from dataclasses import dataclass
import hashlib
import hmac
import math
import secrets

_HLEN = hashlib.sha256().digest_size
_SMALL_PRIMES = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47)
_E = 65537


@dataclass(frozen=True)
class PublicKey:
    n: int
    e: int = _E


@dataclass(frozen=True)
class PrivateKey:
    public: PublicKey
    d: int


def _probable_prime(n):
    if n < 2:
        return False
    for prime in _SMALL_PRIMES:
        if n % prime == 0:
            return n == prime
    d = n - 1
    s = 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(64):
        value = pow(secrets.randbelow(n - 3) + 2, d, n)
        if value in (1, n - 1):
            continue
        for _ in range(s - 1):
            value = value * value % n
            if value == n - 1:
                break
        else:
            return False
    return True


def _prime(bits):
    top = 3 << (bits - 2)
    while True:
        candidate = secrets.randbits(bits) | top | 1
        if math.gcd(candidate - 1, _E) == 1 and _probable_prime(candidate):
            return candidate


def generate_keypair(bits: int = 2048) -> tuple[PublicKey, PrivateKey]:
    if bits < 2048:
        raise ValueError("expected an RSA modulus of at least 2048 bits")
    p = _prime(bits // 2)
    q = _prime(bits - bits // 2)
    while p == q:
        q = _prime(bits - bits // 2)
    public = PublicKey(p * q)
    return public, PrivateKey(public, pow(_E, -1, math.lcm(p - 1, q - 1)))


def _mgf1(seed, length):
    return b"".join(
        hashlib.sha256(seed + counter.to_bytes(4, "big")).digest()
        for counter in range((length + _HLEN - 1) // _HLEN)
    )[:length]


def _xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def encrypt(public: PublicKey, message: bytes, label: bytes = b"") -> bytes:
    size = (public.n.bit_length() + 7) // 8
    padding = size - len(message) - 2 * _HLEN - 2
    if padding < 0:
        raise ValueError("message too long for RSA-OAEP")
    data = hashlib.sha256(label).digest() + bytes(padding) + b"\x01" + message
    seed = secrets.token_bytes(_HLEN)
    masked_data = _xor(data, _mgf1(seed, len(data)))
    encoded = b"\x00" + _xor(seed, _mgf1(masked_data, _HLEN)) + masked_data
    return pow(int.from_bytes(encoded, "big"), public.e, public.n).to_bytes(size, "big")


def decrypt(private: PrivateKey, ciphertext: bytes, label: bytes = b"") -> bytes:
    n, e = private.public.n, private.public.e
    size = (n.bit_length() + 7) // 8
    number = int.from_bytes(ciphertext, "big")
    if size < 2 * _HLEN + 2 or len(ciphertext) != size or number >= n:
        raise ValueError("RSA-OAEP decryption failed")

    while True:
        blinder = secrets.randbelow(n - 2) + 2
        if math.gcd(blinder, n) == 1:
            break
    blinded = number * pow(blinder, e, n) % n
    decoded = pow(blinded, private.d, n) * pow(blinder, -1, n) % n
    encoded = decoded.to_bytes(size, "big")
    masked_data = encoded[1 + _HLEN:]
    seed = _xor(encoded[1:1 + _HLEN], _mgf1(masked_data, _HLEN))
    data = _xor(masked_data, _mgf1(seed, len(masked_data)))
    body = data[_HLEN:]
    delimiter = 0
    found = 0
    invalid_padding = 0
    for index, byte in enumerate(body):
        first_nonzero = int(byte != 0) & (1 ^ found)
        delimiter = index if first_nonzero else delimiter
        invalid_padding |= first_nonzero & int(byte != 1)
        found |= first_nonzero
    valid_label = hmac.compare_digest(data[:_HLEN], hashlib.sha256(label).digest())
    if (encoded[0] != 0) | (not valid_label) | (not found) | invalid_padding:
        raise ValueError("RSA-OAEP decryption failed")
    return body[delimiter + 1:]
