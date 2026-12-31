"""Educational single-message envelope using X25519 and the lattice KEM."""

from dataclasses import dataclass
import hashlib
import hmac
import secrets

from . import chacha, lattice, x25519

_MAGIC = b"CLH1"
_HEADER_SIZE = len(_MAGIC) + 32 + lattice.CIPHERTEXT_SIZE + 12


@dataclass(frozen=True)
class PublicKey:
    x25519_key: bytes
    lattice_key: bytes


@dataclass(frozen=True)
class PrivateKey:
    x25519_key: bytes
    lattice_key: bytes


def hkdf_sha256(ikm: bytes, length: int, *, salt: bytes = b"", info: bytes = b"") -> bytes:
    """HKDF extract and expand (RFC 5869)."""
    size = hashlib.sha256().digest_size
    if not 0 <= length <= 255 * size:
        raise ValueError("invalid HKDF output length")
    key = hmac.digest(salt or bytes(size), ikm, "sha256")
    previous = b""
    output = bytearray()
    for index in range(1, (length + size - 1) // size + 1):
        previous = hmac.digest(key, previous + info + bytes([index]), "sha256")
        output.extend(previous)
    return bytes(output[:length])


def generate_keypair() -> tuple[PublicKey, PrivateKey]:
    x_public, x_private = x25519.generate_keypair()
    pq_public, pq_private = lattice.generate_keypair()
    return PublicKey(x_public, pq_public), PrivateKey(x_private, pq_private)


def _session_key(classical, post_quantum, header):
    info = b"CipherLab/X25519+Lattice/ChaCha20-Poly1305/v1" + hashlib.sha256(header).digest()
    return hkdf_sha256(classical + post_quantum, 32, info=info)


def encrypt(public: PublicKey, plaintext: bytes, aad: bytes = b"") -> bytes:
    ephemeral, ephemeral_private = x25519.generate_keypair()
    classical = x25519.exchange(ephemeral_private, public.x25519_key)
    kem_ciphertext, post_quantum = lattice.encapsulate(public.lattice_key)
    nonce = secrets.token_bytes(12)
    header = _MAGIC + ephemeral + kem_ciphertext + nonce
    key = _session_key(classical, post_quantum, header)
    return header + chacha.encrypt(key, nonce, plaintext, header + aad)


def decrypt(private: PrivateKey, sealed: bytes, aad: bytes = b"") -> bytes:
    if len(sealed) < _HEADER_SIZE + 16 or not sealed.startswith(_MAGIC):
        raise ValueError("invalid hybrid envelope")
    header = sealed[:_HEADER_SIZE]
    offset = len(_MAGIC) + 32
    ephemeral, kem_ciphertext, nonce = header[len(_MAGIC):offset], header[offset:-12], header[-12:]
    try:
        classical = x25519.exchange(private.x25519_key, ephemeral)
        post_quantum = lattice.decapsulate(private.lattice_key, kem_ciphertext)
        key = _session_key(classical, post_quantum, header)
        return chacha.decrypt(key, nonce, sealed[_HEADER_SIZE:], header + aad)
    except ValueError:
        raise ValueError("invalid hybrid envelope") from None
