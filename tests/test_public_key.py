import hashlib

import pytest

from cipherlab import lattice, rsa, x25519


def test_rfc7748_alice_and_bob():
    alice_private = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    bob_private = bytes.fromhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
    alice_public = bytes.fromhex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
    bob_public = bytes.fromhex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
    expected = bytes.fromhex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")
    assert x25519.public_key(alice_private) == alice_public
    assert x25519.public_key(bob_private) == bob_public
    assert x25519.exchange(alice_private, bob_public) == expected
    assert x25519.exchange(bob_private, alice_public) == expected
    with pytest.raises(ValueError, match="all-zero"):
        x25519.exchange(alice_private, bytes(32))


def test_ml_kem_768_nist_acvp_keygen_case_26():
    d = bytes.fromhex("662F991D44C84D2580DD89393968EC2DDD33B905195C3596EC5293CD714F78CB")
    z = bytes.fromhex("C843F5583D31B7593C28859DA3A127764D124352B6A7CC5B87D74FFC22894E05")
    public, private = lattice._keygen(d, z)
    assert hashlib.sha256(public).hexdigest() == "1d36fae0368a910719b0a7f18524d0c4d4bad9f531a6b83d1b61ad2c37e1b165"
    assert hashlib.sha256(private).hexdigest() == "c9080ab64d442e821563837d4212f611ee0f7cdeca271e7f9623a4c7dd2c5a6a"


def test_lattice_encapsulation_and_implicit_rejection():
    public, private = lattice.generate_keypair()
    ciphertext, shared = lattice.encapsulate(public)
    assert (len(public), len(private), len(ciphertext), len(shared)) == (1184, 2400, 1088, 32)
    assert lattice.decapsulate(private, ciphertext) == shared
    corrupted = bytes([ciphertext[0] ^ 1]) + ciphertext[1:]
    assert lattice.decapsulate(private, corrupted) == hashlib.shake_256(private[-32:] + corrupted).digest(32)
    with pytest.raises(ValueError, match="length"):
        lattice.decapsulate(private, ciphertext[:-1])
    with pytest.raises(ValueError, match="noncanonical"):
        lattice.encapsulate(b"\xff\xff" + public[2:])
    with pytest.raises(ValueError, match="key hash"):
        lattice.decapsulate(private[:-64] + bytes(64), ciphertext)


def test_rsa_oaep_roundtrip_and_validation():
    public, private = rsa.generate_keypair()
    assert public.n.bit_length() == 2048
    message = bytes(190)
    encrypted = rsa.encrypt(public, message, b"example label")
    assert rsa.decrypt(private, encrypted, b"example label") == message
    with pytest.raises(ValueError, match="decryption failed"):
        rsa.decrypt(private, encrypted, b"wrong label")
    with pytest.raises(ValueError, match="decryption failed"):
        rsa.decrypt(private, encrypted[:-1], b"example label")
    with pytest.raises(ValueError, match="message too long"):
        rsa.encrypt(public, message + b"!")
