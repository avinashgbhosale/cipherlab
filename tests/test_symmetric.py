import pytest

from cipherlab import chacha, custom


def test_rfc8439_chacha20_block():
    assert chacha.chacha20_block(bytes(range(32)), 1, bytes.fromhex("000000090000004a00000000")) == bytes.fromhex(
        "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e"
        "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e"
    )


def test_rfc8439_poly1305():
    key = bytes.fromhex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b")
    assert chacha.poly1305(key, b"Cryptographic Forum Research Group") == bytes.fromhex(
        "a8061dc1305136c6c22b8baf0c0127a9"
    )


def test_rfc8439_aead():
    key = bytes(range(0x80, 0xA0))
    nonce = bytes.fromhex("070000004041424344454647")
    aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
    plaintext = (
        b"Ladies and Gentlemen of the class of '99: If I could offer you only one "
        b"tip for the future, sunscreen would be it."
    )
    sealed = bytes.fromhex(
        "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
        "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
        "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
        "3ff4def08e4b7a9de576d26586cec64b61161ae10b594f09e26a7e902ecbd0600691"
    )
    assert chacha.encrypt(key, nonce, plaintext, aad) == sealed
    assert chacha.decrypt(key, nonce, sealed, aad) == plaintext
    with pytest.raises(ValueError, match="authentication failed"):
        chacha.decrypt(key, nonce, sealed, aad + b"!")


@pytest.mark.parametrize("block", [bytes(32), bytes(range(32)), bytes([255]) * 32])
def test_loom_block_roundtrip(block):
    cipher = custom.Loom256(bytes(range(32)))
    assert cipher.decrypt_block(cipher.encrypt_block(block)) == block


@pytest.mark.parametrize("message", [b"", bytes(range(100))])
def test_loom_authenticated_envelope(message):
    key = bytes(range(32))
    sealed = custom.encrypt(key, message, b"metadata")
    assert custom.decrypt(key, sealed, b"metadata") == message
    assert sealed[:custom.NONCE_SIZE] != custom.encrypt(key, message)[:custom.NONCE_SIZE]
    with pytest.raises(ValueError, match="authentication failed"):
        custom.decrypt(key, sealed[:-1] + bytes([sealed[-1] ^ 1]), b"metadata")
    with pytest.raises(ValueError, match="authentication failed"):
        custom.decrypt(key, sealed, b"changed metadata")
