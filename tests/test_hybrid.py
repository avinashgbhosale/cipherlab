import pytest

from cipherlab import hybrid, lattice
from cipherlab.report import main


def test_rfc5869_hkdf_sha256():
    assert hybrid.hkdf_sha256(
        bytes.fromhex("0b" * 22), 42, salt=bytes(range(13)), info=bytes(range(240, 250)),
    ) == bytes.fromhex(
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
        "34007208d5b887185865"
    )


def test_hybrid_roundtrip_and_authentication():
    public, private = hybrid.generate_keypair()
    message, aad = b"test message", b"example metadata"
    sealed = hybrid.encrypt(public, message, aad)
    assert hybrid.decrypt(private, sealed, aad) == message
    with pytest.raises(ValueError, match="invalid hybrid envelope"):
        hybrid.decrypt(private, sealed, b"wrong metadata")
    _, wrong_key = hybrid.generate_keypair()
    with pytest.raises(ValueError, match="invalid hybrid envelope"):
        hybrid.decrypt(wrong_key, sealed, aad)
    for offset in (0, 5, 36, 36 + lattice.CIPHERTEXT_SIZE, len(sealed) - 1):
        corrupted = sealed[:offset] + bytes([sealed[offset] ^ 1]) + sealed[offset + 1:]
        with pytest.raises(ValueError, match="invalid hybrid envelope"):
            hybrid.decrypt(private, corrupted, aad)


def test_report_prints_observations_and_timings(capsys):
    main(["--samples", "40", "--repeats", "1"])
    output = capsys.readouterr().out
    assert "per plaintext-bit flip" in output
    assert "per key-bit flip" in output
    assert "Monobit" in output and "runs" in output
    assert "Byte chi-square" in output
    assert "Lattice decapsulation" in output
