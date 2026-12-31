# CipherLab

CipherLab is an educational Python project for studying symmetric encryption,
public-key encryption, and key encapsulation.

**Do not use this project to protect real data.** These designs and Python
implementations are unaudited, and Python does not provide constant-time
execution guarantees for these operations. Use maintained, vetted
cryptographic libraries and standardized protocols in production.

## What is included

| Module | Purpose |
| --- | --- |
| `cipherlab.custom` | [Loom-256](docs/loom-256.md), a custom 256-bit SPN/ARX block cipher with a CTR–HMAC envelope |
| `cipherlab.chacha` | ChaCha20, Poly1305, and their AEAD composition from RFC 8439 |
| `cipherlab.lattice` | A from-scratch module-LWE KEM following the ML-KEM-768 design in FIPS 203: NTT arithmetic, compressed CPA encryption, and an implicit-rejection Fujisaki–Okamoto transform |
| `cipherlab.x25519` | X25519 key agreement from RFC 7748 |
| `cipherlab.rsa` | RSA-OAEP with SHA-256, MGF1, and Miller–Rabin prime generation |
| `cipherlab.hybrid` | X25519 + lattice KEM + HKDF-SHA-256 + ChaCha20-Poly1305 for single-message encryption |

Loom-256 and the hybrid message format are project-specific. The lattice
implementation follows a standard design rather than inventing a competing
lattice primitive. Matching test vectors is not certification.

## Run locally

With Python 3.10 or newer:

```sh
python -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[test]'
python -m pytest
python -m cipherlab.report --samples 256 --repeats 5
```

The report prints Loom-256 bit-change averages for plaintext and key bit
flips, sample monobit, runs, and byte-frequency chi-square statistics, and
basic operation timings. These figures are descriptive; they do not establish
security. The test suite includes RFC 8439, RFC 7748, RFC 5869, and NIST ACVP
ML-KEM-768 key-generation vectors, as well as functional and
authentication checks.

## Hybrid API example

```python
from cipherlab import hybrid

public, private = hybrid.generate_keypair()
metadata = b"example context"
sealed = hybrid.encrypt(public, b"educational message", aad=metadata)
assert hybrid.decrypt(private, sealed, aad=metadata) == b"educational message"
```

The versioned envelope contains an ephemeral X25519 public key, a lattice KEM
ciphertext, an AEAD nonce, and the authenticated ciphertext. Both shared
secrets feed HKDF, which binds the header to the message key. This is not TLS,
does not authenticate the sender, and does not manage key distribution or
prevent replay. The recipient public key must come from a trusted source.

## What to use outside this lab

Use AES-GCM or ChaCha20-Poly1305 from a maintained library for authenticated
encryption, with a unique nonce per key. For network security, prefer an
established TLS 1.3 implementation; if post-quantum migration is a requirement,
use its standardized hybrid key exchange where supported. AI-assisted attacks
do not make custom ciphers a safer alternative: protecting keys, managing
nonces, and patching implementations remain essential.
