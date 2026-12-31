"""Run descriptive measurements for Loom-256 and basic timing examples."""

import argparse
from collections import Counter
import hashlib
import secrets
import statistics
import time

from . import chacha, custom, lattice


def _flip(data, index):
    byte, bit = divmod(index, 8)
    return data[:byte] + bytes([data[byte] ^ (1 << bit)]) + data[byte + 1:]


def _distance(left, right):
    return sum((a ^ b).bit_count() for a, b in zip(left, right))


def _avalanche(key, block):
    cipher = custom.Loom256(key)
    baseline = cipher.encrypt_block(block)
    plaintext_flips = [_distance(baseline, cipher.encrypt_block(_flip(block, i))) for i in range(256)]
    key_flips = [_distance(baseline, custom.Loom256(_flip(key, i)).encrypt_block(block)) for i in range(256)]
    return statistics.mean(plaintext_flips), statistics.mean(key_flips)


def _descriptive_stats(data):
    bits = len(data) * 8
    ones = sum(byte.bit_count() for byte in data)
    previous, runs = None, 0
    for byte in data:
        for shift in range(7, -1, -1):
            bit = (byte >> shift) & 1
            runs += bit != previous
            previous = bit
    counts = Counter(data)
    expected = len(data) / 256
    chi_squared = sum((counts[byte] - expected) ** 2 / expected for byte in range(256))
    return ones / bits, runs, chi_squared


def _milliseconds(operation, repeats):
    start = time.perf_counter()
    for _ in range(repeats):
        operation()
    return (time.perf_counter() - start) * 1000 / repeats


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--samples", type=int, default=256, help="number of ciphertext blocks (minimum 40)")
    parser.add_argument("--repeats", type=int, default=5, help="number of timing iterations")
    args = parser.parse_args(argv)
    if args.samples < 40 or args.repeats < 1:
        parser.error("--samples must be at least 40 and --repeats must be positive")

    key, block = bytes(range(32)), bytes(32)
    plaintext, key_bits = _avalanche(key, block)
    print("Loom-256 observations (educational only; not evidence of security)")
    print(f"Mean output bits flipped per plaintext-bit flip: {plaintext:.2f}/256")
    print(f"Mean output bits flipped per key-bit flip:       {key_bits:.2f}/256")
    cipher = custom.Loom256(key)
    sample = b"".join(
        cipher.encrypt_block(hashlib.sha256(i.to_bytes(8, "big")).digest())
        for i in range(args.samples)
    )
    ratio, runs, chi_squared = _descriptive_stats(sample)
    print(f"Monobit (fraction of ones): {ratio:.5f}; runs: {runs}/{len(sample) * 8}")
    print(f"Byte chi-square statistic: {chi_squared:.2f} (255 degrees of freedom)")

    public, private = lattice.generate_keypair()
    ciphertext, _ = lattice.encapsulate(public)
    print(f"Mean milliseconds over {args.repeats} iterations:")
    for label, operation in (
        ("Loom-256 CTR-HMAC, 1 KiB", lambda: custom.encrypt(key, bytes(1024))),
        ("ChaCha20-Poly1305, 1 KiB", lambda: chacha.encrypt(key, secrets.token_bytes(12), bytes(1024))),
        ("Lattice key generation", lattice.generate_keypair),
        ("Lattice encapsulation", lambda: lattice.encapsulate(public)),
        ("Lattice decapsulation", lambda: lattice.decapsulate(private, ciphertext)),
    ):
        print(f"  {label}: {_milliseconds(operation, args.repeats):.3f}")


if __name__ == "__main__":
    main()
