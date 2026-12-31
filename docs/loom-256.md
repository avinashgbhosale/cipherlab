# Loom-256 design

Loom-256 is an original educational construction, not a new security claim.
The name refers to its 256-bit key and block sizes, not to a measured
security level. Do not use it to protect real data.

## Block permutation

There are 16 rounds. Number rounds from 0 and bytes from 0. Let `K` be
the 32-byte block key. In round `i`:

1. Set the round constant to SHA-256 of ASCII `Loom-256/round/` followed
   by the single byte `i`. XOR the state with HMAC-SHA-256 keyed by `K`
   over this constant.
2. Substitute each nibble independently using the PRESENT S-box, with
   outputs in input order `c 5 6 b 9 0 a d 3 e f 8 4 7 1 2`.
3. View the state as four rows of eight bytes. Move the byte at row
   `r`, column `c` to row `(r + c) mod 4`, column `c`.
4. Interpret each row as a little-endian uint64. For each of the ordered
   triples `(0,1,13) (2,3,29) (0,3,37) (2,1,53)`, add word `b` to
   word `a` modulo 2^64, then XOR word `b` with word `a` and rotate
   word `b` left by the indicated number of bits.

After the last round, XOR the state with HMAC-SHA-256 keyed by `K` over
ASCII `Loom-256/whitening`. Inversion starts by removing that whitening
mask, then reverses the order of rounds and the operations within each round.

## CTR-HMAC envelope

HMAC-SHA-256 keyed by the master key derives independent keys using the
labels `Loom-256/CTR` and `Loom-256/MAC`. The encryption API samples a
fresh random 24-byte nonce; each CTR block is the nonce followed by a
big-endian uint64 counter starting at zero. It XORs the resulting
keystream with the message, then computes an HMAC over ASCII
`Loom-256/CTR-HMAC/v1`, the nonce, the big-endian uint64 associated-data
length, the associated data, and the ciphertext, concatenated in that
order. The wire format is `nonce || ciphertext || tag`. Decryption
checks the tag with `hmac.compare_digest` before releasing plaintext.

Python integers, the S-box lookup, and interpreter execution do not
provide constant-time guarantees. The measured bit-change averages and
sample statistics are demonstrations, not assurances about this design.
