#!/usr/bin/env python3
"""Proven FRI soundness of the PQ proofs, in the Johnson regime (BCIKS20, as summarised by Haböck, ePrint 2022/1216).

Commit phase: (m + 1/2)^7 |D|^2 / (3 rho^(3/2) |F|).  Queries: (sqrt(rho) (1 + 1/(2m)))^q, less the grinding bits.
m >= 3 is free; the best m is taken. |D| is the evaluation domain (rows x blowup), |F| the extension field.
The usual count (2 bits a query at blowup 16, 1 at blowup 4, plus grinding) leaves out the commit term.
Hashes: the Merkle commitments and the transcript are Poseidon2 sponges whose digest is the capacity. A collision
breaks a commitment, so the proof holds to at most half the digest bits: 8 elements (width 16, 248 bits) give 124,
12 elements (width 24, 372 bits; the degree-8 build) give 186.
Run: python3 bench/soundness.py
"""
from math import log2, sqrt

P = 2130706433  # KoalaBear


def proven(log_d, rho, queries, pow_bits, field_bits):
    best = None
    for m in range(3, 65):
        commit = log2((m + 0.5) ** 7 / (3 * rho ** 1.5)) + 2 * log_d - field_bits
        query = queries * log2(sqrt(rho) * (1 + 1 / (2 * m))) - pow_bits
        bits = -log2(2 ** commit + 2 ** query)
        if best is None or bits > best[0]:
            best = (bits, m, commit, query)
    return best


rows = [
    ("transfer proof", 8, 16, 56),
    ("folding layer", 16, 4, 112),
    ("folding layer", 18, 8, 76),
    ("root layer", 16, 16, 56),
]
DIGEST = {4: 8, 5: 8, 8: 12}  # digest elements of each build
for degree in (4, 5, 8):
    field = degree * log2(P)
    digest_bits = DIGEST[degree] * log2(P)
    print(f"extension degree {degree} (|F| about 2^{field:.0f}); {DIGEST[degree]}-element digests "
          f"({digest_bits:.0f} bits): {digest_bits / 2:.0f} bits against collisions")
    for name, log_rows, blowup, q in rows:
        bits, m, c, qe = proven(log_rows + int(log2(blowup)), 1 / blowup, q, 16, field)
        usual = q * log2(blowup) / 2 + 16
        print(f"  {name:15} 2^{log_rows} rows, blowup {blowup:2}, {q:3} queries: usual count {usual:.0f} bits; "
              f"proven {bits:.0f} bits (m={m}: commit 2^{c:.0f}, queries 2^{qe:.0f}); "
              f"with the hash {min(bits, digest_bits / 2):.0f}")
