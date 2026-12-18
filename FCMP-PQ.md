# FCMP-PQ: a regtest proof of concept of the #167 sketch

18 December 2026.

## In short

FCMP-PQ is a regtest proof of concept of the post-quantum sketch in
[research-lab #167](https://github.com/monero-project/research-lab/issues/167), running in a patched monerod.

- **Membership and spend:** one STARK per transaction proves a Poseidon2 Merkle path over every output, the balance,
  and the key image `H(kgi, leaf index)`.
- **Notes:** X-Wing (ML-KEM-768 + X25519), laid out as in Jamtis-383 wherever a KEM allows.
- **No chain bloat:** the transaction proofs in a block are folded into one recursive STARK, and the per-transaction
  proofs are then pruned.
- **Security:** STARKs only (no pairings, no trusted setup), 128 bits *proven* on every layer, not conjectured.
- **Status:** the full regtest test passes (migration, transfers, block proof accepted by monerod, pruning,
  rollback). Nothing is audited.

## The #167 sketch, part by part

The proof side follows the sketch closely. The key exchange and spend authorization do not: the PoC uses a KEM
(ML-KEM) where the sketch uses a NIKE (MIKE), and has no SPHINCS+ layer yet.

| #167 sketch | FCMP-PQ | same? |
|---|---|---|
| FRI zk-STARK with recursion, Poseidon on KoalaBear | Plonky3 FRI STARK and Plonky3-recursion, Poseidon2 on KoalaBear, degree-8 extension for challenges | yes |
| hash output 8 × 31 = 248 bits | 12 elements (372 bits) everywhere, so collisions are not the weak point at 128 bits | wider |
| output = hash commitment `C = H(S_ps ‖ a ‖ r)`, a leaf of the output tree | owner commitment `H(owner key, rho)` and amount commitment `H(AMOUNT; r, a)`, leaves of a Poseidon2 Merkle tree of all outputs | yes, in shape |
| key image `H(s_gi ‖ C)` | `H(kgi, leaf index)`, kgi = Jamtis generate-image key | close: binds the position, so two equal outputs stay spendable |
| membership: Merkle path inside the STARK | the same | yes |
| balance and 64-bit range inside the STARK | the same | yes |
| one proof per transaction, a couple hundred KB | one proof per transaction, 268 KB (1 in, 2 out; one canonical shape, 4 in, 16 out) | yes |
| spend authorization: SPHINCS+ signatures proven in the STARK, t-of-n multisig | knowledge of the spend key kps inside the STARK; no SPHINCS+, no multisig | **not yet** |
| key exchange: X448 + MIKE, one ephemeral pair for all outputs, 136 B a transaction | X-Wing (X25519 + ML-KEM-768), one ciphertext per recipient, 1,120 B | **differs** |
| no view tags; scan by recomputing `C`, about 5 ms a transaction | 3-byte view tags from the X25519 part; 64 µs to scan a transaction that is not yours | differs |
| encrypted payment ID (Twofish), addresses of 250-300 characters | Jamtis-383 layout: AES-128 address index, 1,787 characters (the ML-KEM key is 1,184 B) | differs |
| one recursive proof that trails the chain tip, folding each new block into the last | one proof per block (folded from its transaction proofs), then one proof per day of blocks | similar aim; a single running proof is the next step |

**Hash:** Poseidon2 on KoalaBear for everything inside the proofs (tree, commitments, key images, FRI and Merkle
commitments). Blake2b only for the wallet's own derivations outside the proofs, as in Jamtis.

## Where the wallet departs from Jamtis-383

The wallet ([pq-zk/script/src/jamtis.rs](pq-zk/script/src/jamtis.rs)) copies the
[Jamtis-383 gist](https://gist.github.com/tevador/8fc1e47ef9bce264a614fad71e335801) except the key exchange and what
follows from it. It was checked against the 17 December revision: the one gap, aborting when the X25519 secret is
zero (a small-order point), is fixed on sender and receiver, with a test.

The same as Jamtis-383:

- Key tiers Master, ViewAll, ViewReceived, FindReceived, AddrGen, with the same tree (kps, svb, sgp, kgi, svr, sfr,
  dfr, sga, sct).
- Blake2b with personalization, output length per use; kps and kgi are the same 48 bytes from H48.
- Mandatory change, 3-byte view tags, 8-byte encrypted amount, 16-byte address index under AES-128, no payment ID.
- Address header, 128-bit checksum and base58, with `xmrq` instead of `xmr1` so a Jamtis wallet refuses it.

Different, and why:

| Jamtis-383 | FCMP-PQ | why |
|---|---|---|
| M-383 Diffie-Hellman | X-Wing: X25519 + ML-KEM-768 | M-383 falls to a quantum computer. If another KEM or NIKE is picked, only this module changes |
| spend keys become Helios-383 points (`Ks = kgi G + Kps`) | address key `H(kps, kgi)`, key image `H(kgi, index)`, inside the STARK | points are what a quantum computer breaks |
| address tag in every enote | once per transaction | one KEM ciphertext has one recipient |
| view tag and j' mask bound to `input_context` | bound to the transaction's ciphertext | wallets see no key images in the output list; a copied note needs its own funded transaction, and equal outputs both stay spendable |
| unlinkable addresses, Janus protection | addresses of one wallet share keys and can be linked | a KEM key cannot be rerandomized; #167 has the same limit |

The X448 + MIKE pair from #167 would remove most of the size cost: it is non-interactive, so one 136-byte
ephemeral pair serves every output, and addresses drop to about 300 characters. MIKE (ePrint 2026/2377) has not been
tried here yet.

## Sizes and chain growth

With block proofs folded into one proof a day, FCMP-PQ grows the chain by about 17 GB a year, against 28 GB for
Monero today. Proofs travel in the mempool but are not kept.

Volume is today's mainnet held flat: 30,347 transactions a day, about 42 a block. A transaction is 1 in, 2 out.

| design | relayed per transaction | kept per transaction | chain growth a year | source |
|---|---|---|---|---|
| Monero today (CLSAG ring 16 + Bulletproofs+) | 1.5 KB | 1.5 KB | 28 GB | measured |
| FCMP++ and Carrot | being measured | being measured | being measured | stressnet release v0.19.0.0-beta.3.1, its own transaction-building test ([bench/fcmp-sizes.sh](bench/fcmp-sizes.sh)) |
| FCMP-PQ, proof kept in every transaction | 269 KB | 269 KB | 3.0 TB | measured |
| FCMP-PQ, one proof per block | 269 KB | 18.8 KB | 208 GB | computed from measured sizes |
| FCMP-PQ, one proof per day | 269 KB | 1.5 KB | **17 GB** | computed from measured sizes |
| #167 notes (X448 + MIKE) in place of X-Wing, one proof per day | about 268 KB | about 0.6 KB | about 6.5 GB | estimate: 136 B a transaction + 55 B an output, instead of 1,158 B |

What stays on chain per transaction in the day-proof design is public data: the notes (1,158 B, mostly the ML-KEM
ciphertext), key images, output commitments and fee. The proofs come to about 24 B a transaction.

Relay is the cost that stays: a 269 KB transaction is about 180 times today's and does not fit Tor or I2P message
limits. Mempool bundles (several transactions proven together) cut relay to about a quarter. Transaction relay v2,
now in Monero's master, also changes these numbers and has not been simulated yet.

## Soundness and proving cost

Every layer is proven to at least 128 bits, and a full 42-transaction block proof takes 21 s on one RTX 4090.

### What is used

| piece | what it is | role here |
|---|---|---|
| [Plonky3](https://github.com/Plonky3/Plonky3) 0.9 | Polygon's STARK library in Rust (AIR tables, FRI, Merkle commitments) | the transaction proof: a hand-written AIR of 246 columns by 512 rows |
| [Plonky3-recursion](https://github.com/Plonky3/Plonky3-recursion) | a circuit that verifies a Plonky3 proof inside another Plonky3 proof | folds transaction proofs into a block proof. Patched here: degree-8 configurations, and statements carried from child to parent |
| KoalaBear field | the prime 2^31 − 2^24 + 1, fast on CPUs and GPUs | all arithmetic. Challenges come from its degree-8 extension (about 2^248), which is what makes the FRI bound provable at 128 bits |
| Poseidon2 | a hash built from field arithmetic, cheap inside a STARK | Merkle trees, commitments, key images, the transcript; width 32 in the relation, 24 in commitments; 12-element digests |
| FRI | the low-degree test behind the STARK; soundness rests only on the hash | settings below |
| own GPU code (CUDA, [pq-zk/p3-gpu](pq-zk/p3-gpu)) | trace extension (NTTs), Merkle hashing, quotient and openings kept on the card for a whole proof | the 4090 figures below |

### Proven bits, every layer

The bound is BCIKS20 in the Johnson regime, not the conjectured capacity bound (refuted in ePrint 2025/2046 and
2026/782); computed by [bench/soundness.py](bench/soundness.py).

| layer | blowup | queries | grinding | proven |
|---|---|---|---|---|
| transaction proof | 16 | 58 | 16 bits | 131 bits |
| each fold of the block proof | 8 | 76 | 16 bits | 129.1 bits |
| block proof root | 16 | 58 | 16 bits | 131 bits |

A larger blowup needs fewer queries for the same bits, but every table grows with it. Measured on the GPU, blowup 8
was fastest for the folds: 0.70 of the time of blowup 16 at the same 128 bits.

### Times

Same block, same build, CPU then GPU, 18 December 2026, from a clean checkout of master
([bench/gpu-clean.sh](bench/gpu-clean.sh)). CPU: AMD EPYC 9654, 32 threads. GPU: RTX 4090.

| | CPU | GPU |
|---|---|---|
| whole block, 42 transactions | 38.0-39.9 s | **20.8-21.0 s** |
| block proof after its last transaction arrives | 5.1 s | **2.0 s** |

- A wallet makes a transaction proof in 0.37 s on a 2019 laptop, one thread (AVX2), using 44 MB.
- A node checks a transaction proof in 13.5 ms, and a block proof in 41-56 ms.
- The block proof grows as transactions arrive, so most of the 21 s is spent before the block is found. Earlier
  versions took over 300 s for the same block on CPU.

## Questions

1. **Key exchange.** Is X448 + MIKE the intended pair, or would a KEM (ML-KEM, as X-Wing) be acceptable with its
   costs: about 1.1 KB a transaction on chain and 1,787-character addresses?
2. **Key image.** The PoC binds the key image to the leaf index, `H(kgi, index)`, rather than to `C`. Any objection?
   It keeps two equal outputs spendable, so the burning bug cannot arise.
3. **Spend authorization.** Is SPHINCS+ inside the STARK the priority for the next step, ahead of the single running
   proof?
4. **Hash width.** The sketch has 248-bit digests; the PoC uses 372 bits so that the generic collision bound is not
   the limit at 128 bits. Is 248 meant as enough?
5. **Order of forks.** If FCMP++ with Jamtis-383 comes first, the turnstile has to prove Helios-383 outputs instead
   of today's Ed25519 ones. Is that the order to plan for?

More detail: [BENCHMARKS.md](BENCHMARKS.md) and the raw results in [bench/results/](bench/results/).
