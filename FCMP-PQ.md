# FCMP-PQ: a regtest proof of concept of the #167 sketch

19 December 2026.

## In short

FCMP-PQ is a regtest proof of concept of the post-quantum sketch in
[research-lab #167](https://github.com/monero-project/research-lab/issues/167), running in a patched monerod.

- **Membership and spend:** one STARK per transaction proves a BLAKE2s Merkle path over every output, the balance,
  and the key image `H(kgi, leaf)`.
- **Hash:** BLAKE2s, the sketch's alternative to Poseidon, inside every transaction proof and its commitments and
  transcript. No Poseidon in the transaction proofs.
- **Notes:** X-Wing (ML-KEM-768 + X25519), laid out as in Jamtis-383 wherever a KEM allows.
- **Chain bloat:** folding a block's transaction proofs into one recursive STARK, then pruning them, was built and
  measured on the earlier Poseidon2 version. It went with Poseidon2 and is not rebuilt for BLAKE2s yet, so today
  every transaction keeps its proof.
- **Security:** STARKs only (no pairings, no trusted setup), 128 bits *proven* on every layer, not conjectured.
- **Status:** the full regtest test passes with BLAKE2s transfer proofs (migration, transfers, rollback). Migration
  proofs still use SP1, which has Poseidon2 inside; our own BLAKE2s migration STARK that replaces it is in progress.
  Nothing is audited.

## The #167 sketch, part by part

The proof side follows the sketch closely. The key exchange and spend authorization do not: the PoC uses a KEM
(ML-KEM) where the sketch uses a NIKE (MIKE), and has no SPHINCS+ layer yet.

| #167 sketch | FCMP-PQ | same? |
|---|---|---|
| FRI zk-STARK with recursion, Poseidon on KoalaBear, or alternatively Blake2s | Plonky3 FRI STARK on KoalaBear with BLAKE2s, degree-8 extension for challenges; recursion not rebuilt for BLAKE2s yet | yes, with the alternative hash; recursion **not yet** |
| hash output 8 × 31 = 248 bits | BLAKE2s-256 digests (256 bits), carried as 16 limbs of 16 bits | about the same |
| output = hash commitment `C = H(S_ps ‖ a ‖ r)`, a leaf of the output tree | owner commitment `H(owner key, rho)` and amount commitment `H(AMOUNT; r, a)`, leaves of a BLAKE2s Merkle tree of all outputs | yes, in shape |
| key image `H(s_gi ‖ C)`, not bound to the position, so transactions can be chained | `H(kgi, leaf)`, kgi = Jamtis generate-image key, leaf = H(owner commitment, amount commitment) | yes. The output secrets are bound to the input context, so a sender cannot repeat a leaf |
| membership: Merkle path inside the STARK | the same | yes |
| balance and 64-bit range inside the STARK | the same | yes |
| one proof per transaction, a couple hundred KB | one proof per transaction, 427 KB (1 in, 2 out; one canonical shape, 4 in, 16 out) | larger |
| spend authorization: SPHINCS+ signatures proven in the STARK, t-of-n multisig | knowledge of the spend key kps inside the STARK; no SPHINCS+, no multisig | **not yet** |
| key exchange: X448 + MIKE, one ephemeral pair for all outputs, 136 B a transaction | X-Wing (X25519 + ML-KEM-768), one ciphertext per recipient, 1,120 B | **differs** |
| no view tags; scan by recomputing `C`, about 5 ms a transaction | 3-byte view tags from the whole X-Wing secret (X25519 and ML-KEM), so solving X25519 does not find outputs; 75 µs to scan a transaction that is not yours | differs |
| encrypted payment ID (Twofish), addresses of 250-300 characters | Jamtis-383 layout: AES-128 address index, 1,787 characters (the ML-KEM key is 1,184 B) | differs |
| one recursive proof that trails the chain tip, folding each new block into the last | block and day proofs were built on the Poseidon2 version; none with BLAKE2s yet | **not yet** |

**Hash:** BLAKE2s for everything inside the transaction proofs (tree, commitments, key images, FRI and Merkle
commitments, transcript). Blake2b only for the wallet's own derivations outside the proofs, as in Jamtis. The one
place Poseidon is left is SP1, which still makes the migration proofs; it goes when our own migration STARK
([pq-zk/p3-migration](pq-zk/p3-migration): BLAKE2s, Keccak, SHA-256, SHA-512 and secp256k1 tables; it proves every
seed scheme SP1 does, about 17 MB a proof for now) is finished and wired in. What
BLAKE2s costs against Poseidon2: see [BLAKE2s against Poseidon2](#blake2s-against-poseidon2).

## Where the wallet departs from Jamtis-383

The wallet ([pq-zk/script/src/jamtis.rs](pq-zk/script/src/jamtis.rs)) copies the
[Jamtis-383 gist](https://gist.github.com/tevador/8fc1e47ef9bce264a614fad71e335801) except the key exchange and what
follows from it. It was checked against the 17 December revision: the one gap, aborting when the X25519 secret is
zero (a small-order point), is fixed on sender and receiver, with a test. After tevador's review on 18 December, the
key image no longer binds the leaf position, and view tags no longer come from X25519 alone.

The same as Jamtis-383:

- Key tiers Master, ViewAll, ViewReceived, AddrGen, with the same tree (kps, svb, sgp, kgi, svr, sfr, dfr, sga, sct).
  There is no separate FindReceived tier: the view tags need the ML-KEM secret too (see below).
- Blake2b with personalization, output length per use; kps and kgi are the same 48 bytes from H48.
- Mandatory change, 3-byte view tags, 8-byte encrypted amount, 16-byte address index under AES-128, no payment ID.
- Address header, 128-bit checksum and base58, with `xmrq` instead of `xmr1` so a Jamtis wallet refuses it.

Different, and why:

| Jamtis-383 | FCMP-PQ | why |
|---|---|---|
| M-383 Diffie-Hellman | X-Wing: X25519 + ML-KEM-768 | M-383 falls to a quantum computer. If another KEM or NIKE is picked, only this module changes |
| spend keys become Helios-383 points (`Ks = kgi G + Kps`) | address key `H(kps, kgi)`, key image `H(kgi, leaf)`, inside the STARK | points are what a quantum computer breaks |
| address tag in every enote | once per transaction | one KEM ciphertext has one recipient |
| view tags from the M-383 secret, for a FindReceived tier | view tags from the whole X-Wing secret; no FindReceived tier | a view tag from X25519 alone would let a quantum attacker who knows the address find its outputs |
| output secrets and j' mask bound to `input_context` | the same: a hash of the transaction's key images, which the daemon now lists with each output | |
| unlinkable addresses, Janus protection | addresses of one wallet share keys and can be linked | a KEM key cannot be rerandomized; #167 has the same limit |

The X448 + MIKE pair from #167 would remove most of the size cost: it is non-interactive, so one 136-byte
ephemeral pair serves every output, and addresses drop to about 300 characters. MIKE (ePrint 2026/2377) has not been
tried here yet.

## Sizes and chain growth

With BLAKE2s everywhere, a transaction is 427 KB as monerod accepts it. Kept in every transaction, that grows the
chain by 4.7 TB a year. Folding the proofs into one proof a day would bring it to about 16 GB a year, under today's
28 GB, but BLAKE2s block and day proofs are not built yet, so those rows are estimates.

![Full node size with BLAKE2s proofs](bench/charts/chain-growth-blake2s.png)

Volume is today's mainnet held flat: 30,347 transactions a day, about 42 a block. A transaction is 1 in, 2 out.

| design | relayed per transaction | kept per transaction | chain growth a year | source |
|---|---|---|---|---|
| Monero today (CLSAG ring 16 + Bulletproofs+) | 1.5 KB | 1.5 KB | 28 GB | measured |
| FCMP++ and Carrot (255-bit curves) | 7.3 KB | 7.3 KB | about 80 GB | measured on the stressnet release v0.19.0.0-beta.3.1 with its own transaction-building test ([bench/fcmp-sizes.sh](bench/fcmp-sizes.sh)): 6,233 B at 4 tree layers, plus 1,024 B of membership proof for the 6 layers mainnet needs. Not post-quantum |
| FCMP++ on 383-bit curves, as Jamtis-383 assumes | 13.3 KB | 13.3 KB | about 148 GB | built: FCMP++'s membership proof on Helios-383 and Selene-383 proves and verifies, 11,232 B at 6 layers; the rest counted from the transaction's writers at 48 B an element ([fcmp383.txt](bench/results/fcmp383.txt)) |
| FCMP-PQ, proof kept in every transaction (no block or day proofs) | 427 KB | 427 KB | **4.7 TB** | measured: monerod took two transfers of 426,698 and 427,690 B in the full regtest test ([blake2s-e2e.txt](bench/results/blake2s-e2e.txt)) |
| FCMP-PQ, one proof per block | 427 KB | about 15.6 KB | about 173 GB | estimate: notes and statement measured (1,390 B), block proof assumed 600 KB |
| FCMP-PQ, one proof per day | 427 KB | about 1.4 KB | **about 16 GB** | estimate: notes and statement measured, day proof assumed 1 MB |
| #167 notes (X448 + MIKE) in place of X-Wing, one proof per day | about 426 KB | about 0.5 KB | about 6 GB | estimate: 136 B a transaction + 55 B an output, instead of 1,158 B |

FCMP++ with Jamtis-383 is what Monero would run if FCMP++ moves to the 383-bit curves the Jamtis-383 gist plans.
It is built here ([bench/fcmp383](bench/fcmp383)): the Helios-383 and Selene-383 cycle from tevador's curve gist,
plugged into FCMP++'s own code (monero-oxide at the commit the stressnet builds). The circuit packed each discrete
logarithm into 256 slots, which only fits 255-bit scalars; at 383 bits each discrete logarithm and divisor takes
384 slots, and the coordinates of an input's points get 128 of their own. With that, proofs prove and verify at 1 to
7 layers, a proof against another tree is refused, and each proof is exactly the size the generalised size formula
gives. The original curves still pass upstream's own test.

The membership proof at mainnet's 6 layers is 11,232 B, 1.93 times the 5,824 B on today's curves: 48-byte elements
and more commitments, since each discrete logarithm and divisor takes 3 words instead of 2. The rest of a 1-in,
2-out transaction is counted from the code that writes it: the input tuple and spend authorization (15 elements), the
key image, pseudo-out, output keys, amount commitments and ephemeral key (7), and the range proof (20), at 48 B an
element, plus 89 B that are not curve elements. The same count at 32 B gives exactly the measured 7,257 B of today's
FCMP++, so the 383-bit total is 13,337 B. Like FCMP++ with Carrot, it is not post-quantum.

The 600 KB block proof is a guess from [blake2s-block-cost.txt](bench/results/blake2s-block-cost.txt), where one
transaction proof's checking work, proven on its own, came to 526-553 KB. The Poseidon2 version had both proofs
built and measured: 728 KB a block and 723 KB a day.

The FCMP++ figure and the FCMP-PQ rows count 1-in, 2-out transactions only. The 28 GB for today is mainnet's real
growth, with its real mix of shapes; 1-in, 2-out transactions alone would give about 17 GB.

What stays on chain per transaction in the day-proof design is public data: the notes (1,158 B, mostly the ML-KEM
ciphertext), the key image, the output commitments, the fee and the root (232 B, all 32-byte values).

Relay is the cost that stays: a 427 KB transaction is about 280 times today's and does not fit Tor or I2P message
limits. Transaction relay v2, now in Monero's master, changes these numbers and has not been simulated yet.

## Soundness and proving cost

Every layer is proven to at least 128 bits. The block-proof figures below are from the Poseidon2 version, which
has been removed; they show what folding cost there, not what BLAKE2s will cost.

### What is used

| piece | what it is | role here |
|---|---|---|
| [Plonky3](https://github.com/Plonky3/Plonky3) 0.9 | Polygon's STARK library in Rust (AIR tables, FRI, Merkle commitments) | the transaction proof: a hand-written AIR of 691 columns by 4,096 rows |
| [Plonky3-recursion](https://github.com/Plonky3/Plonky3-recursion) | a circuit that verifies a Plonky3 proof inside another Plonky3 proof | folded transaction proofs into a block proof in the Poseidon2 version (patched: degree-8 configurations, statements carried from child to parent). Removed with Poseidon2; not rebuilt yet |
| KoalaBear field | the prime 2^31 − 2^24 + 1, fast on CPUs and GPUs | all arithmetic. Challenges come from its degree-8 extension (about 2^248), which is what makes the FRI bound provable at 128 bits |
| BLAKE2s | a standard 32-bit hash (RFC 7693), with no algebraic structure | Merkle trees, commitments, key images, the transcript; 256-bit digests; half a round a row in the AIR, 22 rows a hash |
| FRI | the low-degree test behind the STARK; soundness rests only on the hash | settings below |
| own GPU code (CUDA) | trace extension (NTTs), Merkle hashing, quotient and openings kept on the card for a whole proof | the 4090 figures below, Poseidon2 version; removed with it |

### Proven bits, every layer

The bound is BCIKS20 in the Johnson regime, not the conjectured capacity bound (refuted in ePrint 2025/2046 and
2026/782); computed by [bench/soundness.py](bench/soundness.py).

| layer | blowup | queries | grinding | proven |
|---|---|---|---|---|
| transaction proof | 16 | 58 | 16 bits | 131 bits |
| each fold of the block proof (Poseidon2 version) | 8 | 76 | 16 bits | 129.1 bits |
| block proof root (Poseidon2 version) | 16 | 58 | 16 bits | 131 bits |

A larger blowup needs fewer queries for the same bits, but every table grows with it. Measured on the GPU, blowup 8
was fastest for the folds: 0.70 of the time of blowup 16 at the same 128 bits.

### Times

Poseidon2 version: same block, same build, CPU then GPU, 18 December 2026, from a clean checkout of master at
that time. CPU: AMD EPYC 9654, 32 threads. GPU: RTX 4090.

| | CPU | GPU |
|---|---|---|
| whole block, 42 transactions | 38.0-39.9 s | **20.8-21.0 s** |
| block proof after its last transaction arrives | 5.1 s | **2.0 s** |

- With BLAKE2s, a wallet makes a transaction proof in 2.2 s on a 2019 laptop (2 threads), and a node checks it in
  11 ms.
- Folding with BLAKE2s, measured without the recursion around it: checking one transaction proof takes about 9,400
  BLAKE2s compressions, which prove in 23-93 s a transaction on 61 threads depending on the blowup
  ([blake2s-block-cost.txt](bench/results/blake2s-block-cost.txt)). The Poseidon2 fold took about 0.9 s a transaction on 32 threads, so this is 25 to 100 times that.

## BLAKE2s against Poseidon2

The transaction proof the PoC now uses has no Poseidon at all, BLAKE2s in the relation and in the proof's own
commitments and transcript. It is 424 KB: 1.6 times the Poseidon2 proof it replaced, and 10 times its proving time.
Recursion over BLAKE2s proofs is not built yet.

[pq-zk/p3-transfer](pq-zk/p3-transfer) is the same relation as the old Poseidon2
one (same inputs, outputs, tree depth 32, balance, key image `H(kgi, leaf)`) with every hash a BLAKE2s-256
compression: tags in the salt, the rest in the personalization. The BLAKE2s AIR
([pq-zk/blake2s-air/src/rows.rs](pq-zk/blake2s-air/src/rows.rs)) takes half a round a row, 22 rows a hash, so the
table is 691 columns by 4,096 rows. The commitments and the transcript use BLAKE2s too
([prover.rs](pq-zk/p3-transfer/src/prover.rs)). Checked against the `blake2` crate; a transfer proves
and verifies, and a wrong root, a wrong key image, an unbalanced transfer, a changed message limb, round bit or
digest bit is refused.

The proof opens every column at each of its 58 queries, so its size follows the table's width. The first version
did a whole compression a row (12,621 columns, 3.9 MB); spreading each hash over 22 narrow rows cut that by 9 times,
and proving time stayed the same.

Measured on a 2019 laptop, 2 threads, 18 December 2026, before the Poseidon2 version was removed; all at 128
proven bits or more:

| transaction proof | columns | size | prove | verify |
|---|---|---|---|---|
| Poseidon2 (the earlier version, removed) | 244 | 261 KB | 0.22 s | 12 ms |
| BLAKE2s, a compression a row, Poseidon2 commitments | 12,621 | 3.9 MB | 2.9 s | 162 ms |
| BLAKE2s, a compression a row, no Poseidon | 12,621 | 3.9 MB | 2.4 s | 74 ms |
| BLAKE2s, a round a row, no Poseidon | 1,555 | 660 KB | 2.3 s | 12 ms |
| **BLAKE2s, half a round a row, no Poseidon (what the PoC uses)** | **691** | **424 KB** | **2.2 s** | **11 ms** |
| same, blowup 32, 42 queries, 24 grinding bits | 691 | 340 KB | 4.8 s | 10 ms |
| same, blowup 64, 38 queries | 691 | 327 KB | 7.7 s | 10 ms |

Where the 424 KB goes: 300 KB of query openings (each about half table row and half Merkle path, since a BLAKE2s
digest is 32 bytes and a path about 16 levels), 72 KB of FRI folding, 49 KB of values at the random point.

What this does not cover:

- Recursion is where BLAKE2s costs most: a block proof must check each transaction proof's Merkle paths and
  transcript. Measured: about 9,400 BLAKE2s compressions per transaction proof, 23-93 s a transaction to prove
  ([blake2s-block-cost.txt](bench/results/blake2s-block-cost.txt)). The recursion around them is not built.
- A BLAKE2s AIR with 32-bit limbs and lookup tables in place of bits would be narrower again. Not built.

The Ethereum Foundation's Poseidon bounties broke the first reduced-round Poseidon2 instances on KoalaBear
([ePrint 2026/150](https://eprint.iacr.org/2026/150)), and its 2026 round moved to Poseidon1 with a full MDS matrix
([poseidon-initiative.info](https://www.poseidon-initiative.info/)). Poseidon1 on KoalaBear is the middle option:
still field-native, so the proof should stay near the Poseidon2 size, with more constraints than Poseidon2. Not yet
measured here.

## Questions

1. **Key exchange.** Is X448 + MIKE the intended pair, or would a KEM (ML-KEM, as X-Wing) be acceptable with its
   costs: about 1.1 KB a transaction on chain and 1,787-character addresses?
2. **Key image.** Now `H(kgi, leaf)` as in the sketch, with the output secrets bound to the input context. Is that
   enough against the burning bug, or should nodes also refuse a leaf that is already in the tree?
3. **Spend authorization.** Is SPHINCS+ inside the STARK the priority for the next step, ahead of the single running
   proof?
4. **Hash.** The PoC now uses BLAKE2s, with no Poseidon in the transaction proofs: 424 KB against 261 KB for
   Poseidon2, with 10 times the proving time. Folding costs about 9,400 BLAKE2s compressions a transaction. Is
   BLAKE3 (7 rounds instead of 10, and already in Plonky3-recursion) acceptable in its place for the folds?
5. **Hash width.** The sketch has 248-bit digests; the PoC now uses 256-bit BLAKE2s digests, 128 bits of
   classical collision resistance. Is that enough, or should digests be wider?
6. **Order of forks.** If FCMP++ with Jamtis-383 comes first, the turnstile has to prove Helios-383 outputs instead
   of today's Ed25519 ones. Is that the order to plan for?

More detail: [BENCHMARKS.md](BENCHMARKS.md) and the raw results in [bench/results/](bench/results/).
