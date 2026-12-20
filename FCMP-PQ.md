# FCMP-PQ: a regtest proof of concept of the #167 sketch

20 December 2026. Latest changes: [What changed since 19 December](#what-changed-since-19-december); next steps: [Roadmap](#roadmap).

## In short

FCMP-PQ is a regtest proof of concept of the post-quantum sketch in
[research-lab #167](https://github.com/monero-project/research-lab/issues/167), running in a patched monerod.

- **Membership and spend:** one STARK per transaction proves a BLAKE2s Merkle path over every output, the balance,
  and the key image `H(kgi, leaf)`.
- **Hash:** BLAKE2s, the sketch's alternative to Poseidon, inside every transaction proof and its commitments and
  transcript. No Poseidon in the transaction proofs.
- **Notes:** X-Wing (ML-KEM-768 + X25519), laid out as in Jamtis-383 wherever a KEM allows.
- **Migration:** our own BLAKE2s STARK proves that a legacy output is yours (every seed scheme, view and spend keys)
  and moves it into the PQ tree. It replaced SP1 on 20 December, so no proof monerod checks has Poseidon in it.
- **Chain bloat:** folding a block's transaction proofs into one recursive STARK, then pruning them, was built and
  measured on the earlier Poseidon2 version. Rebuilding it on BLAKE2s is under way (see [Recursion](#recursion-with-blake2s)); until then
  every transaction keeps its proof.
- **Security:** STARKs only (no pairings, no trusted setup), 131 bits *proven* on every layer, not conjectured
  (128 bits with the 256-bit digests).
- **Status:** the full regtest test passes with real proofs: migrations of every seed scheme (Polyseed included),
  transfers, rollback, and a restart that checks every proof again. Nothing is audited.

## The #167 sketch, part by part

The proof side follows the sketch closely. The key exchange and spend authorization do not: the PoC uses a KEM
(ML-KEM) where the sketch uses a NIKE (MIKE), and has no SPHINCS+ layer yet.

| #167 sketch | FCMP-PQ | same? |
|---|---|---|
| FRI zk-STARK with recursion, Poseidon on KoalaBear, or alternatively Blake2s | Plonky3 FRI STARK on KoalaBear with BLAKE2s, degree-8 extension for challenges; recursion over BLAKE2s proofs being built | yes, with the alternative hash; recursion **not yet** |
| hash output 8 × 31 = 248 bits | BLAKE2s-256 digests (256 bits), carried as 16 limbs of 16 bits | about the same |
| output = hash commitment `C = H(S_ps ‖ a ‖ r)`, a leaf of the output tree | owner commitment `H(owner key, rho)` and amount commitment `H(AMOUNT; r, a)`, leaves of a BLAKE2s Merkle tree of all outputs | yes, in shape |
| key image `H(s_gi ‖ C)`, not bound to the position, so transactions can be chained | `H(kgi, leaf)`, kgi = Jamtis generate-image key, leaf = H(owner commitment, amount commitment) | yes. The output secrets are bound to the input context, so a sender cannot repeat a leaf |
| membership: Merkle path inside the STARK | the same | yes |
| balance and 64-bit range inside the STARK | the same | yes |
| one proof per transaction, a couple hundred KB | one proof per transaction, 398-400 KB (1 in, 2 out; one canonical shape, 4 in, 16 out) | larger |
| spend authorization: SPHINCS+ signatures proven in the STARK, t-of-n multisig | knowledge of the spend key kps inside the STARK; no SPHINCS+, no multisig | **not yet** |
| key exchange: X448 + MIKE, one ephemeral pair for all outputs, 136 B a transaction | X-Wing (X25519 + ML-KEM-768), one ciphertext per recipient, 1,120 B | **differs** |
| no view tags; scan by recomputing `C`, about 5 ms a transaction | 3-byte view tags from the whole X-Wing secret (X25519 and ML-KEM), so solving X25519 does not find outputs; 75 µs to scan a transaction that is not yours | differs |
| encrypted payment ID (Twofish), addresses of 250-300 characters | Jamtis-383 layout: AES-128 address index (a UUID, as in its appendix B), 1,765 characters (the ML-KEM key is 1,184 B) | differs |
| one recursive proof that trails the chain tip, folding each new block into the last | block and day proofs were built on the Poseidon2 version; the BLAKE2s recursion is being built | **not yet** |

**Hash:** BLAKE2s for everything inside the transaction and migration proofs (tree, commitments, key images, FRI
and Merkle commitments, transcript). Blake2b only for the wallet's own derivations outside the proofs, as in Jamtis.
The one place Poseidon is left is an optional step: SP1 can still fold several proofs into one for the tests
(`pq-aggregate`). Monerod does not need it, and the BLAKE2s recursion replaces it. What BLAKE2s costs against
Poseidon2: see [BLAKE2s against Poseidon2](#blake2s-against-poseidon2).

## What changed since 19 December

- **SP1 is out of the migrations.** Our migration STARK ([pq-zk/p3-migration](pq-zk/p3-migration): BLAKE2s,
  Keccak, SHA-256, SHA-512, field-product, fixed-base scalar-multiplication and secp256k1 tables) proves every seed
  scheme SP1 did and is now the default in the wallet and monerod. A migration proof went from about 17 MB to
  5.7 MB once the field and scalar products moved into tables of their own, and up to 64 migrations share one
  proof. A proof that leaves a table out does not pay for it.
- **Polyseed fits in 14 GB.** Polyseed's 10,000 PBKDF2 rounds made one proof that needed 158 GB of RAM. They are
  now split into segment proofs chained by BLAKE2s commitments: 13.8 GB at 500 rounds a segment, 25 MB of proofs.
  Folding the segments into one proof is a job for the recursion.
- **24 bits of grinding** on transaction and migration proofs, with fewer queries for the same 131 bits: a
  transaction proof is 398-400 KB instead of 427 KB, for about 0.8 s more in the wallet. An AVX2 BLAKE2s that hashes
  eight leaves at once made the prover about 1.5 times faster.
- **A transcript a circuit can replay.** The proofs' Fiat-Shamir transcript (BLAKE2s, `HashChallenger`) now makes a
  field element from 24 bytes reduced mod p, with no rejection loop, so the recursive verifier has a fixed shape. The
  bias is about 2^-160.
- **Jamtis-383 revision cc11a517 checked** (20 December): the wallet reproduces its Polyseed and hash test vectors.
  It uses the draft's UUID address indices, and its hash labels are prefix-free as appendix A asks (see
  [below](#where-the-wallet-departs-from-jamtis-383)).
- **Recursion over BLAKE2s proofs started**, on Plonky3-recursion: see [Recursion with BLAKE2s](#recursion-with-blake2s).

## Where the wallet departs from Jamtis-383

The wallet ([pq-zk/script/src/jamtis.rs](pq-zk/script/src/jamtis.rs)) copies the
[Jamtis-383 gist](https://gist.github.com/tevador/8fc1e47ef9bce264a614fad71e335801) except the key exchange and what
follows from it. It was checked against the 17 December revision: the one gap, aborting when the X25519 secret is
zero (a small-order point), is fixed on sender and receiver, with a test. After tevador's review on 18 December, the
key image no longer binds the leaf position, and view tags no longer come from X25519 alone.

Against revision cc11a517 (20 December), with its test vectors:

- **Polyseed:** Alice's mnemonic decodes with the jamtis flag set, and `polyseed_keygen` gives
  s<sub>m</sub> = `40be31fe…`, as in appendix C.1. The PBKDF2 that the migration STARK proves gives the same bytes
  (a test in [pq-zk/relation/src/kdf.rs](pq-zk/relation/src/kdf.rs)).
- **Hash-only keys:** s<sub>vb</sub>, s<sub>gp</sub>, s<sub>vr</sub>, s<sub>fr</sub>, s<sub>ga</sub>, s<sub>ct</sub>
  all match the vectors (a test in jamtis.rs). The keys and addresses on 383-bit curves are not ours to check: this
  wallet has no curve keys.
- **Address indices (appendix B):** default (Nil UUID), named, random (v4) and accounted indices, with the draft's
  "donations" example; `pq-wallet address --index` takes a UUID, `name:TEXT`, `random` or `account:N`.
- **Labels (appendix A):** the wallet's own labels (prefixed `JamtisPQ `) are prefix-free too, checked by a test;
  "amount" became "amount pad" for that.
- **Key image base:** the new `H_p("Key image base" ‖ K_o)` does not apply here: our key image is `H(kgi, leaf)` in
  the STARK.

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

With BLAKE2s everywhere, a transaction is about 400 KB: a 398-400 KB proof, 1,158 B of notes and a 232 B
statement. Kept in every transaction, that grows the chain by 4.4 TB a year. Folding the proofs into one proof a day
would bring it to about 16 GB a year, under today's 28 GB, but BLAKE2s block and day proofs are not built yet, so
those rows are estimates.

![Full node size with BLAKE2s proofs](bench/charts/chain-growth-blake2s.png)

Volume is today's mainnet held flat: 30,347 transactions a day, about 42 a block. A transaction is 1 in, 2 out.

| design | relayed per transaction | kept per transaction | chain growth a year | source |
|---|---|---|---|---|
| Monero today (CLSAG ring 16 + Bulletproofs+) | 1.5 KB | 1.5 KB | 28 GB | measured |
| FCMP++ and Carrot (255-bit curves) | 7.3 KB | 7.3 KB | about 80 GB | measured on the stressnet release v0.19.0.0-beta.3.1 with its own transaction-building test ([bench/fcmp-sizes.sh](bench/fcmp-sizes.sh)): 6,233 B at 4 tree layers, plus 1,024 B of membership proof for the 6 layers mainnet needs. Not post-quantum |
| FCMP++ on 383-bit curves, as Jamtis-383 assumes | 13.3 KB | 13.3 KB | about 148 GB | built: FCMP++'s membership proof on Helios-383 and Selene-383 proves and verifies, 11,232 B at 6 layers; the rest counted from the transaction's writers at 48 B an element ([fcmp383.txt](bench/results/fcmp383.txt)) |
| FCMP-PQ, proof kept in every transaction (no block or day proofs) | 400 KB | 400 KB | **4.4 TB** | measured: proofs of 398,460 and 399,804 B in the full regtest test at 24 bits of grinding ([e2e-polyseed-bundle.txt](bench/results/e2e-polyseed-bundle.txt)), plus notes and statement |
| FCMP-PQ, one proof per block | 400 KB | about 15.6 KB | about 173 GB | estimate: notes and statement measured (1,390 B), block proof assumed 600 KB |
| FCMP-PQ, one proof per day | 400 KB | about 1.4 KB | **about 16 GB** | estimate: notes and statement measured, day proof assumed 1 MB |
| #167 notes (X448 + MIKE) in place of X-Wing, one proof per day | about 399 KB | about 0.5 KB | about 6 GB | estimate: 136 B a transaction + 55 B an output, instead of 1,158 B |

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

Relay is the cost that stays: a 400 KB transaction is about 265 times today's and does not fit Tor or I2P message
limits. Transaction relay v2, now in Monero's master, changes these numbers and has not been simulated yet.

## Soundness and proving cost

Every layer is proven to at least 128 bits. The block-proof figures below are from the Poseidon2 version, which
has been removed; they show what folding cost there, not what BLAKE2s will cost.

All figures are from the full regtest test of 20 December on a rented server (AMD EPYC 7763, 32 threads used),
unless marked laptop (Intel i5-10210U from 2019, 2 threads).

| proof | size | prove | peak RAM | check |
|---|---|---|---|---|
| transfer, 1 in, 2 out | 398-400 KB | 0.3-0.4 s; laptop 1.4 s + 0.8 s of grinding on average | 0.5 GB | 11-12 ms |
| migration, spend key or view key, 1 output | 5.7 MB | 6.2-6.5 s; laptop 34 s | 5.3-6.3 GB | 2.3 s |
| migration, 8 outputs in one proof | 5.8 MB | 17.8 s | 23 GB | 2.6 s |
| migration from a seed (default wallet, 2 outputs) | 5.7 MB | 8.2 s | 8.7 GB | |
| migration from a Cake seed (BIP39) | 7.8 MB | 6.7 s | 6.6 GB | |
| migration from a Polyseed, 20 proofs (19 segments of 500 rounds + the migration) | 24.6 MB | 132 s | 13.0 GB | 20 s |
| migration from a Polyseed, one proof | 6.6 MB | 71.5 s | 158 GB | |

The whole regtest test (16 migrations, 4 transfers, rollback, restart) ran in 12 minutes. On a restart, monerod
checked every proof in the log again in 37 s. Migrations are rare (once per legacy wallet), so their size matters
less than a transfer's; the recursion is meant to fold them and their segments into one proof each.

Polyseed by segment length ([polyseed-segments.txt](bench/results/polyseed-segments.txt)):

| rounds a segment | segments | all proofs | prove | check | peak RAM |
|---|---|---|---|---|---|
| none | 0 | 6.6 MB | 71.5 s | | 158 GB |
| 2,500 | 3 | 9.3 MB | 126 s | 4.5 s | 64 GB |
| 1,000 | 9 | 15.1 MB | 108 s | 11.5 s | 21 GB |
| **500 (the default)** | 19 | 24.7 MB | 137 s | 20 s | 13.8 GB |
| 250 | 39 | 44.3 MB | 212 s | 40 s | 10.6 GB |

A segment proof is about 1 MB at any length, the fixed cost of a STARK at 128 bits. Below 500 rounds the migration
proof itself sets the peak.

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
2026/782); computed by [bench/soundness.py](bench/soundness.py). Queries follow `ceil(2 (131 − grinding) / log2
blowup)`. At degree 8 the commit term stays below 2^-145 even for the largest migration table, so the queries set
the figure. The 256-bit BLAKE2s digests cap every layer at 128 bits against collisions.

| layer | blowup | queries | grinding | proven |
|---|---|---|---|---|
| transaction proof | 16 | 54 | 24 bits | 131 bits |
| migration proof and Polyseed segments | 16 | 54 | 24 bits | 131 bits |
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

- With BLAKE2s, a wallet makes a transaction proof in about 2.2 s on a 2019 laptop (2 threads; 1.4 s of proving and
  0.8 s of grinding on average), and a node checks it in 11-12 ms.
- Folding with BLAKE2s, measured without the recursion around it: checking one transaction proof takes about 9,400
  BLAKE2s compressions, which prove in 23-93 s a transaction on 61 threads depending on the blowup
  ([blake2s-block-cost.txt](bench/results/blake2s-block-cost.txt)). The Poseidon2 fold took about 0.9 s a transaction on 32 threads, so this is 25 to 100 times that.

## BLAKE2s against Poseidon2

The transaction proof the PoC now uses has no Poseidon at all, BLAKE2s in the relation and in the proof's own
commitments and transcript. It was 424 KB at 16 bits of grinding: 1.6 times the Poseidon2 proof it replaced, and 10 times its
proving time. With 24 bits of grinding and 54 queries (used since 20 December) it is 398-400 KB.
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

## Recursion with BLAKE2s

Folding transaction proofs into block and day proofs needs a verifier of BLAKE2s proofs inside a STARK. Instead of
writing one, the PoC extends [Plonky3-recursion](https://github.com/Plonky3/Plonky3-recursion), which only knew
Poseidon2 and BLAKE3-style binary transcripts. The work is on the branch
[plowsof/Plonky3-recursion: blake2s-recursion](https://github.com/plowsof/Plonky3-recursion/tree/blake2s-recursion).

| step | what | state |
|---|---|---|
| 1 | a BLAKE2s compression table in the recursion circuit, and a BLAKE2s Merkle opening check | **done**: checked against the native hash and real openings |
| 2a | the native transcript in the circuit: the same bytes absorbed, the same field elements and query bits drawn, the same grinding check | **done**: matches the native transcript; a changed observation or grinding witness is refused |
| 2b | the verifier and the PCS take any transcript, not only Poseidon2 | **done**; the library's own test suite passes (one failure is upstream's, a list of suites it did not update) |
| 2c | BLAKE2s Merkle checks inside the recursive FRI verifier, and a real migration proof verified in the circuit | in progress |
| 3 | recurse a real migration proof; fold the Polyseed segments into it | next |
| 4 | a BLAKE2s outer layer; block and day proofs; SP1 aggregation replaced | after |

What it costs is measured only without the recursion around it: checking one transaction proof is about 9,400
BLAKE2s compressions ([blake2s-block-cost.txt](bench/results/blake2s-block-cost.txt)). Real block and day proof
figures come with step 4.

## Roadmap

In order:

1. **Recursion step 2c:** BLAKE2s Merkle checks in the recursive FRI verifier, then a real migration proof
   verified in the circuit.
2. **Steps 3 and 4:** one proof per Polyseed migration; block and day proofs with BLAKE2s, with measured sizes and
   times in place of the estimates above. SP1 then goes from the repository.
3. **Benchmarks by role** (wallet user, node, miner and prover, relay) on one machine, all from one run.
4. **Later:** the wallet's ciphertext once per internal transaction; MIKE in place of X-Wing if it holds up; SPHINCS+
   spend authorization and multisig in the STARK; a bridge from FCMP++ on 383-bit curves (for the case where it forks
   first; see question 6); a narrower BLAKE2s table (32-bit limbs and lookups in place of bits).

## Questions

1. **Key exchange.** Is X448 + MIKE the intended pair, or would a KEM (ML-KEM, as X-Wing) be acceptable with its
   costs: about 1.1 KB a transaction on chain and 1,765-character addresses?
2. **Key image.** Now `H(kgi, leaf)` as in the sketch, with the output secrets bound to the input context. Is that
   enough against the burning bug, or should nodes also refuse a leaf that is already in the tree?
3. **Spend authorization.** Is SPHINCS+ inside the STARK the priority for the next step, ahead of the single running
   proof?
4. **Hash.** The PoC now uses BLAKE2s, with no Poseidon in any proof monerod checks: 398-400 KB a transaction
   proof against 261 KB for Poseidon2. Folding costs about 9,400 BLAKE2s compressions a transaction. Is
   BLAKE3 (7 rounds instead of 10, and already in Plonky3-recursion) acceptable in its place for the folds?
5. **Hash width.** The sketch has 248-bit digests; the PoC now uses 256-bit BLAKE2s digests, 128 bits of
   classical collision resistance. Is that enough, or should digests be wider?
6. **Order of forks.** If FCMP++ with Jamtis-383 comes first, the turnstile has to prove Helios-383 outputs instead
   of today's Ed25519 ones. Is that the order to plan for?
7. **Polyseed's jamtis flag.** The migration proves legacy Polyseed wallets (`sk_spend = reduce(s_m)`). Should it
   refuse seeds with the jamtis flag set? A Jamtis-383 wallet would need its own migration later, proving
   `s_m → k_ps, k_gi` and its key images on Helios-383 inside the STARK.

More detail: [BENCHMARKS.md](BENCHMARKS.md) and the raw results in [bench/results/](bench/results/).
