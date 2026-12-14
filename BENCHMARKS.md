# Benchmarks: post-quantum Monero (this proof of concept) against Monero today

Monero today is fast and small, but not post-quantum. This proof of concept moves outputs to a post-quantum state
and spends them with hash-based STARK proofs. With a proof in every transaction the chain grows about 50 times
faster than today; with the block's proofs folded into one proof per block, about 3.4 times faster.

All numbers are measured: today's Monero on mainnet and with `pq-bench`, the PQ side with the full regtest test
(`tests/pq_migration/zk-e2e.sh`) on a rented 36-core server. Every run is in [bench/results/](bench/results/); the
charts come from [bench/charts.py](bench/charts.py).

## What it means for a wallet, a node and a miner

Three designs are compared:

- **Monero today**: elliptic-curve ring signatures (CLSAG) and range proofs (Bulletproofs+). Not post-quantum.
- **PQ, proof in every transaction**: each transaction carries its own zero-knowledge STARK proof (128 KB), every node
  checks it, and it stays on the chain. This is the code on `master` (release v0.2), run end to end on regtest.
- **PQ, one proof per block**: wallets make the same per-transaction proof and nodes check it when it is relayed. The
  block producer then folds all of a block's transaction proofs into one proof (252 KB whatever the block size), and
  only that proof is kept on the chain. Branch `v0.3-block`: measured with its own tool and tests; monerod does not
  use it yet.

Volume is today's mainnet: 30,347 transactions a day, about 42 a block, held flat. PQ figures are 1 in -> 2 out at
100 bits proven. "Computed" means worked out from measured sizes and times, not timed end to end.

**Wallet**

| | Monero today | PQ, proof in every transaction | PQ, one proof per block |
|---|---|---|---|
| make a transaction | 60 ms, laptop | 0.38 s, laptop, 1 thread (0.21 s on 2) | same |
| peak RAM | 12 MB | 73 MB | same |
| transaction sent | 1.5 KB | 131 KB | 131 KB (its proof is relayed, then not kept) |
| scan a 2-output transaction that is not yours | 135 us | 34 us (2 x 17 us, ML-KEM-768) | same |
| data per output to scan | 9 bytes, plus 32 per transaction | 1,176 bytes | same |
| move an old output to PQ, once per output | - | 139 s and 24.6 GB on a 36-core server (235 s, 16.3 GB with 1 worker); not zero-knowledge | same |
| security | about 128 bits; broken by a quantum computer | 100 bits proven (about 50 against a quantum computer) | same |

**Node**

| | Monero today | PQ, proof in every transaction | PQ, one proof per block |
|---|---|---|---|
| on chain per transaction | 1.5 KB | 131 KB | 8.6 KB (6 KB share of the block proof + 2.6 KB notes) |
| chain growth a day | 77 MB | 4.0 GB | 260 MB, computed |
| chain growth a year | 28 GB | 1.4 TB | 95 GB, computed |
| full node in 5 years | 440 GB | 7.5 TB | about 775 GB, computed (about 440 GB if block proofs are deleted after checking, but then new nodes cannot re-check old blocks) |
| relay traffic a day, each transaction once | 77 MB | 4.0 GB | 4.0 GB |
| check | 13 ms a transaction | 7.7 ms a transaction | 15 ms a block, whatever its size |
| CPU a day, running node | about 7 min | about 4 min | about 4 min checking relayed transactions + 11 s checking blocks |
| initial sync of one year: download at 100 Mbit/s | 37 min | 32 h | 2.1 h, computed |
| initial sync of one year: checking, 1 thread | 40 h | 24 h | about 1 h, computed |

The sync rows compare a full re-check on one thread. monerod today uses every core and skips most checks below its
checkpoints, so a real sync today is much faster than 40 h.

**Miner (block producer)**

| | Monero today | PQ, proof in every transaction | PQ, one proof per block |
|---|---|---|---|
| proof-of-work | unchanged | unchanged | unchanged |
| extra work for each block | none | none | fold the block's transaction proofs into one: 42 proofs in 109 s on a 36-core server with pairs folded in parallel (16 GB RAM); 180 s one at a time (1.5 GB) |
| left to do once the block's last transaction is in | none | none | 15 s, if it folds each transaction as it arrives. The 158 s of folding before that is more than the 2-minute block time on this server, so it needs one about 1.5 times faster (or two) to keep up |
| hardware | any | any | a server; a rented 36-core one costs about $0.11 an hour |

### How one proof per block keeps every transaction proven

Nothing is given up in post-quantum security. Every transaction is still proven by its own STARK, made by the wallet
and checked by every node that relays it. The block producer then proves, with another STARK, "I checked every
transaction proof in this block and each was valid": the STARK verifier itself runs inside a circuit (recursion). That
proof is hash-based too (Poseidon2, the same hashes), at 100 bits proven at every layer, so a node that checks it
knows every transaction proof was valid and the proofs themselves need not be kept.

Each transaction's key images (so double spends are still caught), output commitments and notes stay on the chain;
only the proofs go. The block proof is checked against a hash chain of exactly those transactions' statements, so it
cannot be used for other transactions, a changed one, another order or a missing one (all four are tested).

What it costs instead:

- **Work for the block producer**: folding takes a server (table above).
- **More code to trust**: the recursion library (Plonky3 recursion) is unaudited, and this PoC patches it.
- **Old proofs are gone**: a transaction's own proof cannot be re-checked later, only its block's proof, which proves
  the same thing.
- **Relay traffic is unchanged**: the per-transaction proofs still cross the network once.
- **Privacy**: each transaction proof is zero-knowledge. The folding layers are not, but all they take in is
  transaction proofs that were public in the mempool, not keys or amounts.

How it is built: [pq-zk/p3-block](https://github.com/plowsof/monero-pq-regtest/tree/v0.3-block/pq-zk/p3-block);
results in [bench/results/p3-block.txt](https://github.com/plowsof/monero-pq-regtest/blob/v0.3-block/bench/results/p3-block.txt)
and [bench/results/scan.txt](https://github.com/plowsof/monero-pq-regtest/blob/v0.3-block/bench/results/scan.txt).

## Read this first: these are SP1 numbers, not the floor for post-quantum Monero

The proofs here come from SP1, a general zkVM: it proves that a RISC-V program ran, then wraps that in its own
recursion, so every proof is about 1.27 MB (790 KB with zstd) and costs about 2 minutes and 16+ GB of RAM whatever it
proves. A PQ transfer is only 90,000 cycles of work; nearly all of its cost is SP1's.

Designs built for the job are much smaller. [pq-zk/p3-transfer](pq-zk/p3-transfer) proves the transfer relation
(1 to 16 inputs and outputs) with a STARK made only for it: Plonky3, Poseidon2 over KoalaBear, Merkle depth 32, the
same output tree and commitments as monerod on the v0.2 branch. Round 5, laptop
([bench/results/p3-transfer.txt](bench/results/p3-transfer.txt)), 1 in -> 2 out:

| PQ transfer proof | security | size | prove | check | peak RAM |
|---|---|---|---|---|---|
| SP1 compressed (v0.1.0) | about 100 bits, not zero-knowledge | 1,273 KB (792 KB zstd) | 80 s, 36-core server | 86 ms | 19 GB |
| **dedicated STARK, zero-knowledge (v0.2)** | **100 bits, proven** | **128 KB** | **0.38 s, 1 thread; 0.21 s, 2** | **7.7 ms** | **73 MB** |
| dedicated STARK, zero-knowledge | 128 bits, proven | 179 KB | 0.7 s, 1 thread | 10 ms | 20 MB (one proof) |
| dedicated STARK, 16 in -> 16 out | 100 bits, proven | 169 KB | 1.7 s, 2 threads | 9.9 ms | 73 MB |

Security is proven FRI security (the Johnson bound): log2(blowup)/2 bits a query, plus 16 bits of grinding; blowup
16 and 42 queries make 100 bits. Round 4's 124 KB counted the "up to capacity" conjecture instead (twice the bits a
query), and that conjecture was refuted in 2025-2026 ([ePrint 2025/2046](https://eprint.iacr.org/2025/2046),
[2026/782](https://eprint.iacr.org/2026/782)): proven, those 124 KB were only about 58 bits. At the same proven 100
bits the old settings need 244 KB; a higher blowup (fewer queries) and a narrower trace brought it to 128 KB. zstd
does not shrink these proofs (they are hashes and random field elements).

A transaction with the zero-knowledge proof is about 131 KB with its notes: 87 times today's 1.5 KB rather than 530,
and a node would grow by 1.4 TB a year at today's volume. Making a proof takes a fraction of a second on a laptop,
and checking it is faster than checking a Monero transaction today.
On the v0.2 branch pq-wallet makes these proofs for transfers and monerod accepts them through pq-verify; migrations
still use SP1. Lattice-based ring signatures are smaller still (tens of KB), on different security assumptions. The notes (1,176 bytes per output, ML-KEM-768) and the migration (one time for each output, and it must
check today's elliptic-curve keys) are the same in any design.

**SP1's compressed proofs are not zero-knowledge.** They show the relation holds, but their FRI openings are not
masked, so they do not formally hide the private inputs (spend key, amounts, leaf index). SP1 gets zero-knowledge
only by wrapping in Groth16 or PLONK, which are not post-quantum. So this PoC's SP1 transfers and migrations are
correct but not private; a real design needs a hiding STARK, as in the dedicated prototype.

So read the PQ columns as "what a working PoC with off-the-shelf tools costs today", not as the price of
post-quantum Monero.

## At a glance

| | Monero today | PQ, dedicated STARK in every tx (v0.2) | PQ, SP1 proof in every tx (v0.1.0) | PQ, one SP1 proof per block |
|---|---|---|---|---|
| post-quantum | no (elliptic curves) | yes (hash-based STARK, zero-knowledge, 100 bits proven) | yes, but not zero-knowledge | yes, but not zero-knowledge |
| on chain per 1 in -> 2 out tx | 1.5 KB | 131 KB (128 bits: 181 KB) | 795 KB (zstd) | 21 KB (its share of the block proof + 2.6 KB) |
| chain growth a year, at today's volume | 28 GB | 1.4 TB (128 bits: 2.0 TB) | (replaced by the dedicated STARK) | 237 GB |
| wallet: make a tx | 60 ms, laptop, 1 thread | 0.38 s, laptop, 1 thread (128 bits: 0.7 s) | 80 s, 36-core server | 80 s, then 14 min for the block producer |
| wallet: peak RAM | 12 MB | 73 MB | 19 GB (16 GB at the least) | as per tx; the block producer 36 GB |
| node: check a tx | 13 ms | 7.7 ms (128 bits: 10 ms) | 86 ms (103 ms through monerod) | about 3 ms (146 ms for a 42-tx block) |
| node: check a day of txs | about 7 min | about 4 min (128 bits: 5 min) | about 44 min | about 1 min |
| receive: data for each output to be found | 9 bytes (encrypted amount, view tag) + a 32-byte tx key | 1,176-byte ML-KEM-768 note | 1,176-byte ML-KEM-768 note | as per tx |

## Chain growth

![Projected full node size over 5 years for each design](bench/charts/chain-growth.png)

| | Monero today | PQ, dedicated STARK in every tx, 100 bits | PQ, dedicated STARK in every tx, 128 bits | PQ, one SP1 proof per block | PQ, per block, proofs pruned |
|---|---|---|---|---|---|
| on chain per 1 in -> 2 out tx | 1.5 KB | 131 KB | 181 KB | 21 KB | 2.6 KB |
| chain growth a day | 77 MB | 4.0 GB | 5.5 GB | 649 MB | 78 MB |
| chain growth a year | 28 GB | 1.4 TB | 2.0 TB | 237 GB | 29 GB |
| full node in 5 years | 440 GB | 7.5 TB | 10.3 TB | 1.5 TB | 442 GB |
| a node's CPU to check a day of txs | about 7 min | about 4 min | about 5 min | about 1 min | about 1 min |

Security is proven, not conjectured (see [Read this first](#read-this-first-these-are-sp1-numbers-not-the-floor-for-post-quantum-monero)).
Against a quantum attacker each is about half: 100 bits is about 50, 128 bits about 64 (the level of AES-128). Monero
today is about 128 bits against classical attackers. SP1 proofs in every transaction (8.8 TB a year) are no longer
projected: on v0.2, transfers use the dedicated STARK.

From a node on mainnet, 30 days to 2026-12-14: 30,347 transactions and 77 MB a day; a full node holds 299 GB. The
projection holds that volume flat, though it grew 24% over the past year. "Proofs pruned" means a node deletes each
block's proof once it has checked it. Growth is then as today's, but a new node cannot re-check old blocks.

## Size of a transaction

![Bytes on chain per transaction](bench/charts/size-per-tx.png)

An SP1 compressed proof is 1.27 MB whatever it proves, and about 790 KB with zstd. The rest of a 1 in -> 2 out PQ
transfer is 2.6 KB: two ML-KEM-768 notes (2 x 1,176 bytes) and the public values. That is close to today's average
transaction (2.5 KB on mainnet), so the proof is the whole difference.

## Time to make a transaction

![Time for a wallet to make the proof](bench/charts/make-tx.png)

About 110 s of each proof is SP1's fixed cost, whatever the proof contains. A PQ transfer is only 90,000 RISC-V
cycles and still takes 80 s. Batching shares that cost: 8 migrations in one proof take 187 s, 23 s each. A polyseed
migration is the slowest: its PBKDF2 (10,000 rounds of HMAC-SHA256) is 14.4 million cycles.

## Time to check a transaction

![Time for a node to check one transaction](bench/charts/verify-tx.png)

The check itself is 86 ms. Through monerod it is about 103 ms a proof, because monerod starts `pq-verify` for each
one; a built-in verifier would not pay that. One proof per block shares one check among about 42 transactions.

## Memory

![Peak memory to make one proof](bench/charts/ram.png)

SP1 runs several provers at once. Fewer workers need less RAM and take longer:

| SP1 setting | migration: peak RAM | time | polyseed migration: peak RAM | time |
|---|---|---|---|---|
| default | 24.6 GB | 139 s | 70.5 GB | 307 s |
| 2 workers | 17.6 GB | 164 s | 48.5 GB | 378 s |
| 1 worker | 16.3 GB | 235 s | 35.8 GB | 541 s |

Smaller shards (the part of the trace SP1 proves at once) help only the big polyseed proof, and slowly:

| 1 worker, shards | migration: peak RAM | time | polyseed migration: peak RAM | time |
|---|---|---|---|---|
| full size | 16.3 GB | 235 s | 35.8 GB | 541 s |
| 1/2 | 15.6 GB | 236 s | 26.1 GB | 699 s |
| 1/4 | 16.1 GB | 253 s | 22.7 GB | 999 s |
| 1/8 | 15.9 GB | 256 s | 21.1 GB | 1,548 s |

About 16 GB is the floor. A PQ transfer, only 90,000 cycles, also needs 19 GB, so the floor looks like SP1's own recursion, not this program. So a wallet needs a computer with
more than 16 GB of RAM (32 GB in practice), or a proving service, which then learns which outputs are whose.
Run: `bench/ram-sweep.sh`; results in [bench/results/ram-sweep.txt](bench/results/ram-sweep.txt).

## One proof per block: what it asks of the block producer

A block producer (the miner, or whoever builds the block) collects the transactions with their proofs, proves one
aggregate that checks them all (`pq-aggregate`), and puts only that proof in the block. Monero makes a block every
2 minutes on average, about 42 transactions at today's volume. So the producer must prove a 42-proof aggregate in
under 2 minutes, block after block, or fall behind.

What that means for a miner:

- **Hardware.** Today a miner needs only the RandomX hash power. With one proof per block, it also needs a prover
  that keeps up: on the 36-core server here, a single proof already takes 80-310 s and 19-70 GB of RAM.
- **Centralisation.** If only big operators can prove fast enough, small miners must buy proofs from them or stop
  building blocks. For Monero that is a real cost, since pool and miner decentralisation is a core value.
- **Mining pools.** Pools build the blocks today, so the prover would sit with the pool, not with each miner.
- **Bandwidth.** The individual proofs still travel between nodes before they are aggregated: about 790 KB a
  transaction, 24 GB a day for each node that relays them.

### Measured: how long the aggregate takes

![Time to aggregate a block's proofs](bench/charts/block-producer.png)

`bench/agg-scaling.sh` on the 36-core server (72 threads, 503 GB), aggregating n PQ transfer proofs:

| transactions in the block | prove | peak RAM | proof | check by a node |
|---|---|---|---|---|
| 1 | 115 s | 19.1 GB | 784 KB | 84 ms |
| 4 | 177 s | 29.1 GB | 798 KB | 100 ms |
| 16 | 409 s (6.8 min) | 30.7 GB | 787 KB | 99 ms |
| **42 (today's block)** | **854 s (14.2 min)** | **36.0 GB** | 789 KB | 146 ms |
| 100 | 1,636 s (27.3 min) | 51.9 GB | 801 KB | 88 ms |
| 42, 1 worker | 1,175 s (19.6 min) | 27.3 GB | 793 KB | 76 ms |

- **The proof stays the same size and as fast to check**, however many transactions it holds: the gain for nodes
  is real.
- **Proving grows with the block:** about 15-18 s for each transaction on top of the 115 s for one. A block of
  today's size takes 14 minutes, 7 times the block time. To keep up, a producer needs about 7 such servers working
  on different blocks at once, or hardware about 7 times faster (GPUs; not measured here).
- **Pipelining does not remove the cost.** A producer could mine block N+1 while still proving block N, with the
  proof following later. That keeps 2-minute blocks but delays when a block is final by the proving time, and the
  producer must still prove 720 blocks a day: about 7 servers busy all day at today's volume.
- **The block producer adds about 36 GB of RAM** and a server's worth of cores per block in flight, on top of
  mining. A home miner has neither; a pool could.
## Progress by round

| | round 1 | round 2 | round 3 | round 4 | round 5 |
|---|---|---|---|---|---|
| what changed | first full run | batching, 40-byte self-notes, light verifier, faster PBKDF2 | proofs sent zstd-compressed | one proof for many (aggregate), checked by monerod | transfers with the dedicated STARK (zero-knowledge, 100 bits proven); Poseidon2 tree |
| 8 migrations | 8 proofs, 1,112 s, 10.2 MB | 1 proof, 183 s, 1.27 MB | 1 proof, 187 s, 787 KB | 1 proof, 188 s, 804 KB | 1 proof, 205 s, 797 KB |
| proof size | 1.27 MB | 1.27 MB | 790 KB | 790 KB | migration 790 KB; transfer 128-130 KB |
| node: check a proof | 30 s | 0.76 s | about 0.1 s | about 0.1 s; a 3-proof aggregate 109 ms | a transfer 7.7 ms (laptop); a 3-proof aggregate 112 ms |
| note per migrated output | 1,176 B | 40 B | 40 B | 40 B | 40 B |
| polyseed migration | 17.3 M cycles, 338 s | 14.4 M cycles, 310 s | 14.4 M cycles, 307 s | 14.4 M cycles, 316 s | 14.5 M cycles, 346 s |
| restart, every proof checked again | 225 s | 4.2 s | 0.9 s | 1.4 s (16 migrations, 4 transfers, an aggregate) | 1.1 s (the same) |

Rounds 1 and 2 ran on a 36-core Xeon E5-2697 v4, round 3 on a 36-core Xeon E5-2699 v3, round 4 on a 28-core Xeon
E5-2697 v3, round 5 on a 24-core Xeon E5-2690 v3 (all vast.ai). Round 4: [bench/results/round4-full.txt](bench/results/round4-full.txt);
round 5: [bench/results/round5-full.txt](bench/results/round5-full.txt), the full regtest test with transfers proved by
the dedicated STARK and checked by monerod (2 transfers, a replay, a changed note, a rollback, a restart): all passed.
A transfer proof took 0.1 s on that box; SP1 migrations took as long as in round 4.

## Notes for each output: which ML-KEM

ML-KEM-512, -768 and -1024 are compared in [PQ_README.md](PQ_README.md#which-ml-kem-for-the-notes) (`pq-kem-bench`).
The choice changes a transfer by less than 0.5%, so the PoC keeps ML-KEM-768 (NIST level 3).

## How it was measured

- Monero today: `pq-bench` (a 1 in -> 2 out RingCT signature, CLSAG ring 16 + Bulletproof+, then the checks monerod
  runs), one thread, Intel i5-10210U laptop; peak RAM with `/usr/bin/time`. Mainnet volume and sizes: block headers
  of the last 21,600 blocks from a node, 2026-12-14.
- PQ: SP1 6.10.0, compressed STARK proofs (no Groth16 or PLONK wrap, which are not post-quantum), on vast.ai
  servers with 36 cores and 251-503 GB of RAM. Peak RAM with `/usr/bin/time`.
- Estimates are marked as such: the per-block numbers assume an aggregate proof is the same size as any compressed
  proof, and a check as fast.
