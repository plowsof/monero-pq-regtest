# How the proof of concept got here

The current figures are in [BENCHMARKS.md](BENCHMARKS.md). This page keeps the earlier stages: SP1 proofs, the
rounds of measurements, and the first estimates for one proof per block. Numbers here are as measured at the time
(the dedicated STARK was then at 100 bits proven; it is now 128).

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

![Projected full node size over 5 years for each design](bench/charts/history/chain-growth.png)

| | Monero today | PQ, dedicated STARK in every tx, 100 bits | PQ, dedicated STARK in every tx, 128 bits | PQ, one SP1 proof per block | PQ, per block, proofs pruned |
|---|---|---|---|---|---|
| on chain per 1 in -> 2 out tx | 1.5 KB | 131 KB | 181 KB | 21 KB | 2.6 KB |
| chain growth a day | 77 MB | 4.0 GB | 5.5 GB | 649 MB | 78 MB |
| chain growth a year | 28 GB | 1.4 TB | 2.0 TB | 237 GB | 29 GB |
| full node in 5 years | 440 GB | 7.5 TB | 10.3 TB | 1.5 TB | 442 GB |
| a node's CPU to check a day of txs | about 7 min | about 4 min | about 5 min | about 1 min | about 1 min |

Security is proven, not conjectured (see the Read this first section above).
Against a quantum attacker each is about half: 100 bits is about 50, 128 bits about 64 (the level of AES-128). Monero
today is about 128 bits against classical attackers. SP1 proofs in every transaction (8.8 TB a year) are no longer
projected: on v0.2, transfers use the dedicated STARK.

From a node on mainnet, 30 days to 2026-12-14: 30,347 transactions and 77 MB a day; a full node holds 299 GB. The
projection holds that volume flat, though it grew 24% over the past year. "Proofs pruned" means a node deletes each
block's proof once it has checked it. Growth is then as today's, but a new node cannot re-check old blocks.

## Size of a transaction

![Bytes on chain per transaction](bench/charts/history/size-per-tx.png)

An SP1 compressed proof is 1.27 MB whatever it proves, and about 790 KB with zstd. The rest of a 1 in -> 2 out PQ
transfer is 2.6 KB: two ML-KEM-768 notes (2 x 1,176 bytes) and the public values. That is close to today's average
transaction (2.5 KB on mainnet), so the proof is the whole difference.

## Time to make a transaction

![Time for a wallet to make the proof](bench/charts/history/make-tx.png)

About 110 s of each proof is SP1's fixed cost, whatever the proof contains. A PQ transfer is only 90,000 RISC-V
cycles and still takes 80 s. Batching shares that cost: 8 migrations in one proof take 187 s, 23 s each. A polyseed
migration is the slowest: its PBKDF2 (10,000 rounds of HMAC-SHA256) is 14.4 million cycles.

## Time to check a transaction

![Time for a node to check one transaction](bench/charts/history/verify-tx.png)

The check itself is 86 ms. Through monerod it is about 103 ms a proof, because monerod starts `pq-verify` for each
one; a built-in verifier would not pay that. One proof per block shares one check among about 42 transactions.

## Memory

![Peak memory to make one proof](bench/charts/history/ram.png)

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

![Time to aggregate a block's proofs](bench/charts/history/block-producer.png)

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

## Degree 4 against degree 8

Measured before the wider (12-element) digest; the final figures are in [BENCHMARKS-POSEIDON2.md](BENCHMARKS-POSEIDON2.md).

The transaction proof at degree 8, measured ([p3-transfer-d8.txt](bench/results/p3-transfer-d8.txt), laptop, one
thread, 1 in -> 2 out):

| | degree 4 (today) | degree 8 |
|---|---|---|
| proven soundness | 83 bits | **131 bits** |
| proof | 183 KB | 228 KB (+25%) |
| make | 0.88 s | 1.15 s (+30%) |
| check | 11 ms | 14 ms |
| peak RAM | 21 MB | 24 MB |

Measured on one rented server, both degrees on the same box ([p3-block-d4-vs-d8.txt](bench/results/p3-block-d4-vs-d8.txt),
AMD EPYC 7502, 32 cores, 64 threads):

| block proof | degree 4 (today) | degree 8 |
|---|---|---|
| proven soundness (weakest layer) | 67 bits | **128.7 bits** |
| proof, 2 / 4 / 8 transactions | 350 / 351 / 356 KB | 525 / 528 / 531 KB (+50%) |
| made in, 2 / 4 / 8 transactions | 10.7 / 18.6 / 32.2 s | 21.5 / 37.0 / 63.8 s (about 2x) |
| check (block of 4, whole program) | 20-30 ms | 30-40 ms |
| peak RAM, 4 / 8 transactions | 2.8 / 5.4 GB | 5.2 / 10.1 GB (about 2x) |
| making the pinned verifier | 19 s | 37 s |
| block test (changed statement refused) | passes | passes |

Degree 8 doubles the proving time and memory and makes the block proof half as big again; it is still one proof of
about half a megabyte per block, checked in tens of milliseconds. On the laptop (2 threads) a block of 4 took 280 s.

## The canonical shape, measured at degree 4

Measured with the canonical shape ([round8-full.txt](bench/results/round8-full.txt), a 22-core Xeon E5-2696 v4,
44 threads): a block proof of 42 transactions is 341,586 bytes (347,186 before), folded in 154 s with 20.6 GB, and
checked in 33 ms. In the full regtest test, monerod checked a block proof of 2 transactions in **38 ms**, against
11.5 s before, when it had to make the verifier first; the verifier for 2 transactions was made ahead of time.
