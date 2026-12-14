# Benchmarks: post-quantum Monero (this proof of concept) against Monero today

Monero today is fast and small, but not post-quantum. This proof of concept moves outputs to a post-quantum state
and spends them with SP1 STARK proofs, which are hash-based. Each proof makes a transaction about 530 times bigger
and takes minutes and 16-70 GB of RAM to make. With one proof per block, the chain grows about 8 times faster than
today. Without its proof, a PQ transaction is about the same size as today's.

All numbers are measured: today's Monero on mainnet and with `pq-bench`, the PQ side with the full regtest test
(`tests/pq_migration/zk-e2e.sh`) on a rented 36-core server. Every run is in [bench/results/](bench/results/); the
charts come from [bench/charts.py](bench/charts.py).

## At a glance

| | Monero today | PQ, a proof in every tx | PQ, one proof per block |
|---|---|---|---|
| post-quantum | no (elliptic curves) | yes (hash-based STARK) | yes |
| on chain per 1 in -> 2 out tx | 1.5 KB | 795 KB (zstd) | 21 KB (its share of the block proof + 2.6 KB) |
| chain growth a year, at today's volume | 28 GB | 8.8 TB | 237 GB |
| wallet: make a tx | 60 ms, laptop, 1 thread | 80 s, 36-core server | 80 s, plus the block producer's aggregate |
| wallet: peak RAM | 12 MB | 19 GB (16 GB with 1 worker, being measured lower) | as per tx |
| node: check a tx | 13 ms | 86 ms (103 ms through monerod) | about 2 ms (estimate) |
| node: check a day of txs | about 7 min | about 44 min | about 1 min |
| receive: data for each output to be found | 9 bytes (encrypted amount, view tag) + a 32-byte tx key | 1,176-byte ML-KEM-768 note | as per tx |

## Chain growth

![Projected full node size over 5 years for each design](bench/charts/chain-growth.png)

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

Smaller shards (the trace SP1 proves at once) are being measured, to see if a 16 GB computer can make a proof.
Run: `bench/ram-sweep.sh`.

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

Being measured on the same server: `bench/agg-scaling.sh` times aggregates of 1, 4, 16, 42 and 100 transfer proofs,
with peak RAM, at SP1's default settings and with 1 worker.

## Progress by round

| | round 1 | round 2 | round 3 |
|---|---|---|---|
| what changed | first full run | batching, 40-byte self-notes, light verifier, faster PBKDF2 | proofs sent zstd-compressed |
| 8 migrations | 8 proofs, 1,112 s, 10.2 MB | 1 proof, 183 s, 1.27 MB | 1 proof, 187 s, 787 KB |
| proof size | 1.27 MB | 1.27 MB | 790 KB |
| node: check a proof | 30 s | 0.76 s | about 0.1 s |
| note per migrated output | 1,176 B | 40 B | 40 B |
| polyseed migration | 17.3 M cycles, 338 s | 14.4 M cycles, 310 s | 14.4 M cycles, 307 s |
| restart, every proof checked again | 225 s | 4.2 s | 0.9 s |

Rounds 1 and 2 ran on a 36-core Xeon E5-2697 v4, round 3 on a 36-core Xeon E5-2699 v3 (vast.ai).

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
