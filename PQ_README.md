# monerod with the hf16_pq migration (regtest proof of concept)

This is monero v0.18.5.5 with the migration of
[perfect-daemon/monero-enhanced `hf16_pq`](https://github.com/perfect-daemon/monero-enhanced/tree/master/hf16_pq)
built into the daemon, so it can be tried on a local regtest chain.

**Regtest only.** `monerod` refuses to start without `--regtest`.

## Post-quantum vs today's Monero

All benchmarks, with charts: [BENCHMARKS.md](BENCHMARKS.md).

The PQ sizes and times below are those of SP1, a general zkVM, whose proofs are about 1.27 MB whatever they prove.
A STARK made only for a transfer ([pq-zk/p3-transfer](pq-zk/p3-transfer), zero-knowledge, 100 bits proven) is
128 KB, proved in 0.38 s and checked in 7.7 ms on a laptop (round 5); see
[BENCHMARKS.md](BENCHMARKS.md#read-this-first-these-are-sp1-numbers-not-the-floor-for-post-quantum-monero).

**Privacy warning:** SP1's compressed STARKs are not zero-knowledge, so the proofs in this PoC show that the rules hold
but do not formally hide a transfer's or migration's private inputs. Regtest only.

| | standard Monero tx, 1 in -> 2 out | PQ transfer, dedicated STARK (prototype) | PQ transfer, SP1 | PQ migration of 1 output, SP1 | PQ migration, 8 outputs in one SP1 proof |
|---|---|---|---|---|---|
| size | **1.5 KB** (whole tx) | **128 KB** proof + 2.3 KB notes | **785 KB** proof (zstd) + 2.3 KB notes | **790 KB** + 40 B note | **804 KB** in all, 100 KB per output |
| create | **0.06 s** (laptop, 1 thread) | **0.38 s** (laptop, 1 thread) | **87 s** (28-core server) | **142-316 s** (path 1 to polyseed) | **188 s** in all, 24 s per output |
| verify | **13 ms** | **7.7 ms** | **86 ms** (about 0.1 s through monerod) | about 0.1 s | about 0.1 s for all 8 |
| RAM to create | 12 MB | 73 MB | 21 GB | 25-71 GB | 37 GB |
| post-quantum | no (elliptic curves) | yes (hash-based STARK) | yes | yes | yes |
| zero-knowledge | yes (ring signature, RingCT) | yes (hiding FRI, 100 bits proven) | no | no | no |

With SP1, a PQ transfer is about **520 times bigger**, **7 times slower to check** and takes a server minute and a half
to make; almost all of that is SP1's fixed cost, whatever the proof contains. With the dedicated STARK it is **87
times bigger**, **faster to check than today's** and takes under half a second on a laptop. SP1 numbers: round 4
([bench/results/round4-full.txt](bench/results/round4-full.txt)); dedicated, round 5:
[bench/results/p3-transfer.txt](bench/results/p3-transfer.txt); the full regtest test with dedicated transfers
checked by monerod passed in round 5 ([bench/results/round5-full.txt](bench/results/round5-full.txt)). The details and how they were measured are under
[Results](#results) and [Benchmark of the transparent kind](#benchmark-of-the-transparent-kind).

### Chain growth: today and after the switch

![Projected full node size over 5 years for each design](bench/charts/chain-growth.png)

| | Monero today | PQ, dedicated STARK in every tx, 100 bits (v0.2) | PQ, dedicated STARK, 128 bits | PQ, one folded proof per block (branch v0.3-block) | PQ, per block, proofs pruned |
|---|---|---|---|---|---|
| on chain per 1 in -> 2 out tx | 1.5 KB | 131 KB (128 KB proof + 2.3 KB notes) | 181 KB | 8.6 KB (2.6 KB + its share of the 252 KB block proof) | 2.6 KB |
| chain growth a day | 77 MB | 4.0 GB | 5.5 GB | 260 MB | 78 MB |
| chain growth a year | 28 GB | 1.4 TB | 2.0 TB | 95 GB | 29 GB |
| full node in 5 years | 440 GB | 7.5 TB | 10.3 TB | 774 GB | 442 GB |
| a node's CPU to check a day of txs | about 7 min | about 4 min | about 5 min | about 4 min (relayed txs) + 11 s (blocks) | the same |

The dedicated STARK's security is proven (round 5); 100 bits is the default, 128 bits matches Monero's classical
security today. SP1 proofs in every transaction (v0.1.0, 8.8 TB a
year) are no longer projected: on v0.2, transfers use the dedicated STARK.

Today's numbers are mainnet, read from a node: 30 days to 2026-12-14, 30,347 transactions and 77 MB a day, full node
299 GB. The projection holds that volume flat; it grew 24% over the past year. Without its proof, a PQ transaction is
about 2.6 KB, the size of today's average transaction, so the proofs are the whole difference. One proof per block
folds the block's dedicated transaction proofs into one 252 KB proof (Plonky3 recursion, `pq-zk/p3-block`); the block
producer needs a server, and monerod does not use it yet. Pruning proofs once checked means a new node cannot re-check
old blocks. What each design means for a wallet, a node and a miner:
[BENCHMARKS.md](BENCHMARKS.md#what-it-means-for-a-wallet-a-node-and-a-miner).

**Never use real keys or seeds.** This is a proof of concept on a local chain. It has two kinds of migration:

- **Transparent** (`pq_migrate`, the upstream design as written): the "proof" is the witness itself. It holds the
  output secret key, the view key, the spend key and the seed bytes, in the clear, and the daemon keeps it in
  `pq_migration.log`.
- **STARK** (`pq-wallet migrate`, or `pq_build_witness` + `pq-prove` + `pq_submit_migration`): the witness stays
  with the wallet and the daemon only sees a STARK proof (an SP1 one, so not formally zero-knowledge: see the warning
  above). `--pq-require-zk` makes the daemon refuse the transparent kind.

## What is built in

- `src/pq_migration/pq_hf16.hpp` and `pq_hf16_monero.cpp`: the upstream equations and state machine, with two changes:
  - `MigrationConfig::delay` can be set with `--pq-migration-delay <seconds>` (default 2 years).
  - Equation 11, the post-quantum amount commitment, is not written upstream, because no post-quantum primitive is
    chosen yet. Here it is a hash commitment, Poseidon2 `H(AMOUNT; r, a)` over KoalaBear (`poseidon2.h`, `r` from 32
    bytes), so the PQ transfer proofs can open it inside the STARK.
- `src/pq_migration/pq_migration.cpp`: builds the legacy state from the node's own chain, in chain order (each block's
  miner tx, then its txs). It scans for the outputs of the given keys the way wallet2 does (main address and
  subaddresses), builds the witness, and merges migrations with `apply_migration_transactions`. Merges are logged and
  replayed after a restart. A time update with the top block's timestamp is applied before each call.
- Legacy spends of a migrated or waiting key image are refused (`check_tx_inputs`), so they cannot enter the pool or
  a block. The list is kept in `pq_frozen_key_images` in the data directory.
- A post-quantum payment protocol on top: PQ addresses, PQ transfers proved by STARKs, ML-KEM-768 notes, PQ key
  images, and rollback of the last merges.
- `pq-wallet-seed`: the upstream `wallet_seed` tool, which also prints the view key and the address.

Not done: migrations and PQ transfers are not relayed between nodes or put in blocks; they are made by RPC on one
node. Rollback is by RPC (`pq_rollback`), not tied to legacy chain reorganisations yet.

## Post-quantum proofs (SP1 STARKs)

`pq-zk/` proves the relations in zero knowledge with [SP1](https://github.com/succinctlabs/sp1) 6.10.0, as
**compressed STARK** proofs (hash-based, no elliptic curves). The Groth16/PLONK wraps are refused: they are not
post-quantum.

- `pq-zk/relation`: the hf16_pq equations 1-11 in Rust, the same as `pq_hf16_monero.cpp`, including Monero's
  hash-to-point (`ge_fromfe_frombytes_vartime`, ported). Equation 1 is a Merkle path (Keccak, depth 32) to a public
  root of all legacy outputs, so the proof does not reveal which output is migrated. Path 3 (seed) covers every
  scheme of equation 8: `wallet2_electrum_hashed`, polyseed, Cake, Trezor, MyMonero and Ledger.
- **Batches**: one proof migrates up to 64 outputs under one legacy root, with distinct key images. The proof binds
  the hash of the outputs' notes, so a relay cannot swap them.
- **Self-notes**: a migration pays the wallet itself, so its note is 40 bytes (key image and amount, masked with
  keys from the PQ spend key), not a 1176-byte ML-KEM note.
- **PQ transfers**: Merkle paths over all PQ outputs, ownership, key images `H(k || leaf index)` and the amount
  balance. Each new output carries a 1176-byte ML-KEM-768 note so its owner finds it. A change output gets the same
  note size as a payment, so the note size does not show which output is the change.
- `pq-zk/program`: the SP1 guest, one program for migrations, batches and transfers.
- Tools: `pq-wallet` (keys, scan, migrate, transfer), `pq-kem-bench` (the ML-KEM sizes compared), `pq-prove witness.json proof [compressed|core]`, `pq-verify`,
  `pq-exec witness.json` (cycles only), `pq-check witness.json` (native check, no SP1), `pq-keygen <scheme>`.
- `pq-verify` checks a compressed proof with the light `sp1-verifier` crate. The verifying key's hash is computed
  once and cached next to the program (`pq-verify.vkey`). `--sdk` uses the full SP1 SDK instead.

monerod runs `pq-verify` (`--pq-verifier`, default next to monerod), checks that the root is one it had after some
block and that the notes match, and merges. Proofs are kept in the log and checked again after a restart.

### Results

Full run of `tests/pq_migration/zk-e2e.sh` on a 36-core Xeon E5-2697 v4 (72 threads, 251 GB), 2026-12-14. All checks
passed. The whole output is in `bench/results/round2-full.txt`; the run before the speedups is `round1-full.txt`.

| proof | cycles | prove | peak RAM | proof size |
|---|---|---|---|---|
| migration, path 1 (spend key) | 0.62 M | 136 s | 27 GB | 1.27 MB |
| migration, path 2 (spend + view key) | 0.62 M | 141 s | 25 GB | 1.27 MB |
| migration, path 3, default wallet, 2 outputs in one proof | 1.37 M | 149 s | 27 GB | 1.27 MB |
| migration, path 3, polyseed (PBKDF2, 10000 rounds) | 14.4 M | 310 s | 68 GB | 1.27 MB |
| migration, path 2, 8 outputs in one proof | 4.88 M | 183 s (23 s each) | 34 GB | 1.27 MB (159 KB each) |
| PQ transfer, 1 in -> 2 out | 0.09 M | 82 s | 22 GB | 1.27 MB |

- A proof is 1.27 MB whatever it proves; about 790 KB with `zstd -19`. A standard legacy tx is 1.5 KB.
- About 110 s of each proof is SP1's fixed cost, so batching is what makes migrations cheap.
- monerod checks a proof in 0.76 s (the check itself: 86 ms; the rest is starting `pq-verify`).
- Restart with 14 migrations and 3 transfers in the log, every proof checked again: 4.2 s.
- Round 1 to round 2: 8 migrations 1112 s -> 183 s, verify 30 s -> 0.76 s, migration note 1176 B -> 40 B,
  polyseed 17.3 M -> 14.4 M cycles, restart 225 s -> 4.2 s.

Proving needs 20-70 GB of RAM. GitHub's free runner cannot finish it, so CI runs the quick part on every build
(`PQ_ZK_QUICK=1`: relation tests, the regtest chain, every seed scheme executed in the guest). The full run is a
manual workflow run with the `prove` input, for a runner that is big enough.

### Which ML-KEM for the notes

Each PQ transfer output carries a note, so its owner can find it and learn the amount. The note is an ML-KEM
ciphertext, the 72-byte body and a 16-byte MAC. The PoC uses ML-KEM-768. `pq-kem-bench` compares the three sizes
(laptop, Intel i5-10210U, one thread, medians of 3000 runs, 2026-12-14):

| | ML-KEM-512 | **ML-KEM-768 (used)** | ML-KEM-1024 |
|---|---|---|---|
| NIST level (about as hard as breaking) | 1 (AES-128) | 3 (AES-192) | 5 (AES-256) |
| note per output | 856 B | 1176 B | 1656 B |
| notes of a 1 in -> 2 out transfer | 1.7 KB | 2.4 KB | 3.3 KB |
| share of that transfer (proof ~790 KB with zstd) | 0.2% | 0.3% | 0.4% |
| PQ address (address key + ML-KEM key + checksum) | 836 B | 1220 B | 1604 B |
| make a note (sender) | 15 us | 24 us | 33 us |
| read a note (every wallet, for every PQ output it scans) | 13 us | 16 us | 19.5 us |
| scan 1 million PQ outputs | 13 s | 16 s | 19.5 s |

What to weigh:
- **Size hardly depends on it.** The STARK proof is more than 99% of a transfer. Going down to ML-KEM-512 saves 640
  bytes on a 790 KB transfer.
- **Speed hardly depends on it.** All three read a note in under 20 us, so scanning is not the bottleneck.
- **What a break would expose.** The notes protect privacy, not funds. Spending needs the PQ spend key `k`, which
  the notes never hold. Whoever breaks the KEM learns amounts and which outputs a wallet received.
- **The notes stay on the chain forever.** An attacker can store them now and decrypt them years later. A level
  that is fine for a short-lived session key is less fine for a permanent public record. ML-KEM-512 also has the
  thinnest margin of the three: some cryptographers argue it falls short of level 1.
- **Address length is the main cost of a higher level.** Even ML-KEM-512 makes the address 12 times the bytes of
  a Monero address (69 bytes, 95 characters); ML-KEM-768 makes it 18 times.

So ML-KEM-768 stays: the bigger choices change less than 0.5% of a transfer, while the chain keeps the notes for good.

## RPC (JSON-RPC on the unrestricted port, regtest only)

| method | params | result |
|---|---|---|
| `pq_migrate` | `path`: `seed`, `spend_key_and_view_key` or `spend_key`; `seed` (25 words, path `seed`); `spend_secret_key`, `view_secret_key` (hex, other paths); optional `key_images`, `subaddress_major_max` (1), `subaddress_minor_max` (50), `pq_owner_commitment` (hex, else random) | transparent: `migrations`, per output `accepted` or a `reason`, and the new output |
| `pq_build_witness` | as `pq_migrate`, plus `scheme` and `seed_derived` for the other seed schemes | per output, `witness_json` for the prover (contains secrets) |
| `pq_submit_migration` | `proof`: hex of a proof; `notes`: one hex note per migrated output | `migrations`: per output `accepted` or a `reason`; `verify_ms` |
| `pq_migration_status` | `key_images` | per key image: `spent`, `not_migrated`, `waiting` (+ `waiting_time_left`) or `migrated` |
| `pq_time_update` | `time` (seconds; only forward) | |
| `pq_migration_info` | | counts, `time`, `delay`, `legacy_root`, `zk_migrations` |
| `pq_submit_transfer` | `proof`, `notes` (one per new output) | `accepted` or a `reason`, `key_images`, `output_indices`, `fee`, `pq_root`, `verify_ms` |
| `pq_get_outputs` | `start` (0), `count` (1000) | PQ outputs with their notes |
| `pq_key_images_spent` | `key_images` | which PQ key images are spent |
| `pq_rollback` | `state`: `migration` or `pq`; `merge` | undoes the merges from `merge` on |

Path `seed` of `pq_migrate` only takes `wallet2_electrum_hashed` seeds: path 3 of the spec refuses plain
`wallet2_electrum` seeds. This monero-wallet-cli makes `wallet2_electrum_hashed` seeds by default (`--legacy-seed`
for the old kind). Wallets with old seeds use the two key paths, which wait for the delay.

## Try it

```bash
./monerod --regtest --keep-fakechain --offline --fixed-difficulty 1 --data-dir /tmp/pq --pq-migration-delay 600 \
  --pq-require-zk --pq-verifier ./pq-verify --detach
./pq-wallet-seed wallet2_electrum_hashed            # prints seed, sk_spend, sk_view, address
curl -s localhost:18081/json_rpc -d '{"jsonrpc":"2.0","id":0,"method":"generateblocks","params":{"amount_of_blocks":5,"wallet_address":"<address>"}}'
./pq-wallet alice.json new --daemon http://127.0.0.1:18081
./pq-wallet alice.json migrate --words "<25 words>" --daemon http://127.0.0.1:18081   # proves, then submits
./pq-wallet alice.json balance --daemon http://127.0.0.1:18081
./pq-wallet bob.json new --daemon http://127.0.0.1:18081
./pq-wallet alice.json transfer <bob's PQ address> 1000000000000 --daemon http://127.0.0.1:18081
```

Without `--keep-fakechain`, regtest starts a new chain at every start, and the PQ state is reset with it.
Wallets need `--allow-mismatched-daemon-version`, because regtest runs hard fork 16 from block 1. Legacy transfers
need about 100 blocks first, for unlocked coinbase outputs and ring decoys.

Tests:
- `tests/pq_migration/e2e.sh <bin dir>`: the transparent flow, including a refused legacy spend of migrated
  outputs through `monero-wallet-rpc`. CI runs it on every build.
- `tests/pq_migration/zk-e2e.sh <bin dir> <pq-zk tools dir> <results file>`: the STARK flow. It covers every path
  and seed scheme, a batch, PQ transfers, replay, a changed note, rollback and restart.

## Benchmark of the transparent kind

`pq-bench [runs]` times, in one process with no RPC, a standard 1 in -> 2 out RingCT signature (CLSAG ring 16 +
Bulletproof+, `genRctSimple`, then the checks monerod runs) against one transparent PQ migration on each path.
Medians, one thread, on a laptop (Intel i5-10210U, 2026-12-13):

| | create | verify | size |
|---|---|---|---|
| standard tx 1 in -> 2 out (CLSAG16 + BP+) | 59-64 ms | 13-14 ms | 1507 B (whole tx, from regtest) |
| PQ migration, path 1 (spend key) | 0.55 ms | 0.29 ms | 209 B |
| PQ migration, path 2 (spend + view key) | 0.70 ms | 0.43 ms | 242 B |
| PQ migration, path 3 (seed) | 0.72 ms | 0.44 ms | 347 B |

These numbers only measure checking the equations in the clear. The STARK numbers are under Results.
CI runs the benchmark and puts `pq-bench.txt` in each release.

## Linux binaries

GitHub Actions builds `monerod`, `monero-wallet-cli`, `monero-wallet-rpc`, `pq-wallet-seed` and `pq-bench` on Ubuntu 22.04.
They link the system libraries. The PQ tools (`pq-wallet`, `pq-verify` and the rest) come in a second tarball.

The binaries need:

```bash
sudo apt install libboost-chrono1.74.0 libboost-filesystem1.74.0 libboost-locale1.74.0 libboost-program-options1.74.0 \
  libboost-regex1.74.0 libboost-serialization1.74.0 libboost-thread1.74.0 libzmq5 libunbound8 libsodium23 \
  libhidapi-libusb0 libusb-1.0-0 libsecp256k1-0 libunwind8 libreadline8
```

Tags `v*` publish a pre-release with both tarballs, their SHA-256 and build attestations.

## Licences

Monero: `LICENSE`. The hf16_pq code: BSD 3-Clause, (c) 2026 perfect-daemon, `src/pq_migration/LICENSE`.
