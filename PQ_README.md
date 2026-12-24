# monerod with the hf16_pq migration (regtest proof of concept)

This is monero v0.18.5.5 with the migration of
[perfect-daemon/monero-enhanced `hf16_pq`](https://github.com/perfect-daemon/monero-enhanced/tree/master/hf16_pq)
built into the daemon, so it can be tried on a local regtest chain.

**Regtest only.** `monerod` refuses to start without `--regtest`. This is exploratory work, not a design for Monero: what
works, what does not and what is missing is in [FCMP-PQ.md](FCMP-PQ.md#read-this-first).

## Post-quantum vs today's Monero

For today's volume (about 42 transactions a block), with a PQ transaction of 1 input and 2 outputs, on one AMD EPYC
7443 server, 21 December 2026:

| | Monero today | PQ, proof in every transaction | PQ, one proof per block |
|---|---|---|---|
| on chain per transaction | **1.5 KB** | 400 KB | 120 KB |
| chain growth a year | **28 GB** | 4.4 TB | 1.3 TB |
| a wallet makes a transaction in | **0.04 s** (1 thread) | 0.3 s (48 threads), 1.0 s (2 threads) | the same |
| a node checks | 9.0 ms a transaction | **5.8-6.7 ms** a transaction's proof | 29 ms a block of 42 |

One proof for a whole day (720 blocks) has not been made with these proofs. Where the figures come from:
[sizes](FCMP-PQ.md#sizes-and-chain-growth), [times](FCMP-PQ.md#measured-by-role-on-one-machine). The earlier version,
with Poseidon2 proofs, was smaller: 269 KB a transaction ([BENCHMARKS-POSEIDON2.md](BENCHMARKS-POSEIDON2.md), kept as a record). The
recommendation for chain growth and relay: [RECOMMENDATION.md](RECOMMENDATION.md).

hf16_pq specifies the migration; its payment protocol and proof system are still open, and the transfer proofs and
the block and day proofs are this PoC's attempt at them (see
[hf16_pq as written](BENCHMARKS-POSEIDON2.md#hf16_pq-as-written-and-what-this-poc-adds)). Every layer is proven to 128 bits, with
a degree-8 extension field and 256-bit BLAKE2s digests ([soundness](FCMP-PQ.md#soundness-and-proving-cost)).

**Proofs:** migrations and transfers are proved with our own Plonky3 STARKs over BLAKE2s, with hiding FRI, so they are
zero-knowledge ([pq-zk/p3-migration](pq-zk/p3-migration), [pq-zk/p3-transfer](pq-zk/p3-transfer)). SP1 made the
migration proofs until 20 December; the SP1 sections below describe that earlier version, and
[FCMP-PQ.md](FCMP-PQ.md) has the current state and measurements. Nothing is audited. Regtest only.

**Never use real keys or seeds.** This is a proof of concept on a local chain. It has two kinds of migration:

- **Transparent** (`pq_migrate`, the upstream design as written): the "proof" is the witness itself. It holds the
  output secret key, the view key, the spend key and the seed bytes, in the clear, and the daemon keeps it in
  `pq_items`. It never leaves the node: this kind needs `--offline`.
- **STARK** (`pq-wallet migrate`, or `pq_build_witness` + `pq-prove` + `pq_submit_migration`): the witness stays
  with the wallet and the daemon only sees a STARK proof (BLAKE2s, zero-knowledge: see above). `--pq-require-zk` makes the daemon refuse the transparent kind.

## What is built in

- `src/pq_migration/pq_hf16.hpp` and `pq_hf16_monero.cpp`: the upstream equations and state machine, with three changes:
  - `MigrationConfig::delay` can be set with `--pq-migration-delay <seconds>` (default 2 years).
  - Equation 11, the post-quantum amount commitment, is not written upstream, because no post-quantum primitive is
    chosen yet. Here it is a hash commitment, BLAKE2s `H(AMOUNT; r, a)` (`blake2s.h`, `r` from 32
    bytes), so the PQ transfer proofs can open it inside the STARK.
  - The turnstile: a migration shows its amount, and is refused if the amount is not the one in the proof or if more
    coins would come through than were ever made. `pq-turnstile-test` checks these rules on their own.
- `src/pq_migration/pq_migration.cpp`: builds the legacy state from the node's own chain, in chain order (each block's
  miner tx, then its txs). It scans for the outputs of the given keys the way wallet2 does (main address and
  subaddresses), builds the witness, and merges the migrations its blocks list with `apply_migration_transactions`, then
  a time update with the block's timestamp. The state is made from the chain and the items in `pq_items` in the data
  directory; when a block is undone, so are its merges.
- The network: migrations and payments go from node to node, wait in a pool, and are listed in blocks
  ([how](FCMP-PQ.md#the-network)). `--pq-block-max-mb <MB>` (default 100, the same on every node) limits a block's.
- Legacy spends of a migrated or waiting key image are refused (`check_tx_inputs`), so they cannot enter the pool or
  a block. The list is kept in `pq_frozen_key_images` in the data directory.
- `--pq-keys-close-height <height>` (default 0, never): from that block on, old-style spends and migrations without the
  seed are refused.
- `--pq-round-amounts` (off by default, the same on every node): only [round amounts](FCMP-PQ.md#round-amounts) may
  migrate, until the closing height. After it nobody can split coins any more, so every amount goes.
- A post-quantum payment protocol on top: PQ addresses, PQ transfers proved by STARKs, ML-KEM-768 notes and PQ key
  images.
- `pq-wallet-seed`: the upstream `wallet_seed` tool, which also prints the view key and the address.

Not done: what is missing is in [FCMP-PQ.md](FCMP-PQ.md#read-this-first).

## Post-quantum proofs (SP1 STARKs, the earlier version)

This section describes the SP1 prover the migrations used until 20 December. The wallet and monerod now use the
BLAKE2s STARKs above by default; see [FCMP-PQ.md](FCMP-PQ.md).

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
  keys from the wallet's self key), with no ML-KEM ciphertext.
- **PQ transfers**: Merkle paths over all PQ outputs, ownership (address key `H(kps, kgi)`), key images `H(kgi || leaf index)` and the amount
  balance.
- **Wallet protocol laid out as in Jamtis (Jamtis-383 draft)** (`pq-zk/script/src/jamtis.rs`): the Jamtis key tiers (Master,
  ViewAll, ViewReceived, FindReceived, AddrGen), Blake2b hashing, `xmrq` addresses with an AES-encrypted 16-byte
  index and a 128-bit checksum in base58, one X-Wing (ML-KEM-768 + X25519) ciphertext per transfer, view tags for a
  find-received server, and a change output in every transfer, found with the self key (it looks like any other
  output). A 2-output transfer carries 1,158 bytes of notes. Where it differs from Jamtis and why: BENCHMARKS-POSEIDON2.md.
- `pq-zk/program`: the SP1 guest, one program for migrations, batches and transfers.
- Tools: `pq-wallet` (keys, scan, split, migrate, transfer), `pq-kem-bench` (the ML-KEM sizes compared), `pq-prove witness.json proof [compressed|core]`, `pq-verify`,
  `pq-exec witness.json` (cycles only), `pq-check witness.json` (native check, no SP1), `pq-keygen <scheme>`.
- `pq-verify` checks a compressed proof with the light `sp1-verifier` crate. The verifying key's hash is computed
  once and cached next to the program (`pq-verify.vkey`). `--sdk` uses the full SP1 SDK instead.

monerod runs `pq-verify` (`--pq-verifier`, default next to monerod), checks that the root is one it had after some
block and that the notes match, and puts it in the pool. Every node checks a proof once, when it gets it, and keeps it
in `pq_items`; a restart does not check it again.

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

The table below measured the first layout, one ML-KEM note (ciphertext, 72-byte body, 16-byte MAC) per output. The
wallet now writes one X-Wing ciphertext per transfer and 11 bytes per output: 1,158 bytes for a 2-output transfer
instead of 2,352 ([notes.txt](bench/results/notes.txt)). The choice between the three ML-KEM sizes is unchanged. `pq-kem-bench`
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
| `pq_migrate` (`--offline` only) | `path`: `seed`, `spend_key_and_view_key` or `spend_key`; `seed` (25 words, path `seed`); `spend_secret_key`, `view_secret_key` (hex, other paths); optional `key_images`, `subaddress_major_max` (1), `subaddress_minor_max` (50), `pq_owner_commitment` (hex, else random) | transparent: `migrations`, per output `accepted` or a `reason`, and the new output |
| `pq_build_witness` | as `pq_migrate`, plus `scheme` and `seed_derived` for the other seed schemes | per output, `witness_json` for the prover (contains secrets) |
| `pq_submit_migration` | `proof`: hex of a proof; `notes`: one hex note per migrated output; `amounts`: per migrated output, its `amount` and the `randomness` (hex) of its new amount commitment | `migrations`: per output `accepted` or a `reason`, and the `id` it waits under; `verify_ms`. All of a proof is accepted, or none |
| `pq_migration_status` | `key_images` | per key image: `spent`, `not_migrated`, `in_pool` (until a block has it), `waiting` (+ `waiting_time_left`) or `migrated`; `amount` |
| `pq_get_pool` | | `items` that wait for a block: `id`, `kind`, `bytes`, `received`, `key_images` |
| `pq_get_block_items` | `height` | `ids` of the items the block lists |
| `pq_migration_info` | | counts, `time`, `delay`, `legacy_root`, `zk_migrations`; the turnstile: `supply`, `migrated_amount`, `waiting_amount` (atomic units, as text); `keys_close_height`, `keys_closed`, `round_amounts`; `pool_items`, `block_items` |
| `pq_submit_transfer` | `proof`, `notes` (one per new output) | `accepted` or a `reason`, `key_images`, `fee`, `pq_root`, `id`, `verify_ms` |
| `pq_submit_cover` | `proof`: hex of a block proof (`pq-block-aggregate`) for transfers in the chain | `covered`: how many own proofs it replaces, here and on the other nodes; `bundle_bytes`: what nodes send each other; `store_bytes_before`, `store_bytes_after`, `verify_ms` |
| `pq_get_outputs` | `start` (0), `count` (1000) | PQ outputs with their notes |
| `pq_key_images_spent` | `key_images` | which PQ key images are spent, in the chain or in the pool |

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
# every migration and payment waits for a block: call generateblocks again after each
./pq-wallet alice.json balance --daemon http://127.0.0.1:18081
# or in round amounts: split with today's wallet, open in monero-wallet-rpc --disable-rpc-login --rpc-bind-port 28083,
# then, once that is in a block, migrate the pieces one by one (--mean-delay 1: without the waits of 82 minutes)
./pq-wallet alice.json split --wallet-rpc http://127.0.0.1:28083
./pq-wallet alice.json migrate --words "<25 words>" --pieces --mean-delay 1 --daemon http://127.0.0.1:18081
./pq-wallet bob.json new --daemon http://127.0.0.1:18081
./pq-wallet alice.json transfer <bob's PQ address> 1000000000000 --daemon http://127.0.0.1:18081
```

Without `--keep-fakechain`, regtest starts a new chain at every start, and the PQ state is reset with it.
Wallets need `--allow-mismatched-daemon-version`, because regtest runs hard fork 16 from block 1. Legacy transfers
need about 100 blocks first, for unlocked coinbase outputs and ring decoys.

Tests:
- `tests/pq_migration/e2e.sh <bin dir>`: the transparent flow, including a refused legacy spend of migrated
  outputs through `monero-wallet-rpc`, the turnstile's count and the closing height. CI runs it on every build.
- `tests/pq_migration/relay_test.py <bin dir>`: up to four nodes that relay and mine migrations and payments, with
  made-up proofs. CI runs it on every build.
- `tests/pq_migration/zk-e2e.sh <bin dir> <pq-zk tools dir> <results file>`: the STARK flow. It covers every path
  and seed scheme, a batch, PQ transfers, replay, a changed note, an undone block and a restart, on three nodes.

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
