# monerod with the hf16_pq migration (regtest proof of concept)

This is monero v0.18.5.5 with the migration of
[perfect-daemon/monero-enhanced `hf16_pq`](https://github.com/perfect-daemon/monero-enhanced/tree/master/hf16_pq)
built into the daemon, so it can be tried on a local regtest chain.

**Regtest only.** `monerod` refuses to start without `--regtest`.

**Never use real keys or seeds.** The upstream code has no proving system yet: the migration "proof" is the
witness itself. It holds the output secret key, the view key, the spend key and the seed bytes, in the clear.
The daemon keeps every proof in `pq_migration.log` in its data directory.

## What is built in

- `src/pq_migration/pq_hf16.hpp` and `pq_hf16_monero.cpp`: the upstream equations and state machine, with two changes:
  - `MigrationConfig::delay` can be set with `--pq-migration-delay <seconds>` (default 2 years).
  - Equation 11, the post-quantum amount commitment, is not written upstream, because no post-quantum primitive is
    chosen yet. Here it is a hash commitment: `Keccak256("pq_amount_commitment" || a (8 bytes LE) || r)`, `r` 32 bytes.
- `src/pq_migration/pq_migration.cpp`: builds the legacy state from the node's own chain, in chain order (each block's
  miner tx, then its txs). It scans for the outputs of the given keys the way wallet2 does (main address and
  subaddresses), builds the witness, and merges migrations with `apply_migration_transactions`. Merges are logged and
  replayed after a restart. A time update with the top block's timestamp is applied before each call.
- Legacy spends of a migrated or waiting key image are refused (`check_tx_inputs`), so they cannot enter the pool or
  a block. The list is kept in `pq_frozen_key_images` in the data directory.
- `pq-wallet-seed`: the upstream `wallet_seed` tool, which also prints the view key and the address.

Not done: STARK proofs for the other seed schemes (polyseed, BIP39, Cake); the post-quantum payment protocol; rolling migrations back
when the legacy chain reorganises; migration transactions relayed between nodes. Migrations are made by RPC on one
node.

## Real post-quantum proofs (SP1 STARKs)

`pq-zk/` proves the migration relation in zero knowledge with [SP1](https://github.com/succinctlabs/sp1) 6.10.0,
as **compressed STARK** proofs (hash-based, no elliptic curves). The Groth16/PLONK wraps are refused: they are not
post-quantum.

- `pq-zk/relation`: the hf16_pq equations in Rust, the same as `pq_hf16_monero.cpp`, including Monero's hash-to-point
  (`ge_fromfe_frombytes_vartime`, ported). Equation 1 is a Merkle path (Keccak, depth 32) to a public root of all
  legacy outputs, so the proof does not reveal which output is migrated. Only `wallet2_electrum_hashed` seeds are
  proved on path 3 for now.
- `pq-zk/program`: the SP1 guest. Public: legacy root, key image, new output commitments, path. Everything else is
  private.
- `pq-prove witness.json proof [compressed|core]`, `pq-verify proof`, `pq-exec witness.json` (cycles only),
  `pq-check witness.json` (native check, no SP1).

Flow: `pq_build_witness` (same params as `pq_migrate`) gives the witness JSON; `pq-prove` makes the proof;
`pq_submit_migration {"proof": "<hex of the proof file>"}` makes monerod run `pq-verify` (`--pq-verifier`, default next
to monerod), check the root is one it had after some block, and merge. `--pq-require-zk` refuses transparent
migrations. Proofs are kept in the log and checked again after a restart.

CI proves one migration per path on the GitHub runner's CPU and publishes the numbers in `pq-zk-results.txt`
(`tests/pq_migration/zk-e2e.sh`).

## RPC (JSON-RPC on the unrestricted port, regtest only)

| method | params | result |
|---|---|---|
| `pq_migrate` | `path`: `seed`, `spend_key_and_view_key` or `spend_key`; `seed` (25 words, path `seed`); `spend_secret_key`, `view_secret_key` (hex, other paths); optional `key_images`, `subaddress_major_max` (1), `subaddress_minor_max` (50), `pq_owner_commitment` (hex, else random) | `migrations`: per output, `accepted` or a `reason`, and the new output |
| `pq_migration_status` | `key_images` | per key image: `spent`, `not_migrated`, `waiting` (+ `waiting_time_left`) or `migrated` |
| `pq_time_update` | `time` (seconds; only forward) | |
| `pq_migration_info` | | counts, `time`, `delay`, `legacy_root`, `zk_migrations` |
| `pq_build_witness` | as `pq_migrate` | per output, `witness_json` for `pq-prove` (contains secrets) |
| `pq_submit_migration` | `proof`: hex of a `pq-prove` proof file | `migration`: `accepted` or a `reason`, `verify_ms` |

Path `seed` only takes `wallet2_electrum_hashed` seeds: path 3 of the spec refuses plain `wallet2_electrum` seeds,
which are what monero-wallet-cli makes. Use `pq-wallet-seed wallet2_electrum_hashed` and restore the wallet from the
printed spend key (`monero-wallet-cli --generate-from-spend-key`). Normal wallets use the two key paths, which wait
for the delay.

## Try it

```bash
./monerod --regtest --keep-fakechain --offline --fixed-difficulty 1 --data-dir /tmp/pq --pq-migration-delay 600 --detach
./pq-wallet-seed wallet2_electrum_hashed            # prints seed, sk_spend, sk_view, address
curl -s localhost:18081/json_rpc -d '{"jsonrpc":"2.0","id":0,"method":"generateblocks","params":{"amount_of_blocks":5,"wallet_address":"<address>"}}'
curl -s localhost:18081/json_rpc -d '{"jsonrpc":"2.0","id":0,"method":"pq_migrate","params":{"path":"seed","seed":"<25 words>"}}'
```

Without `--keep-fakechain`, regtest starts a new chain at every start, and the PQ state is reset with it.
Wallets need `--allow-mismatched-daemon-version`, because regtest runs hard fork 16 from block 1. Transfers need
about 100 blocks first, for unlocked coinbase outputs and ring decoys.

`tests/pq_migration/e2e.sh <bin dir>` runs the whole flow, including a refused legacy spend of migrated outputs
through `monero-wallet-rpc`. CI runs it on every build.

## Benchmark

`pq-bench [runs]` times, in one process with no RPC, a standard 1 in -> 2 out RingCT signature (CLSAG ring 16 +
Bulletproof+, `genRctSimple`, then the checks monerod runs) against one PQ migration on each path (wallet side:
derivation, amount decode, keys, commitment, prove; daemon side: `MigrationProof::verify`). Medians, one thread.
On a laptop (Intel i5-10210U, 2026-12-13):

| | create | verify | size |
|---|---|---|---|
| standard tx 1 in -> 2 out (CLSAG16 + BP+) | 59-64 ms | 13-14 ms | 1507 B (whole tx, from regtest) |
| PQ migration, path 1 (spend key) | 0.55 ms | 0.29 ms | 209 B |
| PQ migration, path 2 (spend + view key) | 0.70 ms | 0.43 ms | 242 B |
| PQ migration, path 3 (seed) | 0.72 ms | 0.44 ms | 347 B |

The PQ proof is still the witness in the clear: these PQ numbers are the cost of checking the equations, not of a
real post-quantum zero-knowledge proof, which will be much larger and slower. CI runs the benchmark and puts
`pq-bench.txt` in each release.

## Linux binaries

GitHub Actions builds `monerod`, `monero-wallet-cli`, `monero-wallet-rpc`, `pq-wallet-seed` and `pq-bench` on Ubuntu 22.04.
They link the system libraries:

```bash
sudo apt install libboost-chrono1.74.0 libboost-filesystem1.74.0 libboost-locale1.74.0 libboost-program-options1.74.0 \
  libboost-regex1.74.0 libboost-serialization1.74.0 libboost-thread1.74.0 libzmq5 libunbound8 libsodium23 \
  libhidapi-libusb0 libusb-1.0-0 libsecp256k1-0 libunwind8 libreadline8
```

Tags `v*` publish a pre-release with the tarball and its SHA-256.

## Licences

Monero: `LICENSE`. The hf16_pq code: BSD 3-Clause, (c) 2026 perfect-daemon, `src/pq_migration/LICENSE`.
