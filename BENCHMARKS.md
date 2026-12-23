# Benchmarks in short

What post-quantum Monero costs in this proof of concept. Regtest only, not audited:
[read this first](FCMP-PQ.md#read-this-first). Everything here is measured unless it says otherwise. 23 December 2026.

## Moving your wallet to post-quantum

You prove once that the old coins are yours, without showing your keys or which coins they are.

| your wallet | when it takes effect | time | memory | proof | old seed against a quantum computer |
|---|---|---|---|---|---|
| **monero-wallet-cli, GUI, RPC** (25 words) | after a wait, not decided (see below) | 11-12 s | 5.4-6.6 GB | 5.7 MB | no protection |
| **Polyseed** (Feather, 16 words) | straight away | 3 min | 5.3 GB | 33.5 MB | at most 89 bits |
| **Cake** (BIP39) | straight away | 12 s | 6.9 GB | 7.8 MB | at most 128 bits; 12 words: 76 |
| **Trezor** | straight away | 12 s | 6.6 GB | 6.1 MB | at most 128 bits; 12 words: 76 |
| **Ledger** (24 words) | straight away | 13 s | 6.7 GB | 5.7 MB | at most 128 bits |
| **MyMonero** (13 words) | straight away | 11 s | up to 6.7 GB | 5.7 MB | at most 64 bits |

- **The wait is not a Monero rule.** Nobody has agreed on one. This proof of concept uses 2 years because
  [the code it follows](https://github.com/perfect-daemon/monero-enhanced/blob/be3ec962bccce463e29bb8afbce33f3fc19ed8fad345dabcf972006792b8d1a8/hf16_pq/pq_hf16.hpp#L739-L740)
  does. The 25 words are the spend key itself, which a quantum computer could find, so they cannot prove who the owner is.
- To avoid the wait, send the coins to a wallet with one of the other seeds before migrating.
- **The amount you migrate is public**, so that everyone can count the coins; which coin it was stays hidden. So that
  nobody recognises yours, the wallet can first split it into round amounts (123.45 into 100, 20, 2, 1, 0.2, 0.2 and
  0.05) and migrate them one by one at random times. Each piece takes the time and proof size in the table: those 7 are
  about 1.5 minutes and 40 MB, or 21 minutes and 235 MB with Polyseed (worked out, not run).
- One output, on 4 cores of a server CPU, no graphics card. A 2019 laptop took 34 s for a 25-word wallet's proof.
- 8 GB of RAM should be enough, but no 8 GB computer was tried, and 6-7 GB is tight on one. A setting
  (`PQM_LOG_BLOWUP=3`) brings them to 3.1-3.9 GB, with proofs of 8.7-12.1 MB. Polyseed's 5.3 GB is with it already.
- Up to 64 outputs fit in one proof of about the same size, but need more memory: 8 outputs took 23 GB.
- Trezor and Ledger owners would have to type their seed into the computer. Making the proof on the device is not built.
- Phones were not measured.

More: [Migrating a wallet](FCMP-PQ.md#migrating-a-wallet).

## Paying and receiving

| | Monero today | post-quantum |
|---|---|---|
| make a payment | 0.04 s | 1.7 s on a 2019 laptop, 0.55 GB of memory |
| size of a payment (1 in, 2 out) | 1.5 KB | 400 KB |
| look at one payment that is not yours | 0.093 ms | 0.061 ms |
| address | 95 characters | 1,765 characters |

## Running a node

| | Monero today | post-quantum |
|---|---|---|
| check a payment | 9.0 ms | 5.8-6.7 ms; 1.5 s through monerod, which starts a program for each proof |
| chain growth a year, every proof kept | 28 GB | 4.4 TB |
| chain growth a year, one proof per block | - | 1.3 TB (monerod does not do this yet) |
| download a day (simulated, with transaction relay v2) | 1.05 GB (today's relay) | 12.2 GB |

Growth is worked out from measured sizes at today's volume, about 42 transactions a block. More:
[Sizes and chain growth](FCMP-PQ.md#sizes-and-chain-growth).

## Making one proof for a block

Not a job for wallets. Whoever does it needs a big machine:

| transactions in the block | CPU (EPYC 7443, 23 threads) | with an RTX 3090 | proof | checked in |
|---|---|---|---|---|
| 42 (a block today) | 95.7 s, 242 GiB | 32.5 s, 79 GiB | 4.99 MB | 44 ms |
| 71 | 111.1 s, 313 GiB | 40.2 s, 128 GiB | 6.15 MB | 56 ms |
| 142 | not run | 103.0 s, 128 GiB | 6.06 MB | 51 ms |

Proving alone, once the circuit is built and has run. Monero's block time is 120 s. More:
[On a GPU](FCMP-PQ.md#on-a-gpu).

## Where the numbers come from

Every proof here has at least 128 bits of proven security. The raw logs are in [bench/results](bench/results/):
[migration-types.txt](bench/results/migration-types.txt), [polyseed-memory.txt](bench/results/polyseed-memory.txt),
[transfer-pow28.txt](bench/results/transfer-pow28.txt), [roles.txt](bench/results/roles.txt) and
[relay-sim-blake2s.txt](bench/results/relay-sim-blake2s.txt). The figures of the first version, with Poseidon2, are in
[BENCHMARKS-POSEIDON2.md](BENCHMARKS-POSEIDON2.md).
