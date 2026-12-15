# Post-quantum Monero against Monero today

Three designs, each at its best, compared for the people who would live with them: a wallet user, a node operator,
a miner, a cryptographer and a developer.

- **Monero today**: elliptic-curve ring signatures (CLSAG) and range proofs (Bulletproofs+). Small and fast, but a
  quantum computer breaks it.
- **PQ, proof in every transaction**: each transaction carries a zero-knowledge STARK proof that it is valid; every
  node checks it and keeps it. Runs end to end in monerod on regtest.
- **PQ, one proof per block**: wallets make the same proof and nodes check it when it is relayed. The block producer
  then folds all of a block's proofs into one block proof, and only that one is kept on the chain.

Both PQ designs are hash-based (Poseidon2 STARKs, no trusted setup) and **128 bits proven**, the same level as Monero
today. Volume is today's mainnet: 30,347 transactions a day, about 42 a block, held flat. A PQ transaction here is
1 in -> 2 out. Every figure is measured (laptop: Intel i5-10210U, one thread; server: rented 36-core Xeon
E5-2697 v4), or computed from measured sizes and times where it says "computed". Sources: [bench/results/](bench/results/);
charts: [bench/charts.py](bench/charts.py). Earlier stages (SP1, 100-bit settings, rounds 1-5): [HISTORY.md](HISTORY.md).

## The trade-off in one table

| | Monero today | PQ, proof in every transaction | PQ, one proof per block |
|---|---|---|---|
| safe against a quantum computer | **no** | yes | yes |
| on chain per transaction | **1.5 KB** | 184 KB | 10.8 KB |
| chain growth a year | **28 GB** | 2.0 TB | 120 GB, computed |
| a wallet makes a transaction in | **0.06 s** | 0.74 s | 0.74 s |
| a node checks | 13 ms a transaction | **10.5 ms** a transaction | 10.5 ms a relayed transaction; 25 ms a block, but only with that block's verifier, which today costs as much as the folding to build (see below) |
| the miner's extra work per block | **none** | **none** | about 2 minutes on a 36-core server |
| code to trust | today's | + a STARK prover (unaudited) | + a recursion library (unaudited, patched) |
| runs in monerod | yes | yes, end to end on regtest | the block proof is submitted and checked through monerod (RPC); not yet part of the block format |

**Proof in every transaction** is simple: wallets prove, nodes check, nothing else changes. Its cost is size: the
chain would grow about 70 times faster than today.

**One proof per block** keeps the chain about 4 times today's growth, but makes the block producer do recursive
proving on a server, adds a second, larger body of unaudited code, and means an old transaction's own proof can no
longer be re-checked, only its block's proof (which proves the same thing).

![How the two PQ designs handle a transaction](bench/charts/how-it-works.png)

![Full node size](bench/charts/chain-growth.png)

## Copied from Lean Ethereum: one proof a day, and bundles in the mempool

Ethereum's post-quantum plan does one proof per block too ([EIP-8288](https://eips.ethereum.org/EIPS/eip-8288),
draft, June 2026). Two of its ideas are built here on top of one proof per block, both measured at 128 bits:

**One proof for a range of blocks.** Each block's chain of transactions now starts where the previous block's
ended, so block proofs in a row fold into one proof for the whole range. A range proof is the same size whatever
it covers (340 KB for 16 blocks, replacing 5.5 MB of block proofs), so one a day replaces 720 block proofs. Nodes
keep a block's proof only until a range proof covers it.

| | one proof per block | + one range proof a day |
|---|---|---|
| on chain per transaction | 10.8 KB | 2.6 KB (the notes and statement; the proofs are about 11 bytes) |
| chain growth a year | 120 GB | 29 GB, about today's 28 GB, computed |
| full node in 5 years | 900 GB | 443 GB, computed |
| to keep the range proof up to date | - | one fold per new block: about 5 s on a 36-core server; anyone can do it, not only miners |
| sync one year: checks | 263,000 block proofs | 365 range proofs (23 ms each, once their verifiers exist; see below) |

Today's figure is mainnet's average transaction (2.5 KB, many with more than two outputs); the PQ figure is a
1 in -> 2 out transaction, and each extra output adds a 1,176-byte note.

**Bundles in the mempool.** Nodes fold the transactions they hold into bundles and relay one bundle proof instead
of every transaction proof. The miner then links the bundles into the block proof instead of folding every
transaction itself. For 40 transactions in 4 bundles of 10, on a 36-core server:

| | from each transaction proof | from bundles |
|---|---|---|
| proofs each node downloads | 7.1 MB | 1.4 MB |
| relay traffic a day, every node | 5.6 GB | about 1.1 GB, computed (bundles of 10) |
| miner's work once the block's transactions are chosen | 106 s (42 transactions) | 17 s |
| work moved to the mempool nodes | - | 31 s per bundle of 10 |

What is not solved: the first hop (wallet to node) still carries the whole 182 KB transaction proof; and two
bundles that share a transaction cannot both go into one block. EIP-8288 merges and de-duplicates bundles inside
its circuit; this library cannot yet, so a node that only holds overlapping bundles has to wait for the
transactions' own proofs. Sources: [p3-range.txt](bench/results/p3-range.txt),
[p3-bundles.txt](bench/results/p3-bundles.txt).

## Wallet user

| | Monero today | PQ (both designs) |
|---|---|---|
| make a transaction | **0.06 s** | 0.74 s on a laptop, one thread |
| peak RAM | **12 MB** | 73 MB |
| transaction sent | **1.5 KB** | 184 KB (182 KB proof + 2.4 KB notes) |
| scan a 2-output transaction that is not yours | 135 us | **34 us** (ML-KEM-768, 17 us an output) |
| data to scan per output | **9 bytes**, plus 32 per transaction | 1,176 bytes (an ML-KEM-768 note) |
| address | **95 characters** | about 1,700 characters (ML-KEM-768 public key) |
| move an old output to PQ, once per output | - | 139 s and 25 GB on a 36-core server (SP1 proof, not zero-knowledge; needs a dedicated proof, not built yet) |
| what a future quantum computer reveals | amounts, senders and receivers of every transaction on the chain | nothing from PQ transactions; history before the move is as exposed as today |

![Wallet](bench/charts/wallet.png)

## Node operator

| | Monero today | PQ, proof in every transaction | PQ, one proof per block |
|---|---|---|---|
| on chain per transaction | **1.5 KB** | 184 KB | 10.8 KB (8.2 KB share of the block proof + 2.6 KB notes and statement) |
| chain growth a day | **77 MB** | 5.6 GB | 330 MB, computed |
| full node in 5 years | **440 GB** | 10.5 TB | 900 GB, computed |
| relay traffic a day (each transaction once) | **77 MB** | 5.6 GB | 5.6 GB (the proofs are still relayed) |
| CPU a day, checking | 6.6 min | **5.3 min** | 5.3 min for relayed transactions + 18 s for blocks |
| sync one year: download at 100 Mbit/s | **37 min** | 45 h | 2.7 h, computed |
| sync one year: full re-check, one thread | 40 h | 32 h | 1.8 h if every block's verifier were at hand; not yet (see below) |

The sync rows compare a full re-check on one thread. monerod today uses every core and skips most checks below its
checkpoints, so a real sync today is much faster than 40 h.

![Node](bench/charts/node.png)

## Miner (block producer)

| | Monero today | PQ, proof in every transaction | PQ, one proof per block |
|---|---|---|---|
| proof-of-work | unchanged | unchanged | unchanged |
| extra work per block | none | none | fold 42 proofs: **106 s** on a 36-core server, 18.5 GB RAM |
| left to do after the last transaction arrives | none | none | 20 s if it folds as transactions arrive, but that spreads 200 s of work over a 120 s block: this server cannot keep up, one about 1.7 times faster can |
| hardware | any | any | a server (this one rents for about $0.14 an hour) |
| open question | - | - | P2Pool and small miners need the block proof too: who makes it, and how fast |

![Miner](bench/charts/miner.png)

## Cryptographer

| | Monero today | PQ (both designs) |
|---|---|---|
| hardness assumption | discrete log on Ed25519: broken by Shor's algorithm | collision resistance of Poseidon2 (proofs); Module-LWE (ML-KEM-768, notes) |
| soundness | about 128 bits classical, none against a quantum computer | **128 bits proven** (FRI, Johnson bound: blowup 16, 56 queries, 16 bits of grinding); about 64 against Grover, like AES-128 (NIST level 1) |
| bound used | - | the proven Johnson bound; not the conjectured "up to capacity" bound, refuted in ePrint 2025/2046 and 2026/782 |
| hash output | - | 8 KoalaBear elements (about 248 bits): about 124 bits of classical collision resistance, 83 quantum (BHT). Below 128: a wider digest is the next change |
| zero-knowledge | ring signature (16 members) + RingCT | full: hiding FRI (salted Merkle commitments, random trace padding) on each transaction proof |
| anonymity set | 16 ring members | every output in the PQ state (a Merkle tree membership proof) |
| double spends | key image `x * Hp(P)` | PQ key image `H(KEY_IMAGE; k, leaf index)`, proven inside the STARK |
| notes (amounts, receiver) | ECDH, readable by a future quantum computer | ML-KEM-768 (FIPS 203, NIST level 3) |
| trusted setup | none | none |
| one proof per block | - | the block proof folds the transaction proofs with recursive STARKs, 128 bits at every layer; bound to the block's transactions by a Poseidon2 hash chain, so it cannot be reused for another set, order or a changed one (tested). The folding layers are not zero-knowledge, but they only take in proofs that were public in the mempool |

Higher levels cost size. A rough estimate: about 270 KB a proof at 192 bits and 360 KB at 256 bits, against 182 KB
at 128.

## Developer

| | Monero today | PQ, proof in every transaction | PQ, one proof per block |
|---|---|---|---|
| prover | - | dedicated AIR in Plonky3 (Rust), [pq-zk/p3-transfer](pq-zk/p3-transfer) | + Plonky3 recursion, patched: [pq-zk/p3-block](pq-zk/p3-block) |
| verifier in monerod | C++ | separate Rust binary called by monerod (`pq-verify`) | same; the block verifier depends on the block's list of transaction shapes, see below |
| full regtest test (migrations, transfers, replays, rollback, restart) | - | passes | passes, with a block proof submitted through monerod |
| audits | years of them | none | none |
| proof formats | - | 1 per transaction shape (inputs x outputs) | 1 per list of shapes in a block; a constant verifier is not built yet |

## Known problem: a new verifier for almost every block

A block proof is checked in 25 ms, but with a verifier that depends on the block's exact list of transaction shapes
(inputs x outputs), in order: each fold's circuit contains the circuits below it. A node gets that verifier by
proving a sample block of the same shapes, which costs as much as the miner's folding (about 106 s on a 36-core
server for 42 transactions), and with four shapes in 42 places almost every block is a new list. So today a node
checking a new block does about the miner's work; the 25 ms holds only when the verifier is already cached. Range
proofs and mempool bundles have the same problem, and their tools check them only with the verifier the prover made.

Ethereum avoids this with one fixed verifier for every aggregate (`AGGREGATED_VK` in EIP-8288), which leanVM supports
by design. The recursion library used here has no such mode ("the fixed recursive verifier supports only
predetermined programs"). The planned fix: one canonical transaction shape (up to 6 inputs and 2 outputs fit in the
256 rows every proof already uses, so it costs no size), so a block's verifier depends only on how many transactions
it has, and a few hundred verifiers can be built once and kept.

## Notes for each output: which ML-KEM

ML-KEM-512, -768 and -1024 are compared in [PQ_README.md](PQ_README.md#which-ml-kem-for-the-notes) (`pq-kem-bench`).
The choice changes a transfer by less than 0.5%, so the PoC keeps ML-KEM-768 (NIST level 3).

## How it was measured

- Monero today: `pq-bench` (a 1 in -> 2 out RingCT transaction, CLSAG ring 16 + Bulletproof+, then the checks monerod
  runs, and a scan with view tags), one thread, laptop; peak RAM with `/usr/bin/time`. Mainnet volume and sizes: the
  last 21,600 block headers from a node, 2026-12-14.
- PQ transaction proof: `pq-p3-transfer`, laptop, one thread, best of 3
  ([p3-transfer-128.txt](bench/results/p3-transfer-128.txt)). Scanning: `pq-kem-bench` ([scan.txt](bench/results/scan.txt)).
- Block proof: `pq-p3-block 42` on a rented 36-core Xeon E5-2697 v4 (72 threads), 128 bits
  ([p3-block-128.txt](bench/results/p3-block-128.txt)).
- Full regtest test: `tests/pq_migration/zk-e2e.sh` on the same kind of server
  ([round7-full.txt](bench/results/round7-full.txt), 128 bits).
- Moving an old output to PQ: SP1 6.10.0 compressed STARK, from [HISTORY.md](HISTORY.md).
