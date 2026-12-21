# Post-quantum Monero against Monero today

> **Measured on the Poseidon2 version.** Since 19 December 2026 the PoC uses BLAKE2s in place of Poseidon2 in the
> transaction proofs, and the Poseidon2 block and day proofs and GPU code were removed with it. The figures on this
> page are from the Poseidon2 version and are kept as a record. Current sizes, chain growth and costs are in
> [FCMP-PQ.md](FCMP-PQ.md).

Four designs, each at its best, compared for the people who would live with them: a wallet user, a node operator,
a miner, a cryptographer and a developer.

- **Monero today**: elliptic-curve ring signatures (CLSAG) and range proofs (Bulletproofs+). Small and fast, but a
  quantum computer breaks it.
- **PQ, proof in every transaction**: each transaction carries a zero-knowledge STARK proof that it is valid; every
  node checks it and keeps it. Runs end to end in monerod on regtest.
- **PQ, one proof per block**: wallets make the same proof and nodes check it when it is relayed. A prover (anyone,
  not only the miner) then folds all of a block's proofs into one block proof (πblock), and only that one is kept.
- **PQ, one proof per day**: as one proof per block, and each day's block proofs are then folded into one day proof
  (πday); nodes keep only that. The best of the four on size: chain growth below today's.
  Proposed as a later step in Ethereum's EIP-8288 ([see below](#from-lean-ethereum-one-proof-a-day-and-bundles-in-the-mempool)).

All PQ designs are hash-based (Poseidon2 STARKs, no trusted setup), proven to 128 bits or more on every layer (BCIKS20 in the
Johnson regime, with a degree-8 extension field and 12-element Poseidon2 digests; see the cryptographer table). Volume is today's mainnet: 30,347 transactions a day, about 42 a block, held flat. A PQ transaction here is
1 in -> 2 out. Every figure is measured (laptop: Intel i5-10210U, one thread; servers: rented Xeons and EPYCs, named
with each table), or computed from measured sizes and times where it says "computed". Sources: [bench/results/](bench/results/);
charts: [bench/charts.py](bench/charts.py). Earlier stages (SP1, 100-bit settings, rounds 1-5): [HISTORY.md](HISTORY.md).

## hf16_pq as written, and what this PoC adds

[perfect-daemon's `hf16_pq`](https://github.com/perfect-daemon/monero-enhanced/tree/master/hf16_pq) specifies the
migration: the equations that move a legacy output to a post-quantum one, and the state machine that applies them
(paths 1 to 3: spend key, spend and view key, seed), with the properties a migration proof must have, soundness and
zero-knowledge among them. Its own status: "Migration PoC: done. Post-quantum payment protocol: WIP." Its open items
include picking a post-quantum proof system for the migration (TODO 2), post-quantum primitives (TODO 3) and the
payment protocol (TODO 5); the amount commitment of Equation 11 is left as `commit(a, r)`. Until a proof system is
picked, its PoC checks the equations in the clear: the witness, keys or seed included, is the "proof". That runs here
as written (`pq_migrate`), measured with `pq-bench` (medians, one laptop thread,
[PQ_README.md](PQ_README.md#benchmark-of-the-transparent-kind)):

| hf16_pq migration, as written | size | make | check | what it reveals |
|---|---|---|---|---|
| path 1 (spend key) | 209 B | 0.55 ms | 0.29 ms | the spend key |
| path 2 (spend + view key) | 242 B | 0.70 ms | 0.43 ms | both keys |
| path 3 (seed) | 347 B | 0.72 ms | 0.44 ms | the seed |

Everything else on this page is this PoC's attempt at those open items:

| added here | why | measured |
|---|---|---|
| Equation 11 as a Poseidon2 hash commitment `H(AMOUNT; r, a)` | TODO 3; opens inside a STARK | - |
| migration by STARK (SP1), keys kept by the wallet | TODO 2 | about 790-805 KB, 3 min and 27 GB on a 44-thread server ([round8-full.txt](bench/results/round8-full.txt)); sound, but not zero-knowledge, so it does not yet meet the spec's zero-knowledge property |
| PQ transfers (PQ key image, Merkle membership, ML-KEM-768 notes), proved by a dedicated zero-knowledge STARK | TODO 5, the payment protocol | 268 KB, 1.4 s, checked in 14 ms |
| one canonical transaction shape | one verifier for every transaction | +2% size |
| one proof per block, one proof per day, mempool bundles | chain growth (from Lean Ethereum's EIP-8288) | the tables below |

So none of the PQ designs below is hf16_pq itself: they are one possible answer to its open payment protocol, with
proof systems this PoC chose. "Proof in every transaction" is the simplest; the others change how proofs are stored.

## The trade-off in one table

| | Monero today | PQ, proof in every transaction | PQ, one proof per block | PQ, one proof per day |
|---|---|---|---|---|
| safe against a quantum computer | **no** | yes | yes | yes |
| on chain per transaction | 1.5 KB | 269 KB | 18.8 KB, computed | **1.5 KB**, computed (notes and statement; the proofs are about 24 bytes) |
| chain growth a year | 28 GB | 3.0 TB | 208 GB, computed | **17 GB**, computed |
| a wallet makes a transaction in | **0.06 s** | 0.37 s (laptop, AVX2) | 0.37 s | 0.37 s |
| a node checks | **13 ms** a transaction | 14 ms a transaction | 14 ms a relayed transaction; 41-56 ms a block, with the verifier for its number of transactions, made once ahead of time | the same as it happens; a new node syncing checks one πday a day (40 ms each) |
| sync one year: proofs to check | 11.1 million transactions | 11.1 million proofs | 263,000 block proofs | **365 πday proofs** |
| extra work per block (for a prover: anyone, not only the miner; mining is unchanged) | **none** | **none** | making the block proof: about 6 minutes of one server, so split across machines or mempool bundles | the same, + 9.4 s to add it to the day's proof |
| code to trust | today's | + a STARK prover (unaudited) | + a recursion library (unaudited, patched) | the same as one proof per block |
| runs in monerod | yes | yes, end to end on regtest | the block proof is submitted and checked through monerod (RPC), and can cover transfers already merged, whose own proofs monerod then drops; not yet part of the block format | built and tested in the prover library (a full day: 720 blocks into one proof); not in monerod yet |

**Proof in every transaction** is simple: wallets prove, nodes check, nothing else changes. Its cost is size: the
chain would grow about 106 times faster than today.

**One proof per block** keeps the chain about 7 times today's growth, but needs someone to run recursive proving on
servers, adds a second, larger body of unaudited code, and means an old transaction's own proof can no
longer be re-checked, only its block's proof (which proves the same thing).

**One proof per day** brings chain growth below today's (17 GB a year against 28 GB) for little extra
work, and a new node checks 365 proofs for a year of history instead of 263,000. What is left on the chain is each
transaction's public data, mostly its ML-KEM notes; the proofs are about 24 bytes a transaction. Still to do: one
fixed verifier for every πday, folding only blocks deep enough not to be reorganised, and a place for it in monerod.

![How the two PQ designs handle a transaction](bench/charts/how-it-works.png)

![Full node size](bench/charts/chain-growth.png)

![Chain growth a year, each design and each smaller proof](bench/charts/growth-steps.png)

## Speed: the CPU's vector instructions, and GPUs

Every timing in this file before 2026-12-18 was made without the CPU's vector instructions. Plonky3 uses AVX2 (or
AVX-512, or NEON on ARM) only when the build allows it, and nothing here allowed it, so its fields ran one number at
a time. `pq-zk/.cargo/config.toml` now builds x86 code for `x86-64-v3` (AVX2; Intel Haswell, 2013, and later).
Phones are ARM, where NEON is always on, so they likely ran fast already (not measured).

Measured again ([p3-block2-profile.txt](bench/results/p3-block2-profile.txt), [gpu-box-4090.txt](bench/results/gpu-box-4090.txt)):

| | before | with AVX2 | machine |
|---|---|---|---|
| wallet: transfer proof, blowup 16, one thread | 1.41 s | **0.37 s** | laptop, i5-10210U |
| wallet: transfer proof, blowup 64, one thread | 5.43 s | **1.26 s** | laptop |
| wallet: transfer proof, blowup 16 / 64, one thread | 1.48 s / 5.52 s | **0.25 s / 0.87 s** | rented AMD EPYC 7B13, 2021 |
| block proof, 2 transfers | 252.7 s (2 threads) | **65.2 s** | laptop |
| block proof, 2 transfers | 33.0-34.1 s | **12.2-13.1 s** | EPYC, 18 cores |
| block proof, 42 transfers (a full block) | 368 s on 72 threads of a 2016 Xeon | **262 s on 18 cores**, peak 7.2 GB | EPYC |

A day's 720 blocks of 42 transfers then take about 52 hours of 18 cores, against about 74 hours of 36 cores before:
2.8 times less work, so about $4 a day instead of $11 at the same price per core (estimated).

**Where the time goes** (laptop, 2-transfer block, Plonky3's own timing spans, AVX2): Merkle hashing with Poseidon2
42%, the LDE's Fourier transforms 18%, the quotient polynomial 12%, FRI 8%, the rest 21%. Moving only hashing and
the transforms to a GPU could at most make proving 2.5 times faster.

**A whole prover on a GPU** is much faster. OpenVM's STARK prover (stark-backend, Apache-2.0, audited) builds for the
CPU or for CUDA; the same synthetic circuit on one rented box, RTX 4090 against 18 EPYC cores with AVX2, every proof
verified:

| circuit | CPU | RTX 4090 | GPU faster by |
|---|---|---|---|
| 1 table, 2^17 rows x 152 columns (like this block proof's largest table) | 23.1 s | **0.28 s** | 82x |
| 2 tables, 2^17 x 200 | 34.4 s | **0.34 s** | 100x |
| 4 tables, 2^20 x 100 | 163.9 s, 52 GB | **2.4 s**, 5 GB on the card | 69x |

On the same GPU, OpenVM's KoalaBear Poseidon2 kernel runs 3.6 billion width-16 permutations a second; this prover's
CPU code, 34 million width-24 ones on the 18 cores. Our CPU prover is about twice as fast as OpenVM's on a similar
table (12.6 s against 23.1 s), so a full GPU port of it might prove a full block in about 5 to 8 s on one RTX 4090:
estimated, not measured. Then proving every block of a day is about an hour of one GPU. Our prover has no GPU code
yet; ICICLE (Ingonyama) was tried for the GPU steps, but its CUDA backend needs a licence from Ingonyama's server,
which refused connections.

## Recommendation

The full recommendation, with how announce-then-fetch works: [RECOMMENDATION.md](RECOMMENDATION.md).

From what was measured here, for chain growth and relay traffic under PQ. A judgment from a proof of concept, not a
settled design; none of the code is audited.

**Chain growth: one proof per day, with pruning.** 17 GB a year, below today's 28 GB; nothing else comes close (3.0 TB
with a proof in every transaction, 208 GB with one per block). Block proofs and pruning run in monerod; day proofs run
in the prover library, a full day measured. If no prover runs, nodes keep the transaction proofs: the chain grows
faster, but nothing stops and nothing becomes unsafe. Still to build: day proofs in monerod, folding only blocks deep
enough not to be reorganised, and one fixed verifier for every πday.

Why a day: not to make provers compete. A πday is 723 KB whatever it covers, so the period only sets how long nodes
hold block proofs (about 520 MB for a day) and how many proofs a new node checks (365 a year). Shorter periods add
proofs to the chain (an hour: about 6 GB a year more) and to sync (8,760 checks a year); longer ones save almost
nothing and make nodes hold more ("Why a day", below). A fixed period does give every node the same answer to which
proof replaces which blocks, and so a clear prize if provers are ever paid per proof.

**Relay traffic, in this order:**

| step | relay a day per node | cost | when |
|---|---|---|---|
| single proofs, each transaction downloaded once per node | 8.2 GB, computed | none | at launch |
| relay that announces transaction hashes, so peers fetch only what they lack | keeps it at 8.2 GB; today's push relay would make it about 188 GB, simulated | relay protocol work | at launch; a prerequisite |
| blowup 64 | 6.7 GB, computed | wallet 1.3 s and 162 MB on a laptop (AVX2) | at launch, if phones prove in a few seconds (not measured) |
| optional mempool bundles, nodes seeing transactions only in bundles (below) | 1.5 GB with 3 bundlers waiting 2 minutes, 4.5 GB waiting 30 s, simulated | a transaction is checked 1 to 3 minutes after it is sent instead of about 14 s; servers; merging overlapping bundles (not in this library) | later |

![Relay: fix how transactions travel first; bundles only if that is not enough](bench/charts/relay-recommendation.png)

The figures assume each node downloads each transaction once. released monerod (v0.18) does not: on fluff it pushes whole
transactions to every peer (`NOTIFY_NEW_TRANSACTIONS`), so in the simulation each node receives each transaction
about 23 times. That is about 1 GB a day per node now, and would be about 188 GB with PQ transactions. Announcing
hashes first matters more than any change to the proof ([Relay traffic, simulated](#relay-traffic-simulated)). monerod's
`master` does this since 2026-12-10 (Tx Relay v2, not yet released): [docs/announce-fetch.md](docs/announce-fetch.md).

Bundles stay optional. Required, they would make relaying depend on a few servers, and an attacker could send two
spends of one output to two bundlers so that only one of their bundles can enter a block, holding back the other's
honest transactions. A bundle saves bandwidth only where it arrives instead of the
single proofs, not after them: a transaction spreads in seconds, so bundling once it has spread would save almost
nothing. Bundles need relay in two tiers: the full proof travels the Dandelion++ stem and reaches the bundlers; other
nodes get the transaction only inside a bundle. A variant that sends every node the transaction's data at
once (1.5 KB) and the bundle later costs about the same, but relays unchecked data: a fake transaction would reach
every node instead of being dropped by the first. Bundles only keeps today's rule that nothing unchecked is relayed. Conflicting spends sent to two bundlers stay a risk. EIP-8288, where the idea comes from, is a draft; no
chain runs it yet.

**Provers:** start with funded volunteers: about $4 a day for the whole network on rented servers with AVX2 (it was $11 before; see [Speed](#speed-the-cpus-vector-instructions-and-gpus)), and likely under $1 with a GPU prover, estimated
([What keeping up costs](#from-lean-ethereum-one-proof-a-day-and-bundles-in-the-mempool)). A fee share for the first
valid πday of each day could come later, if volunteers prove unreliable; it is a consensus change. Provers decide
nothing: proof-of-work still picks the chain, and every node checks every proof, so this is not a finality layer.

**Not recommended:** requiring bundles; requiring proofs in consensus; periods longer than a day; the conjectured FRI
bound (refuted); further work on proof size, which is near its floor for hash-based proofs at 128 bits proven (about
170 to 200 KB, estimated).

| | Monero today | recommended PQ |
|---|---|---|
| chain growth a year | 28 GB | **17 GB**, computed |
| relay a day per node | about 1 GB (simulated; the chain grows 77 MB a day) | 6.7 to 8.2 GB at launch with announce-then-fetch; about 1.5 GB with bundles later; simulated |
| a wallet makes a transaction | **0.06 s** | 0.37 s (blowup 16) to 1.3 s (blowup 64), laptop with AVX2 |
| sync a year: what a node checks | 11.1 million transactions | **365 πday proofs** |

What it does not solve: at launch, relay traffic is about 8 times today's real relay traffic, about 200 to 250 GB a month for a node. Unmetered
home and server nodes can carry that; metered, mobile and Tor-only nodes will find it hard. That comes with
hash-based post-quantum proofs and should be stated plainly.

## Relay traffic, simulated

[bench/relaysim.py](bench/relaysim.py) relays a day of transactions (30,347) over 10,000 simulated nodes: 5,000
reachable (the census crawler on node3 sees about 5,900 answer each day) and 5,000 unreachable (assumed), each with 12
outgoing connections, Dandelion++ as monerod sets it (fluff with probability 20% a hop, about 5 hops), links of 20-150
ms and 20 Mbit/s. Proof, bundle and bundling times are the measured ones ([relay-sim.txt](bench/results/relay-sim.txt)).

![One transaction crossing a small network three ways, then what was learned](bench/charts/relay.gif)

| relay | a day per node | a node holds the checked transaction after | what is relayed unchecked |
|---|---|---|---|
| Monero today (push) | about 1 GB | seconds | nothing |
| PQ, push (today's relay) | **188 GB** | about 15 s | nothing |
| PQ, announce, then fetch once | **8.2 GB** | about 14 s | nothing |
| PQ, bundles only, 3 bundlers, wait 30 s (bundles of ~5) | 4.5 GB | 75 s (median) | nothing: bundlers check, as nodes do today |
| PQ, bundles only, 3 bundlers, wait 2 min (~15) | **1.5 GB** | 165 s | nothing |
| PQ, bundles only, 2 bundlers, wait 4 min (~40) | 0.6 GB | 325 s | nothing |

![Relay traffic a day by how transactions are relayed](bench/charts/relay-bandwidth.png)

Real relay agrees with the model. The P2P observatory on node3 (observer.monerodevs.org; `relay_observe.py`) held
connections to 236 ordinary mainnet nodes for 7.8 hours on 2026-09-27, never relaying anything itself, and counted the
`NOTIFY_NEW_TRANSACTIONS` messages each one pushed. 227 of the 236 pushed, every one at the same rate: 0.101 messages a
second (10th to 90th percentile 0.097 to 0.103), each message a batch of the transactions flushed since the last. So
each connection carries the whole stream of new transactions, whoever else sent them already: the push relay the
simulation models.

Three findings:

- **Announce-then-fetch is the one change that cannot wait.** Pushing a 269 KB transaction to every peer costs each
  node about 23 copies; fetching it once cuts traffic 23 times, more than every proof change on this page together.
- **Bundles trade delay for traffic, and favour few bundlers.** A bundle fills only as fast as transactions reach its
  bundler, so ten bundlers make bundles of 2 to 9 and save little; two or three make bundles of 15 to 40. Saving the
  most means a few busy servers, which is the centralisation bundles were meant to avoid relying on.
- **A bundled transaction is checked 1 to 5 minutes after it is sent,** so a third to nine tenths of them reach a
  later block than they would with announce-then-fetch.

![Bundles trade delay for traffic](bench/charts/relay-tradeoff.png)

![One transaction crossing a small network, three ways](bench/charts/relay-network.png)

Not simulated: spam and conflicting spends against bundlers (reasoned only: a conflict is caught if bundlers swap key
images and wait longer than the swap takes, about 2 s), privacy of bundle timing, bursts of transactions, nodes with
slow links, and the census's own network shape (connections between real nodes are not known; the graph is random).

## From Lean Ethereum: one proof a day, and bundles in the mempool

Ethereum's post-quantum plan does one proof per block too ([EIP-8288](https://eips.ethereum.org/EIPS/eip-8288),
draft, June 2026). Bundles in the mempool are specified in it (its mempool aggregation). Proofs covering a range of blocks are only
mentioned there, in its reason for keeping the proof out of the block body:

> Keeping it separate lets nodes fetch, retain and prune proofs independently of bodies, and leaves room for later
> changes to how proofs are aggregated, such as proofs covering a range of blocks, without changing the block body
> format. ([EIP-8288](https://eips.ethereum.org/EIPS/eip-8288#why-recursive-starks), Rationale, "Why recursive STARKs?")

The day proof here, πday, is our build of that idea. Others have built proofs over many blocks, none of them
post-quantum or for a private coin's transactions:

- [Mina](https://minaprotocol.com/blog/22kb-sized-blockchain-a-technical-reference): the whole chain, genesis to
  the latest block, is one recursive proof of about 22 KB (elliptic curves: Pickles/Kimchi).
- [Celo Plumo](https://eprint.iacr.org/2021/1361): one proof covers months of daily epochs, for light clients; it
  proves validator-set changes, not transactions (Groth16, trusted setup).
- [Scroll](https://docs.scroll.io/en/technology/prover/proof-generation): chunk, batch and bundle proofs; one
  bundle proof finalizes many batches.
- [Zcash Tachyon](https://eprint.iacr.org/2025/2031) (Bowe and Miers, proposed): wallets keep recursive proofs so
  that validators can prune old transaction history.

Ethereum has less need for it: the EIP lets nodes drop old proofs after the weak subjectivity period, keeping only
their hash, and Ethereum nodes sync from a recent checkpoint. A Monero full node checks from genesis, so a proof for
each day lets it drop block proofs and still check all history.

Ethereum's execution layer is moving to a proof per block too ([EIP-8025](https://eips.ethereum.org/EIPS/eip-8025)),
made by server-class provers and carried beside the block, as here.

**Against tevador's sketch** ([research-lab #167](https://github.com/monero-project/research-lab/issues/167)). It
keeps a proof in every transaction and adds an optional aggregate πagg, folded "together with the previous aggregated
proof", that "can lag behind the chain tip"; new nodes check the latest πagg and the transaction proofs after it.
Lean Ethereum does not do this: its recursion aggregates the signatures of one slot, not history. The one-proof-a-day
design is πagg with two choices made. We call its proofs πblock (one block's transactions) and πday (720 blocks,
folded from that day's πblock proofs); π is the usual symbol for a proof, as in πagg:

| | πagg (#167) | πday (here) |
|---|---|---|
| depth of recursion | unbounded: each πagg folds the previous one. krado-dev (#167): "Unbounded recursion is a heuristic assumption for us too" | bounded: each day is its own proof, folded as a balanced tree, so about 20 layers from a transaction proof to the day's proof (about 8 within a block of 42, 10 for 720 blocks, a few to close); a year is 365 proofs, not one chain of them |
| transaction proofs once covered | not said | dropped: only the day's proof is kept |
| schedule | lags the tip, no fixed range | one per 720 blocks, so every node agrees which proof replaces which blocks |
| sync a year | the latest πagg, then the proofs after it | 365 proofs (40 ms each), then the proofs after the last |
| if folding falls behind | nodes keep the transaction proofs | the same |

**What keeping up costs, at mainnet volume.** Measured with the final parameters: degree 8 (128 bits proven on every
layer) and 12-element digests everywhere ([p3-block-wide.txt](bench/results/p3-block-wide.txt); a 40-thread Xeon
E5-2673 v4 from 2016, 251 GB, rented on vast.ai at $0.161/h):

| transfers in the block | block proof | folding | check | peak RAM |
|---|---|---|---|---|
| 2 | 722 KB | 30 s | 41 ms | 6.9 GB |
| 8 | 732 KB | 85 s | 51 ms | 16.8 GB |
| 32 | 727 KB | 272 s | 41 ms | 64 GB |
| 64 | 719 KB | 513 s | 44 ms | 74 GB |

Folding costs about 8 s per transfer on this box, whatever the block size. Mainnet carried 30,347 transactions a
day over the last 30 days, so the block proofs of a day take about 67 box-hours: three such boxes running all day,
or about $11 a day at this price. That is per day for the whole network, not per node, and anyone can do it, not only
miners. krado-dev's estimate in #167 was 98 to 584 box-hours per epoch for recursion.

Two steps, with very different costs:

| step | what it folds | time | grows with the block? |
|---|---|---|---|
| 1. make the block proof | all of the block's transfer proofs into one | 30 s for 2 transfers, 85 s for 8, **368 s for 42** (72 threads) | yes, about 8 s per transfer |
| 2. add it to the day's proof | two proofs: the day so far and the new block | **9.4 s** on average, 108 s at most; 3.7 GB, a desktop can do it | no |

So one box makes a block proof within the 2 minutes before the next block only for blocks of up to about 12
transfers. A block of 42 transfers (a day's average) takes it about 6 minutes. It does not have to keep up alone:

- monerod takes a transfer with its own proof (`pq_submit_transfer`) and a block or aggregate proof separately
  (`pq_submit_aggregate`). Nothing waits for a block proof: in the end-to-end test, transfers with their own proofs are
  merged one by one, and a block proof for two other transfers is sent on its own and checked in 48 ms
  ([round3-wide.txt](bench/results/round3-wide.txt)).
- If folding falls behind, nothing stops: nodes keep the transaction proofs (268 KB each) until a block or day proof
  covers them. A slow prover costs disk, not liveness. This is tevador's "can lag behind the chain tip", kept.
- The folding is a tree, so it splits across machines: the 32 pairs of a 64-transfer block are independent.

A day's average block of 42 transfers, three ways, on a 72-thread Xeon E5-2697 v4 (251 GB, $0.135/h)
([p3-block42-bundles-wide.txt](bench/results/p3-block42-bundles-wide.txt)):

| how | folding | peak RAM | block proof |
|---|---|---|---|
| pairs in parallel, once the block is full | 368 s | 68 GB | 722 KB, checked in 56 ms |
| one pair at a time | 759 s | **7.5 GB** | 728 KB, checked in 54 ms |
| as transfers arrive | 647 s before the last one, **64 s after it** | 68 GB (same run) | 722 KB |
| from 4 mempool bundles of 10 | miner: **59 s**; each bundle 115 s, made by mempool nodes | 22.7 GB | 725 KB, checked in 48 ms |

One pair at a time fits a 16 GB desktop, if it may fall behind.

The same block on a current server, an AMD EPYC 9654P (Zen 4; vast.ai's offer of 96 vCPUs, $0.51/h)
([p3-block42-epyc9654.txt](bench/results/p3-block42-epyc9654.txt)):

| 42 transfers | 2016 Xeon E5-2697 v4, 72 threads | EPYC 9654P |
|---|---|---|
| pairs in parallel, once the block is full | 368 s | **199 s** |
| as transfers arrive | 647 s before the last one, 64 s after | 363 s before, **35 s after** |
| each bundle of 10 | 115 s | **63 s** |
| joining 4 bundles | 59 s | **33 s** |
| peak RAM (pairs in parallel) | 68 GB | 74 GB |

A current server is about 1.8 times faster, still not fast enough alone: 199 s is more than the 120 s between
blocks. Two such servers taking turns on blocks keep up (one proof every 100 s on average), or about 4 of the old
ones. With bundles it fits: relays make 4 bundles of 10 in parallel in about 63 s, and joining them takes 33 s,
96 s in all, under a block time. Nothing here runs on a GPU.

Pruning, built: a block proof sent after its transfers were merged (`pq_submit_cover`) covers them. monerod
checks it, matches each transfer it proves against one already in the state (key images, outputs, fee, notes, and a
root from before that transfer), drops their own proofs from its log for a 40-byte reference each, and checks the
block proof in their place after a restart. In the end-to-end test a block proof of 729 KB covered 2 transfers,
whose 268 + 264 KB of proofs left the log, and the restart checked everything again in 1.2 s
([zk-e2e-tworow.txt](bench/results/zk-e2e-tworow.txt); first run, [round4-prune.txt](bench/results/round4-prune.txt)). With 2 transfers the block proof is the larger; it saves space
from 3 transfers on, and for an average block of 42 it replaces 12 MB of proofs with 0.73 MB. Refused: the same
cover twice, a transfer covered already or not in the state, and a transfer proof sent as a cover. Day proofs do not
cover transfers in monerod yet.

Who makes the proofs, and why: open. Nobody has to, and in this PoC nobody is paid for it. If nobody does, nodes
keep every transaction proof (about 3.0 TB a year at today's volume), so the "no chain bloat" goal depends on someone
proving. A prover cannot change or censor transactions: what is at stake is size, not safety. πagg in #167 leaves
the same question open. Options for MRL, none built here:

| option | how | catch |
|---|---|---|
| volunteers or funded infrastructure | about $11 a day for the whole network | rests on a few parties, though anyone can step in |
| a share of fees | the first valid proof of a day earns a slice of that day's fees | a consensus rule; may favour the fastest prover |
| required after a delay | a block must carry the proof of the block a day earlier; the miner is paid as for any block | miners need a prover or must buy proofs |
| a proof market | block producers pay provers, as Mina's block producers pay its SNARK workers | more moving parts |

Mining itself is unchanged in all of them: RandomX on a CPU with 2 GB. Proving is a separate role.

**Which parts need several machines, and how others split proving.** Only one step is too big for one box:

| step | who | split across machines? | at today's volume |
|---|---|---|---|
| transfer proof | the sender's wallet | no need: 0.37 s on a laptop | one per wallet |
| block proof | anyone | yes, three ways: blocks are independent (each needs only the previous block's chain end, which any node computes); within a block, folding is a tree whose pairs are independent; and mempool bundles split it among relays | 2 current servers taking turns on blocks (about 4 of the 2016 ones), or 4 bundle makers and one to join their bundles |
| adding it to the day's proof | anyone | no need: one desktop keeps up (the two steps above) | one machine |
| checking | every node | no need: 40-54 ms a proof | - |

Coordinating them needs no trust: a proof checks itself, so a wrong one is refused in 54 ms and costs its maker the
work. What has to be agreed is who does which part, and who pays. Other projects that already split proving among
independent provers (none of them ported here; vendor figures as reported):

| project | how work is shared out | how provers are paid | fits Monero? |
|---|---|---|---|
| [Mina](https://docs.minaprotocol.com/mina-protocol/snark-workers) ([snarketplace](https://minaprotocol.com/blog/what-are-snark-workers-and-the-snarketplace)) | anyone runs a SNARK worker and proves pending transactions; a block producer must include proofs for as many transactions as it adds | block producers buy the cheapest proofs peer to peer; the protocol sets no price | the closest match, but it makes block producers buy proofs, so it changes mining |
| [Aztec](https://docs.aztec.network/network/testnet/concepts/architecture/proving-coordination) | the proposers of the next epoch accept binding quotes to prove the last one; the prover has until the end of the next epoch. A [later proposal](https://forum.aztec.network/t/update-on-proving-coordination/7938) lets anyone submit proofs, several per epoch | quote price; in the proposal, rewards split among everyone who proves in time | close: proofs lag by an epoch, as πday lags by a day |
| [Succinct Prover Network](https://docs.succinct.xyz/docs/protocol/spn/auction) | requests go to a reverse auction among provers; [stake](https://docs.succinct.xyz/docs/protocol/spn/staking) limits how many auctions a prover joins | the lowest bid, in its token | a general market; Monero would be one customer |
| [Boundless](https://docs.boundless.network/developers/proof-lifecycle) (RISC Zero) | requestors post jobs; provers lock slashable collateral and claim them | paid when the proof checks, in proportion to the proven cycles | the same |
| Ethereum [real-time proving](https://blog.ethereum.org/2025/07/10/realtime-proving) | one operator splits each 12-second block across a GPU cluster: [SP1 Hypercube](https://blog.succinct.xyz/real-time-proving-16-gpus/) reports 99.7% of blocks under 12 s on 16 RTX 5090s | not a market: shows the split inside one cluster | shows GPUs could replace our 4 CPU servers; nothing here runs on a GPU |
| [EIP-8288](https://eips.ethereum.org/EIPS/eip-8288) mempool aggregation | nodes fold the transactions they hold and relay the bundles | not specified | built here: the bundles above |

For Monero the nearest fit is the Aztec style: proofs lag the chain, anyone may submit one, and nothing waits for
it. A block's pairs could also be shared out the way P2Pool shares out mining, on a sidechain, with no coordinator.
Neither is built.


**One proof for a range of blocks (mentioned in EIP-8288, built here).** Each block's chain of transactions now starts where the previous block's
ended, so block proofs in a row fold into one proof for the whole range. A πday is the same size whatever
it covers, so one a day replaces 720 block proofs. Nodes keep a block's proof only until a πday covers it.

A full day, measured with the final parameters ([p3-range-720-wide.txt](bench/results/p3-range-720-wide.txt), an
80-thread Xeon E5-2673 v4 server, blocks of 2 transactions): 720 blocks folded into one proof of **723 KB**,
replacing 520 MB of block proofs, and checked in **40 ms**. Adding each block to the day's proof took 9.4 s on
average (108 s at most, still under a block time); after the last block, the day's proof was finished in 53 s. Peak
memory 58 GB, while making 8 block proofs at once as well; the whole run took 5.9 hours. Before folding, a block left out, a block twice and blocks
out of order are refused; the circuit itself refuses blocks whose chains do not join; the finished proof refuses a
block left out, a block twice, blocks swapped, another start and a forged count.

Most of that 58 GB is from making 8 block proofs at once. One block at a time needs far less: on the laptop, 2
threads, degree 8 ([p3-range-bundles-d8.txt](bench/results/p3-range-bundles-d8.txt), 3 blocks of 1 transaction,
measured before the wider digest, so somewhat less than it would need now), the peak was **3.7 GB**. Folding each
new block into the day's proof took 11.6 s on average (35 s at most), about the same as on the 80-thread server.
Making each block proof took about 2 minutes, and finishing after the last block 161 s. So keeping a πday up to date
fits on a desktop; a server is only faster at making the block proofs.

| | one proof per block | + one πday a day |
|---|---|---|
| on chain per transaction | 18.8 KB | 1.5 KB (the notes and statement; the proofs are about 24 bytes) |
| chain growth a year | 208 GB | 17 GB, about 60% of today's 28 GB, computed |
| full node in 5 years | 1.3 TB | 384 GB, computed |
| first, make each block's proof | 368 s for 42 transactions on one server, so split across machines (the two steps above) | the same: a πday is made from the block proofs |
| then, add it to the πday | - | 9.4 s a block on a server, 11.6 s and 3.7 GB on a laptop; anyone can do it |
| sync one year: checks | 263,000 block proofs | 365 πday proofs (40 ms each) |

Why a day: a longer period saves almost nothing on the chain (a πday is 723 KB whatever it covers: 6-month proofs
would save about 263 MB a year) and costs every node disk while it waits, since block proofs are only dropped when
the period's proof covers them. Computed at today's volume:

| period | held until it is covered (block proofs made) | if nobody makes block proofs (transactions' own proofs) |
|---|---|---|
| **a day** | **about 520 MB** | about 8.2 GB |
| a month | about 16 GB | about 260 GB |
| 6 months | about 95 GB | about 1.6 TB |

A longer period also loses more if its prover fails, needs a few more levels of recursion (about 17 instead of 10),
and makes the per-block-size verifier unworkable. For a faster sync than 365 checks a year, day proofs can later be
folded into a proof per year (365 folds, about an hour of work a year), while nodes still drop block proofs daily.
Not built.

Today's figure is mainnet's average transaction (2.5 KB, many with more than two outputs); the PQ figure is a
1 in -> 2 out transaction; each extra output adds 11 bytes of notes, and each extra recipient a 1,155-byte ciphertext and header.

**Bundles in the mempool (from EIP-8288).** Nodes fold the transactions they hold into bundles and relay one bundle proof instead
of every transaction proof. The miner then links the bundles into the block proof instead of folding every
transaction itself. For 40 transactions in 4 bundles of 10, on a 72-thread server, with the final parameters
([p3-block42-bundles-wide.txt](bench/results/p3-block42-bundles-wide.txt)):

| | from each transaction proof | from bundles |
|---|---|---|
| proofs each node downloads | 11.5 MB | 2.9 MB |
| relay traffic a day, every node | 8.1 GB | about 2.0 GB, computed (bundles of 10) |
| miner's work once the block's transactions are chosen | 368 s (42 transactions) | 59 s |
| work moved to the mempool nodes | - | 115 s per bundle of 10 |

What is not solved: the first hop (wallet to node) still carries the whole 268 KB transaction proof; and two
bundles that share a transaction cannot both go into one block. EIP-8288 merges and de-duplicates bundles inside
its circuit; this library cannot yet, so a node that only holds overlapping bundles has to wait for the
transactions' own proofs. Sources: [p3-block42-bundles-wide.txt](bench/results/p3-block42-bundles-wide.txt),
[p3-range-720-wide.txt](bench/results/p3-range-720-wide.txt); earlier parameters: [p3-range.txt](bench/results/p3-range.txt),
[p3-range-720.txt](bench/results/p3-range-720.txt), [p3-bundles.txt](bench/results/p3-bundles.txt).

### Making the transaction proof smaller

The transaction proof is most of what a PQ transaction weighs, so it sets chain growth when proofs are kept, and relay
traffic in every design. Measured for a 1 in -> 2 out transaction on one laptop thread, 128 bits proven in every row
([p3-transfer-blowup.txt](bench/results/p3-transfer-blowup.txt), [p3-transfer-tworow.txt](bench/results/p3-transfer-tworow.txt)):

| transaction proof | size | made in | memory | checked in | chain growth a year, proof in every tx | relay a day | status |
|---|---|---|---|---|---|---|---|
| first table: one row a hash, blowup 16 | 292 KB | 1.2 s | 28 MB | 15.6 ms | 3.2 TB | 8.9 GB | replaced |
| **two rows a hash, blowup 16** | **268 KB** (-8%) | 1.4 s | 44 MB | 13.5 ms | **3.0 TB** | **8.2 GB** | **used here**; full end-to-end test passes |
| two rows a hash, blowup 64 | 218 KB (-25%) | 5.4 s | 162 MB | 12.0 ms | 2.4 TB | 6.7 GB | measured, not used: 4x the wallet's time |
| two rows a hash, blowup 256 | 193 KB (-34%) | 20.9 s | 639 MB | 10.8 ms | 2.2 TB | 5.9 GB | measured; too slow for a wallet |
| Monero today | 1.5 KB (whole transaction) | 0.06 s | 12 MB | 13 ms | 28 GB | 77 MB | |

Chain growth and relay are computed at today's volume, notes included (1,158 B a transaction); with mempool bundles of
10, relay falls to about a quarter. No proof size gets near today's: what brings the chain back below today's is
folding, not a smaller proof (the chart above).

**Two rows a hash.** Each Poseidon2 hash used to fill one row of the table, 389 columns wide. It now takes two rows:
the first holds the input, four full rounds and 16 partial rounds; the second the other 15 partial rounds and four
full rounds. The table is 246 columns by 512 rows instead of 389 by 256, and its constraints stay at degree 4, which
the quotient fits without growing (degree 5 or more would add about 40 KB). The opened values shrink by a third, but
every Merkle path gains a level, so the proof shrinks by 8%. Where one such proof goes (267 KB, [p3-transfer-tworow.txt](bench/results/p3-transfer-tworow.txt)):

| part | bytes |
|---|---|
| the table's values (246 columns) | 57 KB |
| the quotient's values | 30 KB |
| the other commitments' values (schedule, randomness) | 15 KB |
| Merkle paths for the four commitments | 93 KB |
| FRI layers (values and paths) | 49 KB |
| values out of the domain | 19 KB |
| the rest (commitments, final polynomial, statement) | 1 KB |

A 2-transaction block folded in 253 s instead of 306 s on 2 laptop threads, one run each
([p3-block2-tworow.txt](bench/results/p3-block2-tworow.txt)): the block proof's first step checks smaller proofs. The
full end-to-end test passed with two rows a hash, 19 of 19, on a 56-thread Xeon in 35 minutes
([zk-e2e-tworow.txt](bench/results/zk-e2e-tworow.txt)): monerod accepted a block proof over two such transactions,
checked it in 70 ms, and pruned their own proofs.

**Blowup.** A bigger blowup makes each query worth more, so fewer are needed for the same proven bits
([bench/soundness.py](bench/soundness.py)): 58 queries at 16, 38 at 64, 29 at 256. The wallet does more work in
return, and each query's Merkle paths grow. Folding blowup-64 proofs into a block is barely faster: on the old table,
checking the transaction proofs halved (23.7 s to 12.8 s for 2) and the rest did not change
([p3-block2-blowup.txt](bench/results/p3-block2-blowup.txt)). Blowup 64 is a one-line setting
(`--features blowup64`), left off here: 50 KB less, for 4 s more in the wallet.

**Tried, no gain:**

| idea | result | why |
|---|---|---|
| WHIR in place of FRI | 239 KB at best on the old table, 255 KB on the new, both without zero-knowledge ([p3-transfer-whir.txt](bench/results/p3-transfer-whir.txt)) | WHIR wins on one large polynomial; this proof is a small table in four commitments, and the adapter runs one WHIR argument for each |
| deduplicating Merkle paths | 0% | Plonky3 0.9 already prunes shared path nodes |
| Merkle caps, FRI arity, final polynomial, more grinding | about 1% at best ([p3-transfer-shrink.txt](bench/results/p3-transfer-shrink.txt)); 24 bits of grinding saves 3% for 15 s | the paths and opened values do not shrink |
| four rows a hash | not built: about break-even, estimated | 70 of the 246 columns are not the hash, and the paths gain another level |

**Not tried yet:** 9-element digests instead of 12 (about 9% smaller, computed; needs a cryptographer's sign-off and a
new recursion configuration).

## Wallet user

The wallet's side is the same in every PQ design.

| | Monero today | PQ (all designs) |
|---|---|---|
| make a transaction | **0.06 s** | 0.37 s on a laptop, one thread (AVX2; 1.4 s without) |
| peak RAM | **12 MB** | 44 MB |
| transaction sent | **1.5 KB** | 269 KB (268 KB proof + 1.2 KB notes) |
| scan a 2-output transaction that is not yours | 135 us | **64 us** (one X25519 for the view tags; a match then costs one ML-KEM-768 decapsulation) |
| data to scan per output | **9 bytes**, plus 32 per transaction | 11 bytes, plus 1,136 per transaction (one X-Wing ciphertext and the address tag) |
| address | **95 characters** | 1,787 characters (`xmrq...`, laid out as in Jamtis; the ML-KEM-768 key is most of it) |
| move an old output to PQ, once per output | - | 139 s and 25 GB on a 36-core server (SP1 proof, not zero-knowledge; needs a dedicated proof, not built yet) |
| what a future quantum computer reveals | amounts, senders and receivers of every transaction on the chain | nothing from PQ transactions; history before the move is as exposed as today |

![Wallet](bench/charts/wallet.png)

## Node operator

| | Monero today | PQ, proof in every transaction | PQ, one proof per block | PQ, one proof per day |
|---|---|---|---|---|
| on chain per transaction | **1.5 KB** | 269 KB | 18.8 KB (17.3 KB share of the block proof + 1.5 KB notes and statement) | 1.5 KB, computed (notes and statement; the proofs are about 24 bytes) |
| chain growth a day | 77 MB | 8.2 GB | 570 MB, computed | **46 MB**, computed |
| full node in 5 years | 440 GB | 15.2 TB | 1.3 TB, computed | **384 GB**, computed |
| held until the day's proof replaces them | - | - | - | the day's block proofs, about 520 MB |
| relay traffic a day (each transaction once) | **77 MB** | 8.2 GB | 8.2 GB (the proofs are still relayed); about 2.0 GB with mempool bundles | the same |
| CPU a day, checking | **6.6 min** | 6.8 min | 6.8 min for relayed transactions + 39 s for blocks | the same, + 40 ms for the day's proof |
| sync one year: download at 100 Mbit/s | **37 min** | 66 h | 4.6 h, computed | 23 min, computed |
| sync one year: checking the proofs, one thread | 40 h | 42 h | 3.9 h, computed | **15 s** (365 proofs of 40 ms), computed; recomputing the hash chain from the stored statements comes on top, as for one proof per block |

The sync rows compare a full re-check on one thread. monerod today uses every core and skips most checks below its
checkpoints, so a real sync today is much faster than 40 h.

![Node](bench/charts/node.png)

## Miner and prover

| | Monero today | PQ, proof in every transaction | PQ, one proof per block | PQ, one proof per day |
|---|---|---|---|---|
| proof-of-work | unchanged | unchanged | unchanged | unchanged |
| extra work for the miner | none | none | none: nothing waits for a block proof; a miner may also prove | the same |
| a prover's work per block | - | - | a 42-transaction block: 368 s on one 36-core server, or 59 s from 4 mempool bundles of 10 (the 42-transaction table above) | the same, + 9.4 s to add it to the day's proof |
| a prover's hardware | - | - | a server (about $0.14 an hour); a 16 GB desktop one pair at a time, if it may fall behind | the same; the day's proof alone fits a desktop |
| open question | - | - | who proves, and who pays ("Who makes the proofs" above) | the same |

![Miner](bench/charts/miner.png)

## Cryptographer

| | Monero today | PQ (all designs) |
|---|---|---|
| hardness assumption | discrete log on Ed25519: broken by Shor's algorithm | collision resistance of Poseidon2 (proofs); Module-LWE (ML-KEM-768, notes) |
| soundness | about 128 bits classical, none against a quantum computer | **128.7 to 131 bits proven on every layer** (BCIKS20 in the Johnson regime, with a degree-8 field, about 2^248, and 16 bits of grinding), and every proof (transaction, block, πday, bundles) runs with it; see "Getting to 128 bits proven" below. With the earlier degree-4 field (about 2^124) the same query counts proved only 67 to 83 bits |
| bound used | - | the Johnson regime; not the conjectured "up to capacity" bound, refuted in ePrint 2025/2046 and 2026/782. The proven figures above are computed in [bench/results/soundness.txt](bench/results/soundness.txt) |
| hash output | - | 12 KoalaBear elements (372 bits, 48 bytes) everywhere: the relation (width-32 Poseidon2), the STARK commitments, every recursion layer and the block chain (width-24 Poseidon2). About 186 bits of classical collision resistance by the generic bound, so the limit is Poseidon2's own 128-bit design target, not the digest; 124 bits quantum (BHT, which needs 2^124 quantum memory; NIST counts SHA-256 collisions as 128). It was 8 elements (124 bits classical), as in the #167 sketch |
| zero-knowledge | ring signature (16 members) + RingCT | full: hiding FRI (salted Merkle commitments, random trace padding) on each transaction proof |
| anonymity set | 16 ring members | every output in the PQ state (a Merkle tree membership proof) |
| double spends | key image `x * Hp(P)` | PQ key image `H(KEY_IMAGE; kgi, leaf index)`, proven inside the STARK; kgi is the generate-image key of Jamtis, so a view-all wallet sees spends |
| notes (amounts, receiver) | ECDH, readable by a future quantum computer | X-Wing: ML-KEM-768 (FIPS 203, NIST level 3) + X25519, one ciphertext per transaction, laid out as in Jamtis |
| trusted setup | none | none |
| one proof per block | - | the block proof folds the transaction proofs with recursive STARKs, the same settings at every layer (proven bits above); bound to the block's transactions by a Poseidon2 hash chain, so it cannot be reused for another set, order or a changed one (tested). Whether the folding layers are zero-knowledge has not been checked; they only take in proofs that were public in the mempool, so they should have nothing secret to leak |

## Getting to 128 bits proven

A post-quantum design should not be weaker than what it replaces, so 128 bits proven on every layer is a requirement.
The weak term is the commit phase of FRI, whose proven bound depends on the size of the field the random challenges
come from. Lean Ethereum avoids it with a field of 2^128 or more; the same works here with KoalaBear's degree-8
extension (about 2^248), already in Plonky3. Proven bits ([bench/soundness.py](bench/soundness.py)):

| field | transaction proof | folding layer | root layer |
|---|---|---|---|
| KoalaBear^4 (before) | 83 | 74 | 67 |
| KoalaBear^5 | 113 | 103 | 98 |
| KoalaBear^5 + 16 bits of commit-phase grinding | 121 | 114 | 113 |
| **KoalaBear^8, 2 more queries** | **131** | **131** | **131** |

The block proof at degree 8 now works too (feature `d8` in [pq-zk/p3-block](pq-zk/p3-block)). The recursion library
had no degree-8 configurations; our patch adds them the way it already handles degree 5 (base-field Poseidon2 tables,
a degree-8 FRI backend, binary and salted suites), plus three fixes that degree 8 was the first to need. Every layer
is then proven to at least 128 bits: 131 for a transaction proof (58 queries), 129.1 for a folding layer (blowup 8,
76 queries; it was blowup 4 with 114 queries, 128.7 bits, see below), 131 for the root (blowup 16, 58 queries). At degree 8 the query term sets these figures; the field-size
term is about 2^-166 at the heights measured (folding layers up to 2^17 rows, the root 2^16), so taller circuits do
not lower them.

Degree 8 roughly doubled proving time and memory and made proofs 25-50% larger than degree 4; the comparison, measured
before the wider digest, is in [HISTORY.md](HISTORY.md#degree-4-against-degree-8).

Day proofs (πday) and bundles work at degree 8 too ([p3-range-bundles-d8.txt](bench/results/p3-range-bundles-d8.txt),
laptop, 2 threads): a πday-style proof over 3 blocks is 524 KB, checked in 36 ms, and refuses a block left out, a block
twice, blocks swapped or out of order, another start and a forged count; a block from 2 bundles is 521 KB, checked
in 63 ms, and refuses the bundles in another order. So every proof in the design can now be made at 128 bits proven.

The digest is now 12 elements on every layer (see "hash output" above), so the hash reaches 128 bits too. The block
proofs, the end-to-end run and the day of blocks were measured again with it on servers ("What keeping up costs",
above). Figures on this page are with these final parameters unless they say otherwise.

## Developer

| | Monero today | PQ, proof in every transaction | PQ, one proof per block | PQ, one proof per day |
|---|---|---|---|---|
| prover | - | dedicated AIR in Plonky3 (Rust), [pq-zk/p3-transfer](pq-zk/p3-transfer) | + Plonky3 recursion, patched: [pq-zk/p3-block](pq-zk/p3-block) | + `RangeAccumulator`, folding block proofs as they arrive |
| verifier in monerod | C++ | separate Rust binary called by monerod (`pq-verify`) | same; one block verifier per number of transactions (1 to 256), made ahead of time (`pq-block-verify --make-pin N`), never while checking a block | not in monerod yet |
| tests | - | full regtest test passes (migrations, transfers, replays, rollback, restart) | the same, with a block proof submitted through monerod, and one that covers transfers already merged (pruning) | in the prover library: blocks left out, twice, swapped or out of order, another start and a forged count are refused, also by the circuit itself |
| audits | years of them | none | none | none |
| proof formats | - | 1 for every transaction (the canonical shape: 4 inputs, 16 outputs) | 1 per number of transactions in a block | 1 per list of block sizes in the range; a constant verifier is not built yet |

## One verifier per number of transactions

Each fold's circuit contains the circuits below it, so a block proof's verifier depends on what it folds. Every
transaction proof now has one canonical shape (4 input slots, 16 output slots; unused slots are switched off by
public enable bits, must carry a zero amount and have zero public values), so the verifier depends only on the number
of transactions in the block. A node makes the verifier for each number once, ahead of time; checking a block then
takes 41-56 ms. Before this, every new mix of shapes needed a new verifier, which cost as much as the folding.

The canonical shape costs little: 185 KB and 0.9 s per transaction instead of 182 KB and 0.74 s (before the wider digest), because 4 inputs
and 16 outputs fit in the 256 hashes every proof uses anyway. A transaction with more than 4 inputs is split in two.
Ethereum goes further with one verifier for every aggregate (`AGGREGATED_VK` in EIP-8288); the recursion library used
here has no such mode. Day proofs and mempool bundles still need the same work: their verifiers depend on the
numbers of transactions in each block or bundle.

## Wallet protocol: Jamtis, like for like where a KEM allows

MRL chose Jamtis over Carrot for addressing. The newest draft is tevador's Jamtis-383
([draft](https://gist.github.com/tevador/8fc1e47ef9bce264a614fad71e335801), December 2026): Jamtis for FCMP++ on the
383-bit curves M-383 and Helios-383. Those curves are not post-quantum, so the PoC's wallet
([jamtis.rs](pq-zk/script/src/jamtis.rs)) copies Jamtis-383 everywhere except the key exchange, and what follows
from it. It also takes the post-quantum ideas of the older Jamtis-PQ draft
([gist](https://gist.github.com/tevador/639d083c994c1ef9401832c08e2b7832),
[research-lab #151](https://github.com/monero-project/research-lab/issues/151)).

| Jamtis-383 | this PoC | |
|---|---|---|
| key tiers: Master, ViewAll, ViewReceived, FindReceived, AddrGen | the same tiers, the same tree (kps, Kps, svb, sgp, kgi from sgp and Kps, svr, sfr, dfr, sga, sct, self key) | like for like. The circuit proves the address key `H(kps, kgi)` and key images `H(kgi, leaf index)`, so ViewAll (svb) sees spends and only kps spends |
| hash: Blake2b, personalization "Monero", output length per use (H3 to H64) | the same | like for like (BLAKE2s inside the proofs) |
| spend keys: `kps = KeyDeriveW(H48(...))`, `kgi` likewise: 48 bytes from Blake2b, reduced mod the Helios-383 order q, then used as curve scalars (`Kps = kps T`, `Ks = kgi G + Kps`) | `kps` and `kgi` are the same 48 bytes from H48, read as 12 KoalaBear elements and used inside the STARK: address key `H(kps, kgi)`, key image `H(kgi, index)` | like for like up to the last step: the same derivation and size, then hashes in the proof instead of Helios-383 points, which a quantum computer would break |
| key exchange: M-383 Diffie-Hellman | X-Wing: X25519 + ML-KEM-768 | **differs**: a post-quantum design needs a post-quantum key exchange. ML-KEM is a NIST standard and fast; X25519 has the view-tag role M-383 has. If MRL picks another KEM, only this module changes |
| one ephemeral key for a 2-output transaction, change found with an internal key | one ciphertext per recipient, change found with the self key | like for like |
| mandatory change: every transaction has a change output, of zero if needed | the same | like for like: no transaction shows it has no change |
| 3-byte view tags; FindReceived holds only dfr | the same, from the X25519 secret | like for like |
| view tag bound to an input context (the first key image) | bound to the transaction's ciphertext | **differs**: the output list wallets read has no key images, and a copied note gains nothing: the copy needs its own funded, balancing transaction, and two equal outputs are both spendable because a key image is `H(kgi, leaf index)` |
| encrypted address tag in every enote, 16 bytes | once per transaction, 16 bytes | **differs**: one KEM ciphertext has one recipient, so once is enough |
| encrypted amount, 8 bytes | the same | like for like |
| no payment ID | none | like for like |
| 16-byte address index, encrypted with AES-192 under a 24-byte sct | the same | like for like |
| address: `xmr1` + network, 128-bit checksum (22 characters), payload in Monero base58 (8 bytes to 11 characters); 247 characters | `xmrq` + network, the same checksum and base58; **1,787 characters** | like for like, but `q` instead of version `1` so a Jamtis wallet refuses it; the 1,184-byte ML-KEM key makes it long |
| unlinkable addresses (rerandomized keys), Janus protection | no: a KEM key cannot be rerandomized, so a wallet's addresses share keys and can be linked; Janus protection then has nothing to keep apart | **cannot with a KEM**. tevador's stage-3 sketch ([#167](https://github.com/monero-project/research-lab/issues/167)) has the same limit |
| an address generator that cannot decrypt | yes: AddrGen holds sga and the public keys only | like for like |

Order of forks, open for MRL: the migration proof here proves ownership of today's Ed25519 outputs. If FCMP++ with
Jamtis-383 (Helios-383) comes first, the outputs to migrate become Helios-383 outputs, and the migration circuit has
to prove 383-bit curve operations (`Kps = kps T`, `Ks = kgi G + Kps`) instead. That is more work per proof, not
measured. Since `kgi` plays the same role in both designs, tying a Helios-383 output to its new PQ address key
looks direct; this has not been checked in detail.

Sizes and times ([notes.txt](bench/results/notes.txt), laptop, one thread):

| 2-output transaction (payment + change) | one ML-KEM note per output (first layout) | Jamtis-style (now) |
|---|---|---|
| notes | 2 x 1,176 = 2,352 B | 1,147 + 11 = **1,158 B** |
| on chain per transaction, one proof per day | 2.7 KB | **1.5 KB** (today: 1.5 KB) |
| make the notes | 2 x 30 us | 114 us |
| find-received check (view tags only) | - | 62 us |
| scan a transaction that is not yours | 34 us | 64 us (today: 135 us) |
| scan a transaction that pays you | 34 us | 91 us |
| shows which output is the change | no | no |
| each further output / recipient | +1,176 B | +11 B / +1,147 B |

The X25519 work (a Montgomery ladder) is most of the time; it buys the find-received tier and a classical half
in the shared secret. Checked: Monero's base58 test vector, and unit tests for the tiers, addresses, mandatory
change and altered notes. Not checked: the X-Wing combiner against its test vectors, and the end-to-end regtest
test with the new wallet (it needs SP1 migrations).

## How it was measured

- Monero today: `pq-bench` (a 1 in -> 2 out RingCT transaction, CLSAG ring 16 + Bulletproof+, then the checks monerod
  runs, and a scan with view tags), one thread, laptop; peak RAM with `/usr/bin/time`. Mainnet volume and sizes: the
  last 21,600 block headers from a node, 2026-12-14.
- PQ transaction proof: `pq-p3-transfer`, laptop, one thread, best of 3 runs, degree 8 and 12-element digests, two
  rows a hash ([p3-transfer-tworow.txt](bench/results/p3-transfer-tworow.txt); one row a hash,
  [p3-transfer-blowup.txt](bench/results/p3-transfer-blowup.txt) and [p3-transfer-wide.txt](bench/results/p3-transfer-wide.txt); before the wider digest,
  [p3-transfer-canonical.txt](bench/results/p3-transfer-canonical.txt); before the canonical shape,
  [p3-transfer-128.txt](bench/results/p3-transfer-128.txt)). Scanning: `pq-kem-bench` ([scan.txt](bench/results/scan.txt)).
- Block proof: `pq-p3-block 42` on a rented 36-core Xeon E5-2697 v4 (72 threads), final parameters
  ([p3-block42-bundles-wide.txt](bench/results/p3-block42-bundles-wide.txt); 2 to 64 transfers on a 40-core
  E5-2673 v4, [p3-block-wide.txt](bench/results/p3-block-wide.txt); earlier, [p3-block-128.txt](bench/results/p3-block-128.txt)).
- πday: `range 720 2` on an 80-thread Xeon E5-2673 v4 ([p3-range-720-wide.txt](bench/results/p3-range-720-wide.txt)).
- Full regtest test: `tests/pq_migration/zk-e2e.sh` with two rows a hash on a 56-thread Xeon E5-2680 v4, 35 minutes,
  75 GB ([zk-e2e-tworow.txt](bench/results/zk-e2e-tworow.txt)); with one row a hash on a 128-thread EPYC server
  ([round3-wide.txt](bench/results/round3-wide.txt)); earlier on a 36-core E5-2697 v4
  ([round7-full.txt](bench/results/round7-full.txt)) and with the canonical shape on a 44-thread E5-2696 v4
  ([round8-full.txt](bench/results/round8-full.txt)).
- Moving an old output to PQ: SP1 6.10.0 compressed STARK, from [HISTORY.md](HISTORY.md).
