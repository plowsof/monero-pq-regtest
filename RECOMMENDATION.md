# Post-quantum Monero: keeping the chain and the network small

> **Old figures, from the Poseidon2 version.** Since 19 December 2026 the PoC uses BLAKE2s and its proofs are bigger:
> the 1.5 KB a transaction and 17 GB a year below do not hold for it, and one proof per day is measured only up to 8
> blocks. Current figures: [BENCHMARKS.md](BENCHMARKS.md).

A recommendation from this proof of concept, for chain growth and relay traffic. It rests on what was measured here
(proof sizes and times, the full regtest test, block and day proofs on servers), what monerod's code does today,
what the P2P observatory saw on mainnet, and a simulation of relay. Each figure says which it is. None of the code is
audited, and the design is not settled: this is one answer, with its reasons and costs, for MRL to weigh.
Details and sources: [BENCHMARKS-POSEIDON2.md](BENCHMARKS-POSEIDON2.md).

## In short

| | Monero today | recommended PQ |
|---|---|---|
| on chain per transaction | 1.5 KB | **1.5 KB**: one proof per day keeps proofs at about 24 bytes a transaction, computed |
| chain growth a year | 28 GB | **17 GB**, computed |
| what a wallet sends | 1.5 KB | 269 KB (268 KB proof), measured; 219 KB at blowup 64 |
| relay a day per node | ~1.1 GB, simulated | **6.7 to 8.2 GB**, simulated; about 1.5 GB with optional bundles later |
| a wallet makes a transaction | 0.06 s | 0.37 s on a laptop with AVX2, measured (1.3 s at blowup 64) |
| a new node checks a year | 11.1 million transactions | **365 day proofs**, 40 ms each, measured |
| new roles | none | provers, about $4 a day for the whole network on CPUs (Poseidon2 version); with BLAKE2s a 42-transaction block proves in 70 s on one GPU against 137 s on its 48-thread CPU (measured); nothing waits for them |

Four steps, in order of value:

1. **Relay that announces first, then fetches once.** Required. Without it a PQ node would relay about 188 GB a day.
   monerod's `master` has it since 2026-12-10 (Tx Relay v2), not yet released.
2. **One proof per day, with pruning.** Chain growth below today's.
3. **Blowup 64**, if phones prove in a few seconds (1.3 s on a laptop). 18% less to relay.
4. **Mempool bundles**: later, optional, only if steps 1 to 3 are not enough.

![Relay: fix how transactions travel first; bundles only if that is not enough](bench/charts/relay-recommendation.png)

## 1. Relay: announce, then fetch

Monero has this already: Boog900 proposed it in 2024 ([monero#9334](https://github.com/monero-project/monero/issues/9334))
and "Tx Relay v2" was merged to monerod's `master` on 2026-12-10
([monero#9933](https://github.com/monero-project/monero/pull/9933)). It is in no release yet, and this repository's
monerod, a v0.18 base, does not have it. How it works, how it compares with Bitcoin, and what PQ still needs:
[docs/announce-fetch.md](docs/announce-fetch.md).

### The problem: released monerod pushes every transaction down every connection

When a node fluffs a transaction, monerod v0.18 sends the whole transaction to every peer except the one it came from
(`NOTIFY_NEW_TRANSACTIONS`, `levin_notify.cpp`). Nobody checks whether the peer has it already. A node with 24
connections therefore receives most transactions from most of its peers: about 23 copies in the simulation.

Mainnet does this. The P2P observatory on node3 (observer.monerodevs.org) held connections to 236 ordinary nodes for
7.8 hours on 2026-09-27, never relaying anything itself, and counted what each pushed: 227 pushed, every one at the
same rate, 0.101 transaction messages a second (10th to 90th percentile 0.097 to 0.103). Each connection carries the
whole stream. A run that hashes every transaction, to count the copies directly, is under way.

At 1.5 KB a transaction this costs about 1 GB a day per node, and nobody minds. At 269 KB it costs **188 GB a day**.

![One PQ transaction, one node with 24 connections](bench/charts/relay-one-tx.png)

### How announce-then-fetch works

A node tells its peers which transactions it has, by hash, and each peer downloads each transaction once, from
whichever peer announced it first:

```mermaid
sequenceDiagram
    participant A as Node A (has the transaction)
    participant B as Node B
    participant C as Node C
    Note over A: checks the proof (14 ms), adds it to its pool
    A->>B: announce: hash (32 bytes)
    A->>C: announce: hash (32 bytes)
    B->>A: request: hash
    A->>B: the transaction (269 KB)
    Note over B: checks it, adds it to its pool
    B->>C: announce: hash (32 bytes)
    Note over C: already asked A: ignores B's announcement
    C->>A: request: hash
    A->>C: the transaction (269 KB)
```

In detail:

1. **Announce.** A node that has checked a new transaction adds its hash to a list for each peer, and sends the list
   on the same Poisson flush timer monerod uses now (2.5 s on average for outgoing connections). It skips peers that
   announced the same hash to it. An announcement is 32 bytes a transaction.
2. **Request.** A peer that does not have the transaction, and has not asked anyone for it yet, asks the first
   announcer. It records the request with a deadline (a few seconds) and the other peers that announced it.
3. **Deliver.** The announcer sends the transaction, in the same message as today.
4. **Fall back.** If the transaction does not come by the deadline, or is invalid, the node asks the next peer that
   announced it, and counts it against the first. A peer that announces and does not deliver, or delivers something
   invalid, is dropped as peers that send invalid transactions are now.
5. **Check, then announce.** As today, a node checks the proof before it announces the transaction onward, so nothing
   unchecked is relayed.

**What stays the same:**

- **Dandelion++ stem.** In the stem phase a transaction goes whole to one peer, as now; announcing there would only
  add a round trip. Announce-then-fetch replaces the fluff phase.
- **Blocks.** Fluffy blocks already work this way: a block carries transaction hashes, and peers fetch only those
  they lack (`NOTIFY_REQUEST_FLUFFY_MISSING_TX`).

**What it costs:**

| | push (today) | announce, then fetch |
|---|---|---|
| a node receives for one PQ transaction | about 23 x 269 KB = 6.2 MB | 269 KB + 23 x 32 B = 270 KB |
| relay a day per node (PQ) | 188 GB | **8.2 GB** (announcements: 22 MB of it) |
| relay a day per node (today's 1.5 KB transactions) | ~1.1 GB | ~0.07 GB |
| a transaction reaches half the nodes after | 2.3 s after the stem | 0.9 s after the stem |
| extra round trips | none | one per hop (request, then delivery) |

All simulated except the sizes. The extra round trip costs less than the time push spends sending copies nobody
needed. It also cuts today's relay traffic about 15 times, so it is worth doing before any PQ fork.

**Risks, and how they are handled:**

- **Announcing without delivering** (a peer wastes others' time): per-request deadlines, ask the next announcer, drop
  peers that fail repeatedly; cap how many requests are outstanding to each peer.
- **Floods of announcements**: 32 bytes each, capped per peer per flush; nobody fetches what it already has.
- **Privacy**: who asks for what shows which transactions a node lacks, which says little; when a node first
  announces a transaction leaks about as much as when it first pushes one today. Dandelion++ still hides the sender.
  Worth a review, not a blocker.

**Prior art.** Most chains relay transactions this way; released Monero is the outlier in pushing whole transactions,
until Tx Relay v2 ships.

| project | how a transaction travels | source |
|---|---|---|
| Bitcoin | a node announces it with `inv` ("sent unsolicited to announce new transactions"); peers ask with `getdata` | [P2P reference](https://developer.bitcoin.org/reference/p2p_networking.html) |
| Bitcoin | announces and fetches by witness hash (deployed) | [BIP 339](https://github.com/bitcoin/bips/blob/master/bip-0339.mediawiki) |
| Bitcoin | Erlay: reconciles announcements to save bandwidth (draft) | [BIP 330](https://github.com/bitcoin/bips/blob/master/bip-0330.mediawiki) |
| Ethereum | `NewPooledTransactionHashes` "to announce a set of transactions without their content", then `GetPooledTransactions` (eth/65, final) | [EIP-2464](https://eips.ethereum.org/EIPS/eip-2464) |
| Ethereum | adds each transaction's type and size to the announcement, so a node can decide before fetching (eth/68, final) | [EIP-5793](https://eips.ethereum.org/EIPS/eip-5793) |
| Zcash | "A node with a new transaction sends an inv message"; peers that want it answer with `getdata` (draft ZIP describing the protocol) | [ZIP 204](https://zips.z.cash/zip-0204) |
| Cardano | "follows a pull-based strategy where the initiator asks for new transactions" (Tx-Submission mini-protocol) | [network specification](https://ouroboros-network.cardano.intersectmbo.org/pdfs/network-spec/network-spec.pdf), section 3.9 |

Sources read on 2026-12-17.

![One transaction crossing a small network, three ways, then what was learned](bench/charts/relay.gif)

## 2. Chain growth: one proof per day, with pruning

![Chain growth a year: smaller proofs help, folding them helps far more](bench/charts/growth-steps.png)

Kept proofs are what make a PQ chain big: with a proof in every transaction, 3.0 TB a year. Folding them is what
fixes it:

- **Block proofs.** A prover (anyone) folds a block's transaction proofs into one 723 KB proof. monerod checks it and
  drops the transactions' own proofs for a 40-byte reference each (pruning, built and tested end to end).
- **Day proofs.** Each day's 720 block proofs fold into one 723 KB πday, checked in 40 ms (a full day measured on a
  server). Nodes keep a block's proof only until the day's proof covers it, about 520 MB at most.

Why a day: a πday is the same size whatever it covers, so the period only sets how much nodes hold while they wait
and how many proofs a new node checks. An hour adds about 6 GB a year to the chain and 8,760 checks to a year's sync;
a month makes nodes hold about 16 GB; a day is the balance.

![Full node size over five years](bench/charts/chain-growth.png)

If no prover runs, nothing stops: nodes keep the transactions' own proofs, the chain grows faster, and safety is
unchanged. Provers decide nothing (proof-of-work still picks the chain, and every node checks every proof), so this is
not a finality layer.

**Who proves.** About 52 hours of 18 CPU cores a day with AVX2, about $4 a day rented, for the whole network
(Poseidon2 version). With BLAKE2s proofs, as the PoC has them now, proving a 42-transaction block takes 32.5 s on an
RTX 3090 against 95.7 s on an EPYC 7443 with 23 threads (measured,
[FCMP-PQ.md](FCMP-PQ.md#on-a-gpu)). Start with
funded volunteers; a fee share for the first valid πday of each day can come later, as a consensus change, if they
prove unreliable.

**Still to build:** day proofs in monerod, folding only blocks deep enough not to be reorganised, one fixed verifier
for every πday.

## 3. Blowup 64

The transaction proof was cut from 292 KB to 268 KB by spreading each hash over two rows of the table (full
end-to-end test passing). A bigger blowup cuts it to 218 KB at the same 128 proven bits, for 1.3 s and 162 MB in the
wallet on a laptop instead of 0.37 s and 44 MB (AVX2). Relay falls from 8.2 to 6.7 GB a day. Worth it if phones prove in
a few seconds; not measured yet. Further cuts were tried (WHIR, Merkle caps, path deduplication) and gave nothing; the
floor for hash-based proofs at 128 proven bits looks like 170 to 200 KB.

## 4. Bundles: later, and optional

A bundle is one proof for several mempool transactions (723 KB whatever it covers), relayed instead of their own
proofs. Built in the prover library, not in monerod. In the simulation nodes see a transaction only inside a bundle,
so nothing unchecked is relayed:

![Bundles trade delay for traffic](bench/charts/relay-tradeoff.png)

| | announce then fetch | bundles: 3 servers, 2 min wait |
|---|---|---|
| relay a day per node | 8.2 GB | 1.5 GB |
| a node holds the checked transaction after | ~14 s | ~2.75 min |
| reaches a later block than it would otherwise | - | 70% of transactions |
| needs | nothing | 2 to 3 bundling servers |

Why not now:

- **Delay**: minutes instead of seconds.
- **Few servers**: a bundle fills only as fast as transactions reach its bundler, so ten bundlers make bundles of 2
  to 9 and save little; the large savings need two or three busy servers.
- **Conflicting spends**: two spends of one output sent to two bundlers can hold back a bundle of honest
  transactions; bundlers must swap key images and wait a couple of seconds before proving. Not built.
- **Privacy** of bundle timing: not studied.
- **Overlapping bundles** cannot be merged by this library (EIP-8288, a draft, does it in its circuit).

## What not to do

- **Require bundles**: relay would depend on a few servers.
- **Require proofs in consensus**: block validity would depend on provers.
- **Periods longer than a day**: they save almost nothing on the chain and make nodes hold more.
- **The conjectured FRI bound**: refuted; this design proves 128 bits on every layer.

## What it does not solve

At launch a PQ node relays about 6.7 to 8.2 GB a day, about 200 to 250 GB a month, roughly 6 to 8 times today. Home
and server nodes on unmetered links can carry it; metered, mobile and Tor-only nodes will find it hard. It comes with
hash-based post-quantum proofs, and should be said plainly.

## Measured, simulated, assumed

| | |
|---|---|
| measured | proof sizes and times (laptop, servers); block and day proofs; the full regtest test, 19 of 19 |
| read in code | monerod pushes whole transactions to every peer; Dandelion++ settings; fluffy-block fetching |
| observed on mainnet | 227 of 236 nodes push transactions at the full network rate (observatory, 2026-09-27) |
| simulated | relay traffic, copies a node receives, delays, bundle sizes ([relaysim.py](bench/relaysim.py), [relay-sim.txt](bench/results/relay-sim.txt)) |
| assumed | 5,000 reachable nodes (the census sees about 5,900 a day) and 5,000 unreachable, 12 outgoing connections each, links of 20 Mbit/s |
| not tested | proving on phones; spam and conflicting spends against bundlers; privacy of announcements and bundles; audits |

## Next steps

1. Count real copies per transaction on mainnet (the observatory run under way) and correct the simulation.
2. Measure proving on a phone, which decides blowup 64.
3. Rebase this repository's monerod onto `master`, which has Tx Relay v2, and measure PQ relay on regtest.
4. Build day proofs into monerod.
