# Announce, then fetch: transaction relay in monerod

Monero already has this. Boog900 proposed it in May 2024 ([monero#9334](https://github.com/monero-project/monero/issues/9334)),
0xFFFC0000 built it as "Tx Relay v2" ([monero#9933](https://github.com/monero-project/monero/pull/9933)), and it was
merged to monerod's `master` on 2026-12-10. It is in no release yet: v0.18.5.5 (2026-12-07) still pushes whole
transactions, and `master` is the line the next major release comes from.

This page maps what was built, compares it with Bitcoin's model, shows what it saves, and lists what post-quantum
transactions (269 KB each, [RECOMMENDATION.md](../RECOMMENDATION.md)) still need. This repository's monerod is a v0.18
base, without Tx Relay v2. Code and pull requests read on 2026-12-17.

## The benefit, today and with PQ

Before Tx Relay v2, monerod pushes every fluffed transaction to every peer except the one it came from, without
asking whether the peer has it, so a node receives most transactions once per connection. With it, once per node:

![Relay a day per node against connections, push and announce-then-fetch, today and PQ](../bench/charts/relay-by-connections.png)

| relay a day per node, 30,347 transactions | push (v0.18) | announce, then fetch (Tx Relay v2) | saving |
|---|---|---|---|
| today's transactions, 24 connections | 1.75 GB | 0.10 GB | 17x |
| today's transactions, 100 connections | 7.6 GB | 0.17 GB | 44x |
| PQ transactions, 24 connections | 188 GB | 8.2 GB | 23x |
| PQ transactions, 100 connections | 810 GB | 8.3 GB | 98x |

Computed from mainnet's average transaction (2.5 KB, 30 days to 2026-12-14) and the PQ transaction measured here
(269 KB): push sends a copy down every connection but one; announce-then-fetch sends one copy plus a 32-byte hash per
connection. The simulation ([relaysim.py](../bench/relaysim.py)) gives 23 copies for an average node; the P2P
observatory saw 227 of 236 mainnet nodes push transactions at the full network rate (2026-09-27, before the merge).
Boog900's proposal estimated the same from the other side: with 12 outgoing connections per node, about 11 of every 12
broadcasts are redundant, about 90%, using the method of the Erlay paper.

![One PQ transaction, one node with 24 connections](../bench/charts/relay-one-tx.png)

## How it came about

| when | what | link |
|---|---|---|
| 2024-05-20 | Boog900 proposes announcing hashes in the fluff phase, with two new messages; stem phase unchanged | [monero#9334](https://github.com/monero-project/monero/issues/9334) |
| 2024-05 | discussion: an extra round trip (SChernykh: small against the 5 s fluff timer); whether requests let a spy trace a transaction (vtnerd, jeffro256; Boog900: fluffy blocks and stem re-sends already allow such probes, and a fluffed transaction is public) | same issue, 35 comments |
| 2025-05-22 | 0xFFFC0000 opens the implementation, thanking j-berman and Boog900 | [monero#9933](https://github.com/monero-project/monero/pull/9933) |
| 2026-11-13 | Tor and I2P transactions relayed inbound-only and delayed | [monero#11743](https://github.com/monero-project/monero/pull/11743) |
| 2026-12-10 | Tx Relay v2 merged to `master` | [monero#9933](https://github.com/monero-project/monero/pull/9933) |
| open | oversized transactions over Tor and I2P: split large batches, refuse a single transaction above the noise limit with an error to the wallet | [monero#11887](https://github.com/monero-project/monero/pull/11887) |

## What Tx Relay v2 does

```mermaid
sequenceDiagram
    participant S as stem (Dandelion++)
    participant A as Node A (fluffs)
    participant B as Node B
    participant C as Node C
    S->>A: whole transaction (stem phase, unchanged)
    Note over A: fluffs: adds it to its pool
    A->>B: NOTIFY_TX_POOL_HASH [hash]
    A->>C: NOTIFY_TX_POOL_HASH [hash]
    B->>A: NOTIFY_REQUEST_TX_POOL_TXS [nonce, hash]
    A->>B: NOTIFY_NEW_TRANSACTIONS (nonce, padded)
    Note over B: checks it, adds it to its pool, announces it on
    B->>C: NOTIFY_TX_POOL_HASH [hash]
    Note over C: already asked A: B queued as a second source
    C->>A: NOTIFY_REQUEST_TX_POOL_TXS [nonce, hash]
    A--xC: no answer in 30 s: a miss for A
    C->>B: NOTIFY_REQUEST_TX_POOL_TXS [nonce, hash]
    B->>C: NOTIFY_NEW_TRANSACTIONS (nonce, padded)
```

| piece | what it does | where |
|---|---|---|
| `NOTIFY_TX_POOL_HASH` | announces new pool transactions: a list of 32-byte hashes, nothing else | `cryptonote_protocol_defs.h` |
| `NOTIFY_REQUEST_TX_POOL_TXS` | asks for announced transactions the node lacks, with a per-peer nonce | same |
| reply | `NOTIFY_NEW_TRANSACTIONS` carrying the nonce, padded as before; sent even if none of the transactions are still in the pool | PR description |
| pool complement | the hash list exchanged after sync is now answered with hashes too | PR description |
| `P2P_SUPPORT_FLAG_TX_RELAY_V2` | `0x02`, advertised in the handshake beside fluffy blocks (`0x01`); peers without it are pushed to as before | `cryptonote_config.h` |
| `request_manager` | asks one peer at a time for each transaction, queues the other announcers | `request_manager.h`, `.cpp` |
| in-flight limit | per peer, one response's worth: the largest `NOTIFY_NEW_TRANSACTIONS` divided by the largest transaction (`CRYPTONOTE_MAX_TX_SIZE`, 1,000,000 bytes) | `max_n_txs_per_packet()`, `cryptonote_protocol_handler.inl` |
| queue limit | per peer, one full hash announcement | PR description |
| deadline | every 5 s, requests unanswered for 30 s (`P2P_DEFAULT_REQUEST_TIMEOUT`) count as misses and go to the next announcer; queued requests give up after an hour (`P2P_QUEUED_REQUEST_TIMEOUT`) | `cryptonote_config.h`, PR description |
| dropping peers | a peer is disconnected once more than 70% of its requests miss, after at least 5 | PR description |
| clean-up | requests cleared when the transaction enters the pool or a block, or the peer disconnects | PR description |
| tests | `tests/unit_tests/request_manager.cpp`; `levin` and `node_server` unit tests updated | PR files |

The Dandelion++ stem phase is unchanged: a stem transaction still goes whole to one peer.

## Compared with Bitcoin

Bitcoin has relayed transactions this way since 2009 and has hardened it since. Tx Relay v2 follows the same model;
the differences are in the details:

| | Bitcoin Core (`master`) | monerod Tx Relay v2 |
|---|---|---|
| announce | `inv` ([P2P reference](https://developer.bitcoin.org/reference/p2p_networking.html)) | `NOTIFY_TX_POOL_HASH` |
| request | `getdata` | `NOTIFY_REQUEST_TX_POOL_TXS`, with a nonce |
| not found | `notfound`: "so it doesn't have to wait around forever" (`net_processing.cpp`) | the reply is always sent, possibly empty |
| when announcements leave | Poisson timer: 5 s average to inbound peers, 2 s to outbound (`INBOUND_/OUTBOUND_INVENTORY_BROADCAST_INTERVAL`) | the existing fluff timer: 5 s inbound, 2.5 s outbound (`CRYPTONOTE_DANDELIONPP_FLUSH_AVERAGE`) |
| one request at a time | "No transaction is requested as long as another request for the same txhash is outstanding" ([`txrequest.h`](https://github.com/bitcoin/bitcoin/blob/master/src/txrequest.h)) | the same |
| who is asked first | outbound (preferred) peers; inbound ones after `NONPREF_PEER_TX_DELAY` = 2 s ([`txdownloadman.h`](https://github.com/bitcoin/bitcoin/blob/master/src/node/txdownloadman.h)) | the first announcer whose connection is ready, at once; `request_manager.cpp` does not tell inbound from outbound peers |
| deadline | `GETDATA_TX_INTERVAL` = 60 s | 30 s |
| overloaded peer | past `MAX_PEER_TX_REQUEST_IN_FLIGHT` = 100, delayed by `OVERLOADED_PEER_TX_DELAY` = 2 s | in flight capped at one response's worth |
| announcements tracked per peer | `MAX_PEER_TX_ANNOUNCEMENTS` = 5,000 | one full announcement queued |
| a peer that does not deliver | not asked again for that transaction | dropped after more than 70% misses |
| known filter | rolling Bloom filter of 50,000 hashes per peer, "to avoid announcing the same (w)txid to a peer that already has the transaction" | announces to peers other than the one it came from, as before |
| request tracker origin | [PR #19988](https://github.com/bitcoin/bitcoin/pull/19988), sipa, merged October 2020 | [monero#9933](https://github.com/monero-project/monero/pull/9933), merged December 2026 |
| further steps | witness-hash announcements ([BIP 339](https://github.com/bitcoin/bips/blob/master/bip-0339.mediawiki)); Erlay set reconciliation ([BIP 330](https://github.com/bitcoin/bips/blob/master/bip-0330.mediawiki), draft) | Erlay mentioned as possible later in monero#9334 |

The difference worth a look is **who is asked first**. Bitcoin delays inbound peers so an attacker with many incoming
connections cannot be first every time, and so choose which copy a node fetches, and when. In Tx Relay v2 the
handler queues missing hashes and requests them from the announcing peer straight away (`handle_notify_tx_pool_hash`,
`cryptonote_protocol_handler.inl`), whatever the direction of the connection.

Other chains: Ethereum announces by hash since eth/65 ([EIP-2464](https://eips.ethereum.org/EIPS/eip-2464)) and adds
each transaction's type and size since eth/68 ([EIP-5793](https://eips.ethereum.org/EIPS/eip-5793)); Zcash relays the
Bitcoin way ([ZIP 204](https://zips.z.cash/zip-0204), draft); Cardano's transaction submission is pull-based
([network specification](https://ouroboros-network.cardano.intersectmbo.org/pdfs/network-spec/network-spec.pdf), 3.9).

## What PQ transactions still need

Tx Relay v2 does the work the recommendation depends on. For 269 KB transactions:

| | status | for PQ |
|---|---|---|
| hashes only in announcements | as built | fine. Ethereum's eth/68 adds sizes so a node can schedule large downloads and refuse impossible ones; worth weighing once transactions differ in size by 100 times |
| 1 MB largest transaction | `CRYPTONOTE_MAX_TX_SIZE` | a 269 KB transaction fits |
| 30 s deadline | as built | ample: 269 KB takes about 0.1 s at 20 Mbit/s |
| who is asked first | first announcer, inbound or outbound | consider Bitcoin's 2 s delay for inbound peers |
| Tor and I2P | noise messages of 3 KiB, at most 20 fragments (about 60 KiB) | a 269 KB transaction does not fit. [monero#11887](https://github.com/monero-project/monero/pull/11887) refuses such a transaction with an error to the wallet and says the limit should be revisited for FCMP++; PQ needs that revisit too |
| this repository | v0.18 base, pushes whole transactions | rebase onto `master` to get Tx Relay v2, then measure PQ relay on regtest |

## Plan for this repository

1. Rebase the PQ monerod onto `master`, which brings Tx Relay v2, FCMP++ and the Tor/I2P changes.
2. On a regtest network of a dozen nodes, measure bytes per transaction per node with PQ transactions, against
   [relaysim.py](../bench/relaysim.py).
3. Measure the same on mainnet once Tx Relay v2 is released, with the P2P observatory.
4. Write up what PQ adds (sizes in announcements, inbound delay, the Tor/I2P limit) as notes; where to raise them is
   a separate decision.
