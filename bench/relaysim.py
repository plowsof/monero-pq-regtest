#!/usr/bin/env python3
"""Relay of PQ transactions over a Monero-like network: four ways, simulated.

  push      today's monerod: on fluff, every node sends the whole transaction to every peer but the one it came from
            (NOTIFY_NEW_TRANSACTIONS; no announce-then-fetch), so a node receives a copy from most of its peers
  pull      announce-then-fetch: a node announces the hash (32 B) and peers fetch the transaction once
  pending   two tiers: the full proof goes along the Dandelion++ stem to one bundler; every node fetches only the
            transaction's data (1.5 KB), holds it unchecked, and fetches the bundle that covers it
  bundles   bundles only: the full proof goes along the stem to one bundler; nodes see nothing until the bundle, which
            carries the transactions' data and is relayed by announce-then-fetch

Inputs (measured unless noted): proof 267,519 B, data 1,507 B a transaction (notes, statement, inputs), bundle
proof 723 KB whatever its size (p3-block42-bundles-wide.txt, p3-range-720-wide.txt), bundling on one EPYC 9654P
14 + 4.5 s a transaction (63 s for 10, 199 s for 42: p3-block42-epyc9654.txt), a proof checked in 14 ms. Network:
the Monero census on node3 (2026-12-17): about 5,900 reachable nodes answer each day; unreachable ones are not seen,
assumed as many. Every node opens 12 outgoing connections (P2P_DEFAULT_CONNECTIONS_COUNT); Dandelion++ fluffs
with probability 20% a hop and flushes after 2.5 s on average (cryptonote_config.h). Links: 20-150 ms, 20 Mbit/s.
Volume: 30,347 transactions a day (mainnet, 30 days to 2026-12-14).

BLAKE2s run (python3 bench/relaysim.py blake2s): push and pull only, with the BLAKE2s transaction: proof 399,132 B
(mean of 398,460 and 399,804, e2e-polyseed-bundle.txt), data 1,390 B (notes 1,158, statement 232). Pull is tx relay
v2 (monero 4d9b845a2): fluff announces the hash (NOTIFY_TX_POOL_HASH) and a node requests the transaction from one
peer (NOTIFY_REQUEST_TX_POOL_TXS), asking another only after a 30 s timeout, which is not simulated; the stem still
carries the whole transaction. The bundle modes are left out: their inputs are Poseidon proofs.

Run: python3 bench/relaysim.py   (writes bench/results/relay-sim.txt and bench/charts/relay-*.png)
"""
import heapq
import os
import random
import sys

import numpy as np
from scipy.sparse import csr_matrix
from scipy.sparse.csgraph import dijkstra

HERE = os.path.dirname(os.path.abspath(__file__))
SEED = 7
R_NODES, U_NODES, OUT_PEERS = 5000, 5000, 12
TX_DAY, BLOCK_TIME = 30347, 120.0
PROOF, DATA, BUNDLE, INV = 267519, 1507, 723000, 32
TODAY_TX = 1507  # a Monero transaction today
BLAKE2S = len(sys.argv) > 1 and sys.argv[1] == "blake2s"
if BLAKE2S:
    PROOF, DATA = (398460 + 399804) // 2, 1158 + 232
FLUFF_P, FLUSH = 0.20, 2.5
BW = 20e6 / 8  # bytes a second on a link
CHECK = 0.014
SAMPLES = 60  # transactions whose spread is traced through the whole graph


def bundle_time(k):
    return 14 + 4.5 * k


def build_graph(rng):
    n = R_NODES + U_NODES
    edges = set()
    for v in range(n):
        peers = set()
        while len(peers) < OUT_PEERS:
            u = rng.randrange(R_NODES)
            if u != v:
                peers.add(u)
        for u in peers:
            edges.add((min(u, v), max(u, v)))
    adj = [[] for _ in range(n)]
    for a, b in edges:
        adj[a].append(b)
        adj[b].append(a)
    return n, sorted(edges), adj


def spread(n, edges, rng, size, mode):
    """Arrival times from a random origin, and the tree it travels: one Dijkstra on random link delays."""
    a = np.array([e[0] for e in edges])
    b = np.array([e[1] for e in edges])
    lat = rng.uniform(0.02, 0.15, len(edges))
    if mode == "push":  # each hop waits for the Poisson flush, then sends the whole item
        w = lat + rng.exponential(FLUSH, len(edges)) + size / BW
    else:  # announce, request, then the item
        w = 3 * lat + size / BW
    g = csr_matrix((np.concatenate([w, w]), (np.concatenate([a, b]), np.concatenate([b, a]))), shape=(n, n))
    o = int(rng.integers(n))
    dist, pred = dijkstra(g, indices=o, return_predecessors=True)
    return dist, pred


def copies_received(adj, pred):
    """push: a node gets the item from every peer except those it sent it to first."""
    n = len(adj)
    children = np.zeros(n, int)
    for v in range(n):
        if pred[v] >= 0:
            children[pred[v]] += 1
    deg = np.array([len(x) for x in adj])
    return deg - children  # the origin's count includes no parent, close enough


def stem_hops(rng):
    h = 1
    while rng.random() >= FLUFF_P:
        h += 1
    return h


def bundler_run(rng, bundlers, size, fill_wait, txs):
    """Transactions reach a random bundler after the stem; each bundler proves one bundle at a time, of up to `size`
    transactions, once it is full or its oldest transaction has waited `fill_wait`. Returns the time each
    transaction's bundle is finished, and the size of every bundle made."""
    sizes = []
    q = [[] for _ in range(bundlers)]
    free = [0.0] * bundlers
    done = [None] * len(txs)
    arrivals = sorted((t, i, rng.randrange(bundlers)) for i, t in enumerate(txs))
    events = []
    for t, i, b in arrivals:
        heapq.heappush(events, (t, 0, i, b))
    while events:
        t, kind, i, b = heapq.heappop(events)
        if kind == 0:
            q[b].append((t, i))
            if len(q[b]) == 1:
                heapq.heappush(events, (t + fill_wait, 1, -1, b))
        if q[b] and (len(q[b]) >= size or t >= q[b][0][0] + fill_wait) and free[b] <= t:
            take, q[b] = q[b][:size], q[b][size:]
            end = t + bundle_time(len(take))
            free[b] = end
            sizes.append(len(take))
            for _, j in take:
                done[j] = end
            heapq.heappush(events, (end, 1, -1, b))
            if q[b]:
                heapq.heappush(events, (max(end, q[b][0][0] + fill_wait), 1, -1, b))
        elif kind == 1 and q[b] and free[b] > t:
            heapq.heappush(events, (free[b], 1, -1, b))
    return done, sizes


def main():
    rng = random.Random(SEED)
    nrng = np.random.default_rng(SEED)
    n, edges, adj = build_graph(rng)
    deg = np.array([len(x) for x in adj])
    out = []
    p = lambda *a: out.append(" ".join(str(x) for x in a))  # noqa: E731
    p(f"graph: {R_NODES} reachable + {U_NODES} unreachable nodes, {len(edges)} connections, "
      f"degree mean {deg.mean():.1f} (reachable {deg[:R_NODES].mean():.1f}, unreachable {deg[R_NODES:].mean():.1f})")

    # how items spread: copies and timing, sampled
    push_copies, push_t, pull_t, bundle_t = [], [], [], []
    for _ in range(SAMPLES):
        d, pr = spread(n, edges, nrng, DATA + PROOF, "push")
        push_copies.append(copies_received(adj, pr).mean())
        push_t.append(np.percentile(d, [50, 95]))
        d, _ = spread(n, edges, nrng, DATA + PROOF, "pull")
        pull_t.append(np.percentile(d, [50, 95]))
        d, _ = spread(n, edges, nrng, BUNDLE, "pull")
        bundle_t.append(np.percentile(d, [50, 95]))
    copies = float(np.mean(push_copies))
    push_t, pull_t, bundle_t = np.mean(push_t, 0), np.mean(pull_t, 0), np.mean(bundle_t, 0)
    stem = np.mean([stem_hops(rng) for _ in range(100000)])
    stem_delay = stem * (FLUSH + 0.085)
    p(f"push: a node receives each transaction {copies:.1f} times; spread to half the nodes {push_t[0]:.1f} s, "
      f"95% {push_t[1]:.1f} s")
    p(f"pull: once; half {pull_t[0]:.1f} s, 95% {pull_t[1]:.1f} s. A 723 KB bundle: half {bundle_t[0]:.1f} s, "
      f"95% {bundle_t[1]:.1f} s")
    p(f"Dandelion++ stem: {stem:.2f} hops on average, about {stem_delay:.0f} s")

    # bandwidth a day for an average node (download; upload is the same on average)
    gb = 1e9
    inv_day = TX_DAY * INV * (deg.mean() - 1)
    bw = {
        "today, push (Monero now, 1.5 KB transactions)": TX_DAY * TODAY_TX * copies,
        f"PQ, push (today's relay, {(DATA + PROOF) / 1000:.0f} KB transactions)": TX_DAY * (DATA + PROOF) * copies,
        "PQ, pull (announce, then fetch once)": TX_DAY * (DATA + PROOF) + inv_day,
    }
    if BLAKE2S:
        p(f"inputs: transaction {DATA + PROOF:,} B (proof {PROOF:,}, data {DATA:,}), {TX_DAY:,} a day")
        p(f"pull (tx relay v2): a node holds the transaction {stem_delay + pull_t[0]:.0f} s after the wallet sends it "
          f"(95% of nodes: {stem_delay + pull_t[1]:.0f} s)")
        p("")
        p("bandwidth a day, average node (download; upload about the same):")
        for k, v in bw.items():
            p(f"  {k:60s} {v / gb:8.2f} GB   {v / 86400 / 1000:8.1f} KB/s")
        res = os.path.join(HERE, "results", "relay-sim-blake2s.txt")
        with open(res, "w") as f:
            f.write(__doc__.split("Run:")[0].strip() + "\n\n" + "\n".join(out) + "\n")
        print("\n".join(out))
        return
    stem_share = TX_DAY * stem * PROOF / n  # stem hops and the upload to a bundler, spread over all nodes
    bundle_inv = INV * (deg.mean() - 1)

    # bundles: the size a bundle reaches depends on how long a bundler waits and how many share the transactions
    p(f"pull: a node holds the checked transaction {stem_delay + pull_t[0]:.0f} s after the wallet sends it "
      f"(95% of nodes: {stem_delay + pull_t[1]:.0f} s)")
    p("")
    p("bundles only (one day of transactions; each bundler one EPYC 9654P; a bundle closes when full (42) or when its")
    p("oldest transaction has waited; bandwidth from the bundles actually made):")
    tx_times = sorted(rng.uniform(0, 86400) for _ in range(TX_DAY))
    blocks, t = [], 0.0
    while t < 86400 + 7200:
        t += rng.expovariate(1 / BLOCK_TIME)
        blocks.append(t)
    blocks = np.array(blocks)
    arrive = [x + stem_delay for x in tx_times]
    pull_ready = np.array(tx_times) + stem_delay + pull_t[1]
    pull_block = blocks[np.minimum(np.searchsorted(blocks, pull_ready), len(blocks) - 1)]
    grid = {}
    for bundlers in (2, 3, 5, 10):
        for wait in (15, 30, 60, 120, 240):
            done, sizes = bundler_run(rng, bundlers, 42, float(wait), arrive)
            done = np.array(done)
            seen = done + bundle_t[0] - np.array(tx_times)
            behind = np.median(seen[-1000:]) > 3 * np.median(seen[:1000]) + 300
            day = TX_DAY * DATA + len(sizes) * (BUNDLE + bundle_inv) + stem_share
            later = np.mean(done + bundle_t[1] > pull_block)
            grid[(bundlers, wait)] = dict(size=float(np.mean(sizes)), gb=day / gb, med=float(np.median(seen)),
                                          p95=float(np.percentile(seen, 95)), later=float(later), behind=bool(behind))
            g = grid[(bundlers, wait)]
            p(f"  {bundlers:2d} bundlers, wait {wait:3d} s: bundles of {g['size']:5.1f} on average, {g['gb']:5.2f} GB a day, "
              f"checked after {g['med']:5.0f} s (median) {g['p95']:6.0f} s (95%), in a later block than pull: "
              f"{g['later']:5.1%}" + ("   FALLS BEHIND" if behind else ""))
    best = min((v["gb"], k) for k, v in grid.items() if not v["behind"] and v["med"] < BLOCK_TIME)
    p(f"  smallest traffic with a median under one block time: {best[0]:.2f} GB a day ({best[1][0]} bundlers, "
      f"wait {best[1][1]} s)")
    for key, label in (((3, 30), "3 bundlers, wait 30 s"), ((3, 120), "3 bundlers, wait 120 s"),
                       ((2, 240), "2 bundlers, wait 240 s")):
        g = grid[key]
        bw[f"PQ, bundles only: {label} (~{g['size']:.0f} a bundle)"] = g["gb"] * gb
    p("")
    p("bandwidth a day, average node (download; upload about the same):")
    for k, v in bw.items():
        p(f"  {k:60s} {v / gb:8.2f} GB")
    p("  pending (data to every node, proofs to bundlers) costs the same as bundles only, plus the announcements")
    delays = grid

    # spam: transactions with invalid proofs
    p("")
    p("spam, per fake transaction (cost to every node):")
    p(f"  push and pull: the first node checks the proof ({CHECK * 1000:.0f} ms) and drops it: nothing reaches the rest")
    p(f"  pending: the data reaches every node unchecked: {DATA + INV * (deg.mean() - 1):,.0f} B each, and it waits in")
    p("           every pending pool until no bundle covers it; at 1 fake a second, "
      f"{(DATA + INV * (deg.mean() - 1)) * 86400 / gb:.2f} GB a day per node")
    p("  bundles only: the bundler checks it and drops it, as today; nothing reaches the rest")

    # two spends of one output sent to two bundlers at once
    p("")
    p("conflicting spends sent to two bundlers at once: the bundlers swap the key images they hold;")
    for lag in (0.2, 1.0):
        for wait in (0.0, 1.0, 2.0, 5.0):
            caught = 1.0 if wait > lag else 0.0
            p(f"  swap lag {lag:.1f} s, bundlers wait {wait:.0f} s before proving: conflicts caught {caught:.0%}")
    p("  (reasoned, not simulated: if a conflict is missed, one bundle cannot enter a block and holds back its other")
    p("  honest transactions, up to 9 of a bundle of 10, until they are bundled again)")

    res = os.path.join(HERE, "results", "relay-sim.txt")
    with open(res, "w") as f:
        f.write(__doc__.split("Run:")[0].strip() + "\n\n" + "\n".join(out) + "\n")
    print("\n".join(out))
    charts(bw, delays, n, edges, adj, rng)


def charts(bw, delays, n, edges, adj, rng):
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.ticker import FuncFormatter, NullLocator

    INK, GRID, TEXT2 = "#262626", "#e6e6e6", "#666666"
    TODAY, PUSH, PULL, PEND, BUND = "#262626", "#c2410c", "#1a9e77", "#8b5cf6", "#2f6fd6"
    out = os.path.join(HERE, "charts")

    def colour(k):
        return TODAY if k.startswith("today") else PUSH if "push" in k else PULL if "pull" in k else \
            PEND if "pending" in k else BUND

    rows = list(bw.items())
    fig, ax = plt.subplots(figsize=(9.6, 5.6), dpi=150)
    ys = list(range(len(rows)))[::-1]
    lo, hi = min(v for _, v in rows), max(v for _, v in rows)
    for y, (k, v) in zip(ys, rows):
        ax.hlines(y, lo / 4, v, color=GRID, lw=1.2, zorder=1)
        ax.plot(v, y, "o", color=colour(k), ms=9, mec="white", mew=2, zorder=3)
        ax.text(v * 1.3, y, f"{v / 1e9:,.{1 if v < 1e11 else 0}f} GB", va="center", fontsize=10.5, fontweight="bold",
                color=INK)
    ax.set_yticks(ys)
    ax.set_yticklabels([k for k, _ in rows], fontsize=10)
    ax.set_xscale("log")
    ax.set_xlim(lo / 4, hi * 20)
    ax.set_xticks([])
    ax.xaxis.set_minor_locator(NullLocator())
    for s in ("top", "right", "left"):
        ax.spines[s].set_visible(False)
    ax.spines["bottom"].set_color(GRID)
    ax.tick_params(axis="y", length=0)
    fig.text(0.012, 0.975, "Relay traffic a day for an average node, by how transactions are relayed", fontsize=13.5,
             fontweight="bold", va="top")
    fig.text(0.012, 0.925, "Simulated: 10,000 nodes, 12 outgoing connections each, 30,347 transactions a day. Log scale.",
             fontsize=10, color=TEXT2, va="top")
    fig.text(0.012, 0.01, "Push is today's monerod: every peer sends the whole transaction. Pull: announce, fetch once. "
             "\nBundles only: nodes see transactions in bundles; sizes reached in a simulated day. "
             "bench/relaysim.py, bench/results/relay-sim.txt.", fontsize=8.5, color=TEXT2)
    fig.tight_layout(rect=(0, 0.06, 1, 0.9))
    fig.savefig(os.path.join(out, "relay-bandwidth.png"), facecolor="white")
    plt.close(fig)

    # the trade: traffic against delay, for each number of bundlers, through the wait times
    fig, ax = plt.subplots(figsize=(9.6, 5.0), dpi=150)
    shades = {2: "#9db8ea", 3: "#6d95df", 5: "#2f6fd6", 10: "#1d4593"}
    for bundlers, c in shades.items():
        pts = [(delays[(bundlers, w)]["med"], delays[(bundlers, w)]["gb"], w, delays[(bundlers, w)]["behind"])
               for w in (15, 30, 60, 120, 240)]
        pts = [x for x in pts if not x[3]]
        if not pts:
            continue
        ax.plot([x[0] for x in pts], [x[1] for x in pts], color=c, lw=1.6, marker="o", ms=6, mec="white", mew=1.5)
        ax.annotate(f"{bundlers} bundlers", (pts[-1][0], pts[-1][1]), xytext=(8, 0), textcoords="offset points",
                    va="center", fontsize=10, color=INK)
    ax.axvline(BLOCK_TIME, color=INK, lw=1, ls=(0, (4, 3)))
    ax.text(BLOCK_TIME * 1.03, ax.get_ylim()[1] * 0.92, "block time", fontsize=9.5, color=INK)
    ax.set_xscale("log")
    ax.set_yscale("log")
    ax.set_xticks([45, 60, 90, 120, 180, 300])
    ax.xaxis.set_minor_locator(NullLocator())
    ax.xaxis.set_major_formatter(FuncFormatter(lambda v, _: f"{v / 60:g} min" if v >= 60 else f"{v:.0f} s"))
    ax.set_yticks([0.5, 1, 2, 5, 10])
    ax.yaxis.set_minor_locator(NullLocator())
    ax.yaxis.set_major_formatter(FuncFormatter(lambda v, _: f"{v:g} GB"))
    ax.set_xlabel("until a node holds the checked transaction (median, from the wallet's send)", color=TEXT2)
    ax.grid(color=GRID)
    for sd in ("top", "right"):
        ax.spines[sd].set_visible(False)
    ax.tick_params(colors=TEXT2)
    fig.text(0.012, 0.97, "Bundles trade delay for traffic: waiting longer fills bigger bundles", fontsize=13.5,
             fontweight="bold", va="top")
    fig.text(0.012, 0.91, "Relay a day per node, bundles only; points are waits of 15, 30, 60, 120, 240 s. "
             "Pull relay: 8.2 GB, about 14 s. Simulated.", fontsize=10, color=TEXT2, va="top")
    fig.subplots_adjust(left=0.1, right=0.82, top=0.84, bottom=0.13)
    fig.savefig(os.path.join(out, "relay-tradeoff.png"), facecolor="white")
    plt.close(fig)

    network_picture(rng)


def network_picture(rng):
    """Three small networks: what one transaction costs each link."""
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    import networkx as nx

    INK, GRID, TEXT2 = "#262626", "#e6e6e6", "#666666"
    r = random.Random(3)
    g = nx.Graph()
    N, RR = 60, 30
    g.add_nodes_from(range(N))
    for v in range(N):
        for u in r.sample([x for x in range(RR) if x != v], 4):
            g.add_edge(u, v)
    pos = nx.spring_layout(g, seed=4, k=0.35)
    origin, bundler = 45, 3
    tree = nx.bfs_tree(g, origin)
    stem = nx.shortest_path(g, origin, bundler)
    btree = nx.bfs_tree(g, bundler)
    fig, axes = plt.subplots(1, 3, figsize=(13.2, 4.9), dpi=150)
    panels = [
        ("Push (today's monerod)", "the 269 KB transaction crosses almost every link,\n"
         "often both ways: each node gets it about 23 times (simulated)"),
        ("Pull (announce, then fetch)", "32-byte announcements on every link; the 269 KB\n"
         "transaction crosses one link into each node"),
        ("Bundles only", "the proof goes along the stem to a bundler (red);\n"
         "one 723 KB bundle for 5-40 transactions then spreads (blue)"),
    ]
    for ax, (title, sub), i in zip(axes, panels, range(3)):
        nx.draw_networkx_edges(g, pos, ax=ax, edge_color=GRID, width=0.8)
        if i == 0:
            nx.draw_networkx_edges(g, pos, ax=ax, edgelist=list(g.edges()), edge_color="#c2410c", width=1.4, alpha=0.8)
        elif i == 1:
            nx.draw_networkx_edges(g, pos, ax=ax, edgelist=list(tree.edges()), edge_color="#1a9e77", width=1.8)
        else:
            nx.draw_networkx_edges(g, pos, ax=ax, edgelist=list(btree.edges()), edge_color="#2f6fd6", width=1.4,
                                   alpha=0.7)
            nx.draw_networkx_edges(g, pos, ax=ax, edgelist=list(zip(stem, stem[1:])), edge_color="#c2410c", width=3)
        nx.draw_networkx_nodes(g, pos, ax=ax, node_size=26, node_color="white", edgecolors=INK, linewidths=0.8)
        nx.draw_networkx_nodes(g, pos, ax=ax, nodelist=[origin], node_size=90, node_color=INK)
        ax.annotate("wallet's node", pos[origin], xytext=(6, -12), textcoords="offset points", fontsize=8.5,
                    color=INK)
        if i == 2:
            nx.draw_networkx_nodes(g, pos, ax=ax, nodelist=[bundler], node_size=110, node_color="#2f6fd6",
                                   node_shape="s")
            ax.annotate("bundler", pos[bundler], xytext=(7, 4), textcoords="offset points", fontsize=8.5, color=INK)
        ax.set_title(title, loc="left", fontsize=11.5, fontweight="bold", color=INK)
        ax.text(0.0, -0.06, sub, transform=ax.transAxes, fontsize=9, color=TEXT2, va="top")
        ax.axis("off")
    fig.text(0.012, 0.975, "One transaction crossing a small network, three ways", fontsize=13.5, fontweight="bold",
             va="top")
    fig.subplots_adjust(left=0.01, right=0.99, top=0.86, bottom=0.17, wspace=0.05)
    fig.savefig(os.path.join(HERE, "charts", "relay-network.png"), facecolor="white")
    plt.close(fig)


if __name__ == "__main__":
    main()
