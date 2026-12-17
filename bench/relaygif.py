#!/usr/bin/env python3
"""An animation of bench/relaysim.py: one PQ transaction crossing a small network three ways, then what was learned,
each figure marked measured, simulated or assumed. Figures are from bench/results/relay-sim.txt and the files it
names. Run: python3 bench/relaygif.py   (writes bench/charts/relay.gif)
"""
import os
import random

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import networkx as nx  # noqa: E402
from PIL import Image  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
INK, GRID, TEXT2 = "#262626", "#e6e6e6", "#666666"
PUSH, PULL, BUND, STEM = "#c2410c", "#1a9e77", "#2f6fd6", "#c2410c"
TX_KB, BUNDLE_KB = 269, 723

r = random.Random(3)
g = nx.Graph()
N, RR = 60, 30
g.add_nodes_from(range(N))
for v in range(N):
    for u in r.sample([x for x in range(RR) if x != v], 4):
        g.add_edge(u, v)
pos = nx.spring_layout(g, seed=4, k=0.35)
ORIGIN, BUNDLER = 45, 3
level = nx.single_source_shortest_path_length(g, ORIGIN)
tree = nx.bfs_tree(g, ORIGIN)
stem = nx.shortest_path(g, ORIGIN, BUNDLER)
blevel = nx.single_source_shortest_path_length(g, BUNDLER)
btree = nx.bfs_tree(g, BUNDLER)
LMAX, BMAX = max(level.values()), max(blevel.values())
deg_mean = sum(d for _, d in g.degree()) / N

# timeline in steps: push and pull spread one level a step; bundles: the stem, proving, then the bundle spreads
S_STEM = len(stem) - 1
S_PROVE = 6
T_END = S_STEM + S_PROVE + BMAX + 1


def frame(t):
    fig, axes = plt.subplots(1, 3, figsize=(12.8, 5.6), dpi=80)
    titles = ["Push: today's monerod", "Pull: announce, then fetch", "Bundles only"]
    for i, ax in enumerate(axes):
        nx.draw_networkx_edges(g, pos, ax=ax, edge_color=GRID, width=0.7)
        got = set()
        kb = 0.0
        if i == 0:
            got = {v for v, lv in level.items() if lv <= t}
            # every node that has it sends it to every peer but its parent
            sent = [(u, v) for u in got for v in g[u] if not (tree.has_edge(v, u))]
            nx.draw_networkx_edges(g, pos, ax=ax, edgelist=sent, edge_color=PUSH, width=1.2, alpha=0.75)
            kb = len(sent) * TX_KB / N
            note = f"each node receives it from most of its peers\nreceived so far, per node: {kb:,.0f} KB"
        elif i == 1:
            got = {v for v, lv in level.items() if lv <= t}
            nx.draw_networkx_edges(g, pos, ax=ax, edgelist=[e for e in tree.edges() if e[1] in got],
                                   edge_color=PULL, width=1.8)
            kb = (len(got) - 1) * TX_KB / N
            note = f"announcements everywhere, one fetch per node\nreceived so far, per node: {kb:,.0f} KB"
        else:
            hops = min(t, S_STEM)
            nx.draw_networkx_edges(g, pos, ax=ax, edgelist=list(zip(stem[:hops], stem[1:hops + 1])),
                                   edge_color=STEM, width=3)
            got = set(stem[:hops + 1])
            bt = t - S_STEM - S_PROVE
            if bt >= 0:
                have = {v for v, lv in blevel.items() if lv <= bt}
                nx.draw_networkx_edges(g, pos, ax=ax, edgelist=[e for e in btree.edges() if e[1] in have],
                                       edge_color=BUND, width=1.5, alpha=0.8)
                got |= have
                share = BUNDLE_KB / 15 + 1.5
                kb = (len(have) - 1) * share / N + hops * TX_KB / N
                note = f"one 723 KB bundle covers ~15 transactions\nreceived so far, per node: {kb:,.0f} KB (its share)"
            elif t > S_STEM:
                note = f"the bundler proves the bundle ({t - S_STEM}/{S_PROVE})\nmeasured: 63 s for 10 on an EPYC 9654P"
            else:
                note = "the full proof travels the Dandelion++ stem\nto a bundler; the rest of the network waits"
            nx.draw_networkx_nodes(g, pos, ax=ax, nodelist=[BUNDLER], node_size=120, node_color=BUND, node_shape="s")
        nx.draw_networkx_nodes(g, pos, ax=ax, node_size=26, node_color="white", edgecolors=INK, linewidths=0.8)
        nx.draw_networkx_nodes(g, pos, ax=ax, nodelist=[v for v in got if v not in (ORIGIN, BUNDLER)], node_size=34,
                               node_color=[PUSH, PULL, BUND][i])
        nx.draw_networkx_nodes(g, pos, ax=ax, nodelist=[ORIGIN], node_size=90, node_color=INK)
        if i == 2:
            nx.draw_networkx_nodes(g, pos, ax=ax, nodelist=[BUNDLER], node_size=120, node_color=BUND, node_shape="s")
        ax.set_title(titles[i], loc="left", fontsize=12.5, fontweight="bold", color=INK)
        ax.text(0.0, -0.04, note, transform=ax.transAxes, fontsize=10, color=TEXT2, va="top")
        ax.axis("off")
    fig.text(0.012, 0.97, "One post-quantum transaction (269 KB) crossing a small network", fontsize=15,
             fontweight="bold", va="top")
    fig.text(0.012, 0.915, "Black: the wallet's node. Square: a bundler. Illustration, 60 nodes; the figures at the end "
             "come from a 10,000-node simulation.", fontsize=10.5, color=TEXT2, va="top")
    fig.subplots_adjust(left=0.01, right=0.99, top=0.83, bottom=0.2, wspace=0.05)
    return fig


def summary():
    fig = plt.figure(figsize=(12.8, 5.6), dpi=80)
    fig.text(0.03, 0.93, "What we learned", fontsize=17, fontweight="bold", va="top", color=INK)
    rows = [
        ("MEASURED", "#1a9e77", "a PQ transaction is 269 KB (proof 268 KB); made in 1.4 s on a laptop, checked in 14 ms"),
        ("MEASURED", "#1a9e77", "a bundle proof is 723 KB however many it covers; 63 s for 10 on one EPYC server"),
        ("READ IN CODE", "#1a9e77", "monerod today pushes whole transactions to every peer (no announce-then-fetch)"),
        ("OBSERVED", "#1a9e77", "mainnet, 27 Sep: 227 of 236 nodes pushed transactions at the full network rate"),
        ("SIMULATED", "#2f6fd6", "with today's push relay, each node gets each transaction ~23 times: 188 GB a day"),
        ("SIMULATED", "#2f6fd6", "announce, then fetch once: 8.2 GB a day per node (Monero today: about 1 GB)"),
        ("SIMULATED", "#2f6fd6", "bundles: 1.5 GB a day with 3 bundlers waiting 2 min; checked ~3 min after sending"),
        ("SIMULATED", "#2f6fd6", "more bundlers means smaller bundles and more traffic: fewer, busier bundlers save more"),
        ("ASSUMED", "#c2410c", "5,000 reachable nodes (census: ~5,900 answer daily) + 5,000 unreachable, 12 peers each"),
        ("ASSUMED", "#c2410c", "links of 20 Mbit/s, 20-150 ms; transactions sent at random over the day"),
        ("NOT TESTED", "#666666", "spam and conflicting spends against bundlers, privacy of bundle timing, real code"),
    ]
    for j, (tag, c, text) in enumerate(rows):
        y = 0.82 - j * 0.07
        fig.text(0.03, y, tag, fontsize=11, fontweight="bold", color=c, va="center")
        fig.text(0.17, y, text, fontsize=12, color=INK, va="center")
    fig.text(0.03, 0.03, "bench/relaysim.py, bench/results/relay-sim.txt", fontsize=9.5, color=TEXT2)
    return fig


def to_image(fig):
    fig.canvas.draw()
    im = Image.frombuffer("RGBA", fig.canvas.get_width_height(), fig.canvas.buffer_rgba()).convert("RGB")
    plt.close(fig)
    return im


def main():
    frames, durations = [], []
    for t in range(T_END + 1):
        frames.append(to_image(frame(t)))
        durations.append(2200 if t in (0, S_STEM, T_END) else 700)
    frames.append(to_image(summary()))
    durations.append(9000)
    pal = [f.quantize(colors=128, method=Image.Quantize.MAXCOVERAGE) for f in frames]
    path = os.path.join(HERE, "charts", "relay.gif")
    pal[0].save(path, save_all=True, append_images=pal[1:], duration=durations, loop=0, optimize=True)
    print(path, os.path.getsize(path), "bytes,", len(frames), "frames")


if __name__ == "__main__":
    main()
