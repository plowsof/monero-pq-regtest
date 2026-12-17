#!/usr/bin/env python3
"""The relay recommendation in one figure: each step's traffic, and what each option costs in delay.
Figures from bench/results/relay-sim.txt (simulated) and p3-transfer-tworow.txt (measured proof sizes).
Run: python3 bench/relayrec.py   (writes bench/charts/relay-recommendation.png)
"""
import os

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.ticker import FuncFormatter, NullLocator  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
INK, GRID, TEXT2 = "#262626", "#e6e6e6", "#666666"
TODAY, PUSH, PULL, BUND = "#262626", "#c2410c", "#1a9e77", "#2f6fd6"
TX_DAY, DATA, INV, PEERS = 30347, 1507, 32, 23.0
PULL_B64 = (TX_DAY * (218275 + DATA) + TX_DAY * INV * PEERS) / 1e9  # blowup 64, announce-then-fetch

# (label, GB a day per node, seconds until a node holds the checked transaction, colour, verdict)
OPTIONS = [
    ("Monero today (push)", 1.05, 15, TODAY, ""),
    ("PQ with today's push relay", 187.6, 15, PUSH, "no: 23 copies of each transaction"),
    ("PQ, announce then fetch", 8.19, 14, PULL, "yes, required"),
    ("+ blowup 64", PULL_B64, 14, PULL, "yes, if phones prove in ~15 s"),
    ("+ bundles: 3 servers, 30 s wait", 4.48, 75, BUND, "later, optional"),
    ("+ bundles: 3 servers, 2 min wait", 1.51, 165, BUND, "later, optional"),
    ("+ bundles: 2 servers, 4 min wait", 0.60, 325, BUND, "later, optional"),
]


def gb(v, _=None):
    return f"{v:g} GB"


def main():
    fig, (a1, a2) = plt.subplots(1, 2, figsize=(13.6, 5.8), dpi=150, gridspec_kw={"width_ratios": [1.15, 1]})

    # left: the steps
    ys = list(range(len(OPTIONS)))[::-1]
    for y, (label, v, _, c, verdict) in zip(ys, OPTIONS):
        a1.hlines(y, 0.3, v, color=GRID, lw=1.2, zorder=1)
        a1.plot(v, y, "o", color=c, ms=10, mec="white", mew=2, zorder=3)
        a1.text(v * 1.35, y, f"{v:,.{1 if v < 100 else 0}f} GB", va="center", fontsize=10.5, fontweight="bold",
                color=INK, bbox=dict(fc="white", ec="none", pad=1), zorder=4)
        if verdict:
            a1.text(v * 1.35, y - 0.33, verdict, va="center", fontsize=8.8, color=TEXT2,
                    bbox=dict(fc="white", ec="none", pad=1), zorder=4)
    a1.axvline(1.05, color=TODAY, lw=0.9, ls=(0, (3, 3)), zorder=0)
    a1.set_yticks(ys)
    a1.set_yticklabels([o[0] for o in OPTIONS], fontsize=10.5)
    a1.set_xscale("log")
    a1.set_xlim(0.3, 2500)
    a1.set_ylim(-0.8, len(OPTIONS) - 0.4)
    a1.set_xticks([1, 10, 100])
    a1.xaxis.set_major_formatter(FuncFormatter(gb))
    a1.xaxis.set_minor_locator(NullLocator())
    a1.tick_params(axis="y", length=0)
    a1.tick_params(axis="x", colors=TEXT2, labelsize=9)
    for s in ("top", "right", "left"):
        a1.spines[s].set_visible(False)
    a1.spines["bottom"].set_color(GRID)
    a1.set_title("Relay a day per node, each step", loc="left", fontsize=11.5, fontweight="bold", color=INK)

    # right: what each costs in delay
    for label, v, t, c, _ in OPTIONS[1:]:
        a2.plot(t, v, "o", color=c, ms=10, mec="white", mew=2, zorder=3)
    a2.annotate("today's push relay", (15, 187.6), xytext=(10, 0), textcoords="offset points", va="center",
                fontsize=9.5, color=INK)
    a2.annotate("announce then fetch\n(+ blowup 64 below)", (14, 8.19), xytext=(10, 6), textcoords="offset points",
                va="center", fontsize=9.5, color=INK)
    a2.annotate("bundles: less traffic,\nlonger waits, fewer servers", (75, 4.48), xytext=(-95, -38),
                textcoords="offset points", va="center", fontsize=9.5, color=INK)
    a2.plot([75, 165, 325], [4.48, 1.51, 0.60], color=BUND, lw=1.2, zorder=2)
    a2.axhline(1.05, color=TODAY, lw=0.9, ls=(0, (3, 3)))
    a2.text(12, 1.15, "today", fontsize=9, color=TEXT2, ha="left")
    a2.axvline(120, color=INK, lw=0.9, ls=(0, (4, 3)))
    a2.text(124, 300, "block time", fontsize=9, color=INK)
    a2.set_xscale("log")
    a2.set_yscale("log")
    a2.set_xlim(10, 450)
    a2.set_ylim(0.4, 500)
    a2.set_xticks([15, 30, 60, 120, 300])
    a2.xaxis.set_major_formatter(FuncFormatter(lambda v, _: f"{v / 60:g} min" if v >= 60 else f"{v:.0f} s"))
    a2.set_yticks([1, 10, 100])
    a2.yaxis.set_major_formatter(FuncFormatter(gb))
    for ax in (a2,):
        ax.xaxis.set_minor_locator(NullLocator())
        ax.yaxis.set_minor_locator(NullLocator())
        ax.grid(color=GRID)
        ax.tick_params(colors=TEXT2, labelsize=9)
        for s in ("top", "right"):
            ax.spines[s].set_visible(False)
    a2.set_xlabel("until a node holds the checked transaction (median, from sending)", color=TEXT2, fontsize=9.5)
    a2.set_title("What each option costs in delay", loc="left", fontsize=11.5, fontweight="bold", color=INK)

    fig.text(0.012, 0.975, "Relay: fix how transactions travel first; bundles only if that is not enough",
             fontsize=14, fontweight="bold", va="top")
    fig.text(0.012, 0.925, "Announce-then-fetch removes 96% of PQ relay traffic with no delay and no servers. "
             "Bundles cut the rest further, at minutes of delay and 2-3 bundling servers.",
             fontsize=10.2, color=TEXT2, va="top")
    fig.text(0.012, 0.012, "Simulated: 10,000 nodes, 30,347 transactions a day (bench/relaysim.py, relay-sim.txt); "
             "proof sizes measured (p3-transfer-tworow.txt). Log scales. Upload is about the same as download.",
             fontsize=8.5, color=TEXT2)
    fig.subplots_adjust(left=0.19, right=0.98, top=0.83, bottom=0.12, wspace=0.42)
    fig.savefig(os.path.join(HERE, "charts", "relay-recommendation.png"), facecolor="white")
    plt.close(fig)
    print(f"announce then fetch at blowup 64: {PULL_B64:.2f} GB a day")


def one_transaction():
    """What one PQ transaction costs a node with 24 connections (the simulated average), by relay."""
    tx = 267519 + DATA
    rows = [
        ("push: the whole transaction from ~23 peers", 23 * tx, "#c2410c", "23 x 269 KB"),
        ("announce then fetch: 23 hashes + 1 transaction", 23 * INV + tx, "#1a9e77", "23 x 32 B + 269 KB"),
        ("of which the announcements", 23 * INV, "#9fd9c4", "23 x 32 B"),
    ]
    fig, ax = plt.subplots(figsize=(9.6, 3.2), dpi=150)
    ys = [2, 1, 0]
    for y, (label, v, c, how) in zip(ys, rows):
        ax.barh(y, v / 1e3, height=0.5, color=c, zorder=2)
        ax.text(v / 1e3 + 80, y, f"{v / 1e3:,.{0 if v > 1e4 else 2}f} KB   ({how})", va="center", fontsize=10,
                color=INK)
    ax.set_yticks(ys)
    ax.set_yticklabels([r[0] for r in rows], fontsize=10.5)
    ax.set_xlim(0, 8800)
    ax.set_xlabel("KB a node receives for one transaction", color=TEXT2, fontsize=9.5)
    ax.grid(axis="x", color=GRID)
    ax.set_axisbelow(True)
    for sd in ("top", "right", "left"):
        ax.spines[sd].set_visible(False)
    ax.tick_params(axis="y", length=0)
    ax.tick_params(axis="x", colors=TEXT2, labelsize=9)
    fig.text(0.012, 0.96, "One PQ transaction, one node with 24 connections", fontsize=13, fontweight="bold",
             va="top")
    fig.text(0.012, 0.86, "Announcing first costs 0.7 KB and saves 6 MB. Simulated copy count; sizes measured.",
             fontsize=10, color=TEXT2, va="top")
    fig.tight_layout(rect=(0, 0, 1, 0.8))
    fig.savefig(os.path.join(HERE, "charts", "relay-one-tx.png"), facecolor="white")
    plt.close(fig)


def by_connections():
    """Relay a day against a node's connections: push sends a copy down almost every one, announce-then-fetch one."""
    conns = [8, 12, 24, 50, 100, 200]
    today_tx = 77.06e6 / TX_DAY  # mainnet's average transaction, 2.5 KB
    pq_tx = 267519 + DATA
    lines = [
        ("PQ, push", lambda k: TX_DAY * pq_tx * (k - 1), PUSH, "-"),
        ("PQ, announce then fetch", lambda k: TX_DAY * (pq_tx + INV * (k - 1)), PULL, "-"),
        ("today, push", lambda k: TX_DAY * today_tx * (k - 1), PUSH, (0, (4, 2.5))),
        ("today, announce then fetch", lambda k: TX_DAY * (today_tx + INV * (k - 1)), PULL, (0, (4, 2.5))),
    ]
    fig, ax = plt.subplots(figsize=(9.6, 5.4), dpi=150)
    for label, f, c, ls in lines:
        ys = [f(k) / 1e9 for k in conns]
        ax.plot(conns, ys, color=c, ls=ls, lw=1.8, marker="o", ms=5, mec="white", mew=1.2)
        ax.annotate(f"{label}: {ys[-1]:,.{1 if ys[-1] < 10 else 0}f} GB", (conns[-1], ys[-1]), xytext=(8, 0),
                    textcoords="offset points", va="center", fontsize=10, color=INK)
    ax.axvline(24, color=GRID, lw=6, zorder=0)
    ax.text(25, 0.02, "the simulated\naverage node", fontsize=9, color=TEXT2)
    ax.set_xscale("log")
    ax.set_yscale("log")
    ax.set_xticks(conns)
    ax.xaxis.set_major_formatter(FuncFormatter(lambda v, _: f"{v:.0f}"))
    ax.xaxis.set_minor_locator(NullLocator())
    ax.set_yticks([0.01, 0.1, 1, 10, 100, 1000])
    ax.yaxis.set_major_formatter(FuncFormatter(lambda v, _: f"{v:g} GB"))
    ax.yaxis.set_minor_locator(NullLocator())
    ax.set_xlabel("connections a node keeps (12 outgoing by default, plus incoming)", color=TEXT2)
    ax.grid(color=GRID)
    ax.tick_params(colors=TEXT2)
    for sd in ("top", "right"):
        ax.spines[sd].set_visible(False)
    fig.text(0.012, 0.97, "Relay a day per node: push grows with every connection, announce-then-fetch does not",
             fontsize=13, fontweight="bold", va="top")
    fig.text(0.012, 0.915, "Today's transactions (dashed, mainnet's average 2.5 KB) and PQ ones (solid, 269 KB); "
             "30,347 a day. Computed: push sends a copy\ndown every connection but one, announce-then-fetch one copy "
             "plus 32 bytes a connection.", fontsize=9.5, color=TEXT2, va="top")
    fig.subplots_adjust(left=0.09, right=0.68, top=0.8, bottom=0.12)
    fig.savefig(os.path.join(HERE, "charts", "relay-by-connections.png"), facecolor="white")
    plt.close(fig)


if __name__ == "__main__":
    main()
    one_transaction()
    by_connections()
