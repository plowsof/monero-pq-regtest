#!/usr/bin/env python3
"""Charts for BENCHMARKS.md: Monero today against the two post-quantum designs, each at its best.

  Monero today                      CLSAG ring signatures + Bulletproofs+, not post-quantum
  PQ, proof in every transaction    a zero-knowledge STARK (pq-zk/p3-transfer) in each transaction, kept on chain
  PQ, one proof per block           the same per-transaction proofs, folded into one block proof (pq-zk/p3-block)

Every number comes from a file in bench/results/ or from Monero mainnet; each constant names its source.
Run: python3 bench/charts.py   (writes bench/charts/*.png)
"""
import os

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.ticker import FuncFormatter, NullLocator  # noqa: E402

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "charts")
TODAY, EVERY, BLOCK, RANGE = "#262626", "#1a9e77", "#2f6fd6", "#c2410c"
N_TODAY, N_EVERY, N_BLOCK = "Monero today", "PQ, proof in every transaction", "PQ, one proof per block"
N_RANGE = "PQ, one proof per day"
N_PQ = "PQ (both designs)"
INK, GRID, TEXT2 = "#262626", "#e6e6e6", "#666666"

# Mainnet, 30 days to 2026-12-14: 30,347 transactions and 77.06 MB a day; a full node holds 299.2 GB.
TX_DAY, DAY_TODAY, NODE_NOW = 30347, 77.06e6, 299.2e9
BLOCKS_DAY = 720
# A 1 in -> 2 out transaction. Today: 1,507 bytes (regtest), check 13 ms, make 60 ms, 12 MB (pq-bench, laptop).
TODAY_TX, TODAY_CHECK, TODAY_MAKE, TODAY_RAM = 1507, 0.013, 0.060, 12e6
# Dedicated STARK in the canonical shape (p3-transfer-canonical.txt, laptop, 1 thread, 1 in -> 2 out): 185,246 B proof,
# 0.958 s, 11.2 ms, 21 MB; plus two ML-KEM-768 notes (2 x 1,176 B) and the statement kept with the outputs (232 B).
PQ_PROOF, PQ_MAKE, PQ_CHECK, PQ_RAM = 185246, 0.958, 0.0112, 21e6
NOTES, STATEMENT = 2352, 232
EVERY_TX = PQ_PROOF + NOTES
# Block proof at 128 bits (p3-block-128.txt): 347,186 bytes for 42 transfers; checked in 24.7 ms.
BLOCK_PROOF, BLOCK_CHECK = 347186, 0.0247
BLOCK_TX = BLOCK_PROOF / (TX_DAY / BLOCKS_DAY) + NOTES + STATEMENT
# Scanning (scan.txt, laptop, 1 thread): today 135 us for a 2-output transaction that is not ours; PQ 17.1 us an
# output (ML-KEM-768 decapsulation + MAC), so 34 us for 2 outputs.
TODAY_SCAN, PQ_SCAN = 135.3e-6, 2 * 17.1e-6
# Block producer, 42 transfers (p3-block-128.txt, 36-core Xeon E5-2697 v4): 106 s with pairs in parallel; folding as
# they arrive: 199.6 s spread before the last transfer, 19.9 s after it.
FOLD_PARALLEL, FOLD_TAIL, FOLD_BEFORE = 106.2, 19.9, 199.6
BLOCK_TIME = 120.0
NET = 100e6 / 8  # 100 Mbit/s, bytes a second


def per_year(tx_bytes, block_bytes=0):
    return (TX_DAY * tx_bytes + BLOCKS_DAY * block_bytes) * 365


YEAR_TODAY = DAY_TODAY * 365
YEAR_EVERY = per_year(EVERY_TX)
YEAR_BLOCK = per_year(NOTES + STATEMENT, BLOCK_PROOF)
# One range proof a day replacing the day's block proofs (p3-range.txt: 340,370 bytes for 16 blocks, size flat).
RANGE_PROOF = 340370
YEAR_RANGE = per_year(NOTES + STATEMENT) + 365 * RANGE_PROOF
RANGE_TX = YEAR_RANGE / (TX_DAY * 365)
YEAR_80K = per_year(80e3)  # what-if: a whole transaction of 80 KB, proof in every transaction
RANGE_CHECK = 0.0180  # p3-range-720.txt, server, a full day


def human_bytes(b):
    for unit, size in (("TB", 1e12), ("GB", 1e9), ("MB", 1e6), ("KB", 1e3)):
        if b >= size:
            return f"{b / size:,.{0 if b / size >= 100 else 1}f} {unit}"
    return f"{b:,.0f} B"


def human_seconds(s):
    if s < 1e-3:
        return f"{s * 1e6:,.0f} us"
    if s < 1:
        return f"{s * 1000:,.{0 if s >= 0.01 else 1}f} ms"
    if s < 600:
        return f"{s:,.{0 if s >= 10 else 1}f} s"
    if s < 3 * 3600:
        return f"{s / 60:,.0f} min"
    return f"{s / 3600:,.0f} h"


def style(ax):
    ax.tick_params(axis="x", colors=TEXT2, labelsize=9)
    ax.tick_params(axis="y", length=0)
    ax.grid(axis="x", color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    for side in ("top", "right", "left"):
        ax.spines[side].set_visible(False)
    ax.spines["bottom"].set_color(GRID)


def panels(name, title, subtitle, blocks, note):
    """Small multiples: blocks = [(panel title, [(label, value, colour)], fmt)], one log-scale dot plot each."""
    heights = [len(rows) + 1.3 for _, rows, _ in blocks]
    fig, axes = plt.subplots(len(blocks), 1, figsize=(9.6, 0.5 * sum(heights) + 1.6), dpi=150,
                             gridspec_kw={"height_ratios": heights})
    axes = axes if len(blocks) > 1 else [axes]
    for ax, (ptitle, rows, fmt) in zip(axes, blocks):
        ys = list(range(len(rows)))[::-1]
        lo, hi = min(v for _, v, _ in rows), max(v for _, v, _ in rows)
        for y, (label, value, colour) in zip(ys, rows):
            ax.hlines(y, lo / 4, value, color=GRID, linewidth=1.2, zorder=1)
            ax.plot(value, y, "o", color=colour, markersize=9, zorder=3,
                    markeredgecolor="white", markeredgewidth=2)
            ax.text(value * 1.3, y, fmt(value), va="center", fontsize=10.5, fontweight="bold", color=INK)
        ax.set_yticks(ys)
        ax.set_yticklabels([r[0] for r in rows], fontsize=10.5)
        ax.set_ylim(-0.6, len(rows) - 0.4)
        ax.set_xscale("log")
        ax.set_xlim(lo / 4, hi * 14)
        ax.xaxis.set_major_formatter(FuncFormatter(lambda v, _: ""))
        ax.xaxis.set_minor_locator(NullLocator())
        ax.set_xticks([])
        ax.set_title(ptitle, loc="left", fontsize=11, fontweight="bold", color=INK, pad=6)
        style(ax)
        ax.grid(False)
    fig.text(0.012, 0.985, title, fontsize=13.5, fontweight="bold", va="top")
    fig.text(0.012, 0.985 - 0.36 / fig.get_figheight(), subtitle, fontsize=10, color=TEXT2, va="top")
    fig.text(0.012, 0.01, note, fontsize=8.5, color=TEXT2, va="bottom")
    fig.tight_layout(rect=(0, 0.045, 1, 1 - 0.75 / fig.get_figheight()), h_pad=1.2)
    fig.savefig(os.path.join(OUT, name), facecolor="white")
    plt.close(fig)


def chain_growth():
    years = [y / 4 for y in range(0, 21)]
    lines = [(N_EVERY, YEAR_EVERY, EVERY, "-", 0),
             ("PQ, every tx, if a tx were 80 KB", YEAR_80K, EVERY, (0, (1, 2)), 0),
             (N_BLOCK, YEAR_BLOCK, BLOCK, "-", 0),
             (N_RANGE, YEAR_RANGE, RANGE, (0, (4, 2.5)), 9),
             (N_TODAY, YEAR_TODAY, TODAY, "-", -9)]
    fig, ax = plt.subplots(figsize=(9.6, 5.2), dpi=150)
    for name, gy, colour, ls, dy in lines:
        sizes = [NODE_NOW + gy * y for y in years]
        ax.plot(years, sizes, color=colour, lw=1.1, ls=ls, zorder=3 if ls != "-" else 2)
        ax.annotate(f"{name}: {human_bytes(sizes[-1])}", (years[-1], sizes[-1]), xytext=(8, dy),
                    textcoords="offset points", va="center", fontsize=10.5, color=INK)
    ax.annotate("the dashed line lies on today's: 3 GB apart after 5 years", (4.2, NODE_NOW + YEAR_TODAY * 4.2),
                xytext=(3.55, 272e9), fontsize=9, color=TEXT2, ha="center",
                arrowprops=dict(arrowstyle="-", color=TEXT2, lw=0.8))
    ax.set_yscale("log")
    ax.set_ylim(250e9, 12e12)
    ax.set_yticks([300e9, 1e12, 3e12, 10e12])
    ax.yaxis.set_major_formatter(FuncFormatter(lambda v, _: human_bytes(v)))
    ax.yaxis.set_minor_locator(NullLocator())
    ax.set_xlim(0, 5)
    ax.set_xticks(range(6))
    ax.set_xticklabels(["now", "1 year", "2", "3", "4", "5 years"])
    ax.tick_params(colors=TEXT2, labelsize=10)
    ax.grid(axis="y", color=GRID, linewidth=0.8)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color(GRID)
    fig.text(0.012, 0.97, "Full node size, if today's transactions were post-quantum", fontsize=13.5,
             fontweight="bold", va="top")
    fig.text(0.012, 0.905, "Log scale. Today's volume held flat (it grew 24% last year). One proof per day: blocks still proven and\nchecked as they arrive, one proof a day kept. A proof in every tx folded daily gives the same line.", fontsize=10,
             color=TEXT2, va="top")
    fig.text(0.012, 0.008, "Mainnet, 30 days to 2026-12-14: 30,347 txs and 77 MB a day, node 299 GB.\n"
             "PQ: 1 in -> 2 out, 128 bits by query count (67-83 proven); p3-transfer-canonical.txt, p3-block-128.txt, p3-range-720.txt.", fontsize=8.5, color=TEXT2)
    fig.subplots_adjust(left=0.1, right=0.6, top=0.84, bottom=0.12)
    fig.savefig(os.path.join(OUT, "chain-growth.png"), facecolor="white")
    plt.close(fig)


def wallet():
    panels(
        "wallet.png",
        "Wallet: a post-quantum transaction is slower to make, faster to scan",
        "Laptop (Intel i5-10210U), one thread; the same in both PQ designs",
        [
            ("Make a 1 in -> 2 out transaction", [(N_TODAY, TODAY_MAKE, TODAY), (N_PQ, PQ_MAKE, EVERY)], human_seconds),
            ("Peak RAM", [(N_TODAY, TODAY_RAM, TODAY), (N_PQ, PQ_RAM, EVERY)], human_bytes),
            ("Scan a 2-output transaction that is not yours", [(N_TODAY, TODAY_SCAN, TODAY), (N_PQ, PQ_SCAN, EVERY)],
             human_seconds),
            ("Size of the transaction sent", [(N_TODAY, TODAY_TX, TODAY), (N_PQ, EVERY_TX, EVERY)], human_bytes),
        ],
        "Today: pq-bench (genRctSimple; derivation + view tags). PQ: p3-transfer-canonical.txt (dedicated "
        "STARK, canonical shape), scan.txt (ML-KEM-768).",
    )


def node():
    sync = lambda year_bytes, check_s: year_bytes / NET + check_s  # noqa: E731
    panels(
        "node.png",
        "Node: chain growth 70x today with a proof in every transaction, 4x per block, 1x per day",
        "Today's volume: 30,347 transactions a day, 42 a block",
        [
            ("On chain per transaction", [(N_TODAY, TODAY_TX, TODAY), (N_EVERY, EVERY_TX, EVERY),
                                          (N_BLOCK, BLOCK_TX, BLOCK), (N_RANGE, RANGE_TX, RANGE)], human_bytes),
            ("Chain growth a year", [(N_TODAY, YEAR_TODAY, TODAY), (N_EVERY, YEAR_EVERY, EVERY),
                                     (N_BLOCK, YEAR_BLOCK, BLOCK), (N_RANGE, YEAR_RANGE, RANGE)], human_bytes),
            ("CPU to check a transaction (per block: its share)",
             [(N_TODAY, TODAY_CHECK, TODAY), (N_EVERY, PQ_CHECK, EVERY), (N_BLOCK, BLOCK_CHECK / 42, BLOCK)],
             human_seconds),
            ("Initial sync of one year: download at 100 Mbit/s + full re-check on one thread",
             [(N_TODAY, sync(YEAR_TODAY, TX_DAY * 365 * TODAY_CHECK), TODAY),
              (N_EVERY, sync(YEAR_EVERY, TX_DAY * 365 * PQ_CHECK), EVERY),
              (N_BLOCK, sync(YEAR_BLOCK, BLOCKS_DAY * 365 * BLOCK_CHECK), BLOCK),
              (N_RANGE, sync(YEAR_RANGE, 365 * RANGE_CHECK), RANGE)], human_seconds),
        ],
        "Sizes and growth computed from measured sizes; check times measured (block proof: server).\n"
        "One proof per day: each block is still proven and checked as it arrives; only one proof a day is kept.\n"
        "A real sync today is faster: monerod uses all cores and skips checks below checkpoints.",
    )


def miner():
    rows = [
        ("Fold 42 proofs once the block is full", FOLD_PARALLEL),
        ("Fold as transactions arrive: work before the last one", FOLD_BEFORE),
        ("Fold as transactions arrive: left after the last one", FOLD_TAIL),
    ]
    fig, ax = plt.subplots(figsize=(9.6, 3.6), dpi=150)
    ys = list(range(len(rows)))[::-1]
    for y, (label, v) in zip(ys, rows):
        ax.barh(y, v, height=0.5, color=BLOCK, zorder=2)
        ax.text(v + 3, y, human_seconds(v), va="center", fontsize=10.5, fontweight="bold", color=INK)
    ax.axvline(BLOCK_TIME, color=INK, lw=1.2, ls=(0, (4, 3)), zorder=3)
    ax.text(BLOCK_TIME + 2, len(rows) - 0.45, "block time, 2 min", fontsize=9.5, color=INK, va="bottom")
    ax.set_yticks(ys)
    ax.set_yticklabels([r[0] for r in rows], fontsize=10.5)
    ax.set_xlim(0, 240)
    ax.set_ylim(-0.6, len(rows) - 0.1)
    ax.set_xlabel("seconds", color=TEXT2, fontsize=9.5)
    style(ax)
    fig.text(0.012, 0.97, "Miner: the work one proof per block adds (none in the other designs)", fontsize=13.5,
             fontweight="bold", va="top")
    fig.text(0.012, 0.88, "A 42-transaction block on a rented 36-core server (about $0.14 an hour); "
             "proof-of-work is unchanged", fontsize=10, color=TEXT2, va="top")
    fig.text(0.012, 0.012, "p3-block-128.txt, Xeon E5-2697 v4. Folding as they arrive spends 200 s per 120 s block: "
             "this server cannot keep up that way; one 1.7x faster can.",
             fontsize=8.5, color=TEXT2)
    fig.tight_layout(rect=(0, 0.06, 1, 0.84))
    fig.savefig(os.path.join(OUT, "miner.png"), facecolor="white")
    plt.close(fig)


if __name__ == "__main__":
    os.makedirs(OUT, exist_ok=True)
    chain_growth()
    wallet()
    node()
    miner()
    print(f"growth a year: today {human_bytes(YEAR_TODAY)}, every tx {human_bytes(YEAR_EVERY)}, "
          f"per block {human_bytes(YEAR_BLOCK)}; per tx on chain per block {human_bytes(BLOCK_TX)}")


def how_it_works():
    """The path of a transaction in each PQ design: who proves, who checks, what the chain keeps."""
    from matplotlib.patches import FancyBboxPatch

    fig, ax = plt.subplots(figsize=(12.6, 5.6), dpi=150)
    ax.set_xlim(0, 126)
    ax.set_ylim(0, 54)
    ax.axis("off")

    def box(x, y, w, h, title, body, colour, fill="white"):
        ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.3,rounding_size=1.2",
                                    fc=fill, ec=colour, lw=1.6))
        ax.text(x + w / 2, y + h - 2.2, title, ha="center", va="top", fontsize=10.5, fontweight="bold", color=INK)
        ax.text(x + w / 2, y + h - 5.6, body, ha="center", va="top", fontsize=8.8, color=TEXT2, linespacing=1.35)

    def arrow(x0, x1, y):
        ax.annotate("", (x1, y), (x0, y), arrowprops=dict(arrowstyle="-|>", color=INK, lw=1.3))

    rows = [
        (31, EVERY, N_EVERY, [
            ("Wallet", "makes a STARK proof\n185 KB, 0.9 s, laptop"),
            ("Every node", "checks it as it relays\n11 ms"),
            ("Miner", "puts the transactions\nin a block, as today"),
        ], ("Chain keeps", "every proof:\n188 KB a transaction\n2.1 TB a year"), "none"),
        (6, BLOCK, N_BLOCK, [
            ("Wallet", "makes the same proof\n185 KB, 0.9 s, laptop"),
            ("Every node", "checks it as it relays\n11 ms"),
            ("Miner", "folds the block's 42 proofs\ninto one: 106 s, 36 cores"),
        ], ("Chain keeps", "one 347 KB block proof\n+ notes: 10.8 KB a tx\n120 GB a year"), "block"),
    ]
    for y, colour, name, steps, keep, _ in rows:
        ax.text(1, y + 14.5, name, fontsize=12, fontweight="bold", color=colour, va="bottom")
        xs = [1, 24, 47]
        for x, (t, b) in zip(xs, steps):
            box(x, y, 19, 12, t, b, colour)
        for x in xs:
            arrow(x + 19.6, x + 23.4, y + 6)
        box(70.4, y, 21, 12, keep[0], keep[1], colour, fill="#f4f8fd" if colour == BLOCK else "#f1faf6")
    ax.text(97, 46, "Same PQ protection in both:\n\n- every transaction proven\n  by a hash-based STARK,\n  128 bits by query count,\n  67-83 strictly proven\n"
            "- no elliptic curves\n- zero-knowledge proofs,\n  ML-KEM-768 notes\n\nOnly what is stored differs.",
            fontsize=9.2, color=INK, va="top", linespacing=1.35)
    ax.text(97, 17.5, "Per block costs:\n\n- a server for the miner\n- more unaudited code\n- relay traffic unchanged\n"
            "  (5.7 GB a day)\n- an old tx's own proof\n  is gone", fontsize=9.2, color=INK, va="top", linespacing=1.35)
    fig.text(0.012, 0.975, "How the two post-quantum designs handle a transaction", fontsize=13.5, fontweight="bold",
             va="top")
    fig.text(0.012, 0.93, "Today's volume: about 42 transactions a block. The block proof is checked in 25 ms and "
             "only fits that block's exact transactions.", fontsize=10, color=TEXT2, va="top")
    fig.subplots_adjust(left=0.01, right=0.99, top=0.88, bottom=0.01)
    fig.savefig(os.path.join(OUT, "how-it-works.png"), facecolor="white")
    plt.close(fig)


if __name__ == "__main__":
    how_it_works()
