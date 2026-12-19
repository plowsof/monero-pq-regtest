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
# Dedicated STARK, degree 8, 12-element digests, each Poseidon2 hash over two rows (p3-transfer-tworow.txt, laptop,
# 1 thread, 1 in -> 2 out, blowup 16): 267,519 B proof, 1.41 s, 13.5 ms, 44 MB; plus the notes (notes.txt: one X-Wing ciphertext, an address tag, 11 bytes an
# output: 1,158 B for 2 outputs) and the statement kept with the outputs (344 B: six 48-byte values, the fee, the root).
PQ_PROOF, PQ_MAKE, PQ_CHECK, PQ_RAM = 267519, 1.41, 0.0135, 44e6
# The same transaction proof before (one row a hash, p3-transfer-blowup.txt, same tool) and at blowup 64
# (p3-transfer-tworow.txt).
PQ_PROOF_ONE_ROW, PQ_PROOF_B64 = 292215, 218275
NOTES, STATEMENT = 1158, 344
EVERY_TX = PQ_PROOF + NOTES
# Block proof, degree 8, 12-element digests (p3-block42-bundles-wide.txt): 727,964 bytes for 42 transfers; checked in 53.9 ms.
BLOCK_PROOF, BLOCK_CHECK = 727964, 0.0539
BLOCK_TX = BLOCK_PROOF / (TX_DAY / BLOCKS_DAY) + NOTES + STATEMENT
# Scanning (laptop, 1 thread): today 135 us for a 2-output transaction that is not ours (scan.txt); PQ 64 us
# (notes.txt: one X25519 for the view tags, and the self view tags).
TODAY_SCAN, PQ_SCAN = 135.3e-6, 64.5e-6
# Block producer, 42 transfers (p3-block42-bundles-wide.txt, 36-core Xeon E5-2697 v4): 368 s with pairs in parallel;
# folding as they arrive: 647.1 s spread before the last transfer, 64.1 s after it.
FOLD_PARALLEL, FOLD_TAIL, FOLD_BEFORE = 368.1, 64.1, 647.1
# From 4 bundles of 10 made in parallel by others: 115 s a bundle (slowest 120.0 s), then 58.9 s to join them.
BUNDLE_MAKE, BUNDLE_MINER = 115.2, 58.9
BLOCK_TIME = 120.0
NET = 100e6 / 8  # 100 Mbit/s, bytes a second


def per_year(tx_bytes, block_bytes=0):
    return (TX_DAY * tx_bytes + BLOCKS_DAY * block_bytes) * 365


YEAR_TODAY = DAY_TODAY * 365
YEAR_EVERY = per_year(EVERY_TX)
YEAR_BLOCK = per_year(NOTES + STATEMENT, BLOCK_PROOF)
# One πday a day replacing the day's block proofs (p3-range-720-wide.txt: 723,260 bytes for 720 blocks).
RANGE_PROOF = 723260
YEAR_RANGE = per_year(NOTES + STATEMENT) + 365 * RANGE_PROOF
RANGE_TX = YEAR_RANGE / (TX_DAY * 365)
RANGE_CHECK = 0.0400  # p3-range-720-wide.txt, server, a full day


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
             (N_BLOCK, YEAR_BLOCK, BLOCK, "-", 0),
             (N_TODAY, YEAR_TODAY, TODAY, "-", 7),
             (N_RANGE, YEAR_RANGE, RANGE, (0, (4, 2.5)), -7)]
    fig, ax = plt.subplots(figsize=(9.6, 5.2), dpi=150)
    for name, gy, colour, ls, dy in lines:
        sizes = [NODE_NOW + gy * y for y in years]
        ax.plot(years, sizes, color=colour, lw=1.1, ls=ls, zorder=3 if ls != "-" else 2)
        ax.annotate(f"{name}: {human_bytes(sizes[-1])}", (years[-1], sizes[-1]), xytext=(8, dy),
                    textcoords="offset points", va="center", fontsize=10.5, color=INK)
    ax.set_yscale("log")
    ax.set_ylim(250e9, 20e12)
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
             "PQ: 1 in -> 2 out, notes 1,158 B (notes.txt); p3-transfer-tworow.txt, p3-block42-bundles-wide.txt, p3-range-720-wide.txt.", fontsize=8.5, color=TEXT2)
    fig.subplots_adjust(left=0.1, right=0.6, top=0.84, bottom=0.12)
    fig.savefig(os.path.join(OUT, "chain-growth.png"), facecolor="white")
    plt.close(fig)


# BLAKE2s everywhere, no Poseidon. A 1 in -> 2 out transfer as monerod took it in the full regtest test with real
# proofs (blake2s-e2e.txt): 426,698 and 427,690 bytes, proof and notes included. Kept with the outputs when the proof
# is folded away: the notes and the statement (six 32-byte values, the fee, the 32-byte root: 232 B).
B2_TX, B2_STATEMENT = (426698 + 427690) / 2, 6 * 32 + 8 + 32
# FCMP++ and Carrot, 1 in -> 2 out: 6,233 B at 4 layers plus 1,024 B for the 6 layers mainnet needs (fcmp-sizes.sh).
FCMP_TX = 6233 + 1024
# BLAKE2s recursion is not built. Block proof: the table that does one transaction proof's 9,447 checking
# compressions came to 526-553 KB (blake2s-block-cost.txt); 600 KB a block is assumed. Day proof: 1 MB a day assumed.
B2_BLOCK_PROOF, B2_DAY_PROOF = 600e3, 1e6
# FCMP++ with Jamtis-383 is not built anywhere: estimated from the measured FCMP++ transaction (fcmp-sizes.txt, 1 in,
# 2 out). Its bytes that are not curve elements: per output a 3 B view tag, 8 B encrypted amount and 16 B tag, plus fee
# and headers, about 80 B; Jamtis-383 enotes carry the same 3 + 8 + 16 B. Every curve point and scalar becomes 48 B
# instead of 32 (Helios-383 and M-383, Jamtis-383 section 3.3), with the same number of them.
FCMP_PLAIN = 80
FCMP383_TX = (FCMP_TX - FCMP_PLAIN) * 48 / 32 + FCMP_PLAIN


def chain_growth_blake2s():
    years = [y / 4 for y in range(0, 21)]
    lines = [("FCMP-PQ, proof in every tx", per_year(B2_TX), EVERY, "-", 0),
             ("FCMP-PQ, one proof per block (estimate)", per_year(NOTES + B2_STATEMENT, B2_BLOCK_PROOF), BLOCK,
              (0, (4, 2.5)), 9),
             ("FCMP++ and Jamtis-383 (estimate)", per_year(FCMP383_TX), "#7c3aed", (0, (4, 2.5)), -5),
             ("FCMP++ and Carrot (stressnet build)", per_year(FCMP_TX), "#a78bfa", "-", -6),
             ("Monero today", YEAR_TODAY, TODAY, "-", 7),
             ("FCMP-PQ, one proof per day (estimate)", per_year(NOTES + B2_STATEMENT) + 365 * B2_DAY_PROOF, RANGE,
              (0, (4, 2.5)), -7)]
    fig, ax = plt.subplots(figsize=(9.6, 5.4), dpi=150)
    for name, gy, colour, ls, dy in lines:
        sizes = [NODE_NOW + gy * y for y in years]
        ax.plot(years, sizes, color=colour, lw=2, ls=ls, zorder=3 if ls != "-" else 2)
        ax.annotate(f"{name}: {human_bytes(sizes[-1])}", (years[-1], sizes[-1]), xytext=(8, dy),
                    textcoords="offset points", va="center", fontsize=10, color=INK)
    ax.set_yscale("log")
    ax.set_ylim(250e9, 40e12)
    ax.set_yticks([300e9, 1e12, 3e12, 10e12, 30e12])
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
    fig.text(0.012, 0.97, "Full node size with BLAKE2s proofs (no Poseidon), today's volume", fontsize=13.5,
             fontweight="bold", va="top")
    fig.text(0.012, 0.905, "Log scale. FCMP-PQ = STARK membership + Jamtis-383 wallet with X-Wing. Solid: measured.\nDashed: BLAKE2s block "
             "and day proofs, and FCMP++ on 383-bit curves, are not built: see FCMP-PQ.md for how each is estimated.", fontsize=10, color=TEXT2, va="top")
    fig.text(0.012, 0.008, "Mainnet, 30 days to 2026-12-14: 30,347 txs and 77 MB a day, node 299 GB. All 1 in -> 2 out.\n"
             "FCMP-PQ: 427 KB a transaction as monerod took it (blake2s-e2e.txt). FCMP++: fcmp-sizes.txt;\n"
             "with Jamtis-383: the same transaction with every curve point and scalar at 48 B instead of 32.", fontsize=8.5, color=TEXT2)
    fig.subplots_adjust(left=0.1, right=0.53, top=0.84, bottom=0.15)
    fig.savefig(os.path.join(OUT, "chain-growth-blake2s.png"), facecolor="white")
    plt.close(fig)


def growth_steps():
    """Chain growth a year: each design, and each step that made the transaction proof smaller."""
    rows = [
        ("Proof in every tx: first table (292 KB)", per_year(PQ_PROOF_ONE_ROW + NOTES), EVERY),
        ("Proof in every tx: two rows a hash (268 KB, now)", YEAR_EVERY, EVERY),
        ("Proof in every tx: + blowup 64 (218 KB, not used)", per_year(PQ_PROOF_B64 + NOTES), EVERY),
        ("One proof per block", YEAR_BLOCK, BLOCK),
        (N_TODAY, YEAR_TODAY, TODAY),
        ("One proof per day", YEAR_RANGE, RANGE),
    ]
    panels(
        "growth-steps.png",
        "Chain growth a year: smaller proofs help, folding them helps far more",
        "Today's volume held flat: 30,347 transactions a day. Log scale: the top three differ by up to 800 GB a year",
        [("Chain growth a year", rows, human_bytes)],
        "Computed from measured sizes: p3-transfer-blowup.txt (first table), p3-transfer-tworow.txt, p3-block42-bundles-wide.txt,\n"
        "p3-range-720-wide.txt; notes 1,158 B a transaction (notes.txt). Today: mainnet, 30 days to 2026-12-14.",
    )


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
        "Today: pq-bench (genRctSimple; derivation + view tags). PQ: p3-transfer-tworow.txt\n"
        "(dedicated STARK, degree 8, 12-element digests), notes.txt (X-Wing, one ciphertext a transaction).",
    )


def node():
    sync = lambda year_bytes, check_s: year_bytes / NET + check_s  # noqa: E731
    panels(
        "node.png",
        f"Node: chain growth against today: {YEAR_EVERY / YEAR_TODAY:.0f}x proof per tx, {YEAR_BLOCK / YEAR_TODAY:.0f}x per block, "
        f"{YEAR_RANGE / YEAR_TODAY:.1f}x per day",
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
        ("4 bundles of 10, made by others in parallel: each", BUNDLE_MAKE),
        ("4 bundles of 10: joining them", BUNDLE_MINER),
    ]
    fig, ax = plt.subplots(figsize=(9.6, 4.4), dpi=150)
    ys = list(range(len(rows)))[::-1]
    for y, (label, v) in zip(ys, rows):
        ax.barh(y, v, height=0.5, color=BLOCK, zorder=2)
        ax.text(v + 8, y, f"{v:,.0f} s", va="center", fontsize=10.5, fontweight="bold", color=INK)
    ax.axvline(BLOCK_TIME, color=INK, lw=1.2, ls=(0, (4, 3)), zorder=3)
    ax.text(BLOCK_TIME + 6, len(rows) - 0.45, "block time, 2 min", fontsize=9.5, color=INK, va="bottom")
    ax.set_yticks(ys)
    ax.set_yticklabels([r[0] for r in rows], fontsize=10.5)
    ax.set_xlim(0, 760)
    ax.set_ylim(-0.6, len(rows) - 0.1)
    ax.set_xlabel("seconds", color=TEXT2, fontsize=9.5)
    style(ax)
    fig.text(0.012, 0.97, "Prover: the work one proof per block adds (mining is unchanged)", fontsize=13.5,
             fontweight="bold", va="top")
    fig.text(0.012, 0.88, "A 42-transaction block on a rented 36-core server (about $0.14 an hour); "
             "proof-of-work is unchanged", fontsize=10, color=TEXT2, va="top")
    fig.text(0.012, 0.012, f"p3-block42-bundles-wide.txt, Xeon E5-2697 v4. One server folding alone spends "
             f"{FOLD_BEFORE:.0f} s per 120 s block and cannot keep up;\nbundles of 10 folded by relays in parallel fit: "
             f"{BUNDLE_MAKE:.0f} s each, then {BUNDLE_MINER:.0f} s to join them.",
             fontsize=8.5, color=TEXT2)
    fig.tight_layout(rect=(0, 0.09, 1, 0.86))
    fig.savefig(os.path.join(OUT, "miner.png"), facecolor="white")
    plt.close(fig)


if __name__ == "__main__":
    os.makedirs(OUT, exist_ok=True)
    chain_growth()
    chain_growth_blake2s()
    growth_steps()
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
            ("Wallet", f"makes a STARK proof\n{human_bytes(PQ_PROOF)}, {PQ_MAKE:.1f} s, laptop"),
            ("Every node", f"checks it as it relays\n{human_seconds(PQ_CHECK)}"),
            ("Miner", "puts the transactions\nin a block, as today"),
        ], ("Chain keeps", f"every proof:\n{human_bytes(EVERY_TX)} a transaction\n{human_bytes(YEAR_EVERY)} a year"), "none"),
        (6, BLOCK, N_BLOCK, [
            ("Wallet", f"makes the same proof\n{human_bytes(PQ_PROOF)}, {PQ_MAKE:.1f} s, laptop"),
            ("Every node", f"checks it as it relays\n{human_seconds(PQ_CHECK)}"),
            ("Prover (anyone)", f"folds the block's 42 proofs\ninto one: {BUNDLE_MINER:.0f} s from\n4 bundles, 36 cores"),
        ], ("Chain keeps", f"one {human_bytes(BLOCK_PROOF)} block proof\n+ notes: {human_bytes(BLOCK_TX)} a tx\n{human_bytes(YEAR_BLOCK)} a year"), "block"),
    ]
    for y, colour, name, steps, keep, _ in rows:
        ax.text(1, y + 14.5, name, fontsize=12, fontweight="bold", color=colour, va="bottom")
        xs = [1, 24, 47]
        for x, (t, b) in zip(xs, steps):
            box(x, y, 19, 12, t, b, colour)
        for x in xs:
            arrow(x + 19.6, x + 23.4, y + 6)
        box(70.4, y, 21, 12, keep[0], keep[1], colour, fill="#f4f8fd" if colour == BLOCK else "#f1faf6")
    ax.text(97, 46, "Same PQ protection in both:\n\n- every transaction proven\n  by a hash-based STARK,\n  128 bits proven on\n  every layer\n  (degree 8, 12-element\n  digests)\n"
            "- no elliptic curves\n- zero-knowledge proofs,\n  ML-KEM-768 notes\n\nOnly what is stored differs.",
            fontsize=9.2, color=INK, va="top", linespacing=1.35)
    ax.text(97, 17.5, "Per block costs:\n\n- servers for provers\n  (mining unchanged)\n- more unaudited code\n- relay traffic unchanged\n"
            f"  ({human_bytes(TX_DAY * EVERY_TX)} a day)\n- an old tx's own proof\n  is gone", fontsize=9.2, color=INK, va="top", linespacing=1.35)
    fig.text(0.012, 0.975, "How the two post-quantum designs handle a transaction", fontsize=13.5, fontweight="bold",
             va="top")
    fig.text(0.012, 0.93, f"Today's volume: about 42 transactions a block. The block proof is checked in {human_seconds(BLOCK_CHECK)} and "
             "only fits that block's exact transactions.", fontsize=10, color=TEXT2, va="top")
    fig.subplots_adjust(left=0.01, right=0.99, top=0.88, bottom=0.01)
    fig.savefig(os.path.join(OUT, "how-it-works.png"), facecolor="white")
    plt.close(fig)


if __name__ == "__main__":
    how_it_works()
