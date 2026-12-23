#!/usr/bin/env python3
"""Charts for HISTORY.md: how the proof of concept got here (SP1, rounds 1-5, the first per-block design).

Every number below comes from a file in bench/results/ or from Monero mainnet (see BENCHMARKS-POSEIDON2.md for each source).
Run: python3 bench/charts_history.py   (writes bench/charts/history/*.png)
"""
import os

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.ticker import FuncFormatter  # noqa: E402

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "charts", "history")
TODAY = "#262626"   # today's Monero
PQ = "#2f6fd6"      # post-quantum, as built
PQ_LIGHT = "#8fb2ea"  # post-quantum options that are estimates or not the default
DEDICATED = "#1a9e77"  # post-quantum with the dedicated STARK (pq-zk/p3-transfer), 100 bits proven
DEDICATED_128 = "#6a3fb5"  # the same at 128 bits proven
INK = "#262626"
GRID = "#e6e6e6"
TEXT2 = "#666666"


def human_bytes(b):
    for unit, size in (("MB", 1e6), ("KB", 1e3)):
        if b >= size:
            return f"{b / size:,.{0 if b / size >= 100 else 1}f} {unit}"
    return f"{b:,.0f} B"


def human_seconds(s):
    if s < 1:
        return f"{s * 1000:,.0f} ms"
    if s < 3600:
        return f"{s:,.{0 if s >= 10 else 1}f} s"
    return f"{s / 60:,.1f} min"


def dot_chart(name, title, subtitle, rows, fmt, xlabel, ticks, note):
    """Horizontal dot plot on a log axis: rows = (label, value, colour), top to bottom."""
    fig, ax = plt.subplots(figsize=(9.6, 0.62 * len(rows) + 1.9), dpi=150)
    ys = list(range(len(rows)))[::-1]
    lo = min(v for _, v, _ in rows)
    for y, (label, value, colour) in zip(ys, rows):
        ax.hlines(y, lo / 3, value, color=GRID, linewidth=1.2, zorder=1)
        ax.plot(value, y, "o", color=colour, markersize=9, zorder=3)
        ax.text(value * 1.25, y, fmt(value), va="center", fontsize=10.5, fontweight="bold", color=INK)
    ax.set_yticks(ys)
    ax.set_yticklabels([r[0] for r in rows], fontsize=10.5)
    ax.set_xscale("log")
    ax.set_xlim(lo / 3, max(v for _, v, _ in rows) * 12)
    ax.set_xticks(ticks)
    ax.xaxis.set_major_formatter(FuncFormatter(lambda v, _: fmt(v)))
    ax.xaxis.set_minor_locator(matplotlib.ticker.NullLocator())
    ax.set_xlabel(xlabel, color=TEXT2, fontsize=9.5)
    ax.tick_params(axis="x", colors=TEXT2, labelsize=9)
    ax.tick_params(axis="y", length=0)
    ax.grid(axis="x", color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    for side in ("top", "right", "left"):
        ax.spines[side].set_visible(False)
    ax.spines["bottom"].set_color(GRID)
    fig.text(0.012, 0.97, title, fontsize=13.5, fontweight="bold", va="top")
    fig.text(0.012, 0.97 - 0.42 / fig.get_figheight(), subtitle, fontsize=10, color=TEXT2, va="top")
    fig.text(0.012, 0.012, note, fontsize=8.5, color=TEXT2, va="bottom")
    fig.tight_layout(rect=(0, 0.06, 1, 1 - 0.75 / fig.get_figheight()))
    fig.savefig(os.path.join(OUT, name), facecolor="white")
    plt.close(fig)


def main():
    os.makedirs(OUT, exist_ok=True)
    tx_per_day = 30347          # mainnet, 30 days to 2026-12-14
    per_block = tx_per_day / 720
    proof_raw, proof_zstd = 1272804, 792450   # round 3, PQ transfer proof
    tx_data = 2352 + 232                      # two ML-KEM-768 notes + public values of a 1 in -> 2 out transfer
    # bench/results/p3-transfer.txt, round 5: dedicated STARK, zero-knowledge, 100 bits proven, laptop, 1 thread;
    # 1 in -> 2 out, mean of the 1 and 2 thread runs; the proof holds its public values
    ded_proof, ded_prove, ded_verify, ded_ram = 128194, 0.381, 0.0077, 0.073
    ded_tx = ded_proof + 2352
    # the same at 128 bits proven (blowup 16, 56 queries): mean of 6 proofs, laptop, 1 thread
    d128_proof, d128_prove, d128_verify = 178652, 0.725, 0.0101
    d128_tx = d128_proof + 2352

    dot_chart(
        "size-per-tx.png",
        "A proof in every tx: 87-120 times today's size; one proof per block: about 6 times",
        "Bytes on chain for a 1 in -> 2 out transaction",
        [
            ("Monero today", 1507, TODAY),
            ("PQ, SP1 proof in every tx", proof_raw + tx_data, PQ),
            ("PQ, SP1 proof in every tx, zstd", proof_zstd + tx_data, PQ),
            ("PQ, dedicated STARK in every tx, 100 bits", ded_tx, DEDICATED),
            ("PQ, dedicated STARK in every tx, 128 bits", d128_tx, DEDICATED_128),
            (f"PQ, one folded proof per block ({per_block:.0f} txs share it)", 252355 / per_block + tx_data, PQ_LIGHT),
            ("PQ, one proof per block, proofs pruned", tx_data, PQ_LIGHT),
        ],
        human_bytes,
        "bytes (log scale)",
        [1e3, 1e4, 1e5, 1e6],
        "Today: a 1 in -> 2 out RingCT tx (CLSAG ring 16 + Bulletproof+). SP1: round 3; dedicated: "
        "p3-transfer.txt; notes 2 x 1176 B.",
    )
    dot_chart(
        "make-tx.png",
        "SP1 takes minutes on a server; a dedicated STARK under a second on a laptop",
        "Time for a wallet to make the proof (SP1: 36-core Xeon, compressed STARK)",
        [
            ("Monero today (laptop, 1 thread)", 0.06, TODAY),
            ("PQ transfer, dedicated STARK, 100 bits (laptop, 1 thread)", ded_prove, DEDICATED),
            ("PQ transfer, dedicated STARK, 128 bits (laptop, 1 thread)", d128_prove, DEDICATED_128),
            ("PQ transfer, SP1", 80.5, PQ),
            ("PQ migration, 8 outputs in one proof, per output", 186.7 / 8, PQ),
            ("PQ migration, path 2 (spend + view key)", 137.9, PQ),
            ("PQ migration, default wallet seed (2 outputs)", 147.4, PQ),
            ("PQ migration, polyseed seed", 306.9, PQ),
        ],
        human_seconds,
        "seconds (log scale)",
        [0.01, 0.1, 1, 10, 100, 1000],
        "Today: pq-bench, genRctSimple, Intel i5-10210U. SP1: round3-full.txt (Xeon E5-2699 v3, 36 cores). "
        "Dedicated: p3-transfer.txt.",
    )
    dot_chart(
        "verify-tx.png",
        "A dedicated STARK checks in 8-10 ms, faster than today's 13 ms; SP1 takes 86 ms",
        "Time for a node to check one transaction",
        [
            ("Monero today (laptop, 1 thread)", 0.013, TODAY),
            ("PQ, dedicated STARK, 100 bits (laptop, 1 thread)", ded_verify, DEDICATED),
            ("PQ, dedicated STARK, 128 bits (laptop, 1 thread)", d128_verify, DEDICATED_128),
            ("PQ, SP1 proof check (sp1-verifier)", 0.086, PQ),
            ("PQ, SP1 check by monerod, pq-verify started each time", 0.103, PQ),
            (f"PQ, one folded proof per block, per tx ({per_block:.0f} share it; server)", 0.0148 / 42, PQ_LIGHT),
        ],
        human_seconds,
        "seconds (log scale)",
        [0.001, 0.01, 0.1, 1],
        "Today: pq-bench, the checks monerod runs. SP1: round 2 check; round 3 restart. "
        "Per block: 42-proof aggregate, 146 ms.",
    )

    # bench/results/ram-sweep.txt: peak RAM of pq-prove under SP1 settings (same 36-core box)
    ram = [
        ("Monero today (build + check a tx)", 0.012, TODAY),
        ("PQ transfer, dedicated STARK", ded_ram, DEDICATED),
        ("PQ transfer, SP1 default", 19.4, PQ),
        ("PQ migration, SP1 default", 24.6, PQ),
        ("PQ migration, 2 workers (1.2x the time)", 17.6, PQ_LIGHT),
        ("PQ migration, 1 worker (1.7x the time)", 16.3, PQ_LIGHT),
        ("PQ polyseed migration, SP1 default", 70.5, PQ),
        ("PQ polyseed migration, 1 worker (1.8x the time)", 35.8, PQ_LIGHT),
    ]
    ram += RAM_EXTRA
    dot_chart(
        "ram.png",
        "SP1 needs 16-70 GB of RAM; a dedicated STARK 73 MB; Monero today 12 MB",
        "Peak memory to make one proof (PQ: SP1 compressed STARK; fewer workers = less RAM, more time)",
        ram,
        lambda gb: f"{gb * 1000:,.0f} MB" if gb < 1 else f"{gb:,.{0 if gb >= 10 else 1}f} GB",
        "peak RAM (log scale)",
        [0.01, 0.1, 1, 10, 100],
        "Today: pq-bench, peak RSS. SP1: round 3, bench/results/ram-sweep.txt. Dedicated: p3-transfer.txt "
        "(whole run).",
    )


# smaller shards (ELEMENT_THRESHOLD and HEIGHT_THRESHOLD lowered): help only the big polyseed proof
RAM_EXTRA = [
    ("PQ polyseed migration, 1 worker, shards 1/8 (5x the time)", 21.1, PQ_LIGHT),
]


def chain_growth_chart():
    # mainnet, 30 days to 2026-12-14: 30,347 txs and 77.06 MB a day; a full node holds 299 GB; volume held flat
    start, tx_per_day, today_day = 299.2, 30347, 0.07706
    tx_data = 2352 + 232
    per_year = {
        # round 5: 128 KB proof (100 bits proven, it holds the public values) + two notes
        "PQ, dedicated STARK in every tx, 128 bits": (178652 + 2352) * tx_per_day * 365 / 1e9,
        "PQ, dedicated STARK in every tx, 100 bits": (128194 + 2352) * tx_per_day * 365 / 1e9,
        # p3-block.txt: 252,355 bytes for a block of 42 folded transfer proofs, whatever the size
        "PQ, one proof per block": (720 * 252355 + tx_per_day * tx_data) * 365 / 1e9,
        "Monero today": today_day * 365,
    }
    colours = {"PQ, dedicated STARK in every tx, 128 bits": DEDICATED_128,
               "PQ, dedicated STARK in every tx, 100 bits": DEDICATED, "PQ, one proof per block": PQ,
               "Monero today": TODAY}
    years = [y / 4 for y in range(0, 21)]
    fig, ax = plt.subplots(figsize=(9.6, 5.4), dpi=150)
    for name, gy in per_year.items():
        sizes = [start + gy * y for y in years]
        ax.plot(years, sizes, color=colours[name], lw=2)
        end = sizes[-1]
        label = f"{name}: {end / 1000:,.1f} TB" if end >= 1000 else f"{name}: {end:,.0f} GB"
        ax.text(5.08, end, label, va="center", fontsize=10, color=INK)
    ax.set_yscale("log")
    ax.set_ylim(250, 16000)
    ax.set_yticks([300, 1000, 3000, 10000], ["300 GB", "1 TB", "3 TB", "10 TB"])
    ax.yaxis.set_minor_locator(matplotlib.ticker.NullLocator())
    ax.set_xlim(0, 5)
    ax.set_xticks(range(6), ["now", "1 year", "2", "3", "4", "5 years"])
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color(GRID)
    ax.tick_params(colors=TEXT2, labelsize=9.5)
    ax.grid(axis="y", color=GRID, lw=0.8)
    ax.set_axisbelow(True)
    fig.text(0.012, 0.955, "Full node size if today's transactions moved to post-quantum proofs", fontsize=13.5,
             fontweight="bold", color=INK)
    fig.text(0.012, 0.905, "Log scale: each step is about 3x. Today's volume held flat (it grew 24% last year).",
             fontsize=10, color=TEXT2)
    fig.text(0.012, 0.02, "Mainnet, 30 days to 2026-12-14: 30,347 txs and 77 MB a day, node 299 GB. Dedicated STARK: "
             "round 5, security proven; per block: 42 dedicated proofs folded into one (p3-block.txt).", fontsize=8.5, color=TEXT2)
    fig.subplots_adjust(left=0.08, right=0.58, top=0.85, bottom=0.12)
    fig.savefig(os.path.join(OUT, "chain-growth.png"), facecolor="white")
    plt.close(fig)


def block_producer_chart():
    # bench/results/agg-scaling.txt: pq-aggregate over n transfer proofs, SP1 default, 36-core Xeon
    n = [1, 4, 16, 42, 100]
    prove = [115.2, 176.9, 408.5, 854.1, 1635.6]
    fig, ax = plt.subplots(figsize=(9.6, 5.4), dpi=150)
    ax.axhline(120, color="#b0b0b0", lw=1.5, ls=(0, (4, 3)), zorder=1)
    ax.text(100, 100, "a block every 2 minutes (120 s)", color="#595959", fontsize=10, va="top", ha="right")
    ax.plot(n, prove, color=PQ, lw=2, zorder=2)
    ax.scatter(n, prove, s=64, color=PQ, edgecolor="white", linewidth=2, zorder=3)
    for x, y in zip(n, prove):
        lab = f"{y / 60:.1f} min" if y >= 120 else f"{y:.0f} s"
        if x == 42:
            lab = f"{y / 60:.1f} min: today's block (42 txs)"
        ax.annotate(lab, (x, y), textcoords="offset points", xytext=(-10, 10), ha="right" if x >= 42 else "left",
                    fontsize=10, color="#262626", fontweight="bold" if x == 42 else "normal")
    ax.set_xscale("log")
    ax.set_xticks(n, [str(v) for v in n])
    ax.minorticks_off()
    ax.set_ylim(0, 1900)
    ax.set_yticks([0, 300, 600, 900, 1200, 1500, 1800], ["0", "5 min", "10 min", "15 min", "20 min", "25 min", "30 min"])
    ax.set_xlabel("transactions in the block (log scale)", color="#595959")
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color("#d0d0d0")
    ax.tick_params(colors="#595959")
    ax.grid(axis="y", color="#ececec", lw=1)
    ax.set_axisbelow(True)
    fig.text(0.012, 0.95, "One proof for a block of today's size takes 14 minutes: 7 times the block time",
             fontsize=14, fontweight="bold", color="#111111")
    fig.text(0.012, 0.905, "Time for the block producer to aggregate the block's transfer proofs into one STARK "
             "(36-core Xeon)", fontsize=11, color="#595959")
    fig.text(0.012, 0.02, "bench/results/agg-scaling.txt: pq-aggregate, SP1 6.10.0 default settings, peak RAM "
             "19-52 GB. Wallets make each transaction's own proof before this.",
             fontsize=9, color="#595959")
    fig.subplots_adjust(left=0.09, right=0.97, top=0.85, bottom=0.17)
    fig.savefig(os.path.join(OUT, "block-producer.png"), facecolor="white")
    plt.close(fig)

if __name__ == "__main__":
    main()
    block_producer_chart()
    chain_growth_chart()
