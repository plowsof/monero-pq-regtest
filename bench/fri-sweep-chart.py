#!/usr/bin/env python3
"""Fold FRI settings on the GPU: time per fold, fold circuit table height, LDE height.
Reads the wall-*.txt files of bench/gpu-fri-sweep.sh. Run: python3 bench/fri-sweep-chart.py OUTDIR"""
import glob, os, re, sys

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

INK, GRID, TEXT2, BAR, HI = "#262626", "#e6e6e6", "#666666", "#2f6fd6", "#1a9e77"
rows = []
for f in glob.glob(os.path.join(sys.argv[1], "wall-gpu-*FOLD_LOG_BLOWUP*.txt")):
    n = os.path.basename(f)
    b, q, p, c = (int(re.search(k + r"(\d+)", n).group(1)) for k in ("BLOWUP", "QUERIES", "POW", "CAP"))
    t = open(f).read()
    m = re.search(r"second block with the circuits kept: folding ([\d.]+)s", t)
    if not m:
        continue
    alu = max(int(h) for h in re.findall(r"padded \(height x width\) \[\(\d+, 8\), \(\d+, 8\), \((\d+), 152\)", t))
    rows.append(dict(label=f"blowup {2**b}\n{q} queries\ngrind {p}" + (f"\ncap {c}" if c else ""), b=b, q=q, c=c,
                     fold=float(m.group(1)) / 41, alu=alu, lde=alu << b))
rows.sort(key=lambda r: (r["c"], r["b"], -r["q"]))
base = next(r for r in rows if r["b"] == 3 and r["q"] == 76)
fig, axes = plt.subplots(1, 3, figsize=(14, 4.8))
panels = [("Block time / 41 folds (s, chaining included)", "fold", lambda v: f"{v:.2f}"),
          ("Tallest circuit table (rows)", "alu", lambda v: f"2^{v.bit_length() - 1}"),
          ("Its LDE (rows x blowup)", "lde", lambda v: f"2^{v.bit_length() - 1}")]
for ax, (title, k, fmt) in zip(axes, panels):
    xs = range(len(rows))
    ax.bar(xs, [r[k] for r in rows], width=0.6, color=[HI if r is base else BAR for r in rows])
    for x, r in zip(xs, rows):
        ax.text(x, r[k], fmt(r[k]), ha="center", va="bottom", fontsize=9, color=INK)
    ax.set_xticks(list(xs), [r["label"] for r in rows], fontsize=8, color=TEXT2)
    if k != "fold":
        ax.set_yscale("log", base=2)
    ax.set_title(title, fontsize=11, color=INK, loc="left")
    ax.grid(axis="y", color=GRID)
    ax.set_axisbelow(True)
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
fig.suptitle("Fold FRI settings on an RTX 4090, all 128 bits proven (green = current)", fontsize=12, color=INK, x=0.01, ha="left")
fig.text(0.01, 0.01, "Fewer queries halve the circuit only at blowup 32, but its LDE doubles, so fold time stays flat: "
         "the per-fold cost follows the LDE (FRI on the CPU, commits), not the circuit.", fontsize=9, color=TEXT2)
fig.tight_layout(rect=(0, 0.04, 1, 0.95))
out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "charts", "fri-sweep-gpu.png")
fig.savefig(out, dpi=130)
print(out)
