import sys
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

csv_path = Path(sys.argv[1] if len(sys.argv) > 1 else "des_comparison.csv")
df = pd.read_csv(csv_path)

LABELS = {"mine": "Our custom des implementation",
          "openssl_per_block": "OpenSSL (per-block calls)",
          "openssl_bulk": "OpenSSL (bulk call)"}
COLORS = {"mine": "tab:red", "openssl_per_block": "tab:blue", "openssl_bulk": "tab:green"}
impls = [i for i in LABELS if i in set(df.impl)]

# ------------------------------------------------------------------ statistics
df["MBps"] = df.bytes / 1e6 / df.seconds
df["ns_per_block"] = df.seconds * 1e9 / df.blocks

g = df.groupby(["impl", "bytes"])
stats = g.agg(blocks=("blocks", "first"), trials=("seconds", "count"),
              sec_median=("seconds", "median"), sec_mean=("seconds", "mean"),
              sec_std=("seconds", "std"), sec_min=("seconds", "min"), sec_max=("seconds", "max"),
              MBps_median=("MBps", "median"), MBps_mean=("MBps", "mean"),
              MBps_std=("MBps", "std"), MBps_max=("MBps", "max"),
              ns_blk_median=("ns_per_block", "median"), ns_blk_min=("ns_per_block", "min")
              ).reset_index()
stats["cv_percent"] = 100 * stats.sec_std / stats.sec_mean      # run-to-run noise
stats["sec_sem"] = stats.sec_std / np.sqrt(stats.trials)

def piv(col):
    return stats.pivot(index="bytes", columns="impl", values=col)

med = piv("sec_median")
speed = pd.DataFrame(index=med.index)       # >1 means the library is faster than my code
for lib in ("openssl_per_block", "openssl_bulk"):
    if lib in med and "mine" in med:
        speed[f"mine_vs_{lib}"] = med["mine"] / med[lib]

stats.to_csv(csv_path.with_name(csv_path.stem + "_stats.csv"), index=False)

def show(frame, **kw):
    try:
        print(frame.to_markdown(**kw))
    except ImportError:                      # tabulate not installed
        print(frame.to_string())

print("\n=== Per-size statistics (median over trials) ===")
for impl in impls:
    print(f"\n-- {LABELS[impl]} --")
    s = stats[stats.impl == impl][["bytes", "trials", "sec_median", "sec_std", "cv_percent",
                                   "MBps_median", "MBps_max", "ns_blk_median"]]
    show(s.round(6), index=False)

print("\n=== Slowdown of Twofish implementation (my time / library time; >1 = mine slower) ===")
show(speed.round(2))

print("\n=== Summary ===")
big = stats.bytes >= 2**20
for impl in impls:
    s = stats[stats.impl == impl]
    print(f"{LABELS[impl]:28s} peak {s.MBps_median.max():9.2f} MB/s | "
          f"large-msg (>=1 MiB) mean {s[big[s.index]].MBps_median.mean():9.2f} MB/s | "
          f"best {s.ns_blk_median.min():7.1f} ns/block | median CV {s.cv_percent.median():.1f}%")
for col in speed:
    gm = np.exp(np.log(speed[col]).mean())
    print(f"{col}: geometric-mean slowdown {gm:.2f}x "
          f"(range {speed[col].min():.2f}x to {speed[col].max():.2f}x)")

# ------------------------------------------------------------------ plots
def style(a, title, xl, yl):
    a.set(title=title, xlabel=xl, ylabel=yl)
    a.grid(True, which="both", alpha=0.3)

def errplot(a, col_med, col_err, logy=False):
    for impl in impls:
        s = stats[stats.impl == impl]
        a.errorbar(s.bytes, s[col_med], yerr=s[col_err], fmt="o-", ms=4, capsize=3,
                   color=COLORS[impl], label=LABELS[impl])
    a.set_xscale("log", base=2)
    if logy: a.set_yscale("log")

fig, ax = plt.subplots(2, 2, figsize=(14, 9))
errplot(ax[0, 0], "sec_median", "sec_std", logy=True)
style(ax[0, 0], "Encryption time (median ± std)", "message size (bytes)", "seconds")
errplot(ax[0, 1], "MBps_median", "MBps_std")
style(ax[0, 1], "Throughput (median ± std)", "message size (bytes)", "MB/s")
for impl in impls:
    s = stats[stats.impl == impl]
    ax[1, 0].semilogx(s.bytes, s.ns_blk_median, "o-", ms=4, base=2, color=COLORS[impl], label=LABELS[impl])
style(ax[1, 0], "Time per 8-byte block", "message size (bytes)", "ns / block")
for col in speed:
    lib = col.replace("mine_vs_", "")
    ax[1, 1].semilogx(speed.index, speed[col], "o-", ms=4, base=2,
                      color=COLORS[lib], label=f"vs {LABELS[lib]}")
ax[1, 1].axhline(1, color="k", ls="--", lw=1)
style(ax[1, 1], "Our Feistel des slowdown vs library (>1 = our is slower)", "message size (bytes)", "time ratio")
for a in ax.flat:
    a.legend()
plt.tight_layout()
out1 = csv_path.with_name(csv_path.stem + "_comparison.png")
plt.savefig(out1, dpi=150); plt.close()

fig, ax = plt.subplots(1, 2, figsize=(14, 4.5))
for impl in impls:
    d = df[df.impl == impl]
    ax[0].semilogx(d.bytes, d.MBps, ".", alpha=0.4, color=COLORS[impl], label=LABELS[impl])
    s = stats[stats.impl == impl]
    ax[1].semilogx(s.bytes, s.cv_percent, "o-", ms=4, color=COLORS[impl], label=LABELS[impl])
ax[0].set_xscale("log", base=2); ax[1].set_xscale("log", base=2)
style(ax[0], "Throughput, every trial", "message size (bytes)", "MB/s")
style(ax[1], "Measurement noise (coefficient of variation)", "message size (bytes)", "CV %")
for a in ax: a.legend()
plt.tight_layout()
out2 = csv_path.with_name(csv_path.stem + "_variability.png")
plt.savefig(out2, dpi=150); plt.close()

print(f"\nsaved {out1}\nsaved {out2}\nsaved {csv_path.with_name(csv_path.stem + '_stats.csv')}")