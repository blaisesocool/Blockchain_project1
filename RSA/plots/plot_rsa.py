"""Plots for the RSA performance analysis (assignment point 6).

Usage: python3 RSA/plots/plot_rsa.py [csv file]
Reads RSA/csv/rsa_benchmark.csv by default and writes RSA/plots/<csv name>.png.
"""
import csv
import sys
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

PLOTS_DIR = Path(__file__).resolve().parent          # RSA/plots
CSV_DIR = PLOTS_DIR.parent / "csv"                    # RSA/csv

csv_path = Path(sys.argv[1]) if len(sys.argv) > 1 else CSV_DIR / "rsa_benchmark.csv"
with open(csv_path) as f:
    rows = list(csv.DictReader(f))

col = lambda name: [float(r[name]) for r in rows]
size = col("plain_bytes")
enc, enc_min, enc_max = col("enc_median_s"), col("enc_min_s"), col("enc_max_s")
dec = col("dec_s")

fig, ax = plt.subplots(2, 2, figsize=(13, 9))

a = ax[0, 0]
a.errorbar(size, enc, yerr=[[m - lo for m, lo in zip(enc, enc_min)],
                            [hi - m for m, hi in zip(enc, enc_max)]],
           fmt="o-", ms=4, capsize=3, label="encryption (median, min-max)")
a.plot(size, dec, "s--", ms=4, label="decryption (check)")
a.set(xscale="log", yscale="log", title="Processing time",
      xlabel="plaintext size (bytes)", ylabel="seconds")
a.set_xscale("log", base=2)

a = ax[0, 1]
a.plot(size, col("enc_MBps"), "o-", ms=4, label="encryption")
a.plot(size, [s / 1e6 / d for s, d in zip(size, dec)], "s--", ms=4, label="decryption")
a.set(yscale="log", title="Throughput", xlabel="plaintext size (bytes)", ylabel="MB/s")
a.set_xscale("log", base=2)

a = ax[1, 0]
a.plot(size, size, "k:", label="plaintext")
a.plot(size, col("cipher_bytes_binary"), "o-", ms=4, label="ciphertext, binary (128 B/block)")
a.plot(size, col("cipher_bytes_file"), "s--", ms=4, label="ciphertext, decimal file")
a.set(yscale="log", title="Ciphertext size", xlabel="plaintext size (bytes)", ylabel="bytes")
a.set_xscale("log", base=2)

a = ax[1, 1]
a.plot(size, col("expansion_binary"), "o-", ms=4, label="binary")
a.plot(size, col("expansion_file"), "s--", ms=4, label="decimal file")
a.axhline(128 / 100, color="gray", ls=":", label="limit 128/100 = 1.28")
a.set(title="Ciphertext expansion (cipher size / plaintext size)",
      xlabel="plaintext size (bytes)", ylabel="factor")
a.set_xscale("log", base=2)

for a in ax.flat:
    a.grid(True, which="both", alpha=0.3)
    a.legend()
fig.suptitle("RSA, 1024-bit key, e = 65537, 100-byte plaintext blocks")
plt.tight_layout()
out = PLOTS_DIR / (csv_path.stem + ".png")
plt.savefig(out, dpi=150)
print(f"saved {out}")
