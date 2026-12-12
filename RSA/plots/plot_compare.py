"""Plots for the comparison RSA vs DES (assignment point 7).

Usage: python3 RSA/plots/plot_compare.py [csv file]
Reads RSA/csv/rsa_vs_des.csv by default and writes RSA/plots/<csv name>.png.
"""
import csv
import sys
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

PLOTS_DIR = Path(__file__).resolve().parent          # RSA/plots
CSV_DIR = PLOTS_DIR.parent / "csv"                    # RSA/csv

csv_path = Path(sys.argv[1]) if len(sys.argv) > 1 else CSV_DIR / "rsa_vs_des.csv"
with open(csv_path) as f:
    rows = list(csv.DictReader(f))

col = lambda name: [float(r[name]) for r in rows]
size = col("plain_bytes")
des_enc, des_dec = col("des_enc_s"), col("des_dec_s")
rsa_enc, rsa_dec = col("rsa_enc_s"), col("rsa_dec_s")

fig, ax = plt.subplots(2, 2, figsize=(13, 9))

# 1) time
a = ax[0, 0]
a.plot(size, des_enc, "o-", color="tab:blue", ms=4, label="DES encryption")
a.plot(size, des_dec, "o--", color="tab:blue", ms=4, alpha=0.6, label="DES decryption")
a.plot(size, rsa_enc, "s-", color="tab:red", ms=4, label="RSA encryption")
a.plot(size, rsa_dec, "s--", color="tab:red", ms=4, alpha=0.6, label="RSA decryption")
a.set(yscale="log", title="Processing time", xlabel="plaintext size (bytes)", ylabel="seconds")

# 2) throughput
a = ax[0, 1]
a.plot(size, [s / 1e6 / t for s, t in zip(size, des_enc)], "o-", color="tab:blue", ms=4,
       label="DES encryption")
a.plot(size, [s / 1e6 / t for s, t in zip(size, des_dec)], "o--", color="tab:blue", ms=4,
       alpha=0.6, label="DES decryption")
a.plot(size, [s / 1e6 / t for s, t in zip(size, rsa_enc)], "s-", color="tab:red", ms=4,
       label="RSA encryption")
a.plot(size, [s / 1e6 / t for s, t in zip(size, rsa_dec)], "s--", color="tab:red", ms=4,
       alpha=0.6, label="RSA decryption")
a.set(yscale="log", title="Throughput", xlabel="plaintext size (bytes)", ylabel="MB/s")

# 3) ciphertext size
a = ax[1, 0]
a.plot(size, size, "k:", label="plaintext")
a.plot(size, col("des_cipher_bytes"), "o-", color="tab:blue", ms=4, label="DES ciphertext")
a.plot(size, col("rsa_cipher_bytes"), "s-", color="tab:red", ms=4, label="RSA ciphertext")
a.set(yscale="log", title="Ciphertext size", xlabel="plaintext size (bytes)", ylabel="bytes")

# 4) how many times slower/faster RSA is than DES
a = ax[1, 1]
a.plot(size, col("rsa_enc_vs_des"), "s-", color="tab:purple", ms=4, label="encryption")
a.plot(size, col("rsa_dec_vs_des"), "s--", color="tab:purple", ms=4, label="decryption")
a.axhline(1, color="gray", ls=":", label="same speed")
a.set(yscale="log", title="RSA time / DES time (>1: RSA slower)",
      xlabel="plaintext size (bytes)", ylabel="factor")

for a in ax.flat:
    a.set_xscale("log", base=2)
    a.grid(True, which="both", alpha=0.3)
    a.legend()
fig.suptitle("Our DES (ECB) vs our RSA (1024 bit, e = 65537), same messages, same machine")
plt.tight_layout()
out = PLOTS_DIR / (csv_path.stem + ".png")
plt.savefig(out, dpi=150)
print(f"saved {out}")
