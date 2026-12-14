"""Plot: own square-and-multiply (rsa::modPow) vs. GMP mpz_powm.

Usage: python3 RSA/plots/plot_modpow.py [csv file]
Reads RSA/csv/rsa_modpow.csv by default and writes RSA/plots/<csv name>.png.
"""
import csv
import sys
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

PLOTS_DIR = Path(__file__).resolve().parent          # RSA/plots
CSV_DIR = PLOTS_DIR.parent / "csv"                    # RSA/csv

csv_path = Path(sys.argv[1]) if len(sys.argv) > 1 else CSV_DIR / "rsa_modpow.csv"
with open(csv_path) as f:
    rows = list(csv.DictReader(f))

bits = [int(r["key_bits"]) for r in rows]
labels = [str(b) for b in bits]
x = range(len(bits))
w = 0.38

fig, ax = plt.subplots(1, 2, figsize=(13, 5))
for a, op, title in [(ax[0], "enc", "Encryption C = M^e mod n (e = 65537)"),
                     (ax[1], "dec", "Decryption M = C^d mod n")]:
    own = [float(r[f"{op}_own_us"]) for r in rows]
    gmp = [float(r[f"{op}_gmp_us"]) for r in rows]
    a.bar([i - w / 2 for i in x], own, w, label="own modPow (square-and-multiply)")
    a.bar([i + w / 2 for i in x], gmp, w, label="GMP mpz_powm")
    for i, r in enumerate(rows):
        a.text(i, max(own[i], gmp[i]) * 1.15, f"x{float(r[f'{op}_ratio']):.1f}",
               ha="center", fontsize=9)
    a.set(yscale="log", title=title, xlabel="key size (bits of n)",
          ylabel="time per operation (microseconds)")
    a.set_xticks(list(x))
    a.set_xticklabels(labels)
    a.grid(True, axis="y", which="both", alpha=0.3)
    a.legend()

fig.suptitle("Own modular exponentiation vs. GMP (median, labels: own / GMP)")
plt.tight_layout()
out = PLOTS_DIR / (csv_path.stem + ".png")
plt.savefig(out, dpi=150)
print(f"saved {out}")
