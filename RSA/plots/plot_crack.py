"""Plot for the RSA cryptanalysis (assignment point 9).

Usage: python3 RSA/plots/plot_crack.py [csv file]
Reads RSA/csv/rsa_crack.csv by default and writes RSA/plots/<csv name>.png.
"""
import csv
import sys
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

PLOTS_DIR = Path(__file__).resolve().parent          # RSA/plots
CSV_DIR = PLOTS_DIR.parent / "csv"                    # RSA/csv

csv_path = Path(sys.argv[1]) if len(sys.argv) > 1 else CSV_DIR / "rsa_crack.csv"
with open(csv_path) as f:
    rows = list(csv.DictReader(f))

bits = [int(r["bits"]) for r in rows]
median = [float(r["median_s"]) for r in rows]
low = [float(r["min_s"]) for r in rows]
high = [float(r["max_s"]) for r in rows]
tries = [int(r["median_tries"]) for r in rows]

# Theory: worst case 2^(bits/2) / 2 tries, at the speed of the largest measured key
ns_per_try = float(rows[-1]["ns_per_try"])
theory_bits = list(range(4, 129, 4))
theory = [2 ** (b / 2) / 2 * ns_per_try / 1e9 for b in theory_bits]

fig, ax = plt.subplots(1, 2, figsize=(13, 5))

a = ax[0]
a.errorbar(bits, median, yerr=[[m - lo for m, lo in zip(median, low)],
                               [hi - m for m, hi in zip(median, high)]],
           fmt="o-", ms=4, capsize=3, label="measured (median, min-max)")
a.plot(theory_bits, theory, "k:", label=f"estimate 2^(bits/2)/2 x {ns_per_try:.1f} ns")
for limit, name in [(1, "1 second"), (3600, "1 hour"), (365.25 * 24 * 3600, "1 year")]:
    a.axhline(limit, color="gray", lw=0.8)
    a.text(5, limit * 1.5, name, color="gray")
a.set(yscale="log", title="Time to find the private key", xlabel="key size (bits of n)",
      ylabel="seconds")

a = ax[1]
a.plot(bits, tries, "o-", ms=4, label="measured")
a.plot(bits, [2 ** (b / 2) / 2 for b in bits], "k:", label="worst case 2^(bits/2)/2")
a.set(yscale="log", title="Number of trial divisions", xlabel="key size (bits of n)",
      ylabel="divisions")

for a in ax:
    a.grid(True, which="both", alpha=0.3)
    a.legend()
fig.suptitle("Brute force attack on RSA (trial division of n)")
plt.tight_layout()
out = PLOTS_DIR / (csv_path.stem + ".png")
plt.savefig(out, dpi=150)
print(f"saved {out}")
