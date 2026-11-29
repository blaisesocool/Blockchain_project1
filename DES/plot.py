import sys
from pathlib import Path

import matplotlib
matplotlib.use("Agg")                      # no window, just save the file
import matplotlib.pyplot as plt
import pandas as pd

csv_path = Path(sys.argv[1] if len(sys.argv) > 1 else "des_benchmark.csv")
df = pd.read_csv(csv_path)
print(df.to_markdown(index=False))         # table for the report

fig, ax = plt.subplots(1, 3, figsize=(15, 4))

ax[0].loglog(df.bytes, df.seconds, "o-", base=2)
ax[0].set(title="Encryption time", xlabel="message size (bytes)", ylabel="seconds")

ax[1].semilogx(df.bytes, df.throughput_MBps, "o-", base=2)
ax[1].set(title="Throughput", xlabel="message size (bytes)", ylabel="MB/s")

ax[2].semilogx(df.bytes, df.ns_per_block, "o-", base=2)
ax[2].set(title="Time per block", xlabel="message size (bytes)", ylabel="ns / 8-byte block")

for a in ax:
    a.grid(True, which="both", alpha=0.3)

plt.tight_layout()
out = csv_path.with_suffix(".png")
plt.savefig(out, dpi=150)
print(f"saved {out}")