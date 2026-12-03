import re
from pathlib import Path
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

files = [
    "results/part73_history_cache.txt",
    "results/part73_bot_cache.txt"
]

names = ["History Cache", "LLM Response Cache"]
hits, misses, evictions = [], [], []

for filename in files:
    content = Path(filename).read_text()

    for metric, values in [
        ("Hits", hits),
        ("Misses", misses),
        ("Evictions", evictions)
    ]:
        match = re.search(
            rf"\b{metric}\s*:\s*(\d+)",
            content
        )
        if not match:
            raise ValueError(f"Missing {metric}: {filename}")
        values.append(int(match.group(1)))

x = np.arange(len(names))
width = 0.25

plt.figure(figsize=(10, 6))
plt.bar(x-width, hits, width, label="Hits")
plt.bar(x, misses, width, label="Misses")
plt.bar(x+width, evictions, width, label="Evictions")
plt.xticks(x, names)
plt.ylabel("Number of Events")
plt.title("Cache Performance Comparison")
plt.legend()
plt.tight_layout()
plt.savefig("results/cache_comparison.png", dpi=200)
plt.close()

rates = [
    100*h/(h+m) if h+m else 0
    for h,m in zip(hits,misses)
]

plt.figure(figsize=(8, 5))
bars = plt.bar(names, rates)
plt.bar_label(bars, fmt="%.2f%%")
plt.ylim(0, 100)
plt.ylabel("Cache Hit Rate (%)")
plt.title("History and LLM Cache Hit Rates")
plt.tight_layout()
plt.savefig("results/cache_hit_rate.png", dpi=200)
plt.close()

print("Cache comparison graph generated.")
print("Cache hit rate graph generated.")
