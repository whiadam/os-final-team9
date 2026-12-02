import csv
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

with open("results/llm_performance.csv") as f:
    rows = list(csv.DictReader(f))

rows = [r for r in rows if r["success"] == "1"]

if not rows:
    raise SystemExit("No successful requests to plot.")

requests = [int(r["request"]) for r in rows]
latencies = [float(r["latency_ms"]) for r in rows]

plt.figure(figsize=(10, 5))
plt.plot(requests, latencies, marker="o")
plt.xlabel("Request Number")
plt.ylabel("Latency (ms)")
plt.title("Mock LLM Response Latency")
plt.grid(alpha=0.3)
plt.tight_layout()
plt.savefig("results/llm_latency.png", dpi=200)
plt.close()

print("Graph saved: results/llm_latency.png")
