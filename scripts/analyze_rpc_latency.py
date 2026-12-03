import csv
import math
import statistics
import sys
from collections import defaultdict

path = sys.argv[1]
groups = defaultdict(list)
failures = defaultdict(int)

with open(path, newline="") as f:
    for row in csv.DictReader(f):
        key = row["operation"]

        if row["success"] == "1":
            groups[key].append(float(row["latency_ms"]))
        else:
            failures[key] += 1

def percentile(values, p):
    values = sorted(values)
    index = max(0, math.ceil(p * len(values)) - 1)
    return values[index]

print("=== RPC LATENCY STATISTICS ===")

for name in sorted(set(groups) | set(failures)):
    values = groups[name]

    print(f"\nOperation: {name}")
    print(f"Successful requests: {len(values)}")
    print(f"Failed requests: {failures[name]}")

    if not values:
        continue

    print(f"Average: {statistics.mean(values):.3f} ms")
    print(f"Minimum: {min(values):.3f} ms")
    print(f"Maximum: {max(values):.3f} ms")
    print(f"p50: {percentile(values, 0.50):.3f} ms")
    print(f"p95: {percentile(values, 0.95):.3f} ms")
    print(f"p99: {percentile(values, 0.99):.3f} ms")
