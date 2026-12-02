import re
import csv
import math
from pathlib import Path
from statistics import mean

content = Path(
    "results/part76_mock_server.txt"
).read_text()

pattern = (
    r"LLM success=(\d+)\s+"
    r"latency_ms=([\d.]+)\s+"
    r"retries=(\d+)\s+"
    r"http=(\d+)\s+"
    r"input_tokens=(\d+)\s+"
    r"output_tokens=(\d+)"
)

rows = []

for match in re.finditer(pattern, content):
    success, latency, retries, http, inp, out = match.groups()

    rows.append([
        int(success),
        float(latency),
        int(retries),
        int(http),
        int(inp),
        int(out)
    ])

with open("results/llm_performance.csv", "w") as f:
    writer = csv.writer(f)
    writer.writerow([
        "success", "latency_ms", "retries",
        "http_status", "input_tokens", "output_tokens"
    ])
    writer.writerows(rows)

latencies = sorted(r[1] for r in rows if r[0] == 1)

hits = len(re.findall(r"LLM CACHE HIT\b", content))
misses = len(re.findall(r"LLM CACHE MISS\b", content))

def percentile(values, p):
    return values[max(0, math.ceil(len(values)*p)-1)]

print("=== LLM PERFORMANCE REPORT ===")
print("Mode: MOCK")
print("Backend requests:", len(rows))
print("Successful:", sum(r[0] for r in rows))
print("Failed:", sum(r[0] == 0 for r in rows))
print("Retries:", sum(r[2] for r in rows))
print("Cache hits:", hits)
print("Cache misses:", misses)

if hits + misses:
    print(f"Cache hit rate: {hits/(hits+misses)*100:.2f}%")

if latencies:
    print(f"Average latency: {mean(latencies):.3f} ms")
    print(f"P50 latency: {percentile(latencies, .50):.3f} ms")
    print(f"P95 latency: {percentile(latencies, .95):.3f} ms")
    print(f"P99 latency: {percentile(latencies, .99):.3f} ms")
else:
    print("No successful backend latency samples found.")

print("Input tokens:", sum(r[4] for r in rows))
print("Output tokens:", sum(r[5] for r in rows))
print("Mock mode does not measure real API token usage.")
print("CSV saved to results/llm_performance.csv")
