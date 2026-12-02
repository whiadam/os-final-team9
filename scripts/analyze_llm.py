import re
import csv
import statistics
import math
from pathlib import Path

log = Path("results/part76_mock_server.txt").read_text()

pattern = (
    r"LLM success=(\d+)\s+"
    r"latency_ms=([\d.]+)\s+"
    r"retries=(\d+)\s+"
    r"http=(\d+)\s+"
    r"input_tokens=(\d+)\s+"
    r"output_tokens=(\d+)"
)

rows = re.findall(pattern, log)

if not rows:
    raise SystemExit("No LLM performance records found.")

latencies = []
successes = 0
failures = 0
retries = 0
input_tokens = 0
output_tokens = 0

with open("results/llm_performance.csv", "w") as f:
    writer = csv.writer(f)

    writer.writerow([
        "request", "success", "latency_ms",
        "retries", "http", "input_tokens",
        "output_tokens"
    ])

    for i, row in enumerate(rows, 1):
        success, latency, retry, http, inp, out = row

        writer.writerow([i, *row])

        if int(success):
            successes += 1
            latencies.append(float(latency))
        else:
            failures += 1

        retries += int(retry)
        input_tokens += int(inp)
        output_tokens += int(out)

hits = len(re.findall(r"LLM CACHE HIT", log))
misses = len(re.findall(r"LLM CACHE MISS", log))

def percentile(values, p):
    values = sorted(values)
    return values[max(0, math.ceil(len(values)*p)-1)]

print("=== MOCK LLM PERFORMANCE ===")
print("Total generation attempts:", len(rows))
print("Successful:", successes)
print("Failed:", failures)
print("Retries:", retries)
print("Input tokens:", input_tokens)
print("Output tokens:", output_tokens)

if latencies:
    print(f"Average latency: {statistics.mean(latencies):.3f} ms")
    print(f"Minimum latency: {min(latencies):.3f} ms")
    print(f"Maximum latency: {max(latencies):.3f} ms")
    print(f"P50 latency: {percentile(latencies, .50):.3f} ms")
    print(f"P95 latency: {percentile(latencies, .95):.3f} ms")
    print(f"P99 latency: {percentile(latencies, .99):.3f} ms")

print("Cache hits:", hits)
print("Cache misses:", misses)

if hits + misses:
    print(f"Cache hit rate: {100*hits/(hits+misses):.2f}%")

print("Mode: MOCK")
print("External API charges: None")
