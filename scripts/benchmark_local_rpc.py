import socket
import time
import csv
import sys
import statistics
import math

socket_path = sys.argv[1]
count = 200
rows = []
latencies = []

benchmark_start = time.perf_counter()

for i in range(count):
    request = (
        f"EVENT user=1 ip=127.0.0.1 "
        f"action=BENCHMARK detail=Request {i}"
    )

    start = time.perf_counter()
    success = 0

    try:
        with socket.socket(
            socket.AF_UNIX, socket.SOCK_STREAM
        ) as client:
            client.settimeout(5)
            client.connect(socket_path)
            client.sendall(request.encode())
            client.shutdown(socket.SHUT_WR)

            response = b""

            while True:
                data = client.recv(4096)
                if not data:
                    break
                response += data

            success = int(response.strip() == b"OK")

    except OSError:
        success = 0

    latency = (time.perf_counter() - start) * 1000

    rows.append(["LogEvent", latency, success])

    if success:
        latencies.append(latency)

elapsed = time.perf_counter() - benchmark_start

with open("results/local_rpc_latency.csv", "w", newline="") as f:
    writer = csv.writer(f)
    writer.writerow(["operation", "latency_ms", "success"])
    writer.writerows(rows)

print("=== LOCAL RPC BENCHMARK ===")
print("Total requests:", count)
print("Successful:", len(latencies))
print("Failed:", count - len(latencies))
print(f"Elapsed: {elapsed:.4f} seconds")
print(f"Throughput: {len(latencies)/elapsed:.2f} RPC/sec")

if latencies:
    latencies.sort()

    def percentile(p):
        return latencies[math.ceil(p * len(latencies)) - 1]

    print(f"Average: {statistics.mean(latencies):.4f} ms")
    print(f"p50: {percentile(0.50):.4f} ms")
    print(f"p95: {percentile(0.95):.4f} ms")
    print(f"p99: {percentile(0.99):.4f} ms")

print("Results saved to results/local_rpc_latency.csv")
