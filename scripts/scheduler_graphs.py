import csv
import matplotlib

matplotlib.use("Agg")

import matplotlib.pyplot as plt

with open("results/scheduler_results.csv") as f:
    rows = list(csv.DictReader(f))

for metric, title, filename in [
    (
        "avg_wait_ms",
        "Average Queue Waiting Time",
        "average_wait.png"
    ),
    (
        "avg_service_ms",
        "Average Service Time",
        "average_service.png"
    ),
    (
        "avg_latency_ms",
        "Average Response Latency",
        "average_latency.png"
    ),
    (
        "p95_latency_ms",
        "95th Percentile Response Latency",
        "p95_latency.png"
    ),
    (
        "rejected",
        "Rejected Requests",
        "rejected_requests.png"
    )
]:
    labels = [
        r["mode"] + "\n" + r["type"]
        for r in rows
    ]

    values = [
        float(r[metric])
        for r in rows
    ]

    fig, ax = plt.subplots(figsize=(9, 5))

    bars = ax.bar(
        labels,
        values,
        color=[
            "#64748b",
            "#94a3b8",
            "#2563eb",
            "#9333ea"
        ]
    )

    ax.set_title(title)
    ax.set_ylabel(
        "Requests" if metric == "rejected"
        else "Milliseconds"
    )

    ax.bar_label(bars, fmt="%.2f")
    ax.grid(axis="y", alpha=0.2)
    ax.margins(y=0.15)

    fig.tight_layout()
    fig.savefig("results/" + filename, dpi=200)

    plt.close(fig)

    print("Created:", filename)

print("All performance graphs generated.")
