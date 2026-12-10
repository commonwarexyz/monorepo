#!/usr/bin/env python3
"""Summarize the endpoint samples used to diagnose the ping4 control spread."""

from collections import Counter
import csv
import json
from statistics import median

from campaign import ROOT
from report import output_csv


def locations(samples):
    workers, cpus = Counter(), Counter()
    for sample in samples:
        workers[sample["worker"]] += sample["samples"]
        cpus[sample["cpu"]] += sample["samples"]
    return workers, cpus


def label(counts):
    return " ".join(f"{key}:{count}" for key, count in sorted(counts.items()))


def placement(path, fixture):
    runs, details = [], []
    for line in path.read_text().splitlines():
        row = json.loads(line)
        if row["iteration"] < 0 or row["status"] != "ok":
            continue
        result = row["result"]
        prefix = {
            "fixture": fixture, "workers": row["workers"], "arm": row["arm"],
            "block": row["iteration"], "slot": row["slot"], "ns_per_op": result["value"],
        }
        clients = set()
        same_worker = 0
        for i, lane in enumerate(result["lanes"]):
            cw, cc = locations(lane["client"])
            rw, rc = locations(lane["responder"])
            client = cw.most_common(1)[0][0]
            responder = rw.most_common(1)[0][0]
            clients.add(client)
            same_worker += client == responder
            details.append({
                **prefix, "lane": i + 1, "seed_worker": lane.get("seed"),
                "operations": lane["operations"], "mean_rtt_ns": lane["mean_rtt_ns"],
                "client_workers": label(cw), "responder_workers": label(rw),
                "client_cpus": label(cc), "responder_cpus": label(rc),
                "dominant_pair_same_worker": client == responder,
            })
        runs.append({
            **prefix, "distinct_dominant_client_workers": len(clients),
            "pairs_with_same_dominant_worker": same_worker,
            "mean_rtt_ns": result["ns_per_round_trip"],
            "cores_equivalent": result["cpu_ns_per_op"] / result["value"],
            "voluntary_per_op": result["voluntary_ctx_switches_per_op"],
            "involuntary_per_op": result["involuntary_ctx_switches_per_op"],
        })
    return runs, details


def main():
    directory = ROOT / "R5" / "ping4-v2"
    originals, original_lanes = placement(directory / "trace" / "samples.jsonl", "traced original")
    redesigned, redesigned_lanes = placement(directory / "samples.jsonl", "v2")
    output_csv(directory / "placements.csv", originals + redesigned)
    output_csv(directory / "lanes.csv", original_lanes + redesigned_lanes)
    with (directory / "historical-controls.csv").open() as file:
        historical = list(csv.DictReader(file))
    lines = [
        "# Ping4 control and lane placement", "",
        "| Original uninstrumented controls | Measured processes | 70–84 ns/op | 85–99 ns/op | 100–124 ns/op | Outside these bands | Median active cores | Median voluntary switches per million ops |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for workers in (2, 4, 8):
        rows = [r for r in historical if int(r["workers"]) == workers]
        values = [float(r["primary_ns_per_op"]) for r in rows]
        bands = [sum(lo <= n < hi for n in values) for lo, hi in ((70, 85), (85, 100), (100, 125))]
        cores = median(float(r["cores_equivalent"]) for r in rows)
        voluntary = median(float(r["voluntary_per_op"]) for r in rows) * 1_000_000
        lines.append(f"| {workers} workers | {len(rows)} | {bands[0]} | {bands[1]} | {bands[2]} | "
                     f"{len(rows) - sum(bands)} | {cores:.3f} | {voluntary:.3f} |")
    lines.extend([
        "", "The trace samples each endpoint's runtime thread and Linux CPU once per 2,048 channel "
        "round trips. The dominant worker is the thread with the most samples for an endpoint. "
        "These are independent endpoint samples and do not prove that a specific pair of polls overlapped.",
        "",
        "| Fixture | Workers | Arm | Processes | Dominant client workers per process | Same-worker pairs per process | Median ns/op [min, max] |",
        "| --- | ---: | --- | ---: | --- | --- | ---: |",
    ])
    for name, runs in (("traced original", originals), ("v2", redesigned)):
        coordinates = sorted({(r["workers"], r["arm"]) for r in runs})
        for workers, arm in coordinates:
            rows = [r for r in runs if r["workers"] == workers and r["arm"] == arm]
            clients = Counter(r["distinct_dominant_client_workers"] for r in rows)
            same = Counter(r["pairs_with_same_dominant_worker"] for r in rows)
            time = [r["ns_per_op"] for r in rows]
            lines.append(f"| {name} | {workers} | {arm} | {len(rows)} | {label(clients)} | "
                         f"{label(same)} | {median(time):.2f} [{min(time):.2f}, {max(time):.2f}] |")
    lines.extend(["", "In the count columns, `key:count` means that many processes had that number "
                  "of workers or pairs. See `lanes.csv` for the worker and CPU maps by endpoint, "
                  "and `summary.md` for v2 timing comparisons and K/K2 noise floors."])
    (directory / "placement.md").write_text("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
