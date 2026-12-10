#!/usr/bin/env python3
"""Summarize paired runtime measurements and the independently built A/A control."""
import argparse
from collections import Counter
import csv
import hashlib
from itertools import chain
import json
import math
from pathlib import Path
import random
import statistics

METRICS = {
    "cpu_ns_per_read": ("ns/read", "lower"),
    "worker_cpu_ns_per_read": ("ns/read", "lower"),
    "stock_p99_ns": ("ns", "lower"),
    "cycles_per_op": ("cycles/op", "lower"),
    "instructions_per_op": ("instructions/op", "lower"),
    "cpu_ns_per_op": ("ns/op", "lower"),
    "voluntary_ctx_switches_per_op": ("switches/op", "lower"),
    "involuntary_ctx_switches_per_op": ("switches/op", "lower"),
    "elapsed_ns": ("ns", "lower"),
    "wall_ns_per_op": ("ns/op", "lower"),
    "latency_p50_ns": ("ns (p50)", "lower"),
    "latency_p99_ns": ("ns (p99)", "lower"),
    "latency_p999_ns": ("ns (p99.9)", "lower"),
    "latency_max_ns": ("ns (max)", "lower"),
    "first_child_mean_ns": ("ns (mean)", "lower"),
    "pool_spins_waited_p50": ("polls (p50)", "lower"),
    "pool_spins_waited_p99": ("polls (p99)", "lower"),
    "pool_spins_waited_mean": ("polls (mean)", "lower"),
    "resume_p99_ns": ("ns (p99)", "lower"),
    "ns_per_round_trip": ("ns/round trip", "lower"),
    "ops_per_sec": ("ops/s", "higher"),
    "tasks_per_sec": ("tasks/s", "higher"),
    "bursts_per_sec": ("bursts/s", "higher"),
}


def quantile(values, fraction):
    ordered = sorted(values)
    scaled = (len(ordered) - 1) * fraction
    index = int(scaled)
    part = scaled - index
    return ordered[index] + (ordered[min(index + 1, len(ordered) - 1)] - ordered[index]) * part


def estimate(pairs, seed, difference=False):
    rng = random.Random(int.from_bytes(hashlib.sha256(seed.encode()).digest()[:8]))
    a, comparison = map(list, zip(*pairs, strict=True))
    if not difference and (min(a) <= 0 or min(comparison) <= 0):
        return None
    effect = (lambda base, tip: tip - base) if difference else (lambda base, tip: tip / base)
    ratios = []
    for _ in range(20_000):
        indices = rng.choices(range(len(a)), k=len(a))
        ratios.append(effect(statistics.median(a[index] for index in indices),
                             statistics.median(comparison[index] for index in indices)))
    return effect(statistics.median(a), statistics.median(comparison)), quantile(ratios, 0.025), quantile(ratios, 0.975)


def load(directories):
    by_case = {}
    for directory in directories:
        for line in (directory / "samples.jsonl").read_text().splitlines():
            record = json.loads(line)
            if record["iteration"] < 0:
                continue
            workers = record.get("workers")
            records = (by_case.setdefault(record["case"], {}).setdefault(workers, {})
                       .setdefault(record["phase"], {}))
            key = record["iteration"], record["arm"]
            if key in records:
                raise RuntimeError(f"overlapping attempts in {directory}: {record['case']}:{record['phase']}:{key}")
            records[key] = record
    return {(case if len(counts) == 1 else f"{case} (workers={workers})"): phases
            for case, counts in by_case.items() for workers, phases in counts.items()}


def paired(records, comparison, metric):
    all_indices = sorted({index for index, _ in records})
    pairs = []
    for index in all_indices:
        group = [records.get((index, arm), {}) for arm in ("A", comparison)]
        if not all(arm.get("status") == "ok" for arm in group):
            continue
        a, b = [arm["result"] for arm in group]
        if a["metric"] != b["metric"]:
            raise RuntimeError(f"primary metric changed between arms: {a['metric']} and {b['metric']}")
        if metric in a and metric in b:
            pairs.append((a[metric], b[metric]))
    return pairs


def describe(values):
    if not values:
        return "—"
    return f"{statistics.median(values):.3f} [{quantile(values, 0.1):.3f}, {quantile(values, 0.9):.3f}]"


def describe_verdict(control, runs, metric, label, direction="lower", difference=False):
    aa = paired(control, "A2", metric)
    ab = paired(runs, "B", metric)
    cal = estimate(aa, label + " aa", difference) if len(aa) >= 10 else None
    est = estimate(ab, label + " ab", difference) if len(ab) >= 10 else None
    if not cal:
        return aa, ab, cal, est, None, "control unavailable"

    # Put both signed effects around zero. The additive path supports counts
    # that can be zero. It uses the A/A spread in the metric's native unit.
    centered = (lambda value: value) if difference else math.log
    floor = quantile([abs(b - a) if difference else abs(math.log(b / a)) for a, b in aa], 0.90)
    minimum = 0 if difference else math.log1p(0.01)
    floor = max(minimum, floor)
    aa_effect, aa_lo, aa_hi = map(centered, cal)
    # A centered interval may exclude 1 by chance across a battery. Flag a
    # directional shift when the interval excludes 1 and the point estimate
    # reaches half the individual-pair envelope, or the entire interval
    # lies outside a 1% practical-equivalence region.
    biased = (aa_lo > minimum or aa_hi < -minimum) or (
        not aa_lo <= 0 <= aa_hi and abs(aa_effect) >= floor / 2
    )
    if biased:
        verdict = "control shifted"
    elif est is None:
        verdict = "A/B incomplete"
    elif centered(est[1]) > floor:
        verdict = "slower" if direction == "lower" else "faster"
    elif centered(est[2]) < -floor:
        verdict = "faster" if direction == "lower" else "slower"
    else:
        verdict = "same within measured noise"
    return aa, ab, cal, est, floor if difference else math.expm1(floor), verdict


def formatted_ratio(ratio):
    return "—" if not ratio else f"{ratio[0]:.4f} [{ratio[1]:.4f}, {ratio[2]:.4f}]"


def count_status(runs, arm):
    counts = Counter(row["status"] for (_, which), row in runs.items() if which == arm)
    return ", ".join(f"{count} {state}" for state, count in sorted(counts.items())) or "—"


def show_table(data):
    right = "B" if any("ab" in phases for phases in data.values()) else "A2"
    print(f"| Case | Unit | Better | A median [p10, p90] | {right} median [p10, p90] | B/A or B−A [95% CI] | A2/A or A2−A [95% CI] | Noise floor | Verdict |")
    print("| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | --- |")
    for case, phases in data.items():
        control, runs = (phases.get(name, {}) for name in ("control", "ab"))
        measurements = [record["result"] for record in chain(control.values(), runs.values())
                        if record["status"] == "ok"]
        keys = {key for result in measurements for key in result if key in METRICS}
        primary_metrics = {result["metric"] for result in measurements}
        assert len(primary_metrics) < 2, (case, primary_metrics)
        primary_stats = {result.get("primary_stat") for result in measurements}
        assert len(primary_stats) < 2, (case, primary_stats)
        primary_stat = next(iter(primary_stats), None)
        keys.discard(primary_stat)
        for metric in ["value"] + sorted(keys):
            label = case if metric == "value" else f"{case} · {metric}"
            stat = primary_stat if metric == "value" else metric
            difference = (stat is not None and (
                stat.endswith("_ctx_switches_per_op") or stat.startswith(("latency_", "pool_spins_waited_"))
            ) and any(entry.get(metric) == 0 for entry in measurements))
            fallback_unit = "ns (p99)" if any("p99_ns" in entry for entry in measurements) else (
                next(iter(primary_metrics), "—"))
            unit, direction = METRICS.get(stat, (fallback_unit, "lower"))
            aa, ab, cal, est, floor, verdict = describe_verdict(control, runs, metric, label,
                                                              direction, difference)
            if not runs and verdict == "A/B incomplete":
                verdict = "control accepted"
            window = ab if right == "B" else aa
            a, b = map(list, zip(*window, strict=True)) if window else ([], [])
            floor_str = "—" if floor is None else (f"{floor:.4f} {unit}" if difference else f"{floor * 100:.2f}%")
            format_effect = (lambda effect: "—" if effect is None else
                             f"Δ {effect[0]:+.4f} [{effect[1]:+.4f}, {effect[2]:+.4f}]") if difference else formatted_ratio
            print(f"| {label} | {unit} | {direction} | {describe(a)} | {describe(b)} | {format_effect(est)} | "
                  f"{format_effect(cal)} | {floor_str} | {verdict} |")
            yield (case, metric, est, verdict, direction, difference, unit)
    print("\n| Case | A/A A | A/A A2 | A/B A | A/B B |\n| --- | --- | --- | --- | --- |")
    for case, phases in data.items():
        control, runs = (phases.get(name, {}) for name in ("control", "ab"))
        statuses = [count_status(records, arm) for records, arm in
                    ((control, "A"), (control, "A2"), (runs, "A"), (runs, "B"))]
        print("| " + " | ".join([case] + statuses) + " |")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("results", type=Path, nargs="+")
    cli.add_argument("--csv", type=Path)
    opts = cli.parse_args()
    rows = list(show_table(load(opts.results)))
    if opts.csv:
        with opts.csv.open("w") as stream:
            writer = csv.writer(stream)
            writer.writerow(["case", "metric", "ratio", "lower", "upper", "verdict", "direction", "unit",
                             "delta", "delta_lower", "delta_upper"])
            empty = (None, None, None)
            for case, metric, est, verdict, direction, difference, unit in rows:
                effect = est or empty
                writer.writerow([case, metric, *(empty if difference else effect), verdict, direction, unit,
                                 *(effect if difference else empty)])
