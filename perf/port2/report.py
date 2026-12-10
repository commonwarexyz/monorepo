#!/usr/bin/env python3
"""Report the primary paired timing ratios and per-process secondary metrics."""

import argparse
from collections import Counter
import csv
import json
import math
from pathlib import Path
from statistics import median

from campaign import MIN_VALID, cell_id, load_rows, primary_value, round_directory
from analyze import estimate, formatted_ratio, quantile

CONTRASTS = {
    "R1": (("Pa", "K"), ("Pab", "Pa"), ("Pabc", "Pab"), ("P", "Pabc"),
           ("X1", "P"), ("X2", "X1")),
    "R2": (("X3", "X2"), ("X3c", "X2"), ("X3c", "X3"), ("X5", "K"), ("X2", "P")),
    "R3": (("X4", "X3"), ("X9", "K"), ("X9", "X3")),
    "R4": (("X7", "K"), ("X8", "X3"), ("X3", "K")),
    "R5": (("X1", "P"), ("X2", "X1"), ("X3c", "X2"), ("P", "Pabc"),
           ("X3", "X2"), ("X3c", "X3"), ("X5", "K"), ("X9", "P")),
    "R5-ping4-v2": (("X3c", "K"), ("X9", "K")),
    "R6": (("X7", "K"), ("X7b", "X7"), ("X7b", "K"), ("X8b", "X3c")),
    "R6-supplement": (("X7b", "X7"), ("X8b", "X3c")),
    "R7-Q2": (("t1", "X3c"), ("t1-noc", "t1"), ("t2-noc", "S2"), ("t2", "t2-noc")),
    "R7-Q3": (("x7c", "X7b"), ("x7c", "K"), ("X7b", "K")),
    "R7-Q4": (("t1", "X3c"), ("t2", "X3c")),
    "R8": (("X5", "K"), ("t1", "t1-noc"), ("t1-noc", "X5"), ("S2", "x7c")),
}

QUESTIONS = {
    "R1": "Attribution of #5634 and D",
    "R2": "Time-paced global checks and busy shares",
    "R3": "Spawn ordering and placement",
    "R4": "Time-paced service turns",
    "R5": "Codec attribution, the two-worker pool, and yield cost",
    "R5-ping4-v2": "Four independent channel round trips with controlled placement",
    "R6": "Revised time-paced service turns",
    "R6-supplement": "Sleeper periods and placement-controlled ping",
    "R7-Q2": "Revised global queue pacing",
    "R7-Q3": "Re-timing deadline-capped polling batches",
    "R7-Q4": "Jittered offload bursts",
    "R8": "Jittered offload burst attribution",
}

ATTRIBUTION_NOTE = {
    "R1": "Pa/K adds (a), Pab/Pa adds (b), Pabc/Pab adds (c), and P/Pabc adds (d). X1/P replaces (d) with fixed D. X2/X1 removes (b) while keeping fixed D.",
    "R2": "X3/X2 replaces the busy share with time pacing. X3c/X2 adds time pacing alongside the busy share, and X3c/X3 isolates the busy share under time pacing. X5/K adds time pacing on K.",
    "R3": "X4/X3 isolates A+. X9/K adds D, T, and the idle-aware spawn placement together. X9/X3 compares two complete policies.",
    "R4": "X7/K and X8/X3 isolate time-paced service turns on their two respective baselines. P participates in each randomized block so P comparisons are paired.",
    "R5": "For codec streams, X1/P swaps the last-searcher gate for fixed D, X2/X1 removes the hand-over, and X3c/X2 adds time pacing while retaining the busy share. On the two-worker pool, X5/K isolates time pacing and X3c/X3 isolates busy share when pacing is present. On yield and self-wake, compare X3 and X3c with X2 to see what travels with their pacing and share choices.",
    "R5-ping4-v2": "Four ordinary clients rendezvous on distinct pool workers before spawning their responders. The pairs run continuously across a shared time boundary. Each comparison retains the same channel implementation and fresh K/K2 control. The endpoint samples report where the tasks actually ran.",
    "R6": "X7b/X7 measures the S revision on K. X7b/K and X8b/X3c measure revised S on their respective bases.",
    "R6-supplement": "The timer cells vary the requested sleep at fixed 10 μs load polls and four workers. Ping uses the placement-controlled R5 fixture. X7b/X7 measures the deadline cap on K, and X8b/X3c measures revised S on X3c.",
    "R7-Q2": "t1/X3c compares the revised mirror-first pacing and global-queue occupancy path with X3c. t1-noc/t1 removes the busy share. t2-noc/S2 adds per-pass pacing to the same deadline-capped scheduler. t2/t2-noc adds the busy share on that base.",
    "R7-Q3": "x7c/X7b measures re-timing capped polling batches on K. Both variants include the service-turn change and deadline cap.",
    "R7-Q4": "The same native producer and hashing workers run under jittered runtime leader polls. t1 and t2 include their busy-share variants. t2 also includes the deadline-capped service turns.",
    "R8": "X5/K isolates the original time pacing on K. t1/t1-noc isolates the busy share on the revised paced base. x7c adds deadline-capped re-timed service turns to K. S2 has those service turns with the X2 scheduler and the busy-share revert.",
}

LATENCY = ("p50_ns", "p99_ns", "p999_ns", "max_ns")


def paired(rows, base, candidate, count):
    measurements = []
    for index in range(count):
        pair = [rows[index, arm] for arm in (base, candidate)]
        if all(row["status"] == "ok" and primary_value(row) > 0 for row in pair):
            measurements.append(tuple(primary_value(row) for row in pair))
    return measurements


def calibrate(pairs, name):
    if len(pairs) < MIN_VALID:
        return None, None, False
    point, lo, hi = effect = estimate(pairs, name)
    practical = math.log1p(0.01)
    floor = max(practical, quantile([abs(math.log(b / a)) for a, b in pairs], 0.90))
    shifted = (math.log(lo) > practical or math.log(hi) < -practical or
               (not lo <= 1 <= hi and abs(math.log(point)) >= floor / 2))
    return effect, floor, shifted


def stats(values):
    return (median(values), quantile(values, .10), quantile(values, .90)) if values else (None,) * 3


def number(value, precision=2):
    return "—" if value is None else f"{value:.{precision}f}"


def spread(values):
    point, low, high = values
    return "—" if point is None else f"{point:.2f} [{low:.2f}, {high:.2f}]"


def primary_unit(cell, successful):
    if successful and "primary_stat" in successful[0]["result"]:
        return "ns p99"
    if cell["case"] in {"idle-conns-2000", "io-storm-4096", "timer-heavy"}:
        return "ns p99"
    return "ns/op"


def result_median(rows, aliases):
    values = [
        row["result"][key] for row in rows
        if (key := next((name for name in aliases if row["result"].get(name) is not None), None))
    ]
    return median(values) if values else None


def secondary(cell, rows):
    numbers = {
        label: result_median(rows, ("latency_" + label, label))
        for label in LATENCY
    }
    summary = {
        **numbers,
        "rtt_mean_ns": result_median(rows, ("ns_per_round_trip",)),
        "operations": median([row["operations"] for row in rows]) if rows else None,
    }
    if not rows:
        scope, cpu, voluntary, involuntary = "unavailable", None, None, None
    elif cell["scope"] == "scheduler":
        scope = "timed phase"
        cpu = result_median(rows, ("cpu_ns_per_op",))
        voluntary = result_median(rows, ("voluntary_ctx_switches_per_op",))
        involuntary = result_median(rows, ("involuntary_ctx_switches_per_op",))
    else:
        scope = "process inclusive"
        cpu = median([(row["process_user_seconds"] + row["process_system_seconds"]) *
                      1_000_000_000 / row["operations"] for row in rows])
        voluntary = median([row["process_voluntary_ctx_switches"] / row["operations"] for row in rows])
        involuntary = median([row["process_involuntary_ctx_switches"] / row["operations"] for row in rows])
    return {**summary, "accounting": scope, "cpu_ns_per_op": cpu,
            "voluntary_switches_per_op": voluntary, "involuntary_switches_per_op": involuntary}


def text_ratio(row):
    if row["ratio"] is None:
        return row["verdict"]
    return f"{formatted_ratio((row['ratio'], row['ci_low'], row['ci_high']))} · {row['verdict']}"


def output_csv(path, rows):
    with path.open("w", newline="") as stream:
        writer = csv.DictWriter(stream, list(rows[0]))
        writer.writeheader()
        # Format finite floats as decimals while retaining enough precision for rates.
        for row in rows:
            writer.writerow({name: (f"{value:.12f}".rstrip("0").rstrip(".")
                                    if isinstance(value, float) else value)
                             for name, value in row.items()})


def analyze_round(directory):
    meta = json.loads((directory / "metadata.json").read_text())
    name = meta["round"]
    observations = load_rows(directory / "samples.jsonl")
    summaries = []
    comparisons = []
    secondary_rows = []
    for cell in meta["cells"]:
        arms = tuple(cell.get("arms", meta["arms"]))
        key = cell_id(cell)
        rows = observations[key]
        status = json.loads((directory / "raw" / key / "status.json").read_text())
        total = status["measured_blocks"]
        expected = {(i, arm) for i in range(-1, total) for arm in arms}
        assert set(rows) == expected, (key, set(rows) ^ expected)
        by_arm = {arm: [rows[i, arm] for i in range(total)] for arm in arms}
        good = {arm: [row for row in by_arm[arm] if row["status"] == "ok"] for arm in arms}
        unit = primary_unit(cell, [row for data in good.values() for row in data])
        prefix = {"case": cell["case"], "workers": cell["width"], "width_scope": cell["scope"]}
        key = meta["round"] + "/" + key
        control_pairs = paired(rows, "K", "K2", total)
        calibrated, floor, shifted = calibrate(control_pairs, key + "/K2/K")
        control = calibrated or (None,) * 3
        summaries.append({**prefix, "control": calibrated, "floor": floor, "shifted": shifted,
                          "control_pairs": len(control_pairs), **status})
        all_pairs = list(dict.fromkeys([(arm, base) for arm in arms for base in ("K", "P")] +
                                       list(CONTRASTS[name])))
        for arm, base in all_pairs:
            if arm not in arms or base not in arms:
                continue
            pairs = paired(rows, base, arm, total)
            detected = len(pairs) >= MIN_VALID
            if arm == "K2" and base == "K":
                effect = calibrated
            elif arm == base and detected:
                effect = (1.0, 1.0, 1.0)
            else:
                effect = estimate(pairs, key + f"/{arm}/{base}") if detected else None
            if not detected:
                verdict = "insufficient valid blocks"
            elif floor is None:
                verdict = "control unavailable"
            elif shifted:
                verdict = "control shifted"
            else:
                _, lower, upper = effect
                if math.log(upper) < -floor:
                    verdict = "faster"
                elif math.log(lower) > floor:
                    verdict = "slower"
                else:
                    verdict = "within floor"
            arm_values = [value for _, value in pairs]
            base_values = [value for value, _ in pairs]
            estimates = effect or (None,) * 3
            arm_stats, base_stats = stats(arm_values), stats(base_values)
            comparisons.append({
                **prefix, "unit": unit, "arm": arm, "base": base, "blocks": total,
                "valid_pairs": len(pairs), "ratio": estimates[0], "ci_low": estimates[1],
                "ci_high": estimates[2], "floor_pct": 100 * math.expm1(floor) if floor else None,
                "control_ratio": control[0], "control_ci_low": control[1], "control_ci_high": control[2],
                "control_pairs": len(control_pairs), "control_shifted": shifted, "verdict": verdict,
                "arm_median": arm_stats[0], "arm_p10": arm_stats[1], "arm_p90": arm_stats[2],
                "base_median": base_stats[0], "base_p10": base_stats[1], "base_p90": base_stats[2],
            })
        for arm in arms:
            statuses = Counter(row["status"] for row in by_arm[arm])
            primary = stats([primary_value(row) for row in good[arm]])
            secondary_rows.append({
                **prefix, "arm": arm, "unit": unit, "ok": len(good[arm]), "blocks": total,
                "primary_median": primary[0], "primary_p10": primary[1], "primary_p90": primary[2],
                "outcomes": ", ".join(f"{n} {label}" for label, n in sorted(statuses.items())),
                **secondary(cell, good[arm]),
            })
    return meta, summaries, comparisons, secondary_rows


def report(directory, meta, summaries, comparisons, secondary_rows):
    name = meta["round"]
    arms = tuple(meta["arms"])
    extra_blocks = meta["options"]["extra_blocks"]
    lines = [f"# {name} — {QUESTIONS[name]}", "",
             f"{len(summaries)} case and worker cells, {len(arms)} distinct arms, CPUs {meta['options']['cpus']}.",
             ""]
    lines += [
        "The ratio divides the median of the candidate's valid processes by the baseline median in matched blocks. Intervals are pointwise 95% paired bootstraps with 20,000 resamples. Lower is better for every primary measurement. The floor is the larger of 1% and the 90th percentile absolute log K2/K expressed as a multiplicative percentage. Faster or slower requires the whole interval beyond the matching multiplicative floor. Shifted controls and insufficient pairs are annotated.",
        "",
        "Each cell starts with one discarded warmup per arm, followed by randomized blocks in serial fresh processes, with slot balance over each full rotation. "
        f"Unless a cell specifies its block count, the runner adds {extra_blocks} blocks when the initial control floor exceeds 10%, the control interval indicates a shift, or validity is too low. "
        "Timing uses no hardware counters. Each scheduler case uses the reported worker count. Legacy cases use their fixed fixture widths.",
        "",
        "Secondary columns summarize within-process latency quantiles when the harness emits them. Scheduler CPU and switch accounting covers the timed phase. Legacy CPU and switches include process startup and teardown and use the number of measured operations as the divisor. Empty fields indicate unavailable metrics. Stalls and process errors are counted separately and omitted from paired timing estimates.",
        "",
        "Raw observations are in `samples.jsonl`, child output and cell status in `raw/`, and exact source and binary identities in `metadata.json`.",
        "",
        "## Attribution",
        "", ATTRIBUTION_NOTE[name], "",
        "| Contrast | Faster cells | Slower cells | Within floor | Control or sample issue |",
        "| --- | ---: | ---: | ---: | ---: |",
    ]
    contrast_rows = [row for row in comparisons if (row["arm"], row["base"]) in CONTRASTS[name]]
    for arm, base in CONTRASTS[name]:
        selected = [row for row in contrast_rows if (row["arm"], row["base"]) == (arm, base)]
        votes = Counter(row["verdict"] for row in selected)
        other = len(selected) - sum(votes[label] for label in ("faster", "slower", "within floor"))
        lines.append(f"| {arm}/{base} | {votes['faster']} | {votes['slower']} | {votes['within floor']} | {other} |")
    decided = [row for row in contrast_rows if row["verdict"] in {"faster", "slower"}]
    if decided:
        lines += ["", "Largest floor-clearing effects by direction", ""]
        for verdict in ("faster", "slower"):
            per_side = [row for row in decided if row["verdict"] == verdict]
            for row in sorted(per_side, key=lambda r: abs(math.log(r["ratio"])), reverse=True)[:6]:
                lines.append(f"- `{row['case']}` on {row['workers']} workers, "
                             f"{row['arm']}/{row['base']} {text_ratio(row)}.")

    lines += ["", "## K/K2 calibration", "",
              "| Case | Workers | K2/K [95% CI] | Floor | Pairs | Added blocks |",
              "| --- | ---: | ---: | ---: | ---: | --- |"]
    for row in summaries:
        calibration = formatted_ratio(row["control"])
        if row["shifted"]:
            calibration += " · shifted"
        floor = f'{100 * math.expm1(row["floor"]):.2f}%' if row["floor"] else "—"
        lines.append(f"| {row['case']} | {row['workers']} | {calibration} | {floor} | "
                     f"{row['control_pairs']}/{row['measured_blocks']} | {row['added_blocks_for'] or '—'} |")

    index = {(r["case"], r["workers"], r["arm"], r["base"]): r for r in comparisons}
    lines += ["", "## Ratios by case and arm", "",
              "| Case | Workers | Arm | Unit | Median [p10, p90] | Arm/K [95% CI] and verdict | Arm/P [95% CI] and verdict |",
              "| --- | ---: | --- | --- | ---: | --- | --- |"]
    for row in secondary_rows:
        case, width, arm = row["case"], row["workers"], row["arm"]
        observed = spread((row["primary_median"], row["primary_p10"], row["primary_p90"]))
        k, p = (text_ratio(comparison) if (comparison := index.get((case, width, arm, base))) else "—"
                for base in ("K", "P"))
        lines.append(f"| {case} | {width} | {arm} | {row['unit']} | {observed} | {k} | {p} |")

    lines += ["", "## Incremental contrasts", "",
              "| Case | Workers | Contrast | Ratio [95% CI] and verdict | Paired blocks |",
              "| --- | ---: | --- | --- | ---: |"]
    for row in contrast_rows:
        lines.append(f"| {row['case']} | {row['workers']} | {row['arm']}/{row['base']} | "
                     f"{text_ratio(row)} | {row['valid_pairs']}/{row['blocks']} |")

    lines += ["", "## Secondary metrics and process outcomes", "",
              "| Case | Workers | Arm | Latency p50, p99, p99.9, max (ns) | CPU ns/op | Voluntary switches/op | Involuntary switches/op | Outcomes |",
              "| --- | ---: | --- | --- | ---: | ---: | ---: | --- |"]
    for row in secondary_rows:
        latency = ", ".join(number(row[field]) for field in LATENCY)
        lines.append(f"| {row['case']} | {row['workers']} | {row['arm']} | {latency} | "
                     f"{number(row['cpu_ns_per_op'])} | {number(row['voluntary_switches_per_op'], 6)} | "
                     f"{number(row['involuntary_switches_per_op'], 6)} | {row['outcomes']} |")
    (directory / "summary.md").write_text("\n".join(lines) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("round", choices=QUESTIONS)
    args = parser.parse_args()
    directory = round_directory(args.round)
    meta, summaries, comparisons, secondaries = analyze_round(directory)
    output_csv(directory / "ratios.csv", comparisons)
    output_csv(directory / "secondary.csv", secondaries)
    report(directory, meta, summaries, comparisons, secondaries)
    print(f"{args.round} report — {directory / 'summary.md'} ({len(summaries)} cells, "
          f"{len(comparisons)} ratios, {len(secondaries)} secondary rows)", flush=True)


if __name__ == "__main__":
    main()
