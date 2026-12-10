#!/usr/bin/env python3
"""Show the three R5 decision contrasts alongside tail latency and switches."""

import csv
import json
import math
from statistics import median

from campaign import ROOT, cell_id, load_rows
from report import calibrate
from analyze import estimate, formatted_ratio


def compose(directory):
    with (directory / "ratios.csv").open() as file:
        ratio = {(x["case"], int(x["workers"]), x["arm"], x["base"]): x for x in csv.DictReader(file)}
    with (directory / "secondary.csv").open() as file:
        secondary = {(x["case"], int(x["workers"]), x["arm"]): x for x in csv.DictReader(file)}
    metadata = json.loads((directory / "metadata.json").read_text())
    observed = load_rows(directory / "samples.jsonl")
    lines = ["# R5 decision tables", "", "## Q1 — Attribution of codec-stream p99", "",
             "All ratios use the same blocks and compare p99 from feeder arrival to consumer.",
             "",
             "| Case | Workers | K/K2 floor | P/K | X1/P (gate) | X2/X1 (remove hand-over) | X3c/X2 (time pacing) |",
             "| --- | ---: | ---: | --- | --- | --- | --- |"]

    def lookup(case, width, arm, base):
        row = ratio[case, width, arm, base]
        result = tuple(float(row[name]) for name in ("ratio", "ci_low", "ci_high")) if row["ratio"] else None
        return f"{formatted_ratio(result)} · {row['verdict']}"

    def percent(row):
        return f"{float(row['floor_pct']):.2f}%" if row["floor_pct"] else "—"

    def scaled(value):
        return f"{float(value) * 1_000_000:.2f}" if value else "—"

    for cell in metadata["cells"]:
        if cell["question"] != "Q1":
            continue
        case, width = cell["case"], cell["width"]
        floor = percent(ratio[case, width, "K2", "K"])
        estimates = [lookup(case, width, arm, base)
                     for arm, base in (("P", "K"), ("X1", "P"), ("X2", "X1"), ("X3c", "X2"))]
        lines.append(f"| {case} | {width} | {floor} | " + " | ".join(estimates) + " |")

    lines.extend(["", "## Q2 — Two-worker tails and switches", "",
                  "Tail ratios bootstrap matching block pairs with a separate K/K2 p99 floor. "
                  "Absolute switches use the timed phase. One operation is a child, "
                  "recipient or sparse arrival as defined by the fixture.",
                  "",
                  "| Case | Arm | p99 (μs) | p99/K [95% CI] | p99 floor | Voluntary switches per million ops | Involuntary switches per million ops |",
                  "| --- | --- | ---: | --- | ---: | ---: | ---: |"])
    for cell in metadata["cells"]:
        if cell["question"] != "Q2":
            continue
        case, width = cell["case"], cell["width"]
        key = cell_id(cell)
        rows = observed[key]

        def tails(arm, base):
            values = []
            for (i, label), row in rows.items():
                if i < 0 or label != base:
                    continue
                pair = (row, rows[i, arm])
                if all(r["status"] == "ok" and r["result"].get("latency_p99_ns", 0) > 0 for r in pair):
                    values.append(tuple(r["result"]["latency_p99_ns"] for r in pair))
            return values

        _, floor, shifted = calibrate(tails("K2", "K"), key + "/p99/K2/K")
        for arm in cell["arms"]:
            row = secondary[case, width, arm]
            values = tails(arm, "K")
            effect = estimate(values, key + "/p99/" + arm) if len(values) >= 10 else None
            verdict = "unclassified"
            if effect and floor is not None:
                lo, hi = effect[1:]
                if shifted:
                    verdict = "control shifted"
                elif math.log(hi) < -floor:
                    verdict = "faster"
                elif math.log(lo) > floor:
                    verdict = "slower"
                else:
                    verdict = "within floor"
            p99 = median(b for _, b in values) / 1000 if values else None
            tail = f"{p99:.3f}" if p99 is not None else "—"
            cal = f"{100 * math.expm1(floor):.2f}%" if floor is not None else "—"
            vol = scaled(row["voluntary_switches_per_op"])
            invol = scaled(row["involuntary_switches_per_op"])
            lines.append(f"| {case} | {arm} | {tail} | {formatted_ratio(effect)} · {verdict} | {cal} | {vol} | {invol} |")

    lines.extend(["", "## Q3 — Yield and self-wake", "",
                  "| Case | Arm | Arm/K [95% CI] | K/K2 floor |",
                  "| --- | --- | --- | ---: |"])
    for cell in metadata["cells"]:
        if cell["question"] != "Q3":
            continue
        case, width = cell["case"], cell["width"]
        for arm in cell["arms"]:
            floor = percent(ratio[case, width, arm, "K"])
            lines.append(f"| {case} | {arm} | {lookup(case, width, arm, 'K')} | {floor} |")

    rows = observed["yield-w1"]
    blocks = json.loads((directory / "raw" / "yield-w1" / "status.json").read_text())["measured_blocks"]

    def unrounded(base, arm):
        measurements = []
        for i in range(blocks):
            pair = (rows[i, base], rows[i, arm])
            if all(row["status"] == "ok" for row in pair):
                measurements.append(tuple(row["result"]["elapsed_ns"] / row["operations"] for row in pair))
        return measurements

    control, floor, shifted = calibrate(unrounded("K", "K2"), "R5/yield-unrounded/K2/K")
    lines.extend(["", "### Yield precision check", "",
                  "The fixture truncates its primary output to whole nanoseconds per operation. These ratios recompute "
                  "the original observations from total elapsed nanoseconds divided by operations, with fresh calibration "
                  "from the same paired K/K2 elapsed times.",
                  "",
                  f"K2/K {formatted_ratio(control)}. Unrounded floor {100 * math.expm1(floor):.2f}%.",
                  "",
                  "| Contrast | Ratio [95% CI] | Verdict |",
                  "| --- | --- | --- |"])
    for arm, base in (("X2", "K"), ("X3", "K"), ("X3c", "K"), ("X5", "K"),
                      ("X3", "X2"), ("X3c", "X2"), ("X3c", "X3")):
        effect = estimate(unrounded(base, arm), f"R5/yield-unrounded/{arm}/{base}")
        if shifted:
            verdict = "control shifted"
        elif math.log(effect[2]) < -floor:
            verdict = "faster"
        elif math.log(effect[1]) > floor:
            verdict = "slower"
        else:
            verdict = "within floor"
        lines.append(f"| {arm}/{base} | {formatted_ratio(effect)} | {verdict} |")

    (directory / "decision-tables.md").write_text("\n".join(lines) + "\n")


if __name__ == "__main__":
    compose(ROOT / "R5")
