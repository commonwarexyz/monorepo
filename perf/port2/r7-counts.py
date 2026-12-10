#!/usr/bin/env python3
"""Count non-multiplexed per-process events for the one-worker R7 cells."""

from collections import Counter
import fcntl
import json
from pathlib import Path
import subprocess
import time
from types import SimpleNamespace

from campaign import ROOT, check_idle, file_sha, load_rows, meter_arm, order_map
from report import output_csv
from statistics import median


ARMS = ("K", "K2", "X2", "X3", "X3c", "X5", "t1-noc", "t1", "t2-noc", "t2", "S2")
CASES = {"yield": "perf-pressure", "self_wake_1": "perf-micro"}
CPUS = "16-31"
BLOCKS = 10
EVENTS = ("instructions", "cycles")


def summarize(directory, observations):
    records = []
    for case in CASES:
        rows = observations[f"{case}-w1"]
        for arm in ARMS:
            counts = [rows[block, arm] for block in range(BLOCKS)]
            outcomes = Counter(row["status"] for row in counts)
            record = {"case": case, "arm": arm, "valid": outcomes["ok"], "planned": BLOCKS}
            for event in EVENTS:
                values = [row["result"][f"{event}_per_op"] for row in counts if row["status"] == "ok"]
                record[f"{event}_median"] = median(values) if values else None
                record[f"{event}_min"] = min(values) if values else None
                record[f"{event}_max"] = max(values) if values else None
            records.append(record)
    output_csv(directory / "counters.csv", records)
    lines = [
        "# R7 Q1 — One-worker counter measurements", "",
        "Ten fresh processes per arm and case on CPUs 16–31, with one runtime worker. "
        "Each process runs under a grouped `perf stat` for instructions and cycles, including "
        "user and kernel, with no system-wide collection. Only rows reporting 100% event "
        "running time contribute. Each value divides the process total by its reported operation "
        "count, including startup and teardown costs. The process overhead matters more for "
        "yield's 131,072 operations than for self_wake_1's 4,194,304. These runs supply no timing ratios.",
        "", "| Case | Arm | Instructions/op, median [min, max] | Cycles/op, median [min, max] | Valid |",
        "| --- | --- | ---: | ---: | ---: |",
    ]
    for record in records:
        def interval(event):
            middle = record[f"{event}_median"]
            if middle is None:
                return "—"
            return f"{middle:.2f} [{record[f'{event}_min']:.2f}, {record[f'{event}_max']:.2f}]"

        lines.append(f"| {record['case']} | {record['arm']} | {interval('instructions')} | "
                     f"{interval('cycles')} | {record['valid']}/{record['planned']} |")
    lines.extend(["", "[Raw process rows](samples.jsonl) · [Counter table](counters.csv) · [Provenance](metadata.json)"])
    (directory / "summary.md").write_text("\n".join(lines) + "\n")
    if any(row["valid"] != row["planned"] for row in records):
        raise RuntimeError("at least one counter row is invalid; see the preserved perf stat logs")


def main():
    round_dir = ROOT / "R7"
    directory = round_dir / "Q1"
    directory.mkdir(exist_ok=True)
    source = json.loads((round_dir / "build-provenance.json").read_text())
    provenance = {name: source["arms"][name] for name in ARMS}
    for name, arm in provenance.items():
        for binary in CASES.values():
            assert file_sha(round_dir / "build" / name / "bin" / binary) == arm["sha256"][binary]
    options = SimpleNamespace(cpus=CPUS, timeout=75.0, scheduler_cases=(), perf_stat="all")
    meta = {
        "arms": provenance, "cases": CASES, "cpus": CPUS, "blocks": BLOCKS, "events": EVENTS,
        "perf": subprocess.check_output(["perf", "version"], text=True).strip(),
        "tools": {p.name: file_sha(p) for p in (Path(__file__), ROOT / "campaign.py",
                                              ROOT.parent / "measure.py", ROOT.parent / "perf_counts.py")},
    }
    meta_path = directory / "metadata.json"
    serialized = json.dumps(meta, indent=2) + "\n"
    if meta_path.exists():
        assert meta_path.read_text() == serialized, "cannot resume with changed counter inputs"
    else:
        meta_path.write_text(serialized)
    observations_path = directory / "samples.jsonl"
    with (ROOT.parent / "pair.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        observations = load_rows(observations_path)
        with observations_path.open("a", buffering=1) as output:
            for case, binary in CASES.items():
                check_idle()
                cell = {"case": case, "width": 1}
                rows = observations[f"{case}-w1"]
                raw = directory / "raw" / case
                raw.mkdir(parents=True, exist_ok=True)
                for block, order in order_map(ARMS, BLOCKS, f"port2/R7-Q1/{case}").items():
                    if block < 0:
                        continue
                    for slot, arm in enumerate(order):
                        if (block, arm) in rows:
                            continue
                        executable = round_dir / "build" / arm / "bin" / binary
                        row = meter_arm(arm, executable, cell, options, raw, "R7-Q1", block)
                        row["slot"] = slot
                        output.write(json.dumps(row, allow_nan=False) + "\n")
                        rows[block, arm] = row
                        if row["status"] != "ok":
                            print(f"R7 Q1 {case} block {block}, {arm}, {row['status']}", flush=True)
                        time.sleep(0.05)
                print(f"R7 Q1 {case} finished {len(rows)} counter runs", flush=True)
    summarize(directory, observations)


if __name__ == "__main__":
    main()
