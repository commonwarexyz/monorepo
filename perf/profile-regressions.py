#!/usr/bin/env python3
"""Profile cases whose A/B interval exceeds the calibrated A/A noise floor."""
import argparse
from collections import defaultdict
import csv
from pathlib import Path
import subprocess
import sys

from measure import command_for, storage_cases


parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("ratios", type=Path)
parser.add_argument("a", type=Path)
parser.add_argument("b", type=Path)
parser.add_argument("--cpus", default="20-31")
parser.add_argument("--tag", required=True)
parser.add_argument("--rounds", type=int, default=12)
opts = parser.parse_args()
here = Path(__file__).resolve().parent
profiles = here / "diagnostics"
with opts.ratios.open() as stream:
    cases = defaultdict(set)
    for row in csv.DictReader(stream):
        if row["verdict"] == "slower":
            cases[row["case"]].add(row["metric"])
micro = set(subprocess.check_output([opts.a / "target/release/perf-micro", "--list"], text=True).split())
failures = []
for case, metrics in cases.items():
    suffix = "storage" if case in storage_cases else "micro" if case in micro else "pressure"
    a, b = (path / "target/release" / f"perf-{suffix}" for path in (opts.a, opts.b))
    profile_root = profiles / f"{opts.tag}-{case}"
    args = command_for(a, case, "{work}")
    normalization = ["--stock-direction", storage_cases[case][1]] if case in storage_cases else []
    result = subprocess.run([sys.executable, profiles / "profile.py", "--bin", a, "--bin", b,
                             "--out", profile_root, "--cpu", opts.cpus, "--period-us", "10000",
                             "--rounds", str(opts.rounds), "--timeout", "75",
                             *normalization, "--", *args[1:]],
                            check=False)
    print(case, ",".join(sorted(metrics)), result.returncode, profile_root, flush=True)
    if result.returncode:
        failures.append(case)
        continue
    with (profile_root / "summary.json").open("w") as summary:
        result = subprocess.run([sys.executable, profiles / "summarize-pair.py", profile_root],
                                stdout=summary, check=False)
    if result.returncode:
        failures.append(case)
if failures:
    raise SystemExit(f"profiles unavailable or incomplete for: {', '.join(failures)}")
