#!/usr/bin/env python3
"""Run port2 benchmark rounds in serialized, randomized process blocks."""

import argparse
from collections import defaultdict
import fcntl
import hashlib
import json
import math
from pathlib import Path
import platform
import random
import resource
import subprocess
import sys
import time
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parent))

from measure import attempt, blockers, operation_count, snapshot
from analyze import estimate, quantile


ROUNDS = {
    "R1": (
        ("K", "K2", "Pa", "Pab", "Pabc", "P", "X1", "X2"),
        ("spawn", "skewed", "skewed-22", "spawnmany", "foreign17", "foreign1",
         "foreign17-1pw", "sparse-lone-50", "sparse-lone-1000",
         "sparse-lone-50-busy", "broadcast-n-16", "ping4", "fan-out",
         "spawn_join_1", "spawn_join_64", "self_wake_1", "yield"),
    ),
    "R2": (
        ("K", "K2", "P", "X2", "X3", "X3c", "X5"),
        ("foreign17", "foreign17-p10", "foreign17-p30", "foreign1", "foreign17-1pw",
         "offload-burst", "codec-stream-20k-10", "codec-stream-2k-1",
         "global-transfer", "fan-out", "ping4", "yield", "timerlat"),
    ),
    "R3": (
        ("K", "K2", "P", "X3", "X4", "X9"),
        ("spawn", "skewed", "spawnmany", "sparse-lone-5", "sparse-lone-50",
         "sparse-lone-200", "sparse-lone-1000", "sparse-lone-50-busy",
         "spawn_join_1", "spawn_join_64", "broadcast-n-16", "ping4"),
    ),
    "R4": (
        ("K", "K2", "P", "X7", "X3", "X8"),
        ("timerlat-p10", "timerlat-p30", "timerlat", "echo-under-saturation",
         "timer_latency", "ping_pong_contiguous", "timer-heavy", "idle-conns-2000",
         "io-storm-4096", "foreign17", "spawn_join_64"),
    ),
    "R5": ((), ()),
    "R5-ping4-v2": ((), ()),
    "R6": ((), ()),
    "R6-supplement": ((), ()),
    "R7-Q2": ((), ()),
    "R7-Q3": ((), ()),
    "R7-Q4": ((), ()),
    "R8": ((), ()),
}

R5_GROUPS = (
    ("Q1", ("K", "K2", "P", "X1", "X2", "X3c"), (
        ("codec-stream-20k-10", (2, 4, 8), None),
        ("codec-stream-2k-1", (2, 4, 8), 16),
        ("codec-stream-20k-1", (4,), None),
        ("codec-stream-2k-10", (4,), None),
    )),
    ("Q2", ("K", "K2", "P", "Pabc", "X3", "X3c", "X5", "X9"), (
        ("skewed", (2,), None), ("skewed-22", (2,), None), ("spawn", (2,), None),
        ("sparse-lone-50", (2,), None), ("broadcast-n-16", (2,), None),
        ("foreign17-p10", (2,), None),
    )),
    ("Q3", ("K", "K2", "X2", "X3", "X3c", "X5"), (
        ("yield", (1,), 16), ("self_wake_1", (1,), 16),
    )),
)

FOLLOW_UPS = {
    "R5": R5_GROUPS,
    "R5-ping4-v2": (
        ("Q4", ("K", "K2", "P", "X3c", "X9"), (("ping4-v2", (4, 8), 16),)),
    ),
    "R6": (
        ("S", ("K", "K2", "X7", "X7b", "X3c", "X8b"),
         tuple((case, (2, 4, 8), None)
               for case in ("timerlat-p10", "timerlat-p30", "timerlat",
                            "echo-under-saturation", "foreign17"))),
    ),
    "R6-supplement": (
        ("period sweep", ("K", "K2", "X7", "X7b", "X3c", "X8b"),
         tuple((case, (4,), None)
               for case in ("timerlat-p10-s750", "timerlat-p10", "timerlat-p10-s1250"))),
        ("ping4 v2", ("K", "K2", "X7", "X7b", "X3c", "X8b"), (("ping4-v2", (4, 8), 16),)),
    ),
    "R7-Q2": (
        ("Q2", ("K", "K2", "P", "X3c", "t1-noc", "t1", "S2", "t2-noc", "t2"), (
            ("foreign17", (2, 4, 8), None), ("foreign17-j", (2, 4, 8), None),
            ("foreign17-p10-j", (2, 4, 8), None), ("foreign17-p30", (4, 8), None),
            ("foreign1", (2, 8), None), ("foreign17-1pw", (4, 8), None),
            ("skewed", (2, 4, 8), None), ("spawn", (2, 8), None),
            ("codec-stream-20k-10", (2, 8), None), ("fan-out", (4,), None),
            ("global-transfer", (4,), None), ("yield", (1,), None),
            ("self_wake_1", (1,), None),
        )),
    ),
    "R7-Q3": (
        ("Q3", ("K", "K2", "X7b", "x7c"), (
            ("timerlat-j-p10", (2, 4, 8), None), ("timerlat-j-p30", (2, 4, 8), None),
            ("timerlat-j-p100", (2, 4, 8), None), ("echo-j", (2, 4, 8), None),
            ("timer_latency", (1,), None), ("ping_pong_contiguous", (1,), None),
            ("timer-heavy", (1,), None), ("idle-conns-2000", (4,), None),
            ("io-storm-4096", (4,), None), ("spawn_join_64", (1,), None),
            ("foreign17", (2, 4), None),
        )),
    ),
    "R7-Q4": (
        ("Q4", ("K", "K2", "P", "X3c", "t1", "t2"), (("offload-burst-j", (4, 8), None),)),
    ),
    "R8": (
        ("Offload attribution", ("K", "K2", "P", "X5", "t1-noc", "t1", "S2", "x7c"),
         (("offload-burst-j", (2, 4, 8), 18),)),
    ),
}

FIXED_WIDTHS = {"fan-out": 4, "global-transfer": 4, "yield": 1, "timer-heavy": 1,
                "io-storm-4096": 4, "idle-conns-2000": 4}
MIN_VALID = 10
NOISE_WIDE = 0.10


def paths_and_plan(round_name, provenance):
    arms, cases = ROUNDS[round_name]
    listings = provenance["arms"]["K"]["cases"]
    plan = []
    if round_name in FOLLOW_UPS:
        groups = FOLLOW_UPS[round_name]
        for question, group_arms, cells in groups:
            for case, widths, blocks in cells:
                scope = next((name for name in ("scheduler", "micro", "pressure")
                              if case in listings[name]), None)
                if scope is None:
                    raise ValueError(f"workload missing from the verified harness: {case}")
                plan.extend({"case": case, "width": width, "scope": "scheduler" if scope == "scheduler" else "fixed",
                             "binary": "perf-micro" if scope == "micro" else "perf-pressure",
                             "question": question, "arms": group_arms, "blocks": blocks}
                            for width in widths)
        return tuple(dict.fromkeys(arm for _, group_arms, _ in groups for arm in group_arms)), plan
    for case in cases:
        if case in listings["scheduler"]:
            widths = (2, 4, 8)
            if round_name == "R2" and case not in {"foreign1", "codec-stream-20k-10", "codec-stream-2k-1"}:
                widths = (4, 8)
            plan.extend({"case": case, "width": width, "scope": "scheduler", "binary": "perf-pressure"}
                        for width in widths)
        elif case in listings["micro"]:
            plan.append({"case": case, "width": 1, "scope": "fixed", "binary": "perf-micro"})
        elif case in listings["pressure"]:
            plan.append({"case": case, "width": FIXED_WIDTHS[case],
                         "scope": "fixed", "binary": "perf-pressure"})
        else:
            raise ValueError(f"workload missing from the verified harness: {case}")
    return arms, plan


def cell_id(cell):
    return f"{cell['case']}-w{cell['width']}"


def file_sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def active_work():
    active = blockers()
    listings = subprocess.check_output(["ps", "-eo", "pid,stat,comm"], text=True)
    for line in listings.splitlines()[1:]:
        _, stat, command = line.split(maxsplit=2)
        if not stat.startswith("Z") and (command in {"perf-micro", "perf-pressure", "perf-storage",
                                                     "perf", "cargo", "cargo-nextest"} or
                                            command.startswith("commonware_runt")):
            active.append(line)
    return active


def check_idle():
    work = active_work()
    if work:
        raise RuntimeError(f"competing work {work}")


def order_map(arms, blocks, seed):
    rng = random.Random(seed)
    orders = {-1: rng.sample(arms, len(arms))}
    for cycle_start in range(0, blocks, len(arms)):
        base = rng.sample(arms, len(arms))
        rotations = rng.sample(range(len(arms)), len(arms))
        for index, offset in enumerate(rotations, cycle_start):
            if index >= blocks:
                break
            orders[index] = base[offset:] + base[:offset]
    return orders


def load_rows(path):
    records = defaultdict(dict)
    if not path.exists():
        return records
    for line in path.read_text().splitlines():
        record = json.loads(line)
        block_key = (record["iteration"], record["arm"])
        cell = records[record["cell"]]
        if block_key in cell:
            raise ValueError(f"duplicate attempt {record['cell']} {block_key}")
        cell[block_key] = record
    return records


def retire_inflight(directory, case, phase, block, arm):
    # Keep evidence from a child interrupted before its JSONL row was committed.
    label = f"{case}-{phase}-{block}-{arm}"
    partial = [directory / (label + suffix) for suffix in (".stdout", ".stderr")]
    partial.append(directory / "work" / label)
    files = [path for path in partial if path.exists()]
    if files:
        retired = directory / "interrupted" / f"{label}-{time.time_ns()}"
        retired.mkdir(parents=True)
        for old in files:
            old.rename(retired / old.name)


def meter_arm(arm, binary, cell, options, directory, phase, block):
    retire_inflight(directory, cell["case"], phase, block, arm)
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    entry = attempt(arm, binary, cell["case"], options, directory, phase, block)
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    entry["process_voluntary_ctx_switches"] = after.ru_nvcsw - before.ru_nvcsw
    entry["process_involuntary_ctx_switches"] = after.ru_nivcsw - before.ru_nivcsw
    entry["pool_workers"] = cell["width"]
    entry["cell"] = cell_id(cell)
    if entry["status"] == "ok":
        try:
            observed_workers = entry["result"].get("workers", cell["width"])
            if observed_workers != cell["width"]:
                raise ValueError(f"unexpected worker count {observed_workers}")
            entry["operations"] = operation_count(cell["case"], entry["result"])
        except ValueError as error:
            entry["status"] = "invalid"
            entry["error"] = str(error)
    return entry


def primary_value(row):
    result = row["result"]
    if row["phase"] == "R7-Q2" and row["case"] == "yield":
        return result["elapsed_ns"] / row["operations"]
    return result["value"]


def extend_for(rows, count, arms):
    validity = {arm: 0 for arm in arms}
    control_pairs = []

    for block in range(count):
        for arm in arms:
            validity[arm] += rows[block, arm]["status"] == "ok"
        result = [rows[block, arm] for arm in ("K", "K2")]
        if all(row["status"] == "ok" and primary_value(row) > 0 for row in result):
            k, k2 = (primary_value(row) for row in result)
            control_pairs.append((k, k2))
    if any(n < MIN_VALID for n in validity.values()):
        return "fewer than ten valid observations on an arm"
    if len(control_pairs) < MIN_VALID:
        return "fewer than ten positive valid K/K2 pairs"
    floor = quantile([abs(math.log(k2 / k)) for k, k2 in control_pairs], .90)
    if floor > math.log1p(NOISE_WIDE):
        return "initial K/K2 noise estimate exceeds 10%"
    _, low, high = estimate(control_pairs, "initial K2/K diagnostic")
    if low > 1.01 or high < 1 / 1.01:
        return "initial K/K2 interval indicates a shifted control"
    return None


def schedule_label(count, arms, plan):
    processes = nominal = 0
    for cell in plan:
        attempts = (cell.get("blocks") or count) + 1
        jobs = attempts * len(cell.get("arms", arms))
        processes += jobs
        nominal += jobs * (1.9 if cell["scope"] == "scheduler" else 0.5)
    return f"{len(plan)} cells, {len(arms)} distinct arms, {processes} processes, about {nominal / 60:.0f} min"


def round_directory(round_name):
    if round_name == "R5-ping4-v2":
        return ROOT / "R5" / "ping4-v2"
    if round_name == "R6-supplement":
        return ROOT / "R6" / "supplement"
    if round_name.startswith("R7-"):
        return ROOT / "R7" / round_name.removeprefix("R7-")
    return ROOT / round_name


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("round", choices=ROUNDS)
    parser.add_argument("--cpus", default="16-31")
    parser.add_argument("--blocks", type=int, default=10)
    parser.add_argument("--extra-blocks", type=int, default=2)
    parser.add_argument("--timeout", type=float, default=75.0)
    parser.add_argument("--settle", type=float, default=0.05)
    parser.add_argument("--build-dir", type=lambda p: str(Path(p).resolve()), default=str(ROOT / "build"))
    parser.add_argument("--provenance", type=lambda p: str(Path(p).resolve()),
                        default=str(ROOT / "build-provenance.json"))
    parser.add_argument("--plan", action="store_true")
    args = parser.parse_args()
    if not MIN_VALID <= args.blocks <= 12 or args.extra_blocks < 0:
        parser.error("use 10–12 planned blocks and a nonnegative wide-floor extension")
    provenance = json.loads(Path(args.provenance).read_text())
    arms, plan = paths_and_plan(args.round, provenance)
    print(f"{args.round} initial plan — {schedule_label(args.blocks, arms, plan)}", flush=True)
    print(f"{args.round} all cells extended — {schedule_label(args.blocks + args.extra_blocks, arms, plan)}",
          flush=True)
    if args.plan:
        return
    directory = round_directory(args.round)
    directory.mkdir(parents=True, exist_ok=True)
    build = Path(args.build_dir)
    expected_builds = {arm: provenance["arms"][arm] for arm in arms}
    for arm, evidence in expected_builds.items():
        for binary, digest in evidence["sha256"].items():
            assert file_sha(build / arm / "bin" / binary) == digest
    metadata = {
        "round": args.round,
        "options": vars(args),
        "host": platform.uname()._asdict(),
        "arms": expected_builds,
        "cells": plan,
        "tools": {
            p.name: file_sha(p)
            for p in (Path(__file__), ROOT.parent / "measure.py", ROOT.parent / "analyze.py")
        },
    }
    path = directory / "metadata.json"
    if path.exists():
        assert json.loads(path.read_text()) == metadata, "cannot resume with changed inputs"
    else:
        path.write_text(json.dumps(metadata, indent=2) + "\n")
    with (ROOT.parent / "pair.lock").open("a") as mutex:
        fcntl.flock(mutex, fcntl.LOCK_EX | fcntl.LOCK_NB)
        check_idle()
        samples = directory / "samples.jsonl"
        records = load_rows(samples)
        with samples.open("a", buffering=1) as raw:
            for index, cell in enumerate(plan, 1):
                name = cell_id(cell)
                case = cell["case"]
                options = SimpleNamespace(cpus=args.cpus, timeout=args.timeout, workers=cell["width"],
                                          scheduler_cases={case} if cell["scope"] == "scheduler" else ())
                case_directory = directory / "raw" / name
                case_directory.mkdir(parents=True, exist_ok=True)
                cell_arms = cell.get("arms", arms)
                blocks = cell.get("blocks") or args.blocks
                extra_blocks = args.extra_blocks if not cell.get("blocks") else 0
                orders = order_map(cell_arms, blocks + extra_blocks, f"port2/{args.round}/{name}")
                summary = case_directory / "status.json"
                if summary.exists():
                    continue
                check_idle()
                (case_directory / "before.json").write_text(json.dumps(snapshot()))
                extra_reason = None
                for block, order in orders.items():
                    if block == blocks:
                        extra_reason = extend_for(records[name], blocks, cell_arms)
                        if extra_reason is None:
                            break
                    for slot, arm in enumerate(order):
                        if (block, arm) in records[name]:
                            continue
                        binary = build / arm / "bin" / cell["binary"]
                        entry = meter_arm(arm, binary, cell, options, case_directory, args.round, block)
                        entry["slot"] = slot
                        raw.write(json.dumps(entry, allow_nan=False) + "\n")
                        records[name][block, arm] = entry
                        if entry["status"] != "ok":
                            print(f"{name} block={block} arm={arm} {entry['status']}", flush=True)
                        time.sleep(args.settle)
                count = sum(1 for block, arm in records[name] if block >= 0 and arm == "K")
                payload = {"measured_blocks": count, "added_blocks_for": extra_reason}
                (case_directory / "after.json").write_text(json.dumps(snapshot()))
                summary.write_text(json.dumps(payload, indent=2) + "\n")
                extra = f", extra blocks for {extra_reason}" if extra_reason else ""
                print(f"{args.round} {index}/{len(plan)} {name} {count} blocks{extra}", flush=True)


if __name__ == "__main__":
    main()
