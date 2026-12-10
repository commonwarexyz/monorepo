#!/usr/bin/env python3
"""Independently remeasure one cell whose K/K2 control shifted."""

import argparse
import fcntl
import json
import os
import time
from types import SimpleNamespace

from campaign import ROOT, cell_id, check_idle, file_sha, meter_arm, order_map, snapshot
from report import analyze_round, number, output_csv, text_ratio
from analyze import formatted_ratio


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("round", choices=("R1", "R2", "R3", "R4"))
    parser.add_argument("cell", help="case name with its -wN suffix")
    parser.add_argument("--blocks", type=int, default=24)
    args = parser.parse_args()
    if args.blocks < 12:
        parser.error("a shifted-control recheck needs at least twelve blocks")

    baseline = ROOT / args.round
    metadata = json.loads((baseline / "metadata.json").read_text())
    [cell] = [spec for spec in metadata["cells"] if cell_id(spec) == args.cell]
    options = SimpleNamespace(cpus=metadata["options"]["cpus"], timeout=metadata["options"]["timeout"],
                              workers=cell["width"],
                              scheduler_cases=(cell["case"],) if cell["scope"] == "scheduler" else ())
    settle = metadata["options"]["settle"]
    arms = tuple(metadata["arms"])
    for arm in arms:
        info = metadata["arms"][arm]
        binary = ROOT / "build" / arm / "bin" / cell["binary"]
        assert file_sha(binary) == info["sha256"][cell["binary"]], binary
    out = baseline / "control-rechecks" / args.cell
    arm_raw = out / "raw" / args.cell

    with (ROOT.parent / "pair.lock").open("a") as mutex:
        fcntl.flock(mutex, fcntl.LOCK_EX | fcntl.LOCK_NB)
        check_idle()
        arm_raw.mkdir(parents=True)
        metadata.update(cells=[cell], recheck=dict(cell=args.cell, blocks=args.blocks,
                                                  reason="shifted K/K2 control in original round"))
        (out / "metadata.json").write_text(json.dumps(metadata, indent=2) + "\n")
        (arm_raw / "before.json").write_text(json.dumps(snapshot()))
        os.environ.pop("LD_PRELOAD", None)
        orders = order_map(arms, args.blocks, f"port2/control-recheck/{args.round}/{args.cell}")
        print(f"{args.round} {args.cell}: {args.blocks} fresh blocks, approximately "
              f"{(args.blocks + 1) * len(arms) * 1.9 / 60:.1f} min", flush=True)
        with (out / "samples.jsonl").open("w", buffering=1) as samples:
            for block, order in orders.items():
                for slot, arm in enumerate(order):
                    binary = ROOT / "build" / arm / "bin" / cell["binary"]
                    row = meter_arm(arm, binary, cell, options, arm_raw, "control-recheck", block)
                    row["slot"] = slot
                    samples.write(json.dumps(row, allow_nan=False) + "\n")
                    if row["status"] != "ok":
                        print(block, arm, row["status"], flush=True)
                    time.sleep(settle)
                if block >= 0 and (block + 1) % len(arms) == 0:
                    print(f"{block + 1}/{args.blocks} blocks", flush=True)
        (arm_raw / "after.json").write_text(json.dumps(snapshot()))
        (arm_raw / "status.json").write_text(json.dumps({
            "measured_blocks": args.blocks,
            "added_blocks_for": "independent recheck of shifted K/K2",
        }) + "\n")

    _, [control], comparisons, secondaries = analyze_round(out)
    output_csv(out / "ratios.csv", comparisons)
    output_csv(out / "secondary.csv", secondaries)
    floor = next(row["floor_pct"] for row in comparisons)
    lines = [
        f"# {args.round} {args.cell} control recheck", "",
        f"The original cell had a shifted K/K2 control. This independent replication used "
        f"{args.blocks} fresh randomized blocks with the same binaries, fixture and CPUs.",
        f"K2/K {formatted_ratio(control['control'])}. Floor {number(floor)}%. "
        f"Valid K/K2 blocks {control['control_pairs']}/{args.blocks}.",
        "", "| Arm | Arm/K | Arm/P |", "| --- | --- | --- |",
    ]
    results = {(r["arm"], r["base"]): r for r in comparisons}
    for arm in arms:
        lines.append(f"| {arm} | {text_ratio(results[arm, 'K'])} | {text_ratio(results[arm, 'P'])} |")
    lines.extend(["", "Raw process records are in `samples.jsonl`. Secondary metrics and comparison detail "
                  "are in `secondary.csv` and `ratios.csv`."])
    (out / "summary.md").write_text("\n".join(lines) + "\n")
    print(out / "summary.md")


if __name__ == "__main__":
    main()
