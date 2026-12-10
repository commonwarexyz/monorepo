#!/usr/bin/env python3
"""Record endpoint placement on the original ping4 warmup and release pattern."""

import fcntl
import json
from pathlib import Path
import time
from types import SimpleNamespace

from campaign import ROOT, check_idle, file_sha, meter_arm, order_map, snapshot


def main():
    base = ROOT / "R5" / "ping4-v2"
    provenance = json.loads((base / "build-provenance.json").read_text())
    directory = base / "trace"
    arms = ("K", "K2")
    widths = (4, 8)
    blocks = 12
    case = "ping4-trace"
    binaries = {arm: base / "build" / arm / "bin" / "perf-pressure" for arm in arms}
    for arm, binary in binaries.items():
        assert file_sha(binary) == provenance["arms"][arm]["sha256"]["perf-pressure"], arm
    with (ROOT.parent / "pair.lock").open("a") as mutex:
        fcntl.flock(mutex, fcntl.LOCK_EX | fcntl.LOCK_NB)
        check_idle()
        directory.mkdir()
        (directory / "metadata.json").write_text(json.dumps({
            "arms": {arm: provenance["arms"][arm] for arm in arms},
            "cpus": "16-31", "case": case, "widths": widths, "blocks": blocks,
            "script_sha256": file_sha(Path(__file__)),
        }, indent=2) + "\n")
        with (directory / "samples.jsonl").open("w", buffering=1) as raw:
            for width in widths:
                check_idle()
                options = SimpleNamespace(cpus="16-31", timeout=75, workers=width, scheduler_cases=(case,))
                cell = {"case": case, "width": width}
                out = directory / "raw" / f"{case}-w{width}"
                out.mkdir(parents=True)
                (out / "before.json").write_text(json.dumps(snapshot()))
                orders = order_map(arms, blocks, f"port2/R5/{case}-w{width}")
                for block, order in orders.items():
                    for slot, arm in enumerate(order):
                        row = meter_arm(arm, binaries[arm], cell, options, out, "ping4-trace", block)
                        row["slot"] = slot
                        raw.write(json.dumps(row, allow_nan=False) + "\n")
                        assert row["status"] == "ok", row
                        time.sleep(0.05)
                (out / "after.json").write_text(json.dumps(snapshot()))
                print(f"{case} w{width} {blocks} measured placement blocks", flush=True)


if __name__ == "__main__":
    main()
