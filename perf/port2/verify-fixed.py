#!/usr/bin/env python3
"""Check fixed-tip test evidence and capture the performance build ledger."""

import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parent
FIXED = ("X1", "X2", "X3", "X3c", "X4", "X6", "X8", "X9")
MODELS = (
    "test_park_global_return_before_blocking_catch_up",
    "test_global_push_and_local_backlog_racing_park_return",
    "test_backlog_racing_the_gated_last_search_return",
    "test_takes_racing_the_gated_last_search_return",
)


def main():
    current = json.loads((ROOT / "build-provenance.json").read_text())
    old = json.loads((ROOT / "retired-pre-loom-fix/build-provenance.json").read_text())
    report = [
        "# Port timing campaign build and gate evidence", "",
        "Eight arms were rebuilt after restoring the unconditional kick on the park's global branch. "
        "The end-search work gate is present in the fixed D arms. The original build ledger is in "
        "`retired-pre-loom-fix/BUILD.md`.", "",
        "| Arm | Archived commit | Native runtime suite | Clippy 1.100.0, plain and Loom |",
        "| --- | --- | --- | --- |",
    ]
    for arm, evidence in current["arms"].items():
        revision = evidence["archive"]
        if arm in FIXED:
            assert revision != old["arms"][arm]["archive"], arm
            gate = ROOT / "gates" / arm
            assert (gate / "revision.txt").read_text().strip() == revision, arm
            assert (gate / "status").read_text().strip() == "0", arm
            assert (gate / "prior-pass.diff").read_text() == "", arm
            pass_names = (gate / "pass.txt").read_text().splitlines()
            skip_names = (gate / "skip.txt").read_text().splitlines()
            before = Path("/tmp/cand/gates", arm, "tests.log").read_text()
            expected_skips = sorted(re.findall(r"^\s+SKIP .*? commonware-runtime (.*)$", before, re.M))
            assert skip_names == expected_skips, arm
            log = (gate / "results.txt").read_text()
            assert "clippy plain PASS" in log and "clippy loom PASS" in log, arm
            assert f"{len(pass_names)} passed, {len(skip_names)} skipped" in log, (arm, log)
            report.append(f"| {arm} | `{revision[:12]}` | {len(pass_names)} passed, "
                          f"{len(skip_names)} skipped | Passed both |")
        else:
            assert evidence == old["arms"][arm], arm
            report.append(f"| {arm} | `{revision[:12]}` | Earlier build kept | — |")

    report += [
        "", "## Loom on the fixed X6 and X1 tips", "",
        "| Arm | Singleton park | Triple park | Backlog | Takes |",
        "| --- | ---: | ---: | ---: | ---: |",
    ]
    for arm in ("X6", "X1"):
        output = ROOT / "loom" / arm
        assert (output / "status").read_text().strip() == "0"
        revisions = (output / "revisions.txt").read_text().splitlines()
        assert revisions[0] == current["arms"][arm]["archive"], arm
        values = []
        for model in MODELS:
            log = (output / f"{model}.log").read_text()
            [seconds] = re.findall(r"1 passed; 0 failed;.*finished in (\d+\.\d+)s", log)
            values.append(f"Pass ({seconds} s)")
        report.append(f"| {arm} | " + " | ".join(values) + " |")
    report.extend([
        "",
        "Applied X6's model commits `110326761c` and `838214bb3c` and X1's `8b14301234` in disposable "
        "detached worktrees. Each model ran from a fresh release lib test build with the Loom feature. "
        "The original test preemption bounds remained in effect. The model patches and logs are under `loom/`.",
        "",
        "The updated `build-provenance.json` verifies the commit and tree IDs, archive and binary hashes, "
        "equivalent harness and lock files, case lists, and one positive two-worker spawn smoke result on every arm. "
        "The rebuilds used taskset CPUs 0–31. All controls and unchanged arms retain their original artifacts. "
        "K and K2 are independent builds with identical `.text` sections.",
        "",
        "Raw native and Clippy evidence is in `gates/`. The successful native test name sets match the same arms before the fix.",
        "",
        "## Rerun the fixed-tip build and gates",
        "",
        "```sh",
        "cd /workspace/perf/port2",
        "taskset -c 0-31 ./build.sh X1 X2 X3 X3c X4 X6 X8 X9",
        "taskset -c 0-31 ./gates.sh",
        "taskset -c 0-31 ./loom-fixed.sh",
        "python3 verify-build.py",
        "python3 verify-fixed.py",
        "```",
        "",
    ])
    (ROOT / "BUILD.md").write_text("\n".join(report))
    print("Verified eight fixed-tip native/Clippy gates, eight Loom model runs and all benchmark builds.")


if __name__ == "__main__":
    main()
