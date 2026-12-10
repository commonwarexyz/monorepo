#!/usr/bin/env python3
"""Verify binaries added to a follow-up campaign from archived arm tips."""

import argparse
import json
from pathlib import Path
import runpy
import subprocess
import tempfile

tools = runpy.run_path(str(Path(__file__).with_name("verify-build.py")))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arms", type=Path, required=True)
    parser.add_argument("--build", type=Path, required=True)
    parser.add_argument("--harness", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--new-case")
    args = parser.parse_args()
    result = {}
    targets = set()
    for row in args.arms.read_text().splitlines():
        arm, repo, revision = row.split("\t")
        build = args.build / arm
        sha = tools["sha"]
        manifest = tools["manifest"]
        assert arm not in result
        assert (build / "archive-sha.txt").read_text().strip() == revision
        tree = subprocess.check_output(["git", "-C", repo, "rev-parse", revision + "^{tree}"], text=True).strip()
        assert (build / "archive-tree.txt").read_text().strip() == tree
        assert (build / "status").read_text().strip() == "0", arm
        environment = (build / "environment.txt").read_text().splitlines()
        target, = (line.split("=", 1)[1] for line in environment if line.startswith("CARGO_TARGET_DIR="))
        assert target not in targets and not Path(target).exists(), target
        targets.add(target)
        assert all(line in environment for line in ("RUSTC_WRAPPER=unset", "RUSTFLAGS=unset",
                   "RELEASE_DEBUG=line-tables-only", "INCREMENTAL=0", "release: 1.100.1")), arm
        checksums = manifest(build / "binary-sha256.txt")
        assert all(sha(build / "bin" / name) == digest for name, digest in checksums.items()), arm
        log = (build / "build.log").read_text()
        assert "Compiling commonware-runtime " in log and "Finished `release` profile" in log, arm
        assert all(f"Compiling {name} " in log for name in checksums), arm
        harness = manifest(build / "harness-sha256.txt")
        for path, digest in harness.items():
            assert sha(args.harness / path.removeprefix("perf-")) == digest, path
        cases = {kind: tools["listing"](build / (kind + ".list"))
                 for kind in ("micro", "pressure", "scheduler") if (build / (kind + ".list")).exists()}
        if args.new_case:
            assert args.new_case in cases["scheduler"], arm
        [smoke] = [
            json.loads(line) for line in (build / "smoke.stdout").read_text().splitlines()
            if line.startswith("{")
        ]
        assert smoke["case"] == "spawn" and smoke["workers"] == 2 and smoke["operations"] > 0, arm
        result[arm] = {
            "repository": repo, "archive": revision, "tree": tree,
            "archive_sha256": (build / "archive-sha256.txt").read_text().strip(),
            "sha256": checksums, "smoke": {"case": smoke["case"], "operations": smoke["operations"]},
            "harness": harness, "cases": cases,
            "original_lock": manifest(build / "original-lock-sha256.txt")["Cargo.lock"],
            "build_lock": manifest(build / "build-lock-sha256.txt")["Cargo.lock"],
        }

    k = result["K"]
    assert result["K2"]["archive"] == k["archive"]
    for field in ("harness", "cases", "original_lock", "build_lock"):
        assert all(arm[field] == k[field] for arm in result.values()), field
    with tempfile.TemporaryDirectory(prefix="port2-follow-up-text-") as scratch:
        section = Path(scratch) / "text"
        controls = {}
        for name in k["sha256"]:
            pair = {arm: tools["text_digest"](args.build / arm / "bin" / name, section) for arm in ("K", "K2")}
            controls[name] = {**pair, "text_equal": pair["K"] == pair["K2"]}
            assert controls[name]["text_equal"], name
    args.output.write_text(json.dumps({"arms": result, "control_text_sections": controls}, indent=2) + "\n")
    print(f"Verified {len(result)} archives and {sum(len(item['sha256']) for item in result.values())} binary hashes")


if __name__ == "__main__":
    main()
