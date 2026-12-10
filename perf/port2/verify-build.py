#!/usr/bin/env python3
"""Verify the archived builds, source manifests and smoke results."""
from hashlib import file_digest
import json
import math
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parent
builds = root / "build"


def sha(path):
    with path.open("rb") as file:
        return file_digest(file, "sha256").hexdigest()


def manifest(path):
    return {name: value for value, name in
            (line.split() for line in path.read_text().splitlines())}


def listing(path):
    raw = path.read_text().strip()
    cases = json.loads(raw) if raw.startswith("[") else raw.splitlines()
    assert len(cases) == len(set(cases)), path
    return cases


def text_digest(path, scratch):
    subprocess.run(["objcopy", "-O", "binary", "--only-section=.text", path, scratch], check=True)
    return sha(scratch)


def main():
    binaries = ("perf-micro", "perf-pressure")
    rebuilt = {"X1", "X2", "X3", "X3c", "X4", "X6", "X8", "X9"}
    result = {}
    targets = set()
    revision_rows = [line.split("\t") for line in (root / "arms.tsv").read_text().splitlines()]
    assert len(revision_rows) == 16 and len({row[0] for row in revision_rows}) == 16
    for arm, repository, revision in revision_rows:
        saved = builds / arm
        with (saved / "build.log").open() as file:
            lines = file.readlines()
        assert (saved / "status").read_text().strip() == "0", arm
        assert all(any(f"Compiling {crate} " in line for line in lines)
                   for crate in ("commonware-runtime", *binaries)), arm
        assert any("Finished `release` profile" in line for line in lines), arm
        assert (saved / "archive-sha.txt").read_text().strip() == revision, arm
        tree = subprocess.check_output(
            ["git", "-C", repository, "rev-parse", revision + "^{tree}"], text=True,
        ).strip()
        assert (saved / "archive-tree.txt").read_text().strip() == tree, arm
        env = (saved / "environment.txt").read_text().splitlines()
        target, = (line.split("=", 1)[1] for line in env if line.startswith("CARGO_TARGET_DIR="))
        assert target not in targets and not Path(target).exists(), target
        targets.add(target)
        assert all(line in env for line in ("RUSTC_WRAPPER=unset", "RUSTFLAGS=unset", "jobs=16",
                 "RELEASE_DEBUG=line-tables-only", "INCREMENTAL=0", "release: 1.100.1")), arm
        expected_cpus = "0-31" if arm in rebuilt else "0-19"
        assert any(line.endswith(f"affinity list: {expected_cpus}") for line in env), arm
        checksums = manifest(saved / "binary-sha256.txt")
        assert set(checksums) == set(binaries)
        assert all(sha(saved / "bin" / name) == checksums[name] for name in binaries), arm
        [smoke] = [
            json.loads(line) for line in (saved / "smoke.stdout").read_text().splitlines()
            if line.startswith("{")
        ]
        assert (smoke["case"], smoke["workers"], smoke["metric"]) == ("spawn", 2, "ns/op"), arm
        assert smoke["operations"] > 0 and math.isfinite(smoke["value"]) and smoke["value"] > 0
        result[arm] = {
            "repository": repository,
            "archive": revision,
            "tree": tree,
            "archive_sha256": (saved / "archive-sha256.txt").read_text().strip(),
            "sha256": checksums,
            "smoke": {"case": "spawn", "workers": 2, "operations": smoke["operations"]},
            "harness": manifest(saved / "harness-sha256.txt"),
            "original_lock": manifest(saved / "original-lock-sha256.txt")["Cargo.lock"],
            "build_lock": manifest(saved / "build-lock-sha256.txt")["Cargo.lock"],
            "cases": {kind: listing(saved / (kind + ".list"))
                      for kind in ("micro", "pressure", "scheduler")},
        }

    controls = {}
    k = result["K"]
    assert result["K2"]["archive"] == k["archive"]
    for field in ("harness", "original_lock", "build_lock", "cases"):
        assert all(item[field] == k[field] for item in result.values()), field
    for path, digest in k["harness"].items():
        assert sha(root / "harness" / path.removeprefix("perf-")) == digest, path
    assert len(k["cases"]["micro"]) == 14 and len(k["cases"]["scheduler"]) == 41
    assert len(k["cases"]["pressure"]) == 49
    assert set(k["cases"]["scheduler"]) <= set(k["cases"]["pressure"])
    with tempfile.TemporaryDirectory(prefix="port2-control-") as temp:
        section = Path(temp) / "text"
        for name in binaries:
            pair = [text_digest(builds / a / "bin" / name, section) for a in ("K", "K2")]
            controls[name] = {arm: digest for arm, digest in zip(("K", "K2"), pair, strict=True)}
            controls[name]["text_equal"] = pair[0] == pair[1]

    (root / "build-provenance.json").write_text(json.dumps({
        "arms": result,
        "control_text_sections": controls,
    }, indent=2) + "\n")
    print("Verified 16 archive commits, 32 executable hashes and 16 smoke results")
    print("K/K2 .text:", {name: item["text_equal"] for name, item in controls.items()})


if __name__ == "__main__":
    main()
