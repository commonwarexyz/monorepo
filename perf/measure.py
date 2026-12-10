#!/usr/bin/env python3
"""Run pinned pairs and retain the first process result for every attempt."""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import re
import resource
import shutil
import signal
import subprocess
import time

from perf_counts import read_counts

root = Path(__file__).resolve().parent
parser = argparse.ArgumentParser(description=__doc__)
for arm in ("a", "a2", "b"):
    parser.add_argument(arm, type=Path)
parser.add_argument("output", type=Path)
parser.add_argument("--cpus", default="20-31")
parser.add_argument("--runs", type=int, default=12)
parser.add_argument("--control-runs", type=int, default=12)
parser.add_argument("--warmups", type=int, default=1)
parser.add_argument("--timeout", type=float, default=75)
parser.add_argument("--settle", type=float, default=0.10)
parser.add_argument("--cases", help="comma-separated case names")
parser.add_argument("--phase", choices=("control", "ab", "both"), default="both")
parser.add_argument("--suite", choices=("micro", "pressure", "scheduler", "storage", "all"), default="all")
parser.add_argument("--workers", type=int, choices=(2, 4, 8, 16),
                    help="worker count for scheduler cases (default 8)")
parser.add_argument("--list", action="store_true")
parser.add_argument("--perf-stat", nargs="?", const="all", choices=("all", "A", "A2", "B"),
                    help="count cycles and instructions on all arms, or on one named arm")
parser.add_argument("--alternate-order", action="store_true", help="reverse every other pair")

TIMING_EVENTS = ("cycles", "instructions")


storage_cases = {
    "stock-read-rand": ("read_rand", "read", "64", ("--cache", "warm")),
    "stock-write-seq": ("write_seq", "write", "64", ()),
    "stock-sync-split": ("write_sync", "write", "1", ("--sync-method", "write_then_sync")),
    "stock-sync-combined": ("write_sync", "write", "1", ("--sync-method", "write_and_sync")),
}


def suite_case_lists(arms, suite):
    suites = {}
    for name in (("micro", "pressure", "storage") if suite == "all" else (suite,)):
        binary_name = "perf-pressure" if name == "scheduler" else f"perf-{name}"
        if name == "storage":
            for path in arms.values():
                if not (path / "target/release" / binary_name).is_file():
                    raise RuntimeError(f"missing stock storage benchmark executable in {path}")
            suites[binary_name] = list(storage_cases)
            continue
        flag = "--list-scheduler" if name == "scheduler" else "--list"
        listings = [subprocess.check_output([path / "target/release" / binary_name, flag], text=True)
                    for path in arms.values()]
        if len(set(listings)) != 1:
            raise RuntimeError(f"{binary_name} case list differs across arms")
        listing = listings[0].strip()
        if listing.startswith("["):
            cases = json.loads(listing)
        else:
            cases = listing.split()
        if not cases or not all(re.fullmatch(r"[-a-zA-Z0-9_]+", case) for case in cases):
            raise RuntimeError(f"invalid names from {binary_name}: {listing}")
        suites[binary_name] = cases
    return suites


def blockers():
    active = subprocess.check_output(["ps", "-eo", "pid,stat,comm,args"], text=True)
    return [line for line in active.splitlines() if re.match(
        r"\s*\d+\s+[^Z]\S*\s+(?:rustc|rustdoc|cargo|clippy-driver|cc1|cc1plus)\s", line
    ) and (" build " in line or " test " in line or " nextest " in line or not re.search(r"\bcargo\s", line))]


def snapshot():
    return {p: Path(p).read_text() for p in ("/proc/loadavg", "/proc/stat", "/sys/fs/cgroup/cpu.stat")
            if Path(p).is_file()}


def primary(stdout, case):
    results = []
    for line in stdout.splitlines():
        if line.startswith("{"):
            entry = json.loads(line)
            if case in storage_cases and entry.get("backend") == "iouring":
                direction = storage_cases[case][1]
                rate = entry[direction]["ops_per_sec"]
                if rate <= 0:
                    raise ValueError(f"nonpositive storage throughput for {case}")
                results.append({**entry, "metric": "ns/op", "value": 1_000_000_000 / rate,
                                "stock_p99_ns": entry[direction]["p99_latency_ns"]})
            elif "metric" in entry:
                results.append(entry)
    if len(results) != 1:
        raise ValueError(f"expected one result, got {len(results)}")
    entry = results[0]
    if (not isinstance(entry["metric"], str) or
        not isinstance(entry.get("value"), (float, int)) or
        not math.isfinite(entry["value"]) or entry["value"] < 0):
        raise ValueError(f"invalid measurement {entry}")
    return entry


def command_for(binary, case, work, workers=None):
    if case not in storage_cases:
        return [binary, case] if workers is None else [binary, case, "--workers", str(workers)]
    workload, _, inflight, extra = storage_cases[case]
    return [binary, "--backend", "iouring", "--workload", workload,
            "--duration", "1", "--file-size", "64M", "--io-size", "4K",
            "--worker-threads", "1", "--inflight", inflight, "--ring-size", "1024",
            "--storage-queue-depth", "1024", "--root", work, "--output", "json", *extra]


def operation_count(case, result):
    if case in storage_cases:
        count = result[storage_cases[case][1]]["ops"]
    else:
        count = next((result[key] for key in
                      ("ops", "operations", "requests_completed", "receives", "reads")
                      if key in result), None)
    if not isinstance(count, int) or count <= 0:
        raise ValueError(f"{case}: invalid operation count {count}")
    return count


def attach_timing_counts(path, case, result):
    operations = operation_count(case, result)
    counts = read_counts(path, TIMING_EVENTS)
    for name, entry in counts.items():
        result[f"{name}_per_op"] = entry.value / operations
    return {"operations": operations, "events": {name: vars(entry) for name, entry in counts.items()}}


def attempt(arm, binary, case, options, output, phase, iteration):
    work = output / "work" / f"{case}-{phase}-{iteration}-{arm}"
    work.mkdir(parents=True, exist_ok=False)
    label = f"{case}-{phase}-{iteration}-{arm}"
    stdout = output / f"{label}.stdout"
    stderr = output / f"{label}.stderr"
    env = os.environ.copy()
    env.update(BENCH_DIR=str(work), TMPDIR=str(work), RUST_BACKTRACE="1")
    command = ["taskset", "-c", options.cpus]
    counting = getattr(options, "perf_stat", None) in ("all", arm)
    counter_path = output / f"{label}.perf-stat.csv"
    if counting:
        command.extend(["perf", "stat", "-x", ";", "--no-big-num", "-o", counter_path,
                        "-e", "{" + ",".join(TIMING_EVENTS) + "}", "--"])
        env["LC_ALL"] = "C"
    scheduler_case = case in getattr(options, "scheduler_cases", ())
    workers = getattr(options, "workers", None) if scheduler_case else None
    command.extend(command_for(binary, case, work, workers))
    before_cpu = resource.getrusage(resource.RUSAGE_CHILDREN)
    start_time = time.monotonic()
    real_start = time.time_ns()
    record = {"case": case, "arm": arm, "phase": phase, "iteration": iteration,
              "time_unix_ns": real_start, "command": list(map(str, command))}
    if scheduler_case:
        record["workers"] = workers or 8
    with stdout.open("w") as sout, stderr.open("w") as serr:
        with subprocess.Popen(command, cwd=work, env=env, stdout=sout, stderr=serr,
                              start_new_session=True) as child:
            try:
                record["returncode"] = child.wait(timeout=options.timeout)
                record["status"] = "ok" if child.returncode == 0 else "exit"
            except (subprocess.TimeoutExpired, KeyboardInterrupt) as exc:
                try:
                    os.killpg(child.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                child.wait()
                if isinstance(exc, KeyboardInterrupt):
                    raise
                record["status"] = "timeout"
    record["elapsed_seconds"] = time.monotonic() - start_time
    after_cpu = resource.getrusage(resource.RUSAGE_CHILDREN)
    record["process_user_seconds"] = after_cpu.ru_utime - before_cpu.ru_utime
    record["process_system_seconds"] = after_cpu.ru_stime - before_cpu.ru_stime
    if record["status"] == "ok":
        try:
            record["result"] = primary(stdout.read_text(), case)
            if scheduler_case and record["result"].get("workers") != record["workers"]:
                raise ValueError(f"{case}: unexpected worker count")
            if record["result"].get("stalled"):
                record["status"] = "stalled"
            elif counting:
                record["perf_stat"] = attach_timing_counts(counter_path, case, record["result"])
        except (ValueError, KeyError, OSError) as exc:
            record["status"] = "invalid"
            record["error"] = str(exc)
    shutil.rmtree(work)
    return record


if __name__ == "__main__":
    opts = parser.parse_args()
    if min(opts.runs, opts.control_runs) < 10:
        parser.error("at least ten runs per arm are required")
    arms = {arm: getattr(opts, arm.lower()).resolve() for arm in ("A", "A2", "B")}
    suites = suite_case_lists(arms, opts.suite)
    opts.scheduler_cases = []
    if opts.suite == "scheduler":
        opts.scheduler_cases = suites["perf-pressure"]
    elif opts.workers is not None:
        if "perf-pressure" not in suites:
            parser.error("--workers requires scheduler cases")
        opts.scheduler_cases = suite_case_lists(arms, "scheduler")["perf-pressure"]
    cases = opts.cases.split(",") if opts.cases else sum(suites.values(), [])
    if len(set(cases)) != len(cases) or set(cases) - set(sum(suites.values(), [])):
        parser.error("invalid case selection")
    if opts.list:
        print(*cases, sep="\n")
        raise SystemExit
    directory = opts.output.resolve()
    directory.mkdir(parents=True, exist_ok=False)
    source_hashes = [path.joinpath("harness-sha256.txt").read_bytes() for path in arms.values()]
    locks = [path.joinpath("src/Cargo.lock").read_bytes() for path in arms.values()]
    if len(set(source_hashes)) != 1 or len(set(locks)) != 1:
        raise RuntimeError("benchmark source or the dependency lock differs between arms")
    assert arms["A"].joinpath("archive-sha").read_text() == arms["A2"].joinpath("archive-sha").read_text()
    mode = {"all": "bench", "scheduler": "pressure"}.get(opts.suite, opts.suite)
    metadata = {
        "host": platform.uname()._asdict(), "options": vars(opts), "suites": suites,
        "arms": {},
    }
    for arm, path in arms.items():
        env_file = next(path / f"{candidate}-environment.txt" for candidate in (mode, "bench")
                        if (path / f"{candidate}-environment.txt").is_file())
        hashes = {}
        for binary_name in suites:
            binary = path / "target/release" / binary_name
            with binary.open("rb") as exe:
                hashes[binary_name] = hashlib.file_digest(exe, "sha256").hexdigest()
        metadata["arms"][arm] = {
            "archive-sha": (path / "archive-sha").read_text(),
            "harness-sha256.txt": (path / "harness-sha256.txt").read_text(),
            "environment": env_file.read_text(),
            "executable-sha256": hashes,
        }
    (directory / "metadata.json").write_text(json.dumps(metadata, indent=2, default=str) + "\n")
    phases = ("control", "ab") if opts.phase == "both" else (opts.phase,)
    with (directory / "samples.jsonl").open("w", buffering=1) as raw:
        for phase in phases:
            right = "A2" if phase == "control" else "B"
            count = opts.control_runs if phase == "control" else opts.runs
            for case in cases:
                binary_name, = [binary for binary, names in suites.items() if case in names]
                competing = blockers()
                if competing:
                    raise RuntimeError(f"builds active before {phase}/{case}: {competing}")
                (directory / f"{phase}-{case}-pre.json").write_text(json.dumps(snapshot()))
                ok = 0
                for index in range(-opts.warmups, count):
                    order = (right, "A") if opts.alternate_order and index % 2 else ("A", right)
                    for arm in order:
                        binary = arms[arm] / "target/release" / binary_name
                        record = attempt(arm, binary, case, opts, directory, phase, index)
                        raw.write(json.dumps(record) + "\n")
                        ok += index >= 0 and record["status"] == "ok"
                        if record["status"] != "ok":
                            print(case, phase, index, arm, record["status"], flush=True)
                        time.sleep(opts.settle)
                (directory / f"{phase}-{case}-post.json").write_text(json.dumps(snapshot()))
                print(case, phase, f"{ok}/{count*2} successful measured processes", flush=True)
