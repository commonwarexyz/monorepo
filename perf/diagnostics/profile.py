"""Run identical executable arguments with matched userspace sampling conditions."""

import argparse
import hashlib
import json
import math
import os
import re
import shutil
from pathlib import Path
import resource
import select
import statistics
import subprocess
import sys
import time

from symbolize import read_profile


HERE = Path(__file__).resolve().parent


def compile_sampler(out):
    sampler = out / "sample-preload.so"
    subprocess.run(
        ["/usr/bin/cc", "-O2", "-Wall", "-Wextra", "-Werror", "-fPIC", "-shared",
         "-pthread", "-o", sampler, HERE / "sample-preload.c"],
        check=True, env={**os.environ, "TMPDIR": str(out)},
    )
    return sampler


def benchmark_result(stdout, stock_direction):
    metrics = []
    for line in stdout.splitlines():
        if not line.startswith("{"):
            continue
        try:
            result = json.loads(line)
        except json.JSONDecodeError:
            continue
        if stock_direction:
            if result.get("backend") != "iouring":
                continue
            lane = result[stock_direction]
            rate = lane["ops_per_sec"]
            if rate <= 0 or not math.isfinite(rate):
                raise ValueError(f"invalid stock throughput {rate}")
            result = {**result, "metric": "ns/op", "value": 1000000000 / rate,
                      "ops": lane["ops"], "stock_p99_ns": lane["p99_latency_ns"]}
        if "metric" in result:
            metrics.append(result)
    if len(metrics) != 1 and (metrics or stock_direction):
        raise ValueError(f"expected one benchmark metric, found {len(metrics)}")
    return metrics[0] if metrics else None


def wait_for_child(child, timeout):
    # Python's wait(timeout) polls with backoff. A pidfd makes short wall
    # timings independent of that polling interval on the benchmark host.
    try:
        fd = os.pidfd_open(child.pid)
    except (AttributeError, OSError):
        return child.wait(timeout=timeout)
    try:
        ready = select.poll()
        ready.register(fd, select.POLLIN)
        if not ready.poll(math.ceil(timeout * 1000)):
            raise subprocess.TimeoutExpired(child.args, timeout)
        return child.wait()
    finally:
        os.close(fd)


def run(binary, argv, env, prefix, timeout, stock_direction):
    work = prefix.with_suffix(".work")
    work.mkdir()
    env = {**env, "BENCH_DIR": str(work), "TMPDIR": str(work), "RUST_BACKTRACE": "1"}
    command = [binary, *(str(work) if arg == "{work}" else arg for arg in argv)]
    output_path = prefix.with_suffix(".stdout")
    try:
        with output_path.open("wb") as output, prefix.with_suffix(".stderr").open("wb") as errors:
            before = resource.getrusage(resource.RUSAGE_CHILDREN)
            start = time.monotonic()
            with subprocess.Popen(command, cwd=work, env=env, stdout=output, stderr=errors) as child:
                try:
                    wait_for_child(child, timeout)
                except subprocess.TimeoutExpired:
                    child.kill()
                    raise
                wall = time.monotonic() - start
                after = resource.getrusage(resource.RUSAGE_CHILDREN)
    finally:
        shutil.rmtree(work)

    return {
        "wall_s": wall,
        "user_s": after.ru_utime - before.ru_utime,
        "sys_s": after.ru_stime - before.ru_stime,
        "voluntary_context_switches": after.ru_nvcsw - before.ru_nvcsw,
        "involuntary_context_switches": after.ru_nivcsw - before.ru_nivcsw,
        "returncode": child.returncode,
        "benchmark": benchmark_result(output_path.read_text(errors="replace"), stock_direction)
        if not child.returncode else None,
    }


def cpu_set(value):
    cpus = set()
    for item in value.split(","):
        match = re.fullmatch(r"(\d+)(?:-(\d+))?", item)
        if not match:
            raise argparse.ArgumentTypeError(f"invalid CPU range {item}")
        first, last = match.groups()
        if int(last or first) < int(first):
            raise argparse.ArgumentTypeError(f"reversed CPU range {item}")
        cpus.update(range(int(first), int(last or first) + 1))
    return cpus


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", action="append", type=Path, required=True,
                        help="executable; repeat for A/B")
    parser.add_argument("--out", type=Path, required=True, help="new directory under diagnostics")
    parser.add_argument("--cpu", type=cpu_set, required=True, help="CPU list, e.g. 2,3-5")
    parser.add_argument("--symbol-cpu", type=cpu_set, help="affinity used only for symbolization")
    parser.add_argument("--settle", type=float, default=0.10)
    parser.add_argument("--period-us", type=int, default=20000)
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--timeout", type=float, default=20)
    parser.add_argument("--stock-direction", choices=("read", "write"),
                        help="normalize stock io_uring JSON to ns/op and preserve p99")
    parser.add_argument("--sample-only", action="store_true", help="skip perturbation controls")
    parser.add_argument("argv", nargs=argparse.REMAINDER)
    config = parser.parse_args()
    out = config.out.resolve()
    argv = config.argv[1:] if config.argv and config.argv[0] == "--" else config.argv
    if not out.is_relative_to(HERE) or out == HERE:
        parser.error("--out must be a new subdirectory under diagnostics")
    if config.rounds < 1 or not 1000 <= config.period_us <= 1000000:
        parser.error("rounds must be positive; period must lie within 1,000–1,000,000 us")
    if config.settle < 0 or config.timeout <= 0:
        parser.error("timeout must be positive and settle nonnegative")
    os.sched_setaffinity(0, config.cpu)
    binaries = [path.resolve(strict=True) for path in config.bin]
    out.mkdir()
    sampler = compile_sampler(out)
    env = os.environ.copy()
    env.pop("DALE_PROFILE_PREFIX", None)
    env.pop("DALE_PROFILE_US", None)
    env["TMPDIR"] = str(out)
    plan = {
        "binaries": [str(binary) for binary in binaries],
        "sha256": [],
        "argv": argv,
        "cpus": sorted(config.cpu),
        "symbol_cpus": sorted(config.symbol_cpu) if config.symbol_cpu else None,
        "period_us": config.period_us,
        "stock_direction": config.stock_direction,
        "runs": [],
    }
    for binary in binaries:
        with binary.open("rb") as source:
            plan["sha256"].append(hashlib.file_digest(source, "sha256").hexdigest())
    with (out / "plan.json").open("w") as log:
        json.dump(plan, log, indent=2)
    preload = f"{sampler} {env['LD_PRELOAD']}" if env.get("LD_PRELOAD") else str(sampler)
    for round_index in range(config.rounds):
        order = list(range(len(binaries)))
        if round_index % 2:
            order.reverse()
        for index in order:
            modes = [True] if config.sample_only else [False, True]
            if (round_index + index) % 2:
                modes.reverse()
            for sampled in modes:
                label = f"{round_index + 1:02d}-{index + 1}-{'sampled' if sampled else 'plain'}"
                prefix = out / label
                child_env = env if not sampled else {
                    **env,
                    "DALE_PROFILE_PREFIX": str(prefix),
                    "DALE_PROFILE_US": str(config.period_us),
                    "LD_PRELOAD": preload,
                }
                stats = run(binaries[index], argv, child_env, prefix, config.timeout,
                            config.stock_direction)
                row = {
                    "label": label,
                    "binary": index + 1,
                    "sampled": sampled,
                    **stats,
                }
                plan["runs"].append(row)
                with (out / "measurements.jsonl").open("a") as log:
                    print(json.dumps(row), file=log)
                print(json.dumps(row), flush=True)
                if stats["returncode"] or (stats["benchmark"] or {}).get("stalled"):
                    return stats["returncode"] or 1
                time.sleep(config.settle)

    # Defer symbolization until all of the measured child processes have exited.
    if config.symbol_cpu:
        os.sched_setaffinity(0, config.symbol_cpu)
    success = True
    for row in plan["runs"]:
        if row["sampled"]:
            prefix = out / row["label"]
            report = read_profile(prefix)
            with open(f"{prefix}.symbols.json", "w") as log:
                json.dump(report, log, indent=2)
            print(row["label"], report["samples"], "samples;", report["resolved"], "resolved")
            success &= not report["timer_errors"] and bool(report["resolved"])
    if not config.sample_only:
        for index in range(1, len(binaries) + 1):
            rows = [row for row in plan["runs"] if row["binary"] == index]
            metrics = {metric: [row[metric] for row in rows] for metric in ("wall_s", "user_s", "sys_s")}
            if all(row["benchmark"] and "value" in row["benchmark"] for row in rows):
                unit = rows[0]["benchmark"]["metric"]
                metrics[unit] = [row["benchmark"]["value"] for row in rows]
            for metric, values in metrics.items():
                plain = statistics.median(value for row, value in zip(rows, values) if not row["sampled"])
                sampled = statistics.median(value for row, value in zip(rows, values) if row["sampled"])
                ratios = []
                for pair in range(0, len(rows), 2):
                    flat, traced = sorted(zip(rows[pair:pair + 2], values[pair:pair + 2]),
                                          key=lambda entry: entry[0]["sampled"])
                    if flat[1]:
                        ratios.append(traced[1] / flat[1] - 1)
                change = f", median paired change {100 * statistics.median(ratios):+.2f}%" if ratios else ""
                print(f"binary {index} median {metric}: plain {plain:.6f}, sampled {sampled:.6f}{change}")
    return 0 if success else 1


if __name__ == "__main__":
    sys.exit(main())
