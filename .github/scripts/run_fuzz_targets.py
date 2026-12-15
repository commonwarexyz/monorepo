#!/usr/bin/env -S uv run -s

# /// script
# requires-python = ">=3.9"
# dependencies = []
# ///
"""
Run cargo-fuzz targets concurrently with buffered per-target output.

Each target runs in its own subprocess whose combined stdout and stderr are
buffered to a temporary file and printed atomically when the target exits, so
parallel runs stay readable in CI logs. On the first non-zero exit, queued
targets are skipped while active targets finish and flush their logs.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import shutil
import subprocess
import sys
import tempfile
import threading
import time


def run_target(
    target: str,
    args: argparse.Namespace,
    stop_event: threading.Event,
    io_lock: threading.Lock,
) -> tuple[str, int]:
    if stop_event.is_set():
        return target, 0

    cmd = ["cargo"]
    if args.toolchain:
        cmd.append(args.toolchain)
    cmd.extend(["fuzz", "run"])
    if args.features:
        cmd.extend(["--no-default-features", "--features", args.features])
    cmd.extend(
        [
            target,
            "--fuzz-dir",
            args.fuzz_dir,
            "--",
            f"-max_total_time={args.max_time}",
            f"-rss_limit_mb={args.max_mem}",
        ]
    )

    start = time.monotonic()
    with tempfile.TemporaryFile(mode="w+b") as log:
        try:
            proc = subprocess.run(cmd, stdout=log, stderr=subprocess.STDOUT)
        except BaseException:
            stop_event.set()
            raise
        if proc.returncode != 0:
            stop_event.set()
        elapsed = time.monotonic() - start
        log.seek(0)
        with io_lock:
            header = f"=== fuzz target: {target} (exit {proc.returncode}, {elapsed:.1f}s) ===\n"
            sys.stdout.buffer.write(header.encode("utf-8"))
            shutil.copyfileobj(log, sys.stdout.buffer)
            sys.stdout.buffer.flush()

    return target, proc.returncode


def main() -> int:
    parser = argparse.ArgumentParser(description="Run cargo-fuzz targets in parallel.")
    parser.add_argument("--jobs", type=int, required=True)
    parser.add_argument("--fuzz-dir", required=True)
    parser.add_argument("--max-time", required=True)
    parser.add_argument("--max-mem", required=True)
    parser.add_argument("--toolchain", default="")
    parser.add_argument(
        "--features",
        default="",
        help="replace the default features with these (comma-separated)",
    )
    parser.add_argument("targets", nargs="+")
    args = parser.parse_args()

    if args.jobs < 1:
        sys.exit(f"run_fuzz_targets.py: --jobs must be >= 1, got {args.jobs}")

    stop_event = threading.Event()
    io_lock = threading.Lock()
    first_error = 0

    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        futures = [
            pool.submit(run_target, target, args, stop_event, io_lock)
            for target in args.targets
        ]
        for fut in as_completed(futures):
            _, rc = fut.result()
            if rc != 0 and first_error == 0:
                first_error = rc

    return first_error


if __name__ == "__main__":
    sys.exit(main())
