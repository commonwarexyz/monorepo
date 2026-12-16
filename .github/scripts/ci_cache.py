"""Estimate excess Cargo build time using measured kache and Cargo results."""

import os
import re
import subprocess
from datetime import datetime
from functools import cache
from statistics import median_high

# A restore of the dependency cache says nothing about kache's workspace hits.
# Look at compile cost, since one expensive miss can dominate hundreds of hits.
HIT_RATE = re.compile(
    rb"\| \*\*Hit rate\*\* \| [0-9.]+% count / (\d{1,3}(?:\.\d+)?)% by compile cost \|"
)
FINISHED = re.compile(
    rb" +Finished `[^`]+` profile .* target\(s\) in (?:(\d{1,3})m )?(\d{1,4}(?:\.\d+)?)s"
)


def build_stats(log, steps):
    """Match kache's post-job report and a Cargo duration inside a single step."""
    hits = []
    longest = 0
    for line in log.splitlines():
        if b"Finished" not in line and b"**Hit rate**" not in line:
            continue
        timestamp, _, text = line.partition(b" ")
        try:
            end = int(datetime.fromisoformat(timestamp.decode("ascii")).timestamp())
        except (ValueError, OverflowError, OSError):
            continue
        if match := HIT_RATE.fullmatch(text):
            if any(
                name == "Post Run setup" and start <= end <= stop
                for name, start, stop in steps
            ):
                hits.append(float(match[1]))
        elif match := FINISHED.fullmatch(re.sub(rb"\x1b\[[0-9;]*m", b"", text)):
            seconds = 60 * int(match[1] or 0) + int(float(match[2]))
            # Use elapsed build time, never the sum of parallel compiler CPU times.
            if any(start <= end - seconds <= end <= stop for _, start, stop in steps):
                longest = max(longest, seconds)
    if len(hits) == 1 and hits[0] <= 100 and longest:
        return hits[0], longest
    return None


@cache
def read_stats(job_id, steps):
    # Keep logs private and bounded. Missing or unrecognized evidence earns no adjustment.
    path = f"repos/{os.environ['GITHUB_REPOSITORY']}/actions/jobs/{job_id}/logs"
    try:
        log = subprocess.check_output(
            [
                "bash",
                "-o",
                "pipefail",
                "-c",
                'gh api --allow-escape-sequences "$1" | head -c 16777217',
                "bash",
                path,
            ],
            timeout=30,
            stderr=subprocess.DEVNULL,
        )
    except subprocess.SubprocessError:
        return None
    return build_stats(log, steps) if len(log) <= 16 * 1024 * 1024 else None


def cache_stats(job):
    steps = tuple(
        (
            step["name"],
            int(datetime.fromisoformat(step["started_at"]).timestamp()),
            int(datetime.fromisoformat(step["completed_at"]).timestamp()),
        )
        for step in job["steps"]
        if step["conclusion"] == "success"
        and step["started_at"]
        and step["completed_at"]
    )
    if any(name == "Post Run setup" for name, _, _ in steps):
        return read_stats(job["id"], steps)
    return None


def rebuild_seconds(job, peers):
    """Only adjust an unusually cold build with matching warmer observations."""
    stats = cache_stats(job)
    if not stats or stats[0] >= 50:
        return 0
    prior = []
    for peer in peers:
        if (
            peer["name"] != job["name"]
            or peer["labels"] != job["labels"]
            or peer["id"] == job["id"]
            or peer["conclusion"] != "success"
        ):
            continue
        if observation := cache_stats(peer):
            prior.append(observation)
    # Require at least three substantially warmer builds. Keep the median of
    # *all* matching builds so routine misses remain part of the budget.
    if sum(hit >= 70 for hit, _ in prior) < 3:
        return 0
    return max(0, stats[1] - median_high(seconds for _, seconds in prior))
