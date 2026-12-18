#!/usr/bin/env -S uv run -s

# /// script
# requires-python = ">=3.11"
# dependencies = ["pyyaml==6.0.3"]
# ///
"""Check the queue-free critical path of a pull request or merge group."""

import base64
import json
import os
import re
import subprocess
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from functools import cache
from itertools import islice
from pathlib import Path

import yaml
from ci_cache import rebuild_seconds

TIMER = ".github/workflows/ci-time.yml"
# Require these established workflows in historical samples when they ran on this head.
BASELINE_WORKFLOWS = {
    f".github/workflows/{name}.yml"
    for name in (
        "coverage",
        "fast",
        "forge",
        "loom",
        "mcp",
        "performance",
        "quint",
        "slow",
    )
}
SAMPLES = 9


def expected_workflows(event, action):
    """Wait even for workflows that have not appeared in the runs API yet."""
    expected = set()
    for path in Path(".github/workflows").glob("*.y*ml"):
        if str(path) == TIMER:
            continue
        triggers = yaml.load(path.read_bytes(), Loader=yaml.BaseLoader)["on"]
        if event not in triggers:
            continue
        config = triggers[event] if isinstance(triggers, dict) else None
        # The runs API tells us which path- and branch-filtered workflows fired.
        if config and config.keys() - {"types"}:
            continue
        if event == "pull_request":
            types = (config or {}).get("types", ["opened", "synchronize", "reopened"])
            if action not in types:
                continue
        expected.add(str(path))
    return expected


def api(path):
    endpoint = f"repos/{os.environ['GITHUB_REPOSITORY']}/{path}"
    for delay in (2, 5, 10, None):
        try:
            return json.loads(
                subprocess.check_output(["gh", "api", endpoint], timeout=60)
            )
        except (subprocess.SubprocessError, json.JSONDecodeError):
            if delay is None:
                raise
            time.sleep(delay)


def pages(path, key):
    page = 1
    while True:
        data = api(f"{path}&per_page=100&page={page}")
        yield from data[key]
        if page * 100 >= data["total_count"]:
            return
        if not data[key]:
            raise RuntimeError(f"Incomplete Actions results for {path}")
        page += 1


def critical_path(workflow, jobs, credits=None):
    """Each matrix finishes with its slowest shard. A join waits for its last parent."""
    definitions = workflow["jobs"]
    # The jobs API returns expanded display names, without job IDs or needs.
    patterns = {}
    for key, job in definitions.items():
        parts = re.split(r"\$\{\{.*?\}\}", job.get("name", key))
        pattern = ".*".join(map(re.escape, parts))
        if "matrix" in job.get("strategy", {}) and "name" not in job:
            pattern += r" \(.+\)"
        patterns[key] = re.compile(pattern)

    durations = {}
    winners = {}
    for job in jobs:
        if job["conclusion"] == "skipped":
            continue
        name = job["name"]
        if job["conclusion"] in (None, "cancelled", "timed_out"):
            raise ValueError(f"Incomplete job {name!r}")
        matches = [key for key, pattern in patterns.items() if pattern.fullmatch(name)]
        literals = [key for key in matches if definitions[key].get("name", key) == name]
        matches = literals or matches
        if len(matches) != 1:
            raise ValueError(f"Cannot identify job {name!r}")
        key = matches[0]
        if not job["started_at"] or not job["completed_at"]:
            raise ValueError(f"Missing timing for {name!r}")
        start = datetime.fromisoformat(job["started_at"])
        end = datetime.fromisoformat(job["completed_at"])
        if end < start:
            raise ValueError(f"Invalid timing for {name!r}")
        duration = int((end - start).total_seconds()) - (credits or {}).get(
            job["id"], 0
        )
        if key not in durations or duration > durations[key]:
            winners[key] = job
            durations[key] = duration

    @cache
    def finish(key):
        needs = definitions[key].get("needs", [])
        if isinstance(needs, str):
            needs = [needs]
        seconds, chain = max((finish(parent) for parent in needs), default=(0, []))
        return seconds + durations.get(key, 0), chain + [key]

    if not durations:
        raise ValueError("No timed jobs in workflow")
    duration, chain = max(finish(key) for key in durations)
    return duration, [(key, winners[key]) for key in chain if key in winners]


def measure(run, current):
    path = run["path"]
    if current:
        source = Path(path).read_bytes()
    else:
        # A PR can change the graph. Use each baseline's own dependencies.
        file = api(f"contents/{path}?ref={run['head_sha']}")
        source = base64.b64decode(file["content"])
    workflow = yaml.load(source, Loader=yaml.BaseLoader)
    jobs = list(pages(f"actions/runs/{run['id']}/jobs?filter=latest", "jobs"))
    return path, (workflow, jobs)


def longest(group, credits=None):
    def path(entry):
        name, (workflow, jobs) = entry
        seconds, chain = critical_path(workflow, jobs, credits)
        return seconds, name, chain

    return max(map(path, group.items()), key=lambda item: item[0])


def describe(result):
    seconds, path, chain = result
    return f"{seconds}s on `{Path(path).stem} / {' -> '.join(key for key, _ in chain)}`"


def adjusted_path(group, past):
    # Re-evaluate all shards and paths after each adjustment. A cache miss must
    # never cover up a second slow job, or remove time spent actually testing.
    credits = {}
    while True:
        result = longest(group, credits)
        _, path, chain = result
        for _, job in chain:
            if job["id"] in credits:
                continue
            peers = (
                peer for sample in past if path in sample for peer in sample[path][1]
            )
            credit = rebuild_seconds(job, peers)
            if credit:
                credits[job["id"]] = credit
                break
        else:
            return result, credits


def history(current, active):
    """Find complete, successful comparisons, one per other branch."""
    # Newly added workflows count immediately, even before they have a history.
    required = BASELINE_WORKFLOWS.intersection(active)
    groups = defaultdict(dict)
    event = current["event"]
    # Successful sibling workflows can belong to a group that failed CI Time
    # or was evicted. Only landed queue heads can set the next merge's budget.
    landed = None
    if event == "merge_group":
        landed = {commit["sha"] for commit in api("commits?sha=main&per_page=100")}
    # GitHub limits filtered searches to 1,000 results. Freeze the window on reruns.
    runs = pages(
        f"actions/runs?event={event}&status=success&created=%3C{current['created_at']}",
        "workflow_runs",
    )
    for run in islice(runs, 1000):
        branch, sha, path = run["head_branch"], run["head_sha"], run["path"]
        if (
            branch == current["head_branch"]
            or sha == current["head_sha"]
            or (landed is not None and sha not in landed)
            or path not in active
            or not run["head_repository"]
            or run["head_repository"]["id"] != run["repository"]["id"]
        ):
            continue
        groups[branch, sha].setdefault(path, run)

    seen = set()
    for (branch, _), group in groups.items():
        if branch not in seen and required <= group.keys():
            seen.add(branch)
            yield group


def siblings(current, fresh, reused):
    """Wait for all workflows on this head, regardless of completion order."""
    query = f"actions/runs?event={current['event']}&head_sha={current['head_sha']}"
    # Sibling workflows can register a little before this one. A previous run on
    # a reopened PR or a force-push back to this SHA must not satisfy the check.
    earliest = datetime.fromisoformat(current["created_at"]) - timedelta(minutes=2)
    for attempt in range(660):
        group = {}
        pending = set()
        for run in pages(query, "workflow_runs"):
            path = run["path"]
            if (
                path == TIMER
                or Path(path).parent != Path(".github/workflows")
                or not run["head_repository"]
                or run["head_repository"]["id"] != current["head_repository"]["id"]
                or run["head_branch"] != current["head_branch"]
                or (
                    path not in reused
                    and datetime.fromisoformat(run["created_at"]) < earliest
                )
                or run["conclusion"] == "cancelled"
            ):
                continue
            if run["status"] != "completed":
                pending.add(path)
            if run["conclusion"] == "skipped" and path in BASELINE_WORKFLOWS:
                continue
            if path not in group or run["id"] > group[path]["id"]:
                group[path] = run
        # Allow replacements to register after cancellations or draft skips.
        missing = (fresh | reused) - group.keys()
        if missing and attempt >= 20:
            raise RuntimeError(f"No live CI runs after ten minutes: {sorted(missing)}")
        if not missing and not pending:
            failed = [
                p
                for p, run in group.items()
                if run["conclusion"] not in ("success", "skipped")
            ]
            if failed:
                raise RuntimeError(
                    f"Cannot measure incomplete CI. Rerun {sorted(failed)} and then CI Time."
                )
            return {
                p: run for p, run in group.items() if run["conclusion"] == "success"
            }
        print(f"Waiting for {sorted(pending | missing)}", flush=True)
        time.sleep(30)
    raise RuntimeError("Timed out waiting for CI")


def check(seconds, samples):
    # A slow runner can dominate a whole run. Use the upper quartile of recent
    # successful critical paths, with enough samples to discard a lone outlier.
    if len(samples) < 5:
        raise RuntimeError("Need at least five complete baseline runs")
    baseline = sorted(samples)[(3 * len(samples) - 1) // 4]
    return baseline, seconds * 5 > baseline * 6


def main():
    current = api(f"actions/runs/{os.environ['GITHUB_RUN_ID']}")
    payload = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text())
    expected = expected_workflows(current["event"], payload["action"])
    reused = set()
    if payload["action"] == "ready_for_review":
        reused = expected_workflows("pull_request", "synchronize") - expected
    # Collect history while the current jobs run to keep it off the critical path.
    samples = {}
    comparisons = {}
    with ThreadPoolExecutor(max_workers=4) as pool:
        for past in islice(history(current, expected | reused), 30):
            sha = next(iter(past.values()))["head_sha"]
            try:
                sample = dict(pool.map(lambda run: measure(run, False), past.values()))
                result = longest(sample)
            except (ValueError, yaml.YAMLError, subprocess.SubprocessError) as error:
                print(f"Discarding incomplete baseline {sha}: {error}", flush=True)
                continue
            print(f"{sha}: {describe(result)}", flush=True)
            comparisons[sha] = sample
            if len(comparisons) == SAMPLES:
                break

    # Apply the same rule to both sides. A wave of cold builds in the history
    # must not inflate the threshold for subsequent changes.
    for sha, sample in comparisons.items():
        adjusted, _ = adjusted_path(sample, comparisons.values())
        samples[sha] = adjusted[0]
    group = siblings(current, expected, reused)
    with ThreadPoolExecutor(max_workers=4) as pool:
        measured = dict(pool.map(lambda run: measure(run, True), group.values()))
    raw = longest(measured)
    result, credits = adjusted_path(measured, comparisons.values())
    seconds = result[0]
    baseline, failed = check(seconds, list(samples.values()))
    advisory = current["event"] == "pull_request"
    summary = (
        f"## CI wall-clock time ({'advisory' if advisory else 'merge queue'})\n\n"
        f"Measured {describe(raw)}.\n\n"
        f"Compared {describe(result)} ({seconds / baseline - 1:+.1%}). "
        f"Limit: {baseline * 1.2:.1f}s (+20%).\n\n"
        f"Queue-free critical path, compared with the 75th percentile "
        f"({baseline}s) of {len(samples)} successful `{current['event']}` runs.\n\n"
        + ", ".join(f"`{sha[:8]}` {value}s" for sha, value in samples.items())
    )
    for job_id, credit in credits.items():
        summary += f"\n\nJob {job_id} had a cold compiler cache. Excluded {credit}s of excess Cargo build time."
    print(summary)
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as out:
        print(summary, file=out)
    if failed:
        message = "CI wall-clock time exceeds the baseline by more than 20%"
        if advisory:
            print(f"::warning::{message}")
        else:
            raise SystemExit(f"::error::{message}")


if __name__ == "__main__":
    main()
