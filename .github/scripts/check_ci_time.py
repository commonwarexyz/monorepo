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
from datetime import datetime
from functools import cache
from itertools import islice
from pathlib import Path

import yaml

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
            # Marking a draft ready reuses the workflows from its last push.
            actions = {action}
            if action == "ready_for_review":
                actions.add("synchronize")
            types = (config or {}).get("types", ["opened", "synchronize", "reopened"])
            if not actions.intersection(types):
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


def critical_path(workflow, jobs):
    """Each matrix finishes with its slowest shard. A join waits for its last parent."""
    definitions = workflow["jobs"]
    # The jobs API returns expanded display names, without job IDs or needs.
    patterns = {}
    for key, job in definitions.items():
        parts = re.split(r"\$\{\{.*?\}\}", job.get("name", key))
        pattern = ".*".join(map(re.escape, parts))
        if "strategy" in job and "name" not in job:
            pattern += r" \(.+\)"
        patterns[key] = re.compile(pattern)

    durations = {}
    for job in jobs:
        if job["conclusion"] in ("skipped", "cancelled"):
            continue
        name = job["name"]
        matches = [key for key, pattern in patterns.items() if pattern.fullmatch(name)]
        if len(matches) != 1:
            raise ValueError(f"Cannot identify job {name!r}")
        key = matches[0]
        if not job["started_at"] or not job["completed_at"]:
            raise ValueError(f"Missing timing for {name!r}")
        start = datetime.fromisoformat(job["started_at"])
        end = datetime.fromisoformat(job["completed_at"])
        if end < start:
            raise ValueError(f"Invalid timing for {name!r}")
        durations[key] = max(durations.get(key, 0), int((end - start).total_seconds()))

    @cache
    def finish(key):
        needs = definitions[key].get("needs", [])
        if isinstance(needs, str):
            needs = [needs]
        seconds, chain = max((finish(parent) for parent in needs), default=(0, []))
        return seconds + durations.get(key, 0), chain + [key]

    if not durations:
        raise ValueError("No timed jobs in workflow")
    return max(finish(key) for key in durations)


def measure(run, current):
    path = run["path"]
    if current:
        source = Path(path).read_bytes()
    else:
        # A PR can change the graph. Use each baseline's own dependencies.
        file = api(f"contents/{path}?ref={run['head_sha']}")
        source = base64.b64decode(file["content"])
    workflow = yaml.load(source, Loader=yaml.BaseLoader)
    jobs = pages(f"actions/runs/{run['id']}/jobs?filter=latest", "jobs")
    seconds, chain = critical_path(workflow, jobs)
    return seconds, f"{Path(path).stem} / {' -> '.join(chain)}"


def history(current, active):
    """Find complete, successful comparisons, one per other branch."""
    # Newly added workflows count immediately, even before they have a history.
    required = BASELINE_WORKFLOWS.intersection(active)
    groups = defaultdict(dict)
    event = current["event"]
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


def siblings(current, expected, draft):
    """Wait for all workflows on this head, regardless of completion order."""
    query = f"actions/runs?event={current['event']}&head_sha={current['head_sha']}"
    while True:
        group = {}
        cancelled = set()
        pending = set()
        for run in pages(query, "workflow_runs"):
            path = run["path"]
            if (
                path == TIMER
                or Path(path).parent != Path(".github/workflows")
                or not run["head_repository"]
                or run["head_repository"]["id"] != current["head_repository"]["id"]
                or run["head_branch"] != current["head_branch"]
            ):
                continue
            if run["conclusion"] == "cancelled":
                cancelled.add(path)
                continue
            if run["status"] != "completed":
                pending.add(path)
            # A skipped draft run can be visible before its ready_for_review replacement.
            if (
                run["conclusion"] == "skipped"
                and not draft
                and path in BASELINE_WORKFLOWS
            ):
                continue
            if path not in group or run["id"] > group[path]["id"]:
                group[path] = run
        pending.update(expected - group.keys())
        if pending and pending <= cancelled - group.keys():
            raise RuntimeError(
                f"CI runs cancelled without replacement: {sorted(pending)}"
            )
        if not pending:
            return {
                path: run
                for path, run in group.items()
                if run["conclusion"] != "skipped"
            }
        print(f"Waiting for {sorted(pending)}", flush=True)
        time.sleep(30)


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
    group = siblings(
        current, expected, payload.get("pull_request", {}).get("draft", False)
    )

    samples = {}
    with ThreadPoolExecutor(max_workers=4) as pool:
        seconds, chain = max(pool.map(lambda run: measure(run, True), group.values()))
        for past in islice(history(current, group.keys()), SAMPLES + 3):
            sha = next(iter(past.values()))["head_sha"]
            try:
                duration, path = max(
                    pool.map(lambda run: measure(run, False), past.values())
                )
            except (ValueError, yaml.YAMLError, subprocess.SubprocessError) as error:
                print(f"Discarding incomplete baseline {sha}: {error}", flush=True)
                continue
            print(f"{sha}: {duration}s ({path})", flush=True)
            samples[sha] = duration
            if len(samples) == SAMPLES:
                break

    baseline, failed = check(seconds, list(samples.values()))
    summary = (
        f"## CI wall-clock time\n\n"
        f"**{seconds}s** ({seconds / baseline - 1:+.1%}) on `{chain}`. "
        f"Limit: {baseline * 1.2:.1f}s (+20%).\n\n"
        f"Queue-free critical path, compared with the 75th percentile "
        f"({baseline}s) of {len(samples)} successful `{current['event']}` runs.\n\n"
        + ", ".join(f"`{sha[:8]}` {value}s" for sha, value in samples.items())
    )
    print(summary)
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as out:
        print(summary, file=out)
    if failed:
        raise SystemExit(
            "::error::CI wall-clock time exceeds the baseline by more than 20%"
        )


if __name__ == "__main__":
    main()
