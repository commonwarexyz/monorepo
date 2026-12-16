"""Run with uv run --with-requirements check_ci_time.py test_check_ci_time.py."""

import unittest
from datetime import UTC, datetime, timedelta
from unittest.mock import patch

import check_ci_time as ci

FAST = ".github/workflows/fast.yml"


def job(name, seconds, delay=0):
    start = datetime(2026, 1, 1, tzinfo=UTC) + timedelta(seconds=delay)
    return {
        "name": name,
        "conclusion": "success",
        "started_at": start.isoformat(),
        "completed_at": (start + timedelta(seconds=seconds)).isoformat(),
    }


def run(path, sha="abc", branch="topic", **fields):
    return {
        "id": 1,
        "path": path,
        "event": "pull_request",
        "head_branch": branch,
        "head_sha": sha,
        "head_repository": {"id": 1},
        "repository": {"id": 1},
        "created_at": "2026-01-01T00:00:00Z",
        "status": "completed",
        "conclusion": "success",
        **fields,
    }


class WallClockTests(unittest.TestCase):
    def test_parallelism_and_queue_delays_do_not_change_path(self):
        workflow = {
            "jobs": {
                "build": {},
                "test": {"name": "Shard (${{ matrix.index }})", "needs": "build"},
                "lint": {},
                "gate": {"needs": ["lint", "test"]},
            }
        }
        for delay in (0, 7200):
            jobs = [
                job("build", 40, delay),
                job("Shard (1)", 60, 40 + 2 * delay),
                job("Shard (2)", 50, 40 + 3 * delay),
                job("lint", 95, delay),
                job("gate", 5, 100 + 4 * delay),
            ]
            self.assertEqual(
                ci.critical_path(workflow, jobs), (105, ["build", "test", "gate"])
            )

    def test_only_timed_work_contributes(self):
        jobs = [
            job("test", 30),
            {"conclusion": "skipped"},
            job("CI Time", 900),
            {"name": "Unsafe-Tests", "conclusion": None},
        ]
        self.assertEqual(
            ci.critical_path({"jobs": {"test": {}}}, jobs, slow=True), (30, ["test"])
        )

    def test_missing_data_does_not_count_as_zero(self):
        workflow = {"jobs": {"test": {}}}
        with self.assertRaises(ValueError):
            ci.critical_path(workflow, [dict(job("test", 1), completed_at=None)])
        with self.assertRaises(ValueError):
            ci.critical_path(workflow, [job("unknown", 100)])

    def test_strict_threshold_and_outliers(self):
        samples = [1, 90, 95, 100, 100, 100, 100, 110, 900]
        self.assertEqual(ci.check(120, samples), (100, False))
        self.assertEqual(ci.check(121, samples), (100, True))
        with self.assertRaises(RuntimeError):
            ci.check(121, [100])

    @patch.object(ci, "api")
    def test_paginate_latest_jobs(self, api):
        api.side_effect = [
            {"total_count": 101, "jobs": list(range(100))},
            {"total_count": 101, "jobs": [100]},
        ]
        self.assertEqual(list(ci.pages("jobs?filter=latest", "jobs")), list(range(101)))
        api.assert_called_with("jobs?filter=latest&per_page=100&page=2")

    @patch.object(ci, "pages")
    def test_history_requires_distinct_complete_heads(self, pages):
        pages.return_value = [
            run(FAST, "old"),
            run(ci.SLOW, "old"),
            run(FAST, "abc", "other"),
            run(ci.SLOW, "abc", "other"),
            run(FAST, "one", "a"),
            run(ci.SLOW, "two", "a"),
            run(FAST, "three", "b"),
            run(ci.SLOW, "three", "b"),
            run(FAST, "four", "b"),
            run(ci.SLOW, "four", "b"),
        ]
        history = list(ci.history(run(ci.SLOW), {FAST, ci.SLOW}))
        self.assertEqual([group[FAST]["head_sha"] for group in history], ["three"])
        self.assertIn("event=pull_request&status=success", pages.call_args.args[0])

    @patch.object(ci.time, "sleep")
    @patch.object(ci, "pages")
    def test_wait_for_live_sibling_despite_cancelled_duplicate(self, pages, sleep):
        current = run(ci.SLOW, status="in_progress", conclusion=None)
        fast = run(FAST)
        duplicate = run(FAST, id=2, conclusion="cancelled")
        pages.side_effect = [
            [dict(fast, status="in_progress", conclusion=None), duplicate],
            [
                fast,
                duplicate,
                run(FAST, branch="other", id=3),
                run(".github/workflows/auto-assign.yml"),
                run(".github/workflows/new.yml"),
            ],
        ]
        self.assertEqual(
            ci.siblings(current, {FAST, ci.SLOW}),
            {
                ci.SLOW: current,
                FAST: fast,
                ".github/workflows/new.yml": run(".github/workflows/new.yml"),
            },
        )
        sleep.assert_called_once()
        self.assertIn("event=pull_request&head_sha=abc", pages.call_args.args[0])


if __name__ == "__main__":
    unittest.main()
