"""Run with uv run --with-requirements check_ci_time.py test_check_ci_time.py."""

import unittest
from contextlib import chdir
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

import check_ci_time as ci

FAST = ".github/workflows/fast.yml"
SLOW = ".github/workflows/slow.yml"
EXTRA = ".github/workflows/new.yml"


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
    def test_expected_workflows_include_late_registrations_but_exclude_self(self):
        with chdir(Path(__file__).resolve().parents[2]):
            for event, action in (
                ("pull_request", "synchronize"),
                ("pull_request", "ready_for_review"),
                ("merge_group", "checks_requested"),
            ):
                expected = ci.expected_workflows(event, action)
                self.assertNotIn(ci.TIMER, expected)
                self.assertTrue(
                    {FAST, SLOW, ".github/workflows/coverage.yml"} <= expected
                )
                self.assertEqual(
                    ".github/workflows/performance.yml" in expected,
                    event == "pull_request",
                )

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
            {"conclusion": "cancelled"},
            job("Unsafe-Tests", 50),
        ]
        self.assertEqual(
            ci.critical_path(
                {"jobs": {"test": {}, "Unsafe-Tests": {"needs": "test"}}}, jobs
            ),
            (80, ["test", "Unsafe-Tests"]),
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
            run(SLOW, "old"),
            run(FAST, "abc", "other"),
            run(SLOW, "abc", "other"),
            run(FAST, "one", "a"),
            run(SLOW, "two", "a"),
            run(FAST, "three", "b"),
            run(SLOW, "three", "b"),
            run(FAST, "four", "b"),
            run(SLOW, "four", "b"),
        ]
        history = list(ci.history(run(ci.TIMER), {FAST, SLOW}))
        self.assertEqual([group[FAST]["head_sha"] for group in history], ["three"])
        self.assertIn("event=pull_request&status=success", pages.call_args.args[0])

    @patch.object(ci.time, "sleep")
    @patch.object(ci, "pages")
    def test_every_workflow_can_finish_last(self, pages, sleep):
        current = run(ci.TIMER, status="in_progress", conclusion=None)
        expected = {FAST, SLOW, EXTRA}
        for last in expected:
            others = [run(path) for path in expected - {last}]
            others += [current, run(last, branch="other", id=4)]
            pages.side_effect = [
                others,
                [*others, run(last, status="queued", conclusion=None)],
                [*others, run(last), run(last, id=2, conclusion="cancelled")],
            ]
            self.assertEqual(
                ci.siblings(current, expected, False),
                {path: run(path) for path in expected},
            )
            self.assertEqual(sleep.call_count, 2)
            sleep.reset_mock()
        self.assertIn("event=pull_request&head_sha=abc", pages.call_args.args[0])

    @patch.object(ci.time, "sleep")
    @patch.object(ci, "pages")
    def test_draft_skip_cannot_stand_in_for_ready_run(self, pages, sleep):
        current = run(ci.TIMER)
        draft = [run(FAST), run(SLOW, conclusion="skipped")]
        pages.side_effect = [draft, draft, [*draft, run(SLOW, id=2)]]
        self.assertEqual(ci.siblings(current, {FAST, SLOW}, True), {FAST: run(FAST)})
        self.assertEqual(ci.siblings(current, {FAST, SLOW}, False)[SLOW]["id"], 2)
        sleep.assert_called_once()

    @patch.object(ci, "pages")
    def test_cancelled_workflow_is_not_a_measurement(self, pages):
        pages.return_value = [run(FAST, conclusion="cancelled")]
        with self.assertRaisesRegex(RuntimeError, "cancelled"):
            ci.siblings(run(ci.TIMER), {FAST}, False)


if __name__ == "__main__":
    unittest.main()
