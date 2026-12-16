"""Run with uv run --with-requirements check_ci_time.py test_check_ci_time.py."""

import io
import os
import unittest
from contextlib import chdir, redirect_stdout
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import check_ci_time as ci
import ci_cache

FAST = ".github/workflows/fast.yml"
SLOW = ".github/workflows/slow.yml"
EXTRA = ".github/workflows/new.yml"


def job(name, seconds, delay=0):
    start = datetime(2026, 1, 1, tzinfo=UTC) + timedelta(seconds=delay)
    return {
        "id": name,
        "steps": [],
        "labels": ["ubuntu-latest"],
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
    def test_only_merge_queue_blocks_on_timing(self):
        workflow = {"jobs": {"test": {}}}
        current = run(FAST)
        past = [{FAST: run(FAST, sha=str(i))} for i in range(5)]

        def measure(run, live):
            return FAST, (workflow, [job("test", 121 if live else 100)])

        with (
            TemporaryDirectory() as tmp,
            patch.dict(
                os.environ,
                GITHUB_RUN_ID="1",
                GITHUB_EVENT_PATH=f"{tmp}/event",
                GITHUB_STEP_SUMMARY=f"{tmp}/summary",
            ),
            patch.object(ci, "history", return_value=past),
            patch.object(ci, "siblings", return_value={FAST: current}),
            patch.object(ci, "expected_workflows", return_value={FAST}),
            patch.object(ci, "measure", side_effect=measure),
            patch.object(ci, "api") as api,
            redirect_stdout(io.StringIO()) as log,
        ):
            Path(tmp, "event").write_text('{"action":"synchronize"}')
            api.return_value = run(ci.TIMER)
            ci.main()
            self.assertIn("::warning::", log.getvalue())
            Path(tmp, "event").write_text('{"action":"checks_requested"}')
            api.return_value = run(ci.TIMER, event="merge_group")
            with self.assertRaisesRegex(SystemExit, "exceeds"):
                ci.main()

    def test_expected_workflows_include_late_registrations_but_exclude_self(self):
        with chdir(Path(__file__).resolve().parents[2]):
            for event, action in (
                ("pull_request", "synchronize"),
                ("pull_request", "ready_for_review"),
                ("merge_group", "checks_requested"),
            ):
                expected = ci.expected_workflows(event, action)
                self.assertNotIn(ci.TIMER, expected)
                if action == "ready_for_review":
                    self.assertIn(SLOW, expected)
                    self.assertNotIn(FAST, expected)
                    continue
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
                ci.critical_path(workflow, jobs),
                (105, [("build", jobs[0]), ("test", jobs[1]), ("gate", jobs[4])]),
            )

    def test_only_timed_work_contributes(self):
        jobs = [
            job("test", 30),
            {"conclusion": "skipped"},
            job("Unsafe-Tests", 50),
        ]
        self.assertEqual(
            ci.critical_path(
                {"jobs": {"test": {}, "Unsafe-Tests": {"needs": "test"}}}, jobs
            ),
            (80, [("test", jobs[0]), ("Unsafe-Tests", jobs[2])]),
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
                ci.siblings(current, expected, set()),
                {path: run(path) for path in expected},
            )
            self.assertEqual(sleep.call_count, 2)
            sleep.reset_mock()
        self.assertIn("event=pull_request&head_sha=abc", pages.call_args.args[0])

    @patch.object(ci, "api", return_value=[{"sha": "landed"}])
    @patch.object(ci, "pages")
    def test_unmerged_groups_cannot_raise_the_limit(self, pages, api):
        pages.return_value = [run(FAST, "evicted", "a"), run(FAST, "landed", "b")]
        history = list(ci.history(run(ci.TIMER, event="merge_group"), {FAST}))
        self.assertEqual([group[FAST]["head_sha"] for group in history], ["landed"])
        api.assert_called_once_with("commits?sha=main&per_page=100")

    @patch.object(ci.time, "sleep")
    @patch.object(ci, "pages")
    def test_draft_skip_cannot_stand_in_for_ready_run(self, pages, sleep):
        current = run(ci.TIMER)
        old = "2025-12-31T08:00:00Z"
        draft = [
            run(FAST, created_at=old),
            run(SLOW, created_at=old),
            run(SLOW, conclusion="skipped"),
        ]
        pages.side_effect = [draft, [*draft, run(SLOW, id=2)]]
        group = ci.siblings(current, {SLOW}, {FAST})
        self.assertEqual(group[SLOW]["id"], 2)
        self.assertEqual(group[FAST]["created_at"], old)
        sleep.assert_called_once()

    @patch.object(ci.time, "sleep")
    @patch.object(ci, "pages")
    def test_wait_for_cancelled_run_replacement(self, pages, sleep):
        pages.side_effect = [[run(FAST, conclusion="cancelled")], [run(FAST, id=2)]]
        self.assertEqual(ci.siblings(run(ci.TIMER), {FAST}, set())[FAST]["id"], 2)
        sleep.assert_called_once()

    @patch.object(ci.time, "sleep")
    @patch.object(ci, "pages")
    def test_bounded_wait_for_missing_run(self, pages, sleep):
        pages.return_value = [run(FAST, conclusion="skipped")]
        with self.assertRaisesRegex(RuntimeError, "No live"):
            ci.siblings(run(ci.TIMER), {FAST}, set())
        self.assertEqual(sleep.call_count, 20)

    @patch.object(ci, "pages")
    def test_truncated_runs_do_not_pass(self, pages):
        pages.return_value = [run(FAST, conclusion="failure")]
        with self.assertRaisesRegex(RuntimeError, "incomplete"):
            ci.siblings(run(ci.TIMER), {FAST}, set())
        with self.assertRaisesRegex(ValueError, "Incomplete"):
            ci.critical_path(
                {"jobs": {"build": {}}}, [dict(job("build", 1), conclusion="cancelled")]
            )

    def test_only_elapsed_compilation_and_final_kache_report_count(self):
        steps = [("Run subset tests", 0, 360), ("Post Run setup", 361, 365)]
        log = (
            b"1970-01-01T00:00:05Z Hit rate 0.0% no builds in this window\n"
            b"1970-01-01T00:01:32Z     Finished\x1b[0m `test` profile [unoptimized] target(s) in 1m 31s\n"
            b"1970-01-01T00:05:59Z Summary [267s] 920 tests run\n"
            b"1970-01-01T00:06:02Z | **Hit rate** | 95.2% count / 14.0% by compile cost |\n"
        )
        self.assertEqual(ci_cache.build_stats(log, steps), (14.0, 91))
        self.assertIsNone(
            ci_cache.build_stats(log.replace(b"1m 31s", b"9m 31s"), steps)
        )
        self.assertIsNone(ci_cache.build_stats(log, steps[:1]))
        self.assertIsNone(ci_cache.build_stats(log + log, steps))

    @patch.object(ci_cache, "cache_stats")
    def test_no_credit_without_evidence_or_matching_peers(self, stats):
        current = job("build", 200)
        peers = [dict(current, id=i) for i in range(3)]
        for rate in (None, (96, 180)):
            stats.return_value = rate
            self.assertEqual(ci_cache.rebuild_seconds(current, peers), 0)
        stats.side_effect = lambda j: (14, 180) if j == current else (99, 20)
        peers[1]["labels"] = ["macos"]
        self.assertEqual(ci_cache.rebuild_seconds(current, peers), 0)

    @patch.object(ci_cache, "cache_stats")
    def test_cold_compile_does_not_excuse_slow_tests_or_another_shard(self, stats):
        workflow = {"jobs": {"test": {"name": "Shard (${{ matrix.index }})"}}}

        def group(i, elapsed, other):
            return {
                FAST: (
                    workflow,
                    [dict(job("Shard (1)", elapsed), id=i), job("Shard (2)", other)],
                )
            }

        stats.side_effect = lambda j: (10, 180) if j["id"] == 0 else (99, 20)
        peers = [group(i, 100, 90) for i in range(1, 5)]
        for elapsed, other, expected in [
            (260, 90, 100),
            (300, 90, 140),
            (260, 130, 130),
        ]:
            result, credits = ci.adjusted_path(group(0, elapsed, other), peers)
            self.assertEqual(credits, {0: 160})
            self.assertEqual(result[0], expected)
            self.assertEqual(ci.check(result[0], [100] * 5)[1], expected > 120)


if __name__ == "__main__":
    unittest.main()
