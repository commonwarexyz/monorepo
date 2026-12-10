#!/usr/bin/env python3
"""Join native completion, codec resume and scheduler events from R8 traces."""
from bisect import bisect_right
from collections import Counter, defaultdict
import csv
from dataclasses import dataclass
from pathlib import Path
import heapq
import itertools
import json
from statistics import median
from typing import NamedTuple

HERE = Path(__file__).resolve().parent
UNKNOWN = 4294967295
STAGES = {"worker": 0, "leader_end": 1, "poll_end": 2, "arrival": 3, "complete": 4,
          "global_put": 5, "global_take": 6, "poll_start": 7, "dispatch": 8,
          "leader_start": 9, "resume": 10, "codec_start": 8, "reply_wake": 5, "feeder_wake": 5, "requeue": 3, "reply_claim": 5, "feeder_claim": 5}


class Event(NamedTuple):
    ns: int
    event: str
    task: int
    worker: int
    a: int
    b: int
    c: int


@dataclass
class Poll:
    start: Event
    previous_worker: int
    put: Event | None
    take: Event | None
    end: int | None = None
    requeue: Event | None = None


def read(path):
    with path.open() as file:
        for row in csv.DictReader(file, delimiter="\t"):
            event = row.pop("event")
            yield Event(event=event, **{key: int(value) for key, value in row.items()})


def quantile(numbers, percentile):
    return sorted(numbers)[(len(numbers) * percentile + 99) // 100 - 1]


def span(start, end, lo, hi):
    return max(0, min(hi, end) - max(lo, start))


def get_rows(path):
    streams = [iter(read(file)) for file in sorted(path.glob("ThreadId(*).tsv"))]
    assert streams, path
    sequence = itertools.count()
    heads = []

    def advance(stream):
        if (event := next(stream, None)) is not None:
            heapq.heappush(heads, (event.ns, STAGES[event.event], next(sequence), event, stream))

    for stream in streams:
        advance(stream)
    events = []
    while heads:
        _, _, _, event, stream = heapq.heappop(heads)
        events.append(event)
        advance(stream)
    width = int(path.parent.name)
    benchmark = json.loads(path.joinpath("fixture.json").read_text())
    assert benchmark["workers"] == width and benchmark["operations"] == 1500, path
    workers = {e.worker for e in events if e.event == "worker"}
    assert workers == set(range(width)), (path, workers)
    queued, taken = {}, {}
    active, previous = {}, {}
    requeues = {}
    reply_wakes = defaultdict(list)
    native_claims = defaultdict(list)
    stages = {name: {} for name in ("arrival", "dispatch", "complete", "resume")}
    resume_polls = {}
    dispatch_polls = {}
    leader_work = defaultdict(list)
    leaders = {}
    for e in events:
        if e.event == "global_put":
            assert e.task not in queued, (path, e)
            queued[e.task] = e
        elif e.event == "global_take":
            assert e.task in queued and e.a in (1, 2), (path, e)
            assert e.task not in taken, (path, e)
            taken[e.task] = (queued.pop(e.task), e)
        elif e.event == "poll_start":
            assert e.worker not in active, (path, e)
            put, take = taken.pop(e.task, (None, None))
            active[e.worker] = Poll(e, previous.get(e.task, UNKNOWN), put, take,
                                    requeue=requeues.pop(e.task, None))
            previous[e.task] = e.worker
        elif e.event == "poll_end":
            assert e.worker in active and active[e.worker].start.task == e.task, (path, e, active.get(e.worker))
            active.pop(e.worker).end = e.ns
        elif e.event == "codec_start":
            assert e.task == active[e.worker].start.task, (path, e)
            active[e.worker].previous_worker = UNKNOWN
        elif e.event == "requeue":
            requeues[e.task] = e
        elif e.event == "reply_wake":
            reply_wakes[e.a, e.b, e.task].append(e)
        elif e.event in ("reply_claim", "feeder_claim"):
            kind = 1 if e.event == "reply_claim" else 2
            native_claims[kind, e.a, e.b].append(e.c)
        elif e.event == "leader_start":
            assert e.worker not in leaders, (path, e)
            leaders[e.worker] = e
        elif e.event == "leader_end":
            prior = leaders.pop(e.worker)
            assert prior.b == e.b and prior.task == e.task, (path, e)
            leader_work[e.worker].append((prior.ns, e.ns, e.b))
        elif e.event in stages:
            key = (e.a, e.b)
            assert key not in stages[e.event], (path, key, e)
            stages[e.event][key] = e
            if e.event == "resume":
                resume_polls[key] = active[e.worker]
            if e.event == "dispatch":
                dispatch_polls[key] = active[e.worker]
    assert not active and not leaders, (path, active, leaders)
    expected = {(phase, seq) for phase, count in ((1, 150), (2, 1500)) for seq in range(count)}
    assert all(set(s) == expected for s in stages.values()), (path, {k: len(s) for k, s in stages.items()})
    leader_starts = {worker: [start for start, _, _ in jobs] for worker, jobs in leader_work.items()}
    rows = []
    for key in sorted(expected):
        arrival, dispatch, done, resume = (stages[stage][key] for stage in stages)
        poll = resume_polls[key]
        dispatch_poll = dispatch_polls[key]
        assert (arrival.ns <= dispatch.ns <= done.ns <= resume.ns
                and resume.task == poll.start.task == dispatch.task == dispatch_poll.start.task
                and resume.ns - done.ns == resume.c), (path, key, resume, done)
        put, take = poll.put, poll.take
        wakes = reply_wakes[key + (resume.task,)]
        claimed = native_claims[1, *key]
        enqueue_claimed = native_claims[put.a, put.b, put.c] if put else []
        route = {1: "forced", 2: "empty-mirror"}[take.a] if take else "no-global"
        if take:
            assert put.ns <= take.ns <= poll.start.ns, (path, key, put, take, poll)
        at_completion = []
        for worker, spins in leader_work.items():
            j = bisect_right(leader_starts[worker], done.ns) - 1
            if j >= 0 and spins[j][1] > done.ns:
                at_completion.append(f"{worker}:{spins[j][2]}")
        worker_spins = leader_work.get(resume.worker, [])
        occupied_ns = sum(span(start, end, done.ns, resume.ns)
                          for start, end, _ in worker_spins)
        rows.append({
            "arm": path.parent.parent.name, "workers": width, "run": int(path.name),
            "phase": key[0], "job": key[1], "runnable_address": resume.task,
            "arrival_ns": arrival.ns, "dispatch_ns": dispatch.ns, "completion_ns": done.ns,
            "resume_at_ns": resume.ns, "resume_ns": resume.c,
            "poll_start_ns": poll.start.ns, "poll_end_ns": poll.end,
            "dispatch_worker": dispatch.worker, "prior_codec_worker": poll.previous_worker,
            "resume_worker": resume.worker, "same_as_dispatch_worker": resume.worker == dispatch.worker,
            "same_as_prior_codec_worker": resume.worker == poll.previous_worker,
            "same_poll_as_dispatch": poll is dispatch_poll,
            "reply_called_codec_waker": bool(wakes),
            "reply_published_codec_runnable": any(wake.c for wake in wakes),
            "reply_claim_targets": " ".join(map(str, claimed)),
            "global_source_claim_targets": " ".join(map(str, enqueue_claimed)),
            "global_taker_differs_from_claim_target": bool(enqueue_claimed) and take.worker not in enqueue_claimed,
            "poll_followed_local_requeue": poll.requeue is not None and not take,
            "requeue_worker": poll.requeue.worker if poll.requeue else None,
            "requeue_ns": poll.requeue.ns if poll.requeue else None,
            "poll_in_progress_at_completion": poll.start.ns <= done.ns,
            "busy_worker_leader_at_completion": " ".join(sorted(at_completion)),
            "resume_worker_in_leader_at_completion": any(
                start <= done.ns < end for start, end, _ in worker_spins),
            "resume_worker_leader_ns_while_waiting": occupied_ns,
            "global_route": route, "global_take_worker": take.worker if take else None,
            "global_take_claimed_turn": bool(take.b & 1) if take else False,
            "global_take_futex_wake_turn": bool(take.b & 2) if take else False,
            "global_take_queued_in_local_share": bool(take.c) if take else False,
            "global_put_ns": put.ns if put else None, "global_take_ns": take.ns if take else None,
            "global_residence_ns": take.ns - put.ns if take else None,
            "global_source": {0: "other", 1: "reply", 2: "feeder"}[put.a] if put else None,
            "global_source_phase": put.b if put else None,
            "global_source_job": put.c if put else None,
            "global_put_from_this_reply": put is not None and (put.a, put.b, put.c) == (1, *key),
            "post_completion_pre_global_ns": span(done.ns, put.ns, done.ns, resume.ns) if put else None,
            "post_completion_global_ns": span(put.ns, take.ns, done.ns, resume.ns) if take else 0,
            "post_completion_taken_to_poll_ns": span(take.ns, poll.start.ns, done.ns, resume.ns) if take else 0,
            "post_completion_pre_poll_no_global_ns": max(0, poll.start.ns - done.ns) if not take else 0,
            "post_completion_in_poll_ns": resume.ns - max(done.ns, poll.start.ns),
        })
        row = rows[-1]
        assert sum(row[field] or 0 for field in (
            "post_completion_pre_global_ns", "post_completion_global_ns",
            "post_completion_taken_to_poll_ns", "post_completion_pre_poll_no_global_ns",
            "post_completion_in_poll_ns",
        )) == row["resume_ns"], (path, key, row)
    timed_latency = [row["resume_ns"] for row in rows if row["phase"] == 2]
    assert [quantile(timed_latency, q) for q in (50, 99, 100)] == [
        benchmark[f"latency_{key}_ns"] for key in ("p50", "p99", "max")
    ], path
    return rows


def show_ns(rows, key):
    values = [row[key] for row in rows if row[key] is not None]
    if not values:
        return "—"
    return f"{quantile(values, 50):,} / {quantile(values, 99):,} / {max(values):,}"


def summarize(rows):
    by_cell = defaultdict(list)
    by_run = defaultdict(list)
    for row in rows:
        if row["phase"] != 2:
            continue
        by_cell[row["workers"], row["arm"]].append(row)
        by_run[row["workers"], row["arm"], row["run"]].append(row)
    tail_by_cell = defaultdict(list)
    for (workers, arm, _), group in by_run.items():
        tail_by_cell[workers, arm].extend(sorted(group, key=lambda r: r["resume_ns"])[-15:])
    out = [
        "# R8 scratch trace", "",
        "Three trace processes per arm and width. The time spans are diagnostic values from "
        "the instrumented executable. For each process the slowest 15 of 1,500 timed jobs "
        "make up its tail. jobs.csv contains both phases and the exact worker IDs.",
        "", "## Worker and extraction counts", "",
        "| Workers | Arm | Group | Jobs | Same worker as dispatch | Same as previous codec poll | Already polling at completion | Global forced | Global mirror | No global take | Global take after idle claim / successful futex wake |",
        "| ---: | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for (workers, arm), group in sorted(by_cell.items()):
        for label, population in (("all", group), ("tail", tail_by_cell[workers, arm])):
            routes = Counter(row["global_route"] for row in population)
            counts = [sum(row[key] for row in population) for key in (
                "same_as_dispatch_worker", "same_as_prior_codec_worker", "poll_in_progress_at_completion",
                "global_take_claimed_turn", "global_take_futex_wake_turn",
            )]
            out.append(f"| {workers} | {arm} | {label} | {len(population)} | {counts[0]} | {counts[1]} | "
                       f"{counts[2]} | {routes['forced']} | {routes['empty-mirror']} | {routes['no-global']} | "
                       f"{counts[3]} / {counts[4]} |")
    out += [
        "", "Forced and mirror label the decision that actually removed the runnable from the queue. "
        "An idle claim and a successful futex wake label that taking worker's turn and can overlap "
        "either route. A claim may precede blocking. The trace does not assign a kernel wake to an "
        "individual queued job. Background leaders have no fixed job-to-leader assignment.",
        "", "## Residency decomposition", "",
        "| Workers | Arm | Group | Reply to resume | Global residence | After reply, before global | After reply, on global | After reply, take to poll | After reply, before local poll | After reply, in codec poll | Resume worker was in leader spin at completion |",
        "| ---: | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for (workers, arm), group in sorted(by_cell.items()):
        for label, population in (("all", group), ("tail", tail_by_cell[workers, arm])):
            measures = [show_ns(population, key) for key in (
                "resume_ns", "global_residence_ns", "post_completion_pre_global_ns",
                "post_completion_global_ns", "post_completion_taken_to_poll_ns",
                "post_completion_pre_poll_no_global_ns", "post_completion_in_poll_ns",
            )]
            leader = sum(r["resume_worker_in_leader_at_completion"] for r in population)
            out.append(f"| {workers} | {arm} | {label} | " + " | ".join(measures) + f" | {leader} |")
    out += [
        "", "## Reply publication and continuation", "",
        "| Workers | Arm | Group | Reply called codec waker | Reply published a runnable | Poll after local requeue | Reply itself put this taken runnable | Claimed by enqueue but taken by another worker | Global take batched into run queue |",
        "| ---: | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for (workers, arm), group in sorted(by_cell.items()):
        for label, population in (("all", group), ("tail", tail_by_cell[workers, arm])):
            counts = [sum(row[key] for row in population) for key in (
                "reply_called_codec_waker", "reply_published_codec_runnable",
                "poll_followed_local_requeue", "global_put_from_this_reply",
                "global_taker_differs_from_claim_target", "global_take_queued_in_local_share",
            )]
            out.append(f"| {workers} | {arm} | {label} | " + " | ".join(map(str, counts)) + " |")
    out += [
        "", "Spans show p50 / p99 / max in ns. Full global residence includes time before the "
        "reply when the feeder had already queued the codec. Post-reply spans clip to the time "
        "between completion and resume and sum per job. Their population quantiles need not sum. "
        "Global residence and pre-global are blank if no job in the group was picked globally.",
        "",
    ]
    out += [
        "## Global takes by wait outcome", "",
        "| Workers | Arm | Worker wait outcome | Jobs | Median reply to resume (ns) | Median post-reply global wait (ns) |",
        "| ---: | --- | --- | ---: | ---: | ---: |",
    ]
    for (workers, arm), group in sorted(by_cell.items()):
        for state, label in ((False, "No successful futex wait in this turn"),
                             (True, "Successful futex wake in this turn")):
            selected = [r for r in group if r["global_route"] != "no-global"
                        and r["global_take_futex_wake_turn"] == state]
            latency = median(r["resume_ns"] for r in selected)
            queue = median(r["post_completion_global_ns"] for r in selected)
            out.append(f"| {workers} | {arm} | {label} | {len(selected)} | {latency:,.1f} | {queue:,.1f} |")
    out += [
        "", "## Per-process diagnostic p99", "",
        "| Workers | Arm | Run 1 (ns) | Run 2 (ns) | Run 3 (ns) |",
        "| ---: | --- | ---: | ---: | ---: |",
    ]
    for workers, arm in sorted(by_cell):
        values = [quantile([r["resume_ns"] for r in by_run[workers, arm, run]], 99)
                  for run in (1, 2, 3)]
        out.append(f"| {workers} | {arm} | " + " | ".join(f"{value:,}" for value in values) + " |")
    out.append("")
    HERE.joinpath("trace-summary.md").write_text("\n".join(out))


def main():
    directories = sorted((HERE / "raw").glob("*/*/*/status"))
    assert len(directories) == 18, len(directories)
    rows = [row for entry in directories for row in get_rows(entry.parent)]
    with HERE.joinpath("jobs.csv").open("w", newline="") as output:
        writer = csv.DictWriter(output, rows[0])
        writer.writeheader()
        writer.writerows(rows)
    summarize(rows)
    print(f"{len(directories)} processes, {len(rows)} traced completions including warmup")


if __name__ == "__main__":
    main()
