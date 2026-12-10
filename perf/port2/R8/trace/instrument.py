#!/usr/bin/env python3
"""Add passive event hooks to archived runtime and benchmark sources."""
from pathlib import Path
import shutil
import sys

HERE = Path(__file__).resolve().parent
R7 = HERE.parent.parent / "R7"
ARM = sys.argv[1]
SRC = HERE / ARM / "src"
RUNTIME = SRC / "runtime/src/iouring"
BENCHMARK = SRC / "perf-pressure/src/sched2.rs"


def edit(path, *pairs):
    source = path.read_text()
    for original, replacement in pairs:
        assert source.count(original) == 1, (path, original, source.count(original))
        source = source.replace(original, replacement, 1)
    path.write_text(source)


edit(RUNTIME / "mod.rs", ("mod panics;\n", "mod panics;\n#[doc(hidden)]\npub mod perf_trace;\n"))
shutil.copyfile(HERE / "trace.rs", RUNTIME / "perf_trace.rs")

edit(RUNTIME / "runtime.rs", (
    "        let owner = shared.tasks.id();\n\n        // A pool worker",
    "        let owner = shared.tasks.id();\n"
    "        if let Some(index) = index {\n"
    "            super::perf_trace::worker(index);\n"
    "        }\n\n        // A pool worker",
), (
    "        loop {\n            if self.panics.failed()",
    "        loop {\n            super::perf_trace::begin_turn();\n"
    "            if self.panics.failed()",
), (
    "                    match runnable.poll(owner) {",
    "                    let trace_id = runnable.trace_id();\n"
    "                    super::perf_trace::poll_start(trace_id);\n"
    "                    let outcome = runnable.poll(owner);\n"
    "                    super::perf_trace::poll_end(trace_id);\n"
    "                    match outcome {",
), (
    "                    spinner.on_wake(duration);",
    "                    super::perf_trace::futex_woke();\n"
    "                    spinner.on_wake(duration);",
), (
    "                        AfterPoll::Requeue(runnable) => {",
    "                        AfterPoll::Requeue(runnable) => {\n"
    "                            super::perf_trace::requeue(runnable.trace_id());",
))

edit(RUNTIME / "sched/task.rs", (
    "impl Runnable {\n",
    "impl Runnable {\n"
    "    pub(crate) fn trace_id(&self) -> usize {\n"
    "        self.0.as_ptr().as_ptr().addr()\n"
    "    }\n\n",
), (
    "        match this.state.notify_by_value() {",
    "        let wake = this.state.notify_by_value();\n"
    "        crate::iouring::perf_trace::native_wake(this.0.as_ptr().addr(), matches!(wake, AfterWake::Schedule));\n"
    "        match wake {",
), (
    "        if self.state.notify_by_ref() {",
    "        let publish = self.state.notify_by_ref();\n"
    "        crate::iouring::perf_trace::native_wake(self.0.as_ptr().addr(), publish);\n"
    "        if publish {",
))
edit(RUNTIME / "sched/idle.rs", (
    "        if claimed {\n            #[cfg(test)]\n"
    "            tests::at_wake_point(tests::WakePoint::AfterClaimedWithdrawal);",
    "        if claimed {\n            crate::iouring::perf_trace::found_claim();\n"
    "            #[cfg(test)]\n"
    "            tests::at_wake_point(tests::WakePoint::AfterClaimedWithdrawal);",
), (
    "                    targets[index as usize].unpark();",
    "                    crate::iouring::perf_trace::native_claim(index);\n"
    "                    targets[index as usize].unpark();",
))

forced = {
    "K": "            self.until_global = self.interval;\n            return Pick::Global;",
    "t1-noc": "                self.paced = self.until_global < self.interval;\n"
              "                return Pick::Global;",
}[ARM]
edit(RUNTIME / "sched/pool.rs", (
    forced,
    forced[:forced.index("return Pick::Global;")] +
    "crate::iouring::perf_trace::route(1);\n" +
    ("            " if ARM == "K" else "                ") + "return Pick::Global;",
), (
    "        if self.pool.has_global() {\n            Pick::Global",
    "        if self.pool.has_global() {\n"
    "            crate::iouring::perf_trace::route(2);\n"
    "            Pick::Global",
))

queue = RUNTIME / "sched/queues.rs"
edit(queue, (
    "        queue.runnables.extend(runnables);",
    "        let previous_len = queue.runnables.len();\n"
    "        queue.runnables.extend(runnables);\n"
    "        for runnable in queue.runnables.iter().skip(previous_len) {\n"
    "            crate::iouring::perf_trace::put(runnable.trace_id());\n"
    "        }",
), (
    "        let first = taken.next();\n        ready.push_batch(taken);",
    "        let first = taken.next();\n"
    "        if let Some(runnable) = &first {\n"
    "            crate::iouring::perf_trace::take(runnable.trace_id(), false);\n"
    "        }\n"
    "        ready.push_batch(taken.inspect(|runnable| {\n"
    "            crate::iouring::perf_trace::take(runnable.trace_id(), true);\n"
    "        }));",
))
if ARM == "t1-noc":
    edit(queue, (
        "        let runnable = queue.runnables.pop_front();\n",
        "        let runnable = queue.runnables.pop_front();\n"
        "        if let Some(runnable) = &runnable {\n"
        "            crate::iouring::perf_trace::take(runnable.trace_id(), false);\n"
        "        }\n",
    ))

edit(BENCHMARK, (
    "use futures::{", "use commonware_runtime::iouring::perf_trace;\nuse futures::{",
), (
    "                let mut poll_work = || match &mut rng {\n"
    "                    Some(rng) => spin_for(random_duration(rng, LEADER_POLL_US)),\n"
    "                    None => spin(us),\n"
    "                };",
    "                let mut poll_work = || {\n"
    "                    perf_trace::mark(\"leader_start\", 0, index as u64, 0);\n"
    "                    match &mut rng {\n"
    "                        Some(rng) => spin_for(random_duration(rng, LEADER_POLL_US)),\n"
    "                        None => spin(us),\n"
    "                    }\n"
    "                    perf_trace::mark(\"leader_end\", 0, index as u64, 0);\n"
    "                };",
), (
    "struct Request {\n    sequence: usize,",
    "struct Request {\n    phase: u64,\n    sequence: usize,",
), (
    "                    request\n                        .reply\n                        .send(Instant::now())",
    "                    let _source = perf_trace::source(1, request.phase, request.sequence as u64);\n"
    "                    let now = Instant::now();\n"
    "                    perf_trace::mark_at(now, \"complete\", request.phase, request.sequence as u64, 0);\n"
    "                    request\n                        .reply\n                        .send(now)",
), (
    "    rate: u64,\n    duration: Duration,\n) -> (Value,",
    "    rate: u64,\n    duration: Duration,\n    phase: u64,\n) -> (Value,",
), (
    "            send.unbounded_send((sequence, arrival))",
    "            let _source = perf_trace::source(2, phase, sequence as u64);\n"
    "            perf_trace::mark_at(arrival, \"arrival\", phase, sequence as u64, 0);\n"
    "            send.unbounded_send((sequence, arrival))",
), (
    '    let codec = context.child("codec").spawn(move |_| async move {',
    '    let codec = context.child("codec").spawn(move |_| async move {\n'
    '        perf_trace::mark("codec_start", phase, 0, 0);',
), (
    "                    jobs[sequence % jobs.len()]\n                        .send(Request { sequence, reply })",
    "                    perf_trace::mark(\"dispatch\", phase, sequence as u64, 0);\n"
    "                    jobs[sequence % jobs.len()]\n                        .send(Request { phase, sequence, reply })",
), (
    "                        (arrival, nanos(done.elapsed()))",
    "                        let now = Instant::now();\n"
    "                        let resume_ns = nanos(now.duration_since(done));\n"
    "                        perf_trace::mark_at(now, \"resume\", phase, sequence as u64, resume_ns);\n"
    "                        (arrival, resume_ns)",
), (
    "pipeline(&root, &pool, rate, WARM).await;",
    "pipeline(&root, &pool, rate, WARM, 1).await;",
), (
    "pipeline(&root, &pool, rate, TIMED).await;",
    "pipeline(&root, &pool, rate, TIMED, 2).await;",
))
