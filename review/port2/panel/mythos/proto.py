#!/usr/bin/env python3
"""Apply panel prototypes to an archived tree in place: proto.py NAME TREE.

Parts (NAME is one part or several joined by '+'):
  T   (base B):  time-scaled global cadence in Shift, first version (span can reach 1).
  T2  (base B):  the same, rounded to nearest and never below 2, so the run queue keeps every other pick.
  T3  (base B):  T2, and a worker whose countdown is scaled down takes one runnable per global take.
  T4  (base B):  T2, and a global take queues extras only while run queue length x workers is below the
                 current countdown (the extras would be polled here before another worker's next check).
  S   (base B):  the batch of polls between service passes is scaled to last about 500 us.
  Q   (base B):  a spawn on a worker with nothing queued goes to the global queue quietly.
  L   (base B):  a spawn is placed like a wake, in the spawner's run queue.
  DB  (base B):  every last return of a search count is gated on remaining work (the PR's kick_if,
                 without took_last), ported to the base.
  D   (base A4): the same simplification on top of #5634.
  AP  (base A4): the second spawn of a poll sends the first (queued alone, marked) to the global queue
                 ahead of itself.
Aliases: PT=T, PQ=Q, PL=L, PD=D, PT2=T2, PT3=T3, PT4=T4, PS=S, PDB=DB, PQD=Q+DB, ALT=Q+DB+T2,
ALT3=Q+DB+T3, ALT4=Q+DB+T4, ALL4=Q+DB+T4+S.

Prototypes for counting and later timing only: docs and the test suite are not adapted.
"""
import sys
from pathlib import Path

name, tree = sys.argv[1], Path(sys.argv[2])
I = tree / "runtime/src/iouring"
ALIAS = {"PT": "T", "PQ": "Q", "PL": "L", "PD": "D", "PT2": "T2", "PT3": "T3", "PQD": "Q+DB",
         "ALT": "Q+DB+T2", "ALT3": "Q+DB+T3", "PS": "S", "PT4": "T4", "ALT4": "Q+DB+T4",
         "ALL4": "Q+DB+T4+S", "PDB": "DB", "APD": "AP+D"}

def edit(path, old, new, count=1):
    p = I / path
    s = p.read_text()
    assert s.count(old) == count, (path, old, s.count(old))
    p.write_text(s.replace(old, new))

def cadence(floor, nearest):
    edit("sched/pool.rs",
         "    /// can trigger an earlier check.\n    interval: u32,\n}",
         "    /// can trigger an earlier check.\n    interval: u32,\n"
         "    /// PROTOTYPE T: the countdown the last forced check started.\n    span: u32,\n"
         "    /// PROTOTYPE T: when the last forced check ran.\n    checked: Instant,\n}")
    scaled = ("(u64::from(self.span) * GLOBAL_CHECK_NS + elapsed.max(1) / 2) / elapsed.max(1)"
              if nearest else "u64::from(self.span) * GLOBAL_CHECK_NS / elapsed.max(1)")
    edit("sched/pool.rs",
         "    pub const fn new(pool: &'a Pool, interval: u32) -> Self {\n        Self {\n            pool,\n            until_global: interval,\n            interval,\n        }\n    }",
         "    pub fn new(pool: &'a Pool, interval: u32) -> Self {\n        Self {\n            pool,\n            until_global: interval,\n            interval,\n            span: interval,\n            checked: Instant::now(),\n        }\n    }\n\n"
         "    /// PROTOTYPE T: the next countdown. Scales the last one so that the next\n"
         "    /// forced check follows about GLOBAL_CHECK later, never rarer than the\n"
         "    /// configured interval. One clock read per forced check.\n"
         "    #[cold]\n    #[inline(never)]\n    fn pace(&mut self) -> u32 {\n"
         "        const GLOBAL_CHECK_NS: u64 = 200_000;\n"
         f"        const FLOOR: u64 = {floor};\n"
         "        let now = Instant::now();\n"
         "        let elapsed = now.duration_since(self.checked).as_nanos() as u64;\n"
         "        self.checked = now;\n"
         "        // Shrink at once, grow at most twofold per check, so a few short polls\n"
         "        // do not send a worker of long polls back to the full interval.\n"
         f"        let next = ({scaled})\n"
         "            .min(2 * u64::from(self.span));\n"
         "        let top = u64::from(self.interval);\n"
         "        self.span = next.clamp(FLOOR.min(top), top) as u32;\n"
         "        self.span\n    }")
    edit("sched/pool.rs",
         "        if self.until_global == 0 {\n            self.until_global = self.interval;\n            return Pick::Global;\n        }",
         "        if self.until_global == 0 {\n            self.until_global = self.pace();\n            return Pick::Global;\n        }")

def single(rule="self.span < self.interval", note="T3: a paced worker takes one."):
    # T3: a worker whose countdown is scaled down (its polls are long) takes one runnable per
    # global take, so no extra waits in its run queue behind its next long poll.
    edit("sched/queues.rs",
         "    pub fn take(&self, ready: &mut Ready, workers: impl FnOnce() -> usize) -> Option<Runnable> {",
         "    pub fn take(\n        &self,\n        ready: &mut Ready,\n        workers: impl FnOnce() -> usize,\n        single: bool,\n    ) -> Option<Runnable> {")
    edit("sched/queues.rs",
         "        let share = (len / workers() + 1).min(len);",
         "        let share = if single { 1 } else { len / workers() + 1 }.min(len);")
    edit("sched/pool.rs",
         "    pub fn take(&self, ready: &mut Ready) -> Option<Runnable> {\n        self.queues.global().take(ready, || self.workers())\n    }",
         "    pub fn take(&self, ready: &mut Ready, single: bool) -> Option<Runnable> {\n        self.queues.global().take(ready, || self.workers(), single)\n    }")
    edit("sched/pool.rs",
         "        self.pool.take(ready).or_else(|| ready.pop())",
         f"        // PROTOTYPE {note}\n        let single = {rule};\n        self.pool.take(ready, single).or_else(|| ready.pop())")

def turn():
    # S: scale the batch of polls between two service passes so that a batch lasts about TURN_NS,
    # never more than BATCH_SIZE polls. One clock read before and one after each batch.
    edit("runtime.rs",
         "        let _root = RootWaker::install(root_waker);\n\n        loop {",
         "        let _root = RootWaker::install(root_waker);\n\n        // PROTOTYPE S: polls in the next batch.\n        let mut batch = BATCH_SIZE as u64;\n\n        loop {")
    edit("runtime.rs",
         "                for _ in 0..BATCH_SIZE {\n                    let Some(runnable) = self.next_runnable(shift) else {\n                        break;\n                    };\n",
         "                let batch_started = Instant::now();\n                let mut polled = 0u64;\n                for _ in 0..batch {\n                    let Some(runnable) = self.next_runnable(shift) else {\n                        break;\n                    };\n                    polled += 1;\n")
    edit("runtime.rs",
         "                    if slice_end.is_some_and(|end| Instant::now() >= end)\n                        && self.local.borrow().ready().room() > 0\n                    {\n                        break;\n                    }\n                }\n            }\n",
         "                    if slice_end.is_some_and(|end| Instant::now() >= end)\n                        && self.local.borrow().ready().room() > 0\n                    {\n                        break;\n                    }\n                }\n\n"
         "                // PROTOTYPE S: shrink at once, grow at most twofold.\n"
         "                if polled != 0 {\n"
         "                    const TURN_NS: u64 = 500_000;\n"
         "                    let elapsed = (batch_started.elapsed().as_nanos() as u64).max(1);\n"
         "                    let next = ((polled * TURN_NS + elapsed / 2) / elapsed).min(2 * batch);\n"
         "                    batch = next.clamp(1, BATCH_SIZE as u64);\n"
         "                }\n            }\n")

def quiet():
    edit("sched/queues.rs",
         "    /// Take a share of the queue: one runnable more than an even split between",
         "    /// PROTOTYPE Q: append one runnable and report whether the queue was\n"
         "    /// empty before, or hand it back once the queue has closed.\n"
         "    pub fn push_quiet(&self, runnable: Runnable) -> Result<bool, Runnable> {\n"
         "        let mut queue = self.lock();\n"
         "        if !queue.open {\n            return Err(runnable);\n        }\n"
         "        let was_empty = queue.runnables.is_empty();\n"
         "        queue.runnables.push_back(runnable);\n"
         "        self.len.store(queue.runnables.len(), Ordering::Release);\n"
         "        Ok(was_empty)\n    }\n\n"
         "    /// Take a share of the queue: one runnable more than an even split between")
    edit("sched/pool.rs",
         "        if matches!(origin, Origin::Spawn) && !(ready.is_empty() || self.workers() == 1) {\n            return Err(runnable);\n        }",
         "        if matches!(origin, Origin::Spawn) && self.workers() > 1 {\n"
         "            if !ready.is_empty() {\n                return Err(runnable);\n            }\n\n"
         "            // PROTOTYPE Q: a spawn on a worker with nothing queued goes to the\n"
         "            // global queue without a wake unless the queue already held work.\n"
         "            // This worker is awake and takes from the global queue once its\n"
         "            // run queue is empty, and it cannot park while the mirror is\n"
         "            // nonzero, so the runnable is never left with every worker asleep.\n"
         "            match self.queues.global().push_quiet(runnable) {\n"
         "                Ok(true) => {}\n"
         "                Ok(false) => self.idle.notify_global(),\n"
         "                Err(runnable) => runnable.discard(),\n"
         "            }\n            return Ok(());\n        }")

def local():
    edit("sched/pool.rs",
         "        if matches!(origin, Origin::Spawn) && !(ready.is_empty() || self.workers() == 1) {\n            return Err(runnable);\n        }",
         "        // PROTOTYPE L: spawns are placed like wakes.\n        let _ = origin;")

def gate_base():
    edit("sched/queues.rs",
         "    /// Whether a run queue other than worker `index`'s holds an unclaimed",
         "    /// PROTOTYPE D: whether the global queue holds more than `mine` runnables\n"
         "    /// or any run queue holds a stealable backlog, read as a look reads them\n"
         "    /// (the length first).\n"
         "    pub fn has_work(&self, mine: usize) -> bool {\n"
         "        self.global.len.load(Ordering::Acquire) > mine\n"
         "            || self.locals.iter().any(LocalQueue::is_stealable)\n"
         "    }\n\n"
         "    /// Whether a run queue other than worker `index`'s holds an unclaimed")
    edit("sched/idle.rs",
         "        fence(Ordering::SeqCst);\n        self.kick_fenced(&self.unparkers);\n    }",
         "        fence(Ordering::SeqCst);\n        self.kick_fenced(&self.unparkers, || true);\n    }\n\n"
         "    /// PROTOTYPE D: hand on the duty of the last returned count, waking a\n"
         "    /// parked worker only if `has_work` reports work after the fence.\n"
         "    pub fn kick_if(&self, has_work: impl Fn() -> bool) {\n"
         "        fence(Ordering::SeqCst);\n"
         "        self.kick_fenced(&self.unparkers, has_work);\n    }")
    edit("sched/idle.rs",
         "    fn kick_fenced(&self, targets: &[Unparker]) {",
         "    fn kick_fenced(&self, targets: &[Unparker], has_work: impl Fn() -> bool) {")
    edit("sched/idle.rs",
         "            // With no worker published idle, there is nobody to wake.\n            let idle = self.set.load(Ordering::Relaxed);\n            if idle == 0 {\n                return;\n            }\n\n            // Reserve the count the claimed worker inherits. If the exchange",
         "            // With no worker published idle, there is nobody to wake.\n            let idle = self.set.load(Ordering::Relaxed);\n            if idle == 0 || !has_work() {\n                return;\n            }\n\n            // Reserve the count the claimed worker inherits. If the exchange")
    edit("sched/idle.rs",
         "            // That was the last count, so wake a parked worker, if any, to carry\n            // on the search.\n            idle.kick();",
         "            // PROTOTYPE D: wake a parked worker only for work that remains.\n            let queues = self.queues;\n            idle.kick_if(|| queues.has_work(0));")
    edit("sched/idle.rs",
         "            if !self.withdraw() && last {\n                idle.kick();\n            }",
         "            if !self.withdraw() && last {\n                // PROTOTYPE D: this worker takes at least one global runnable.\n                idle.kick_if(|| queues.has_work(1));\n            }")

def send_along():
    # A+ (base A4): the second spawn of a poll sends the first, still queued alone and marked, to
    # the global queue ahead of itself, so a burst is served in order and only a single spawn
    # stays local.
    edit("sched/queue.rs",
         "    /// Take the oldest value available to the owner.\n",
         "    /// PROTOTYPE A+: take the only value queued if it was pushed marked.\n"
         "    pub fn pop_lone_marked(&mut self) -> Option<T> {\n"
         "        let (real, gap) = unpack(self.0.head.load(Ordering::Acquire));\n"
         "        let word = self.0.tail.load(Ordering::Relaxed);\n"
         "        if gap == 0 && (word as u32).wrapping_sub(real as u32) == 1 && word & MARKED != 0 {\n"
         "            // Only the owner pushes, so the pop takes that value or, if a thief\n"
         "            // claimed it since, nothing.\n"
         "            self.pop()\n        } else {\n            None\n        }\n    }\n\n"
         "    /// Take the oldest value available to the owner.\n")
    edit("sched/pool.rs",
         "        if matches!(origin, Origin::Spawn) && !(ready.is_empty() || self.workers() == 1) {\n            return Err(runnable);\n        }",
         "        if matches!(origin, Origin::Spawn) && !(ready.is_empty() || self.workers() == 1) {\n"
         "            // PROTOTYPE A+: a second spawn sends the first along.\n"
         "            if let Some(first) = ready.pop_lone_marked() {\n"
         "                self.inject(first);\n            }\n"
         "            return Err(runnable);\n        }")

def gate_port():
    edit("sched/idle.rs",
         "            if took_last {\n                idle.kick_if(|| queues.has_work());\n            } else {\n                idle.kick();\n            }",
         "            // PROTOTYPE D: every last return is gated on remaining work.\n"
         "            let _ = took_last;\n            idle.kick_if(|| queues.has_work());")

PARTS = {"T": lambda: cadence(1, False), "T2": lambda: cadence(2, True),
         "T3": lambda: (cadence(2, True), single()),
         "T4": lambda: (cadence(2, True), single(
             "ready.len() * self.pool.workers() >= self.span as usize",
             "T4: take extras only if this run queue would reach them before another worker's next check.")),
         "S": turn, "Q": quiet, "L": local,
         "DB": gate_base, "D": gate_port, "AP": send_along}
for part in ALIAS.get(name, name).split("+"):
    PARTS[part]()
print(f"applied {name} to {tree}")
