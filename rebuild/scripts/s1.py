
import sys
R='/workspace/rebuild/arms/runtime/src/iouring/'
def edit(path, pairs):
    s=open(R+path).read()
    for old,new in pairs:
        n=s.count(old)
        if n!=1: sys.exit(f"{path}: expected 1 got {n} for {old[:90]!r}")
        s=s.replace(old,new)
    open(R+path,'w').write(s)
edit('sched/local.rs',[
('''    /// Requests the driver still tracks after the pass, including queued ones,
    /// for the pending-operations gauge.
    pub pending: usize,
}''','''    /// Requests the driver still tracks after the pass, including queued ones,
    /// for the pending-operations gauge.
    pub pending: usize,
    /// The time the pass sampled, which the worker also paces its batches by.
    pub now: Instant,
}'''),
('''        Service {
            kernel_deferred,
            behind,
            pending: self.pending_requests(),
        }''','''        Service {
            kernel_deferred,
            behind,
            pending: self.pending_requests(),
            now,
        }'''),
])
edit('runtime.rs',[
('''/// Maximum task polls or mailbox messages processed before yielding to other work.
const BATCH_SIZE: usize = 64;
''','''/// Maximum task polls or mailbox messages processed before yielding to other work.
const BATCH_SIZE: usize = 64;

/// Time a pool worker aims to leave between two service passes, so its timers
/// and I/O completions wait about as long behind long polls as behind short
/// ones.
///
/// A turn polls a batch of tasks, polls the root, runs callbacks, and ends with
/// a service pass. The worker sizes each batch from the previous turns, timed
/// by the samples their service passes already take, so that a turn lasts
/// about this long: the size shrinks at once after a long turn, grows at most
/// twofold after a short one, and stays between one poll and [`BATCH_SIZE`].
/// Polls short enough to fill a batch within this time keep [`BATCH_SIZE`]. A
/// turn that included an idle wait is not timed.
const TURN_TIME: Duration = Duration::from_micros(500);
'''),
('''    /// [`Wheel::bound`]: super::wheel::Wheel::bound
    backlog: bool,
''','''    /// [`Wheel::bound`]: super::wheel::Wheel::bound
    backlog: bool,
    /// Task polls in the next batch, paced by [`TURN_TIME`].
    batch: usize,
    /// Task polls since the latest service pass.
    turn_polls: usize,
    /// When the latest service pass sampled the time, unless the worker waited
    /// idle since, which would make the next turn read as long.
    last_pass: Option<Instant>,
'''),
('''            backlog: false,
            reported_pending: 0,''','''            backlog: false,
            batch: BATCH_SIZE,
            turn_polls: 0,
            last_pass: None,
            reported_pending: 0,'''),
('''        let Service {
            kernel_deferred,
            behind,
            pending,
        } = self.local.borrow_mut().service(defer_kernel_service);
        self.backlog = behind;
        self.report_pending(pending);
        kernel_deferred
    }''','''        let Service {
            kernel_deferred,
            behind,
            pending,
            now,
        } = self.local.borrow_mut().service(defer_kernel_service);
        self.backlog = behind;
        self.report_pending(pending);
        self.pace_batch(now);
        kernel_deferred
    }

    /// Size the next batch of task polls from the turn that this service pass
    /// at `now` ends, so that a turn lasts about [`TURN_TIME`]. A turn that
    /// polled nothing, or followed an idle wait, keeps the size.
    fn pace_batch(&mut self, now: Instant) {
        let polls = mem::take(&mut self.turn_polls);
        if let Some(last) = self.last_pass.replace(now)
            && polls != 0
        {
            // Shrink at once, grow at most twofold, so a few short polls do not
            // send a worker of long polls back to a full batch.
            let elapsed = now.saturating_duration_since(last).as_nanos().max(1);
            let polls = polls as u128;
            let next = (polls * TURN_TIME.as_nanos() + elapsed / 2) / elapsed;
            let next = next.min(2 * self.batch as u128);
            self.batch = next.clamp(1, BATCH_SIZE as u128) as usize;
        }
    }'''),
('''                for _ in 0..BATCH_SIZE {
                    let Some(runnable) = self.next_runnable(shift) else {
                        break;
                    };
''','''                for _ in 0..self.batch {
                    let Some(runnable) = self.next_runnable(shift) else {
                        break;
                    };
                    self.turn_polls += 1;
'''),
('''            // only repolls registered sleeps reads no clock for them.
            self.local.borrow_mut().mark_clock_stale();''','''            // only repolls registered sleeps reads no clock for them. The wait
            // also leaves the next turn untimed for batch pacing.
            self.local.borrow_mut().mark_clock_stale();
            self.last_pass = None;'''),
])
