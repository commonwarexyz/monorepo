
import sys
p='/workspace/rebuild/arms/runtime/src/iouring/sched/idle.rs'
s=open(p).read()
def sub(old,new,count=1):
    global s
    n=s.count(old)
    if n!=count: sys.exit(f"expected {count} got {n} for {old[:90]!r}")
    s=s.replace(old,new)

sub('''//! goes round its loop again without parking. The last count returned this way
//! hands the duty on. It fences and wakes a parked worker, as a kick does,
//! unless its search's steal appeared to take the only runnable its victim
//! held, with its own run queue and the victim's both empty when read after
//! the steal. Such a return wakes one only if it then finds a global runnable
//! or a stealable backlog in some run queue, its own included, which is all a
//! woken worker could take (see [`Idle::kick_if`]).
''','''//! goes round its loop again without parking. The last count returned this way
//! hands the duty on. It fences, as a kick does, and wakes a parked worker only
//! if it then finds a global runnable or a stealable backlog in some run queue,
//! its own included, which is all a woken worker could take (see
//! [`Idle::kick_if`]). A parked worker woken for nothing would only search and
//! park again.
''')
sub('''//! That look stops before the run queues, so a worker that returned the last
//! count withdraws and then hands the duty on as a last return does, unless a
//! claim brought it a count. That count stays held until the worker returns it
//! before user code.
''','''//! That look stops before the run queues, so a worker that returned the last
//! count withdraws and then hands the duty on as a last return does, unless a
//! claim brought it a count. Its check leaves out one global runnable, the one
//! this worker goes to take. A claim's count stays held until the worker
//! returns it before user code.
''')
sub('''//!   kick: a count is held, return          global nonempty: withdraw
//!   no idle bit: return                      last count returned, unclaimed: kick
''','''//!   kick: a count is held, return          global nonempty: withdraw
//!   no idle bit: return                      last count returned, unclaimed:
//!                                              kick if other work remains
''')
sub('''    /// Hand on the search duty of the last returned count as [`Self::kick`]
    /// does, but wake a parked worker only if `has_work` reports work that a
    /// woken worker could take: a global runnable or a stealable backlog in
    /// any run queue, the returning worker's included. The duty covers only
    /// such work.''','''    /// Hand on the search duty of the last returned count as [`Self::kick`]
    /// does, but wake a parked worker only if `has_work` reports work that a
    /// woken worker could take: a global runnable or a stealable backlog in
    /// any run queue, the returning worker's included. Every last return of a
    /// count goes through here. The duty covers only such work.''')
sub('''    /// Whether the worker holds a search count.
    searching: bool,
    /// Whether this worker's run queue and its last victim's were both empty
    /// when read after its last steal, so its last count return wakes a
    /// parked worker only for work that remains.
    took_last: bool,
''','''    /// Whether the worker holds a search count.
    searching: bool,
''')
sub('''            searching: false,
            took_last: false,
''','''            searching: false,
''')
sub('''        let (runnable, took_last) = self.queues.steal(self.index, start, ready)?;
        self.took_last |= took_last;
        Some(runnable)
''','''        self.queues.steal(self.index, start, ready)
''')
sub('''    /// was the one other workers relied on to find what they kicked, so it
    /// fences and wakes a parked worker to carry on the search, after a steal
    /// that emptied its victim only if work remains.
''','''    /// was the one other workers relied on to find what they kicked, so it
    /// fences and wakes a parked worker to carry on the search if work
    /// remains.
''')
sub('''        self.searching = false;
        let took_last = mem::take(&mut self.took_last);
        let idle = self.idle;
''','''        self.searching = false;
        let idle = self.idle;
''')
sub('''            // That was the last count, so wake a parked worker, if any, to carry
            // on the search. After a steal that emptied its victim, such as a
            // lone spawn's, a parked worker woken for nothing would only search
            // and park again, so the wake waits for work that remains. Other
            // returns wake one regardless, since more work tends to follow a
            // backlog. The report of an emptied victim comes from reads after
            // the steal, which only pick between two wakes that both keep the
            // duty.
            if took_last {
                idle.kick_if(|| queues.has_work());
            } else {
                idle.kick();
            }
''','''            // That was the last count, so wake a parked worker, if any, to carry
            // on the search, but only for work that remains. A worker woken for
            // nothing would only search and park again.
            idle.kick_if(|| queues.has_work(0));
''')
sub('''        // The global queue has work, so the worker runs again instead of
        // waiting. This look stops before the run queues, so it does not cover
        // a backlog whose kick the returned count suppressed. The last count is
        // handed on as a last return does, after the withdrawal so the wake
        // cannot claim this worker. A claim's count stays held until the worker
        // returns it before any user code.
        if !queues.global().is_empty() {
            if !self.withdraw() && last {
                idle.kick();
            }
''','''        // The global queue has work, so the worker runs again instead of
        // waiting. This look stops before the run queues, so it does not cover
        // a backlog whose kick the returned count suppressed. The last count is
        // handed on as a last return does, after the withdrawal so the wake
        // cannot claim this worker. This worker goes to take a global runnable,
        // so the check counts only the others, and a global push wakes a worker
        // regardless of counts. A claim's count stays held until the worker
        // returns it before any user code.
        if !queues.global().is_empty() {
            if !self.withdraw() && last {
                idle.kick_if(|| queues.has_work(1));
            }
''')
open(p,'w').write(s)
