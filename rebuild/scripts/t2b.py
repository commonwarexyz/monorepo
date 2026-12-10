
import re,sys
R='/workspace/rebuild/arms/runtime/src/iouring/'
def resolve(path, choices):
    s=open(path).read()
    blocks=list(re.finditer(r'<<<<<<< HEAD\n(.*?)=======\n(.*?)>>>>>>> [^\n]*\n', s, re.S))
    assert len(blocks)==len(choices),(path,len(blocks))
    out=[];last=0
    for m,c in zip(blocks,choices):
        out.append(s[last:m.start()]); out.append(c(m.group(1),m.group(2))); last=m.end()
    out.append(s[last:]); open(path,'w').write(''.join(out))

def edit(path, pairs):
    s=open(R+path).read()
    for old,new in pairs:
        old=old.replace('BT',chr(96)); new=new.replace('BT',chr(96))
        n=s.count(old)
        if n!=1: sys.exit(f"{path}: expected 1 got {n} for {old[:90]!r}")
        s=s.replace(old,new)
    open(R+path,'w').write(s)
edit('sched/pool.rs',[
('''//! [BTShiftBT] checks the global queue first on forced picks, at most [global
//! queue interval] picks apart. A worker whose polls are long gets them sooner:
//! each forced pick that finds the global queue nonempty reads the clock once,
//! one that finds it empty reads none, and the next countdown is scaled so that
//! forced picks come about [BTGLOBAL_CHECKBT] apart, shrinking at once, growing
//! at most twofold per forced pick, and never below [BTMIN_SPANBT] picks, so the
//! run queue keeps every other pick.''','''//! [BTShiftBT] checks the global queue first on forced picks, at most [global
//! queue interval] picks apart. A worker whose polls are long gets them sooner:
//! the drive loop times its batches of polls between service passes, and each
//! timed batch sets the countdown so that forced picks come about
//! [BTGLOBAL_CHECKBT] apart at the time per poll it measured, shrinking at once,
//! growing at most twofold per batch, and never below [BTMIN_SPANBT] picks, so
//! the run queue keeps every other pick. A pick reads no clock.'''),
('''    /// Picks between the last forced check and the next, paced by time
    /// between [BTMIN_SPANBT] and BTintervalBT.
    span: u32,
    /// When pacing last read the clock, or BTNoneBT before the first reading
    /// and after an idle wait.
    checked: Option<Instant>,
    /// Picks of the forced checks since that reading that found the global
    /// queue empty and read no clock.
    skipped: u64,''','''    /// Picks between the last forced check and the next, paced by the time per
    /// poll between [BTMIN_SPANBT] and BTintervalBT.
    span: u32,'''),
('''            span: interval,
            checked: None,
            skipped: 0,
            paced: false,''','''            span: interval,
            paced: false,'''),
('''    /// Pick what to poll next: the global queue when the countdown runs out and
    /// its mirror is nonzero, otherwise what BTpopBT returns from the worker's
    /// run queue, otherwise the global queue if its mirror is nonzero. A forced
    /// pick reads the mirror, and only one that finds it nonzero reads the
    /// clock. A local hit between forced picks reads neither.''','''    /// Pick what to poll next: the global queue when the countdown runs out and
    /// its mirror is nonzero, otherwise what BTpopBT returns from the worker's
    /// run queue, otherwise the global queue if its mirror is nonzero. A forced
    /// pick reads the mirror, a local hit between forced picks does not, and no
    /// pick reads the clock.'''),
('''        if self.until_global == 0 {
            if self.pool.has_global() {
                self.until_global = self.pace();
                self.paced = self.until_global < self.interval;
                return Pick::Global;
            }

            // Nothing to take, so no clock either. The span stays, and its
            // picks count toward the next reading's rate.
            self.skipped += u64::from(self.span);
            self.until_global = self.span;
        }''','''        if self.until_global == 0 {
            self.until_global = self.span;
            if self.pool.has_global() {
                self.paced = self.span < self.interval;
                return Pick::Global;
            }
        }'''),
])
s=open(R+'sched/pool.rs').read()
i=s.index('    /// The countdown to the next forced pick, from the picks per time since')
j=s.index('    /// Return the oldest global runnable and append the rest of its capped')
s=s[:i]+'''    /// Set the countdown between forced picks from BTpoll_nanosBT, the time per
    /// poll of the worker's latest timed batch, so that forced picks come about
    /// [BTGLOBAL_CHECKBT] apart. The span shrinks at once, grows at most twofold,
    /// and stays between [BTMIN_SPANBT] and the configured interval, so short
    /// polls keep the interval. A countdown already running past the new span
    /// is cut to it. An interval of [BTMIN_SPANBT] or less is never paced.
    pub fn pace(&mut self, poll_nanos: u128) {
        if self.interval <= MIN_SPAN {
            return;
        }
        let poll_nanos = poll_nanos.max(1);
        let rate = (GLOBAL_CHECK.as_nanos() + poll_nanos / 2) / poll_nanos;
        let next = rate.min(2 * u128::from(self.span));
        self.span = next.clamp(MIN_SPAN.into(), self.interval.into()) as u32;
        self.until_global = self.until_global.min(self.span);
    }

'''+s[j:]
open(R+'sched/pool.rs','w').write(s.replace('BT','\x60'))
