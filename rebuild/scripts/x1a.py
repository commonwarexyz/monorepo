
import re,sys
p='/workspace/rebuild/arms/runtime/src/iouring/sched/'
def sub(path, old, new, count=1):
    s=open(p+path).read()
    n=s.count(old)
    if n!=count: sys.exit(f"{path}: expected {count} got {n} for {old[:80]!r}")
    s=s.replace(old,new)
    open(p+path,'w').write(s)

# queues.rs: steal back to Option<Runnable>, has_work(mine)
sub('queues.rs', '''    /// A lone runnable is taken only if a spawn queued it.
    ///
    /// Also reports whether `ready` and the victim's run queue were both
    /// empty when read after the steal, as a steal of the only runnable its
    /// victim held leaves them. The victim's owner can pop or queue between
    /// the claim and those reads, so the report need not match what the
    /// claim took.
    #[inline]
    pub fn steal(&self, index: u32, start: usize, ready: &mut Ready) -> Option<(Runnable, bool)> {
        let workers = self.locals.len();
        (0..workers)
            .map(|offset| (start + offset) % workers)
            .filter(|&victim| victim != index as usize)
            .find_map(|victim| {
                let runnable = self.locals[victim].steal_into(ready)?;
                Some((
                    runnable,
                    ready.is_empty() && self.locals[victim].is_drained(),
                ))
            })
    }

    /// Whether the global queue or a run queue, any worker's, holds work that
    /// a woken worker could take: a global runnable or a stealable backlog.
    /// The answer is a snapshot.
''','''    /// A lone runnable is taken only if a spawn queued it.
    #[inline]
    pub fn steal(&self, index: u32, start: usize, ready: &mut Ready) -> Option<Runnable> {
        let workers = self.locals.len();
        (0..workers)
            .map(|offset| (start + offset) % workers)
            .filter(|&victim| victim != index as usize)
            .find_map(|victim| self.locals[victim].steal_into(ready))
    }

    /// Whether the global queue or a run queue, any worker's, holds work that
    /// a woken worker could take: more than `mine` global runnables, which the
    /// caller is about to take from, or a stealable backlog. The answer is a
    /// snapshot.
''')
sub('queues.rs','''    pub fn has_work(&self) -> bool {
        !self.global.is_empty() || self.locals.iter().any(LocalQueue::is_stealable)
    }''','''    pub fn has_work(&self, mine: usize) -> bool {
        self.global.len() > mine || self.locals.iter().any(LocalQueue::is_stealable)
    }''')
sub('queues.rs','''    /// Whether the mirrored length is zero, read without the lock.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len.load(Ordering::Acquire) == 0
    }''','''    /// Whether the mirrored length is zero, read without the lock.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The mirrored length, read without the lock. Acquire, so a length a
    /// take stored shows the runnables it moved into the taker's run queue.
    #[inline]
    pub fn len(&self) -> usize {
        self.len.load(Ordering::Acquire)
    }''')
