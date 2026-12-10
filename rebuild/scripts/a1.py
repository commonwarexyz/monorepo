
import sys
R='/workspace/rebuild/arms/runtime/src/iouring/sched/'
def edit(path, pairs):
    s=open(R+path).read()
    for old,new in pairs:
        n=s.count(old)
        if n!=1: sys.exit(f"{path}: expected 1 got {n} for {old[:90]!r}")
        s=s.replace(old,new)
    open(R+path,'w').write(s)
edit('queue.rs',[
('''    /// Take the oldest value available to the owner.
    ///
    /// A lone unmarked value pops with a store''','''    /// Take the only value queued if it was pushed marked and no claim is
    /// held, or nothing.
    ///
    /// A thief may claim that value between this check and the pop. The pop
    /// takes a marked lone value with an exchange on the head, as
    /// [`Self::pop`] describes, so either the exchange or the thief's claim
    /// moves `real` first, and the loser finds the queue empty. Only the owner
    /// pushes, so the pop cannot return any other value.
    #[must_use]
    pub fn pop_lone_marked(&mut self) -> Option<T> {
        let (real, gap) = unpack(self.0.head.load(Ordering::Acquire));
        let word = self.0.tail.load(Ordering::Relaxed);
        if gap != 0 || (word as u32).wrapping_sub(real as u32) != 1 || word & MARKED == 0 {
            return None;
        }
        self.pop()
    }

    /// Take the oldest value available to the owner.
    ///
    /// A lone unmarked value pops with a store'''),
('''    /// A held claim of a lone value leaves the owner nothing to pop and blocks''','''    /// A lone marked value pops through [`Owner::pop_lone_marked`], while an
    /// unmarked one, two values, or a lone value a steal took first leave it
    /// nothing.
    #[test]
    fn test_pop_lone_marked_takes_only_an_unclaimed_lone_spawn() {
        let queue = Queue::shared();
        let destination = Queue::shared();
        let mut owner = queue.owner();
        let mut into = destination.owner();

        assert!(matches!(owner.push_marked(1), Push::Pushed(1)));
        assert_eq!(owner.pop_lone_marked(), Some(1));
        assert!(owner.is_empty());

        push(&mut owner, 2);
        assert_eq!(owner.pop_lone_marked(), None);
        assert!(matches!(owner.push_marked(3), Push::Pushed(2)));
        assert_eq!(owner.pop_lone_marked(), None);
        assert_eq!(drain(&mut owner), [2, 3]);

        assert!(matches!(owner.push_marked(4), Push::Pushed(1)));
        assert_eq!(queue.steal_into(&mut into), 1);
        assert_eq!(owner.pop_lone_marked(), None);
        assert_eq!(drain(&mut into), [4]);
    }

    /// A held claim of a lone value leaves the owner nothing to pop and blocks'''),
])
edit('pool.rs',[
('''//! Two limits follow. A woken lone runnable waits for its owner, behind a long
//! poll included. A spawned lone runnable wakes no parked worker, since
//! [`KICK`] is two, so it moves only if a worker searches, or looks before
//! parking, while it waits.''','''//! Two limits follow. A woken lone runnable waits for its owner, behind a long
//! poll included. A spawned lone runnable wakes no parked worker, since
//! [`KICK`] is two, so it moves only if a worker searches, or looks before
//! parking, while it waits.
//!
//! A second spawn, which finds the run queue holding only the first, sends the
//! first to the global queue ahead of itself, unless a thief has claimed it.
//! Workers take from the global queue before they search, so otherwise the
//! first child of a burst would be found only once the rest were gone. The
//! owner's pop of the marked runnable races a claim as any pop of a marked
//! lone value does (see [`super::queue`]), and one of the two takes it.'''),
('''    /// global queue once it holds no worker borrow. An admitted woken runnable''','''    /// global queue once it holds no worker borrow. A refused first runnable
    /// sends ahead of it the previous spawn's, if that is all `ready` holds and
    /// no thief has claimed it. An admitted woken runnable'''),
('''        if matches!(origin, Origin::Spawn) && !(ready.is_empty() || self.workers() == 1) {
            return Err(runnable);
        }''','''        if matches!(origin, Origin::Spawn) && !(ready.is_empty() || self.workers() == 1) {
            // The previous spawn, still alone, goes first, so a burst reaches
            // the global queue in order.
            if let Some(first) = ready.pop_lone_marked() {
                self.inject(first);
            }
            return Err(runnable);
        }'''),
])
