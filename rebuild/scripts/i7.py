
p='/workspace/rebuild/arms/runtime/src/iouring/runtime/tests.rs'
s=open(p).read()
def sub(old,new):
    global s
    assert s.count(old)==1, old[:70]
    s=s.replace(old,new)
# helper after spawn_elsewhere
sub('''fn occupy_worker_one(context: &Context, in_ring: bool) -> (ThreadId, Option<UnixStream>) {''','''/// Hold worker one of a pool of two inside a poll until the returned sender
/// sends or drops, so a spawn on worker zero meanwhile finds no worker idle and
/// stays there.
fn hold_worker_one(context: &Context) -> mpsc::Sender<()> {
    let (release, held) = mpsc::channel::<()>();
    let _ = spawn_elsewhere(context, async move {
        let _ = held.recv_timeout(TEST_TIMEOUT);
    });
    release
}

fn occupy_worker_one(context: &Context, in_ring: bool) -> (ThreadId, Option<UnixStream>) {''')
sub('''        // The task registers here, on worker zero, then waits for a wake.
        let mover = context.child("mover").spawn(move |context| async move {''','''        // The task registers here, on worker zero, then waits for a wake. It
        // stays here only while worker one is busy.
        let release = hold_worker_one(&context);
        let mover = context.child("mover").spawn(move |context| async move {''')
sub('''            (registered, polled, received)
        });
        reschedule().await;
''','''            (registered, polled, received)
        });
        reschedule().await;
        drop(release);
''')
sub('''        let (finish, finished) = oneshot::channel::<()>();
        let task = context.child("traveller").spawn(|_| async move {
            let spawned_on = thread::current().id();
            finished.await.unwrap();
            (spawned_on, thread::current().id())
        });
        reschedule().await;
        assert_eq!(tasks(), baseline + 1);''','''        let (finish, finished) = oneshot::channel::<()>();

        // The task stays on worker zero only while worker one is busy.
        let release = hold_worker_one(&context);
        let task = context.child("traveller").spawn(|_| async move {
            let spawned_on = thread::current().id();
            finished.await.unwrap();
            (spawned_on, thread::current().id())
        });
        reschedule().await;
        drop(release);
        assert_eq!(tasks(), baseline + 2);''')
sub('''        Runner::new(Config::default().with_catch_panics(catch)).start(|context| async move {
            // The root returns without yielding, leaving the guard captured
            // in an accepted task that shutdown must destroy without polling.''','''        // One worker, so no idle worker takes the spawn from the root's worker.
        let cfg = Config::default().with_worker_threads(1).with_catch_panics(catch);
        Runner::new(cfg).start(|context| async move {
            // The root returns without yielding, leaving the guard captured
            // in an accepted task that shutdown must destroy without polling.''')
open(p,'w').write(s)
