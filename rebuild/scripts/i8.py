
p='/workspace/rebuild/arms/runtime/src/iouring/runtime/tests.rs'
s=open(p).read()
def sub(old,new):
    global s
    assert s.count(old)==1, old[:70]
    s=s.replace(old,new)
sub('''fn hold_worker_one(context: &Context) -> mpsc::Sender<()> {
    let (release, held) = mpsc::channel::<()>();
    let _ = spawn_elsewhere(context, async move {
        let _ = held.recv_timeout(TEST_TIMEOUT);
    });
    release
}''','''fn hold_worker_one(context: &Context) -> (mpsc::Sender<()>, Handle<()>) {
    let (release, held) = mpsc::channel::<()>();
    let (holder, _) = spawn_elsewhere(context, async move {
        let _ = held.recv_timeout(TEST_TIMEOUT);
    });
    (release, holder)
}''')
sub('''        let release = hold_worker_one(&context);
        let mover = context.child("mover")''','''        let (release, _) = hold_worker_one(&context);
        let mover = context.child("mover")''')
sub('''        // The task stays on worker zero only while worker one is busy.
        let release = hold_worker_one(&context);
        let task = context.child("traveller").spawn(|_| async move {
            let spawned_on = thread::current().id();
            finished.await.unwrap();
            (spawned_on, thread::current().id())
        });
        reschedule().await;
        drop(release);
        assert_eq!(tasks(), baseline + 2);''','''        // The task stays on worker zero only while worker one is busy. Once the
        // holder has left the set, only the task remains beyond the baseline.
        let (release, holder) = hold_worker_one(&context);
        let task = context.child("traveller").spawn(|_| async move {
            let spawned_on = thread::current().id();
            finished.await.unwrap();
            (spawned_on, thread::current().id())
        });
        reschedule().await;
        drop(release);
        holder.await.unwrap();
        let deadline = Instant::now() + TEST_TIMEOUT;
        while tasks() != baseline + 1 {
            assert!(Instant::now() < deadline, "the holder must retire");
            reschedule().await;
        }''')
open(p,'w').write(s)
