use crate::{Execution, Runner, Spawner, Supervisor as _, deterministic, reschedule, tokio};
use commonware_utils::channel::oneshot;
use futures::FutureExt as _;
use std::{
    env,
    future::{Ready, pending, poll_fn},
    io::Read,
    os::unix::process::ExitStatusExt,
    panic::{AssertUnwindSafe, catch_unwind},
    process::{Command, Stdio},
    task::Poll,
    thread,
    time::{Duration, Instant},
};

/// Run the named case in a fresh process. Require the intended fault site as
/// well as SIGABRT so a setup failure or an ordinary test panic cannot pass.
pub(crate) fn assert_aborts(case: &str, marker: &str, run: impl FnOnce()) {
    const CASE: &str = "COMMONWARE_RUNTIME_ABORT_CASE";
    if let Ok(selected) = env::var(CASE) {
        if selected == case {
            run();
            panic!("{case} returned");
        }
        return;
    }

    // These children abort by design. Suppress core files in the child only.
    let mut child = Command::new("/bin/sh")
        .args(["-c", r#"ulimit -c 0 && exec "$@""#, "abort-test"])
        .arg(env::current_exe().unwrap())
        .args(["--exact", thread::current().name().unwrap(), "--nocapture"])
        .env(CASE, case)
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut pipe = child.stderr.take().unwrap();
    let reader = thread::spawn(move || {
        let mut output = String::new();
        pipe.read_to_string(&mut output).unwrap();
        output
    });
    let deadline = Instant::now() + Duration::from_secs(20);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("{case} timed out: {}", reader.join().unwrap());
        }
        thread::sleep(Duration::from_millis(10));
    };
    let stderr = reader.join().unwrap();
    assert_eq!(status.signal(), Some(libc::SIGABRT), "{case}: {stderr}");
    assert!(stderr.contains(marker), "{case}: {stderr}");
}

// A native poll must abort before an owning await drops the failed future.
// Exit with a distinct status in place of a destructor that could block.
struct FailedPoll;

impl Future for FailedPoll {
    type Output = ();

    fn poll(self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>) -> Poll<()> {
        panic!("escaped raw poll")
    }
}

impl Drop for FailedPoll {
    fn drop(&mut self) {
        std::process::exit(86);
    }
}

struct FailOnDrop;

impl Drop for FailOnDrop {
    fn drop(&mut self) {
        panic!("escaped destructor panic");
    }
}

fn placed<C: Spawner>(context: C, execution: Execution) -> C {
    let child = context.child("child");
    match execution {
        Execution::Shared(blocking) => child.shared(blocking),
        Execution::Dedicated => child.dedicated(),
    }
}

const PLACEMENTS: [Execution; 3] = [
    Execution::Shared(false),
    Execution::Shared(true),
    Execution::Dedicated,
];

fn local_catch<R: Runner + Default>()
where
    R::Context: Spawner,
{
    R::default().start(|context| async move {
        for execution in PLACEMENTS {
            let job = placed(context.child("plugin"), execution).spawn(|_| async {
                async {
                    reschedule().await;
                    panic!("isolated plugin failure");
                }
                .catch_unwind()
                .await
                .map_err(|_| "plugin error")
            });
            assert_eq!(job.await.unwrap(), Err("plugin error"));
            assert_eq!(
                context.child("next").spawn(|_| async { 42 }).await.unwrap(),
                42
            );
        }
    });
}

/// A destructor can reenter a native runner during an application-local unwind.
/// A successful nested call must not abort just because the thread is panicking.
fn reentry<R: Runner + Default>()
where
    R::Context: Spawner,
{
    struct Reenter<C: Spawner>(Option<C>);
    impl<C: Spawner> Drop for Reenter<C> {
        fn drop(&mut self) {
            drop(self.0.take().unwrap().spawn(|_| async {}));
        }
    }

    R::default().start(|context| async move {
        let child = context.child("nested");
        let result = catch_unwind(AssertUnwindSafe(|| {
            let _guard = Reenter(Some(child));
            panic!("application failure");
        }));
        assert!(result.is_err());
        context.child("next").spawn(|_| async {}).await.unwrap();
    });
}

fn native<R: Runner + Default>()
where
    R::Context: Spawner,
{
    assert_aborts("root_factory", "escaped root factory", || {
        R::default().start(|_| -> Ready<()> { panic!("escaped root factory") });
    });
    assert_aborts("root_poll", "escaped root poll", || {
        R::default().start(|_| async { panic!("escaped root poll") });
    });
    assert_aborts("raw_root", "escaped raw poll", || {
        R::default().start(|_| FailedPoll);
    });
    assert_aborts("root_drop", "escaped destructor panic", || {
        R::default().start(|_| {
            let guard = FailOnDrop;
            poll_fn(move |_| {
                let _ = &guard;
                Poll::Ready(())
            })
        });
    });
    for execution in PLACEMENTS {
        let run = |case: &str, marker: &str, f: fn(R::Context)| {
            assert_aborts(&format!("{execution:?}-{case}"), marker, || {
                R::default().start(|context| async move {
                    f(placed(context, execution));
                    pending::<()>().await;
                });
            });
        };
        run("factory", "escaped child factory", |child| {
            // Even a catch surrounding spawn cannot intercept an admitted factory.
            thread::spawn(move || {
                let _ = catch_unwind(AssertUnwindSafe(|| {
                    child.spawn(|_| -> Ready<()> { panic!("escaped child factory") })
                }));
            })
            .join()
            .unwrap();
        });
        run("raw_child", "escaped raw poll", |child| {
            drop(child.spawn(|_| FailedPoll));
        });
        run("detached", "escaped detached poll", |child| {
            drop(child.spawn(|_| async { panic!("escaped detached poll") }));
        });
        run("ready", "escaped destructor panic", |child| {
            drop(child.spawn(|_| {
                let guard = FailOnDrop;
                poll_fn(move |_| {
                    let _ = &guard;
                    Poll::Ready(())
                })
            }));
        });

        for case in ["cancel", "shutdown", "output"] {
            assert_aborts(
                &format!("{execution:?}-{case}"),
                "escaped destructor panic",
                || {
                    R::default().start(|context| async move {
                        let child = placed(context, execution);
                        let (started, live) = oneshot::channel();
                        let (release, wait) = oneshot::channel();
                        let job = child.spawn(move |_| async move {
                            let guard = FailOnDrop;
                            started.send(()).unwrap();
                            wait.await.unwrap();
                            guard
                        });
                        live.await.unwrap();
                        match case {
                            "output" => {
                                drop(job);
                                release.send(()).unwrap();
                                pending::<()>().await;
                            }
                            "cancel" => {
                                job.abort();
                                let _ = job.await;
                            }
                            // Keep the sender alive past cancellation. Dropping it in
                            // the root would instead wake the child with a closed channel.
                            _ => return Some(release),
                        }
                        None
                    });
                },
            );
        }
    }
}

#[test]
#[cfg_attr(miri, ignore)]
fn tokio_panics() {
    native::<tokio::Runner>();
}

#[cfg(target_os = "linux")]
#[test]
#[cfg_attr(miri, ignore)]
fn iouring_panics() {
    native::<crate::iouring::Runner>();
}

#[test]
fn tokio_local_catch() {
    local_catch::<tokio::Runner>();
    reentry::<tokio::Runner>();
}

#[cfg(target_os = "linux")]
#[test]
fn iouring_local_catch() {
    local_catch::<crate::iouring::Runner>();
    reentry::<crate::iouring::Runner>();
}

#[test]
fn deterministic_local_catch() {
    local_catch::<deterministic::Runner>();
}

#[test]
#[should_panic(expected = "unhandled child panic")]
fn deterministic_child_panic_ends_run() {
    deterministic::Runner::default().start_and_recover(|context| async {
        drop(context.spawn(|_| async { panic!("unhandled child panic") }));
        pending::<()>().await;
    });
}

// Occupy the only blocking worker until the second task is cancelled. Its
// factory runs, but the user future must be destroyed without being polled.
fn queued_drop<R: Runner>(runner: R)
where
    R::Context: Spawner,
{
    runner.start(|ctx| async move {
        let (started, ready) = oneshot::channel();
        let (release, wait) = oneshot::channel();
        let first = ctx.child("busy").shared(true).spawn(move |_| async move {
            started.send(()).unwrap();
            wait.await.unwrap();
        });
        ready.await.unwrap();
        let queued = ctx.child("queued").shared(true).spawn(|_| {
            let guard = FailOnDrop;
            async move {
                let _guard = guard;
                std::process::exit(86);
            }
        });
        queued.abort();
        release.send(()).unwrap();
        first.await.unwrap();
        let _ = queued.await;
    });
}

#[test]
#[cfg_attr(miri, ignore)]
fn unpolled_task_drop_aborts() {
    assert_aborts("tokio_queued", "escaped destructor panic", || {
        queued_drop(tokio::Runner::new(
            tokio::Config::new().with_max_blocking_threads(std::num::NonZeroUsize::MIN),
        ));
    });
    #[cfg(target_os = "linux")]
    assert_aborts("iouring_queued", "escaped destructor panic", || {
        queued_drop(crate::iouring::Runner::new(
            crate::iouring::Config::new().with_max_blocking_threads(std::num::NonZeroU32::MIN),
        ));
    });
    assert_aborts("unpolled", "escaped destructor panic", || {
        let guard = FailOnDrop;
        drop(super::task(async move { drop(guard) }));
    });
}
