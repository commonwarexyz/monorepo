//! Panic handling for tests running under a world controller.

use super::{Executor, Host, HostSlot, HostState, Label, World};
use commonware_utils::channel::oneshot;
use std::{
    any::Any,
    panic::resume_unwind,
    sync::{Arc, atomic::Ordering},
};

type Payload = Box<dyn Any + Send>;

pub(super) enum Failure {
    Message(&'static str),
    Panic(Payload),
}

impl From<&'static str> for Failure {
    fn from(reason: &'static str) -> Self {
        Self::Message(reason)
    }
}

impl Failure {
    pub(super) fn raise(self) -> ! {
        match self {
            Self::Message(reason) => panic!("{reason}"),
            Self::Panic(payload) => resume_unwind(payload),
        }
    }
}

pub(super) struct Watch {
    message: &'static str,
    required: bool,
    sender: oneshot::Sender<String>,
}

impl World {
    /// Require a task poll on this host to panic with a message containing
    /// `message`. The test fails if the controller returns before the crash.
    ///
    /// Like [Self::watch_panic], the receiver yields the task label after the
    /// crash. The expectation applies only to the host's current incarnation.
    ///
    /// ```
    /// use commonware_runtime::{Spawner, Supervisor, deterministic::Runner};
    ///
    /// Runner::default().orchestrate(|world| async move {
    ///     let node = world.host([10, 0, 0, 1].into());
    ///     let crashed = world.expect_panic(&node, "invalid state");
    ///     drop(node.context().child("worker").spawn(|_| async {
    ///         panic!("invalid state");
    ///     }));
    ///     assert_eq!(crashed.await.unwrap(), "worker");
    ///     let fresh = node.restart();
    ///     assert_eq!(fresh.ip(), node.ip());
    /// });
    /// ```
    ///
    /// # Panics
    ///
    /// Panics under the same conditions as [Self::watch_panic].
    pub fn expect_panic(&self, host: &Host, message: &'static str) -> oneshot::Receiver<String> {
        self.watch(host, message, true)
    }

    /// Allow a task poll to panic with a message containing `message`. In an
    /// unwind build, the world crashes the host before polling another task,
    /// then sends the task label. Use this when the fault might not occur.
    ///
    /// An unmatched panic fails the run, as does a matching panic after the
    /// receiver was dropped. An explicit crash or restart closes the receiver
    /// and clears the watch. Futures
    /// polled directly by the controller belong to the controller, even when
    /// they use a host's context.
    ///
    /// # Panics
    ///
    /// Panics if the message is empty, the host is down, belongs to a different
    /// world or already has a watch, or the run is ending.
    pub fn watch_panic(&self, host: &Host, message: &'static str) -> oneshot::Receiver<String> {
        self.watch(host, message, false)
    }

    fn watch(
        &self,
        host: &Host,
        message: &'static str,
        required: bool,
    ) -> oneshot::Receiver<String> {
        assert!(
            !message.is_empty(),
            "expected panic message cannot be empty"
        );
        assert!(
            self.executor.ptr_eq(&host.executor),
            "host belongs to another world"
        );
        let executor = self.executor();
        let hosts = executor.hosts_for_admission();
        let HostSlot::Running(state) = &hosts[&host.ip] else {
            panic!("host {} is down", host.ip);
        };
        let mut watch = state.watch.lock();
        assert!(state.is_alive(), "host {} is crashing", host.ip);
        assert!(watch.is_none(), "already watching host {}", host.ip);
        let (sender, receiver) = oneshot::channel();
        *watch = Some(Watch {
            message,
            required,
            sender,
        });
        if required {
            executor.expected_panics.fetch_add(1, Ordering::Relaxed);
        }
        receiver
    }
}

impl HostState {
    pub(super) fn handle_panic(
        self: &Arc<Self>,
        executor: &Executor,
        label: &Label,
        payload: Payload,
    ) -> Result<(), Failure> {
        let watch = self.watch.lock().take();
        let message = payload
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| payload.downcast_ref::<&str>().copied());
        if let Some(watch) = watch
            && message.is_some_and(|text| text.contains(watch.message))
            && Host::crash_incarnation(executor, self)
            && watch.sender.send(label.name().to_owned()).is_ok()
        {
            if watch.required {
                executor.expected_panics.fetch_sub(1, Ordering::Relaxed);
            }
            return Ok(());
        }
        Err(Failure::Panic(payload))
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        Blob as _, Error, ReadOptions, Spawner as _, Storage as _, Supervisor as _, WriteOptions,
        deterministic::{Config, FaultConfig, Runner},
        signal::Signal,
    };
    use futures::FutureExt as _;
    use std::{
        future::{pending, poll_fn},
        net::Ipv4Addr,
        panic::{catch_unwind, panic_any},
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        task::Poll,
        time::Duration,
    };

    #[test]
    fn detached_panic_fails_the_test_with_its_original_payload() {
        let error = catch_unwind(|| {
            Runner::default().test(|ctx| async move {
                drop(ctx.child("worker").spawn(|_| async { panic_any(42u32) }));
                pending::<()>().await;
            });
        });
        assert_eq!(error.unwrap_err().downcast_ref::<u32>(), Some(&42));
    }

    #[test]
    #[should_panic(expected = "controller failed")]
    fn controller_panics_fail_the_test() {
        Runner::default().orchestrate(|_| async { panic!("controller failed") });
    }

    #[test]
    #[should_panic(expected = "runtime timeout")]
    fn deadline_fails_the_test() {
        Runner::timed(Duration::ZERO).test(|_| async {});
    }

    #[test]
    #[should_panic(expected = "expected host panic did not occur")]
    fn missing_panic_fails_the_test_even_after_restart() {
        Runner::default().orchestrate(|world| async move {
            let host = world.host(Ipv4Addr::LOCALHOST.into());
            let failure = world.expect_panic(&host, "missing");
            host.restart();
            assert!(failure.await.is_err());
        });
    }

    #[rstest::rstest]
    #[case::wrong_message("other")]
    #[case::wrong_host("peer")]
    #[case::restarted("restart")]
    #[case::dropped_receiver("dropped")]
    #[should_panic(expected = "unexpected bug")]
    fn watch_cannot_mask_an_unexpected_panic(#[case] scenario: &str) {
        Runner::default().orchestrate(|world| async move {
            let host = world.host(Ipv4Addr::LOCALHOST.into());
            let message = if scenario == "other" {
                "wrong"
            } else {
                "unexpected bug"
            };
            let watch = world.watch_panic(&host, message);
            let ctx = match scenario {
                "peer" => world.host([10, 0, 0, 1].into()).context(),
                "restart" => host.restart(),
                "dropped" => {
                    drop(watch);
                    host.context()
                }
                _ => host.context(),
            };
            let task = ctx
                .child("worker")
                .spawn(|_| async { panic!("unexpected bug") });
            let _ = task.await;
        });
    }

    #[test]
    fn expected_panic_crashes_only_its_host_before_another_poll() {
        // Observe revocation from the failed future's destructor, without
        // panicking during cleanup if the ordering regresses.
        struct Probe(Signal, Arc<AtomicBool>);
        impl Drop for Probe {
            fn drop(&mut self) {
                self.1
                    .store((&mut self.0).now_or_never().is_some(), Ordering::Relaxed);
            }
        }

        let run = |seed| {
            let cfg = Config::new()
                .with_seed(seed)
                .with_storage_fault_config(FaultConfig::in_call_order());
            let (_, checkpoint) = Runner::new(cfg).orchestrate_and_recover(|world| async move {
                let host = world.host(Ipv4Addr::LOCALHOST.into());
                let peer = world.host([10, 0, 0, 1].into());
                let ctx = host.context();
                let (blob, _) = ctx.open("data", b"key").await.unwrap();
                blob.write_at(0, b"saved", WriteOptions::SYNC)
                    .await
                    .unwrap();
                blob.write_at(0, b"dirty", WriteOptions::default())
                    .await
                    .unwrap();

                let failure = world.expect_panic(&host, "fault");
                let failed = Arc::new(AtomicBool::new(false));
                let seen = failed.clone();
                let sibling = ctx.child("sibling").spawn(move |_| {
                    poll_fn(move |cx| {
                        assert!(!seen.load(Ordering::Relaxed), "polled after failure");
                        cx.waker().wake_by_ref();
                        Poll::<()>::Pending
                    })
                });
                let revoked = Arc::new(AtomicBool::new(false));
                let probe = Probe(ctx.stopped(), revoked.clone());
                drop(ctx.child("victim").spawn(move |_| {
                    poll_fn(move |_| -> Poll<()> {
                        let _ = &probe;
                        failed.store(true, Ordering::Relaxed);
                        panic!("injected fault")
                    })
                }));

                assert_eq!(failure.await.unwrap(), "victim");
                assert!(revoked.load(Ordering::Relaxed));
                assert!(matches!(sibling.await, Err(Error::Closed)));
                assert!(matches!(
                    blob.read_at(0, 5, ReadOptions::default()).await,
                    Err(Error::Closed)
                ));
                assert_eq!(
                    peer.context()
                        .child("peer")
                        .spawn(|_| async { 7 })
                        .await
                        .unwrap(),
                    7
                );

                let fresh = host.restart();
                let (reopened, _) = fresh.open("data", b"key").await.unwrap();
                assert_eq!(
                    reopened
                        .read_at(0, 5, ReadOptions::default())
                        .await
                        .unwrap()
                        .coalesce(),
                    b"saved"
                );
            });
            checkpoint.auditor().state()
        };
        for seed in 0..4 {
            assert_eq!(run(seed), run(seed));
        }
    }
}
