//! Tracks the tasks and offloaded jobs that may still hold an engine's state.
//!
//! Aborting a task only asks for it to be dropped at its next poll, and a job on a compute pool
//! runs to its end after its waiter is gone. Every task and job of an engine therefore keeps a
//! [`Tether`] until its state is dropped, and [`Tethers::released`] waits for the last one. A
//! tether is only ever cloned from a live one, so once every tether is dropped no state is left and
//! none can appear.

use commonware_utils::channel::mpsc;
use pin_project::pin_project;
use std::{
    convert::Infallible,
    future::Future,
    pin::Pin,
    task::{Context, Poll},
};

/// Permission to hold an engine's state.
#[derive(Clone)]
pub(crate) struct Tether {
    _alive: mpsc::Sender<Infallible>,
}

/// Observes every [`Tether`] cloned from one.
pub(crate) struct Tethers(mpsc::Receiver<Infallible>);

/// A task and its tether. Fields drop in order, so the task drops its state before the tether.
#[pin_project]
struct Held<F> {
    #[pin]
    task: F,
    tether: Tether,
}

impl<F: Future> Future for Held<F> {
    type Output = F::Output;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<F::Output> {
        self.project().task.poll(cx)
    }
}

impl Tether {
    /// Returns the first tether and the observer of all its clones.
    pub(crate) fn new() -> (Self, Tethers) {
        let (sender, receiver) = mpsc::channel(1);
        (Self { _alive: sender }, Tethers(receiver))
    }

    /// Runs `task`, releasing the tether once the task and its state are dropped.
    ///
    /// The output outlives the tether. A task that returns engine state must return a clone of its
    /// tether with it.
    pub(crate) fn hold<F>(self, task: F) -> impl Future<Output = F::Output> + Send
    where
        F: Future<Output: Send> + Send,
    {
        Held { task, tether: self }
    }
}

impl Tethers {
    /// Waits until every tether is released.
    pub(crate) async fn released(mut self) {
        let None = self.0.recv().await;
    }
}

#[cfg(test)]
impl Default for Tether {
    /// Returns a tether nobody observes, for actors that run outside an engine.
    fn default() -> Self {
        Self::new().0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::multimmit::actors::util::offload;
    use commonware_parallel::{Rayon, rayon::ThreadPoolBuilder};
    use commonware_runtime::{
        Clock as _, Runner as _, Spawner as _, Supervisor as _, deterministic, tokio,
        utils::reschedule,
    };
    use std::{
        future::pending,
        num::NonZeroUsize,
        sync::{Arc, mpsc::channel},
        time::Duration,
    };
    use tracing::Span;

    /// How a tethered task ends.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum End {
        Returns,
        AbortedBeforeItsFirstPoll,
        AbortedWhileWaiting,
    }

    #[test]
    fn release_follows_the_state_of_every_task() {
        for end in [
            End::Returns,
            End::AbortedBeforeItsFirstPoll,
            End::AbortedWhileWaiting,
        ] {
            deterministic::Runner::default().start(|context| async move {
                let state = Arc::new(());
                let (tether, tethers) = Tether::new();
                let held = Arc::clone(&state);
                let task = context.child("task").spawn(move |_| {
                    tether.hold(async move {
                        let _held = held;
                        match end {
                            End::Returns => {}
                            _ => pending().await,
                        }
                    })
                });
                if end == End::AbortedWhileWaiting {
                    reschedule().await;
                }
                if end != End::Returns {
                    task.abort();
                }
                tethers.released().await;
                assert_eq!(Arc::strong_count(&state), 1, "{end:?}");
            });
        }
    }

    // A deterministic task cannot be aborted inside a poll, and the deterministic runtime would
    // report a stall while its only task waits on a rayon thread.
    #[test]
    fn release_waits_for_a_running_poll_and_an_abandoned_job() {
        for offloaded in [false, true] {
            tokio::Runner::default().start(|context| async move {
                let state = Arc::new(());
                let (tether, tethers) = Tether::new();
                let (entered, wait_entered) = channel();
                let (release, wait_release) = channel::<()>();
                let held = Arc::clone(&state);
                let work = move || {
                    let _held = held;
                    entered.send(()).unwrap();
                    wait_release.recv().unwrap();
                };
                let task = context.child("task").dedicated().spawn(move |_| {
                    tether.clone().hold(async move {
                        if offloaded {
                            let pool = ThreadPoolBuilder::new(NonZeroUsize::new(2).unwrap());
                            let pool = Rayon::new(pool).expect("compute pool must start");
                            let _ = offload(tether, pool, 1, Span::none(), move |_| work()).await;
                        } else {
                            drop(tether);
                            work();
                        }
                        pending::<()>().await;
                    })
                });
                wait_entered.recv().unwrap();
                task.abort();
                let mut released = Box::pin(tethers.released());
                commonware_macros::select! {
                    () = &mut released => panic!("the work still holds its state"),
                    () = context.sleep(Duration::from_millis(50)) => {},
                }
                release.send(()).unwrap();
                released.await;
                assert_eq!(Arc::strong_count(&state), 1);
            });
        }
    }
}
