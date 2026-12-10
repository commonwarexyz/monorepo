use crate::{config, nanos, p99};
use commonware_runtime::{
    Clock as _, Runner as _, Spawner as _, Supervisor as _, iouring, reschedule,
};
use futures::{channel::oneshot, future::join_all};
use serde_json::{Value, json};
use std::{
    hint::black_box,
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

const WAKE_WORKERS: usize = 4;
const WAKE_BATCHES: usize = 32;
const WAKE_WIDTH: usize = 1024;

fn release(batch: Vec<oneshot::Sender<()>>) {
    for sender in batch {
        sender.send(()).expect("armed task stopped before its wake");
    }
}

async fn wake_batches(
    context: iouring::Context,
    mut dispatch: impl FnMut(Vec<oneshot::Sender<()>>),
) -> Value {
    let mut elapsed = Duration::ZERO;
    for _ in 0..WAKE_BATCHES {
        let mut armed = Vec::with_capacity(WAKE_WIDTH);
        let mut batch = Vec::with_capacity(WAKE_WIDTH);
        let mut handles = Vec::with_capacity(WAKE_WIDTH);
        for _ in 0..WAKE_WIDTH {
            let (armed_tx, armed_rx) = oneshot::channel();
            let (wake_tx, mut wake_rx) = oneshot::channel();
            handles.push(context.child("waiter").spawn(move |_| async move {
                // Register the task waker before allowing timed delivery.
                assert!(futures::poll!(&mut wake_rx).is_pending());
                armed_tx.send(()).expect("wake batch stopped before setup");
                wake_rx.await.expect("wake sender dropped");
            }));
            armed.push(armed_rx);
            batch.push(wake_tx);
        }
        for ready in join_all(armed).await {
            ready.expect("failed to arm wake receiver");
        }
        let started = Instant::now();
        dispatch(batch);
        let joined = join_all(handles).await;
        elapsed += started.elapsed();
        for result in joined {
            result.expect("wake receiver task failed");
        }
    }
    let operations = WAKE_WIDTH * WAKE_BATCHES;
    json!({
        "value": nanos(elapsed) / operations as u64, "elapsed_ns": nanos(elapsed),
        "workers": WAKE_WORKERS, "operations": operations, "batch_width": WAKE_WIDTH,
    })
}

pub fn fan_out() -> Value {
    iouring::Runner::new(config(WAKE_WORKERS)).start(|context| wake_batches(context, release))
}

pub fn global_transfer() -> Value {
    let (tx, rx) = mpsc::channel();
    let worker = thread::spawn(move || {
        for batch in rx {
            release(batch);
        }
    });
    let mut result = iouring::Runner::new(config(WAKE_WORKERS)).start(move |context| {
        wake_batches(context, move |batch| {
            tx.send(batch).expect("foreign producer stopped")
        })
    });
    worker.join().expect("foreign producer failed");
    result["foreign_producers"] = 1.into();
    result
}

pub fn yield_tasks() -> Value {
    const OPERATIONS: u64 = 131_072;
    iouring::Runner::new(config(1)).start(|context| async move {
        let task = context.child("yielding").spawn(|_| async {
            let started = Instant::now();
            for _ in 0..OPERATIONS {
                reschedule().await;
            }
            started.elapsed()
        });
        let elapsed = nanos(task.await.expect("yielding task failed"));
        json!({"value": elapsed / OPERATIONS, "elapsed_ns": elapsed,
               "workers": 1, "operations": OPERATIONS})
    })
}

pub fn timer_heavy() -> Value {
    const WORKERS: usize = 1;
    const WAVES: usize = 16;
    const SLOTS: usize = 8;
    const TIMERS_PER_SLOT: usize = 512;
    const WIDTH: usize = SLOTS * TIMERS_PER_SLOT;
    iouring::Runner::new(config(WORKERS)).start(|context| async move {
        let mut samples = Vec::with_capacity(WAVES * WIDTH);
        let started = Instant::now();
        for _ in 0..WAVES {
            let base = context.current();
            let wave = (0..WIDTH).map(|index| {
                let context = &context;
                let slot = index % SLOTS;
                let deadline = base + Duration::from_millis(2 + slot as u64);
                async move {
                    context.sleep_until(deadline).await;
                    nanos(
                        context
                            .current()
                            .duration_since(deadline)
                            .unwrap_or_default(),
                    )
                }
            });
            samples.extend(join_all(wave).await);
        }
        let elapsed = nanos(started.elapsed());
        let primary = p99(&mut samples);
        json!({
            "value": primary, "p99_ns": primary, "max_ns": samples.iter().max(),
            "workers": WORKERS, "operations": samples.len(), "waves": WAVES,
            "batch_width": WIDTH, "elapsed_ns": elapsed,
            "wall_ns_per_timer": black_box(elapsed / samples.len() as u64),
        })
    })
}
