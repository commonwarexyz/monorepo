use crate::{config, nanos, p99};
use commonware_runtime::{
    Clock as _, Error, Listener as _, ListenerOf, Network as _, Runner as _, Sink as _, SinkOf,
    Spawner as _, Stream as _, StreamOf, Supervisor as _, iouring,
};
use futures::{
    StreamExt as _,
    channel::oneshot,
    future::{join_all, try_join_all},
    stream::FuturesUnordered,
};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    future,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    thread::{self, ThreadId},
    time::{Duration, Instant},
};

const SETUP_CUTOFF: Duration = Duration::from_secs(5);
const PROBE_CUTOFF: Duration = Duration::from_secs(2);
const STORM_CUTOFF: Duration = Duration::from_secs(2);
const IDLE_IO_TIMEOUT: Duration = Duration::from_secs(30);
const STORM_TIMEOUT: Duration = Duration::from_millis(10);
const PROBES_PER_LANE: usize = 128;
const BYTE: &[u8] = &[0x5a];

type Context = iouring::Context;
type Listener = ListenerOf<Context>;
type Connection = (
    SinkOf<Context>,
    StreamOf<Context>,
    SinkOf<Context>,
    StreamOf<Context>,
);

async fn bind(context: &Context) -> Result<(Listener, SocketAddr), Error> {
    let listener = context.bind(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
    let address = listener.local_addr()?;
    Ok((listener, address))
}

// Both endpoints use the runtime, with one listener per setup lane.
async fn connection(
    context: &Context,
    listener: &mut Listener,
    address: SocketAddr,
) -> Result<Connection, Error> {
    let (accepted, dialed) = futures::try_join!(listener.accept(), context.dial(address))?;
    let (_, server_sink, server_stream) = accepted;
    let (client_sink, client_stream) = dialed;
    Ok((client_sink, client_stream, server_sink, server_stream))
}

pub(crate) async fn loopback(context: &Context) -> Result<Connection, Error> {
    let (mut listener, address) = bind(context).await?;
    connection(context, &mut listener, address).await
}

async fn probes(connection: Connection, completed: &AtomicUsize) -> Result<Vec<u64>, Error> {
    let (mut client_sink, mut client_stream, mut server_sink, mut server_stream) = connection;
    let mut samples = Vec::with_capacity(PROBES_PER_LANE);
    for _ in 0..PROBES_PER_LANE {
        let started = Instant::now();
        let client = async {
            client_sink.send(BYTE).await?;
            client_stream.recv(BYTE.len()).await
        };
        let server = async {
            let request = server_stream.recv(BYTE.len()).await?;
            server_sink.send(request).await
        };
        let (response, ()) = futures::try_join!(client, server)?;
        samples.push(nanos(started.elapsed()));
        assert_eq!(response.coalesce().as_ref(), BYTE);
        completed.fetch_add(1, Ordering::Relaxed);
    }
    Ok(samples)
}

#[derive(Default)]
struct Progress {
    idle_receives: AtomicUsize,
    requests: AtomicUsize,
}

async fn idle_lane(
    context: Context,
    width: usize,
    ready: oneshot::Sender<Result<HashMap<ThreadId, usize>, Error>>,
    go: oneshot::Receiver<()>,
    done: oneshot::Sender<Result<Vec<u64>, Error>>,
    progress: Arc<Progress>,
) {
    let mut idle_receives = FuturesUnordered::new();
    let setup = async {
        let (mut listener, address) = bind(&context).await?;
        let mut placements = HashMap::new();
        for _ in 0..width {
            let (client_sink, client_stream, server_sink, mut server_stream) =
                connection(&context, &mut listener, address).await?;
            idle_receives.push(async move {
                let result = server_stream.recv(BYTE.len()).await;
                // Hold both halves of the idle peer until the receive is dropped.
                drop((client_sink, client_stream, server_sink));
                result
            });
            assert!(futures::poll!(idle_receives.next()).is_pending());
            *placements.entry(thread::current().id()).or_default() += 1;
            progress.idle_receives.fetch_add(1, Ordering::Relaxed);
        }
        // Leave the receives pending while accepting and dialing a probe socket.
        let probe = connection(&context, &mut listener, address).await?;
        Ok::<_, Error>((probe, placements))
    }
    .await;
    let (probe, placements) = match setup {
        Ok(pair) => pair,
        Err(error) => {
            let _ = ready.send(Err(error));
            return;
        }
    };
    if ready.send(Ok(placements)).is_err() || go.await.is_err() {
        return;
    }
    let _ = done.send(probes(probe, &progress.requests).await);
    // A lane that finishes early must maintain its load until the runner stops.
    future::pending::<()>().await;
    drop(idle_receives);
}

pub fn idle(width: usize, workers: usize) -> Value {
    let config = config(workers)
        .with_read_buffer_size(0)
        .with_read_write_timeout(IDLE_IO_TIMEOUT);
    iouring::Runner::new(config).start(|context| async move {
        let progress = Arc::new(Progress::default());
        let mut ready = Vec::with_capacity(workers);
        let mut go = Vec::with_capacity(workers);
        let mut done = Vec::with_capacity(workers);
        let start = Instant::now();
        for _ in 0..workers {
            let (ready_tx, ready_rx) = oneshot::channel();
            let (go_tx, go_rx) = oneshot::channel();
            let (done_tx, done_rx) = oneshot::channel();
            let progress = Arc::clone(&progress);
            context.child("idle_lane").spawn(move |child| {
                idle_lane(child, width / workers, ready_tx, go_rx, done_tx, progress)
            });
            ready.push(ready_rx);
            go.push(go_tx);
            done.push(done_rx);
        }
        let setup = context
            .timeout(
                SETUP_CUTOFF,
                try_join_all(
                    ready
                        .into_iter()
                        .map(|rx| async { rx.await.expect("idle lane stopped before setup") }),
                ),
            )
            .await;
        let setup_ns = nanos(start.elapsed());
        let placements = match setup {
            Ok(Ok(placements)) => placements,
            Ok(Err(Error::Timeout)) | Err(Error::Timeout) => {
                return json!({
                    "value": nanos(SETUP_CUTOFF), "p99_ns": null,
                    "workers": workers, "idle_connections": width,
                    "stalled": true, "stalled_phase": "setup", "setup_ns": setup_ns,
                    "cutoff_ns": nanos(SETUP_CUTOFF),
                    "idle_receives_started": progress.idle_receives.load(Ordering::Relaxed),
                    "requests_completed": 0,
                });
            }
            error => panic!("idle connection setup: {error:?}"),
        };
        let mut by_thread = HashMap::<_, usize>::new();
        for placement in placements {
            for (id, count) in placement {
                *by_thread.entry(id).or_default() += count;
            }
        }
        let mut placements: Vec<_> = by_thread.into_values().collect();
        placements.resize(workers, 0);
        placements.sort_unstable();
        for tx in go {
            tx.send(()).expect("idle lane stopped after setup");
        }
        let probes = context
            .timeout(
                PROBE_CUTOFF,
                try_join_all(
                    done.into_iter()
                        .map(|rx| async { rx.await.expect("idle lane stopped during probes") }),
                ),
            )
            .await;
        let (primary, p99, stalled) = match probes {
            Ok(Ok(samples)) => {
                let mut samples: Vec<_> = samples.into_iter().flatten().collect();
                let percentile = p99(&mut samples);
                (percentile, Some(percentile), false)
            }
            Ok(Err(Error::Timeout)) | Err(Error::Timeout) => (nanos(PROBE_CUTOFF), None, true),
            error => panic!("idle connection probes: {error:?}"),
        };
        json!({
            "value": primary, "p99_ns": p99, "workers": workers, "idle_connections": width,
            "stalled": stalled, "stalled_phase": stalled.then_some("request_response"),
            "cutoff_ns": nanos(PROBE_CUTOFF), "setup_ns": setup_ns,
            "idle_receives_started": progress.idle_receives.load(Ordering::Relaxed),
            "idle_receives_by_poll_worker": placements,
            "requests_completed": progress.requests.load(Ordering::Relaxed),
        })
    })
}

async fn storm_setup(context: Context, width: usize) -> Result<Vec<Connection>, Error> {
    let (mut listener, address) = bind(&context).await?;
    let mut connections = Vec::with_capacity(width);
    for _ in 0..width {
        connections.push(connection(&context, &mut listener, address).await?);
    }
    Ok(connections)
}

async fn storm_lane(connections: Vec<Connection>) -> Vec<(Instant, u64)> {
    join_all(connections.into_iter().map(|connection| async move {
        let (client_sink, client_stream, server_sink, mut server_stream) = connection;
        let started = Instant::now();
        let result = server_stream.recv(BYTE.len()).await;
        let late = nanos(started.elapsed().saturating_sub(STORM_TIMEOUT));
        assert!(
            matches!(result, Err(Error::Timeout)),
            "idle receive must time out"
        );
        drop((client_sink, client_stream, server_sink));
        (started, late)
    }))
    .await
}

pub fn storm() -> Value {
    const WORKERS: usize = 4;
    const WIDTH: usize = 4096;
    let config = config(WORKERS)
        .with_read_buffer_size(0)
        .with_read_write_timeout(STORM_TIMEOUT);
    iouring::Runner::new(config).start(|context| async move {
        let setup = (0..WORKERS).map(|_| {
            let handle = context
                .child("storm_setup")
                .spawn(|child| storm_setup(child, WIDTH / WORKERS));
            async { handle.await.expect("storm setup task failed") }
        });
        let stalled = |phase, cutoff| {
            json!({
                "value": nanos(cutoff), "p99_ns": null, "workers": WORKERS, "receives": WIDTH,
                "deadline_ns": nanos(STORM_TIMEOUT), "stalled": true, "stalled_phase": phase,
                "cutoff_ns": nanos(cutoff),
            })
        };
        let connections = match context.timeout(SETUP_CUTOFF, try_join_all(setup)).await {
            Ok(Ok(connections)) => connections,
            Ok(Err(Error::Timeout)) | Err(Error::Timeout) => return stalled("setup", SETUP_CUTOFF),
            error => panic!(
                "timeout-storm connection setup: {}",
                match error {
                    Ok(Err(error)) | Err(error) => error,
                    Ok(Ok(_)) => unreachable!(),
                }
            ),
        };
        let mut go = Vec::with_capacity(WORKERS);
        let mut handles = Vec::with_capacity(WORKERS);
        for lane in connections {
            let (tx, rx) = oneshot::channel();
            go.push(tx);
            handles.push(context.child("storm_lane").spawn(move |_| async move {
                rx.await.expect("storm launch canceled");
                storm_lane(lane).await
            }));
        }
        for tx in go {
            tx.send(()).expect("storm lane stopped before launch");
        }
        let samples = match context.timeout(STORM_CUTOFF, join_all(handles)).await {
            Ok(samples) => samples,
            Err(Error::Timeout) => return stalled("receive", STORM_CUTOFF),
            Err(error) => panic!("timeout-storm receive: {error}"),
        };
        let samples: Vec<_> = samples
            .into_iter()
            .flat_map(|lane| lane.expect("storm lane failed"))
            .collect();
        assert_eq!(samples.len(), WIDTH);
        let min_start = samples.iter().map(|&(time, _)| time).min().unwrap();
        let max_start = samples.iter().map(|&(time, _)| time).max().unwrap();
        let mut delays: Vec<_> = samples.into_iter().map(|(_, delay)| delay).collect();
        let p99 = p99(&mut delays);
        json!({
            "value": p99, "p99_ns": p99, "max_ns": delays.iter().max(), "workers": WORKERS,
            "receives": WIDTH, "deadline_ns": nanos(STORM_TIMEOUT),
            "first_poll_spread_ns": nanos(max_start.duration_since(min_start)), "stalled": false,
        })
    })
}
