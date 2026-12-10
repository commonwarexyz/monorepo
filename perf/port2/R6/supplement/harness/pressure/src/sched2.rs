use crate::{config, nanos};
use commonware_runtime::{
    Clock as _, Handle, Runner as _, Sink as _, Spawner as _, Stream as _, Supervisor as _,
    iouring, reschedule,
};
use futures::{
    StreamExt as _,
    channel::{mpsc, oneshot},
    future::join_all,
    stream::FuturesUnordered,
};
use serde_json::{Value, json};
use std::{
    cell::Cell,
    collections::BTreeMap,
    future::poll_fn,
    hash::{DefaultHasher, Hasher as _},
    hint::{black_box, spin_loop},
    mem::MaybeUninit,
    sync::{
        Arc, Barrier,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc as sync_channel,
    },
    task::Poll,
    thread,
    time::{Duration, Instant},
};

type Context = iouring::Context;
const WARM: Duration = Duration::from_millis(150);
const TIMED: Duration = Duration::from_millis(1500);
const BURST: usize = 17;
const SPAWN_ROUNDS: usize = 20_000;
const SPAWNMANY_ROUNDS: usize = 40_000;
const TIMER_SLEEPS: usize = 300;
const POLL_LENGTHS: [u64; 5] = [5, 50, 200, 1000, 3000];

pub fn list() -> Vec<String> {
    let mut cases: Vec<_> = [
        "spawn",
        "skewed",
        "skewed-22",
        "foreign17",
        "foreign17-p10",
        "foreign17-p30",
        "foreign1",
        "foreign17-1pw",
        "spawnmany",
        "timerlat-p10",
        "timerlat-p10-s750",
        "timerlat-p10-s1250",
        "timerlat-p30",
        "timerlat",
        "echo-under-saturation",
        "offload-burst",
        "ping4",
        "ping4-trace",
        "ping4-v2",
        "broadcast-n-16",
        "broadcast-n-64",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    for name in ["sparse-lone", "sparse-wake"] {
        for us in POLL_LENGTHS {
            cases.push(format!("{name}-{us}"));
            cases.push(format!("{name}-{us}-busy"));
        }
    }
    for rate in [2, 20] {
        for job in [1, 10] {
            cases.push(format!("codec-stream-{rate}k-{job}"));
        }
    }
    cases
}

pub fn run(case: &str, workers: usize) -> Option<Value> {
    let runner = || iouring::Runner::new(config(workers));
    let result = match case {
        "spawn" | "spawn17" | "skewed" | "skewed-22" => {
            let spin = match case {
                "skewed" => 108,
                "skewed-22" => 22,
                _ => 0,
            };
            runner().start(|root| spawn_fanout(root, spin))
        }
        "spawnmany" => runner().start(|root| spawnmany(root, workers)),
        "timerlat" | "timerlat-p10" | "timerlat-p30" | "timerlat-p100" => {
            let us = match case {
                "timerlat-p10" => 10,
                "timerlat-p30" => 30,
                _ => 100,
            };
            runner().start(|root| timerlat(root, workers * 2, us, Duration::from_millis(1)))
        }
        "timerlat-p10-s750" => {
            runner().start(|root| timerlat(root, workers * 2, 10, Duration::from_micros(750)))
        }
        "timerlat-p10-s1250" => {
            runner().start(|root| timerlat(root, workers * 2, 10, Duration::from_micros(1250)))
        }
        "echo-under-saturation" => runner().start(|root| saturated_echo(root, workers * 2)),
        "foreign17" | "foreign17-p10" | "foreign17-p30" | "foreign1" | "foreign17-1pw" => {
            let width = if case == "foreign1" { 1 } else { BURST };
            let spins = if case == "foreign17-1pw" { workers } else { 16 };
            let us = match case {
                "foreign17-p10" => 10,
                "foreign17-p30" => 30,
                _ => 100,
            };
            runner().start(|root| foreign(root, width, spins, us, case == "foreign17-1pw"))
        }
        "offload-burst" => runner().start(|root| stream_case(root, workers, 1000, Job::Hash)),
        "ping4" => runner().start(ping::<false>),
        "ping4-trace" => runner().start(ping::<true>),
        "ping4-v2" if workers >= 4 => runner().start(ping_v2),
        "broadcast-n" | "broadcast-n-16" => runner().start(|root| broadcast(root, 16)),
        "broadcast-n-64" => runner().start(|root| broadcast(root, 64)),
        "codec-stream" | "codec-stream-2k-1" => {
            runner().start(|root| stream_case(root, 0, 2000, Job::Spin(1)))
        }
        "codec-stream-2k-10" => runner().start(|root| stream_case(root, 0, 2000, Job::Spin(10))),
        "codec-stream-20k-1" => runner().start(|root| stream_case(root, 0, 20_000, Job::Spin(1))),
        "codec-stream-20k-10" => runner().start(|root| stream_case(root, 0, 20_000, Job::Spin(10))),
        _ => {
            let (wake, params) = if let Some(params) = case.strip_prefix("sparse-lone") {
                (false, params)
            } else {
                (true, case.strip_prefix("sparse-wake")?)
            };
            let params = params.strip_prefix('-').unwrap_or(params);
            let (length, busy) = params
                .strip_suffix("-busy")
                .map_or((params, false), |n| (n, true));
            let us = if length.is_empty() {
                50
            } else {
                length.parse().ok()?
            };
            if !POLL_LENGTHS.contains(&us) {
                return None;
            }
            runner().start(|root| sparse(root, us, wake, if busy { workers - 1 } else { 0 }))
        }
    };
    let mut result = result;
    result["workers"] = workers.into();
    if case == "offload-burst"
        || case == "echo-under-saturation"
        || case.starts_with("timerlat")
        || case.starts_with("sparse-")
        || case.starts_with("broadcast-")
        || case.starts_with("codec-stream")
    {
        result["wall_ns_per_op"] = result["value"].clone();
        result["value"] = result["latency_p99_ns"].clone();
        result["primary_stat"] = "latency_p99_ns".into();
    }
    Some(result)
}

struct Usage {
    cpu_ns: i64,
    voluntary: i64,
    involuntary: i64,
}

impl Usage {
    fn read() -> Self {
        let mut usage = MaybeUninit::uninit();
        // SAFETY: The kernel initializes rusage on success and the pointer is writable.
        let usage = unsafe {
            assert_eq!(libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()), 0);
            usage.assume_init()
        };
        let to_ns = |t: libc::timeval| t.tv_sec * 1_000_000_000 + t.tv_usec * 1000;
        Self {
            cpu_ns: to_ns(usage.ru_utime) + to_ns(usage.ru_stime),
            voluntary: usage.ru_nvcsw,
            involuntary: usage.ru_nivcsw,
        }
    }
}

struct Measurement(Usage, Instant);

impl Measurement {
    fn start() -> Self {
        Self(Usage::read(), Instant::now())
    }

    fn finish(self, count: usize) -> Value {
        assert!(count > 0);
        let elapsed = nanos(self.1.elapsed());
        let end = Usage::read();
        let count_float = count as f64;
        json!({"value": elapsed as f64 / count_float, "elapsed_ns": elapsed, "operations": count,
            "ops_per_sec": count_float * 1_000_000_000. / elapsed as f64,
            "cpu_ns_per_op": (end.cpu_ns - self.0.cpu_ns) as f64 / count_float,
            "voluntary_ctx_switches_per_op": (end.voluntary - self.0.voluntary) as f64 / count_float,
            "involuntary_ctx_switches_per_op": (end.involuntary - self.0.involuntary) as f64 / count_float })
    }
}

fn quantile(sorted: &[u64], rank: usize) -> u64 {
    sorted[(rank * sorted.len()).div_ceil(1000) - 1]
}

fn latency(result: &mut Value, mut samples: Vec<u64>, p999: bool) {
    samples.sort_unstable();
    result["latency_samples"] = samples.len().into();
    result["latency_p50_ns"] = quantile(&samples, 500).into();
    result["latency_p99_ns"] = quantile(&samples, 990).into();
    result["latency_max_ns"] = samples[samples.len() - 1].into();
    if p999 {
        result["latency_p999_ns"] = quantile(&samples, 999).into();
    }
}

fn spin(us: u64) {
    let until = Instant::now() + Duration::from_micros(us);
    while Instant::now() < until {
        spin_loop();
    }
}

struct Load {
    stop: Arc<AtomicBool>,
    tasks: Vec<Handle<()>>,
}

impl Load {
    async fn start<const LEADER: bool>(root: &Context, count: usize, us: u64) -> Self {
        let mut tasks = Vec::with_capacity(count);
        let mut ready = Vec::with_capacity(count);
        let stop = Arc::new(AtomicBool::new(false));
        for _ in 0..count {
            let stop = stop.clone();
            let (tx, rx) = oneshot::channel();
            tasks.push(root.child("background").spawn(move |context| async move {
                tx.send(()).expect("background start canceled");
                while !stop.load(Ordering::Relaxed) {
                    spin(us);
                    reschedule().await;
                    if LEADER {
                        if stop.load(Ordering::Relaxed) {
                            break;
                        }
                        spin(us);
                        context.sleep(Duration::from_millis(6)).await;
                    }
                }
            }));
            ready.push(rx);
        }
        for result in join_all(ready).await {
            result.expect("background task failed to start");
        }
        Self { stop, tasks }
    }

    async fn spinners(root: &Context, count: usize, us: u64) -> Self {
        Self::start::<false>(root, count, us).await
    }

    async fn stop(self) {
        self.stop.store(true, Ordering::Relaxed);
        for result in join_all(self.tasks).await {
            result.expect("background task failed");
        }
    }
}

// Use Mythos's one poll per self-wake shape and pool-wide poll counter.
fn replica_load(root: &Context, count: usize, us: u64, spread: bool) -> (Load, Arc<AtomicU64>) {
    let barrier = spread.then(|| Arc::new(Barrier::new(count)));
    let stop = Arc::new(AtomicBool::new(false));
    let spins = Arc::new(AtomicU64::new(0));
    let tasks = (0..count)
        .map(|_| {
            let (stop, spins, barrier) = (stop.clone(), spins.clone(), barrier.clone());
            root.child("spinner").spawn(move |_| async move {
                if let Some(barrier) = barrier {
                    barrier.wait();
                }
                poll_fn(|cx| {
                    if stop.load(Ordering::Relaxed) {
                        return Poll::Ready(());
                    }
                    spin(us);
                    spins.fetch_add(1, Ordering::Relaxed);
                    cx.waker().wake_by_ref();
                    Poll::Pending
                })
                .await;
            })
        })
        .collect();
    (Load { stop, tasks }, spins)
}

fn worker_tag() -> u64 {
    static NEXT_TAG: AtomicU64 = AtomicU64::new(1);
    thread_local! { static TAG: Cell<u64> = const { Cell::new(0) }; }
    TAG.with(|tag| {
        if tag.get() == 0 {
            tag.set(NEXT_TAG.fetch_add(1, Ordering::Relaxed));
        }
        tag.get()
    })
}

#[derive(Default)]
struct SpawnCounts {
    first: AtomicU64,
    rest: AtomicU64,
    first_moved: AtomicU64,
    rest_moved: AtomicU64,
    first_latency_sum: AtomicU64,
}

async fn spawn_rounds(
    parent: &Context,
    rounds: usize,
    counts: &Arc<SpawnCounts>,
    samples: &mut Vec<u64>,
) {
    for _ in 0..rounds {
        let mut handles = Vec::with_capacity(BURST);
        for index in 0..BURST {
            let counts = counts.clone();
            let from = worker_tag();
            let started = Instant::now();
            handles.push(parent.child("c").spawn(move |_| async move {
                let elapsed = nanos(started.elapsed());
                let moved = u64::from(worker_tag() != from);
                if index == 0 {
                    counts.first.fetch_add(1, Ordering::Relaxed);
                    counts.first_moved.fetch_add(moved, Ordering::Relaxed);
                    counts
                        .first_latency_sum
                        .fetch_add(elapsed, Ordering::Relaxed);
                } else {
                    counts.rest.fetch_add(1, Ordering::Relaxed);
                    counts.rest_moved.fetch_add(moved, Ordering::Relaxed);
                }
                elapsed
            }));
        }
        for result in join_all(handles).await {
            samples.push(result.expect("short task failed"));
        }
    }
}

async fn spawn_fanout(root: Context, us: u64) -> Value {
    let (load, _) = replica_load(&root, usize::from(us != 0), us, false);
    let result = root
        .child("driver")
        .spawn(move |parent| async move {
            let mut samples = Vec::with_capacity(SPAWN_ROUNDS * BURST);
            let warm_counts = Arc::new(SpawnCounts::default());
            let end = Instant::now() + WARM;
            while Instant::now() < end {
                spawn_rounds(&parent, 1000, &warm_counts, &mut samples).await;
            }
            samples.clear();
            let counts = Arc::new(SpawnCounts::default());
            let started = Measurement::start();
            while started.1.elapsed() < TIMED {
                spawn_rounds(&parent, SPAWN_ROUNDS, &counts, &mut samples).await;
            }
            let mut result = started.finish(samples.len());
            let read = |counter: &AtomicU64| counter.load(Ordering::Relaxed) as f64;
            result["tasks_per_sec"] = result["ops_per_sec"].clone();
            result["rounds"] = (samples.len() / BURST).into();
            result["rounds_per_block"] = SPAWN_ROUNDS.into();
            result["burst_width"] = BURST.into();
            result["spin_us"] = us.into();
            result["first_child_mean_ns"] =
                (read(&counts.first_latency_sum) / read(&counts.first)).into();
            result["first_moved_pct"] =
                (100. * read(&counts.first_moved) / read(&counts.first)).into();
            result["rest_moved_pct"] =
                (100. * read(&counts.rest_moved) / read(&counts.rest)).into();
            latency(&mut result, samples, false);
            result
        })
        .await
        .expect("spawn driver stopped");
    load.stop().await;
    result
}

fn foreign_bursts(
    submitter: &Context,
    spins: &Arc<AtomicU64>,
    bursts: usize,
    width: usize,
    samples: &mut Vec<u64>,
    waits: &mut Vec<u64>,
) {
    for _ in 0..bursts {
        let (tx, rx) = sync_channel::channel();
        for _ in 0..width {
            let (tx, spins) = (tx.clone(), spins.clone());
            let at = Instant::now();
            let before = spins.load(Ordering::Relaxed);
            // Recipients report at first poll. Dropping a runtime handle detaches the task.
            drop(submitter.child("r").spawn(move |_| async move {
                let waited = spins.load(Ordering::Relaxed) - before;
                tx.send((nanos(at.elapsed()), waited))
                    .expect("producer stopped");
            }));
        }
        drop(tx);
        for (elapsed, waited) in rx {
            samples.push(elapsed);
            waits.push(waited);
        }
    }
}

async fn foreign(root: Context, width: usize, spinners: usize, us: u64, spread: bool) -> Value {
    let (ready, context) = sync_channel::channel::<Context>();
    let (done, completion) = sync_channel::channel();
    let bursts_per_block = match (width, us) {
        (1, _) => 600,
        (_, 100) => 150,
        _ => 400,
    };
    let (load, spins) = replica_load(&root, spinners, us, spread);
    let producer = thread::spawn(move || {
        let submitter = context.recv().expect("foreign context missing");
        let mut samples = Vec::new();
        let mut waits = Vec::new();
        let warm_deadline = Instant::now() + WARM;
        while Instant::now() < warm_deadline {
            foreign_bursts(&submitter, &spins, 8, width, &mut samples, &mut waits);
        }
        samples.clear();
        waits.clear();
        let before = spins.load(Ordering::Relaxed);
        let start = Measurement::start();
        while start.1.elapsed() < TIMED {
            foreign_bursts(
                &submitter,
                &spins,
                bursts_per_block,
                width,
                &mut samples,
                &mut waits,
            );
        }
        let mut result = start.finish(samples.len());
        let completed_spins = spins.load(Ordering::Relaxed) - before;
        let bursts = samples.len() / width;
        result["bursts_per_sec"] = (result["ops_per_sec"].as_f64().unwrap() / width as f64).into();
        result["tasks_per_sec"] = result["ops_per_sec"].clone();
        result["bursts"] = bursts.into();
        result["bursts_per_block"] = bursts_per_block.into();
        result["burst_width"] = width.into();
        result["spinners"] = spinners.into();
        if spread {
            result["spinner_start_workers"] = spinners.into();
        }
        result["spin_us"] = us.into();
        waits.sort_unstable();
        result["pool_spins_waited_p50"] = quantile(&waits, 500).into();
        result["pool_spins_waited_p99"] = quantile(&waits, 990).into();
        result["pool_spins_waited_mean"] =
            (waits.iter().sum::<u64>() as f64 / waits.len() as f64).into();
        result["spins_per_burst"] = (completed_spins as f64 / bursts as f64).into();
        latency(&mut result, samples, false);
        done.send(result).expect("foreign benchmark canceled");
    });
    ready
        .send(root.child("foreign"))
        .expect("foreign producer failed to start");
    let result = loop {
        match completion.try_recv() {
            Ok(result) => break result,
            Err(sync_channel::TryRecvError::Empty) => root.sleep(Duration::from_millis(1)).await,
            Err(sync_channel::TryRecvError::Disconnected) => panic!("foreign producer failed"),
        }
    };
    producer.join().expect("foreign producer panicked");
    load.stop().await;
    result
}

async fn one_child_per_driver(
    root: &Context,
    drivers: usize,
    rounds: usize,
    moved: &Arc<AtomicU64>,
) {
    let handles: Vec<_> = (0..drivers)
        .map(|_| {
            let moved = moved.clone();
            root.child("driver").spawn(move |context| async move {
                for _ in 0..rounds {
                    let from = worker_tag();
                    let moved = moved.clone();
                    context
                        .child("c")
                        .spawn(move |_| async move {
                            moved.fetch_add(u64::from(worker_tag() != from), Ordering::Relaxed);
                        })
                        .await
                        .expect("child failed");
                }
            })
        })
        .collect();
    for result in join_all(handles).await {
        result.expect("spawnmany driver failed");
    }
}

async fn spawnmany(root: Context, workers: usize) -> Value {
    let moved = Arc::new(AtomicU64::new(0));
    let end = Instant::now() + WARM;
    while Instant::now() < end {
        one_child_per_driver(&root, workers, 1000, &moved).await;
    }
    moved.store(0, Ordering::Relaxed);
    let start = Measurement::start();
    let mut rounds = 0;
    while start.1.elapsed() < TIMED {
        one_child_per_driver(&root, workers, SPAWNMANY_ROUNDS, &moved).await;
        rounds += SPAWNMANY_ROUNDS;
    }
    let operations = workers * rounds;
    let mut result = start.finish(operations);
    result["drivers"] = workers.into();
    result["rounds"] = rounds.into();
    result["rounds_per_block"] = SPAWNMANY_ROUNDS.into();
    result["moved_pct"] = (100. * moved.load(Ordering::Relaxed) as f64 / operations as f64).into();
    result["tasks_per_sec"] = result["ops_per_sec"].clone();
    result
}

async fn timerlat(root: Context, spinners: usize, us: u64, want: Duration) -> Value {
    let (load, _) = replica_load(&root, spinners, us, false);
    let sleeper = root.child("sleeper").spawn(move |context| async move {
        let warm_deadline = Instant::now() + WARM;
        while Instant::now() < warm_deadline {
            context.sleep(want).await;
        }
        let mut samples = Vec::with_capacity(TIMER_SLEEPS * 6);
        let start = Measurement::start();
        while start.1.elapsed() < TIMED {
            for _ in 0..TIMER_SLEEPS {
                let at = Instant::now();
                context.sleep(want).await;
                samples.push(nanos(at.elapsed().saturating_sub(want)));
            }
        }
        let mut result = start.finish(samples.len());
        result["requested_sleep_ns"] = nanos(want).into();
        result["sleeps_per_block"] = TIMER_SLEEPS.into();
        result["spinners"] = spinners.into();
        result["spin_us"] = us.into();
        latency(&mut result, samples, false);
        result
    });
    let result = sleeper.await.expect("timer latency task failed");
    load.stop().await;
    result
}

async fn saturated_echo(root: Context, spinners: usize) -> Value {
    const PAYLOAD: &[u8] = &[0x5a; 64];
    const STOP: &[u8] = &[0; PAYLOAD.len()];
    let (mut sink, mut recv, mut reply, mut requests) = crate::network::loopback(&root)
        .await
        .expect("could not set up saturated echo connection");
    let server = root.child("echo_server").spawn(move |_| async move {
        loop {
            let request = requests
                .recv(PAYLOAD.len())
                .await
                .expect("echo request failed")
                .coalesce();
            if request.as_ref() == STOP {
                break;
            }
            reply
                .send(request)
                .await
                .expect("echo server response failed");
        }
    });
    let (load, _) = replica_load(&root, spinners, 100, false);
    let client = root.child("echo_client").spawn(move |_| async move {
        let mut samples = Vec::new();
        let warm_deadline = Instant::now() + WARM;
        let mut start: Option<Measurement> = None;
        loop {
            let at = Instant::now();
            sink.send(PAYLOAD).await.expect("echo client send failed");
            let response = recv
                .recv(PAYLOAD.len())
                .await
                .expect("echo response failed");
            let elapsed = at.elapsed();
            assert_eq!(response.coalesce().as_ref(), PAYLOAD);
            if let Some(started) = &start {
                samples.push(nanos(elapsed));
                if started.1.elapsed() >= TIMED {
                    break;
                }
            } else if Instant::now() >= warm_deadline {
                start = Some(Measurement::start());
            }
        }
        let mut result = start.unwrap().finish(samples.len());
        sink.send(STOP).await.expect("echo shutdown signal failed");
        result["payload_bytes"] = PAYLOAD.len().into();
        result["spinners"] = spinners.into();
        result["spin_us"] = 100.into();
        latency(&mut result, samples, false);
        result
    });
    let result = client.await.expect("echo client task failed");
    server.await.expect("echo server task failed");
    load.stop().await;
    result
}

#[derive(Default)]
struct PingPlacement {
    count: usize,
    locations: BTreeMap<(u64, i32), usize>,
}

impl PingPlacement {
    fn record(&mut self) {
        self.record_when(|| true);
    }

    fn record_when(&mut self, measured: impl FnOnce() -> bool) {
        self.count += 1;
        if self.count.is_multiple_of(2048) && measured() {
            // SAFETY: sched_getcpu takes no parameters and only reads the running CPU.
            let cpu = unsafe { libc::sched_getcpu() };
            *self.locations.entry((worker_tag(), cpu)).or_default() += 1;
        }
    }

    fn json(&self) -> Value {
        json!(
            self.locations
                .iter()
                .map(|(&(worker, cpu), &samples)| {
                    json!({"worker": worker, "cpu": cpu, "samples": samples})
                })
                .collect::<Vec<_>>()
        )
    }
}

async fn ping<const TRACE: bool>(root: Context) -> Value {
    const PAIRS: usize = 4;
    let mut gates = Vec::new();
    let mut ready = Vec::new();
    let mut clients = Vec::new();
    let mut responders = Vec::new();
    let measuring = TRACE.then(|| Arc::new(AtomicBool::new(false)));
    for _ in 0..PAIRS {
        let (send, mut request) = mpsc::unbounded::<()>();
        let (reply, mut recv) = mpsc::unbounded::<()>();
        let (armed_tx, armed_rx) = oneshot::channel();
        let (go_tx, go_rx) = oneshot::channel::<Instant>();
        gates.push(go_tx);
        ready.push(armed_rx);
        let measuring = measuring.clone();
        responders.push(root.child("pong").spawn(move |_| async move {
            let mut placement = PingPlacement::default();
            while request.next().await.is_some() {
                if let Some(measuring) = &measuring {
                    placement.record_when(|| measuring.load(Ordering::Acquire));
                }
                reply.unbounded_send(()).expect("ping receiver stopped");
            }
            placement
        }));
        clients.push(root.child("ping").spawn(move |_| async move {
            let warm = Instant::now() + WARM;
            loop {
                send.unbounded_send(()).expect("pong stopped");
                recv.next().await.expect("pong did not reply");
                if Instant::now() >= warm {
                    break;
                }
            }
            armed_tx.send(()).expect("ping warmup canceled");
            let end = go_rx.await.expect("ping start canceled");
            let mut ops = 0;
            let mut total = 0;
            let mut placement = PingPlacement::default();
            let mut round_started = Instant::now();
            loop {
                send.unbounded_send(()).expect("pong stopped");
                recv.next().await.expect("pong did not reply");
                ops += 1;
                if TRACE {
                    placement.record();
                }
                let replied = Instant::now();
                total += nanos(replied.duration_since(round_started));
                if replied >= end {
                    break;
                }
                round_started = replied;
            }
            (ops, total, placement)
        }));
    }
    for entry in join_all(ready).await {
        entry.expect("ping warmup failed");
    }
    let start = Measurement::start();
    if let Some(measuring) = measuring {
        measuring.store(true, Ordering::Release);
    }
    let end = start.1 + TIMED;
    for gate in gates {
        gate.send(end).expect("ping lane stopped");
    }
    let clients = join_all(clients)
        .await
        .into_iter()
        .map(|r| r.expect("ping lane failed"))
        .collect::<Vec<_>>();
    let ops: usize = clients.iter().map(|(n, _, _)| *n).sum();
    let total: u64 = clients.iter().map(|(_, ns, _)| *ns).sum();
    let mut result = start.finish(ops);
    result["pairs"] = PAIRS.into();
    result["ns_per_round_trip"] = (total as f64 / ops as f64).into();
    let responders = join_all(responders).await;
    if TRACE {
        result["lanes"] = json!(
            clients
                .into_iter()
                .zip(responders)
                .map(|((ops, ns, client), pong)| {
                    json!({"operations": ops, "mean_rtt_ns": ns as f64 / ops as f64,
                "client": client.json(), "responder": pong.expect("pong task failed").json()})
                })
                .collect::<Vec<_>>()
        );
    } else {
        for task in responders {
            task.expect("pong task failed");
        }
    }
    result
}

async fn ping_v2(root: Context) -> Value {
    const PAIRS: usize = 4;
    let seeds = Arc::new(AtomicU64::new(0));
    let start_at = Instant::now() + WARM + Duration::from_millis(100);
    let end_at = start_at + TIMED;
    let lanes = (0..PAIRS)
        .map(|_| {
            let seeds = seeds.clone();
            root.child("pair").spawn(move |context| async move {
                let seed = worker_tag();
                seeds.fetch_add(1, Ordering::AcqRel);
                // The first polls meet on distinct workers before a lane starts its responder.
                while seeds.load(Ordering::Acquire) != PAIRS as u64 {
                    assert!(
                        Instant::now() < start_at,
                        "ping lane did not start on a distinct worker"
                    );
                    spin_loop();
                }
                let (send, mut request) = mpsc::unbounded::<()>();
                let (reply, mut recv) = mpsc::unbounded::<()>();
                let responder = context.child("pong").spawn(move |_| async move {
                    let mut placement = PingPlacement::default();
                    while request.next().await.is_some() {
                        placement.record_when(|| Instant::now() >= start_at);
                        reply.unbounded_send(()).expect("ping receiver stopped");
                    }
                    placement
                });
                let mut client = PingPlacement::default();
                let mut total = 0;
                let mut sent = Instant::now();
                loop {
                    send.unbounded_send(()).expect("pong stopped");
                    recv.next().await.expect("pong did not reply");
                    let replied = Instant::now();
                    if sent >= start_at {
                        client.record();
                        total += nanos(replied.duration_since(sent));
                    }
                    if replied >= end_at {
                        break;
                    }
                    sent = replied;
                }
                drop(send);
                let responder = responder.await.expect("pong task failed");
                (client.count, total, seed, client, responder)
            })
        })
        .collect::<Vec<_>>();
    pace(&root, start_at).await;
    let late_start = nanos(Instant::now().saturating_duration_since(start_at));
    let start = Measurement(Usage::read(), start_at);
    let lanes = join_all(lanes).await;
    let mut ops = 0;
    let mut total = 0;
    let lanes = lanes
        .into_iter()
        .map(|lane| {
            let (count, ns, seed, client, responder) = lane.expect("ping lane failed");
            ops += count;
            total += ns;
            json!({"operations": count, "mean_rtt_ns": ns as f64 / count as f64,
            "seed": seed, "client": client.json(), "responder": responder.json()})
        })
        .collect::<Vec<_>>();
    let mut result = start.finish(ops);
    result["pairs"] = PAIRS.into();
    result["lanes"] = lanes.into();
    result["late_usage_start_ns"] = late_start.into();
    result["ns_per_round_trip"] = (total as f64 / ops as f64).into();
    result
}

async fn pace(context: &Context, deadline: Instant) {
    let delay = deadline.saturating_duration_since(Instant::now());
    if !delay.is_zero() {
        context.sleep(delay).await;
    }
}

enum SparseReply {
    Spawn(Handle<Instant>),
    Wake(oneshot::Receiver<(Instant, bool)>),
}

async fn sparse(root: Context, us: u64, wake: bool, spinners: usize) -> Value {
    let load = Load::spinners(&root, spinners, 100).await;
    let period = Duration::from_micros(2000.max(4 * us));
    let voter = root.child("voter").spawn(move |voter| async move {
        let (send, mut messages) = mpsc::unbounded::<oneshot::Sender<(Instant, bool)>>();
        let (ready, armed) = oneshot::channel();
        let recipient = wake.then(|| {
            voter.child("recipient").spawn(move |_| async move {
                assert!(futures::poll!(&mut messages.next()).is_pending());
                ready.send(()).expect("voter stopped before arm");
                loop {
                    let mut registered = false;
                    let received = poll_fn(|cx| {
                        let next = messages.poll_next_unpin(cx);
                        registered |= next.is_pending();
                        next
                    })
                    .await;
                    let polled = Instant::now();
                    let Some(reply) = received else {
                        break;
                    };
                    reply
                        .send((polled, registered))
                        .expect("voter stopped before reply");
                }
            })
        });
        if wake {
            armed.await.expect("wake recipient did not arm");
        }
        let mut result = Value::Null;
        for duration in [WARM, TIMED] {
            let count = (duration.as_micros() / period.as_micros()) as usize;
            let mut rounds = Vec::with_capacity(count);
            let mut samples = Vec::with_capacity(count);
            let mut overruns = 0;
            let start = Measurement::start();
            let mut next = start.1 + period;
            for _ in 0..count {
                if Instant::now() >= next {
                    overruns += 1;
                    reschedule().await;
                } else {
                    pace(&voter, next).await;
                }
                let (started, reply) = if wake {
                    let (reply, receive) = oneshot::channel();
                    let started = Instant::now();
                    send.unbounded_send(reply).expect("wake recipient stopped");
                    (started, SparseReply::Wake(receive))
                } else {
                    let child = voter.child("verify");
                    let started = Instant::now();
                    let work = child.spawn(|_| async { Instant::now() });
                    (started, SparseReply::Spawn(work))
                };
                spin(us);
                rounds.push((started, Instant::now(), reply));
                // Releases are open loop. Joins and acknowledgments cannot delay the next tick.
                next += period;
            }
            let mut before = 0;
            let mut pending = 0;
            for (started, parent_done, reply) in rounds {
                let polled = match reply {
                    SparseReply::Spawn(work) => work.await.expect("verify task failed"),
                    SparseReply::Wake(receive) => {
                        let (polled, registered) =
                            receive.await.expect("wake recipient dropped reply");
                        pending += usize::from(registered);
                        polled
                    }
                };
                before += usize::from(polled < parent_done);
                samples.push(nanos(polled.duration_since(started)));
            }
            result = start.finish(count);
            result["before_parent_return"] = before.into();
            result["missed_pace_slots"] = overruns.into();
            if wake {
                result["recipient_was_pending"] = pending.into();
            }
            latency(&mut result, samples, false);
        }
        drop(send);
        if let Some(recipient) = recipient {
            recipient.await.expect("wake recipient failed");
        }
        result
    });
    let mut result = voter.await.expect("voter task failed");
    load.stop().await;
    result["spin_us"] = us.into();
    result["period_us"] = (period.as_micros() as u64).into();
    result["spinners"] = spinners.into();
    result
}

async fn broadcast(root: Context, actors: usize) -> Value {
    let mut routes = Vec::with_capacity(actors);
    let mut recipients = Vec::with_capacity(actors);
    for index in 0..actors {
        let (send, mut receive) = mpsc::unbounded::<oneshot::Sender<()>>();
        routes.push(send);
        recipients.push(root.child("recipient").spawn(move |_| async move {
            while let Some(reply) = receive.next().await {
                spin(2 + index as u64 % 4);
                reply.send(()).expect("broadcast reply dropped");
            }
        }));
    }
    let broadcaster = root.child("broadcaster").spawn(move |context| async move {
        let period = Duration::from_millis(2);
        let mut result = Value::Null;
        for duration in [WARM, TIMED] {
            let rounds = (duration.as_micros() / period.as_micros()) as usize;
            let mut samples = Vec::with_capacity(rounds);
            let mut next = Instant::now() + period;
            let start = Measurement::start();
            for _ in 0..rounds {
                pace(&context, next).await;
                let start_round = Instant::now();
                let replies: Vec<_> = routes
                    .iter()
                    .map(|route| {
                        let (reply, receive) = oneshot::channel();
                        route
                            .unbounded_send(reply)
                            .expect("broadcast actor stopped");
                        receive
                    })
                    .collect();
                for reply in replies {
                    reply.await.expect("broadcast actor did not reply");
                }
                samples.push(nanos(start_round.elapsed()));
                next += period;
            }
            result = start.finish(rounds);
            latency(&mut result, samples, false);
        }
        result["recipients"] = actors.into();
        result["period_us"] = 2000.into();
        result
    });
    let result = broadcaster.await.expect("broadcaster failed");
    for actor in recipients {
        actor.await.expect("broadcast actor failed");
    }
    result
}

#[derive(Clone, Copy)]
enum Job {
    Spin(u64),
    Hash,
}

struct Request {
    sequence: usize,
    reply: oneshot::Sender<Instant>,
}

struct JobPool {
    senders: Vec<sync_channel::Sender<Request>>,
    workers: Vec<thread::JoinHandle<()>>,
}

impl JobPool {
    fn start(job: Job) -> Self {
        let mut senders = Vec::new();
        let mut workers = Vec::new();
        for index in 0..2 {
            let (send, receive) = sync_channel::channel::<Request>();
            senders.push(send);
            workers.push(thread::spawn(move || {
                let bytes = [index as u8; 4096];
                for request in receive {
                    match job {
                        Job::Spin(us) => spin(us),
                        Job::Hash => {
                            let mut hasher = DefaultHasher::new();
                            hasher.write_usize(request.sequence);
                            hasher.write(black_box(&bytes));
                            black_box(hasher.finish());
                        }
                    }
                    request
                        .reply
                        .send(Instant::now())
                        .expect("codec actor dropped a job");
                }
            }));
        }
        Self { senders, workers }
    }

    fn stop(self) {
        drop(self.senders);
        for worker in self.workers {
            worker.join().expect("codec worker failed");
        }
    }
}

fn wait_until(instant: Instant) {
    let delay = instant.saturating_duration_since(Instant::now());
    let guard = Duration::from_micros(25);
    if delay > guard {
        thread::sleep(delay - guard);
    }
    while Instant::now() < instant {
        spin_loop();
    }
}

async fn pipeline(
    context: &Context,
    pool: &JobPool,
    rate: u64,
    duration: Duration,
) -> (Value, Vec<u64>, Vec<u64>) {
    let count = (duration.as_millis() as u64 * rate / 1000) as usize;
    let period = Duration::from_nanos(1_000_000_000 / rate);
    let (send, mut input) = mpsc::unbounded::<(usize, Instant)>();
    let (forward, mut output) = mpsc::unbounded::<(Instant, u64)>();
    let (go, begin) = sync_channel::channel::<Instant>();
    let feeder = thread::spawn(move || {
        let start = begin.recv().expect("codec run canceled");
        let mut maximum_late = 0;
        for sequence in 0..count {
            let next = start + period * (sequence as u32 + 1);
            wait_until(next);
            let arrival = Instant::now();
            maximum_late = maximum_late.max(nanos(arrival.duration_since(next)));
            send.unbounded_send((sequence, arrival))
                .expect("codec input stopped");
        }
        maximum_late
    });
    let jobs = pool.senders.clone();
    let codec = context.child("codec").spawn(move |_| async move {
        enum Event {
            Input((usize, Instant)),
            Done((Instant, u64)),
        }
        let mut pending = FuturesUnordered::new();
        let mut input_closed = false;
        while let Some(event) = poll_fn(|cx| {
            if let Poll::Ready(Some(done)) = pending.poll_next_unpin(cx) {
                return Poll::Ready(Some(Event::Done(done)));
            }
            if !input_closed {
                match input.poll_next_unpin(cx) {
                    Poll::Ready(Some(message)) => return Poll::Ready(Some(Event::Input(message))),
                    Poll::Ready(None) => input_closed = true,
                    Poll::Pending => {}
                }
            }
            if input_closed && pending.is_empty() {
                Poll::Ready(None)
            } else {
                Poll::Pending
            }
        })
        .await
        {
            match event {
                Event::Input((sequence, arrival)) => {
                    let (reply, completion) = oneshot::channel::<Instant>();
                    jobs[sequence % jobs.len()]
                        .send(Request { sequence, reply })
                        .expect("codec worker stopped");
                    pending.push(async move {
                        let done = completion.await.expect("codec worker dropped reply");
                        (arrival, nanos(done.elapsed()))
                    });
                }
                Event::Done(completion) => {
                    forward
                        .unbounded_send(completion)
                        .expect("codec consumer stopped");
                }
            }
        }
    });
    let consumer = context.child("consumer").spawn(move |_| async move {
        let mut end_to_end = Vec::with_capacity(count);
        let mut resumes = Vec::with_capacity(count);
        while let Some((arrival, resume)) = output.next().await {
            end_to_end.push(nanos(arrival.elapsed()));
            resumes.push(resume);
        }
        (end_to_end, resumes)
    });
    let started = Measurement::start();
    go.send(started.1).expect("codec feeder stopped");
    let (end_to_end, resumes) = consumer.await.expect("codec consumer failed");
    let mut result = started.finish(count);
    assert_eq!(end_to_end.len(), count);
    codec.await.expect("codec actor failed");
    result["max_feeder_late_ns"] = feeder.join().expect("codec feeder failed").into();
    (result, end_to_end, resumes)
}

async fn stream_case(root: Context, leaders: usize, rate: u64, job: Job) -> Value {
    let load = Load::start::<true>(&root, leaders, 3000).await;
    let pool = JobPool::start(job);
    pipeline(&root, &pool, rate, WARM).await;
    let (mut result, end_to_end, resumes) = pipeline(&root, &pool, rate, TIMED).await;
    match job {
        Job::Hash => {
            latency(&mut result, resumes, false);
            result["resume_p99_ns"] = result["latency_p99_ns"].clone();
            result["leader_tasks"] = leaders.into();
            result["leader_poll_us"] = 3000.into();
            result["hash_bytes"] = 4096.into();
        }
        Job::Spin(us) => {
            latency(&mut result, end_to_end, true);
            result["job_us"] = us.into();
        }
    }
    result["offload_threads"] = pool.workers.len().into();
    result["target_rate"] = rate.into();
    pool.stop();
    load.stop().await;
    result
}
