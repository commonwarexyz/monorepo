//! Panel scratch workloads (mythos seat): replicas of the #5634 cases on the public API.
//!
//! panel-bench spawn17  WORKERS ROUNDS [BURST] [CHILD_SPIN_NS]
//! panel-bench skewed   WORKERS ROUNDS SPIN_US [BURST]
//! panel-bench foreign  WORKERS BURSTS SPIN_US BURST [SPINNERS]
//!
//! Each prints one JSON line. Wall-clock fields are indicative only on a shared host; the counts
//! (where each child was first polled) and the syscall counts of an LD_PRELOAD interposer are the
//! phase 1 evidence.

use commonware_runtime::{Runner as _, Spawner as _, Supervisor as _, iouring};
use futures::future::join_all;
use std::{
    cell::Cell,
    env,
    future::Future,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        mpsc,
    },
    task::{Context, Poll},
    thread,
    time::{Duration, Instant},
};

static NEXT_TAG: AtomicUsize = AtomicUsize::new(1);
/// Spinner polls completed by the whole pool, a clock-free time base for the foreign case.
static SPINS: AtomicU64 = AtomicU64::new(0);
thread_local! { static TAG: Cell<usize> = const { Cell::new(0) }; }

/// A small id of the calling OS thread.
fn tag() -> usize {
    TAG.with(|t| {
        if t.get() == 0 {
            t.set(NEXT_TAG.fetch_add(1, Ordering::Relaxed));
        }
        t.get()
    })
}

/// Busy-wait for the given duration.
fn spin(d: Duration) {
    let end = Instant::now() + d;
    while Instant::now() < end {
        std::hint::spin_loop();
    }
}

/// Self-requeueing task that spins for a fixed time per poll until stopped.
struct Spinner {
    stop: Arc<AtomicBool>,
    spin: Duration,
}

impl Future for Spinner {
    type Output = ();
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.stop.load(Ordering::Relaxed) {
            return Poll::Ready(());
        }
        spin(self.spin);
        SPINS.fetch_add(1, Ordering::Relaxed);
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

#[derive(Default)]
struct Counts {
    /// First child of a round first polled on a thread other than its spawner's.
    first_moved: AtomicU64,
    /// Other children first polled on a thread other than their spawner's.
    rest_moved: AtomicU64,
    first: AtomicU64,
    rest: AtomicU64,
    /// Sum of spawn-to-first-poll of the first child in ns (indicative only).
    lat_first_sum: AtomicU64,
}

fn percentile(v: &mut [u64], p: f64) -> u64 {
    if v.is_empty() {
        return 0;
    }
    v.sort_unstable();
    let i = ((v.len() as f64) * p).ceil() as usize;
    v[i.clamp(1, v.len()) - 1]
}

/// On-CPU time of every thread of the process, in ns.
fn cpu_ns() -> u64 {
    let mut total = 0u64;
    if let Ok(dir) = std::fs::read_dir("/proc/self/task") {
        for e in dir.flatten() {
            if let Ok(s) = std::fs::read_to_string(e.path().join("schedstat")) {
                total += s
                    .split_whitespace()
                    .next()
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(0);
            }
        }
    }
    total
}

fn rounds(
    workers: usize,
    rounds: usize,
    burst: usize,
    child_spin: Duration,
    skew: Option<Duration>,
) -> String {
    let counts = Arc::new(Counts::default());
    let c = counts.clone();
    let (elapsed, cpu, mut lats) =
        iouring::Runner::new(iouring::Config::new().with_worker_threads(workers)).start(
            move |context| async move {
                let stop = Arc::new(AtomicBool::new(false));
                let spinner = skew.map(|spin| {
                    context.child("spinner").spawn({
                        let stop = stop.clone();
                        move |_| Spinner { stop, spin }
                    })
                });
                let driver = context.child("driver").spawn(move |context| async move {
                    let mut lats = Vec::with_capacity(rounds * burst);
                    let cpu0 = cpu_ns();
                    let started = Instant::now();
                    for _ in 0..rounds {
                        let mut handles = Vec::with_capacity(burst);
                        for i in 0..burst {
                            let c = c.clone();
                            let from = tag();
                            let at = Instant::now();
                            handles.push(context.child("c").spawn(move |_| async move {
                                let lat = at.elapsed().as_nanos() as u64;
                                let moved = (tag() != from) as u64;
                                if i == 0 {
                                    c.first.fetch_add(1, Ordering::Relaxed);
                                    c.first_moved.fetch_add(moved, Ordering::Relaxed);
                                    c.lat_first_sum.fetch_add(lat, Ordering::Relaxed);
                                } else {
                                    c.rest.fetch_add(1, Ordering::Relaxed);
                                    c.rest_moved.fetch_add(moved, Ordering::Relaxed);
                                }
                                if !child_spin.is_zero() {
                                    spin(child_spin);
                                }
                                lat
                            }));
                        }
                        for r in join_all(handles).await {
                            lats.push(r.expect("child failed"));
                        }
                    }
                    (started.elapsed(), cpu_ns() - cpu0, lats)
                });
                let out = driver.await.expect("driver failed");
                stop.store(true, Ordering::Relaxed);
                if let Some(s) = spinner {
                    s.await.expect("spinner failed");
                }
                out
            },
        );
    let n = (rounds * burst) as u64;
    let ld = |a: &AtomicU64| a.load(Ordering::Relaxed);
    format!(
        "{{\"workers\":{workers},\"rounds\":{rounds},\"burst\":{burst},\"tasks\":{n},\"first_moved_pct\":{:.1},\"rest_moved_pct\":{:.1},\"indicative_ns_per_task\":{},\"indicative_cpu_ns_per_task\":{},\"indicative_first_poll_p50_ns\":{},\"indicative_first_poll_p99_ns\":{},\"indicative_first_child_mean_ns\":{}}}",
        100.0 * ld(&counts.first_moved) as f64 / ld(&counts.first).max(1) as f64,
        100.0 * ld(&counts.rest_moved) as f64 / ld(&counts.rest).max(1) as f64,
        elapsed.as_nanos() as u64 / n,
        cpu / n,
        percentile(&mut lats.clone(), 0.50),
        percentile(&mut lats, 0.99),
        ld(&counts.lat_first_sum) / ld(&counts.first).max(1),
    )
}

fn foreign(workers: usize, bursts: usize, spin_us: u64, burst: usize, spinners: usize) -> String {
    let (ctx_tx, ctx_rx) = mpsc::channel::<iouring::Context>();
    let (done_tx, done_rx) = mpsc::channel::<(Duration, Vec<u64>, Vec<u64>)>();
    let producer = thread::spawn(move || {
        let context = ctx_rx.recv().expect("no context");
        let mut lats = Vec::with_capacity(bursts * burst);
        let mut waits = Vec::with_capacity(bursts * burst);
        let started = Instant::now();
        for _ in 0..bursts {
            let (tx, rx) = mpsc::channel::<(u64, u64)>();
            for _ in 0..burst {
                let tx = tx.clone();
                let at = Instant::now();
                let spins = SPINS.load(Ordering::Relaxed);
                // Detached: the child reports through the std channel.
                drop(context.child("r").spawn(move |_| async move {
                    let waited = SPINS.load(Ordering::Relaxed) - spins;
                    let _ = tx.send((at.elapsed().as_nanos() as u64, waited));
                }));
            }
            drop(tx);
            for (lat, waited) in rx {
                lats.push(lat);
                waits.push(waited);
            }
        }
        let _ = done_tx.send((started.elapsed(), lats, waits));
    });
    let (elapsed, mut lats, mut waits) =
        iouring::Runner::new(iouring::Config::new().with_worker_threads(workers)).start(
            move |context| async move {
                let stop = Arc::new(AtomicBool::new(false));
                let spin = Duration::from_micros(spin_us);
                let handles: Vec<_> = (0..spinners)
                    .map(|_| {
                        context.child("spinner").spawn({
                            let stop = stop.clone();
                            move |_| Spinner { stop, spin }
                        })
                    })
                    .collect();
                ctx_tx.send(context.child("foreign")).expect("producer gone");
                // Poll the std channel between short sleeps of the root.
                let out = loop {
                    if let Ok(out) = done_rx.try_recv() {
                        break out;
                    }
                    commonware_runtime::Clock::sleep(&context, Duration::from_millis(1)).await;
                };
                stop.store(true, Ordering::Relaxed);
                for h in join_all(handles).await {
                    h.expect("spinner failed");
                }
                out
            },
        );
    producer.join().expect("producer failed");
    let n = lats.len() as u64;
    format!(
        "{{\"workers\":{workers},\"bursts\":{bursts},\"burst\":{burst},\"spin_us\":{spin_us},\"spinners\":{spinners},\"pool_spins_waited_p50\":{},\"pool_spins_waited_p99\":{},\"pool_spins_waited_mean\":{:.1},\"spins_per_burst\":{:.1},\"indicative_tasks_per_s\":{:.0},\"indicative_recipient_p50_ns\":{},\"indicative_recipient_p99_ns\":{}}}",
        percentile(&mut waits.clone(), 0.50),
        percentile(&mut waits.clone(), 0.99),
        waits.iter().sum::<u64>() as f64 / waits.len().max(1) as f64,
        SPINS.load(Ordering::Relaxed) as f64 / bursts as f64,
        n as f64 / elapsed.as_secs_f64(),
        percentile(&mut lats.clone(), 0.50),
        percentile(&mut lats, 0.99),
    )
}

/// DRIVERS tasks each spawn one trivial child and await it, ROUNDS times: the spawn-then-await
/// pattern on every worker at once.
fn spawnmany(workers: usize, drivers: usize, rounds: usize) -> String {
    let moved = Arc::new(AtomicU64::new(0));
    let m = moved.clone();
    let (elapsed, cpu) =
        iouring::Runner::new(iouring::Config::new().with_worker_threads(workers)).start(
            move |context| async move {
                let cpu0 = cpu_ns();
                let started = Instant::now();
                let handles: Vec<_> = (0..drivers)
                    .map(|_| {
                        let m = m.clone();
                        context.child("driver").spawn(move |context| async move {
                            for _ in 0..rounds {
                                let from = tag();
                                let m = m.clone();
                                context
                                    .child("c")
                                    .spawn(move |_| async move {
                                        m.fetch_add((tag() != from) as u64, Ordering::Relaxed);
                                    })
                                    .await
                                    .expect("child failed");
                            }
                        })
                    })
                    .collect();
                for h in join_all(handles).await {
                    h.expect("driver failed");
                }
                (started.elapsed(), cpu_ns() - cpu0)
            },
        );
    let n = (drivers * rounds) as u64;
    format!(
        "{{\"workers\":{workers},\"drivers\":{drivers},\"rounds\":{rounds},\"tasks\":{n},\"moved_pct\":{:.1},\"indicative_ns_per_task\":{},\"indicative_cpu_ns_per_task\":{}}}",
        100.0 * moved.load(Ordering::Relaxed) as f64 / n as f64,
        elapsed.as_nanos() as u64 / n,
        cpu / n,
    )
}

/// Lateness of 1 ms sleeps on a pool whose workers poll spinners (indicative wall clock).
fn timerlat(workers: usize, spinners: usize, spin_us: u64, count: usize) -> String {
    let mut late: Vec<u64> =
        iouring::Runner::new(iouring::Config::new().with_worker_threads(workers)).start(
            move |context| async move {
                let stop = Arc::new(AtomicBool::new(false));
                let spin = Duration::from_micros(spin_us);
                let handles: Vec<_> = (0..spinners)
                    .map(|_| {
                        context.child("spinner").spawn({
                            let stop = stop.clone();
                            move |_| Spinner { stop, spin }
                        })
                    })
                    .collect();
                let sleeper = context.child("sleeper").spawn(move |context| async move {
                    let mut late = Vec::with_capacity(count);
                    let want = Duration::from_millis(1);
                    for _ in 0..count {
                        let at = Instant::now();
                        commonware_runtime::Clock::sleep(&context, want).await;
                        late.push(at.elapsed().saturating_sub(want).as_nanos() as u64);
                    }
                    late
                });
                let late = sleeper.await.expect("sleeper failed");
                stop.store(true, Ordering::Relaxed);
                for h in join_all(handles).await {
                    h.expect("spinner failed");
                }
                late
            },
        );
    format!(
        "{{\"workers\":{workers},\"spinners\":{spinners},\"spin_us\":{spin_us},\"sleeps\":{count},\"indicative_late_p50_ns\":{},\"indicative_late_p99_ns\":{},\"indicative_late_max_ns\":{}}}",
        percentile(&mut late.clone(), 0.50),
        percentile(&mut late.clone(), 0.99),
        percentile(&mut late, 1.0),
    )
}

fn main() {
    let a: Vec<String> = env::args().collect();
    let num = |i: usize, d: u64| a.get(i).and_then(|v| v.parse::<u64>().ok()).unwrap_or(d);
    let out = match a.get(1).map(String::as_str) {
        Some("spawn17") => rounds(
            num(2, 8) as usize,
            num(3, 20000) as usize,
            num(4, 17) as usize,
            Duration::from_nanos(num(5, 0)),
            None,
        ),
        Some("skewed") => rounds(
            num(2, 8) as usize,
            num(3, 20000) as usize,
            num(5, 17) as usize,
            Duration::ZERO,
            Some(Duration::from_micros(num(4, 108))),
        ),
        Some("foreign") => foreign(
            num(2, 8) as usize,
            num(3, 200) as usize,
            num(4, 100),
            num(5, 17) as usize,
            num(6, 16) as usize,
        ),
        Some("spawnmany") => spawnmany(
            num(2, 8) as usize,
            num(3, 8) as usize,
            num(4, 50000) as usize,
        ),
        Some("timerlat") => timerlat(
            num(2, 1) as usize,
            num(3, 2) as usize,
            num(4, 100),
            num(5, 300) as usize,
        ),
        _ => {
            eprintln!("usage: panel-bench spawn17|skewed|foreign|timerlat ...");
            std::process::exit(2);
        }
    };
    println!("{out}");
}
