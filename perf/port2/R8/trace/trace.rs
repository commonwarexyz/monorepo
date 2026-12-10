//! Scratch-only offline event recording. Workers write files only on thread exit.

use std::{
    cell::RefCell,
    fs::File,
    io::{BufWriter, Write},
    path::PathBuf,
    sync::OnceLock,
    time::Instant,
};

const UNSET: u32 = u32::MAX;
static EPOCH: OnceLock<Instant> = OnceLock::new();

struct Event {
    ns: u64,
    name: &'static str,
    task: usize,
    worker: u32,
    a: u64,
    b: u64,
    c: u64,
}

struct Trace {
    worker: u32,
    current: usize,
    take_route: u64,
    claimed: bool,
    futex: bool,
    wake_for_turn: u64,
    source: (u64, u64, u64),
    events: Vec<Event>,
    directory: PathBuf,
}

thread_local! {
    static TRACE: RefCell<Option<Trace>> = RefCell::new(
        std::env::var_os("PERF_TRACE_DIR").map(|directory| Trace {
            worker: UNSET,
            current: 0,
            take_route: 0,
            claimed: false,
            futex: false,
            wake_for_turn: 0,
            source: (0, 0, 0),
            events: Vec::with_capacity(16384),
            directory: directory.into(),
        })
    );
}

impl Trace {
    fn emit(&mut self, at: Instant, name: &'static str, task: usize, a: u64, b: u64, c: u64) {
        let epoch = EPOCH.get_or_init(|| at);
        let ns = at.duration_since(*epoch).as_nanos() as u64;
        self.events.push(Event { ns, name, task, worker: self.worker, a, b, c });
    }
}

impl Drop for Trace {
    fn drop(&mut self) {
        if self.events.is_empty() {
            return;
        }
        let filename = format!("{:?}.tsv", std::thread::current().id());
        let mut output = BufWriter::new(File::create(self.directory.join(filename)).unwrap());
        writeln!(output, "ns\tevent\ttask\tworker\ta\tb\tc").unwrap();
        for e in &self.events {
            writeln!(output, "{}\t{}\t{}\t{}\t{}\t{}\t{}", e.ns, e.name, e.task, e.worker, e.a, e.b, e.c)
                .unwrap();
        }
        output.flush().unwrap();
    }
}

fn with(update: impl FnOnce(&mut Trace)) {
    TRACE.with(|slot| {
        if let Some(trace) = slot.borrow_mut().as_mut() {
            update(trace);
        }
    });
}

pub(crate) fn worker(index: u32) {
    with(|trace| {
        trace.worker = index;
        trace.emit(Instant::now(), "worker", 0, 0, 0, 0);
    });
}

pub(crate) fn poll_start(task: usize) {
    with(|trace| {
        trace.current = task;
        trace.emit(Instant::now(), "poll_start", task, 0, 0, 0);
    });
}

pub(crate) fn poll_end(task: usize) {
    with(|trace| {
        trace.emit(Instant::now(), "poll_end", task, 0, 0, 0);
        trace.current = 0;
    });
}

pub(crate) fn begin_turn() {
    with(|trace| {
        trace.wake_for_turn = u64::from(trace.claimed) | (u64::from(trace.futex) << 1);
        trace.claimed = false;
        trace.futex = false;
    });
}

pub(crate) fn found_claim() {
    with(|trace| trace.claimed = true);
}

pub(crate) fn futex_woke() {
    with(|trace| trace.futex = true);
}

// 1 = forced, 2 = local empty and mirror nonzero.
pub(crate) fn route(route: u64) {
    with(|trace| trace.take_route = route);
}

pub(crate) fn requeue(task: usize) {
    with(|trace| trace.emit(Instant::now(), "requeue", task, 0, 0, 0));
}

pub(crate) fn native_wake(task: usize, publishes: bool) {
    with(|trace| {
        let (kind, phase, sequence) = trace.source;
        if kind != 0 {
            let event = if kind == 1 { "reply_wake" } else { "feeder_wake" };
            trace.emit(Instant::now(), event, task, phase, sequence, u64::from(publishes));
        }
    });
}

pub(crate) fn native_claim(target: u32) {
    with(|trace| {
        let (kind, phase, sequence) = trace.source;
        if kind != 0 {
            let event = if kind == 1 { "reply_claim" } else { "feeder_claim" };
            trace.emit(Instant::now(), event, 0, phase, sequence, u64::from(target));
        }
    });
}

pub(crate) fn put(task: usize) {
    with(|trace| {
        let (kind, phase, sequence) = trace.source;
        trace.emit(Instant::now(), "global_put", task, kind, phase, sequence);
    });
}

// 0 = direct return / solo, 1 = moved to the local queue behind the direct return.
pub(crate) fn take(task: usize, in_share: bool) {
    with(|trace| {
        trace.emit(
            Instant::now(),
            "global_take",
            task,
            trace.take_route,
            trace.wake_for_turn,
            u64::from(in_share),
        );
    });
}

pub fn mark_at(at: Instant, event: &'static str, phase: u64, sequence: u64, value: u64) {
    with(|trace| trace.emit(at, event, trace.current, phase, sequence, value));
}

pub fn mark(event: &'static str, phase: u64, sequence: u64, value: u64) {
    mark_at(Instant::now(), event, phase, sequence, value);
}

// The feeder and hash threads publish no nested source.
pub struct WakeSource;

pub fn source(kind: u64, phase: u64, sequence: u64) -> WakeSource {
    with(|trace| {
        assert_eq!(trace.source, (0, 0, 0));
        trace.source = (kind, phase, sequence);
    });
    WakeSource
}

impl Drop for WakeSource {
    fn drop(&mut self) {
        with(|trace| trace.source = (0, 0, 0));
    }
}
