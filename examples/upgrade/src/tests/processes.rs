//! Runs the [scenarios] with every node in its own process, over loopback TCP.
//!
//! These tests are ignored by default. They need the release profile, because the nodes run the
//! real clock, and they must run one at a time:
//!
//! ```text
//! UPGRADE_NETEM=wan cargo test --release -p commonware-upgrade --lib tests::processes -- \
//!     --ignored --test-threads=1
//! ```
//!
//! - `UPGRADE_NETEM`: the [netem] profile of the traffic between nodes (default `none`).
//! - `UPGRADE_EPOCH_LENGTH`: heights per epoch (default 50). Dials, cooldowns and timeouts run
//!   on the real clock, so the epochs are longer than in the simulation.
//! - `UPGRADE_DIR`: directory for the log and storage of each node (default: a temporary one).
//! - `UPGRADE_TIMEOUT`: seconds a scenario may run (default 1800).
//! - `UPGRADE_LOG`: level of the node logs (default `info`).
//!
//! The test binary starts each node by running its own [node] test with [NODE] set. The node
//! answers each [Query] it reads from stdin on stdout, prefixed by [REPLY]. Every other line it
//! prints is a log line, kept in `node-<index>-run-<run>.log`.
//!
//! [netem]: super::netem

use super::{
    netem::{Profile, Shaping},
    scenarios,
    world::{Nodes, OBSERVER, Query, Reply, VALIDATORS, World, answer},
};
use crate::{
    config::{Dissemination, Era, Plan},
    handshake::Connections,
    keys::{Keys, Network},
    validator,
};
use commonware_consensus::types::Epoch;
use commonware_runtime::{
    Clock as _, Runner as _, Spawner as _, Supervisor as _,
    tokio::{self, telemetry::Logs},
};
use commonware_utils::sync::{Mutex, MutexGuard};
use futures::{StreamExt as _, channel::mpsc};
use std::{
    collections::{BTreeSet, HashMap, VecDeque},
    env,
    fs::{self, File},
    io::{BufRead as _, BufReader, Read, Write as _},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    num::NonZeroU64,
    path::PathBuf,
    process::{self, Child, ChildStdin, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use tracing::Level;

/// Environment variable that makes the [node] test run one node: its position, base port, plan
/// and directory.
const NODE: &str = "UPGRADE_NODE";

/// Prefix of the lines a node prints in answer to the test.
const REPLY: &str = "@@";

/// Number of log lines kept to explain a node that exits.
const TAIL: usize = 40;

/// Serializes the process tests, which share the loopback qdisc.
static SERIAL: Mutex<()> = Mutex::new(());

/// Returns the address of the node at position `index` when the first listens on `base_port`.
fn address(base_port: u16, index: u64) -> SocketAddr {
    let port = base_port + u16::try_from(index).expect("position must fit in u16");
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
}

/// Returns the value of the environment variable `name`, or `default` if it is not set.
fn setting<T: std::str::FromStr>(name: &str, default: T) -> T {
    env::var(name).map_or(default, |value| {
        value
            .parse()
            .unwrap_or_else(|_| panic!("{name}={value} is not valid"))
    })
}

/// Joins `items` with commas, or returns `-` if there are none.
fn list(items: impl IntoIterator<Item = String>) -> String {
    let items: Vec<_> = items.into_iter().collect();
    if items.is_empty() {
        "-".into()
    } else {
        items.join(",")
    }
}

/// Splits a [list].
fn unlist(list: &str) -> impl Iterator<Item = &str> {
    list.split(',').filter(|item| *item != "-")
}

/// Parses `value` or panics with `what` it should be.
fn number<T: std::str::FromStr>(value: &str, what: &str) -> T {
    value
        .parse()
        .unwrap_or_else(|_| panic!("{what} must be a number: {value}"))
}

/// Returns the era encoded as `value` by [Era::to_u8].
fn era(value: &str) -> Era {
    Era::ALL[number::<usize>(value, "era")]
}

/// Encodes `query` as one line.
fn encode_query(query: Query) -> String {
    match query {
        Query::Tip => "tip".into(),
        Query::First => "first".into(),
        Query::Finalizations(through) => format!("finalizations {through}"),
        Query::Digest(height) => format!("digest {height}"),
        Query::Chain(epoch) => format!("chain {epoch}"),
        Query::Handshakes => "handshakes".into(),
    }
}

/// Decodes a line of [encode_query].
fn decode_query(line: &str) -> Query {
    let (kind, value) = line.split_once(' ').unwrap_or((line, ""));
    match kind {
        "tip" => Query::Tip,
        "first" => Query::First,
        "finalizations" => Query::Finalizations(number(value, "height")),
        "digest" => Query::Digest(number(value, "height")),
        "chain" => Query::Chain(number(value, "epoch")),
        "handshakes" => Query::Handshakes,
        _ => panic!("unknown query: {line}"),
    }
}

/// Encodes `reply` as one line.
fn encode_reply(reply: &Reply) -> String {
    match reply {
        Reply::Height(None) => "height -".into(),
        Reply::Height(Some(height)) => format!("height {height}"),
        Reply::Finalizations(eras, modes) => {
            let eras = list(eras.iter().map(u8::to_string));
            let modes = list(modes.iter().map(|mode| format!("{mode:?}")));
            format!("finalizations {eras} {modes}")
        }
        Reply::Digest(digest) => format!("digest {digest}"),
        Reply::Done => "done".into(),
        Reply::Handshakes(latest, counts) => {
            let latest = list(
                latest
                    .iter()
                    .map(|(peer, era)| format!("{peer}:{}", era.to_u8())),
            );
            let counts = list(counts.iter().map(u64::to_string));
            format!("handshakes {latest} {counts}")
        }
    }
}

/// Decodes a line of [encode_reply].
fn decode_reply(line: &str) -> Reply {
    let fields: Vec<_> = line.split(' ').collect();
    match fields.as_slice() {
        ["height", "-"] => Reply::Height(None),
        ["height", height] => Reply::Height(Some(number(height, "height"))),
        ["finalizations", eras, modes] => {
            let eras: BTreeSet<u8> = unlist(eras).map(|era| number(era, "era")).collect();
            let modes: BTreeSet<Dissemination> = unlist(modes)
                .map(|mode| match mode {
                    "Standard" => Dissemination::Standard,
                    "Coding" => Dissemination::Coding,
                    _ => panic!("unknown dissemination: {mode}"),
                })
                .collect();
            Reply::Finalizations(eras, modes)
        }
        ["digest", digest] => Reply::Digest((*digest).into()),
        ["done"] => Reply::Done,
        ["handshakes", latest, counts] => {
            let latest = unlist(latest)
                .map(|entry| {
                    let (peer, value) = entry.split_once(':').expect("entry must name an era");
                    (number(peer, "peer"), era(value))
                })
                .collect();
            let counts: Vec<u64> = unlist(counts).map(|count| number(count, "count")).collect();
            let counts = counts.try_into().expect("reply must count every era");
            Reply::Handshakes(latest, counts)
        }
        _ => panic!("unknown reply: {line}"),
    }
}

/// Removes the ANSI escape sequences of a log line.
fn plain(line: &str) -> String {
    let mut plain = String::with_capacity(line.len());
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            // Skip to the final byte of the sequence.
            for c in chars.by_ref() {
                if c.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            plain.push(c);
        }
    }
    plain
}

/// What one node process printed so far.
#[derive(Default)]
struct Output {
    /// Whether the node runs and answers queries.
    ready: bool,

    /// Replies not yet read, by query id.
    replies: HashMap<u64, String>,

    /// Whether the process closed its output.
    closed: bool,

    /// The last log lines.
    tail: VecDeque<String>,
}

impl Output {
    /// Handles one line the process printed.
    fn line(&mut self, line: &str) {
        if let Some(reply) = line
            .strip_prefix(REPLY)
            .and_then(|line| line.strip_prefix(' '))
        {
            match reply.split_once(' ') {
                Some((id, reply)) => {
                    self.replies
                        .insert(number(id, "query id"), reply.to_string());
                }
                None => self.ready = true,
            }
            return;
        }
        self.tail.push_back(line.to_string());
        if self.tail.len() > TAIL {
            self.tail.pop_front();
        }
    }
}

/// One node process.
struct Process {
    child: Child,
    stdin: Mutex<ChildStdin>,
    output: Arc<Mutex<Output>>,
    log: PathBuf,
}

/// Copies each line of `stream` to `log` and to `output`, then marks `output` closed.
fn forward(stream: impl Read + Send + 'static, log: Arc<Mutex<File>>, output: Arc<Mutex<Output>>) {
    thread::spawn(move || {
        for raw in BufReader::new(stream).lines() {
            let Ok(raw) = raw else {
                break;
            };
            let line = plain(&raw);
            let _ = writeln!(log.lock(), "{line}");
            output.lock().line(&line);
        }
        output.lock().closed = true;
    });
}

/// Every node of a test network, each in its own process.
struct Processes {
    context: tokio::Context,
    base_port: u16,
    dir: PathBuf,
    deadline: Instant,
    processes: Vec<Option<Process>>,
    stopped: [u64; Era::ALL.len()],
    queries: AtomicU64,
    _shaping: Option<Shaping>,
    _serial: MutexGuard<'static, ()>,
}

impl Processes {
    /// Returns a network named `scenario` with no node running, whose first node listens on
    /// `base_port`, and shapes its traffic with the [Profile] of the environment.
    fn new(context: tokio::Context, scenario: &str, base_port: u16) -> Self {
        let serial = SERIAL.lock();
        let dir = env::var_os("UPGRADE_DIR")
            .map_or_else(
                || env::temp_dir().join(format!("commonware-upgrade-{}", process::id())),
                PathBuf::from,
            )
            .join(scenario);
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("test directory must be writable");
        let profile = Profile::from_env();
        let ports: Vec<u16> = (0..=OBSERVER)
            .map(|index| address(base_port, index).port())
            .collect();
        let shaping = Shaping::apply(profile, &ports);
        eprintln!(
            "{scenario}: netem profile {}, logs in {}",
            profile.name,
            dir.display()
        );
        Self {
            context,
            base_port,
            dir,
            deadline: Instant::now() + Duration::from_secs(setting("UPGRADE_TIMEOUT", 1800)),
            processes: (0..=OBSERVER).map(|_| None).collect(),
            stopped: [0; Era::ALL.len()],
            queries: AtomicU64::new(0),
            _shaping: shaping,
            _serial: serial,
        }
    }

    /// Returns the running process of the node at position `index`.
    fn process(&self, index: u64) -> &Process {
        self.processes[index as usize]
            .as_ref()
            .expect("node must be running")
    }

    /// Returns the positions of the running nodes.
    fn running(&self) -> Vec<u64> {
        (0..=OBSERVER)
            .filter(|&index| self.processes[index as usize].is_some())
            .collect()
    }

    /// Waits until `take` finds what it looks for in the output of node `index`.
    ///
    /// # Panics
    ///
    /// Panics with the last log lines of the node if it exits first.
    async fn wait<T>(&self, index: u64, mut take: impl FnMut(&mut Output) -> Option<T>) -> T {
        let process = self.process(index);
        loop {
            {
                let mut output = process.output.lock();
                if let Some(found) = take(&mut output) {
                    return found;
                }
                if output.closed {
                    let tail: Vec<_> = output.tail.iter().map(String::as_str).collect();
                    panic!(
                        "node {index} exited, see {}:\n{}",
                        process.log.display(),
                        tail.join("\n")
                    );
                }
            }
            self.sleep(Duration::from_millis(5)).await;
        }
    }

    /// Sends `query` to node `index` and waits for its reply.
    async fn request(&self, index: u64, query: Query) -> Reply {
        let id = self.queries.fetch_add(1, Ordering::Relaxed);
        let line = format!("{id} {}\n", encode_query(query));
        self.process(index)
            .stdin
            .lock()
            .write_all(line.as_bytes())
            .expect("node must read queries");
        let reply = self.wait(index, |output| output.replies.remove(&id)).await;
        decode_reply(&reply)
    }

    /// Returns the handshakes node `index` completed since it started.
    async fn handshakes_of(&self, index: u64) -> (Vec<(u64, Era)>, [u64; Era::ALL.len()]) {
        match self.request(index, Query::Handshakes).await {
            Reply::Handshakes(latest, counts) => (latest, counts),
            reply => panic!("unexpected reply to a handshakes query: {reply:?}"),
        }
    }
}

impl Drop for Processes {
    fn drop(&mut self) {
        for process in self.processes.iter_mut().flatten() {
            let _ = process.child.kill();
            let _ = process.child.wait();
        }
    }
}

impl Nodes for Processes {
    fn address(&self, index: u64) -> SocketAddr {
        address(self.base_port, index)
    }

    async fn launch(&mut self, network: &Network, index: u64, run: u64) {
        // Start the test binary in node mode.
        let plan = network.plan;
        let spec = format!(
            "{index} {} {} {} {} {}",
            self.base_port,
            plan.epoch_length,
            plan.ml_dsa_epoch.get(),
            plan.fn_dsa_epoch.get(),
            self.dir.display()
        );
        let mut child = Command::new(env::current_exe().expect("test binary must have a path"))
            .args([
                "tests::processes::node",
                "--exact",
                "--ignored",
                "--nocapture",
            ])
            .env(NODE, spec)
            .env("NO_COLOR", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("node process must start");

        // Keep its output in a log and collect its replies.
        let path = self.dir.join(format!("node-{index}-run-{run}.log"));
        let log = Arc::new(Mutex::new(
            File::create(&path).expect("log must be writable"),
        ));
        let output = Arc::new(Mutex::new(Output::default()));
        let stdout = child.stdout.take().expect("stdout must be piped");
        let stderr = child.stderr.take().expect("stderr must be piped");
        forward(stdout, log.clone(), output.clone());
        forward(stderr, log, output.clone());
        let stdin = Mutex::new(child.stdin.take().expect("stdin must be piped"));
        self.processes[index as usize] = Some(Process {
            child,
            stdin,
            output,
            log: path,
        });
        self.wait(index, |output| output.ready.then_some(())).await;
    }

    async fn stop(&mut self, index: u64) {
        // Keep the handshake counts of the run, which stop with its process.
        let (_, counts) = self.handshakes_of(index).await;
        for (stopped, count) in self.stopped.iter_mut().zip(counts) {
            *stopped += count;
        }
        let mut process = self.processes[index as usize]
            .take()
            .expect("node must be running");
        process.child.kill().expect("node process must stop");
        let _ = process.child.wait();
    }

    async fn sleep(&self, duration: Duration) {
        assert!(
            Instant::now() < self.deadline,
            "scenario must finish before UPGRADE_TIMEOUT, see the logs in {}",
            self.dir.display()
        );
        self.context.sleep(duration).await;
    }

    async fn query(&self, _: &Network, index: u64, query: Query) -> Reply {
        self.request(index, query).await
    }

    async fn handshakes(&self, _: &Network) -> Vec<(u64, u64, Era)> {
        let mut handshakes = Vec::new();
        for index in self.running() {
            let (latest, _) = self.handshakes_of(index).await;
            handshakes.extend(latest.into_iter().map(|(peer, era)| (index, peer, era)));
        }
        handshakes
    }

    async fn count(&self, _: &Network, era: Era) -> u64 {
        let mut count = self.stopped[era.to_u8() as usize];
        for index in self.running() {
            let (_, counts) = self.handshakes_of(index).await;
            count += counts[era.to_u8() as usize];
        }
        count
    }
}

/// Runs one node of a process test, as [NODE] describes, until the test stops it or closes its
/// stdin. Does nothing if [NODE] is not set.
#[test]
#[ignore = "runs one node of a process test"]
fn node() {
    let Ok(spec) = env::var(NODE) else {
        return;
    };
    let mut fields = spec.splitn(6, ' ');
    let mut field = || fields.next().expect("node spec must have six fields");
    let index: u64 = number(field(), "position");
    let base_port: u16 = number(field(), "base port");
    let epoch_length: NonZeroU64 = number(field(), "epoch length");
    let ml_dsa_epoch: u64 = number(field(), "ML-DSA epoch");
    let fn_dsa_epoch: u64 = number(field(), "FN-DSA epoch");
    let dir = PathBuf::from(field());
    let plan = Plan::new(
        epoch_length,
        Epoch::new(ml_dsa_epoch),
        Epoch::new(fn_dsa_epoch),
    );

    let config = tokio::Config::new()
        .with_worker_threads(2)
        .with_catch_panics(false)
        .with_storage_directory(dir.join(format!("node-{index}")));
    tokio::Runner::new(config).start(|context| async move {
        tokio::telemetry::init(
            context.child("telemetry"),
            Logs {
                level: setting("UPGRADE_LOG", Level::INFO),
                json: false,
            },
            None,
            None,
        );
        let network = Network::from_seeds(plan, VALIDATORS, 1, |index| address(base_port, index));
        let connections = Connections::default();
        let (node, started) = validator::start(
            context.child("validator"),
            validator::Config {
                keys: Keys::from_seed(index),
                network: network.clone(),
                listen: address(base_port, index),
                connections: connections.clone(),
            },
        );
        let started = started.await.expect("node must start");

        // Read queries on a thread, because reading stdin blocks.
        let (sender, mut queries) = mpsc::unbounded();
        thread::spawn(move || {
            for line in std::io::stdin().lines() {
                let Ok(line) = line else {
                    break;
                };
                if sender.unbounded_send(line).is_err() {
                    break;
                }
            }
        });
        let _answers = context.child("queries").spawn(move |_| async move {
            println!("{REPLY} ready");
            while let Some(line) = queries.next().await {
                let (id, query) = line.split_once(' ').expect("query must carry an id");
                let query = decode_query(query);
                let reply = answer(&started, &connections, &network, index, query).await;
                println!("{REPLY} {id} {}", encode_reply(&reply));
            }

            // The test closed stdin, so it no longer runs.
            process::exit(0);
        });
        let result = node.await;
        panic!("node {index} stopped: {result:?}");
    });
}

/// Returns the epoch length of the process tests.
fn epoch_length() -> NonZeroU64 {
    setting("UPGRADE_EPOCH_LENGTH", NonZeroU64::new(50).unwrap())
}

/// Runs [scenarios::upgrade] with one process per node.
#[test]
#[ignore = "starts one process per node, see the module documentation"]
fn network_upgrades_without_stopping() {
    tokio::Runner::default().start(|context| async move {
        let nodes = Processes::new(context, "upgrade", 30_000);
        let mut world = World::new(nodes, scenarios::plan(epoch_length()));
        scenarios::upgrade(&mut world).await;
    });
}

/// Runs [scenarios::behind] with one process per node.
#[test]
#[ignore = "starts one process per node, see the module documentation"]
fn network_reaches_a_node_two_eras_behind() {
    tokio::Runner::default().start(|context| async move {
        let nodes = Processes::new(context, "behind", 30_100);
        let mut world = World::new(nodes, scenarios::behind_plan(epoch_length()));
        scenarios::behind(&mut world).await;
    });
}

mod codec {
    use super::*;

    #[test]
    fn queries_and_replies_round_trip() {
        for query in [
            Query::Tip,
            Query::First,
            Query::Finalizations(7),
            Query::Digest(8),
            Query::Chain(9),
            Query::Handshakes,
        ] {
            assert_eq!(decode_query(&encode_query(query)), query);
        }
        let eras = BTreeSet::from([0, 2]);
        let modes = BTreeSet::from([Dissemination::Standard, Dissemination::Coding]);
        for reply in [
            Reply::Height(None),
            Reply::Height(Some(3)),
            Reply::Finalizations(eras, modes),
            Reply::Finalizations(BTreeSet::new(), BTreeSet::new()),
            Reply::Digest("ab".into()),
            Reply::Done,
            Reply::Handshakes(vec![(1, Era::MlDsa), (4, Era::FnDsa)], [3, 2, 1]),
            Reply::Handshakes(Vec::new(), [0, 0, 0]),
        ] {
            assert_eq!(decode_reply(&encode_reply(&reply)), reply);
        }
    }

    #[test]
    fn output_separates_replies_from_logs() {
        let mut output = Output::default();
        output.line("@@ ready");
        output.line("@@ 4 height 7");
        output.line("2026 INFO validator: started");
        assert!(output.ready);
        assert_eq!(output.replies.get(&4).map(String::as_str), Some("height 7"));
        assert_eq!(output.tail, ["2026 INFO validator: started"]);
        assert_eq!(plain("\u{1b}[3mpeer\u{1b}[0m=bb"), "peer=bb");
    }
}
