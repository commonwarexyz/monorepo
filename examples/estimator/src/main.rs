//! Simulate mechanism performance under realistic network conditions.

use clap::{Arg, Command as ClapCommand, value_parser};
use colored::Colorize;
use commonware_runtime::{
    IoBuf,
    network::simulated::delivery::{Event, Link, Network},
};
use commonware_utils::{TestRng, probability};
use estimator::{
    Command, Distribution, Latencies, RegionConfig, can_command_advance, count_peers,
    crate_version, get_latency_data, mean, median, parse_task, std_dev,
};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tracing::debug;

/// A map of line numbers to the latencies of all regions for that line
type Observations = BTreeMap<usize, BTreeMap<String, Vec<f64>>>;

/// Completion times in milliseconds, grouped by task line.
#[derive(Debug, Default, PartialEq)]
struct Steps {
    all: Observations,
    proposer: BTreeMap<usize, f64>,
}

/// Results from a single simulation run
#[derive(Debug, PartialEq)]
struct Simulation {
    proposer_idx: usize,
    proposer_region: String,
    steps: Steps,
}

/// Command line arguments parsed from user input
struct Arguments {
    distribution: Distribution,
    task_content: String,
    reload_latency_data: bool,
}

fn main() {
    // Initialize logging
    tracing_subscriber::fmt()
        .without_time()
        .with_max_level(tracing::Level::DEBUG)
        .init();

    // Parse command line arguments
    let args = parse_arguments();
    let peers = count_peers(&args.distribution);
    let commands = parse_task(&args.task_content);
    debug!(peers, ?args.distribution, "Initializing simulator");

    // Get latency data
    let latency_map = get_latency_data(args.reload_latency_data);

    // Run simulations
    let simulation_results = run_all_simulations(
        peers,
        &args.distribution,
        &commands,
        &latency_map,
        &args.task_content,
    );
    print_aggregated_results(&simulation_results, &args.task_content);
}

/// Parse command line arguments and return structured data
fn parse_arguments() -> Arguments {
    let matches = ClapCommand::new("commonware-simulator")
        .about("Simulate mechanism performance under realistic network conditions")
        .version(crate_version())
        .arg(
            Arg::new("task")
                .value_parser(value_parser!(String))
                .required(true)
                .help("Path to .lazy file defining the simulation behavior"),
        )
        .arg(
            Arg::new("distribution")
                .long("distribution")
                .required(true)
                .value_delimiter(',')
                .value_parser(value_parser!(String))
                .help(
                    "Distribution of peers across regions:\n\
                       <region>:<count> (unlimited bandwidth)\n\
                       <region>:<count>:<egress>/<ingress> (asymmetric)\n\
                       <region>:<count>:<bandwidth> (symmetric)\n\
                     \n\
                     Bandwidth is in bytes per second.\n\
                     \n\
                     Examples:\n\
                       us-east-1:3 (3 peers, unlimited bandwidth)\n\
                       us-east-1:3:1000/500 (1000 B/s egress, 500 B/s ingress)\n\
                       eu-west-1:2:2000 (2000 B/s both ways)",
                ),
        )
        .arg(
            Arg::new("reload")
                .long("reload")
                .required(false)
                .num_args(0)
                .help("Reload latency data from cloudping.co"),
        )
        .get_matches();

    let distribution = matches
        .get_many::<String>("distribution")
        .unwrap()
        .map(|s| {
            let mut parts = s.split(':');
            let region = parts.next().expect("missing region").to_string();
            let count = parts
                .next()
                .expect("missing count")
                .parse::<usize>()
                .expect("invalid count");

            #[allow(clippy::option_if_let_else)]
            let (egress_cap, ingress_cap) = match parts.next() {
                Some(bandwidth) => {
                    if bandwidth.contains('/') {
                        let mut bw = bandwidth.split('/');
                        let egress = bw.next().unwrap().parse::<usize>().expect("invalid egress");
                        let ingress = bw
                            .next()
                            .unwrap()
                            .parse::<usize>()
                            .expect("invalid ingress");
                        (Some(egress), Some(ingress))
                    } else {
                        let bw = bandwidth.parse::<usize>().expect("invalid bandwidth");
                        (Some(bw), Some(bw))
                    }
                }
                None => (None, None),
            };

            (
                region,
                RegionConfig {
                    count,
                    egress_cap,
                    ingress_cap,
                },
            )
        })
        .collect();

    let task_path = matches
        .get_one::<String>("task")
        .expect("task file required")
        .clone();

    let task_content = std::fs::read_to_string(&task_path).expect("Failed to read task file");
    let reload_latency_data = matches.get_flag("reload");

    Arguments {
        distribution,
        task_content,
        reload_latency_data,
    }
}

/// Run simulations for all possible proposers and return results
fn run_all_simulations(
    peers: usize,
    distribution: &Distribution,
    dsl: &[(usize, Command)],
    latency_map: &Latencies,
    task_content: &str,
) -> Vec<Simulation> {
    let mut results = Vec::with_capacity(peers);
    for proposer_idx in 0..peers {
        let result = run_single_simulation(proposer_idx, distribution, dsl, latency_map);
        print_simulation_results(&result, task_content);
        results.push(result);
    }

    results
}

/// A peer reads one queued message each time a condition blocks.
struct Peer {
    next: usize,
    ready_at: SystemTime,
    waiting: bool,
    inbox: VecDeque<(usize, u32)>,
    received: BTreeMap<u32, BTreeSet<usize>>,
}

/// A compound check pays both processing costs and has no completion delay of its own.
fn delays(command: &Command) -> (Duration, Duration) {
    match command {
        Command::Wait(_, _, Some(costs)) | Command::Collect(_, _, Some(costs)) => *costs,
        Command::And(left, right) | Command::Or(left, right) => {
            (delays(left).0 + delays(right).0, Duration::ZERO)
        }
        _ => (Duration::ZERO, Duration::ZERO),
    }
}

impl Steps {
    fn record(&mut self, line: usize, region: &str, proposer: bool, at: SystemTime) {
        let millis = at.duration_since(UNIX_EPOCH).unwrap().as_millis() as f64;
        self.all
            .entry(line)
            .or_default()
            .entry(region.to_owned())
            .or_default()
            .push(millis);
        if proposer {
            self.proposer.insert(line, millis);
        }
    }
}

/// Apply per-peer bandwidth limits and one-way propagation delays.
fn build_network(
    regions: &[&String],
    distribution: &Distribution,
    latencies: &Latencies,
) -> Network<usize> {
    let mut network = Network::new(UNIX_EPOCH);
    for (from, &region) in regions.iter().enumerate() {
        let config = &distribution[region];
        network.limit_bandwidth(&from, config.egress_cap, config.ingress_cap);
        for (to, &other) in regions.iter().enumerate() {
            if from == to {
                continue;
            }
            let (latency, jitter) = latencies[region][other];
            network.add_link(
                from,
                to,
                Link {
                    latency: Duration::from_micros((latency * 1000.0) as u64),
                    jitter: Duration::from_micros((jitter * 1000.0) as u64),
                    success_rate: probability!(1.0),
                },
            );
        }
    }
    network
}

/// Each proposer seeds a separate run. Region order fixes peer IDs and breaks ties
/// between simultaneous sends.
fn run_single_simulation(
    proposer_idx: usize,
    distribution: &Distribution,
    commands: &[(usize, Command)],
    latencies: &Latencies,
) -> Simulation {
    // Number the peers in the same order on every run.
    let regions: Vec<_> = distribution
        .iter()
        .flat_map(|(region, config)| std::iter::repeat_n(region, config.count))
        .collect();
    let count = regions.len();
    let mut network = build_network(&regions, distribution, latencies);
    let mut rng = TestRng::new(proposer_idx as u64);
    let mut now = UNIX_EPOCH;
    let mut peers: Vec<_> = (0..count)
        .map(|_| Peer {
            next: 0,
            ready_at: now,
            waiting: false,
            inbox: VecDeque::new(),
            received: BTreeMap::new(),
        })
        .collect();
    let mut steps = Steps::default();
    loop {
        // Queue arrivals before resuming peers at the same instant.
        for event in network.advance(now) {
            if let Event::Received {
                origin,
                recipient,
                tag,
                ..
            } = event
            {
                let id = u32::try_from(tag).expect("message IDs fit in a u32");
                peers[recipient].inbox.push_back((origin, id));
            }
        }

        // A peer blocked on a condition consumes one message per check.
        for (index, peer) in peers.iter_mut().enumerate() {
            let is_proposer = index == proposer_idx;
            while let Some((line, command)) = commands.get(peer.next) {
                if peer.ready_at > now {
                    break;
                }
                if peer.waiting {
                    let Some((from, id)) = peer.inbox.pop_front() else {
                        break;
                    };
                    peer.received.entry(id).or_default().insert(from);
                }

                // Self-delivery is immediate. The network charges only remote recipients.
                match command {
                    Command::Propose(..) | Command::Collect(..) if !is_proposer => {}
                    Command::Propose(id, size)
                    | Command::Broadcast(id, size)
                    | Command::Reply(id, size) => {
                        let recipients = if matches!(command, Command::Reply(..)) {
                            proposer_idx..proposer_idx + 1
                        } else {
                            0..count
                        };
                        let mut bytes = vec![0; size.unwrap_or(4).max(4)];
                        bytes[..4].copy_from_slice(&id.to_be_bytes());
                        let payload = IoBuf::from(bytes);
                        for to in recipients {
                            if index == to {
                                peer.received.entry(*id).or_default().insert(index);
                            } else {
                                network.send(
                                    &mut rng,
                                    index,
                                    to,
                                    u64::from(*id),
                                    payload.clone(),
                                    true,
                                );
                            }
                        }
                    }
                    _ => {
                        // A successful check is visible before its completion delay expires.
                        let (check, completion) = delays(command);
                        peer.ready_at = now + check;
                        peer.waiting =
                            !can_command_advance(command, is_proposer, count, &peer.received);
                        if peer.waiting {
                            continue;
                        }
                        steps.record(*line, regions[index], is_proposer, peer.ready_at);
                        peer.ready_at += completion;
                    }
                }
                peer.next += 1;
            }
        }

        // Only a delivery or the end of a processing delay can unblock a peer.
        if peers.iter().all(|peer| peer.next == commands.len()) {
            break;
        }
        let timers = peers
            .iter()
            .filter(|peer| peer.next < commands.len() && peer.ready_at > now)
            .map(|peer| peer.ready_at);
        now = timers
            .chain(network.next_event())
            .min()
            .expect("simulation stalled");
    }

    Simulation {
        proposer_idx,
        proposer_region: regions[proposer_idx].clone(),
        steps,
    }
}

/// Print results for a single simulation
fn print_simulation_results(result: &Simulation, task_content: &str) {
    println!(
        "{}",
        format!(
            "\nresults for proposer {} ({}):\n",
            result.proposer_idx, result.proposer_region
        )
        .bold()
        .cyan()
    );

    // Emit results
    let dsl_lines: Vec<String> = task_content.lines().map(|s| s.to_string()).collect();
    let mut wait_lines: Vec<usize> = result.steps.all.keys().cloned().collect();
    wait_lines.sort_unstable();
    let mut wait_idx = 0;
    for (i, line) in dsl_lines.iter().enumerate() {
        println!("{}", line.yellow());
        let line_num = i + 1;
        let is_collect = line.starts_with("collect");

        if wait_idx < wait_lines.len() && wait_lines[wait_idx] == line_num {
            // Print proposer latency if available
            if let Some(proposer_latency) = result.steps.proposer.get(&line_num) {
                let stat_line = format!("    [proposer] latency: {proposer_latency:.2}ms");
                println!("{}", stat_line.magenta());
            }

            // Print regional statistics for non-collect commands
            if !is_collect {
                print_regional_statistics(&result.steps, line_num);
            }
            wait_idx += 1;
        }
    }
}

/// Print regional statistics for a specific line
fn print_regional_statistics(steps: &Steps, line: usize) {
    let Some(regional) = steps.all.get(&line) else {
        return;
    };

    // Calculate statistics
    let mut stats: Vec<(String, f64, f64, f64)> = Vec::new();
    for (region, latencies) in regional.iter() {
        let mut lats = latencies.clone();
        let mean = mean(&lats);
        let median = median(&mut lats);
        let stdv = std_dev(&lats).unwrap_or(0.0);
        stats.push((region.clone(), mean, median, stdv));
    }
    stats.sort_by(|a, b| a.0.cmp(&b.0));
    for (region, mean, median, stdv) in stats {
        let stat_line = format!(
            "    [{region}] mean: {mean:.2}ms (stdv: {stdv:.2}ms) | median: {median:.2}ms",
        );
        println!("{}", stat_line.cyan());
    }
}

/// Print aggregated results across all simulations
fn print_aggregated_results(results: &[Simulation], task_content: &str) {
    println!("\n{}", "-".repeat(80).yellow());
    println!("{}", "\nresults:\n".bold().blue());

    // Emit results
    let (observations, proposer_observations) = aggregate_simulation_results(results);
    let dsl_lines: Vec<String> = task_content.lines().map(|s| s.to_string()).collect();
    let mut wait_lines: Vec<usize> = observations.keys().cloned().collect();
    wait_lines.sort_unstable();
    let mut wait_idx = 0;
    for (i, line) in dsl_lines.iter().enumerate() {
        println!("{}", line.green());
        let line_num = i + 1;
        let is_collect = line.starts_with("collect");

        if wait_idx < wait_lines.len() && wait_lines[wait_idx] == line_num {
            // Print aggregated proposer statistics
            print_aggregated_proposer_statistics(&proposer_observations, line_num);

            // Print aggregated regional and overall statistics for non-collect commands
            if !is_collect {
                print_aggregated_regional_statistics(&observations, line_num);
            }
            wait_idx += 1;
        }
    }
}

/// Aggregate results from all simulations
fn aggregate_simulation_results(
    results: &[Simulation],
) -> (Observations, BTreeMap<usize, Vec<f64>>) {
    let mut proposer_observations: BTreeMap<usize, Vec<f64>> = BTreeMap::new();
    let mut observations: Observations = BTreeMap::new();

    // Aggregate proposer latencies
    for result in results {
        for (&line, &lat) in result.steps.proposer.iter() {
            proposer_observations.entry(line).or_default().push(lat);
        }
    }

    // Aggregate wait latencies
    for result in results {
        for (line, regional) in result.steps.all.iter() {
            let all_regional = observations.entry(*line).or_default();
            for (region, lats) in regional.iter() {
                all_regional
                    .entry(region.clone())
                    .or_default()
                    .extend(lats.clone());
            }
        }
    }

    (observations, proposer_observations)
}

/// Print aggregated proposer statistics
fn print_aggregated_proposer_statistics(
    proposer_observations: &BTreeMap<usize, Vec<f64>>,
    line_num: usize,
) {
    // Determine if there are any observations for this line
    let Some(lats) = proposer_observations.get(&line_num) else {
        return;
    };
    if lats.is_empty() {
        return;
    }

    // Calculate statistics
    let mut lats_sorted = lats.clone();
    let mean = mean(lats);
    let median = median(&mut lats_sorted);
    let stdv = std_dev(lats).unwrap_or(0.0);
    let stat_line =
        format!("    [proposer] mean: {mean:.2}ms (stdv: {stdv:.2}ms) | median: {median:.2}ms");
    println!("{}", stat_line.magenta());
}

/// Print aggregated regional and overall statistics
fn print_aggregated_regional_statistics(observations: &Observations, line_num: usize) {
    // Determine if there are any observations for this line
    let Some(regional) = observations.get(&line_num) else {
        return;
    };
    let mut stats = Vec::new();
    let mut all_lats: Vec<f64> = Vec::new();

    // Calculate regional statistics
    for (region, latencies) in regional.iter() {
        let mut lats = latencies.clone();
        let mean = mean(&lats);
        let median = median(&mut lats);
        let stdv = std_dev(&lats).unwrap_or(0.0);
        stats.push((region.clone(), mean, median, stdv));
        all_lats.extend_from_slice(latencies);
    }

    // Print regional statistics
    stats.sort_by(|a, b| a.0.cmp(&b.0));
    for (region, mean, median, stdv) in stats {
        let stat_line = format!(
            "    [{region}] mean: {mean:.2}ms (stdv: {stdv:.2}ms) | median: {median:.2}ms",
        );
        println!("{}", stat_line.blue());
    }

    // Print overall statistics
    if !all_lats.is_empty() {
        let mut all_lats_sorted = all_lats.clone();
        let overall_mean = mean(&all_lats);
        let overall_median = median(&mut all_lats_sorted);
        let overall_std = std_dev(&all_lats).unwrap_or(0.0);
        let stat_line = format!(
            "    [all] mean: {overall_mean:.2}ms (stdv: {overall_std:.2}ms) | median: {overall_median:.2}ms"
        );
        println!("{}", stat_line.white());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn local_pair(egress_cap: Option<usize>) -> (Distribution, Latencies) {
        let region = String::from("local");
        let distribution = BTreeMap::from([(
            region.clone(),
            RegionConfig {
                count: 2,
                egress_cap,
                ingress_cap: None,
            },
        )]);
        let latencies = BTreeMap::from([(region.clone(), BTreeMap::from([(region, (0.0, 0.0))]))]);
        (distribution, latencies)
    }

    #[test]
    fn transmission_charges_the_declared_message_size() {
        // Two peers share a region with no propagation delay.
        let (distribution, latencies) = local_pair(Some(4));
        let commands = parse_task(
            "propose{0}\nwait{0, threshold=1}\nreply{1, size=8}\ncollect{1, threshold=2}",
        );

        // At 4 B/s the 4-byte proposal takes 1 s and the 8-byte reply takes 2 s.
        let result = run_single_simulation(0, &distribution, &commands, &latencies);
        assert_eq!(result.steps.all[&2]["local"], [0.0, 1000.0]);
        assert_eq!(result.steps.proposer[&4], 3000.0);
    }

    #[test]
    fn delays_keep_arrivals_queued_until_the_peer_can_process_them() {
        // The proposal arrives during the follower's first check.
        let (distribution, latencies) = local_pair(None);
        let commands = parse_task(
            "propose{0}\n\
             wait{0, threshold=1, delay=(2,3)}\n\
             reply{1}\n\
             collect{1, threshold=2, delay=(1,2)}\n\
             wait{0, threshold=1, delay=(1,0)} || wait{9, threshold=1, delay=(2,0)}",
        );
        let result = run_single_simulation(0, &distribution, &commands, &latencies);

        // Times in milliseconds. Both branches of the final check incur their delay.
        // proposer   2 + 3 -> 5   wait for reply -> 7 + 1 -> 8 + 2 -> 10 + 3 -> 13
        // follower   2 + 2 -> 4 + 3 -> reply at 7 -> 7 + 3 -> 10
        assert_eq!(result.steps.all[&2]["local"], [2.0, 4.0]);
        assert_eq!(result.steps.proposer[&4], 8.0);
        assert_eq!(result.steps.all[&5]["local"], [10.0, 13.0]);
    }

    #[test]
    fn repeatable_with_jitter_and_bandwidth_limits() {
        // The proposer sends across regions and shares its uplink across three sends.
        let distribution = ["eu-west-1", "us-east-1"]
            .into_iter()
            .map(|region| {
                (
                    region.to_owned(),
                    RegionConfig {
                        count: 2,
                        egress_cap: Some(1000),
                        ingress_cap: Some(500),
                    },
                )
            })
            .collect();
        let latencies = get_latency_data(false);
        let commands = parse_task(include_str!("../simplex_with_certificates.lazy"));

        // Compare all wait times, including those from non-proposers.
        let run = || run_single_simulation(2, &distribution, &commands, &latencies);
        let first = run();
        assert_eq!(first.steps.proposer.len(), 3);
        assert!(first.steps.proposer.values().any(|&ms| ms > 0.0));
        assert_eq!(first, run());
    }
}
