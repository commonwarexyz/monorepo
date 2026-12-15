//! Multi-headed chaos, slow-reader, and Byzantine edge-case tests for authenticated lookup.

use super::{
    Config, Network,
    tests::{MAX_MESSAGE_SIZE, keyed_peers},
    types as lookup_types,
};
use crate::{
    Address, AddressableManager, Blocker as _, Provider, Receiver, Recipients, Sender,
    TrackedPeers,
    authenticated::{
        MAX_PAYLOAD_OVERHEAD,
        data::Data,
        utils::{
            Attacks, assert_attacks, assert_closed_without_peer_payload, assert_mesh,
            confirm_live_peer, dial_as, listen_as, probe_closed, slow_handshakes, stall_handshakes,
            stall_writer, wait_closed, wait_for_release,
        },
    },
    block_peer,
};
use commonware_codec::Encode as _;
use commonware_cryptography::{Signer, ed25519};
use commonware_macros::{select, test_traced};
use commonware_runtime::{
    Clock, IoBuf, Metrics as _, Network as RNetwork, Quota, Sink, Spawner, Supervisor as _,
    deterministic,
    deterministic::network::{Behavior as NetBehavior, Link as NetLink},
    telemetry::metrics::metric_sum,
};
use commonware_utils::{NZDuration, NZU32, NZUsize, channel::oneshot, ordered::Map, sync::Mutex};
use rand_core::Rng;
use std::{
    collections::HashSet,
    future::pending,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

/// Runs a multi-headed lookup mesh through shaky links (asymmetric failures, blackholes,
/// partitions, offline flaps, latency/jitter spikes, tight bandwidth caps) and live host
/// crashes/restarts, verifying full-mesh recovery and deterministic execution.
#[test_traced]
fn test_multihead_chaos_shaky_network_and_crash_recovery() {
    const N: usize = 5;
    const CH: u64 = 0;
    const PROBE_TAG: u8 = 0xEE;

    let run_chaos = |seed: u64| {
        let cfg = deterministic::Config::default()
            .with_seed(seed)
            .with_timeout(Some(Duration::from_secs(180)));
        deterministic::Runner::new(cfg).orchestrate(|mut world| async move {
            let ips: Vec<IpAddr> = (1..=N)
                .map(|i| IpAddr::V4(Ipv4Addr::new(10, 1, 0, i as u8)))
                .collect();
            let addrs: Vec<SocketAddr> = ips.iter().map(|&ip| SocketAddr::new(ip, 8080)).collect();
            let hosts: Vec<_> = ips.iter().map(|&ip| world.host(ip)).collect();
            let signers: Vec<_> = (0..N)
                .map(|i| ed25519::PrivateKey::from_seed(1_000 + seed * 16 + i as u64))
                .collect();
            let pks: Vec<_> = signers.iter().map(|s| s.public_key()).collect();
            let full_map = Map::from_iter_dedup(
                pks.iter()
                    .cloned()
                    .zip(addrs.iter().copied().map(Address::Symmetric)),
            );

            // Configure realistic jittery full-mesh links with asymmetric bandwidth caps.
            let net = world.network();
            net.set_default_link(None);
            let base_link =
                NetLink::new(Duration::from_millis(25)).with_jitter(Duration::from_millis(15));
            for &from in &ips {
                for &to in &ips {
                    if from != to {
                        net.add_link(from, to, base_link).unwrap();
                    }
                }
            }
            for (i, &ip) in ips.iter().enumerate() {
                let cap = 32_000 + (i * 16_000);
                net.limit_bandwidth(ip, Some(cap), Some(cap));
            }

            let start_node =
                |host_ctx: deterministic::Context,
                 i: usize,
                 set_idx: u64,
                 peers: Map<ed25519::PublicKey, Address>| {
                    let mut cfg = Config::test(signers[i].clone(), addrs[i], MAX_MESSAGE_SIZE);
                    cfg.handshake_timeout = NZDuration!(Duration::from_secs(1));
                    cfg.dial_timeout = NZDuration!(Duration::from_secs(2));
                    cfg.peer_connection_cooldown = Duration::from_millis(100);
                    cfg.ping_frequency = NZDuration!(Duration::from_millis(500));
                    cfg.dial_frequency = NZDuration!(Duration::from_millis(100));
                    let (mut network, mut oracle) = Network::new(host_ctx.child("network"), cfg);
                    let (sender, receiver) = network.register(CH, Quota::per_second(NZU32!(200)));
                    oracle.track(set_idx, keyed_peers(peers));
                    network.start();
                    (oracle, sender, receiver)
                };

            let mut oracles = Vec::new();
            let mut senders = Vec::new();
            let mut receivers = Vec::new();
            for (i, host) in hosts.iter().enumerate() {
                let (o, s, r) = start_node(host.context(), i, 0, full_map.clone());
                oracles.push(o);
                senders.push(s);
                receivers.push(r);
            }

            // Shared state tracking which probes each host received, asserting payload integrity.
            let seen_probes: Vec<Arc<Mutex<HashSet<usize>>>> = (0..N)
                .map(|_| Arc::new(Mutex::new(HashSet::new())))
                .collect();
            let spawn_reader = |host_ctx: deterministic::Context,
                                mut rx: super::Receiver<ed25519::PublicKey>,
                                pks: Vec<ed25519::PublicKey>,
                                probes: Arc<Mutex<HashSet<usize>>>| {
                host_ctx.child("reader").spawn(move |_| async move {
                    while let Ok((from, payload)) = rx.recv().await {
                        let idx = pks
                            .iter()
                            .position(|pk| pk == &from)
                            .expect("unexpected unknown sender");
                        let bytes = payload.as_ref();
                        assert!(bytes.len() >= 2, "corrupt short payload");
                        assert_eq!(bytes[1] as usize, idx, "sender/payload mismatch");
                        if bytes[0] == PROBE_TAG {
                            probes.lock().insert(idx);
                        }
                    }
                });
            };
            for i in 0..N {
                let rx = receivers.remove(0);
                spawn_reader(hosts[i].context(), rx, pks.clone(), seen_probes[i].clone());
            }

            // Change links and peer sets while hosts crash and recover.
            let mut set_idx = 0u64;
            let mut active_partitions: Vec<(usize, usize)> = Vec::new();
            let mut offline_hosts: Vec<usize> = Vec::new();
            for round in 0..16u64 {
                // Send mixed small + multi-KB frames across all hosts.
                for (i, sender) in senders.iter_mut().enumerate() {
                    let mut small = vec![0x01, i as u8, round as u8];
                    small.extend_from_slice(&[i as u8; 32]);
                    let _ = sender.send(Recipients::All, small, round % 2 == 0);
                    let mut bulk = vec![0x02, i as u8, round as u8];
                    bulk.resize(4_096, (round as u8) ^ (i as u8));
                    let _ = sender.send(Recipients::All, bulk, false);
                }

                let a = (world.next_u32() as usize) % N;
                let b = (a + 1 + ((world.next_u32() as usize) % (N - 1))) % N;
                match world.next_u32() % 7 {
                    0 => {
                        // Asymmetric link failure (a -> b fails while b -> a still delivers).
                        let _ = net.update_link(
                            ips[a],
                            ips[b],
                            NetLink::ZERO.with_behavior(NetBehavior::Fail),
                        );
                    }
                    1 => {
                        // Transient blackhole on a -> b.
                        let _ = net.update_link(
                            ips[a],
                            ips[b],
                            NetLink::ZERO.with_behavior(NetBehavior::Blackhole),
                        );
                    }
                    2 => {
                        // Bidirectional partition.
                        net.partition(ips[a], ips[b]);
                        active_partitions.push((a, b));
                    }
                    3 => {
                        // Flip a host offline temporarily.
                        net.set_online(ips[a], false);
                        offline_hosts.push(a);
                    }
                    4 => {
                        // Extreme latency/jitter spike + bandwidth starvation.
                        let _ = net.update_link(
                            ips[a],
                            ips[b],
                            NetLink::new(Duration::from_millis(250))
                                .with_jitter(Duration::from_millis(120)),
                        );
                        net.limit_bandwidth(ips[a], Some(2_048), Some(2_048));
                    }
                    5 => {
                        // Heal partitions, bring hosts online and omit one peer from the next set.
                        for (x, y) in active_partitions.drain(..) {
                            net.heal(ips[x], ips[y]);
                        }
                        for h in offline_hosts.drain(..) {
                            net.set_online(ips[h], true);
                        }
                        set_idx += 1;
                        let drop_idx = (round as usize) % N;
                        let subset = Map::from_iter_dedup(
                            pks.iter()
                                .enumerate()
                                .filter(|(j, _)| *j != drop_idx)
                                .map(|(j, pk)| (pk.clone(), Address::Symmetric(addrs[j]))),
                        );
                        for oracle in &mut oracles {
                            oracle.track(set_idx, keyed_peers(subset.clone()));
                        }
                    }
                    _ => {
                        // Restore a previously degraded link back to Deliver.
                        let _ = net.update_link(ips[a], ips[b], base_link);
                        net.limit_bandwidth(ips[a], Some(64_000), Some(64_000));
                    }
                }

                // Crash and restart rotating hosts mid-chaos.
                if round == 6 || round == 11 {
                    let victim = if round == 6 { 3 } else { 4 };
                    hosts[victim].crash();
                    world.sleep(Duration::from_millis(150)).await;
                    let restarted_ctx = hosts[victim].restart();
                    set_idx += 1;
                    let (o, s, r) = start_node(restarted_ctx, victim, set_idx, full_map.clone());
                    oracles[victim] = o;
                    senders[victim] = s;
                    spawn_reader(
                        hosts[victim].context(),
                        r,
                        pks.clone(),
                        seen_probes[victim].clone(),
                    );
                    for (j, oracle) in oracles.iter_mut().enumerate() {
                        if j != victim {
                            oracle.track(set_idx, keyed_peers(full_map.clone()));
                        }
                    }
                }

                world.sleep(Duration::from_millis(250)).await;
            }

            // Heal the entire network and track the final full peer set on all hosts.
            for (x, y) in active_partitions.drain(..) {
                net.heal(ips[x], ips[y]);
            }
            for h in offline_hosts.drain(..) {
                net.set_online(ips[h], true);
            }
            for &from in &ips {
                net.limit_bandwidth(from, Some(128_000), Some(128_000));
                for &to in &ips {
                    if from != to {
                        net.update_link(from, to, base_link).unwrap();
                    }
                }
            }
            set_idx += 1;
            for oracle in &mut oracles {
                oracle.track(set_idx, keyed_peers(full_map.clone()));
            }

            // Require a fresh probe in each direction between every pair of honest peers.
            assert_mesh(
                &world,
                &mut senders,
                &seen_probes,
                (PROBE_TAG, Recipients::All),
                Duration::from_millis(200),
                Duration::from_secs(30),
                &format!("lookup chaos (seed {seed})"),
            )
            .await;

            world.auditor().state()
        })
    };

    let digest_1 = run_chaos(1);
    assert_eq!(digest_1, run_chaos(1), "chaos run must be deterministic");
    let _ = run_chaos(2);
    let _ = run_chaos(3);
}

/// Exercise four honest hosts under incomplete handshakes, malformed length prefixes,
/// empty claims, authenticated invalid payloads, ping floods and repeated reconnects.
/// A slow reader keeps its connection open under a tight ingress cap.
#[test_traced]
fn test_multihead_byzantine_adversaries_and_slow_peers() {
    const HONEST: usize = 4;
    const CH: u64 = 0;
    const DURING: u8 = 0xDA;
    const AFTER: u8 = 0xDD;

    let cfg = deterministic::Config::default()
        .with_seed(77)
        .with_timeout(Some(Duration::from_secs(120)));
    deterministic::Runner::new(cfg).orchestrate(|world| async move {
        let honest_ips: Vec<IpAddr> = (1..=HONEST)
            .map(|i| IpAddr::V4(Ipv4Addr::new(10, 2, 0, i as u8)))
            .collect();
        let honest_addrs: Vec<SocketAddr> = honest_ips
            .iter()
            .map(|&ip| SocketAddr::new(ip, 8080))
            .collect();
        let honest_hosts: Vec<_> = honest_ips.iter().map(|&ip| world.host(ip)).collect();

        // Use a distinct source IP for each adversary.
        let slowloris_host = world.host(IpAddr::V4(Ipv4Addr::new(10, 2, 0, 10)));
        let garbage_host = world.host(IpAddr::V4(Ipv4Addr::new(10, 2, 0, 11)));
        let byz_ip = IpAddr::V4(Ipv4Addr::new(10, 2, 0, 12));
        let slow_ip = IpAddr::V4(Ipv4Addr::new(10, 2, 0, 13));
        let byz_host = world.host(byz_ip);
        let slow_host = world.host(slow_ip);

        let net = world.network();
        let base_link =
            NetLink::new(Duration::from_millis(20)).with_jitter(Duration::from_millis(10));
        net.set_default_link(Some(base_link));

        // Choke the slow-reader's ingress to maximize outbound backpressure on honest senders.
        net.limit_bandwidth(slow_ip, Some(2_048), Some(2_048));

        let honest_signers: Vec<_> = (0..HONEST)
            .map(|i| ed25519::PrivateKey::from_seed(2_000 + i as u64))
            .collect();
        let byz_signer = ed25519::PrivateKey::from_seed(2_099);
        let slow_signer = ed25519::PrivateKey::from_seed(2_098);
        let honest_pks: Vec<_> = honest_signers.iter().map(|s| s.public_key()).collect();
        let byz_pk = byz_signer.public_key();
        let slow_pk = slow_signer.public_key();

        let mut entries: Vec<(ed25519::PublicKey, Address)> = honest_pks
            .iter()
            .cloned()
            .zip(honest_addrs.iter().copied().map(Address::Symmetric))
            .collect();
        entries.push((
            byz_pk.clone(),
            Address::Symmetric(SocketAddr::new(byz_ip, 8080)),
        ));

        // Keep honest dialers from reserving the slow reader's slot during
        // its single inbound handshake with each host.
        let inbound_only = Map::from_iter_dedup([(
            slow_pk.clone(),
            Address::Symmetric(SocketAddr::new(slow_ip, 8080)),
        )]);
        let peers = TrackedPeers::new(Map::from_iter_dedup(entries), inbound_only);

        let mut oracles = Vec::new();
        let mut senders = Vec::new();
        let during: [Arc<Mutex<HashSet<usize>>>; HONEST] = Default::default();
        let after: [Arc<Mutex<HashSet<usize>>>; HONEST] = Default::default();
        let byz_msgs_before_block = Arc::new(AtomicUsize::new(0));
        let byz_msgs_after_block = Arc::new(AtomicUsize::new(0));

        let byz_blocked = Arc::new(AtomicBool::new(false));

        for i in 0..HONEST {
            let mut cfg =
                Config::test(honest_signers[i].clone(), honest_addrs[i], MAX_MESSAGE_SIZE);

            // Admit unauthenticated Slowloris and garbage hosts past the IP check so they
            // exercise the handshake parser and timeout paths. IP filtering is
            // exercised in test_multihead_byzantine_protocol_edge_cases.
            cfg.bypass_ip_check = true;
            cfg.handshake_timeout = NZDuration!(Duration::from_millis(500));
            cfg.dial_timeout = NZDuration!(Duration::from_secs(1));
            cfg.peer_connection_cooldown = Duration::from_millis(100);
            cfg.max_concurrent_handshakes = NZU32!(16);
            cfg.ping_frequency = NZDuration!(Duration::from_millis(500));
            cfg.dial_frequency = NZDuration!(Duration::from_millis(100));
            let host_ctx = honest_hosts[i].context();
            let (mut network, mut oracle) = Network::new(host_ctx.child("network"), cfg);
            let (sender, mut receiver) = network.register(CH, Quota::per_second(NZU32!(200)));
            oracle.track(0, keyed_peers(peers.clone()));
            network.start();
            oracles.push(oracle);
            senders.push(sender);

            let honest_pks_c = honest_pks.clone();
            let byz_pk_c = byz_pk.clone();
            let slow_pk_c = slow_pk.clone();
            let during = during[i].clone();
            let after = after[i].clone();
            let blocked_flag = byz_blocked.clone();
            let before_hits = byz_msgs_before_block.clone();
            let blocked_hits = byz_msgs_after_block.clone();
            host_ctx.child("reader").spawn(move |_| async move {
                while let Ok((from, payload)) = receiver.recv().await {
                    if from == byz_pk_c {
                        if blocked_flag.load(Ordering::SeqCst) {
                            blocked_hits.fetch_add(1, Ordering::SeqCst);
                        } else {
                            before_hits.fetch_add(1, Ordering::SeqCst);
                        }
                        continue;
                    }
                    if from == slow_pk_c {
                        continue;
                    }
                    let idx = honest_pks_c
                        .iter()
                        .position(|pk| pk == &from)
                        .expect("untracked attacker delivered an application message");
                    let bytes = payload.as_ref();
                    assert!(bytes.len() >= 2 && bytes[1] as usize == idx);
                    match bytes[0] {
                        DURING => {
                            during.lock().insert(idx);
                        }
                        AFTER => {
                            after.lock().insert(idx);
                        }
                        _ => {}
                    }
                }
            });
        }

        // Keep incomplete handshakes open while other clients send malformed frames.
        let attacks = Attacks::default();
        let sl_handle = slow_handshakes(&slowloris_host, honest_addrs.clone(), &attacks);

        // Mix malformed length prefixes with arbitrary wire data.
        let gb_targets = honest_addrs.clone();
        let gb_rounds = attacks.rounds(12);
        let gb_handle = garbage_host
            .context()
            .child("garbage")
            .spawn(move |ctx| async move {
                for round in gb_rounds {
                    for &target in &gb_targets {
                        if let Ok((mut sink, _stream)) = ctx.dial(target).await {
                            let payload: Vec<u8> = match round % 3 {
                                0 => vec![0xFF, 0xFF, 0xFF, 0xFF, 0xDE, 0xAD, 0xBE, 0xEF],
                                1 => vec![0x00, 0x00, 0x00, 0x40, 0x01, 0x02],
                                _ => vec![0xAA; 64],
                            };
                            let _ = sink.send(IoBuf::from(payload)).await;
                        }
                    }
                    ctx.sleep(Duration::from_millis(120)).await;
                }
            });

        // Alternate malformed frames with control floods on authenticated connections.
        let byz_targets = honest_addrs.clone();
        let byz_pks = honest_pks.clone();
        let byz_rounds = attacks.rounds(8);
        let byz_handle = byz_host
            .context()
            .child("byzantine")
            .spawn(move |ctx| async move {
                for round in byz_rounds {
                    // Keep each receive half alive until replies to this round can arrive.
                    let mut readers = Vec::new();
                    for (i, &target) in byz_targets.iter().enumerate() {
                        let Some((mut tx, rx)) = dial_as(
                            ctx.child("dial"),
                            byz_signer.clone(),
                            target,
                            byz_pks[i].clone(),
                            MAX_MESSAGE_SIZE + MAX_PAYLOAD_OVERHEAD,
                        )
                        .await
                        else {
                            continue;
                        };
                        readers.push(rx);

                        match (round + i) % 5 {
                            0 => {
                                // Invalid Message discriminant (forces DecodeFailed disconnect).
                                let _ = tx.send(IoBuf::from(vec![0xFF, 0x01, 0x02])).await;
                            }
                            1 => {
                                // Ping flood well above ping_frequency / 2.
                                for _ in 0..10 {
                                    let _ = tx.send(lookup_types::Message::Ping.encode()).await;
                                }
                            }
                            2 => {
                                // Data on unregistered channel 999.
                                let bad_ch = lookup_types::Message::Data(Data {
                                    channel: 999,
                                    message: IoBuf::from(b"bad-channel".as_slice()),
                                });
                                let _ = tx.send(bad_ch.encode()).await;
                            }
                            3 => {
                                // Valid application frame on registered channel CH.
                                let good_ch = lookup_types::Message::Data(Data {
                                    channel: CH,
                                    message: IoBuf::from(b"from-byz".as_slice()),
                                });
                                let _ = tx.send(good_ch.encode()).await;
                            }
                            _ => {
                                // Close both halves immediately.
                                drop((tx, readers.pop()));
                            }
                        }
                    }
                    ctx.sleep(Duration::from_millis(250)).await;
                }
            });

        // Stop reading after authentication to fill the send windows.
        let slow_targets = honest_addrs.clone();
        let slow_pks = honest_pks.clone();
        let _slow_handle = slow_host
            .context()
            .child("slow_reader")
            .spawn(move |ctx| async move {
                let mut parked = Vec::new();
                for (i, &target) in slow_targets.iter().enumerate() {
                    if let Some((tx, rx)) = dial_as(
                        ctx.child("dial"),
                        slow_signer.clone(),
                        target,
                        slow_pks[i].clone(),
                        MAX_MESSAGE_SIZE + MAX_PAYLOAD_OVERHEAD,
                    )
                    .await
                    {
                        parked.push((tx, rx));
                    }
                }
                pending::<()>().await;
            });

        // Fill the slow reader's pipe while the other attacks run.
        for round in 0..12u8 {
            for (i, sender) in senders.iter_mut().enumerate() {
                let mut bulk = vec![0x01, i as u8, round];
                bulk.resize(8_192, round ^ (i as u8));
                let _ = sender.send(Recipients::All, bulk, false);
            }

            if round == 4 {
                // Require fresh delivery in every honest direction while all attackers run.
                assert_mesh(
                    &world,
                    &mut senders,
                    &during,
                    (DURING, Recipients::Some(honest_pks.clone())),
                    Duration::from_millis(200),
                    Duration::from_secs(10),
                    "lookup under attack",
                )
                .await;

                // Block the Byzantine peer on all honest hosts mid-attack, barrier on each
                // tracker's FIFO mailbox, and wait past link latency for any pre-block
                // in-flight frame to settle before arming the post-block assertion.
                for oracle in &mut oracles {
                    block_peer(oracle, byz_pk.clone());
                    let _ = oracle.peer_set(0).await;
                }
                world.sleep(Duration::from_millis(200)).await;
                byz_blocked.store(true, Ordering::SeqCst);
            }
            world.sleep(Duration::from_millis(250)).await;
        }

        // A delayed probe from the attack cannot satisfy the recovery round.
        attacks.finish_probes();
        sl_handle.await.unwrap();
        gb_handle.await.unwrap();
        byz_handle.await.unwrap();
        assert_attacks(&honest_hosts, &byz_pk, "ping", &slow_pk);

        // Each honest peer must hear a fresh probe from every other honest peer.
        assert_mesh(
            &world,
            &mut senders,
            &after,
            (AFTER, Recipients::Some(honest_pks)),
            Duration::from_millis(200),
            Duration::from_secs(20),
            "lookup after attacks",
        )
        .await;
        assert!(
            byz_msgs_before_block.load(Ordering::SeqCst) > 0,
            "Byzantine peer never delivered a pre-block message"
        );
        assert_eq!(
            byz_msgs_after_block.load(Ordering::SeqCst),
            0,
            "blocked Byzantine peer delivered messages after block()"
        );
    });
}

/// Blocking a slow reader interrupts a pending write and releases its reservation.
/// The old connection must stop delivering application frames by the time it is released.
#[test_traced]
fn test_multihead_block_kills_stalled_slow_reader() {
    let cfg = deterministic::Config::default()
        .with_seed(101)
        .with_timeout(Some(Duration::from_secs(30)));
    deterministic::Runner::new(cfg).orchestrate(|world| async move {
        let ip_a = IpAddr::V4(Ipv4Addr::new(10, 5, 0, 1));
        let ip_b = IpAddr::V4(Ipv4Addr::new(10, 5, 0, 2));
        let addr_a = SocketAddr::new(ip_a, 8080);
        let addr_b = SocketAddr::new(ip_b, 8080);
        let host_a = world.host(ip_a);
        let host_b = world.host(ip_b);
        let net = world.network();

        let signer_a = ed25519::PrivateKey::from_seed(5001);
        let signer_b = ed25519::PrivateKey::from_seed(5002);
        let pk_a = signer_a.public_key();
        let pk_b = signer_b.public_key();

        let peer_map = Map::from_iter_dedup([
            (pk_a.clone(), Address::Symmetric(addr_a)),
            (pk_b.clone(), Address::Symmetric(addr_b)),
        ]);

        // Bind B synchronously before starting A so A dials B with zero readiness sleeps.
        let ctx_b = host_b.context();
        let mut listener_b = ctx_b.bind(addr_b).await.unwrap();

        let (armed_tx, armed_rx) = oneshot::channel();
        let (blocked_tx, blocked_rx) = oneshot::channel();
        let (closed_tx, closed_rx) = oneshot::channel::<()>();

        let pk_a_c = pk_a.clone();
        let _peer_b = ctx_b.child("slow_reader_b").spawn(move |ctx| async move {
            // Accept the initial connection before exchanging application frames.
            let (peer, mut tx_b, mut rx_b) = listen_as(
                ctx.child("upgrade_1"),
                &mut listener_b,
                signer_b.clone(),
                MAX_MESSAGE_SIZE + MAX_PAYLOAD_OVERHEAD,
            )
            .await;
            assert_eq!(peer, pk_a_c);

            // Prove B->A and A->B are live, then stop reading rx_b completely.
            let hello = lookup_types::Message::Data(Data {
                channel: 0,
                message: IoBuf::from(b"before-block".as_slice()),
            });
            tx_b.send(hello.encode()).await.unwrap();
            let _ = rx_b.recv().await.unwrap();
            let _ = armed_tx.send(tx_b);

            // Wait for the controller to observe the old connection's release.
            let tx_b = blocked_rx.await.unwrap();
            let after = lookup_types::Message::Data(Data {
                channel: 0,
                message: IoBuf::from(b"after-block".as_slice()),
            });
            probe_closed(tx_b, rx_b, after, closed_tx).await;

            // After block_duration expires, A must be able to dial B again (proving the
            // reservation held by the killed peer task was released).
            let (peer, mut tx_b2, _rx_b2) = listen_as(
                ctx.child("upgrade_2"),
                &mut listener_b,
                signer_b,
                MAX_MESSAGE_SIZE + MAX_PAYLOAD_OVERHEAD,
            )
            .await;
            assert_eq!(peer, pk_a_c);
            let after_unblock = lookup_types::Message::Data(Data {
                channel: 0,
                message: IoBuf::from(b"after-unblock".as_slice()),
            });
            tx_b2.send(after_unblock.encode()).await.unwrap();
            pending::<()>().await;
        });

        let mut cfg_a = Config::test(signer_a, addr_a, MAX_MESSAGE_SIZE);
        let block_duration = Duration::from_millis(500);
        cfg_a.block_duration = block_duration;
        cfg_a.peer_connection_cooldown = Duration::from_millis(50);
        cfg_a.dial_frequency = NZDuration!(Duration::from_millis(50));
        let (mut net_a, mut oracle_a) = Network::new(host_a.context().child("network"), cfg_a);
        let (mut sender_a, mut receiver_a) = net_a.register(0, Quota::per_second(NZU32!(100)));
        oracle_a.track(0, keyed_peers(peer_map));
        net_a.start();

        // Confirm that both directions carry application data.
        let (from, payload) = receiver_a.recv().await.unwrap();
        assert_eq!(from, pk_b);
        assert_eq!(payload.as_ref(), b"before-block");
        let sent = sender_a.send(Recipients::One(pk_b.clone()), b"arm".as_slice(), true);
        assert_eq!(sent, vec![pk_b.clone()]);
        let mut tx_b = armed_rx.await.unwrap();

        // Hold one authenticated frame across the unread socket window.
        stall_writer(
            &net,
            &host_a,
            &mut sender_a,
            &pk_b,
            vec![0xAB; 96 * 1024],
            1,
        )
        .await;

        // The connection must still carry a fresh B-to-A frame after the window fills.
        confirm_live_peer(&mut tx_b, &mut receiver_a, &pk_b).await;

        // Subscribe after the block so the first snapshot confirms the tracker applied it.
        let block_time = world.current();
        block_peer(&mut oracle_a, pk_b.clone());
        let mut blocked = oracle_a.blocked();
        assert!(blocked.recv().await.unwrap().position(&pk_b).is_some());

        // Check the old socket within the same 50 ms budget as the release.
        wait_for_release(&host_a, &pk_b, block_time).await;
        let _ = blocked_tx.send(tx_b);
        assert_closed_without_peer_payload(
            &world,
            &mut receiver_a,
            &pk_b,
            closed_rx,
            block_time,
            "lookup blocked slow-reader",
        )
        .await;

        // A can dial B again when the block expires.
        let (from, payload) = receiver_a.recv().await.unwrap();
        assert_eq!(from, pk_b);
        assert_eq!(payload.as_ref(), b"after-unblock");
        assert!(world.current() >= block_time + block_duration);
    });
}

/// Checks inbound admission, malformed frames, handshake timeouts and eviction of a
/// stalled peer while the honest peers continue to exchange application messages.
#[test_traced]
fn test_multihead_byzantine_protocol_edge_cases() {
    const LIMIT: u32 = 1_024;

    let cfg = deterministic::Config::default()
        .with_seed(202)
        .with_timeout(Some(Duration::from_secs(60)));
    deterministic::Runner::new(cfg).orchestrate(|world| async move {
        let ip_a = IpAddr::V4(Ipv4Addr::new(10, 8, 0, 1));
        let ip_b = IpAddr::V4(Ipv4Addr::new(10, 8, 0, 2));
        let ip_byz = IpAddr::V4(Ipv4Addr::new(10, 8, 0, 10));
        let ip_spoof = IpAddr::V4(Ipv4Addr::new(10, 8, 0, 11));
        let ip_sec = IpAddr::V4(Ipv4Addr::new(10, 8, 0, 12));
        let addr_a = SocketAddr::new(ip_a, 8080);
        let addr_b = SocketAddr::new(ip_b, 8080);
        let addr_byz = SocketAddr::new(ip_byz, 8080);
        let addr_sec = SocketAddr::new(ip_sec, 8080);

        let host_a = world.host(ip_a);
        let host_b = world.host(ip_b);
        let host_byz = world.host(ip_byz);
        let host_spoof = world.host(ip_spoof);
        let host_sec = world.host(ip_sec);
        let net = world.network();

        let signer_a = ed25519::PrivateKey::from_seed(8001);
        let signer_b = ed25519::PrivateKey::from_seed(8002);
        let signer_byz = ed25519::PrivateKey::from_seed(8003);
        let signer_sec = ed25519::PrivateKey::from_seed(8004);
        let pk_a = signer_a.public_key();
        let pk_b = signer_b.public_key();
        let pk_byz = signer_byz.public_key();
        let pk_sec = signer_sec.public_key();

        // A accepts these identities inbound. Its dialer cannot race their admission checks.
        let inbound_only = Map::from_iter_dedup([
            (pk_byz.clone(), Address::Symmetric(addr_byz)),
            (pk_sec.clone(), Address::Symmetric(addr_sec)),
        ]);
        let honest_only_map = Map::from_iter_dedup([
            (pk_a.clone(), Address::Symmetric(addr_a)),
            (pk_b.clone(), Address::Symmetric(addr_b)),
        ]);

        let make_cfg = |signer: ed25519::PrivateKey, addr: SocketAddr| {
            let mut c = Config::test(signer, addr, LIMIT);
            c.bypass_ip_check = false;
            c.tracked_peer_sets = NZUsize!(2);
            c.max_concurrent_handshakes = NZU32!(4);
            c.handshake_timeout = NZDuration!(Duration::from_millis(300));
            c.dial_timeout = NZDuration!(Duration::from_millis(400));
            c.peer_connection_cooldown = Duration::from_millis(50);
            c.dial_frequency = NZDuration!(Duration::from_millis(50));
            c.allowed_handshake_rate_per_ip = Quota::per_second(NZU32!(100));
            c.allowed_handshake_rate_per_subnet = Quota::per_second(NZU32!(100));
            c
        };

        let (mut net_a, mut oracle_a) = Network::new(
            host_a.context().child("network"),
            make_cfg(signer_a.clone(), addr_a),
        );
        let (mut sender_a, mut receiver_a) = net_a.register(0, Quota::per_second(NZU32!(500)));
        oracle_a.track(
            0,
            keyed_peers(TrackedPeers::new(honest_only_map.clone(), inbound_only)),
        );
        net_a.start();

        let (mut net_b, mut oracle_b) = Network::new(
            host_b.context().child("network"),
            make_cfg(signer_b.clone(), addr_b),
        );
        let (mut sender_b, mut receiver_b) = net_b.register(0, Quota::per_second(NZU32!(500)));
        oracle_b.track(0, keyed_peers(honest_only_map.clone()));
        net_b.start();

        // Wait for honest A <-> B to connect by exchanging an initial probe.
        let mut got_a_from_b = false;
        let mut got_b_from_a = false;
        while !(got_a_from_b && got_b_from_a) {
            if !got_b_from_a {
                let _ = sender_a.send(Recipients::One(pk_b.clone()), b"hi-b".as_slice(), true);
            }
            if !got_a_from_b {
                let _ = sender_b.send(Recipients::One(pk_a.clone()), b"hi-a".as_slice(), true);
            }
            select! {
                msg = receiver_a.recv() => {
                    let (from, body) = msg.unwrap();
                    if from == pk_b && body.as_ref() == b"hi-a" {
                        got_a_from_b = true;
                    }
                },
                msg = receiver_b.recv() => {
                    let (from, body) = msg.unwrap();
                    if from == pk_a && body.as_ref() == b"hi-b" {
                        got_b_from_a = true;
                    }
                },
                _ = world.sleep(Duration::from_millis(20)) => {},
            }
        }

        let ctx_spoof = host_spoof.context();
        let ctx_byz = host_byz.context();
        let ctx_sec = host_sec.context();

        // An unregistered IP is blocked by the listener before the key is considered.
        let server = host_a.context();
        let blocked = || metric_sum(&server.encode(), "handshakes_blocked_total", &[]);
        let before = blocked();
        assert!(
            dial_as(
                ctx_spoof.child("spoof_byz"),
                signer_byz.clone(),
                addr_a,
                pk_a.clone(),
                LIMIT + MAX_PAYLOAD_OVERHEAD,
            )
            .await
            .is_none(),
            "unregistered IP must be rejected when bypass_ip_check=false"
        );
        assert!(
            dial_as(
                ctx_spoof.child("spoof_b"),
                signer_b.clone(),
                addr_a,
                pk_a.clone(),
                LIMIT + MAX_PAYLOAD_OVERHEAD,
            )
            .await
            .is_none(),
            "unregistered IP spoofing honest peer must be rejected"
        );

        let after = blocked();
        assert_eq!(after, before + 2.0);

        // A registered IP claiming a disconnected peer must match its registered egress IP.
        assert!(
            dial_as(
                ctx_byz.child("spoof_sec_from_reg"),
                signer_sec.clone(),
                addr_a,
                pk_a.clone(),
                LIMIT + MAX_PAYLOAD_OVERHEAD,
            )
            .await
            .is_none(),
            "peer dialing with disconnected sec's key from Byz's IP must fail IP check"
        );
        assert_eq!(blocked(), after, "the listener blocked a registered IP");

        // From its registered IP, the secondary must deliver an empty application message.
        let (mut tx, mut rx) = dial_as(
            ctx_sec.child("sec_control"),
            signer_sec.clone(),
            addr_a,
            pk_a.clone(),
            LIMIT + MAX_PAYLOAD_OVERHEAD,
        )
        .await
        .expect("secondary handshake from its registered IP");
        tx.send(
            lookup_types::Message::Data(Data {
                channel: 0,
                message: IoBuf::from(b"".as_slice()),
            })
            .encode(),
        )
        .await
        .unwrap();

        // A failed reservation closes the socket. Only B's initial probes can precede delivery.
        let delivery = async {
            loop {
                let (from, body) = receiver_a.recv().await.unwrap();
                if from == pk_sec {
                    break body;
                }
                assert_eq!((from, body.as_ref()), (pk_b.clone(), b"hi-a".as_slice()));
            }
        };
        select! {
            body = delivery => assert!(body.is_empty()),
            _ = async { while rx.recv().await.is_ok() {} } => {
                panic!("secondary disconnected before its message reached A");
            },
        }
        drop((tx, rx));

        // Only the disconnected secondary above isolates the source-IP check.
        // B is already connected, and the listener always rejects its own key.
        assert!(
            dial_as(
                ctx_byz.child("spoof_b_from_reg"),
                signer_b.clone(),
                addr_a,
                pk_a.clone(),
                LIMIT + MAX_PAYLOAD_OVERHEAD,
            )
            .await
            .is_none(),
            "a second session for B must be refused"
        );
        assert!(
            dial_as(
                ctx_byz.child("spoof_self"),
                signer_a.clone(),
                addr_a,
                pk_a.clone(),
                LIMIT + MAX_PAYLOAD_OVERHEAD,
            )
            .await
            .is_none(),
            "peer claiming A's own key must be rejected"
        );

        // A valid application probe proves admission on the connection under test.
        let admitted =
            async |label: &'static str, receiver: &mut super::Receiver<ed25519::PublicKey>| {
                world.sleep(Duration::from_millis(60)).await;
                let (mut tx, rx) = dial_as(
                    ctx_byz.child(label),
                    signer_byz.clone(),
                    addr_a,
                    pk_a.clone(),
                    LIMIT + MAX_PAYLOAD_OVERHEAD,
                )
                .await
                .expect("attacker handshake");
                tx.send(
                    lookup_types::Message::Data(Data {
                        channel: 0,
                        message: IoBuf::from(label.as_bytes()),
                    })
                    .encode(),
                )
                .await
                .unwrap();
                let (from, body) = receiver.recv().await.unwrap();
                assert_eq!((from, body.as_ref()), (pk_byz.clone(), label.as_bytes()));
                (tx, rx)
            };

        // Exact payload bounds use a client with enough headroom to send the oversized frame.
        let (mut tx, rx) = dial_as(
            ctx_byz.child("bounds"),
            signer_byz.clone(),
            addr_a,
            pk_a.clone(),
            LIMIT + MAX_PAYLOAD_OVERHEAD + 64,
        )
        .await
        .expect("bounds handshake");

        // Exact max_message_size (1024 bytes).
        let exact = vec![0x42u8; LIMIT as usize];
        tx.send(
            lookup_types::Message::Data(Data {
                channel: 0,
                message: IoBuf::from(exact.clone()),
            })
            .encode(),
        )
        .await
        .unwrap();
        let (from, body) = receiver_a.recv().await.unwrap();
        assert_eq!(from, pk_byz);
        assert_eq!(body.as_ref(), exact.as_slice());

        // max_message_size + 1 (1025 bytes) must disconnect Byz and NOT deliver.
        let oversized = vec![0x43u8; LIMIT as usize + 1];
        tx.send(
            lookup_types::Message::Data(Data {
                channel: 0,
                message: IoBuf::from(oversized),
            })
            .encode(),
        )
        .await
        .unwrap();
        wait_closed(&world, rx, "oversized payload (LIMIT + 1)").await;
        drop(tx);

        // An unregistered channel ends the connection before the next message.
        let (mut tx, rx) = admitted("bad_chan", &mut receiver_a).await;
        tx.send(
            lookup_types::Message::Data(Data {
                channel: u64::MAX,
                message: IoBuf::from(b"bad-ch".as_slice()),
            })
            .encode(),
        )
        .await
        .unwrap();
        let _ = tx
            .send(
                lookup_types::Message::Data(Data {
                    channel: 0,
                    message: IoBuf::from(b"never-deliver".as_slice()),
                })
                .encode(),
            )
            .await;
        wait_closed(&world, rx, "unregistered channel u64::MAX").await;
        drop(tx);

        // Empty frames and unknown discriminants terminate the connection.
        for (tag, bad_frame) in [
            ("empty decoded message frame", b"".as_slice()),
            ("invalid wire discriminant 0xFF", &[0xFFu8][..]),
        ] {
            let (mut tx, rx) = admitted("bad_disc", &mut receiver_a).await;
            tx.send(IoBuf::from(bad_frame)).await.unwrap();
            wait_closed(&world, rx, tag).await;
            drop(tx);
        }

        // Ten dials compete for four handshakes and one routed connection.
        world.sleep(Duration::from_millis(60)).await;
        let mut race_handles = Vec::new();
        for k in 0..10usize {
            let ctx_k = ctx_byz.child("race").with_attribute("k", k);
            let signer_k = signer_byz.clone();
            let pk_a_k = pk_a.clone();
            race_handles.push(ctx_k.spawn(move |c| {
                dial_as(c, signer_k, addr_a, pk_a_k, LIMIT + MAX_PAYLOAD_OVERHEAD)
            }));
        }
        let mut race_conns = Vec::new();
        for h in race_handles {
            if let Some(conn) = h.await.unwrap() {
                race_conns.push(conn);
            }
        }
        assert!(
            race_conns.len() >= 2,
            "duplicate handshakes must reach the reservation race"
        );

        // A second routed probe would precede the next admission marker on receiver_a.
        for (tx, _) in &mut race_conns {
            let _ = tx
                .send(
                    lookup_types::Message::Data(Data {
                        channel: 0,
                        message: IoBuf::from(b"race-ok".as_slice()),
                    })
                    .encode(),
                )
                .await;
        }
        let (from, body) = receiver_a.recv().await.unwrap();
        assert_eq!(from, pk_byz);
        assert_eq!(body.as_ref(), b"race-ok");
        drop(race_conns);

        // All inbound slots must recover while the original clients keep their sockets.
        let slow_held = stall_handshakes(&host_a.context(), [&ctx_byz, &ctx_byz], addr_a).await;
        let sec_after_sl = dial_as(
            ctx_sec.child("sec_after_sl"),
            signer_sec.clone(),
            addr_a,
            pk_a.clone(),
            LIMIT + MAX_PAYLOAD_OVERHEAD,
        )
        .await
        .expect("inbound handshake after recovery");
        drop((sec_after_sl, slow_held));

        // Confirm the slow peer is routed before testing peer-set eviction.
        let (mut tx, mut rx) = admitted("evict_slow", &mut receiver_a).await;

        // Arm A->Byz, drain the single arm frame, then stop reading rx completely.
        assert_eq!(
            sender_a.send(Recipients::One(pk_byz.clone()), b"arm".as_slice(), true),
            vec![pk_byz.clone()]
        );
        let _ = rx.recv().await.unwrap();

        stall_writer(
            &net,
            &host_a,
            &mut sender_a,
            &pk_byz,
            vec![0x77; LIMIT as usize],
            100,
        )
        .await;

        confirm_live_peer(&mut tx, &mut receiver_a, &pk_byz).await;

        // Two new sets evict the last set that contains the slow peer.
        let evict_time = world.current();
        oracle_a.track(1, keyed_peers(honest_only_map.clone()));
        oracle_a.track(2, keyed_peers(honest_only_map));
        assert!(oracle_a.peer_set(2).await.is_some());

        // Check the old socket within the same 50 ms budget as the release.
        wait_for_release(&host_a, &pk_byz, evict_time).await;
        let (closed_tx, closed_rx) = oneshot::channel::<()>();
        let _evict_probe = ctx_byz.child("evict_probe").spawn(move |_| async move {
            let after = lookup_types::Message::Data(Data {
                channel: 0,
                message: IoBuf::from(b"after-evict".as_slice()),
            });
            probe_closed(tx, rx, after, closed_tx).await;
        });
        assert_closed_without_peer_payload(
            &world,
            &mut receiver_a,
            &pk_byz,
            closed_rx,
            evict_time,
            "lookup evicted slow-reader",
        )
        .await;

        // Require fresh messages in both directions between A and B.
        assert_eq!(
            sender_a.send(Recipients::One(pk_b.clone()), b"honest-a".as_slice(), true),
            vec![pk_b.clone()]
        );
        assert_eq!(
            sender_b.send(Recipients::One(pk_a.clone()), b"honest-b".as_slice(), true),
            vec![pk_a.clone()]
        );
        loop {
            let (from_b, body_b) = receiver_b.recv().await.unwrap();
            if from_b == pk_a && body_b.as_ref() == b"hi-b" {
                continue;
            }
            assert_eq!((from_b, body_b.as_ref()), (pk_a, b"honest-a".as_slice()));
            break;
        }
        loop {
            let (from_a, body_a) = receiver_a.recv().await.unwrap();
            if from_a == pk_b && body_a.as_ref() == b"hi-a" {
                continue;
            }
            assert_eq!((from_a, body_a.as_ref()), (pk_b, b"honest-b".as_slice()));
            break;
        }
    });
}
