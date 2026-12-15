//! Multi-headed chaos, slow-reader, IP-migration, and Byzantine edge-case tests for authenticated discovery.

use super::{
    Config, Network,
    tests::{MAX_MESSAGE_SIZE, keyed_peers},
    types as discovery_types,
};
use crate::{
    Blocker as _, Manager, Provider, Receiver, Recipients, Sender,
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
use commonware_codec::{Decode as _, Encode as _, FixedSize as _};
use commonware_cryptography::{Signer, ed25519};
use commonware_macros::{select, test_traced};
use commonware_runtime::{
    Clock, IoBuf, Network as RNetwork, Quota, Sink as _, Spawner, Supervisor as _, deterministic,
    deterministic::network::{Behavior as NetBehavior, Link as NetLink},
};
use commonware_utils::{
    NZDuration, NZU32, NZUsize, SystemTimeExt as _, bitmap::BitMap, channel::oneshot, ordered::Set,
    sync::Mutex, union,
};
use rand_core::Rng;
use std::{
    collections::HashSet,
    future::pending,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

fn sign_info(
    ns: &[u8],
    signer: &ed25519::PrivateKey,
    name: ed25519::PublicKey,
    addr: SocketAddr,
    ts: u64,
) -> discovery_types::Info<ed25519::PublicKey> {
    discovery_types::Info::sign(name, ns, addr, ts, |namespace, bytes| {
        signer.sign(namespace, bytes)
    })
}

/// Runs a 5-host discovery mesh through asymmetric link failures, blackholes, partitions,
/// offline flaps, jitter/bandwidth throttling, and live crashes/restarts of both the
/// bootstrapper and a regular peer, verifying full-mesh discovery and determinism.
#[test_traced]
fn test_multihead_chaos_shaky_network_and_bootstrapper_crash() {
    const N: usize = 5;
    const CH: u64 = 0;
    const PROBE_TAG: u8 = 0xCC;

    let run_chaos = |seed: u64| {
        let cfg = deterministic::Config::default()
            .with_seed(seed)
            .with_timeout(Some(Duration::from_secs(240)));
        deterministic::Runner::new(cfg).orchestrate(|mut world| async move {
            let ips: Vec<IpAddr> = (1..=N)
                .map(|i| IpAddr::V4(Ipv4Addr::new(10, 3, 0, i as u8)))
                .collect();
            let addrs: Vec<SocketAddr> = ips.iter().map(|&ip| SocketAddr::new(ip, 9000)).collect();
            let hosts: Vec<_> = ips.iter().map(|&ip| world.host(ip)).collect();
            let signers: Vec<_> = (0..N)
                .map(|i| ed25519::PrivateKey::from_seed(3_000 + seed * 16 + i as u64))
                .collect();
            let names: Vec<_> = signers.iter().map(|s| s.public_key()).collect();
            let full_set = Set::try_from(names.clone()).unwrap();

            let net = world.network();
            net.set_default_link(None);
            let base_link =
                NetLink::new(Duration::from_millis(20)).with_jitter(Duration::from_millis(12));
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

            let start_node = |host_ctx: deterministic::Context,
                              i: usize,
                              set_idx: u64,
                              peers: Set<ed25519::PublicKey>| {
                let bootstrappers = if i == 0 {
                    Vec::new()
                } else {
                    vec![(names[0].clone(), addrs[0].into())]
                };
                let mut cfg = Config::test(
                    signers[i].clone(),
                    addrs[i],
                    bootstrappers,
                    MAX_MESSAGE_SIZE,
                );
                cfg.handshake_timeout = NZDuration!(Duration::from_secs(1));
                cfg.dial_timeout = NZDuration!(Duration::from_secs(2));
                cfg.peer_connection_cooldown = Duration::from_millis(100);
                cfg.dial_frequency = NZDuration!(Duration::from_millis(100));
                cfg.gossip_bit_vec_frequency = NZDuration!(Duration::from_millis(400));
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
                let (o, s, r) = start_node(host.context(), i, 0, full_set.clone());
                oracles.push(o);
                senders.push(s);
                receivers.push(r);
            }

            let seen_probes: Vec<Arc<Mutex<HashSet<usize>>>> = (0..N)
                .map(|_| Arc::new(Mutex::new(HashSet::new())))
                .collect();
            let spawn_reader = |host_ctx: deterministic::Context,
                                mut rx: super::Receiver<ed25519::PublicKey>,
                                names: Vec<ed25519::PublicKey>,
                                probes: Arc<Mutex<HashSet<usize>>>| {
                host_ctx.child("reader").spawn(move |_| async move {
                    while let Ok((from, payload)) = rx.recv().await {
                        let idx = names
                            .iter()
                            .position(|pk| pk == &from)
                            .expect("unexpected unknown sender");
                        let bytes = payload.as_ref();
                        assert!(bytes.len() >= 2 && bytes[1] as usize == idx);
                        if bytes[0] == PROBE_TAG {
                            probes.lock().insert(idx);
                        }
                    }
                });
            };
            for i in 0..N {
                let rx = receivers.remove(0);
                spawn_reader(
                    hosts[i].context(),
                    rx,
                    names.clone(),
                    seen_probes[i].clone(),
                );
            }

            // Change links and peer sets while hosts crash and recover.
            let mut set_idx = 0u64;
            let mut active_partitions: Vec<(usize, usize)> = Vec::new();
            let mut offline_hosts: Vec<usize> = Vec::new();
            for round in 0..14u64 {
                for (i, sender) in senders.iter_mut().enumerate() {
                    let mut bulk = vec![0x01, i as u8, round as u8];
                    bulk.resize(2_048, (round as u8) ^ (i as u8));
                    let _ = sender.send(Recipients::All, bulk, round % 2 == 0);
                }

                let a = (world.next_u32() as usize) % N;
                let b = (a + 1 + ((world.next_u32() as usize) % (N - 1))) % N;
                match world.next_u32() % 6 {
                    0 => {
                        let _ = net.update_link(
                            ips[a],
                            ips[b],
                            NetLink::ZERO.with_behavior(NetBehavior::Fail),
                        );
                    }
                    1 => {
                        let _ = net.update_link(
                            ips[a],
                            ips[b],
                            NetLink::ZERO.with_behavior(NetBehavior::Blackhole),
                        );
                    }
                    2 => {
                        net.partition(ips[a], ips[b]);
                        active_partitions.push((a, b));
                    }
                    3 => {
                        net.set_online(ips[a], false);
                        offline_hosts.push(a);
                    }
                    4 => {
                        let _ = net.update_link(
                            ips[a],
                            ips[b],
                            NetLink::new(Duration::from_millis(200))
                                .with_jitter(Duration::from_millis(100)),
                        );
                        net.limit_bandwidth(ips[a], Some(2_048), Some(2_048));
                    }
                    _ => {
                        for (x, y) in active_partitions.drain(..) {
                            net.heal(ips[x], ips[y]);
                        }
                        for h in offline_hosts.drain(..) {
                            net.set_online(ips[h], true);
                        }
                        let _ = net.update_link(ips[a], ips[b], base_link);
                        net.limit_bandwidth(ips[a], Some(64_000), Some(64_000));
                    }
                }

                if round == 5 || round == 10 {
                    // Crash and restart bootstrapper (0) at round 5 and peer (3) at round 10.
                    let victim = if round == 5 { 0 } else { 3 };
                    hosts[victim].crash();
                    world.sleep(Duration::from_millis(200)).await;
                    let restarted_ctx = hosts[victim].restart();
                    set_idx += 1;
                    let (o, s, r) = start_node(restarted_ctx, victim, set_idx, full_set.clone());
                    oracles[victim] = o;
                    senders[victim] = s;
                    spawn_reader(
                        hosts[victim].context(),
                        r,
                        names.clone(),
                        seen_probes[victim].clone(),
                    );
                    for (j, oracle) in oracles.iter_mut().enumerate() {
                        if j != victim {
                            oracle.track(set_idx, keyed_peers(full_set.clone()));
                        }
                    }
                }

                world.sleep(Duration::from_millis(300)).await;
            }

            // Heal network and track final peer set on all hosts.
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
                oracle.track(set_idx, keyed_peers(full_set.clone()));
            }

            // Every honest peer must discover and receive a fresh probe from every other peer.
            assert_mesh(
                &world,
                &mut senders,
                &seen_probes,
                (PROBE_TAG, Recipients::All),
                Duration::from_millis(250),
                Duration::from_secs(45),
                &format!("discovery chaos (seed {seed})"),
            )
            .await;

            world.auditor().state()
        })
    };

    let digest_7 = run_chaos(7);
    assert_eq!(
        digest_7,
        run_chaos(7),
        "discovery chaos run must be deterministic"
    );
    let _ = run_chaos(8);
}

/// Attacks a 4-host discovery mesh with Slowloris handshakes, raw wire garbage, an
/// authenticated Byzantine peer sending duplicate/mismatched greetings, future-timestamped
/// PeerInfo, BitVec floods, and invalid frames, plus an authenticated slow-reader peer.
#[test_traced]
fn test_multihead_byzantine_gossip_flood_and_slow_peers() {
    const HONEST: usize = 4;
    const CH: u64 = 0;
    const DURING: u8 = 0xDA;
    const AFTER: u8 = 0xBB;

    let cfg = deterministic::Config::default()
        .with_seed(91)
        .with_timeout(Some(Duration::from_secs(120)));
    deterministic::Runner::new(cfg).orchestrate(|world| async move {
        let honest_ips: Vec<IpAddr> = (1..=HONEST)
            .map(|i| IpAddr::V4(Ipv4Addr::new(10, 4, 0, i as u8)))
            .collect();
        let honest_addrs: Vec<SocketAddr> = honest_ips
            .iter()
            .map(|&ip| SocketAddr::new(ip, 9000))
            .collect();
        let honest_hosts: Vec<_> = honest_ips.iter().map(|&ip| world.host(ip)).collect();

        let slowloris_host = world.host(IpAddr::V4(Ipv4Addr::new(10, 4, 0, 10)));
        let garbage_host = world.host(IpAddr::V4(Ipv4Addr::new(10, 4, 0, 11)));
        let byz_ip = IpAddr::V4(Ipv4Addr::new(10, 4, 0, 12));
        let slow_ip = IpAddr::V4(Ipv4Addr::new(10, 4, 0, 13));
        let byz_host = world.host(byz_ip);
        let slow_host = world.host(slow_ip);

        let net = world.network();
        let base_link =
            NetLink::new(Duration::from_millis(20)).with_jitter(Duration::from_millis(10));
        net.set_default_link(Some(base_link));
        net.limit_bandwidth(slow_ip, Some(2_048), Some(2_048));

        let honest_signers: Vec<_> = (0..HONEST)
            .map(|i| ed25519::PrivateKey::from_seed(4_000 + i as u64))
            .collect();
        let byz_signer = ed25519::PrivateKey::from_seed(4_099);
        let slow_signer = ed25519::PrivateKey::from_seed(4_098);
        let rogue_signer = ed25519::PrivateKey::from_seed(4_097);
        let honest_names: Vec<_> = honest_signers.iter().map(|s| s.public_key()).collect();
        let byz_pk = byz_signer.public_key();
        let slow_pk = slow_signer.public_key();

        let mut all_names = honest_names.clone();
        all_names.push(byz_pk.clone());
        all_names.push(slow_pk.clone());
        let peer_set = Set::try_from(all_names).unwrap();

        let mut senders = Vec::new();
        let during: [Arc<Mutex<HashSet<usize>>>; HONEST] = Default::default();
        let after: [Arc<Mutex<HashSet<usize>>>; HONEST] = Default::default();

        for i in 0..HONEST {
            let bootstrappers = if i == 0 {
                Vec::new()
            } else {
                vec![(honest_names[0].clone(), honest_addrs[0].into())]
            };
            let mut cfg = Config::test(
                honest_signers[i].clone(),
                honest_addrs[i],
                bootstrappers,
                MAX_MESSAGE_SIZE,
            );
            cfg.handshake_timeout = NZDuration!(Duration::from_millis(500));
            cfg.dial_timeout = NZDuration!(Duration::from_secs(1));
            cfg.peer_connection_cooldown = Duration::from_millis(100);
            cfg.max_concurrent_handshakes = NZU32!(16);
            cfg.dial_frequency = NZDuration!(Duration::from_millis(100));
            cfg.gossip_bit_vec_frequency = NZDuration!(Duration::from_millis(400));
            let host_ctx = honest_hosts[i].context();
            let (mut network, mut oracle) = Network::new(host_ctx.child("network"), cfg);
            let (sender, mut receiver) = network.register(CH, Quota::per_second(NZU32!(200)));
            oracle.track(0, keyed_peers(peer_set.clone()));
            network.start();
            senders.push(sender);

            let honest_names_c = honest_names.clone();
            let byz_pk_c = byz_pk.clone();
            let slow_pk_c = slow_pk.clone();
            let during = during[i].clone();
            let after = after[i].clone();
            host_ctx.child("reader").spawn(move |_| async move {
                while let Ok((from, payload)) = receiver.recv().await {
                    if from == byz_pk_c || from == slow_pk_c {
                        continue;
                    }
                    let idx = honest_names_c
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

        let ip_ns = Arc::new(union(&union(b"test_namespace", b"_TRACKER"), b"_IP"));

        // Keep incomplete handshakes open while other clients send malformed frames.
        let attacks = Attacks::default();
        let sl_handle = slow_handshakes(&slowloris_host, honest_addrs.clone(), &attacks);

        // Mix malformed length prefixes with arbitrary wire data.
        let gb_targets = honest_addrs.clone();
        let gb_rounds = attacks.rounds(10);
        let gb_handle = garbage_host
            .context()
            .child("garbage")
            .spawn(move |ctx| async move {
                for round in gb_rounds {
                    for &target in &gb_targets {
                        if let Ok((mut sink, _stream)) = ctx.dial(target).await {
                            let bytes = if round % 2 == 0 {
                                vec![0xFF, 0xFF, 0xFF, 0xFF, 0x01, 0x02, 0x03, 0x04]
                            } else {
                                vec![0xCC; 48]
                            };
                            let _ = sink.send(IoBuf::from(bytes)).await;
                        }
                    }
                    ctx.sleep(Duration::from_millis(120)).await;
                }
            });

        // Alternate malformed frames with control floods on authenticated connections.
        let byz_targets = honest_addrs.clone();
        let byz_names = honest_names.clone();
        let byz_ip_ns = ip_ns.clone();
        let attacker = byz_pk.clone();
        let byz_rounds = attacks.rounds(10);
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
                            byz_names[i].clone(),
                            MAX_MESSAGE_SIZE + MAX_PAYLOAD_OVERHEAD,
                        )
                        .await
                        else {
                            continue;
                        };
                        readers.push(rx);
                        let now_ms = ctx.current().epoch_millis();
                        let byz_addr = SocketAddr::new(byz_ip, 9000);
                        match (round + i) % 5 {
                            0 => {
                                // Duplicate greeting.
                                let g = sign_info(
                                    &byz_ip_ns,
                                    &byz_signer,
                                    attacker.clone(),
                                    byz_addr,
                                    now_ms,
                                );
                                let _ = tx
                                    .send(discovery_types::Payload::Greeting(g.clone()).encode())
                                    .await;
                                let _ = tx
                                    .send(discovery_types::Payload::Greeting(g).encode())
                                    .await;
                            }
                            1 => {
                                // Mismatched-name greeting (claims rogue key's name).
                                let bad_g = sign_info(
                                    &byz_ip_ns,
                                    &rogue_signer,
                                    rogue_signer.public_key(),
                                    byz_addr,
                                    now_ms,
                                );
                                let _ = tx
                                    .send(discovery_types::Payload::Greeting(bad_g).encode())
                                    .await;
                            }
                            2 => {
                                // Future timestamp beyond synchrony_bound (+1 hour).
                                let future_g = sign_info(
                                    &byz_ip_ns,
                                    &byz_signer,
                                    attacker.clone(),
                                    byz_addr,
                                    now_ms + 3_600_000,
                                );
                                let _ = tx
                                    .send(discovery_types::Payload::Greeting(future_g).encode())
                                    .await;
                            }
                            3 => {
                                // Valid greeting followed by BitVec flood + unregistered Data.
                                let g = sign_info(
                                    &byz_ip_ns,
                                    &byz_signer,
                                    attacker.clone(),
                                    byz_addr,
                                    now_ms,
                                );
                                let _ = tx
                                    .send(discovery_types::Payload::Greeting(g).encode())
                                    .await;
                                let bv = discovery_types::BitVec {
                                    index: 0,
                                    bits: BitMap::<1>::zeroes(6),
                                };
                                for _ in 0..8 {
                                    let _ = tx
                                        .send(
                                            discovery_types::Payload::<ed25519::PublicKey>::BitVec(
                                                bv.clone(),
                                            )
                                            .encode(),
                                        )
                                        .await;
                                }
                                let bad_data =
                                    discovery_types::Payload::<ed25519::PublicKey>::Data(Data {
                                        channel: 777,
                                        message: IoBuf::from(b"unregistered".as_slice()),
                                    });
                                let _ = tx.send(bad_data.encode()).await;
                            }
                            _ => {
                                // Invalid discovery payload discriminant.
                                let _ = tx.send(IoBuf::from(vec![0xFE, 0xFF, 0x01])).await;
                            }
                        }
                    }
                    ctx.sleep(Duration::from_millis(200)).await;
                }
            });

        // Complete the greeting and stop reading to fill the send windows.
        let slow_targets = honest_addrs.clone();
        let slow_names = honest_names.clone();
        let slow_ip_ns = ip_ns;
        let reader = slow_pk.clone();
        let _slow_handle = slow_host
            .context()
            .child("slow_reader")
            .spawn(move |ctx| async move {
                let mut parked = Vec::new();
                for (i, &target) in slow_targets.iter().enumerate() {
                    if let Some((mut tx, rx)) = dial_as(
                        ctx.child("dial"),
                        slow_signer.clone(),
                        target,
                        slow_names[i].clone(),
                        MAX_MESSAGE_SIZE + MAX_PAYLOAD_OVERHEAD,
                    )
                    .await
                    {
                        let g = sign_info(
                            &slow_ip_ns,
                            &slow_signer,
                            reader.clone(),
                            SocketAddr::new(slow_ip, 9000),
                            ctx.current().epoch_millis(),
                        );
                        let _ = tx
                            .send(discovery_types::Payload::Greeting(g).encode())
                            .await;
                        parked.push((tx, rx));
                    }
                }
                pending::<()>().await;
            });

        // Fill the slow reader's pipe while the other attacks run.
        for round in 0..10u8 {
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
                    (DURING, Recipients::Some(honest_names.clone())),
                    Duration::from_millis(200),
                    Duration::from_secs(10),
                    "discovery under attack",
                )
                .await;
            }
            world.sleep(Duration::from_millis(250)).await;
        }

        // A delayed probe from the attack cannot satisfy the recovery round.
        attacks.finish_probes();
        sl_handle.await.unwrap();
        gb_handle.await.unwrap();
        byz_handle.await.unwrap();
        assert_attacks(&honest_hosts, &byz_pk, "bit_vec", &slow_pk);

        // Every honest peer must discover every other honest peer and exchange fresh probes.
        assert_mesh(
            &world,
            &mut senders,
            &after,
            (AFTER, Recipients::Some(honest_names)),
            Duration::from_millis(200),
            Duration::from_secs(30),
            "discovery after attacks",
        )
        .await;
    });
}

/// Blocking a slow reader interrupts a pending write and releases its reservation.
/// The old connection must stop delivering application frames by the time it is released.
#[test_traced]
fn test_multihead_block_kills_stalled_slow_reader() {
    let cfg = deterministic::Config::default()
        .with_seed(102)
        .with_timeout(Some(Duration::from_secs(30)));
    deterministic::Runner::new(cfg).orchestrate(|world| async move {
        let ip_a = IpAddr::V4(Ipv4Addr::new(10, 6, 0, 1));
        let ip_b = IpAddr::V4(Ipv4Addr::new(10, 6, 0, 2));
        let addr_a = SocketAddr::new(ip_a, 9000);
        let addr_b = SocketAddr::new(ip_b, 9000);
        let host_a = world.host(ip_a);
        let host_b = world.host(ip_b);
        let net = world.network();

        let signer_a = ed25519::PrivateKey::from_seed(6001);
        let signer_b = ed25519::PrivateKey::from_seed(6002);
        let pk_a = signer_a.public_key();
        let pk_b = signer_b.public_key();
        let peer_set = Set::try_from([pk_a.clone(), pk_b.clone()]).unwrap();

        // Bind B synchronously before starting A so A dials bootstrapper B with zero sleeps.
        let ctx_b = host_b.context();
        let mut listener_b = ctx_b.bind(addr_b).await.unwrap();

        let (armed_tx, armed_rx) = oneshot::channel();
        let (blocked_tx, blocked_rx) = oneshot::channel();
        let (closed_tx, closed_rx) = oneshot::channel::<()>();

        let pk_a_c = pk_a.clone();
        let pk_b_c = pk_b.clone();
        let _peer_b = ctx_b.child("slow_reader_b").spawn(move |ctx| async move {
            let ip_ns = union(&union(b"test_namespace", b"_TRACKER"), b"_IP");
            let make_greeting = |ts| {
                discovery_types::Payload::Greeting(sign_info(
                    &ip_ns,
                    &signer_b,
                    pk_b_c.clone(),
                    addr_b,
                    ts,
                ))
            };

            // Accept the initial connection before exchanging application frames.
            let (peer, mut tx_b, mut rx_b) = listen_as(
                ctx.child("upgrade_1"),
                &mut listener_b,
                signer_b.clone(),
                MAX_MESSAGE_SIZE + MAX_PAYLOAD_OVERHEAD,
            )
            .await;
            assert_eq!(peer, pk_a_c);

            tx_b.send(make_greeting(ctx.current().epoch_millis()).encode())
                .await
                .unwrap();
            let hello = discovery_types::Payload::<ed25519::PublicKey>::Data(Data {
                channel: 0,
                message: IoBuf::from(b"before-block".as_slice()),
            });
            tx_b.send(hello.encode()).await.unwrap();

            // Drain A's greeting/bitvec until we observe A's "arm" data frame, then stop
            // reading rx_b completely.
            loop {
                let raw = rx_b.recv().await.unwrap();
                if raw.coalesce().as_ref().windows(3).any(|w| w == b"arm") {
                    break;
                }
            }
            let _ = armed_tx.send(tx_b);

            // Wait for the controller to observe the old connection's release.
            let tx_b = blocked_rx.await.unwrap();
            let after = discovery_types::Payload::<ed25519::PublicKey>::Data(Data {
                channel: 0,
                message: IoBuf::from(b"after-block".as_slice()),
            });
            probe_closed(tx_b, rx_b, after, closed_tx).await;

            // After block_duration expires, A must dial B again (proving the reservation held
            // by the killed peer task was released).
            let (peer, mut tx_b2, _rx_b2) = listen_as(
                ctx.child("upgrade_2"),
                &mut listener_b,
                signer_b.clone(),
                MAX_MESSAGE_SIZE + MAX_PAYLOAD_OVERHEAD,
            )
            .await;
            assert_eq!(peer, pk_a_c);
            tx_b2
                .send(make_greeting(ctx.current().epoch_millis()).encode())
                .await
                .unwrap();
            let after_unblock = discovery_types::Payload::<ed25519::PublicKey>::Data(Data {
                channel: 0,
                message: IoBuf::from(b"after-unblock".as_slice()),
            });
            tx_b2.send(after_unblock.encode()).await.unwrap();
            pending::<()>().await;
        });

        let mut cfg_a = Config::test(
            signer_a,
            addr_a,
            vec![(pk_b.clone(), addr_b.into())],
            MAX_MESSAGE_SIZE,
        );
        let block_duration = Duration::from_millis(500);
        cfg_a.block_duration = block_duration;
        cfg_a.peer_connection_cooldown = Duration::from_millis(50);
        cfg_a.dial_frequency = NZDuration!(Duration::from_millis(50));
        let (mut net_a, mut oracle_a) = Network::new(host_a.context().child("network"), cfg_a);
        let (mut sender_a, mut receiver_a) = net_a.register(0, Quota::per_second(NZU32!(100)));
        oracle_a.track(0, keyed_peers(peer_set));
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
            "discovery blocked slow-reader",
        )
        .await;

        // A can dial B again when the block expires.
        let (from, payload) = receiver_a.recv().await.unwrap();
        assert_eq!(from, pk_b);
        assert_eq!(payload.as_ref(), b"after-unblock");
        assert!(world.current() >= block_time + block_duration);
    });
}

/// Peer 1 must learn and dial peer 2's new address while the old one stays blackholed.
#[test_traced]
fn test_multihead_discovery_ip_migration_under_blackhole() {
    let cfg = deterministic::Config::default()
        .with_seed(103)
        .with_timeout(Some(Duration::from_secs(90)));
    deterministic::Runner::new(cfg).orchestrate(|world| async move {
        let ips = [
            IpAddr::V4(Ipv4Addr::new(10, 7, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 7, 0, 2)),
            IpAddr::V4(Ipv4Addr::new(10, 7, 0, 3)),
        ];
        let migrated_ip = IpAddr::V4(Ipv4Addr::new(10, 7, 0, 103));
        let addrs: Vec<SocketAddr> = ips.iter().map(|&ip| SocketAddr::new(ip, 9000)).collect();
        let migrated_addr = SocketAddr::new(migrated_ip, 9000);
        let hosts: Vec<_> = ips.iter().map(|&ip| world.host(ip)).collect();
        let migrated_host = world.host(migrated_ip);

        let net = world.network();
        net.set_default_link(Some(
            NetLink::new(Duration::from_millis(15)).with_jitter(Duration::from_millis(5)),
        ));

        let signers: Vec<_> = (0..3)
            .map(|i| ed25519::PrivateKey::from_seed(7000 + i))
            .collect();
        let names: Vec<_> = signers.iter().map(|s| s.public_key()).collect();
        let peer_set = Set::try_from(names.clone()).unwrap();

        let make_cfg = |signer: ed25519::PrivateKey, addr: SocketAddr, is_boot: bool| {
            let boots = if is_boot {
                Vec::new()
            } else {
                vec![(names[0].clone(), addrs[0].into())]
            };
            let mut cfg = Config::test(signer, addr, boots, MAX_MESSAGE_SIZE);
            cfg.handshake_timeout = NZDuration!(Duration::from_millis(500));
            cfg.dial_timeout = NZDuration!(Duration::from_millis(800));
            cfg.peer_connection_cooldown = Duration::from_millis(100);
            cfg.dial_frequency = NZDuration!(Duration::from_millis(100));
            cfg.gossip_bit_vec_frequency = NZDuration!(Duration::from_millis(300));
            cfg
        };

        let mut senders = Vec::new();
        let mut receivers = Vec::new();
        for i in 0..3 {
            // An unused advertised port prevents peer 2 from dialing back into peer 1.
            let mut cfg = make_cfg(signers[i].clone(), addrs[i], i == 0);
            if i == 1 {
                cfg.dialable = SocketAddr::new(ips[i], 9001).into();
            }
            let (mut network, mut oracle) = Network::new(hosts[i].context().child("network"), cfg);
            let (s, r) = network.register(0, Quota::per_second(NZU32!(100)));
            oracle.track(0, keyed_peers(peer_set.clone()));
            network.start();
            senders.push(s);
            receivers.push(r);
        }

        // Wait until peer 1 and peer 2 exchange an initial message directly.
        loop {
            let _ = senders[1].send(Recipients::One(names[2].clone()), b"init".as_slice(), true);
            select! {
                msg = receivers[2].recv() => {
                    let (from, body) = msg.unwrap();
                    if from == names[1] && body.as_ref() == b"init" {
                        break;
                    }
                },
                _ = world.sleep(Duration::from_millis(50)) => {},
            }
        }

        // Crash peer 2 on old IP, blackhole all traffic to its old IP, and advance time so
        // peer 2's migrated PeerInfo gets a strictly newer timestamp.
        hosts[2].crash();
        for &ip in &ips[..2] {
            net.add_link(ip, ips[2], NetLink::ZERO.with_behavior(NetBehavior::Blackhole))
                .unwrap();
            net.add_link(ips[2], ip, NetLink::ZERO.with_behavior(NetBehavior::Blackhole))
                .unwrap();
        }
        world.sleep(Duration::from_secs(2)).await;
        assert!(
            net.statistics().blackholes >= 1,
            "expected peer 0/1 to hit blackholed dials to peer 2's stale IP before migration"
        );

        // Restart peer 2's identity on the brand-new IP.
        let mig_ctx = migrated_host.context();
        let (mut net2, mut oracle2) = Network::new(
            mig_ctx.child("network"),
            make_cfg(signers[2].clone(), migrated_addr, false),
        );
        let (mut s2, mut r2) = net2.register(0, Quota::per_second(NZU32!(100)));
        oracle2.track(0, keyed_peers(peer_set));
        net2.start();

        // Bidirectional traffic between peer 1 and migrated peer 2 must recover despite peer 2's
        // old IP remaining blackholed.
        let deadline = world.current() + Duration::from_secs(30);
        let mut heard_1_to_2 = false;
        let mut heard_2_to_1 = false;
        while !(heard_1_to_2 && heard_2_to_1) {
            let _ = senders[1].send(Recipients::One(names[2].clone()), b"migrated".as_slice(), true);
            let _ = s2.send(Recipients::One(names[1].clone()), b"migrated".as_slice(), true);
            select! {
                msg = r2.recv() => {
                    let (from, body) = msg.unwrap();
                    if from == names[1] && body.as_ref() == b"migrated" {
                        heard_1_to_2 = true;
                    }
                },
                msg = receivers[1].recv() => {
                    let (from, body) = msg.unwrap();
                    if from == names[2] && body.as_ref() == b"migrated" {
                        heard_2_to_1 = true;
                    }
                },
                _ = world.sleep(Duration::from_millis(100)) => {},
            }
            assert!(
                world.current() < deadline,
                "discovery failed to migrate peer across blackholed old IP (1->2={heard_1_to_2}, 2->1={heard_2_to_1})"
            );
        }
    });
}

/// Checks inbound admission, malformed frames, handshake timeouts and eviction of a
/// stalled peer while the honest peers continue to exchange application messages.
#[test_traced]
fn test_multihead_byzantine_protocol_edge_cases() {
    const LIMIT: u32 = 1_024;
    const MAX_GOSSIP_PEERS: usize = 3;
    const MAX_PEER_SET_SIZE: u64 = 8;

    let cfg = deterministic::Config::default()
        .with_seed(203)
        .with_timeout(Some(Duration::from_secs(90)));
    deterministic::Runner::new(cfg).orchestrate(|world| async move {
        let ip_a = IpAddr::V4(Ipv4Addr::new(10, 11, 0, 1));
        let ip_b = IpAddr::V4(Ipv4Addr::new(10, 11, 0, 2));
        let ip_c = IpAddr::V4(Ipv4Addr::new(10, 11, 0, 3));
        let ip_byz = IpAddr::V4(Ipv4Addr::new(10, 11, 0, 10));
        let ip_rogue_1 = IpAddr::V4(Ipv4Addr::new(10, 12, 0, 1));
        let ip_rogue_2 = IpAddr::V4(Ipv4Addr::new(10, 13, 0, 1));
        let ip_blackhole = IpAddr::V4(Ipv4Addr::new(10, 88, 88, 88));

        let addr_a = SocketAddr::new(ip_a, 9000);
        let addr_b = SocketAddr::new(ip_b, 9000);
        let addr_c = SocketAddr::new(ip_c, 9000);
        let addr_byz = SocketAddr::new(ip_byz, 9000);
        let addr_bh = SocketAddr::new(ip_blackhole, 9000);

        let host_a = world.host(ip_a);
        let host_b = world.host(ip_b);
        let host_c = world.host(ip_c);
        let host_byz = world.host(ip_byz);
        let host_rogue_1 = world.host(ip_rogue_1);
        let host_rogue_2 = world.host(ip_rogue_2);
        let net = world.network();

        // Blackhole only ip_a -> ip_blackhole so blackhole counter deltas strictly observe
        // host A dialing Byz's newer blackholed PeerInfo without masking by B or C.
        net.add_link(ip_a, ip_blackhole, NetLink::ZERO.with_behavior(NetBehavior::Blackhole))
            .unwrap();

        let signer_a = ed25519::PrivateKey::from_seed(9001);
        let signer_b = ed25519::PrivateKey::from_seed(9002);
        let signer_c = ed25519::PrivateKey::from_seed(9003);
        let signer_byz = ed25519::PrivateKey::from_seed(9004);
        let signer_rogue = ed25519::PrivateKey::from_seed(9005);

        let pk_a = signer_a.public_key();
        let pk_b = signer_b.public_key();
        let pk_c = signer_c.public_key();
        let pk_byz = signer_byz.public_key();

        let full_set =
            Set::try_from([pk_a.clone(), pk_b.clone(), pk_c.clone(), pk_byz.clone()]).unwrap();
        let honest_set = Set::try_from([pk_a.clone(), pk_b.clone(), pk_c.clone()]).unwrap();

        let make_cfg = |signer: ed25519::PrivateKey, addr: SocketAddr, is_boot: bool| {
            let boots = if is_boot {
                Vec::new()
            } else {
                vec![(pk_a.clone(), addr_a.into())]
            };
            let mut c = Config::test(signer, addr, boots, LIMIT);
            c.tracked_peer_sets = NZUsize!(2);
            c.peer_gossip_max_count = NZUsize!(MAX_GOSSIP_PEERS);
            c.max_peers_per_set = NZUsize!(MAX_PEER_SET_SIZE as usize);
            c.synchrony_bound = Duration::from_secs(2);
            c.max_concurrent_handshakes = NZU32!(4);
            c.handshake_timeout = NZDuration!(Duration::from_millis(300));
            c.dial_timeout = NZDuration!(Duration::from_millis(300));
            c.peer_connection_cooldown = Duration::from_millis(50);
            c.dial_frequency = NZDuration!(Duration::from_millis(50));
            c.gossip_bit_vec_frequency = NZDuration!(Duration::from_millis(200));
            c.allowed_handshake_rate_per_ip = Quota::per_second(NZU32!(100));
            c.allowed_handshake_rate_per_subnet = Quota::per_second(NZU32!(100));
            c
        };

        let (mut net_a, mut oracle_a) = Network::new(
            host_a.context().child("network"),
            make_cfg(signer_a.clone(), addr_a, true),
        );
        let (mut sender_a, mut receiver_a) = net_a.register(0, Quota::per_second(NZU32!(500)));
        oracle_a.track(0, keyed_peers(full_set.clone()));
        net_a.start();

        let (mut net_b, mut oracle_b) = Network::new(
            host_b.context().child("network"),
            make_cfg(signer_b.clone(), addr_b, false),
        );
        let (mut sender_b, mut receiver_b) = net_b.register(0, Quota::per_second(NZU32!(500)));
        oracle_b.track(0, keyed_peers(full_set.clone()));
        net_b.start();

        let (mut net_c, mut oracle_c) = Network::new(
            host_c.context().child("network"),
            make_cfg(signer_c.clone(), addr_c, false),
        );
        let (_sender_c, mut receiver_c) = net_c.register(0, Quota::per_second(NZU32!(500)));
        oracle_c.track(0, keyed_peers(full_set.clone()));
        net_c.start();

        // Wait for honest B <-> C to discover each other through bootstrapper A.
        loop {
            let _ = sender_b.send(Recipients::One(pk_c.clone()), b"bc-init".as_slice(), true);
            select! {
                msg = receiver_c.recv() => {
                    let (from, body) = msg.unwrap();
                    if from == pk_b && body.as_ref() == b"bc-init" {
                        break;
                    }
                },
                _ = world.sleep(Duration::from_millis(30)) => {},
            }
        }

        let ip_ns = union(&union(b"test_namespace", b"_TRACKER"), b"_IP");

        let ctx_byz = host_byz.context();
        let ctx_r1 = host_rogue_1.context();
        let ctx_r2 = host_rogue_2.context();
        let big_frame = LIMIT + MAX_PAYLOAD_OVERHEAD + 4096;

        // A rejected reservation can close a fully authenticated socket. Only the admitted
        // peer actor sends A's greeting, before it reads the first frame from this client.
        let admitted = async |label: &'static str| {
            loop {
                if let Some((tx, mut rx)) = dial_as(
                    ctx_byz.child(label), signer_byz.clone(), addr_a, pk_a.clone(), big_frame,
                ).await && let Ok(frame) = rx.recv().await {
                    let cfg = discovery_types::PayloadConfig {
                        max_bit_vec: MAX_PEER_SET_SIZE,
                        max_peers: MAX_GOSSIP_PEERS,
                        max_data_length: LIMIT as usize,
                        max_signature_size: ed25519::Signature::SIZE,
                        keyed: Some(ed25519::Signature::SIZE),
                    };
                    let greeting = discovery_types::Payload::<ed25519::PublicKey>::decode_cfg(frame, &cfg).unwrap();
                    assert!(matches!(greeting, discovery_types::Payload::Greeting(info) if info.name == pk_a));
                    break (tx, rx);
                }
                world.sleep(Duration::from_millis(60)).await;
            }
        };

        // Untracked identities and A's own key cannot authenticate.
        assert!(
            dial_as(
                ctx_r1.child("untracked"),
                signer_rogue.clone(),
                addr_a,
                pk_a.clone(),
                big_frame,
            )
            .await
            .is_none()
        );
        assert!(
            dial_as(
                ctx_r1.child("spoof_self"),
                signer_a.clone(),
                addr_a,
                pk_a.clone(),
                big_frame,
            )
            .await
            .is_none()
        );

        // Each non-greeting frame must fail as the first message on a fresh connection.
        for (tag, first_frame) in [
            (
                "missing_g_data",
                discovery_types::Payload::<ed25519::PublicKey>::Data(Data {
                    channel: 0,
                    message: IoBuf::from(b"pre-greeting".as_slice()),
                })
                .encode(),
            ),
            (
                "missing_g_bv",
                discovery_types::Payload::<ed25519::PublicKey>::BitVec(
                    discovery_types::BitVec {
                        index: 0,
                        bits: BitMap::<1>::zeroes(4),
                    },
                )
                .encode(),
            ),
            (
                "missing_g_peers",
                discovery_types::Payload::<ed25519::PublicKey>::Peers(Vec::new()).encode(),
            ),
        ] {
            let (mut tx, rx) = admitted(tag).await;
            tx.send(first_frame).await.unwrap();
            wait_closed(&world, rx, tag).await;
            drop(tx);
            world.sleep(Duration::from_millis(60)).await;
        }

        // Check the signature, namespace, identity and timestamp independently.
        let now_ms = world.current().epoch_millis();
        let mut forged = sign_info(&ip_ns, &signer_byz, pk_byz.clone(), addr_byz, now_ms);
        let mut sig_bytes = forged.signature.0.as_ref().to_vec();
        sig_bytes[0] ^= 0xFF;
        forged.signature = discovery_types::RawSignature(sig_bytes.into());

        let wrong_ns = sign_info(b"wrong_ns", &signer_byz, pk_byz.clone(), addr_byz, now_ms);
        let wrong_name = sign_info(
            &ip_ns,
            &signer_rogue,
            signer_rogue.public_key(),
            addr_byz,
            now_ms,
        );
        let future_ts =
            sign_info(&ip_ns, &signer_byz, pk_byz.clone(), addr_byz, now_ms + 100_000);
        let max_ts = sign_info(&ip_ns, &signer_byz, pk_byz.clone(), addr_byz, u64::MAX);

        for (tag, bad_info) in [
            ("forged_g", forged),
            ("wrong_ns_g", wrong_ns),
            ("wrong_name_g", wrong_name),
            ("future_ts_g", future_ts),
            ("max_ts_g", max_ts),
        ] {
            let (mut tx, rx) = admitted(tag).await;
            tx.send(discovery_types::Payload::Greeting(bad_info).encode())
                .await
                .unwrap();
            wait_closed(&world, rx, tag).await;
            drop(tx);
            world.sleep(Duration::from_millis(60)).await;
        }

        // Duplicate greeting must disconnect.
        let (mut tx, rx) = admitted("dup_g").await;
        let valid_g = sign_info(
            &ip_ns,
            &signer_byz,
            pk_byz.clone(),
            addr_byz,
            world.current().epoch_millis(),
        );
        tx.send(discovery_types::Payload::Greeting(valid_g.clone()).encode())
            .await
            .unwrap();
        tx.send(discovery_types::Payload::Greeting(valid_g).encode())
            .await
            .unwrap();
        wait_closed(&world, rx, "dup_g").await;
        drop(tx);
        world.sleep(Duration::from_millis(60)).await;

        // Four peer records exceed the configured limit of three.
        let (mut tx, rx) = admitted("too_many_peers").await;
        let ts = world.current().epoch_millis();
        let g = sign_info(&ip_ns, &signer_byz, pk_byz.clone(), addr_byz, ts);
        tx.send(discovery_types::Payload::Greeting(g.clone()).encode())
            .await
            .unwrap();
        let too_many = vec![g.clone(); MAX_GOSSIP_PEERS + 1];
        tx.send(discovery_types::Payload::Peers(too_many).encode())
            .await
            .unwrap();
        wait_closed(&world, rx, "too_many_peers").await;
        drop(tx);
        world.sleep(Duration::from_millis(60)).await;

        // Mixed valid + forged Peers batch must disconnect.
        let (mut tx, rx) = admitted("mixed_forged_peers").await;
        let ts = world.current().epoch_millis();
        let g = sign_info(&ip_ns, &signer_byz, pk_byz.clone(), addr_byz, ts);
        let mut bad_c = sign_info(&ip_ns, &signer_c, pk_c.clone(), addr_c, ts);
        let mut bad_sig = bad_c.signature.0.as_ref().to_vec();
        bad_sig[1] ^= 0x01;
        bad_c.signature = discovery_types::RawSignature(bad_sig.into());
        tx.send(discovery_types::Payload::Greeting(g.clone()).encode())
            .await
            .unwrap();
        tx.send(discovery_types::Payload::Peers(vec![g, bad_c]).encode())
            .await
            .unwrap();
        wait_closed(&world, rx, "mixed_forged_peers").await;
        drop(tx);
        world.sleep(Duration::from_millis(60)).await;

        // A valid greeting establishes the connection for the gossip checks.
        let (mut tx, rx) = admitted("edge_combo").await;
        let ts = world.current().epoch_millis();
        let g = sign_info(&ip_ns, &signer_byz, pk_byz.clone(), addr_byz, ts);
        tx.send(discovery_types::Payload::Greeting(g).encode())
            .await
            .unwrap();

        // Unknown BitVec index u64::MAX must be ignored (connection stays open).
        tx.send(
            discovery_types::Payload::<ed25519::PublicKey>::BitVec(discovery_types::BitVec {
                index: u64::MAX,
                bits: BitMap::<1>::zeroes(4),
            })
            .encode(),
        )
        .await
        .unwrap();

        // Send the newer blackholed PeerInfo (ts + 1) FIRST and the stale rollback PeerInfo
        // (addr_byz, timestamp 0) SECOND. Because update_keyed applies records in vector order,
        // accepting the stale record would overwrite addr_bh with addr_byz and prevent A from
        // dialing ip_blackhole after disconnect.
        let bh_byz = sign_info(&ip_ns, &signer_byz, pk_byz.clone(), addr_bh, ts + 1);
        let stale_byz = sign_info(&ip_ns, &signer_byz, pk_byz.clone(), addr_byz, 0);
        tx.send(discovery_types::Payload::Peers(vec![bh_byz, stale_byz]).encode())
            .await
            .unwrap();

        // Exact 0-byte and LIMIT-byte Data frames must still be delivered.
        tx.send(
            discovery_types::Payload::<ed25519::PublicKey>::Data(Data {
                channel: 0,
                message: IoBuf::from(b"".as_slice()),
            })
            .encode(),
        )
        .await
        .unwrap();
        let (from, body) = receiver_a.recv().await.unwrap();
        assert_eq!(from, pk_byz);
        assert!(body.is_empty());

        let exact = vec![0x5Au8; LIMIT as usize];
        tx.send(
            discovery_types::Payload::<ed25519::PublicKey>::Data(Data {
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

        // Wrong-length BitVec for tracked set 0 (expected 4 bits, sending 1 bit) must close!
        tx.send(
            discovery_types::Payload::<ed25519::PublicKey>::BitVec(
                discovery_types::BitVec {
                    index: 0,
                    bits: BitMap::<1>::zeroes(1),
                },
            )
            .encode(),
        )
        .await
        .unwrap();
        wait_closed(&world, rx, "wrong_len_bv").await;
        drop(tx);

        // Give A's dialer time past cooldown to dial the injected blackholed PeerInfo without
        // wedging.
        let bh_before = net.statistics().blackholes;
        world.sleep(Duration::from_millis(200)).await;
        assert!(
            net.statistics().blackholes > bh_before,
            "expected A to adopt and dial Byz's newer blackholed PeerInfo (ts + 1)"
        );

        // Reject oversized data, unregistered channels and oversized bit vectors.
        for (tag, frame) in [
            (
                "oversized_data",
                discovery_types::Payload::<ed25519::PublicKey>::Data(Data {
                    channel: 0,
                    message: IoBuf::from(vec![0x99u8; LIMIT as usize + 1]),
                })
                .encode(),
            ),
            (
                "bad_channel",
                discovery_types::Payload::<ed25519::PublicKey>::Data(Data {
                    channel: u64::MAX,
                    message: IoBuf::from(b"bad-ch".as_slice()),
                })
                .encode(),
            ),
            (
                "oversized_bv",
                discovery_types::Payload::<ed25519::PublicKey>::BitVec(
                    discovery_types::BitVec {
                        // An unknown set would be ignored after a successful decode.
                        index: u64::MAX,
                        bits: BitMap::<1>::zeroes(MAX_PEER_SET_SIZE + 1),
                    },
                )
                .encode(),
            ),
        ] {
            let (mut tx, rx) = admitted(tag).await;
            let g = sign_info(
                &ip_ns,
                &signer_byz,
                pk_byz.clone(),
                addr_byz,
                world.current().epoch_millis(),
            );
            tx.send(discovery_types::Payload::Greeting(g).encode())
                .await
                .unwrap();
            tx.send(frame).await.unwrap();
            wait_closed(&world, rx, tag).await;
            drop(tx);
            world.sleep(Duration::from_millis(60)).await;
        }

        // Fill all inbound slots across two subnets and verify their timeout independently
        // of which side dials when C rejoins.
        host_c.crash();
        let slow_held = stall_handshakes(&host_a.context(), [&ctx_r1, &ctx_r2], addr_a).await;

        // Restart honest C while Slowloris sockets remain open and verify C <-> A reconnects.
        let restarted_c = host_c.restart();
        let (mut net_c2, mut oracle_c2) = Network::new(
            restarted_c.child("network"),
            make_cfg(signer_c.clone(), addr_c, false),
        );
        let (mut sender_c2, mut receiver_c2) =
            net_c2.register(0, Quota::per_second(NZU32!(500)));
        oracle_c2.track(0, keyed_peers(full_set.clone()));
        net_c2.start();
        let mut c_to_a = false;
        let mut a_to_c = false;
        while !(c_to_a && a_to_c) {
            let _ = sender_c2.send(Recipients::One(pk_a.clone()), b"c-rejoin".as_slice(), true);
            let _ = sender_a.send(Recipients::One(pk_c.clone()), b"a-rejoin".as_slice(), true);
            select! {
                msg = receiver_a.recv() => {
                    let (from, body) = msg.unwrap();
                    if from == pk_c && body.as_ref() == b"c-rejoin" {
                        c_to_a = true;
                    }
                },
                msg = receiver_c2.recv() => {
                    let (from, body) = msg.unwrap();
                    if from == pk_a && body.as_ref() == b"a-rejoin" {
                        a_to_c = true;
                    }
                },
                _ = world.sleep(Duration::from_millis(30)) => {},
            }
        }
        drop(slow_held);

        // Verify application delivery on the slow connection before withholding reads.
        let (mut tx, mut rx) = admitted("evict_slow").await;
        let greeting = sign_info(
            &ip_ns, &signer_byz, pk_byz.clone(), addr_byz, world.current().epoch_millis(),
        );
        tx.send(discovery_types::Payload::Greeting(greeting).encode()).await.unwrap();
        tx.send(discovery_types::Payload::<ed25519::PublicKey>::Data(Data {
            channel: 0,
            message: IoBuf::from(b"before-evict".as_slice()),
        }).encode()).await.unwrap();
        loop {
            let (from, body) = receiver_a.recv().await.unwrap();
            if from == pk_c && body.as_ref() == b"c-rejoin" {
                continue;
            }
            assert_eq!((from, body.as_ref()), (pk_byz.clone(), b"before-evict".as_slice()));
            break;
        }

        assert_eq!(
            sender_a.send(Recipients::One(pk_byz.clone()), b"arm".as_slice(), true),
            vec![pk_byz.clone()]
        );
        loop {
            let raw = rx.recv().await.unwrap();
            if raw.coalesce().as_ref().windows(3).any(|w| w == b"arm") {
                break;
            }
        }

        stall_writer(
            &net, &host_a, &mut sender_a, &pk_byz, vec![0x77; LIMIT as usize], 100,
        ).await;

        confirm_live_peer(&mut tx, &mut receiver_a, &pk_byz).await;

        // Evict the slow peer only after validating the reverse path.
        let evict_time = world.current();
        for oracle in [&mut oracle_a, &mut oracle_b, &mut oracle_c2] {
            oracle.track(1, keyed_peers(honest_set.clone()));
            oracle.track(2, keyed_peers(honest_set.clone()));
        }
        assert!(oracle_a.peer_set(2).await.is_some());

        // Check the old socket within the same 50 ms budget as the release.
        wait_for_release(&host_a, &pk_byz, evict_time).await;
        let (closed_tx, closed_rx) = oneshot::channel::<()>();
        let _evict_probe = ctx_byz.child("evict_probe").spawn(move |_| async move {
            let after = discovery_types::Payload::<ed25519::PublicKey>::Data(Data {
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
            "discovery evicted slow-reader",
        )
        .await;

        // The restarted C can exchange traffic with both A and B.
        let mut c_to_b = false;
        let mut b_to_c = false;
        let mut c_to_a = false;
        let mut a_to_c = false;
        while !(c_to_b && b_to_c && c_to_a && a_to_c) {
            if !c_to_b {
                let _ = sender_c2.send(Recipients::One(pk_b.clone()), b"c-ok".as_slice(), true);
            }
            if !b_to_c {
                let _ = sender_b.send(Recipients::One(pk_c.clone()), b"b-ok".as_slice(), true);
            }
            if !c_to_a {
                let _ = sender_c2.send(Recipients::One(pk_a.clone()), b"ca-ok".as_slice(), true);
            }
            if !a_to_c {
                let _ = sender_a.send(Recipients::One(pk_c.clone()), b"ac-ok".as_slice(), true);
            }
            select! {
                msg = receiver_b.recv() => {
                    let (from, body) = msg.unwrap();
                    if from == pk_c && body.as_ref() == b"c-ok" {
                        c_to_b = true;
                    }
                },
                msg = receiver_a.recv() => {
                    let (from, body) = msg.unwrap();
                    if from == pk_c && body.as_ref() == b"ca-ok" {
                        c_to_a = true;
                    }
                },
                msg = receiver_c2.recv() => {
                    let (from, body) = msg.unwrap();
                    if from == pk_b && body.as_ref() == b"b-ok" {
                        b_to_c = true;
                    } else if from == pk_a && body.as_ref() == b"ac-ok" {
                        a_to_c = true;
                    }
                },
                _ = world.sleep(Duration::from_millis(30)) => {},
            }
        }
    });
}
