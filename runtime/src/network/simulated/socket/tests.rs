use super::{
    Behavior, Config, DEFAULT_SEND_WINDOW_SIZE, Fabric, Link, Network, NetworkError, Oracle,
    Revocation,
};
use crate::{
    Clock, Error, Handle, IoBuf, IoBufs, Listener as _, Network as _, Runner, Sink as _, Spawner,
    Stream, Supervisor as _,
    deterministic::{Config as DeterministicConfig, Runner as DeterministicRunner},
    network::tests,
};
use bytes::Bytes;
use commonware_macros::{select, test_group};
use commonware_utils::{NZDuration, NZUsize, ScriptedRng, SystemTimeExt as _, channel::oneshot};
use futures::{
    FutureExt as _, StreamExt as _,
    future::join,
    stream::FuturesUnordered,
    task::{ArcWake, waker},
};
use rand::Rng as _;
use rstest::rstest;
use std::{
    cell::Cell,
    collections::HashSet,
    future::{Future as _, poll_fn},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6},
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::Context as TaskContext,
    time::{Duration, SystemTime},
};

#[rstest]
#[case::tokio(crate::tokio::Runner::default())]
#[cfg_attr(target_os = "linux", case::iouring(crate::iouring::Runner::default()))]
fn test_trait<R: Runner>(#[case] runner: R)
where
    R::Context: Spawner + Clock,
{
    runner.start(|context| async move {
        tests::test_network_trait(context, Network::default).await;
    });
}

#[rstest]
#[case::tokio(crate::tokio::Runner::default())]
#[cfg_attr(target_os = "linux", case::iouring(crate::iouring::Runner::default()))]
#[test_group("slow")]
fn test_stress_trait<R: Runner>(#[case] runner: R)
where
    R::Context: Spawner + Clock,
{
    runner.start(|context| async move {
        tests::stress_test_network_trait(context, Network::default).await;
    });
}

#[test]
fn issue_6082_regression_ephemeral_ports_reused_after_close() {
    let runner = DeterministicRunner::default();
    runner.start(|_| async move {
        let network = Network::default();
        let mut listener = network
            .bind(SocketAddr::from(([127, 0, 0, 1], 8080)))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();

        // Hold one live connection so its port must never be reallocated across wrap-around.
        let pinned_client = network.dial(addr).await.unwrap();
        let (pinned_peer, pinned_l_sink, pinned_l_stream) = listener.accept().await.unwrap();
        let pinned_port = pinned_peer.port();
        assert!(super::EPHEMERAL_PORT_RANGE.contains(&pinned_port));

        let span = (super::EPHEMERAL_PORT_RANGE.end - super::EPHEMERAL_PORT_RANGE.start) as usize;
        let mut seen = HashSet::with_capacity(span);
        let mut reused = 0usize;
        for _ in 0..(span + 100) {
            let (sink, stream) = network.dial(addr).await.unwrap();
            let (peer, l_sink, l_stream) = listener.accept().await.unwrap();
            let port = peer.port();
            assert!(super::EPHEMERAL_PORT_RANGE.contains(&port));
            assert_ne!(port, pinned_port);
            if !seen.insert(port) {
                reused += 1;
            }
            drop((sink, stream, l_sink, l_stream));
        }
        assert_eq!(seen.len(), span - 1);
        assert!(reused >= 100);
        drop((pinned_client, pinned_l_sink, pinned_l_stream));
    });
}

#[test]
fn test_port_zero_binds_distinct_ports_and_rebinds_after_drop() {
    let runner = DeterministicRunner::default();
    runner.start(|_| async move {
        let network = Network::default();
        let l1 = network
            .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let l2 = network
            .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let a1 = l1.local_addr().unwrap();
        let a2 = l2.local_addr().unwrap();
        assert_ne!(a1.port(), 0);
        assert_ne!(a2.port(), 0);
        assert_ne!(a1.port(), a2.port());

        drop(l1);
        let l1_rebound = network.bind(a1).await.unwrap();
        assert_eq!(l1_rebound.local_addr().unwrap(), a1);
    });
}

#[test]
fn test_ipv6_scope_id_preserved_on_bind_and_dial() {
    let runner = DeterministicRunner::default();
    runner.start(|_| async move {
        let network = Network::default();
        let ip = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
        let s2 = SocketAddr::V6(SocketAddrV6::new(ip, 8000, 0, 2));
        let s3 = SocketAddr::V6(SocketAddrV6::new(ip, 8000, 0, 3));

        let mut l2 = network.bind(s2).await.unwrap();
        let _l3 = network.bind(s3).await.unwrap();
        assert_eq!(l2.local_addr().unwrap(), s2);

        let (mut c_sink, _c_stream) = network.dial(s2).await.unwrap();
        let (_, _s_sink, mut s_stream) = l2.accept().await.unwrap();
        c_sink.send(IoBuf::from(b"ok")).await.unwrap();
        assert_eq!(s_stream.recv(2).await.unwrap().coalesce(), b"ok");
    });
}

#[test]
fn test_host_ip_isolation_revocation_and_port_release() {
    let runner = DeterministicRunner::default();
    runner.start(|_| async move {
        let fabric = Arc::new(Fabric::default());
        let ip_a = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let ip_b = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let ip_v6 = IpAddr::V6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 1));
        let rev_a1 = Arc::new(Revocation::default());
        let rev_b = Arc::new(Revocation::default());
        let rev_v6 = Arc::new(Revocation::default());
        let host_a = Network::for_host(fabric.clone(), ip_a, rev_a1.clone(), false);
        let host_b = Network::for_host(fabric.clone(), ip_b, rev_b, false);
        let host_v6 = Network::for_host(fabric.clone(), ip_v6, rev_v6, false);

        assert!(matches!(
            host_a.bind(SocketAddr::new(ip_b, 9000)).await,
            Err(Error::BindFailed)
        ));
        assert!(matches!(
            host_a
                .bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 9000))
                .await,
            Err(Error::BindFailed)
        ));

        let mut listener_a = host_a
            .bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 9000))
            .await
            .unwrap();
        assert_eq!(
            listener_a.local_addr().unwrap(),
            SocketAddr::new(ip_a, 9000)
        );
        let listener_v6 = host_v6
            .bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 9000))
            .await
            .unwrap();
        assert_eq!(
            listener_v6.local_addr().unwrap(),
            SocketAddr::new(ip_v6, 9000)
        );

        let (mut b_sink, mut b_stream) = host_b.dial(SocketAddr::new(ip_a, 9000)).await.unwrap();
        let (peer_addr, mut a_sink, mut a_stream) = listener_a.accept().await.unwrap();
        assert_eq!(peer_addr.ip(), ip_b);

        b_sink.send(IoBuf::from(b"hi")).await.unwrap();
        assert_eq!(a_stream.recv(1).await.unwrap().coalesce(), b"h");
        assert_eq!(a_stream.peek(1), b"i");
        let _queued = host_b.dial(SocketAddr::new(ip_a, 9000)).await.unwrap();
        assert!(!fabric.inner.lock().ephemeral_in_use.is_empty());

        assert!(rev_a1.claim());
        fabric.revoke_host(ip_a);
        assert!(fabric.inner.lock().ephemeral_in_use.is_empty());
        assert!(matches!(listener_a.accept().await, Err(Error::Closed)));
        assert!(a_stream.peek(1).is_empty());
        assert!(matches!(a_stream.recv(1).await, Err(Error::Closed)));
        assert!(matches!(
            b_sink.send(IoBuf::from(b"x")).await,
            Err(Error::SendFailed)
        ));
        assert!(matches!(b_stream.recv(1).await, Err(Error::RecvFailed)));
        assert!(matches!(
            a_sink.send(IoBuf::from(b"x")).await,
            Err(Error::Closed)
        ));
        assert!(matches!(
            host_b.dial(SocketAddr::new(ip_a, 9000)).await,
            Err(Error::ConnectionFailed)
        ));
        assert!(matches!(
            host_a.bind(SocketAddr::new(ip_a, 7000)).await,
            Err(Error::Closed)
        ));
        assert!(matches!(
            host_a.dial(SocketAddr::new(ip_b, 9000)).await,
            Err(Error::Closed)
        ));
    });
}

#[test]
fn test_restart_closes_pending_local_io() {
    let config = DeterministicConfig::default().with_send_window_size(NZUsize!(1));
    DeterministicRunner::new(config).orchestrate(|world| async move {
        // The controller keeps the old handles alive across restart.
        let host = world.host(IpAddr::from([10, 0, 0, 1]));
        let local = host.context();
        let peer = world.host(IpAddr::from([10, 0, 0, 2])).context();
        let addr = SocketAddr::new(peer.ip(), 8080);
        let mut listener = peer.bind(addr).await.unwrap();
        let (mut tx, mut rx) = local.dial(addr).await.unwrap();
        let _peer = listener.accept().await.unwrap();

        // Block a second dial and both halves of the first connection.
        world
            .network()
            .set_default_link(Some(Link::ZERO.with_behavior(Behavior::Blackhole)));
        let mut dial = Box::pin(local.dial(addr));
        let mut send = Box::pin(tx.send(b"ab"));
        let mut recv = Box::pin(rx.recv(1));
        assert!(dial.as_mut().now_or_never().is_none());
        assert!(send.as_mut().now_or_never().is_none());
        assert!(recv.as_mut().now_or_never().is_none());

        // The old handles stay closed even after the same IP is live again.
        let fresh = host.restart();
        assert!(matches!(dial.now_or_never(), Some(Err(Error::Closed))));
        assert!(matches!(send.now_or_never(), Some(Err(Error::Closed))));
        assert!(matches!(recv.now_or_never(), Some(Err(Error::Closed))));
        assert!(matches!(local.bind(addr).await, Err(Error::Closed)));
        assert!(matches!(fresh.bind(addr).await, Err(Error::BindFailed)));
    });
}

#[test]
fn test_simulated_pipelined_latency_and_bandwidth() {
    DeterministicRunner::seeded(11).orchestrate(|world| async move {
        let ip_a = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let ip_b = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let h_a = world.host(ip_a);
        let h_b = world.host(ip_b);
        let c_a = h_a.context();
        let c_b = h_b.context();

        let oracle = world.network();
        oracle.set_default_link(None);
        let mut listener = c_b.bind(SocketAddr::new(ip_b, 8000)).await.unwrap();
        assert!(matches!(
            c_a.dial(SocketAddr::new(ip_b, 8000)).await,
            Err(Error::ConnectionFailed)
        ));

        oracle
            .add_link(ip_a, ip_b, Link::new(Duration::from_millis(100)))
            .unwrap();
        assert_eq!(
            oracle.add_link(ip_a, ip_b, Link::ZERO),
            Err(NetworkError::LinkExists)
        );
        oracle
            .add_link(ip_b, ip_a, Link::new(Duration::from_millis(50)))
            .unwrap();
        oracle.limit_bandwidth(ip_a, Some(1000), None);

        let (mut a_sink, _) = c_a.dial(SocketAddr::new(ip_b, 8000)).await.unwrap();
        let (_, _, mut b_stream) = listener.accept().await.unwrap();

        let t0 = world.current();
        a_sink.send(IoBuf::from(vec![1u8; 500])).await.unwrap();
        a_sink.send(IoBuf::from(vec![2u8; 500])).await.unwrap();
        assert_eq!(world.current(), t0);

        let first = b_stream.recv(500).await.unwrap();
        assert_eq!(first.coalesce().as_ref(), vec![1u8; 500].as_slice());
        assert_eq!(
            world.current().duration_since(t0).unwrap(),
            Duration::from_millis(600)
        );

        let second = b_stream.recv(500).await.unwrap();
        assert_eq!(second.coalesce().as_ref(), vec![2u8; 500].as_slice());
        assert_eq!(
            world.current().duration_since(t0).unwrap(),
            Duration::from_millis(1100)
        );
    });
}

#[test]
fn test_simulated_update_remove_partition_blackhole_and_clean_eof() {
    DeterministicRunner::seeded(22).orchestrate(|world| async move {
        let ip_a = IpAddr::V4(Ipv4Addr::new(10, 0, 1, 1));
        let ip_b = IpAddr::V4(Ipv4Addr::new(10, 0, 1, 2));
        let h_a = world.host(ip_a);
        let h_b = world.host(ip_b);
        let c_a = h_a.context();
        let c_b = h_b.context();
        let oracle = world.network();

        oracle.set_default_link(None);
        oracle
            .add_link(ip_a, ip_b, Link::new(Duration::from_millis(100)))
            .unwrap();
        oracle
            .add_link(ip_b, ip_a, Link::new(Duration::from_millis(100)))
            .unwrap();

        let mut listener = c_b.bind(SocketAddr::new(ip_b, 8001)).await.unwrap();
        let (mut a_sink, _) = c_a.dial(SocketAddr::new(ip_b, 8001)).await.unwrap();
        let (_, _, mut b_stream) = listener.accept().await.unwrap();

        // Clean Sink::drop lets already-sent bytes finish traversing latency before EOF.
        a_sink.send(IoBuf::from(b"tail")).await.unwrap();
        drop(a_sink);
        assert_eq!(b_stream.recv(4).await.unwrap().coalesce(), b"tail");
        assert!(matches!(b_stream.recv(1).await, Err(Error::RecvFailed)));

        // Blackhole holds traffic, then update_link(Deliver) resumes it cleanly.
        oracle
            .update_link(
                ip_a,
                ip_b,
                Link::new(Duration::from_millis(20)).with_behavior(Behavior::Blackhole),
            )
            .unwrap();
        let c_a_dial = h_a.context();
        let dial_task = h_a
            .context()
            .child("dialer")
            .spawn(move |_| async move { c_a_dial.dial(SocketAddr::new(ip_b, 8001)).await });
        world.sleep(Duration::from_millis(50)).await;
        oracle
            .update_link(ip_a, ip_b, Link::new(Duration::from_millis(20)))
            .unwrap();
        let (mut a_sink2, _) = dial_task.await.unwrap().unwrap();
        let (_, _, mut b_stream2) = listener.accept().await.unwrap();
        a_sink2.send(IoBuf::from(b"ok")).await.unwrap();
        assert_eq!(b_stream2.recv(2).await.unwrap().coalesce(), b"ok");

        // remove_link discards undelivered in-flight data and fails the pipe.
        oracle
            .update_link(ip_a, ip_b, Link::new(Duration::from_secs(5)))
            .unwrap();
        a_sink2.send(IoBuf::from(b"cut")).await.unwrap();
        world.sleep(Duration::from_millis(100)).await;
        oracle.remove_link(ip_a, ip_b).unwrap();
        assert_eq!(
            oracle.remove_link(ip_a, ip_b),
            Err(NetworkError::LinkMissing)
        );
        assert_eq!(
            oracle.update_link(ip_a, ip_b, Link::ZERO),
            Err(NetworkError::LinkMissing)
        );
        assert!(matches!(b_stream2.recv(3).await, Err(Error::RecvFailed)));
        assert!(matches!(
            a_sink2.send(IoBuf::from(b"x")).await,
            Err(Error::SendFailed)
        ));

        // Drop earlier connection halves so only the fresh connection below is active.
        drop((b_stream, a_sink2, b_stream2));

        // Open a fresh connection with both directions live.
        oracle
            .add_link(ip_a, ip_b, Link::new(Duration::from_millis(10)))
            .unwrap();
        let (mut a_sink3, _a_stream3) = c_a.dial(SocketAddr::new(ip_b, 8001)).await.unwrap();
        let (_, mut b_sink3, mut b_stream3) = listener.accept().await.unwrap();

        // A zero-delay reverse link exposes any empty chunk before the partition.
        oracle.update_link(ip_b, ip_a, Link::ZERO).unwrap();
        let before = oracle.statistics();
        b_sink3.send(b"").await.unwrap();
        assert_eq!(oracle.statistics(), before);

        // Only the first partition fails the two directions.
        oracle.partition(ip_a, ip_b);
        let failures_after_one = oracle.statistics().failures;
        assert_eq!(failures_after_one, before.failures + 2);
        oracle.partition(ip_a, ip_b);
        assert_eq!(oracle.statistics().failures, failures_after_one);

        // An empty send on the cut reverse link fails and poisons its sink.
        assert!(matches!(b_sink3.send(b"").await, Err(Error::SendFailed)));
        assert!(matches!(b_sink3.send(b"x").await, Err(Error::Closed)));

        // The forward reader sees the cut while the forward writer is still open.
        assert!(matches!(b_stream3.recv(1).await, Err(Error::RecvFailed)));
        assert!(matches!(
            a_sink3.send(IoBuf::from(b"x")).await,
            Err(Error::SendFailed)
        ));
        assert!(matches!(
            c_a.dial(SocketAddr::new(ip_b, 8001)).await,
            Err(Error::ConnectionFailed)
        ));

        // Healing restores the configured links for a new connection.
        oracle.heal(ip_a, ip_b);
        let (mut a_sink4, _) = c_a.dial(SocketAddr::new(ip_b, 8001)).await.unwrap();
        let (_, _, mut b_stream4) = listener.accept().await.unwrap();
        a_sink4.send(IoBuf::from(b"healed")).await.unwrap();
        assert_eq!(b_stream4.recv(6).await.unwrap().coalesce(), b"healed");
    });
}

#[test]
fn test_stream_order_preserved_on_equal_arrival_after_link_update() {
    DeterministicRunner::seeded(33).orchestrate(|world| async move {
        let ip_a = IpAddr::V4(Ipv4Addr::new(10, 0, 2, 1));
        let ip_b = IpAddr::V4(Ipv4Addr::new(10, 0, 2, 2));
        let h_a = world.host(ip_a);
        let h_b = world.host(ip_b);
        let c_a = h_a.context();
        let c_b = h_b.context();
        let oracle = world.network();

        oracle
            .add_link(ip_a, ip_b, Link::new(Duration::from_secs(1)))
            .unwrap();
        oracle.add_link(ip_b, ip_a, Link::ZERO).unwrap();
        oracle.limit_bandwidth(ip_a, Some(1), None);

        let mut listener = c_b.bind(SocketAddr::new(ip_b, 8002)).await.unwrap();
        let (mut a_sink, _) = c_a.dial(SocketAddr::new(ip_b, 8002)).await.unwrap();
        let (_, _, mut b_stream) = listener.accept().await.unwrap();

        // Send X (1s tx + 1s latency -> t=2s), then lower latency to 0 and send Y (tx t=1..2s -> t=2s).
        a_sink.send(IoBuf::from(b"X")).await.unwrap();
        oracle.update_link(ip_a, ip_b, Link::ZERO).unwrap();
        a_sink.send(IoBuf::from(b"Y")).await.unwrap();

        let received = b_stream.recv(2).await.unwrap().coalesce();
        assert_eq!(received.as_ref(), b"XY");
    });
}

#[test]
fn test_ready_sleeper_not_skipped_past_by_future_network_event() {
    DeterministicRunner::timed(Duration::from_millis(100)).orchestrate(|world| async move {
        let ip_a = IpAddr::V4(Ipv4Addr::new(10, 0, 3, 1));
        let ip_b = IpAddr::V4(Ipv4Addr::new(10, 0, 3, 2));
        let h_a = world.host(ip_a);
        let h_b = world.host(ip_b);
        let c_a = h_a.context();
        let c_b = h_b.context();
        let oracle = world.network();
        oracle.add_link(ip_a, ip_b, Link::ZERO).unwrap();
        oracle.add_link(ip_b, ip_a, Link::ZERO).unwrap();

        let mut listener = c_b.bind(SocketAddr::new(ip_b, 8003)).await.unwrap();
        let (mut a_sink, _a_stream) = c_a.dial(SocketAddr::new(ip_b, 8003)).await.unwrap();
        let (_, _b_sink, _b_stream) = listener.accept().await.unwrap();

        oracle
            .update_link(ip_a, ip_b, Link::new(Duration::from_secs(1)))
            .unwrap();
        a_sink.send(IoBuf::from(b"z")).await.unwrap();
        let t0 = world.current();
        world.sleep(Duration::from_millis(1)).await;
        assert_eq!(
            world.current().duration_since(t0).unwrap(),
            Duration::from_millis(1)
        );
    });
}

#[rstest]
#[case::poller(false)]
#[case::worker(true)]
fn test_crash_notifies_other_dials_after_callback_panic(#[case] worker: bool) {
    struct PanicOnDrop;

    impl ArcWake for PanicOnDrop {
        fn wake_by_ref(_: &Arc<Self>) {}
    }

    impl Drop for PanicOnDrop {
        fn drop(&mut self) {
            panic!("dial observer dropped");
        }
    }

    let cfg = DeterministicConfig::default().with_catch_panics(true);
    DeterministicRunner::new(cfg).orchestrate(|world| async move {
        // Only the cut can wake these two dials.
        let a = world.host(IpAddr::from([10, 0, 0, 1])).context();
        let b = world.host(IpAddr::from([10, 0, 0, 2]));
        let addr = SocketAddr::new(b.ip(), 8080);
        let _listener = b.context().bind(addr).await.unwrap();
        world
            .network()
            .add_link(
                a.ip(),
                b.ip(),
                Link::ZERO.with_behavior(Behavior::Blackhole),
            )
            .unwrap();

        // The first callback unwinds as it releases its last owner.
        let mut first = Box::pin(a.dial(addr));
        assert!(
            first
                .as_mut()
                .poll(&mut TaskContext::from_waker(&waker(Arc::new(PanicOnDrop))))
                .is_pending()
        );
        let mut second = FuturesUnordered::new();
        second.push(a.dial(addr));
        assert!(second.next().now_or_never().is_none());

        // The second dial depends on its own callback to observe the connection failure.
        if worker {
            assert!(std::thread::spawn(move || b.crash()).join().is_err());
        } else {
            let crash = a.child("crash").spawn(move |_| async move { b.crash() });
            assert!(matches!(crash.await, Err(Error::Exited)));
        }
        assert!(matches!(
            second.next().now_or_never(),
            Some(Some(Err(Error::ConnectionFailed)))
        ));
    });
}

#[derive(Default)]
struct PanicOnWake(AtomicUsize);

impl ArcWake for PanicOnWake {
    fn wake_by_ref(this: &Arc<Self>) {
        this.0.fetch_add(1, Ordering::Relaxed);
        panic!("socket callback failed");
    }
}

#[test]
fn test_teardown_notifies_other_dials_after_callback_panic() {
    // Keep two pending dials on the same link until the controller returns.
    let count = Arc::new(WakeCount(AtomicUsize::new(0)));
    let seen = count.clone();
    let result = catch_unwind(AssertUnwindSafe(|| {
        let _listener = DeterministicRunner::default().orchestrate(|world| async move {
            let a = world.host(IpAddr::from([10, 0, 0, 1])).context();
            let b = world.host(IpAddr::from([10, 0, 0, 2])).context();
            let addr = SocketAddr::new(b.ip(), 8080);
            let listener = b.bind(addr).await.unwrap();
            world
                .network()
                .add_link(
                    a.ip(),
                    b.ip(),
                    Link::ZERO.with_behavior(Behavior::Blackhole),
                )
                .unwrap();

            // The task owns both dials, so the fabric must claim both wakes before cancellation.
            let (ready, parked) = oneshot::channel();
            let _task = a.spawn(move |ctx| async move {
                let mut first = Box::pin(ctx.dial(addr));
                let mut second = Box::pin(ctx.dial(addr));
                assert!(
                    first
                        .as_mut()
                        .poll(&mut TaskContext::from_waker(&waker(Arc::new(
                            PanicOnWake::default()
                        ))))
                        .is_pending()
                );
                assert!(
                    second
                        .as_mut()
                        .poll(&mut TaskContext::from_waker(&waker(seen)))
                        .is_pending()
                );
                ready.send(()).unwrap();
                std::future::pending::<()>().await;
            });
            parked.await.unwrap();
            listener
        });
    }));

    // Report the first callback's panic only after the second one runs.
    assert_eq!(
        result.unwrap_err().downcast_ref::<&str>(),
        Some(&"socket callback failed")
    );
    assert_eq!(count.0.load(Ordering::Relaxed), 1);
}

#[test]
fn test_listener_drop_does_not_wake_canceled_accept() {
    DeterministicRunner::default().start(|ctx| async move {
        // Cancel the accept while the listener still owns the binding.
        let mut listener = ctx.bind(SocketAddr::new(ctx.ip(), 8080)).await.unwrap();
        let wakes = Arc::new(WakeCount(AtomicUsize::new(0)));
        let wake = waker(wakes.clone());
        assert!(
            Box::pin(listener.accept())
                .as_mut()
                .poll(&mut TaskContext::from_waker(&wake))
                .is_pending()
        );

        // A native wake here would spend an extra scheduler cycle on the canceled accept.
        drop(listener);
        assert_eq!(wakes.0.load(Ordering::Relaxed), 0);
    });
}

#[rstest]
#[case::no_waiter(false)]
#[case::panicking_waiter(true)]
fn test_jitter_panic_does_not_hide_eof(#[case] parked: bool) {
    let cfg = DeterministicConfig::default()
        .with_rng(ScriptedRng::new([]))
        .with_catch_panics(true)
        .with_read_write_timeout(None);
    DeterministicRunner::new(cfg).orchestrate(|world| async move {
        // Establish the connection without drawing from the empty script.
        let a = world.host(IpAddr::from([10, 0, 0, 1])).context();
        let b = world.host(IpAddr::from([10, 0, 0, 2])).context();
        let addr = SocketAddr::new(b.ip(), 8080);
        let mut listener = b.bind(addr).await.unwrap();
        let (mut writer, _rx) = a.dial(addr).await.unwrap();
        let (_, _tx, mut reader) = listener.accept().await.unwrap();

        // Closing the writer during unwinding can itself invoke a failing callback.
        let mut read = Box::pin(reader.recv(1));
        let callback = Arc::new(PanicOnWake::default());
        if parked {
            let wake = waker(callback.clone());
            assert!(
                read.as_mut()
                    .poll(&mut TaskContext::from_waker(&wake))
                    .is_pending()
            );
        }

        // The first write fails before a single byte enters the scheduler.
        world
            .network()
            .add_link(
                a.ip(),
                b.ip(),
                Link::ZERO.with_jitter(Duration::from_nanos(1)),
            )
            .unwrap();
        let task = a.spawn(move |_| async move { writer.send(b"x").await });
        assert!(matches!(task.await, Err(Error::Exited)));
        assert_eq!(callback.0.load(Ordering::Relaxed), usize::from(parked));
        assert!(matches!(read.now_or_never(), Some(Err(Error::RecvFailed))));
    });
}

#[rstest]
#[case::held_write(false, false)]
#[case::held_dial(true, false)]
#[case::default_link(false, true)]
fn test_jitter_panic_preserves_held_traffic(#[case] dial_fails: bool, #[case] default_link: bool) {
    // Use the only sample pair for the first byte. The next draw exhausts the script.
    let cfg = DeterministicConfig::default()
        .with_rng(ScriptedRng::new([1u64 << 62, 1u64 << 63]))
        .with_connect_timeout(None)
        .with_read_write_timeout(None);
    DeterministicRunner::new(cfg).orchestrate(|world| async move {
        let a = world.host(IpAddr::from([10, 0, 0, 1])).context();
        let b = world.host(IpAddr::from([10, 0, 0, 2])).context();
        let addr = SocketAddr::new(b.ip(), 8080);
        let mut listener = b.bind(addr).await.unwrap();
        let (mut writer, _rx) = a.dial(addr).await.unwrap();
        let (_, _tx, mut reader) = listener.accept().await.unwrap();

        // A pending dial shares the link with bytes already accepted for delivery.
        let network = world.network();
        let blocked = Link::ZERO.with_behavior(Behavior::Blackhole);
        if default_link {
            network.set_default_link(Some(blocked));
        } else {
            network.add_link(a.ip(), b.ip(), blocked).unwrap();
        }
        let update = |link| {
            if default_link {
                network.set_default_link(Some(link));
            } else {
                network.update_link(a.ip(), b.ip(), link).unwrap();
            }
        };
        let mut dial = Box::pin(a.dial(addr));
        assert!(futures::poll!(&mut dial).is_pending());
        writer.send(b"x").await.unwrap();
        if !dial_fails {
            writer.send(b"y").await.unwrap();
        }

        // A failed change must leave the old behavior and the accepted order intact.
        let failed = catch_unwind(AssertUnwindSafe(|| {
            update(Link::ZERO.with_jitter(Duration::from_nanos(1)))
        }));
        assert!(
            crate::utils::extract_panic_message(&*failed.unwrap_err()).contains("scripted RNG")
        );

        // Restoring delivery releases the held prefix before a new send and wakes the dial.
        update(Link::ZERO);
        writer.send(b"z").await.unwrap();
        let expected = if dial_fails { b"xz".as_slice() } else { b"xyz" };
        assert_eq!(
            reader
                .recv(expected.len())
                .now_or_never()
                .unwrap()
                .unwrap()
                .coalesce(),
            expected
        );
        assert!(matches!(dial.now_or_never(), Some(Ok(_))));
    });
}

#[test]
fn test_blackholed_dials_do_not_multiply_wakeups_or_leak() {
    DeterministicRunner::timed(Duration::from_secs(5)).orchestrate(|world| async move {
        let ip_a = IpAddr::V4(Ipv4Addr::new(10, 0, 4, 1));
        let ip_b = IpAddr::V4(Ipv4Addr::new(10, 0, 4, 2));
        let ip_c = IpAddr::V4(Ipv4Addr::new(10, 0, 4, 3));
        let h_a = world.host(ip_a);
        let h_b = world.host(ip_b);
        let c_a1 = h_a.context();
        let c_a2 = h_a.context();
        let c_b = h_b.context();
        let oracle = world.network();
        oracle
            .add_link(ip_a, ip_b, Link::ZERO.with_behavior(Behavior::Blackhole))
            .unwrap();
        oracle.add_link(ip_b, ip_a, Link::ZERO).unwrap();
        let _listener = c_b.bind(SocketAddr::new(ip_b, 8004)).await.unwrap();

        let polls = Arc::new(AtomicUsize::new(0));
        let polls_clone = polls.clone();
        let dialer = h_a
            .context()
            .child("blackholed")
            .spawn(move |_| async move {
                let d1 = c_a1.dial(SocketAddr::new(ip_b, 8004));
                let d2 = c_a2.dial(SocketAddr::new(ip_b, 8004));
                let mut joined = Box::pin(join(d1, d2));
                poll_fn(|cx| {
                    polls_clone.fetch_add(1, Ordering::Relaxed);
                    joined.as_mut().poll(cx)
                })
                .await
            });

        // Park both dials, then refresh the dial table on every unrelated change.
        oracle.add_link(ip_a, ip_c, Link::ZERO).unwrap();
        world.sleep(Duration::from_millis(10)).await;
        for behavior in [Behavior::Blackhole, Behavior::Deliver]
            .into_iter()
            .cycle()
            .take(20)
        {
            oracle
                .update_link(ip_a, ip_c, Link::ZERO.with_behavior(behavior))
                .unwrap();
            world.sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(polls.load(Ordering::Relaxed), 1);

        // Canceling both parked dials releases their timers and registrations.
        dialer.abort();
        let _ = dialer.await;
        let inner = oracle.fabric.inner.lock();
        assert!(inner.pending_dials.is_empty());
        assert!(inner.deadlines.is_empty());
    });
}

#[test]
fn test_reentrant_bytes_owner_drop_does_not_deadlock_fabric() {
    struct StatsOnDrop {
        data: Vec<u8>,
        oracle: super::Oracle,
    }
    impl AsRef<[u8]> for StatsOnDrop {
        fn as_ref(&self) -> &[u8] {
            &self.data
        }
    }
    impl Drop for StatsOnDrop {
        fn drop(&mut self) {
            let _ = self.oracle.statistics();
        }
    }

    DeterministicRunner::timed(Duration::from_secs(5)).orchestrate(|world| async move {
        let ip_a = IpAddr::V4(Ipv4Addr::new(10, 0, 5, 1));
        let ip_b = IpAddr::V4(Ipv4Addr::new(10, 0, 5, 2));
        let h_a = world.host(ip_a);
        let h_b = world.host(ip_b);
        let c_a = h_a.context();
        let c_b = h_b.context();
        let oracle = world.network();
        oracle
            .add_link(ip_a, ip_b, Link::new(Duration::from_millis(10)))
            .unwrap();
        oracle.add_link(ip_b, ip_a, Link::ZERO).unwrap();

        let mut listener = c_b.bind(SocketAddr::new(ip_b, 8005)).await.unwrap();
        let (mut a_sink, _) = c_a.dial(SocketAddr::new(ip_b, 8005)).await.unwrap();
        let (_, _, mut b_stream) = listener.accept().await.unwrap();

        let payload = Bytes::from_owner(StatsOnDrop {
            data: b"safe".to_vec(),
            oracle: oracle.clone(),
        });
        a_sink.send(payload).await.unwrap();
        assert_eq!(b_stream.recv(4).await.unwrap().coalesce(), b"safe");
    });
}

#[test]
fn test_default_link_resumes_only_inherited_directions() {
    DeterministicRunner::default().orchestrate(|world| async move {
        // Two dialers share a listener. One direction has an explicit override.
        let a = world.host(IpAddr::from([10, 0, 0, 1])).context();
        let b = world.host(IpAddr::from([10, 0, 0, 2])).context();
        let c = world.host(IpAddr::from([10, 0, 0, 3])).context();
        let addr = SocketAddr::new(b.ip(), 8080);
        let mut listener = b.bind(addr).await.unwrap();
        let (mut ab, mut ba) = a.dial(addr).await.unwrap();
        let (_, mut to_a, mut from_a) = listener.accept().await.unwrap();
        let (mut cb, _) = c.dial(addr).await.unwrap();
        let (_, _, mut from_c) = listener.accept().await.unwrap();

        // A change in the default must release both inherited directions together.
        let oracle = world.network();
        let blocked = Link::ZERO.with_behavior(Behavior::Blackhole);
        oracle.set_default_link(Some(blocked));
        oracle.add_link(c.ip(), b.ip(), blocked).unwrap();
        ab.send(b"a").await.unwrap();
        to_a.send(b"b").await.unwrap();
        cb.send(b"c").await.unwrap();
        assert_eq!(oracle.statistics().bytes, 0);
        oracle.set_default_link(Some(Link::ZERO));
        assert_eq!(oracle.statistics().bytes, 2);
        assert_eq!(from_a.recv(1).await.unwrap().coalesce(), b"a");
        assert_eq!(ba.recv(1).await.unwrap().coalesce(), b"b");

        // The explicit override keeps holding its own bytes until it changes.
        oracle.update_link(c.ip(), b.ip(), Link::ZERO).unwrap();
        assert_eq!(from_c.recv(1).await.unwrap().coalesce(), b"c");
    });
}

#[test]
fn test_set_default_link_none_clears_orphan_deliveries_and_fifo_history() {
    DeterministicRunner::timed(Duration::from_secs(30)).orchestrate(|world| async move {
        let ip_a = IpAddr::V4(Ipv4Addr::new(10, 0, 6, 1));
        let ip_b = IpAddr::V4(Ipv4Addr::new(10, 0, 6, 2));
        let h_a = world.host(ip_a);
        let h_b = world.host(ip_b);
        let c_a = h_a.context();
        let c_b = h_b.context();
        let oracle = world.network();

        // Keep the old connection halves alive across set_default_link(None) so the cut alone must clear the link's
        // pending arrivals.
        oracle.set_default_link(Some(Link::new(Duration::from_secs(4))));
        let mut listener = c_b.bind(SocketAddr::new(ip_b, 8006)).await.unwrap();
        let (mut a_sink, _a_stream) = c_a.dial(SocketAddr::new(ip_b, 8006)).await.unwrap();
        let (_, _b_sink, mut b_stream) = listener.accept().await.unwrap();
        a_sink.send(IoBuf::from(b"X")).await.unwrap();

        oracle.set_default_link(None);
        assert!(matches!(b_stream.recv(1).await, Err(Error::RecvFailed)));

        oracle.add_link(ip_a, ip_b, Link::ZERO).unwrap();
        oracle.add_link(ip_b, ip_a, Link::ZERO).unwrap();

        let t0 = world.current();
        let (mut a_sink2, _) = c_a.dial(SocketAddr::new(ip_b, 8006)).await.unwrap();
        let (_, _, mut b_stream2) = listener.accept().await.unwrap();
        a_sink2.send(IoBuf::from(b"Y")).await.unwrap();
        assert_eq!(b_stream2.recv(1).await.unwrap().coalesce(), b"Y");
        assert_eq!(world.current(), t0);
    });
}

#[test]
fn test_retired_oracle_does_not_mutate_checkpoint_and_bandwidth_audit_distinct() {
    // Leave a jittered connection open until retirement. Closing the reader sooner
    // would reject even a live write before it could sample the link.
    let run_and_recover = |poll_stale: bool| {
        let ((stale_oracle, mut stale_sink, _reader), checkpoint) = DeterministicRunner::seeded(9)
            .orchestrate_and_recover(|world| async move {
                let oracle = world.network();
                let addr = SocketAddr::from(([127, 0, 0, 1], 8099));
                oracle
                    .add_link(
                        addr.ip(),
                        addr.ip(),
                        Link::new(Duration::from_millis(5)).with_jitter(Duration::from_millis(2)),
                    )
                    .unwrap();
                let local = world.host(addr.ip()).context();
                let mut l = local.bind(addr).await.unwrap();
                let (sink, _stream) = local.dial(addr).await.unwrap();
                let (_, _, reader) = l.accept().await.unwrap();
                (oracle, sink, reader)
            });

        // Stale operations must leave the recovered audit and random stream unchanged.
        if poll_stale {
            let ip_a = IpAddr::V4(Ipv4Addr::new(10, 0, 7, 1));
            let ip_b = IpAddr::V4(Ipv4Addr::new(10, 0, 7, 2));
            let _ = stale_oracle.add_link(ip_a, ip_b, Link::new(Duration::from_millis(5)));
            stale_oracle.limit_bandwidth(ip_a, Some(100), None);
            assert!(matches!(
                stale_sink.send(IoBuf::from(b"late")).now_or_never(),
                Some(Err(Error::Closed))
            ));
        }
        let audit_before = checkpoint.auditor().state();
        let draw = DeterministicRunner::from(checkpoint)
            .orchestrate(|mut world| async move { world.next_u64() });
        (audit_before, draw)
    };
    assert_eq!(run_and_recover(false), run_and_recover(true));

    // An absent bandwidth limit and the largest finite limit have distinct audit digests.
    let ip_a = IpAddr::V4(Ipv4Addr::new(10, 0, 7, 1));
    let run = |egress: Option<usize>| {
        DeterministicRunner::seeded(9).orchestrate(|world| async move {
            world.network().limit_bandwidth(ip_a, egress, None);
            world.auditor().state()
        })
    };
    assert_ne!(run(None), run(Some(usize::MAX)));
}

#[test]
fn test_remove_link_preserves_arrived_prefix_and_partition_releases_ephemeral_ports() {
    DeterministicRunner::timed(Duration::from_secs(10)).orchestrate(|world| async move {
        let ip_a = IpAddr::V4(Ipv4Addr::new(10, 0, 8, 1));
        let ip_b = IpAddr::V4(Ipv4Addr::new(10, 0, 8, 2));
        let h_a = world.host(ip_a);
        let h_b = world.host(ip_b);
        let c_a = h_a.context();
        let c_b = h_b.context();
        let oracle = world.network();

        oracle.set_default_link(None);
        oracle.add_link(ip_a, ip_b, Link::ZERO).unwrap();
        oracle.add_link(ip_b, ip_a, Link::ZERO).unwrap();

        let mut listener = c_b.bind(SocketAddr::new(ip_b, 8008)).await.unwrap();
        let (mut a_sink, _a_stream) = c_a.dial(SocketAddr::new(ip_b, 8008)).await.unwrap();
        let (_, _b_sink, mut b_stream) = listener.accept().await.unwrap();

        // Send arrived prefix on Link::ZERO, then raise latency and send an in-flight suffix.
        a_sink.send(IoBuf::from(b"due")).await.unwrap();
        oracle
            .update_link(ip_a, ip_b, Link::new(Duration::from_secs(5)))
            .unwrap();
        a_sink.send(IoBuf::from(b"cut")).await.unwrap();
        oracle.remove_link(ip_a, ip_b).unwrap();

        // Only the prefix that reached the receive buffer remains readable.
        assert_eq!(b_stream.recv(3).await.unwrap().coalesce(), b"due");
        assert!(matches!(b_stream.recv(1).await, Err(Error::RecvFailed)));

        // Bidirectional partition releases ephemeral ports even while failed handles stay held.
        oracle.add_link(ip_a, ip_b, Link::ZERO).unwrap();
        let mut retained = Vec::new();
        for _ in 0..8 {
            let conn = c_a.dial(SocketAddr::new(ip_b, 8008)).await.unwrap();
            let accepted = listener.accept().await.unwrap();
            oracle.partition(ip_a, ip_b);
            oracle.heal(ip_a, ip_b);
            retained.push((conn, accepted));
        }
        assert!(oracle.fabric.inner.lock().ephemeral_in_use.is_empty());
        drop(retained);

        // Two closed readers leave no usable direction even if a stale sink survives.
        let (stale, reader) = c_a.dial(SocketAddr::new(ip_b, 8008)).await.unwrap();
        let (_, writer, peer_reader) = listener.accept().await.unwrap();
        drop((reader, writer, peer_reader));
        assert!(oracle.fabric.inner.lock().ephemeral_in_use.is_empty());
        drop(stale);

        // Once EOF poisons the last reader, keeping it cannot reserve the port.
        let (tx, mut rx) = c_a.dial(SocketAddr::new(ip_b, 8008)).await.unwrap();
        let (_, mut writer, peer_reader) = listener.accept().await.unwrap();
        writer.send(b"x").await.unwrap();
        drop((writer, peer_reader, tx));
        assert_eq!(rx.recv(1).await.unwrap().coalesce(), b"x");
        assert!(matches!(rx.recv(1).await, Err(Error::RecvFailed)));
        assert!(oracle.fabric.inner.lock().ephemeral_in_use.is_empty());
        drop(rx);
    });
}

#[test]
fn test_fail_behavior_jitter_ingress_cap_backpressure_and_set_online() {
    // 1. Seeded jitter preserves byte ordering and deterministic auditor state.
    let run_jitter = || {
        DeterministicRunner::seeded(41).orchestrate(|world| async move {
            let ip_a = IpAddr::V4(Ipv4Addr::new(10, 0, 9, 1));
            let ip_b = IpAddr::V4(Ipv4Addr::new(10, 0, 9, 2));
            let h_a = world.host(ip_a);
            let h_b = world.host(ip_b);
            let c_a = h_a.context();
            let c_b = h_b.context();
            let oracle = world.network();
            oracle
                .add_link(
                    ip_a,
                    ip_b,
                    Link::new(Duration::from_millis(20)).with_jitter(Duration::from_millis(10)),
                )
                .unwrap();
            oracle.add_link(ip_b, ip_a, Link::ZERO).unwrap();

            let mut l = c_b.bind(SocketAddr::new(ip_b, 8009)).await.unwrap();
            let (mut s, _) = c_a.dial(SocketAddr::new(ip_b, 8009)).await.unwrap();
            let (_, _, mut r) = l.accept().await.unwrap();
            for i in 0..16u8 {
                s.send(IoBuf::from(vec![i; 4])).await.unwrap();
            }
            let got = r.recv(64).await.unwrap().coalesce();
            for i in 0..16u8 {
                assert_eq!(&got.as_ref()[i as usize * 4..(i as usize + 1) * 4], &[i; 4]);
            }
            world.auditor().state()
        })
    };
    assert_eq!(run_jitter(), run_jitter());

    // 2. Behavior::Fail, set_online(false/true), ingress bandwidth cap, and >64 KiB
    //    backpressure over a latency link.
    DeterministicRunner::timed(Duration::from_secs(30)).orchestrate(|world| async move {
        let ip_a = IpAddr::V4(Ipv4Addr::new(10, 0, 9, 10));
        let ip_b = IpAddr::V4(Ipv4Addr::new(10, 0, 9, 11));
        let h_a = world.host(ip_a);
        let h_b = world.host(ip_b);
        let c_a = h_a.context();
        let c_b = h_b.context();
        let oracle = world.network();

        oracle
            .add_link(ip_a, ip_b, Link::new(Duration::from_millis(10)))
            .unwrap();
        oracle.add_link(ip_b, ip_a, Link::ZERO).unwrap();
        let mut l = c_b.bind(SocketAddr::new(ip_b, 8010)).await.unwrap();
        let (mut s, _) = c_a.dial(SocketAddr::new(ip_b, 8010)).await.unwrap();
        let (_, _, mut r) = l.accept().await.unwrap();

        // Behavior::Fail cuts active pipes and refuses new dials until switched back to Deliver.
        oracle
            .update_link(ip_a, ip_b, Link::ZERO.with_behavior(Behavior::Fail))
            .unwrap();
        assert!(matches!(
            s.send(IoBuf::from(b"x")).await,
            Err(Error::SendFailed)
        ));
        assert!(matches!(r.recv(1).await, Err(Error::RecvFailed)));
        assert!(matches!(
            c_a.dial(SocketAddr::new(ip_b, 8010)).await,
            Err(Error::ConnectionFailed)
        ));
        oracle
            .update_link(ip_a, ip_b, Link::new(Duration::from_millis(10)))
            .unwrap();

        // set_online(false) cuts connections and blocks dials while keeping listener bound.
        let (mut s2, _) = c_a.dial(SocketAddr::new(ip_b, 8010)).await.unwrap();
        let (_, _, mut r2) = l.accept().await.unwrap();
        oracle.set_online(ip_b, false);
        assert!(matches!(
            s2.send(IoBuf::from(b"x")).await,
            Err(Error::SendFailed)
        ));
        assert!(matches!(r2.recv(1).await, Err(Error::RecvFailed)));
        assert!(matches!(
            c_a.dial(SocketAddr::new(ip_b, 8010)).await,
            Err(Error::ConnectionFailed)
        ));
        oracle.set_online(ip_b, true);

        // Reconnects to the same listener, enforces ingress cap, and applies >64 KiB backpressure.
        oracle.limit_bandwidth(ip_b, None, Some(64 * 1024));
        let (mut s3, _) = c_a.dial(SocketAddr::new(ip_b, 8010)).await.unwrap();
        let (_, _, mut r3) = l.accept().await.unwrap();
        let payload = vec![0xABu8; 128 * 1024];
        let t0 = world.current();
        let send_task = h_a.context().child("sender").spawn({
            let payload = payload.clone();
            move |_| async move { s3.send(IoBuf::from(payload)).await.unwrap() }
        });
        let received = r3.recv(payload.len()).await.unwrap().coalesce();
        send_task.await.unwrap();
        assert_eq!(received.as_ref(), payload.as_slice());

        // The reader must pull the first window before the second can start.
        // Each 64 KiB window takes 1 s to transmit and 10 ms to propagate.
        assert!(world.current().duration_since(t0).unwrap() >= Duration::from_millis(2020));
    });
}

#[test]
fn test_dial_rtt_connect_timeout_and_fail_then_deliver_during_blackhole() {
    let cfg = DeterministicConfig::default()
        .with_seed(51)
        .with_connect_timeout(Some(NZDuration!(Duration::from_millis(500))))
        .with_read_write_timeout(Some(NZDuration!(Duration::from_secs(5))));
    DeterministicRunner::new(cfg).orchestrate(|world| async move {
        let ip_a = IpAddr::V4(Ipv4Addr::new(10, 0, 10, 1));
        let ip_b = IpAddr::V4(Ipv4Addr::new(10, 0, 10, 2));
        let h_a = world.host(ip_a);
        let h_b = world.host(ip_b);
        let c_a = h_a.context();
        let c_b = h_b.context();
        let oracle = world.network();

        // 1. dial() models forward + reverse propagation RTT (120ms + 80ms = 200ms).
        oracle
            .add_link(ip_a, ip_b, Link::new(Duration::from_millis(120)))
            .unwrap();
        oracle
            .add_link(ip_b, ip_a, Link::new(Duration::from_millis(80)))
            .unwrap();
        let mut l = c_b.bind(SocketAddr::new(ip_b, 8020)).await.unwrap();
        let t0 = world.current();
        let mut dial = Box::pin(c_a.dial(SocketAddr::new(ip_b, 8020)));
        assert!(dial.as_mut().now_or_never().is_none());

        // A default link change must not restart the explicit links' round trip.
        world.sleep(Duration::from_millis(50)).await;
        oracle.set_default_link(Some(Link::ZERO.with_behavior(Behavior::Blackhole)));
        let (_s, _r) = dial.await.unwrap();
        let _ = l.accept().await.unwrap();
        assert_eq!(
            world.current().duration_since(t0).unwrap(),
            Duration::from_millis(200)
        );

        // 2. Blackholed dial times out at connect_timeout (500ms) with Error::Timeout.
        oracle
            .update_link(ip_a, ip_b, Link::ZERO.with_behavior(Behavior::Blackhole))
            .unwrap();
        let t1 = world.current();
        let err = c_a.dial(SocketAddr::new(ip_b, 8020)).await.err().unwrap();
        assert!(
            matches!(err, Error::Timeout),
            "expected Timeout, got {err:?}"
        );
        assert_eq!(
            world.current().duration_since(t1).unwrap(),
            Duration::from_millis(500)
        );

        // 3. Fail -> Deliver toggle while a dial is parked in Blackhole must not lose the failure.
        let c_a2 = h_a.context();
        let parked = h_a
            .context()
            .child("parked_dial")
            .spawn(move |_| async move { c_a2.dial(SocketAddr::new(ip_b, 8020)).await });
        world.sleep(Duration::from_millis(20)).await;
        oracle
            .update_link(ip_a, ip_b, Link::ZERO.with_behavior(Behavior::Fail))
            .unwrap();
        oracle.update_link(ip_a, ip_b, Link::ZERO).unwrap();
        assert!(matches!(
            parked.await.unwrap(),
            Err(Error::ConnectionFailed)
        ));
    });
}

#[rstest]
#[case::late_credit(5)]
#[case::early_credit(1)]
fn test_send_deadline_during_buffer_copy(
    #[case] drain_ms: u64,
    #[values(false, true)] parked: bool,
) {
    struct Pause(std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>);

    impl AsRef<[u8]> for Pause {
        fn as_ref(&self) -> &[u8] {
            b"x"
        }
    }

    impl Drop for Pause {
        fn drop(&mut self) {
            self.0.send(()).unwrap();
            self.1.recv().unwrap();
        }
    }

    let cfg = DeterministicConfig::default()
        .with_read_write_timeout(Some(NZDuration!(Duration::from_millis(2))));
    DeterministicRunner::new(cfg).orchestrate(|world| async move {
        let a = world.host(IpAddr::from([10, 0, 0, 1])).context();
        let b = world.host(IpAddr::from([10, 0, 0, 2])).context();
        let addr = SocketAddr::new(b.ip(), 8080);
        let mut listener = b.bind(addr).await.unwrap();
        let (mut tx, _) = a.dial(addr).await.unwrap();
        let (_, _, mut rx) = listener.accept().await.unwrap();

        // Start with an empty window or force one pending poll. In both
        // cases the sender can submit a full window at time zero.
        let window = DEFAULT_SEND_WINDOW_SIZE;
        if parked {
            tx.send(vec![0u8; window]).await.unwrap();
        }
        let expected = world.network().statistics().bytes + window as u64;
        let (entered, entering) = std::sync::mpsc::channel();
        let (release, released) = std::sync::mpsc::channel();
        let mut send = Box::pin(async move {
            let bufs = [
                IoBuf::from(vec![0u8; window]),
                IoBuf::from(Bytes::from_owner(Pause(entered, released))),
                IoBuf::from(b"y"),
            ];
            let sent = tx.send(bufs).await;
            (sent, tx)
        });
        if parked {
            assert!(send.as_mut().now_or_never().is_none());
            rx.recv(window).await.unwrap();
        }

        // Dropping the second buffer pauses the worker after the prefix
        // has filled the window and before either suffix byte is submitted.
        let worker = std::thread::spawn(move || send.now_or_never().unwrap());
        entering.recv().unwrap();
        assert_eq!(world.network().statistics().bytes, expected);

        // Resume the copy at 5 ms. Only the time at which credit returns varies.
        let resume = world.current() + Duration::from_millis(5);
        world.sleep(Duration::from_millis(drain_ms)).await;
        rx.recv(window).await.unwrap();
        world.sleep_until(resume).await;
        release.send(()).unwrap();
        let (sent, mut tx) = worker.join().unwrap();
        if drain_ms == 1 {
            sent.unwrap();
            assert_eq!(rx.recv(2).await.unwrap().coalesce(), b"xy");
        } else {
            assert!(matches!(sent, Err(Error::Timeout)));
            assert!(matches!(tx.send(b"again").await, Err(Error::Closed)));
            assert_eq!(world.network().statistics().bytes, expected);
        }
    });
}

#[test]
fn test_small_writes_share_receive_storage() {
    DeterministicRunner::default().orchestrate(|world| async move {
        // Queue one byte per write without draining the reader.
        let ctx = world.host(Ipv4Addr::LOCALHOST.into()).context();
        let addr = SocketAddr::new(ctx.ip(), 8080);
        let mut listener = ctx.bind(addr).await.unwrap();
        let (mut tx, _) = ctx.dial(addr).await.unwrap();
        let (_, _, mut rx) = listener.accept().await.unwrap();
        for byte in 0..=u8::MAX {
            tx.send(vec![byte]).await.unwrap();
        }

        // Delivery counts each write, but the byte stream needs only one buffer.
        let network = world.network();
        {
            let inner = network.fabric.inner.lock();
            let pipe = inner.pipes.values().find(|p| p.recv_buf_len > 0).unwrap();
            assert_eq!(inner.stats.deliveries, 256);
            assert_eq!(pipe.recv_buf.len(), 1);
        }
        let bytes = rx.recv(256).await.unwrap().coalesce();
        assert!(bytes.as_ref().iter().copied().eq(0..=u8::MAX));
    });
}

#[test]
fn test_standalone_socket_buffer_sizes() {
    DeterministicRunner::default().start(|_| async {
        // Fill a three-byte window before the peer reads anything.
        let network = Network::new(Config {
            read_buffer_size: NZUsize!(1),
            send_window_size: NZUsize!(3),
        });
        let addr = SocketAddr::from(([127, 0, 0, 1], 8080));
        let mut listener = network.bind(addr).await.unwrap();
        let (mut tx, _) = network.dial(addr).await.unwrap();
        let (_, _, mut rx) = listener.accept().await.unwrap();
        tx.send(b"abc").await.unwrap();
        let mut send = Box::pin(tx.send(b"d"));
        assert!(send.as_mut().now_or_never().is_none());

        // A one-byte read frees one slot without reading ahead.
        assert_eq!(rx.recv(1).await.unwrap().coalesce(), b"a");
        assert!(rx.peek(2).is_empty());
        assert!(matches!(send.now_or_never(), Some(Ok(()))));
        assert_eq!(rx.recv(3).await.unwrap().coalesce(), b"bcd");
    });
}

#[test]
fn test_socket_buffer_sizes_survive_recovery() {
    // Restore a window twice the default and a two-byte read buffer.
    const WINDOW: usize = 128 * 1024;
    let config = DeterministicConfig::default()
        .with_send_window_size(NZUsize!(WINDOW))
        .with_read_buffer_size(NZUsize!(2));
    let ((), checkpoint) = DeterministicRunner::new(config).orchestrate_and_recover(|_| async {});
    DeterministicRunner::from(checkpoint).orchestrate(|world| async move {
        let a = world.host(IpAddr::from([10, 0, 0, 1])).context();
        let b = world.host(IpAddr::from([10, 0, 0, 2])).context();
        let addr = SocketAddr::new(b.ip(), 8080);
        let mut listener = b.bind(addr).await.unwrap();
        let (mut tx, _) = a.dial(addr).await.unwrap();
        let (_, _, mut rx) = listener.accept().await.unwrap();
        let delay = Duration::from_millis(100);
        world
            .network()
            .add_link(a.ip(), b.ip(), Link::new(delay))
            .unwrap();

        // The whole window enters the link at once. Arrival alone frees no space.
        assert!(matches!(
            tx.send(vec![7; WINDOW]).now_or_never(),
            Some(Ok(()))
        ));
        let mut send = Box::pin(tx.send(b"xy"));
        assert!(send.as_mut().now_or_never().is_none());
        world.sleep(delay).await;
        assert_eq!(world.network().statistics().bytes, WINDOW as u64);
        assert!(send.as_mut().now_or_never().is_none());

        // One requested byte and one prefetched byte release the two-byte write.
        assert_eq!(rx.recv(1).await.unwrap().coalesce(), &[7]);
        assert_eq!(rx.peek(2), &[7]);
        assert!(matches!(send.now_or_never(), Some(Ok(()))));
        assert_eq!(rx.recv(WINDOW - 1).await.unwrap().len(), WINDOW - 1);
        assert_eq!(rx.recv(2).await.unwrap().coalesce(), b"xy");
    });
}

#[test]
fn test_read_write_timeout_on_stalled_send_and_recv() {
    let cfg = DeterministicConfig::default()
        .with_seed(52)
        .with_send_window_size(NZUsize!(3))
        .with_read_write_timeout(Some(NZDuration!(Duration::from_millis(300))));
    DeterministicRunner::new(cfg).orchestrate(|world| async move {
        let ip_a = IpAddr::V4(Ipv4Addr::new(10, 0, 11, 1));
        let ip_b = IpAddr::V4(Ipv4Addr::new(10, 0, 11, 2));
        let h_a = world.host(ip_a);
        let h_b = world.host(ip_b);
        let c_a = h_a.context();
        let c_b = h_b.context();

        let mut l = c_b.bind(SocketAddr::new(ip_b, 8021)).await.unwrap();
        let (mut a_sink, mut a_stream) = c_a.dial(SocketAddr::new(ip_b, 8021)).await.unwrap();
        let (_, mut b_sink, mut b_stream) = l.accept().await.unwrap();

        // A stalled read times out on a partial prefix and poisons the stream.
        a_sink.send(IoBuf::from(b"hi")).await.unwrap();
        let t0 = world.current();
        assert!(matches!(b_stream.recv(4).await, Err(Error::Timeout)));
        assert_eq!(
            world.current().duration_since(t0).unwrap(),
            Duration::from_millis(300)
        );
        assert!(matches!(b_stream.recv(1).await, Err(Error::Closed)));

        // The opposite direction can still read more than one window in a single call.
        let (sent, received) = join(b_sink.send(b"reply"), a_stream.recv(5)).await;
        sent.unwrap();
        assert_eq!(received.unwrap().coalesce(), b"reply");

        // One byte beyond the configured window must arm the send deadline.
        let (mut a_sink2, _) = c_a.dial(SocketAddr::new(ip_b, 8021)).await.unwrap();
        let (_, _, _b_stream2) = l.accept().await.unwrap();
        let t1 = world.current();
        assert!(matches!(a_sink2.send(b"abcd").await, Err(Error::Timeout)));
        assert_eq!(
            world.current().duration_since(t1).unwrap(),
            Duration::from_millis(300)
        );
        assert!(matches!(
            a_sink2.send(IoBuf::from(b"x")).await,
            Err(Error::Closed)
        ));
    });
}

#[test]
fn test_checkpoint_preserves_network_topology_and_revokes_streams() {
    let ip_a = IpAddr::V4(Ipv4Addr::new(10, 0, 12, 1));
    let ip_b = IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2));
    let ip_c = IpAddr::V4(Ipv4Addr::new(10, 0, 12, 3));

    let (stale_stream, checkpoint) =
        DeterministicRunner::seeded(53).orchestrate_and_recover(|world| async move {
            let _h_a = world.host(ip_a);
            let _h_b = world.host(ip_b);
            let h_c = world.host(ip_c);
            let oracle = world.network();

            // Only the orchestration handle controls topology. A host crash leaves it intact.
            h_c.crash();
            oracle.set_default_link(None);
            oracle
                .add_link(ip_a, ip_b, Link::new(Duration::from_millis(25)))
                .unwrap();
            oracle
                .add_link(ip_b, ip_a, Link::new(Duration::from_millis(25)))
                .unwrap();
            oracle.add_link(ip_a, ip_c, Link::ZERO).unwrap();
            oracle.add_link(ip_c, ip_a, Link::ZERO).unwrap();
            oracle.add_link(ip_b, ip_c, Link::ZERO).unwrap();
            oracle.add_link(ip_c, ip_b, Link::ZERO).unwrap();
            oracle.limit_bandwidth(ip_a, Some(10_000), None);
            oracle.partition(ip_a, ip_c);
            oracle.set_online(ip_c, false);

            // Leave 1 byte in a loopback stream's local read-ahead buffer across retire().
            let addr = SocketAddr::from(([127, 0, 0, 1], 8022));
            oracle.add_link(addr.ip(), addr.ip(), Link::ZERO).unwrap();
            let local = world.host(addr.ip()).context();
            let mut l = local.bind(addr).await.unwrap();
            let (mut s, _) = local.dial(addr).await.unwrap();
            let (_, _, mut r) = l.accept().await.unwrap();
            s.send(IoBuf::from(b"hi")).await.unwrap();
            assert_eq!(r.recv(1).await.unwrap().coalesce(), b"h");
            assert_eq!(r.peek(1), b"i");
            r
        });

    // After retire(), surviving Stream cannot read or peek locally buffered bytes.
    assert!(stale_stream.peek(1).is_empty());
    let mut stale_stream = stale_stream;
    assert!(matches!(
        stale_stream.recv(1).now_or_never(),
        Some(Err(Error::Closed))
    ));

    // Recovered run inherits links, latency, bandwidth cap, partition, and offline state.
    DeterministicRunner::from(checkpoint).orchestrate(|world| async move {
        let h_a = world.host(ip_a);
        let h_b = world.host(ip_b);
        let h_c = world.host(ip_c);
        let c_a = h_a.context();
        let c_b = h_b.context();
        let c_c = h_c.context();
        let oracle = world.network();

        let mut lb = c_b.bind(SocketAddr::new(ip_b, 8023)).await.unwrap();
        let mut lc = c_c.bind(SocketAddr::new(ip_c, 8023)).await.unwrap();

        // B and C have links and no partition, so only the offline flag can prevent dialing.
        assert!(matches!(
            c_b.dial(SocketAddr::new(ip_c, 8023)).await,
            Err(Error::ConnectionFailed)
        ));

        // Bringing ip_c online restores ip_b <-> ip_c while ip_a <-> ip_c stays partitioned.
        oracle.set_online(ip_c, true);
        let (s_bc, _) = c_b.dial(SocketAddr::new(ip_c, 8023)).await.unwrap();
        let _ = lc.accept().await.unwrap();
        drop(s_bc);
        assert!(matches!(
            c_a.dial(SocketAddr::new(ip_c, 8023)).await,
            Err(Error::ConnectionFailed)
        ));

        // Healing the saved partition restores ip_a <-> ip_c.
        oracle.heal(ip_a, ip_c);
        let (s_ac, _) = c_a.dial(SocketAddr::new(ip_c, 8023)).await.unwrap();
        let _ = lc.accept().await.unwrap();
        drop(s_ac);

        // ip_a <-> ip_b still has 25ms+25ms RTT and 10 KB/s egress cap on ip_a.
        let t0 = world.current();
        let (mut s, _) = c_a.dial(SocketAddr::new(ip_b, 8023)).await.unwrap();
        let (_, _, mut r) = lb.accept().await.unwrap();
        assert_eq!(
            world.current().duration_since(t0).unwrap(),
            Duration::from_millis(50)
        );
        let t1 = world.current();
        s.send(IoBuf::from(vec![0x11u8; 1000])).await.unwrap();
        assert_eq!(r.recv(1000).await.unwrap().coalesce().len(), 1000);
        assert_eq!(
            world.current().duration_since(t1).unwrap(),
            Duration::from_millis(125)
        );
    });
}

#[rstest]
#[case::timed(DeterministicConfig::default())]
#[case::unbounded(DeterministicConfig::default().with_read_write_timeout(None))]
fn test_cancel_releases_socket_waiters(#[case] config: DeterministicConfig) {
    struct Waiter {
        _signal: crate::signal::Signal,
    }
    impl ArcWake for Waiter {
        fn wake_by_ref(_: &Arc<Self>) {}
    }

    DeterministicRunner::new(config).orchestrate(|world| async move {
        // Keep both sockets alive after canceling a blocked write and an idle read.
        let a = world.host(IpAddr::from([10, 0, 0, 1]));
        let b = world.host(IpAddr::from([10, 0, 0, 2])).context();
        let addr = SocketAddr::new(b.ip(), 8080);
        let mut listener = b.bind(addr).await.unwrap();
        let (mut tx, mut rx) = a.context().dial(addr).await.unwrap();
        let peer = listener.accept().await.unwrap();
        {
            let wake = waker(Arc::new(Waiter {
                _signal: a.context().stopped(),
            }));
            let mut cx = TaskContext::from_waker(&wake);
            let mut send = Box::pin(tx.send(vec![0; DEFAULT_SEND_WINDOW_SIZE + 1]));
            assert!(send.as_mut().poll(&mut cx).is_pending());
            let mut recv = Box::pin(rx.recv(1));
            assert!(recv.as_mut().poll(&mut cx).is_pending());
        }

        // Neither parked waker may keep the last shutdown subscription alive.
        assert!(matches!(
            a.context().stop(7, None).now_or_never(),
            Some(Ok(()))
        ));
        drop((tx, rx, peer));
    });
}

#[test]
fn test_stream_drop_and_custom_waker_drop_and_blackhole_inflight() {
    // 1. Custom Wake whose Drop calls oracle.statistics() must not deadlock on repoll,
    //    cancelled read, or dropping Sink with in-flight bytes before Stream.
    struct StatsWake {
        oracle: Oracle,
    }
    impl ArcWake for StatsWake {
        fn wake_by_ref(_: &Arc<Self>) {}
    }
    impl Drop for StatsWake {
        fn drop(&mut self) {
            let _ = self.oracle.statistics();
        }
    }

    DeterministicRunner::seeded(54).orchestrate(|world| async move {
        let ip_a = IpAddr::V4(Ipv4Addr::new(10, 0, 13, 1));
        let ip_b = IpAddr::V4(Ipv4Addr::new(10, 0, 13, 2));
        let h_a = world.host(ip_a);
        let h_b = world.host(ip_b);
        let c_a = h_a.context();
        let c_b = h_b.context();
        let oracle = world.network();

        oracle
            .add_link(ip_a, ip_b, Link::new(Duration::from_millis(50)))
            .unwrap();
        oracle.add_link(ip_b, ip_a, Link::ZERO).unwrap();

        let mut l = c_b.bind(SocketAddr::new(ip_b, 8024)).await.unwrap();
        let (mut s, _) = c_a.dial(SocketAddr::new(ip_b, 8024)).await.unwrap();
        let (_, _, mut r) = l.accept().await.unwrap();

        // Send delayed bytes and drop Sink first so pipe.recv_waker stays stored on Pipe.
        s.send(IoBuf::from(b"xy")).await.unwrap();
        drop(s);
        {
            let mut recv_fut = Box::pin(r.recv(4));
            let w1 = waker(Arc::new(StatsWake {
                oracle: oracle.clone(),
            }));
            let mut cx1 = TaskContext::from_waker(&w1);
            assert!(recv_fut.as_mut().poll(&mut cx1).is_pending());
            drop(w1);
            let w2 = waker(Arc::new(StatsWake {
                oracle: oracle.clone(),
            }));
            let mut cx2 = TaskContext::from_waker(&w2);
            assert!(recv_fut.as_mut().poll(&mut cx2).is_pending());
            drop(w2);
        }

        // Canceling a pending read poisons that half.
        assert!(matches!(r.recv(1).await, Err(Error::Closed)));

        // Closing a reader cancels bytes still in propagation, even after a late wake.
        oracle
            .update_link(ip_a, ip_b, Link::new(Duration::from_secs(5)))
            .unwrap();
        oracle.limit_bandwidth(ip_a, Some(1000), None);
        let (mut s2, _) = c_a.dial(SocketAddr::new(ip_b, 8024)).await.unwrap();
        let (_, _, r2) = l.accept().await.unwrap();
        s2.send(IoBuf::from(vec![0xAAu8; 100])).await.unwrap();
        world.sleep(Duration::from_millis(150)).await;
        drop(r2);
        drop(s2);
        assert!(oracle.fabric.inner.lock().scheduler.next().is_none());

        // 3. Repeated Blackhole toggles preserve exact FIFO byte order across held arrivals,
        //    still-in-flight chunks, and unsent writes accepted during Blackhole.
        oracle
            .update_link(ip_a, ip_b, Link::new(Duration::from_millis(50)))
            .unwrap();
        oracle.limit_bandwidth(ip_a, None, None);
        let (mut s3, _) = c_a.dial(SocketAddr::new(ip_b, 8024)).await.unwrap();
        let (_, _, mut r3) = l.accept().await.unwrap();

        // Send A due at +50ms, then wait 30ms and send B due at +80ms.
        s3.send(IoBuf::from(b"AA")).await.unwrap();
        world.sleep(Duration::from_millis(30)).await;
        s3.send(IoBuf::from(b"BB")).await.unwrap();

        // At 60 ms, A has arrived during the blackhole and B is still in flight.
        //
        // ms    0          30           50       60       80
        //       send A     send B       hold A   send C   B due
        //                  |---- blackhole --------|
        oracle
            .update_link(
                ip_a,
                ip_b,
                Link::new(Duration::from_millis(50)).with_behavior(Behavior::Blackhole),
            )
            .unwrap();
        world.sleep(Duration::from_millis(30)).await;
        s3.send(IoBuf::from(b"CC")).await.unwrap();

        // Resuming at zero latency must keep C behind B across a second blackhole.
        oracle.update_link(ip_a, ip_b, Link::ZERO).unwrap();
        oracle
            .update_link(ip_a, ip_b, Link::ZERO.with_behavior(Behavior::Blackhole))
            .unwrap();
        s3.send(IoBuf::from(b"DD")).await.unwrap();
        oracle.update_link(ip_a, ip_b, Link::ZERO).unwrap();

        let received = r3.recv(8).await.unwrap().coalesce();
        assert_eq!(received.as_ref(), b"AABBCCDD");
        assert!(oracle.statistics().blackholes >= 3);
    });
}

fn coarse_runner() -> DeterministicRunner {
    let timeout = NZDuration!(Duration::from_millis(2));
    DeterministicRunner::new(
        DeterministicConfig::default()
            .with_cycle(NZDuration!(Duration::from_millis(10)))
            .with_connect_timeout(Some(timeout))
            .with_read_write_timeout(Some(timeout)),
    )
}

#[cfg(not(feature = "external"))]
#[test]
fn test_jitter_preserves_a_deadline_below_the_mean() {
    // At 2^32 seconds a floating-point time loses the entire 400 ns margin.
    // Even the largest jitter sample here is smaller than 40 ns.
    let deadline = Duration::from_secs(1 << 32);
    let config = DeterministicConfig::default().with_connect_timeout(Some(NZDuration!(deadline)));
    DeterministicRunner::new(config).orchestrate(|world| async move {
        let a = world.host(IpAddr::from([10, 0, 0, 1])).context();
        let b = world.host(IpAddr::from([10, 0, 0, 2])).context();
        let addr = SocketAddr::new(b.ip(), 8080);
        let mut listener = b.bind(addr).await.unwrap();
        let link =
            Link::new(deadline + Duration::from_nanos(400)).with_jitter(Duration::from_nanos(1));
        world.network().add_link(a.ip(), b.ip(), link).unwrap();

        assert!(matches!(a.dial(addr).await, Err(Error::Timeout)));
        assert!(listener.accept().now_or_never().is_none());
    });
}

#[test]
fn test_deadlines_survive_the_clock_limit() {
    let tick = Duration::from_millis(1);
    let end = SystemTime::limit();
    let cfg = DeterministicConfig::default()
        .with_cycle(NZDuration!(tick))
        .with_start_time(end - tick);
    DeterministicRunner::new(cfg).orchestrate(|world| async move {
        let a = world.host(IpAddr::from([10, 0, 0, 1])).context();
        let b = world.host(IpAddr::from([10, 0, 0, 2])).context();
        let addr = SocketAddr::new(b.ip(), 8080);
        let mut listener = b.bind(addr).await.unwrap();
        let (mut tx, mut rx) = a.dial(addr).await.unwrap();
        let _peer = listener.accept().await.unwrap();

        // No configured deadline fits in the last tick. All three calls must still expire.
        world
            .network()
            .add_link(
                a.ip(),
                b.ip(),
                Link::ZERO.with_behavior(Behavior::Blackhole),
            )
            .unwrap();
        let send = tx.send(vec![0u8; DEFAULT_SEND_WINDOW_SIZE + 1]);
        let (dial, (sent, received)) = join(a.dial(addr), join(send, rx.recv(1))).await;
        assert!(matches!(dial, Err(Error::Timeout)));
        assert!(matches!(sent, Err(Error::Timeout)));
        assert!(matches!(received, Err(Error::Timeout)));
        assert_eq!(world.current(), end);

        // At the last instant a new dial has no later tick on which to settle.
        let blocked = a.dial(addr).now_or_never();
        world
            .network()
            .update_link(a.ip(), b.ip(), Link::new(tick))
            .unwrap();
        let ready = a.dial(addr).now_or_never();
        assert!(matches!(blocked, Some(Err(Error::Timeout))));
        let (mut tx, mut rx) = ready.unwrap().unwrap();

        // The same instant is the whole budget for a new blocked read or write.
        let oversized = tx.send(vec![0u8; DEFAULT_SEND_WINDOW_SIZE + 1]);
        assert!(matches!(
            oversized.now_or_never(),
            Some(Err(Error::Timeout))
        ));
        assert!(matches!(
            rx.recv(1).now_or_never(),
            Some(Err(Error::Timeout))
        ));
    });
}

/// A dial can reach only the binding present at the end of its round trip.
#[rstest]
#[case::first_bind(false)]
#[case::rebind(true)]
fn test_dial_cannot_reach_a_late_listener(#[case] rebind: bool) {
    coarse_runner().orchestrate(|world| async move {
        let a = world.host(IpAddr::from([10, 0, 0, 1])).context();
        let b = world.host(IpAddr::from([10, 0, 0, 2])).context();
        let addr = SocketAddr::new(b.ip(), 8080);
        world
            .network()
            .add_link(a.ip(), b.ip(), Link::new(Duration::from_millis(1)))
            .unwrap();

        // The round trip ends at 1 ms, with or without a listener.
        let original = if rebind {
            Some(b.bind(addr).await.unwrap())
        } else {
            None
        };
        let mut dial = Box::pin(a.dial(addr));
        assert!(dial.as_mut().now_or_never().is_none());
        world.sleep(Duration::from_millis(10)).await;

        // Bind at 10 ms before collecting the result of the earlier dial.
        drop(original);
        let mut listener = b.bind(addr).await.unwrap();
        assert!(matches!(dial.await, Err(Error::ConnectionFailed)));
        assert!(listener.accept().now_or_never().is_none());

        // Only an attempt made against the new listener can connect.
        let _client = a.dial(addr).await.unwrap();
        listener.accept().await.unwrap();
    });
}

#[test]
fn test_dial_starts_round_trip_when_blackhole_clears() {
    coarse_runner().orchestrate(|world| async move {
        let a = world.host(IpAddr::from([10, 0, 0, 1])).context();
        let b = world.host(IpAddr::from([10, 0, 0, 2])).context();
        let addr = SocketAddr::new(b.ip(), 8080);
        let mut listener = b.bind(addr).await.unwrap();
        let oracle = world.network();
        oracle
            .add_link(
                a.ip(),
                b.ip(),
                Link::ZERO.with_behavior(Behavior::Blackhole),
            )
            .unwrap();

        // The link opens at 0 ms. The round trip fits before the 2 ms deadline.
        let mut dial = Box::pin(a.dial(addr));
        assert!(dial.as_mut().now_or_never().is_none());
        oracle
            .update_link(a.ip(), b.ip(), Link::new(Duration::from_millis(1)))
            .unwrap();

        // A late poll must see the outcome from 1 ms.
        world.sleep(Duration::from_millis(10)).await;
        let _client = dial.await.unwrap();
        listener.accept().await.unwrap();
    });
}

#[rstest]
#[case::dial(true)]
#[case::write(false)]
fn test_timeout_precedes_later_cut(#[case] connecting: bool) {
    coarse_runner().orchestrate(|world| async move {
        let a = world.host(IpAddr::from([10, 0, 0, 1])).context();
        let b = world.host(IpAddr::from([10, 0, 0, 2])).context();
        let addr = SocketAddr::new(b.ip(), 8080);
        let mut listener = b.bind(addr).await.unwrap();
        let (mut sink, _recv) = a.dial(addr).await.unwrap();
        let _server = listener.accept().await.unwrap();

        // Neither a new handshake nor a full-window write can finish.
        let oracle = world.network();
        oracle
            .add_link(
                a.ip(),
                b.ip(),
                Link::ZERO.with_behavior(Behavior::Blackhole),
            )
            .unwrap();
        let mut operation = Box::pin(async {
            if connecting {
                a.dial(addr).await.map(drop)
            } else {
                sink.send(IoBuf::from(vec![0; DEFAULT_SEND_WINDOW_SIZE + 1]))
                    .await
            }
        });
        assert!(operation.as_mut().now_or_never().is_none());

        // The deadline expires at 2 ms. Partition the link before polling again.
        world.sleep(Duration::from_millis(10)).await;
        oracle.partition(a.ip(), b.ip());
        let result = operation.await;
        assert!(matches!(result, Err(Error::Timeout)), "{result:?}");
    });
}

#[test]
fn test_cancel_releases_already_transmitted_sibling() {
    DeterministicRunner::default().orchestrate(|world| async move {
        let a = world.host(IpAddr::from([10, 0, 0, 1])).context();
        let b = world.host(IpAddr::from([10, 0, 0, 2])).context();
        let addr = SocketAddr::new(b.ip(), 8080);
        let mut listener = b.bind(addr).await.unwrap();
        let (mut first, _first_reverse) = a.dial(addr).await.unwrap();
        let (_, _tx1, first_rx) = listener.accept().await.unwrap();
        let (mut other, _other_reverse) = a.dial(addr).await.unwrap();
        let (_, _tx2, mut receiver) = listener.accept().await.unwrap();

        // Both streams have left the sender. Only the live predecessor can delay Y.
        //
        //   0 s            1 s         3 s       4 s                  120 s
        //   X sent --------------------X canceled                     (due)
        //   Y sent --------> held -----> read
        //   Z sent ------------------------------> read
        let net = world.network();
        let start = world.current();
        net.add_link(a.ip(), b.ip(), Link::new(Duration::from_secs(120)))
            .unwrap();
        first.send(IoBuf::from(b"x")).await.unwrap();
        net.update_link(a.ip(), b.ip(), Link::new(Duration::from_secs(1)))
            .unwrap();
        other.send(IoBuf::from(b"y")).await.unwrap();
        net.update_link(a.ip(), b.ip(), Link::new(Duration::from_secs(4)))
            .unwrap();
        other.send(IoBuf::from(b"z")).await.unwrap();

        // Before cancellation Y must still wait. Afterwards Z still owes its own latency.
        world.sleep(Duration::from_secs(3)).await;
        let mut read = Box::pin(receiver.recv(1));
        assert!(read.as_mut().now_or_never().is_none());
        drop(first_rx);
        assert_eq!(read.now_or_never().unwrap().unwrap().coalesce(), b"y");
        assert_eq!(receiver.recv(1).await.unwrap().coalesce(), b"z");
        assert_eq!(world.current(), start + Duration::from_secs(4));
    });
}

struct WakeCount(AtomicUsize);

impl ArcWake for WakeCount {
    fn wake_by_ref(this: &Arc<Self>) {
        this.0.fetch_add(1, Ordering::Relaxed);
    }
}

struct PauseWake(std::sync::mpsc::Sender<()>, std::sync::Barrier);

impl ArcWake for PauseWake {
    fn wake_by_ref(this: &Arc<Self>) {
        this.0.send(()).unwrap();
        this.1.wait();
    }
}

thread_local! {
    static AFTER_PUBLISH: Cell<Option<Arc<PauseWake>>> = const { Cell::new(None) };
    static AFTER_CLAIM: Cell<Option<Arc<PauseWake>>> = const { Cell::new(None) };
}

pub(super) fn after_publish() {
    if let Some(pause) = AFTER_PUBLISH.take() {
        PauseWake::wake_by_ref(&pause);
    }
}

pub(super) fn after_claim() {
    if let Some(pause) = AFTER_CLAIM.take() {
        PauseWake::wake_by_ref(&pause);
    }
}

/// Start a read that only its own wake can resume.
async fn park_reader(
    context: impl Spawner,
    mut stream: impl Stream,
    len: usize,
    grouped: bool,
    delegated: bool,
) -> Handle<Result<IoBufs, Error>> {
    // A grouped read must run its own callback before the outer task can resume it.
    let (parked, waiting) = oneshot::channel();
    let reader = context.spawn(move |_| async move {
        let mut read = Box::pin(async {
            if grouped {
                let mut reads = FuturesUnordered::new();
                reads.push(stream.recv(len));
                reads.next().await.unwrap()
            } else if delegated {
                // The same task can lend its poll to a worker without changing its waker.
                let mut read = Box::pin(stream.recv(len));
                poll_fn(|cx| {
                    let wake = cx.waker().clone();
                    let mut pending = read.as_mut();
                    std::thread::scope(|scope| {
                        scope
                            .spawn(move || {
                                pending.as_mut().poll(&mut TaskContext::from_waker(&wake))
                            })
                            .join()
                            .unwrap()
                    })
                })
                .await
            } else {
                stream.recv(len).await
            }
        });
        assert!(futures::poll!(&mut read).is_pending());
        parked.send(()).unwrap();
        read.await
    });

    // Only start the worker after the socket has registered its waiter.
    waiting.await.unwrap();
    reader
}

#[rstest]
#[case::direct(false, false, true)]
#[case::delegated(false, true, true)]
#[case::grouped_before_claim(true, false, false)]
#[case::grouped_after_claim(true, false, true)]
fn test_worker_socket_wake(
    #[case] grouped: bool,
    #[case] delegated: bool,
    #[case] pause_after_claim: bool,
) {
    let config = DeterministicConfig::default().with_read_write_timeout(None);
    DeterministicRunner::new(config).orchestrate(|world| async move {
        // With no read deadline, the byte is the only event that can resume the reader.
        let a = world.host(IpAddr::from([10, 0, 0, 1])).context();
        let b = world.host(IpAddr::from([10, 0, 0, 2])).context();
        let addr = SocketAddr::new(b.ip(), 8080);
        let mut listener = b.bind(addr).await.unwrap();
        let (mut tx, _) = a.dial(addr).await.unwrap();
        let (_, _, rx) = listener.accept().await.unwrap();
        let mut reader = park_reader(b.child("reader"), rx, 1, grouped, delegated).await;

        // Pause on either side of the handoff for a grouped read.
        //
        // before claim    publish -> pause -> executor wakes reader
        // after claim     publish -> claim -> pause -> timer fires -> worker wakes reader
        let (entered, entering) = std::sync::mpsc::channel();
        let pause = Arc::new(PauseWake(entered, std::sync::Barrier::new(2)));
        let gate = pause.clone();
        let worker = std::thread::spawn(move || {
            let point = if pause_after_claim {
                &AFTER_CLAIM
            } else {
                &AFTER_PUBLISH
            };
            point.set(Some(gate));
            tx.send(b"x").now_or_never().unwrap().unwrap();

            // A direct wake has no callback to claim. Pause after the send instead.
            after_claim();
            tx
        });
        entering.recv().unwrap();

        // Keep the writer open so EOF cannot provide a second wake.
        let result = select! {
            result = &mut reader => Some(result.unwrap()),
            _ = world.sleep(Duration::from_millis(10)) => None,
        };
        pause.1.wait();
        let _tx = worker.join().unwrap();

        // A claimed callback must wake the reader when the worker resumes.
        let data = if grouped && pause_after_claim {
            assert!(
                result.is_none(),
                "reader ran before the worker dispatched its callback"
            );
            reader.await.unwrap()
        } else {
            result.expect("clock skipped a readable socket")
        };
        assert_eq!(data.unwrap().coalesce(), b"x");
    });
}

#[test]
fn test_crash_wakes_accept_during_an_earlier_dial() {
    DeterministicRunner::default().orchestrate(|world| async move {
        // Stop the dialer in the first accept's wake after it queues the connection.
        let a = world.host(IpAddr::from([10, 0, 0, 1])).context();
        let b = world.host(IpAddr::from([10, 0, 0, 2]));
        let addr = SocketAddr::new(b.ip(), 8080);
        let mut listener = b.context().bind(addr).await.unwrap();
        let (entered, entering) = std::sync::mpsc::channel();
        let pause = Arc::new(PauseWake(entered, std::sync::Barrier::new(2)));
        let mut first = Box::pin(listener.accept());
        assert!(
            first
                .as_mut()
                .poll(&mut TaskContext::from_waker(&waker(pause.clone())))
                .is_pending()
        );
        let worker = std::thread::spawn(move || a.dial(addr).now_or_never().unwrap());
        entering.recv().unwrap();
        let _peer = first.now_or_never().unwrap().unwrap();

        // The next accept must observe the crash before the dialer returns.
        let count = Arc::new(WakeCount(AtomicUsize::new(0)));
        let mut next = Box::pin(listener.accept());
        assert!(
            next.as_mut()
                .poll(&mut TaskContext::from_waker(&waker(count.clone())))
                .is_pending()
        );
        b.crash();
        let wakes = count.0.load(Ordering::Relaxed);
        let closed = matches!(next.now_or_never(), Some(Err(Error::Closed)));

        // Release the worker only after recording both observations.
        pause.1.wait();
        worker.join().unwrap().unwrap();
        assert_ne!(wakes, 0);
        assert!(closed);
    });
}

#[rstest]
#[case::cancel_first(1)]
#[case::deadline_first(2)]
fn test_send_deadline_wakes_during_peer_cancellation(#[case] cancel_ms: u64) {
    struct Cancel(Arc<std::sync::Barrier>);

    impl ArcWake for Cancel {
        fn wake_by_ref(this: &Arc<Self>) {
            this.0.wait();
            this.0.wait();
        }
    }

    struct PausedReader(Arc<std::sync::Barrier>);

    impl ArcWake for PausedReader {
        fn wake_by_ref(_: &Arc<Self>) {}
    }

    impl Drop for PausedReader {
        fn drop(&mut self) {
            self.0.wait();
            self.0.wait();
        }
    }

    let ms = Duration::from_millis;
    let config = DeterministicConfig::default()
        .with_connect_timeout(Some(NZDuration!(ms(cancel_ms))))
        .with_read_write_timeout(Some(NZDuration!(ms(2))));
    DeterministicRunner::new(config).orchestrate(|world| async move {
        // The dial callback cancels the read before or during dispatch of the send deadline.
        //
        //                    0 ms            1 ms           2 ms
        //   cancel first     dial, send      cancel read    send deadline
        //   deadline first   dial, send                     both due -> cancel read
        let start_time = world.current();
        let a = world.host(IpAddr::from([10, 0, 0, 1])).context();
        let b = world.host(IpAddr::from([10, 0, 0, 2])).context();
        let addr = SocketAddr::new(b.ip(), 8080);
        let mut listener = b.bind(addr).await.unwrap();
        let (mut tx, _) = a.dial(addr).await.unwrap();
        let (_, _, mut rx) = listener.accept().await.unwrap();
        let target = IpAddr::from([10, 0, 0, 3]);
        let net = world.network();
        net.add_link(
            a.ip(),
            target,
            Link::ZERO.with_behavior(Behavior::Blackhole),
        )
        .unwrap();
        net.add_link(a.ip(), b.ip(), Link::new(ms(20))).unwrap();
        let gate = Arc::new(std::sync::Barrier::new(2));
        let cancel = waker(Arc::new(Cancel(gate.clone())));
        let mut dial = Box::pin(a.dial(SocketAddr::new(target, 8080)));
        assert!(
            dial.as_mut()
                .poll(&mut TaskContext::from_waker(&cancel))
                .is_pending()
        );
        let count = Arc::new(WakeCount(AtomicUsize::new(0)));
        let wake = waker(count.clone());
        let mut send = Box::pin(tx.send(vec![0; DEFAULT_SEND_WINDOW_SIZE + 1]));
        assert!(
            send.as_mut()
                .poll(&mut TaskContext::from_waker(&wake))
                .is_pending()
        );

        // Pause the worker in the reader's waker destructor after it removes the pipe.
        world.sleep_until(start_time + ms(cancel_ms - 1)).await;
        let start = gate.clone();
        let worker = std::thread::spawn(move || {
            let mut read = Box::pin(rx.recv(1));
            let wake = waker(Arc::new(PausedReader(start.clone())));
            assert!(
                read.as_mut()
                    .poll(&mut TaskContext::from_waker(&wake))
                    .is_pending()
            );
            drop(wake);
            start.wait();
            start.wait();
            drop(read);
        });
        gate.wait();

        // The send must be notified even if destroying the reader's waker blocks.
        world.sleep_until(start_time + ms(2)).await;
        let wakes = count.0.load(Ordering::Relaxed);
        gate.wait();
        worker.join().unwrap();
        assert!(wakes > 0);
        if cancel_ms == 1 {
            assert!(matches!(send.now_or_never(), Some(Err(Error::SendFailed))));
        } else {
            assert!(matches!(send.now_or_never(), Some(Err(Error::Timeout))));
        }
    });
}

#[rstest]
#[case::cut_and_drop(false, false, true)]
#[case::crash(true, false, true)]
#[case::cancel_after_cut(false, true, true)]
#[case::cancel_after_crash(true, true, false)]
fn test_writer_wake_after_pipe_removal(
    #[case] crash: bool,
    #[case] cancel: bool,
    #[case] timed: bool,
) {
    let timeout = Duration::from_millis(2);
    let config = DeterministicConfig::default()
        .with_read_write_timeout(timed.then_some(NZDuration!(timeout)));
    DeterministicRunner::new(config).orchestrate(|world| async move {
        // Park a read on the first connection and fill the second connection's window.
        let a = world.host(IpAddr::from([10, 0, 0, 1])).context();
        let victim = world.host(IpAddr::from([10, 0, 0, 2]));
        let b = victim.context();
        let addr = SocketAddr::new(b.ip(), 8080);
        let mut listener = b.bind(addr).await.unwrap();
        let _peer = a.dial(addr).await.unwrap();
        let (_, _, mut first) = listener.accept().await.unwrap();
        let (mut writer, _) = a.dial(addr).await.unwrap();
        let (_, _, reader) = listener.accept().await.unwrap();
        let (entered, entering) = std::sync::mpsc::channel();
        let pause = Arc::new(PauseWake(entered, std::sync::Barrier::new(2)));
        let mut read = Box::pin(first.recv(1));
        assert!(
            read.as_mut()
                .poll(&mut TaskContext::from_waker(&waker(pause.clone())))
                .is_pending()
        );
        let count = Arc::new(WakeCount(AtomicUsize::new(0)));
        let mut send = Box::pin(writer.send(vec![0; DEFAULT_SEND_WINDOW_SIZE + 1]));
        assert!(
            send.as_mut()
                .poll(&mut TaskContext::from_waker(&waker(count.clone())))
                .is_pending()
        );

        // The cut pauses in the first callback. Removing the second pipe must still wake its writer.
        let net = world.network();
        let from = a.ip();
        let worker = std::thread::spawn(move || {
            if crash {
                victim.crash();
            } else {
                net.partition(from, victim.ip());
            }
        });
        entering.recv().unwrap();
        drop(reader);

        // A queued notification still belongs to the operation after the pipe is gone.
        let send = (!cancel).then_some(send);
        world.sleep(timeout).await;
        let wakes = count.0.load(Ordering::Relaxed);
        pause.1.wait();
        worker.join().unwrap();
        if let Some(send) = send {
            assert_eq!(wakes, 1);
            assert!(matches!(send.now_or_never(), Some(Err(Error::SendFailed))));
        } else {
            assert_eq!(count.0.load(Ordering::Relaxed), 0);
        }
    });
}

#[rstest]
#[case::only_byte(1, false, false)]
#[case::arrival(2, true, false)]
#[case::deadline(2, false, false)]
#[case::eof(2, false, true)]
fn test_sibling_wakes_during_cancel(
    #[case] len: usize,
    #[case] second_byte: bool,
    #[case] close: bool,
) {
    let ms = Duration::from_millis;
    let config = DeterministicConfig::default()
        .with_timeout(Some(ms(15)))
        .with_read_write_timeout((len == 2 && !close).then(|| NZDuration!(ms(4))));
    DeterministicRunner::new(config).orchestrate(|world| async move {
        // Park Y in its own task so the controller cannot poll the read to completion.
        let a = world.host(IpAddr::from([10, 0, 0, 1])).context();
        let b = world.host(IpAddr::from([10, 0, 0, 2])).context();
        let addr = SocketAddr::new(b.ip(), 8080);
        let mut listener = b.bind(addr).await.unwrap();
        let (mut first, _) = a.dial(addr).await.unwrap();
        let (_, _, first_rx) = listener.accept().await.unwrap();
        let (mut other, _) = a.dial(addr).await.unwrap();
        let (_, _, receiver) = listener.accept().await.unwrap();
        let reader = park_reader(b.child("reader"), receiver, len, true, false).await;

        // X fills its window. Y's first byte is due but cannot pass X on the same link.
        //
        //   worker     cancel X -> deliver Y -> pause in X's wake
        //   executor                              |-> run Y before releasing X
        let net = world.network();
        net.add_link(a.ip(), b.ip(), Link::new(ms(20))).unwrap();
        let (entered, entering) = std::sync::mpsc::channel();
        let pause = Arc::new(PauseWake(entered, std::sync::Barrier::new(2)));
        let mut send = Box::pin(first.send(vec![0; DEFAULT_SEND_WINDOW_SIZE + 1]));
        assert!(
            send.as_mut()
                .poll(&mut TaskContext::from_waker(&waker(pause.clone())))
                .is_pending()
        );

        // Only the two-byte reads need another arrival, a deadline or EOF.
        net.update_link(a.ip(), b.ip(), Link::ZERO).unwrap();
        other.send(b"a").await.unwrap();
        if second_byte {
            net.update_link(a.ip(), b.ip(), Link::new(ms(1))).unwrap();
            other.send(b"b").await.unwrap();
        }

        // The watchdog releases the worker even if no socket event wakes Y.
        let worker = std::thread::spawn(move || drop(first_rx));
        entering.recv().unwrap();
        if close {
            drop(other);
        }
        let result = select! {
            result = reader => Some(result.unwrap()),
            _ = world.sleep(ms(10)) => None,
        };
        pause.1.wait();
        worker.join().unwrap();

        // The single byte must suffice without a second send, EOF or I/O timer.
        let result = result.expect("reader did not progress while the worker was paused");
        if len == 1 {
            assert_eq!(result.unwrap().coalesce(), b"a");
        } else if second_byte {
            assert_eq!(result.unwrap().coalesce(), b"ab");
        } else if close {
            assert!(matches!(result, Err(Error::RecvFailed)));
        } else {
            assert!(matches!(result, Err(Error::Timeout)));
        }
    });
}

#[rstest]
#[case::redial(false)]
#[case::live_sibling(true)]
fn test_discarded_chunk_does_not_delay_another_stream(#[case] sibling: bool) {
    DeterministicRunner::default().orchestrate(|world| async move {
        let a = world.host(IpAddr::from([10, 0, 0, 1])).context();
        let b = world.host(IpAddr::from([10, 0, 0, 2])).context();
        let addr = SocketAddr::new(b.ip(), 8080);
        let mut listener = b.bind(addr).await.unwrap();
        let (mut tx, _reverse_rx) = a.dial(addr).await.unwrap();
        let (_, _reverse_tx, rx) = listener.accept().await.unwrap();
        let other = if sibling {
            Some(a.dial(addr).await.unwrap())
        } else {
            None
        };

        // Discard the only in-flight chunk while the reverse halves remain open.
        let oracle = world.network();
        oracle
            .add_link(a.ip(), b.ip(), Link::new(Duration::from_secs(120)))
            .unwrap();
        tx.send(IoBuf::from(b"x")).await.unwrap();
        drop((rx, tx));
        oracle.update_link(a.ip(), b.ip(), Link::ZERO).unwrap();

        // The remaining direction has no earlier bytes to wait for.
        let (mut tx, _rx) = match other {
            Some(pair) => pair,
            None => a.dial(addr).await.unwrap(),
        };
        let (_, _tx, mut rx) = listener.accept().await.unwrap();
        tx.send(IoBuf::from(b"y")).await.unwrap();
        assert_eq!(rx.recv(1).now_or_never().unwrap().unwrap().coalesce(), b"y");
    });
}

#[test]
fn test_coarse_cycle_deadlines_and_poisoned_peek() {
    // With a 10ms executor cycle and 2ms timeouts, strictly earlier 2ms deadlines must beat
    // 5ms arrivals/handshakes, while 1ms and exact 2ms ties still succeed.
    let cfg = DeterministicConfig::default()
        .with_seed(55)
        .with_cycle(NZDuration!(Duration::from_millis(10)))
        .with_connect_timeout(Some(NZDuration!(Duration::from_millis(2))))
        .with_read_write_timeout(Some(NZDuration!(Duration::from_millis(2))));

    DeterministicRunner::new(cfg).orchestrate(|world| async move {
        let ip_a = IpAddr::V4(Ipv4Addr::new(10, 0, 14, 1));
        let ip_b = IpAddr::V4(Ipv4Addr::new(10, 0, 14, 2));
        let h_a = world.host(ip_a);
        let h_b = world.host(ip_b);
        let c_a = h_a.context();
        let c_b = h_b.context();
        let oracle = world.network();

        let mut listener = c_b.bind(SocketAddr::new(ip_b, 8025)).await.unwrap();

        // A 5 ms round trip exceeds the 2 ms deadline even on a 10 ms cycle.
        oracle
            .add_link(ip_a, ip_b, Link::new(Duration::from_millis(5)))
            .unwrap();
        oracle.add_link(ip_b, ip_a, Link::ZERO).unwrap();
        assert!(matches!(
            c_a.dial(SocketAddr::new(ip_b, 8025)).await,
            Err(Error::Timeout)
        ));

        // Exact tie (2ms RTT == 2ms connect_timeout) succeeds.
        oracle
            .update_link(ip_a, ip_b, Link::new(Duration::from_millis(2)))
            .unwrap();
        let (mut s_tie, _) = c_a.dial(SocketAddr::new(ip_b, 8025)).await.unwrap();
        let (_, _, mut r_tie) = listener.accept().await.unwrap();

        // An arrival exactly at the 2 ms receive deadline wins.
        s_tie.send(IoBuf::from(b"ok")).await.unwrap();
        assert_eq!(r_tie.recv(2).await.unwrap().coalesce().as_ref(), b"ok");

        // 5ms arrival after 2ms read_write_timeout must fail with Timeout, and peek on a
        // poisoned/timed-out stream must expose no partial prefix.
        oracle
            .update_link(ip_a, ip_b, Link::new(Duration::from_millis(1)))
            .unwrap();
        s_tie.send(IoBuf::from(b"hi")).await.unwrap();
        oracle
            .update_link(ip_a, ip_b, Link::new(Duration::from_millis(5)))
            .unwrap();
        s_tie.send(IoBuf::from(b"!!")).await.unwrap();

        // First 2 bytes arrive at 1ms, remaining 2 bytes arrive at 5ms (> 2ms timeout).
        assert!(matches!(r_tie.recv(4).await, Err(Error::Timeout)));
        assert!(r_tie.peek(4).is_empty());

        // 3. Cancelled recv also hides partial buffered bytes from peek.
        oracle.update_link(ip_a, ip_b, Link::ZERO).unwrap();
        let (mut s_can, _) = c_a.dial(SocketAddr::new(ip_b, 8025)).await.unwrap();
        let (_, _, mut r_can) = listener.accept().await.unwrap();
        s_can.send(IoBuf::from(b"part")).await.unwrap();
        assert!(r_can.recv(8).now_or_never().is_none());
        assert!(r_can.peek(8).is_empty());
    });
}

/// A blackhole cancels the handshake timer. Restoring a zero-delay link wakes the dialer.
#[test]
fn test_untimed_dial_wakes_when_blackhole_clears() {
    let config = DeterministicConfig::default().with_connect_timeout(None);
    DeterministicRunner::new(config).orchestrate(|world| async move {
        // Interrupt the round trip and advance past its original arrival time.
        let a = world.host(IpAddr::from([10, 0, 0, 1])).context();
        let b = world.host(IpAddr::from([10, 0, 0, 2])).context();
        let addr = SocketAddr::new(b.ip(), 8080);
        let mut listener = b.bind(addr).await.unwrap();
        let net = world.network();
        let link = Link::new(Duration::from_millis(5));
        net.add_link(a.ip(), b.ip(), link).unwrap();
        let mut dial = Box::pin(a.dial(addr));
        assert!(dial.as_mut().now_or_never().is_none());
        net.update_link(a.ip(), b.ip(), link.with_behavior(Behavior::Blackhole))
            .unwrap();
        world.sleep(Duration::from_millis(10)).await;

        // Polling again registers the latest waiter without waking it.
        let count = Arc::new(WakeCount(AtomicUsize::new(0)));
        let wake = waker(count.clone());
        assert!(
            dial.as_mut()
                .poll(&mut TaskContext::from_waker(&wake))
                .is_pending()
        );
        assert_eq!(count.0.load(Ordering::Relaxed), 0);

        // The zero-delay link completes the dial before the next poll.
        net.update_link(a.ip(), b.ip(), Link::default()).unwrap();
        assert_eq!(count.0.load(Ordering::Relaxed), 1);
        let _client = dial.now_or_never().unwrap().unwrap();
        listener.accept().await.unwrap();
    });
}

/// A peer crash clears the pipe but leaves the local reader's prefetched bytes intact.
#[test]
fn test_peer_crash_preserves_read_ahead() {
    let config = DeterministicConfig::default().with_read_buffer_size(NZUsize!(4));
    DeterministicRunner::new(config).orchestrate(|world| async move {
        // Leave one byte of room in the reader's buffer.
        let a = world.host(IpAddr::from([10, 0, 0, 1]));
        let b = world.host(IpAddr::from([10, 0, 0, 2])).context();
        let addr = SocketAddr::new(b.ip(), 8080);
        let mut listener = b.bind(addr).await.unwrap();
        let (mut tx, _) = a.context().dial(addr).await.unwrap();
        let (_, _, mut rx) = listener.accept().await.unwrap();
        tx.send(b"abcd").await.unwrap();
        assert_eq!(rx.recv(1).await.unwrap().coalesce(), b"a");

        // Reading the buffered prefix pulls x into the last slot, leaving y in the pipe.
        tx.send(b"xy").await.unwrap();
        assert_eq!(rx.recv(3).await.unwrap().coalesce(), b"bcd");
        assert_eq!(rx.peek(2), b"x");

        // The reader can still consume exactly what it saw before the crash.
        a.crash();
        assert_eq!(rx.recv(1).await.unwrap().coalesce(), b"x");
        assert!(matches!(rx.recv(1).await, Err(Error::RecvFailed)));
    });
}
