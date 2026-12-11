use commonware_macros::stability_scope;

stability_scope!(ALPHA {
    pub(crate) mod audited;
    pub(crate) mod deterministic;
});
stability_scope!(BETA {
    pub(crate) mod metered;
});
stability_scope!(BETA, cfg(not(target_arch = "wasm32")) {
    pub(crate) mod tokio;
});
stability_scope!(ALPHA, cfg(target_os = "linux") {
    pub(crate) mod iouring;
});

#[cfg(test)]
mod tests {
    use crate::{
        Clock, IoBuf, IoBufs, Listener, RecvSome, Shutdown, Sink, SinkOf, Spawner, Stream, StreamOf,
    };
    use commonware_macros::select;
    use commonware_utils::{NZUsize, channel::oneshot, sync::Barrier};
    use futures::{FutureExt, StreamExt, join, stream::FuturesUnordered};
    use std::{future::Future, net::SocketAddr, num::NonZeroUsize, sync::Arc, time::Duration};

    const CLIENT_SEND_DATA: &[u8] = b"client_send_data";
    const SERVER_SEND_DATA: &[u8] = b"server_send_data";

    /// Bound on how long a test waits for bytes that are already in flight.
    const DELIVERY_TIMEOUT: Duration = Duration::from_secs(10);

    pub(super) async fn test_network_trait<C, N, F>(context: C, new_network: F)
    where
        C: Spawner + Clock,
        F: Fn() -> N,
        N: crate::Network,
        SinkOf<N>: Shutdown,
        StreamOf<N>: RecvSome,
    {
        test_network_bind_and_dial(context.child("case"), new_network()).await;
        test_network_vectored_send(context.child("case"), new_network()).await;
        test_network_multiple_clients(context.child("case"), new_network()).await;
        test_network_large_data(context.child("case"), new_network()).await;
        test_network_connection_errors(context.child("case"), new_network()).await;
        test_network_peek(context.child("case"), new_network()).await;
        test_network_canceled_recv_poisons_stream(context.child("case"), new_network()).await;
        test_network_canceled_send_poisons_sink(context.child("case"), new_network()).await;
        test_network_recv_error_poisons_stream(context.child("case"), new_network()).await;
        test_network_send_error_poisons_sink(context.child("case"), new_network()).await;
        test_network_byte_stream_trait(context, new_network).await;
    }

    /// Test [RecvSome] and [Shutdown] on a network backend.
    pub(super) async fn test_network_byte_stream_trait<C, N, F>(context: C, new_network: F)
    where
        C: Spawner + Clock,
        F: Fn() -> N,
        N: crate::Network,
        SinkOf<N>: Shutdown,
        StreamOf<N>: RecvSome,
    {
        test_network_recv_some_short_read(context.child("case"), new_network()).await;
        test_network_recv_some_buffered_then_eof(context.child("case"), new_network()).await;
        test_network_recv_some_canceled_poisons_stream(context.child("case"), new_network()).await;
        test_network_shutdown_delivers_to_slow_reader(context.child("case"), new_network()).await;
        test_network_shutdown_rejects_poisoned_sink(context.child("case"), new_network()).await;
    }

    /// Await `future`, failing the test if it takes longer than
    /// [DELIVERY_TIMEOUT].
    async fn within<C: Clock, T>(context: &C, future: impl Future<Output = T>) -> T {
        select! {
            value = future => value,
            _ = context.sleep(DELIVERY_TIMEOUT) => panic!("bytes in flight did not arrive"),
        }
    }

    /// Receive with [RecvSome::recv_some] until `len` bytes arrive, checking
    /// that no call returns more than `max` bytes or reports end-of-stream.
    async fn recv_some_exact<C: Clock, S: RecvSome>(
        context: &C,
        stream: &mut S,
        len: usize,
        max: NonZeroUsize,
    ) -> Vec<u8> {
        let mut received = Vec::with_capacity(len);
        while received.len() < len {
            let bufs = within(context, stream.recv_some(max))
                .await
                .expect("recv_some should succeed")
                .expect("the peer has not closed its write half");
            assert!(!bufs.is_empty() && bufs.len() <= max.get());
            received.extend_from_slice(bufs.coalesce().as_ref());
        }
        assert_eq!(
            received.len(),
            len,
            "recv_some returned more bytes than sent"
        );
        received
    }

    /// Receive with [RecvSome::recv_some] until end-of-stream, checking that no
    /// call returns more than `max` bytes.
    async fn recv_some_to_end<C: Clock, S: RecvSome>(
        context: &C,
        stream: &mut S,
        max: NonZeroUsize,
    ) -> Vec<u8> {
        let mut received = Vec::new();
        while let Some(bufs) = within(context, stream.recv_some(max))
            .await
            .expect("recv_some should succeed")
        {
            assert!(!bufs.is_empty() && bufs.len() <= max.get());
            received.extend_from_slice(bufs.coalesce().as_ref());
        }
        received
    }

    // A short receive returns the bytes that arrived without waiting for more,
    // and honors the caller's limit.
    async fn test_network_recv_some_short_read<C: Spawner + Clock, N: crate::Network>(
        context: C,
        network: N,
    ) where
        StreamOf<N>: RecvSome,
    {
        let mut listener = network
            .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .expect("Failed to bind");
        let listener_addr = listener.local_addr().expect("Failed to get local address");
        let (second_sender, second_receiver) = oneshot::channel();
        let (third_sender, third_receiver) = oneshot::channel();
        let (done_sender, done_receiver) = oneshot::channel();

        // The server sends short messages and stays silent in between, with its
        // write half open, until the client has read everything.
        let server = context.child("server").spawn(move |_| async move {
            let (_, mut sink, stream) = listener.accept().await.expect("Failed to accept");
            for (message, next) in [
                (b"hello".as_slice(), second_receiver),
                (b"abcdefgh".as_slice(), third_receiver),
            ] {
                sink.send(IoBuf::from(message))
                    .await
                    .expect("Failed to send");
                next.await.expect("client should request more");
            }
            sink.send(IoBuf::from(b"ijklmnop"))
                .await
                .expect("Failed to send");
            done_receiver.await.expect("client should finish");
            (sink, stream)
        });

        let client = context.child("client").spawn(move |context| async move {
            let (sink, mut stream) = network
                .dial(listener_addr)
                .await
                .expect("Failed to dial server");

            // Fewer bytes than the limit are available and no more will come.
            // The limit exceeds any buffer a receive can allocate.
            let received = recv_some_exact(&context, &mut stream, 5, NZUsize!(usize::MAX)).await;
            assert_eq!(received, b"hello");

            // An exact receive continues where a short receive stopped,
            // including from bytes the short receive retained beyond its limit.
            second_sender.send(()).expect("server should be waiting");
            let first = within(&context, stream.recv_some(NZUsize!(3)))
                .await
                .expect("recv_some should succeed")
                .expect("the peer has not closed its write half")
                .coalesce();
            assert!(!first.is_empty() && first.len() <= 3);
            let rest = within(&context, stream.recv(8 - first.len()))
                .await
                .expect("Failed to receive");
            let mut received = first.as_ref().to_vec();
            received.extend_from_slice(rest.coalesce().as_ref());
            assert_eq!(received, b"abcdefgh");

            // A smaller limit splits the next message across calls.
            third_sender.send(()).expect("server should be waiting");
            let received = recv_some_exact(&context, &mut stream, 8, NZUsize!(3)).await;
            assert_eq!(received, b"ijklmnop");
            assert!(stream.peek(1).is_empty());

            done_sender.send(()).expect("server should be waiting");
            (sink, stream)
        });

        let (server_result, client_result) = join!(server, client);
        server_result.expect("Server task failed");
        client_result.expect("Client task failed");
    }

    // Read-ahead bytes from an exact receive precede the end-of-stream, which
    // repeats, leaves the local sink usable, and fails a later exact receive.
    async fn test_network_recv_some_buffered_then_eof<C: Spawner + Clock, N: crate::Network>(
        context: C,
        network: N,
    ) where
        SinkOf<N>: Shutdown,
        StreamOf<N>: RecvSome,
    {
        const DATA: &[u8] = b"hello world";

        let mut listener = network
            .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .expect("Failed to bind");
        let listener_addr = listener.local_addr().expect("Failed to get local address");

        // The server sends one message, closes its write half, and then still
        // receives the client's reply.
        let server = context.child("server").spawn(move |_| async move {
            let (_, mut sink, mut stream) = listener.accept().await.expect("Failed to accept");
            sink.send(IoBuf::from(DATA)).await.expect("Failed to send");
            sink.shutdown().await.expect("Failed to shut down");
            let reply = stream.recv(2).await.expect("Failed to receive reply");
            assert_eq!(reply.coalesce(), b"ok");
            stream
        });

        let client = context.child("client").spawn(move |context| async move {
            let (mut sink, mut stream) = network
                .dial(listener_addr)
                .await
                .expect("Failed to dial server");

            // Exact and short receives interleave in order, whether bytes come
            // from read-ahead or the connection. Short receives return the rest
            // before the end-of-stream.
            let first = stream.recv(3).await.expect("Failed to receive");
            assert_eq!(first.coalesce(), &DATA[..3]);
            let short = within(&context, stream.recv_some(NZUsize!(3)))
                .await
                .expect("recv_some should succeed")
                .expect("bytes remain before the end-of-stream")
                .coalesce();
            let end = 3 + short.len();
            assert_eq!(short, &DATA[3..end]);
            let exact = stream.recv(2).await.expect("Failed to receive");
            assert_eq!(exact.coalesce(), &DATA[end..end + 2]);
            let rest = recv_some_to_end(&context, &mut stream, NZUsize!(4)).await;
            assert_eq!(rest, &DATA[end + 2..]);

            // The end-of-stream repeats without poisoning the stream.
            for _ in 0..2 {
                assert!(matches!(stream.recv_some(NZUsize!(4)).await, Ok(None)));
            }

            // The local sink remains usable after the peer's end-of-stream.
            sink.send(IoBuf::from(b"ok"))
                .await
                .expect("sink should remain usable after end-of-stream");

            // An exact receive past the end-of-stream fails and poisons.
            assert!(matches!(
                stream.recv(1).await,
                Err(crate::Error::RecvFailed)
            ));
            assert!(matches!(
                stream.recv_some(NZUsize!(4)).await,
                Err(crate::Error::Closed)
            ));
            (sink, stream)
        });

        let (server_result, client_result) = join!(server, client);
        server_result.expect("Server task failed");
        client_result.expect("Client task failed");
    }

    // Dropping a short receive before it is polled has no effect. Dropping one
    // that is pending poisons the stream, even once more bytes arrive, but leaves
    // the sink usable.
    async fn test_network_recv_some_canceled_poisons_stream<C: Spawner + Clock, N: crate::Network>(
        context: C,
        network: N,
    ) where
        StreamOf<N>: RecvSome,
    {
        let mut listener = network
            .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .expect("Failed to bind");
        let listener_addr = listener.local_addr().expect("Failed to get local address");
        let (canceled_sender, canceled_receiver) = oneshot::channel();

        let server = context.child("server").spawn(move |_| async move {
            let (_, mut sink, mut stream) = listener.accept().await.expect("Failed to accept");
            sink.send(IoBuf::from(b"a")).await.expect("Failed to send");

            // Bytes sent after the cancellation are not observable.
            canceled_receiver
                .await
                .expect("client should cancel a receive");
            sink.send(IoBuf::from(b"late"))
                .await
                .expect("Failed to send");

            let reply = stream.recv(2).await.expect("Failed to receive reply");
            assert_eq!(reply.coalesce(), b"ok");
            (sink, stream)
        });

        let client = context.child("client").spawn(move |context| async move {
            let (mut sink, mut stream) = network
                .dial(listener_addr)
                .await
                .expect("Failed to dial server");

            // An unpolled receive does not affect the stream.
            drop(stream.recv_some(NZUsize!(8)));
            let received = recv_some_exact(&context, &mut stream, 1, NZUsize!(8)).await;
            assert_eq!(received, b"a");

            // Cancel a pending receive.
            select! {
                v = stream.recv_some(NZUsize!(8)) => {
                    panic!("unexpected value: {v:?}");
                },
                _ = context.sleep(Duration::from_millis(5)) => {},
            };
            canceled_sender.send(()).expect("server should be waiting");

            for _ in 0..2 {
                assert!(matches!(
                    stream.recv_some(NZUsize!(8)).await,
                    Err(crate::Error::Closed)
                ));
            }
            assert!(matches!(stream.recv(1).await, Err(crate::Error::Closed)));

            sink.send(IoBuf::from(b"ok"))
                .await
                .expect("sink should remain usable after stream cancellation");
            (sink, stream)
        });

        let (server_result, client_result) = join!(server, client);
        server_result.expect("Server task failed");
        client_result.expect("Client task failed");
    }

    // Shutting down the sink and closing the connection right away still
    // delivers every byte to a slow reader, then the end-of-stream. Real
    // backends default to zero linger, under which closing a socket with unsent
    // bytes would reset the connection instead.
    async fn test_network_shutdown_delivers_to_slow_reader<C: Spawner + Clock, N: crate::Network>(
        context: C,
        network: N,
    ) where
        SinkOf<N>: Shutdown,
        StreamOf<N>: RecvSome,
    {
        const LEN: usize = 4 * 1024 * 1024;
        let payload: Vec<u8> = (0..LEN).map(|i| (i % 251) as u8).collect();
        let expected = payload.clone();

        let mut listener = network
            .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .expect("Failed to bind");
        let listener_addr = listener.local_addr().expect("Failed to get local address");

        let server = context.child("server").spawn(move |_| async move {
            let (_, mut sink, stream) = listener.accept().await.expect("Failed to accept");
            sink.send(payload).await.expect("Failed to send");
            sink.shutdown().await.expect("Failed to shut down");
            drop(stream);
        });

        let client = context.child("client").spawn(move |context| async move {
            let (sink, mut stream) = network
                .dial(listener_addr)
                .await
                .expect("Failed to dial server");

            // Read slowly so bytes remain queued when the server closes.
            let mut received = Vec::with_capacity(LEN);
            loop {
                context.sleep(Duration::from_millis(1)).await;
                let next = within(&context, stream.recv_some(NZUsize!(64 * 1024)))
                    .await
                    .unwrap_or_else(|err| {
                        panic!("receive failed after {} bytes: {err:?}", received.len())
                    });
                let Some(bufs) = next else {
                    break;
                };
                received.extend_from_slice(bufs.coalesce().as_ref());
            }
            assert_eq!(received.len(), expected.len());
            assert!(
                received == expected,
                "received bytes differ from those sent"
            );
            (sink, stream)
        });

        let (server_result, client_result) = join!(server, client);
        server_result.expect("Server task failed");
        client_result.expect("Client task failed");
    }

    // A sink poisoned by a canceled send rejects an orderly shutdown.
    async fn test_network_shutdown_rejects_poisoned_sink<C: Spawner + Clock, N: crate::Network>(
        context: C,
        network: N,
    ) where
        SinkOf<N>: Shutdown,
    {
        let mut listener = network
            .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .expect("Failed to bind");
        let listener_addr = listener.local_addr().expect("Failed to get local address");
        let (canceled_sender, canceled_receiver) = oneshot::channel();

        // The server never reads, so sends eventually block on backpressure.
        let server = context.child("server").spawn(move |_| async move {
            let (_, sink, stream) = listener.accept().await.expect("Failed to accept");
            canceled_receiver
                .await
                .expect("client should cancel a send");
            (sink, stream)
        });

        let client = context.child("client").spawn(move |_| async move {
            let (mut sink, stream) = network
                .dial(listener_addr)
                .await
                .expect("Failed to dial server");
            let mut blocked = false;
            for _ in 0..1024 {
                match sink.send(vec![0u8; 128 * 1024]).now_or_never() {
                    Some(Ok(())) => {}
                    Some(Err(err)) => panic!("send failed before blocking: {err:?}"),
                    None => {
                        blocked = true;
                        break;
                    }
                }
            }
            assert!(blocked, "send should have blocked on backpressure");
            assert!(matches!(sink.shutdown().await, Err(crate::Error::Closed)));
            canceled_sender.send(()).expect("server should be waiting");
            stream
        });

        let (server_result, client_result) = join!(server, client);
        server_result.expect("Server task failed");
        client_result.expect("Client task failed");
    }

    /// Test that a real TCP peer's orderly close and reset are distinguishable
    /// through [RecvSome::recv_some], using a standard library socket as the peer.
    #[cfg(unix)]
    pub(super) async fn test_network_recv_some_fin_and_reset<
        C: Spawner + Clock,
        N: crate::Network,
    >(
        context: C,
        network: N,
    ) where
        SinkOf<N>: Shutdown,
        StreamOf<N>: RecvSome,
    {
        use std::io::{Read as _, Write as _};

        let mut listener = network
            .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .expect("Failed to bind");
        let listener_addr = listener.local_addr().expect("Failed to get local address");

        // An orderly close after data reports the data, then a repeated
        // end-of-stream, and the local sink still reaches the peer.
        let mut peer = std::net::TcpStream::connect(listener_addr).expect("Failed to connect");
        peer.set_read_timeout(Some(DELIVERY_TIMEOUT)).unwrap();
        let (_, mut sink, mut stream) = listener.accept().await.expect("Failed to accept");
        peer.write_all(b"abc").unwrap();
        peer.shutdown(std::net::Shutdown::Write).unwrap();
        let received = recv_some_to_end(&context, &mut stream, NZUsize!(64)).await;
        assert_eq!(received, b"abc");
        assert!(matches!(stream.recv_some(NZUsize!(64)).await, Ok(None)));
        sink.send(IoBuf::from(b"ok")).await.expect("Failed to send");
        let mut reply = [0u8; 2];
        peer.read_exact(&mut reply).unwrap();
        assert_eq!(&reply, b"ok");

        // An orderly shutdown reaches the peer as an end-of-stream.
        sink.shutdown().await.expect("Failed to shut down");
        assert_eq!(peer.read(&mut reply).unwrap(), 0);
        drop((peer, stream));

        // A reset after data reports the data, then a failure, never an
        // end-of-stream, and leaves the stream poisoned.
        let peer = std::net::TcpStream::connect(listener_addr).expect("Failed to connect");
        let (_, sink, mut stream) = listener.accept().await.expect("Failed to accept");
        (&peer).write_all(b"abc").unwrap();
        let received = recv_some_exact(&context, &mut stream, 3, NZUsize!(64)).await;
        assert_eq!(received, b"abc");
        reset(peer);
        let result = within(&context, stream.recv_some(NZUsize!(64))).await;
        assert!(
            matches!(result, Err(crate::Error::RecvFailed)),
            "unexpected result: {result:?}"
        );
        assert!(matches!(
            stream.recv_some(NZUsize!(64)).await,
            Err(crate::Error::Closed)
        ));
        assert!(matches!(stream.recv(1).await, Err(crate::Error::Closed)));

        // A reset connection has no write half left to close, which every
        // backend reports as success.
        sink.shutdown()
            .await
            .expect("shutdown of a reset connection should succeed");
    }

    /// Close a connected socket abortively, so the peer observes a reset.
    #[cfg(unix)]
    fn reset(socket: std::net::TcpStream) {
        use std::os::fd::AsRawFd as _;

        let value = libc::linger {
            l_onoff: 1,
            l_linger: 0,
        };
        // SAFETY: `socket` owns the descriptor throughout this call, and
        // setsockopt copies the initialized linger value synchronously.
        let result = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_LINGER,
                std::ptr::from_ref(&value).cast(),
                size_of_val(&value) as libc::socklen_t,
            )
        };
        assert_eq!(result, 0, "failed to set SO_LINGER");
        drop(socket);
    }

    // Basic network connectivity test
    async fn test_network_bind_and_dial<C: Spawner + Clock, N: crate::Network>(
        context: C,
        network: N,
    ) {
        // Start a server
        let mut listener = network
            .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .expect("Failed to bind");

        // Get the local address of the listener
        let listener_addr = listener.local_addr().expect("Failed to get local address");

        // Spawn server. Returning the socket halves keeps them alive until both
        // join handles are awaited below.
        let server = context.child("server").spawn(move |_| async move {
            // Server accepts a client, verifies the payload, and sends a reply.
            let (_, mut sink, mut stream) = listener.accept().await.expect("Failed to accept");
            let received = stream
                .recv(CLIENT_SEND_DATA.len())
                .await
                .expect("Failed to receive");
            assert_eq!(received.coalesce(), CLIENT_SEND_DATA);
            sink.send(IoBuf::from(SERVER_SEND_DATA))
                .await
                .expect("Failed to send");
            (sink, stream)
        });

        // Spawn client, connect to server, send and receive data over connection.
        // Returning the socket halves keeps them alive until both join handles
        // are awaited below.
        let client = context.child("client").spawn(move |_| async move {
            // Client connects to the server, sends a payload, and reads the reply.
            // Connect to the server
            let (mut sink, mut stream) = network
                .dial(listener_addr)
                .await
                .expect("Failed to dial server");

            sink.send(IoBuf::from(CLIENT_SEND_DATA))
                .await
                .expect("Failed to send data");
            let received = stream
                .recv(SERVER_SEND_DATA.len())
                .await
                .expect("Failed to receive data");
            assert_eq!(received.coalesce(), SERVER_SEND_DATA);
            (sink, stream)
        });

        // Wait for both tasks to complete
        let (server_result, client_result) = join!(server, client);
        server_result.expect("Server task failed");
        client_result.expect("Client task failed");
    }

    // Test sending a multi-buffer payload.
    async fn test_network_vectored_send<C: Spawner + Clock, N: crate::Network>(
        context: C,
        network: N,
    ) {
        // Start a server
        let mut listener = network
            .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .expect("Failed to bind");

        // Get the local address of the listener
        let listener_addr = listener.local_addr().expect("Failed to get local address");

        // Build one logical message from multiple chunks so this test exercises
        // the `IoBufs` send path (instead of the single-buffer fast path).
        let message = IoBufs::from(vec![
            IoBuf::from(b"client_".to_vec()),
            IoBuf::from(b"vectored_".to_vec()),
            IoBuf::from(b"send".to_vec()),
        ]);
        let expected = message.clone().coalesce();

        // Spawn a server and read exactly the logical message size. The receive
        // side should observe the same byte stream regardless of send chunking.
        let server = context.child("server").spawn(move |_| async move {
            // Server receives the vectored payload as one logical byte stream.
            let (_, sink, mut stream) = listener.accept().await.expect("Failed to accept");
            let received = stream
                .recv(expected.len())
                .await
                .expect("Failed to receive");
            assert_eq!(received.coalesce(), expected.as_ref());
            (sink, stream)
        });

        // Spawn client
        let client = context.child("client").spawn(move |_| async move {
            // Client connects and sends the pre-built vectored message.
            // Connect to the server
            let (mut sink, stream) = network
                .dial(listener_addr)
                .await
                .expect("Failed to dial server");

            // Send the pre-built vectored message.
            sink.send(message).await.expect("Failed to send data");
            (sink, stream)
        });

        // Wait for both tasks to complete
        let (server_result, client_result) = join!(server, client);
        server_result.expect("Server task failed");
        client_result.expect("Client task failed");
    }

    // Test handling multiple clients
    async fn test_network_multiple_clients<C: Spawner + Clock, N: crate::Network>(
        context: C,
        network: N,
    ) {
        const NUM_CLIENTS: usize = 3;

        // Start a server
        let network = Arc::new(network);
        let mut listener = network
            .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .expect("Failed to bind");
        let listener_addr = listener.local_addr().expect("Failed to get local address");

        // Keep all sockets alive until every participant finishes.
        let barrier = Arc::new(Barrier::new(NUM_CLIENTS * 2));

        // Server task
        let server_barrier = barrier.clone();
        let server = context.child("server").spawn(move |context| async move {
            // Handle multiple clients
            let mut set = FuturesUnordered::new();
            for client in 0..NUM_CLIENTS {
                let (_, mut sink, mut stream) = listener.accept().await.expect("Failed to accept");
                let barrier = server_barrier.clone();
                set.push(
                    context
                        .child("connection")
                        .with_attribute("index", client)
                        .spawn(move |_| async move {
                            let received = stream
                                .recv(CLIENT_SEND_DATA.len())
                                .await
                                .expect("Failed to receive");
                            assert_eq!(received.coalesce(), CLIENT_SEND_DATA);
                            sink.send(IoBuf::from(SERVER_SEND_DATA))
                                .await
                                .expect("Failed to send");

                            // Hold the connection open until every peer has finished.
                            barrier.wait().await;
                        }),
                );
            }
            while let Some(result) = set.next().await {
                result.expect("Server connection task failed");
            }
        });

        // Start multiple clients
        let mut set = FuturesUnordered::new();
        for client in 0..NUM_CLIENTS {
            let network = network.clone();
            let barrier = barrier.clone();
            set.push(
                context
                    .child("client")
                    .with_attribute("index", client)
                    .spawn(move |_| async move {
                        // Connect to the server
                        let (mut sink, mut stream) = network
                            .dial(listener_addr)
                            .await
                            .expect("Failed to dial server");

                        // Send a message to the server
                        sink.send(IoBuf::from(CLIENT_SEND_DATA))
                            .await
                            .expect("Failed to send data");

                        // Receive a message from the server
                        let received = stream
                            .recv(SERVER_SEND_DATA.len())
                            .await
                            .expect("Failed to receive data");

                        // Verify the received data
                        assert_eq!(received.coalesce(), SERVER_SEND_DATA);

                        // Hold the connection open until every peer has finished.
                        barrier.wait().await;
                    }),
            );
        }

        // Wait for all servers and clients to complete.
        while let Some(result) = set.next().await {
            result.expect("Client task failed");
        }
        server.await.expect("Server task failed");
    }

    // Test large data transfer
    async fn test_network_large_data<C: Spawner + Clock, N: crate::Network>(
        context: C,
        network: N,
    ) {
        const NUM_CHUNKS: usize = 1_000;
        const CHUNK_SIZE: usize = 8 * 1024; // 8 KB

        // Start a server
        let mut listener = network
            .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .expect("Failed to bind");
        let listener_addr = listener.local_addr().expect("Failed to get local address");

        // Spawn server. Returning the socket halves keeps them alive until both
        // join handles are awaited below.
        let server = context.child("server").spawn(move |_| async move {
            let (_, mut sink, mut stream) = listener.accept().await.expect("Failed to accept");

            // Receive and echo large data in chunks
            for _ in 0..NUM_CHUNKS {
                let received = stream
                    .recv(CHUNK_SIZE)
                    .await
                    .expect("Failed to receive chunk");
                sink.send(received).await.expect("Failed to send chunk");
            }
            (sink, stream)
        });

        // Client task. Returning the socket halves keeps them alive until both
        // join handles are awaited below.
        let client = context.child("client").spawn(move |_| async move {
            // Connect to the server
            let (mut sink, mut stream) = network
                .dial(listener_addr)
                .await
                .expect("Failed to dial server");

            // Create a pattern of data
            let pattern = (0..CHUNK_SIZE).map(|i| (i % 256) as u8).collect::<Vec<_>>();

            // Send and verify data in chunks
            for _ in 0..NUM_CHUNKS {
                sink.send(pattern.clone())
                    .await
                    .expect("Failed to send chunk");
                let received = stream
                    .recv(CHUNK_SIZE)
                    .await
                    .expect("Failed to receive chunk");
                assert_eq!(received.coalesce(), &pattern[..]);
            }
            (sink, stream)
        });

        // Wait for both tasks to complete
        let (server_result, client_result) = join!(server, client);
        server_result.expect("Server task failed");
        client_result.expect("Client task failed");
    }

    // Tests dialing and binding errors
    async fn test_network_connection_errors<C: Spawner + Clock, N: crate::Network>(
        _context: C,
        network: N,
    ) {
        // Test dialing an invalid address
        let invalid_addr = SocketAddr::from(([127, 0, 0, 1], 1));
        let result = network.dial(invalid_addr).await;
        assert!(matches!(result, Err(crate::Error::ConnectionFailed)));

        // Test binding to an already bound address
        let listener = network
            .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .expect("Failed to bind");
        let listener_addr = listener.local_addr().expect("Failed to get local address");

        // Try to bind to the same address
        let result = network.bind(listener_addr).await;
        assert!(matches!(result, Err(crate::Error::BindFailed)));
    }

    // Tests peek functionality
    async fn test_network_peek<C: Spawner + Clock, N: crate::Network>(context: C, network: N) {
        const DATA: &[u8] = b"hello world - peek test data";

        let mut listener = network
            .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .expect("Failed to bind");
        let listener_addr = listener.local_addr().expect("Failed to get local address");

        // Server sends data
        let server = context.child("server").spawn(move |_| async move {
            let (_, mut sink, stream) = listener.accept().await.expect("Failed to accept");
            sink.send(IoBuf::from(DATA)).await.expect("Failed to send");
            (sink, stream)
        });

        // Client receives and tests peek
        let client = context.child("client").spawn(move |_| async move {
            // Connect to the server
            let (sink, mut stream) = network
                .dial(listener_addr)
                .await
                .expect("Failed to dial server");

            // Receive partial data to fill the buffer
            let first = stream.recv(5).await.expect("Failed to receive");
            assert_eq!(first.coalesce(), b"hello");

            // Peek should show buffered data without consuming it
            let peeked = stream.peek(100);
            assert!(!peeked.is_empty());

            // Peek again should return the same data (non-consuming)
            let peeked_again = stream.peek(100);
            assert_eq!(peeked, peeked_again, "peek should be non-consuming");

            // Peek with smaller max_len should truncate
            if peeked.len() >= 3 {
                let peeked_small = stream.peek(3);
                assert_eq!(peeked_small.len(), 3);
                assert_eq!(peeked_small, &peeked[..3]);
            }

            // Receive the rest
            let rest_len = DATA.len() - 5;
            let rest = stream.recv(rest_len).await.expect("Failed to receive");
            assert_eq!(rest.coalesce(), &DATA[5..]);

            // After consuming all data, peek should return empty
            let final_peek = stream.peek(100);
            assert!(final_peek.is_empty());
            (sink, stream)
        });

        // Wait for both tasks to complete
        let (server_result, client_result) = join!(server, client);
        server_result.expect("Server task failed");
        client_result.expect("Client task failed");
    }

    async fn test_network_canceled_recv_poisons_stream<C: Spawner + Clock, N: crate::Network>(
        context: C,
        network: N,
    ) {
        let mut listener = network
            .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .expect("Failed to bind");
        let listener_addr = listener.local_addr().expect("Failed to get local address");

        let server = context.child("server").spawn(move |context| async move {
            let (_, mut sink, mut stream) = listener.accept().await.expect("Failed to accept");

            // Cancel a recv mid-flight
            select! {
                v = stream.recv(100) => {
                    panic!("unexpected value: {v:?}");
                },
                _ = context.sleep(Duration::from_millis(5)) => {},
            };

            // Stream should be poisoned after cancellation
            assert!(matches!(stream.recv(1).await, Err(crate::Error::Closed)));

            // Sink should remain usable
            sink.send(IoBuf::from(b"ok"))
                .await
                .expect("sink should remain usable after stream cancellation");

            (sink, stream)
        });

        let client = context.child("client").spawn(move |_| async move {
            let (sink, mut stream) = network
                .dial(listener_addr)
                .await
                .expect("Failed to dial server");

            let received = stream.recv(2).await.expect("Failed to receive response");
            assert_eq!(received.coalesce(), b"ok");

            (sink, stream)
        });

        // Wait for both tasks to complete
        let (server_result, client_result) = join!(server, client);
        server_result.expect("Server task failed");
        client_result.expect("Client task failed");
    }

    async fn test_network_canceled_send_poisons_sink<C: Spawner + Clock, N: crate::Network>(
        context: C,
        network: N,
    ) {
        let mut listener = network
            .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .expect("Failed to bind");
        let listener_addr = listener.local_addr().expect("Failed to get local address");
        let (canceled_sender, canceled_receiver) = oneshot::channel();

        let server = context.child("server").spawn(move |_| async move {
            let (_, mut sink, mut stream) = listener.accept().await.expect("Failed to accept");

            // Poll multiple sends until backpressure makes one pending, then
            // drop that pending future to simulate cancellation.
            let mut blocked = false;
            for _ in 0..1024 {
                match sink.send(vec![0u8; 128 * 1024]).now_or_never() {
                    Some(Ok(())) => {}
                    Some(Err(err)) => panic!("send failed before blocking: {err:?}"),
                    None => {
                        blocked = true;
                        break;
                    }
                }
            }
            assert!(blocked, "send should have blocked on backpressure");

            // Sink should be poisoned after cancellation.
            assert!(matches!(
                sink.send(IoBuf::from(b"after")).await,
                Err(crate::Error::Closed)
            ));
            canceled_sender
                .send(())
                .expect("client should wait for send cancellation");

            // Stream should remain usable.
            let received = stream.recv(2).await.expect("stream should remain usable");
            assert_eq!(received.coalesce(), b"ok");

            (sink, stream)
        });

        let client = context.child("client").spawn(move |_| async move {
            let (mut sink, stream) = network
                .dial(listener_addr)
                .await
                .expect("Failed to dial server");

            canceled_receiver
                .await
                .expect("server should cancel the send first");

            sink.send(IoBuf::from(b"ok")).await.expect("Failed to send");

            (sink, stream)
        });

        // Wait for both tasks to complete
        let (server_result, client_result) = join!(server, client);
        server_result.expect("Server task failed");
        client_result.expect("Client task failed");
    }

    async fn test_network_recv_error_poisons_stream<C: Spawner + Clock, N: crate::Network>(
        context: C,
        network: N,
    ) {
        let mut listener = network
            .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .expect("Failed to bind");
        let listener_addr = listener.local_addr().expect("Failed to get local address");

        // Server triggers a recv error after a partial read, then verifies the
        // stream is poisoned while the sink remains usable.
        let server = context.child("server").spawn(move |_| async move {
            let (_, mut sink, mut stream) = listener.accept().await.expect("Failed to accept");

            let err = stream
                .recv(100)
                .await
                .expect_err("recv should fail after a partial read");
            assert!(matches!(err, crate::Error::RecvFailed));
            assert!(matches!(stream.recv(1).await, Err(crate::Error::Closed)));

            sink.send(IoBuf::from(b"ok"))
                .await
                .expect("sink should remain usable after stream error");

            (sink, stream)
        });

        // Client sends a partial payload, half-closes its write direction, and
        // still receives the server's response on the read half.
        let client = context.child("client").spawn(move |_| async move {
            let (mut sink, mut stream) = network
                .dial(listener_addr)
                .await
                .expect("Failed to dial server");

            sink.send(vec![1u8; 50])
                .await
                .expect("Failed to send partial payload");
            drop(sink);

            let received = stream.recv(2).await.expect("Failed to receive response");
            assert_eq!(received.coalesce(), b"ok");

            stream
        });

        // Wait for both tasks to complete
        let (server_result, client_result) = join!(server, client);
        server_result.expect("Server task failed");
        client_result.expect("Client task failed");
    }

    async fn test_network_send_error_poisons_sink<C: Spawner + Clock, N: crate::Network>(
        context: C,
        network: N,
    ) {
        const DATA: &[u8] = b"okay";

        let mut listener = network
            .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .expect("Failed to bind");
        let listener_addr = listener.local_addr().expect("Failed to get local address");
        let (buffered_sender, buffered_receiver) = oneshot::channel();
        let (closed_sender, closed_receiver) = oneshot::channel();

        // Server sends a response, waits for the client to buffer it, then
        // closes the connection so the client's next send eventually fails.
        let server = context.child("server").spawn(move |_| async move {
            let (_, mut sink, stream) = listener.accept().await.expect("Failed to accept");

            sink.send(IoBuf::from(DATA))
                .await
                .expect("stream peer should remain readable after sink error");

            buffered_receiver
                .await
                .expect("client should signal once the response is buffered");

            drop(sink);
            drop(stream);

            closed_sender
                .send(())
                .expect("client should still be waiting for the close");
        });

        // Client confirms the read half remains usable after the server closes,
        // then verifies the sink is poisoned after the first send error.
        let client = context.child("client").spawn(move |context| async move {
            let (mut sink, mut stream) = network
                .dial(listener_addr)
                .await
                .expect("Failed to dial server");

            let prefix = stream.recv(2).await.expect("Failed to receive response");
            assert_eq!(prefix.coalesce(), &DATA[..2]);
            assert_eq!(stream.peek(2), &DATA[2..]);
            buffered_sender
                .send(())
                .expect("server should still be waiting for the client");
            closed_receiver
                .await
                .expect("server should signal after closing the connection");

            let mut err = None;
            for _ in 0..10 {
                // A peer close is not guaranteed to make the next send fail
                // immediately, so retry briefly until the error becomes visible.
                match sink.send(vec![9u8]).await {
                    Ok(()) => context.sleep(Duration::from_millis(5)).await,
                    Err(send_err) => {
                        err = Some(send_err);
                        break;
                    }
                }
            }
            let err = err.expect("send should fail after the peer closes");
            assert!(matches!(err, crate::Error::SendFailed));
            assert!(matches!(
                sink.send(vec![9u8]).await,
                Err(crate::Error::Closed)
            ));

            let suffix = stream
                .recv(2)
                .await
                .expect("Failed to receive buffered response");
            assert_eq!(suffix.coalesce(), &DATA[2..]);

            (sink, stream)
        });

        // Wait for both tasks to complete
        let (server_result, client_result) = join!(server, client);
        server_result.expect("Server task failed");
        client_result.expect("Client task failed");
    }

    /// Test a network backend's connect timeout against a real TCP connection.
    ///
    /// This is Linux-only because the behavior of a zero-length listen backlog is
    /// platform-specific. Linux permits one connection to occupy the accept queue, and
    /// while that connection remains unaccepted another connection attempt is left
    /// pending rather than completing. Other operating systems may clamp the backlog to a
    /// different value or handle an overflowing accept queue differently.
    #[cfg(target_os = "linux")]
    pub(super) async fn test_network_connect_timeout<C: Spawner + Clock, N: crate::Network>(
        context: C,
        network: N,
        connect_timeout: Duration,
    ) {
        // Create a loopback listener with the smallest possible accept queue.
        let listener = std::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .expect("Failed to bind TCP socket");
        assert_eq!(
            // SAFETY: the listener owns the descriptor throughout this call. Linux
            // permits updating its accept backlog with another listen call.
            unsafe { libc::listen(std::os::fd::AsRawFd::as_raw_fd(&listener), 0) },
            0
        );

        let listener_addr = listener.local_addr().expect("Failed to get local address");

        // Establish one connection without accepting it. Keeping both the listener
        // and this connection alive fills the accept queue, so the next connection
        // remains pending long enough for the backend's connect timeout to fire.
        let _queued_connection = std::net::TcpStream::connect(listener_addr)
            .expect("Failed to fill listener accept queue");

        let start = std::time::Instant::now();
        let result = context
            .timeout(connect_timeout * 2, async move {
                network.dial(listener_addr).await
            })
            .await
            .expect("Dial did not honor connect timeout");

        assert!(matches!(result, Err(crate::Error::Timeout)));

        // Confirm the dial remained pending for the configured budget.
        assert!(start.elapsed() >= connect_timeout);
    }

    /// Network stress tests
    pub(super) async fn stress_test_network_trait<C, N, F>(context: C, new_network: F)
    where
        C: Spawner + Clock,
        F: Fn() -> N,
        N: crate::Network,
    {
        stress_concurrent_streams(context.child("case"), new_network()).await;
    }

    /// Creates a large number of concurrent streams and sends messages
    /// back and forth between them.
    async fn stress_concurrent_streams<C: Spawner + Clock, N: crate::Network>(
        context: C,
        network: N,
    ) {
        const NUM_CLIENTS: usize = 96;
        const NUM_MESSAGES: usize = 16_384;
        const MESSAGE_SIZE: usize = 4096;

        let network = Arc::new(network);
        let mut listener = network
            .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();

        // Keep every connection alive until both the client and server halves finish.
        let barrier = Arc::new(Barrier::new(NUM_CLIENTS * 2));

        // Spawn a server task that echoes messages from many clients.
        let server_barrier = barrier.clone();
        let server = context.child("server").spawn(move |context| async move {
            let mut set = FuturesUnordered::new();
            for client in 0..NUM_CLIENTS {
                let (_, mut sink, mut stream) = listener.accept().await.unwrap();
                let barrier = server_barrier.clone();
                set.push(
                    context
                        .child("connection")
                        .with_attribute("index", client)
                        .spawn(move |_| async move {
                            // Echo every message back to the connected client.
                            for _ in 0..NUM_MESSAGES {
                                let received = stream.recv(MESSAGE_SIZE).await.unwrap();
                                sink.send(received).await.unwrap();
                            }

                            // Hold the connection open until every peer has finished.
                            barrier.wait().await;
                        }),
                );
            }
            while let Some(result) = set.next().await {
                result.unwrap();
            }
        });

        // Spawn all clients.
        let mut set = FuturesUnordered::new();
        for client in 0..NUM_CLIENTS {
            let network = network.clone();
            let barrier = barrier.clone();
            set.push(
                context
                    .child("client")
                    .with_attribute("index", client)
                    .spawn(move |_| async move {
                        // Dial the server and repeatedly verify the echoed payload.
                        let (mut sink, mut stream) = network.dial(addr).await.unwrap();
                        let payload = vec![42u8; MESSAGE_SIZE];
                        for _ in 0..NUM_MESSAGES {
                            sink.send(payload.clone()).await.unwrap();
                            let received = stream.recv(MESSAGE_SIZE).await.unwrap();
                            assert_eq!(received.coalesce(), &payload[..]);
                        }

                        // Hold the connection open until every peer has finished.
                        barrier.wait().await;
                    }),
            );
        }

        // Wait for all servers and clients to complete.
        while let Some(result) = set.next().await {
            result.unwrap();
        }
        server.await.unwrap();
    }
}
