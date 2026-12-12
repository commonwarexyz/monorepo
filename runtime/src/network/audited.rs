use crate::{Error, IoBufs, SinkOf, StreamOf, deterministic::Auditor};
use std::{net::SocketAddr, num::NonZeroUsize, sync::Arc};

/// A sink that audits network operations.
pub struct Sink<S: crate::Sink> {
    auditor: Arc<Auditor>,
    inner: S,
    remote_addr: SocketAddr,
}

impl<S: crate::Sink> crate::Sink for Sink<S> {
    async fn send(&mut self, bufs: impl Into<IoBufs> + Send) -> Result<(), Error> {
        let bufs = bufs.into();
        self.auditor.event(b"send_attempt", |hasher| {
            hasher.update(self.remote_addr.to_string().as_bytes());
            hasher.update_bufs(&bufs);
        });

        self.inner.send(bufs).await.inspect_err(|e| {
            self.auditor.event(b"send_failure", |hasher| {
                hasher.update(self.remote_addr.to_string().as_bytes());
                hasher.update(e.to_string().as_bytes());
            });
        })?;

        self.auditor.event(b"send_success", |hasher| {
            hasher.update(self.remote_addr.to_string().as_bytes());
        });
        Ok(())
    }
}

impl<S: crate::Shutdown> crate::Shutdown for Sink<S> {
    async fn shutdown(self) -> Result<(), Error> {
        let Self {
            auditor,
            inner,
            remote_addr,
        } = self;
        auditor.event(b"shutdown_attempt", |hasher| {
            hasher.update(remote_addr.to_string().as_bytes());
        });

        inner.shutdown().await.inspect_err(|e| {
            auditor.event(b"shutdown_failure", |hasher| {
                hasher.update(remote_addr.to_string().as_bytes());
                hasher.update(e.to_string().as_bytes());
            });
        })?;

        auditor.event(b"shutdown_success", |hasher| {
            hasher.update(remote_addr.to_string().as_bytes());
        });
        Ok(())
    }
}

/// A stream that audits network operations.
pub struct Stream<S: crate::Stream> {
    auditor: Arc<Auditor>,
    inner: S,
    remote_addr: SocketAddr,
}

impl<S: crate::Stream> crate::Stream for Stream<S> {
    async fn recv(&mut self, len: usize) -> Result<IoBufs, Error> {
        self.auditor.event(b"recv_attempt", |hasher| {
            hasher.update(self.remote_addr.to_string().as_bytes());
            hasher.update(len.to_be_bytes());
        });

        let bufs = self.inner.recv(len).await.inspect_err(|e| {
            self.auditor.event(b"recv_failure", |hasher| {
                hasher.update(self.remote_addr.to_string().as_bytes());
                hasher.update(e.to_string().as_bytes());
            });
        })?;

        self.auditor.event(b"recv_success", |hasher| {
            hasher.update(self.remote_addr.to_string().as_bytes());
            hasher.update_bufs(&bufs);
        });

        Ok(bufs)
    }

    fn peek(&self, max_len: usize) -> &[u8] {
        self.inner.peek(max_len)
    }
}

impl<S: crate::RecvSome> crate::RecvSome for Stream<S> {
    async fn recv_some(&mut self, max: NonZeroUsize) -> Result<Option<IoBufs>, Error> {
        self.auditor.event(b"recv_some_attempt", |hasher| {
            hasher.update(self.remote_addr.to_string().as_bytes());
            hasher.update(max.get().to_be_bytes());
        });

        let bufs = self.inner.recv_some(max).await.inspect_err(|e| {
            self.auditor.event(b"recv_some_failure", |hasher| {
                hasher.update(self.remote_addr.to_string().as_bytes());
                hasher.update(e.to_string().as_bytes());
            });
        })?;

        match &bufs {
            Some(bufs) => self.auditor.event(b"recv_some_success", |hasher| {
                hasher.update(self.remote_addr.to_string().as_bytes());
                hasher.update_bufs(bufs);
            }),
            None => self.auditor.event(b"recv_some_eof", |hasher| {
                hasher.update(self.remote_addr.to_string().as_bytes());
            }),
        }
        Ok(bufs)
    }
}

/// A listener that audits network operations.
pub struct Listener<L: crate::Listener> {
    auditor: Arc<Auditor>,
    inner: L,
    local_addr: SocketAddr,
}

impl<L: crate::Listener> crate::Listener for Listener<L> {
    type Sink = Sink<L::Sink>;
    type Stream = Stream<L::Stream>;

    async fn accept(&mut self) -> Result<(SocketAddr, Self::Sink, Self::Stream), Error> {
        self.auditor.event(b"accept_attempt", |hasher| {
            hasher.update(self.local_addr.to_string().as_bytes());
        });

        let (addr, sink, stream) = self.inner.accept().await.inspect_err(|e| {
            self.auditor.event(b"accept_failure", |hasher| {
                hasher.update(self.local_addr.to_string().as_bytes());
                hasher.update(e.to_string().as_bytes());
            });
        })?;

        self.auditor.event(b"accept_success", |hasher| {
            hasher.update(self.local_addr.to_string().as_bytes());
            hasher.update(addr.to_string().as_bytes());
        });

        Ok((
            addr,
            Sink {
                auditor: self.auditor.clone(),
                inner: sink,
                remote_addr: addr,
            },
            Stream {
                auditor: self.auditor.clone(),
                inner: stream,
                remote_addr: addr,
            },
        ))
    }

    fn local_addr(&self) -> Result<SocketAddr, std::io::Error> {
        self.inner.local_addr()
    }
}

/// An audited network implementation which wraps another
/// [crate::Network] and records audit events for network operations.
#[derive(Clone)]
pub struct Network<N: crate::Network> {
    auditor: Arc<Auditor>,
    inner: N,
}

impl<N: crate::Network> Network<N> {
    /// Creates a new audited network that wraps the provided network implementation.
    pub const fn new(inner: N, auditor: Arc<Auditor>) -> Self {
        Self { auditor, inner }
    }
}

impl<N: crate::Network> crate::Network for Network<N> {
    type Listener = Listener<N::Listener>;

    async fn bind(&self, local_addr: SocketAddr) -> Result<Self::Listener, Error> {
        self.auditor.event(b"bind_attempt", |hasher| {
            hasher.update(local_addr.to_string().as_bytes());
        });

        let inner = self.inner.bind(local_addr).await.inspect_err(|e| {
            self.auditor.event(b"bind_failure", |hasher| {
                hasher.update(local_addr.to_string().as_bytes());
                hasher.update(e.to_string().as_bytes());
            });
        })?;

        self.auditor.event(b"bind_success", |hasher| {
            hasher.update(local_addr.to_string().as_bytes());
        });

        Ok(Listener {
            auditor: self.auditor.clone(),
            inner,
            local_addr,
        })
    }

    async fn dial(&self, remote_addr: SocketAddr) -> Result<(SinkOf<Self>, StreamOf<Self>), Error> {
        self.auditor.event(b"dial_attempt", |hasher| {
            hasher.update(remote_addr.to_string().as_bytes());
        });

        let (sink, stream) = self.inner.dial(remote_addr).await.inspect_err(|e| {
            self.auditor.event(b"dial_failure", |hasher| {
                hasher.update(remote_addr.to_string().as_bytes());
                hasher.update(e.to_string().as_bytes());
            });
        })?;

        self.auditor.event(b"dial_success", |hasher| {
            hasher.update(remote_addr.to_string().as_bytes());
        });

        Ok((
            Sink {
                auditor: self.auditor.clone(),
                inner: sink,
                remote_addr,
            },
            Stream {
                auditor: self.auditor.clone(),
                inner: stream,
                remote_addr,
            },
        ))
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        Clock, Error, IoBuf, IoBufs, Listener as _, Network as _, RecvSome as _, Runner,
        Shutdown as _, Sink as _, Spawner, Stream as _,
        deterministic::Auditor,
        network::{
            audited::Network as AuditedNetwork, deterministic::Network as DeterministicNetwork,
            tests,
        },
    };
    use commonware_macros::test_group;
    use commonware_utils::{NZUsize, iter::zip_eq, sync::Mutex};
    use futures::FutureExt as _;
    use rstest::rstest;
    use std::{net::SocketAddr, sync::Arc};

    #[derive(Clone)]
    struct RecordingSink {
        chunk_counts: Arc<Mutex<Vec<usize>>>,
    }

    impl crate::Sink for RecordingSink {
        async fn send(&mut self, bufs: impl Into<IoBufs> + Send) -> Result<(), Error> {
            self.chunk_counts.lock().push(bufs.into().chunk_count());
            Ok(())
        }
    }

    #[derive(Clone)]
    struct RecordingStream {
        bufs: Arc<Mutex<Option<IoBufs>>>,
    }

    impl crate::Stream for RecordingStream {
        async fn recv(&mut self, _len: usize) -> Result<IoBufs, Error> {
            Ok(self.bufs.lock().take().unwrap())
        }

        fn peek(&self, _max_len: usize) -> &[u8] {
            &[]
        }
    }

    #[rstest]
    #[case::tokio(crate::tokio::Runner::default())]
    #[cfg_attr(target_os = "linux", case::iouring(crate::iouring::Runner::default()))]
    fn test_trait<R: Runner>(#[case] runner: R)
    where
        R::Context: Spawner + Clock,
    {
        runner.start(|context| async move {
            tests::test_network_trait(context, || {
                AuditedNetwork::new(
                    DeterministicNetwork::default(),
                    Arc::new(Auditor::default()),
                )
            })
            .await;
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
            tests::stress_test_network_trait(context, || {
                AuditedNetwork::new(
                    DeterministicNetwork::default(),
                    Arc::new(Auditor::default()),
                )
            })
            .await;
        });
    }

    // Test that running the same network operations on two audited networks
    // produces the same audit events.
    #[tokio::test]
    async fn test_audit() {
        const SERVER_MSG: &str = "server";
        const CLIENT_MSG: &str = "client";

        // Create two identical deterministic networks with separate auditors
        let auditors = [Arc::new(Auditor::default()), Arc::new(Auditor::default())];
        let networks = [
            AuditedNetwork::new(DeterministicNetwork::default(), auditors[0].clone()),
            AuditedNetwork::new(DeterministicNetwork::default(), auditors[1].clone()),
        ];

        // Helper function to verify auditor states match
        let verify_auditors = |msg: &str| {
            assert_eq!(
                auditors[0].state(),
                auditors[1].state(),
                "Auditor states differ: {msg}"
            );
        };

        // Step 1: Test binding to an address
        //
        // Note that we're using a deterministic network, so both networks can use
        // the same address because we're not actually binding to it.
        let listener_addr = SocketAddr::from(([127, 0, 0, 1], 1234));
        let listeners = [
            networks[0].bind(listener_addr).await.unwrap(),
            networks[1].bind(listener_addr).await.unwrap(),
        ];
        verify_auditors("after binding");

        // Step 2: Run the same ordered exchange on each network so audit equality does
        // not depend on how the runtime schedules separate client and server tasks.
        for (network, mut listener) in zip_eq(&networks, listeners) {
            let (mut client_sink, mut client_stream) = network.dial(listener_addr).await.unwrap();
            let (_, mut server_sink, mut server_stream) = listener.accept().await.unwrap();

            // Send and receive the client request before replying from the server.
            client_sink.send(CLIENT_MSG.as_bytes()).await.unwrap();
            let received = server_stream.recv(CLIENT_MSG.len()).await.unwrap();
            assert_eq!(received.coalesce(), CLIENT_MSG.as_bytes());

            server_sink.send(SERVER_MSG.as_bytes()).await.unwrap();
            let received = client_stream.recv(SERVER_MSG.len()).await.unwrap();
            assert_eq!(received.coalesce(), SERVER_MSG.as_bytes());
        }
        verify_auditors("after network operations");

        // Step 3: Test error conditions (attempting to bind to same address again)
        for network in &networks {
            let result = network.bind(listener_addr).await;
            assert!(result.is_err());
        }
        verify_auditors("after bind error");

        // Step 4: Test dialing to non-existent server
        let bad_addr = SocketAddr::from(([127, 0, 0, 1], 9999));
        for network in &networks {
            let result = network.dial(bad_addr).await;
            assert!(result.is_err());
        }
        verify_auditors("after failed dial attempts");
    }

    /// How the client in [run_byte_stream_exchange] ends its write half.
    #[derive(Clone, Copy)]
    enum Ending {
        Shutdown,
        Drop,
        CanceledSend,
    }

    /// Run a short-receive exchange on a fresh audited network and return the
    /// auditor's final state.
    async fn run_byte_stream_exchange(ending: Ending) -> String {
        let auditor = Arc::new(Auditor::default());
        let network = AuditedNetwork::new(DeterministicNetwork::default(), auditor.clone());
        let addr = SocketAddr::from(([127, 0, 0, 1], 1234));
        let mut listener = network.bind(addr).await.unwrap();
        let (mut client_sink, _client_stream) = network.dial(addr).await.unwrap();
        let (_, _server_sink, mut server_stream) = listener.accept().await.unwrap();

        client_sink.send(b"abc".as_slice()).await.unwrap();
        match ending {
            Ending::Shutdown => client_sink.shutdown().await.unwrap(),
            Ending::Drop => drop(client_sink),
            Ending::CanceledSend => {
                // Buffer past the backpressure limit so a send stays pending.
                assert!(
                    client_sink
                        .send(vec![0u8; 128 * 1024])
                        .now_or_never()
                        .is_none()
                );
                assert!(matches!(client_sink.shutdown().await, Err(Error::Closed)));
            }
        }

        let first = server_stream.recv_some(NZUsize!(2)).await.unwrap().unwrap();
        assert_eq!(first.coalesce(), b"ab");
        let second = server_stream.recv_some(NZUsize!(1)).await.unwrap().unwrap();
        assert_eq!(second.coalesce(), b"c");
        match ending {
            Ending::Shutdown => {
                assert!(matches!(
                    server_stream.recv_some(NZUsize!(2)).await,
                    Ok(None)
                ));
            }
            Ending::Drop => assert!(matches!(
                server_stream.recv_some(NZUsize!(2)).await,
                Err(Error::RecvFailed)
            )),
            Ending::CanceledSend => {}
        }
        auditor.state()
    }

    #[tokio::test]
    async fn test_audit_recv_some_and_shutdown() {
        // The same exchange produces the same events.
        let orderly = run_byte_stream_exchange(Ending::Shutdown).await;
        assert_eq!(orderly, run_byte_stream_exchange(Ending::Shutdown).await);

        // An orderly close, an abortive close, and a rejected shutdown are
        // recorded differently.
        let abortive = run_byte_stream_exchange(Ending::Drop).await;
        let rejected = run_byte_stream_exchange(Ending::CanceledSend).await;
        assert_eq!(abortive, run_byte_stream_exchange(Ending::Drop).await);
        assert_ne!(orderly, abortive);
        assert_ne!(orderly, rejected);
        assert_ne!(abortive, rejected);
    }

    #[tokio::test]
    async fn test_sink_preserves_chunking() {
        let chunk_counts = Arc::new(Mutex::new(Vec::new()));
        let mut sink = super::Sink {
            auditor: Arc::new(Auditor::default()),
            inner: RecordingSink {
                chunk_counts: chunk_counts.clone(),
            },
            remote_addr: SocketAddr::from(([127, 0, 0, 1], 1234)),
        };

        sink.send(IoBufs::from(vec![
            IoBuf::from(b"a".to_vec()),
            IoBuf::from(b"b".to_vec()),
            IoBuf::from(b"c".to_vec()),
            IoBuf::from(b"d".to_vec()),
        ]))
        .await
        .unwrap();

        assert_eq!(*chunk_counts.lock(), vec![4]);
    }

    #[tokio::test]
    async fn test_stream_preserves_chunking() {
        let mut stream = super::Stream {
            auditor: Arc::new(Auditor::default()),
            inner: RecordingStream {
                bufs: Arc::new(Mutex::new(Some(IoBufs::from(vec![
                    IoBuf::from(b"a".to_vec()),
                    IoBuf::from(b"b".to_vec()),
                    IoBuf::from(b"c".to_vec()),
                    IoBuf::from(b"d".to_vec()),
                ])))),
            },
            remote_addr: SocketAddr::from(([127, 0, 0, 1], 1234)),
        };

        let received = stream.recv(4).await.unwrap();
        assert_eq!(received.chunk_count(), 4);
        assert_eq!(received.coalesce(), b"abcd");
    }
}
