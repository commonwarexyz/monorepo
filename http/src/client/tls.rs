use super::{Connector, Error, valid_connect_timeout};
use crate::rt::{Io, checked_sleep};
use commonware_macros::select;
use commonware_runtime::{MonotonicClock, Network, RecvSome, Resolver, Shutdown, SinkOf, StreamOf};
use http::uri::Scheme;
use hyper::Uri;
use hyper_rustls::{HttpsConnector, MaybeHttpsStream};
use std::{
    future::Future,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
use tower_service::Service;

pub(super) struct ClientConnector<E> {
    tcp: Connector<E>,
    https: Option<HttpsConnector<Connector<E>>>,
    http2_only: bool,
}

impl<E> ClientConnector<E> {
    pub(super) fn new(
        tcp: Connector<E>,
        config: Option<Arc<rustls::ClientConfig>>,
        http2_only: bool,
    ) -> Self {
        let https = config.map(|config| {
            let mut config = (*config).clone();
            let alpn: &[u8] = if http2_only { b"h2" } else { b"http/1.1" };
            config.alpn_protocols = vec![alpn.to_vec()];
            HttpsConnector::from((tcp.clone(), config))
        });
        Self {
            tcp,
            https,
            http2_only,
        }
    }
}

impl<E> Clone for ClientConnector<E> {
    fn clone(&self) -> Self {
        Self {
            tcp: self.tcp.clone(),
            https: self.https.clone(),
            http2_only: self.http2_only,
        }
    }
}

impl<E> Service<Uri> for ClientConnector<E>
where
    E: Network + Resolver + MonotonicClock,
    SinkOf<E>: Shutdown,
    StreamOf<E>: RecvSome,
{
    type Response = MaybeHttpsStream<Io<SinkOf<E>, StreamOf<E>>>;
    type Error = Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.tcp.poll_ready(cx)
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        let tcp = self.tcp.clone();
        match uri.scheme() {
            Some(scheme) if scheme == &Scheme::HTTP => {
                return Box::pin(async move { tcp.connect(uri).await.map(MaybeHttpsStream::Http) });
            }
            Some(scheme) if scheme == &Scheme::HTTPS => {}
            Some(scheme) => {
                let error = Error::UnsupportedScheme(scheme.as_str().to_owned());
                return Box::pin(async { Err(error) });
            }
            None => return Box::pin(async { Err(Error::MissingScheme) }),
        }
        let Some(mut https) = self.https.clone() else {
            return Box::pin(async { Err(Error::TlsRequired) });
        };
        let http2_only = self.http2_only;
        Box::pin(async move {
            if !valid_connect_timeout(&*tcp.context, tcp.connect_timeout) {
                return Err(Error::InvalidConfig);
            }
            // Bound the whole TLS connector, including its call to the TCP connector.
            let started = tcp.context.monotonic_now();
            let timeout = checked_sleep(&*tcp.context, tcp.remaining(started)?)
                .ok_or(Error::InvalidConfig)?;
            let stream = select! {
                _ = timeout => return Err(Error::ConnectTimeout),
                result = https.call(uri) => result,
            };
            tcp.remaining(started)?;
            let stream = stream.map_err(|error| match error.downcast::<Error>() {
                Ok(error) => *error,
                Err(error) => Error::TlsHandshake(error),
            })?;
            if http2_only
                && !matches!(
                    &stream,
                    MaybeHttpsStream::Https(stream)
                        if stream.inner().get_ref().1.alpn_protocol() == Some(b"h2")
                )
            {
                return Err(Error::H2Alpn);
            }
            Ok(stream)
        })
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use commonware_runtime::{Clock, Listener, Runner, Spawner, Supervisor, deterministic};
    use commonware_utils::channel::oneshot;
    use futures::FutureExt as _;
    use std::{num::NonZeroUsize, time::Duration};

    fn tls_config() -> Arc<rustls::ClientConfig> {
        Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth(),
        )
    }

    #[test]
    fn only_canonical_schemes_can_reach_the_inner_connector() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let mut listener = context
                .bind("127.0.0.1:443".parse().unwrap())
                .await
                .unwrap();
            let tcp = Connector::plain(context.child("client"));
            let mut connector = ClientConnector::new(tcp, Some(tls_config()), false);
            for scheme in ["HTTPS", "hTtP", "ftp"] {
                let uri = Uri::builder()
                    .scheme(scheme)
                    .authority("127.0.0.1:443")
                    .path_and_query("/")
                    .build()
                    .unwrap();
                let result = connector.call(uri).await;
                assert!(
                    matches!(result, Err(Error::UnsupportedScheme(actual)) if actual == scheme)
                );
                assert!(listener.accept().now_or_never().is_none());
            }
        });
    }

    #[test]
    fn a_stalled_tls_handshake_expires_on_the_runtime_clock() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            context.resolver_register("leader.example", Some(vec!["127.0.0.1".parse().unwrap()]));
            let mut listener = context
                .bind("127.0.0.1:443".parse().unwrap())
                .await
                .unwrap();
            let (hello, sent) = oneshot::channel();
            let (release, hold) = oneshot::channel();
            let peer = context.child("peer").spawn(move |_| async move {
                let (_, sink, mut stream) = listener.accept().await.unwrap();
                let record = stream
                    .recv_some(NonZeroUsize::new(1).unwrap())
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(record.coalesce().as_ref(), &[22]); // TLS handshake record
                hello.send(()).unwrap();
                hold.await.unwrap();
                drop((sink, stream));
            });

            let budget = Duration::from_secs(1);
            let tcp = Connector::new(context.child("client"), budget);
            let mut connector = ClientConnector::new(tcp, Some(tls_config()), false);
            let started = context.monotonic_now();
            let result = connector
                .call("https://leader.example/".parse().unwrap())
                .await;
            assert!(matches!(result, Err(Error::ConnectTimeout)));
            assert_eq!(context.monotonic_now().duration_since(started), budget);
            sent.await.unwrap();
            release.send(()).unwrap();
            peer.await.unwrap();
        });
    }

    #[test]
    fn the_tls_budget_must_still_fit_the_runtime_clock_when_called() {
        use commonware_utils::SystemTimeExt as _;
        use std::time::SystemTime;

        let budget = Duration::from_secs(2);
        let start = SystemTime::limit()
            .checked_sub(Duration::from_secs(3))
            .unwrap();
        let config = deterministic::Config::new().with_start_time(start);
        deterministic::Runner::new(config).start(move |context| async move {
            assert!(valid_connect_timeout(&context, budget));
            let tcp = Connector::new(context.child("client"), budget);
            let mut connector = ClientConnector::new(tcp, Some(tls_config()), false);
            context.sleep(budget).await;
            let result = connector
                .call("https://leader.example/".parse().unwrap())
                .await;
            assert!(matches!(result, Err(Error::InvalidConfig)));
        });
    }
}
