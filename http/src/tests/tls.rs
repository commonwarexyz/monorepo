use super::{TEST_TIMEOUT, assert_runtime};
use crate::{
    client::{self, Client, collect_bounded},
    rt::{Executor, Io},
};
use bytes::Bytes;
use commonware_runtime::{
    Clock, Listener, ListenerOf, MonotonicClock, Network, RecvSome, Runner as _, Shutdown, SinkOf,
    Spawner, StreamOf, Supervisor,
    iouring::{Config, Context, Runner},
};
use commonware_utils::channel::oneshot;
use http::{Request, Response, StatusCode, Uri, Version, header};
use http_body_util::Full;
use hyper::{body::Incoming, rt, service::service_fn};
use hyper_util::rt::TokioIo;
use rustls::{
    CertificateError, ClientConfig, RootCertStore, ServerConfig,
    crypto::ring,
    pki_types::{CertificateDer, PrivatePkcs8KeyDer},
    server::Acceptor,
};
use std::{
    convert::Infallible,
    error::Error as StdError,
    future::Future,
    io,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    num::NonZeroUsize,
    sync::Arc,
    time::Duration,
};
use tokio_rustls::{LazyConfigAcceptor, server::StartHandshake};

const ROOT: &[u8] = include_bytes!("fixtures/tls-root.der");
const CERT: &[u8] = include_bytes!("fixtures/tls-localhost.der");
const KEY: &[u8] = include_bytes!("fixtures/tls-localhost-key.der");
const BODY: &[u8] = b"commonware";
const PATH: &str = "/test?q=a%2Fb&n=1";
const LOOPBACK: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));

type Wire = TokioIo<Io<SinkOf<Context>, StreamOf<Context>>>;

fn client_config(trust_root: bool, http2_only: bool) -> client::Config {
    let mut roots = RootCertStore::empty();
    if trust_root {
        roots.add(CertificateDer::from(ROOT)).unwrap();
    }
    let mut tls = ClientConfig::builder_with_provider(Arc::new(ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    client::Config {
        tls_config: Some(Arc::new(tls)),
        http2_only,
        ..client::Config::default()
    }
}

fn server_config(alpn: Option<&[u8]>) -> Arc<ServerConfig> {
    let mut tls = ServerConfig::builder_with_provider(Arc::new(ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(CERT)],
            PrivatePkcs8KeyDer::from(KEY).into(),
        )
        .unwrap();
    tls.alpn_protocols = alpn.into_iter().map(<[u8]>::to_vec).collect();
    Arc::new(tls)
}

fn run<F, Fut>(scenario: F)
where
    F: FnOnce(Context) -> Fut,
    Fut: Future<Output = ()> + Send + 'static,
{
    Runner::new(Config::new().with_worker_threads(2).with_zero_linger(true)).start(
        |context| async move {
            assert_runtime(false);
            let future = scenario(context.child("scenario"));
            context.timeout(TEST_TIMEOUT, future).await.unwrap();
        },
    );
}

async fn accept_hello(listener: &mut ListenerOf<Context>) -> StartHandshake<Wire> {
    let (_, sink, stream) = listener.accept().await.unwrap();
    assert_runtime(false);
    LazyConfigAcceptor::new(Acceptor::default(), TokioIo::new(Io::new(sink, stream)))
        .await
        .unwrap()
}

async fn serve_http(
    context: Context,
    io: impl rt::Read + rt::Write + Unpin + Send + 'static,
    version: Version,
) {
    let service = service_fn(move |request: Request<Incoming>| async move {
        assert_runtime(false);
        assert_eq!(request.version(), version);
        assert_eq!(request.uri().path_and_query().unwrap().as_str(), PATH);
        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(BODY))))
    });
    // The one-shot peer may see EOF without a TLS close_notify when the client is dropped.
    if version == Version::HTTP_2 {
        let _ = hyper::server::conn::http2::Builder::new(Executor::new(context))
            .serve_connection(io, service)
            .await;
    } else {
        let _ = hyper::server::conn::http1::Builder::new()
            .serve_connection(io, service)
            .await;
    }
}

async fn get(
    client: &Client<Context, Full<Bytes>>,
    uri: Uri,
) -> Result<Response<Incoming>, client::Error> {
    assert_runtime(false);
    client
        .request(Request::get(uri).body(Full::default()).unwrap())
        .await
}

fn component_uri(scheme: &str, authority: String) -> Uri {
    Uri::builder()
        .scheme(scheme)
        .authority(authority)
        .path_and_query(PATH)
        .build()
        .unwrap()
}

async fn assert_response(response: Response<Incoming>, version: Version) {
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.version(), version);
    assert_eq!(
        collect_bounded(response.into_body(), 32).await.unwrap(),
        BODY
    );
}

async fn round_trip(context: Context, version: Version, alpn: &'static [u8], http2_only: bool) {
    let mut listener = context.bind(LOOPBACK).await.unwrap();
    let addr = listener.local_addr().unwrap();
    context.child("tls_peer").spawn(move |context| async move {
        let start = accept_hello(&mut listener).await;
        assert_eq!(start.client_hello().server_name(), Some("localhost"));
        assert!(start.client_hello().alpn().unwrap().eq([alpn]));
        let tls = start.into_stream(server_config(Some(alpn))).await.unwrap();
        assert_eq!(tls.get_ref().1.alpn_protocol(), Some(alpn));
        serve_http(context, TokioIo::new(tls), version).await;
    });

    let client = Client::new(context.child("client"), client_config(true, http2_only)).unwrap();
    let uri = component_uri("HTTPS", format!("localhost:{}", addr.port()));
    assert_response(get(&client, uri).await.unwrap(), version).await;

    let mut listener = context.bind(LOOPBACK).await.unwrap();
    let addr = listener.local_addr().unwrap();
    context
        .child("plain_peer")
        .spawn(move |context| async move {
            let (_, sink, stream) = listener.accept().await.unwrap();
            serve_http(context, Io::new(sink, stream), version).await;
        });
    let uri = component_uri("hTtP", addr.to_string());
    assert_response(get(&client, uri).await.unwrap(), version).await;
}

#[test]
fn iouring_https_http1_without_tokio() {
    run(|context| round_trip(context, Version::HTTP_11, b"http/1.1", false));
}

#[test]
fn iouring_https_http2_without_tokio() {
    run(|context| round_trip(context, Version::HTTP_2, b"h2", true));
}

fn connector_error(error: &client::Error) -> &client::Error {
    let client::Error::Http(error) = error else {
        panic!("expected a Hyper request error, got {error:?}");
    };
    assert!(
        error.is_connect(),
        "expected a connection failure, got {error:?}"
    );
    error.source().unwrap().downcast_ref().unwrap()
}

#[test]
fn iouring_component_https_never_sends_http_credentials_in_cleartext() {
    run(|context| async move {
        let client = Client::new(context.child("client"), client_config(false, false)).unwrap();
        for scheme in ["HTTPS", "hTtPs"] {
            let mut listener = context.bind(LOOPBACK).await.unwrap();
            let addr = listener.local_addr().unwrap();
            let peer = context.child("plain_peer").spawn(move |_| async move {
                let (_, sink, mut stream) = listener.accept().await.unwrap();
                let bytes = stream
                    .recv_some(NonZeroUsize::new(4096).unwrap())
                    .await
                    .unwrap()
                    .unwrap()
                    .coalesce();
                let wire = String::from_utf8_lossy(bytes.as_ref());
                assert!(
                    !wire.contains("synthetic-credential"),
                    "HTTP credential was visible to the plaintext peer"
                );
                assert_eq!(bytes.as_ref()[0], 22, "expected a TLS handshake record");
                sink.shutdown().await.unwrap();
            });
            let request = Request::get(component_uri(scheme, addr.to_string()))
                .header(header::AUTHORIZATION, "Bearer synthetic-credential")
                .body(Full::<Bytes>::default())
                .unwrap();
            let error = client.request(request).await.unwrap_err();
            assert!(matches!(
                connector_error(&error),
                client::Error::TlsHandshake(_)
            ));
            peer.await.unwrap();
        }
    });
}

fn rustls_error<'a>(mut error: &'a (dyn StdError + 'static)) -> Option<&'a rustls::Error> {
    loop {
        if let Some(error) = error.downcast_ref() {
            return Some(error);
        }
        // io::Error::source skips the inner error when it has no source of its own.
        error = error
            .downcast_ref::<io::Error>()
            .and_then(io::Error::get_ref)
            .map(|inner| inner as &dyn StdError)
            .or_else(|| error.source())?;
    }
}

async fn reject_certificate(
    context: Context,
    host: &str,
    trust_root: bool,
    check: impl FnOnce(&CertificateError) -> bool,
) {
    let mut listener = context.bind(LOOPBACK).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let peer = context.child("peer").spawn(move |_| async move {
        let start = accept_hello(&mut listener).await;
        assert!(
            start
                .into_stream(server_config(Some(b"http/1.1")))
                .await
                .is_err()
        );
    });

    let client = Client::new(context.child("client"), client_config(trust_root, false)).unwrap();
    let uri = format!("https://{host}:{}/test", addr.port())
        .parse()
        .unwrap();
    let error = get(&client, uri).await.unwrap_err();
    let cause = connector_error(&error);
    let client::Error::TlsHandshake(source) = cause else {
        panic!("expected a TLS handshake error, got {cause:?}");
    };
    let Some(rustls::Error::InvalidCertificate(cert_error)) = rustls_error(source.as_ref()) else {
        panic!("expected a certificate validation failure, got {cause:?}");
    };
    assert!(
        check(cert_error),
        "unexpected certificate error: {cert_error:?}"
    );
    peer.await.unwrap();
}

#[test]
fn iouring_https_rejects_untrusted_root() {
    run(|context| {
        reject_certificate(context, "localhost", false, |err| {
            matches!(err, CertificateError::UnknownIssuer)
        })
    });
}

#[test]
fn iouring_https_rejects_hostname_mismatch() {
    run(|context| {
        reject_certificate(context, "127.0.0.1", true, |err| {
            matches!(err, CertificateError::NotValidForNameContext { .. })
        })
    });
}

#[test]
fn iouring_https_http2_requires_alpn() {
    run(|context| async move {
        let client = Client::new(context.child("client"), client_config(true, true)).unwrap();
        for scheme in ["https", "HTTPS", "hTtPs"] {
            let mut listener = context.bind(LOOPBACK).await.unwrap();
            let addr = listener.local_addr().unwrap();
            context.child("peer").spawn(move |context| async move {
                let start = accept_hello(&mut listener).await;
                assert!(start.client_hello().alpn().unwrap().eq([b"h2".as_slice()]));
                if let Ok(tls) = start.into_stream(server_config(None)).await {
                    assert_eq!(tls.get_ref().1.alpn_protocol(), None);
                    serve_http(context, TokioIo::new(tls), Version::HTTP_2).await;
                }
            });
            let uri = component_uri(scheme, format!("localhost:{}", addr.port()));
            let error = get(&client, uri).await.unwrap_err();
            assert!(
                matches!(connector_error(&error), client::Error::H2Alpn),
                "{error:?}"
            );
        }
    });
}

#[test]
fn iouring_https_connect_timeout_bounds_stalled_handshake() {
    run(|context| async move {
        let mut listener = context.bind(LOOPBACK).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (received, hello_received) = oneshot::channel();
        let (release, wait) = oneshot::channel();
        let peer = context.child("peer").spawn(move |_| async move {
            let hello = accept_hello(&mut listener).await;
            assert_eq!(hello.client_hello().server_name(), Some("localhost"));
            received.send(()).unwrap();
            wait.await.unwrap();
            drop(hello);
        });

        let connect_timeout = Duration::from_secs(1);
        let config = client::Config {
            connect_timeout,
            ..client_config(true, false)
        };
        let client = Client::new(context.child("client"), config).unwrap();
        let started = context.monotonic_now();
        let request = context.child("request").spawn(move |_| async move {
            get(
                &client,
                format!("https://localhost:{}/test", addr.port())
                    .parse()
                    .unwrap(),
            )
            .await
        });
        hello_received.await.unwrap();
        let error = request.await.unwrap().unwrap_err();
        assert!(
            matches!(connector_error(&error), client::Error::ConnectTimeout),
            "{error:?}"
        );
        assert!(context.monotonic_now().duration_since(started) >= connect_timeout);
        release.send(()).unwrap();
        peer.await.unwrap();
    });
}
