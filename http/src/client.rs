use crate::rt::{MAX_TIMEOUT, checked_deadline, checked_sleep};
use bytes::{Bytes, BytesMut};
use commonware_macros::select;
use commonware_runtime::{
    MonotonicClock, Network, RecvSome, Resolver, Shutdown, SinkOf, Spawner, StreamOf,
};
use http::uri::Scheme;
use hyper::{Request, Uri, body::Incoming};
use hyper_util::client::legacy::Client as HyperClient;
use std::{
    collections::VecDeque,
    error::Error as StdError,
    future::Future,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::Arc,
    task::{Context as TaskContext, Poll},
    time::{Duration, Instant},
};
use thiserror::Error;
use tower_service::Service;

#[cfg(feature = "tls")]
mod tls;
#[cfg(feature = "tls")]
use tls::ClientConnector;
#[cfg(not(feature = "tls"))]
type ClientConnector<E> = Connector<E>;

const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(90);
// Hyper-util checks for idle connections at most once per 90 milliseconds.
const MIN_POOL_CHECK_INTERVAL: Duration = Duration::from_millis(90);
const DEFAULT_MAX_IDLE_PER_HOST: usize = 8;
const MAX_RESOLVED_ADDRESSES: usize = 16;
const MAX_RESOLVER_ADDRESSES_TO_SCAN: usize = 64;

/// Client pool and connection settings.
#[derive(Clone, Debug)]
pub struct Config {
    /// Total time allowed for DNS, TCP address attempts, and the TLS handshake.
    /// Must be nonzero and at most 24 hours.
    pub connect_timeout: Duration,
    /// How long an unused connection remains in the pool. When pooling is enabled, this
    /// must be nonzero and at most 24 hours.
    pub pool_idle_timeout: Duration,
    /// Maximum idle connections retained for each origin. Zero disables pooling.
    pub max_idle_per_host: usize,
    /// Require HTTP/2 prior knowledge over cleartext and `h2` ALPN over TLS.
    pub http2_only: bool,
    /// TLS configuration for HTTPS. The caller supplies the crypto provider and trust policy.
    ///
    /// The client clones the configuration and sets its ALPN offer to `http/1.1`
    /// or `h2` according to [`Self::http2_only`]. With `None`, HTTPS is disabled.
    #[cfg(feature = "tls")]
    pub tls_config: Option<Arc<rustls::ClientConfig>>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            pool_idle_timeout: DEFAULT_POOL_IDLE_TIMEOUT,
            max_idle_per_host: DEFAULT_MAX_IDLE_PER_HOST,
            http2_only: false,
            #[cfg(feature = "tls")]
            tls_config: None,
        }
    }
}

/// A client backed by the supplied Commonware runtime context.
///
/// The context supervises the pool's dispatcher and connection tasks. Keep it
/// alive for as long as this client may be used. Use [`collect_bounded`] to cap
/// how much of a streaming response is retained. Cleartext HTTP is available by
/// default. Enable the `tls` feature and supply a Rustls configuration to use HTTPS.
///
/// # Example
///
/// ```no_run
/// use bytes::Bytes;
/// use commonware_http::client::{Client, Config, Error, collect_bounded};
/// use commonware_runtime::{
///     MonotonicClock, Network, RecvSome, Resolver, Shutdown, SinkOf, Spawner, StreamOf,
/// };
/// use http::Request;
/// use http_body_util::Full;
///
/// async fn fetch<E>(context: E) -> Result<Bytes, Error>
/// where
///     E: Network + Resolver + Spawner + MonotonicClock,
///     SinkOf<E>: Shutdown,
///     StreamOf<E>: RecvSome,
/// {
///     let client = Client::<E, Full<Bytes>>::new(context, Config::default())?;
///     let request = Request::get("http://127.0.0.1:8080/")
///         .body(Full::new(Bytes::new()))
///         .expect("valid request");
///     let response = client.request(request).await?;
///     collect_bounded(response.into_body(), 1024 * 1024).await
/// }
/// ```
pub struct Client<E, B> {
    inner: Arc<HyperClient<ClientConnector<E>, B>>,
    tls_enabled: bool,
}

impl<E, B> Clone for Client<E, B> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            tls_enabled: self.tls_enabled,
        }
    }
}

impl<E, B> Client<E, B>
where
    E: Network + Resolver + Spawner + MonotonicClock,
    SinkOf<E>: Shutdown,
    StreamOf<E>: RecvSome,
    B: hyper::body::Body + Send + Unpin + 'static,
    B::Data: Send,
    B::Error: Into<Box<dyn StdError + Send + Sync>>,
{
    /// Create a client whose pooled tasks are supervised by `context`.
    pub fn new(context: E, config: Config) -> Result<Self, Error> {
        let idle_timeout = (config.max_idle_per_host > 0).then_some(config.pool_idle_timeout);
        if !valid_connect_timeout(&context, config.connect_timeout)
            || idle_timeout.is_some_and(|timeout| {
                let interval = timeout.max(MIN_POOL_CHECK_INTERVAL);
                !valid_timeout(timeout) || checked_deadline(&context, interval).is_none()
            })
        {
            return Err(Error::InvalidConfig);
        }

        #[cfg(feature = "tls")]
        let tls_enabled = config.tls_config.is_some();
        #[cfg(not(feature = "tls"))]
        let tls_enabled = false;

        let context = Arc::new(context);
        let connector = Connector::shared(context.clone(), config.connect_timeout, tls_enabled);
        #[cfg(feature = "tls")]
        let connector = ClientConnector::new(connector, config.tls_config, config.http2_only);
        let timer = crate::rt::Timer::from_shared(context.clone());
        let executor = crate::rt::Executor::from_shared(context);
        let mut builder = HyperClient::builder(executor);
        builder
            .timer(timer.clone())
            .pool_timer(timer)
            .pool_idle_timeout(idle_timeout)
            .pool_max_idle_per_host(config.max_idle_per_host)
            .http2_only(config.http2_only);

        Ok(Self {
            inner: Arc::new(builder.build(connector)),
            tls_enabled,
        })
    }

    /// Send a request and return its streaming response body.
    ///
    /// The URI must use HTTP or configured HTTPS, with an authority without
    /// userinfo. A nonempty explicit port must be a decimal number in the
    /// `u16` range.
    pub async fn request(
        &self,
        mut request: Request<B>,
    ) -> Result<hyper::Response<Incoming>, Error> {
        let uri = request.uri_mut();
        let scheme = endpoint(uri, self.tls_enabled)?.scheme;
        // The URI builder can store mixed-case HTTP schemes as custom schemes.
        // Hyper keys its connection pool by the typed scheme.
        if uri.scheme() != Some(&scheme) {
            let mut parts = std::mem::take(uri).into_parts();
            parts.scheme = Some(scheme);
            *uri = Uri::from_parts(parts).expect("validated absolute URI");
        }
        self.inner.request(request).await.map_err(Error::Http)
    }
}

/// A raw TCP connector for Hyper clients and TLS connector wrappers.
///
/// This service returns a raw TCP connection. It dials `http` destinations on
/// port 80 and `https` destinations on port 443 by default. Wrap it with a TLS
/// connector for HTTPS. Authorities with userinfo or an invalid explicit port
/// are rejected. DNS resolution and every address fallback share one
/// `connect_timeout` budget. Numeric IPv4 and IPv6 hosts bypass DNS.
pub struct Connector<E> {
    context: Arc<E>,
    connect_timeout: Duration,
    allow_https: bool,
}

impl<E> Clone for Connector<E> {
    fn clone(&self) -> Self {
        Self {
            context: self.context.clone(),
            connect_timeout: self.connect_timeout,
            allow_https: self.allow_https,
        }
    }
}

impl<E> Connector<E>
where
    E: Network + Resolver + MonotonicClock,
    SinkOf<E>: Shutdown,
    StreamOf<E>: RecvSome,
{
    /// Create a plain TCP connector using the standard connection timeout.
    pub fn plain(context: E) -> Self {
        Self::new(context, DEFAULT_CONNECT_TIMEOUT)
    }

    /// Create a plain TCP connector with one total DNS and connection timeout.
    ///
    /// The connector returns [`Error::InvalidConfig`] on call if the timeout is
    /// zero, exceeds 24 hours, or would overflow the runtime clock.
    pub fn new(context: E, connect_timeout: Duration) -> Self {
        Self::shared(Arc::new(context), connect_timeout, true)
    }

    const fn shared(context: Arc<E>, connect_timeout: Duration, allow_https: bool) -> Self {
        Self {
            context,
            connect_timeout,
            allow_https,
        }
    }

    async fn connect(&self, uri: Uri) -> Result<crate::rt::Io<SinkOf<E>, StreamOf<E>>, Error> {
        if !valid_connect_timeout(&*self.context, self.connect_timeout) {
            return Err(Error::InvalidConfig);
        }
        let target = endpoint(&uri, self.allow_https)?;
        let started = self.context.monotonic_now();
        let addresses = if let Ok(address) = target.host.parse::<IpAddr>() {
            vec![address]
        } else {
            let timeout = checked_sleep(&*self.context, self.remaining(started)?)
                .ok_or(Error::InvalidConfig)?;
            select! {
                _ = timeout => Err(Error::ConnectTimeout),
                result = self.context.resolve(target.host) => result.map_err(Error::Resolve),
            }?
        };
        let addresses = order_addresses(addresses);

        let mut failure = Error::NoAddresses;
        for (index, address) in addresses.iter().copied().enumerate() {
            // A slow first address should leave time to try the remaining addresses.
            let attempts_left = (addresses.len() - index) as u32;
            let budget = self.remaining(started)? / attempts_left;
            if budget.is_zero() {
                return Err(Error::ConnectTimeout);
            }

            let socket = SocketAddr::new(address, target.port);
            let timeout = checked_sleep(&*self.context, budget).ok_or(Error::InvalidConfig)?;
            let result = select! {
                _ = timeout => Err(Error::ConnectTimeout),
                result = self.context.dial(socket) => result.map_err(Error::Dial),
            };
            match result {
                Ok((sink, stream)) => {
                    self.remaining(started)?;
                    return Ok(crate::rt::Io::new(sink, stream));
                }
                Err(error) => failure = error,
            }
        }

        self.remaining(started)?;
        Err(failure)
    }

    fn remaining(&self, started: Instant) -> Result<Duration, Error> {
        let elapsed = self
            .context
            .monotonic_now()
            .saturating_duration_since(started);
        self.connect_timeout
            .checked_sub(elapsed)
            .filter(|remaining| !remaining.is_zero())
            .ok_or(Error::ConnectTimeout)
    }
}

impl<E> Service<Uri> for Connector<E>
where
    E: Network + Resolver + MonotonicClock,
    SinkOf<E>: Shutdown,
    StreamOf<E>: RecvSome,
{
    type Response = crate::rt::Io<SinkOf<E>, StreamOf<E>>;
    type Error = Error;
    type Future =
        Pin<Box<dyn Future<Output = Result<crate::rt::Io<SinkOf<E>, StreamOf<E>>, Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut TaskContext<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        let connector = self.clone();
        Box::pin(async move { connector.connect(uri).await })
    }
}

fn valid_timeout(timeout: Duration) -> bool {
    !timeout.is_zero() && timeout <= MAX_TIMEOUT
}

fn valid_connect_timeout(context: &impl MonotonicClock, timeout: Duration) -> bool {
    valid_timeout(timeout) && checked_deadline(context, timeout).is_some()
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Endpoint<'a> {
    scheme: Scheme,
    host: &'a str,
    port: u16,
}

fn endpoint(uri: &Uri, allow_https: bool) -> Result<Endpoint<'_>, Error> {
    let scheme = uri.scheme_str().ok_or(Error::MissingScheme)?;
    let (scheme, default_port) = if scheme.eq_ignore_ascii_case("http") {
        (Scheme::HTTP, 80)
    } else if scheme.eq_ignore_ascii_case("https") {
        if !allow_https {
            return Err(Error::TlsRequired);
        }
        (Scheme::HTTPS, 443)
    } else {
        return Err(Error::UnsupportedScheme(scheme.to_owned()));
    };
    let authority = uri.authority().ok_or(Error::MissingAuthority)?;
    if authority.as_str().contains('@') {
        return Err(Error::UserInfo);
    }
    let raw_host = authority.host();
    let host = raw_host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(raw_host);
    if host.is_empty() {
        return Err(Error::MissingAuthority);
    }
    let port = match &authority.as_str()[raw_host.len()..] {
        "" | ":" => default_port,
        suffix => suffix
            .strip_prefix(':')
            .filter(|port| port.bytes().all(|byte| byte.is_ascii_digit()))
            .and_then(|port| port.parse().ok())
            .ok_or(Error::InvalidPort)?,
    };
    Ok(Endpoint { scheme, host, port })
}

fn order_addresses(addresses: Vec<IpAddr>) -> Vec<IpAddr> {
    let mut v4 = VecDeque::new();
    let mut v6 = VecDeque::new();
    let mut first_is_v6 = None;
    let mut seen = Vec::new();

    for address in addresses.into_iter().take(MAX_RESOLVER_ADDRESSES_TO_SCAN) {
        if seen.contains(&address) {
            continue;
        }
        seen.push(address);
        let family = matches!(address, IpAddr::V6(_));
        first_is_v6.get_or_insert(family);
        match address {
            IpAddr::V4(_) if v4.len() < MAX_RESOLVED_ADDRESSES => v4.push_back(address),
            IpAddr::V6(_) if v6.len() < MAX_RESOLVED_ADDRESSES => v6.push_back(address),
            IpAddr::V4(_) | IpAddr::V6(_) => (),
        }
    }

    let mut prefer_v6 = first_is_v6.unwrap_or(false);
    let mut ordered = Vec::with_capacity(v4.len() + v6.len());
    while !v4.is_empty() || !v6.is_empty() {
        let address = if prefer_v6 {
            v6.pop_front().or_else(|| v4.pop_front())
        } else {
            v4.pop_front().or_else(|| v6.pop_front())
        };
        if let Some(address) = address {
            ordered.push(address);
        }
        prefer_v6 = !prefer_v6;
    }
    ordered.into_iter().take(MAX_RESOLVED_ADDRESSES).collect()
}

/// Collect a response body while enforcing a byte limit independent of its size hint.
pub async fn collect_bounded<B>(body: B, limit: usize) -> Result<Bytes, Error>
where
    B: http_body::Body<Data = Bytes>,
    B::Error: Into<Box<dyn StdError + Send + Sync>>,
{
    let mut body = std::pin::pin!(body);
    let mut collected = BytesMut::with_capacity(limit.min(16 * 1024));
    loop {
        let frame = futures::future::poll_fn(|cx| body.as_mut().poll_frame(cx)).await;
        let Some(frame) = frame else {
            return Ok(collected.freeze());
        };
        let frame = frame.map_err(|error| Error::Body(error.into()))?;
        if let Ok(data) = frame.into_data() {
            if data.len() > limit.saturating_sub(collected.len()) {
                return Err(Error::BodyTooLarge { limit });
            }
            collected.extend_from_slice(&data);
        }
    }
}

/// Errors returned by the HTTP client and bounded body collector.
#[derive(Debug, Error)]
pub enum Error {
    /// An active timeout is zero, exceeds 24 hours, or would overflow the runtime clock.
    #[error("invalid HTTP client configuration")]
    InvalidConfig,
    /// The request URI does not include a scheme.
    #[error("request URI has no scheme")]
    MissingScheme,
    /// The request URI does not include a host authority.
    #[error("request URI has no authority")]
    MissingAuthority,
    /// The request URI authority contains userinfo.
    #[error("request URI authority includes userinfo")]
    UserInfo,
    /// The request URI authority contains a malformed or out-of-range port.
    #[error("request URI authority has an invalid port")]
    InvalidPort,
    /// HTTPS was requested without a TLS connector.
    #[error("HTTPS requires a TLS-enabled connector")]
    TlsRequired,
    /// The URI scheme is unsupported.
    #[error("unsupported URI scheme: {0}")]
    UnsupportedScheme(String),
    /// Name resolution failed.
    #[error("name resolution failed: {0}")]
    Resolve(#[source] commonware_runtime::Error),
    /// Every TCP connection attempt failed.
    #[error("TCP connection failed: {0}")]
    Dial(#[source] commonware_runtime::Error),
    /// DNS, TCP, and TLS establishment exceeded the configured total deadline.
    #[error("connection deadline exceeded")]
    ConnectTimeout,
    /// TLS setup or verification failed.
    #[cfg(feature = "tls")]
    #[error("TLS handshake failed: {0}")]
    TlsHandshake(#[source] Box<dyn StdError + Send + Sync>),
    /// An HTTPS origin did not negotiate the required `h2` ALPN protocol.
    #[cfg(feature = "tls")]
    #[error("TLS did not negotiate HTTP/2")]
    H2Alpn,
    /// The resolver returned no usable address.
    #[error("name resolution returned no usable addresses")]
    NoAddresses,
    /// Hyper failed to send the request or receive its response headers.
    #[error("HTTP request failed: {0}")]
    Http(#[source] hyper_util::client::legacy::Error),
    /// The response body returned an error while being collected.
    #[error("response body failed: {0}")]
    Body(#[source] Box<dyn StdError + Send + Sync>),
    /// The response body exceeded the supplied byte limit.
    #[error("response body exceeds the {limit}-byte limit")]
    BodyTooLarge {
        /// Maximum accepted response body size.
        limit: usize,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use commonware_runtime::{Listener, Runner, Supervisor, deterministic};
    use futures::{FutureExt as _, stream};
    use http_body::{Frame, SizeHint};
    use http_body_util::{Full, StreamBody};
    use std::{collections::VecDeque, convert::Infallible};

    struct LyingBody(VecDeque<Bytes>);

    impl http_body::Body for LyingBody {
        type Data = Bytes;
        type Error = Infallible;

        fn poll_frame(
            self: Pin<&mut Self>,
            _cx: &mut TaskContext<'_>,
        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            Poll::Ready(
                self.get_mut()
                    .0
                    .pop_front()
                    .map(|data| Ok(Frame::data(data))),
            )
        }

        fn size_hint(&self) -> SizeHint {
            let mut hint = SizeHint::new();
            hint.set_exact(0);
            hint
        }
    }

    #[test]
    fn bounded_collection_accepts_exact_limit_and_empty_body() {
        let body = Full::new(Bytes::from_static(b"abcd"));
        assert_eq!(
            futures::executor::block_on(collect_bounded(body, 4))
                .unwrap()
                .as_ref(),
            b"abcd"
        );

        let body = Full::new(Bytes::new());
        assert!(
            futures::executor::block_on(collect_bounded(body, 0))
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn bounded_collection_rejects_actual_bytes_past_a_forged_size_hint() {
        let body = LyingBody(VecDeque::from([
            Bytes::from_static(b"ab"),
            Bytes::from_static(b"cd"),
        ]));
        assert!(matches!(
            futures::executor::block_on(collect_bounded(body, 3)),
            Err(Error::BodyTooLarge { limit: 3 })
        ));
    }

    #[test]
    fn bounded_collection_handles_chunked_frames() {
        let body = StreamBody::new(stream::iter([
            Ok::<_, Infallible>(Frame::data(Bytes::from_static(b"a"))),
            Ok(Frame::data(Bytes::from_static(b"bc"))),
        ]));
        assert_eq!(
            futures::executor::block_on(collect_bounded(body, 3))
                .unwrap()
                .as_ref(),
            b"abc"
        );
    }

    #[test]
    fn endpoint_handles_ipv6_and_scheme_defaults() {
        let http: Uri = "http://[::1]/path".parse().unwrap();
        let http = endpoint(&http, true).unwrap();
        assert_eq!(http.host, "::1");
        assert_eq!(http.port, 80);

        let https: Uri = "https://[2001:db8::1]/".parse().unwrap();
        let https = endpoint(&https, true).unwrap();
        assert_eq!(https.host, "2001:db8::1");
        assert_eq!(https.port, 443);

        for (uri, expected) in [
            ("http://example.com:/", 80),
            ("http://127.0.0.1:0/", 0),
            ("https://[::1]:65535/", 65535),
        ] {
            assert_eq!(
                endpoint(&uri.parse().unwrap(), true).unwrap().port,
                expected
            );
        }
    }

    #[test]
    fn client_endpoint_rejects_https_before_dialing() {
        let https: Uri = "https://example.com/path".parse().unwrap();
        assert!(matches!(endpoint(&https, false), Err(Error::TlsRequired)));
    }

    #[test]
    fn malformed_authorities_never_connect_to_default_ports() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            context.resolver_register("example.com", Some(vec!["127.0.0.1".parse().unwrap()]));
            let mut http = context.bind("127.0.0.1:80".parse().unwrap()).await.unwrap();
            let mut https = context.bind("[::1]:443".parse().unwrap()).await.unwrap();
            let mut connector = Connector::plain(context.child("connector"));
            let client =
                Client::<_, Full<Bytes>>::new(context.child("client"), Config::default()).unwrap();

            for uri in [
                "http://127.0.0.1:65536/",
                "http://example.com:garbage/",
                "http://127.0.0.1:+80/",
                "http://user:password@127.0.0.1/",
            ] {
                let target: Uri = uri.parse().unwrap();
                let connected = connector.call(target.clone()).await;
                assert!(
                    http.accept().now_or_never().is_none(),
                    "{uri} dialed port 80"
                );
                let request = Request::get(target).body(Full::default()).unwrap();
                let response = client.request(request).await;
                for error in [connected.err().unwrap(), response.err().unwrap()] {
                    if uri.contains('@') {
                        assert!(matches!(error, Error::UserInfo), "{uri}: {error}");
                    } else {
                        assert!(matches!(error, Error::InvalidPort), "{uri}: {error}");
                    }
                }
                assert!(
                    http.accept().now_or_never().is_none(),
                    "{uri} dialed port 80"
                );
            }

            let invalid_port: Uri = "https://[::1]:99999/".parse().unwrap();
            let connected = connector.call(invalid_port.clone()).await;
            assert!(https.accept().now_or_never().is_none());
            assert!(matches!(connected, Err(Error::InvalidPort)));
            let connected = connector
                .call("https://user:password@[::1]/".parse().unwrap())
                .await;
            assert!(https.accept().now_or_never().is_none());
            assert!(matches!(connected, Err(Error::UserInfo)));
            let request = Request::get(invalid_port).body(Full::default()).unwrap();
            assert!(matches!(
                client.request(request).await,
                Err(Error::TlsRequired)
            ));
        });
    }

    #[test]
    fn timeout_bounds_apply_to_the_client_and_raw_connector() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            let mut listener = context.bind("127.0.0.1:80".parse().unwrap()).await.unwrap();
            let uri: Uri = "http://127.0.0.1/".parse().unwrap();
            for invalid in [
                Duration::ZERO,
                MAX_TIMEOUT + Duration::from_nanos(1),
                Duration::MAX,
            ] {
                let config = Config {
                    connect_timeout: invalid,
                    ..Config::default()
                };
                assert!(matches!(
                    Client::<_, Full<Bytes>>::new(context.child("client"), config),
                    Err(Error::InvalidConfig)
                ));
                let mut connector = Connector::new(context.child("connector"), invalid);
                assert!(matches!(
                    connector.call(uri.clone()).await,
                    Err(Error::InvalidConfig)
                ));
                assert!(listener.accept().now_or_never().is_none());
            }

            let mut config = Config {
                connect_timeout: MAX_TIMEOUT,
                pool_idle_timeout: MAX_TIMEOUT,
                ..Config::default()
            };
            Client::<_, Full<Bytes>>::new(context.child("client"), config.clone()).unwrap();
            for invalid in [MAX_TIMEOUT + Duration::from_nanos(1), Duration::MAX] {
                config.pool_idle_timeout = invalid;
                assert!(matches!(
                    Client::<_, Full<Bytes>>::new(context.child("client"), config.clone()),
                    Err(Error::InvalidConfig)
                ));
            }
            config.max_idle_per_host = 0;
            Client::<_, Full<Bytes>>::new(context.child("client"), config).unwrap();

            let mut connector = Connector::new(context.child("connector"), MAX_TIMEOUT);
            assert!(connector.call(uri).await.is_ok());
            assert!(listener.accept().now_or_never().is_some());
        });
    }

    #[cfg(unix)]
    #[test]
    fn bounded_timeouts_must_also_fit_the_runtime_clock() {
        use commonware_utils::SystemTimeExt as _;
        use std::time::SystemTime;

        let start = SystemTime::limit().checked_sub(MAX_TIMEOUT / 2).unwrap();
        assert!(start.checked_add(MAX_TIMEOUT).is_none());
        let runner =
            deterministic::Runner::new(deterministic::Config::new().with_start_time(start));
        runner.start(|context| async move {
            let config = Config {
                connect_timeout: MAX_TIMEOUT,
                max_idle_per_host: 0,
                ..Config::default()
            };
            assert!(matches!(
                Client::<_, Full<Bytes>>::new(context.child("client"), config),
                Err(Error::InvalidConfig)
            ));
            let mut config = Config {
                pool_idle_timeout: MAX_TIMEOUT,
                ..Config::default()
            };
            assert!(matches!(
                Client::<_, Full<Bytes>>::new(context.child("client"), config.clone()),
                Err(Error::InvalidConfig)
            ));
            config.max_idle_per_host = 0;
            Client::<_, Full<Bytes>>::new(context.child("client"), config).unwrap();

            let mut connector = Connector::new(context.child("connector"), MAX_TIMEOUT);
            assert!(matches!(
                connector.call("http://127.0.0.1/".parse().unwrap()).await,
                Err(Error::InvalidConfig)
            ));
        });
    }

    #[test]
    fn address_fallback_alternates_families_and_is_bounded() {
        let mut addresses = Vec::new();
        for index in 0..20u8 {
            addresses.push(IpAddr::V6(std::net::Ipv6Addr::from(u128::from(index) + 1)));
        }
        for index in 0..20u8 {
            addresses.push(IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, index)));
        }
        let ordered = order_addresses(addresses);
        assert_eq!(ordered.len(), MAX_RESOLVED_ADDRESSES);
        assert!(matches!(ordered[0], IpAddr::V6(_)));
        assert!(matches!(ordered[1], IpAddr::V4(_)));
        assert_eq!(order_addresses(vec![]), Vec::<IpAddr>::new());
    }
}
