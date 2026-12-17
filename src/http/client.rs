//! HTTP/1.1 client with the behaviour Clodex relies on from Go's
//! `net/http.Client` and `Transport`: pooled keep-alive connections, proxies
//! from the environment, transparent gzip, streaming bodies, deadlines and
//! cancellation. Redirects are never followed (every Go client in Clodex uses
//! `ErrUseLastResponse`).

use std::collections::HashMap;
use std::fmt;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use super::flate::GzipReader;
use super::headers::{Headers, is_token_byte, valid_header_field_name, valid_header_field_value};
use super::net::{self, Stream};
use super::proxy::ProxyConfig;
use super::status::{self, body_allowed_for_status, status_text};
use super::url::{Url, Userinfo};
use super::wire::{
    Framer, HeadError, content_length, read_headers, read_line, unexpected_eof, write_chunk,
};
use crate::encoding::STD_ENCODING;
use crate::util::{Cancel, Cancelled, go_quote};

const DEFAULT_USER_AGENT: &str = "Go-http-client/1.1";
/// Go's default `MaxResponseHeaderBytes`.
const MAX_RESPONSE_HEADER: usize = 10 << 20;
/// Go's bound on a proxy's answer to CONNECT.
const PROXY_CONNECT_TIMEOUT: Duration = Duration::from_secs(60);

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// What made a request fail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    /// The request's [`Cancel`] token fired (Go `context.Canceled`).
    Cancelled,
    /// A deadline or timeout passed (Go `net.Error.Timeout()`).
    Timeout,
    /// The request itself is unusable.
    InvalidRequest,
    /// Connecting, TLS, proxy or protocol failure.
    Transport,
}

/// A request failure, displayed like Go's `*url.Error`:
/// `Post "https://host/": reason`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    kind: ErrorKind,
    message: String,
    context: Option<(String, String)>,
}

impl Error {
    /// An error without request context, for [`RoundTripper`]s; [`Client`]
    /// adds the method and URL.
    pub fn new(kind: ErrorKind, message: impl Into<String>) -> Error {
        Error {
            kind,
            message: message.into(),
            context: None,
        }
    }

    pub fn kind(&self) -> ErrorKind {
        self.kind
    }

    pub fn is_timeout(&self) -> bool {
        self.kind == ErrorKind::Timeout
    }

    pub fn is_cancelled(&self) -> bool {
        self.kind == ErrorKind::Cancelled
    }

    /// The reason without the `Get "url": ` prefix (Go `url.Error.Err`).
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some((op, url)) = &self.context {
            write!(f, "{op} {}: ", go_quote(url))?;
        }
        f.write_str(&self.message)
    }
}

impl std::error::Error for Error {}

fn transport(message: impl Into<String>) -> Error {
    Error::new(ErrorKind::Transport, message)
}

fn invalid(message: impl Into<String>) -> Error {
    Error::new(ErrorKind::InvalidRequest, message)
}

/// A request body.
#[derive(Default)]
pub enum RequestBody {
    #[default]
    Empty,
    /// Sent with a Content-Length.
    Bytes(Vec<u8>),
    /// Sent with a Content-Length if `length` is known, else chunked. Never
    /// resent on another connection.
    Stream {
        reader: Box<dyn Read + Send>,
        length: Option<u64>,
    },
}

impl fmt::Debug for RequestBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RequestBody::Empty => f.write_str("Empty"),
            RequestBody::Bytes(bytes) => write!(f, "Bytes({} bytes)", bytes.len()),
            RequestBody::Stream { length, .. } => write!(f, "Stream({length:?})"),
        }
    }
}

impl RequestBody {
    fn length(&self) -> Option<u64> {
        match self {
            RequestBody::Empty => Some(0),
            RequestBody::Bytes(bytes) => Some(bytes.len() as u64),
            RequestBody::Stream { length, .. } => *length,
        }
    }
}

impl From<Vec<u8>> for RequestBody {
    fn from(bytes: Vec<u8>) -> Self {
        RequestBody::Bytes(bytes)
    }
}

impl From<String> for RequestBody {
    fn from(text: String) -> Self {
        RequestBody::Bytes(text.into_bytes())
    }
}

impl From<&str> for RequestBody {
    fn from(text: &str) -> Self {
        RequestBody::Bytes(text.as_bytes().to_vec())
    }
}

/// An outgoing request (Go's client-side `*http.Request`).
#[derive(Debug)]
pub struct Request {
    pub method: String,
    pub url: Url,
    pub headers: Headers,
    pub body: RequestBody,
    /// Overrides the Host header (Go `Request.Host`).
    pub host: Option<String>,
    /// Aborts the exchange, including reads of the response body.
    pub cancel: Option<Cancel>,
    /// Like a Go context deadline; covers the response body too.
    pub deadline: Option<Instant>,
    /// Deadline derived from `Client::timeout`, reported as Go does.
    client_deadline: Option<Instant>,
}

impl Request {
    /// Go `http.NewRequest`.
    pub fn new(method: &str, url: &str) -> Result<Request, Error> {
        let method = if method.is_empty() { "GET" } else { method };
        if !method.bytes().all(is_token_byte) {
            let method = go_quote(method);
            return Err(invalid(format!("net/http: invalid method {method}")));
        }
        let mut url = Url::parse(url).map_err(|e| invalid(e.to_string()))?;
        // Go drops an empty port ("host:").
        if url.host.ends_with(':') {
            url.host.pop();
        }
        Ok(Request {
            method: method.to_string(),
            url,
            headers: Headers::new(),
            body: RequestBody::Empty,
            host: None,
            cancel: None,
            deadline: None,
            client_deadline: None,
        })
    }

    #[must_use]
    pub fn header(mut self, key: &str, value: impl Into<String>) -> Self {
        self.headers.set(key, value);
        self
    }

    #[must_use]
    pub fn body(mut self, body: impl Into<RequestBody>) -> Self {
        self.body = body.into();
        self
    }

    /// Aborts the request when `cancel` fires (Go `NewRequestWithContext`).
    #[must_use]
    pub fn cancel(mut self, cancel: &Cancel) -> Self {
        self.cancel = Some(cancel.clone());
        self
    }

    /// Bounds the whole exchange, response body included.
    #[must_use]
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.deadline = Instant::now().checked_add(timeout);
        self
    }
}

/// A streaming response body. Reading it to the end returns the connection to
/// the pool; dropping it earlier closes the connection.
pub struct Body(Box<dyn BufRead + Send>);

impl Body {
    pub fn empty() -> Body {
        Body(Box::new(io::empty()))
    }

    pub fn from_reader(reader: impl Read + Send + 'static) -> Body {
        Body(Box::new(BufReader::new(reader)))
    }

    pub fn from_buffered(reader: impl BufRead + Send + 'static) -> Body {
        Body(Box::new(reader))
    }

    /// Releases the connection now; later reads fail like Go's.
    pub fn close(&mut self) {
        self.0 = Box::new(BufReader::new(ClosedBody));
    }
}

struct ClosedBody;

impl Read for ClosedBody {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::other("http: read on closed response body"))
    }
}

impl<T: Into<Vec<u8>>> From<T> for Body {
    fn from(bytes: T) -> Self {
        Body(Box::new(io::Cursor::new(bytes.into())))
    }
}

impl fmt::Debug for Body {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Body")
    }
}

impl Read for Body {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}

impl BufRead for Body {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        self.0.fill_buf()
    }

    fn consume(&mut self, n: usize) {
        self.0.consume(n);
    }
}

/// A response (Go `*http.Response`).
#[derive(Debug)]
pub struct Response {
    pub status: u16,
    /// Code and reason as received, e.g. "200 OK" (Go `Response.Status`).
    pub status_line: String,
    pub headers: Headers,
    /// -1 when unknown (chunked, close-delimited or decompressed).
    pub content_length: i64,
    /// The body was transparently gunzipped (Go `Response.Uncompressed`).
    pub uncompressed: bool,
    pub body: Body,
}

impl Response {
    /// A synthetic response, for [`RoundTripper`] implementations.
    pub fn new(status: u16, headers: Headers, body: impl Into<Body>) -> Response {
        Response {
            status,
            status_line: format!("{status} {}", status_text(status)),
            headers,
            content_length: -1,
            uncompressed: false,
            body: body.into(),
        }
    }
}

/// Performs a single HTTP exchange (Go `http.RoundTripper`). Implemented by
/// [`Transport`] and by every `Fn(Request) -> Result<Response, Error>`, which
/// is how tests fake a server.
pub trait RoundTripper: Send + Sync {
    fn round_trip(&self, request: Request) -> Result<Response, Error>;
}

impl<F> RoundTripper for F
where
    F: Fn(Request) -> Result<Response, Error> + Send + Sync,
{
    fn round_trip(&self, request: Request) -> Result<Response, Error> {
        self(request)
    }
}

/// Go `http.Client` with `CheckRedirect` returning `ErrUseLastResponse`.
#[derive(Clone)]
pub struct Client {
    pub transport: Arc<dyn RoundTripper>,
    /// Bounds the whole exchange, response body included.
    pub timeout: Option<Duration>,
}

impl Default for Client {
    /// Uses the process-wide [`Transport::shared`] and no timeout.
    fn default() -> Self {
        Client {
            transport: Transport::shared(),
            timeout: None,
        }
    }
}

impl Client {
    pub fn new(transport: impl RoundTripper + 'static) -> Client {
        Client {
            transport: Arc::new(transport),
            timeout: None,
        }
    }

    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Client {
        self.timeout = Some(timeout);
        self
    }

    /// Go `Client.Do`: sends the request and returns once the response
    /// headers have arrived. Non-2xx statuses are not errors.
    pub fn send(&self, mut request: Request) -> Result<Response, Error> {
        let (method, url) = (request.method.clone(), strip_password(&request.url));
        request.client_deadline = self
            .timeout
            .and_then(|timeout| Instant::now().checked_add(timeout));
        let user = request.url.user.as_ref();
        if let Some(user) = user
            && !request.headers.contains("Authorization")
        {
            let value = basic_auth(user);
            request.headers.set("Authorization", value);
        }
        let result = if request.url.host.is_empty() {
            Err(invalid("http: no Host in request URL"))
        } else {
            self.transport.round_trip(request)
        };
        result.map_err(|mut e| {
            let op = match method.split_at_checked(1) {
                Some((first, rest)) => format!("{first}{}", rest.to_lowercase()),
                None => method,
            };
            e.context.get_or_insert((op, url));
            e
        })
    }

    /// Go `http.Get`.
    pub fn get(&self, url: &str) -> Result<Response, Error> {
        self.send(Request::new("GET", url)?)
    }
}

fn strip_password(url: &Url) -> String {
    match &url.user {
        Some(Userinfo {
            username,
            password: Some(_),
        }) => {
            let mut url = url.clone();
            url.user = Some(Userinfo::with_password(username.clone(), "***"));
            url.to_string().replacen("%2A%2A%2A@", "***@", 1)
        }
        _ => url.to_string(),
    }
}

fn basic_auth(user: &Userinfo) -> String {
    let password = user.password.as_deref().unwrap_or("");
    let plain = format!("{}:{password}", user.username);
    format!("Basic {}", STD_ENCODING.encode(plain))
}

/// Opens connections for a [`Transport`].
pub trait Connector: Send + Sync {
    /// Opens a TCP connection to `host:port` within `timeout` (zero: none).
    fn connect(&self, host: &str, port: u16, timeout: Duration) -> io::Result<Box<dyn Stream>> {
        net::dial(host, port, timeout)
    }

    /// Performs a client TLS handshake over `stream` (a TCP connection or a
    /// proxy tunnel), verifying the server as `server_name`. The transport
    /// bounds its duration.
    fn start_tls(&self, stream: Box<dyn Stream>, server_name: &str) -> io::Result<Box<dyn Stream>>;
}

/// [`Transport`] settings; the defaults are those of Go's
/// `http.DefaultTransport`. A zero duration means "no limit".
#[derive(Debug, Clone)]
pub struct TransportConfig {
    pub proxy: ProxyConfig,
    /// Go `Dialer.Timeout`.
    pub dial_timeout: Duration,
    pub tls_handshake_timeout: Duration,
    /// From the request being written to the response headers being read.
    pub response_header_timeout: Duration,
    pub idle_conn_timeout: Duration,
    pub max_idle_conns: usize,
    pub max_idle_conns_per_host: usize,
    pub disable_compression: bool,
    pub disable_keep_alives: bool,
}

impl Default for TransportConfig {
    fn default() -> Self {
        TransportConfig {
            proxy: ProxyConfig::from_env(),
            dial_timeout: Duration::from_secs(30),
            tls_handshake_timeout: Duration::from_secs(10),
            response_header_timeout: Duration::ZERO,
            idle_conn_timeout: Duration::from_secs(90),
            max_idle_conns: 100,
            max_idle_conns_per_host: 2,
            disable_compression: false,
            disable_keep_alives: false,
        }
    }
}

/// Go `http.Transport`: a connection-pooling [`RoundTripper`]. Clones share
/// the pool.
#[derive(Clone)]
pub struct Transport {
    inner: Arc<TransportInner>,
}

struct TransportInner {
    config: TransportConfig,
    connector: Arc<dyn Connector>,
    idle: Mutex<HashMap<PoolKey, Vec<IdleConn>>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct PoolKey {
    proxy: String,
    /// Empty for plain HTTP through a proxy, which can share connections.
    target: String,
    tls: bool,
}

struct IdleConn {
    conn: Conn,
    since: Instant,
}

/// The connection's stream, with the active request's deadline applied to
/// every socket operation.
struct TimedStream {
    stream: Box<dyn Stream>,
    deadline: Option<Instant>,
    timeouts_set: bool,
}

impl TimedStream {
    fn arm(&mut self) -> io::Result<()> {
        let left = match self.deadline {
            Some(deadline) => {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                Some(left)
            }
            None if self.timeouts_set => None,
            None => return Ok(()),
        };
        self.timeouts_set = left.is_some();
        let socket = self.stream.socket();
        socket.set_read_timeout(left)?;
        socket.set_write_timeout(left)
    }
}

impl Read for TimedStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.arm()?;
        self.stream.read(buf)
    }
}

impl Write for TimedStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.arm()?;
        self.stream.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.arm()?;
        self.stream.flush()
    }
}

struct Conn {
    reader: BufReader<TimedStream>,
    key: PoolKey,
    reused: bool,
}

impl Conn {
    /// Whether an idle connection was closed, or sent something unasked.
    fn is_stale(&self) -> bool {
        !self.reader.buffer().is_empty() || net::is_readable(self.reader.get_ref().stream.socket())
    }
}

/// Runs an action if a token is cancelled before the guard is dropped.
struct CancelGuard {
    child: Cancel,
    armed: Arc<Mutex<bool>>,
}

impl CancelGuard {
    fn new(cancel: &Cancel, action: impl FnOnce() + Send + 'static) -> CancelGuard {
        let child = cancel.child();
        let armed = Arc::new(Mutex::new(true));
        let guard = CancelGuard {
            child: child.clone(),
            armed: armed.clone(),
        };
        // The thread ends with the guard, which cancels `child`.
        let spawned = thread::Builder::new()
            .name("http-cancel".into())
            .stack_size(64 * 1024)
            .spawn(move || {
                child.wait();
                // Holding the lock keeps a guard being dropped from releasing
                // the connection while the action runs.
                if *lock(&armed) {
                    action();
                }
            });
        drop(spawned);
        guard
    }

    fn shutdown(cancel: &Cancel, stream: &dyn Stream) -> Option<CancelGuard> {
        let socket = stream.interrupt_handle().ok()?;
        Some(CancelGuard::new(cancel, move || {
            net::interrupt(&socket);
        }))
    }
}

impl Drop for CancelGuard {
    fn drop(&mut self) {
        *lock(&self.armed) = false;
        self.child.cancel();
    }
}

/// What can end one exchange early.
#[derive(Clone, Default)]
struct Limits {
    cancel: Option<Cancel>,
    request: Option<Instant>,
    client: Option<Instant>,
}

impl Limits {
    fn deadline(&self) -> Option<Instant> {
        [self.request, self.client].into_iter().flatten().min()
    }

    /// The limit already hit, if any; `client_suffix` is Go's explanation of
    /// a `Client.Timeout`.
    fn exceeded(&self, client_suffix: &str) -> Option<Error> {
        if self.cancel.as_ref().is_some_and(Cancel::is_cancelled) {
            return Some(Error::new(ErrorKind::Cancelled, Cancelled.to_string()));
        }
        // Socket timeouts may fire marginally before the deadline.
        let now = Instant::now() + Duration::from_millis(2);
        let passed = |deadline: Option<Instant>| deadline.is_some_and(|at| at <= now);
        let message = "context deadline exceeded";
        if passed(self.request) {
            return Some(Error::new(ErrorKind::Timeout, message));
        }
        passed(self.client)
            .then(|| Error::new(ErrorKind::Timeout, format!("{message} ({client_suffix})")))
    }

    fn while_awaiting_headers(&self) -> Option<Error> {
        self.exceeded("Client.Timeout exceeded while awaiting headers")
    }

    fn while_reading_body(&self) -> Option<Error> {
        self.exceeded("Client.Timeout or context cancellation while reading body")
    }
}

impl Transport {
    pub fn new(config: TransportConfig) -> Transport {
        Transport::with_connector(config, net::DefaultConnector)
    }

    pub fn with_connector(
        config: TransportConfig,
        connector: impl Connector + 'static,
    ) -> Transport {
        Transport {
            inner: Arc::new(TransportInner {
                config,
                connector: Arc::new(connector),
                idle: Mutex::default(),
            }),
        }
    }

    /// Go `http.DefaultTransport`: one transport for the whole process. The
    /// proxy environment is read once, on first use.
    pub fn shared() -> Arc<Transport> {
        static SHARED: OnceLock<Arc<Transport>> = OnceLock::new();
        SHARED
            .get_or_init(|| Arc::new(Transport::new(TransportConfig::default())))
            .clone()
    }

    /// Go `CloseIdleConnections`.
    pub fn close_idle_connections(&self) {
        lock(&self.inner.idle).clear();
    }

    fn exchange(&self, mut request: Request) -> Result<Response, Error> {
        let inner = &self.inner;
        validate(&request)?;
        let tls = request.url.scheme == "https";
        let limits = Limits {
            cancel: request.cancel.clone(),
            request: request.deadline,
            client: request.client_deadline,
        };
        if let Some(e) = limits.while_awaiting_headers() {
            return Err(e);
        }
        let proxy = inner.config.proxy.proxy_for(&request.url);
        let proxy = proxy.map_err(transport)?.cloned();
        let host = request.url.hostname().to_string();
        let port = match request.url.port() {
            "" if tls => 443,
            "" => 80,
            port => port
                .parse()
                .map_err(|_| transport(format!("dial tcp: address {port}: invalid port")))?,
        };
        let route = Route {
            host,
            port,
            tls,
            proxy,
        };
        let gzip = !inner.config.disable_compression
            && !request.headers.contains("Accept-Encoding")
            && !request.headers.contains("Range")
            && request.method != "HEAD";
        let head = request_head(&request, &route, gzip, inner.config.disable_keep_alives);
        let replayable = matches!(
            request.method.as_str(),
            "GET" | "HEAD" | "OPTIONS" | "TRACE"
        ) || request.headers.contains("Idempotency-Key")
            || request.headers.contains("X-Idempotency-Key");
        loop {
            let mut conn = match inner.take_idle(&route.key()) {
                Some(conn) => conn,
                None => self.connect(&route, &limits)?,
            };
            conn.reader.get_mut().deadline = limits.deadline();
            let guard = limits
                .cancel
                .as_ref()
                .and_then(|cancel| CancelGuard::shutdown(cancel, &*conn.reader.get_ref().stream));
            match inner.round_trip(&mut conn, &head, &mut request.body, &limits) {
                Ok((response, keep_alive)) => {
                    // Winsock shutdown can wake the peer and yield its final
                    // response before cancellation of the pending recv wins.
                    if limits.cancel.as_ref().is_some_and(Cancel::is_cancelled) {
                        return Err(Error::new(ErrorKind::Cancelled, Cancelled.to_string()));
                    }
                    let keep_alive = keep_alive
                        && !inner.config.disable_keep_alives
                        && !request.headers.has_token("Connection", "close");
                    return inner.finish_response(
                        response,
                        Exchange {
                            conn,
                            guard,
                            limits,
                            keep_alive,
                            head: request.method == "HEAD",
                            gzip,
                        },
                    );
                }
                Err(failure) => {
                    if let Some(e) = limits.while_awaiting_headers() {
                        return Err(e);
                    }
                    let rewindable = !matches!(request.body, RequestBody::Stream { .. });
                    let retry = conn.reused
                        && rewindable
                        && (failure.nothing_written || replayable && failure.nothing_read);
                    if !retry {
                        return Err(failure.error);
                    }
                }
            }
        }
    }

    /// Establishes a connection on a helper thread, so that cancellation and
    /// deadlines also interrupt name resolution and handshakes.
    fn connect(&self, route: &Route, limits: &Limits) -> Result<Conn, Error> {
        let (sender, receiver) = channel();
        let (inner, thread_route) = (self.inner.clone(), route.clone());
        let result_sender = sender.clone();
        thread::Builder::new()
            .name("http-dial".into())
            .spawn(move || {
                let _ = result_sender.send(Some(inner.establish(&thread_route)));
            })
            .map_err(|e| transport(format!("dial tcp: {}", crate::errno::error_text(&e))))?;
        let _guard = limits.cancel.as_ref().map(|cancel| {
            CancelGuard::new(cancel, move || {
                let _ = sender.send(None);
            })
        });
        let received = match limits.deadline() {
            Some(deadline) => {
                receiver.recv_timeout(deadline.saturating_duration_since(Instant::now()))
            }
            None => receiver.recv().map_err(RecvTimeoutError::from),
        };
        match received {
            Ok(Some(Ok(stream))) => Ok(Conn {
                reader: BufReader::with_capacity(
                    16 * 1024,
                    TimedStream {
                        stream,
                        deadline: None,
                        timeouts_set: true,
                    },
                ),
                key: route.key(),
                reused: false,
            }),
            Ok(Some(Err(e))) => Err(limits.while_awaiting_headers().unwrap_or(e)),
            Ok(None) | Err(_) => Err(limits
                .while_awaiting_headers()
                .unwrap_or_else(|| transport("dial tcp: connection attempt failed"))),
        }
    }
}

impl RoundTripper for Transport {
    fn round_trip(&self, request: Request) -> Result<Response, Error> {
        self.exchange(request)
    }
}

impl RoundTripper for Arc<Transport> {
    fn round_trip(&self, request: Request) -> Result<Response, Error> {
        self.exchange(request)
    }
}

/// Where a request goes and through what.
#[derive(Clone)]
struct Route {
    host: String,
    port: u16,
    tls: bool,
    proxy: Option<Url>,
}

impl Route {
    fn is_socks(&self) -> bool {
        self.proxy
            .as_ref()
            .is_some_and(|proxy| matches!(proxy.scheme.as_str(), "socks5" | "socks5h"))
    }

    /// Plain HTTP via an HTTP proxy: absolute-form requests, no tunnel.
    fn forwards(&self) -> Option<&Url> {
        self.proxy
            .as_ref()
            .filter(|_| !self.tls && !self.is_socks())
    }

    fn target(&self) -> String {
        net::join_host_port(&self.host, self.port)
    }

    fn key(&self) -> PoolKey {
        PoolKey {
            proxy: self.proxy.as_ref().map_or_else(String::new, Url::to_string),
            target: match self.forwards() {
                Some(_) => String::new(),
                None => self.target(),
            },
            tls: self.tls,
        }
    }
}

fn validate(request: &Request) -> Result<(), Error> {
    // Public request fields may have changed since URL parsing. Check before
    // dialing, since CONNECT serializes the authority before origin TLS.
    let unsafe_field = |value: &str| value.bytes().any(|b| b.is_ascii_control() || b == b' ');
    if request.method.is_empty()
        || !request.method.bytes().all(is_token_byte)
        || unsafe_field(&request.url.host)
        || request.host.as_deref().is_some_and(unsafe_field)
        || unsafe_field(&request.url.request_uri())
    {
        return Err(invalid("net/http: invalid request line or host"));
    }
    for (key, values) in &request.headers {
        if !valid_header_field_name(key) {
            let key = go_quote(key);
            return Err(invalid(format!(
                "net/http: invalid header field name {key}"
            )));
        }
        if !values.iter().all(|value| valid_header_field_value(value)) {
            let key = go_quote(key);
            return Err(invalid(format!(
                "net/http: invalid header field value for {key}"
            )));
        }
    }
    if !matches!(request.url.scheme.as_str(), "http" | "https") {
        let scheme = go_quote(&request.url.scheme);
        return Err(invalid(format!("unsupported protocol scheme {scheme}")));
    }
    if request.url.hostname().is_empty() {
        return Err(invalid("http: no Host in request URL"));
    }
    Ok(())
}

/// Serializes the request line and headers in Go's order.
fn request_head(request: &Request, route: &Route, gzip: bool, close: bool) -> Vec<u8> {
    let host = request.host.as_deref().filter(|host| !host.is_empty());
    let mut host = host.unwrap_or(&request.url.host).to_string();
    // An IPv6 zone identifier is only meaningful locally.
    if let (Some(zone), Some(end)) = (host.find('%'), host.rfind(']'))
        && host.starts_with('[')
        && zone < end
    {
        host.replace_range(zone..end, "");
    }
    let mut target = request.url.request_uri();
    if route.forwards().is_some() && request.url.opaque.is_empty() {
        target = format!("{}://{host}{target}", request.url.scheme);
    }
    let mut out = format!("{} {target} HTTP/1.1\r\nHost: {host}\r\n", request.method).into_bytes();
    let agent = match request.headers.values("User-Agent") {
        [] => DEFAULT_USER_AGENT,
        [agent, ..] => agent,
    };
    if !agent.is_empty() {
        out.extend_from_slice(format!("User-Agent: {agent}\r\n").as_bytes());
    }
    match request.body.length() {
        Some(0) if !matches!(request.method.as_str(), "POST" | "PUT" | "PATCH") => {}
        Some(n) => out.extend_from_slice(format!("Content-Length: {n}\r\n").as_bytes()),
        None => out.extend_from_slice(b"Transfer-Encoding: chunked\r\n"),
    }
    const EXCLUDED: &[&str] = &[
        "Host",
        "User-Agent",
        "Content-Length",
        "Transfer-Encoding",
        "Trailer",
        "Proxy-Authorization",
    ];
    // Only a forwarding HTTP proxy may receive caller-provided proxy credentials.
    // CONNECT authenticates separately, before the origin TLS session.
    let excluded = if route.forwards().is_some_and(|proxy| proxy.user.is_none()) {
        &EXCLUDED[..EXCLUDED.len() - 1]
    } else {
        EXCLUDED
    };
    request.headers.write_subset(&mut out, excluded);
    if gzip {
        out.extend_from_slice(b"Accept-Encoding: gzip\r\n");
    }
    if close && !request.headers.has_token("Connection", "close") {
        out.extend_from_slice(b"Connection: close\r\n");
    }
    if let Some(user) = route.forwards().and_then(|proxy| proxy.user.as_ref()) {
        out.extend_from_slice(format!("Proxy-Authorization: {}\r\n", basic_auth(user)).as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    out
}

struct Failure {
    error: Error,
    /// No request byte reached the socket.
    nothing_written: bool,
    /// The connection ended before any response byte.
    nothing_read: bool,
}

/// State carried from the response head to the body.
struct Exchange {
    conn: Conn,
    guard: Option<CancelGuard>,
    limits: Limits,
    keep_alive: bool,
    /// The request was a HEAD.
    head: bool,
    /// The transport itself asked for gzip.
    gzip: bool,
}

impl TransportInner {
    fn take_idle(&self, key: &PoolKey) -> Option<Conn> {
        loop {
            let IdleConn { mut conn, since } = {
                let mut idle = lock(&self.idle);
                let conns = idle.get_mut(key)?;
                let newest = conns.pop();
                if conns.is_empty() {
                    idle.remove(key);
                }
                newest?
            };
            if !self.expired(since) && !conn.is_stale() {
                conn.reused = true;
                return Some(conn);
            }
        }
    }

    fn expired(&self, since: Instant) -> bool {
        let limit = self.config.idle_conn_timeout;
        !limit.is_zero() && since.elapsed() >= limit
    }

    fn put_idle(&self, conn: Conn) {
        let mut idle = lock(&self.idle);
        idle.retain(|_, conns| {
            conns.retain(|conn| !self.expired(conn.since));
            !conns.is_empty()
        });
        let config = &self.config;
        if config.max_idle_conns > 0
            && idle.values().map(Vec::len).sum::<usize>() >= config.max_idle_conns
            && let Some(key) = idle
                .iter()
                .min_by_key(|(_, conns)| conns.first().map(|conn| conn.since))
                .map(|(key, _)| key.clone())
            && let Some(conns) = idle.get_mut(&key)
        {
            conns.remove(0);
        }
        let conns = idle.entry(conn.key.clone()).or_default();
        if conns.len() < config.max_idle_conns_per_host.max(1) {
            conns.push(IdleConn {
                conn,
                since: Instant::now(),
            });
        }
    }

    /// Connects to the target, through the proxy if any, and starts TLS.
    fn establish(&self, route: &Route) -> Result<Box<dyn Stream>, Error> {
        let dial = |host: &str, port: u16| {
            let stream = self.connector.connect(host, port, self.config.dial_timeout);
            stream.map_err(|e| match e.kind() {
                io::ErrorKind::TimedOut => Error::new(ErrorKind::Timeout, e.to_string()),
                _ => transport(crate::errno::error_text(&e)),
            })
        };
        let Some(proxy) = &route.proxy else {
            let stream = dial(&route.host, route.port)?;
            return match route.tls {
                true => self.start_tls(stream, &route.host),
                false => Ok(stream),
            };
        };
        let wrap = |e: Error| Error {
            message: format!("proxyconnect tcp: {}", e.message),
            ..e
        };
        let default_port = match proxy.scheme.as_str() {
            "http" => 80,
            "https" => 443,
            "socks5" | "socks5h" => 1080,
            scheme => {
                let scheme = go_quote(scheme);
                return Err(transport(format!(
                    "proxyconnect tcp: unsupported proxy scheme {scheme}"
                )));
            }
        };
        let port = match proxy.port() {
            "" => default_port,
            port => port
                .parse()
                .map_err(|_| wrap(transport(format!("address {port}: invalid port"))))?,
        };
        let mut stream = dial(proxy.hostname(), port).map_err(wrap)?;
        if proxy.scheme == "https" {
            let tls = self.start_tls(stream, proxy.hostname());
            stream = tls.map_err(wrap)?;
        }
        if route.forwards().is_some() {
            return Ok(stream);
        }
        let (tunnel, timed_out) = net::with_watchdog(stream, PROXY_CONNECT_TIMEOUT, |stream| {
            if route.is_socks() {
                net::socks5_connect(stream, &route.host, route.port, proxy.user.as_ref())
            } else {
                http_connect(stream, &route.target(), proxy.user.as_ref())
            }
        });
        if timed_out {
            return Err(Error::new(ErrorKind::Timeout, "context deadline exceeded"));
        }
        let stream = tunnel.map_err(|e| transport(net::go_message(&e)))?;
        match route.tls {
            true => self.start_tls(stream, &route.host),
            false => Ok(stream),
        }
    }

    fn start_tls(&self, stream: Box<dyn Stream>, name: &str) -> Result<Box<dyn Stream>, Error> {
        let limit = self.config.tls_handshake_timeout;
        let (result, timed_out) = net::with_watchdog(stream, limit, |stream| {
            self.connector.start_tls(stream, name)
        });
        if timed_out {
            let message = "net/http: TLS handshake timeout";
            return Err(Error::new(ErrorKind::Timeout, message));
        }
        result.map_err(|e| transport(net::go_message(&e)))
    }

    /// Sends the request and reads the final response head. The flag says
    /// whether the connection stays usable.
    fn round_trip(
        &self,
        conn: &mut Conn,
        head: &[u8],
        body: &mut RequestBody,
        limits: &Limits,
    ) -> Result<(ResponseHead, bool), Failure> {
        let mut written = 0;
        let sent = send_request(conn.reader.get_mut(), head, body, &mut written);
        // The server may have answered and closed without reading the whole
        // request, so look for a response even after a failed write.
        let (wait, write_error) = match &sent {
            Ok(()) => (self.config.response_header_timeout, None),
            Err(e) => (Duration::from_millis(200), Some(e)),
        };
        let nothing_written = written == 0;
        let fail = |error, nothing_read| Failure {
            error,
            nothing_written,
            nothing_read,
        };
        if let Some(e) = write_error
            && (nothing_written || e.kind() == io::ErrorKind::TimedOut)
        {
            return Err(fail(transport(io_message("write", e)), true));
        }
        let header_deadline = (!wait.is_zero()).then(|| Instant::now() + wait);
        let stream = conn.reader.get_mut();
        stream.deadline = [limits.deadline(), header_deadline]
            .into_iter()
            .flatten()
            .min();
        let nothing_read = matches!(conn.reader.fill_buf(), Ok([]) | Err(_));
        let result = read_response_head(&mut conn.reader);
        conn.reader.get_mut().deadline = limits.deadline();
        let response = result.map_err(|e| {
            let error = match (write_error, e) {
                (Some(e), _) => transport(io_message("write", e)),
                (None, HeadError::Io(e)) if is_timeout(&e) => Error::new(
                    ErrorKind::Timeout,
                    "net/http: timeout awaiting response headers",
                ),
                (None, HeadError::Io(e)) if nothing_read && is_eof(&e) => transport("EOF"),
                (None, HeadError::Io(e)) => transport(io_message("read", &e)),
                (None, HeadError::TooLarge) => transport(format!(
                    "net/http: server response headers exceeded {MAX_RESPONSE_HEADER} bytes; aborted"
                )),
                (None, HeadError::Malformed(text)) => transport(text),
            };
            fail(error, nothing_read)
        })?;
        let close = response.headers.has_token("Connection", "close");
        let persistent = response.http11 || response.headers.has_token("Connection", "keep-alive");
        Ok((response, write_error.is_none() && persistent && !close))
    }

    /// Builds the response and its body reader (Go `readTransfer`).
    fn finish_response(
        self: &Arc<Self>,
        response: ResponseHead,
        exchange: Exchange,
    ) -> Result<Response, Error> {
        let ResponseHead {
            status,
            status_line,
            mut headers,
            ..
        } = response;
        let chunked = match headers.values("Transfer-Encoding") {
            [] => false,
            [encoding] if encoding.eq_ignore_ascii_case("chunked") => true,
            [encoding] => {
                let encoding = go_quote(encoding);
                return Err(transport(format!(
                    "net/http: HTTP/1.x transport connection broken: \
                     unsupported transfer encoding: {encoding}"
                )));
            }
            _ => return Err(transport("too many transfer encodings")),
        };
        let chunked = chunked && response.http11;
        headers.del("Transfer-Encoding");
        if chunked {
            headers.del("Content-Length");
        }
        let declared = content_length(&headers).map_err(|e| {
            transport(format!(
                "net/http: HTTP/1.x transport connection broken: {e}"
            ))
        })?;
        let mut keep_alive = exchange.keep_alive;
        let framer = if exchange.head || !body_allowed_for_status(status) {
            keep_alive &= status != status::SWITCHING_PROTOCOLS;
            Framer::length(0)
        } else if chunked {
            Framer::chunked()
        } else if let Some(n) = declared {
            Framer::length(n)
        } else {
            keep_alive = false;
            Framer::until_close()
        };
        let mut content_length = match declared {
            Some(n) => n as i64,
            None if framer.is_done() && !exchange.head => 0,
            None => -1,
        };
        let has_body = !framer.is_done();
        let mut body = ConnBody {
            conn: Some(exchange.conn),
            framer,
            pool: self.clone(),
            guard: exchange.guard,
            limits: exchange.limits,
            keep_alive,
            failed: None,
        };
        body.release_if_done();
        let encoding = headers.get_str("Content-Encoding");
        let uncompressed = exchange.gzip && has_body && encoding.eq_ignore_ascii_case("gzip");
        let body = if uncompressed {
            headers.del("Content-Encoding");
            headers.del("Content-Length");
            content_length = -1;
            Body::from_reader(GzipReader::new(body))
        } else {
            Body::from_buffered(body)
        };
        Ok(Response {
            status,
            status_line,
            headers,
            content_length,
            uncompressed,
            body,
        })
    }
}

fn is_timeout(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    )
}

fn is_eof(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::UnexpectedEof
}

fn io_message(op: &str, e: &io::Error) -> String {
    match e.raw_os_error() {
        Some(_) => format!("{op} tcp: {op}: {}", net::go_message(e)),
        None => net::go_message(e),
    }
}

fn send_request(
    stream: &mut TimedStream,
    head: &[u8],
    body: &mut RequestBody,
    written: &mut usize,
) -> io::Result<()> {
    let mut send = |mut data: &[u8]| {
        while !data.is_empty() {
            match stream.write(data) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => {
                    *written += n;
                    data = &data[n..];
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) if is_timeout(&e) => return Err(io::ErrorKind::TimedOut.into()),
                Err(e) => return Err(e),
            }
        }
        Ok(())
    };
    match body {
        RequestBody::Empty => send(head)?,
        RequestBody::Bytes(bytes) => {
            // One segment for small requests, no copy for large ones.
            if bytes.len() <= 16 * 1024 {
                send(&[head, bytes].concat())?;
            } else {
                send(head)?;
                send(bytes)?;
            }
        }
        RequestBody::Stream { reader, length } => {
            send(head)?;
            let mut buffer = vec![0; 16 * 1024];
            let mut left = *length;
            loop {
                let n = match reader.read(&mut buffer) {
                    Ok(0) => break,
                    Ok(n) => n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                };
                if let Some(left) = &mut left {
                    *left = left.checked_sub(n as u64).ok_or_else(|| {
                        io::Error::other("http: ContentLength does not match Body length")
                    })?;
                    send(&buffer[..n])?;
                } else {
                    let mut chunk = Vec::with_capacity(n + 16);
                    write_chunk(&mut chunk, &buffer[..n]);
                    send(&chunk)?;
                }
            }
            match left {
                None => send(b"0\r\n\r\n")?,
                Some(0) => {}
                Some(_) => {
                    return Err(io::Error::other(
                        "http: ContentLength does not match Body length",
                    ));
                }
            }
        }
    }
    stream.flush()
}

struct ResponseHead {
    status: u16,
    status_line: String,
    http11: bool,
    headers: Headers,
}

/// Reads response heads up to the first final one (1xx are skipped).
fn read_response_head(reader: &mut dyn BufRead) -> Result<ResponseHead, HeadError> {
    let mut budget = MAX_RESPONSE_HEADER;
    loop {
        let line = read_line(reader, &mut budget)?.ok_or_else(unexpected_eof)?;
        let line = String::from_utf8_lossy(&line).into_owned();
        let bad = |what: &str, value: &str| {
            HeadError::Malformed(format!("malformed HTTP {what} {}", go_quote(value)))
        };
        let (proto, text) = line.split_once(' ').ok_or_else(|| bad("response", &line))?;
        let text = text.trim_start_matches(' ');
        let code = text.split(' ').next().unwrap_or_default();
        let digits = code.len() == 3 && code.bytes().all(|b| b.is_ascii_digit());
        let status = match code.parse::<u16>() {
            Ok(status) if digits => status,
            _ => return Err(bad("status code", code)),
        };
        let http11 = match proto {
            "HTTP/1.1" => true,
            "HTTP/1.0" => false,
            _ => return Err(bad("version", proto)),
        };
        let headers = read_headers(reader, &mut budget)?;
        if !(100..200).contains(&status) || status == status::SWITCHING_PROTOCOLS {
            return Ok(ResponseHead {
                status,
                status_line: text.to_string(),
                http11,
                headers,
            });
        }
    }
}

/// Opens a CONNECT tunnel through an HTTP proxy.
fn http_connect(
    mut stream: Box<dyn Stream>,
    target: &str,
    user: Option<&Userinfo>,
) -> io::Result<Box<dyn Stream>> {
    let mut head = format!(
        "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nUser-Agent: {DEFAULT_USER_AGENT}\r\n"
    );
    if let Some(user) = user {
        head.push_str(&format!("Proxy-Authorization: {}\r\n", basic_auth(user)));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes())?;
    stream.flush()?;
    let mut reader = BufReader::new(stream);
    let response = read_response_head(&mut reader).map_err(|e| match e {
        HeadError::Io(e) => e,
        HeadError::TooLarge => io::Error::other("proxy response headers too large"),
        HeadError::Malformed(text) => io::Error::other(text),
    })?;
    if response.status != status::OK {
        let reason = response.status_line.split_once(' ').map(|(_, text)| text);
        return Err(io::Error::other(
            reason.unwrap_or("unknown status code").to_string(),
        ));
    }
    // The server side of TLS does not speak first, so nothing may be buffered.
    if !reader.buffer().is_empty() {
        return Err(io::Error::other("proxy sent data before the tunnel opened"));
    }
    Ok(reader.into_inner())
}

/// A response body on its connection.
struct ConnBody {
    /// Taken once the body is fully read.
    conn: Option<Conn>,
    framer: Framer,
    pool: Arc<TransportInner>,
    guard: Option<CancelGuard>,
    limits: Limits,
    keep_alive: bool,
    /// A limit that ended the body; repeated by later reads.
    failed: Option<Error>,
}

impl ConnBody {
    /// Returns the connection to the pool once the body has ended.
    fn release_if_done(&mut self) {
        if !self.framer.is_done() {
            return;
        }
        self.guard = None;
        let cancelled = self
            .limits
            .cancel
            .as_ref()
            .is_some_and(Cancel::is_cancelled);
        if let Some(mut conn) = self.conn.take()
            && self.keep_alive
            && !cancelled
        {
            conn.reader.get_mut().deadline = None;
            self.pool.put_idle(conn);
        }
    }

    fn fill(&mut self) -> io::Result<usize> {
        if let Some(e) = &self.failed {
            return Err(body_error(e.clone()));
        }
        let Some(conn) = &mut self.conn else {
            return Ok(0);
        };
        self.failed = self.limits.while_reading_body();
        let result = match self.failed {
            Some(_) => Ok(0),
            None => self.framer.fill(&mut conn.reader),
        };
        // A connection cut by a limit reads as closed, which must not pass
        // for the end of a close-delimited body.
        if !matches!(result, Ok(1..)) && self.failed.is_none() {
            self.failed = self.limits.while_reading_body();
        }
        if let Some(e) = self.failed.clone() {
            self.conn = None;
            return Err(body_error(e));
        }
        self.release_if_done();
        result.map_err(|e| io::Error::new(e.kind(), io_message("read", &e)))
    }
}

/// Body errors carry the [`Error`] so callers can tell a timeout or
/// cancellation apart through [`body_error_kind`].
fn body_error(e: Error) -> io::Error {
    match e.kind {
        ErrorKind::Timeout => io::Error::new(io::ErrorKind::TimedOut, e),
        _ => io::Error::other(e),
    }
}

/// The [`ErrorKind`] of an error returned by reading a response body.
pub fn body_error_kind(e: &io::Error) -> ErrorKind {
    match e.get_ref().and_then(|inner| inner.downcast_ref::<Error>()) {
        Some(error) => error.kind,
        None if is_timeout(e) => ErrorKind::Timeout,
        None => ErrorKind::Transport,
    }
}

impl BufRead for ConnBody {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        let n = self.fill()?;
        Ok(match &self.conn {
            Some(conn) => &conn.reader.buffer()[..n],
            None => &[],
        })
    }

    fn consume(&mut self, n: usize) {
        if let Some(conn) = &mut self.conn
            && n > 0
        {
            conn.reader.consume(n);
            self.framer.consume(n);
            self.release_if_done();
        }
    }
}

impl Read for ConnBody {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let available = self.fill_buf()?;
        let n = available.len().min(buf.len());
        buf[..n].copy_from_slice(&available[..n]);
        self.consume(n);
        Ok(n)
    }
}

#[cfg(test)]
mod security_tests {
    use super::*;

    #[test]
    fn reject_request_injection_before_connect() {
        for field in 0..4 {
            let mut r = Request::new("GET", "https://example.com").unwrap();
            let injected = "a\r\nInjected: yes".to_string();
            match field {
                0 => r.url.host = injected,
                1 => r.host = Some(injected),
                2 => r.url.raw_query = injected,
                _ => r.method = injected,
            }
            assert!(validate(&r).is_err());
        }
    }

    #[test]
    fn fuzz_response_heads_and_framing() {
        let seed = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\nX: ok\r\n\r\n";
        crate::tls::exercise_decoder(seed, 2048, |mut input| {
            if let Ok(head) = read_response_head(&mut input) {
                let _ = content_length(&head.headers);
                let mut framer = Framer::chunked();
                while let Ok(1..) = framer.read(&mut input, &mut [0; 32]) {}
            }
        });
    }
}
