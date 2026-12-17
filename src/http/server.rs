//! HTTP/1.x server with the observable behaviour of Go's `net/http.Server`:
//! one thread per connection, keep-alive, automatic response framing and
//! headers, client-disconnect cancellation and graceful shutdown.

#[cfg(any(target_os = "macos", target_os = "linux"))]
mod watch;
use std::collections::HashMap;
use std::fmt;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use super::headers::{Headers, is_token_byte};
use super::mime::detect_content_type;
use super::status::{self, body_allowed_for_status, status_line_text, status_text};
use super::url::Url;
use super::wire::{Framer, HeadError, content_length, read_headers, read_line, write_chunk};
use crate::util::{Cancel, format_http_date};

/// Go `bufferBeforeChunkingSize`: a response that fits is sent with a
/// Content-Length, a longer (or flushed) one is chunked.
const BUFFER_BEFORE_CHUNKING: usize = 2048;
/// Go `maxPostHandlerReadBytes`: how much unread request body is discarded to
/// keep a connection reusable.
const MAX_POST_HANDLER_READ: usize = 256 << 10;
/// Go's slack over `MaxHeaderBytes`.
const HEADER_SLOP: usize = 4096;
/// Go `rstAvoidanceDelay`: time given to a client to read the final response
/// before unread request data makes the kernel reset the connection.
const LINGER: Duration = Duration::from_millis(500);
const OUTPUT_BUFFER: usize = 4096;
const WATCHER_STACK: usize = 64 * 1024;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn other(message: &'static str) -> io::Error {
    io::Error::other(message)
}

/// Serves one request (Go `http.Handler`). Implemented by every
/// `Fn(&mut ServerRequest, &mut ResponseWriter) + Send + Sync`.
pub trait Handler: Send + Sync {
    fn serve(&self, request: &mut ServerRequest, writer: &mut ResponseWriter);
}

impl<F> Handler for F
where
    F: Fn(&mut ServerRequest, &mut ResponseWriter) + Send + Sync,
{
    fn serve(&self, request: &mut ServerRequest, writer: &mut ResponseWriter) {
        self(request, writer)
    }
}

/// Server limits and timeouts. A zero duration means "no limit", as in Go.
#[derive(Debug, Clone)]
pub struct ServerConfig {
    /// Time allowed to read a request head. Zero falls back to `read_timeout`.
    pub read_header_timeout: Duration,
    /// Time allowed to read a whole request, body included.
    pub read_timeout: Duration,
    /// Keep-alive wait for the next request. Zero falls back to `read_timeout`.
    pub idle_timeout: Duration,
    /// Request line plus headers (Go's 4096 bytes of slack are added).
    pub max_header_bytes: usize,
    /// Connections served at once; further ones wait in the listen backlog.
    pub max_connections: usize,
    /// Go `BaseContext`: every request's token is a child of this one.
    pub base: Cancel,
}

impl Default for ServerConfig {
    fn default() -> Self {
        ServerConfig {
            read_header_timeout: Duration::ZERO,
            read_timeout: Duration::ZERO,
            idle_timeout: Duration::ZERO,
            max_header_bytes: 1 << 20,
            max_connections: 1024,
            base: Cancel::new(),
        }
    }
}

/// Error from [`Server::shutdown`] when connections outlive the deadline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShutdownTimeout;

impl fmt::Display for ShutdownTimeout {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("context deadline exceeded")
    }
}

impl std::error::Error for ShutdownTimeout {}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ConnState {
    New,
    Active,
    Idle,
}

struct ConnEntry {
    stream: Arc<TcpStream>,
    state: ConnState,
    since: Instant,
}

#[derive(Default)]
struct Registry {
    next_id: u64,
    closing: bool,
    conns: HashMap<u64, ConnEntry>,
    listeners: Vec<(u64, SocketAddr)>,
}

struct Inner {
    handler: Box<dyn Handler>,
    config: ServerConfig,
    registry: Mutex<Registry>,
    changed: Condvar,
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    monitor: std::sync::OnceLock<Option<Arc<watch::Monitor>>>,
}

/// An HTTP server; clones share the same state, so one thread can `serve`
/// while another calls `shutdown`.
#[derive(Clone)]
pub struct Server {
    inner: Arc<Inner>,
}

impl Server {
    pub fn new(handler: impl Handler + 'static, config: ServerConfig) -> Server {
        Server {
            inner: Arc::new(Inner {
                handler: Box::new(handler),
                config,
                registry: Mutex::default(),
                changed: Condvar::new(),
                #[cfg(any(target_os = "macos", target_os = "linux"))]
                monitor: Default::default(),
            }),
        }
    }

    pub fn config(&self) -> &ServerConfig {
        &self.inner.config
    }

    /// Accepts connections until [`shutdown`](Self::shutdown) or
    /// [`close`](Self::close), then returns `Ok(())` (Go's
    /// `ErrServerClosed`); `Err` is a listener failure. The listener is closed
    /// on return. May be called concurrently for several listeners.
    pub fn serve(&self, listener: TcpListener) -> io::Result<()> {
        let address = listener.local_addr()?;
        let id = {
            let mut registry = lock(&self.inner.registry);
            if registry.closing {
                return Ok(());
            }
            registry.next_id += 1;
            let id = registry.next_id;
            registry.listeners.push((id, address));
            id
        };
        let result = self.accept_loop(&listener);
        drop(listener);
        lock(&self.inner.registry)
            .listeners
            .retain(|(other, _)| *other != id);
        self.inner.changed.notify_all();
        result
    }

    fn accept_loop(&self, listener: &TcpListener) -> io::Result<()> {
        // Drain the kernel's listen queue independently of thread startup.
        // Every queued socket already counts against max_connections.
        let (tx, rx) = channel::<(ConnGuard, SocketAddr)>();
        let dispatcher = thread::Builder::new()
            .name("http-dispatch".into())
            .spawn(move || {
                for (guard, peer) in rx {
                    // A failed spawn drops the guard and unregisters the socket.
                    let _ = thread::Builder::new()
                        .name("http-conn".into())
                        .spawn(move || {
                            serve_connection(&guard.inner, guard.id, &guard.stream, peer);
                        });
                }
            })?;
        let result = self.accept_connections(listener, tx);
        dispatcher.join().expect("HTTP dispatcher panicked");
        result
    }

    fn accept_connections(
        &self,
        listener: &TcpListener,
        tx: std::sync::mpsc::Sender<(ConnGuard, SocketAddr)>,
    ) -> io::Result<()> {
        let mut backoff = Duration::ZERO;
        loop {
            {
                let mut registry = lock(&self.inner.registry);
                while !registry.closing && registry.conns.len() >= self.inner.config.max_connections
                {
                    registry = wait(&self.inner.changed, registry, Duration::from_secs(60));
                }
                if registry.closing {
                    return Ok(());
                }
            }
            let accepted = listener.accept();
            if lock(&self.inner.registry).closing {
                return Ok(());
            }
            let (stream, peer) = match accepted {
                Ok(accepted) => accepted,
                Err(e) if is_transient_accept_error(&e) => {
                    backoff = (backoff * 2).clamp(Duration::from_millis(5), Duration::from_secs(1));
                    thread::sleep(backoff);
                    continue;
                }
                Err(e) => return Err(e),
            };
            backoff = Duration::ZERO;
            let _ = stream.set_nodelay(true);
            let stream = Arc::new(stream);
            let id = {
                let mut registry = lock(&self.inner.registry);
                // Close may have raced with accept before registration.
                if registry.closing {
                    return Ok(());
                }
                registry.next_id += 1;
                let id = registry.next_id;
                let entry = ConnEntry {
                    stream: stream.clone(),
                    state: ConnState::New,
                    since: Instant::now(),
                };
                registry.conns.insert(id, entry);
                id
            };
            let guard = ConnGuard {
                inner: self.inner.clone(),
                id,
                stream,
            };
            if tx.send((guard, peer)).is_err() {
                return Err(io::Error::other("HTTP dispatcher stopped"));
            }
        }
    }

    /// Go `Server.Shutdown`: stops accepting, closes idle connections and
    /// waits up to `timeout` for active requests to finish. On timeout the
    /// remaining connections are left running; call [`close`](Self::close) to
    /// cut them.
    pub fn shutdown(&self, timeout: Duration) -> Result<(), ShutdownTimeout> {
        let deadline = Instant::now() + timeout;
        self.begin_close();
        let mut poll = Duration::from_millis(1);
        loop {
            self.wake_listeners();
            let registry = lock(&self.inner.registry);
            for entry in registry.conns.values() {
                // Go gives a fresh connection 5s to send its first request.
                let stale =
                    entry.state == ConnState::New && entry.since.elapsed() > Duration::from_secs(5);
                if entry.state == ConnState::Idle || stale {
                    super::net::interrupt(&entry.stream);
                }
            }
            if registry.conns.is_empty() && registry.listeners.is_empty() {
                return Ok(());
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(ShutdownTimeout);
            }
            drop(wait(&self.inner.changed, registry, poll.min(left)));
            poll = (poll * 2).min(Duration::from_millis(500));
        }
    }

    /// Go `Server.Close`: stops accepting and cuts every connection now.
    pub fn close(&self) {
        self.begin_close();
        self.wake_listeners();
        for entry in lock(&self.inner.registry).conns.values() {
            super::net::interrupt(&entry.stream);
        }
    }

    fn begin_close(&self) {
        lock(&self.inner.registry).closing = true;
        self.inner.changed.notify_all();
    }

    /// std cannot interrupt `accept`, so connect to each listener instead.
    fn wake_listeners(&self) {
        let addresses: Vec<SocketAddr> = lock(&self.inner.registry)
            .listeners
            .iter()
            .map(|(_, address)| *address)
            .collect();
        for mut address in addresses {
            if address.ip().is_unspecified() {
                address.set_ip(match address.ip() {
                    IpAddr::V4(_) => Ipv4Addr::LOCALHOST.into(),
                    IpAddr::V6(_) => Ipv6Addr::LOCALHOST.into(),
                });
            }
            let _ = TcpStream::connect_timeout(&address, Duration::from_millis(200));
        }
    }
}

fn wait<'a, T>(
    condvar: &Condvar,
    guard: MutexGuard<'a, T>,
    timeout: Duration,
) -> MutexGuard<'a, T> {
    condvar
        .wait_timeout(guard, timeout)
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .0
}

fn is_transient_accept_error(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::Interrupted
    ) || matches!(e.raw_os_error(), Some(23 | 24 | 10024)) // ENFILE, EMFILE, WSAEMFILE
}

/// Closes and unregisters the connection however its thread ends.
struct ConnGuard {
    inner: Arc<Inner>,
    id: u64,
    stream: Arc<TcpStream>,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        super::net::interrupt(&self.stream);
        lock(&self.inner.registry).conns.remove(&self.id);
        self.inner.changed.notify_all();
    }
}

impl Inner {
    /// Records the state; returns whether the server is shutting down.
    fn set_state(&self, id: u64, state: ConnState) -> bool {
        let mut registry = lock(&self.registry);
        if let Some(entry) = registry.conns.get_mut(&id) {
            entry.state = state;
            entry.since = Instant::now();
        }
        registry.closing
    }

    fn is_closing(&self) -> bool {
        lock(&self.registry).closing
    }
}

/// The token to cancel when the client goes away, and whether it has.
#[derive(Default)]
struct Presence {
    cancel: Cancel,
    gone: bool,
}

struct Watch {
    stream: Arc<TcpStream>,
    presence: Arc<Mutex<Presence>>,
    sender: std::sync::mpsc::Sender<io::Result<Option<u8>>>,
}

impl Watch {
    fn finish(self, byte: u8, result: io::Result<usize>) {
        if !matches!(result, Ok(1..)) {
            let mut presence = lock(&self.presence);
            presence.gone = true;
            presence.cancel.cancel();
        }
        let _ = self.sender.send(result.map(|n| (n > 0).then_some(byte)));
    }

    fn spawn(self) {
        let _ = thread::Builder::new()
            .name("http-watch".into())
            .stack_size(WATCHER_STACK)
            .spawn(move || {
                let mut byte = [0];
                let result = loop {
                    match (&*self.stream).read(&mut byte) {
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                        result => break result,
                    }
                };
                self.finish(byte[0], result)
            });
    }
}

/// While a handler runs a background read watches for disconnect and
/// hands any pipelined byte back through the receiver.
struct ConnReader {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    monitor: Option<Arc<watch::Monitor>>,
    stream: Arc<TcpStream>,
    /// Shared with the watcher, which may outlive one pipelined request.
    presence: Arc<Mutex<Presence>>,
    watcher: Option<Receiver<io::Result<Option<u8>>>>,
    deadline: Option<Instant>,
    timeout_set: bool,
}

impl ConnReader {
    fn watch(&mut self, cancel: &Cancel) {
        {
            let mut presence = lock(&self.presence);
            presence.cancel = cancel.clone();
            if presence.gone {
                cancel.cancel();
            }
        }
        if self.watcher.is_some() {
            return;
        }
        if self.timeout_set {
            let _ = self.stream.set_read_timeout(None);
            self.timeout_set = false;
        }
        let (sender, receiver) = channel();
        self.watcher = Some(receiver);
        let watch = Watch {
            stream: self.stream.clone(),
            presence: self.presence.clone(),
            sender,
        };
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        if let Some(monitor) = &self.monitor {
            monitor.add(watch);
            return;
        }
        watch.spawn();
    }
}

impl Read for ConnReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let timed_out = || io::Error::new(io::ErrorKind::TimedOut, "i/o timeout");
        let left = match self.deadline {
            Some(deadline) => match deadline.saturating_duration_since(Instant::now()) {
                left if left.is_zero() => return Err(timed_out()),
                left => Some(left),
            },
            None => None,
        };
        if let Some(watcher) = &self.watcher {
            let received = match left {
                Some(left) => watcher.recv_timeout(left),
                None => watcher.recv().map_err(RecvTimeoutError::from),
            };
            if matches!(received, Err(RecvTimeoutError::Timeout)) {
                return Err(timed_out());
            }
            self.watcher = None;
            return match received {
                Ok(Ok(Some(byte))) => {
                    buf[0] = byte;
                    Ok(1)
                }
                Ok(Ok(None)) | Err(_) => Ok(0),
                Ok(Err(e)) => Err(e),
            };
        }
        if left.is_some() || self.timeout_set {
            self.stream.set_read_timeout(left)?;
            self.timeout_set = left.is_some();
        }
        (&*self.stream).read(buf).map_err(|e| match e.kind() {
            io::ErrorKind::WouldBlock => timed_out(),
            _ => e,
        })
    }
}

/// Connection input shared by the request body and the response writer (which
/// discards what the handler left unread).
struct ConnInput {
    reader: BufReader<ConnReader>,
    framer: Framer,
    /// Distinguishes requests, so a body kept past its handler reads nothing.
    sequence: u64,
    cancel: Cancel,
    /// The client awaits "100 Continue" before sending the body.
    expects_continue: bool,
    sent_continue: bool,
}

impl ConnInput {
    fn read_body(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.expects_continue && !self.sent_continue && !self.framer.is_done() {
            self.sent_continue = true;
            let stream = &self.reader.get_ref().stream;
            (&**stream).write_all(b"HTTP/1.1 100 Continue\r\n\r\n")?;
        }
        let result = self.framer.read(&mut self.reader, out);
        match &result {
            Ok(_) if self.framer.is_done() => self.watch(),
            Err(e) if e.kind() != io::ErrorKind::InvalidData => self.cancel.cancel(),
            _ => {}
        }
        result
    }

    fn watch(&mut self) {
        let cancel = self.cancel.clone();
        self.reader.get_mut().watch(&cancel);
    }

    /// Go's pre-response body discard: whether the connection stays usable.
    fn discard_body(&mut self) -> bool {
        if self.framer.is_done() {
            return true;
        }
        let too_big = |n: u64| n >= MAX_POST_HANDLER_READ as u64;
        if self.expects_continue || self.framer.remaining().is_some_and(too_big) {
            return false;
        }
        let mut scratch = [0; 8192];
        let mut total = 0;
        while total <= MAX_POST_HANDLER_READ {
            match self.read_body(&mut scratch) {
                Ok(0) => return true,
                Ok(n) => total += n,
                Err(_) => return false,
            }
        }
        false
    }
}

/// A request body read from the connection.
struct ConnBody {
    input: Arc<Mutex<ConnInput>>,
    sequence: u64,
}

impl Read for ConnBody {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let mut input = lock(&self.input);
        if input.sequence != self.sequence {
            return Err(other("http: invalid Read on closed Body"));
        }
        input.read_body(out)
    }
}

/// Error from a body limited by [`ServerRequest::limit_body`] (Go
/// `*http.MaxBytesError`). Recover it with [`MaxBytesError::from_io`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MaxBytesError {
    pub limit: u64,
}

impl MaxBytesError {
    pub fn from_io(e: &io::Error) -> Option<&MaxBytesError> {
        e.get_ref()?.downcast_ref()
    }
}

impl fmt::Display for MaxBytesError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("http: request body too large")
    }
}

impl std::error::Error for MaxBytesError {}

/// Go `http.MaxBytesReader`.
struct MaxBytesReader {
    inner: Box<dyn Read + Send>,
    limit: u64,
    left: u64,
    exceeded: bool,
    close_after: Arc<AtomicBool>,
}

impl Read for MaxBytesReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let error = MaxBytesError { limit: self.limit };
        if self.exceeded {
            return Err(io::Error::other(error));
        }
        if out.is_empty() {
            return Ok(0);
        }
        if self.left > 0 {
            let max = usize::try_from(self.left).map_or(out.len(), |left| left.min(out.len()));
            let n = self.inner.read(&mut out[..max])?;
            self.left -= n as u64;
            return Ok(n);
        }
        if self.inner.read(&mut [0])? == 0 {
            return Ok(0);
        }
        self.exceeded = true;
        self.close_after.store(true, Ordering::SeqCst);
        Err(io::Error::other(error))
    }
}

/// An incoming request (Go's server-side `*http.Request`).
pub struct ServerRequest {
    pub method: String,
    /// The parsed request target.
    pub url: Url,
    /// The request target exactly as sent.
    pub request_uri: String,
    pub proto_major: u8,
    pub proto_minor: u8,
    /// Request headers. As in Go, Host is moved to `host` and
    /// Transfer-Encoding is removed.
    pub headers: Headers,
    pub host: String,
    /// Declared body length; -1 when unknown (chunked), as in Go.
    pub content_length: i64,
    /// "ip:port" of the client.
    pub remote_addr: String,
    body: Box<dyn Read + Send>,
    cancel: Cancel,
    close_after: Arc<AtomicBool>,
}

impl ServerRequest {
    /// Go `httptest.NewRequest`: a request for calling a handler directly.
    /// `target` is a path or an absolute URL.
    ///
    /// # Panics
    /// If `target` does not parse.
    pub fn new_test(method: &str, target: &str, body: impl Into<Vec<u8>>) -> ServerRequest {
        let body = body.into();
        let url = match Url::parse_request_uri(target) {
            Ok(url) => url,
            Err(e) => panic!("invalid test request target: {e}"),
        };
        let host = match url.host.as_str() {
            "" => "example.com".to_string(),
            host => host.to_string(),
        };
        ServerRequest {
            method: method.to_string(),
            url,
            request_uri: target.to_string(),
            proto_major: 1,
            proto_minor: 1,
            headers: Headers::new(),
            host,
            content_length: body.len() as i64,
            remote_addr: "192.0.2.1:1234".to_string(),
            body: Box::new(io::Cursor::new(body)),
            cancel: Cancel::new(),
            close_after: Arc::default(),
        }
    }

    /// The request body; reading past the end returns `Ok(0)`.
    pub fn body(&mut self) -> &mut (dyn Read + Send) {
        &mut *self.body
    }

    pub fn set_body(&mut self, body: impl Read + Send + 'static) {
        self.body = Box::new(body);
    }

    /// Takes the body, leaving an empty one.
    pub fn take_body(&mut self) -> Box<dyn Read + Send> {
        std::mem::replace(&mut self.body, Box::new(io::empty()))
    }

    /// Go `request.Body = http.MaxBytesReader(w, request.Body, limit)`:
    /// reading past `limit` fails with a [`MaxBytesError`] and closes the
    /// connection after the response.
    pub fn limit_body(&mut self, limit: u64) {
        let inner = self.take_body();
        self.body = Box::new(MaxBytesReader {
            inner,
            limit,
            left: limit,
            exceeded: false,
            close_after: self.close_after.clone(),
        });
    }

    /// Go `request.Context()`: cancelled when the client disconnects, the
    /// server's base token is cancelled, or the handler returns.
    pub fn cancel(&self) -> &Cancel {
        &self.cancel
    }

    /// Go `request.WithContext`.
    pub fn set_cancel(&mut self, cancel: Cancel) {
        self.cancel = cancel;
    }

    /// Go `request.ProtoAtLeast`.
    pub fn proto_at_least(&self, major: u8, minor: u8) -> bool {
        (self.proto_major, self.proto_minor) >= (major, minor)
    }
}

/// Go `http.CrossOriginProtection.Check` with no trusted origins: rejects
/// state-changing requests a browser marks as coming from another origin.
pub fn check_cross_origin(request: &ServerRequest) -> Result<(), &'static str> {
    if matches!(request.method.as_str(), "GET" | "HEAD" | "OPTIONS") {
        return Ok(());
    }
    match request.headers.get_str("Sec-Fetch-Site") {
        "" => {}
        "same-origin" | "none" => return Ok(()),
        _ => return Err("cross-origin request detected from Sec-Fetch-Site header"),
    }
    let origin = request.headers.get_str("Origin");
    if origin.is_empty() || Url::parse(origin).is_ok_and(|url| url.host == request.host) {
        return Ok(());
    }
    Err(
        "cross-origin request detected, and/or browser is out of date: \
         Sec-Fetch-Site is missing, and Origin does not match Host",
    )
}

/// What a [`ResponseWriter::recorder`] captured (Go
/// `httptest.ResponseRecorder`).
#[derive(Debug, Clone, Default)]
pub struct Recorded {
    /// Headers as they stood when the status was written.
    pub headers: Headers,
    pub body: Vec<u8>,
    pub flushed: bool,
}

enum Sink {
    Conn {
        stream: Arc<TcpStream>,
        input: Arc<Mutex<ConnInput>>,
        inner: Arc<Inner>,
        close_limit: Arc<AtomicBool>,
    },
    Recorder(Recorded),
}

/// Writes one response (Go `http.ResponseWriter` + `http.Flusher`).
///
/// Set headers through [`headers`](Self::headers), then optionally
/// [`write_header`](Self::write_header), then write the body through
/// [`io::Write`]. `flush` pushes everything written so far to the client.
pub struct ResponseWriter {
    headers: Headers,
    head: bool,
    http11: bool,
    /// Zero until the status is decided.
    status: u16,
    /// Headers frozen by `write_header`, until sent.
    snapshot: Headers,
    /// Whether the response head has been serialized.
    committed: bool,
    chunking: bool,
    close_after: bool,
    /// Set when request data may still be in flight at close.
    linger: bool,
    declared: Option<u64>,
    written: u64,
    /// Body bytes not yet framed.
    pending: Vec<u8>,
    /// Framed bytes not yet sent.
    out: Vec<u8>,
    failed: Option<io::ErrorKind>,
    sink: Sink,
}

impl ResponseWriter {
    fn new(sink: Sink, head: bool, http11: bool, close_after: bool) -> Self {
        ResponseWriter {
            headers: Headers::new(),
            head,
            http11,
            status: 0,
            snapshot: Headers::new(),
            committed: false,
            chunking: false,
            close_after,
            linger: false,
            declared: None,
            written: 0,
            pending: Vec::new(),
            out: Vec::new(),
            failed: None,
            sink,
        }
    }

    /// Go `httptest.NewRecorder`: captures the response in memory.
    pub fn recorder() -> ResponseWriter {
        ResponseWriter::new(Sink::Recorder(Recorded::default()), false, true, false)
    }

    /// The captured response of a [`recorder`](Self::recorder); `None` for a
    /// writer connected to a client.
    pub fn recorded(&self) -> Option<&Recorded> {
        match &self.sink {
            Sink::Recorder(recorded) => Some(recorded),
            Sink::Conn { .. } => None,
        }
    }

    /// Response headers; changes after the status is written have no effect.
    pub fn headers(&mut self) -> &mut Headers {
        &mut self.headers
    }

    /// The status written so far, or 200 (what the first write will send).
    pub fn status(&self) -> u16 {
        match self.status {
            0 => status::OK,
            status => status,
        }
    }

    /// Whether the status has been decided (explicitly or by a write).
    pub fn wrote_header(&self) -> bool {
        self.status != 0
    }

    /// Go `WriteHeader`: freezes the status and headers. Later calls are
    /// ignored.
    ///
    /// # Panics
    /// If `status` is not a three-digit final status (200..=999 or 101).
    pub fn write_header(&mut self, status: u16) {
        assert!(
            (200..=999).contains(&status) || status == 101,
            "invalid WriteHeader code {status}"
        );
        if self.status != 0 {
            return;
        }
        self.status = status;
        if let Sink::Recorder(recorded) = &mut self.sink {
            recorded.headers = self.headers.clone();
            return;
        }
        if self.limit_hit() {
            self.headers.set("Connection", "close");
        }
        self.snapshot = self.headers.clone();
        match content_length(&self.snapshot) {
            Ok(declared) => self.declared = declared,
            Err(_) => self.snapshot.del("Content-Length"),
        }
    }

    fn limit_hit(&self) -> bool {
        matches!(&self.sink, Sink::Conn { close_limit, .. } if close_limit.load(Ordering::SeqCst))
    }

    /// Serializes the status line and headers (Go `chunkWriter.writeHeader`).
    /// `done` means the handler returned and `pending` is the whole body.
    fn commit(&mut self, done: bool) {
        if self.committed {
            return;
        }
        self.committed = true;
        let Sink::Conn { input, inner, .. } = &self.sink else {
            return;
        };
        let mut headers = std::mem::take(&mut self.snapshot);
        let body_allowed = body_allowed_for_status(self.status);
        let encoded = !headers.get_str("Content-Encoding").is_empty();
        let has_encoding = !headers.get_str("Transfer-Encoding").is_empty();
        let mut extra = String::new();
        if !headers.contains("Date") {
            extra.push_str(&format!(
                "Date: {}\r\n",
                format_http_date(SystemTime::now())
            ));
        }
        if done
            && !has_encoding
            && body_allowed
            && self.declared.is_none()
            && (!self.head || !self.pending.is_empty())
        {
            self.declared = Some(self.pending.len() as u64);
            extra.push_str(&format!("Content-Length: {}\r\n", self.pending.len()));
        }
        if headers.get_str("Connection") == "close" || inner.is_closing() {
            self.close_after = true;
        }
        // Consume the rest of the request first, so that the client is not
        // still sending when it receives the response (RFC 7230 6.5).
        if !self.close_after && !lock(input).discard_body() {
            self.close_after = true;
            self.linger = true;
        }
        if !body_allowed {
            headers.del("Content-Length");
            if self.status == status::NOT_MODIFIED {
                headers.del("Content-Type");
            }
        } else if !has_encoding
            && !encoded
            && !self.pending.is_empty()
            && !headers.contains("Content-Type")
        {
            let kind = detect_content_type(&self.pending);
            extra.push_str(&format!("Content-Type: {kind}\r\n"));
        }
        headers.del("Transfer-Encoding");
        if !self.head && body_allowed && self.declared.is_none() {
            self.chunking = self.http11;
            self.close_after |= !self.http11;
        }
        if self.close_after && !headers.has_token("Connection", "close") {
            headers.del("Connection");
            if self.http11 {
                extra.push_str("Connection: close\r\n");
            }
        }
        if self.chunking {
            extra.push_str("Transfer-Encoding: chunked\r\n");
        }
        let version = if self.http11 { "HTTP/1.1" } else { "HTTP/1.0" };
        let line = status_line_text(self.status);
        self.out
            .extend_from_slice(format!("{version} {line}\r\n").as_bytes());
        headers.write_subset(&mut self.out, &[]);
        self.out.extend_from_slice(extra.as_bytes());
        self.out.extend_from_slice(b"\r\n");
    }

    /// Frames `data` into the output buffer, sending it when large.
    fn frame(&mut self, data: &[u8]) -> io::Result<()> {
        if !self.head {
            if self.chunking {
                write_chunk(&mut self.out, data);
            } else {
                self.out.extend_from_slice(data);
            }
        }
        if self.out.len() >= OUTPUT_BUFFER {
            self.send()?;
        }
        Ok(())
    }

    fn frame_pending(&mut self) -> io::Result<()> {
        let mut pending = std::mem::take(&mut self.pending);
        let result = self.frame(&pending);
        pending.clear();
        self.pending = pending;
        result
    }

    /// Writes the output buffer to the socket.
    fn send(&mut self) -> io::Result<()> {
        self.check_failed()?;
        let Sink::Conn { stream, input, .. } = &self.sink else {
            return Ok(());
        };
        let result = (&**stream).write_all(&self.out);
        self.out.clear();
        if let Err(e) = &result {
            self.failed = Some(e.kind());
            lock(input).cancel.cancel();
        }
        result
    }

    fn check_failed(&self) -> io::Result<()> {
        self.failed.map_or(Ok(()), |kind| Err(kind.into()))
    }

    /// Completes the response after the handler returned; whether the
    /// connection can carry another request.
    fn finish(&mut self) -> bool {
        if self.status == 0 {
            self.write_header(status::OK);
        }
        self.commit(true);
        let mut result = self.frame_pending();
        if self.chunking {
            self.out.extend_from_slice(b"0\r\n\r\n");
        }
        result = result.and_then(|()| self.send());
        let short = !self.head
            && body_allowed_for_status(self.status)
            && self
                .declared
                .is_some_and(|declared| declared != self.written);
        if self.limit_hit() {
            (self.close_after, self.linger) = (true, true);
        }
        result.is_ok() && !self.close_after && !short
    }

    /// Go `http.Error`: a plain-text response of `message` and a newline.
    pub fn error(&mut self, message: &str, status: u16) {
        self.headers.del("Content-Length");
        self.headers
            .set("Content-Type", "text/plain; charset=utf-8");
        self.headers.set("X-Content-Type-Options", "nosniff");
        self.write_header(status);
        let _ = self.write_all(format!("{message}\n").as_bytes());
    }

    /// Go `http.NotFound`.
    pub fn not_found(&mut self) {
        self.error("404 page not found", status::NOT_FOUND);
    }

    /// Go `http.Redirect` for an absolute URL or absolute path `location`.
    pub fn redirect(&mut self, request: &ServerRequest, location: &str, status: u16) {
        let had_type = self.headers.contains("Content-Type");
        self.headers.set("Location", location);
        let get = request.method == "GET";
        if !had_type && (get || request.method == "HEAD") {
            self.headers.set("Content-Type", "text/html; charset=utf-8");
        }
        self.write_header(status);
        if !had_type && get {
            let escaped = location
                .replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;")
                .replace('"', "&#34;")
                .replace('\'', "&#39;");
            let text = status_text(status);
            let _ = write!(self, "<a href=\"{escaped}\">{text}</a>.\n\n");
        }
    }
}

impl Write for ResponseWriter {
    /// Writes body bytes, first sending status 200 if none was written.
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if let Sink::Recorder(_) = self.sink
            && self.status == 0
            && !self.headers.contains("Content-Type")
        {
            self.headers.set("Content-Type", detect_content_type(data));
        }
        if self.status == 0 {
            self.write_header(status::OK);
        }
        if let Sink::Recorder(recorded) = &mut self.sink {
            recorded.body.extend_from_slice(data);
            return Ok(data.len());
        }
        if data.is_empty() {
            return Ok(0);
        }
        self.check_failed()?;
        if !body_allowed_for_status(self.status) {
            return Err(other(
                "http: request method or response status code does not allow body",
            ));
        }
        self.written += data.len() as u64;
        if self
            .declared
            .is_some_and(|declared| self.written > declared)
        {
            return Err(other("http: wrote more than the declared Content-Length"));
        }
        if self.pending.len() + data.len() <= BUFFER_BEFORE_CHUNKING {
            self.pending.extend_from_slice(data);
            return Ok(data.len());
        }
        if !self.committed {
            // Sniffing needs the first bytes, so commit with them pending.
            let missing = BUFFER_BEFORE_CHUNKING - self.pending.len();
            self.pending.extend_from_slice(&data[..missing]);
            self.commit(false);
            self.frame_pending()?;
            self.frame(&data[missing..])?;
        } else {
            self.frame_pending()?;
            self.frame(data)?;
        }
        Ok(data.len())
    }

    /// Go `Flush`: sends the head if needed and all buffered body bytes.
    fn flush(&mut self) -> io::Result<()> {
        if self.status == 0 {
            self.write_header(status::OK);
        }
        if let Sink::Recorder(recorded) = &mut self.sink {
            recorded.flushed = true;
            return Ok(());
        }
        self.commit(false);
        self.frame_pending()?;
        self.send()
    }
}

fn deadline_after(timeout: Duration) -> Option<Instant> {
    (!timeout.is_zero())
        .then(|| Instant::now().checked_add(timeout))
        .flatten()
}

fn serve_connection(inner: &Arc<Inner>, id: u64, stream: &Arc<TcpStream>, peer: SocketAddr) {
    let config = &inner.config;
    let or_read_timeout = |d: Duration| if d.is_zero() { config.read_timeout } else { d };
    let input = Arc::new(Mutex::new(ConnInput {
        reader: BufReader::with_capacity(
            OUTPUT_BUFFER,
            ConnReader {
                #[cfg(any(target_os = "macos", target_os = "linux"))]
                monitor: inner
                    .monitor
                    .get_or_init(|| watch::Monitor::start().ok())
                    .clone(),
                stream: stream.clone(),
                presence: Arc::default(),
                watcher: None,
                deadline: None,
                timeout_set: false,
            },
        ),
        framer: Framer::length(0),
        sequence: 0,
        cancel: Cancel::new(),
        expects_continue: false,
        sent_continue: false,
    }));
    let mut wait_limit = or_read_timeout(config.read_header_timeout);
    let mut last_method = String::new();
    loop {
        let mut guard = lock(&input);
        let conn = &mut *guard;
        conn.reader.get_mut().deadline = deadline_after(wait_limit);
        if !matches!(conn.reader.fill_buf(), Ok(data) if !data.is_empty()) {
            return;
        }
        inner.set_state(id, ConnState::Active);
        if last_method == "POST" {
            // Go tolerates stray CRLFs after a POST body (RFC 7230 3.5).
            for _ in 0..4 {
                if matches!(conn.reader.fill_buf(), Ok([b'\r' | b'\n', ..])) {
                    conn.reader.consume(1);
                }
            }
        }
        let started = Instant::now();
        conn.reader.get_mut().deadline =
            deadline_after(or_read_timeout(config.read_header_timeout));
        let mut request = match read_request(&mut conn.reader, config.max_header_bytes) {
            Ok(request) => request,
            Err(reject) => {
                if let Some((line, body)) = reject.response() {
                    let response = format!(
                        "HTTP/1.1 {line}\r\nContent-Type: text/plain; charset=utf-8\r\n\
                         Connection: close\r\n\r\n{body}"
                    );
                    let _ = (&**stream).write_all(response.as_bytes());
                    linger(&mut conn.reader);
                }
                return;
            }
        };
        conn.reader.get_mut().deadline = match config.read_timeout {
            limit if limit.is_zero() => None,
            limit => started.checked_add(limit),
        };
        conn.sequence += 1;
        conn.framer = request.framer;
        conn.cancel = config.base.child();
        conn.sent_continue = false;
        let expect = request.parts.headers.get_str("Expect").to_string();
        let http11 = request.parts.proto_at_least(1, 1);
        conn.expects_continue =
            http11 && expect.eq_ignore_ascii_case("100-continue") && !conn.framer.is_done();
        request.parts.cancel = conn.cancel.clone();
        request.parts.remote_addr = peer.to_string();
        request.parts.body = Box::new(ConnBody {
            input: input.clone(),
            sequence: conn.sequence,
        });
        if conn.framer.is_done() {
            conn.watch();
        }
        let cancel = conn.cancel.clone();
        drop(guard);

        let mut parts = request.parts;
        let close = !http11 || parts.headers.has_token("Connection", "close");
        let mut writer = ResponseWriter::new(
            Sink::Conn {
                stream: stream.clone(),
                input: input.clone(),
                inner: inner.clone(),
                close_limit: parts.close_after.clone(),
            },
            parts.method == "HEAD",
            http11,
            close,
        );
        if !expect.is_empty() && !expect.eq_ignore_ascii_case("100-continue") {
            writer.headers().set("Connection", "close");
            writer.write_header(status::EXPECTATION_FAILED);
        } else {
            let call = AssertUnwindSafe(|| inner.handler.serve(&mut parts, &mut writer));
            if catch_unwind(call).is_err() {
                // As in Go, the connection is cut without completing the
                // response. The panic hook has already reported the panic.
                cancel.cancel();
                return;
            }
        }
        let reusable = writer.finish();
        cancel.cancel();
        let mut guard = lock(&input);
        let needs_linger = writer.linger || !guard.framer.is_done();
        // Invalidate body handles the handler may have kept.
        guard.sequence += 1;
        if !reusable {
            if writer.status == status::REQUEST_ENTITY_TOO_LARGE
                && guard
                    .framer
                    .remaining()
                    .is_some_and(|n| n > 0 && n == parts.content_length as u64)
            {
                // A declared oversized upload was rejected before reading.
                // Go's closeWriteAndWait allows the 413 to arrive without
                // continuing to pull the refused body off the socket.
                let _ = stream.shutdown(Shutdown::Write);
                thread::sleep(LINGER);
            } else if needs_linger {
                linger(&mut guard.reader);
            }
            return;
        }
        drop(guard);
        last_method = std::mem::take(&mut parts.method);
        if inner.set_state(id, ConnState::Idle) {
            return;
        }
        wait_limit = or_read_timeout(config.idle_timeout);
    }
}

/// Sends FIN, then discards input briefly so that the client can read the
/// response before the socket is closed with data unread (which would reset
/// it).
fn linger(reader: &mut BufReader<ConnReader>) {
    let _ = reader.get_ref().stream.shutdown(Shutdown::Write);
    let conn = reader.get_mut();
    conn.deadline = deadline_after(LINGER);
    let mut scratch = [0; 8192];
    while matches!(conn.read(&mut scratch), Ok(1..)) {}
}

enum Reject {
    /// Network failure or timeout: close without a reply.
    Silent,
    TooLarge,
    UnsupportedEncoding,
    /// A plain "400 Bad Request".
    Malformed,
    /// A status with Go's explanatory text.
    Status(u16, &'static str),
}

impl Reject {
    /// The status line text and body Go's server writes.
    fn response(&self) -> Option<(String, String)> {
        let text = match self {
            Reject::Silent => return None,
            Reject::TooLarge => "431 Request Header Fields Too Large".to_string(),
            Reject::UnsupportedEncoding => {
                return Some((
                    "501 Not Implemented".into(),
                    "Unsupported transfer encoding".into(),
                ));
            }
            Reject::Malformed => "400 Bad Request".to_string(),
            Reject::Status(code, text) => format!("{code} {}: {text}", status_text(*code)),
        };
        Some((text.clone(), text))
    }
}

impl From<HeadError> for Reject {
    fn from(e: HeadError) -> Self {
        match e {
            HeadError::TooLarge => Reject::TooLarge,
            HeadError::Malformed(_) => Reject::Malformed,
            HeadError::Io(e) if e.kind() == io::ErrorKind::UnexpectedEof => Reject::Malformed,
            HeadError::Io(_) => Reject::Silent,
        }
    }
}

struct ParsedRequest {
    parts: ServerRequest,
    framer: Framer,
}

fn parse_version(proto: &str) -> Option<(u8, u8)> {
    let digit = |b: u8| b.is_ascii_digit().then(|| b - b'0');
    match proto.strip_prefix("HTTP/")?.as_bytes() {
        [major, b'.', minor] => Some((digit(*major)?, digit(*minor)?)),
        _ => None,
    }
}

fn read_request(reader: &mut dyn BufRead, max_header: usize) -> Result<ParsedRequest, Reject> {
    let mut budget = max_header + HEADER_SLOP;
    let line = read_line(reader, &mut budget)?.ok_or(Reject::Silent)?;
    let line = String::from_utf8_lossy(&line).into_owned();
    let mut fields = line.splitn(3, ' ');
    let (Some(method), Some(target), Some(proto)) = (fields.next(), fields.next(), fields.next())
    else {
        return Err(Reject::Malformed);
    };
    if method.is_empty() || !method.bytes().all(is_token_byte) {
        return Err(Reject::Malformed);
    }
    let (major, minor) = parse_version(proto).ok_or(Reject::Malformed)?;
    let authority_form = method == "CONNECT" && !target.starts_with('/');
    let mut url = if authority_form {
        Url::parse_request_uri(&format!("http://{target}"))
    } else {
        Url::parse_request_uri(target)
    }
    .map_err(|_| Reject::Malformed)?;
    if authority_form {
        url.scheme.clear();
    }
    let mut headers = read_headers(reader, &mut budget)?;

    // Checked in Go's order, which decides the message a client sees.
    let host = match headers.values("Host") {
        [] => None,
        [host] => Some(host.clone()),
        _ => return Err(Reject::Malformed),
    };
    let chunked = match headers.values("Transfer-Encoding") {
        // Transfer-Encoding is ignored on HTTP/1.0 requests (Go issue 12785).
        _ if (major, minor) < (1, 1) => false,
        [] => false,
        [encoding] if encoding.eq_ignore_ascii_case("chunked") => true,
        _ => return Err(Reject::UnsupportedEncoding),
    };
    // Go's fixLength validates Content-Length before chunked framing discards it.
    let declared = content_length(&headers).map_err(|_| Reject::Malformed)?;
    let (framer, length) = if chunked {
        headers.del("Content-Length");
        (Framer::chunked(), -1)
    } else {
        let n = declared.unwrap_or(0);
        (Framer::length(n), n as i64)
    };
    if major != 1 {
        let text = "unsupported protocol version";
        return Err(Reject::Status(status::HTTP_VERSION_NOT_SUPPORTED, text));
    }
    let bad = |text| Reject::Status(status::BAD_REQUEST, text);
    if host.is_none() && minor >= 1 && method != "CONNECT" {
        return Err(bad("missing required Host header"));
    }
    let host = host.unwrap_or_default();
    let host_byte = |b: u8| b.is_ascii_alphanumeric() || b"!$%&'()*+,-.:;=[]_~".contains(&b);
    if !host.bytes().all(host_byte) {
        return Err(bad("malformed Host header"));
    }
    headers.del("Host");
    headers.del("Transfer-Encoding");
    Ok(ParsedRequest {
        parts: ServerRequest {
            method: method.to_string(),
            request_uri: target.to_string(),
            proto_major: major,
            proto_minor: minor,
            headers,
            host: if url.host.is_empty() {
                host
            } else {
                url.host.clone()
            },
            url,
            content_length: length,
            remote_addr: String::new(),
            body: Box::new(io::empty()),
            cancel: Cancel::new(),
            close_after: Arc::default(),
        },
        framer,
    })
}

#[cfg(test)]
mod fuzz_tests {
    use super::*;

    #[test]
    fn fuzz_request_heads_and_bodies() {
        let seeds: [&[u8]; 3] = [
            b"POST /v1/messages?beta=true HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nTransfer-Encoding: chunked\r\nX: a\r\n b\r\n\r\n3;ext=1\r\nabc\r\n0\r\nTrailer: t\r\n\r\n",
            b"PUT http://h/x HTTP/1.0\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\nhello",
            b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
        ];
        for seed in seeds {
            crate::tls::exercise_decoder(seed, 2048, |input| {
                let mut reader = BufReader::with_capacity(7, input);
                if let Ok(mut parsed) = read_request(&mut reader, 256) {
                    let mut buf = [0; 16];
                    while let Ok(1..) = parsed.framer.read(&mut reader, &mut buf) {}
                }
            });
        }
    }
}
