//! TCP plumbing under the HTTP client: dialing, TLS hook, SOCKS5, keepalive.

use std::io::{self, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(windows)]
mod windows;

use super::client::Connector;
use super::url::Userinfo;

/// Go's `Dialer.FallbackDelay`: the head start of the preferred address
/// family (RFC 8305 "Happy Eyeballs").
const FALLBACK_DELAY: Duration = Duration::from_millis(300);

/// A byte stream running over a TCP socket, possibly through TLS layers. The
/// socket is used for timeouts, shutdown and liveness checks.
pub trait Stream: Read + Write + Send {
    fn socket(&self) -> &TcpStream;

    /// A handle for aborting a pending operation. On Windows CancelIoEx
    /// must target the original handle, even through nested TLS streams.
    fn interrupt_handle(&self) -> io::Result<Arc<TcpStream>> {
        self.socket().try_clone().map(Arc::new)
    }
}

impl Stream for TcpStream {
    fn socket(&self) -> &TcpStream {
        self
    }
}

impl Stream for Box<dyn Stream> {
    fn socket(&self) -> &TcpStream {
        (**self).socket()
    }
    fn interrupt_handle(&self) -> io::Result<Arc<TcpStream>> {
        (**self).interrupt_handle()
    }
}

struct SharedTcp(Arc<TcpStream>);

impl Read for SharedTcp {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        (&*self.0).read(buf)
    }
}

impl Write for SharedTcp {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        (&*self.0).write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        (&*self.0).flush()
    }
}

impl Stream for SharedTcp {
    fn socket(&self) -> &TcpStream {
        &self.0
    }
    fn interrupt_handle(&self) -> io::Result<Arc<TcpStream>> {
        Ok(self.0.clone())
    }
}

pub(super) fn interrupt(socket: &TcpStream) {
    // Prevent new reads/writes first. Winsock shutdown alone leaves
    // already submitted receives pending. TcpStream retains sole ownership
    // of closesocket until the last in-flight operation releases its Arc.
    let _ = socket.shutdown(Shutdown::Both);
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn CancelIoEx(handle: usize, overlapped: *mut std::ffi::c_void) -> i32;
        }
        // SAFETY: socket stays open, null requests all pending operations.
        unsafe {
            CancelIoEx(socket.as_raw_socket() as usize, std::ptr::null_mut());
        }
    }
}

/// Plain TCP only: `https` requests fail. Useful for loopback tests.
#[derive(Debug, Clone, Copy, Default)]
pub struct TcpConnector;

impl Connector for TcpConnector {
    fn start_tls(&self, _: Box<dyn Stream>, _: &str) -> io::Result<Box<dyn Stream>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "TLS is not available",
        ))
    }
}

/// The connector behind [`Transport::new`](super::Transport::new): TLS 1.3 via `crate::tls`
/// with OS trust, offering ALPN `http/1.1`.
#[derive(Debug, Clone, Copy, Default)]
pub struct DefaultConnector;

impl Connector for DefaultConnector {
    fn start_tls(&self, stream: Box<dyn Stream>, name: &str) -> io::Result<Box<dyn Stream>> {
        let config = crate::tls::Config::with_alpn(["http/1.1"]);
        Ok(Box::new(crate::tls::connect_over(stream, name, &config)?))
    }
}

impl<S: Stream> Stream for crate::tls::TlsStream<S> {
    fn socket(&self) -> &TcpStream {
        self.get_ref().socket()
    }
    fn interrupt_handle(&self) -> io::Result<Arc<TcpStream>> {
        self.get_ref().interrupt_handle()
    }
}

/// Go `net.JoinHostPort`.
pub(super) fn join_host_port(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// An I/O error's text as Go prints the same system error.
pub(super) fn go_message(e: &io::Error) -> String {
    if e.raw_os_error().is_some()
        && !matches!(
            e.kind(),
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
        )
    {
        return crate::errno::error_text(e);
    }
    let text = match e.kind() {
        io::ErrorKind::ConnectionRefused => "connection refused",
        io::ErrorKind::ConnectionReset => "connection reset by peer",
        io::ErrorKind::ConnectionAborted => "software caused connection abort",
        io::ErrorKind::BrokenPipe => "broken pipe",
        io::ErrorKind::HostUnreachable => "no route to host",
        io::ErrorKind::NetworkUnreachable => "network is unreachable",
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => "i/o timeout",
        _ => return e.to_string(),
    };
    // Keep custom messages; translate only system errors and bare kinds.
    match e.get_ref() {
        Some(inner) => inner.to_string(),
        None => text.to_string(),
    }
}

// Static glibc must not dlopen the host's NSS modules: they may load a
// second, incompatible libc. Use the built-in files and DNS backends (glibc
// 2.33+) just as a CGO-disabled Go dialer would on a typical Linux host.
#[cfg(all(target_os = "linux", target_env = "gnu", target_feature = "crt-static"))]
fn configure_static_resolver() -> io::Result<()> {
    unsafe extern "C" {
        fn __nss_configure_lookup(
            database: *const std::ffi::c_char,
            services: *const std::ffi::c_char,
        ) -> std::ffi::c_int;
    }
    static READY: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    if *READY.get_or_init(|| {
        // SAFETY: both arguments are static NUL-terminated strings. Configure
        // the process-wide database once, before any dialer begins lookup.
        unsafe { __nss_configure_lookup(c"hosts".as_ptr(), c"files dns".as_ptr()) == 0 }
    }) {
        Ok(())
    } else {
        Err(io::Error::other(
            "dial tcp: cannot configure static resolver",
        ))
    }
}

/// Resolves and connects like Go's `net.Dialer`: addresses in order, the
/// second address family racing the first after a short delay.
pub(super) fn dial(host: &str, port: u16, timeout: Duration) -> io::Result<Box<dyn Stream>> {
    #[cfg(all(target_os = "linux", target_env = "gnu", target_feature = "crt-static"))]
    configure_static_resolver()?;
    let host = host.split('%').next().unwrap_or(host);
    let addresses: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map(Iterator::collect)
        .unwrap_or_default();
    let Some(first) = addresses.first().copied() else {
        return Err(io::Error::other(format!(
            "dial tcp: lookup {host}: no such host"
        )));
    };
    let deadline = (!timeout.is_zero())
        .then(|| Instant::now().checked_add(timeout))
        .flatten();
    let (primary, fallback): (Vec<_>, Vec<_>) = addresses
        .into_iter()
        .partition(|address| address.is_ipv4() == first.is_ipv4());
    let stream = if fallback.is_empty() {
        dial_each(&primary, deadline)
    } else {
        race(primary, fallback, deadline)
    }?;
    let _ = stream.set_nodelay(true);
    enable_keepalive(&stream);
    Ok(Box::new(SharedTcp(Arc::new(stream))))
}

fn race(
    primary: Vec<SocketAddr>,
    fallback: Vec<SocketAddr>,
    deadline: Option<Instant>,
) -> io::Result<TcpStream> {
    let (sender, receiver) = channel();
    let start = |addresses: Vec<SocketAddr>, is_primary: bool| {
        let sender = sender.clone();
        thread::Builder::new()
            .name("http-dial".into())
            .spawn(move || {
                let _ = sender.send((is_primary, dial_each(&addresses, deadline)));
            })
            .map(drop)
    };
    start(primary, true)?;
    let mut fallback = Some(fallback);
    let mut pending = 1;
    let mut primary_error = None;
    let mut last_error = None;
    while pending > 0 {
        let received = match &fallback {
            Some(_) => receiver.recv_timeout(FALLBACK_DELAY),
            None => receiver.recv().map_err(RecvTimeoutError::from),
        };
        match received {
            Ok((_, Ok(stream))) => return Ok(stream),
            Ok((is_primary, Err(e))) => {
                pending -= 1;
                *(if is_primary {
                    &mut primary_error
                } else {
                    &mut last_error
                }) = Some(e);
            }
            Err(_) => {}
        }
        if let Some(addresses) = fallback.take() {
            start(addresses, false)?;
            pending += 1;
        }
    }
    // Go reports the preferred family's error.
    Err(primary_error
        .or(last_error)
        .unwrap_or_else(|| io::Error::other("dial tcp: connection attempt failed")))
}

fn connect_tcp(address: &SocketAddr, timeout: Option<Duration>) -> io::Result<TcpStream> {
    #[cfg(windows)]
    if address.ip().is_loopback() {
        return windows::loopback(address, timeout);
    }
    match timeout {
        Some(limit) => TcpStream::connect_timeout(address, limit),
        None => TcpStream::connect(address),
    }
}

fn dial_each(addresses: &[SocketAddr], deadline: Option<Instant>) -> io::Result<TcpStream> {
    let mut first_error = None;
    for (i, address) in addresses.iter().enumerate() {
        let result = match deadline {
            None => connect_tcp(address, None),
            Some(deadline) => {
                let left = deadline.saturating_duration_since(Instant::now());
                // Share the time between the remaining addresses, at least
                // two seconds each, as Go's `partialDeadline` does.
                let share = left / (addresses.len() - i) as u32;
                let share = share.max(Duration::from_secs(2)).min(left);
                if share.is_zero() {
                    Err(io::ErrorKind::TimedOut.into())
                } else {
                    connect_tcp(address, Some(share))
                }
            }
        };
        match result {
            Ok(stream) => return Ok(stream),
            Err(e) => {
                let reason = match e.kind() {
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => "i/o timeout".into(),
                    _ if cfg!(windows) => format!("connectex: {}", go_message(&e)),
                    _ => format!("connect: {}", go_message(&e)),
                };
                first_error.get_or_insert_with(|| {
                    io::Error::new(e.kind(), format!("dial tcp {address}: {reason}"))
                });
            }
        }
    }
    Err(first_error.unwrap_or_else(|| io::Error::other("dial tcp: missing address")))
}

/// Whether a read on an idle socket would return at once: the peer closed it
/// or sent something unexpected.
pub(super) fn is_readable(socket: &TcpStream) -> bool {
    if socket.set_nonblocking(true).is_err() {
        return true;
    }
    let idle = matches!(socket.peek(&mut [0]), Err(e) if e.kind() == io::ErrorKind::WouldBlock);
    socket.set_nonblocking(false).is_err() || !idle
}

/// Runs a blocking handshake on `stream`, cutting the socket after `limit`
/// (zero: none). The flag reports whether time ran out.
pub(super) fn with_watchdog(
    stream: Box<dyn Stream>,
    limit: Duration,
    handshake: impl FnOnce(Box<dyn Stream>) -> io::Result<Box<dyn Stream>>,
) -> (io::Result<Box<dyn Stream>>, bool) {
    let socket = match stream.interrupt_handle() {
        Ok(socket) if !limit.is_zero() => socket,
        Ok(_) => return (handshake(stream), false),
        Err(e) => return (Err(e), false),
    };
    let (done, expired) = channel::<()>();
    let watchdog = thread::Builder::new()
        .name("http-watchdog".into())
        .stack_size(64 * 1024)
        .spawn(move || {
            let fired = expired.recv_timeout(limit) == Err(RecvTimeoutError::Timeout);
            if fired {
                interrupt(&socket);
            }
            fired
        });
    let result = handshake(stream);
    drop(done);
    let fired = watchdog.is_ok_and(|thread| thread.join().unwrap_or(false));
    (result, fired)
}

/// SOCKS5 CONNECT (RFC 1928) with optional password authentication (RFC
/// 1929). Names are resolved by the proxy, as in Go.
pub(super) fn socks5_connect(
    mut stream: Box<dyn Stream>,
    host: &str,
    port: u16,
    user: Option<&Userinfo>,
) -> io::Result<Box<dyn Stream>> {
    let fail = |text: &str| io::Error::other(format!("socks connect: {text}"));
    let short = |bytes: &[u8]| u8::try_from(bytes.len());
    let methods: &[u8] = if user.is_some() { &[0, 2] } else { &[0] };
    stream.write_all(&[&[5, methods.len() as u8], methods].concat())?;
    stream.flush()?;
    let mut reply = [0; 2];
    stream.read_exact(&mut reply)?;
    match (reply, user) {
        ([5, 0], _) => {}
        ([5, 2], Some(user)) => {
            let name = user.username.as_bytes();
            let password = user.password.as_deref().unwrap_or("").as_bytes();
            let (Ok(name_len @ 1..), Ok(password_len)) = (short(name), short(password)) else {
                return Err(fail("invalid username/password"));
            };
            let request = [&[1, name_len], name, &[password_len], password].concat();
            stream.write_all(&request)?;
            stream.flush()?;
            stream.read_exact(&mut reply)?;
            if reply != [1, 0] {
                return Err(fail("username/password authentication failed"));
            }
        }
        ([5, _], _) => return Err(fail("no acceptable authentication methods")),
        _ => return Err(fail("unexpected protocol version")),
    }
    let mut request = vec![5, 1, 0];
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => {
            request.push(1);
            request.extend_from_slice(&ip.octets());
        }
        Ok(IpAddr::V6(ip)) => {
            request.push(4);
            request.extend_from_slice(&ip.octets());
        }
        Err(_) => {
            let len = short(host.as_bytes()).map_err(|_| fail("FQDN too long"))?;
            request.extend_from_slice(&[3, len]);
            request.extend_from_slice(host.as_bytes());
        }
    }
    request.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&request)?;
    stream.flush()?;
    let mut head = [0; 4];
    stream.read_exact(&mut head)?;
    if head[1] != 0 {
        return Err(fail(match head[1] {
            1 => "general SOCKS server failure",
            2 => "connection not allowed by ruleset",
            3 => "network unreachable",
            4 => "host unreachable",
            5 => "connection refused",
            6 => "TTL expired",
            7 => "command not supported",
            8 => "address type not supported",
            _ => "unknown code",
        }));
    }
    let address_len = match head[3] {
        1 => 4,
        4 => 16,
        3 => {
            let mut len = [0];
            stream.read_exact(&mut len)?;
            usize::from(len[0])
        }
        _ => return Err(fail("unknown address type")),
    };
    stream.read_exact(&mut vec![0; address_len + 2])?;
    Ok(stream)
}

/// Enables TCP keepalive (30s idle, 15s interval, 9 probes) so that a dead
/// peer eventually fails a silent stream, as Go's dialer does. Best effort.
#[cfg(unix)]
fn enable_keepalive(stream: &TcpStream) {
    use std::ffi::{c_int, c_void};
    use std::os::fd::AsRawFd;

    unsafe extern "C" {
        fn setsockopt(
            fd: c_int,
            level: c_int,
            name: c_int,
            value: *const c_void,
            len: u32,
        ) -> c_int;
    }
    const IPPROTO_TCP: c_int = 6;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const OPTIONS: &[(c_int, c_int, c_int)] = &[
        (1, 9, 1), // SOL_SOCKET, SO_KEEPALIVE
        (IPPROTO_TCP, 4, 30),
        (IPPROTO_TCP, 5, 15),
        (IPPROTO_TCP, 6, 9),
    ];
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    const OPTIONS: &[(c_int, c_int, c_int)] = &[
        (0xffff, 8, 1), // SOL_SOCKET, SO_KEEPALIVE
        (IPPROTO_TCP, 0x10, 30),
        (IPPROTO_TCP, 0x101, 15),
        (IPPROTO_TCP, 0x102, 9),
    ];
    // The BSDs share these two values; their intervals stay at the default.
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios"
    )))]
    const OPTIONS: &[(c_int, c_int, c_int)] = &[(0xffff, 8, 1)];
    for (level, name, value) in OPTIONS {
        // SAFETY: `fd` is open for the duration of the call, and `value`
        // points to a live c_int of the given length.
        unsafe {
            setsockopt(
                stream.as_raw_fd(),
                *level,
                *name,
                std::ptr::from_ref(value).cast(),
                size_of::<c_int>() as u32,
            );
        }
    }
}

#[cfg(windows)]
fn enable_keepalive(stream: &TcpStream) {
    use std::os::windows::io::AsRawSocket;

    #[link(name = "ws2_32")]
    unsafe extern "system" {
        fn setsockopt(s: usize, level: i32, name: i32, value: *const u8, len: i32) -> i32;
    }
    // (SOL_SOCKET, SO_KEEPALIVE), then TCP_KEEPIDLE, TCP_KEEPINTVL, TCP_KEEPCNT.
    for (level, name, value) in [(0xffff, 8, 1i32), (6, 3, 30), (6, 17, 15), (6, 16, 9)] {
        // SAFETY: the socket is open for the duration of the call, and the
        // value pointer is valid for the given length.
        unsafe {
            setsockopt(
                stream.as_raw_socket() as usize,
                level,
                name,
                std::ptr::from_ref(&value).cast(),
                size_of::<i32>() as i32,
            );
        }
    }
}

#[cfg(not(any(unix, windows)))]
fn enable_keepalive(_: &TcpStream) {}
