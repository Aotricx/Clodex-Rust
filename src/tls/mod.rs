//! In-house TLS 1.3 client (RFC 8446) with X.509 certificate validation and OS trust
//! integration (std only).
//!
//! * Key exchange: X25519. Cipher suites: TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384,
//!   TLS_CHACHA20_POLY1305_SHA256. Server signatures: ECDSA P-256/P-384, RSA-PSS (rsae);
//!   RSA PKCS#1 v1.5 only inside certificate chains.
//! * Certificate trust: macOS Security.framework, Windows CryptoAPI (crypt32), and on other
//!   Unix systems in-house path validation against the system CA bundle. `SSL_CERT_FILE` /
//!   `SSL_CERT_DIR` are honoured everywhere (as extra anchors on macOS and Windows).
//! * TLS 1.2 and earlier are not supported; a server that only speaks them fails with
//!   [`Error::Tls12Only`].
//!
//! ```no_run
//! use std::io::{Read, Write};
//! let tcp = std::net::TcpStream::connect(("example.com", 443))?;
//! let mut s = clodex::tls::connect(tcp, "example.com", &clodex::tls::Config::default())?;
//! s.write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")?;
//! let mut body = Vec::new();
//! s.read_to_end(&mut body)?;
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

mod codec;
mod conn;
pub mod der;
mod handshake;
mod keyschedule;
pub mod pem;
mod record;
pub mod roots;
mod trust;
pub mod verify;
pub mod x509;

#[cfg(test)]
mod tests;

pub use conn::TlsStream;
pub use keyschedule::CipherSuite;
pub use verify::{RootStore, VerifyError};
pub use x509::Certificate;

use std::fmt;
use std::io;
use std::sync::Arc;

/// How the server's certificate chain is verified. There is deliberately no "skip
/// verification" mode.
#[derive(Clone, Debug, Default)]
pub enum Verification {
    /// The operating system's trust store (macOS keychain, Windows CryptoAPI, or the Unix CA
    /// bundle), plus any `SSL_CERT_FILE` / `SSL_CERT_DIR` anchors.
    #[default]
    System,
    /// Only the given anchors, validated in-house.
    Roots(Arc<RootStore>),
    /// Test-only: accept any chain (still checks the CertificateVerify signature).
    #[cfg(test)]
    InsecureForTests,
}

/// Client configuration.
#[derive(Clone, Debug)]
pub struct Config {
    /// ALPN protocols to offer, in preference order (e.g. `b"http/1.1"`). Empty: no ALPN.
    pub alpn_protocols: Vec<Vec<u8>>,
    /// Certificate verification policy.
    pub verification: Verification,
    /// Send the server_name (SNI) extension for DNS names (never for IP literals).
    pub enable_sni: bool,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            alpn_protocols: Vec::new(),
            verification: Verification::System,
            enable_sni: true,
        }
    }
}

impl Config {
    /// Default configuration offering the given ALPN protocols.
    pub fn with_alpn<I, P>(protocols: I) -> Self
    where
        I: IntoIterator<Item = P>,
        P: AsRef<[u8]>,
    {
        Config {
            alpn_protocols: protocols.into_iter().map(|p| p.as_ref().to_vec()).collect(),
            ..Config::default()
        }
    }

    /// Default configuration trusting only `roots`.
    pub fn with_roots(roots: RootStore) -> Self {
        Config {
            verification: Verification::Roots(Arc::new(roots)),
            ..Config::default()
        }
    }
}

/// A TLS alert description (RFC 8446 section 6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Alert(pub u8);

impl Alert {
    pub const CLOSE_NOTIFY: Alert = Alert(0);
    pub const UNEXPECTED_MESSAGE: Alert = Alert(10);
    pub const BAD_RECORD_MAC: Alert = Alert(20);
    pub const RECORD_OVERFLOW: Alert = Alert(22);
    pub const HANDSHAKE_FAILURE: Alert = Alert(40);
    pub const BAD_CERTIFICATE: Alert = Alert(42);
    pub const UNSUPPORTED_CERTIFICATE: Alert = Alert(43);
    pub const CERTIFICATE_EXPIRED: Alert = Alert(45);
    pub const CERTIFICATE_UNKNOWN: Alert = Alert(46);
    pub const ILLEGAL_PARAMETER: Alert = Alert(47);
    pub const UNKNOWN_CA: Alert = Alert(48);
    pub const DECODE_ERROR: Alert = Alert(50);
    pub const DECRYPT_ERROR: Alert = Alert(51);
    pub const PROTOCOL_VERSION: Alert = Alert(70);
    pub const INTERNAL_ERROR: Alert = Alert(80);
    pub const USER_CANCELED: Alert = Alert(90);
    pub const MISSING_EXTENSION: Alert = Alert(109);
    pub const UNSUPPORTED_EXTENSION: Alert = Alert(110);
    pub const NO_APPLICATION_PROTOCOL: Alert = Alert(120);

    /// The alert's text, as Go's crypto/tls prints it.
    pub fn name(self) -> &'static str {
        match self.0 {
            0 => "close notify",
            10 => "unexpected message",
            20 => "bad record MAC",
            21 => "decryption failed",
            22 => "record overflow",
            30 => "decompression failure",
            40 => "handshake failure",
            42 => "bad certificate",
            43 => "unsupported certificate",
            44 => "revoked certificate",
            45 => "expired certificate",
            46 => "unknown certificate",
            47 => "illegal parameter",
            48 => "unknown certificate authority",
            49 => "access denied",
            50 => "error decoding message",
            51 => "error decrypting message",
            60 => "export restriction",
            70 => "protocol version not supported",
            71 => "insufficient security level",
            80 => "internal error",
            86 => "inappropriate fallback",
            90 => "user canceled",
            100 => "no renegotiation",
            109 => "missing extension",
            110 => "unsupported extension",
            111 => "certificate unobtainable",
            112 => "unrecognized name",
            113 => "bad certificate status response",
            114 => "bad certificate hash value",
            115 => "unknown PSK identity",
            116 => "certificate required",
            120 => "no application protocol",
            121 => "encrypted client hello required",
            _ => "alert",
        }
    }
}

impl fmt::Display for Alert {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.name() {
            "alert" => write!(f, "alert({})", self.0),
            n => f.write_str(n),
        }
    }
}

/// A TLS failure.
#[derive(Debug)]
pub enum Error {
    /// The underlying transport failed (timeouts keep their `io::ErrorKind`).
    Io(io::Error),
    /// The peer sent a fatal alert.
    AlertReceived(Alert),
    /// The server rejected our ClientHello with an alert before negotiating anything; usually
    /// it does not speak TLS 1.3.
    HelloRejected(Alert),
    /// We detected a protocol violation and sent `alert` to the peer.
    Protocol { alert: Alert, message: String },
    /// The server's certificate chain was rejected.
    Certificate(String),
    /// The server negotiated TLS 1.2 or earlier.
    Tls12Only,
    /// The server name cannot be used for SNI or verification.
    InvalidServerName(String),
    /// The connection was already closed or failed earlier.
    Closed,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "{e}"),
            Error::AlertReceived(a) => write!(f, "remote error: tls: {a}"),
            Error::HelloRejected(a) => write!(
                f,
                "remote error: tls: {a} (the server rejected the TLS 1.3 ClientHello; it may only support TLS 1.2 or earlier, which this client does not implement)"
            ),
            Error::Protocol { message, .. } => write!(f, "tls: {message}"),
            Error::Certificate(m) => write!(f, "tls: failed to verify certificate: {m}"),
            Error::Tls12Only => {
                f.write_str("tls: server negotiated TLS 1.2 or earlier; only TLS 1.3 is supported")
            }
            Error::InvalidServerName(n) => write!(f, "tls: invalid server name {n:?}"),
            Error::Closed => f.write_str("tls: use of closed connection"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}

impl From<Error> for io::Error {
    fn from(e: Error) -> Self {
        match e {
            Error::Io(e) => e,
            Error::Closed => io::Error::new(io::ErrorKind::NotConnected, Error::Closed),
            Error::InvalidServerName(_) => io::Error::new(io::ErrorKind::InvalidInput, e),
            other => io::Error::new(io::ErrorKind::InvalidData, other),
        }
    }
}

/// Performs a TLS 1.3 handshake over a connected TCP stream. `server_name` is the DNS name (or IP
/// literal) used for SNI and certificate verification.
pub fn connect(
    tcp: std::net::TcpStream,
    server_name: &str,
    config: &Config,
) -> Result<TlsStream<std::net::TcpStream>, Error> {
    connect_over(tcp, server_name, config)
}

/// Performs a TLS 1.3 handshake over any byte stream (for example an HTTP CONNECT tunnel).
pub fn connect_over<S: io::Read + io::Write>(
    stream: S,
    server_name: &str,
    config: &Config,
) -> Result<TlsStream<S>, Error> {
    conn::client_handshake(stream, server_name, config, conn::HelloParams::random())
}

/// Repeatable parser corpus with random bytes, truncations and sparse bit flips.
#[cfg(test)]
pub(crate) fn exercise_decoder(seed: &[u8], rounds: usize, mut decode: impl FnMut(&[u8])) {
    let mut state = 0xa3bd_17e0_76af_21c9u64;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state as usize
    };
    decode(&[]);
    decode(seed);
    for _ in 0..rounds {
        let random: Vec<u8> = (0..next() % 512).map(|_| next() as u8).collect();
        decode(&random);
        let mut changed = seed.to_vec();
        for _ in 0..=next() % 8 {
            changed[next() % seed.len()] ^= 1 << (next() % 8);
        }
        decode(&changed);
        decode(&changed[..next() % seed.len()]);
    }
}
