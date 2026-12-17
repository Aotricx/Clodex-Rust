//! In-house HTTP/1.1 server and client reproducing the parts of Go's
//! `net/http`, `net/url` and `mime` that Clodex depends on. Blocking I/O on
//! std threads; no third-party code.
//!
//! Server:
//! ```
//! use clodex::http::{ResponseWriter, Server, ServerConfig, ServerRequest};
//! use std::io::Write;
//! use std::time::Duration;
//!
//! let server = Server::new(
//!     |request: &mut ServerRequest, writer: &mut ResponseWriter| {
//!         writer.headers().set("Content-Type", "text/event-stream");
//!         let _ = write!(writer, "data: {}\n\n", request.url.path);
//!         let _ = writer.flush(); // Sent now; the body becomes chunked.
//!     },
//!     ServerConfig {
//!         read_header_timeout: Duration::from_secs(10),
//!         ..ServerConfig::default()
//!     },
//! );
//! let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
//! let address = listener.local_addr()?;
//! let serving = server.clone();
//! let thread = std::thread::spawn(move || serving.serve(listener));
//!
//! // Client:
//! use clodex::http::{Client, Request};
//! use std::io::Read;
//! let request = Request::new("POST", &format!("http://{address}/hello"))?
//!     .header("Content-Type", "application/json")
//!     .body("{}")
//!     .timeout(Duration::from_secs(5));
//! let mut response = Client::default().send(request)?;
//! assert_eq!(response.status, 200);
//! let mut text = String::new();
//! response.body.read_to_string(&mut text)?;
//! assert_eq!(text, "data: /hello\n\n");
//!
//! server.shutdown(Duration::from_secs(10))?;
//! thread.join().unwrap()?;
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

pub mod client;
pub mod flate;
pub mod headers;
pub mod mime;
pub mod net;
pub mod proxy;
pub mod server;
pub mod sse;
pub mod status;
pub mod testing;
pub mod url;
mod wire;

#[cfg(test)]
mod tests;

pub use client::{
    Body, Client, Connector, Error, ErrorKind, Request, RequestBody, Response, RoundTripper,
    Transport, TransportConfig, body_error_kind,
};
pub use headers::{Headers, canonical_header_key};
pub use mime::{detect_content_type, parse_media_type};
pub use net::{DefaultConnector, Stream, TcpConnector};
pub use proxy::ProxyConfig;
pub use server::{
    Handler, MaxBytesError, ResponseWriter, Server, ServerConfig, ServerRequest, ShutdownTimeout,
    check_cross_origin,
};
pub use status::status_text;
pub use url::{Url, Userinfo};
