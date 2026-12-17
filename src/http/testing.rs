//! Go `httptest.Server`: a handler on a real loopback socket.

use std::net::{SocketAddr, TcpListener};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use super::server::{Handler, Server, ServerConfig};

/// A server on an ephemeral 127.0.0.1 port, stopped on drop.
pub struct TestServer {
    server: Server,
    address: SocketAddr,
    thread: Option<JoinHandle<()>>,
}

impl TestServer {
    /// # Panics
    /// If no loopback port can be bound.
    pub fn new(handler: impl Handler + 'static) -> TestServer {
        TestServer::with_config(handler, ServerConfig::default())
    }

    /// # Panics
    /// If no loopback port can be bound.
    pub fn with_config(handler: impl Handler + 'static, config: ServerConfig) -> TestServer {
        let bound = TcpListener::bind("127.0.0.1:0").and_then(|l| Ok((l.local_addr()?, l)));
        let (address, listener) = match bound {
            Ok(bound) => bound,
            Err(e) => panic!("bind test server: {e}"),
        };
        let server = Server::new(handler, config);
        let serving = server.clone();
        let thread = thread::spawn(move || {
            let _ = serving.serve(listener);
        });
        TestServer {
            server,
            address,
            thread: Some(thread),
        }
    }

    /// "http://127.0.0.1:port", without a trailing slash.
    pub fn url(&self) -> String {
        format!("http://{}", self.address)
    }

    pub fn address(&self) -> SocketAddr {
        self.address
    }

    pub fn server(&self) -> &Server {
        &self.server
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        // Active requests get a moment to finish, then are cut.
        if self.server.shutdown(Duration::from_secs(2)).is_err() {
            self.server.close();
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}
