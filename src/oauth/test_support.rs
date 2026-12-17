//! Token endpoint stand-ins for the oauth tests.

use std::io::Write;

use crate::http::testing::TestServer;
use crate::http::{Headers, ResponseWriter, ServerRequest, url};
use crate::util::Values;

/// A received request, body included.
pub struct Received {
    pub method: String,
    pub path: String,
    pub host: String,
    pub headers: Headers,
    pub body: Vec<u8>,
}

impl Received {
    pub fn form(&self) -> Values {
        url::parse_query(std::str::from_utf8(&self.body).unwrap()).0
    }
}

#[derive(Default)]
pub struct Reply {
    pub status: u16,
    pub headers: Vec<(&'static str, String)>,
    pub body: String,
}

pub fn respond(status: u16, body: impl Into<String>) -> Reply {
    Reply {
        status,
        headers: Vec::new(),
        body: body.into(),
    }
}

/// Serves `handler`; one that panics fails the client's request.
pub fn serve(handler: impl Fn(&Received) -> Reply + Send + Sync + 'static) -> TestServer {
    TestServer::new(
        move |request: &mut ServerRequest, writer: &mut ResponseWriter| {
            let mut body = Vec::new();
            request.body().read_to_end(&mut body).unwrap();
            let reply = handler(&Received {
                method: request.method.clone(),
                path: request.url.path.clone(),
                host: request.host.clone(),
                headers: request.headers.clone(),
                body,
            });
            for (name, value) in reply.headers {
                writer.headers().set(name, value);
            }
            writer.write_header(reply.status);
            // The client may stop reading early.
            let _ = writer.write_all(reply.body.as_bytes());
        },
    )
}
