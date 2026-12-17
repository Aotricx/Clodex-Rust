//! Loopback-only Anthropic HTTP surface.
use crate::{
    anthropic::{self, ErrorDetail, ErrorResponse, RequestError},
    catalog, codexwire, crypto,
    encoding::hex_encode,
    http::{self, ResponseWriter as Writer, ServerRequest as Request},
    json::{self, Value},
    model, redact, requestprep, status, tokenizer, upstream,
    util::{self, Cancel},
};
use std::{
    fmt,
    io::{self, Cursor, Read, Write},
    net::{SocketAddr, TcpListener},
    sync::Arc,
    time::Duration,
};
mod messages;
pub use messages::{MessagesOptions, MessagesService};
mod models;
pub use models::*;
#[derive(Debug)]
pub enum Error {
    Canceled,
    Message(String),
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Canceled => f.write_str("context canceled"),
            Self::Message(msg) => f.write_str(msg),
        }
    }
}
impl std::error::Error for Error {}
pub type Ready = Box<dyn FnOnce(SocketAddr) + Send>;
pub fn serve(
    ctx: Option<&Cancel>,
    port: i64,
    handler: Option<Box<dyn http::Handler>>,
    ready: Option<Ready>,
) -> Result<(), Error> {
    let ctx = ctx.ok_or_else(|| Error::Message("serve Clodex: nil context".into()))?;
    ctx.check().map_err(|_| Error::Canceled)?;
    let port = u16::try_from(port).map_err(|_| {
        Error::Message(format!(
            "serve Clodex: port must be between 0 and 65535, got {port}"
        ))
    })?;
    let handler = handler.ok_or_else(|| Error::Message("serve Clodex: nil HTTP handler".into()))?;
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port)).map_err(|e| {
        Error::Message(format!(
            "serve Clodex: bind loopback: listen tcp4 127.0.0.1:{port}: bind: {}",
            crate::auth::fsutil::error_text(&e)
        ))
    })?;
    if let Some(f) = ready {
        f(listener
            .local_addr()
            .map_err(|e| Error::Message(crate::errno::error_text(&e)))?)
    }
    let server = http::Server::new(guard(handler), server_config(ctx));
    let stop = ctx.child();
    std::thread::scope(|s| {
        let shutdown = s.spawn(|| {
            stop.wait();
            if ctx.is_cancelled() {
                server
                    .shutdown(Duration::from_secs(10))
                    .map_err(|e| Error::Message(format!("serve Clodex: graceful shutdown: {e}")))?
            }
            Ok::<_, Error>(())
        });
        let result = server.serve(listener);
        stop.cancel();
        shutdown.join().unwrap()?;
        result
            .map_err(|e| Error::Message(format!("serve Clodex: {}", crate::errno::error_text(&e))))
    })
}
fn server_config(ctx: &Cancel) -> http::ServerConfig {
    http::ServerConfig {
        base: ctx.clone(),
        read_timeout: Duration::ZERO,
        read_header_timeout: Duration::from_secs(10),
        idle_timeout: Duration::from_secs(120),
        max_header_bytes: 1 << 20,
        ..Default::default()
    }
}
fn guard(handler: Box<dyn http::Handler>) -> impl http::Handler {
    move |r: &mut Request, w: &mut Writer| {
        let host = r
            .host
            .split_once(':')
            .filter(|(_, p)| !p.contains([':', '[', ']']))
            .map_or(r.host.as_str(), |(h, _)| {
                h.strip_prefix('[')
                    .and_then(|h| h.strip_suffix(']'))
                    .unwrap_or(h)
            });
        if host != "127.0.0.1" && !host.eq_ignore_ascii_case("localhost") {
            error(
                w,
                403,
                "permission_error",
                "Clodex requires a loopback host",
            )
        } else if http::check_cross_origin(r).is_err() {
            error(
                w,
                403,
                "permission_error",
                "Clodex rejected a cross-origin request",
            )
        } else {
            handler.serve(r, w)
        }
    }
}
pub trait CatalogResolver: Send + Sync {
    fn resolve(&self, c: &Cancel, offline: bool) -> Result<catalog::Resolution, String>;
}
impl CatalogResolver for catalog::Manager {
    fn resolve(&self, c: &Cancel, offline: bool) -> Result<catalog::Resolution, String> {
        if offline {
            self.resolve_offline(c)
        } else {
            self.resolve(c)
        }
        .map_err(|e| e.to_string())
    }
}
pub trait RequestCounter: Send + Sync {
    fn count(&self, r: &codexwire::Request) -> Result<usize, String>;
}
impl RequestCounter for tokenizer::Counter {
    fn count(&self, r: &codexwire::Request) -> Result<usize, String> {
        self.count_request(r).map_err(|e| e.to_string())
    }
}
type BeforeStatus = Box<dyn Fn(&Cancel) -> Result<(), String> + Send + Sync>;
#[derive(Default)]
pub struct Options {
    pub version: String,
    pub auth_store_id: String,
    pub status: Option<Arc<status::State>>,
    pub catalog: Option<Arc<dyn CatalogResolver>>,
    pub counter: Option<Arc<dyn RequestCounter>>,
    pub default_model: String,
    pub default_model_explicit: bool,
    pub messages: Option<Box<dyn http::Handler>>,
    pub before_status: Option<BeforeStatus>,
}
/// Required dependencies are checked once at construction, before binding.
pub struct Handler {
    version: String,
    auth_store_id: String,
    status: Arc<status::State>,
    catalog: Arc<dyn CatalogResolver>,
    counter: Arc<dyn RequestCounter>,
    default_model: String,
    default_model_explicit: bool,
    messages: Box<dyn http::Handler>,
    before_status: Option<BeforeStatus>,
    max_body: i64,
}

impl Handler {
    pub fn new(o: Options) -> Result<Self, Error> {
        let required =
            |name: &str| Error::Message(format!("create Clodex handler: {name} is required"));
        if o.version.trim().is_empty() {
            return Err(required("version"));
        }
        let status = o.status.ok_or_else(|| required("status state"))?;
        let catalog = o.catalog.ok_or_else(|| required("catalog resolver"))?;
        let counter = o.counter.ok_or_else(|| required("tokenizer"))?;
        if o.default_model.trim().is_empty() {
            return Err(required("default model"));
        }
        let messages = o.messages.ok_or_else(|| required("messages handler"))?;
        status.set_version(&o.version);
        Ok(Self {
            status,
            catalog,
            counter,
            messages,
            version: o.version,
            auth_store_id: o.auth_store_id,
            default_model: o.default_model,
            default_model_explicit: o.default_model_explicit,
            before_status: o.before_status,
            max_body: 32 << 20,
        })
    }
}

impl http::Handler for Handler {
    fn serve(&self, r: &mut Request, w: &mut Writer) {
        let state = &self.status;
        w.headers().set("Clodex-Version", &self.version);
        w.headers().set("Cache-Control", "no-store");
        let path = r.url.path.as_str();
        let head = r.method == "HEAD";
        let id = path
            .strip_prefix("/v1/models/")
            .filter(|s| !s.is_empty() && !s.contains('/'));
        let post = matches!(path, "/v1/messages" | "/v1/messages/count_tokens");
        if !post && id.is_none() && !matches!(path, "/healthz" | "/status" | "/v1/models") {
            return missing(w, head);
        }
        let allowed = if post {
            r.method == "POST"
        } else {
            head || r.method == "GET"
        };
        if !allowed {
            w.headers()
                .set("Allow", if post { "POST" } else { "GET, HEAD" });
            return error(
                w,
                405,
                "invalid_request_error",
                &format!("method {} is not allowed for {path}", r.method),
            );
        }
        match path {
            "/healthz" => write_json(
                w,
                200,
                json::obj([
                    ("auth_store", (&self.auth_store_id).into()),
                    ("service", "clodex".into()),
                    ("status", "ok".into()),
                    ("version", (&self.version).into()),
                ]),
                head,
            ),
            "/status" => {
                if let Some(f) = &self.before_status
                    && let Err(e) = f(r.cancel())
                {
                    return api(w, 503, e);
                }
                write_json(w, 200, state.snapshot().to_json(), head)
            }
            _ if post => {
                let messages = path == "/v1/messages";
                if !http::parse_media_type(r.headers.get_str("Content-Type"))
                    .is_ok_and(|(m, _)| m == "application/json")
                {
                    return error(
                        w,
                        400,
                        "invalid_request_error",
                        "Content-Type must be application/json",
                    );
                }
                if r.content_length > self.max_body {
                    return too_large(w);
                }
                r.limit_body(self.max_body as u64);
                if r.content_length < 0 {
                    let Some(body) = read_body(r, w) else { return };
                    r.content_length = body.len() as i64;
                    r.set_body(Cursor::new(body));
                }
                if messages {
                    let _session = state.begin_session();
                    self.messages.serve(r, w);
                    return;
                }
                let Some(body) = read_body(r, w) else { return };
                let decoded = match anthropic::decode_count_tokens_request(&body) {
                    Ok(v) => v,
                    Err(e) => return request_error(w, e),
                };
                let Some((p, _)) = prepare(
                    r,
                    w,
                    &decoded,
                    Pipeline {
                        catalog: self.catalog.as_ref(),
                        state,
                        model: &self.default_model,
                        explicit: self.default_model_explicit,
                    },
                    true,
                    random16,
                ) else {
                    return;
                };
                match self.counter.count(&p.translation.request) {
                    Ok(n) => write_json(
                        w,
                        200,
                        json::obj([("input_tokens", (n as i64).into())]),
                        false,
                    ),
                    Err(e) => api(w, 500, e),
                }
            }
            _ => {
                let res = match self.catalog.resolve(r.cancel(), false) {
                    Ok(v) => v,
                    Err(e) => {
                        return write_json(
                            w,
                            503,
                            envelope("api_error", &redact::text(&e)).to_json(),
                            head && id.is_some(),
                        );
                    }
                };
                state.set_catalog(res.source.to_string(), res.catalog.fetched_at);
                if let Some(id) = id {
                    match expand_models(&res.catalog).into_iter().find(|m| m.id == id) {
                        Some(m) => write_json(w, 200, m.to_json(), head),
                        None => missing(w, head),
                    }
                } else {
                    match list_models(&res.catalog, &r.url.query()) {
                        Ok(list) => write_json(w, 200, list.to_json(), head),
                        Err(e) => request_error(w, e),
                    }
                }
            }
        }
    }
}
struct Pipeline<'a> {
    catalog: &'a dyn CatalogResolver,
    state: &'a status::State,
    model: &'a str,
    explicit: bool,
}
fn prepare(
    r: &Request,
    w: &mut Writer,
    decoded: &anthropic::MessageRequest,
    p: Pipeline<'_>,
    offline: bool,
    random: impl FnOnce() -> Result<[u8; 16], String>,
) -> Option<(requestprep::Prepared, upstream::Session)> {
    let res = p
        .catalog
        .resolve(r.cancel(), offline)
        .map_err(|e| api(w, 503, e))
        .ok()?;
    if !offline {
        p.state
            .set_catalog(res.source.to_string(), res.catalog.fetched_at)
    }
    let mut session = session(r.headers.get_str("x-claude-code-session-id"), random)
        .map_err(|e| api(w, 500, e))
        .ok()?;
    let invalid = |e: String| error(w, 400, "invalid_request_error", &redact::text(&e));
    let prepared = model::resolve_configured_default(&res.catalog, p.model, p.explicit)
        .map_err(|e| e.to_string())
        .and_then(|m| {
            requestprep::prepare(&res.catalog, decoded, &m, &session.thread_id)
                .map_err(|e| e.to_string())
        })
        .map_err(invalid)
        .ok()?;
    for warning in &prepared.translation.warnings {
        p.state.record_warnings(&warning.kind, warning.count as i64)
    }
    session.catalog_scope = res.catalog.cache_scope;
    Some((prepared, session))
}
/// Read a whole random value, preserving Go's EOF / unexpected EOF distinction.
pub(crate) fn entropy<const N: usize>(
    reader: Option<&mut Box<dyn Read + Send>>,
) -> io::Result<[u8; N]> {
    let mut buf = [0; N];
    let Some(reader) = reader else {
        crypto::fill_random(&mut buf);
        return Ok(buf);
    };
    let mut offset = 0;
    while offset < N {
        match reader.read(&mut buf[offset..]) {
            Ok(0) => {
                return Err(io::Error::other(if offset == 0 {
                    "EOF"
                } else {
                    "unexpected EOF"
                }));
            }
            Ok(n) => offset += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(buf)
}
fn random16() -> Result<[u8; 16], String> {
    entropy(None).map_err(|e| e.to_string())
}

fn uuid(mut b: [u8; 16], version: u8) -> String {
    b[6] = b[6] & 15 | version;
    b[8] = b[8] & 63 | 128;
    let s = hex_encode(b);
    format!(
        "{}-{}-{}-{}-{}",
        &s[..8],
        &s[8..12],
        &s[12..16],
        &s[16..20],
        &s[20..]
    )
}
fn derived(s: String) -> String {
    uuid(crypto::sha256(s)[..16].try_into().unwrap(), 0x50)
}
fn session(
    header: &str,
    random: impl FnOnce() -> Result<[u8; 16], String>,
) -> Result<upstream::Session, String> {
    let s = header.trim();
    let session_id = if s.is_empty() {
        uuid(
            random().map_err(|e| format!("generate upstream session ID: {e}"))?,
            0x40,
        )
    } else if s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
    {
        s.to_ascii_lowercase()
    } else {
        derived(format!("clodex-session\0{s}"))
    };
    Ok(upstream::Session {
        thread_id: derived(format!("clodex-thread\0{session_id}")),
        session_id,
        ..Default::default()
    })
}
fn read_body(r: &mut Request, w: &mut Writer) -> Option<Vec<u8>> {
    let mut data = vec![];
    if let Err(e) = r.body().read_to_end(&mut data) {
        if http::MaxBytesError::from_io(&e).is_some() {
            too_large(w)
        } else if r.content_length < 0 {
            error(w, 400, "invalid_request_error", "request body is invalid")
        } else {
            // With a declared length the JSON decoder sees the read error itself.
            let prefix = match json::decode_next(&data, 0) {
                Ok((_, end)) => match json::decode_next(&data, end) {
                    Ok(_) | Err(json::DecodeError::Syntax(_)) => return Some(data),
                    _ => "body has invalid trailing data",
                },
                Err(json::DecodeError::Syntax(_)) => return Some(data),
                _ => "body must contain valid JSON",
            };
            error(w, 400, "invalid_request_error", &format!("{prefix}: {e}"))
        }
        return None;
    }
    Some(data)
}
fn too_large(w: &mut Writer) {
    error(
        w,
        413,
        "request_too_large",
        "request body exceeds the maximum allowed size",
    )
}
fn missing(w: &mut Writer, head: bool) {
    write_json(
        w,
        404,
        envelope("not_found_error", "requested Clodex endpoint was not found").to_json(),
        head,
    )
}
fn envelope(kind: &str, msg: &str) -> ErrorResponse {
    ErrorResponse {
        r#type: "error".into(),
        error: ErrorDetail {
            r#type: kind.into(),
            message: msg.into(),
        },
    }
}
fn error(w: &mut Writer, status: u16, kind: &str, msg: &str) {
    write_json(w, status, envelope(kind, msg).to_json(), false)
}
fn api(w: &mut Writer, status: u16, e: impl fmt::Display) {
    error(w, status, "api_error", &redact::text(&e.to_string()))
}
fn request_error(w: &mut Writer, e: RequestError) {
    write_json(w, e.status_code, e.response.to_json(), false)
}
fn write_json(w: &mut Writer, status: u16, v: Value, head: bool) {
    w.headers().set("Content-Type", "application/json");
    w.write_header(status);
    if !head {
        let _ = w.write_all(json::to_string(&v).as_bytes());
    }
}

#[cfg(test)]
mod tests;

pub(crate) fn sync_retry_status(state: &status::State, s: crate::retry::Snapshot) {
    state.set_remaining_retry_budget(i64::from(s.remaining_budget));
    state.set_circuit(status::CircuitState {
        open: s.state == crate::retry::State::Open,
        failures: i64::from(s.failures),
        open_until: s.open_until,
    })
}
