//! Port of Go package `internal/upstream`: calls the one supported backend, ChatGPT Codex
//! Responses, over authenticated HTTP with an SSE response body.
//!
//! [`Client::stream`] sends one stateless full-history request with the pinned Codex CLI
//! headers, recovers from exactly one HTTP 401 through [`auth::Coordinator`], and returns the
//! response with its body unread so the caller can feed it to `codexstream::Parser`.
//! Non-success exchanges (and, with `debug_wire`, every exchange) are written as redacted
//! wire dumps.
//!
//! Go's client negotiates HTTP/2 with the backend; this one speaks HTTP/1.1. Every header is
//! sent with the same name and value (Go canonicalizes the names on HTTP/1.1 and lowercases
//! them on HTTP/2; the backend treats them case-insensitively). None of the pinned headers is
//! HTTP/2-specific.

use std::fmt;
use std::fs::OpenOptions;
use std::io::{self, Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use crate::auth::fsutil::{PathError, mkdir_all};
use crate::auth::{self, AuthError, Credentials};
use crate::catalog;
use crate::codexwire::{self, ReasoningContext};
use crate::http::{self, Body, Headers, Request, Response, Transport, TransportConfig, Url};
use crate::json::{self, Map, Value};
use crate::redact::{self, go_lossy};
use crate::util::{Cancel, go_quote, unix_parts};

pub const DEFAULT_ENDPOINT: &str = "https://chatgpt.com/backend-api/codex/responses";
pub const CODEX_PROTOCOL_VERSION: &str = catalog::CLIENT_VERSION;
const DEFAULT_ORIGINATOR: &str = "codex_cli_rs";
const DEFAULT_PRODUCT_VERSION: &str = "0.1.0";
const MAX_DUMP_BODY_BYTES: usize = 32 << 20;

/// Stable per-Claude-conversation identifiers. `thread_id` is also the pinned
/// x-client-request-id and should be reused across tool turns.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Session {
    pub session_id: String,
    pub thread_id: String,
    /// Pins all attempts for a turn to its original credentials.
    pub catalog_scope: String,
}

/// Marks credential load/refresh failures so orchestration can fail fast with Anthropic's
/// authentication_error instead of retrying them as transient network faults.
#[derive(Debug, Clone, Default)]
pub struct AuthenticationError {
    err: Option<Arc<dyn std::error::Error + Send + Sync>>,
}

impl AuthenticationError {
    pub fn new(err: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> Self {
        AuthenticationError {
            err: Some(Arc::from(err.into())),
        }
    }

    /// The underlying auth failure, when it came from the coordinator.
    pub fn auth_error(&self) -> Option<&AuthError> {
        self.err.as_deref()?.downcast_ref::<AuthError>()
    }
}

impl From<AuthError> for AuthenticationError {
    fn from(err: AuthError) -> Self {
        AuthenticationError::new(err)
    }
}

impl fmt::Display for AuthenticationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.err {
            None => f.write_str("ChatGPT OAuth authentication failed"),
            Some(err) => f.write_str(&redact::text(&err.to_string())),
        }
    }
}

impl std::error::Error for AuthenticationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.err
            .as_deref()
            .map(|err| err as &(dyn std::error::Error + 'static))
    }
}

/// Why [`Client::stream`] returned no response.
#[derive(Debug, Clone)]
pub enum Error {
    /// A failure Go reports with `errors.New`/`fmt.Errorf`.
    Message(String),
    /// Go `*AuthenticationError`.
    Authentication(AuthenticationError),
    /// The HTTP exchange failed (Go's error from `http.Client.Do`), unchanged.
    Transport {
        source: http::Error,
        /// The caller's deadline passed (Go `context.DeadlineExceeded`).
        deadline_exceeded: bool,
    },
}

impl Error {
    fn message(text: impl Into<String>) -> Self {
        Error::Message(text.into())
    }

    /// Go `errors.As(err, &*AuthenticationError)`.
    pub fn authentication(&self) -> Option<&AuthenticationError> {
        match self {
            Error::Authentication(err) => Some(err),
            _ => None,
        }
    }

    /// Go `errors.Is(err, context.Canceled)`.
    pub fn is_canceled(&self) -> bool {
        match self {
            Error::Transport { source, .. } => source.is_cancelled(),
            Error::Authentication(err) => err.auth_error().is_some_and(AuthError::is_canceled),
            Error::Message(_) => false,
        }
    }

    /// Go `errors.Is(err, context.DeadlineExceeded)`.
    pub fn is_deadline_exceeded(&self) -> bool {
        match self {
            Error::Transport {
                deadline_exceeded, ..
            } => *deadline_exceeded,
            Error::Authentication(err) => err
                .auth_error()
                .is_some_and(AuthError::is_deadline_exceeded),
            Error::Message(_) => false,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Message(text) => f.write_str(text),
            Error::Authentication(err) => fmt::Display::fmt(err, f),
            Error::Transport { source, .. } => fmt::Display::fmt(source, f),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Message(_) => None,
            Error::Authentication(err) => Some(err),
            Error::Transport { source, .. } => Some(source),
        }
    }
}

impl From<AuthenticationError> for Error {
    fn from(err: AuthenticationError) -> Self {
        Error::Authentication(err)
    }
}

/// A diagnostic persistence failure, reported through [`Client::on_dump_error`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DumpError(String);

impl DumpError {
    fn new(text: impl Into<String>) -> Self {
        DumpError(text.into())
    }
}

impl fmt::Display for DumpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for DumpError {}

/// Receives diagnostic persistence failures. It may be called concurrently, and from the
/// thread that finishes reading or drops a debug-captured response body.
pub type DumpErrorHandler = Arc<dyn Fn(&DumpError) + Send + Sync>;

/// The concrete authenticated ChatGPT Codex HTTP/SSE transport. `endpoint` exists only for
/// loopback capture/tests; production uses [`DEFAULT_ENDPOINT`].
#[derive(Default)]
pub struct Client {
    /// `None`: a pooled transport with the Codex timeouts, created once per client.
    pub http_client: Option<http::Client>,
    pub auth: Option<auth::Coordinator>,
    /// Empty: [`DEFAULT_ENDPOINT`].
    pub endpoint: String,
    /// Empty: `<user cache dir>/clodex/wire`.
    pub dump_dir: PathBuf,
    pub debug_wire: bool,
    pub on_dump_error: Option<DumpErrorHandler>,

    dump_sequence: Arc<AtomicU64>,
    default_http: OnceLock<http::Client>,
}

/// The parts of a sent request a wire dump records.
#[derive(Debug, Clone)]
struct DumpRequest {
    url: String,
    headers: Headers,
}

impl DumpRequest {
    fn of(request: &Request) -> Self {
        DumpRequest {
            url: request.url.to_string(),
            headers: request.headers.clone(),
        }
    }
}

/// The parts of a received response a wire dump records.
#[derive(Debug, Clone)]
struct DumpResponse {
    status: u16,
    headers: Headers,
}

impl DumpResponse {
    fn of(response: &Response) -> Self {
        DumpResponse {
            status: response.status,
            headers: response.headers.clone(),
        }
    }
}

/// Where and how dumps are written; detached from the client so a debug-captured body can
/// write its dump after `stream` returned.
#[derive(Clone)]
struct Dumper {
    dir: PathBuf,
    on_error: Option<DumpErrorHandler>,
    sequence: Arc<AtomicU64>,
}

impl Client {
    /// Sends one stateless full-history Responses request. Auth handles one forced refresh
    /// and retry on HTTP 401 before the response is returned. Non-2xx responses are returned
    /// as `Ok` with their body intact.
    pub fn stream(
        &self,
        cancel: &Cancel,
        session: &Session,
        request: &codexwire::Request,
    ) -> Result<Response, Error> {
        self.stream_until(cancel, None, session, request)
    }

    /// [`stream`](Self::stream) bounded by a deadline that covers the response body too
    /// (Go `context.WithDeadline`).
    pub fn stream_until(
        &self,
        cancel: &Cancel,
        deadline: Option<Instant>,
        session: &Session,
        request: &codexwire::Request,
    ) -> Result<Response, Error> {
        let Some(coordinator) = &self.auth else {
            return Err(Error::message("call Codex: auth coordinator is nil"));
        };
        let endpoint = self.endpoint_url()?;
        if session.session_id.trim().is_empty() || session.thread_id.trim().is_empty() {
            return Err(Error::message(
                "call Codex: session and thread IDs are required",
            ));
        }
        let body = request.marshal().into_bytes();

        let mut credentials = coordinator
            .ensure(cancel)
            .map_err(|err| Error::Authentication(err.into()))?;
        let scope = if session.catalog_scope.is_empty() {
            credentials.catalog_scope().to_owned()
        } else {
            session.catalog_scope.clone()
        };
        let attempt =
            |credentials: &Credentials| -> (Option<DumpRequest>, Result<Response, Error>) {
                if credentials.catalog_scope() != scope {
                    let err = AuthenticationError::new(
                        "the Codex account or plan changed during the request. Start a new turn",
                    );
                    return (None, Err(Error::Authentication(err)));
                }
                let mut http_request = match Request::new("POST", &endpoint.to_string()) {
                    Ok(http_request) => http_request,
                    Err(err) => {
                        return (
                            None,
                            Err(Error::message(format!("create Codex request: {err}"))),
                        );
                    }
                };
                http_request.body = body.clone().into();
                http_request.cancel = Some(cancel.clone());
                http_request.deadline = deadline;
                set_pinned_headers(&mut http_request.headers, credentials, session, request);
                let sent = DumpRequest::of(&http_request);
                let result = self.http_client().send(http_request).map_err(|source| {
                    let deadline_exceeded =
                        source.is_timeout() && deadline.is_some_and(|at| Instant::now() >= at);
                    Error::Transport {
                        source,
                        deadline_exceeded,
                    }
                });
                (Some(sent), result)
            };

        let (mut sent, result) = attempt(&credentials);
        let mut response = match result {
            Ok(response) => response,
            Err(err) => {
                self.dump_transport_error(sent.as_ref(), &body, &err);
                return Err(err);
            }
        };
        if response.status == http::status::UNAUTHORIZED {
            if let Some(sent) = &sent {
                let dumper = self.dumper();
                let result = dumper.capture_non_success(sent, &body, &mut response);
                dumper.report(result);
            }
            response.body.close();
            drop(response);
            credentials = coordinator
                .recover_401(cancel, credentials.access_token())
                .map_err(|err| Error::Authentication(err.into()))?;
            let (retried, result) = attempt(&credentials);
            sent = retried;
            response = match result {
                Ok(response) => response,
                Err(err) => {
                    self.dump_transport_error(sent.as_ref(), &body, &err);
                    return Err(err);
                }
            };
        }
        // Every successful attempt created a request.
        let sent = sent.unwrap_or_else(|| DumpRequest {
            url: endpoint.to_string(),
            headers: Headers::new(),
        });

        if !(200..300).contains(&response.status) {
            let dumper = self.dumper();
            let result = dumper.capture_non_success(&sent, &body, &mut response);
            dumper.report(result);
            return Ok(response);
        }
        if !is_event_stream_response(&response.headers) {
            let content_type = response.headers.get_str("Content-Type").to_owned();
            response.status = http::status::UNSUPPORTED_MEDIA_TYPE;
            let dumper = self.dumper();
            let result = dumper.capture_non_success(&sent, &body, &mut response);
            dumper.report(result);
            response.body.close();
            let explanation = format!(
                r#"{{"error":{{"type":"api_error","message":"unexpected Codex content type {}, want text/event-stream"}}}}"#,
                go_quote(&content_type)
            );
            response.content_length = explanation.len() as i64;
            response.body = Body::from(explanation);
            return Ok(response);
        }
        if self.debug_wire {
            let dumper = self.dumper();
            let snapshot = DumpResponse::of(&response);
            let inner = std::mem::replace(&mut response.body, Body::empty());
            response.body = Body::from_reader(CapturingBody::new(
                inner,
                MAX_DUMP_BODY_BYTES,
                Box::new(move |captured, truncated| {
                    let result = dumper.write_dump(
                        Some(&sent),
                        &body,
                        Some(&snapshot),
                        &captured,
                        truncated,
                    );
                    dumper.report(result);
                }),
            ));
        }
        Ok(response)
    }

    /// Persists one redacted wire pair for a retry decided after a successful HTTP response,
    /// such as an empty semantic completion. Diagnostic failures are reported through
    /// `on_dump_error` and never replace the real turn.
    pub fn dump_retry(
        &self,
        session: &Session,
        request: &codexwire::Request,
        reason: &str,
        attempt: i64,
        event: &[u8],
    ) {
        let dumper = self.dumper();
        let endpoint = match self.endpoint_url() {
            Ok(endpoint) => endpoint,
            Err(err) => return dumper.report(Err(DumpError::new(err.to_string()))),
        };
        let body = request.marshal().into_bytes();
        let http_request = match Request::new("POST", &endpoint.to_string()) {
            Ok(http_request) => http_request,
            Err(err) => {
                return dumper.report(Err(DumpError::new(format!(
                    "create semantic retry request dump: {err}"
                ))));
            }
        };
        let mut headers = Headers::new();
        headers.set("originator", DEFAULT_ORIGINATOR);
        headers.set("version", CODEX_PROTOCOL_VERSION);
        headers.set("session-id", session.session_id.as_str());
        headers.set("thread-id", session.thread_id.as_str());
        headers.set("x-client-request-id", session.thread_id.as_str());
        headers.set("Content-Type", "application/json");
        let sent = DumpRequest {
            url: http_request.url.to_string(),
            headers,
        };
        let mut response_headers = Headers::new();
        response_headers.set("Content-Type", "application/json");
        response_headers.set("X-Clodex-Retry-Reason", redact::text(reason));
        response_headers.set("X-Clodex-Retry-Attempt", attempt.to_string());
        let response = DumpResponse {
            status: 0,
            headers: response_headers,
        };
        let result = dumper.write_dump(Some(&sent), &body, Some(&response), event, false);
        dumper.report(result);
    }

    fn endpoint_url(&self) -> Result<Url, Error> {
        let value = if self.endpoint.is_empty() {
            DEFAULT_ENDPOINT
        } else {
            self.endpoint.as_str()
        };
        let parsed = Url::parse(value)
            .map_err(|err| Error::message(format!("parse Codex endpoint: {err}")))?;
        if parsed.user.is_some() || !parsed.raw_query.is_empty() || !parsed.fragment.is_empty() {
            return Err(Error::message(
                "parse Codex endpoint: credentials, query, and fragment are forbidden",
            ));
        }
        let production = parsed.scheme == "https"
            && parsed.host.eq_ignore_ascii_case("chatgpt.com")
            && parsed.path == "/backend-api/codex/responses";
        if !production && !is_loopback_host(parsed.hostname()) {
            return Err(Error::message(
                "parse Codex endpoint: HTTPS chatgpt.com endpoint required; only loopback test endpoints may use HTTP",
            ));
        }
        if parsed.scheme != "http" && parsed.scheme != "https" {
            return Err(Error::message(
                "parse Codex endpoint: HTTP or HTTPS scheme required",
            ));
        }
        if parsed.host.is_empty() {
            return Err(Error::message("parse Codex endpoint: host is required"));
        }
        Ok(parsed)
    }

    fn http_client(&self) -> &http::Client {
        if let Some(client) = &self.http_client {
            return client;
        }
        self.default_http.get_or_init(|| {
            // Go also sets a 30-second TCP keep-alive and ForceAttemptHTTP2.
            http::Client::new(Transport::new(TransportConfig {
                dial_timeout: Duration::from_secs(10),
                tls_handshake_timeout: Duration::from_secs(10),
                response_header_timeout: Duration::from_secs(60),
                idle_conn_timeout: Duration::from_secs(90),
                max_idle_conns: 100,
                max_idle_conns_per_host: 32,
                ..TransportConfig::default()
            }))
        })
    }

    fn dumper(&self) -> Dumper {
        Dumper {
            dir: self.dump_dir.clone(),
            on_error: self.on_dump_error.clone(),
            sequence: Arc::clone(&self.dump_sequence),
        }
    }

    fn dump_transport_error(
        &self,
        request: Option<&DumpRequest>,
        request_body: &[u8],
        err: &Error,
    ) {
        // An account change can abort an attempt before a request exists.
        let Some(request) = request else {
            return;
        };
        if err.is_canceled() || err.is_deadline_exceeded() {
            return;
        }
        let dumper = self.dumper();
        let result = dumper.write_dump(
            Some(request),
            request_body,
            None,
            err.to_string().as_bytes(),
            false,
        );
        dumper.report(result);
    }

    #[cfg(test)]
    fn write_dump(
        &self,
        response: Option<&DumpResponse>,
        response_body: &[u8],
        truncated: bool,
    ) -> Result<(), DumpError> {
        self.dumper()
            .write_dump(None, &[], response, response_body, truncated)
    }
}

impl Dumper {
    fn report(&self, result: Result<(), DumpError>) {
        if let (Err(err), Some(handler)) = (result, &self.on_error) {
            handler(&err);
        }
    }

    /// Reads up to the dump limit of a failure body for the dump, leaving the whole body
    /// readable by the caller.
    fn capture_non_success(
        &self,
        request: &DumpRequest,
        request_body: &[u8],
        response: &mut Response,
    ) -> Result<(), DumpError> {
        let mut prefix = Vec::new();
        let read = (&mut response.body)
            .take(MAX_DUMP_BODY_BYTES as u64 + 1)
            .read_to_end(&mut prefix);
        let rest = std::mem::replace(&mut response.body, Body::empty());
        let truncated = prefix.len() > MAX_DUMP_BODY_BYTES;
        let captured = prefix[..prefix.len().min(MAX_DUMP_BODY_BYTES)].to_vec();
        response.body = Body::from_buffered(Cursor::new(prefix).chain(rest));
        if let Err(err) = read {
            return Err(DumpError::new(format!(
                "read Codex failure body for redacted dump: {err}"
            )));
        }
        self.write_dump(
            Some(request),
            request_body,
            Some(&DumpResponse::of(response)),
            &captured,
            truncated,
        )
    }

    fn write_dump(
        &self,
        request: Option<&DumpRequest>,
        request_body: &[u8],
        response: Option<&DumpResponse>,
        response_body: &[u8],
        truncated: bool,
    ) -> Result<(), DumpError> {
        let directory = self.directory()?;
        mkdir_all(&directory)
            .map_err(|err| DumpError::new(format!("create redacted wire dump directory: {err}")))?;

        let mut request_side = Map::new();
        if let Some(request) = request {
            request_side.insert("url", redact::url(&request.url));
            if let Some(headers) = headers_json(&request.headers) {
                request_side.insert("headers", headers);
            }
        }
        let request_text = redact_body(request_body, "application/json");
        if !request_text.is_empty() {
            request_side.insert("body", request_text);
        }

        let mut response_side = Map::new();
        let mut content_type = String::new();
        if let Some(response) = response {
            if response.status != 0 {
                response_side.insert("status", i64::from(response.status));
            }
            if let Some(headers) = headers_json(&response.headers) {
                response_side.insert("headers", headers);
            }
            content_type = response.headers.get_str("Content-Type").to_owned();
            if (200..300).contains(&response.status) && is_event_stream_response(&response.headers)
            {
                content_type = "text/event-stream".to_owned();
            }
        }
        // A byte-limited capture can end inside a credential or structured field. Only
        // complete bodies are safe to pass to the redactor.
        let response_body = if truncated { &[][..] } else { response_body };
        let response_text = redact_body(response_body, &content_type);
        if !response_text.is_empty() {
            response_side.insert("body", response_text);
        }
        if truncated {
            response_side.insert("body_truncated", true);
        }

        let mut record = Map::new();
        record.insert("request", request_side);
        record.insert("response", response_side);
        let mut encoded = json::indent_json(
            &json::to_string_no_html_escape(&Value::Object(record)),
            "",
            "  ",
        );
        encoded.push('\n');

        let sequence = self.sequence.fetch_add(1, Ordering::SeqCst) + 1;
        let name = format!(
            "clodex-{}-{sequence:06}.wire.json",
            dump_timestamp(SystemTime::now())
        );
        let path = directory.join(name);
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options.open(&path).map_err(|err| {
            DumpError::new(format!(
                "create redacted wire dump: {}",
                PathError::new("open", &path, err)
            ))
        })?;
        file.write_all(encoded.as_bytes()).map_err(|err| {
            DumpError::new(format!(
                "write redacted wire dump: {}",
                PathError::new("write", &path, err)
            ))
        })
    }

    fn directory(&self) -> Result<PathBuf, DumpError> {
        if !self.dir.as_os_str().is_empty() {
            return Ok(self.dir.clone());
        }
        let cache = user_cache_dir().map_err(|err| {
            DumpError::new(format!("resolve redacted wire dump directory: {err}"))
        })?;
        Ok(cache.join("clodex").join("wire"))
    }
}

/// Go `http.Header` as JSON (`omitempty`: an empty header is omitted), redacted.
fn headers_json(headers: &Headers) -> Option<Value> {
    if headers.is_empty() {
        return None;
    }
    let pairs: Vec<(String, String)> = headers
        .iter()
        .flat_map(|(name, values)| values.iter().map(|value| (name.clone(), value.clone())))
        .collect();
    let mut map = Map::new();
    for (name, values) in headers.iter() {
        if values.is_empty() {
            // Go encodes a nil value slice as null.
            map.insert(name.as_str(), Value::Null);
        }
    }
    for (name, value) in redact::headers(&pairs) {
        match map.get_mut(&name) {
            Some(Value::Array(values)) => values.push(value.into()),
            _ => {
                map.insert(name, Value::Array(vec![value.into()]));
            }
        }
    }
    map.sort_keys();
    Some(Value::Object(map))
}

/// Go `time.Now().UTC().Format("20060102T150405.000000000Z")`.
fn dump_timestamp(now: SystemTime) -> String {
    let (_, nanos) = unix_parts(now);
    let whole: String = crate::util::format_rfc3339(now)
        .chars()
        .filter(|c| !matches!(c, '-' | ':' | 'Z'))
        .collect();
    format!("{whole}.{nanos:09}Z")
}

/// Go `os.UserCacheDir`.
fn user_cache_dir() -> Result<PathBuf, String> {
    let var = |name: &str| std::env::var_os(name).filter(|value| !value.is_empty());
    if cfg!(windows) {
        return var("LocalAppData")
            .map(PathBuf::from)
            .ok_or_else(|| "%LocalAppData% is not defined".to_owned());
    }
    if cfg!(target_os = "macos") || cfg!(target_os = "ios") {
        return var("HOME")
            .map(|home| Path::new(&home).join("Library").join("Caches"))
            .ok_or_else(|| "$HOME is not defined".to_owned());
    }
    if let Some(cache) = var("XDG_CACHE_HOME") {
        let cache = PathBuf::from(cache);
        if !cache.is_absolute() {
            return Err("path in $XDG_CACHE_HOME is relative".to_owned());
        }
        return Ok(cache);
    }
    var("HOME")
        .map(|home| Path::new(&home).join(".cache"))
        .ok_or_else(|| "neither $XDG_CACHE_HOME nor $HOME are defined".to_owned())
}

fn set_pinned_headers(
    headers: &mut Headers,
    credentials: &Credentials,
    session: &Session,
    wire: &codexwire::Request,
) {
    headers.set(
        "Authorization",
        format!("Bearer {}", credentials.access_token()),
    );
    if !credentials.account_id().is_empty() {
        headers.set("ChatGPT-Account-ID", credentials.account_id());
    }
    headers.set("originator", DEFAULT_ORIGINATOR);
    headers.set("version", CODEX_PROTOCOL_VERSION);
    headers.set("session-id", session.session_id.as_str());
    headers.set("thread-id", session.thread_id.as_str());
    headers.set("x-client-request-id", session.thread_id.as_str());
    headers.set(
        "User-Agent",
        format!(
            "{DEFAULT_ORIGINATOR}/{CODEX_PROTOCOL_VERSION} ({} {}) clodex/{DEFAULT_PRODUCT_VERSION}",
            go_os(),
            go_arch()
        ),
    );
    headers.set("Accept", "text/event-stream");
    headers.set("Content-Type", "application/json");
    if wire
        .reasoning
        .as_ref()
        .is_some_and(|reasoning| reasoning.context == Some(ReasoningContext::AllTurns))
    {
        headers.set("x-openai-internal-codex-responses-lite", "true");
    }
}

/// Go's `runtime.GOOS`.
fn go_os() -> &'static str {
    match std::env::consts::OS {
        "macos" => "darwin",
        other => other,
    }
}

/// Go's `runtime.GOARCH`.
fn go_arch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "x86" => "386",
        "powerpc64" => "ppc64",
        "loongarch64" => "loong64",
        other => other,
    }
}

fn redact_body(body: &[u8], content_type: &str) -> String {
    if body.is_empty() {
        return String::new();
    }
    let content_type = content_type.to_lowercase();
    if content_type.contains("text/event-stream") {
        return go_lossy(&redact::sse(body));
    }
    // Go `bytes.TrimSpace` stops at the first invalid UTF-8 byte, as does this.
    let leading = body.utf8_chunks().next().map_or("", |chunk| chunk.valid());
    let structured = leading.trim_start().starts_with(['{', '[']);
    if structured || content_type.contains("json") || json::is_valid(body) {
        return match redact::json(body) {
            Ok(redacted) => go_lossy(&redacted),
            Err(_) => redact::MARKER.to_owned(),
        };
    }
    redact::text(&go_lossy(body))
}

/// Whether a success response carries an SSE body. The Codex backend streams `/responses`
/// without a Content-Type header at all, so an absent or empty header is accepted; a header
/// that is present must name text/event-stream, which still rejects an HTML error or JSON
/// body served 200.
fn is_event_stream_response(headers: &Headers) -> bool {
    let declared = headers.get_str("Content-Type").trim();
    if declared.is_empty() {
        return true;
    }
    http::parse_media_type(declared)
        .is_ok_and(|(media_type, _)| media_type.eq_ignore_ascii_case("text/event-stream"))
}

/// Go `strings.EqualFold(host, "localhost") || net.ParseIP(host).IsLoopback()`.
fn is_loopback_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    match host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(ip)) => ip.is_loopback(),
        Ok(std::net::IpAddr::V6(ip)) => match ip.to_ipv4_mapped() {
            Some(ip) => ip.is_loopback(),
            None => ip.is_loopback(),
        },
        Err(_) => false,
    }
}

type Finish = Box<dyn FnOnce(Vec<u8>, bool) + Send>;

/// Records up to `limit` bytes of a streamed body and hands them over once, at EOF or when
/// the body is dropped (Go `Close`). A body dropped before EOF counts as truncated.
struct CapturingBody<R> {
    inner: R,
    limit: usize,
    buffer: Vec<u8>,
    truncated: bool,
    eof: bool,
    finish: Option<Finish>,
}

impl<R: Read> CapturingBody<R> {
    fn new(inner: R, limit: usize, finish: Finish) -> Self {
        CapturingBody {
            inner,
            limit,
            buffer: Vec::new(),
            truncated: false,
            eof: false,
            finish: Some(finish),
        }
    }

    fn complete(&mut self) {
        if let Some(finish) = self.finish.take() {
            let captured = std::mem::take(&mut self.buffer);
            self.limit = 0;
            finish(captured, self.truncated);
        }
    }
}

impl<R: Read> Read for CapturingBody<R> {
    fn read(&mut self, destination: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(destination)?;
        if n > 0 && self.buffer.len() < self.limit {
            let kept = n.min(self.limit - self.buffer.len());
            self.buffer.extend_from_slice(&destination[..kept]);
            if kept < n {
                self.truncated = true;
            }
        } else if n > 0 {
            self.truncated = true;
        }
        if n == 0 && !destination.is_empty() {
            self.eof = true;
            self.complete();
        }
        Ok(n)
    }
}

impl<R> Drop for CapturingBody<R> {
    fn drop(&mut self) {
        if !self.eof {
            self.truncated = true;
        }
        if let Some(finish) = self.finish.take() {
            finish(std::mem::take(&mut self.buffer), self.truncated);
        }
    }
}

#[cfg(test)]
mod tests;
