//! Live model discovery and the [`Manager`] that orders cache, live, stale cache and fallback.

use std::fmt;
use std::io::Read;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime};

use super::decode::{Slot, decode_struct};
use super::{
    BACKEND_URL, CLIENT_VERSION, Catalog, DEFAULT_TTL, Envelope, Error, ErrorKind, Source,
    Trailing, load_fallback, parse, parse_envelope, save, split_stream,
};
use crate::auth::{AuthError, Coordinator, Credentials, fsutil};
use crate::crypto::sha256;
use crate::http::{self, Url, body_error_kind};
use crate::json::Value;
use crate::oauth::Clock;
use crate::redact;
use crate::util::Cancel;

pub const MODELS_ENDPOINT: &str = "https://chatgpt.com/backend-api/codex/models";
const DISCOVERY_ORIGINATOR: &str = "codex_cli_rs";
const DISCOVERY_PRODUCT_VERSION: &str = "0.1.0";
const MAX_CATALOG_RESPONSE_BYTES: u64 = 16 << 20;
const MAX_CATALOG_ERROR_BYTES: u64 = 64 << 10;

/// The live catalog fetch deadline. Spawned `clodex serve` runs this fetch before it binds, so
/// the launcher's ready-wait must exceed it.
pub const HTTP_TIMEOUT: Duration = Duration::from_secs(10);

/// Go's `runtime.GOOS`.
pub(crate) fn go_os() -> &'static str {
    match std::env::consts::OS {
        "macos" => "darwin",
        other => other,
    }
}

/// Go's `runtime.GOARCH`.
pub(crate) fn go_arch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "x86" => "386",
        "powerpc64" => "ppc64",
        "loongarch64" => "loong64",
        other => other,
    }
}

/// One non-success response from the ChatGPT Codex model-catalog endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveryHttpError {
    pub status_code: u16,
    pub message: String,
    pub retry_after: String,
}

impl fmt::Display for DiscoveryHttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "discover Codex models: HTTP {}", self.status_code)?;
        if !self.message.is_empty() {
            write!(f, ": {}", self.message)?;
        }
        Ok(())
    }
}

impl std::error::Error for DiscoveryHttpError {}

/// Fetches the sole supported remote catalog using shared Codex OAuth state. `endpoint` is
/// configurable only for loopback tests.
#[derive(Clone, Default)]
pub struct DiscoveryClient {
    /// `None`: the shared transport with [`HTTP_TIMEOUT`]. Redirects are never followed.
    pub http_client: Option<http::Client>,
    pub auth: Option<Coordinator>,
    /// "": [`MODELS_ENDPOINT`].
    pub endpoint: String,
    pub now: Option<Clock>,
}

enum AttemptError {
    Auth(AuthError),
    Http(http::Error),
    Create(String),
}

impl From<AuthError> for AttemptError {
    fn from(error: AuthError) -> Self {
        AttemptError::Auth(error)
    }
}

impl DiscoveryClient {
    /// Retrieves, stamps and validates the live models response. The coordinator performs at
    /// most one forced refresh and retry after an HTTP 401.
    pub fn fetch(&self, cancel: &Cancel) -> Result<Catalog, Error> {
        cancel.check().map_err(|_| Error::canceled())?;
        let Some(coordinator) = &self.auth else {
            return Err(Error::new("discover Codex models: auth coordinator is nil"));
        };
        let endpoint = self.endpoint_url()?.to_string();
        let client = self.http_client();
        let mut scope = String::new();
        let result = coordinator.run(cancel, |attempt: &Cancel, credentials: &Credentials| {
            let request = http::Request::new("GET", &endpoint).map_err(|e| {
                AttemptError::Create(format!("discover Codex models: create request: {e}"))
            })?;
            let request = set_discovery_headers(request.cancel(attempt), credentials);
            scope = credentials.catalog_scope().to_owned();
            client.send(request).map_err(AttemptError::Http)
        });
        let mut response = result.map_err(|error| {
            let (message, canceled) = match error {
                AttemptError::Auth(e) => (e.to_string(), e.is_canceled()),
                AttemptError::Http(e) => (e.to_string(), e.is_cancelled()),
                AttemptError::Create(e) => (e, false),
            };
            Error {
                message: format!("discover Codex models: request failed: {message}"),
                kind: if canceled {
                    ErrorKind::Canceled
                } else {
                    ErrorKind::Other
                },
            }
        })?;
        let success = (200..300).contains(&response.status);
        let limit = if success {
            MAX_CATALOG_RESPONSE_BYTES
        } else {
            MAX_CATALOG_ERROR_BYTES
        };
        let mut body = Vec::new();
        if let Err(e) = (&mut response.body).take(limit + 1).read_to_end(&mut body) {
            return Err(Error {
                message: format!("discover Codex models: read response: {e}"),
                kind: if body_error_kind(&e) == http::ErrorKind::Cancelled {
                    ErrorKind::Canceled
                } else {
                    ErrorKind::Other
                },
            });
        }
        if body.len() as u64 > limit {
            return Err(Error::new(format!(
                "discover Codex models: response exceeds {limit} bytes"
            )));
        }
        if !success {
            let error = DiscoveryHttpError {
                status_code: response.status,
                message: discovery_error_message(&body),
                retry_after: response.headers.get_str("Retry-After").to_owned(),
            };
            return Err(Error {
                message: error.to_string(),
                kind: ErrorKind::Http(error),
            });
        }
        let etag = response.headers.get_str("ETag").to_owned();
        let mut catalog = parse_live_catalog(&body, self.now(), &etag)?;
        catalog.cache_scope = scope;
        Ok(catalog)
    }

    pub(super) fn endpoint_url(&self) -> Result<Url, Error> {
        let value = if self.endpoint.is_empty() {
            MODELS_ENDPOINT
        } else {
            &self.endpoint
        };
        let mut parsed = Url::parse(value)
            .map_err(|e| Error::new(format!("discover Codex models: parse endpoint: {e}")))?;
        if parsed.user.is_some() || !parsed.raw_query.is_empty() || !parsed.fragment.is_empty() {
            return Err(Error::new(
                "discover Codex models: endpoint credentials, query, and fragment are forbidden",
            ));
        }
        if parsed.scheme != "http" && parsed.scheme != "https" {
            return Err(Error::new(
                "discover Codex models: endpoint must use HTTP or HTTPS",
            ));
        }
        if parsed.host.is_empty() {
            return Err(Error::new(
                "discover Codex models: endpoint host is required",
            ));
        }
        let production = parsed.scheme == "https"
            && parsed.host.eq_ignore_ascii_case("chatgpt.com")
            && parsed.path == "/backend-api/codex/models";
        if !production && !is_discovery_loopback(parsed.hostname()) {
            return Err(Error::new(
                "discover Codex models: exact HTTPS chatgpt.com models endpoint required; only loopback tests may override it",
            ));
        }
        let mut query = parsed.query();
        query.set("client_version", CLIENT_VERSION);
        parsed.raw_query = query.encode();
        Ok(parsed)
    }

    fn http_client(&self) -> http::Client {
        self.http_client
            .clone()
            .unwrap_or_else(|| http::Client::default().with_timeout(HTTP_TIMEOUT))
    }

    fn now(&self) -> SystemTime {
        self.now.as_ref().map_or_else(SystemTime::now, |now| now())
    }
}

fn is_discovery_loopback(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(address)) => address.is_loopback(),
        Ok(IpAddr::V6(address)) => {
            address.is_loopback() || address.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
        Err(_) => false,
    }
}

fn set_discovery_headers(request: http::Request, credentials: &Credentials) -> http::Request {
    let mut request = request.header(
        "Authorization",
        format!("Bearer {}", credentials.access_token()),
    );
    if !credentials.account_id().is_empty() {
        request = request.header("ChatGPT-Account-ID", credentials.account_id());
    }
    request
        .header("originator", DISCOVERY_ORIGINATOR)
        .header("version", CLIENT_VERSION)
        .header(
            "User-Agent",
            format!(
                "{DISCOVERY_ORIGINATOR}/{CLIENT_VERSION} ({} {}) clodex/{DISCOVERY_PRODUCT_VERSION}",
                go_os(),
                go_arch()
            ),
        )
}

/// Go `discoveryErrorMessage`: the redacted detail, message or error text of a JSON error
/// document, else the redacted trimmed body.
pub(super) fn discovery_error_message(body: &[u8]) -> String {
    let text = String::from_utf8_lossy(body);
    let mut detail = String::new();
    let mut message = String::new();
    let mut error = None;
    let decoded = decode_struct(
        &text,
        "",
        "struct { Detail string; Message string; Error interface {} }",
        &mut [
            ("detail", Slot::Str(&mut detail)),
            ("message", Slot::Str(&mut message)),
            ("error", Slot::Any(&mut error)),
        ],
    );
    if crate::json::validate(text.as_bytes()).is_ok() && decoded.is_ok() {
        if !detail.is_empty() {
            return redact::text(&detail);
        }
        if !message.is_empty() {
            return redact::text(&message);
        }
        match &error {
            Some(Value::String(value)) if !value.is_empty() => return redact::text(value),
            Some(Value::Object(map)) => {
                if let Some(Value::String(message)) = map.get("message")
                    && !message.is_empty()
                {
                    return redact::text(message);
                }
            }
            _ => {}
        }
    }
    redact::text(&text).trim().to_owned()
}

pub(super) fn parse_live_catalog(
    data: &[u8],
    fetched_at: SystemTime,
    etag: &str,
) -> Result<Catalog, Error> {
    let text = String::from_utf8_lossy(data);
    let (value, trailing) = split_stream(&text)
        .map_err(|e| Error::new(format!("discover Codex models: decode response: {e}")))?;
    let mut models = None;
    decode_struct(
        value,
        "",
        "struct { Models []json.RawMessage \"json:\\\"models\\\"\" }",
        &mut [("models", Slot::Raws(&mut models))],
    )
    .map_err(|e| Error::new(format!("discover Codex models: decode response: {e}")))?;
    match trailing {
        Trailing::None => {}
        Trailing::Value => return Err(Error::new("discover Codex models: trailing JSON value")),
        Trailing::Error(e) => {
            return Err(Error::new(format!(
                "discover Codex models: trailing response data: {e}"
            )));
        }
    }
    if models.is_none() {
        return Err(Error::new(
            "discover Codex models: response models field is required",
        ));
    }
    let wire = Envelope {
        fetched_at,
        etag: etag.to_owned(),
        client_version: CLIENT_VERSION.to_owned(),
        backend: BACKEND_URL.to_owned(),
        models,
        ..Envelope::default()
    };
    parse_envelope(wire, Source::Live)
        .map_err(|e| e.wrap("discover Codex models: validate response"))
}

/// Which catalog was selected, preserving every recoverable cache/live failure for status
/// telemetry.
#[derive(Clone, Debug, Default)]
pub struct Resolution {
    pub catalog: Catalog,
    pub source: Source,
    /// Nanoseconds (Go `time.Duration`).
    pub age: i64,
    pub cache_error: Option<Error>,
    pub live_error: Option<Error>,
}

type Outcome = Result<Resolution, Error>;

/// One live refresh that later callers for the same scope join.
struct Flight {
    scope: String,
    state: Mutex<FlightState>,
}

#[derive(Default)]
struct FlightState {
    outcome: Option<Outcome>,
    /// Cancelled to wake each waiter.
    waiters: Vec<Cancel>,
}

impl Flight {
    fn state(&self) -> MutexGuard<'_, FlightState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn finish(&self, outcome: Outcome) {
        let waiters = {
            let mut state = self.state();
            state.outcome = Some(outcome);
            std::mem::take(&mut state.waiters)
        };
        for waiter in waiters {
            waiter.cancel();
        }
    }

    /// `None` when `cancel` fired first.
    fn wait(&self, cancel: &Cancel) -> Option<Outcome> {
        let wake = cancel.child();
        {
            let mut state = self.state();
            if let Some(outcome) = &state.outcome {
                return Some(outcome.clone());
            }
            state.waiters.push(wake.clone());
        }
        wake.wait();
        if cancel.is_cancelled() {
            return None;
        }
        self.state().outcome.clone()
    }
}

#[derive(Default)]
struct ManagerState {
    flight: Option<Arc<Flight>>,
    /// One immutable parse of the disk cache. Resolve still checks the file contents, current
    /// credentials and freshness on every request.
    cache_digest: [u8; 32],
    parsed: Option<Arc<Catalog>>,
}

/// Resolves fresh cache, live discovery, stale cache, then the embedded fallback, in that
/// order. Refreshes on one Manager are coalesced.
pub struct Manager {
    pub cache_path: PathBuf,
    pub discovery: Option<DiscoveryClient>,
    /// Zero: [`DEFAULT_TTL`].
    pub ttl: Duration,
    pub now: Option<Clock>,
    state: Mutex<ManagerState>,
}

impl Manager {
    pub fn new(cache_path: impl Into<PathBuf>, discovery: Option<DiscoveryClient>) -> Manager {
        Manager {
            cache_path: cache_path.into(),
            discovery,
            ttl: Duration::ZERO,
            now: None,
            state: Mutex::default(),
        }
    }

    #[must_use]
    pub fn with_now(mut self, now: Clock) -> Manager {
        self.now = Some(now);
        self
    }

    #[must_use]
    pub fn with_ttl(mut self, ttl: Duration) -> Manager {
        self.ttl = ttl;
        self
    }

    fn state(&self) -> MutexGuard<'_, ManagerState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The best valid catalog available, without erasing the failures that caused a
    /// stale-cache or fallback selection.
    pub fn resolve(&self, cancel: &Cancel) -> Result<Resolution, Error> {
        self.resolve_with(cancel, false)
    }

    /// The current account's disk catalog, even when stale, or the embedded models. Token
    /// counting must never join or start discovery.
    pub fn resolve_offline(&self, cancel: &Cancel) -> Result<Resolution, Error> {
        self.resolve_with(cancel, true)
    }

    fn resolve_with(&self, cancel: &Cancel, offline: bool) -> Result<Resolution, Error> {
        if self
            .cache_path
            .as_os_str()
            .to_string_lossy()
            .trim()
            .is_empty()
        {
            return Err(Error::new("resolve Codex catalog: cache path is required"));
        }
        loop {
            cancel.check().map_err(|_| Error::canceled())?;
            let now = self.now();
            let scope = self.cache_scope();
            let (cached, cache_error) = self.load_matching_cache(&scope);
            if offline {
                return local_resolution(cached, &scope, now, cache_error, None);
            }
            if cache_error.is_none()
                && let Some(cached) = &cached
                && cached.fresh(now, self.ttl(), CLIENT_VERSION, BACKEND_URL)
            {
                cancel.check().map_err(|_| Error::canceled())?;
                return Ok(Resolution {
                    catalog: Catalog::clone(cached),
                    source: Source::Cache,
                    age: cached.age(now),
                    ..Resolution::default()
                });
            }

            let flight = {
                let mut state = self.state();
                match &state.flight {
                    Some(flight) if flight.scope == scope => Err(Arc::clone(flight)),
                    _ => {
                        let flight = Arc::new(Flight {
                            scope: scope.clone(),
                            state: Mutex::default(),
                        });
                        state.flight = Some(Arc::clone(&flight));
                        Ok(flight)
                    }
                }
            };
            let flight = match flight {
                Ok(flight) => flight,
                Err(joined) => {
                    let Some(outcome) = joined.wait(cancel) else {
                        return Err(Error::canceled());
                    };
                    cancel.check().map_err(|_| Error::canceled())?;
                    if matches!(&outcome, Err(error) if error.is_canceled()) {
                        continue;
                    }
                    return outcome;
                }
            };

            struct Finish<'a> {
                manager: &'a Manager,
                flight: Arc<Flight>,
                outcome: Option<Outcome>,
            }
            impl Drop for Finish<'_> {
                fn drop(&mut self) {
                    let mut state = self.manager.state();
                    if state
                        .flight
                        .as_ref()
                        .is_some_and(|current| Arc::ptr_eq(current, &self.flight))
                    {
                        state.flight = None;
                    }
                    let outcome = self
                        .outcome
                        .take()
                        .unwrap_or_else(|| Err(Error::new("resolve Codex catalog: aborted")));
                    self.flight.finish(outcome);
                    drop(state);
                }
            }
            let mut finish = Finish {
                manager: self,
                flight,
                outcome: None,
            };
            let outcome = self.resolve_slow(cancel, cached, cache_error, now);
            finish.outcome = Some(outcome.clone());
            return outcome;
        }
    }

    fn resolve_slow(
        &self,
        cancel: &Cancel,
        cached: Option<Arc<Catalog>>,
        mut cache_error: Option<Error>,
        now: SystemTime,
    ) -> Outcome {
        let live = match &self.discovery {
            None => Err(Error::new("resolve Codex catalog: discovery client is nil")),
            Some(discovery) => discovery.fetch(cancel),
        };
        cancel.check().map_err(|_| Error::canceled())?;
        let current_scope = self.cache_scope();
        let live = live.and_then(|live| {
            if live.cache_scope == current_scope {
                Ok(live)
            } else {
                Err(Error::new(
                    "resolve Codex catalog: credentials changed during discovery",
                ))
            }
        });
        match live {
            Ok(live) => {
                if !current_scope.is_empty()
                    && let Err(error) = save(&self.cache_path, &live)
                {
                    cache_error = Some(Error::join(
                        cache_error,
                        error.wrap("resolve Codex catalog: save live cache"),
                    ));
                }
                Ok(Resolution {
                    age: live.age(now),
                    catalog: live,
                    source: Source::Live,
                    cache_error,
                    live_error: None,
                })
            }
            Err(live_error) => {
                local_resolution(cached, &current_scope, now, cache_error, Some(live_error))
            }
        }
    }

    pub(super) fn cache_scope(&self) -> String {
        match self.discovery.as_ref().and_then(|d| d.auth.as_ref()) {
            Some(coordinator) => coordinator.store.catalog_scope(),
            None => String::new(),
        }
    }

    fn load_matching_cache(&self, scope: &str) -> (Option<Arc<Catalog>>, Option<Error>) {
        if scope.is_empty() {
            return (None, None);
        }
        let data = match fsutil::read_file(&self.cache_path) {
            Ok(data) => data,
            Err(error) if error.source.kind() == std::io::ErrorKind::NotFound => {
                return (None, None);
            }
            Err(error) => {
                return (
                    None,
                    Some(Error::new(format!(
                        "resolve Codex catalog: load cache: {error}"
                    ))),
                );
            }
        };
        let digest = sha256(&data);
        {
            let state = self.state();
            if let Some(parsed) = &state.parsed
                && state.cache_digest == digest
            {
                if parsed.cache_scope != scope {
                    return (None, None);
                }
                return (Some(Arc::clone(parsed)), None);
            }
        }
        let catalog = match parse(&data, Source::Cache) {
            Ok(catalog) => catalog,
            Err(error) => {
                return (None, Some(error.wrap("resolve Codex catalog: load cache")));
            }
        };
        if catalog.cache_scope != scope || catalog.backend != BACKEND_URL {
            return (None, None);
        }
        let catalog = Arc::new(catalog);
        let mut state = self.state();
        state.cache_digest = digest;
        state.parsed = Some(Arc::clone(&catalog));
        // Version-mismatched catalogs are only eligible as stale fallbacks after live discovery
        // fails. The account and backend must always match.
        (Some(catalog), None)
    }

    fn ttl(&self) -> Duration {
        if self.ttl.is_zero() {
            DEFAULT_TTL
        } else {
            self.ttl
        }
    }

    fn now(&self) -> SystemTime {
        self.now.as_ref().map_or_else(SystemTime::now, |now| now())
    }

    #[cfg(test)]
    pub(super) fn flight_waiters(&self) -> usize {
        self.state()
            .flight
            .as_ref()
            .map_or(0, |flight| flight.state().waiters.len())
    }
}

fn local_resolution(
    cached: Option<Arc<Catalog>>,
    current_scope: &str,
    now: SystemTime,
    cache_error: Option<Error>,
    live_error: Option<Error>,
) -> Outcome {
    if let Some(cached) = cached
        && cached.cache_scope == current_scope
    {
        return Ok(Resolution {
            age: cached.age(now),
            catalog: Catalog::clone(&cached),
            source: Source::Cache,
            cache_error,
            live_error,
        });
    }
    let mut fallback =
        load_fallback().map_err(|e| e.wrap("resolve Codex catalog: load embedded fallback"))?;
    // Keep inference retries scoped even when discovery is offline.
    fallback.cache_scope = current_scope.to_owned();
    Ok(Resolution {
        catalog: fallback,
        source: Source::Fallback,
        age: 0,
        cache_error,
        live_error,
    })
}
