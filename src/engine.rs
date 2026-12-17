//! Orchestrate one translated Messages turn. A shared controller owns the
//! retry budget and the account-wide circuit breaker.
mod mapping;
#[cfg(test)]
mod tests;

use crate::{
    anthropic, codexstream as cs, codexwire,
    failure::{self, Failure},
    http::{Body, Headers, Response},
    json::Raw,
    ratelimit,
    reducer::{self, Event, Reducer},
    retry::{Controller, Probe, RetryError, State},
    status::RateLimitSnapshot,
    upstream::{self, Session},
    util::Cancel,
};
use mapping::{
    api, network, protection, redacted_message, sanitize, unsupported_effort, wait_error,
};
use std::{
    fmt,
    io::Read,
    sync::{Arc, mpsc},
    thread,
    time::{Duration, Instant, SystemTime},
};

pub const DEFAULT_EMPTY_RETRIES: i32 = 10;
pub const DEFAULT_TRANSIENT_RETRIES: i32 = 3;
const TERMINAL_DRAIN_TIMEOUT: Duration = Duration::from_millis(250);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetryReason {
    EmptyCompletion,
    Network,
    Http,
    Stream,
    EffortFloor,
}
impl RetryReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::EmptyCompletion => "empty_completion",
            Self::Network => "network_failure",
            Self::Http => "http_failure",
            Self::Stream => "stream_failure",
            Self::EffortFloor => "effort_floor",
        }
    }
}

#[derive(Debug, Clone)]
pub struct DumpTrigger {
    pub reason: RetryReason,
    pub attempt: i64,
    pub event: Raw,
}

/// A transport must honor cancellation through response body reads.
pub trait Transport: Send + Sync {
    fn stream(
        &self,
        cancel: &Cancel,
        session: &Session,
        wire: &codexwire::Request,
    ) -> Result<Option<Response>, upstream::Error>;
    /// Optional diagnostic sink for transports with redacted wire capture.
    fn dump_retry(&self, _session: &Session, _wire: &codexwire::Request, _trigger: &DumpTrigger) {}
}
impl Transport for upstream::Client {
    fn stream(
        &self,
        cancel: &Cancel,
        session: &Session,
        wire: &codexwire::Request,
    ) -> Result<Option<Response>, upstream::Error> {
        self.stream(cancel, session, wire).map(Some)
    }
    fn dump_retry(&self, session: &Session, wire: &codexwire::Request, t: &DumpTrigger) {
        self.dump_retry(
            session,
            wire,
            t.reason.as_str(),
            t.attempt,
            t.event.as_str().as_bytes(),
        )
    }
}
pub type FloorEffort =
    Box<dyn FnMut(&codexwire::Request) -> Result<Option<codexwire::Request>, Error> + Send>;
#[derive(Default)]
pub struct Request {
    pub session: Session,
    pub wire: codexwire::Request,
    pub streaming: bool,
    pub floor_effort: Option<FloorEffort>,
}

pub type Ready<'a> = &'a mut dyn FnMut(Headers) -> Result<(), Error>;
pub type Emit<'a> = &'a mut dyn FnMut(Event) -> Result<(), Error>;
/// Ready releases success headers. Emit receives events only after Ready succeeds.
#[derive(Default)]
pub struct StreamHooks<'a> {
    pub ready: Option<Ready<'a>>,
    pub emit: Option<Emit<'a>>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Timing {
    pub transport_wait: Duration,
    pub first_event: Duration,
    pub commit: Duration,
    pub total: Duration,
}
#[derive(Debug)]
pub struct Turn {
    pub response: reducer::Message,
    pub headers: Headers,
    pub attempts: i64,
    pub effort_floor_count: i64,
    pub timing: Timing,
}

#[derive(Debug)]
pub enum Error {
    Api(Failure),
    Canceled,
    Invalid(&'static str),
    Callback(Box<dyn std::error::Error + Send + Sync>),
}
impl Error {
    pub fn failure(&self) -> Option<&Failure> {
        if let Self::Api(f) = self {
            Some(f)
        } else {
            None
        }
    }
    pub fn anthropic_response(&self) -> Option<anthropic::ErrorResponse> {
        self.failure().map(Failure::anthropic_response)
    }
    pub fn callback(source: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> Self {
        Self::Callback(source.into())
    }
}
impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        if let Self::Callback(e) = self {
            Some(e.as_ref())
        } else {
            None
        }
    }
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Api(err) => f.write_str(&err.message),
            Self::Canceled => f.write_str("context canceled"),
            Self::Invalid(s) => write!(f, "run Codex turn: {s}"),
            Self::Callback(e) => e.fmt(f),
        }
    }
}
pub type Wait = Arc<dyn Fn(&Cancel, u32, &str) -> Result<(), RetryError> + Send + Sync>;
pub struct Engine {
    pub transport: Arc<dyn Transport>,
    pub retry: Arc<Controller>,
    pub max_empty_retries: Option<i32>,
    pub max_transient_retries: Option<i32>,
    pub wait: Option<Wait>,
    pub now: Arc<dyn Fn() -> SystemTime + Send + Sync>,
    pub dump: Option<Arc<dyn Fn(DumpTrigger) + Send + Sync>>,
    pub rate_limit: Option<Arc<dyn Fn(RateLimitSnapshot) + Send + Sync>>,
}

// A probe stays held across empty completions and effort fallback. Transport
// failures settle it before waiting, so a failed wait cannot count it twice.
struct Lease<'a> {
    retry: &'a Controller,
    held: Option<Probe>,
}
impl Lease<'_> {
    fn acquire(&mut self) -> Result<(), Error> {
        if self.held.is_none() {
            self.held = Some(self.retry.allow().map_err(protection)?)
        }
        Ok(())
    }
    fn failed(&mut self, retryable: bool) {
        if let Some(probe) = self.held.take() {
            self.retry.failed(probe, retryable)
        }
    }
    fn cancel(&mut self) -> Error {
        if let Some(probe) = self.held.take() {
            self.retry.abandon(probe)
        }
        Error::Canceled
    }
}
impl Drop for Lease<'_> {
    fn drop(&mut self) {
        self.failed(true)
    }
}

enum AttemptError {
    Network(String),
    Http(Failure, Vec<u8>),
    Stream(Error),
    Empty,
    Auth(String),
}
#[derive(Default)]
struct Attempt {
    committed: bool,
    last_raw: Raw,
}

impl Engine {
    pub fn new(transport: Arc<dyn Transport>, retry: Arc<Controller>) -> Self {
        Self {
            transport,
            retry,
            max_empty_retries: None,
            max_transient_retries: None,
            wait: None,
            now: Arc::new(SystemTime::now),
            dump: None,
            rate_limit: None,
        }
    }

    pub fn run(
        &self,
        ctx: &Cancel,
        mut request: Request,
        mut hooks: StreamHooks<'_>,
    ) -> Result<Turn, Error> {
        let max_empty = self.max_empty_retries.unwrap_or(DEFAULT_EMPTY_RETRIES);
        let max_transient = self
            .max_transient_retries
            .unwrap_or(DEFAULT_TRANSIENT_RETRIES);
        if max_empty < 0 {
            return Err(Error::Invalid(
                "empty completion retries must not be negative",
            ));
        }
        if max_transient < 0 {
            return Err(Error::Invalid("transient retries must not be negative"));
        }
        let (mut empty, mut transient, mut attempts, mut floored) = (0, 0, 0, false);
        let start = (self.now)();
        let mut lease = Lease {
            retry: &self.retry,
            held: None,
        };
        loop {
            if ctx.is_cancelled() {
                return Err(lease.cancel());
            }
            lease.acquire()?;
            attempts += 1;
            let mut attempt = Attempt::default();
            let error = match self.attempt(ctx.child(), &request, &mut hooks, &mut attempt) {
                Ok(mut turn) => {
                    self.retry.succeeded(lease.held.take().unwrap());
                    turn.attempts = attempts;
                    turn.effort_floor_count = i64::from(floored);
                    turn.timing.total = elapsed(start, (self.now)());
                    return Ok(turn);
                }
                Err(e) => e,
            };
            if ctx.is_cancelled() && !matches!(error, AttemptError::Http(..)) {
                return Err(lease.cancel());
            }

            let (reason, event, after, next) = match error {
                AttemptError::Auth(msg) => {
                    lease.failed(false);
                    return Err(api(401, "authentication_error", msg, false));
                }
                AttemptError::Network(msg) => {
                    if transient >= max_transient {
                        return Err(network(&msg));
                    }
                    (
                        RetryReason::Network,
                        redacted_message(&msg),
                        String::new(),
                        None,
                    )
                }
                AttemptError::Http(f, body) => {
                    let next = if !floored
                        && let Some(floor) = &mut request.floor_effort
                        && unsupported_effort(&f, &body)
                    {
                        match floor(&request.wire) {
                            Ok(next) => next,
                            Err(e) => {
                                lease.failed(false);
                                return Err(e);
                            }
                        }
                    } else {
                        None
                    };
                    if next.is_some() {
                        (
                            RetryReason::EffortFloor,
                            Raw::default(),
                            String::new(),
                            next,
                        )
                    } else {
                        if !f.retryable || transient >= max_transient {
                            lease.failed(f.retryable);
                            return Err(Error::Api(f));
                        }
                        (RetryReason::Http, Raw::default(), f.retry_after, None)
                    }
                }
                AttemptError::Empty => {
                    if empty >= max_empty {
                        lease.failed(false);
                        return Err(api(
                            503,
                            "api_error",
                            reducer::Error::EmptyCompletion.to_string(),
                            false,
                        ));
                    }
                    (
                        RetryReason::EmptyCompletion,
                        sanitize(&attempt.last_raw),
                        String::new(),
                        None,
                    )
                }
                AttemptError::Stream(e) => {
                    let Some(f) = e.failure() else { return Err(e) };
                    if attempt.committed || !f.retryable || transient >= max_transient {
                        lease.failed(f.retryable);
                        return Err(e);
                    }
                    (
                        RetryReason::Stream,
                        sanitize(&attempt.last_raw),
                        f.retry_after.clone(),
                        None,
                    )
                }
            };
            let trigger = DumpTrigger {
                reason,
                attempt: attempts,
                event,
            };
            self.transport
                .dump_retry(&request.session, &request.wire, &trigger);
            if let Some(dump) = &self.dump {
                dump(trigger)
            }
            let (number, failure) = match reason {
                RetryReason::EmptyCompletion => {
                    empty += 1;
                    (empty, false)
                }
                RetryReason::EffortFloor => (1, false),
                _ => {
                    transient += 1;
                    (transient, true)
                }
            };
            if let Err(e) = self.prepare_retry(ctx, &mut lease, number as u32, &after, failure) {
                if ctx.is_cancelled() {
                    return Err(lease.cancel());
                }
                lease.failed(false);
                return Err(e);
            }
            if let Some(wire) = next {
                request.wire = wire;
                floored = true
            }
        }
    }

    fn prepare_retry(
        &self,
        ctx: &Cancel,
        lease: &mut Lease<'_>,
        number: u32,
        after: &str,
        failure: bool,
    ) -> Result<(), Error> {
        if !after.is_empty()
            && let Err(err) = self.retry.delay(number, after)
        {
            if failure {
                lease.failed(true)
            }
            return Err(wait_error(err, after));
        }
        if failure {
            lease.failed(true);
            if self.retry.snapshot().state == State::Open {
                return Err(protection(RetryError::CircuitOpen));
            }
        }
        self.retry.reserve_retry().map_err(protection)?;
        match &self.wait {
            Some(wait) => wait(ctx, number, after),
            None => self.retry.wait(ctx, number, after),
        }
        .map_err(|e| wait_error(e, after))
    }

    fn attempt(
        &self,
        cancel: Cancel,
        request: &Request,
        hooks: &mut StreamHooks<'_>,
        attempt: &mut Attempt,
    ) -> Result<Turn, AttemptError> {
        let start = (self.now)();
        let response = match self
            .transport
            .stream(&cancel, &request.session, &request.wire)
        {
            Ok(Some(r)) => r,
            Ok(None) => {
                return Err(AttemptError::Network(
                    "Codex transport returned nil response".into(),
                ));
            }
            Err(upstream::Error::Authentication(e)) => {
                return Err(AttemptError::Auth(e.to_string()));
            }
            Err(e) => return Err(AttemptError::Network(e.to_string())),
        };
        if !(200..300).contains(&response.status) {
            let mut bytes = vec![];
            response
                .body
                .take(1 << 20)
                .read_to_end(&mut bytes)
                .map_err(|e| AttemptError::Network(e.to_string()))?;
            let f = failure::from_http(response.status, &bytes, Some(&response.headers));
            return Err(AttemptError::Http(f, bytes));
        }
        let wait = elapsed(start, (self.now)());
        self.consume(cancel, request, hooks, attempt, response, wait)
    }
    fn consume(
        &self,
        cancel: Cancel,
        request: &Request,
        hooks: &mut StreamHooks<'_>,
        attempt: &mut Attempt,
        response: Response,
        transport_wait: Duration,
    ) -> Result<Turn, AttemptError> {
        let mut headers = response.headers;
        let at = (self.now)();
        let scope = &request.session.catalog_scope;
        if let Some(snapshot) = ratelimit::parse_headers(&headers, at) {
            self.record(scope, &mut headers, snapshot)
        }
        let mut timing = Timing {
            transport_wait,
            ..Timing::default()
        };
        let mut first = true;
        let mut parser = cs::Parser::new(cancel.clone(), response.body, cs::Options::default());
        let mut reduce = Reducer::new();
        let mut pending = vec![];
        loop {
            let e = parser
                .next_event()
                .map_err(|e| AttemptError::Stream(network(&e.to_string())))?;
            if first {
                first = false;
                timing.first_event = elapsed(at, (self.now)())
            }
            if e.r#type == "codex.rate_limits" {
                let Ok(snapshot) = ratelimit::parse_event(e.raw.as_str().as_bytes(), (self.now)())
                else {
                    attempt.last_raw = e.raw;
                    continue;
                };
                self.record(scope, &mut headers, snapshot)
            }
            let from = pending.len();
            let pushed = reduce.push(&e, &mut pending);
            attempt.last_raw = e.raw;
            let terminal = pending[from..]
                .iter()
                .any(|v| matches!(v, Event::Terminal(_)));
            if request.streaming {
                if !attempt.committed && (terminal || pending[from..].iter().any(semantic)) {
                    if let Some(ready) = &mut hooks.ready {
                        ready(headers.clone()).map_err(AttemptError::Stream)?
                    }
                    attempt.committed = true;
                    timing.commit = elapsed(at, (self.now)());
                }
                if attempt.committed {
                    if let Some(emit) = &mut hooks.emit {
                        for event in pending.drain(..) {
                            emit(event).map_err(AttemptError::Stream)?
                        }
                    } else {
                        pending.clear()
                    }
                }
            } else {
                pending.clear()
            }
            if let Err(err) = pushed {
                return Err(match err {
                    reducer::Error::UpstreamFailed(_) => {
                        AttemptError::Stream(Error::Api(mapping::stream_failure(&attempt.last_raw)))
                    }
                    reducer::Error::EmptyCompletion => AttemptError::Empty,
                    _ => AttemptError::Stream(api(502, "api_error", err.to_string(), false)),
                });
            }
            if terminal {
                let response = reduce
                    .result()
                    .map_err(|e| AttemptError::Stream(Error::callback(e)))?;
                self.drain(parser, cancel, scope, &mut headers);
                return Ok(Turn {
                    response,
                    headers,
                    timing,
                    attempts: 0,
                    effort_floor_count: 0,
                });
            }
        }
    }
    fn record(&self, scope: &str, headers: &mut Headers, mut snapshot: RateLimitSnapshot) {
        ratelimit::apply_response_headers(headers, &snapshot);
        snapshot.scope = scope.into();
        if let Some(record) = &self.rate_limit {
            record(snapshot)
        }
    }
    // Continue collecting quota telemetry after success. The deadline bounds the
    // caller even for a custom reader that doesn't implement socket cancellation.
    fn drain(
        &self,
        mut parser: cs::Parser<Body>,
        cancel: Cancel,
        scope: &str,
        headers: &mut Headers,
    ) {
        let deadline = Instant::now() + TERMINAL_DRAIN_TIMEOUT;
        let (tx, rx) = mpsc::sync_channel(1);
        let worker = thread::spawn(move || {
            while let Ok(e) = parser.next_event() {
                if e.r#type == "codex.rate_limits" && tx.send(e.raw).is_err() {
                    break;
                }
            }
        });
        while let Some(left) = deadline.checked_duration_since(Instant::now()) {
            match rx.recv_timeout(left) {
                Ok(raw) => {
                    if let Ok(snapshot) =
                        ratelimit::parse_event(raw.as_str().as_bytes(), (self.now)())
                    {
                        self.record(scope, headers, snapshot)
                    }
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    worker.join().expect("terminal drain panicked");
                    return;
                }
                Err(mpsc::RecvTimeoutError::Timeout) => break,
            }
        }
        cancel.cancel()
    }
}
fn elapsed(start: SystemTime, end: SystemTime) -> Duration {
    end.duration_since(start).unwrap_or_default()
}
fn semantic(e: &Event) -> bool {
    match e {
        Event::ContentDelta(_, _, s) => !s.is_empty(),
        Event::ContentStart(_, b) => matches!(
            b.r#type,
            reducer::BlockType::ToolUse | reducer::BlockType::ServerToolUse
        ),
        _ => false,
    }
}
