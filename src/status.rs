//! Port of Go package `internal/status`: bounded, race-safe process telemetry
//! for `/status`.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::sync::{Arc, Mutex, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::SystemTime;

use crate::json::{self, Map, Raw, Value};
use crate::util::{self, format_duration_nanos, format_rfc3339_nano, sub_nanos};

/// The maximum number of warning counter keys, including the overflow
/// bucket, retained by one [`State`].
pub const MAX_WARNING_KINDS: usize = 128;
/// The maximum number of retry counter keys, including the overflow bucket,
/// retained by one [`State`].
pub const MAX_RETRY_TRIGGERS: usize = 128;
/// Receives empty or whitespace-only counter keys.
pub const UNKNOWN_COUNTER_KEY: &str = "unknown";
/// Receives counters beyond a bounded key limit.
pub const OVERFLOW_COUNTER_KEY: &str = "_other";
/// Bounds the per-call timing ring retained by one [`State`]: appending past
/// the cap evicts the oldest sample.
pub const MAX_TIMING_SAMPLES: usize = 64;

const MAX_COUNTER_KEY_BYTES: usize = 128;

/// Deliberately limited to redacted, non-credential auth data.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct AuthSummary {
    pub scope: String,
    pub source: String,
    pub account: String,
    pub plan: String,
    pub expiry: Option<SystemTime>,
}

/// Model-catalog provenance and age at snapshot time.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct CatalogSummary {
    pub source: String,
    pub fetched_at: Option<SystemTime>,
    pub age: String,
}

/// One backend rate-limit time window. `reset_at` is a Unix timestamp;
/// `reset_after_seconds` preserves event snapshots that report a relative
/// reset instead.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct RateLimitWindow {
    pub used_percent: f64,
    pub window_minutes: Option<i64>,
    pub reset_at: Option<i64>,
    pub reset_after_seconds: Option<i64>,
}

/// The backend's non-secret credit state. Balance stays a string because the
/// backend representation is decimal text.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct CreditsSummary {
    pub has_credits: bool,
    pub unlimited: bool,
    pub balance: Option<String>,
}

/// The latest backend rate-limit observation. `sanitized_raw` may contain
/// redactor-approved forward-compatible JSON only; empty means none.
#[derive(Debug, Clone, PartialEq)]
pub struct RateLimitSnapshot {
    pub scope: String,
    pub captured_at: SystemTime,
    pub limit_id: String,
    pub limit_name: String,
    pub limit_reached: bool,
    pub primary: Option<RateLimitWindow>,
    pub secondary: Option<RateLimitWindow>,
    pub credits: Option<CreditsSummary>,
    pub sanitized_raw: Vec<u8>,
}

impl Default for RateLimitSnapshot {
    fn default() -> Self {
        RateLimitSnapshot {
            scope: String::new(),
            captured_at: util::zero_time(),
            limit_id: String::new(),
            limit_name: String::new(),
            limit_reached: false,
            primary: None,
            secondary: None,
            credits: None,
            sanitized_raw: Vec::new(),
        }
    }
}

/// Bounded translation-warning counts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WarningSummary {
    pub total: i64,
    pub by_kind: BTreeMap<String, i64>,
}

/// Global circuit-breaker state.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CircuitState {
    pub open: bool,
    pub failures: i64,
    pub open_until: Option<SystemTime>,
}

/// Bounded retry counts, remaining process-wide retry budget, and
/// circuit-breaker state.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RetrySummary {
    pub total: i64,
    pub by_trigger: BTreeMap<String, i64>,
    pub remaining_budget: i64,
    pub circuit: CircuitState,
}

/// One completed call's latency decomposition. Durations and counts only —
/// timing telemetry carries no wire content, identifiers, or anything the
/// redact rules govern.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TimingSample {
    /// Request received → response committed to the client: streaming = the
    /// commit that releases the 200 status (the first SSE frame follows
    /// within the same drain), buffered = the start of the body write. It
    /// measures when the proxy stops withholding output, not kernel-level
    /// wire delivery under backpressure.
    pub ttft_millis: i64,
    /// Request received → turn finished.
    pub total_millis: i64,
    /// The last attempt's transport wait: upstream request sent → response
    /// headers received.
    pub upstream_millis: i64,
    /// Upstream headers → first SSE event decoded (last attempt).
    pub first_event_millis: i64,
    /// Upstream headers → commit-gate release (first client-visible frame
    /// authorized); zero for buffered turns, which never commit.
    pub commit_millis: i64,
    /// Transport attempts, so retry/backoff waits are visible when
    /// interpreting the per-attempt legs above.
    pub attempts: i64,
}

/// Bounded per-call timing telemetry: a saturating total count plus the last
/// [`MAX_TIMING_SAMPLES`] samples, oldest first.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TimingSummary {
    pub count: i64,
    pub samples: Vec<TimingSample>,
}

/// A detached, JSON-ready view of [`State`].
#[derive(Debug, Clone, PartialEq)]
pub struct Snapshot {
    pub version: String,
    pub auth: AuthSummary,
    pub catalog: CatalogSummary,
    pub rate_limit: Option<RateLimitSnapshot>,
    pub translation_warnings: WarningSummary,
    pub retry: RetrySummary,
    pub timing: TimingSummary,
    pub active_sessions: i64,
}

#[derive(Debug, Clone, Default)]
struct BoundedCounters {
    total: i64,
    by_key: BTreeMap<String, i64>,
}

type ClockFn = Arc<dyn Fn() -> SystemTime + Send + Sync>;

#[derive(Default)]
struct Inner {
    now: Option<ClockFn>,
    version: String,
    auth: AuthSummary,
    catalog: CatalogSummary,
    rate: Option<RateLimitSnapshot>,

    warnings: BoundedCounters,
    retries: BoundedCounters,
    budget: i64,
    circuit: CircuitState,
    sessions: i64,

    timing_count: i64,
    timing_samples: VecDeque<TimingSample>,
}

/// Owns process-wide status telemetry. Its default value is ready for use.
/// `State` is a cheap handle: clones share the same telemetry.
#[derive(Clone, Default)]
pub struct State {
    inner: Arc<RwLock<Inner>>,
}

impl fmt::Debug for State {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("State")
            .field("version", &self.read().version)
            .finish_non_exhaustive()
    }
}

impl State {
    /// Constructs an empty State reporting `version`.
    pub fn new(version: impl Into<String>) -> Self {
        let state = State::default();
        state.write().version = version.into();
        state
    }

    fn read(&self) -> RwLockReadGuard<'_, Inner> {
        self.inner
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn write(&self) -> RwLockWriteGuard<'_, Inner> {
        self.inner
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Replaces the clock used to derive catalog age (defaults to wall time).
    pub fn set_clock(&self, now: impl Fn() -> SystemTime + Send + Sync + 'static) {
        self.write().now = Some(Arc::new(now));
    }

    /// Replaces the reported build version.
    pub fn set_version(&self, version: impl Into<String>) {
        self.write().version = version.into();
    }

    /// Replaces the redacted auth summary.
    pub fn set_auth(&self, summary: AuthSummary) {
        self.write().auth = summary;
    }

    /// Records catalog provenance and fetch time. Age is derived when a
    /// snapshot is taken, so it cannot become stale in State.
    pub fn set_catalog(&self, source: impl Into<String>, fetched_at: SystemTime) {
        self.write().catalog = CatalogSummary {
            source: source.into(),
            fetched_at: Some(fetched_at),
            age: String::new(),
        };
    }

    /// Removes the current catalog observation.
    pub fn clear_catalog(&self) {
        self.write().catalog = CatalogSummary::default();
    }

    /// Replaces the latest rate-limit observation. Invalid raw JSON is
    /// dropped before it enters State.
    pub fn set_rate_limit(&self, mut snapshot: RateLimitSnapshot) {
        if !json_valid(&snapshot.sanitized_raw) {
            snapshot.sanitized_raw = Vec::new();
        }
        self.write().rate = Some(snapshot);
    }

    /// Removes the latest rate-limit observation.
    pub fn clear_rate_limit(&self) {
        self.write().rate = None;
    }

    /// Increments one normalized translation-warning counter.
    pub fn record_warning(&self, kind: &str) {
        self.record_warnings(kind, 1);
    }

    /// Adds `count` to one normalized translation-warning counter.
    /// Non-positive counts do not change State.
    pub fn record_warnings(&self, kind: &str, count: i64) {
        if count <= 0 {
            return;
        }
        let key = normalize_counter_key(kind);
        self.write().warnings.add(key, count, MAX_WARNING_KINDS);
    }

    /// Increments one normalized retry-trigger counter.
    pub fn record_retry(&self, trigger: &str) {
        self.record_retries(trigger, 1);
    }

    /// Adds `count` to one normalized retry-trigger counter. Non-positive
    /// counts do not change State.
    pub fn record_retries(&self, trigger: &str, count: i64) {
        if count <= 0 {
            return;
        }
        let key = normalize_counter_key(trigger);
        self.write().retries.add(key, count, MAX_RETRY_TRIGGERS);
    }

    /// Appends one completed call's timing sample to the bounded ring,
    /// evicting the oldest sample past [`MAX_TIMING_SAMPLES`].
    pub fn record_timing(&self, sample: TimingSample) {
        let mut inner = self.write();
        inner.timing_count = saturating_add(inner.timing_count, 1);
        inner.timing_samples.push_back(sample);
        while inner.timing_samples.len() > MAX_TIMING_SAMPLES {
            inner.timing_samples.pop_front();
        }
    }

    /// Replaces the process-wide remaining retry budget. Negative inputs are
    /// reported as zero.
    pub fn set_remaining_retry_budget(&self, remaining: i64) {
        self.write().budget = remaining.max(0);
    }

    /// Replaces the circuit-breaker state. Negative failure counts are
    /// reported as zero.
    pub fn set_circuit(&self, mut circuit: CircuitState) {
        circuit.failures = circuit.failures.max(0);
        self.write().circuit = circuit;
    }

    /// Increments the active-session count and returns a guard whose
    /// idempotent [`SessionGuard::end`] (or drop) decrements it. Saturated
    /// sessions are not counted and therefore are not decremented.
    pub fn begin_session(&self) -> SessionGuard {
        let counted = {
            let mut inner = self.write();
            let counted = inner.sessions < i64::MAX;
            if counted {
                inner.sessions += 1;
            }
            counted
        };
        SessionGuard {
            state: Mutex::new(counted.then(|| Arc::clone(&self.inner))),
        }
    }

    /// Returns a detached point-in-time view of State.
    pub fn snapshot(&self) -> Snapshot {
        let (mut snapshot, clock) = {
            let inner = self.read();
            let snapshot = Snapshot {
                version: inner.version.clone(),
                auth: inner.auth.clone(),
                catalog: inner.catalog.clone(),
                rate_limit: inner
                    .rate
                    .as_ref()
                    .filter(|rate| rate.scope == inner.auth.scope)
                    .cloned(),
                translation_warnings: WarningSummary {
                    total: inner.warnings.total,
                    by_kind: inner.warnings.by_key.clone(),
                },
                retry: RetrySummary {
                    total: inner.retries.total,
                    by_trigger: inner.retries.by_key.clone(),
                    remaining_budget: inner.budget,
                    circuit: inner.circuit.clone(),
                },
                timing: TimingSummary {
                    count: inner.timing_count,
                    samples: inner.timing_samples.iter().copied().collect(),
                },
                active_sessions: inner.sessions,
            };
            (snapshot, inner.now.clone())
        };

        if let Some(fetched_at) = snapshot.catalog.fetched_at
            && fetched_at != util::zero_time()
        {
            let now = clock.map_or_else(SystemTime::now, |now| now());
            let age = sub_nanos(now, fetched_at).max(0);
            snapshot.catalog.age = format_duration_nanos(age);
        }
        snapshot
    }
}

/// Ends one active session exactly once, on [`SessionGuard::end`] or drop.
#[derive(Debug)]
pub struct SessionGuard {
    state: Mutex<Option<Arc<RwLock<Inner>>>>,
}

impl fmt::Debug for Inner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Inner").finish_non_exhaustive()
    }
}

impl SessionGuard {
    /// Decrements the active-session count; later calls do nothing.
    pub fn end(&self) {
        let taken = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(inner) = taken {
            let mut inner = inner
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if inner.sessions > 0 {
                inner.sessions -= 1;
            }
        }
    }
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        self.end();
    }
}

impl BoundedCounters {
    fn add(&mut self, key: String, count: i64, limit: usize) {
        self.total = saturating_add(self.total, count);
        if key == OVERFLOW_COUNTER_KEY {
            let entry = self.by_key.entry(key).or_insert(0);
            *entry = saturating_add(*entry, count);
            return;
        }
        if let Some(current) = self.by_key.get_mut(&key) {
            *current = saturating_add(*current, count);
            return;
        }

        let mut specific_keys = self.by_key.len();
        if self.by_key.contains_key(OVERFLOW_COUNTER_KEY) {
            specific_keys -= 1;
        }
        if specific_keys < limit - 1 {
            self.by_key.insert(key, count);
            return;
        }
        let overflow = self
            .by_key
            .entry(OVERFLOW_COUNTER_KEY.to_owned())
            .or_insert(0);
        *overflow = saturating_add(*overflow, count);
    }
}

fn normalize_counter_key(value: &str) -> String {
    let value = value.trim();
    if value.is_empty() {
        return UNKNOWN_COUNTER_KEY.to_owned();
    }
    if value.len() > MAX_COUNTER_KEY_BYTES {
        // Go truncates bytes; a split rune encodes as U+FFFD in JSON.
        return String::from_utf8_lossy(&value.as_bytes()[..MAX_COUNTER_KEY_BYTES]).into_owned();
    }
    value.to_owned()
}

fn saturating_add(current: i64, increment: i64) -> i64 {
    if increment <= 0 {
        return current;
    }
    current.saturating_add(increment)
}

fn json_valid(raw: &[u8]) -> bool {
    json::is_valid(raw)
}

fn time_json(t: SystemTime) -> Value {
    Value::from(format_rfc3339_nano(t))
}

fn opt_time_json(t: Option<SystemTime>) -> Value {
    t.map_or(Value::Null, time_json)
}

fn counters_json(counters: &BTreeMap<String, i64>) -> Value {
    // Go encodes map keys sorted; BTreeMap iterates in byte order.
    let mut map = Map::with_capacity(counters.len());
    for (key, value) in counters {
        map.insert(key.clone(), *value);
    }
    Value::Object(map)
}

impl AuthSummary {
    /// Go JSON encoding (`scope` is never encoded).
    pub fn to_json(&self) -> Value {
        json::obj([
            ("source", self.source.as_str().into()),
            ("account", self.account.as_str().into()),
            ("plan", self.plan.as_str().into()),
            ("expiry", opt_time_json(self.expiry)),
        ])
    }
}

impl CatalogSummary {
    pub fn to_json(&self) -> Value {
        json::obj([
            ("source", self.source.as_str().into()),
            ("fetched_at", opt_time_json(self.fetched_at)),
            ("age", self.age.as_str().into()),
        ])
    }
}

impl RateLimitWindow {
    pub fn to_json(&self) -> Value {
        json::obj([
            ("used_percent", self.used_percent.into()),
            ("window_minutes", self.window_minutes.into()),
            ("reset_at", self.reset_at.into()),
            ("reset_after_seconds", self.reset_after_seconds.into()),
        ])
    }
}

impl CreditsSummary {
    pub fn to_json(&self) -> Value {
        json::obj([
            ("has_credits", self.has_credits.into()),
            ("unlimited", self.unlimited.into()),
            ("balance", self.balance.clone().into()),
        ])
    }
}

impl RateLimitSnapshot {
    /// Go JSON encoding (`scope` is never encoded). Empty or invalid
    /// `sanitized_raw` encodes as `null` under the key `raw`.
    pub fn to_json(&self) -> Value {
        let raw = if json_valid(&self.sanitized_raw) {
            Value::Raw(Raw::new_unchecked(
                String::from_utf8_lossy(&self.sanitized_raw).into_owned(),
            ))
        } else {
            Value::Null
        };
        json::obj([
            ("captured_at", time_json(self.captured_at)),
            ("limit_id", self.limit_id.as_str().into()),
            ("limit_name", self.limit_name.as_str().into()),
            ("limit_reached", self.limit_reached.into()),
            (
                "primary",
                self.primary.as_ref().map(RateLimitWindow::to_json).into(),
            ),
            (
                "secondary",
                self.secondary.as_ref().map(RateLimitWindow::to_json).into(),
            ),
            (
                "credits",
                self.credits.as_ref().map(CreditsSummary::to_json).into(),
            ),
            ("raw", raw),
        ])
    }
}

impl WarningSummary {
    pub fn to_json(&self) -> Value {
        json::obj([
            ("total", self.total.into()),
            ("by_kind", counters_json(&self.by_kind)),
        ])
    }
}

impl CircuitState {
    pub fn to_json(&self) -> Value {
        json::obj([
            ("open", self.open.into()),
            ("failures", self.failures.into()),
            ("open_until", opt_time_json(self.open_until)),
        ])
    }
}

impl RetrySummary {
    pub fn to_json(&self) -> Value {
        json::obj([
            ("total", self.total.into()),
            ("by_trigger", counters_json(&self.by_trigger)),
            ("remaining_budget", self.remaining_budget.into()),
            ("circuit", self.circuit.to_json()),
        ])
    }
}

impl TimingSample {
    pub fn to_json(&self) -> Value {
        json::obj([
            ("ttft_ms", self.ttft_millis.into()),
            ("total_ms", self.total_millis.into()),
            ("upstream_ms", self.upstream_millis.into()),
            ("first_event_ms", self.first_event_millis.into()),
            ("commit_ms", self.commit_millis.into()),
            ("attempts", self.attempts.into()),
        ])
    }
}

impl TimingSummary {
    /// `samples` always encodes as an array (never `null`).
    pub fn to_json(&self) -> Value {
        json::obj([
            ("count", self.count.into()),
            (
                "samples",
                Value::Array(self.samples.iter().map(TimingSample::to_json).collect()),
            ),
        ])
    }
}

impl Snapshot {
    /// The `/status` document, in Go struct field order. Encode it with
    /// [`json::to_string`] (Go `json.Marshal`).
    pub fn to_json(&self) -> Value {
        json::obj([
            ("version", self.version.as_str().into()),
            ("auth", self.auth.to_json()),
            ("catalog", self.catalog.to_json()),
            (
                "rate_limit",
                self.rate_limit
                    .as_ref()
                    .map(RateLimitSnapshot::to_json)
                    .into(),
            ),
            ("translation_warnings", self.translation_warnings.to_json()),
            ("retry", self.retry.to_json()),
            ("timing", self.timing.to_json()),
            ("active_sessions", self.active_sessions.into()),
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    // 2026-07-21T14:30:00Z
    fn date(hour: i64, minute: i64) -> SystemTime {
        util::from_unix(1_784_592_000 + hour * 3600 + minute * 60, 0)
    }

    fn unix(t: SystemTime) -> i64 {
        util::unix_parts(t).0
    }

    fn encode(snapshot: &Snapshot) -> Map {
        let encoded = json::to_string(&snapshot.to_json());
        match json::parse(&encoded).expect("Unmarshal(snapshot JSON)") {
            Value::Object(map) => map,
            other => panic!("snapshot JSON = {other}, want object"),
        }
    }

    fn at<'a>(object: &'a Map, key: &str) -> &'a Value {
        object
            .get(key)
            .unwrap_or_else(|| panic!("JSON object missing key {key:?}"))
    }

    fn assert_keys(object: &Map, want: &[&str]) {
        let mut got: Vec<&str> = object.keys().map(String::as_str).collect();
        got.sort_unstable();
        let mut want = want.to_vec();
        want.sort_unstable();
        assert_eq!(got, want, "JSON keys");
    }

    fn object_at<'a>(object: &'a Map, key: &str) -> &'a Map {
        match object.get(key) {
            Some(Value::Object(nested)) => nested,
            Some(other) => panic!("JSON key {key:?} = {other}, want object"),
            None => panic!("JSON object missing key {key:?}"),
        }
    }

    #[test]
    fn snapshot_json_contract() {
        let now = date(14, 30);
        let expiry = now + Duration::from_secs(2 * 3600);
        let reset_at = unix(now + Duration::from_secs(15 * 60));
        let open_until = now + Duration::from_secs(60);

        let state = State::new("v0.1.0");
        state.set_clock(move || now);
        state.set_auth(AuthSummary {
            source: "codex-cli".to_owned(),
            account: "acct_[REDACTED]".to_owned(),
            plan: "pro".to_owned(),
            expiry: Some(expiry),
            ..AuthSummary::default()
        });
        state.set_catalog("live", now - Duration::from_secs(90));
        state.set_rate_limit(RateLimitSnapshot {
            captured_at: now - Duration::from_secs(1),
            limit_id: "codex".to_owned(),
            limit_name: "Codex".to_owned(),
            limit_reached: true,
            primary: Some(RateLimitWindow {
                used_percent: 100.0,
                window_minutes: Some(60),
                reset_at: Some(reset_at),
                reset_after_seconds: Some(900),
            }),
            credits: Some(CreditsSummary {
                has_credits: true,
                unlimited: false,
                balance: Some("12.50".to_owned()),
            }),
            sanitized_raw: br#"{"new_field":{"safe":true}}"#.to_vec(),
            ..RateLimitSnapshot::default()
        });
        state.record_warning("unsupported_max_tokens");
        state.record_retry("empty_completion");
        state.set_remaining_retry_budget(7);
        state.set_circuit(CircuitState {
            open: true,
            failures: 3,
            open_until: Some(open_until),
        });
        let _end = state.begin_session();

        let document = encode(&state.snapshot());
        assert_keys(
            &document,
            &[
                "active_sessions",
                "auth",
                "catalog",
                "rate_limit",
                "retry",
                "timing",
                "translation_warnings",
                "version",
            ],
        );
        assert_keys(
            object_at(&document, "auth"),
            &["account", "expiry", "plan", "source"],
        );
        assert_keys(
            object_at(&document, "catalog"),
            &["age", "fetched_at", "source"],
        );
        assert_keys(
            object_at(&document, "translation_warnings"),
            &["by_kind", "total"],
        );
        assert_keys(
            object_at(&document, "retry"),
            &["by_trigger", "circuit", "remaining_budget", "total"],
        );
        assert_keys(
            object_at(object_at(&document, "retry"), "circuit"),
            &["failures", "open", "open_until"],
        );
        assert_keys(
            object_at(&document, "rate_limit"),
            &[
                "captured_at",
                "credits",
                "limit_id",
                "limit_name",
                "limit_reached",
                "primary",
                "raw",
                "secondary",
            ],
        );
        assert_keys(
            object_at(object_at(&document, "rate_limit"), "credits"),
            &["balance", "has_credits", "unlimited"],
        );
        assert_keys(
            object_at(object_at(&document, "rate_limit"), "primary"),
            &[
                "reset_after_seconds",
                "reset_at",
                "used_percent",
                "window_minutes",
            ],
        );

        assert_eq!(at(&document, "version").as_str(), Some("v0.1.0"), "version");
        assert_eq!(
            at(&document, "active_sessions").as_i64(),
            Some(1),
            "active_sessions"
        );
        assert_eq!(
            at(object_at(&document, "catalog"), "age").as_str(),
            Some("1m30s"),
            "catalog.age"
        );
    }

    #[test]
    fn snapshot_json_bytes_match_go_encoding() {
        let now = date(14, 30);
        let state = State::new("v0.1.0");
        state.set_clock(move || now);
        state.set_auth(AuthSummary {
            source: "file".to_owned(),
            expiry: Some(now + Duration::from_millis(1500)),
            ..AuthSummary::default()
        });
        state.set_rate_limit(RateLimitSnapshot {
            captured_at: now,
            primary: Some(RateLimitWindow {
                used_percent: 100.0,
                ..RateLimitWindow::default()
            }),
            secondary: Some(RateLimitWindow {
                used_percent: 12.5,
                ..RateLimitWindow::default()
            }),
            sanitized_raw: b"{ \"a\" : [1, \"x y\"] }".to_vec(),
            ..RateLimitSnapshot::default()
        });
        state.record_warning("b");
        state.record_warning("a");
        let encoded = json::to_string(&state.snapshot().to_json());
        assert_eq!(
            encoded,
            concat!(
                r#"{"version":"v0.1.0","#,
                r#""auth":{"source":"file","account":"","plan":"","expiry":"2026-07-21T14:30:01.5Z"},"#,
                r#""catalog":{"source":"","fetched_at":null,"age":""},"#,
                r#""rate_limit":{"captured_at":"2026-07-21T14:30:00Z","limit_id":"","limit_name":"","limit_reached":false,"#,
                r#""primary":{"used_percent":100,"window_minutes":null,"reset_at":null,"reset_after_seconds":null},"#,
                r#""secondary":{"used_percent":12.5,"window_minutes":null,"reset_at":null,"reset_after_seconds":null},"#,
                r#""credits":null,"raw":{"a":[1,"x y"]}},"#,
                r#""translation_warnings":{"total":2,"by_kind":{"a":1,"b":1}},"#,
                r#""retry":{"total":0,"by_trigger":{},"remaining_budget":0,"circuit":{"open":false,"failures":0,"open_until":null}},"#,
                r#""timing":{"count":0,"samples":[]},"active_sessions":0}"#
            )
        );
    }

    #[test]
    fn snapshot_deep_copies_mutable_input_and_output() {
        let now = date(15, 0);
        let expiry = now + Duration::from_secs(3600);
        let reset_at = unix(now + Duration::from_secs(600));
        let open_until = now + Duration::from_secs(60);

        let state = State::new("deep-copy");
        state.set_clock(move || now);
        let mut auth = AuthSummary {
            source: "file".to_owned(),
            account: "redacted".to_owned(),
            plan: "plus".to_owned(),
            expiry: Some(expiry),
            ..AuthSummary::default()
        };
        let mut rate_limit = RateLimitSnapshot {
            captured_at: now,
            limit_id: "codex".to_owned(),
            primary: Some(RateLimitWindow {
                used_percent: 25.0,
                window_minutes: Some(60),
                reset_at: Some(reset_at),
                reset_after_seconds: Some(600),
            }),
            credits: Some(CreditsSummary {
                has_credits: true,
                balance: Some("5.00".to_owned()),
                ..CreditsSummary::default()
            }),
            sanitized_raw: br#"{"safe":"original"}"#.to_vec(),
            ..RateLimitSnapshot::default()
        };
        let mut circuit = CircuitState {
            open: true,
            failures: 2,
            open_until: Some(open_until),
        };
        state.set_auth(auth.clone());
        state.set_rate_limit(rate_limit.clone());
        state.record_warning("stable");
        state.record_retry("stable");
        state.set_circuit(circuit.clone());

        auth.expiry = Some(expiry + Duration::from_secs(24 * 3600));
        let primary = rate_limit.primary.as_mut().unwrap();
        primary.window_minutes = Some(1);
        primary.reset_at = Some(1);
        primary.reset_after_seconds = Some(1);
        rate_limit.credits.as_mut().unwrap().balance = Some("mutated".to_owned());
        rate_limit.sanitized_raw[9] = b'X';
        circuit.open_until = Some(open_until + Duration::from_secs(24 * 3600));

        let mut first = state.snapshot();
        assert_ne!(circuit.open_until, first.retry.circuit.open_until);
        assert_eq!(first.auth.expiry, Some(expiry), "snapshot auth expiry");
        let first_rate = first.rate_limit.as_mut().unwrap();
        assert_eq!(
            first_rate.primary.as_ref().unwrap().window_minutes,
            Some(60)
        );
        assert_eq!(
            first_rate.credits.as_ref().unwrap().balance.as_deref(),
            Some("5.00")
        );
        assert_eq!(first_rate.sanitized_raw, br#"{"safe":"original"}"#);
        assert_eq!(
            first.retry.circuit.open_until,
            Some(now + Duration::from_secs(60))
        );

        first.auth.expiry = Some(util::zero_time());
        let first_rate = first.rate_limit.as_mut().unwrap();
        first_rate.primary.as_mut().unwrap().window_minutes = Some(999);
        first_rate.credits.as_mut().unwrap().balance = Some("changed".to_owned());
        first_rate.sanitized_raw[9] = b'Y';
        first
            .translation_warnings
            .by_kind
            .insert("stable".to_owned(), 999);
        first.retry.by_trigger.insert("stable".to_owned(), 999);
        first.retry.circuit.open_until = Some(util::zero_time());

        let second = state.snapshot();
        let second_rate = second.rate_limit.as_ref().unwrap();
        assert_eq!(
            second_rate.primary.as_ref().unwrap().window_minutes,
            Some(60),
            "second snapshot window minutes"
        );
        assert_eq!(
            second_rate.credits.as_ref().unwrap().balance.as_deref(),
            Some("5.00"),
            "second snapshot balance"
        );
        assert_eq!(
            second_rate.sanitized_raw, br#"{"safe":"original"}"#,
            "second snapshot raw"
        );
        assert_eq!(
            second.translation_warnings.by_kind["stable"], 1,
            "second snapshot warning count"
        );
        assert_eq!(
            second.retry.by_trigger["stable"], 1,
            "second snapshot retry count"
        );
        assert_ne!(
            second.retry.circuit.open_until,
            Some(util::zero_time()),
            "mutating snapshot circuit time changed State"
        );
    }

    #[test]
    fn set_rate_limit_drops_invalid_sanitized_raw() {
        let state = State::new("invalid-raw");
        state.set_rate_limit(RateLimitSnapshot {
            sanitized_raw: br#"{"broken":"#.to_vec(),
            ..RateLimitSnapshot::default()
        });
        let document = encode(&state.snapshot());
        let raw = at(object_at(&document, "rate_limit"), "raw");
        assert!(
            raw.is_null(),
            "invalid raw JSON encoded as {raw}, want null"
        );
    }

    #[test]
    fn bounded_counters_normalize_overflow_and_saturate() {
        let state = State::new("bounds");
        state.record_warnings(" \t\n", 2);
        state.record_warnings("hot", i64::MAX);
        state.record_warning("hot");
        for i in 0..MAX_WARNING_KINDS * 2 {
            state.record_warning(&format!("warning-{i:03}"));
        }

        state.record_retries(" \t\n", 3);
        state.record_retries("hot", i64::MAX);
        state.record_retry("hot");
        for i in 0..MAX_RETRY_TRIGGERS * 2 {
            state.record_retry(&format!("retry-{i:03}"));
        }

        let snapshot = state.snapshot();
        let warnings = &snapshot.translation_warnings;
        let retries = &snapshot.retry;
        assert_eq!(warnings.by_kind.len(), MAX_WARNING_KINDS, "warning kinds");
        assert_eq!(
            retries.by_trigger.len(),
            MAX_RETRY_TRIGGERS,
            "retry triggers"
        );
        assert_eq!(
            warnings.by_kind[UNKNOWN_COUNTER_KEY], 2,
            "normalized warning count"
        );
        assert_eq!(
            retries.by_trigger[UNKNOWN_COUNTER_KEY], 3,
            "normalized retry count"
        );
        assert_eq!(
            warnings.by_kind[OVERFLOW_COUNTER_KEY],
            MAX_WARNING_KINDS as i64 + 3,
            "warning overflow"
        );
        assert_eq!(
            retries.by_trigger[OVERFLOW_COUNTER_KEY],
            MAX_RETRY_TRIGGERS as i64 + 3,
            "retry overflow"
        );
        assert_eq!(warnings.by_kind["hot"], i64::MAX, "hot warning");
        assert_eq!(retries.by_trigger["hot"], i64::MAX, "hot retry");
        assert_eq!(warnings.total, i64::MAX, "warning total");
        assert_eq!(retries.total, i64::MAX, "retry total");
    }

    #[test]
    fn catalog_age_uses_snapshot_clock_and_never_goes_negative() {
        let now = date(16, 0);
        let state = State::new("clock");
        state.set_clock(move || now);

        state.set_catalog("cache", now - Duration::from_millis(1500));
        assert_eq!(state.snapshot().catalog.age, "1.5s", "catalog age");
        state.set_catalog("live", now + Duration::from_secs(60));
        assert_eq!(state.snapshot().catalog.age, "0s", "future catalog age");

        let zero = State::default();
        let zero_snapshot = zero.snapshot();
        assert_eq!(zero_snapshot.catalog.age, "", "unset catalog age");
        let encoded = json::to_string(&zero_snapshot.to_json());
        assert!(
            encoded.contains(r#""by_kind":{}"#) && encoded.contains(r#""by_trigger":{}"#),
            "zero-value State snapshot maps must be non-null: {encoded}"
        );
    }

    #[test]
    fn begin_session_end_is_idempotent_and_never_negative() {
        let state = State::default();
        let end = state.begin_session();
        assert_eq!(
            state.snapshot().active_sessions,
            1,
            "active sessions after begin"
        );
        end.end();
        end.end();
        assert_eq!(
            state.snapshot().active_sessions,
            0,
            "active sessions after repeated end"
        );
        drop(end);
        assert_eq!(
            state.snapshot().active_sessions,
            0,
            "active sessions after drop"
        );

        let dropped = state.begin_session();
        drop(dropped);
        assert_eq!(state.snapshot().active_sessions, 0, "drop ends the session");
    }

    #[test]
    fn state_concurrent_record_snapshot_and_sessions() {
        const WORKERS: usize = 64;
        const ITERATIONS: usize = 100;
        let state = State::new("concurrent");
        state.set_remaining_retry_budget(-1);
        state.set_circuit(CircuitState {
            open: false,
            failures: -1,
            open_until: None,
        });

        let handles: Vec<_> = (0..WORKERS)
            .map(|worker| {
                let state = state.clone();
                std::thread::spawn(move || {
                    for iteration in 0..ITERATIONS {
                        let end = state.begin_session();
                        state.record_warning(&format!("warning-{worker}-{iteration}"));
                        state.record_retry(&format!("retry-{worker}-{iteration}"));
                        let snapshot = state.snapshot();
                        assert!(
                            snapshot.active_sessions >= 0,
                            "active sessions = {}",
                            snapshot.active_sessions
                        );
                        assert!(snapshot.translation_warnings.by_kind.len() <= MAX_WARNING_KINDS);
                        assert!(snapshot.retry.by_trigger.len() <= MAX_RETRY_TRIGGERS);
                        end.end();
                        end.end();
                    }
                })
            })
            .collect();
        for handle in handles {
            handle.join().unwrap();
        }

        let snapshot = state.snapshot();
        assert_eq!(
            snapshot.translation_warnings.total,
            (WORKERS * ITERATIONS) as i64,
            "warning total"
        );
        assert_eq!(
            snapshot.retry.total,
            (WORKERS * ITERATIONS) as i64,
            "retry total"
        );
        assert_eq!(snapshot.active_sessions, 0, "active sessions");
        assert_eq!(
            snapshot.retry.remaining_budget, 0,
            "negative remaining budget normalized"
        );
        assert_eq!(
            snapshot.retry.circuit.failures, 0,
            "negative circuit failures normalized"
        );
    }

    #[test]
    fn record_timing_bounded_ring_and_snapshot() {
        let state = State::new("timing");
        for i in 0..MAX_TIMING_SAMPLES as i64 + 3 {
            state.record_timing(TimingSample {
                ttft_millis: i,
                total_millis: i * 10,
                upstream_millis: i * 2,
                first_event_millis: i * 3,
                commit_millis: i * 4,
                attempts: 1 + i % 3,
            });
        }
        let mut snapshot = state.snapshot();
        assert_eq!(
            snapshot.timing.count,
            MAX_TIMING_SAMPLES as i64 + 3,
            "Timing.Count"
        );
        assert_eq!(
            snapshot.timing.samples.len(),
            MAX_TIMING_SAMPLES,
            "len(Timing.Samples)"
        );
        // Oldest evicted: the surviving window is [3, MAX_TIMING_SAMPLES+3).
        assert_eq!(
            snapshot.timing.samples[0].ttft_millis, 3,
            "oldest surviving sample ttft"
        );
        let last = *snapshot.timing.samples.last().unwrap();
        assert_eq!(
            last.ttft_millis,
            MAX_TIMING_SAMPLES as i64 + 2,
            "newest sample ttft"
        );
        assert_eq!(
            last.attempts,
            1 + (MAX_TIMING_SAMPLES as i64 + 2) % 3,
            "newest sample attempts"
        );
        // Snapshot is detached: mutating the returned samples must not corrupt state.
        snapshot.timing.samples[0].ttft_millis = 999_999;
        assert_ne!(
            state.snapshot().timing.samples[0].ttft_millis,
            999_999,
            "Snapshot timing samples are not deep-copied"
        );
    }

    #[test]
    fn snapshot_timing_empty_marshals_as_array() {
        let document = encode(&State::new("empty").snapshot());
        let timing = object_at(&document, "timing");
        assert!(
            at(timing, "samples").as_array().is_some(),
            "timing.samples = {}, want [] — /status collections stay non-null",
            at(timing, "samples")
        );
    }

    #[test]
    fn snapshot_json_contract_includes_timing() {
        let state = State::new("timing-json");
        state.record_timing(TimingSample {
            ttft_millis: 1500,
            total_millis: 12000,
            upstream_millis: 1400,
            first_event_millis: 1450,
            commit_millis: 1490,
            attempts: 2,
        });
        let document = encode(&state.snapshot());
        let timing = object_at(&document, "timing");
        assert_keys(timing, &["count", "samples"]);
        let samples = at(timing, "samples")
            .as_array()
            .expect("timing.samples array");
        assert_eq!(
            samples.len(),
            1,
            "timing.samples = {samples:?}, want one sample"
        );
        let sample = samples[0].as_object().expect("timing.samples[0] object");
        assert_keys(
            sample,
            &[
                "attempts",
                "commit_ms",
                "first_event_ms",
                "total_ms",
                "ttft_ms",
                "upstream_ms",
            ],
        );
    }
}
