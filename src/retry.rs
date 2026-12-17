//! Port of Go package `internal/retry`: bounds transient retries and protects
//! the shared ChatGPT account with a process-wide retry budget and circuit
//! breaker.

use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime};

use crate::util::{Cancel, format_duration, parse_http_date};

/// Errors returned by the retry controller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RetryError {
    /// Go `ErrBudgetExhausted`: "global retry budget exhausted".
    BudgetExhausted,
    /// Go `ErrCircuitOpen`: "retry circuit is open".
    CircuitOpen,
    /// Go `ErrRetryAfterTooLong`: "Retry-After exceeds configured limit",
    /// suffixed with ": <delay>" when a parsed delay exceeded the limit.
    RetryAfterTooLong(Option<Duration>),
    /// The cancellation token fired (Go `context.Canceled`: "context canceled").
    Canceled,
    /// [`Controller::new`] rejected its configuration.
    InvalidConfig(&'static str),
}

impl RetryError {
    /// Go: `errors.Is(err, ErrRetryAfterTooLong)`.
    pub fn is_retry_after_too_long(&self) -> bool {
        matches!(self, RetryError::RetryAfterTooLong(_))
    }
}

impl fmt::Display for RetryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RetryError::BudgetExhausted => f.write_str("global retry budget exhausted"),
            RetryError::CircuitOpen => f.write_str("retry circuit is open"),
            RetryError::RetryAfterTooLong(None) => {
                f.write_str("Retry-After exceeds configured limit")
            }
            RetryError::RetryAfterTooLong(Some(delay)) => write!(
                f,
                "Retry-After exceeds configured limit: {}",
                format_duration(*delay)
            ),
            RetryError::Canceled => f.write_str("context canceled"),
            RetryError::InvalidConfig(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for RetryError {}

/// The circuit-breaker state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Closed,
    Open,
    HalfOpen,
}

impl State {
    /// The Go string value ("closed", "open", "half_open").
    pub fn as_str(self) -> &'static str {
        match self {
            State::Closed => "closed",
            State::Open => "open",
            State::HalfOpen => "half_open",
        }
    }
}

impl fmt::Display for State {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Identifies a half-open attempt. Normal attempts carry [`Probe::NONE`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Probe(pub u64);

impl Probe {
    /// A normal (non-probe) attempt.
    pub const NONE: Probe = Probe(0);

    fn is_none(self) -> bool {
        self.0 == 0
    }
}

/// Bounded retry and breaker behavior.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub base_delay: Duration,
    pub max_delay: Duration,
    pub retry_after_limit: Duration,
    pub budget: u32,
    pub budget_window: Duration,
    pub failure_threshold: u32,
    pub circuit_cooldown: Duration,
}

/// Makes waiting and time-window behavior deterministic under test.
pub trait Clock: Send + Sync {
    fn now(&self) -> SystemTime;
    /// Sleeps for `delay`, returning [`RetryError::Canceled`] if `cancel` fires first.
    fn sleep(&self, cancel: &Cancel, delay: Duration) -> Result<(), RetryError>;
}

/// A detached view of retry protection state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    pub remaining_budget: u32,
    pub state: State,
    pub failures: u32,
    pub open_until: Option<SystemTime>,
}

/// Race-safe random source in [0, 1].
pub type RandomSource = Box<dyn FnMut() -> f64 + Send>;

struct Inner {
    random: RandomSource,
    remaining: u32,
    window_start: SystemTime,
    state: State,
    failures: u32,
    open_until: Option<SystemTime>,
    half_probe: Probe,
    next_probe: u64,
}

/// Owns one process-wide retry budget and circuit breaker.
pub struct Controller {
    config: Config,
    clock: Arc<dyn Clock>,
    inner: Mutex<Inner>,
}

impl fmt::Debug for Controller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Controller")
            .field("config", &self.config)
            .field("snapshot", &self.snapshot())
            .finish()
    }
}

impl Controller {
    /// Validates configuration and creates a closed controller.
    pub fn new(
        config: Config,
        clock: Arc<dyn Clock>,
        random: RandomSource,
    ) -> Result<Self, RetryError> {
        if config.base_delay.is_zero() || config.max_delay < config.base_delay {
            return Err(RetryError::InvalidConfig(
                "retry delays must be positive and max must not be below base",
            ));
        }
        if config.retry_after_limit.is_zero() {
            return Err(RetryError::InvalidConfig(
                "Retry-After limit must be positive",
            ));
        }
        if config.budget < 1 || config.budget_window.is_zero() {
            return Err(RetryError::InvalidConfig(
                "retry budget and window must be positive",
            ));
        }
        if config.failure_threshold < 1 || config.circuit_cooldown.is_zero() {
            return Err(RetryError::InvalidConfig(
                "circuit threshold and cooldown must be positive",
            ));
        }
        let now = clock.now();
        Ok(Controller {
            inner: Mutex::new(Inner {
                random,
                remaining: config.budget,
                window_start: now,
                state: State::Closed,
                failures: 0,
                open_until: None,
                half_probe: Probe::NONE,
                next_probe: 0,
            }),
            config,
            clock,
        })
    }

    /// Builds a controller using wall time and the supplied random function.
    pub fn new_real(config: Config, random: RandomSource) -> Result<Self, RetryError> {
        Controller::new(config, Arc::new(RealClock), random)
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Permits a normal attempt or the sole half-open probe.
    pub fn allow(&self) -> Result<Probe, RetryError> {
        let mut inner = self.lock();
        let now = self.clock.now();
        if inner.state == State::Open {
            if inner.open_until.is_some_and(|until| now < until) {
                return Err(RetryError::CircuitOpen);
            }
            inner.state = State::HalfOpen;
        }
        if inner.state == State::HalfOpen {
            if !inner.half_probe.is_none() {
                return Err(RetryError::CircuitOpen);
            }
            inner.next_probe += 1;
            inner.half_probe = Probe(inner.next_probe);
            return Ok(inner.half_probe);
        }
        Ok(Probe::NONE)
    }

    /// Makes an inconclusive probe available for another attempt.
    pub fn abandon(&self, probe: Probe) {
        let mut inner = self.lock();
        if !probe.is_none() && inner.half_probe == probe {
            inner.half_probe = Probe::NONE;
        }
    }

    /// Consumes one retry token. Initial attempts do not call it.
    pub fn reserve_retry(&self) -> Result<(), RetryError> {
        let mut inner = self.lock();
        self.refill_locked(&mut inner, self.clock.now());
        if inner.remaining == 0 {
            return Err(RetryError::BudgetExhausted);
        }
        inner.remaining -= 1;
        Ok(())
    }

    /// Calculates one retry delay. `attempt` is one for the first retry. A
    /// valid Retry-After takes precedence over local exponential jitter.
    pub fn delay(&self, attempt: u32, retry_after: &str) -> Result<Duration, RetryError> {
        if let Some(delay) = parse_retry_after(retry_after, self.clock.now())? {
            if delay > self.config.retry_after_limit {
                return Err(RetryError::RetryAfterTooLong(Some(delay)));
            }
            return Ok(delay);
        }
        let attempt = attempt.max(1);
        let max = self.config.max_delay;
        let mut ceiling = self.config.base_delay;
        let mut step = 1;
        while step < attempt && ceiling < max {
            if ceiling > max / 2 {
                ceiling = max;
                break;
            }
            ceiling *= 2;
            step += 1;
        }
        if ceiling > max {
            ceiling = max;
        }
        let mut random = {
            let mut inner = self.lock();
            (inner.random)()
        };
        if random.is_nan() || random < 0.0 {
            random = 0.0;
        } else if random > 1.0 {
            random = 1.0;
        }
        let ceiling = crate::util::duration_to_nanos(ceiling);
        let half = ceiling / 2;
        let jitter = (random * (ceiling - half) as f64) as i64;
        Ok(Duration::from_nanos((half + jitter) as u64))
    }

    /// Sleeps for one calculated delay, respecting cancellation before and
    /// during the sleep.
    pub fn wait(&self, cancel: &Cancel, attempt: u32, retry_after: &str) -> Result<(), RetryError> {
        if cancel.is_cancelled() {
            return Err(RetryError::Canceled);
        }
        let delay = self.delay(attempt, retry_after)?;
        if delay.is_zero() {
            return if cancel.is_cancelled() {
                Err(RetryError::Canceled)
            } else {
                Ok(())
            };
        }
        self.clock.sleep(cancel, delay)
    }

    /// Records a retryable transport/upstream failure. Permanent failures
    /// never contribute to the breaker and release a half-open probe.
    pub fn failed(&self, probe: Probe, retryable: bool) {
        let mut inner = self.lock();
        if !owns_attempt(&inner, probe) {
            return;
        }
        if !retryable {
            if inner.state == State::HalfOpen {
                reset_locked(&mut inner);
            }
            return;
        }
        inner.failures = inner.failures.saturating_add(1);
        if inner.state == State::HalfOpen || inner.failures >= self.config.failure_threshold {
            inner.state = State::Open;
            inner.open_until = Some(self.clock.now() + self.config.circuit_cooldown);
            inner.half_probe = Probe::NONE;
        }
    }

    /// Closes the breaker and resets its consecutive failure count.
    pub fn succeeded(&self, probe: Probe) {
        let mut inner = self.lock();
        if owns_attempt(&inner, probe) {
            reset_locked(&mut inner);
        }
    }

    /// Returns race-safe retry state.
    pub fn snapshot(&self) -> Snapshot {
        let mut inner = self.lock();
        self.refill_locked(&mut inner, self.clock.now());
        Snapshot {
            remaining_budget: inner.remaining,
            state: inner.state,
            failures: inner.failures,
            open_until: if inner.state == State::Open {
                inner.open_until
            } else {
                None
            },
        }
    }

    fn refill_locked(&self, inner: &mut Inner, now: SystemTime) {
        let expired = match now.duration_since(inner.window_start) {
            Ok(elapsed) => elapsed >= self.config.budget_window,
            Err(_) => true, // now is before the window start
        };
        if expired {
            inner.remaining = self.config.budget;
            inner.window_start = now;
        }
    }
}

/// A slow request admitted before the breaker tripped cannot cancel a
/// cooldown or settle the single recovery probe. Caller holds the lock.
fn owns_attempt(inner: &Inner, probe: Probe) -> bool {
    (inner.state == State::Closed && probe.is_none())
        || (inner.state == State::HalfOpen && !probe.is_none() && probe == inner.half_probe)
}

fn reset_locked(inner: &mut Inner) {
    inner.state = State::Closed;
    inner.failures = 0;
    inner.open_until = None;
    inner.half_probe = Probe::NONE;
}

/// Parses a Retry-After header: delta seconds (Go `strconv.ParseFloat`
/// syntax) or an HTTP date. `Ok(None)` means absent or unparseable.
fn parse_retry_after(raw: &str, now: SystemTime) -> Result<Option<Duration>, RetryError> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Ok(None);
    }
    if let Ok(seconds) = raw.parse::<f64>() {
        let word = raw.trim_start_matches(['+', '-']).to_ascii_lowercase();
        let literal_infinity = word == "inf" || word == "infinity";
        if seconds.is_infinite() && !literal_infinity {
            // Go reports strconv.ErrRange; only positive overflow is too long.
            if seconds > 0.0 {
                return Err(RetryError::RetryAfterTooLong(None));
            }
        } else if seconds >= 0.0 && seconds.is_finite() {
            let nanoseconds = seconds * 1e9;
            if nanoseconds >= i64::MAX as f64 {
                return Err(RetryError::RetryAfterTooLong(None));
            }
            return Ok(Some(Duration::from_nanos(nanoseconds as u64)));
        }
    }
    let Some(date) = parse_http_date(raw) else {
        return Ok(None);
    };
    Ok(Some(date.duration_since(now).unwrap_or(Duration::ZERO)))
}

struct RealClock;

impl Clock for RealClock {
    fn now(&self) -> SystemTime {
        SystemTime::now()
    }

    fn sleep(&self, cancel: &Cancel, delay: Duration) -> Result<(), RetryError> {
        cancel.sleep(delay).map_err(|_| RetryError::Canceled)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::{format_http_date, from_unix};

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    // 2026-07-21T12:00:00Z
    fn noon() -> SystemTime {
        from_unix(1_784_635_200, 0)
    }

    #[test]
    fn delay_uses_capped_equal_jitter() {
        let clock = FakeClock::new(noon());
        let low = new_controller(&clock, || 0.0);
        let high = new_controller(&clock, || 1.0);
        for (attempt, want_low, want_high) in [
            (1, ms(50), ms(100)),
            (2, ms(100), ms(200)),
            (3, ms(200), ms(400)),
            (4, ms(400), ms(800)),
            (8, ms(500), secs(1)),
        ] {
            assert_eq!(low.delay(attempt, ""), Ok(want_low), "low Delay({attempt})");
            assert_eq!(
                high.delay(attempt, ""),
                Ok(want_high),
                "high Delay({attempt})"
            );
        }
    }

    #[test]
    fn delay_honors_retry_after_seconds_and_date() {
        let now = noon();
        let clock = FakeClock::new(now);
        let controller = new_controller(&clock, || 0.0);
        for (raw, want) in [
            ("3".to_owned(), secs(3)),
            ("1.5".to_owned(), ms(1500)),
            (format_http_date(now + secs(4)), secs(4)),
            ("invalid".to_owned(), ms(50)),
            (format_http_date(now - secs(1)), Duration::ZERO),
        ] {
            assert_eq!(controller.delay(1, &raw), Ok(want), "Delay({raw:?})");
        }
        for retry_after in ["60", "1e20"] {
            let err = controller.delay(1, retry_after).unwrap_err();
            assert!(
                err.is_retry_after_too_long(),
                "Delay({retry_after:?}) error = {err:?}, want ErrRetryAfterTooLong"
            );
        }
        assert_eq!(
            controller.delay(1, "60").unwrap_err().to_string(),
            "Retry-After exceeds configured limit: 1m0s"
        );
        assert_eq!(
            controller.delay(1, "1e400").unwrap_err().to_string(),
            "Retry-After exceeds configured limit"
        );
        // A literal infinity parses without a range error and is not a date.
        assert_eq!(controller.delay(1, "inf"), Ok(ms(50)));
    }

    #[test]
    fn wait_does_not_sleep_after_cancellation_or_overlong_retry_after() {
        let clock = FakeClock::new(SystemTime::now());
        let controller = new_controller(&clock, || 0.0);
        let cancel = Cancel::new();
        cancel.cancel();
        let err = controller.wait(&cancel, 1, "").unwrap_err();
        assert_eq!(err, RetryError::Canceled, "Wait canceled error = {err:?}");
        assert!(
            clock.sleeps().is_empty(),
            "canceled sleeps = {:?}",
            clock.sleeps()
        );
        let err = controller.wait(&Cancel::new(), 1, "60").unwrap_err();
        assert!(err.is_retry_after_too_long(), "Wait long error = {err:?}");
        assert!(
            clock.sleeps().is_empty(),
            "overlong sleeps = {:?}",
            clock.sleeps()
        );
    }

    #[test]
    fn real_clock_wait_wakes_early_on_cancel() {
        let controller = Controller::new_real(test_config(), Box::new(|| 0.0)).unwrap();
        let cancel = Cancel::new();
        let canceller = {
            let cancel = cancel.clone();
            std::thread::spawn(move || {
                std::thread::sleep(ms(20));
                cancel.cancel();
            })
        };
        let start = std::time::Instant::now();
        assert_eq!(controller.wait(&cancel, 1, "5"), Err(RetryError::Canceled));
        assert!(start.elapsed() < secs(4), "wait ignored cancellation");
        canceller.join().unwrap();
        assert_eq!(RetryError::Canceled.to_string(), "context canceled");
        // A short real sleep completes.
        assert_eq!(controller.wait(&Cancel::new(), 1, "0.01"), Ok(()));
    }

    #[test]
    fn global_retry_budget_refills_by_window() {
        let clock = FakeClock::new(SystemTime::now());
        let controller = new_controller(&clock, || 0.0);
        controller.reserve_retry().unwrap();
        controller.reserve_retry().unwrap();
        assert_eq!(controller.reserve_retry(), Err(RetryError::BudgetExhausted));
        assert_eq!(controller.snapshot().remaining_budget, 0);
        clock.advance(secs(60));
        controller.reserve_retry().expect("reserve after refill");
        assert_eq!(
            controller.snapshot().remaining_budget,
            1,
            "remaining after refill"
        );
    }

    #[test]
    fn circuit_breaker_closed_open_half_open() {
        let clock = FakeClock::new(SystemTime::now());
        let controller = new_controller(&clock, || 0.0);
        controller.allow().unwrap();
        controller.failed(Probe::NONE, true);
        controller.failed(Probe::NONE, true);
        assert_eq!(
            controller.allow(),
            Err(RetryError::CircuitOpen),
            "open Allow"
        );
        let snapshot = controller.snapshot();
        assert!(
            snapshot.state == State::Open && snapshot.failures == 2,
            "open snapshot = {snapshot:?}"
        );

        clock.advance(secs(10));
        let probe = controller.allow().expect("half-open probe Allow");
        assert_eq!(
            controller.allow(),
            Err(RetryError::CircuitOpen),
            "concurrent half-open Allow"
        );
        controller.failed(Probe::NONE, false);
        controller.succeeded(Probe::NONE);
        controller.failed(Probe::NONE, true);
        let snapshot = controller.snapshot();
        assert_eq!(
            snapshot.state,
            State::HalfOpen,
            "stale attempt settled probe: {snapshot:?}"
        );
        controller.succeeded(probe);
        let snapshot = controller.snapshot();
        assert!(
            snapshot.state == State::Closed && snapshot.failures == 0,
            "closed snapshot = {snapshot:?}"
        );

        controller.failed(Probe::NONE, true);
        controller.failed(Probe::NONE, true);
        clock.advance(secs(10));
        let probe = controller.allow().unwrap();
        controller.failed(probe, true);
        let snapshot = controller.snapshot();
        assert!(
            snapshot.state == State::Open && snapshot.open_until == Some(clock.now() + secs(10)),
            "reopened snapshot = {snapshot:?}"
        );
    }

    #[test]
    fn failed_twice_while_open_keeps_first_open_until() {
        let clock = FakeClock::new(SystemTime::now());
        let controller = new_controller(&clock, || 0.0);
        controller.failed(Probe::NONE, true);
        controller.failed(Probe::NONE, true);
        let first = controller.snapshot();
        assert!(
            first.state == State::Open && first.open_until.is_some(),
            "open snapshot = {first:?}"
        );
        let deadline = first.open_until.unwrap();

        clock.advance(secs(1));
        controller.failed(Probe::NONE, true);
        let second = controller.snapshot();
        assert!(
            second.state == State::Open && second.open_until == Some(deadline),
            "openUntil after Failed while Open = {:?}, want {deadline:?}",
            second.open_until
        );
    }

    #[test]
    fn permanent_failure_does_not_trip_circuit() {
        let clock = FakeClock::new(SystemTime::now());
        let controller = new_controller(&clock, || 0.0);
        for _ in 0..10 {
            controller.failed(Probe::NONE, false);
        }
        let snapshot = controller.snapshot();
        assert!(
            snapshot.state == State::Closed && snapshot.failures == 0,
            "snapshot = {snapshot:?}"
        );
    }

    #[test]
    fn retry_budget_concurrent_bound() {
        let clock = FakeClock::new(SystemTime::now());
        let controller = Arc::new(new_controller(&clock, || 0.0));
        let successes = Arc::new(Mutex::new(0));
        let handles: Vec<_> = (0..32)
            .map(|_| {
                let controller = Arc::clone(&controller);
                let successes = Arc::clone(&successes);
                std::thread::spawn(move || {
                    if controller.reserve_retry().is_ok() {
                        *successes.lock().unwrap() += 1;
                    }
                })
            })
            .collect();
        for handle in handles {
            handle.join().unwrap();
        }
        assert_eq!(*successes.lock().unwrap(), 2, "successful reserves");
    }

    #[test]
    fn new_rejects_invalid_config() {
        let clock = FakeClock::new(SystemTime::now());
        let mut config = test_config();
        config.max_delay = ms(50);
        let err = Controller::new(config, clock.clone(), Box::new(|| 0.0)).unwrap_err();
        assert_eq!(
            err.to_string(),
            "retry delays must be positive and max must not be below base"
        );
        let mut config = test_config();
        config.budget = 0;
        let err = Controller::new(config, clock.clone(), Box::new(|| 0.0)).unwrap_err();
        assert_eq!(err.to_string(), "retry budget and window must be positive");
    }

    fn test_config() -> Config {
        Config {
            base_delay: ms(100),
            max_delay: secs(1),
            retry_after_limit: secs(5),
            budget: 2,
            budget_window: secs(60),
            failure_threshold: 2,
            circuit_cooldown: secs(10),
        }
    }

    fn new_controller(
        clock: &Arc<FakeClock>,
        random: impl FnMut() -> f64 + Send + 'static,
    ) -> Controller {
        Controller::new(test_config(), clock.clone(), Box::new(random)).unwrap()
    }

    struct FakeClock {
        state: Mutex<(SystemTime, Vec<Duration>)>,
    }

    impl FakeClock {
        fn new(now: SystemTime) -> Arc<Self> {
            Arc::new(FakeClock {
                state: Mutex::new((now, Vec::new())),
            })
        }

        fn advance(&self, delay: Duration) {
            self.state.lock().unwrap().0 += delay;
        }

        fn sleeps(&self) -> Vec<Duration> {
            self.state.lock().unwrap().1.clone()
        }
    }

    impl Clock for FakeClock {
        fn now(&self) -> SystemTime {
            self.state.lock().unwrap().0
        }

        fn sleep(&self, cancel: &Cancel, delay: Duration) -> Result<(), RetryError> {
            if cancel.is_cancelled() {
                return Err(RetryError::Canceled);
            }
            let mut state = self.state.lock().unwrap();
            state.1.push(delay);
            state.0 += delay;
            Ok(())
        }
    }
}
