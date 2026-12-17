use super::*;
use crate::{
    anthropic::{ErrorDetail, ErrorResponse},
    codexwire::{ContentItem, InputItem, InputText, Message, Reasoning},
    json,
    reducer::{StopReason, Usage},
    retry::{Clock, Config},
    util::parse_rfc3339,
};
use std::{
    collections::VecDeque,
    io::{self, Cursor},
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

const EMPTY: &str = include_str!("../../testdata/regression_terminal_only_completed.sse");
const DONE: &str = include_str!("../../testdata/regression_terminal_only_done.sse");
const UNAVAILABLE: &str = r#"{"error":{"message":"unavailable"}}"#;
const NO_OUTPUT: &str = "Codex completed without producing output";
const MINUTE: Duration = Duration::from_secs(60);
const HOUR: Duration = Duration::from_secs(3600);
fn now() -> SystemTime {
    parse_rfc3339("2026-07-21T12:00:00Z").unwrap()
}
fn request(streaming: bool) -> Request {
    Request {
        session: Session {
            session_id: "session".into(),
            thread_id: "thread".into(),
            ..Default::default()
        },
        streaming,
        wire: codexwire::Request {
            model: "gpt-5.4-mini".into(),
            instructions: "full context secret".into(),
            input: vec![InputItem::Message(Message {
                role: "user".into(),
                content: vec![ContentItem::InputText(InputText {
                    text: "do the whole task".into(),
                })],
            })],
            reasoning: Some(Reasoning {
                effort: "xhigh".into(),
                summary: "auto".into(),
                context: None,
            }),
            ..Default::default()
        },
        floor_effort: None,
    }
}
fn success(text: &str) -> String {
    format!(
        "event: response.output_text.done\ndata: {{\"type\":\"response.output_text.done\",\"output_index\":0,\"content_index\":0,\"text\":{}}}\n\n",
        json::quote(text)
    ) + "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"r\",\"usage\":{\"input_tokens\":1,\"output_tokens\":1,\"total_tokens\":2}}}\n\n"
}
type Reply = Result<Option<Response>, upstream::Error>;
fn reply(status: u16, data: impl Into<Body>) -> Reply {
    Ok(Some(Response::new(status, Headers::new(), data)))
}
fn after(status: u16, data: &str, delay: &str) -> Reply {
    let mut h = Headers::new();
    h.set("Retry-After", delay);
    Ok(Some(Response::new(status, h, data)))
}
fn ok(text: &str) -> Reply {
    reply(200, success(text))
}
fn eof() -> Reply {
    Err(upstream::Error::Message("unexpected EOF".into()))
}

#[derive(Default)]
struct Script {
    replies: Mutex<VecDeque<Reply>>,
    requests: Mutex<Vec<String>>,
    diagnostics: Mutex<Vec<(Session, codexwire::Request, DumpTrigger)>>,
    cancel: Option<Cancel>,
}
impl Script {
    fn attempts(&self) -> usize {
        self.requests.lock().unwrap().len()
    }
}
impl Transport for Script {
    fn stream(&self, _: &Cancel, _: &Session, wire: &codexwire::Request) -> Reply {
        self.requests.lock().unwrap().push(wire.marshal());
        if let Some(ctx) = &self.cancel {
            ctx.cancel();
            return eof();
        }
        self.replies
            .lock()
            .unwrap()
            .pop_front()
            .expect("unexpected retry")
    }
    fn dump_retry(&self, s: &Session, w: &codexwire::Request, t: &DumpTrigger) {
        self.diagnostics
            .lock()
            .unwrap()
            .push((s.clone(), w.clone(), t.clone()))
    }
}
struct TestClock(Mutex<SystemTime>);
impl TestClock {
    fn advance(&self, d: Duration) {
        *self.0.lock().unwrap() += d
    }
}
impl Clock for TestClock {
    fn now(&self) -> SystemTime {
        *self.0.lock().unwrap()
    }
    fn sleep(&self, c: &Cancel, d: Duration) -> Result<(), RetryError> {
        c.check().map_err(|_| RetryError::Canceled)?;
        self.advance(d);
        Ok(())
    }
}
fn config(threshold: u32) -> Config {
    Config {
        base_delay: Duration::from_millis(1),
        max_delay: Duration::from_secs(1),
        retry_after_limit: HOUR,
        budget: 100,
        budget_window: HOUR,
        failure_threshold: threshold,
        circuit_cooldown: MINUTE,
    }
}
fn setup(script: Script, cfg: Config, clock: Arc<TestClock>) -> (Engine, Arc<Script>) {
    let transport = Arc::new(script);
    let controller = Arc::new(Controller::new(cfg, clock, Box::new(|| 0.0)).unwrap());
    let mut e = Engine::new(transport.clone(), controller);
    e.now = Arc::new(now);
    e.wait = Some(Arc::new(|_, _, _| Ok(())));
    (e, transport)
}
fn script(replies: Vec<Reply>) -> Script {
    Script {
        replies: Mutex::new(replies.into()),
        ..Default::default()
    }
}
fn fixed() -> Arc<TestClock> {
    Arc::new(TestClock(Mutex::new(SystemTime::UNIX_EPOCH)))
}
fn engine(replies: Vec<Reply>) -> (Engine, Arc<Script>) {
    setup(script(replies), config(100), fixed())
}
fn run(e: &Engine) -> Result<Turn, Error> {
    e.run(&Cancel::new(), request(false), StreamHooks::default())
}
fn failure(result: Result<Turn, Error>) -> Failure {
    match result.unwrap_err() {
        Error::Api(f) => f,
        e => panic!("expected API error, got {e}"),
    }
}
type Capture<T> = (Arc<Mutex<Vec<T>>>, Arc<dyn Fn(T) + Send + Sync>);
fn capture<T: Send + 'static>() -> Capture<T> {
    let log = Arc::new(Mutex::new(vec![]));
    let copy = log.clone();
    (log, Arc::new(move |v| copy.lock().unwrap().push(v)))
}
fn repeated(data: &str, n: usize) -> Vec<Reply> {
    (0..n).map(|_| reply(200, data)).collect()
}
fn empty_regression(body: &str) {
    let (mut e, t) = engine(repeated(body, 11));
    let (dumps, capture) = capture();
    e.dump = Some(capture);
    let (mut ready, mut emitted) = (0, 0);
    let err = e
        .run(
            &Cancel::new(),
            request(true),
            StreamHooks {
                ready: Some(&mut |_| {
                    ready += 1;
                    Ok(())
                }),
                emit: Some(&mut |_| {
                    emitted += 1;
                    Ok(())
                }),
            },
        )
        .unwrap_err();
    let f = err.failure().unwrap();
    assert_eq!(f.status_code, 503);
    assert_eq!(f.r#type, "api_error");
    assert_eq!(f.message, NO_OUTPUT);
    assert_eq!(
        err.anthropic_response().unwrap(),
        ErrorResponse {
            r#type: "error".into(),
            error: ErrorDetail {
                r#type: "api_error".into(),
                message: NO_OUTPUT.into()
            }
        }
    );
    assert_eq!(t.attempts(), 11);
    let requests = t.requests.lock().unwrap();
    for body in &requests[1..] {
        assert_eq!(body, &requests[0])
    }
    let dumps = dumps.lock().unwrap();
    assert_eq!(dumps.len(), 10);
    for d in dumps.iter() {
        assert_eq!(d.reason, RetryReason::EmptyCompletion);
        assert!(!d.event.as_str().contains("secret"))
    }
    assert_eq!((ready, emitted), (0, 0))
}
#[test]
fn regression_pr70_terminal_only_completed_retries_bounded() {
    empty_regression(EMPTY)
}
#[test]
fn regression_pr71_done_without_semantic_output() {
    empty_regression(DONE)
}
#[test]
fn independent_empty_and_transient_retry_bounds() {
    for (input, empty, transient, want) in [
        (repeated(EMPTY, 3), 2, 0, 3),
        (vec![eof(), eof()], 10, 1, 2),
    ] {
        let (mut e, t) = engine(input);
        e.max_empty_retries = Some(empty);
        e.max_transient_retries = Some(transient);
        run(&e).unwrap_err();
        assert_eq!(t.attempts(), want)
    }
}
#[test]
fn empty_completion_bound_survives_low_transport_circuit_threshold() {
    let (mut e, t) = setup(script(repeated(EMPTY, 3)), config(1), fixed());
    e.max_empty_retries = Some(2);
    run(&e).unwrap_err();
    assert_eq!(t.attempts(), 3)
}
#[test]
fn every_retry_trigger_invokes_transport_wire_diagnostic() {
    let (mut e, t) = engine(repeated(DONE, 2));
    e.max_empty_retries = Some(1);
    run(&e).unwrap_err();
    let log = t.diagnostics.lock().unwrap();
    assert_eq!(log.len(), 1);
    let (session, wire, d) = &log[0];
    assert_eq!(d.reason.as_str(), "empty_completion");
    assert_eq!(d.attempt, 1);
    assert_eq!(session.session_id, "session");
    assert_eq!(wire.model, "gpt-5.4-mini")
}
#[test]
fn regression_incomplete_is_max_tokens_no_retry() {
    let (e, t) = engine(vec![reply(
        200,
        include_str!("../../testdata/regression_incomplete.sse"),
    )]);
    let m = run(&e).unwrap().response;
    assert_eq!(t.attempts(), 1);
    assert_eq!(m.stop_reason, StopReason::MaxTokens);
    assert_eq!(m.usage, Usage::default())
}
#[test]
fn regression_pr68_credited_rate_limit_snapshot() {
    let (mut e, t) = engine(vec![reply(
        200,
        include_str!("../../testdata/regression_credited_rate_limit.sse"),
    )]);
    let (snapshots, record) = capture();
    e.rate_limit = Some(record);
    let r = run(&e).unwrap();
    assert_eq!(t.attempts(), 1);
    assert_eq!(r.response.stop_reason, StopReason::EndTurn);
    let log = snapshots.lock().unwrap();
    assert_eq!(log.len(), 1);
    assert!(log[0].credits.as_ref().unwrap().has_credits);
    for key in [
        "X-Clodex-Rate-Limit-Reached",
        "X-Clodex-Credits-Has-Credits",
    ] {
        assert_eq!(r.headers.get_str(key), "true")
    }
    assert_eq!(r.headers.get_str("Retry-After"), "")
}
#[test]
fn retries_transient_failures_and_fails_fast_permanent_http() {
    let (mut e, t) = engine(vec![
        eof(),
        after(
            503,
            r#"{"error":{"message":"temporarily unavailable"}}"#,
            "7",
        ),
        ok("ok"),
    ]);
    let (waits, record) = capture();
    e.wait = Some(Arc::new(move |_, _, s| {
        record(s.to_string());
        Ok(())
    }));
    let (dumps, record) = capture();
    e.dump = Some(record);
    assert_eq!(run(&e).unwrap().response.content[0].text, "ok");
    assert_eq!(t.attempts(), 3);
    assert_eq!(*waits.lock().unwrap(), ["", "7"]);
    assert_eq!(dumps.lock().unwrap().len(), 2);
    let (e, t) = engine(vec![reply(400, r#"{"detail":"bad schema"}"#)]);
    let f = failure(run(&e));
    assert_eq!(t.attempts(), 1);
    assert_eq!(f.status_code, 400);
    assert_eq!(f.message, "bad schema")
}
#[test]
fn authentication_transport_error_without_retry() {
    let (e, t) = engine(vec![Err(upstream::Error::Authentication(
        upstream::AuthenticationError::new("no ChatGPT OAuth login"),
    ))]);
    let f = failure(run(&e));
    assert_eq!(f.status_code, 401);
    assert_eq!(f.r#type, "authentication_error");
    assert_eq!(t.attempts(), 1)
}
#[test]
fn floors_unsupported_effort_exactly_once() {
    let (mut e, t) = engine(vec![
        reply(
            400,
            r#"{"detail":"reasoning effort is unsupported for this account"}"#,
        ),
        ok("floored"),
    ]);
    e.max_empty_retries = Some(0);
    e.max_transient_retries = Some(0);
    let mut req = request(false);
    req.floor_effort = Some(Box::new(|wire| {
        let mut wire = wire.clone();
        let Some(r) = &mut wire.reasoning else {
            return Ok(None);
        };
        if r.effort != "xhigh" {
            return Ok(None);
        }
        r.effort = "high".into();
        Ok(Some(wire))
    }));
    let result = e.run(&Cancel::new(), req, StreamHooks::default()).unwrap();
    assert_eq!(t.attempts(), 2);
    assert_eq!(result.effort_floor_count, 1);
    let bodies = t.requests.lock().unwrap();
    assert!(bodies[0].contains(r#""effort":"xhigh""#));
    assert!(bodies[1].contains(r#""effort":"high""#))
}
#[test]
fn does_not_floor_effort_for_unrelated_bad_request() {
    let msg = "invalid parameter effort is not the problem; schema mismatch";
    let (e, t) = engine(vec![
        reply(400, format!(r#"{{"error":{{"message":"{msg}"}}}}"#)),
        ok("unexpected retry"),
    ]);
    let mut req = request(false);
    req.floor_effort = Some(Box::new(|wire| {
        let mut wire = wire.clone();
        wire.reasoning = Some(Reasoning {
            effort: "high".into(),
            ..Default::default()
        });
        Ok(Some(wire))
    }));
    let f = failure(e.run(&Cancel::new(), req, StreamHooks::default()));
    assert_eq!(t.attempts(), 1);
    assert_eq!(f.message, msg)
}
fn stream_error(body: &str, status: u16, msg: Option<&str>) {
    let (e, t) = engine(vec![reply(200, body)]);
    let f = failure(run(&e));
    assert_eq!(t.attempts(), 1);
    assert_eq!(f.status_code, status);
    if let Some(msg) = msg {
        assert_eq!(f.message, msg)
    }
}
#[test]
fn maps_terminal_response_failed_honestly() {
    stream_error(
        "event: response.failed\ndata: {\"type\":\"response.failed\",\"response\":{\"error\":{\"status\":400,\"message\":\"real terminal failure\"}}}\n\n",
        400,
        Some("real terminal failure"),
    )
}
#[test]
fn does_not_retry_terminal_subscription_limit_without_status() {
    stream_error(
        "data: {\"type\":\"response.failed\",\"response\":{\"error\":{\"type\":\"usage_limit_reached\",\"message\":\"The usage limit has been reached\"}}}\n\n",
        403,
        None,
    )
}
#[test]
fn maps_standalone_error_sse_honestly() {
    stream_error(
        "event: error\ndata: {\"type\":\"error\",\"error\":{\"status\":400,\"message\":\"standalone error event\"}}\n\n",
        400,
        Some("standalone error event"),
    )
}
struct UnexpectedEof;
impl Read for UnexpectedEof {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "unexpected EOF",
        ))
    }
}
#[test]
fn http_error_body_read_failure_uses_transient_retries() {
    let (mut e, t) = engine(vec![
        reply(503, Body::from_reader(UnexpectedEof)),
        ok("recovered"),
    ]);
    e.max_transient_retries = Some(1);
    assert_eq!(run(&e).unwrap().response.content[0].text, "recovered");
    assert_eq!(t.attempts(), 2)
}
#[test]
fn streaming_defers_commit_until_semantic_output() {
    let (e, _) = engine(vec![ok("streamed")]);
    let order = std::cell::RefCell::new(vec![]);
    let turn = e
        .run(
            &Cancel::new(),
            request(true),
            StreamHooks {
                ready: Some(&mut |_| {
                    order.borrow_mut().push("ready");
                    Ok(())
                }),
                emit: Some(&mut |_| {
                    assert_eq!(order.borrow().first(), Some(&"ready"));
                    order.borrow_mut().push("event");
                    Ok(())
                }),
            },
        )
        .unwrap();
    assert_eq!(turn.response.content[0].text, "streamed");
    assert!(order.borrow().len() >= 2);
    assert_eq!(order.borrow()[0], "ready")
}
fn timed(streaming: bool) -> Timing {
    let (mut e, _) = engine(vec![ok(if streaming { "timed" } else { "buffered" })]);
    let base = parse_rfc3339("2026-08-07T12:00:00Z").unwrap();
    let tick = AtomicU64::new(1);
    e.now = Arc::new(move || base + Duration::from_secs(tick.fetch_add(1, Ordering::Relaxed)));
    let mut ready = |_: Headers| Ok(());
    let mut emit = |_: Event| Ok(());
    let hooks = if streaming {
        StreamHooks {
            ready: Some(&mut ready),
            emit: Some(&mut emit),
        }
    } else {
        StreamHooks::default()
    };
    e.run(&Cancel::new(), request(streaming), hooks)
        .unwrap()
        .timing
}
#[test]
fn captures_timing_with_stepping_clock() {
    let t = timed(true);
    assert!(!t.transport_wait.is_zero());
    assert!(!t.first_event.is_zero());
    assert!(t.commit >= t.first_event);
    assert!(t.total >= t.transport_wait + t.commit)
}
#[test]
fn buffered_timing_has_no_commit_leg() {
    let t = timed(false);
    assert!(t.commit.is_zero());
    assert!(!t.total.is_zero());
    assert!(!t.transport_wait.is_zero());
    assert!(!t.first_event.is_zero())
}

fn rate_limited() -> Reply {
    after(429, r#"{"error":{"message":"rate limited"}}"#, "3600")
}
#[test]
fn overlong_retry_after_returns_engine_error_not_bare_error() {
    let (mut e, _) = setup(
        script(vec![rate_limited()]),
        Config {
            retry_after_limit: 5 * MINUTE,
            ..config(100)
        },
        fixed(),
    );
    e.wait = None;
    let f = failure(run(&e));
    assert!(matches!(f.status_code, 503 | 429));
    assert!(!f.retryable);
    assert_eq!(f.retry_after, "3600")
}
fn half_open(input: Script, cfg: Config) -> (Engine, Arc<Script>, Arc<TestClock>) {
    let clock = Arc::new(TestClock(Mutex::new(now())));
    let (e, t) = setup(input, cfg, clock.clone());
    e.retry.failed(Probe::NONE, true);
    assert_eq!(e.retry.snapshot().state, State::Open);
    clock.advance(MINUTE);
    (e, t, clock)
}
fn canceling(ctx: &Cancel) -> Script {
    Script {
        cancel: Some(ctx.clone()),
        ..Default::default()
    }
}
#[test]
fn canceled_half_open_probe_does_not_stick() {
    let ctx = Cancel::new();
    let (e, _, _) = half_open(canceling(&ctx), config(1));
    assert!(matches!(
        e.run(&ctx, request(false), StreamHooks::default()),
        Err(Error::Canceled)
    ));
    let s = e.retry.snapshot();
    assert_eq!(s.state, State::HalfOpen);
    assert_eq!(s.failures, 1);
    e.retry.allow().unwrap();
    assert_eq!(e.retry.allow(), Err(RetryError::CircuitOpen))
}
#[test]
fn malformed_rate_limit_does_not_abort_turn() {
    let limits = "data: {\"type\":\"codex.rate_limits\",\"rate_limits\":{\"primary\":{\"used_percent\":\"n/a\"}}}\n\n";
    for streaming in [false, true] {
        let (mut e, _) = engine(vec![reply(200, format!("{limits}{}", success("hello")))]);
        e.rate_limit = Some(Arc::new(|_| panic!("invalid telemetry was recorded")));
        let r = e
            .run(&Cancel::new(), request(streaming), StreamHooks::default())
            .unwrap();
        assert_eq!(r.attempts, 1);
        assert_eq!(r.response.content.len(), 1);
        assert_eq!(r.response.content[0].text, "hello")
    }
}
#[test]
fn empty_completion_exhaustion_releases_half_open_probe() {
    let (mut e, _, clock) = half_open(script(repeated(EMPTY, 1)), config(1));
    e.max_empty_retries = Some(0);
    assert_eq!(failure(run(&e)).message, NO_OUTPUT);
    clock.advance(MINUTE);
    e.retry.allow().unwrap();
}
#[test]
fn empty_completion_budget_exhaustion_releases_half_open_probe() {
    let (mut e, _, clock) = half_open(
        script(repeated(EMPTY, 2)),
        Config {
            budget: 1,
            ..config(1)
        },
    );
    e.max_empty_retries = Some(10);
    assert_eq!(
        failure(run(&e)).message,
        RetryError::BudgetExhausted.to_string()
    );
    clock.advance(MINUTE);
    e.retry.allow().unwrap();
}
#[test]
fn overlong_retry_after_releases_half_open_probe() {
    let (e, _, clock) = half_open(
        script(vec![rate_limited()]),
        Config {
            retry_after_limit: 5 * MINUTE,
            ..config(1)
        },
    );
    assert_eq!(failure(run(&e)).retry_after, "3600");
    clock.advance(MINUTE);
    e.retry.allow().unwrap();
}
#[test]
fn empty_completion_retry_holds_half_open_probe() {
    let (mut e, t, _) = half_open(script(vec![reply(200, EMPTY), ok("recovered")]), config(1));
    e.max_empty_retries = Some(2);
    let result = run(&e).unwrap();
    assert_eq!(t.attempts(), 2);
    assert_eq!(result.response.content[0].text, "recovered")
}
#[test]
fn failed_open_circuit_skips_wait_and_returns_engine_error() {
    let (mut e, t) = setup(script(vec![reply(503, UNAVAILABLE)]), config(1), fixed());
    e.max_transient_retries = Some(3);
    e.wait = Some(Arc::new(|_, _, _| panic!("wait after circuit opened")));
    let f = failure(run(&e));
    assert_eq!(f.status_code, 503);
    assert!(!f.retryable);
    assert!(f.message.contains(&RetryError::CircuitOpen.to_string()));
    assert_eq!(t.attempts(), 1)
}
#[test]
fn consume_ignores_trailing_events_after_terminal() {
    let limits = "event: codex.rate_limits\ndata: {\"type\":\"codex.rate_limits\",\"rate_limits\":{\"limit_reached\":true},\"credits\":{\"has_credits\":true,\"unlimited\":false}}\n\n";
    let late = "event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"output_index\":0,\"delta\":\"late\"}\n\n";
    let malformed = "event: codex.rate_limits\ndata: {\"type\":\"codex.rate_limits\",\"credits\":{\"has_credits\":true}}\n\n";
    let truncated =
        "event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\"";
    for trailing in [limits, late, malformed, truncated] {
        let (mut e, t) = engine(vec![reply(200, success("ok") + trailing)]);
        let (log, record) = capture();
        e.rate_limit = Some(record);
        let turn = run(&e).unwrap();
        assert_eq!(turn.response.content[0].text, "ok");
        assert_eq!(t.attempts(), 1);
        let snapshots = log.lock().unwrap();
        if trailing == limits {
            assert_eq!(snapshots.len(), 1);
            assert!(snapshots[0].limit_reached)
        } else if trailing == malformed {
            // Go keeps the snapshot but omits credits without both flags.
            assert_eq!(snapshots.len(), 1);
            assert!(snapshots[0].credits.is_none());
        } else {
            assert!(snapshots.is_empty())
        }
    }
}
#[test]
fn retries_nil_transport_response() {
    let (e, t) = engine(vec![Ok(None), ok("recovered")]);
    assert_eq!(run(&e).unwrap().response.content[0].text, "recovered");
    assert_eq!(t.attempts(), 2)
}
#[test]
fn prepare_retry_error_does_not_double_count_failed() {
    let (mut e, _) = setup(script(vec![reply(503, UNAVAILABLE)]), config(1), fixed());
    e.max_transient_retries = Some(3);
    assert!(
        failure(run(&e))
            .message
            .contains(&RetryError::CircuitOpen.to_string())
    );
    assert_eq!(e.retry.snapshot().failures, 1);
    let (mut e, _) = engine(vec![reply(503, UNAVAILABLE)]);
    e.wait = Some(Arc::new(|ctx, _, _| {
        ctx.cancel();
        Err(RetryError::Canceled)
    }));
    assert!(matches!(run(&e), Err(Error::Canceled)));
    assert_eq!(e.retry.snapshot().failures, 1)
}
#[test]
fn client_cancel_does_not_count_as_retryable_codex_failure() {
    let ctx = Cancel::new();
    let (e, _) = setup(canceling(&ctx), config(1), fixed());
    assert!(matches!(
        e.run(&ctx, request(false), StreamHooks::default()),
        Err(Error::Canceled)
    ));
    let s = e.retry.snapshot();
    assert_eq!(s.failures, 0);
    assert_eq!(s.state, State::Closed);
    e.retry.allow().unwrap();
}
struct CancelAtEof {
    data: Cursor<Vec<u8>>,
    cancel: Cancel,
}
impl Read for CancelAtEof {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        let n = self.data.read(b)?;
        if n == 0 {
            self.cancel.cancel()
        }
        Ok(n)
    }
}
fn cancel_at_eof(s: String, ctx: &Cancel) -> Reply {
    reply(
        200,
        Body::from_reader(CancelAtEof {
            data: Cursor::new(s.into_bytes()),
            cancel: ctx.clone(),
        }),
    )
}
#[test]
fn drain_cancel_after_terminal_succeeds() {
    let ctx = Cancel::new();
    let (e, t) = engine(vec![cancel_at_eof(success("ok"), &ctx)]);
    let r = e.run(&ctx, request(false), StreamHooks::default()).unwrap();
    assert!(ctx.is_cancelled());
    assert_eq!(r.response.content[0].text, "ok");
    assert_eq!(t.attempts(), 1);
    let s = e.retry.snapshot();
    assert_eq!(s.failures, 0);
    assert_eq!(s.state, State::Closed)
}
#[test]
fn terminal_completes_when_upstream_leaves_body_open() {
    use std::io::Write;
    for streaming in [false, true] {
        let (body, mut writer) = io::pipe().unwrap();
        let (e, _) = engine(vec![reply(200, Body::from_reader(body))]);
        let (tx, rx) = mpsc::channel();
        let thread = thread::spawn(move || {
            tx.send(e.run(&Cancel::new(), request(streaming), StreamHooks::default()))
                .unwrap()
        });
        writer.write_all(success("complete").as_bytes()).unwrap();
        let turn = rx
            .recv_timeout(Duration::from_secs(2))
            .expect("completed turn still waiting for EOF")
            .unwrap();
        assert_eq!(turn.response.content[0].text, "complete");
        drop(writer);
        thread.join().unwrap()
    }
}
#[test]
fn ctx_cancel_before_terminal_does_not_succeed_or_retry() {
    let partial = "event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"output_index\":0,\"content_index\":0,\"delta\":\"x\"}\n\n";
    for streaming in [false, true] {
        let ctx = Cancel::new();
        let (e, t) = engine(vec![cancel_at_eof(partial.into(), &ctx)]);
        let mut ready = |_: Headers| Ok(());
        let mut emit = |_: Event| Ok(());
        let hooks = if streaming {
            StreamHooks {
                ready: Some(&mut ready),
                emit: Some(&mut emit),
            }
        } else {
            StreamHooks::default()
        };
        assert!(matches!(
            e.run(&ctx, request(streaming), hooks),
            Err(Error::Canceled)
        ));
        assert_eq!(t.attempts(), 1);
        assert_eq!(e.retry.snapshot().failures, 0)
    }
}
#[test]
fn context_overflow_does_not_retry_full_history() {
    for raw in [
        r#"{"type":"response.failed","response":{"error":{"code":"context_length_exceeded","message":"Input exceeds the context window"}}}"#,
        r#"{"type":"error","code":"context_length_exceeded","message":"Input exceeds the context window"}"#,
    ] {
        let (e, t) = engine(vec![reply(200, format!("data: {raw}\n\n"))]);
        let f = failure(e.run(&Cancel::new(), request(true), StreamHooks::default()));
        assert_eq!(f.status_code, 400);
        assert_eq!(t.attempts(), 1);
        assert_eq!(f.message, "Input exceeds the context window")
    }
}
#[test]
fn late_success_cannot_close_circuit_during_cooldown() {
    let (e, _) = setup(script(vec![ok("late")]), config(1), fixed());
    e.run(
        &Cancel::new(),
        request(true),
        StreamHooks {
            ready: Some(&mut |_| {
                e.retry.failed(Probe::NONE, true);
                Ok(())
            }),
            emit: None,
        },
    )
    .unwrap();
    assert_eq!(e.retry.allow(), Err(RetryError::CircuitOpen))
}
#[test]
fn interrupted_reasoning_retry_redacts_last_event() {
    let partial = "data: {\"type\":\"response.output_item.added\",\"output_index\":0,\"item\":{\"type\":\"reasoning\",\"id\":\"rs_1\",\"encrypted_content\":\"private-replay\"}}\n\n";
    let (e, t) = engine(vec![reply(200, partial), ok("recovered")]);
    let r = e
        .run(&Cancel::new(), request(true), StreamHooks::default())
        .unwrap();
    assert_eq!(r.attempts, 2);
    let log = t.diagnostics.lock().unwrap();
    assert_eq!(log.len(), 1);
    let event = log[0].2.event.as_str();
    assert!(event.contains("response.output_item.added"));
    assert!(!event.contains("private-replay"))
}

#[test]
fn stream_failure_after_commit_never_replays() {
    let partial = "data: {\"type\":\"response.output_text.delta\",\"output_index\":0,\"delta\":\"visible\"}\n\n";
    let (e, t) = engine(vec![reply(200, partial)]);
    let mut emitted = vec![];
    let f = failure(e.run(
        &Cancel::new(),
        request(true),
        StreamHooks {
            ready: None,
            emit: Some(&mut |v| {
                emitted.push(v);
                Ok(())
            }),
        },
    ));
    assert!(f.retryable);
    assert_eq!(t.attempts(), 1);
    assert!(
        matches!(&emitted[..],[Event::ContentStart(0,_),Event::ContentDelta(0,_,s)] if s=="visible")
    );
    assert_eq!(e.retry.snapshot().failures, 1);
    assert!(t.diagnostics.lock().unwrap().is_empty());
}

#[test]
fn effort_parameter_controls_fallback() {
    let f = Failure {
        status_code: 400,
        message: "Unsupported reasoning.effort for this account".into(),
        ..Default::default()
    };
    assert!(unsupported_effort(&f, b"{}"));
    assert!(!unsupported_effort(
        &f,
        br#"{"error":{"param":"input","code":"invalid_value"}}"#
    ));
    let f = Failure {
        message: "unsupported effortful".into(),
        ..f
    };
    assert!(!unsupported_effort(&f, b"{}"));
    assert!(unsupported_effort(
        &f,
        br#"{"error":{"param":"reasoning.effort","code":"unsupported_value"}}"#
    ));
}
