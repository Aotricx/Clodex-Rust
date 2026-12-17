use super::*;
use crate::{engine, retry};
use std::{
    io::{self, Read},
    sync::{Barrier, Mutex},
    thread,
    time::Instant,
};
const SEC: Duration = Duration::from_secs(1);
const ID: &str = "123e4567-e89b-12d3-a456-426614174000";
type Attempt = (upstream::Session, codexwire::Request);
struct Transport {
    status: u16,
    body: String,
    calls: Mutex<Vec<Attempt>>,
}
impl Transport {
    fn new(status: u16, body: impl Into<String>) -> Arc<Self> {
        Arc::new(Self {
            status,
            body: body.into(),
            calls: Mutex::default(),
        })
    }
    fn success(text: &str) -> Arc<Self> {
        Self::new(200, success(text))
    }
}
impl engine::Transport for Transport {
    fn stream(
        &self,
        _: &Cancel,
        s: &upstream::Session,
        r: &codexwire::Request,
    ) -> Result<Option<http::Response>, upstream::Error> {
        self.calls.lock().unwrap().push((s.clone(), r.clone()));
        Ok(Some(http::Response::new(
            self.status,
            http::Headers::new(),
            self.body.clone().into_bytes(),
        )))
    }
}
fn success(text: &str) -> String {
    let encoded = json::to_string(&text.into());
    format!(
        "event: response.output_text.done\ndata: {{\"type\":\"response.output_text.done\",\"output_index\":0,\"content_index\":0,\"text\":{encoded}}}\n\nevent: response.completed\ndata: {{\"type\":\"response.completed\",\"response\":{{\"id\":\"r\",\"usage\":{{\"input_tokens\":7,\"output_tokens\":3,\"total_tokens\":10}}}}}}\n\n"
    )
}
fn build(
    transport: Arc<dyn engine::Transport>,
    parallel: bool,
    random: Option<Box<dyn Read + Send>>,
) -> MessagesService {
    let retry = retry::Controller::new_real(
        retry::Config {
            base_delay: Duration::from_millis(1),
            max_delay: Duration::from_millis(2),
            retry_after_limit: SEC,
            budget: if parallel { 1000 } else { 100 },
            budget_window: Duration::from_secs(60),
            failure_threshold: if parallel { 1000 } else { 20 },
            circuit_cooldown: SEC,
        },
        Box::new(|| 0.0),
    )
    .unwrap();
    let mut engine = engine::Engine::new(transport, Arc::new(retry));
    engine.wait = Some(Arc::new(|_, _, _| Ok(())));
    MessagesService::new(MessagesOptions {
        catalog: Some(Arc::new(Fallback::default())),
        status: Some(Arc::new(status::State::new("test"))),
        default_model: "gpt-5.6-sol:medium".into(),
        engine: Some(engine),
        random,
        ..Default::default()
    })
    .unwrap()
}
fn service(t: Arc<dyn engine::Transport>) -> MessagesService {
    build(t, false, None)
}
fn prompt(content: &str, max: u32, stream: bool) -> Request {
    request(
        "POST",
        MESSAGES,
        &format!(
            r#"{{"model":"gpt-5.6-luna:low","max_tokens":{max},"messages":[{{"role":"user","content":"{content}"}}],"stream":{stream}}}"#
        ),
    )
}
#[test]
fn buffered_and_streaming_use_same_reducer() {
    for stream in [false, true] {
        let t = Transport::success("hello");
        let s = service(t.clone());
        let mut r = prompt("say hello", 32000, stream);
        r.url.raw_query = "beta=true".into();
        r.headers.set("x-claude-code-session-id", ID);
        let w = run(&s, r);
        assert_eq!(w.status(), 200, "{}", text(&w));
        if stream {
            assert_eq!(header(&w, "Content-Type"), "text/event-stream");
            let output = text(&w);
            for marker in [
                r#""text":"hello""#,
                r#""input_tokens":7"#,
                r#""output_tokens":3"#,
            ] {
                assert!(output.contains(marker), "{output}")
            }
            let mut rest = output;
            for name in [
                "message_start",
                "content_block_start",
                "content_block_delta",
                "content_block_stop",
                "message_delta",
                "message_stop",
            ] {
                rest = rest
                    .split_once(&format!("event: {name}"))
                    .unwrap_or_else(|| panic!("{name} in {output}"))
                    .1
            }
        } else {
            assert_eq!(header(&w, "Content-Type"), JSON);
            let v = body(&w);
            assert_eq!(field(&v, "model").as_str(), Some("gpt-5.6-luna:low"));
            assert_eq!(field(&v, "stop_reason").as_str(), Some("end_turn"));
            let a = field(&v, "content").as_array().unwrap();
            assert_eq!(a.len(), 1);
            assert_eq!(field(&a[0], "text").as_str(), Some("hello"));
            assert_eq!(field(&v, "usage/input_tokens").as_i64(), Some(7));
            assert_eq!(field(&v, "usage/output_tokens").as_i64(), Some(3))
        }
        let calls = t.calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        let (session, wire) = &calls[0];
        assert_eq!(session.session_id, ID);
        assert!(!session.thread_id.is_empty());
        assert_ne!(session.session_id, session.thread_id);
        assert_eq!(wire.prompt_cache_key, session.thread_id);
        assert_eq!(wire.model, "gpt-5.6-luna");
        assert_eq!(wire.reasoning.as_ref().unwrap().effort, "low");
    }
}
#[test]
fn failure_before_semantic_output_preserves_http_error() {
    let s = service(Transport::new(
        403,
        r#"{"detail":"account cannot use model"}"#,
    ));
    let w = run(&s, prompt("x", 1, true));
    check_error(&w, 403, "permission_error");
    assert!(text(&w).contains("account cannot use model"))
}
#[test]
fn incomplete_tool_input_keeps_partial_turn() {
    for stream in [false, true] {
        let s = service(Transport::new(200, PARTIAL));
        let w = run(&s, prompt("hello", 1, stream));
        assert_eq!(w.status(), 200);
        let out = text(&w);
        assert!(
            out.contains(r#""text":"hello""#) && out.contains(r#""stop_reason":"max_tokens""#),
            "{out}"
        );
        if stream {
            assert!(
                out.contains(r#""partial_json":"{\"q\":""#)
                    && out.contains("event: message_stop")
                    && !out.contains("event: error"),
                "{out}"
            )
        } else {
            body(&w);
            assert!(!out.contains("tool_use"))
        }
    }
}
struct Hang(mpsc::Sender<()>);
impl engine::Transport for Hang {
    fn stream(
        &self,
        c: &Cancel,
        _: &upstream::Session,
        _: &codexwire::Request,
    ) -> Result<Option<http::Response>, upstream::Error> {
        self.0.send(()).unwrap();
        c.wait();
        Err(upstream::Error::Message("context canceled".into()))
    }
}
#[test]
fn pre_commit_cancel_writes_json_error() {
    for stream in [false, true] {
        let (start, rx) = mpsc::channel();
        let s = service(Arc::new(Hang(start)));
        let mut r = prompt("x", 1, stream);
        let c = Cancel::new();
        r.set_cancel(c.clone());
        let (tx, done) = mpsc::channel();
        let worker = thread::spawn(move || tx.send(run(&s, r)).unwrap());
        rx.recv_timeout(SEC).unwrap();
        assert!(done.try_recv().is_err());
        c.cancel();
        let w = done.recv_timeout(SEC).unwrap();
        worker.join().unwrap();
        assert!(matches!(w.status(), 499 | 500));
        check_error(&w, w.status(), "api_error");
        assert!(!text(&w).contains("message_start"))
    }
}
const EMPTY: &str = "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"r\",\"usage\":{\"input_tokens\":1,\"output_tokens\":0,\"total_tokens\":1}}}\n\n";
#[test]
fn empty_completion_never_commits_streaming_200() {
    let t = Transport::new(200, EMPTY);
    let mut s = service(t.clone());
    s.engine.max_empty_retries = Some(0);
    let w = run(&s, prompt("x", 1, true));
    check_error(&w, 503, "api_error");
    assert_eq!(t.calls.lock().unwrap().len(), 1);
    assert!(!text(&w).contains("message_start"))
}
#[test]
fn synchronizes_retry_budget_and_circuit_status() {
    let mut s = service(Transport::new(200, EMPTY));
    assert_eq!(s.status.snapshot().retry.remaining_budget, 100);
    s.engine.max_empty_retries = Some(1);
    run(&s, prompt("x", 1, false));
    assert_eq!(s.status.snapshot().retry.remaining_budget, 99)
}
#[test]
fn streaming_records_timing_sample() {
    check_timing(true)
}
#[test]
fn buffered_records_timing_sample() {
    check_timing(false)
}
fn check_timing(stream: bool) {
    let mut s = service(Transport::success("timed"));
    let base = Instant::now();
    let tick = AtomicUsize::new(1);
    s.now = Arc::new(move || base + Duration::from_secs(tick.fetch_add(1, SeqCst) as u64));
    let w = run(&s, prompt("x", 1, stream));
    assert_eq!(w.status(), 200);
    let timing = s.status.snapshot().timing;
    assert_eq!(timing.count, 1);
    assert_eq!(timing.samples.len(), 1);
    let a = &timing.samples[0];
    assert!(a.ttft_millis > 0 && a.total_millis >= a.ttft_millis);
    assert_eq!(a.attempts, 1);
    if !stream {
        assert_eq!(a.commit_millis, 0)
    }
}
#[test]
fn failure_records_no_timing_sample() {
    let s = service(Transport::new(
        403,
        r#"{"error":{"message":"account cannot use model"}}"#,
    ));
    run(&s, prompt("x", 1, true));
    let t = s.status.snapshot().timing;
    assert_eq!(t.count, 0);
    assert!(t.samples.is_empty())
}
#[test]
fn stream_replay_sizes() {
    let delta = "data: {\"type\":\"response.output_text.delta\",\"output_index\":0,\"content_index\":0,\"delta\":\" code\"}\n\n";
    for size in [256, 4096] {
        let s = service(Transport::new(
            200,
            delta.repeat(size) + &success(&" code".repeat(size)),
        ));
        let w = run(
            &s,
            request(
                "POST",
                MESSAGES,
                r#"{"model":"gpt-6.2-sol","max_tokens":8192,"stream":true,"messages":[{"role":"user","content":"Explain this file."}]}"#,
            ),
        );
        assert_eq!(w.status(), 200);
        assert!(text(&w).ends_with("data: {\"type\":\"message_stop\"}\n\n"))
    }
}
#[test]
fn accepts_claude_code_thinking_display_updates() {
    let t = Transport::success("hi");
    let s = service(t.clone());
    let mut r = request("POST", "/v1/messages?beta=true", UPDATES);
    r.headers.set("anthropic-beta","claude-code-20250219,context-management-2025-06-27,thinking-token-count-2026-05-13,effort-2025-11-24,thinking-display-updates-2026-08-18");
    let w = run(&s, r);
    assert_eq!(w.status(), 200);
    assert!(text(&w).contains("message_stop"));
    assert_eq!(t.calls.lock().unwrap().len(), 1);
    assert_eq!(
        s.status.snapshot().translation_warnings.by_kind["thinking.display_unsupported"],
        1
    )
}
#[derive(Default)]
struct Counter(Mutex<String>);
impl RequestCounter for Counter {
    fn count(&self, r: &codexwire::Request) -> Result<usize, String> {
        self.0.lock().unwrap().clone_from(&r.prompt_cache_key);
        Ok(1)
    }
}
#[test]
fn count_prompt_cache_key_matches_messages_session() {
    let counter = Arc::new(Counter::default());
    let h = Handler::new(Options {
        counter: Some(counter.clone()),
        ..options()
    })
    .unwrap();
    let t = Transport::success("counted");
    let s = service(t.clone());
    let header = "session-count";
    let make = |p, b| {
        let mut r = request("POST", p, b);
        r.headers.set("x-claude-code-session-id", header);
        r
    };
    let count = r#"{"model":"gpt-5.6-luna:low","messages":[{"role":"user","content":[{"type":"text","text":"count","cache_control":{"type":"ephemeral"}}]}]}"#;
    assert_eq!(run(&h, make(COUNT, count)).status(), 200);
    let msg = count.replacen('{', r#"{"max_tokens":1,"#, 1);
    assert_eq!(run(&s, make(MESSAGES, &msg)).status(), 200);
    let calls = t.calls.lock().unwrap();
    assert_eq!(calls.len(), 1);
    let key = counter.0.lock().unwrap();
    assert!(!key.is_empty());
    assert_eq!(*key, calls[0].1.prompt_cache_key);
    assert_eq!(*key, session(header, random16).unwrap().thread_id)
}
const PARTIAL: &str = r#"data: {"type":"response.output_text.delta","output_index":0,"delta":"hello"}

data: {"type":"response.output_item.added","output_index":1,"item":{"id":"fc_1","type":"function_call","call_id":"call_1","name":"lookup","arguments":""}}

data: {"type":"response.function_call_arguments.delta","output_index":1,"delta":"{\"q\":"}

data: {"type":"response.incomplete","response":{"id":"r","incomplete_details":{"reason":"max_output_tokens"},"usage":{"input_tokens":1,"output_tokens":2}}}

"#;
const UPDATES: &str = r#"{
		"model":"gpt-5.6-luna:low","max_tokens":32000,"stream":true,
		"messages":[{"role":"user","content":"say hi"}],
		"thinking":{"type":"adaptive","display":"updates"},
		"output_config":{"effort":"high"},
		"context_management":{"edits":[{"type":"clear_thinking_20251015","keep":"all"}]}
	}"#;

struct SerialRandom {
    active: std::sync::atomic::AtomicBool,
    next: u8,
}
impl Read for SerialRandom {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        if self.active.swap(true, SeqCst) {
            return Err(io::Error::other("concurrent random read"));
        }
        thread::sleep(Duration::from_millis(2));
        for byte in b.iter_mut() {
            self.next = self.next.wrapping_add(1);
            *byte = self.next
        }
        self.active.store(false, SeqCst);
        Ok(b.len())
    }
}
#[test]
fn parallel_streaming_and_buffered_sessions() {
    let s = build(
        Transport::success("parallel"),
        true,
        Some(Box::new(SerialRandom {
            active: false.into(),
            next: 0,
        })),
    );
    let start = Barrier::new(64);
    thread::scope(|scope| {
        for i in 0..64 {
            let s = &s;
            let start = &start;
            scope.spawn(move || {
                start.wait();
                let mut r = prompt("parallel", 32, i % 2 == 0);
                r.headers
                    .set("x-claude-code-session-id", format!("parallel-session-{i}"));
                let w = run(s, r);
                assert_eq!(w.status(), 200);
                assert!(text(&w).contains("parallel"))
            });
        }
    })
}
struct ObservedWriter {
    inner: Writer,
    first: Option<mpsc::Sender<()>>,
    release: Option<mpsc::Receiver<()>>,
}
impl messages::Output for ObservedWriter {
    fn response(&mut self) -> &mut Writer {
        &mut self.inner
    }
}
impl Write for ObservedWriter {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        if let Some(tx) = self.first.take() {
            tx.send(()).unwrap();
            if let Some(rx) = self.release.take() {
                rx.recv_timeout(SEC).unwrap()
            }
        }
        self.inner.write(b)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}
fn observed(first: mpsc::Sender<()>, release: Option<mpsc::Receiver<()>>) -> ObservedWriter {
    ObservedWriter {
        inner: Writer::recorder(),
        first: Some(first),
        release,
    }
}
#[test]
fn slow_backpressured_writer() {
    let service = build(Transport::success(&"x".repeat(4096)), true, None);
    let (first, blocked) = mpsc::channel();
    let (release, rx) = mpsc::channel();
    let (tx, done) = mpsc::channel();
    let worker = thread::spawn(move || {
        let mut w = observed(first, Some(rx));
        service.serve_to(&mut prompt("slow", 8192, true), &mut w);
        tx.send(w.inner).unwrap()
    });
    blocked.recv_timeout(SEC).unwrap();
    assert!(matches!(
        done.recv_timeout(Duration::from_millis(20)),
        Err(mpsc::RecvTimeoutError::Timeout)
    ));
    release.send(()).unwrap();
    let w = done.recv_timeout(SEC).unwrap();
    worker.join().unwrap();
    assert_eq!(w.status(), 200);
    assert!(text(&w).contains("event: message_stop"))
}

const DELTA: &str = "event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"output_index\":0,\"content_index\":0,\"delta\":\"a\"}\n\n";
struct Pause {
    entered: mpsc::Sender<()>,
    release: Cancel,
    terminal: bool,
}
struct PausedBody {
    data: Cursor<Vec<u8>>,
    pause: Option<(mpsc::Sender<()>, Cancel, bool)>,
    ctx: Cancel,
}
impl Read for PausedBody {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        let n = self.data.read(b)?;
        if n != 0 {
            return Ok(n);
        }
        let Some((entered, release, terminal)) = self.pause.take() else {
            return Ok(0);
        };
        entered.send(()).unwrap();
        while !release.is_cancelled() {
            if self.ctx.sleep(Duration::from_millis(1)).is_err() {
                return Ok(0);
            }
        }
        if terminal {
            return Ok(0);
        }
        self.data = Cursor::new(success("b").into_bytes());
        self.data.read(b)
    }
}
impl engine::Transport for Pause {
    fn stream(
        &self,
        ctx: &Cancel,
        _: &upstream::Session,
        _: &codexwire::Request,
    ) -> Result<Option<http::Response>, upstream::Error> {
        let first = if self.terminal {
            success("hello")
        } else {
            DELTA.into()
        };
        let reader = PausedBody {
            data: Cursor::new(first.into_bytes()),
            pause: Some((self.entered.clone(), self.release.clone(), self.terminal)),
            ctx: ctx.clone(),
        };
        Ok(Some(http::Response::new(
            200,
            http::Headers::new(),
            http::Body::from_reader(reader),
        )))
    }
}
fn heartbeat(terminal: bool) -> (Writer, status::TimingSummary) {
    let (entered, rx) = mpsc::channel();
    let release = Cancel::new();
    let mut s = service(Arc::new(Pause {
        entered,
        release: release.clone(),
        terminal,
    }));
    s.heartbeat = Duration::from_millis(5);
    let worker = thread::spawn(move || {
        let w = run(&s, prompt("x", 1, true));
        (w, s.status.snapshot().timing)
    });
    rx.recv_timeout(SEC).unwrap();
    thread::sleep(Duration::from_millis(20));
    release.cancel();
    worker.join().unwrap()
}
#[test]
fn emits_idle_ping_after_commit() {
    let (w, _) = heartbeat(false);
    assert!(
        text(&w).contains("event: ping\ndata: {\"type\":\"ping\"}"),
        "{}",
        text(&w)
    )
}
#[test]
fn heartbeat_after_message_stop_still_records_success() {
    let (w, t) = heartbeat(true);
    assert_eq!(w.status(), 200);
    assert!(text(&w).contains("event: message_stop"));
    assert_eq!(t.count, 1);
    assert_eq!(t.samples.len(), 1)
}

struct CancelAware {
    canceled: mpsc::Sender<()>,
    done: mpsc::Sender<()>,
    worker: Mutex<Option<thread::JoinHandle<()>>>,
}
struct Pipe(mpsc::Receiver<Vec<u8>>);
impl Read for Pipe {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        match self.0.recv() {
            Ok(data) => {
                b[..data.len()].copy_from_slice(&data);
                Ok(data.len())
            }
            Err(_) => Err(io::Error::other("context canceled")),
        }
    }
}
impl engine::Transport for CancelAware {
    fn stream(
        &self,
        c: &Cancel,
        _: &upstream::Session,
        _: &codexwire::Request,
    ) -> Result<Option<http::Response>, upstream::Error> {
        let (tx, rx) = mpsc::sync_channel(0);
        let token = c.clone();
        let canceled = self.canceled.clone();
        let done = self.done.clone();
        *self.worker.lock().unwrap() = Some(thread::spawn(move || {
            tx.send(DELTA.replace("\"a\"", "\"started\"").into_bytes())
                .unwrap();
            token.wait();
            canceled.send(()).unwrap();
            drop(tx);
            done.send(()).unwrap()
        }));
        Ok(Some(http::Response::new(
            200,
            http::Headers::new(),
            http::Body::from_reader(Pipe(rx)),
        )))
    }
}
#[test]
fn mid_stream_cancellation_cancels_upstream_and_joins_workers() {
    let (canceled, upstream) = mpsc::channel();
    let (done, body) = mpsc::channel();
    let transport = Arc::new(CancelAware {
        canceled,
        done,
        worker: Mutex::default(),
    });
    let service = build(transport.clone(), true, None);
    let (first, started) = mpsc::channel();
    let (tx, handler) = mpsc::channel();
    let ctx = Cancel::new();
    let mut r = prompt("cancel", 32, true);
    r.set_cancel(ctx.clone());
    let worker = thread::spawn(move || {
        service.serve_to(&mut r, &mut observed(first, None));
        tx.send(()).unwrap()
    });
    started.recv_timeout(SEC).unwrap();
    ctx.cancel();
    for rx in [upstream, body, handler] {
        rx.recv_timeout(SEC).unwrap()
    }
    // Joining both owned workers also joins the scoped engine thread. This
    // checks this turn's lifetime independently of other tests' thread counts.
    worker.join().unwrap();
    transport
        .worker
        .lock()
        .unwrap()
        .take()
        .unwrap()
        .join()
        .unwrap();
}
