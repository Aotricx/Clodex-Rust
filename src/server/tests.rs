use super::*;
use std::sync::{
    atomic::{AtomicUsize, Ordering::SeqCst},
    mpsc,
};
const COUNT: &str = "/v1/messages/count_tokens";
const MESSAGES: &str = "/v1/messages";
const JSON: &str = "application/json";
const INVALID: &str = "invalid_request_error";
#[derive(Default)]
struct Fallback(AtomicUsize);
impl CatalogResolver for Fallback {
    fn resolve(&self, _: &Cancel, _: bool) -> Result<catalog::Resolution, String> {
        self.0.fetch_add(1, SeqCst);
        Ok(catalog::Resolution {
            catalog: catalog::load_fallback().unwrap(),
            source: catalog::Source::Fallback,
            ..Default::default()
        })
    }
}
fn empty(_: &mut Request, w: &mut Writer) {
    w.write_header(204)
}
fn options() -> Options {
    Options {
        version: "test-version".into(),
        status: Some(Arc::new(status::State::new("test-version"))),
        catalog: Some(Arc::new(Fallback::default())),
        counter: Some(Arc::new(tokenizer::Counter::new())),
        default_model: "gpt-5.6-sol:medium".into(),
        messages: Some(Box::new(empty)),
        ..Default::default()
    }
}
fn request(method: &str, path: &str, body: &str) -> Request {
    let mut r = Request::new_test(method, path, body);
    r.headers.set("Content-Type", JSON);
    r
}
fn run(h: &impl http::Handler, mut r: Request) -> Writer {
    let mut w = Writer::recorder();
    h.serve(&mut r, &mut w);
    w
}
fn get(h: &impl http::Handler, path: &str) -> Writer {
    run(h, request("GET", path, ""))
}
fn header<'a>(w: &'a Writer, k: &str) -> &'a str {
    w.recorded().unwrap().headers.get_str(k)
}
fn text(w: &Writer) -> &str {
    std::str::from_utf8(&w.recorded().unwrap().body).unwrap()
}
fn body(w: &Writer) -> Value {
    json::parse(text(w)).unwrap()
}
fn field<'a>(v: &'a Value, path: &str) -> &'a Value {
    path.split('/')
        .fold(v, |v, k| v.get(k).unwrap_or_else(|| panic!("{k} in {v:?}")))
}
fn check_error(w: &Writer, code: u16, kind: &str) {
    assert_eq!(w.status(), code, "{}", text(w));
    assert_eq!(header(w, "Content-Type"), JSON);
    let v = body(w);
    assert_eq!(field(&v, "type").as_str(), Some("error"));
    assert_eq!(field(&v, "error/type").as_str(), Some(kind));
    assert!(!field(&v, "error/message").as_str().unwrap().is_empty())
}
#[test]
fn gets_catalog_model_by_id() {
    let h = Handler::new(options()).unwrap();
    for (m, id, status) in [
        ("GET", "gpt-6-luna:low", 200),
        ("HEAD", "gpt-6-luna:low", 200),
        ("GET", "gpt-missing", 404),
        ("POST", "gpt-6-luna:low", 405),
    ] {
        let w = run(&h, request(m, &format!("/v1/models/{id}"), ""));
        assert_eq!(w.status(), status);
        if m == "HEAD" {
            assert!(text(&w).is_empty())
        }
        if m == "GET" && status == 200 {
            let v = body(&w);
            assert_eq!(field(&v, "id").as_str(), Some(id));
            assert_eq!(field(&v, "type").as_str(), Some("model"))
        }
    }
}
#[test]
fn health_root_probe_status_and_unknown_route() {
    let h = Handler::new(options()).unwrap();
    for path in ["/", "/missing"] {
        check_error(&get(&h, path), 404, "not_found_error")
    }
    let w = run(&h, request("HEAD", "/", ""));
    assert_eq!(w.status(), 404);
    assert!(text(&w).is_empty());
    assert_eq!(header(&w, "Clodex-Version"), "test-version");
    assert_eq!(header(&w, "Content-Type"), JSON);
    let w = get(&h, "/healthz");
    assert_eq!(w.status(), 200);
    assert_eq!(header(&w, "Content-Type"), JSON);
    assert_eq!(header(&w, "Cache-Control"), "no-store");
    assert_eq!(
        text(&w),
        r#"{"auth_store":"","service":"clodex","status":"ok","version":"test-version"}"#
    );
    h.status.record_warning("test.warning");
    let v = body(&get(&h, "/status"));
    assert_eq!(field(&v, "version").as_str(), Some("test-version"));
    assert_eq!(
        field(&v, "translation_warnings/by_kind/test.warning").as_i64(),
        Some(1)
    )
}
#[test]
fn refreshes_dynamic_status_before_snapshot() {
    let mut o = options();
    let state = o.status.clone().unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let n = calls.clone();
    o.before_status = Some(Box::new(move |_| {
        n.fetch_add(1, SeqCst);
        state.set_auth(status::AuthSummary {
            source: "codex-cli".into(),
            account: "sha256:test".into(),
            plan: "Pro".into(),
            ..Default::default()
        });
        Ok(())
    }));
    let mut h = Handler::new(o).unwrap();
    assert_eq!(
        field(&body(&get(&h, "/status")), "auth/plan").as_str(),
        Some("Pro")
    );
    assert_eq!(calls.load(SeqCst), 1);
    h.before_status = Some(Box::new(|_| Err("auth file unreadable".into())));
    check_error(&get(&h, "/status"), 503, "api_error")
}
#[test]
fn models_and_captured_claude_count_tokens_request() {
    let resolver = Arc::new(Fallback::default());
    let h = Handler::new(Options {
        catalog: Some(resolver.clone()),
        ..options()
    })
    .unwrap();
    let w = get(&h, "/v1/models?limit=2");
    assert_eq!(w.status(), 200);
    let v = body(&w);
    assert_eq!(field(&v, "data").as_array().unwrap().len(), 2);
    assert_eq!(field(&v, "has_more").as_bool(), Some(true));
    let mut r = request(
        "POST",
        &format!("{COUNT}?beta=true"),
        r#"{"model":"gpt-5.6-luna:low","messages":[{"role":"user","content":"foo"}],"tools":[]}"#,
    );
    r.headers.set("x-claude-code-session-id", "session-count");
    let w = run(&h, r);
    assert_eq!(w.status(), 200, "{}", text(&w));
    assert_eq!(header(&w, "Content-Type"), JSON);
    assert!(field(&body(&w), "input_tokens").as_i64().unwrap() > 0);
    assert_eq!(resolver.0.load(SeqCst), 2);
    let s = h.status.snapshot();
    assert_eq!(s.catalog.source, "fallback");
    assert_eq!(
        s.translation_warnings
            .by_kind
            .get("request.max_tokens_unsupported")
            .copied()
            .unwrap_or_default(),
        0
    )
}
#[test]
fn rejects_oversized_json_before_decode() {
    let mut h = Handler::new(Options {
        messages: Some(Box::new(|_: &mut Request, _: &mut Writer| {
            panic!("oversized request dispatched")
        })),
        ..options()
    })
    .unwrap();
    for path in [MESSAGES, COUNT] {
        h.max_body = 32 << 20;
        let mut r = request("POST", path, "{}");
        r.content_length = h.max_body + 1;
        check_error(&run(&h, r), 413, "request_too_large");
        h.max_body = 64;
        let mut r = request(
            "POST",
            path,
            &format!(r#"{{"model":"{}"}}"#, "a".repeat(128)),
        );
        r.content_length = -1;
        check_error(&run(&h, r), 413, "request_too_large")
    }
}
#[test]
fn validates_methods_content_type_and_json() {
    let h = Handler::new(options()).unwrap();
    for (m, path, ct, b, code, allow) in [
        ("POST", "/healthz", "", "", 405, "GET, HEAD"),
        ("POST", "/v1/models", "", "", 405, "GET, HEAD"),
        ("GET", COUNT, "", "", 405, "POST"),
        ("POST", COUNT, "", "{}", 400, ""),
        ("POST", COUNT, "text/plain", "{}", 400, ""),
        (
            "POST",
            COUNT,
            "application/json; charset=utf-8",
            r#"{"model":"#,
            400,
            "",
        ),
    ] {
        let mut r = Request::new_test(m, path, b);
        if !ct.is_empty() {
            r.headers.set("Content-Type", ct)
        }
        let w = run(&h, r);
        check_error(&w, code, INVALID);
        assert_eq!(header(&w, "Allow"), allow)
    }
}
#[test]
fn delegates_messages_with_active_session_and_query() {
    let mut o = options();
    let state = o.status.clone().unwrap();
    let s = state.clone();
    o.messages = Some(Box::new(move |r: &mut Request, w: &mut Writer| {
        assert_eq!(r.url.raw_query, "beta=true");
        assert_eq!(s.snapshot().active_sessions, 1);
        w.write_header(204)
    }));
    assert_eq!(
        run(
            &Handler::new(o).unwrap(),
            request("POST", "/v1/messages?beta=true", "{}")
        )
        .status(),
        204
    );
    assert_eq!(state.snapshot().active_sessions, 0);
}
#[test]
fn rejects_missing_dependencies() {
    for o in [
        Options::default(),
        Options {
            status: None,
            ..options()
        },
        Options {
            catalog: None,
            ..options()
        },
        Options {
            counter: None,
            ..options()
        },
        Options {
            default_model: String::new(),
            ..options()
        },
        Options {
            messages: None,
            ..options()
        },
    ] {
        assert!(Handler::new(o).is_err())
    }
}
fn sample() -> catalog::Catalog {
    catalog::Catalog {
        models: vec![catalog::Model {
            slug: "gpt-test".into(),
            display_name: "GPT Test".into(),
            default_reasoning_level: "medium".into(),
            supported_reasoning_levels: ["low", "medium"]
                .map(|e| catalog::ReasoningLevel {
                    effort: e.into(),
                    ..Default::default()
                })
                .into(),
            additional_speed_tiers: vec!["fast".into()],
            service_tiers: vec![catalog::ServiceTier {
                id: "priority".into(),
                name: "Fast".into(),
                ..Default::default()
            }],
            ..Default::default()
        }],
        ..Default::default()
    }
}
fn page(cat: &catalog::Catalog, params: &[(&str, &str)]) -> ModelList {
    let mut q = util::Values::new();
    for &(k, v) in params {
        q.set(k, v)
    }
    list_models(cat, &q).unwrap()
}
#[test]
fn empty_page_as_array() {
    let cat = catalog::Catalog {
        models: vec![catalog::Model {
            slug: "gpt-test".into(),
            ..Default::default()
        }],
        ..Default::default()
    };
    assert_eq!(
        json::to_string(
            &page(&cat, &[("after_id", &model::claude_carrier_id("gpt-test"))]).to_json()
        ),
        r#"{"data":[],"has_more":false}"#
    )
}
fn check_page(p: &ModelList, ids: &[&str], more: bool) {
    assert_eq!(p.has_more, more);
    assert_eq!(p.data.len(), ids.len());
    let v = p.to_json();
    assert_eq!(field(&v, "first_id").as_str(), ids.first().copied());
    assert_eq!(field(&v, "last_id").as_str(), ids.last().copied());
    for (m, id) in p.data.iter().zip(ids) {
        assert_eq!(m.id, *id);
        assert!(!m.display_name.is_empty());
        assert_eq!(field(&m.to_json(), "type").as_str(), Some("model"))
    }
}
#[test]
fn every_effort_and_fast_variant() {
    let ids = [
        "gpt-test",
        "gpt-test:low",
        "gpt-test:medium",
        "gpt-test:fast",
        "gpt-test:low:fast",
        "gpt-test:medium:fast",
    ]
    .into_iter()
    .flat_map(|id| [id.to_owned(), model::claude_carrier_id(id)])
    .collect::<Vec<_>>();
    check_page(
        &page(&sample(), &[]),
        &ids.iter().map(String::as_str).collect::<Vec<_>>(),
        false,
    )
}
#[test]
fn gateway_pagination() {
    let c = catalog::load_fallback().unwrap();
    let p = page(&c, &[("limit", "1000")]);
    assert!(p.data.len() > c.models.len() && !p.has_more);
    check_page(
        &page(&c, &[("limit", "2"), ("after_id", &p.data[0].id)]),
        &[&p.data[1].id, &p.data[2].id],
        true,
    )
}
#[test]
fn immediately_before_cursor() {
    let c = sample();
    let all = page(&c, &[]).data;
    assert!(all.len() >= 5);
    for i in [all.len() - 1, 2] {
        check_page(
            &page(&c, &[("limit", "2"), ("before_id", &all[i].id)]),
            &[&all[i - 2].id, &all[i - 1].id],
            i > 2,
        )
    }
}
#[test]
fn invalid_pagination() {
    let c = catalog::load_fallback().unwrap();
    for s in [
        "limit=0",
        "limit=1001",
        "limit=x",
        "after_id=missing",
        "after_id=x&before_id=y",
    ] {
        let q = request("GET", &format!("/?{s}"), "").url.query();
        let e = list_models(&c, &q).unwrap_err();
        assert_eq!(e.status_code, 400);
        assert_eq!(e.response.error.r#type, INVALID)
    }
}
#[test]
fn loopback_authorities_and_same_origin_writes() {
    let h = guard(Box::new(empty));
    for (host, origin, code) in [
        ("127.0.0.1:8484", "", 204),
        ("localhost:8484", "http://localhost:8484", 204),
        ("example.invalid:8484", "", 403),
        ("localhost:8484", "https://example.invalid", 403),
        ("localhost:8484", "http://localhost:9000", 403),
    ] {
        let mut r = request("POST", MESSAGES, "");
        r.host = host.into();
        if !origin.is_empty() {
            r.headers.set("Origin", origin)
        }
        assert_eq!(run(&h, r).status(), code)
    }
}
#[test]
fn binds_ipv4_loopback_and_shuts_down() {
    let ctx = Cancel::new();
    let c = ctx.clone();
    let (tx, rx) = mpsc::channel();
    let (done, result) = mpsc::channel();
    std::thread::spawn(move || {
        done.send(serve(
            Some(&c),
            0,
            Some(Box::new(|_: &mut Request, w: &mut Writer| {
                w.headers().set("Content-Type", JSON);
                w.write_all(b"{\"service\":\"clodex\"}\n").unwrap()
            })),
            Some(Box::new(move |a| tx.send(a).unwrap())),
        ))
        .unwrap()
    });
    let a = rx.recv_timeout(Duration::from_secs(2)).unwrap();
    assert_eq!(a.ip().to_string(), "127.0.0.1");
    assert_ne!(a.port(), 0);
    let original = listener_inode(a);
    let res = http::Client::new(http::Transport::new(Default::default()))
        .send(http::Request::new("GET", &format!("http://{a}/")).unwrap())
        .unwrap();
    assert_eq!(res.status, 200);
    drop(res);
    ctx.cancel();
    result
        .recv_timeout(Duration::from_secs(2))
        .unwrap()
        .unwrap();
    assert!(
        listener_closed(a, original),
        "original listener at {a} still accepts after shutdown"
    );
}

// An ephemeral address is not a listener identity. On Linux /proc lists the
// socket inode in column 10, and 0A is TCP_LISTEN. If procfs is unavailable
// we still require a refused TCP connection.
#[cfg(target_os = "linux")]
fn listener_inode(address: SocketAddr) -> Option<u64> {
    let std::net::IpAddr::V4(ip) = address.ip() else {
        return None;
    };
    let local = format!(
        "{:08X}:{:04X}",
        u32::from_ne_bytes(ip.octets()),
        address.port()
    );
    std::fs::read_to_string("/proc/net/tcp")
        .ok()?
        .lines()
        .find_map(|line| {
            let mut columns = line.split_whitespace();
            if columns.nth(1)? != local || columns.nth(1)? != "0A" {
                return None;
            }
            columns.nth(5)?.parse().ok()
        })
}
#[cfg(not(target_os = "linux"))]
fn listener_inode(_: SocketAddr) -> Option<u64> {
    None
}

fn listener_closed(address: SocketAddr, original: Option<u64>) -> bool {
    // A concurrent fork can hold the descriptor until exec, even with
    // SOCK_CLOEXEC. Bound the entire check by the original 50 ms budget.
    let deadline = std::time::Instant::now() + Duration::from_millis(50);
    while let Some(left) = deadline.checked_duration_since(std::time::Instant::now()) {
        if left.is_zero() {
            break;
        }
        if std::net::TcpStream::connect_timeout(&address, left).is_err() {
            return true;
        }
        if let Some(id) = original
            && let Some(current) = listener_inode(address)
            && id != current
        {
            return true;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    false
}

#[test]
#[cfg(target_os = "linux")]
fn shutdown_probe_distinguishes_a_rebound_port() {
    let first = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = first.local_addr().unwrap();
    let Some(id) = listener_inode(address) else {
        return;
    };
    assert!(!listener_closed(address, Some(id)));
    drop(first);
    let replacement = TcpListener::bind(address).unwrap();
    assert_ne!(listener_inode(address), Some(id));
    assert!(listener_closed(address, Some(id)));
    drop(replacement);
}
#[test]
fn unlimited_read_timeout_for_sse() {
    let c = server_config(&Cancel::new());
    assert_eq!(c.read_timeout, Duration::ZERO);
    assert_eq!(c.read_header_timeout, Duration::from_secs(10));
    assert_eq!(c.idle_timeout, Duration::from_secs(120));
    assert_eq!(c.max_header_bytes, 1 << 20)
}
#[test]
fn validates_port_handler_context() {
    let c = Cancel::new();
    for (ctx, p, h) in [
        (None, 1, true),
        (Some(&c), -1, true),
        (Some(&c), 65536, true),
        (Some(&c), 1, false),
    ] {
        assert!(
            serve(
                ctx,
                p,
                h.then(|| Box::new(empty) as Box<dyn http::Handler>),
                None
            )
            .is_err()
        )
    }
    c.cancel();
    assert_eq!(
        serve(Some(&c), 0, Some(Box::new(empty)), None)
            .unwrap_err()
            .to_string(),
        "context canceled"
    )
}

#[test]
fn concurrent_status_and_count_during_catalog_refresh() {
    use crate::{
        auth, oauth,
        testutil::{HOUR, TempDir, exp, synthetic_jwt},
    };
    let now = util::parse_rfc3339("2026-07-21T12:00:00Z").unwrap();
    let dir = TempDir::new();
    let store = Arc::new(auth::Store::new(dir.join("auth.json")));
    store
        .save_login(
            &oauth::TokenSet {
                access_token: synthetic_jwt(json::obj([exp(now + HOUR)])),
                id_token: synthetic_jwt(json::obj([
                    exp(now + HOUR),
                    (
                        "https://api.openai.com/auth",
                        json::obj([("chatgpt_account_id", "test-account".into())]),
                    ),
                ])),
                refresh_token: "test-refresh".into(),
                account_id: "test-account".into(),
                ..Default::default()
            },
            now,
        )
        .unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let n = calls.clone();
    let release = Cancel::new();
    let blocked = release.clone();
    let (entered, rx) = mpsc::channel();
    let discovery = http::testing::TestServer::new(move |_: &mut Request, w: &mut Writer| {
        if n.fetch_add(1, SeqCst) == 0 {
            entered.send(()).unwrap()
        }
        let _ = blocked.sleep(Duration::from_secs(5));
        w.write_all(CONCURRENT_CATALOG.as_bytes()).unwrap()
    });
    let clock: crate::oauth::Clock = Arc::new(move || now);
    let manager = Arc::new(
        catalog::Manager::new(
            dir.join("models.json"),
            Some(catalog::DiscoveryClient {
                auth: Some(auth::Coordinator {
                    store,
                    now: Some(clock.clone()),
                    oauth: None,
                }),
                endpoint: format!("{}/models", discovery.url()),
                now: Some(clock.clone()),
                ..Default::default()
            }),
        )
        .with_now(clock),
    );
    let m = manager.clone();
    let refresh = std::thread::spawn(move || m.resolve(&Cancel::new()));
    let timeout = Duration::from_secs(1);
    rx.recv_timeout(timeout).unwrap();
    let h = Handler::new(Options {
        catalog: Some(manager),
        default_model: "gpt-5.6-luna:low".into(),
        ..options()
    })
    .unwrap();
    let (status, sr) = mpsc::channel();
    let (count, cr) = mpsc::channel();
    std::thread::scope(|s| {
        for _ in 0..32 {
            s.spawn(|| status.send(get(&h, "/status").status()).unwrap());
            s.spawn(||{let r=request("POST",COUNT,r#"{"model":"gpt-5.6-luna:low","messages":[{"role":"user","content":"count"}]}"#);count.send(run(&h,r).status()).unwrap()});
        }
        for rx in [sr, cr] {
            for _ in 0..32 {
                assert_eq!(rx.recv_timeout(timeout).unwrap(), 200)
            }
        }
        release.cancel();
    });
    refresh.join().unwrap().unwrap();
    assert_eq!(calls.load(SeqCst), 1)
}
const CONCURRENT_CATALOG: &str = r#"{"models":[{
	"slug":"gpt-5.6-luna","display_name":"Mini","description":"test",
	"default_reasoning_level":"low","supported_reasoning_levels":[{"effort":"low"}],
	"context_window":272000,"max_context_window":272000,"effective_context_window_percent":95,
	"supports_parallel_tool_calls":true,"supports_image_detail_original":true,
	"input_modalities":["text","image"],"use_responses_lite":false
}]}"#;
mod turns;
