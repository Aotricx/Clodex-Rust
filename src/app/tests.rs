use super::*;
use crate::{
    json::{self, obj},
    testutil::{HOUR, TempDir, exp, now_seconds, synthetic_jwt},
    util,
};
use std::{fs, time::SystemTime};
fn write_auth(store: &auth::Store, payload: json::Value) {
    let token = synthetic_jwt(payload);
    let data = format!(
        r#"{{"auth_mode":"chatgpt","OPENAI_API_KEY":null,"tokens":{{"id_token":"{token}","access_token":"{token}","refresh_token":"secret","account_id":null}},"last_refresh":"{}"}}"#,
        util::format_rfc3339_nano(SystemTime::now())
    );
    fs::write(&store.path, data).unwrap()
}
#[test]
fn rereads_rotated_codex_file() {
    let root = TempDir::new();
    let store = auth::Store::new(root.join("auth.json"));
    let state = status::State::new("test");
    refresh_auth_status(&store, &state).unwrap();
    assert_eq!(state.snapshot().auth.source, "none");
    let expiry = now_seconds() + HOUR;
    write_auth(
        &store,
        obj([
            exp(expiry),
            ("email", "owner@example.test".into()),
            (
                "https://api.openai.com/auth",
                obj([("chatgpt_plan_type", "pro".into())]),
            ),
        ]),
    );
    refresh_auth_status(&store, &state).unwrap();
    let a = state.snapshot().auth;
    assert_eq!(a.source, auth::CODEX_CLI_SOURCE);
    assert_eq!(a.plan, "Pro");
    assert_ne!(a.account, "owner@example.test");
    assert_eq!(a.expiry, Some(expiry))
}
#[test]
fn logout_hides_previous_rate_limit() {
    let root = TempDir::new();
    let store = auth::Store::new(root.join("auth.json"));
    let state = status::State::new("test");
    write_auth(
        &store,
        obj([
            ("chatgpt_account_id", "first".into()),
            exp(now_seconds() + HOUR),
        ]),
    );
    refresh_auth_status(&store, &state).unwrap();
    let rate = status::RateLimitSnapshot {
        scope: store.catalog_scope(),
        limit_reached: true,
        ..Default::default()
    };
    state.set_rate_limit(rate.clone());
    assert!(state.snapshot().rate_limit.is_some());
    fs::remove_file(&store.path).unwrap();
    refresh_auth_status(&store, &state).unwrap();
    state.set_rate_limit(rate);
    assert!(state.snapshot().rate_limit.is_none())
}
#[test]
fn default_paths_use_home_and_codex_interop_files() {
    let home = PathBuf::from("/users/test");
    let p = paths_from(Ok(home.clone()), Some("".into())).unwrap();
    assert_eq!(p.auth, home.join(".codex/auth.json"));
    assert_eq!(p.catalog, home.join(".codex/models_cache.clodex.json"));
    assert_eq!(p.dump, home.join(".clodex/wire"));
    assert!(default_paths(Some(Box::new(|| Err("file does not exist".into())))).is_err())
}
#[test]
fn default_paths_honor_codex_home() {
    let home = PathBuf::from("/users/test");
    let root = TempDir::new();
    let codex = root.join(" codex home ");
    let p = paths_from(Ok(home.clone()), Some(codex.clone().into_os_string())).unwrap();
    assert_eq!(p.auth, codex.join("auth.json"));
    assert_eq!(p.catalog, codex.join("models_cache.clodex.json"));
    assert_eq!(p.dump, home.join(".clodex/wire"))
}
fn test_controller() -> retry::Controller {
    let ms = Duration::from_millis(1);
    let sec = Duration::from_secs(1);
    retry::Controller::new_real(
        retry::Config {
            base_delay: ms,
            max_delay: ms,
            retry_after_limit: sec,
            budget: 5,
            budget_window: Duration::from_secs(60),
            failure_threshold: 2,
            circuit_cooldown: sec,
        },
        Box::new(|| 0.5),
    )
    .unwrap()
}
#[test]
fn refresh_syncs_retry_budget_and_circuit() {
    let root = TempDir::new();
    let store = auth::Store::new(root.join("auth.json"));
    let state = status::State::new("test");
    let retry = test_controller();
    retry.reserve_retry().unwrap();
    retry.failed(retry::Probe(0), true);
    retry.failed(retry::Probe(0), true);
    refresh_http_status(&Cancel::new(), &store, &state, &retry).unwrap();
    let r = state.snapshot().retry;
    assert_eq!(r.remaining_budget, 4);
    assert!(r.circuit.open);
    assert_eq!(r.circuit.failures, 2);
    assert!(r.circuit.open_until.is_some())
}
#[test]
fn refresh_honors_canceled_context() {
    let ctx = Cancel::new();
    ctx.cancel();
    let state = status::State::new("test");
    assert_eq!(
        refresh_http_status(&ctx, &auth::Store::default(), &state, &test_controller()).unwrap_err(),
        "context canceled"
    )
}
struct Fail;
impl Read for Fail {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::other("entropy unavailable"))
    }
}
#[test]
fn crypto_float_reports_entropy_failure() {
    assert!(crypto_float64(&mut Some(Box::new(Fail))).is_err())
}
fn options(root: &TempDir) -> ServeOptions {
    ServeOptions {
        config: config::Config {
            port: 0,
            ..config::defaults()
        },
        version: "test-version".into(),
        auth_path: root.join("missing/auth.json"),
        catalog_path: root.join("models.json"),
        dump_dir: root.join("wire"),
        ..Default::default()
    }
}
#[test]
fn startup_checks_are_offline() {
    let root = TempDir::new();
    let mut o = options(&root);
    let ctx = Cancel::new();
    let runtime = Runtime::new(&ctx, &mut o).unwrap();
    assert_eq!(runtime.state.snapshot().catalog.source, "fallback");
    assert_eq!(runtime.store.path, root.join("missing/auth.json"));
    assert_eq!(runtime.transport.dump_dir, root.join("wire"));
    assert_eq!(runtime.catalog.cache_path, root.join("models.json"));
    assert_eq!(
        runtime.retry.snapshot().remaining_budget,
        o.config.global_retry_budget
    );
    assert!(!runtime.explicit);
}

fn serve_test(
    mut o: ServeOptions,
    expected_error: Option<&str>,
    check: impl FnOnce(std::net::SocketAddr),
) {
    let ctx = Cancel::new();
    let token = ctx.clone();
    let (tx, rx) = std::sync::mpsc::channel();
    let ready = tx.clone();
    o.ready = Some(Box::new(move |a| ready.send(Ok(a)).unwrap()));
    let worker = std::thread::spawn(move || tx.send(Err(serve(Some(&token), o))).unwrap());
    let timeout = Duration::from_secs(2);
    let result = rx.recv_timeout(timeout);
    match (result, expected_error) {
        (Ok(Ok(a)), None) => {
            check(a);
            ctx.cancel();
            assert!(matches!(rx.recv_timeout(timeout), Ok(Err(Ok(())))))
        }
        (Ok(Err(Err(e))), Some(want)) => assert!(e.to_string().contains(want), "{e}"),
        (other, expected) => {
            ctx.cancel();
            panic!("unexpected serve event {other:?}, expected error {expected:?}")
        }
    }
    worker.join().unwrap()
}
#[test]
fn starts_without_auth_using_fallback_catalog() {
    use crate::http;
    let root = TempDir::new();
    let o = options(&root);
    let budget = o.config.global_retry_budget;
    serve_test(o, None, |a| {
        let r = http::Client::default()
            .get(&format!("http://{a}/status"))
            .unwrap();
        assert_eq!(r.status, 200);
        let mut data = vec![];
        r.body.take(1 << 20).read_to_end(&mut data).unwrap();
        let v = json::parse(data).unwrap();
        let field = |s: &str| s.split('/').fold(&v, |v, k| v.get(k).unwrap());
        assert_eq!(field("version").as_str(), Some("test-version"));
        assert_eq!(field("auth/source").as_str(), Some("none"));
        assert_eq!(field("catalog/source").as_str(), Some("fallback"));
        assert_eq!(
            field("retry/remaining_budget").as_i64(),
            Some(budget.into())
        );
    })
}
#[test]
fn starts_with_overrides_when_home_fails() {
    let root = TempDir::new();
    let mut o = options(&root);
    o.home_dir = Some(Box::new(|| Err("file does not exist".into())));
    serve_test(o, None, |_| {})
}
#[test]
fn rejects_unknown_small_fast_model() {
    let root = TempDir::new();
    let mut o = options(&root);
    o.config.small_fast_model = "not-a-catalog-model:low".into();
    serve_test(o, Some("not-a-catalog-model"), |_| panic!())
}
#[test]
fn starts_with_available_model_when_defaults_missing() {
    let root = TempDir::new();
    let mut o = options(&root);
    o.auth_path = root.join("auth.json");
    o.catalog_path = root.join("models_cache.clodex.json");
    let mut cat = catalog::load_fallback().unwrap();
    cat.models = vec![catalog::Model {
        slug: "gpt-available".into(),
        default_reasoning_level: "medium".into(),
        supported_reasoning_levels: vec![catalog::ReasoningLevel {
            effort: "medium".into(),
            ..Default::default()
        }],
        context_window: 128000,
        max_context_window: 128000,
        effective_context_window_percent: 95,
        input_modalities: vec!["text".into()],
        visibility: "list".into(),
        ..Default::default()
    }];
    cat.fetched_at = SystemTime::now();
    catalog::save(&o.catalog_path, &cat).unwrap();
    serve_test(o, None, |_| {})
}
#[test]
fn rejects_corrupt_existing_auth() {
    let root = TempDir::new();
    let mut o = options(&root);
    o.auth_path = root.join("auth.json");
    fs::write(&o.auth_path, r#"{"auth_mode":"chatgpt","tokens":{}}"#).unwrap();
    serve_test(o, Some("auth"), |_| panic!())
}
#[test]
fn fails_closed_when_entropy_unavailable() {
    let root = TempDir::new();
    let mut o = options(&root);
    o.entropy = Some(Box::new(Fail));
    serve_test(o, Some("random"), |_| panic!())
}
