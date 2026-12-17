use std::fs;
use std::io::{self, Read, Write};
use std::panic::{self, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use crate::auth::lock::lock_auth;
use crate::auth::refresh::{coalescing_path, flights};
use crate::auth::test_support::*;
use crate::auth::{AuthError, Coordinator, Credentials, File, Store};
use crate::http::testing::TestServer;
use crate::http::{self, Body, Headers, ResponseWriter, ServerRequest};
use crate::json::{self, obj};
use crate::oauth::{self, TokenSet};
use crate::util::{Cancel, parse_rfc3339};

fn fixed_now() -> SystemTime {
    parse_rfc3339("2031-02-03T04:05:06Z").unwrap()
}

/// An auth.json in its own directory.
struct Fixture {
    _directory: TempDir,
    path: PathBuf,
    file: File,
}

fn write_refresh_auth(now: SystemTime, last_refresh: SystemTime) -> Fixture {
    let directory = TempDir::new();
    let path = directory.join("auth.json");
    let mut file = valid_auth_file(now + HOUR, last_refresh);
    if last_refresh < now - 8 * DAY {
        file.tokens.access_token = synthetic_jwt(obj([("sub", "age-based-refresh".into())]));
    }
    write_file_value(&path, &file);
    Fixture {
        _directory: directory,
        path,
        file,
    }
}

/// One that is due for a refresh because of its age.
fn aged(now: SystemTime) -> Fixture {
    write_refresh_auth(now, now - 9 * DAY)
}

fn write_tokens(writer: &mut ResponseWriter, tokens: &TokenSet) {
    let encoded = json::to_string(&obj([
        ("id_token", (&tokens.id_token).into()),
        ("access_token", (&tokens.access_token).into()),
        ("refresh_token", (&tokens.refresh_token).into()),
        ("account_id", (&tokens.account_id).into()),
    ]));
    writer.headers().set("Content-Type", "application/json");
    let _ = writer.write_all(encoded.as_bytes());
}

/// An OAuth authority that counts its calls.
struct Issuer {
    server: TestServer,
    calls: Arc<AtomicUsize>,
}

impl Issuer {
    fn new(
        handler: impl Fn(&mut ServerRequest, &mut ResponseWriter, usize) + Send + Sync + 'static,
    ) -> Issuer {
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&calls);
        let server = TestServer::new(
            move |request: &mut ServerRequest, writer: &mut ResponseWriter| {
                let call = counter.fetch_add(1, Ordering::SeqCst) + 1;
                handler(request, writer, call);
            },
        );
        Issuer { server, calls }
    }

    fn granting(tokens: TokenSet) -> Issuer {
        Issuer::new(move |_, writer, _| write_tokens(writer, &tokens))
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    fn coordinator(&self, store: Store, now: SystemTime) -> Coordinator {
        Coordinator {
            store: Arc::new(store),
            oauth: Some(oauth::Client {
                issuer: self.server.url(),
                ..oauth::Client::default()
            }),
            now: Some(Arc::new(move || now)),
        }
    }
}

fn access_only(access_token: &str) -> TokenSet {
    TokenSet {
        access_token: access_token.into(),
        ..TokenSet::default()
    }
}

fn access_token(now: SystemTime, generation: &str) -> String {
    synthetic_jwt(obj([exp(now + HOUR), ("generation", generation.into())]))
}

/// Runs `work` on its own thread.
fn background<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> mpsc::Receiver<T> {
    let (done, received) = mpsc::channel();
    thread::spawn(move || done.send(work()));
    received
}

fn waiters(path: &Path) -> usize {
    flights()
        .get(&coalescing_path(path))
        .map_or(0, |flight| flight.waiter_count())
}

fn wait_for_waiter(path: &Path) {
    wait_until("a caller joins the refresh", || waiters(path) > 0);
}

#[test]
fn ensure_refresh_boundaries() {
    let now = fixed_now();
    let skew = Duration::from_secs(5 * 60);
    let second = Duration::from_secs(1);
    let no_exp = || obj([("sub", "access".into())]);
    let tests = [
        (
            "five minute access skew inclusive",
            obj([exp(now + skew)]),
            now,
            true,
        ),
        (
            "outside access skew",
            obj([exp(now + skew + second)]),
            now - 9 * DAY,
            false,
        ),
        ("eight day age exact", no_exp(), now - 8 * DAY, false),
        (
            "older than eight days",
            no_exp(),
            now - 8 * DAY - second,
            true,
        ),
    ];
    for (name, payload, last_refresh, want_refresh) in tests {
        let mut fixture = write_refresh_auth(now, last_refresh);
        let old = synthetic_jwt(payload);
        fixture.file.tokens.access_token.clone_from(&old);
        write_file_value(&fixture.path, &fixture.file);
        let new = access_token(now, "new");
        let issuer = Issuer::granting(access_only(&new));
        let credentials = issuer
            .coordinator(Store::new(&fixture.path), now)
            .ensure(&Cancel::new())
            .unwrap();
        assert_eq!(issuer.calls(), usize::from(want_refresh), "{name}");
        let want = if want_refresh { new } else { old };
        assert!(credentials.access_token() == want, "{name}: wrong token");
    }
}

#[test]
fn refresh_exact_request_and_optional_rotation() {
    let now = fixed_now();
    for rotates in [false, true] {
        let mut fixture = aged(now);
        fixture.file.raw = raw_fields("future_top", r#"{"keep":true}"#);
        fixture.file.tokens.raw = raw_fields("future_token", "[1,2,3]");
        write_file_value(&fixture.path, &fixture.file);
        let old = fixture.file.tokens.clone();

        let mut response = access_only(&synthetic_jwt(obj([exp(now + HOUR)])));
        if rotates {
            response.id_token =
                synthetic_jwt(auth_claims([("chatgpt_account_id", "account-new".into())]));
            response.refresh_token = "refresh-new".into();
            response.account_id = "account-new".into();
        }
        let seen = Arc::new(Mutex::new(None));
        let issuer = Issuer::new({
            let (seen, response) = (Arc::clone(&seen), response.clone());
            move |request, writer, _| {
                let mut body = Vec::new();
                request.body().read_to_end(&mut body).unwrap();
                *seen.lock().unwrap() = Some((
                    request.method.clone(),
                    request.url.path.clone(),
                    request.headers.get_str("Content-Type").to_owned(),
                    json::parse(&body).unwrap(),
                ));
                write_tokens(writer, &response);
            }
        });
        let mut coordinator = issuer.coordinator(Store::new(&fixture.path), now);
        coordinator.oauth.as_mut().unwrap().client_id = "client".into();
        coordinator.ensure(&Cancel::new()).unwrap();

        let (method, path, content_type, mut body) = seen.lock().unwrap().take().unwrap();
        assert_eq!(
            (method.as_str(), path.as_str(), content_type.as_str()),
            ("POST", "/oauth/token", "application/json")
        );
        body.as_object_mut().unwrap().sort_keys();
        assert!(
            body == obj([
                ("client_id", "client".into()),
                ("grant_type", "refresh_token".into()),
                ("refresh_token", (&old.refresh_token).into()),
            ]),
            "refresh request differs"
        );

        let got = coordinator.store.read().unwrap();
        assert!(got.tokens.access_token == response.access_token);
        if rotates {
            assert!(got.tokens.id_token == response.id_token);
            assert_eq!(got.tokens.refresh_token, "refresh-new");
            assert_eq!(got.tokens.account_id.as_deref(), Some("account-new"));
        } else {
            assert!(got.tokens.id_token == old.id_token);
            assert_eq!(got.tokens.refresh_token, old.refresh_token);
            assert_eq!(got.tokens.account_id, old.account_id);
        }
        assert_eq!(got.last_refresh, now);
        let encoded = encode(&got);
        for fragment in [r#""future_top":{"keep":true}"#, r#""future_token":[1,2,3]"#] {
            assert!(encoded.contains(fragment), "lost {fragment}");
        }
    }
}

#[test]
fn failed_refresh_leaves_file_identical_and_passes_oauth_error() {
    let now = fixed_now();
    for (status, body) in [
        (
            401,
            r#"{"error":{"code":"refresh_token_invalidated","refresh_token":"refresh-token-secret-marker"}}"#,
        ),
        (
            503,
            r#"{"error":{"message":"retry","refresh_token":"refresh-token-secret-marker"}}"#,
        ),
    ] {
        let fixture = aged(now);
        let before = fs::read(&fixture.path).unwrap();
        let issuer = Issuer::new(move |_, writer, _| {
            writer.write_header(status);
            let _ = writer.write_all(body.as_bytes());
        });
        let error = issuer
            .coordinator(Store::new(&fixture.path), now)
            .ensure(&Cancel::new())
            .unwrap_err();
        assert_eq!(error.http_error().unwrap().status_code, status);
        assert!(!error.to_string().contains("refresh-token-secret-marker"));
        assert!(fs::read(&fixture.path).unwrap() == before, "file changed");
    }
}

#[test]
fn oauth_transport_error_is_unchanged_and_does_not_write() {
    let now = now_seconds();
    let fixture = aged(now);
    let before = fs::read(&fixture.path).unwrap();
    let client = http::Client::new(|_: http::Request| {
        Err(http::Error::new(
            http::ErrorKind::Transport,
            "transport unavailable",
        ))
    });
    let coordinator = Coordinator {
        store: Arc::new(Store::new(&fixture.path)),
        oauth: Some(oauth::Client {
            issuer: "https://issuer.invalid".into(),
            http_client: Some(client),
            ..oauth::Client::default()
        }),
        now: Some(Arc::new(move || now)),
    };
    let error = coordinator.ensure(&Cancel::new()).unwrap_err();
    assert_eq!(
        error.to_string(),
        r#"oauth request: Post "https://issuer.invalid/oauth/token": transport unavailable"#
    );
    assert!(error.oauth_error().is_some());
    assert!(fs::read(&fixture.path).unwrap() == before, "file changed");
}

#[test]
fn recover_401_uses_disk_rotation_without_authority() {
    let now = now_seconds();
    let fixture = write_refresh_auth(now, now);
    let mut winner = fixture.file.clone();
    winner.tokens.access_token = access_token(now, "winner");
    winner.tokens.refresh_token = "winner-refresh".into();
    winner.last_refresh = now + Duration::from_secs(1);
    write_file_value(&fixture.path, &winner);
    let coordinator = Coordinator {
        store: Arc::new(Store::new(&fixture.path)),
        ..Coordinator::default()
    };
    let credentials = coordinator
        .recover_401(&Cancel::new(), &fixture.file.tokens.access_token)
        .unwrap();
    assert!(credentials.access_token() == winner.tokens.access_token);
}

#[test]
fn never_overwrites_another_process_winner() {
    let now = fixed_now();
    type Mutate = Box<dyn Fn(&mut File)>;
    let mutations: [(&str, Mutate); 5] = [
        (
            "id token changed",
            Box::new(|f| f.tokens.id_token = synthetic_jwt(obj([("sub", "winner-id".into())]))),
        ),
        (
            "access token changed",
            Box::new(move |f| f.tokens.access_token = access_token(now, "winner")),
        ),
        (
            "refresh token changed",
            Box::new(|f| f.tokens.refresh_token = "winner-refresh".into()),
        ),
        (
            "last refresh changed",
            Box::new(move |f| f.last_refresh = now + Duration::from_secs(60)),
        ),
        (
            "account changed",
            Box::new(|f| f.tokens.account_id = Some("winner-account".into())),
        ),
    ];
    for (name, mutate) in mutations {
        let fixture = aged(now);
        let mut winner = fixture.file.clone();
        mutate(&mut winner);
        let winner_bytes = encode(&winner);
        let mut store = Store::new(&fixture.path);
        store.before_rename = Some(Arc::new({
            let winner_bytes = winner_bytes.clone();
            move |_, target| Ok(fs::write(target, &winner_bytes)?)
        }));
        let issuer = Issuer::granting(TokenSet {
            id_token: synthetic_jwt(obj([("sub", "authority".into())])),
            access_token: access_token(now, "authority"),
            refresh_token: "authority-refresh".into(),
            account_id: "authority-account".into(),
            expires_in: 0,
        });
        let credentials = issuer
            .coordinator(store, now)
            .ensure(&Cancel::new())
            .unwrap();
        assert_eq!(issuer.calls(), 1, "{name}");
        assert!(
            credentials.access_token() == winner.tokens.access_token,
            "{name}"
        );
        assert!(
            fs::read_to_string(&fixture.path).unwrap() == winner_bytes,
            "{name}: winner overwritten"
        );
    }
}

/// An authority that reports its first call and answers only once released.
fn gated_issuer(tokens: TokenSet) -> (Issuer, mpsc::Receiver<()>, mpsc::Sender<()>) {
    let (started, has_started) = mpsc::channel();
    let (release, released) = mpsc::channel::<()>();
    let gate = Mutex::new((started, released));
    let issuer = Issuer::new(move |_, writer, _| {
        let gate = gate.lock().unwrap();
        let _ = gate.0.send(());
        let _ = gate.1.recv();
        write_tokens(writer, &tokens);
    });
    (issuer, has_started, release)
}

#[test]
fn concurrent_callers_coalesce_across_instances() {
    const CALLERS: usize = 24;
    let now = now_seconds();
    let fixture = aged(now);
    let new = access_token(now, "coalesced");
    let (issuer, started, release) = gated_issuer(access_only(&new));
    let start = Barrier::new(CALLERS);
    thread::scope(|scope| {
        for _ in 0..CALLERS {
            scope.spawn(|| {
                start.wait();
                let credentials = issuer
                    .coordinator(Store::new(&fixture.path), now)
                    .ensure(&Cancel::new())
                    .unwrap();
                assert!(credentials.access_token() == new, "wrong access token");
            });
        }
        let begun = started.recv_timeout(PATIENCE);
        drop(release);
        begun.expect("authority refresh did not start");
    });
    assert_eq!(issuer.calls(), 1);
}

#[test]
fn waiting_caller_honors_cancellation() {
    let now = now_seconds();
    let fixture = aged(now);
    let (issuer, started, release) = gated_issuer(access_only(&access_token(now, "new")));
    let coordinator = issuer.coordinator(Store::new(&fixture.path), now);
    let leader = background({
        let coordinator = coordinator.clone();
        move || coordinator.ensure(&Cancel::new())
    });
    started.recv_timeout(PATIENCE).unwrap();

    let cancel = Cancel::new();
    let waiter = background({
        let cancel = cancel.clone();
        move || coordinator.ensure(&cancel)
    });
    wait_for_waiter(&fixture.path);
    cancel.cancel();
    let error = waiter.recv_timeout(PATIENCE).unwrap().unwrap_err();
    assert!(error.is_canceled(), "{error}");
    drop(release);
    leader.recv_timeout(PATIENCE).unwrap().unwrap();
    assert_eq!(issuer.calls(), 1);
}

#[test]
fn cancelled_refresh_leader_does_not_poison_healthy_follower() {
    let now = now_seconds();
    let fixture = aged(now);
    let new = access_token(now, "healthy-follower");
    let (started, has_started) = mpsc::channel();
    let (release, released) = mpsc::channel::<()>();
    let released = Mutex::new(released);
    let issuer = Issuer::new({
        let tokens = access_only(&new);
        move |_, writer, call| {
            if call == 1 {
                let _ = started.send(());
                let _ = released.lock().unwrap().recv();
                return;
            }
            write_tokens(writer, &tokens);
        }
    });
    let coordinator = issuer.coordinator(Store::new(&fixture.path), now);
    let cancel_leader = Cancel::new();
    let leader = background({
        let (coordinator, cancel) = (coordinator.clone(), cancel_leader.clone());
        move || coordinator.ensure(&cancel)
    });
    has_started.recv_timeout(PATIENCE).unwrap();
    let follower = background(move || coordinator.ensure(&Cancel::new()));
    wait_for_waiter(&fixture.path);

    cancel_leader.cancel();
    let error = leader.recv_timeout(PATIENCE).unwrap().unwrap_err();
    assert!(error.is_canceled(), "{error}");
    let credentials = follower.recv_timeout(PATIENCE).unwrap().unwrap();
    assert!(credentials.access_token() == new);
    assert_eq!(issuer.calls(), 2, "want the leader plus one follower retry");
    drop(release);
}

#[test]
fn timed_out_refresh_leader_does_not_poison_healthy_follower() {
    let now = now_seconds();
    let fixture = aged(now);
    let new = access_token(now, "after-timeout");
    let issuer = Issuer::granting(access_only(&new));
    let follower_coordinator = issuer.coordinator(Store::new(&fixture.path), now);
    let mut coordinator = follower_coordinator.clone();
    let (started, has_started) = mpsc::channel();
    let (release, released) = mpsc::channel::<()>();
    let gate = Mutex::new((started, released));
    coordinator.oauth.as_mut().unwrap().http_client =
        Some(http::Client::new(move |_: http::Request| {
            let gate = gate.lock().unwrap();
            let _ = gate.0.send(());
            let _ = gate.1.recv();
            Err(http::Error::new(http::ErrorKind::Timeout, "i/o timeout"))
        }));
    let leader = background(move || coordinator.ensure(&Cancel::new()));
    has_started.recv_timeout(PATIENCE).unwrap();
    let follower = background(move || follower_coordinator.ensure(&Cancel::new()));
    wait_for_waiter(&fixture.path);
    drop(release);
    let error = leader.recv_timeout(PATIENCE).unwrap().unwrap_err();
    assert!(error.is_deadline_exceeded(), "{error}");
    let credentials = follower.recv_timeout(PATIENCE).unwrap().unwrap();
    assert!(credentials.access_token() == new);
}

#[test]
fn coalesce_cleans_up_after_leader_panic() {
    let directory = TempDir::new();
    let path = directory.join("auth.json");
    let coordinator = Coordinator {
        store: Arc::new(Store::new(&path)),
        ..Coordinator::default()
    };
    let (started, has_started) = mpsc::channel();
    let (release, released) = mpsc::channel::<()>();
    let leader = background({
        let coordinator = coordinator.clone();
        move || {
            panic::catch_unwind(AssertUnwindSafe(|| {
                coordinator.coalesce(&Cancel::new(), "", || {
                    let _ = started.send(());
                    let _ = released.recv();
                    // Like `panic!`, without the report on stderr.
                    panic::resume_unwind(Box::new("synthetic refresh panic"))
                })
            }))
        }
    });
    has_started.recv_timeout(PATIENCE).unwrap();
    let waiter = background({
        let coordinator = coordinator.clone();
        move || {
            coordinator.coalesce(&Cancel::new(), "", || {
                Err(AuthError::message("waiter unexpectedly became leader"))
            })
        }
    });
    wait_for_waiter(&path);
    drop(release);
    let panicked = leader.recv_timeout(PATIENCE).unwrap().unwrap_err();
    assert_eq!(
        panicked.downcast_ref::<&str>(),
        Some(&"synthetic refresh panic")
    );
    assert!(!flights().contains_key(&coalescing_path(&path)));
    let error = waiter.recv_timeout(PATIENCE).unwrap().unwrap_err();
    assert_eq!(error.to_string(), "auth refresh aborted");
    coordinator
        .coalesce(&Cancel::new(), "", || Ok(Credentials::default()))
        .unwrap();
}

#[test]
fn credentials_formatting_never_leaks() {
    let now = now_seconds();
    let mut fixture = write_refresh_auth(now, now);
    fixture.file.tokens.account_id = None;
    fixture.file.tokens.id_token = synthetic_jwt(obj([
        ("email", "never-show@example.test".into()),
        (
            "https://api.openai.com/auth",
            obj([("chatgpt_account_id", "claim-account-secret".into())]),
        ),
    ]));
    write_file_value(&fixture.path, &fixture.file);
    let coordinator = Coordinator {
        store: Arc::new(Store::new(&fixture.path)),
        ..Coordinator::default()
    };
    let credentials = coordinator.ensure(&Cancel::new()).unwrap();
    assert_eq!(credentials.account_id(), "claim-account-secret");
    let file = &fixture.file;
    let formatted = format!(
        "{credentials} {credentials:?} {credentials:#?} {file:?} {:?}",
        file.tokens
    );
    for secret in [
        &file.tokens.access_token,
        &file.tokens.refresh_token,
        "claim-account-secret",
        "never-show@example.test",
    ] {
        assert!(!formatted.contains(secret), "formatting leaked a secret");
    }
    assert!(formatted.contains("<redacted>"));
}

/// The scope is stored in the model catalog cache, so it must match Go's.
#[test]
fn catalog_scope_binds_account_user_and_plan() {
    let now = now_seconds();
    let mut fixture = write_refresh_auth(now, now);
    let store = Store::new(&fixture.path);
    // sha256 of `"account-secret-marker"\n""\n"pro"`.
    let want = "5ac7729ca239fd5ac6460f05efe34c5b681c51c6c124834adc0f1475eda301e4";
    assert_eq!(store.catalog_scope(), want);
    assert_eq!(fixture.file.catalog_scope(), want);
    fixture.file.tokens.account_id = None;
    fixture.file.tokens.id_token = synthetic_jwt(obj([("chatgpt_plan_type", "pro".into())]));
    assert_eq!(fixture.file.catalog_scope(), "");
    fs::remove_file(&fixture.path).unwrap();
    assert_eq!(store.catalog_scope(), "");
}

/// A body that records being closed, i.e. dropped.
struct TrackingBody(Arc<AtomicBool>);

impl Read for TrackingBody {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Ok(0)
    }
}

impl Drop for TrackingBody {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

fn tracked_response(status: u16, closed: &Arc<AtomicBool>) -> http::Response {
    let body = Body::from_reader(TrackingBody(Arc::clone(closed)));
    http::Response::new(status, Headers::new(), body)
}

#[test]
fn run_retries_one_401_after_closing_body() {
    let now = now_seconds();
    let fixture = write_refresh_auth(now, now);
    let new = access_token(now, "retry");
    let issuer = Issuer::granting(access_only(&new));
    let coordinator = issuer.coordinator(Store::new(&fixture.path), now);
    let closed = [
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
    ];
    let mut tokens = Vec::new();
    let response = coordinator
        .run::<AuthError>(&Cancel::new(), |_, credentials| {
            if tokens.len() == 1 {
                assert!(
                    closed[0].load(Ordering::SeqCst),
                    "first 401 body was not closed before the retry"
                );
            }
            let response = tracked_response(401, &closed[tokens.len()]);
            tokens.push(credentials.access_token().to_owned());
            Ok(response)
        })
        .unwrap();
    assert_eq!(response.status, 401);
    assert_eq!(issuer.calls(), 1);
    assert!(!closed[1].load(Ordering::SeqCst), "second body was closed");
    assert!(tokens == [fixture.file.tokens.access_token, new]);
}

#[test]
fn run_does_not_retry_network_or_non_401_response() {
    #[derive(Debug)]
    enum CallerError {
        Auth(#[allow(dead_code)] AuthError),
        Network,
    }
    impl From<AuthError> for CallerError {
        fn from(error: AuthError) -> Self {
            CallerError::Auth(error)
        }
    }

    let now = now_seconds();
    let fixture = write_refresh_auth(now, now);
    let issuer = Issuer::granting(TokenSet::default());
    let coordinator = issuer.coordinator(Store::new(&fixture.path), now);

    let mut attempts = 0;
    let result = coordinator.run(&Cancel::new(), |_, _| {
        attempts += 1;
        Err(CallerError::Network)
    });
    assert!(matches!(result, Err(CallerError::Network)));
    assert_eq!(attempts, 1);

    let mut attempts = 0;
    let closed = Arc::new(AtomicBool::new(false));
    let response = coordinator
        .run::<CallerError>(&Cancel::new(), |_, _| {
            attempts += 1;
            Ok(tracked_response(503, &closed))
        })
        .unwrap();
    assert_eq!((response.status, attempts), (503, 1));
    assert!(!closed.load(Ordering::SeqCst), "non-401 body was closed");
    assert_eq!(issuer.calls(), 0);
}

#[test]
fn rejects_invalid_configuration_and_honors_cancelled_context() {
    let cancelled = Cancel::new();
    cancelled.cancel();
    let unconfigured = Coordinator::default();
    assert!(unconfigured.ensure(&cancelled).unwrap_err().is_canceled());
    for error in [
        unconfigured.ensure(&Cancel::new()).unwrap_err(),
        unconfigured.force(&Cancel::new(), "failed").unwrap_err(),
    ] {
        assert_eq!(error.to_string(), "auth store path is empty");
    }
    let now = now_seconds();
    let fixture = write_refresh_auth(now, now);
    let coordinator = Coordinator {
        store: Arc::new(Store::new(&fixture.path)),
        ..Coordinator::default()
    };
    let error = coordinator
        .force(&Cancel::new(), &fixture.file.tokens.access_token)
        .unwrap_err();
    assert_eq!(error.to_string(), "auth coordinator OAuth client is nil");
}

#[test]
fn ensure_skips_refresh_when_disk_rotated_under_lock() {
    let now = fixed_now();
    let fixture = aged(now);
    let mut winner = fixture.file.clone();
    winner.tokens.access_token = access_token(now, "winner");
    winner.last_refresh = now;
    let mut held = lock_auth(&Cancel::new(), &fixture.path).unwrap();

    let issuer = Issuer::granting(access_only(&access_token(now, "authority")));
    let coordinator = issuer.coordinator(Store::new(&fixture.path), now);
    let ensured = background(move || coordinator.ensure(&Cancel::new()));
    assert!(
        ensured.recv_timeout(Duration::from_millis(200)).is_err(),
        "ensure completed while the lock was held"
    );
    assert_eq!(issuer.calls(), 0);
    // The caller is past its first look at the disk.
    wait_until("the refresh starts", || {
        flights().contains_key(&coalescing_path(&fixture.path))
    });

    write_file_value(&fixture.path, &winner);
    held.unlock().unwrap();
    let credentials = ensured.recv_timeout(PATIENCE).unwrap().unwrap();
    assert!(credentials.access_token() == winner.tokens.access_token);
    assert_eq!(issuer.calls(), 0);

    let lock_file = fixture.path.with_file_name("auth.json.lock");
    assert!(lock_file.exists());
    #[cfg(unix)]
    assert_eq!(mode(&lock_file), 0o600);
}

#[test]
fn recover_401_refreshes_when_coalesced_ensure_returns_failed_token() {
    let now = now_seconds();
    let mut fixture = aged(now);
    let mut held = lock_auth(&Cancel::new(), &fixture.path).unwrap();
    let new = access_token(now, "authority");
    let issuer = Issuer::granting(access_only(&new));
    let coordinator = issuer.coordinator(Store::new(&fixture.path), now);
    let ensured = background({
        let coordinator = coordinator.clone();
        move || coordinator.ensure(&Cancel::new())
    });
    wait_until("ensure waits for the auth lock", || {
        flights().contains_key(&coalescing_path(&fixture.path))
    });
    let forced = background({
        let failed = fixture.file.tokens.access_token.clone();
        move || coordinator.recover_401(&Cancel::new(), &failed)
    });
    wait_for_waiter(&fixture.path);

    // An external process advances the timestamp without rotating the rejected token. Ensure
    // can skip the refresh, but recover_401 must still perform it.
    fixture.file.last_refresh = now;
    write_file_value(&fixture.path, &fixture.file);
    held.unlock().unwrap();
    ensured.recv_timeout(PATIENCE).unwrap().unwrap();
    let credentials = forced.recv_timeout(PATIENCE).unwrap().unwrap();
    assert!(credentials.access_token() == new);
    assert_eq!(issuer.calls(), 1);
}

#[test]
fn auth_lock_wait_honors_cancellation_while_held() {
    let directory = TempDir::new();
    let path = directory.join("auth.json");
    let _held = lock_auth(&Cancel::new(), &path).unwrap();
    let cancel = Cancel::new();
    let waiting = background({
        let cancel = cancel.clone();
        move || lock_auth(&cancel, &path)
    });
    assert!(waiting.recv_timeout(Duration::from_millis(80)).is_err());
    let start = Instant::now();
    cancel.cancel();
    let error = waiting.recv_timeout(PATIENCE).unwrap().unwrap_err();
    assert!(error.is_canceled(), "{error}");
    assert!(start.elapsed() < Duration::from_secs(2));
}
