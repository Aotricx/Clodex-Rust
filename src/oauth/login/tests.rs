use std::io::{Cursor, Read};
use std::net::{Shutdown, TcpStream};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use super::super::test_support::{respond, serve};
use super::*;
use crate::http::testing::TestServer;
use crate::http::{self, url::parse_query};
use crate::util::Values;

const TOKENS: &str =
    r#"{"id_token":"id-secret","access_token":"access-secret","refresh_token":"refresh-secret"}"#;

struct Page {
    status: u16,
    body: String,
}

fn login_client(issuer: &str, ports: &[u16]) -> Client {
    Client {
        issuer: issuer.to_owned(),
        random: Some(Arc::new(Mutex::new(Cursor::new(vec![0u8; 96])))),
        callback_ports: ports.to_vec(),
        ..Client::default()
    }
}

fn fetch(method: &str, url: &str) -> Page {
    let request = http::Request::new(method, url)
        .unwrap()
        .timeout(Duration::from_secs(5));
    let mut response = http::Client::default()
        .send(request)
        .unwrap_or_else(|error| panic!("{error}"));
    let mut body = String::new();
    response.body.read_to_string(&mut body).unwrap();
    Page {
        status: response.status,
        body,
    }
}

fn url_query(url: &str) -> Values {
    parse_query(url.split_once('?').unwrap().1).0
}

/// The redirect URI's port and the state from an authorization URL.
fn authorize_callback(authorize_url: &str) -> (u16, String) {
    let query = url_query(authorize_url);
    let port = query
        .get("redirect_uri")
        .strip_prefix("http://localhost:")
        .and_then(|rest| rest.strip_suffix("/auth/callback"))
        .unwrap_or_else(|| panic!("redirect URI = {}", query.get("redirect_uri")));
    (port.parse().unwrap(), query.get("state").to_owned())
}

fn callback_url(host: &str, port: u16, query: &[(&str, &str)]) -> String {
    let query: Values = query.iter().copied().collect();
    format!("http://{host}:{port}/auth/callback?{}", query.encode())
}

/// An opener that plays `browser(port, state)` on another thread and collects its pages.
fn browser(
    play: impl Fn(u16, String) -> Vec<Page> + Send + Sync + 'static,
) -> (Opener, mpsc::Receiver<Vec<Page>>) {
    let (sender, pages) = mpsc::channel();
    let play = Arc::new(play);
    let opener: Opener = Arc::new(move |authorize_url: &str| {
        let (port, state) = authorize_callback(authorize_url);
        let (play, sender) = (Arc::clone(&play), sender.clone());
        thread::spawn(move || sender.send(play(port, state)));
        Ok(())
    });
    (opener, pages)
}

/// Ends a login whose browser died, so that the test fails instead of hanging.
fn watchdog() -> Cancel {
    let cancel = Cancel::new();
    let trigger = cancel.clone();
    thread::spawn(move || {
        thread::sleep(Duration::from_secs(20));
        trigger.cancel();
    });
    cancel
}

fn token_issuer() -> (TestServer, Arc<AtomicUsize>) {
    let requests = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&requests);
    let server = serve(move |request| {
        counter.fetch_add(1, Ordering::SeqCst);
        assert_eq!(request.form().get("code"), "authorization-secret");
        respond(200, TOKENS)
    });
    (server, requests)
}

/// A free port no concurrent test is given: below the OS ephemeral ranges, each handed out once.
/// Probed by connecting, because a listener opened here could outlive its close: a child another
/// test is spawning holds a copy of every descriptor until it execs.
fn free_callback_port() -> u16 {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let base = 20_000 + (std::process::id() % 100) * 100;
    loop {
        let port = base as u16 + NEXT.fetch_add(1, Ordering::SeqCst) as u16;
        // Windows has no fork window. A bind checks for reserved ports
        // too and avoids a two-second SYN retry for each unused port.
        #[cfg(windows)]
        let free = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).is_ok();
        #[cfg(not(windows))]
        let free = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).is_err();
        if free {
            return port;
        }
    }
}

fn assert_port_reusable(port: u16) {
    // Retried briefly for the spawn window described at `free_callback_port`.
    let deadline = Instant::now() + Duration::from_secs(1);
    while let Err(error) = TcpListener::bind((Ipv4Addr::LOCALHOST, port)) {
        assert!(
            Instant::now() < deadline,
            "callback port {port} not released: {error}"
        );
        thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn default_callback_ports_exact() {
    assert_eq!(
        (DEFAULT_CALLBACK_PORT, FALLBACK_CALLBACK_PORT),
        (1455, 1457)
    );
    assert_eq!(callback_port_candidates(&[]), [1455, 1457]);
}

#[test]
fn callback_listener_binds_ipv4_loopback_only() {
    let port = free_callback_port();
    let (listener, actual_port) = listen_for_callback(&[port]).unwrap();
    assert_eq!(
        listener.local_addr().unwrap(),
        (Ipv4Addr::LOCALHOST, port).into()
    );
    assert_eq!(actual_port, port);

    let error = listen_for_callback(&[port]).unwrap_err().to_string();
    assert_eq!(
        error,
        format!(
            "bind OAuth callback 127.0.0.1:{port}: listen tcp4 127.0.0.1:{port}: bind: {}",
            if cfg!(windows) {
                "Only one usage of each socket address (protocol/network address/port) is normally permitted."
            } else {
                "address already in use"
            }
        )
    );
}

#[test]
fn login_callback_serves_ipv4_localhost_and_ipv6() {
    let port = free_callback_port();
    // Not probed on `port`: a closed listener can linger, see `free_callback_port`.
    let ipv6 = TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).is_ok();
    let (issuer, exchanges) = token_issuer();
    let (opener, pages) = browser(move |port, state| {
        let mismatch = [("state", "mismatch")];
        let mut pages = vec![fetch("GET", &callback_url("127.0.0.1", port, &mismatch))];
        if ipv6 {
            pages.push(fetch("GET", &callback_url("[::1]", port, &mismatch)));
        }
        let query = [("state", state.as_str()), ("code", "authorization-secret")];
        pages.push(fetch("GET", &callback_url("localhost", port, &query)));
        pages
    });
    let tokens = login_client(&issuer.url(), &[port])
        .login(&watchdog(), Some(opener))
        .unwrap();
    assert_eq!(tokens.access_token, "access-secret");
    assert_eq!(exchanges.load(Ordering::SeqCst), 1);
    let statuses: Vec<u16> = pages.recv().unwrap().iter().map(|p| p.status).collect();
    let want: &[u16] = if ipv6 { &[400, 400, 200] } else { &[400, 200] };
    assert_eq!(statuses, want);
}

#[test]
fn login_success_uses_live_loopback_pkce_callback() {
    let port = free_callback_port();
    let entropy: Vec<u8> = (0..96).collect();
    let want_state = RAW_URL_ENCODING.encode(&entropy[64..]);
    let source: RandomSource = Arc::new(Mutex::new(Cursor::new(entropy[..64].to_vec())));
    let want_pkce = generate_pkce(Some(&source)).unwrap();

    let token_requests = Arc::new(AtomicUsize::new(0));
    let (counter, verifier) = (Arc::clone(&token_requests), want_pkce.verifier.clone());
    let issuer = serve(move |request| {
        counter.fetch_add(1, Ordering::SeqCst);
        assert_eq!(
            (request.method.as_str(), request.path.as_str()),
            ("POST", "/oauth/token")
        );
        let redirect_uri = format!("http://localhost:{port}/auth/callback");
        let want: Values = [
            ("grant_type", "authorization_code"),
            ("code", "authorization-secret"),
            ("redirect_uri", &redirect_uri),
            ("client_id", "client"),
            ("code_verifier", &verifier),
        ]
        .into_iter()
        .collect();
        assert_eq!(request.form(), want);
        respond(200, TOKENS)
    });

    let mut c = login_client(&issuer.url(), &[port]);
    c.client_id = "client".to_owned();
    c.random = Some(Arc::new(Mutex::new(Cursor::new(entropy))));
    let (sender, pages) = mpsc::channel();
    let (state, challenge) = (want_state.clone(), want_pkce.challenge.clone());
    let opener: Opener = Arc::new(move |authorize_url: &str| {
        let query = url_query(authorize_url);
        assert_eq!(query.get("state"), state);
        assert_eq!(state.len(), 43);
        assert_eq!(query.get("code_challenge"), challenge);
        assert_eq!(query.get("code_challenge_method"), "S256");
        assert_eq!(authorize_callback(authorize_url).0, port);
        TcpStream::connect((Ipv4Addr::LOCALHOST, port))?;
        let url = callback_url(
            "127.0.0.1",
            port,
            &[("state", &state), ("code", "authorization-secret")],
        );
        let sender = sender.clone();
        thread::spawn(move || sender.send(fetch("GET", &url)));
        Ok(())
    });
    let tokens = c.login(&watchdog(), Some(opener)).unwrap();
    let want = TokenSet {
        id_token: "id-secret".to_owned(),
        access_token: "access-secret".to_owned(),
        refresh_token: "refresh-secret".to_owned(),
        ..TokenSet::default()
    };
    assert_eq!(tokens, want);
    assert_eq!(token_requests.load(Ordering::SeqCst), 1);
    let page = pages.recv().unwrap();
    assert_eq!(page.status, 200);
    assert_eq!(
        page.body,
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>Login successful</title></head><body><h1>Login successful</h1><p>You may close this window.</p></body></html>"
    );
    for secret in [
        "authorization-secret",
        "id-secret",
        "access-secret",
        "refresh-secret",
        &want_state,
        &want_pkce.verifier,
    ] {
        assert!(!page.body.contains(secret), "browser page leaked {secret}");
    }
    assert_port_reusable(port);
}

/// An error that tests recognise after it has been wrapped.
#[derive(Debug)]
struct Sentinel;

impl std::fmt::Display for Sentinel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("sentinel")
    }
}

impl std::error::Error for Sentinel {}

fn assert_sentinel(error: &OAuthError) {
    let source = std::error::Error::source(error);
    assert!(
        source.is_some_and(|source| source.is::<Sentinel>()),
        "error = {error}"
    );
    assert_eq!(error.to_string(), "open browser: sentinel");
}

#[test]
fn login_falls_back_to_second_configured_port() {
    let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
    let first = occupied.local_addr().unwrap().port();
    let second = free_callback_port();
    let opener: Opener = Arc::new(move |url: &str| {
        assert_eq!(authorize_callback(url).0, second);
        Err(Sentinel.into())
    });
    let error = login_client("", &[first, second])
        .login(&watchdog(), Some(opener))
        .unwrap_err();
    assert_sentinel(&error);
    assert_port_reusable(second);
}

#[test]
fn login_state_mismatch_does_not_exchange_or_end_login() {
    let port = free_callback_port();
    let (issuer, exchanges) = token_issuer();
    let (opener, pages) = browser(|port, state| {
        let get = |state: &str, code: &str| {
            let query = [("state", state), ("code", code)];
            fetch("GET", &callback_url("127.0.0.1", port, &query))
        };
        vec![
            get("wrong-state", "wrong-code"),
            get(&state, "authorization-secret"),
        ]
    });
    let tokens = login_client(&issuer.url(), &[port])
        .login(&watchdog(), Some(opener))
        .unwrap();
    assert_eq!(tokens.access_token, "access-secret");
    let pages = pages.recv().unwrap();
    assert_eq!(
        (pages[0].status, pages[0].body.as_str()),
        (400, "State mismatch\n")
    );
    assert_eq!(pages[1].status, 200);
    assert_eq!(exchanges.load(Ordering::SeqCst), 1);
}

#[test]
fn login_handles_oauth_error_and_missing_code() {
    for (extra, want_phrase, want_error) in [
        (
            &[
                ("error", "access_denied"),
                ("error_description", "User declined"),
            ][..],
            "Login failed",
            "OAuth callback error: access_denied: User declined",
        ),
        (
            &[],
            "Missing authorization code",
            "missing authorization code",
        ),
    ] {
        let port = free_callback_port();
        let expected_state = Arc::new(Mutex::new(String::new()));
        let seen = Arc::clone(&expected_state);
        let (opener, pages) = browser(move |port, state| {
            seen.lock().unwrap().clone_from(&state);
            let mut query = vec![("state", state.as_str())];
            query.extend_from_slice(extra);
            vec![fetch("GET", &callback_url("127.0.0.1", port, &query))]
        });
        let error = login_client("", &[port])
            .login(&watchdog(), Some(opener))
            .unwrap_err();
        assert_eq!(error.to_string(), want_error);
        if !extra.is_empty() {
            assert!(
                matches!(&error, OAuthError::Callback(callback)
                    if callback.code == "access_denied" && callback.description == "User declined"),
                "OAuth error = {error:?}"
            );
        }
        let page = pages.recv().unwrap().remove(0);
        assert_eq!(page.status, 400);
        assert!(page.body.contains(want_phrase), "page = {}", page.body);
        let state = expected_state.lock().unwrap().clone();
        for forbidden in ["access_denied", "User declined", &state] {
            assert!(!page.body.contains(forbidden), "leaked {forbidden}");
        }
        assert_port_reusable(port);
    }
}

#[test]
fn callback_error_text_is_redacted() {
    let mut error = OAuthCallbackError {
        code: "bad".to_owned(),
        description: "token=private".to_owned(),
    };
    assert_eq!(
        error.to_string(),
        "OAuth callback error: bad: token=<redacted>"
    );
    error.description.clear();
    assert_eq!(error.to_string(), "OAuth callback error: bad");
}

#[test]
fn login_wrong_path_and_method_remain_non_terminal() {
    let port = free_callback_port();
    let (issuer, exchanges) = token_issuer();
    let (opener, pages) = browser(|port, state| {
        let url =
            |code: &str| callback_url("127.0.0.1", port, &[("state", &state), ("code", code)]);
        let wrong_path = url("wrong-path-code").replace("/auth/callback", "/wrong");
        vec![
            fetch("GET", &wrong_path),
            fetch("POST", &url("wrong-method-code")),
            fetch("GET", &url("authorization-secret")),
        ]
    });
    login_client(&issuer.url(), &[port])
        .login(&watchdog(), Some(opener))
        .unwrap();
    let pages = pages.recv().unwrap();
    let statuses: Vec<u16> = pages.iter().map(|page| page.status).collect();
    assert_eq!(statuses, [404, 405, 200]);
    assert_eq!(pages[0].body, "Not Found\n");
    assert_eq!(pages[1].body, "Method Not Allowed\n");
    assert_eq!(exchanges.load(Ordering::SeqCst), 1);
}

#[test]
fn login_token_exchange_error_page_contains_no_credentials() {
    let port = free_callback_port();
    let issuer = serve(|_| {
        respond(
            400,
            r#"{"error":"invalid_grant","access_token":"token-secret"}"#,
        )
    });
    let (opener, pages) = browser(|port, state| {
        let query = [("state", state.as_str()), ("code", "authorization-secret")];
        vec![fetch("GET", &callback_url("127.0.0.1", port, &query))]
    });
    let error = login_client(&issuer.url(), &[port])
        .login(&watchdog(), Some(opener))
        .unwrap_err();
    assert_eq!(error.http_error().map(|error| error.status_code), Some(400));
    assert!(
        error
            .to_string()
            .starts_with("exchange OAuth authorization code: oauth endpoint returned HTTP 400: "),
        "error = {error}"
    );
    let page = pages.recv().unwrap().remove(0);
    assert_eq!(page.status, 502);
    assert!(page.body.contains("Login failed"));
    for secret in ["authorization-secret", "token-secret", "invalid_grant"] {
        assert!(!page.body.contains(secret), "leaked {secret}");
    }
}

#[test]
fn login_cancellation_timeout_and_opener_failure_release_port() {
    let port = free_callback_port();
    let cancel = Cancel::new();
    let trigger = cancel.clone();
    let opener: Opener = Arc::new(move |_: &str| {
        trigger.cancel();
        Ok(())
    });
    let error = login_client("", &[port])
        .login(&cancel, Some(opener))
        .unwrap_err();
    assert!(error.is_canceled(), "cancel: {error}");
    assert_port_reusable(port);

    let port = free_callback_port();
    let cancel = Cancel::new();
    let trigger = cancel.clone();
    thread::spawn(move || {
        thread::sleep(Duration::from_millis(20));
        trigger.cancel();
    });
    let error = login_client("", &[port])
        .login(&cancel, Some(Arc::new(|_: &str| Ok(()))))
        .unwrap_err();
    assert!(error.is_canceled(), "timeout: {error}");
    assert_port_reusable(port);

    let port = free_callback_port();
    let error = login_client("", &[port])
        .login(&watchdog(), Some(Arc::new(|_: &str| Err(Sentinel.into()))))
        .unwrap_err();
    assert_sentinel(&error);
    assert_port_reusable(port);
}

#[test]
fn open_browser_command_matrix_and_validation() {
    const URL: &str = "https://example.test/path?q=one";
    for (os, want_name, want_args) in [
        ("darwin", "open", &[URL][..]),
        ("linux", "xdg-open", &[URL]),
        ("windows", "rundll32", &["url.dll,FileProtocolHandler", URL]),
    ] {
        let mut called = false;
        open_browser_with(os, URL, |name, args| {
            called = true;
            assert_eq!((name, args), (want_name, want_args));
            Ok(())
        })
        .unwrap();
        assert!(called);
    }
    for raw_url in [
        "file:///tmp/secret",
        "javascript:alert(1)",
        "//example.test/path",
        "https://user:pass@example.test/",
    ] {
        let result = open_browser_with(current_os(), raw_url, |_, _| panic!("ran for {raw_url}"));
        assert_eq!(
            result.unwrap_err().to_string(),
            "browser URL must be an absolute http or https URL without credentials"
        );
    }
    let result = open_browser_with("plan9", "https://example.test", |_, _| panic!("ran"));
    assert_eq!(
        result.unwrap_err().to_string(),
        "open browser: unsupported operating system \"plan9\""
    );
}

#[cfg(unix)]
#[test]
fn browser_command_reports_failures_and_cancellation() {
    let run = |cancel: &Cancel, name: &str, args: &[&str]| run_browser_command(cancel, name, args);
    let cancel = Cancel::new();
    assert_eq!(run(&cancel, "true", &[]), Ok(()));
    assert_eq!(
        run(&cancel, "sh", &["-c", "exit 3"]),
        Err("exit status 3".to_owned())
    );
    assert_eq!(
        run(&cancel, "clodex-no-such-browser", &[]),
        Err("exec: \"clodex-no-such-browser\": executable file not found in $PATH".to_owned())
    );
    let trigger = cancel.clone();
    thread::spawn(move || {
        thread::sleep(Duration::from_millis(30));
        trigger.cancel();
    });
    let start = Instant::now();
    assert!(run(&cancel, "sleep", &["30"]).is_err());
    assert!(start.elapsed() < Duration::from_secs(10));
}

#[test]
fn login_succeeds_while_opener_blocks() {
    let port = free_callback_port();
    let (issuer, exchanges) = token_issuer();
    let (finished, opener_done) = mpsc::channel();
    let (sender, pages) = mpsc::channel();
    let release = Cancel::new();
    let blocked = release.clone();
    let opener: Opener = Arc::new(move |authorize_url: &str| {
        let (port, state) = authorize_callback(authorize_url);
        let query = [("state", state.as_str()), ("code", "authorization-secret")];
        let url = callback_url("127.0.0.1", port, &query);
        let sender = sender.clone();
        thread::spawn(move || sender.send(fetch("GET", &url)));
        blocked.wait();
        let _ = finished.send(());
        Err(Sentinel.into())
    });
    let tokens = login_client(&issuer.url(), &[port])
        .login(&watchdog(), Some(opener))
        .unwrap();
    assert_eq!(tokens.access_token, "access-secret");
    assert_eq!(exchanges.load(Ordering::SeqCst), 1);
    assert_eq!(pages.recv().unwrap().status, 200);
    assert!(opener_done.try_recv().is_err(), "opener should still block");
    release.cancel();
    opener_done.recv().unwrap();
}

#[test]
fn login_does_not_leak_threads_on_cancellation() {
    let threads = Arc::new(());
    for iteration in 0..8 {
        let port = free_callback_port();
        let cancel = Cancel::new();
        let trigger = cancel.clone();
        let opener: Opener = Arc::new(move |_: &str| {
            // Leave an idle connection behind for the server to close.
            let idle = TcpStream::connect((Ipv4Addr::LOCALHOST, port))?;
            trigger.cancel();
            drop(idle.try_clone());
            std::mem::forget(idle);
            Ok(())
        });
        let error = login_client("", &[port])
            .login_tracked(&cancel, Some(opener), &threads)
            .unwrap_err();
        assert!(error.is_canceled(), "iteration {iteration}: {error}");
    }
    let deadline = Instant::now() + Duration::from_secs(1);
    while Arc::strong_count(&threads) > 1 && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(Arc::strong_count(&threads), 1, "login threads leaked");
}

#[test]
fn callback_server_wire_format() {
    let port = free_callback_port();
    let (sender, transcript) = mpsc::channel();
    let cancel = Cancel::new();
    let trigger = cancel.clone();
    let opener: Opener = Arc::new(move |_: &str| {
        let exchange = |input: &str| -> io::Result<String> {
            let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port))?;
            stream.write_all(input.as_bytes())?;
            stream.shutdown(Shutdown::Write)?;
            let mut output = String::new();
            stream.read_to_string(&mut output)?;
            Ok(output
                .split_inclusive("\r\n")
                .filter(|line| !line.starts_with("Date: "))
                .collect())
        };
        let _ = sender.send([
            // Two requests on one connection, the first with a body to skip.
            exchange(
                "POST /auth/callback HTTP/1.1\r\nHost: h\r\nContent-Length: 3\r\n\r\nabcGET //auth/callback HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n",
            )?,
            exchange("GET /auth/callback HTTP/1.1\r\n\r\n")?,
            exchange("nonsense\r\n\r\n")?,
        ]);
        trigger.cancel();
        Ok(())
    });
    let error = login_client("", &[port])
        .login(&cancel, Some(opener))
        .unwrap_err();
    assert!(error.is_canceled(), "error = {error}");
    let [pipelined, no_host, nonsense] = transcript.recv().unwrap();
    assert_eq!(
        pipelined,
        "HTTP/1.1 405 Method Not Allowed\r\nAllow: GET\r\nContent-Type: text/plain; charset=utf-8\r\nX-Content-Type-Options: nosniff\r\nContent-Length: 19\r\n\r\nMethod Not Allowed\n\
         HTTP/1.1 404 Not Found\r\nContent-Type: text/plain; charset=utf-8\r\nX-Content-Type-Options: nosniff\r\nContent-Length: 10\r\nConnection: close\r\n\r\nNot Found\n"
    );
    assert!(no_host.ends_with("\r\n\r\n400 Bad Request: missing required Host header"));
    assert!(nonsense.ends_with("\r\n\r\n400 Bad Request"));
}

/// Timing check (see PORTING.md, "Constant-time checks"): a near-miss `state` must take as long
/// to reject when it differs in the first byte as when it differs in the last.
#[test]
#[ignore = "timing harness; run in release, see PORTING.md"]
fn dudect_state_mismatch_first_vs_last_byte() {
    crate::crypto::dudect::check(
        "oauth state check 43B: mismatch byte 0 vs 42",
        64,
        |class, rng| {
            let state = RAW_URL_ENCODING.encode(rng.bytes::<32>());
            let mut other = state.clone().into_bytes();
            let at = if class == 0 { 0 } else { other.len() - 1 };
            other[at] = if other[at] == b'A' { b'B' } else { b'A' };
            (state, String::from_utf8(other).unwrap())
        },
        |(expected, got)| state_matches(got, expected),
    );
}
