use std::collections::BTreeMap;
use std::io::{Cursor, Write};
use std::sync::atomic::{AtomicUsize, Ordering};

use super::test_support::{Reply, respond, serve};
use super::*;
use crate::http::testing::TestServer;
use crate::http::url::parse_query;

fn client(issuer: &str) -> Client {
    Client {
        issuer: issuer.to_owned(),
        ..Client::default()
    }
}

fn form(pairs: &[(&str, &str)]) -> Values {
    pairs.iter().copied().collect()
}

fn pkce(verifier: &str, challenge: &str) -> Pkce {
    Pkce {
        verifier: verifier.to_owned(),
        challenge: challenge.to_owned(),
    }
}

fn device(interval: Duration) -> DeviceCode {
    DeviceCode {
        verification_uri: String::new(),
        device_auth_id: "id".to_owned(),
        user_code: "code".to_owned(),
        interval,
    }
}

fn json_strings(body: &[u8]) -> BTreeMap<String, String> {
    let value = json::parse(body).unwrap();
    value
        .as_object()
        .unwrap()
        .iter()
        .map(|(name, value)| (name.clone(), value.as_str().unwrap().to_owned()))
        .collect()
}

fn strings(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
        .collect()
}

fn entropy(bytes: Vec<u8>) -> RandomSource {
    Arc::new(Mutex::new(Cursor::new(bytes)))
}

/// A clock that only its sleeper moves, with the sleeps it has seen.
#[derive(Clone)]
struct FakeTime {
    now: Arc<Mutex<SystemTime>>,
    sleeps: Arc<Mutex<Vec<Duration>>>,
}

impl FakeTime {
    fn install(client: &mut Client) -> FakeTime {
        let time = FakeTime {
            now: Arc::new(Mutex::new(SystemTime::UNIX_EPOCH)),
            sleeps: Arc::default(),
        };
        let (clock, sleeper) = (time.clone(), time.clone());
        client.now = Some(Arc::new(move || *clock.now.lock().unwrap()));
        client.sleep = Some(Arc::new(move |_, duration| {
            sleeper.sleeps.lock().unwrap().push(duration);
            *sleeper.now.lock().unwrap() += duration;
            Ok(())
        }));
        time
    }
}

#[test]
fn protocol_constants() {
    assert_eq!(DEFAULT_CLIENT_ID, "app_EMoamEEZ73f0CkXaXp7hrann");
    assert_eq!(DEFAULT_ISSUER, "https://auth.openai.com");
    assert_eq!(
        SCOPES,
        "openid profile email offline_access api.connectors.read api.connectors.invoke"
    );
    assert_eq!(
        DEVICE_VERIFICATION_URI,
        "https://auth.openai.com/codex/device"
    );
}

#[test]
fn generate_pkce_uses_64_bytes_and_s256() {
    let bytes: Vec<u8> = (0..64).collect();
    let got = generate_pkce(Some(&entropy(bytes.clone()))).unwrap();
    let want_verifier = RAW_URL_ENCODING.encode(&bytes);
    let want_challenge = RAW_URL_ENCODING.encode(sha256(want_verifier.as_bytes()));
    assert_eq!(got, pkce(&want_verifier, &want_challenge));
    assert!(!format!("{}{}", got.verifier, got.challenge).contains(['=', '+', '/', '\n']));
}

#[test]
fn generate_pkce_defaults_to_os_entropy() {
    let first = generate_pkce(None).unwrap();
    assert_eq!(first.verifier.len(), 86);
    assert_ne!(first, generate_pkce(None).unwrap());
}

#[test]
fn generate_pkce_propagates_entropy_failure() {
    let error = generate_pkce(Some(&entropy(vec![0; 63]))).unwrap_err();
    assert_eq!(error.to_string(), "generate PKCE verifier: unexpected EOF");
    let error = generate_pkce(Some(&entropy(Vec::new()))).unwrap_err();
    assert_eq!(error.to_string(), "generate PKCE verifier: EOF");
}

#[test]
fn authorize_url_exact_query() {
    let mut c = client("https://issuer.example/base/");
    c.client_id = "client".to_owned();
    let got = c
        .authorize_url(
            "http://localhost:1455/auth/callback",
            &pkce("verifier", "challenge"),
            "state",
        )
        .unwrap();
    let (endpoint, query) = got.split_once('?').unwrap();
    assert_eq!(endpoint, "https://issuer.example/base/oauth/authorize");
    let want = form(&[
        ("response_type", "code"),
        ("client_id", "client"),
        ("redirect_uri", "http://localhost:1455/auth/callback"),
        ("scope", SCOPES),
        ("code_challenge", "challenge"),
        ("code_challenge_method", "S256"),
        ("id_token_add_organizations", "true"),
        ("codex_cli_simplified_flow", "true"),
        ("state", "state"),
        ("originator", "codex_cli_rs"),
    ]);
    assert_eq!(parse_query(query).0, want);
    assert!(
        query.starts_with("client_id=client&code_challenge=challenge&"),
        "query is not sorted like Go's: {query}"
    );
}

#[test]
fn endpoint_validates_issuer() {
    let url = |issuer: &str| {
        client(issuer)
            .endpoint("/oauth/token")
            .map(|url| url.to_string())
            .map_err(|error| error.to_string())
    };
    for (issuer, want) in [
        ("", "https://auth.openai.com/oauth/token"),
        (" \t", "https://auth.openai.com/oauth/token"),
        (
            "http://u:p@h.test:81/b//?q=1#f",
            "http://u:p@h.test:81/b/oauth/token",
        ),
    ] {
        assert_eq!(url(issuer).as_deref(), Ok(want));
    }
    for (issuer, want) in [
        ("ftp://h.test", "OAuth issuer must use http or https"),
        ("auth.example.com", "OAuth issuer must use http or https"),
        ("https:///x", "OAuth issuer must include a host"),
        (
            "https://bad host",
            "parse OAuth issuer: parse \"https://bad host\": invalid character \" \" in host name",
        ),
    ] {
        assert_eq!(url(issuer).unwrap_err(), want);
    }
}

#[test]
fn exchange_code_exact_form_and_tokens() {
    let issuer = serve(|request| {
        assert_eq!(
            (request.method.as_str(), request.path.as_str()),
            ("POST", "/oauth/token")
        );
        assert_eq!(
            request.headers.get_str("Content-Type"),
            "application/x-www-form-urlencoded"
        );
        let want = form(&[
            ("grant_type", "authorization_code"),
            ("code", "auth code"),
            ("redirect_uri", "http://localhost:1455/auth/callback"),
            ("client_id", "client"),
            ("code_verifier", "verify"),
        ]);
        assert_eq!(request.form(), want);
        respond(
            200,
            r#"{"id_token":"id","access_token":"access","refresh_token":"refresh","account_id":"acct","expires_in":3600}"#,
        )
    });
    let mut c = client(&issuer.url());
    c.client_id = "client".to_owned();
    let got = c
        .exchange_code(
            &Cancel::new(),
            "auth code",
            "http://localhost:1455/auth/callback",
            &pkce("verify", "unused"),
        )
        .unwrap();
    let want = TokenSet {
        id_token: "id".to_owned(),
        access_token: "access".to_owned(),
        refresh_token: "refresh".to_owned(),
        account_id: "acct".to_owned(),
        expires_in: 3600,
    };
    assert_eq!(got, want);
}

#[test]
fn exchange_code_rejects_missing_required_token() {
    let issuer = serve(|_| respond(200, r#"{"id_token":"id","access_token":"access"}"#));
    let error = client(&issuer.url())
        .exchange_code(&Cancel::new(), "code", "redirect", &pkce("verify", ""))
        .unwrap_err();
    assert_eq!(error.to_string(), "token response missing refresh_token");
}

#[test]
fn refresh_exact_json_and_optional_rotation() {
    let issuer = serve(|request| {
        assert_eq!(
            (request.method.as_str(), request.path.as_str()),
            ("POST", "/oauth/token")
        );
        assert_eq!(request.headers.get_str("Content-Type"), "application/json");
        assert_eq!(
            String::from_utf8_lossy(&request.body),
            r#"{"client_id":"client","grant_type":"refresh_token","refresh_token":"old-refresh"}"#
        );
        respond(200, r#"{"id_token":"new-id","access_token":"new-access"}"#)
    });
    let mut c = client(&issuer.url());
    c.client_id = "client".to_owned();
    let tokens = c.refresh(&Cancel::new(), "old-refresh").unwrap();
    assert_eq!(
        (
            tokens.id_token.as_str(),
            tokens.access_token.as_str(),
            tokens.refresh_token.as_str()
        ),
        ("new-id", "new-access", "")
    );
}

#[test]
fn refresh_rejects_missing_access_token() {
    let issuer = serve(|_| respond(200, "{}"));
    let error = client(&issuer.url())
        .refresh(&Cancel::new(), "refresh")
        .unwrap_err();
    assert_eq!(error.to_string(), "token response missing access_token");
}

#[test]
fn start_device_exact_request() {
    let issuer = serve(|request| {
        assert_eq!(
            (request.method.as_str(), request.path.as_str()),
            ("POST", "/api/accounts/deviceauth/usercode")
        );
        assert_eq!(request.headers.get_str("Content-Type"), "application/json");
        assert_eq!(
            json_strings(&request.body),
            strings(&[("client_id", "client")])
        );
        respond(
            200,
            r#"{"device_auth_id":"device-id","usercode":"ABCD-EFGH","interval":"2"}"#,
        )
    });
    let mut c = client(&issuer.url());
    c.client_id = "client".to_owned();
    let want = DeviceCode {
        verification_uri: format!("{}/codex/device", issuer.url()),
        user_code: "ABCD-EFGH".to_owned(),
        device_auth_id: "device-id".to_owned(),
        interval: Duration::from_secs(2),
    };
    assert_eq!(c.start_device(&Cancel::new()).unwrap(), want);
}

#[test]
fn start_device_rejects_non_positive_interval() {
    for (interval, want) in [
        ("0", "device-code response interval must be positive"),
        (
            "-1",
            "decode oauth response: parse device interval: strconv.ParseUint: parsing \"-1\": invalid syntax",
        ),
    ] {
        let issuer = serve(move |_| {
            respond(
                200,
                format!(
                    r#"{{"device_auth_id":"device-id","user_code":"ABCD-EFGH","interval":"{interval}"}}"#
                ),
            )
        });
        let error = client(&issuer.url())
            .start_device(&Cancel::new())
            .unwrap_err();
        assert_eq!(error.to_string(), want);
    }
}

#[test]
fn start_device_rejects_interval_outside_duration_range() {
    let issuer = serve(|_| {
        respond(
            200,
            r#"{"device_auth_id":"test","user_code":"test","interval":"18446744073709551615"}"#,
        )
    });
    let error = client(&issuer.url())
        .start_device(&Cancel::new())
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "device-code response interval is too large"
    );
}

#[test]
fn poll_device_pending_then_exchanges_code() {
    let polls = AtomicUsize::new(0);
    let issuer = serve(move |request| match request.path.as_str() {
        "/api/accounts/deviceauth/token" => {
            assert_eq!(
                json_strings(&request.body),
                strings(&[("device_auth_id", "device-id"), ("user_code", "ABCD-EFGH")])
            );
            match polls.fetch_add(1, Ordering::SeqCst) {
                0 => respond(403, ""),
                1 => respond(404, ""),
                _ => respond(
                    200,
                    r#"{"authorization_code":"authorization","code_challenge":"challenge","code_verifier":"verifier"}"#,
                ),
            }
        }
        "/oauth/token" => {
            let want = form(&[
                ("grant_type", "authorization_code"),
                ("code", "authorization"),
                (
                    "redirect_uri",
                    &format!("http://{}/deviceauth/callback", request.host),
                ),
                ("client_id", "client"),
                ("code_verifier", "verifier"),
            ]);
            assert_eq!(request.form(), want);
            respond(
                200,
                r#"{"id_token":"id","access_token":"access","refresh_token":"refresh"}"#,
            )
        }
        path => panic!("unexpected path {path}"),
    });
    let mut c = client(&issuer.url());
    c.client_id = "client".to_owned();
    let time = FakeTime::install(&mut c);
    let code = DeviceCode {
        verification_uri: String::new(),
        device_auth_id: "device-id".to_owned(),
        user_code: "ABCD-EFGH".to_owned(),
        interval: Duration::from_secs(2),
    };
    let tokens = c.poll_device(&Cancel::new(), &code).unwrap();
    assert_eq!(tokens.access_token, "access");
    assert_eq!(*time.sleeps.lock().unwrap(), [Duration::from_secs(2); 2]);
}

/// A server that answers every request with `status`, counting them.
fn counting_server(status: u16) -> (TestServer, Arc<AtomicUsize>) {
    let requests = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&requests);
    let server = serve(move |_| {
        counter.fetch_add(1, Ordering::SeqCst);
        respond(status, "")
    });
    (server, requests)
}

#[test]
fn poll_device_expires_at_15_minutes() {
    let (issuer, polls) = counting_server(403);
    let mut c = client(&issuer.url());
    FakeTime::install(&mut c);
    let error = c
        .poll_device(&Cancel::new(), &device(Duration::from_secs(600)))
        .unwrap_err();
    assert!(error.is_deadline_exceeded(), "error = {error}");
    assert_eq!(
        error.to_string(),
        "device auth timed out after 15m0s: context deadline exceeded"
    );
    assert_eq!(polls.load(Ordering::SeqCst), 2);
}

#[test]
fn poll_device_cancellation() {
    let (issuer, polls) = counting_server(403);
    let cancel = Cancel::new();
    cancel.cancel();
    let error = client(&issuer.url())
        .poll_device(&cancel, &device(Duration::from_secs(1)))
        .unwrap_err();
    assert!(error.is_canceled(), "error = {error}");
    assert_eq!(polls.load(Ordering::SeqCst), 0);

    // Cancelled while sleeping between polls, with the default sleeper.
    let canceller = cancel_after(Duration::from_millis(50));
    let error = client(&issuer.url())
        .poll_device(&canceller, &device(Duration::from_secs(60)))
        .unwrap_err();
    assert!(error.is_canceled(), "error = {error}");
}

fn cancel_after(delay: Duration) -> Cancel {
    let cancel = Cancel::new();
    let trigger = cancel.clone();
    std::thread::spawn(move || {
        std::thread::sleep(delay);
        trigger.cancel();
    });
    cancel
}

/// A client whose requests are never answered.
fn stuck_client() -> Client {
    let transport = |request: http::Request| {
        let left = request.deadline.map_or(Duration::from_secs(60), |at| {
            at.saturating_duration_since(Instant::now())
        });
        let kind = match request.cancel.unwrap().sleep(left) {
            Err(_) => http::ErrorKind::Cancelled,
            Ok(()) => http::ErrorKind::Timeout,
        };
        Err(http::Error::new(kind, "gave up"))
    };
    Client {
        http_client: Some(http::Client::new(transport)),
        ..Client::default()
    }
}

#[test]
fn poll_device_applies_timeout_to_in_flight_request() {
    let mut c = stuck_client();
    c.device_timeout = Duration::from_millis(20);
    let start = Instant::now();
    let error = c
        .poll_device(&Cancel::new(), &device(Duration::from_secs(1)))
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "device auth timed out after 20ms: context deadline exceeded"
    );
    assert!(start.elapsed() < Duration::from_secs(5));
}

#[test]
fn cancellation_reaches_in_flight_request() {
    let c = stuck_client();
    let error = c
        .refresh(&cancel_after(Duration::from_millis(20)), "refresh")
        .unwrap_err();
    assert!(error.is_canceled(), "error = {error}");
}

#[test]
fn decode_json_rejects_oversized_response() {
    let mut body = format!("{{}}{}", " ".repeat(1 << 20)).into_bytes();
    assert_eq!(
        decode_json::<TokenSet>(&body),
        Err("OAuth response is too large".to_owned())
    );
    body.truncate(1 << 20);
    assert_eq!(decode_json(&body), Ok(TokenSet::default()));
}

#[test]
fn decode_json_matches_go_struct_semantics() {
    let decode = |body: &str| decode_json::<TokenSet>(body.as_bytes());
    assert_eq!(
        decode(r#"{"ID_Token":"a","access_token":null,"other":[1]}"#),
        Ok(TokenSet {
            id_token: "a".to_owned(),
            ..TokenSet::default()
        })
    );
    assert_eq!(decode("null"), Ok(TokenSet::default()));
    for (body, want) in [
        ("", "unexpected end of JSON input"),
        (
            "[]",
            "json: cannot unmarshal array into Go value of type oauth.TokenSet",
        ),
        (
            r#"{"id_token":1,"expires_in":"x"}"#,
            "json: cannot unmarshal number into Go struct field TokenSet.id_token of type string",
        ),
        (
            r#"{"expires_in":1.5}"#,
            "json: cannot unmarshal number 1.5 into Go struct field TokenSet.expires_in of type int64",
        ),
    ] {
        assert_eq!(decode(body), Err(want.to_owned()), "{body}");
    }
}

#[test]
fn poll_device_rejects_non_positive_interval_before_request() {
    // Go also tries a negative interval, which Duration cannot represent.
    let (issuer, requests) = counting_server(403);
    let mut c = client(&issuer.url());
    FakeTime::install(&mut c);
    let error = c
        .poll_device(&Cancel::new(), &device(Duration::ZERO))
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "device polling interval must be positive"
    );
    assert_eq!(requests.load(Ordering::SeqCst), 0);
}

#[test]
fn http_error_preserves_status_retry_after_and_redacts() {
    let issuer = serve(|_| Reply {
        headers: vec![("Retry-After", "17".to_owned())],
        ..respond(
            429,
            r#"{"error":"rate_limited","message":"wait","access_token":"must-not-leak"}"#,
        )
    });
    let error = client(&issuer.url())
        .start_device(&Cancel::new())
        .unwrap_err();
    let http_error = error.http_error().expect("HTTP error");
    assert_eq!(
        (http_error.status_code, http_error.retry_after.as_str()),
        (429, "17")
    );
    assert_eq!(
        error.to_string(),
        r#"oauth endpoint returned HTTP 429: {"access_token":"<redacted>","error":"rate_limited","message":"wait"}"#
    );
}

#[test]
fn http_error_redacts_echoed_request_credential() {
    let issuer = serve(|_| respond(400, r#"{"error":"bad refresh old-refresh-credential"}"#));
    let error = client(&issuer.url())
        .refresh(&Cancel::new(), "old-refresh-credential")
        .unwrap_err();
    assert!(
        !error.to_string().contains("old-refresh-credential"),
        "credential leaked in error: {error}"
    );
}

#[test]
fn http_error_redacts_malformed_and_truncated_secrets() {
    const JWT: &str = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.signature";
    let malformed = format!(
        r#"{{"error":"bad","message":"helpful diagnostic","access_token":"access-secret","client_secret":"client-secret","authorization":"Bearer bearer-secret","jwt":"{JWT}","refresh_token":"unterminated-refresh-secret"#
    );
    let body = malformed + &"x".repeat(MAX_ERROR_BODY_BYTES);
    let issuer = serve(move |_| respond(400, body.clone()));
    let error = client(&issuer.url())
        .start_device(&Cancel::new())
        .unwrap_err();
    let http_error = error.http_error().expect("HTTP error");
    assert!(
        http_error.body.contains("helpful diagnostic"),
        "helpful message lost: {}",
        http_error.body
    );
    for secret in [
        "access-secret",
        "client-secret",
        "bearer-secret",
        JWT,
        "unterminated-refresh-secret",
    ] {
        assert!(!error.to_string().contains(secret), "leaked: {error}");
    }
    assert!(http_error.body.len() <= MAX_ERROR_BODY_BYTES + 64);
}

#[test]
fn malformed_structured_fields() {
    for (input, want) in [
        (r#"{"token": 12, "a": 1"#, r#"{"token": <redacted>, "a": 1"#),
        (r#"{"token":"#, r#"{"token":<redacted>"#),
        (r#"{"token":"a\"b","x":"#, r#"{"token":"<redacted>","x":"#),
        (r#"say "token" é "open"#, r#"say "token" é "open"#),
    ] {
        assert_eq!(redact_malformed_structured_fields(input), want);
    }
}

#[test]
fn transport_failures_name_the_operation() {
    let refuse = |_: http::Request| Err(http::Error::new(http::ErrorKind::Transport, "refused"));
    let c = Client {
        http_client: Some(http::Client::new(refuse)),
        ..Client::default()
    };
    assert_eq!(
        c.refresh(&Cancel::new(), "refresh")
            .unwrap_err()
            .to_string(),
        r#"oauth request: Post "https://auth.openai.com/oauth/token": refused"#
    );
    assert_eq!(
        c.poll_device(&Cancel::new(), &device(Duration::from_secs(1)))
            .unwrap_err()
            .to_string(),
        r#"device poll request: Post "https://auth.openai.com/api/accounts/deviceauth/token": refused"#
    );
}

#[test]
fn default_http_client_has_a_timeout() {
    assert_eq!(default_http_client().timeout, Some(Duration::from_secs(30)));
}

#[test]
fn cancellation_while_reading_the_response() {
    let issuer = TestServer::new(
        |request: &mut http::ServerRequest, writer: &mut http::ResponseWriter| {
            let _ = writer.write_all(b"{");
            let _ = writer.flush();
            request.cancel().wait();
        },
    );
    let error = client(&issuer.url())
        .refresh(&cancel_after(Duration::from_millis(50)), "refresh")
        .unwrap_err();
    assert!(error.is_canceled(), "error = {error}");
    let mut c = client(&issuer.url());
    c.device_timeout = Duration::from_millis(50);
    let error = c
        .poll_device(&Cancel::new(), &device(Duration::from_secs(1)))
        .unwrap_err();
    assert!(error.is_deadline_exceeded(), "error = {error}");
}

#[test]
fn token_refresh_and_device_do_not_follow_redirects() {
    // Covers Go's CheckRedirect test too: a 3xx answer is the final response.
    let leak_hits = Arc::new(AtomicUsize::new(0));
    let hits = Arc::clone(&leak_hits);
    let leak = serve(move |_| {
        hits.fetch_add(1, Ordering::SeqCst);
        respond(
            200,
            r#"{"id_token":"id","access_token":"access","refresh_token":"refresh","device_auth_id":"device-id","user_code":"ABCD-EFGH","interval":"2"}"#,
        )
    });
    let leak_url = leak.url();
    let issuer = serve(move |request| Reply {
        headers: vec![("Location", format!("{leak_url}{}", request.path))],
        ..respond(307, "")
    });
    let c = client(&issuer.url());
    let cancel = Cancel::new();
    let errors = [
        c.exchange_code(
            &cancel,
            "auth-code",
            "http://localhost/callback",
            &pkce("code-verifier-secret", ""),
        )
        .unwrap_err(),
        c.refresh(&cancel, "refresh-token-secret").unwrap_err(),
        c.start_device(&cancel).unwrap_err(),
    ];
    for error in errors {
        let http_error = error.http_error().expect("HTTP error");
        assert_eq!(http_error.status_code, 307, "err = {error}");
    }
    assert_eq!(leak_hits.load(Ordering::SeqCst), 0);
}
