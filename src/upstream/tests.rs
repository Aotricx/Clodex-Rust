use std::fs;
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use super::*;
use crate::auth::test_support::TempDir;
use crate::auth::{Coordinator, Store};
use crate::codexwire::{ContentItem, InputItem, InputText, Message, Reasoning};
use crate::encoding::RAW_URL_ENCODING;
use crate::http::testing::TestServer;
use crate::http::{ErrorKind, ResponseWriter, ServerRequest};
use crate::json::obj;
use crate::oauth::{self, TokenSet};
use crate::util::format_rfc3339_nano;

const COMPLETED_SSE: &str =
    "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{}}\n\n";
const PATIENCE: Duration = Duration::from_secs(10);

fn session(session_id: &str, thread_id: &str) -> Session {
    Session {
        session_id: session_id.into(),
        thread_id: thread_id.into(),
        ..Session::default()
    }
}

fn model(name: &str) -> codexwire::Request {
    codexwire::Request {
        model: name.into(),
        ..codexwire::Request::default()
    }
}

fn read_all(response: &mut Response) -> io::Result<String> {
    let mut body = String::new();
    response.body.read_to_string(&mut body)?;
    Ok(body)
}

fn wire_dumps(dir: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.ends_with(".wire.json"))
        })
        .collect();
    files.sort();
    files
}

fn test_jwt(payload: Value) -> String {
    format!(
        "{}.{}.signature",
        RAW_URL_ENCODING.encode(r#"{"alg":"none"}"#),
        RAW_URL_ENCODING.encode(json::to_string(&payload))
    )
}

fn unix_in(duration: Duration) -> i64 {
    unix_parts(SystemTime::now() + duration).0
}

const HOUR: Duration = Duration::from_secs(3600);
const DAY: Duration = Duration::from_secs(24 * 3600);

/// Go `testClientWithoutServer`; the directory holds auth.json and must outlive the client.
fn test_client_without_server() -> (Client, TempDir) {
    let dir = TempDir::new();
    let path = dir.join("auth.json");
    let exp = unix_in(DAY);
    let id_token = test_jwt(obj([
        ("exp", exp.into()),
        ("chatgpt_account_id", "acct_test".into()),
    ]));
    let access_token = test_jwt(obj([
        ("exp", exp.into()),
        ("chatgpt_account_id", "acct_test".into()),
    ]));
    let contents = obj([
        ("auth_mode", "chatgpt".into()),
        ("OPENAI_API_KEY", Value::Null),
        (
            "tokens",
            obj([
                ("id_token", id_token.into()),
                ("access_token", access_token.into()),
                ("refresh_token", "fake-refresh-token".into()),
                ("account_id", "acct_test".into()),
            ]),
        ),
        (
            "last_refresh",
            format_rfc3339_nano(SystemTime::now()).into(),
        ),
    ]);
    fs::write(&path, json::to_string(&contents)).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let client = Client {
        auth: Some(Coordinator {
            store: Arc::new(Store::new(path)),
            ..Coordinator::default()
        }),
        ..Client::default()
    };
    (client, dir)
}

/// Go `testClient`.
fn test_client(server: &TestServer) -> (Client, TempDir) {
    let (mut client, dir) = test_client_without_server();
    client.http_client = Some(http::Client::default());
    client.endpoint = format!("{}/backend-api/codex/responses", server.url());
    (client, dir)
}

fn coordinator(client: &Client) -> &Coordinator {
    client.auth.as_ref().unwrap()
}

struct RequestCapture {
    method: String,
    path: String,
    headers: Headers,
    body: Vec<u8>,
}

#[test]
fn client_sends_pinned_codex_http_contract() {
    let got: Arc<Mutex<Option<RequestCapture>>> = Arc::default();
    let captured = Arc::clone(&got);
    let server = TestServer::new(move |r: &mut ServerRequest, w: &mut ResponseWriter| {
        let mut body = Vec::new();
        if let Err(err) = r.body().read_to_end(&mut body) {
            panic!("read request: {err}");
        }
        *captured.lock().unwrap() = Some(RequestCapture {
            method: r.method.clone(),
            path: r.url.path.clone(),
            headers: r.headers.clone(),
            body,
        });
        w.headers().set("Content-Type", "text/event-stream");
        let _ = w.write_all(COMPLETED_SSE.as_bytes());
    });

    let (client, _dir) = test_client(&server);
    let credentials = coordinator(&client).ensure(&Cancel::new()).unwrap();
    let mut response = client
        .stream(
            &Cancel::new(),
            &session(
                "11111111-1111-4111-8111-111111111111",
                "22222222-2222-4222-8222-222222222222",
            ),
            &codexwire::Request {
                model: "gpt-5.4-mini".into(),
                instructions: "be exact".into(),
                input: vec![],
                ..codexwire::Request::default()
            },
        )
        .expect("Stream");
    let _ = read_all(&mut response);

    let got = got.lock().unwrap().take().expect("request captured");
    assert!(
        got.method == "POST" && got.path == "/backend-api/codex/responses",
        "request = {} {}",
        got.method,
        got.path
    );
    let want_headers = [
        (
            "Authorization",
            format!("Bearer {}", credentials.access_token()),
        ),
        ("ChatGPT-Account-ID", "acct_test".into()),
        ("Originator", "codex_cli_rs".into()),
        ("Version", "0.177.3".into()),
        ("Session-ID", "11111111-1111-4111-8111-111111111111".into()),
        ("Thread-ID", "22222222-2222-4222-8222-222222222222".into()),
        (
            "X-Client-Request-ID",
            "22222222-2222-4222-8222-222222222222".into(),
        ),
        ("Accept", "text/event-stream".into()),
        ("Content-Type", "application/json".into()),
    ];
    for (name, want) in want_headers {
        assert_eq!(got.headers.get_str(name), want, "{name}");
    }
    let user_agent = got.headers.get_str("User-Agent");
    assert!(
        user_agent.contains("codex_cli_rs/0.177.3")
            && user_agent.contains(go_os())
            && user_agent.contains(go_arch()),
        "User-Agent = {user_agent:?}"
    );

    let envelope = json::parse(&got.body).expect("decode request");
    assert!(
        envelope.get("store").and_then(Value::as_bool) == Some(false)
            && envelope.get("stream").and_then(Value::as_bool) == Some(true),
        "store/stream = {:?}/{:?}",
        envelope.get("store"),
        envelope.get("stream")
    );
}

#[test]
fn client_rejects_non_https_non_loopback_endpoint() {
    let (mut client, _dir) = test_client_without_server();
    client.endpoint = "http://example.com/backend-api/codex/responses".into();
    let err = client
        .stream(&Cancel::new(), &session("s", "t"), &model("m"))
        .expect_err("want HTTPS rejection");
    assert!(err.to_string().contains("HTTPS"), "Stream error = {err}");
}

#[test]
fn client_empty_endpoint_uses_default_endpoint() {
    let (mut client, _dir) = test_client_without_server();
    client.endpoint = String::new();
    let parsed = client.endpoint_url().expect("empty Endpoint");
    assert_eq!(parsed.to_string(), DEFAULT_ENDPOINT);
}

#[test]
fn client_rejects_production_endpoint_with_non_default_port() {
    let (mut client, _dir) = test_client_without_server();
    client.endpoint = "https://chatgpt.com:444/backend-api/codex/responses".into();
    let err = client.endpoint_url().expect_err("Host pin rejection");
    assert!(
        err.to_string().contains("HTTPS chatgpt.com"),
        "endpointURL() error = {err}, want Host pin rejection of chatgpt.com:444"
    );
}

#[test]
fn client_classifies_credential_failures_without_leaking_secrets() {
    let (mut client, dir) = test_client_without_server();
    client.auth = Some(Coordinator {
        store: Arc::new(Store::new(dir.join("missing-auth.json"))),
        ..Coordinator::default()
    });
    let err = client
        .stream(&Cancel::new(), &session("s", "t"), &model("m"))
        .expect_err("want *AuthenticationError");
    assert!(
        err.authentication().is_some(),
        "Stream() error = {err:?}, want *AuthenticationError"
    );
    let text = err.to_string();
    assert!(
        !text.contains("access_token") && !text.contains("refresh_token"),
        "authentication error leaked credential field: {text}"
    );
}

#[test]
fn client_sets_responses_lite_header_from_concrete_request() {
    let (sender, header) = mpsc::channel();
    let sender = Mutex::new(sender);
    let server = TestServer::new(move |r: &mut ServerRequest, w: &mut ResponseWriter| {
        let value = r
            .headers
            .get_str("X-OpenAI-Internal-Codex-Responses-Lite")
            .to_owned();
        let _ = sender.lock().unwrap().send(value);
        w.headers().set("Content-Type", "text/event-stream");
        let _ = w.write_all(COMPLETED_SSE.as_bytes());
    });

    let (client, _dir) = test_client(&server);
    let mut response = client
        .stream(
            &Cancel::new(),
            &session("s", "t"),
            &codexwire::Request {
                model: "gpt-5.6-sol".into(),
                reasoning: Some(Reasoning {
                    context: Some(ReasoningContext::AllTurns),
                    ..Reasoning::default()
                }),
                ..codexwire::Request::default()
            },
        )
        .unwrap();
    response.body.close();
    let got = header.recv_timeout(PATIENCE).unwrap();
    assert_eq!(got, "true", "responses-lite header");
}

#[test]
fn client_dumps_first_401_then_refreshes_exactly_once() {
    let dump_dir = TempDir::new();
    let new_access = test_jwt(obj([
        ("exp", unix_in(DAY).into()),
        ("chatgpt_account_id", "acct_test".into()),
        ("rotation", 2.into()),
    ]));
    let responses = Arc::new(AtomicUsize::new(0));
    let refreshes = Arc::new(AtomicUsize::new(0));
    let failures: Arc<Mutex<Vec<String>>> = Arc::default();
    let server = {
        let (responses, refreshes, failures) = (
            Arc::clone(&responses),
            Arc::clone(&refreshes),
            Arc::clone(&failures),
        );
        let new_access = new_access.clone();
        TestServer::new(move |r: &mut ServerRequest, w: &mut ResponseWriter| {
            match r.url.path.as_str() {
                "/oauth/token" => {
                    refreshes.fetch_add(1, Ordering::SeqCst);
                    w.headers().set("Content-Type", "application/json");
                    // Go json.NewEncoder(w).Encode(oauth.TokenSet{AccessToken: newAccess}).
                    let encoded = obj([
                        ("id_token", "".into()),
                        ("access_token", new_access.as_str().into()),
                        ("refresh_token", "".into()),
                    ]);
                    let _ = writeln!(w, "{}", json::to_string(&encoded));
                }
                "/backend-api/codex/responses" => {
                    if responses.fetch_add(1, Ordering::SeqCst) + 1 == 1 {
                        w.headers().set("Content-Type", "application/json");
                        w.write_header(http::status::UNAUTHORIZED);
                        let _ = w.write_all(br#"{"error":{"message":"expired access token"}}"#);
                        return;
                    }
                    let got = r.headers.get_str("Authorization");
                    if got != format!("Bearer {new_access}") {
                        failures
                            .lock()
                            .unwrap()
                            .push(format!("second Authorization = {got:?}"));
                    }
                    w.headers().set("Content-Type", "text/event-stream");
                    let _ = w.write_all(COMPLETED_SSE.as_bytes());
                }
                _ => w.not_found(),
            }
        })
    };

    let (mut client, _dir) = test_client(&server);
    client.dump_dir = dump_dir.path().to_path_buf();
    client.auth.as_mut().unwrap().oauth = Some(oauth::Client {
        issuer: server.url(),
        http_client: Some(http::Client::default()),
        ..oauth::Client::default()
    });
    let mut response = client
        .stream(&Cancel::new(), &session("s", "t"), &model("m"))
        .expect("Stream");
    let _ = read_all(&mut response);
    drop(response);
    assert_eq!(*failures.lock().unwrap(), Vec::<String>::new());
    let (responses, refreshes) = (
        responses.load(Ordering::SeqCst),
        refreshes.load(Ordering::SeqCst),
    );
    assert!(
        responses == 2 && refreshes == 1,
        "responses/refreshes = {responses}/{refreshes}, want 2/1"
    );
    let files = wire_dumps(dump_dir.path());
    assert_eq!(
        files.len(),
        1,
        "401 dumps = {files:?}; want first failure dumped"
    );
}

#[test]
fn client_automatically_dumps_redacted_non_success_pair() {
    let dump_dir = TempDir::new();
    let secret_jwt = test_jwt(obj([
        ("exp", unix_in(HOUR).into()),
        ("secret", "upstream".into()),
    ]));
    let server = {
        let secret_jwt = secret_jwt.clone();
        TestServer::new(move |_: &mut ServerRequest, w: &mut ResponseWriter| {
            w.headers().set("Content-Type", "application/json");
            w.headers().set("X-Debug-Account-ID", "acct_test");
            w.write_header(http::status::BAD_GATEWAY);
            let _ = write!(
                w,
                r#"{{"error":{{"message":"failed for Bearer fake-access-token","access_token":"{secret_jwt}"}}}}"#
            );
        })
    };

    let (mut client, _dir) = test_client(&server);
    client.dump_dir = dump_dir.path().to_path_buf();
    let mut response = client
        .stream(
            &Cancel::new(),
            &session("s", "t"),
            &codexwire::Request {
                model: "gpt-5.4-mini".into(),
                input: vec![InputItem::Message(Message {
                    role: "user".into(),
                    content: vec![ContentItem::InputText(InputText {
                        text: "token=private-prompt-secret".into(),
                    })],
                })],
                ..codexwire::Request::default()
            },
        )
        .expect("Stream");
    let body = read_all(&mut response);
    assert!(
        body.as_ref()
            .is_ok_and(|body| body.contains("failed for Bearer fake-access-token")),
        "preserved body = {body:?}"
    );

    let files = wire_dumps(dump_dir.path());
    assert_eq!(files.len(), 1, "dump files = {files:?}");
    #[cfg(unix)]
    assert_eq!(
        crate::auth::test_support::mode(&files[0]),
        0o600,
        "dump mode"
    );
    let dump = fs::read_to_string(&files[0]).unwrap();
    for secret in [
        "fake-access-token",
        secret_jwt.as_str(),
        "acct_test",
        "private-prompt-secret",
    ] {
        assert!(
            !dump.contains(secret),
            "dump contains secret {secret:?}: {dump}"
        );
    }
    assert!(
        dump.contains("<redacted>") && dump.contains(r#""status": 502"#),
        "dump missing redaction/status: {dump}"
    );
}

#[test]
fn client_dumps_semantic_retry_wire_pair_without_debug_mode() {
    let dump_dir = TempDir::new();
    let (mut client, _dir) = test_client_without_server();
    client.dump_dir = dump_dir.path().to_path_buf();
    client.debug_wire = false;
    client.dump_retry(
        &session("session", "thread"),
        &codexwire::Request {
            model: "gpt-5.4-mini".into(),
            instructions: "access_token=prompt-secret".into(),
            ..codexwire::Request::default()
        },
        "empty_completion",
        1,
        br#"{"type":"response.completed","authorization":"Bearer response-secret"}"#,
    );

    let files = wire_dumps(dump_dir.path());
    assert_eq!(files.len(), 1, "dump files = {files:?}");
    let dump = fs::read_to_string(&files[0]).unwrap();
    for secret in ["prompt-secret", "response-secret"] {
        assert!(
            !dump.contains(secret),
            "semantic retry dump leaked {secret:?}: {dump}"
        );
    }
    for marker in ["empty_completion", "gpt-5.4-mini", "<redacted>"] {
        assert!(
            dump.contains(marker),
            "semantic retry dump missing {marker:?}: {dump}"
        );
    }
}

#[test]
fn wire_dump_omits_truncated_response_body() {
    let dump_dir = TempDir::new();
    let client = Client {
        dump_dir: dump_dir.path().to_path_buf(),
        ..Client::default()
    };
    let mut headers = Headers::new();
    headers.set("Content-Type", "application/json");
    let response = DumpResponse {
        status: http::status::BAD_GATEWAY,
        headers,
    };
    let raw = br#"{"encrypted_content":"synthetic-ciphertext"#;
    client.write_dump(Some(&response), raw, true).unwrap();
    let files = wire_dumps(dump_dir.path());
    assert_eq!(files.len(), 1, "dump count");
    let dump = fs::read_to_string(&files[0]).unwrap();
    assert!(
        !dump.contains("synthetic-ciphertext") && dump.contains(r#""body_truncated": true"#),
        "truncated dump contains unredacted content or lacks truncation metadata"
    );
}

#[test]
fn client_is_safe_for_concurrent_sessions() {
    let server = TestServer::new(|_: &mut ServerRequest, w: &mut ResponseWriter| {
        w.headers().set("Content-Type", "text/event-stream");
        let _ = w.write_all(COMPLETED_SSE.as_bytes());
    });
    let (client, _dir) = test_client(&server);
    let client = Arc::new(client);

    const SESSIONS: usize = 32;
    let threads: Vec<_> = (0..SESSIONS)
        .map(|_| {
            let client = Arc::clone(&client);
            thread::spawn(move || -> Result<(), String> {
                let mut response = client
                    .stream(&Cancel::new(), &session("session", "thread"), &model("m"))
                    .map_err(|err| err.to_string())?;
                read_all(&mut response).map_err(|err| err.to_string())?;
                Ok(())
            })
        })
        .collect();
    for thread in threads {
        thread.join().unwrap().unwrap();
    }
}

#[test]
fn client_reuses_default_http_transport() {
    let (client, _dir) = test_client_without_server();
    let first = client.http_client();
    let second = client.http_client();
    assert!(
        Arc::ptr_eq(&first.transport, &second.transport),
        "default HTTP client was rebuilt; connection pooling would be lost"
    );
}

#[test]
fn client_does_not_follow_redirects_and_treats_them_as_protocol_failure() {
    for status in [
        http::status::TEMPORARY_REDIRECT,
        http::status::PERMANENT_REDIRECT,
    ] {
        let paths: Arc<Mutex<Vec<String>>> = Arc::default();
        let failures: Arc<Mutex<Vec<String>>> = Arc::default();
        let server = {
            let (paths, failures) = (Arc::clone(&paths), Arc::clone(&failures));
            TestServer::new(move |r: &mut ServerRequest, w: &mut ResponseWriter| {
                paths.lock().unwrap().push(r.url.path.clone());
                if r.url.path == "/backend-api/codex/responses" {
                    w.redirect(r, "/hijacked", status);
                    return;
                }
                failures.lock().unwrap().push(format!(
                    "followed redirect to {} with Authorization {:?}",
                    r.url.path,
                    r.headers.get_str("Authorization")
                ));
                w.headers().set("Content-Type", "text/event-stream");
                let _ = w.write_all(COMPLETED_SSE.as_bytes());
            })
        };

        let (mut client, _dir) = test_client_without_server();
        client.endpoint = format!("{}/backend-api/codex/responses", server.url());
        let mut response = client
            .stream(&Cancel::new(), &session("s", "t"), &model("m"))
            .unwrap_or_else(|err| {
                panic!(
                    "Stream error = {err}, want (response, nil) like other non-2xx protocol failures"
                )
            });
        response.body.close();
        assert!(
            !(200..300).contains(&response.status),
            "StatusCode = {}, want non-2xx so engine uses failure.FromHTTP",
            response.status
        );
        assert_eq!(response.status, status, "StatusCode");
        let got = paths.lock().unwrap().clone();
        assert_eq!(
            got,
            vec!["/backend-api/codex/responses".to_owned()],
            "request paths, want only the original POST (no follow)"
        );
        assert_eq!(*failures.lock().unwrap(), Vec::<String>::new());
    }
}

#[test]
fn client_rejects_success_without_event_stream() {
    let tests = [
        ("json", "application/json", r#"{"ok":true,"choices":[]}"#),
        ("html", "text/html", "<html><body>ok</body></html>"),
        ("empty content-type", "", r#"{"ok":true}"#),
    ];
    for (name, content_type, body) in tests {
        let server = TestServer::new(move |_: &mut ServerRequest, w: &mut ResponseWriter| {
            if !content_type.is_empty() {
                w.headers().set("Content-Type", content_type);
            }
            w.write_header(http::status::OK);
            let _ = w.write_all(body.as_bytes());
        });

        let (client, _dir) = test_client(&server);
        let mut response = client
            .stream(&Cancel::new(), &session("s", "t"), &model("m"))
            .unwrap_or_else(|err| {
                panic!("{name}: Stream error = {err}, want (response, nil) like other non-2xx protocol failures")
            });
        assert!(
            !(200..300).contains(&response.status),
            "{name}: StatusCode = {}, want non-2xx so engine uses failure.FromHTTP",
            response.status
        );
        assert_eq!(
            response.status,
            http::status::UNSUPPORTED_MEDIA_TYPE,
            "{name}: want 415 Unsupported Media Type"
        );
        let body = read_all(&mut response).unwrap();
        assert!(
            !body.contains("event:"),
            "{name}: returned body looks like SSE: {body:?}"
        );
    }
}

#[test]
fn client_accepts_event_stream_with_charset_parameter() {
    let server = TestServer::new(|_: &mut ServerRequest, w: &mut ResponseWriter| {
        w.headers()
            .set("Content-Type", "text/event-stream; charset=utf-8");
        let _ = w.write_all(COMPLETED_SSE.as_bytes());
    });

    let (client, _dir) = test_client(&server);
    let mut response = client
        .stream(&Cancel::new(), &session("s", "t"), &model("m"))
        .expect("Stream");
    assert_eq!(
        response.status,
        http::status::OK,
        "want 200 for text/event-stream with charset"
    );
    let body = read_all(&mut response);
    assert!(
        body.as_ref()
            .is_ok_and(|body| body.contains("response.completed")),
        "body = {body:?}"
    );
}

/// The Codex backend streams /responses with no Content-Type header at all, so requiring
/// one rejected every successful turn and relabeled it 415.
#[test]
fn client_accepts_event_stream_without_content_type() {
    let server = TestServer::new(|_: &mut ServerRequest, w: &mut ResponseWriter| {
        // Go `w.Header()["Content-Type"] = nil`: present without values, so nothing is
        // sniffed or sent.
        w.headers().set_values("Content-Type", vec![]);
        let _ = w.write_all(COMPLETED_SSE.as_bytes());
    });

    let (client, _dir) = test_client(&server);
    let mut response = client
        .stream(&Cancel::new(), &session("s", "t"), &model("m"))
        .expect("Stream");
    assert_eq!(
        response.status,
        http::status::OK,
        "want 200 for an SSE body with no Content-Type"
    );
    let body = read_all(&mut response);
    assert!(
        body.as_ref()
            .is_ok_and(|body| body.contains("response.completed")),
        "body = {body:?}"
    );
}

/// Go `blockingRoundTripper`: reports the first attempt, then waits for the request's
/// cancellation or deadline.
fn blocking_round_tripper(started: mpsc::Sender<()>) -> http::Client {
    let started = Mutex::new(Some(started));
    http::Client::new(move |request: Request| -> Result<Response, http::Error> {
        if let Some(started) = started.lock().unwrap().take() {
            let _ = started.send(());
        }
        loop {
            if request.cancel.as_ref().is_some_and(Cancel::is_cancelled) {
                return Err(http::Error::new(ErrorKind::Cancelled, "context canceled"));
            }
            if request.deadline.is_some_and(|at| Instant::now() >= at) {
                return Err(http::Error::new(
                    ErrorKind::Timeout,
                    "context deadline exceeded",
                ));
            }
            thread::sleep(Duration::from_millis(5));
        }
    })
}

#[test]
fn client_skips_wire_dump_when_do_canceled_or_deadline_exceeded() {
    for name in ["canceled", "deadline exceeded"] {
        let (sender, started) = mpsc::channel();
        let dump_dir = TempDir::new();
        let (mut client, _dir) = test_client_without_server();
        client.dump_dir = dump_dir.path().to_path_buf();
        client.endpoint = "http://127.0.0.1/backend-api/codex/responses".into();
        client.http_client = Some(blocking_round_tripper(sender));

        let cancel = Cancel::new();
        let deadline = match name {
            "canceled" => {
                let cancel = cancel.clone();
                thread::spawn(move || {
                    if started.recv().is_ok() {
                        cancel.cancel();
                    }
                });
                None
            }
            _ => Some(Instant::now() + Duration::from_millis(250)),
        };
        let err = client
            .stream_until(&cancel, deadline, &session("s", "t"), &model("m"))
            .expect_err("want an error");
        let matched = match name {
            "canceled" => err.is_canceled(),
            _ => err.is_deadline_exceeded(),
        };
        assert!(matched, "{name}: Stream error = {err}, want {name}");
        let files = wire_dumps(dump_dir.path());
        assert!(
            files.is_empty(),
            "wire dumps after {name} = {files:?}, want none"
        );
    }
}

#[test]
fn dump_failure_never_masks_real_upstream_response() {
    let server = TestServer::new(|_: &mut ServerRequest, w: &mut ResponseWriter| {
        w.headers().set("Content-Type", "application/json");
        w.write_header(http::status::SERVICE_UNAVAILABLE);
        let _ = w.write_all(br#"{"error":{"message":"real upstream outage"}}"#);
    });

    let temp = TempDir::new();
    let not_directory = temp.join("regular-file");
    fs::write(&not_directory, "occupied").unwrap();
    let (sender, dump_errors) = mpsc::channel::<DumpError>();
    let sender = Mutex::new(sender);
    let (mut client, _dir) = test_client(&server);
    client.dump_dir = not_directory;
    client.on_dump_error = Some(Arc::new(move |err: &DumpError| {
        let _ = sender.lock().unwrap().send(err.clone());
    }));
    let mut response = client
        .stream(&Cancel::new(), &session("s", "t"), &model("m"))
        .unwrap_or_else(|err| panic!("Stream masked upstream response: {err}"));
    let body = read_all(&mut response);
    assert!(
        response.status == http::status::SERVICE_UNAVAILABLE
            && body
                .as_ref()
                .is_ok_and(|body| body.contains("real upstream outage")),
        "response = {} {body:?}",
        response.status
    );
    let err = dump_errors
        .recv_timeout(Duration::from_secs(1))
        .expect("dump failure callback not invoked");
    assert!(
        !err.to_string().contains("real upstream outage"),
        "dump callback error = {err}"
    );
}

#[test]
fn debug_capture_marks_body_closed_before_eof_as_truncated() {
    let (sender, finished) = mpsc::channel();
    let body = CapturingBody::new(
        Cursor::new(b"unread response".to_vec()),
        1024,
        Box::new(move |_, truncated| {
            let _ = sender.send(truncated);
        }),
    );
    drop(body);
    assert!(
        finished.recv().unwrap(),
        "body closed before EOF was recorded as complete"
    );
}

#[test]
fn unauthorized_cannot_replay_history_into_different_workspace() {
    let dump_dir = TempDir::new();
    let (mut client, _dir) = test_client_without_server();
    client.dump_dir = dump_dir.path().to_path_buf();
    let store = Arc::clone(&coordinator(&client).store);
    let attempts = Arc::new(AtomicUsize::new(0));
    let server = {
        let attempts = Arc::clone(&attempts);
        TestServer::new(move |_: &mut ServerRequest, w: &mut ResponseWriter| {
            if attempts.fetch_add(1, Ordering::SeqCst) + 1 == 1 {
                let token = test_jwt(obj([
                    ("exp", unix_in(HOUR).into()),
                    ("chatgpt_account_id", "other".into()),
                ]));
                let saved = store.save_login(
                    &TokenSet {
                        access_token: token.clone(),
                        id_token: token,
                        refresh_token: "other-refresh".into(),
                        account_id: "other".into(),
                        expires_in: 0,
                    },
                    SystemTime::now(),
                );
                assert!(saved.is_ok(), "{:?}", saved.err());
                w.write_header(http::status::UNAUTHORIZED);
                return;
            }
            w.headers().set("Content-Type", "text/event-stream");
        })
    };
    client.http_client = Some(http::Client::default());
    client.endpoint = format!("{}/backend-api/codex/responses", server.url());
    let result = client.stream(&Cancel::new(), &session("s", "t"), &model("m"));
    let attempts = attempts.load(Ordering::SeqCst);
    match result {
        Err(err) if err.authentication().is_some() && attempts == 1 => {}
        Err(err) => panic!("cross-workspace replay: {attempts} requests, err={err}"),
        Ok(_) => panic!("cross-workspace replay: {attempts} requests, err=nil"),
    }
}

#[test]
fn account_switch_before_retry_does_not_send_or_dump() {
    let reached = Arc::new(AtomicUsize::new(0));
    let server = {
        let reached = Arc::clone(&reached);
        TestServer::new(move |_: &mut ServerRequest, _: &mut ResponseWriter| {
            reached.fetch_add(1, Ordering::SeqCst);
        })
    };
    let dump_dir = TempDir::new();
    let (mut client, _dir) = test_client(&server);
    client.dump_dir = dump_dir.path().to_path_buf();
    let err = client
        .stream(
            &Cancel::new(),
            &Session {
                session_id: "s".into(),
                thread_id: "t".into(),
                catalog_scope: "previous-profile".into(),
            },
            &model("m"),
        )
        .expect_err("want *AuthenticationError");
    assert!(err.authentication().is_some(), "err={err}");
    assert_eq!(
        reached.load(Ordering::SeqCst),
        0,
        "request reached new account"
    );
    let files: Vec<_> = fs::read_dir(dump_dir.path()).unwrap().collect();
    assert!(files.is_empty(), "unsent request dumped: {files:?}");
}

#[test]
fn malformed_wire_json_is_withheld() {
    for content_type in ["application/json", ""] {
        let got = redact_body(br#"{"authorization":"private"#, content_type);
        assert!(
            !got.contains("private"),
            "malformed JSON leaked into diagnostic"
        );
    }
}
