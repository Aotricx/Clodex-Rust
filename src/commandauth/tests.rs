use std::ffi::OsStr;
use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use super::*;
use crate::auth::test_support::{TempDir, with_env};
use crate::auth::{CODEX_CLI_SOURCE, Store};
use crate::encoding::RAW_URL_ENCODING;
use crate::json::{self, Value, obj};
use crate::util::{from_unix, parse_rfc3339};

type Login = Box<dyn Fn(&Cancel, Option<Opener>) -> Result<TokenSet, OAuthError> + Send + Sync>;
type Start = Box<dyn Fn(&Cancel) -> Result<DeviceCode, OAuthError> + Send + Sync>;
type Poll = Box<dyn Fn(&Cancel, &DeviceCode) -> Result<TokenSet, OAuthError> + Send + Sync>;

#[derive(Default)]
struct FakeOAuth {
    login: Option<Login>,
    start_device: Option<Start>,
    poll_device: Option<Poll>,
}

impl OAuthClient for FakeOAuth {
    fn login(&self, cancel: &Cancel, opener: Option<Opener>) -> Result<TokenSet, OAuthError> {
        (self.login.as_ref().expect("unexpected login call"))(cancel, opener)
    }

    fn start_device(&self, cancel: &Cancel) -> Result<DeviceCode, OAuthError> {
        (self
            .start_device
            .as_ref()
            .expect("unexpected start_device call"))(cancel)
    }

    fn poll_device(&self, cancel: &Cancel, device: &DeviceCode) -> Result<TokenSet, OAuthError> {
        (self
            .poll_device
            .as_ref()
            .expect("unexpected poll_device call"))(cancel, device)
    }
}

fn logging_in(
    login: impl Fn(&Cancel, Option<Opener>) -> Result<TokenSet, OAuthError> + Send + Sync + 'static,
) -> Option<Box<dyn OAuthClient>> {
    Some(Box::new(FakeOAuth {
        login: Some(Box::new(login)),
        ..FakeOAuth::default()
    }))
}

/// Go `bytes.Buffer`, readable while the service holds it.
#[derive(Clone, Default)]
struct Output(Arc<Mutex<Vec<u8>>>);

impl Output {
    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }

    fn writer(&self) -> Option<Box<dyn Write + Send>> {
        Some(Box::new(self.clone()))
    }
}

impl Write for Output {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct FailingWriter(String);

impl Write for FailingWriter {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(io::Error::other(self.0.clone()))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn clock(now: SystemTime) -> Option<Clock> {
    Some(Arc::new(move || now))
}

fn test_jwt(payload: Value) -> String {
    format!(
        "{}.{}.signature",
        RAW_URL_ENCODING.encode(r#"{"alg":"none"}"#),
        RAW_URL_ENCODING.encode(json::to_string(&payload))
    )
}

fn unix(t: SystemTime) -> i64 {
    crate::util::unix_parts(t).0
}

fn test_tokens(expiry: i64) -> TokenSet {
    TokenSet {
        id_token: test_jwt(obj([
            ("exp", expiry.into()),
            (
                "https://api.openai.com/auth",
                obj([
                    ("chatgpt_account_id", "account-secret".into()),
                    ("chatgpt_plan_type", "team".into()),
                ]),
            ),
        ])),
        access_token: test_jwt(obj([("exp", expiry.into())])),
        refresh_token: "refresh-secret".into(),
        account_id: "account-secret".into(),
        expires_in: 0,
    }
}

fn soon() -> i64 {
    unix(SystemTime::now()) + 3600
}

fn assert_no_token_leak(text: &str, tokens: &TokenSet) {
    for secret in [
        &tokens.id_token,
        &tokens.access_token,
        &tokens.refresh_token,
        &tokens.account_id,
        "account-secret",
    ] {
        assert!(
            secret.is_empty() || !text.contains(secret),
            "output leaked a secret: {text:?}"
        );
    }
}

fn seeded_store(directory: &TempDir, tokens: &TokenSet, now: SystemTime) -> Store {
    let store = Store::new(directory.join(".codex").join("auth.json"));
    store.save_login(tokens, now).unwrap();
    store
}

#[test]
fn device_login_prints_instructions_before_polling_and_persists() {
    let now = parse_rfc3339("2026-07-21T17:18:19Z").unwrap();
    let tokens = test_tokens(unix(now) + 3600);
    let device = DeviceCode {
        verification_uri: "https://auth.openai.com/codex/device".into(),
        user_code: "ABCD-EFGH".into(),
        device_auth_id: "device-auth-secret".into(),
        interval: Duration::from_secs(5),
    };
    let output = Output::default();
    let directory = TempDir::new();
    let store = Store::new(directory.join(".codex").join("auth.json"));
    let client = FakeOAuth {
        start_device: Some(Box::new({
            let device = device.clone();
            move |_| Ok(device.clone())
        })),
        poll_device: Some(Box::new({
            let (device, output, tokens) = (device.clone(), output.clone(), tokens.clone());
            move |_, got| {
                assert_eq!(*got, device);
                let printed = output.text();
                assert!(
                    printed.contains(&device.verification_uri)
                        && printed.contains(&device.user_code),
                    "instructions were not printed before poll: {printed:?}"
                );
                Ok(tokens.clone())
            }
        })),
        ..FakeOAuth::default()
    };
    let mut service = Service {
        oauth: Some(Box::new(client)),
        store: Some(store.clone()),
        now: clock(now),
        writer: output.writer(),
        ..Service::default()
    };

    let summary = service.device_login(&Cancel::new()).unwrap();
    assert_eq!(summary.source, CODEX_CLI_SOURCE);
    assert_eq!(summary.plan, "Team");
    let printed = output.text();
    assert_eq!(
        printed,
        "Open https://auth.openai.com/codex/device and enter code ABCD-EFGH\n"
    );
    assert!(!printed.contains(&device.device_auth_id));
    assert_no_token_leak(&printed, &tokens);
    assert!(store.read().unwrap().tokens.access_token == tokens.access_token);
}

#[test]
fn default_auth_path_uses_os_user_home() {
    with_env(
        "commandauth::tests::default_auth_path_uses_os_user_home",
        "CODEX_HOME",
        OsStr::new(""),
        || {
            let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"));
            let want = Path::new(&home.unwrap()).join(".codex").join("auth.json");
            assert_eq!(default_auth_path().unwrap(), want);
        },
    );
}

#[test]
fn default_auth_path_honors_codex_home() {
    let directory = std::env::temp_dir().join("clodex-codex-home");
    with_env(
        "commandauth::tests::default_auth_path_honors_codex_home",
        "CODEX_HOME",
        directory.as_os_str(),
        || assert_eq!(default_auth_path().unwrap(), directory.join("auth.json")),
    );
}

#[test]
fn browser_login_persists_codex_auth_and_returns_redacted_summary() {
    let now = parse_rfc3339("2026-07-21T13:14:15-04:00").unwrap();
    let expires = unix(now) + 3600;
    let tokens = test_tokens(expires);
    let directory = TempDir::new();
    let store = Store::new(directory.join(".codex").join("auth.json"));
    let called = Arc::new(Mutex::new(false));
    let mut service = Service {
        oauth: logging_in({
            let (tokens, called) = (tokens.clone(), Arc::clone(&called));
            move |_, opener| {
                *called.lock().unwrap() = true;
                assert!(opener.is_some(), "login received no opener");
                Ok(tokens.clone())
            }
        }),
        store: Some(store.clone()),
        now: clock(now),
        opener: Some(Arc::new(|_: &str| Ok(()))),
        ..Service::default()
    };

    let summary = service.browser_login(&Cancel::new()).unwrap();
    assert!(*called.lock().unwrap(), "login was not called");
    assert_eq!(summary.source, CODEX_CLI_SOURCE);
    assert_eq!(summary.plan, "Team");
    assert!(!summary.account.is_empty() && summary.account != "account-secret");
    assert_eq!(summary.expiry, Some(from_unix(expires, 0)));

    let file = store.read().unwrap();
    assert_eq!(file.auth_mode, "chatgpt");
    assert!(
        file.tokens.access_token == tokens.access_token
            && file.tokens.refresh_token == tokens.refresh_token
            && file.tokens.id_token == tokens.id_token,
        "saved auth does not match OAuth tokens"
    );
    assert_eq!(file.last_refresh, now);
}

#[test]
fn status_writes_redacted_json() {
    let now = parse_rfc3339("2026-07-21T21:22:23Z").unwrap();
    let tokens = test_tokens(unix(now) + 3600);
    let directory = TempDir::new();
    let output = Output::default();
    let mut service = Service {
        store: Some(seeded_store(&directory, &tokens, now)),
        writer: output.writer(),
        ..Service::default()
    };
    let summary = service.status(&Cancel::new(), &StatusFormat::JSON).unwrap();
    let printed = output.text();
    assert_eq!(
        printed,
        format!(
            "{{\"source\":\"codex-cli\",\"account\":\"{}\",\"plan\":\"Team\",\"expiry\":\"2026-07-21T22:22:23Z\"}}\n",
            summary.account
        )
    );
    assert_no_token_leak(&printed, &tokens);
}

#[test]
fn status_writes_concise_redacted_text() {
    let now = parse_rfc3339("2026-07-21T21:22:23Z").unwrap();
    let tokens = test_tokens(unix(now) + 3600);
    let directory = TempDir::new();
    let store = seeded_store(&directory, &tokens, now);
    let want = store.summary().unwrap();
    let output = Output::default();
    let mut service = Service {
        store: Some(store),
        writer: output.writer(),
        ..Service::default()
    };
    let summary = service.status(&Cancel::new(), &StatusFormat::TEXT).unwrap();
    assert_eq!(summary, want);
    let printed = output.text();
    assert_eq!(
        printed,
        format!(
            "source=codex-cli account={} plan=Team expiry=2026-07-21T22:22:23Z\n",
            want.account
        )
    );
    assert_no_token_leak(&printed, &tokens);
}

#[test]
fn login_errors_are_redacted_and_remain_inspectable() {
    let tokens = test_tokens(soon());
    let secret = format!(
        "upstream rejected Authorization: Bearer {} refresh_token={}",
        tokens.access_token, tokens.refresh_token
    );
    let directory = TempDir::new();
    let mut service = Service {
        oauth: logging_in({
            let secret = secret.clone();
            move |_, _| Err(OAuthError::Message(secret.clone()))
        }),
        store: Some(Store::new(directory.join("auth.json"))),
        ..Service::default()
    };
    let error = service.browser_login(&Cancel::new()).unwrap_err();
    let cause = error
        .source()
        .unwrap()
        .downcast_ref::<OAuthError>()
        .unwrap();
    assert_eq!(cause.to_string(), secret, "cause not preserved");
    let text = error.to_string();
    assert_no_token_leak(&text, &tokens);
    assert!(
        text.starts_with("browser login: ") && text.contains("<redacted>"),
        "{text:?}"
    );
}

#[test]
fn device_login_stops_when_instructions_cannot_be_written() {
    let tokens = test_tokens(soon());
    let write_error = format!("writer failed id_token={}", tokens.id_token);
    let polls = Arc::new(Mutex::new(0));
    let directory = TempDir::new();
    let mut service = Service {
        oauth: Some(Box::new(FakeOAuth {
            start_device: Some(Box::new(|_| {
                Ok(DeviceCode {
                    verification_uri: "https://auth.openai.com/codex/device".into(),
                    user_code: "ABCD-EFGH".into(),
                    device_auth_id: "device-secret".into(),
                    interval: Duration::from_secs(1),
                })
            })),
            poll_device: Some(Box::new({
                let (polls, tokens) = (Arc::clone(&polls), tokens.clone());
                move |_, _| {
                    *polls.lock().unwrap() += 1;
                    Ok(tokens.clone())
                }
            })),
            ..FakeOAuth::default()
        })),
        store: Some(Store::new(directory.join("auth.json"))),
        writer: Some(Box::new(FailingWriter(write_error.clone()))),
        ..Service::default()
    };
    let error = service.device_login(&Cancel::new()).unwrap_err();
    assert_eq!(*polls.lock().unwrap(), 0);
    let cause = error.source().unwrap().downcast_ref::<io::Error>().unwrap();
    assert_eq!(cause.to_string(), write_error, "writer cause not preserved");
    assert_no_token_leak(&error.to_string(), &tokens);
}

#[test]
fn browser_login_honors_cancellation_before_oauth() {
    let directory = TempDir::new();
    let mut service = Service {
        oauth: logging_in(|_, _| panic!("login called after cancellation")),
        store: Some(Store::new(directory.join("auth.json"))),
        ..Service::default()
    };
    let cancel = Cancel::new();
    cancel.cancel();
    assert!(service.browser_login(&cancel).unwrap_err().is_canceled());
}

#[test]
fn browser_login_returns_persistence_failure_without_tokens() {
    let tokens = test_tokens(soon());
    let directory = TempDir::new();
    let blocked_parent = directory.join("not-a-directory");
    fs::write(&blocked_parent, "block").unwrap();
    let mut service = Service {
        oauth: logging_in({
            let tokens = tokens.clone();
            move |_, _| Ok(tokens.clone())
        }),
        store: Some(Store::new(blocked_parent.join("auth.json"))),
        ..Service::default()
    };
    let text = service
        .browser_login(&Cancel::new())
        .unwrap_err()
        .to_string();
    assert!(text.starts_with("persist browser login: "), "{text}");
    assert_no_token_leak(&text, &tokens);
}

#[test]
fn logout_removes_auth_file_without_printing_tokens() {
    let now = parse_rfc3339("2026-07-21T21:22:23Z").unwrap();
    let tokens = test_tokens(unix(now) + 3600);
    let directory = TempDir::new();
    let store = seeded_store(&directory, &tokens, now);
    let output = Output::default();
    let mut service = Service {
        store: Some(store.clone()),
        writer: output.writer(),
        ..Service::default()
    };
    service.logout(&Cancel::new()).unwrap();
    assert!(!store.path.exists());
    assert!(store.read().unwrap_err().is_not_found());
    assert_no_token_leak(&output.text(), &tokens);
}

#[test]
fn logout_succeeds_when_auth_file_missing() {
    let directory = TempDir::new();
    let path = directory.join(".codex").join("auth.json");
    let mut service = Service {
        store: Some(Store::new(&path)),
        writer: Output::default().writer(),
        ..Service::default()
    };
    service.logout(&Cancel::new()).unwrap();
    assert!(!path.exists());
}

#[test]
fn logout_honors_cancellation() {
    let directory = TempDir::new();
    let path = directory.join("auth.json");
    fs::write(&path, "tokens-should-remain").unwrap();
    let mut service = Service {
        store: Some(Store::new(&path)),
        ..Service::default()
    };
    let cancel = Cancel::new();
    cancel.cancel();
    let error = service.logout(&cancel).unwrap_err();
    assert!(error.is_canceled(), "{error}");
    assert_eq!(error.to_string(), "logout: context canceled");
    assert_eq!(fs::read_to_string(&path).unwrap(), "tokens-should-remain");
}

#[test]
fn status_rejects_unknown_format_without_writing() {
    let now = SystemTime::now();
    let directory = TempDir::new();
    let output = Output::default();
    let mut service = Service {
        store: Some(seeded_store(&directory, &test_tokens(soon()), now)),
        writer: output.writer(),
        ..Service::default()
    };
    let error = service
        .status(&Cancel::new(), &StatusFormat("yaml".into()))
        .unwrap_err();
    assert_eq!(error.to_string(), "unsupported auth status format");
    assert_eq!(output.text(), "");
}

/// Go's nil checks, in Go's order.
#[test]
fn missing_dependencies_are_reported() {
    let mut service = Service::default();
    let cancel = Cancel::new();
    let text = |result: Result<Summary, CommandError>| result.unwrap_err().to_string();
    assert_eq!(text(service.browser_login(&cancel)), "OAuth client is nil");
    assert_eq!(
        text(service.status(&cancel, &StatusFormat::TEXT)),
        "auth store is nil"
    );
    assert_eq!(
        service.logout(&cancel).unwrap_err().to_string(),
        "logout: auth store is nil"
    );
    service.oauth = logging_in(|_, _| unreachable!());
    assert_eq!(text(service.device_login(&cancel)), "auth store is nil");
    let directory = TempDir::new();
    service.store = Some(Store::new(directory.join("auth.json")));
    assert_eq!(
        text(service.device_login(&cancel)),
        "auth output writer is nil"
    );
    assert_eq!(
        text(service.status(&cancel, &StatusFormat::TEXT)),
        "auth output writer is nil"
    );
}
