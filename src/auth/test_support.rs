//! Helpers for tests that touch auth files. Every file lives in a fresh temporary directory.

use std::env;
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use super::store::RawFields;
use super::{File, Tokens};
use crate::encoding::RAW_URL_ENCODING;
use crate::json::{self, Raw, Value, obj};
use crate::oauth::TokenSet;
use crate::util::{from_unix, unix_parts};

pub(crate) const HOUR: Duration = Duration::from_secs(3600);
pub(crate) const DAY: Duration = Duration::from_secs(24 * 3600);
/// Generous: only reached when something hangs.
pub(crate) const PATIENCE: Duration = Duration::from_secs(20);

/// Go `t.TempDir()`.
pub(crate) struct TempDir(PathBuf);

impl TempDir {
    pub fn new() -> TempDir {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let name = format!(
            "clodex-auth-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let path = env::temp_dir().join(name);
        let _ = fs::remove_dir_all(&path);
        fs::create_dir(&path).unwrap();
        TempDir(path)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }

    pub fn join(&self, name: impl AsRef<Path>) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Go `t.Setenv`: the environment is process-wide, so `body` runs in a child test process.
/// `test` is the full path of the calling test.
pub(crate) fn with_env(test: &str, name: &str, value: &OsStr, body: impl FnOnce()) {
    const CHILD: &str = "CLODEX_TEST_CHILD";
    if env::var(CHILD).is_ok_and(|child| child == test) {
        return body();
    }
    let output = Command::new(env::current_exe().unwrap())
        .args([test, "--exact", "--nocapture"])
        .env(CHILD, test)
        .env(name, value)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

pub(crate) fn wait_until(what: &str, condition: impl Fn() -> bool) {
    let start = Instant::now();
    while !condition() {
        assert!(start.elapsed() < PATIENCE, "timed out waiting until {what}");
        thread::sleep(Duration::from_millis(1));
    }
}

/// The current time in whole seconds.
pub(crate) fn now_seconds() -> SystemTime {
    from_unix(unix(SystemTime::now()), 0)
}

pub(crate) fn unix(t: SystemTime) -> i64 {
    unix_parts(t).0
}

pub(crate) fn raw(source: &str) -> Raw {
    Raw::new_unchecked(source)
}

pub(crate) fn raw_fields(name: &str, source: &str) -> RawFields {
    RawFields::from([(name.to_owned(), raw(source))])
}

pub(crate) fn synthetic_jwt(payload: Value) -> String {
    [
        r#"{"alg":"none","typ":"JWT"}"#,
        &json::to_string(&payload),
        "synthetic-signature",
    ]
    .map(|part| RAW_URL_ENCODING.encode(part))
    .join(".")
}

/// `{"https://api.openai.com/auth": {name: value, ...}}`.
pub(crate) fn auth_claims<const N: usize>(claims: [(&str, Value); N]) -> Value {
    obj([("https://api.openai.com/auth", obj(claims))])
}

pub(crate) fn exp(t: SystemTime) -> (&'static str, Value) {
    ("exp", unix(t).into())
}

pub(crate) fn valid_auth_file(access_expiry: SystemTime, last_refresh: SystemTime) -> File {
    let mut id_claims = auth_claims([
        ("chatgpt_plan_type", "pro".into()),
        ("chatgpt_account_id", "account-claim-secret-marker".into()),
    ]);
    id_claims
        .as_object_mut()
        .unwrap()
        .insert("email", "user-secret@example.test");
    File {
        auth_mode: "chatgpt".into(),
        openai_api_key: Some("api-key-secret-marker".into()),
        tokens: Tokens {
            id_token: synthetic_jwt(id_claims),
            access_token: synthetic_jwt(obj([
                exp(access_expiry),
                ("marker", "access-token-secret-marker".into()),
            ])),
            refresh_token: "refresh-token-secret-marker".into(),
            account_id: Some("account-secret-marker".into()),
            ..Tokens::default()
        },
        last_refresh,
        ..File::default()
    }
}

/// Go `json.Marshal(file)`.
pub(crate) fn encode(file: &File) -> String {
    json::to_string(&file.to_json().unwrap())
}

pub(crate) fn write_file_value(path: &Path, file: &File) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, encode(file)).unwrap();
}

pub(crate) fn complete_login_tokens() -> TokenSet {
    let mut id_claims = auth_claims([("chatgpt_account_id", "login-account-secret".into())]);
    id_claims
        .as_object_mut()
        .unwrap()
        .insert("email", "login-secret@example.test");
    TokenSet {
        id_token: synthetic_jwt(id_claims),
        access_token: synthetic_jwt(obj([
            exp(SystemTime::now() + HOUR),
            ("marker", "login-access-secret".into()),
        ])),
        refresh_token: "login-refresh-secret".into(),
        account_id: "login-account-secret".into(),
        expires_in: 0,
    }
}

#[cfg(unix)]
pub(crate) fn mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

/// `false` if this system does not permit symlinks.
pub(crate) fn symlink(target: &Path, link: &Path) -> bool {
    #[cfg(unix)]
    let result = std::os::unix::fs::symlink(target, link);
    #[cfg(windows)]
    let result = std::os::windows::fs::symlink_file(target, link);
    result.is_ok()
}
