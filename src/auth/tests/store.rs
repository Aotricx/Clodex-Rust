use std::ffi::OsStr;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, PoisonError, mpsc};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use crate::auth::fsutil;
use crate::auth::lock::lock_auth;
use crate::auth::store::{PROCESS_UPDATE, RawFields};
use crate::auth::test_support::*;
use crate::auth::{
    AuthError, File, Store, codex_auth_path, codex_auth_path_from_env, resolve_codex_auth_path,
};
use crate::crypto::sha256;
use crate::encoding::hex_encode;
use crate::json::{self, Map, Value, obj};
use crate::oauth::BoxError;
use crate::util::{Cancel, format_rfc3339, parse_rfc3339};

fn valid_auth_map(access_expiry: SystemTime, last_refresh: SystemTime) -> Value {
    let file = valid_auth_file(access_expiry, last_refresh);
    obj([
        ("auth_mode", file.auth_mode.into()),
        ("OPENAI_API_KEY", file.openai_api_key.into()),
        (
            "tokens",
            obj([
                ("id_token", file.tokens.id_token.into()),
                ("access_token", file.tokens.access_token.into()),
                ("refresh_token", file.tokens.refresh_token.into()),
                ("account_id", file.tokens.account_id.into()),
            ]),
        ),
        ("last_refresh", format_rfc3339(file.last_refresh).into()),
    ])
}

fn object(value: &mut Value) -> &mut Map {
    value.as_object_mut().unwrap()
}

fn tokens(value: &mut Value) -> &mut Map {
    object(object(value).get_mut("tokens").unwrap())
}

fn sort_deep(value: &mut Value) {
    match value {
        Value::Object(map) => {
            map.iter_mut().for_each(|(_, value)| sort_deep(value));
            map.sort_keys();
        }
        Value::Array(items) => items.iter_mut().for_each(sort_deep),
        _ => {}
    }
}

fn revision(fields: &RawFields) -> i64 {
    fields
        .get("revision")
        .map_or(0, |raw| raw.as_str().parse().unwrap())
}

#[test]
fn codex_auth_path_uses_explicit_home() {
    let home = Path::new("chosen-home");
    let want = home.join(".codex").join("auth.json");
    assert_eq!(codex_auth_path(home).unwrap(), want);
    assert_eq!(
        codex_auth_path("").unwrap_err().to_string(),
        "resolve Codex auth path: home is empty"
    );
    // Joined paths are cleaned, as by Go.
    assert_eq!(codex_auth_path("x/..//./chosen-home/").unwrap(), want);
    assert_eq!(
        codex_auth_path_from_env(home, |_| Some("a/../../b".into())).unwrap(),
        Path::new("..").join("b").join("auth.json")
    );
}

#[test]
fn resolve_codex_auth_path_uses_codex_home_directory() {
    let codex_home = std::env::temp_dir().join("codex-home");
    with_env(
        "auth::tests::store::resolve_codex_auth_path_uses_codex_home_directory",
        "CODEX_HOME",
        codex_home.as_os_str(),
        || {
            assert_eq!(
                resolve_codex_auth_path("ignored-home").unwrap(),
                codex_home.join("auth.json")
            );
        },
    );
}

#[test]
fn resolve_codex_auth_path_falls_back_to_home_when_codex_home_empty() {
    with_env(
        "auth::tests::store::resolve_codex_auth_path_falls_back_to_home_when_codex_home_empty",
        "CODEX_HOME",
        OsStr::new(""),
        || {
            let home = std::env::temp_dir().join("chosen-home");
            assert_eq!(
                resolve_codex_auth_path(&home).unwrap(),
                home.join(".codex").join("auth.json")
            );
            assert!(resolve_codex_auth_path("").is_err());
        },
    );
}

#[test]
fn read_and_marshal_preserve_exact_shape_and_unknown_fields() {
    let directory = TempDir::new();
    let path = directory.join("auth.json");
    let expiry = parse_rfc3339("2032-03-04T05:06:07Z").unwrap();
    let id_token = synthetic_jwt(obj([
        ("email", "roundtrip@example.test".into()),
        (
            "https://api.openai.com/auth",
            obj([("chatgpt_plan_type", "pro".into())]),
        ),
    ]));
    let access_token = synthetic_jwt(obj([exp(expiry)]));
    let mut input = obj([
        ("auth_mode", "chatgpt".into()),
        ("OPENAI_API_KEY", "preserve-but-do-not-use".into()),
        (
            "tokens",
            obj([
                ("id_token", (&id_token).into()),
                ("access_token", (&access_token).into()),
                ("refresh_token", "opaque-refresh-secret".into()),
                ("account_id", "account-secret".into()),
                (
                    "token_future",
                    obj([("count", 3.into()), ("enabled", true.into())]),
                ),
            ]),
        ),
        ("last_refresh", "2032-03-01T01:02:03Z".into()),
        (
            "top_future",
            vec!["one".into(), obj([("two", 2.into())])].into(),
        ),
    ]);
    fs::write(&path, json::to_string(&input)).unwrap();

    let got = Store::new(&path).read().unwrap();
    assert_eq!(got.auth_mode, "chatgpt");
    assert_eq!(
        got.openai_api_key.as_deref(),
        Some("preserve-but-do-not-use")
    );
    assert_eq!(got.tokens.id_token, id_token);
    assert_eq!(got.tokens.access_token, access_token);
    assert_eq!(got.tokens.refresh_token, "opaque-refresh-secret");
    assert_eq!(got.tokens.account_id.as_deref(), Some("account-secret"));
    assert_eq!(
        Some(got.last_refresh),
        parse_rfc3339("2032-03-01T01:02:03Z")
    );
    sort_deep(&mut input);
    assert_eq!(encode(&got), json::to_string(&input));
}

#[test]
fn read_accepts_source_valid_null_account_and_api_key() {
    let mut file = valid_auth_file(SystemTime::now() + HOUR, SystemTime::now());
    file.tokens.account_id = None;
    file.openai_api_key = None;
    let directory = TempDir::new();
    let path = directory.join("auth.json");
    write_file_value(&path, &file);

    let got = Store::new(&path).read().unwrap();
    assert_eq!(got.tokens.account_id, None);
    assert_eq!(got.openai_api_key, None);
    let encoded = encode(&got);
    for fragment in [r#""OPENAI_API_KEY":null"#, r#""account_id":null"#] {
        assert!(encoded.contains(fragment), "missing {fragment}");
    }
}

#[test]
fn read_rejects_invalid_auth_without_leaking_secrets() {
    let now = now_seconds();
    let base = valid_auth_map(now + HOUR, now);
    type Mutate = fn(&mut Value);
    const DECODE: &str = "decode auth file failed";
    let tests: [(&str, Mutate, &str); 19] = [
        (
            "missing mode",
            |v| drop(object(v).remove("auth_mode")),
            "read auth file: auth_mode must be chatgpt",
        ),
        (
            "api key mode",
            |v| drop(object(v).insert("auth_mode", "apikey")),
            "read auth file: auth_mode must be chatgpt",
        ),
        (
            "other mode",
            |v| drop(object(v).insert("auth_mode", "headers")),
            "read auth file: auth_mode must be chatgpt",
        ),
        (
            "missing tokens",
            |v| drop(object(v).remove("tokens")),
            "read auth file: tokens.id_token is required",
        ),
        (
            "null tokens",
            |v| drop(object(v).insert("tokens", Value::Null)),
            "read auth file: tokens.id_token is required",
        ),
        (
            "missing id token",
            |v| drop(tokens(v).remove("id_token")),
            "read auth file: tokens.id_token is required",
        ),
        (
            "empty id token",
            |v| drop(tokens(v).insert("id_token", " ")),
            "read auth file: tokens.id_token is required",
        ),
        (
            "malformed id token",
            |v| drop(tokens(v).insert("id_token", "not-a-jwt")),
            "read auth file: tokens.id_token is invalid: invalid JWT format",
        ),
        (
            "missing access token",
            |v| drop(tokens(v).remove("access_token")),
            "read auth file: tokens.access_token is required",
        ),
        (
            "malformed access token",
            |v| drop(tokens(v).insert("access_token", "bad.access.token")),
            "read auth file: tokens.access_token is invalid: invalid JWT payload JSON object",
        ),
        (
            "missing refresh token",
            |v| drop(tokens(v).remove("refresh_token")),
            "read auth file: tokens.refresh_token is required",
        ),
        (
            "empty refresh token",
            |v| drop(tokens(v).insert("refresh_token", "")),
            "read auth file: tokens.refresh_token is required",
        ),
        (
            "empty optional account",
            |v| drop(tokens(v).insert("account_id", "")),
            "read auth file: tokens.account_id must be nonempty when present",
        ),
        (
            "missing timestamp",
            |v| drop(object(v).remove("last_refresh")),
            "read auth file: last_refresh is required",
        ),
        (
            "null timestamp",
            |v| drop(object(v).insert("last_refresh", Value::Null)),
            "read auth file: last_refresh is required",
        ),
        (
            "malformed timestamp",
            |v| drop(object(v).insert("last_refresh", "yesterday")),
            DECODE,
        ),
        (
            "non RFC3339 timestamp",
            |v| drop(object(v).insert("last_refresh", "2030-01-02 03:04:05")),
            DECODE,
        ),
        (
            "comma in timestamp",
            |v| drop(object(v).insert("last_refresh", "2030-01-02T03:04:05,5Z")),
            DECODE,
        ),
        (
            "wrong API key type",
            |v| drop(object(v).insert("OPENAI_API_KEY", 7)),
            DECODE,
        ),
    ];
    for (name, mutate, want) in tests {
        let mut value = base.clone();
        mutate(&mut value);
        let directory = TempDir::new();
        let path = directory.join("auth.json");
        fs::write(&path, json::to_string(&value)).unwrap();
        let error = Store::new(&path).read().unwrap_err();
        assert_eq!(error.to_string(), want, "{name}");
        assert!(!error.is_not_found(), "{name}");
    }
}

#[test]
fn read_rejects_malformed_json_without_echoing_input() {
    let directory = TempDir::new();
    let path = directory.join("auth.json");
    let secret = "refresh-token-secret-never-echo";
    fs::write(
        &path,
        format!(r#"{{"auth_mode":"chatgpt","tokens":{{"refresh_token":"{secret}""#),
    )
    .unwrap();
    let error = Store::new(&path).read().unwrap_err();
    assert!(!error.to_string().contains(secret));
}

#[test]
fn read_missing_file_preserves_not_found() {
    let directory = TempDir::new();
    let path = directory.join("missing.json");
    let error = Store::new(&path).read().unwrap_err();
    assert!(error.is_not_found(), "{error}");
    #[cfg(unix)]
    assert_eq!(
        error.to_string(),
        format!(
            "read auth file: open {}: no such file or directory",
            path.display()
        )
    );
}

#[test]
fn update_atomically_preserves_unknown_fields() {
    let now = now_seconds();
    let minute = Duration::from_secs(60);
    let directory = TempDir::new();
    let path = directory.join("auth.json");
    let mut value = valid_auth_map(now + HOUR, now);
    object(&mut value).insert("future_top", obj([("keep", true.into())]));
    tokens(&mut value).insert("future_token", vec![1.into(), 2.into(), Value::from(3)]);
    fs::write(&path, json::to_string(&value)).unwrap();
    let store = Store::new(&path);
    let access = synthetic_jwt(obj([exp(now + 2 * HOUR), ("generation", 2.into())]));

    let updated = store
        .update_atomically(|current| {
            current.tokens.access_token.clone_from(&access);
            current.last_refresh = now + minute;
            Ok(())
        })
        .unwrap();
    assert_eq!(updated.tokens.access_token, access);
    let disk = store.read().unwrap();
    assert!(disk.tokens.access_token == access);
    assert_eq!(disk.last_refresh, now + minute);
    let encoded = encode(&disk);
    for fragment in [r#""future_top":{"keep":true}"#, r#""future_token":[1,2,3]"#] {
        assert!(encoded.contains(fragment), "missing {fragment}");
    }
}

#[cfg(unix)]
#[test]
fn update_creates_secure_directory_and_file() {
    let root = TempDir::new();
    let directory = root.join("new").join(".codex");
    let path = directory.join("auth.json");
    let want = valid_auth_file(SystemTime::now() + HOUR, SystemTime::now());
    Store::new(&path)
        .update_atomically(|current| {
            *current = want.clone();
            Ok(())
        })
        .unwrap();
    assert_eq!(mode(&directory), 0o700);
    assert_eq!(mode(&path), 0o600);
}

#[test]
fn update_failure_never_overwrites_and_cleans_temp() {
    let now = now_seconds();
    type Mutate = fn(&mut File, SystemTime) -> Result<(), BoxError>;
    let tests: [(&str, bool, Mutate, &str); 4] = [
        (
            "mutator failure",
            false,
            |current, _| {
                current.tokens.refresh_token = "replacement-secret".into();
                Err("declined".into())
            },
            "update auth: mutator failed",
        ),
        (
            "validation failure",
            false,
            |current, _| {
                current.tokens.access_token = "invalid".into();
                Ok(())
            },
            "update auth: tokens.access_token is invalid: invalid JWT format",
        ),
        (
            "serialization failure",
            false,
            |current, _| {
                current.raw.insert("invalid_raw".into(), raw("{"));
                Ok(())
            },
            "update auth: serialize failed",
        ),
        (
            "pre rename write failure",
            true,
            |current, now| {
                current.last_refresh = now + Duration::from_secs(60);
                Ok(())
            },
            "prepare auth rename failed",
        ),
    ];
    for (name, fail_rename, mutate, want) in tests {
        let directory = TempDir::new();
        let path = directory.join("auth.json");
        write_file_value(&path, &valid_auth_file(now + HOUR, now));
        let original = fs::read(&path).unwrap();
        let mut store = Store::new(&path);
        if fail_rename {
            store.before_rename = Some(Arc::new(|temp, target| {
                assert_eq!(temp.parent(), target.parent());
                fs::metadata(temp)?;
                let name = temp.file_name().unwrap().to_str().unwrap();
                assert!(name.starts_with(".auth.json.tmp-"), "{name}");
                #[cfg(unix)]
                assert_eq!(mode(temp), 0o600);
                Err("synthetic crash before rename".into())
            }));
        }
        let error = store
            .update_atomically(|current| mutate(current, now))
            .unwrap_err();
        assert_eq!(error.to_string(), want, "{name}");
        assert!(
            fs::read(&path).unwrap() == original,
            "{name}: file changed on failure"
        );
        let temps = fs::read_dir(directory.path())
            .unwrap()
            .filter(|entry| {
                let name = entry.as_ref().unwrap().file_name();
                name.to_string_lossy().contains(".tmp-")
            })
            .count();
        assert_eq!(temps, 0, "{name}: temporary files remain");
    }
}

#[test]
fn update_validates_and_serializes_before_creating_directory() {
    let mut invalid = valid_auth_file(SystemTime::now() + HOUR, SystemTime::now());
    let mut malformed = invalid.clone();
    invalid.auth_mode = "apikey".into();
    malformed.raw = raw_fields("bad", "{");
    for file in [invalid, malformed] {
        let root = TempDir::new();
        let directory = root.join("must-not-exist").join(".codex");
        Store::new(directory.join("auth.json"))
            .update_atomically(|current| {
                *current = file.clone();
                Ok(())
            })
            .unwrap_err();
        assert!(!directory.exists());
    }
}

#[test]
fn update_retries_when_disk_changes_before_rename() {
    let now = now_seconds();
    let directory = TempDir::new();
    let path = directory.join("auth.json");
    let mut original = valid_auth_file(now + HOUR, now);
    original.raw = raw_fields("revision", "0");
    write_file_value(&path, &original);
    let calls = Arc::new(AtomicUsize::new(0));
    let mut store = Store::new(&path);
    store.before_rename = Some(Arc::new({
        let calls = Arc::clone(&calls);
        move |_, target| {
            if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                let mut external = original.clone();
                external.raw = raw_fields("revision", "100");
                fs::write(target, encode(&external))?;
            }
            Ok(())
        }
    }));
    let updated = store
        .update_atomically(|current| {
            let next = revision(&current.raw) + 1;
            current
                .raw
                .insert("revision".into(), raw(&next.to_string()));
            Ok(())
        })
        .unwrap();
    assert!(calls.load(Ordering::SeqCst) >= 2, "no retry");
    assert_eq!(revision(&updated.raw), 101);
}

#[test]
fn atomic_writes_update_symlink_target_and_leave_link() {
    let now = now_seconds();
    let (target_directory, link_directory) = (TempDir::new(), TempDir::new());
    let target = target_directory.join("real-auth.json");
    let link = link_directory.join("auth.json");
    write_file_value(&target, &valid_auth_file(now + HOUR, now));
    if !symlink(&target, &link) {
        return;
    }
    let store = Store::new(&link);

    let access = synthetic_jwt(obj([exp(now + 2 * HOUR), ("generation", "symlink".into())]));
    let updated = store
        .update_atomically(|current| {
            current.tokens.access_token.clone_from(&access);
            current.last_refresh = now + Duration::from_secs(60);
            Ok(())
        })
        .unwrap();
    assert_eq!(updated.tokens.access_token, access);
    assert_eq!(fs::read_link(&link).unwrap(), target);
    assert!(fs::read_to_string(&target).unwrap().contains(&access));
    assert_eq!(store.read().unwrap().tokens.access_token, access);

    let tokens = complete_login_tokens();
    let saved = store
        .save_login(&tokens, now + Duration::from_secs(120))
        .unwrap();
    assert_eq!(saved.tokens.access_token, tokens.access_token);
    assert_eq!(fs::read_link(&link).unwrap(), target);
    assert!(
        fs::read_to_string(&target)
            .unwrap()
            .contains(&tokens.access_token)
    );
    // The lock belongs to the target, whichever way it is reached.
    assert!(target_directory.join("real-auth.json.lock").exists());
    assert!(!link_directory.join("auth.json.lock").exists());
}

#[test]
fn eval_symlinks_follows_chains() {
    let directory = TempDir::new();
    let real = directory.join("real");
    fs::create_dir(&real).unwrap();
    fs::write(real.join("file"), "x").unwrap();
    let relative = directory.join("relative");
    if !symlink(&Path::new("real").join("..").join("real"), &relative) {
        return;
    }
    let eval = |path: &Path| {
        fsutil::eval_symlinks(path).map_err(|error| error.context("resolve").to_string())
    };
    let base = fs::canonicalize(directory.path()).unwrap();
    assert_eq!(
        fs::canonicalize(eval(&relative.join("file")).unwrap()).unwrap(),
        base.join("real").join("file")
    );
    let missing = relative.join("missing");
    assert!(eval(&missing).unwrap_err().starts_with("resolve: lstat "));
    assert_eq!(
        eval(&relative.join("file").join("below")).unwrap_err(),
        "resolve: not a directory"
    );
    let cycle = directory.join("cycle");
    assert!(symlink(&cycle, &cycle));
    assert_eq!(
        eval(&cycle).unwrap_err(),
        "resolve: EvalSymlinks: too many links"
    );
}

#[test]
fn store_id_is_the_hash_of_the_absolute_path() {
    let directory = TempDir::new();
    let path = directory.join("auth.json");
    let want = hex_encode(sha256(path.to_str().unwrap()));
    assert_eq!(Store::new(&path).store_id().unwrap(), want);
    let indirect = directory.join("x").join("..").join("auth.json");
    assert_eq!(Store::new(indirect).store_id().unwrap(), want);
}

#[test]
fn read_waits_for_atomic_rename_critical_section() {
    let now = now_seconds();
    let directory = TempDir::new();
    let path = directory.join("auth.json");
    write_file_value(&path, &valid_auth_file(now + HOUR, now));
    let store = Store::new(&path);

    let updating = PROCESS_UPDATE
        .write()
        .unwrap_or_else(PoisonError::into_inner);
    let (done, received) = mpsc::channel();
    thread::spawn(move || done.send(store.read().map(drop)));
    assert!(
        received.recv_timeout(Duration::from_millis(100)).is_err(),
        "read completed inside the critical section"
    );
    drop(updating);
    received.recv_timeout(PATIENCE).unwrap().unwrap();
}

#[test]
fn update_atomically_takes_auth_lock_around_rename_not_mutator() {
    let now = now_seconds();
    let directory = TempDir::new();
    let path = directory.join("auth.json");
    write_file_value(&path, &valid_auth_file(now + HOUR, now));
    let mut store = Store::new(&path);
    let mut held = lock_auth(&Cancel::new(), &path).unwrap();

    let entered_rename = Arc::new(AtomicBool::new(false));
    store.before_rename = Some(Arc::new({
        let entered = Arc::clone(&entered_rename);
        move |_, _| {
            entered.store(true, Ordering::SeqCst);
            Ok(())
        }
    }));
    let (mutator_started, started) = mpsc::channel();
    let (done, received) = mpsc::channel();
    thread::spawn(move || {
        let result = store.update_atomically(|current| {
            let _ = mutator_started.send(());
            current.last_refresh = now + Duration::from_secs(60);
            Ok(())
        });
        done.send(result.map(drop))
    });
    started
        .recv_timeout(PATIENCE)
        .expect("mutator did not run while the auth lock was held");
    assert!(
        received.recv_timeout(Duration::from_millis(200)).is_err(),
        "update completed while the auth lock was held"
    );
    assert!(!entered_rename.load(Ordering::SeqCst));

    held.unlock().unwrap();
    received.recv_timeout(PATIENCE).unwrap().unwrap();
    assert!(entered_rename.load(Ordering::SeqCst));
}

#[test]
fn update_atomically_nested_auth_lock_does_not_deadlock() {
    let now = now_seconds();
    let directory = TempDir::new();
    let path = directory.join("auth.json");
    write_file_value(&path, &valid_auth_file(now + HOUR, now));
    let (done, received) = mpsc::channel();
    thread::spawn(move || {
        let held = lock_auth(&Cancel::new(), &path).unwrap();
        let result = Store::new(&path).update_atomically(|current| {
            current.last_refresh = now + Duration::from_secs(60);
            Ok(())
        });
        drop(held);
        done.send(result.map(drop))
    });
    received.recv_timeout(PATIENCE).unwrap().unwrap();
}

#[test]
fn concurrent_read_summary_and_update() {
    const WRITERS: i64 = 8;
    const WRITES_PER_WRITER: i64 = 12;
    let now = now_seconds();
    let directory = TempDir::new();
    let path = directory.join("auth.json");
    let mut initial = valid_auth_file(now + DAY, now);
    initial.raw = raw_fields("revision", "0");
    write_file_value(&path, &initial);
    let store = Store::new(&path);
    let stop = AtomicBool::new(false);

    thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                while !stop.load(Ordering::SeqCst) {
                    store.read().unwrap();
                    let summary = store.summary().unwrap();
                    assert!(summary.source == "codex-cli" && !summary.account.is_empty());
                }
            });
        }
        let writers: Vec<_> = (0..WRITERS)
            .map(|_| {
                scope.spawn(|| {
                    let store = Store::new(&path);
                    for _ in 0..WRITES_PER_WRITER {
                        store.update_atomically(|current| {
                            let next = revision(&current.raw) + 1;
                            current
                                .raw
                                .insert("revision".into(), raw(&next.to_string()));
                            Ok(())
                        })?;
                    }
                    Ok::<(), AuthError>(())
                })
            })
            .collect();
        let results: Vec<_> = writers.into_iter().map(|writer| writer.join()).collect();
        stop.store(true, Ordering::SeqCst);
        for result in results {
            result.unwrap().unwrap();
        }
    });
    assert_eq!(
        revision(&store.read().unwrap().raw),
        WRITERS * WRITES_PER_WRITER
    );
}

#[test]
fn remove_waits_for_auth_writer() {
    let directory = TempDir::new();
    let store = Store::new(directory.join("auth.json"));
    fs::write(&store.path, "fixture").unwrap();
    let mut held = lock_auth(&Cancel::new(), &store.path).unwrap();

    let cancel = Cancel::new();
    let (done, received) = mpsc::channel();
    thread::spawn({
        let (store, cancel) = (store.clone(), cancel.clone());
        move || done.send(store.remove(&cancel))
    });
    assert!(received.recv_timeout(Duration::from_millis(100)).is_err());
    cancel.cancel();
    let error = received.recv_timeout(PATIENCE).unwrap().unwrap_err();
    assert!(error.is_canceled(), "remove under lock: {error}");
    assert!(store.path.exists());

    held.unlock().unwrap();
    store.remove(&Cancel::new()).unwrap();
    assert!(!store.path.exists());
    // Again, with nothing left to remove.
    store.remove(&Cancel::new()).unwrap();
}

#[test]
fn remove_only_unlinks_auth_symlink() {
    let directory = TempDir::new();
    let store = Store::new(directory.join("auth.json"));
    let target = directory.join("shared.json");
    for existing in [false, true] {
        if existing {
            fs::write(&target, "shared").unwrap();
        }
        if !symlink(&target, &store.path) {
            return;
        }
        store.remove(&Cancel::new()).unwrap();
        assert!(fs::symlink_metadata(&store.path).is_err());
        if existing {
            assert_eq!(fs::read_to_string(&target).unwrap(), "shared");
        }
    }
}

/// Runs itself again as the process that has to wait.
#[test]
fn auth_lock_excludes_other_processes() {
    const TEST: &str = "auth::tests::store::auth_lock_excludes_other_processes";
    const PATH: &str = "CLODEX_TEST_LOCK_PATH";
    let directory = TempDir::new();
    let path = std::env::var_os(PATH).map_or_else(|| directory.join("auth.json"), Into::into);
    let held = std::env::var_os(PATH)
        .is_none()
        .then(|| lock_auth(&Cancel::new(), &path).unwrap());
    let start = Instant::now();
    with_env(TEST, PATH, path.as_os_str(), || {
        let cancel = Cancel::new();
        let (done, received) = mpsc::channel();
        thread::spawn({
            let (cancel, path) = (cancel.clone(), path.clone());
            move || done.send(lock_auth(&cancel, &path).map(drop))
        });
        assert!(
            received.recv_timeout(Duration::from_millis(200)).is_err(),
            "another process's lock was ignored"
        );
        cancel.cancel();
        assert!(
            received
                .recv_timeout(PATIENCE)
                .unwrap()
                .unwrap_err()
                .is_canceled()
        );
    });
    assert!(start.elapsed() >= Duration::from_millis(200));
    drop(held);
}
