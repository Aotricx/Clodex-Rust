use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime};

use crate::auth::Store;
use crate::auth::test_support::*;
use crate::json::{self, Value, obj};
use crate::oauth::TokenSet;
use crate::util::{from_unix, parse_rfc3339, zero_time};

#[test]
fn save_login_creates_exact_secure_codex_schema() {
    let root = TempDir::new();
    let directory = root.join("new-home").join(".codex");
    let path = directory.join("auth.json");
    let now = parse_rfc3339("2032-04-05T06:07:08.123-05:00").unwrap();
    let tokens = TokenSet {
        expires_in: 3600,
        ..complete_login_tokens()
    };

    let got = Store::new(&path).save_login(&tokens, now).unwrap();
    assert_eq!(
        (got.auth_mode.as_str(), &got.openai_api_key),
        ("chatgpt", &None)
    );
    assert_eq!(got.last_refresh, now);
    assert_eq!(got.tokens.id_token, tokens.id_token);
    assert_eq!(got.tokens.access_token, tokens.access_token);
    assert_eq!(got.tokens.refresh_token, tokens.refresh_token);
    assert_eq!(got.tokens.account_id.as_ref(), Some(&tokens.account_id));

    // Byte for byte what Go writes, `expires_in` excluded.
    let want = format!(
        r#"{{
  "OPENAI_API_KEY": null,
  "auth_mode": "chatgpt",
  "last_refresh": "2032-04-05T11:07:08.123Z",
  "tokens": {{
    "access_token": "{}",
    "account_id": "{}",
    "id_token": "{}",
    "refresh_token": "{}"
  }}
}}"#,
        tokens.access_token, tokens.account_id, tokens.id_token, tokens.refresh_token
    );
    assert_eq!(fs::read_to_string(&path).unwrap(), want);

    #[cfg(unix)]
    {
        assert_eq!(mode(&directory), 0o700);
        assert_eq!(mode(&path), 0o600);
    }
}

#[test]
fn save_login_derives_optional_account_id() {
    let now = now_seconds();
    let id_account = || auth_claims([("chatgpt_account_id", "id-account".into())]);
    let no_account = || obj([("sub", "id".into())]);
    let tests = [
        (
            "response account wins",
            "response-account",
            id_account(),
            "access-account",
            Some("response-account"),
        ),
        (
            "ID claim fallback",
            "",
            id_account(),
            "access-account",
            Some("id-account"),
        ),
        (
            "access claim fallback",
            "",
            no_account(),
            "access-account",
            Some("access-account"),
        ),
        (
            "source-valid absent account stays null",
            "",
            no_account(),
            "",
            None,
        ),
    ];
    for (name, response_id, id_payload, access_claim, want) in tests {
        let mut access_payload = obj([exp(now + HOUR)]);
        if !access_claim.is_empty() {
            access_payload
                .as_object_mut()
                .unwrap()
                .insert("chatgpt_account_id", access_claim);
        }
        let tokens = TokenSet {
            account_id: response_id.into(),
            id_token: synthetic_jwt(id_payload),
            access_token: synthetic_jwt(access_payload),
            ..complete_login_tokens()
        };
        let directory = TempDir::new();
        let path = directory.join("auth.json");
        let got = Store::new(&path).save_login(&tokens, now).unwrap();
        assert_eq!(got.tokens.account_id.as_deref(), want, "{name}");
        if want.is_none() {
            let data = fs::read_to_string(&path).unwrap();
            assert!(data.contains(r#""account_id": null"#), "{name}: {data}");
        }
    }
}

#[test]
fn save_login_preserves_unknown_fields_and_replaces_credentials() {
    let now = now_seconds();
    let directory = TempDir::new();
    let path = directory.join("auth.json");
    let mut existing = valid_auth_file(now + HOUR, now - HOUR);
    existing.raw = raw_fields("future_top", r#"{"keep":true}"#);
    existing.tokens.raw = raw_fields("future_token", r#"["keep"]"#);
    write_file_value(&path, &existing);
    let tokens = complete_login_tokens();

    let got = Store::new(&path).save_login(&tokens, now).unwrap();
    assert_eq!(got.openai_api_key, None);
    assert!(
        got.tokens.id_token == tokens.id_token
            && got.tokens.access_token == tokens.access_token
            && got.tokens.refresh_token == tokens.refresh_token
    );
    let encoded = encode(&got);
    for fragment in [
        r#""future_top":{"keep":true}"#,
        r#""future_token":["keep"]"#,
    ] {
        assert!(encoded.contains(fragment), "unknown field lost: {fragment}");
    }
}

#[test]
fn save_login_replaces_api_key_login() {
    for mode in ["apikey", ""] {
        let directory = TempDir::new();
        let path = directory.join("auth.json");
        let mut existing = obj([
            ("OPENAI_API_KEY", "synthetic-old-key".into()),
            ("future", "preserved".into()),
            ("tokens", Value::Null),
        ]);
        if !mode.is_empty() {
            existing.as_object_mut().unwrap().insert("auth_mode", mode);
        }
        fs::write(&path, json::to_string(&existing)).unwrap();
        let store = Store::new(&path);
        assert!(
            store.read().is_err(),
            "API-key auth was accepted for inference"
        );
        let tokens = complete_login_tokens();
        store.save_login(&tokens, SystemTime::now()).unwrap();
        let file = store.read().unwrap();
        assert_eq!(file.openai_api_key, None);
        assert_eq!(file.tokens.access_token, tokens.access_token);
        assert_eq!(file.raw["future"].as_str(), r#""preserved""#);
    }
}

#[test]
fn save_login_retries_on_concurrent_existing_change() {
    let now = now_seconds();
    let directory = TempDir::new();
    let path = directory.join("auth.json");
    let existing = valid_auth_file(now + HOUR, now - HOUR);
    write_file_value(&path, &existing);
    let calls = Arc::new(AtomicUsize::new(0));
    let mut store = Store::new(&path);
    store.before_rename = Some(Arc::new({
        let calls = Arc::clone(&calls);
        move |_, target| {
            if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                let mut external = existing.clone();
                external.raw = raw_fields("external_future", r#"{"won":true}"#);
                fs::write(target, encode(&external))?;
            }
            Ok(())
        }
    }));
    let tokens = complete_login_tokens();

    let got = store.save_login(&tokens, now).unwrap();
    assert!(calls.load(Ordering::SeqCst) >= 2, "no retry");
    assert_eq!(got.tokens.access_token, tokens.access_token);
    assert_eq!(got.openai_api_key, None);
    assert!(encode(&got).contains(r#""external_future":{"won":true}"#));
}

#[test]
fn save_login_rejects_invalid_input_without_changing_disk_or_leaking_secrets() {
    let now = now_seconds();
    let valid = complete_login_tokens();
    let with = |change: &dyn Fn(&mut TokenSet)| {
        let mut tokens = valid.clone();
        change(&mut tokens);
        tokens
    };
    let tests = [
        (
            with(&|t| t.id_token = String::new()),
            now,
            "id_token is required",
        ),
        (
            with(&|t| t.id_token = " ".into()),
            now,
            "id_token is required",
        ),
        (
            with(&|t| t.id_token = "malformed-id-token-secret".into()),
            now,
            "id_token is invalid",
        ),
        (
            with(&|t| t.access_token = String::new()),
            now,
            "access_token is required",
        ),
        (
            with(&|t| t.access_token = "malformed-access-token-secret".into()),
            now,
            "access_token is invalid",
        ),
        (
            with(&|t| t.refresh_token = String::new()),
            now,
            "refresh_token is required",
        ),
        (
            with(&|t| t.refresh_token = " ".into()),
            now,
            "refresh_token is required",
        ),
        (
            with(&|t| t.account_id = " ".into()),
            now,
            "account_id is invalid",
        ),
        (valid.clone(), zero_time(), "timestamp is required"),
        (
            valid.clone(),
            from_unix(253_402_300_800, 0), // 10000-01-01
            "timestamp is outside RFC3339 range",
        ),
    ];
    for (tokens, at, want) in tests {
        let directory = TempDir::new();
        let path = directory.join("auth.json");
        write_file_value(&path, &valid_auth_file(now + HOUR, now - HOUR));
        let before = fs::read(&path).unwrap();
        let error = Store::new(&path).save_login(&tokens, at).unwrap_err();
        assert_eq!(error.to_string(), format!("save login: {want}"));
        assert!(fs::read(&path).unwrap() == before, "{want}: file changed");
    }
}

/// Stands in for Go's nil store.
#[test]
fn save_login_without_store_path_fails_safely() {
    let error = Store::default()
        .save_login(
            &complete_login_tokens(),
            SystemTime::now() + Duration::from_secs(1),
        )
        .unwrap_err();
    assert_eq!(error.to_string(), "auth store path is empty");
}
