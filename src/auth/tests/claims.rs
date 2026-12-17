use std::time::{Duration, SystemTime};

use crate::auth::test_support::*;
use crate::auth::{Claims, normalize_plan, parse_jwt_claims};
use crate::crypto::sha256;
use crate::encoding::{RAW_URL_ENCODING, hex_encode};
use crate::json::{self, Value, obj};
use crate::util::{from_unix, parse_rfc3339};

/// A token with exactly this payload text.
fn jwt_of(payload: &str) -> String {
    format!("e30.{}.sig", RAW_URL_ENCODING.encode(payload))
}

#[test]
fn parse_jwt_claims_extracts_codex_claims() {
    let tests = [
        (
            "nested auth and direct email",
            obj([
                ("exp", 1_900_000_000i64.into()),
                ("email", "direct@example.test".into()),
                (
                    "https://api.openai.com/auth",
                    obj([
                        ("chatgpt_plan_type", "pro".into()),
                        ("chatgpt_account_id", "acct-nested".into()),
                        ("chatgpt_user_id", "user-chatgpt".into()),
                        ("user_id", "user-fallback".into()),
                        ("chatgpt_account_is_fedramp", true.into()),
                    ]),
                ),
            ]),
            Claims {
                expires_at: Some(from_unix(1_900_000_000, 0)),
                email: "direct@example.test".into(),
                plan: "pro".into(),
                chatgpt_account_id: "acct-nested".into(),
                chatgpt_user_id: "user-chatgpt".into(),
                chatgpt_account_is_fedramp: true,
            },
        ),
        (
            "profile email and nested user fallback",
            obj([
                (
                    "https://api.openai.com/profile",
                    obj([("email", "profile@example.test".into())]),
                ),
                (
                    "https://api.openai.com/auth",
                    obj([("user_id", "user-nested".into())]),
                ),
            ]),
            Claims {
                email: "profile@example.test".into(),
                chatgpt_user_id: "user-nested".into(),
                ..Claims::default()
            },
        ),
        (
            "direct variants",
            obj([
                ("chatgpt_plan_type", "business".into()),
                ("chatgpt_account_id", "acct-direct".into()),
                ("chatgpt_user_id", "user-direct".into()),
                ("chatgpt_account_is_fedramp", true.into()),
            ]),
            Claims {
                plan: "business".into(),
                chatgpt_account_id: "acct-direct".into(),
                chatgpt_user_id: "user-direct".into(),
                chatgpt_account_is_fedramp: true,
                ..Claims::default()
            },
        ),
        (
            "nested values win over direct variants",
            obj([
                ("chatgpt_plan_type", "free".into()),
                ("chatgpt_account_id", "acct-direct".into()),
                ("user_id", "user-direct".into()),
                (
                    "https://api.openai.com/auth",
                    obj([
                        ("chatgpt_plan_type", "team".into()),
                        ("chatgpt_account_id", "acct-nested".into()),
                        ("user_id", "user-nested".into()),
                    ]),
                ),
            ]),
            Claims {
                plan: "team".into(),
                chatgpt_account_id: "acct-nested".into(),
                chatgpt_user_id: "user-nested".into(),
                ..Claims::default()
            },
        ),
    ];
    for (name, payload, want) in tests {
        assert_eq!(
            parse_jwt_claims(&synthetic_jwt(payload)).unwrap(),
            want,
            "{name}"
        );
    }
}

#[test]
fn parse_jwt_claims_requires_exact_unpadded_payload() {
    let valid = synthetic_jwt(obj([("sub", "synthetic".into())]));
    let parts: Vec<&str> = valid.split('.').collect();
    let (header, payload) = (parts[0], parts[1]);
    let encode = |text: &str| RAW_URL_ENCODING.encode(text);
    for (name, token, want) in [
        ("one segment", "not-a-jwt".into(), "invalid JWT format"),
        (
            "empty header",
            format!(".{payload}.sig"),
            "invalid JWT format",
        ),
        (
            "empty payload",
            format!("{header}..sig"),
            "invalid JWT format",
        ),
        (
            "empty signature",
            format!("{header}.{payload}."),
            "invalid JWT format",
        ),
        (
            "four segments",
            format!("{valid}.extra"),
            "invalid JWT format",
        ),
        (
            "invalid base64url",
            format!("{header}.%%%25.sig"),
            "invalid JWT payload encoding",
        ),
        (
            "padded payload",
            format!("{header}.{payload}=.sig"),
            "invalid JWT payload encoding",
        ),
        (
            "invalid json",
            format!("{header}.{}.sig", encode("{")),
            "invalid JWT payload JSON",
        ),
        (
            "null payload",
            format!("{header}.{}.sig", encode("null")),
            "invalid JWT payload JSON object",
        ),
    ] {
        let error = parse_jwt_claims(&token).unwrap_err().to_string();
        assert_eq!(error, want, "{name}");
        assert!(!error.contains(&token), "{name}: error leaked JWT");
    }
}

#[test]
fn parse_jwt_claims_does_not_verify_signature() {
    let token = synthetic_jwt(obj([("email", "synthetic@example.test".into())]));
    let (unsigned, _) = token.rsplit_once('.').unwrap();
    let claims = parse_jwt_claims(&format!("{unsigned}.deliberately-not-a-signature")).unwrap();
    assert_eq!(claims.email, "synthetic@example.test");
}

#[test]
fn parse_jwt_claims_rejects_invalid_expiration() {
    for (name, value, want) in [
        (
            "string",
            Value::from("1900000000"),
            "invalid JWT payload JSON",
        ),
        ("fractional", 1.5.into(), "invalid JWT payload JSON"),
        (
            "out of range",
            i64::MAX.into(),
            "JWT expiration is outside RFC3339 range",
        ),
    ] {
        let error = parse_jwt_claims(&synthetic_jwt(obj([("exp", value)]))).unwrap_err();
        assert_eq!(error.to_string(), want, "{name}");
    }
}

/// Go's `encoding/json` struct decoding rules, which the payload is subject to.
#[test]
fn parse_jwt_claims_decodes_like_encoding_json() {
    let claims = |payload: &str| parse_jwt_claims(&jwt_of(payload));
    // Names match case-insensitively; an ignored member may have any type.
    let got = claims(r#"{"EMAIL":"a@b.c","Exp":5,"sub":{"x":[1]}}"#).unwrap();
    assert_eq!(
        (got.email.as_str(), got.expires_at),
        ("a@b.c", Some(from_unix(5, 0)))
    );
    // Null keeps a string but clears a pointer; repeated objects merge.
    let got = claims(
        r#"{"email":"a","email":null,"exp":5,"exp":null,
            "https://api.openai.com/auth":{"user_id":"u"},
            "https://api.openai.com/auth":{"chatgpt_plan_type":"p"}}"#,
    )
    .unwrap();
    assert_eq!((got.email.as_str(), got.expires_at), ("a", None));
    assert_eq!(
        (got.chatgpt_user_id.as_str(), got.plan.as_str()),
        ("u", "p")
    );
    for payload in [
        r#"{"email":1}"#,
        r#"{"chatgpt_account_is_fedramp":"true"}"#,
        r#"{"https://api.openai.com/auth":[]}"#,
        r#"{"https://api.openai.com/profile":"x"}"#,
        r#"{"exp":1e3}"#,
    ] {
        let error = claims(payload).unwrap_err();
        assert_eq!(error.to_string(), "invalid JWT payload JSON", "{payload}");
    }
}

#[test]
fn normalize_plan_matches_pinned_codex_mappings() {
    for (raw, want) in [
        ("pro", "Pro"),
        ("go", "Go"),
        ("hc", "Enterprise"),
        ("team", "Team"),
        ("business", "Business"),
        ("enterprise_cbp_usage_based", "Enterprise CBP Usage Based"),
        (
            "self_serve_business_usage_based",
            "Self Serve Business Usage Based",
        ),
        ("mystery-tier", "mystery-tier"),
        ("", "Unknown"),
    ] {
        assert_eq!(normalize_plan(raw), want, "{raw:?}");
    }
}

#[test]
fn summary_redacts_account_and_uses_access_expiry() {
    let access_expiry = from_unix(1_900_000_000, 0);
    let account_id = "acct-super-secret-123456";
    let mut file = valid_auth_file(access_expiry, SystemTime::now());
    file.tokens.account_id = Some(account_id.into());
    file.tokens.id_token = synthetic_jwt(obj([
        exp(access_expiry + HOUR),
        ("email", "never-show@example.test".into()),
        (
            "https://api.openai.com/auth",
            obj([
                ("chatgpt_plan_type", "hc".into()),
                ("chatgpt_account_id", "claim-account-secret".into()),
            ]),
        ),
    ]));

    let got = file.summary().unwrap();
    assert_eq!(got.source, "codex-cli");
    assert_eq!(
        got.account,
        format!("sha256:{}", hex_encode(&sha256(account_id)[..6]))
    );
    assert_eq!(got.plan, "Enterprise");
    assert_eq!(got.expiry, Some(access_expiry));
    let encoded = json::to_string(&got.to_json());
    assert_eq!(
        encoded,
        format!(
            r#"{{"source":"codex-cli","account":"{}","plan":"Enterprise","expiry":"2030-03-17T17:46:40Z"}}"#,
            got.account
        )
    );
    for secret in [
        account_id,
        "claim-account-secret",
        "never-show@example.test",
    ] {
        assert!(!encoded.contains(secret), "summary leaked {secret:?}");
    }
    assert_eq!(file.summary().unwrap().account, got.account);
}

#[test]
fn summary_falls_back_to_id_expiry_and_claim_identity() {
    let expiry = from_unix(1_900_000_000, 0);
    let mut file = valid_auth_file(expiry, SystemTime::now());
    file.tokens.account_id = None;
    file.tokens.access_token = synthetic_jwt(obj([("sub", "access".into())]));
    file.tokens.id_token = synthetic_jwt(obj([
        exp(expiry),
        (
            "https://api.openai.com/profile",
            obj([("email", "fallback@example.test".into())]),
        ),
    ]));
    let got = file.summary().unwrap();
    assert!(!got.account.is_empty() && !got.account.contains("fallback@example.test"));
    assert_eq!(got.expiry, Some(expiry));
}

#[test]
fn expired_and_refresh_due_boundaries() {
    let now = parse_rfc3339("2030-01-02T03:04:05Z").unwrap();
    let skew = Duration::from_secs(5 * 60);
    let second = Duration::from_secs(1);
    let no_exp = || obj([("sub", "synthetic".into())]);
    let tests = [
        (
            "expires now",
            obj([exp(now)]),
            obj([exp(now + HOUR)]),
            now,
            true,
            true,
        ),
        (
            "five minute skew inclusive",
            obj([exp(now + skew)]),
            no_exp(),
            now,
            false,
            true,
        ),
        (
            "outside five minute skew",
            obj([exp(now + skew + second)]),
            no_exp(),
            now - 9 * DAY,
            false,
            false,
        ),
        (
            "id expiry fallback",
            no_exp(),
            obj([exp(now)]),
            now,
            true,
            false,
        ),
        (
            "eight days exact is fresh",
            no_exp(),
            no_exp(),
            now - 8 * DAY,
            false,
            false,
        ),
        (
            "older than eight days",
            no_exp(),
            no_exp(),
            now - 8 * DAY - second,
            false,
            true,
        ),
    ];
    for (name, access, id, last_refresh, want_expired, want_due) in tests {
        let mut file = valid_auth_file(now + HOUR, last_refresh);
        file.tokens.access_token = synthetic_jwt(access);
        file.tokens.id_token = synthetic_jwt(id);
        assert_eq!(file.expired(now).unwrap(), want_expired, "{name}");
        assert_eq!(file.refresh_due(now).unwrap(), want_due, "{name}");
    }
}
