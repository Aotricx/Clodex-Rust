use std::time::SystemTime;

use super::*;
use crate::json;
use crate::util::{parse_rfc3339, zero_time};

fn now() -> SystemTime {
    parse_rfc3339("2026-07-21T12:00:00Z").unwrap()
}

fn parse(raw: &str) -> Result<RateLimitSnapshot, ParseError> {
    parse_event(raw.as_bytes(), zero_time())
}

#[test]
fn parse_event_preserves_credited_limit_snapshot_as_informational() {
    let raw = br#"{"type":"codex.rate_limits","rate_limits":{"allowed":false,"limit_reached":true,"primary":{"used_percent":100,"window_minutes":10080,"reset_after_seconds":509821}},"credits":{"has_credits":true,"unlimited":false,"balance":null},"account_id":"secret-account"}"#;
    let snapshot = parse_event(raw, now()).unwrap();
    assert_eq!(snapshot.captured_at, now());
    assert_eq!(snapshot.limit_id, "codex");
    assert!(snapshot.limit_reached);
    assert_eq!(
        snapshot.primary,
        Some(RateLimitWindow {
            used_percent: 100.0,
            window_minutes: Some(10080),
            reset_at: None,
            reset_after_seconds: Some(509_821),
        })
    );
    assert_eq!(
        snapshot.credits,
        Some(CreditsSummary {
            has_credits: true,
            unlimited: false,
            balance: None,
        })
    );
    assert!(!credits_exhausted(&snapshot));
    assert!(json::is_valid(&snapshot.sanitized_raw));
    let sanitized = String::from_utf8(snapshot.sanitized_raw.clone()).unwrap();
    assert!(
        !sanitized.contains("secret-account") && sanitized.contains("<redacted>"),
        "{sanitized}"
    );

    let mut headers = Headers::new();
    apply_response_headers(&mut headers, &snapshot);
    for (name, want) in [
        ("X-Clodex-Rate-Limit-Reached", "true"),
        ("X-Clodex-Credits-Has-Credits", "true"),
        ("X-Clodex-Credits-Unlimited", "false"),
        ("X-Clodex-Rate-Limit-Reset-After", "509821"),
    ] {
        assert_eq!(headers.get(name), Some(want), "{name}");
    }
    assert_eq!(headers.get("Retry-After"), None);
}

#[test]
fn parse_event_normalizes_limit_name_and_explicit_exhaustion() {
    let snapshot = parse(r#"{"type":"codex.rate_limits","metered_limit_name":"Codex-Sonic","rate_limits":{"limit_reached":true},"credits":{"has_credits":false,"unlimited":false,"balance":"0"}}"#).unwrap();
    assert_eq!(snapshot.limit_id, "codex_sonic");
    assert_eq!(snapshot.limit_name, "Codex-Sonic");
    assert!(credits_exhausted(&snapshot));
    assert_eq!(snapshot.credits.unwrap().balance.as_deref(), Some("0"));

    let unlimited =
        parse(r#"{"type":"codex.rate_limits","credits":{"has_credits":false,"unlimited":true}}"#)
            .unwrap();
    assert!(!credits_exhausted(&unlimited));
}

#[test]
fn parse_event_skips_window_when_used_percent_missing() {
    let snapshot = parse(r#"{"type":"codex.rate_limits","rate_limits":{"limit_reached":true,"primary":{"window_minutes":60,"reset_after_seconds":100},"secondary":{"used_percent":12.5,"window_minutes":1440}}}"#).unwrap();
    assert_eq!(snapshot.primary, None);
    assert!(snapshot.limit_reached);
    let secondary = snapshot.secondary.unwrap();
    assert_eq!(secondary.used_percent, 12.5);
    assert_eq!(secondary.window_minutes, Some(1440));
}

#[test]
fn parse_event_does_not_fail_when_credits_fields_are_incomplete() {
    for raw in [
        r#"{"type":"codex.rate_limits","rate_limits":{"limit_reached":true,"primary":{"used_percent":50}},"credits":{"has_credits":true}}"#,
        r#"{"type":"codex.rate_limits","credits":{"unlimited":true,"balance":"1"}}"#,
    ] {
        assert_eq!(parse(raw).unwrap().credits, None, "{raw}");
    }
}

/// Error texts are the output of Go 1.26.12.
#[test]
fn parse_event_rejects_wrong_type_malformed_and_nonfinite_data() {
    let limits = |limits: &str| format!(r#"{{"type":"codex.rate_limits","rate_limits":{limits}}}"#);
    let credits = |credits: &str| format!(r#"{{"type":"codex.rate_limits","credits":{credits}}}"#);
    for (raw, want) in [
        (
            r#"{"type":"response.completed"}"#.to_owned(),
            "unexpected event type",
        ),
        ("null".into(), "unexpected event type"),
        (
            "not-json".into(),
            "invalid character 'o' in literal null (expecting 'u')",
        ),
        (String::new(), "unexpected end of JSON input"),
        (
            "[]".into(),
            "json: cannot unmarshal array into Go value of type ratelimit.eventEnvelope",
        ),
        (
            r#"{"type":5}"#.into(),
            "json: cannot unmarshal number into Go struct field eventEnvelope.type of type string",
        ),
        (
            limits("[]"),
            "json: cannot unmarshal array into Go struct field eventEnvelope.rate_limits of type ratelimit.eventLimits",
        ),
        (
            limits(r#"{"primary":{"used_percent":"NaN"}}"#),
            "json: cannot unmarshal string into Go struct field eventWindow.rate_limits.primary.used_percent of type float64",
        ),
        (
            limits(r#"{"primary":{"used_percent":1e999}}"#),
            "json: cannot unmarshal number 1e999 into Go struct field eventWindow.rate_limits.primary.used_percent of type float64",
        ),
        (
            limits(r#"{"primary":{"window_minutes":1.5}}"#),
            "json: cannot unmarshal number 1.5 into Go struct field eventWindow.rate_limits.primary.window_minutes of type int64",
        ),
        (
            limits(r#"{"primary":7,"secondary":{"reset_at":"x"}}"#),
            "json: cannot unmarshal number into Go struct field eventLimits.rate_limits.primary of type ratelimit.eventWindow",
        ),
        (
            limits(r#"{"limit_reached":"x"}"#),
            "json: cannot unmarshal string into Go struct field eventLimits.rate_limits.limit_reached of type bool",
        ),
        (
            credits(r#"{"has_credits":1}"#),
            "json: cannot unmarshal number into Go struct field eventCredits.credits.has_credits of type bool",
        ),
        (
            limits(r#"{"primary":{"used_percent":-1}}"#),
            "invalid used_percent",
        ),
        (
            limits(r#"{"primary":{"used_percent":1,"reset_at":-1}}"#),
            "negative window/reset value",
        ),
    ] {
        assert_eq!(
            parse(&raw).unwrap_err().to_string(),
            format!("parse Codex rate-limit event: {want}"),
            "{raw}"
        );
    }
}

#[test]
fn parse_event_matches_and_merges_members_like_go() {
    let snapshot = parse(r#"{"type":"codex.rate_limits","Limit_Name":" A-b ","rate_limits":{"primary":{"used_percent":1},"primary":{"reset_at":3}},"rate_limits":{"limit_reached":true}}"#).unwrap();
    assert_eq!(snapshot.limit_id, "a_b");
    assert_eq!(snapshot.limit_name, " A-b ");
    assert!(snapshot.limit_reached);
    let primary = snapshot.primary.unwrap();
    assert_eq!((primary.used_percent, primary.reset_at), (1.0, Some(3)));
}

#[test]
fn parse_headers_uses_pinned_codex_families() {
    let headers: Headers = [
        ("X-Codex-Primary-Used-Percent", "12.5"),
        ("X-Codex-Primary-Window-Minutes", "60"),
        ("X-Codex-Primary-Reset-At", "1704069000"),
        ("X-Codex-Secondary-Used-Percent", "80"),
        ("X-Codex-Secondary-Window-Minutes", "1440"),
        ("X-Codex-Secondary-Reset-At", "1704074400"),
        ("X-Codex-Credits-Has-Credits", "1"),
        ("X-Codex-Credits-Unlimited", "false"),
        ("X-Codex-Credits-Balance", "12.50"),
    ]
    .into_iter()
    .collect();
    let snapshot = parse_headers(&headers, now()).unwrap();
    assert_eq!(snapshot.captured_at, now());
    assert_eq!(snapshot.limit_id, "codex");
    let primary = snapshot.primary.unwrap();
    assert_eq!(primary.used_percent, 12.5);
    assert_eq!(primary.reset_at, Some(1_704_069_000));
    let secondary = snapshot.secondary.unwrap();
    assert_eq!(secondary.used_percent, 80.0);
    assert_eq!(secondary.window_minutes, Some(1440));
    let credits = snapshot.credits.unwrap();
    assert!(credits.has_credits);
    assert_eq!(credits.balance.as_deref(), Some("12.50"));
}

#[test]
fn parse_headers_returns_none_without_complete_rate_or_credit_fields() {
    for headers in [
        vec![],
        vec![("X-Codex-Primary-Used-Percent", "not-number")],
        vec![("X-Codex-Primary-Used-Percent", "Infinity")],
        vec![("X-Codex-Primary-Used-Percent", "0")],
        vec![
            ("X-Codex-Primary-Used-Percent", "5"),
            ("X-Codex-Primary-Reset-At", "-3"),
        ],
        vec![("X-Codex-Credits-Has-Credits", "true")],
    ] {
        let headers: Headers = headers.into_iter().collect();
        assert_eq!(parse_headers(&headers, zero_time()), None, "{headers:?}");
    }
}
