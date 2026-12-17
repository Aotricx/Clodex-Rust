use super::*;

#[test]
fn from_http_maps_anthropic_error_types_and_preserves_reason() {
    let tests = [
        (
            "bad request detail",
            r#"{"detail":"unsupported effort"}"#,
            "invalid_request_error",
            "unsupported effort",
            400,
            400,
            false,
        ),
        (
            "authentication",
            r#"{"error":{"message":"token expired"}}"#,
            "authentication_error",
            "token expired",
            401,
            401,
            false,
        ),
        (
            "permission",
            r#"{"message":"account forbidden"}"#,
            "permission_error",
            "account forbidden",
            403,
            403,
            false,
        ),
        (
            "not found",
            r#"{"error":"model absent"}"#,
            "not_found_error",
            "model absent",
            404,
            404,
            false,
        ),
        (
            "timeout",
            r#"{"error":{"message":"request timed out"}}"#,
            "api_error",
            "request timed out",
            408,
            408,
            true,
        ),
        (
            "conflict",
            r#"{"detail":"try again"}"#,
            "api_error",
            "try again",
            409,
            409,
            true,
        ),
        (
            "too early",
            r#"{"detail":"too early"}"#,
            "api_error",
            "too early",
            425,
            425,
            true,
        ),
        (
            "too large",
            r#"{"detail":"image too large"}"#,
            "request_too_large",
            "image too large",
            413,
            413,
            false,
        ),
        (
            "unprocessable",
            r#"{"detail":"invalid schema"}"#,
            "invalid_request_error",
            "invalid schema",
            422,
            422,
            false,
        ),
        (
            "rate limit",
            r#"{"error":{"message":"too many requests","type":"rate_limit_error"}}"#,
            "rate_limit_error",
            "too many requests",
            429,
            429,
            true,
        ),
        (
            "quota exhausted",
            r#"{"error":{"message":"quota exhausted","type":"rate_limit_error"}}"#,
            "permission_error",
            "quota exhausted",
            429,
            403,
            false,
        ),
        (
            "insufficient quota code",
            r#"{"error":{"code":"insufficient_quota","message":"plan limit"}}"#,
            "permission_error",
            "plan limit",
            429,
            403,
            false,
        ),
        (
            "usage cap",
            r#"{"error":{"message":"usage cap reached"}}"#,
            "permission_error",
            "usage cap reached",
            429,
            403,
            false,
        ),
        (
            "subscription usage limit",
            r#"{"error":{"type":"usage_limit_reached","message":"The usage limit has been reached"}}"#,
            "permission_error",
            "The usage limit has been reached",
            429,
            403,
            false,
        ),
        (
            "server",
            r#"{"error":{"message":"upstream broke"}}"#,
            "api_error",
            "upstream broke",
            500,
            500,
            true,
        ),
        (
            "quota service disruption",
            r#"{"error":{"message":"temporary quota backend timeout"}}"#,
            "api_error",
            "temporary quota backend timeout",
            500,
            500,
            true,
        ),
        (
            "overloaded payload",
            r#"{"response":{"error":{"type":"overloaded_error","message":"busy"}}}"#,
            "overloaded_error",
            "busy",
            503,
            503,
            true,
        ),
        (
            "overloaded status",
            r#"{"detail":"capacity"}"#,
            "overloaded_error",
            "capacity",
            529,
            529,
            true,
        ),
    ];
    for (name, body, want_type, want_message, status, want_status, want_retryable) in tests {
        let got = from_http(status, body.as_bytes(), None);
        assert_eq!(
            (
                got.status_code,
                got.r#type.as_str(),
                got.message.as_str(),
                got.retryable
            ),
            (want_status, want_type, want_message, want_retryable),
            "{name}"
        );
        assert_eq!(
            json::to_string(&got.anthropic_response().to_json()),
            format!(
                r#"{{"type":"error","error":{{"type":"{want_type}","message":"{want_message}"}}}}"#
            ),
            "{name}"
        );
    }
}

#[test]
fn from_http_extracts_common_bodies_and_retry_after() {
    for (name, content_type, body, want) in [
        (
            "nested response",
            "application/json",
            r#"{"response":{"error":{"message":"nested"}}}"#,
            "nested",
        ),
        (
            "error detail",
            "application/json",
            r#"{"error":{"detail":"specific"}}"#,
            "specific",
        ),
        (
            "error code fallback",
            "application/json",
            r#"{"error":{"code":"account_unavailable"}}"#,
            "account_unavailable",
        ),
        (
            "plain text",
            "text/plain",
            " gateway unavailable \n",
            "gateway unavailable",
        ),
        (
            "malformed JSON",
            "application/json",
            "<html>bad gateway</html>",
            "<html>bad gateway</html>",
        ),
        (
            "empty",
            "application/json",
            "",
            "Codex upstream returned HTTP 502 Bad Gateway",
        ),
    ] {
        let mut headers = Headers::new();
        headers.set("Content-Type", content_type);
        headers.set("Retry-After", "17");
        let got = from_http(502, body.as_bytes(), Some(&headers));
        assert_eq!(
            (got.message.as_str(), got.retry_after.as_str()),
            (want, "17"),
            "{name}"
        );
    }
}

#[test]
fn from_http_ignores_untrusted_error_type_for_classification() {
    let got = from_http(
        400,
        br#"{"error":{"type":"authentication_error","message":"bad input"}}"#,
        None,
    );
    assert_eq!(
        (got.r#type.as_str(), got.status_code),
        ("invalid_request_error", 400)
    );
}

#[test]
fn from_http_bounds_message() {
    let got = from_http(500, &[b'x'; MAX_MESSAGE_BYTES + 100], None);
    assert_eq!(got.message.len(), MAX_MESSAGE_BYTES);
}

#[test]
fn from_http_redacts_secrets_before_building_client_error() {
    const JWT: &str = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1cHN0cmVhbSJ9.signature";
    let body = format!(
        r#"{{"error":{{"message":"failed for Bearer bearer-secret; access_token={JWT}"}}}}"#
    );
    let got = from_http(502, body.as_bytes(), None);
    for secret in ["bearer-secret", JWT] {
        assert!(
            !got.message.contains(secret),
            "leaked {secret:?}: {}",
            got.message
        );
    }
    assert!(got.message.contains("<redacted>"), "{}", got.message);
}

/// Outputs of Go 1.26.12 for edge cases outside the Go tests.
#[test]
fn from_http_edge_cases_match_go() {
    for (status, body, want) in [
        (
            0,
            &b""[..],
            (
                502,
                "api_error",
                "Codex upstream returned HTTP 502 Bad Gateway",
                true,
            ),
        ),
        (
            0,
            br#"{"code":"usage_not_included"}"#,
            (403, "permission_error", "usage_not_included", false),
        ),
        (
            599,
            b"",
            (599, "api_error", "Codex upstream returned HTTP 599", true),
        ),
        (418, br#""quota""#, (418, "api_error", "quota", false)),
        (
            500,
            br#"{"detail":"  ","message":7,"error":{"message":"m"}}"#,
            (500, "api_error", "m", true),
        ),
        (
            500,
            br#"[{"type":"overloaded_error"}]"#,
            (
                500,
                "overloaded_error",
                r#"[{"type":"overloaded_error"}]"#,
                true,
            ),
        ),
        (
            500,
            b"\xff\xfeok\xff",
            (500, "api_error", "\u{fffd}ok\u{fffd}", true),
        ),
    ] {
        let got = from_http(status, body, None);
        assert_eq!(
            (
                got.status_code,
                got.r#type.as_str(),
                got.message.as_str(),
                got.retryable
            ),
            want,
            "{body:?}"
        );
    }
    let multibyte = "é".repeat(MAX_MESSAGE_BYTES);
    let got = from_http(500, multibyte.as_bytes(), None);
    assert_eq!(got.message.len(), MAX_MESSAGE_BYTES);
}
