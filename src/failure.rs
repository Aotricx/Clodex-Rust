//! Port of Go package `internal/failure`: classifies real Codex failures for the Anthropic
//! boundary.

use crate::anthropic::{ErrorDetail, ErrorResponse};
use crate::http::{Headers, status_text};
use crate::json::{self, Value};
use crate::redact;

#[cfg(test)]
mod tests;

pub const MAX_MESSAGE_BYTES: usize = 8 * 1024;
const MAX_DEPTH: usize = 8;

/// One upstream error with its real status, safe reason, retry classification, and
/// Retry-After value intact.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Failure {
    pub status_code: u16,
    pub r#type: String,
    pub message: String,
    pub retry_after: String,
    pub retryable: bool,
}

impl Failure {
    /// The standard Anthropic error envelope.
    pub fn anthropic_response(&self) -> ErrorResponse {
        ErrorResponse {
            r#type: "error".to_owned(),
            error: ErrorDetail {
                r#type: self.r#type.clone(),
                message: self.message.clone(),
            },
        }
    }
}

/// Maps an upstream HTTP failure to an Anthropic-shaped error. Quota and usage-cap bodies are
/// remapped off HTTP 429 so clients that retry 429/5xx do not loop forever. Throttle-only 429
/// stays retryable. A zero status denotes an upstream stream error without an HTTP status.
pub fn from_http(status: u16, body: &[u8], headers: Option<&Headers>) -> Failure {
    let (mut message, overloaded, quota) = extract_message(body);
    let status = match status {
        0 if quota => 429,
        0 => 502,
        status => status,
    };
    if message.is_empty() {
        message = format!("Codex upstream returned HTTP {status}");
        let text = status_text(status);
        if !text.is_empty() {
            message.push(' ');
            message.push_str(text);
        }
    }
    let message = bound_message(&redact::text(&message));

    let (status_code, r#type, retryable) = if status == 429 && quota {
        (403, "permission_error", false)
    } else {
        (
            status,
            type_for_status(status, overloaded),
            retryable_status(status),
        )
    };
    Failure {
        status_code,
        r#type: r#type.to_owned(),
        message,
        retry_after: headers
            .map(|headers| headers.get_str("Retry-After").trim().to_owned())
            .unwrap_or_default(),
        retryable,
    }
}

fn type_for_status(status: u16, overloaded: bool) -> &'static str {
    match status {
        400 | 422 => "invalid_request_error",
        401 => "authentication_error",
        403 => "permission_error",
        404 | 410 => "not_found_error",
        413 => "request_too_large",
        429 => "rate_limit_error",
        529 => "overloaded_error",
        _ if overloaded => "overloaded_error",
        _ => "api_error",
    }
}

fn retryable_status(status: u16) -> bool {
    matches!(status, 408 | 409 | 425 | 429 | 500..=599)
}

/// Go's `string(bytes)` as later sanitized by `strings.ToValidUTF8`: each run of invalid bytes
/// becomes one U+FFFD.
fn lossy(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len());
    let mut in_invalid_run = false;
    for chunk in bytes.utf8_chunks() {
        if !chunk.valid().is_empty() {
            output.push_str(chunk.valid());
            in_invalid_run = false;
        }
        if !chunk.invalid().is_empty() && !in_invalid_run {
            output.push('\u{fffd}');
            in_invalid_run = true;
        }
    }
    output
}

/// The message, whether the body says overloaded, and whether it signals an exhausted quota.
fn extract_message(body: &[u8]) -> (String, bool, bool) {
    let text = lossy(body);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return (String::new(), false, false);
    }
    let Ok(document) = json::parse(trimmed) else {
        return (trimmed.to_owned(), false, quota_signal(trimmed));
    };
    let overloaded = contains_code(&document, "overloaded_error", 0);
    let quota = contains_quota_signal(&document, 0);
    const PATHS: [&[&str]; 9] = [
        &["detail"],
        &["message"],
        &["error"],
        &["error", "message"],
        &["error", "detail"],
        &["response", "error", "message"],
        &["response", "error", "detail"],
        &["error", "code"],
        &["code"],
    ];
    let value = PATHS
        .iter()
        .map(|path| string_at(&document, path))
        .find(|value| !value.is_empty())
        .or_else(|| document.as_str().map(str::to_owned))
        .unwrap_or_else(|| trimmed.to_owned());
    let quota = quota || quota_signal(&value);
    (value, overloaded, quota)
}

fn string_at(document: &Value, path: &[&str]) -> String {
    let mut current = document;
    for part in path {
        match current.get(part) {
            Some(value) => current = value,
            None => return String::new(),
        }
    }
    current.as_str().unwrap_or_default().trim().to_owned()
}

/// Go `strings.ToLower`, rune by rune.
fn lower(text: &str) -> String {
    text.chars().flat_map(|c| c.to_lowercase().next()).collect()
}

fn quota_signal(text: &str) -> bool {
    let lower = lower(text);
    lower.contains("quota")
        || lower.contains("usage cap")
        || lower.contains("usage_cap")
        || lower == "usage_limit_reached"
        || lower == "usage_not_included"
}

fn contains_quota_signal(value: &Value, depth: usize) -> bool {
    if depth > MAX_DEPTH {
        return false;
    }
    match value {
        Value::Object(map) => map.iter().any(|(key, child)| {
            let signal =
                (key == "type" || key == "code") && child.as_str().is_some_and(quota_signal);
            signal || contains_quota_signal(child, depth + 1)
        }),
        Value::Array(items) => items
            .iter()
            .any(|child| contains_quota_signal(child, depth + 1)),
        _ => false,
    }
}

fn contains_code(value: &Value, want: &str, depth: usize) -> bool {
    if depth > MAX_DEPTH {
        return false;
    }
    match value {
        Value::Object(map) => map.iter().any(|(key, child)| {
            ((key == "type" || key == "code") && child.as_str() == Some(want))
                || contains_code(child, want, depth + 1)
        }),
        Value::Array(items) => items
            .iter()
            .any(|child| contains_code(child, want, depth + 1)),
        _ => false,
    }
}

fn bound_message(message: &str) -> String {
    let message = message.trim();
    let mut end = message.len().min(MAX_MESSAGE_BYTES);
    while !message.is_char_boundary(end) {
        end -= 1;
    }
    message[..end].to_owned()
}
