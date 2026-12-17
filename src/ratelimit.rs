//! Port of Go package `internal/ratelimit`: parses Codex telemetry without treating snapshots as
//! terminal errors. Only an actual terminal upstream failure decides status.

use std::time::SystemTime;

use crate::http::Headers;
use crate::json::Raw;
use crate::json::decode::{Decode, Decoder, unmarshal};
use crate::redact;
use crate::status::{CreditsSummary, RateLimitSnapshot, RateLimitWindow};

#[cfg(test)]
mod tests;

#[derive(Default)]
struct EventEnvelope {
    event_type: String,
    metered_limit_name: String,
    limit_name: String,
    rate_limits: Option<EventLimits>,
    credits: Option<EventCredits>,
}

#[derive(Default)]
struct EventLimits {
    limit_reached: bool,
    primary: Option<EventWindow>,
    secondary: Option<EventWindow>,
}

#[derive(Default)]
struct EventWindow {
    used_percent: Option<f64>,
    window_minutes: Option<i64>,
    reset_at: Option<i64>,
    reset_after_seconds: Option<i64>,
}

#[derive(Default)]
struct EventCredits {
    has_credits: Option<bool>,
    unlimited: Option<bool>,
    balance: Option<String>,
}

impl Decode for EventEnvelope {
    fn decode(&mut self, raw: &Raw, decoder: &mut Decoder) {
        decoder.object(
            raw,
            "ratelimit.eventEnvelope",
            &mut [
                ("type", &mut self.event_type),
                ("metered_limit_name", &mut self.metered_limit_name),
                ("limit_name", &mut self.limit_name),
                ("rate_limits", &mut self.rate_limits),
                ("credits", &mut self.credits),
            ],
        );
    }
}

impl Decode for EventLimits {
    fn decode(&mut self, raw: &Raw, decoder: &mut Decoder) {
        decoder.object(
            raw,
            "ratelimit.eventLimits",
            &mut [
                ("limit_reached", &mut self.limit_reached),
                ("primary", &mut self.primary),
                ("secondary", &mut self.secondary),
            ],
        );
    }
}

impl Decode for EventWindow {
    fn decode(&mut self, raw: &Raw, decoder: &mut Decoder) {
        decoder.object(
            raw,
            "ratelimit.eventWindow",
            &mut [
                ("used_percent", &mut self.used_percent),
                ("window_minutes", &mut self.window_minutes),
                ("reset_at", &mut self.reset_at),
                ("reset_after_seconds", &mut self.reset_after_seconds),
            ],
        );
    }
}

impl Decode for EventCredits {
    fn decode(&mut self, raw: &Raw, decoder: &mut Decoder) {
        decoder.object(
            raw,
            "ratelimit.eventCredits",
            &mut [
                ("has_credits", &mut self.has_credits),
                ("unlimited", &mut self.unlimited),
                ("balance", &mut self.balance),
            ],
        );
    }
}

/// An event that is not usable rate-limit telemetry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError(String);

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ParseError {}

fn parse_error(reason: impl std::fmt::Display) -> ParseError {
    ParseError(format!("parse Codex rate-limit event: {reason}"))
}

/// Converts one codex.rate_limits event into status telemetry.
pub fn parse_event(raw: &[u8], captured_at: SystemTime) -> Result<RateLimitSnapshot, ParseError> {
    let mut event = EventEnvelope::default();
    unmarshal(raw, &mut event).map_err(parse_error)?;
    if event.event_type != "codex.rate_limits" {
        return Err(parse_error("unexpected event type"));
    }

    let limit_name = if event.metered_limit_name.is_empty() {
        event.limit_name
    } else {
        event.metered_limit_name
    };
    let mut limit_id = normalize_limit_id(&limit_name);
    if limit_id.is_empty() {
        limit_id = "codex".to_owned();
    }
    let limits = event.rate_limits.unwrap_or_default();
    let credits = match event.credits {
        Some(EventCredits {
            has_credits: Some(has_credits),
            unlimited: Some(unlimited),
            balance,
        }) => Some(CreditsSummary {
            has_credits,
            unlimited,
            balance,
        }),
        _ => None,
    };
    Ok(RateLimitSnapshot {
        captured_at,
        limit_id,
        limit_name,
        limit_reached: limits.limit_reached,
        primary: convert_window(limits.primary)?,
        secondary: convert_window(limits.secondary)?,
        credits,
        sanitized_raw: redact::json(raw)
            .map_err(|error| ParseError(format!("sanitize Codex rate-limit event: {error}")))?,
        ..RateLimitSnapshot::default()
    })
}

/// Parses the default Codex rate-limit header family. A partial or malformed family is ignored
/// instead of fabricated into zero values.
pub fn parse_headers(headers: &Headers, captured_at: SystemTime) -> Option<RateLimitSnapshot> {
    let primary = parse_header_window(headers, "x-codex-primary");
    let secondary = parse_header_window(headers, "x-codex-secondary");
    let credits = parse_header_credits(headers);
    if primary.is_none() && secondary.is_none() && credits.is_none() {
        return None;
    }
    Some(RateLimitSnapshot {
        captured_at,
        limit_id: "codex".to_owned(),
        primary,
        secondary,
        credits,
        ..RateLimitSnapshot::default()
    })
}

/// Reports explicit credit absence only. It never makes a snapshot terminal; the caller still
/// requires a real terminal failure.
pub fn credits_exhausted(snapshot: &RateLimitSnapshot) -> bool {
    snapshot
        .credits
        .as_ref()
        .is_some_and(|credits| !credits.has_credits && !credits.unlimited)
}

/// Exposes informational telemetry without fabricating an HTTP 429 or Retry-After header.
pub fn apply_response_headers(headers: &mut Headers, snapshot: &RateLimitSnapshot) {
    headers.set(
        "X-Clodex-Rate-Limit-Reached",
        snapshot.limit_reached.to_string(),
    );
    if let Some(credits) = &snapshot.credits {
        headers.set(
            "X-Clodex-Credits-Has-Credits",
            credits.has_credits.to_string(),
        );
        headers.set("X-Clodex-Credits-Unlimited", credits.unlimited.to_string());
    }
    if let Some(seconds) = snapshot
        .primary
        .as_ref()
        .and_then(|window| window.reset_after_seconds)
    {
        headers.set("X-Clodex-Rate-Limit-Reset-After", seconds.to_string());
    }
}

fn convert_window(source: Option<EventWindow>) -> Result<Option<RateLimitWindow>, ParseError> {
    let Some(EventWindow {
        used_percent: Some(used_percent),
        window_minutes,
        reset_at,
        reset_after_seconds,
    }) = source
    else {
        return Ok(None);
    };
    if !used_percent.is_finite() || used_percent < 0.0 {
        return Err(parse_error("invalid used_percent"));
    }
    if [window_minutes, reset_at, reset_after_seconds]
        .into_iter()
        .flatten()
        .any(|value| value < 0)
    {
        return Err(parse_error("negative window/reset value"));
    }
    Ok(Some(RateLimitWindow {
        used_percent,
        window_minutes,
        reset_at,
        reset_after_seconds,
    }))
}

fn parse_header_window(headers: &Headers, prefix: &str) -> Option<RateLimitWindow> {
    let header = |name: &str| headers.get_str(&format!("{prefix}-{name}")).trim();
    let used_percent: f64 = header("used-percent").parse().ok()?;
    if !used_percent.is_finite() || used_percent < 0.0 {
        return None;
    }
    let window_minutes = parse_optional_int(header("window-minutes"))?;
    let reset_at = parse_optional_int(header("reset-at"))?;
    if used_percent == 0.0 && window_minutes.is_none() && reset_at.is_none() {
        return None;
    }
    Some(RateLimitWindow {
        used_percent,
        window_minutes,
        reset_at,
        reset_after_seconds: None,
    })
}

fn parse_header_credits(headers: &Headers) -> Option<CreditsSummary> {
    let balance = headers.get_str("x-codex-credits-balance").trim();
    Some(CreditsSummary {
        has_credits: parse_bool(headers.get_str("x-codex-credits-has-credits"))?,
        unlimited: parse_bool(headers.get_str("x-codex-credits-unlimited"))?,
        balance: (!balance.is_empty()).then(|| balance.to_owned()),
    })
}

/// `Some(None)` if absent, `None` if malformed or negative.
fn parse_optional_int(raw: &str) -> Option<Option<i64>> {
    if raw.is_empty() {
        return Some(None);
    }
    raw.parse().ok().filter(|value| *value >= 0).map(Some)
}

fn parse_bool(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "1" => Some(true),
        "false" | "0" => Some(false),
        _ => None,
    }
}

fn normalize_limit_id(value: &str) -> String {
    value.trim().to_lowercase().replace('-', "_")
}
