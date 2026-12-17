use super::{Error, Failure, Raw, RetryError, failure};
use crate::{
    json::{
        self,
        decode::{Decode, Decoder, unmarshal},
    },
    redact,
};

pub(super) fn api(status_code: u16, kind: &str, message: String, retryable: bool) -> Error {
    Error::Api(Failure {
        status_code,
        r#type: kind.into(),
        message,
        retryable,
        ..Failure::default()
    })
}
pub(super) fn network(msg: &str) -> Error {
    api(503, "api_error", redact::text(msg), true)
}
pub(super) fn protection(e: RetryError) -> Error {
    api(503, "api_error", e.to_string(), false)
}
pub(super) fn wait_error(e: RetryError, after: &str) -> Error {
    if e.is_retry_after_too_long() {
        Error::Api(Failure {
            status_code: 503,
            r#type: "rate_limit_error".into(),
            message: e.to_string(),
            retry_after: after.into(),
            retryable: false,
        })
    } else {
        protection(e)
    }
}
pub(super) fn redacted_message(msg: &str) -> Raw {
    Raw::new_unchecked(json::to_string(&json::obj([(
        "message",
        redact::text(msg).into(),
    )])))
}
pub(super) fn sanitize(raw: &Raw) -> Raw {
    if raw.is_empty() {
        return Raw::default();
    }
    match redact::json(raw.as_str().as_bytes()) {
        Ok(data) => Raw::new_unchecked(String::from_utf8_lossy(&data)),
        Err(_) => redacted_message(raw.as_str()),
    }
}

#[derive(Default)]
struct Detail {
    status: i64,
    code: String,
    kind: String,
}
impl Decode for Detail {
    fn decode(&mut self, raw: &Raw, d: &mut Decoder) {
        d.object(
            raw,
            "engine.streamError",
            &mut [
                ("status", &mut self.status),
                ("code", &mut self.code),
                ("type", &mut self.kind),
            ],
        )
    }
}
#[derive(Default)]
struct Nested<T>(T);
impl<T: Decode> Decode for Nested<T> {
    fn decode(&mut self, raw: &Raw, d: &mut Decoder) {
        d.object(raw, "engine.response", &mut [("error", &mut self.0)])
    }
}
#[derive(Default)]
struct Envelope {
    detail: Detail,
    error: Detail,
    response: Nested<Detail>,
}
impl Decode for Envelope {
    fn decode(&mut self, raw: &Raw, d: &mut Decoder) {
        d.object(
            raw,
            "engine.envelope",
            &mut [
                ("status", &mut self.detail.status),
                ("code", &mut self.detail.code),
                ("type", &mut self.detail.kind),
                ("error", &mut self.error),
                ("response", &mut self.response),
            ],
        )
    }
}
pub(super) fn stream_failure(raw: &Raw) -> Failure {
    let mut e = Envelope::default();
    let mut status = 0;
    if unmarshal(raw.as_str(), &mut e).is_ok() {
        let details = [e.response.0, e.error, e.detail];
        if let Some(d) = details.iter().find(|d| d.status != 0) {
            status = u16::try_from(d.status).unwrap_or_default()
        } else if details
            .iter()
            .any(|d| d.code == "context_length_exceeded" || d.kind == "invalid_request_error")
        {
            // Replaying the same oversized prompt cannot make it fit.
            status = 400
        }
    }
    failure::from_http(status, raw.as_str().as_bytes(), None)
}

#[derive(Default)]
struct Parameter {
    param: String,
    code: String,
}
impl Decode for Parameter {
    fn decode(&mut self, raw: &Raw, d: &mut Decoder) {
        d.object(
            raw,
            "engine.parameter",
            &mut [("param", &mut self.param), ("code", &mut self.code)],
        )
    }
}
pub(super) fn unsupported_effort(f: &Failure, body: &[u8]) -> bool {
    if f.status_code != 400 {
        return false;
    }
    let mut response = Nested::<Parameter>::default();
    if unmarshal(body, &mut response).is_ok() && !response.0.param.is_empty() {
        return response.0.param == "reasoning.effort"
            && (matches!(
                response.0.code.as_str(),
                "invalid_value" | "unsupported_value"
            ) || rejection(&f.message));
    }
    rejection(&f.message)
}
// The anchored Go pattern accepts only a leading effort rejection, with
// optional "reasoning." or "reasoning " and an ASCII word boundary.
fn rejection(msg: &str) -> bool {
    fn effort(s: &str) -> Option<&str> {
        let s = if let Some(t) = s.strip_prefix("reasoning") {
            if !t.starts_with(['.', ' ']) {
                return None;
            }
            t.trim_start_matches(['.', ' '])
        } else {
            s
        };
        s.strip_prefix("effort")
    }
    fn boundary(s: &str) -> bool {
        !s.as_bytes()
            .first()
            .is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_')
    }
    let s = msg.replace('ſ', "s").to_ascii_lowercase();
    if let Some(rest) = s
        .strip_prefix("invalid ")
        .or_else(|| s.strip_prefix("unsupported "))
    {
        return effort(rest).is_some_and(boundary);
    }
    let Some(rest) = effort(&s).and_then(|t| t.strip_prefix(' ')) else {
        return false;
    };
    let rest = rest.strip_prefix("is ").unwrap_or(rest);
    ["invalid", "unsupported", "not supported"]
        .iter()
        .any(|p| rest.strip_prefix(p).is_some_and(boundary))
}
