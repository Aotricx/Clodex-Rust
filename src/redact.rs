//! Port of Go package `internal/redact`.
//!
//! Removes credentials and account identifiers from wire data before it is
//! written to logs, captures, or diagnostic dumps.

mod decoder;
mod text;

use std::collections::BTreeMap;
use std::fmt;

use crate::encoding::RAW_URL_ENCODING;
use text::{CredentialPaths, SecretValue};

pub(crate) use decoder::go_lossy;

/// The only replacement value emitted for sensitive data.
pub const MARKER: &str = "<redacted>";

const SENSITIVE_FIELD_NAMES: &[&str] = &[
    "accesstoken",
    "refreshtoken",
    "idtoken",
    "token",
    "authtoken",
    "sessiontoken",
    "authorization",
    "proxyauthorization",
    "apikey",
    "clientsecret",
    "codeverifier",
    "authorizationcode",
    "deviceauthid",
    "usercode",
    "cookie",
    "setcookie",
    "accountid",
    "chatgptaccountid",
    "openaiaccountid",
    "email",
    "password",
    "encryptedcontent",
    "audiourl",
    "imageurl",
    "fileurl",
    "filedata",
];

const EXTRA_SENSITIVE_QUERY_NAMES: &[&str] =
    &["code", "state", "oauthverifier", "oauthconsumersecret"];

/// Error returned by [`json`] for malformed input; no substitute output is produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonError(String);

impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for JsonError {}

/// Go `redact.Headers`: returns a deep clone of `source` (header name/value pairs, one entry
/// per value, order preserved) with sensitive header values replaced. Bearer credentials and
/// JWTs in otherwise nonsensitive values are also removed, and `Location`/`Referer` values are
/// redacted as URLs.
pub fn headers(source: &[(String, String)]) -> Vec<(String, String)> {
    source
        .iter()
        .map(|(name, value)| {
            let redacted = if sensitive_header_name(name) {
                MARKER.to_owned()
            } else if url_header_name(name) {
                url(value)
            } else {
                text(value)
            };
            (name.clone(), redacted)
        })
        .collect()
}

/// Go `redact.URL(parsed).String()`, taking and returning the URL text: credentials and
/// sensitive query values are removed and the URL is re-serialized as Go's `url.URL.String`
/// does. Input Go's `url.Parse` rejects is redacted as plain text instead.
pub fn url(raw: &str) -> String {
    match ParsedUrl::parse(raw) {
        Some(parsed) => parsed.redacted_string(),
        None => text(raw),
    }
}

/// Recursively redacts sensitive object fields, Bearer credentials, and JWTs.
/// Malformed input returns an error and no substitute output.
pub fn json(source: &[u8]) -> Result<Vec<u8>, JsonError> {
    let mut decoder = decoder::Decoder::redacting(source);
    let value = decoder
        .decode()
        .map_err(|error| JsonError(format!("decode JSON for redaction: {error}")))?;
    match decoder.decode() {
        Err(decoder::DecodeError::Eof) => {}
        Ok(_) => {
            return Err(JsonError(
                "decode JSON for redaction: trailing JSON value".to_owned(),
            ));
        }
        Err(error) => {
            return Err(JsonError(format!(
                "decode JSON for redaction: trailing data: {error}"
            )));
        }
    }
    Ok(crate::json::to_string_no_html_escape(&value).into_bytes())
}

/// Removes credentials, email addresses and auth paths while leaving benign
/// dotted versions, IP addresses, and ordinary dotted text unchanged.
pub fn text(source: &str) -> String {
    let chars: Vec<char> = source.chars().collect();
    let chars = text::replace_all(chars, text::find_cookie);
    let chars = text::replace_all(chars, |c, from| {
        text::find_secret(c, from, SecretValue::DoubleQuoted)
    });
    let chars = text::replace_all(chars, |c, from| {
        text::find_secret(c, from, SecretValue::SingleQuoted)
    });
    let chars = text::replace_all(chars, |c, from| {
        text::find_secret(c, from, SecretValue::Bare)
    });
    let chars = text::replace_all(chars, text::find_authorization);
    let chars = text::replace_all(chars, text::find_api_key);
    let paths = CredentialPaths::new(&chars);
    let chars = text::replace_all(chars, |c, from| paths.find(c, from));
    let chars = redact_jwts(chars);
    text::replace_all(chars, text::find_email)
        .into_iter()
        .collect()
}

/// [`text`] over bytes: like Go strings, invalid UTF-8 passes through untouched.
fn text_bytes(source: &[u8]) -> Vec<u8> {
    if let Ok(valid) = std::str::from_utf8(source) {
        return text(valid).into_bytes();
    }
    // Carry each invalid byte (always >= 0x80) through the matchers as a plane-16 private-use
    // character, which every pattern treats like Go's U+FFFD, then restore it.
    const CARRIER: u32 = 0x10_ff00;
    let mut carried = String::with_capacity(source.len());
    for chunk in source.utf8_chunks() {
        carried.push_str(chunk.valid());
        carried.extend(
            chunk
                .invalid()
                .iter()
                .filter_map(|&byte| char::from_u32(CARRIER + u32::from(byte))),
        );
    }
    let mut output = Vec::with_capacity(source.len());
    for c in text(&carried).chars() {
        match (c as u32).checked_sub(CARRIER) {
            Some(byte @ 0x80..=0xff) => output.push(byte as u8),
            _ => output.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes()),
        }
    }
    output
}

/// Redacts each SSE frame while preserving fields, blank event delimiters, and
/// the input's exact LF or CRLF framing.
pub fn sse(source: &[u8]) -> Vec<u8> {
    if source.is_empty() {
        return Vec::new();
    }
    let mut output = Vec::with_capacity(source.len());
    let (mut frame_start, mut offset) = (0, 0);
    for line in lines(source) {
        if line == b"\n" || line == b"\r\n" {
            redact_sse_frame(&mut output, &source[frame_start..offset]);
            output.extend_from_slice(line);
            frame_start = offset + line.len();
        }
        offset += line.len();
    }
    redact_sse_frame(&mut output, &source[frame_start..]);
    output
}

/// Reports whether a structured field name identifies a credential or account
/// secret. Generic "code" is intentionally excluded so OAuth backend error
/// codes remain available for failure classification.
pub fn sensitive_name(name: &str) -> bool {
    let normalized = normalize_name(name);
    SENSITIVE_FIELD_NAMES.contains(&normalized.as_str()) || sensitive_name_suffix(&normalized)
}

/// Go `bytes.Lines`: each line keeps its trailing `\n`.
fn lines(source: &[u8]) -> impl Iterator<Item = &[u8]> {
    source.split_inclusive(|&byte| byte == b'\n')
}

fn redact_sse_frame(output: &mut Vec<u8>, frame: &[u8]) {
    let mut joined: Vec<u8> = Vec::new();
    let mut data_lines = 0;
    for line in lines(frame) {
        let prefix = sse_data_prefix(line);
        if prefix > 0 {
            if data_lines > 0 {
                joined.push(b'\n');
            }
            joined.extend_from_slice(trim_sse_line_ending(&line[prefix..]));
            data_lines += 1;
        }
    }
    let mut payload: Option<Vec<u8>> = None;
    if data_lines > 0 {
        let joined_text = go_lossy(&joined);
        let trimmed = joined_text.trim();
        let structured =
            trimmed.starts_with('{') || (trimmed.starts_with('[') && trimmed != "[DONE]");
        payload = Some(if crate::json::is_valid(&joined) {
            json(&joined).unwrap_or_default()
        } else if data_lines > 1 || structured {
            MARKER.as_bytes().to_vec()
        } else {
            text_bytes(&joined)
        });
    }
    for line in lines(frame) {
        let prefix = sse_data_prefix(line);
        if prefix == 0 {
            output.extend_from_slice(&text_bytes(line));
            continue;
        }
        output.extend_from_slice(&line[..prefix]);
        if let Some(payload) = payload.take() {
            output.extend_from_slice(&payload);
        }
        output.extend_from_slice(&line[trim_sse_line_ending(line).len()..]);
    }
}

fn sse_data_prefix(line: &[u8]) -> usize {
    if line.starts_with(b"data: ") {
        "data: ".len()
    } else if line.starts_with(b"data:") {
        "data:".len()
    } else {
        0
    }
}

fn trim_sse_line_ending(line: &[u8]) -> &[u8] {
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    line.strip_suffix(b"\r").unwrap_or(line)
}

/// Go `redactJWTs`: every pattern match is found, but only real JWTs without an adjacent
/// dotted segment are replaced.
fn redact_jwts(chars: Vec<char>) -> Vec<char> {
    text::replace_all(chars, |chars, from| {
        let mut from = from;
        while let Some((start, end)) = text::find_jwt(chars, from) {
            let candidate: String = chars[start..end].iter().collect();
            if !text::jwt_has_adjacent_segment(chars, start, end) && is_jwt(&candidate) {
                return Some(text::Found {
                    start,
                    end,
                    replacement: MARKER.to_owned(),
                });
            }
            from = end;
        }
        None
    })
}

fn is_jwt(candidate: &str) -> bool {
    let segments: Vec<&str> = candidate.split('.').collect();
    if segments.len() != 3 {
        return false;
    }
    segments[..2].iter().all(|encoded| {
        RAW_URL_ENCODING.decode(encoded).is_ok_and(|decoded| {
            matches!(
                crate::json::parse(&decoded),
                Ok(crate::json::Value::Object(_))
            )
        })
    })
}

fn url_header_name(name: &str) -> bool {
    name.eq_ignore_ascii_case("Location") || name.eq_ignore_ascii_case("Referer")
}

fn sensitive_header_name(name: &str) -> bool {
    sensitive_name(name)
}

fn sensitive_query_name(name: &str) -> bool {
    let normalized = normalize_name(name);
    SENSITIVE_FIELD_NAMES.contains(&normalized.as_str())
        || EXTRA_SENSITIVE_QUERY_NAMES.contains(&normalized.as_str())
        || sensitive_name_suffix(&normalized)
}

fn sensitive_name_suffix(normalized: &str) -> bool {
    ["token", "apikey", "secret", "authorization", "accountid"]
        .iter()
        .any(|suffix| normalized.ends_with(suffix))
}

/// Drops `-` and `_` and lowercases per rune, like Go `strings.ToLower`.
fn normalize_name(name: &str) -> String {
    let mut normalized = String::with_capacity(name.len());
    for character in name.chars() {
        match character {
            '-' | '_' => {}
            '\u{130}' => normalized.push('i'),
            other => normalized.extend(other.to_lowercase()),
        }
    }
    normalized
}

// ---------------------------------------------------------------------------------------------
// Go net/url pieces: query parsing/encoding, escaping, and enough of url.Parse / URL.String to
// redact a URL without changing anything else about it.

type RawValues = BTreeMap<Vec<u8>, Vec<Vec<u8>>>;

/// Go `url.ParseQuery` as used by `URL.Query()`: malformed pairs are dropped.
fn parse_raw_query(query: &str) -> RawValues {
    let mut values = RawValues::new();
    for pair in query.split('&') {
        if pair.is_empty() || pair.contains(';') {
            continue;
        }
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        let (Some(key), Some(value)) = (
            unescape(key, Encoding::QueryComponent),
            unescape(value, Encoding::QueryComponent),
        ) else {
            continue;
        };
        values.entry(key).or_default().push(value);
    }
    values
}

/// Go `url.Values.Encode`: keys sorted, each pair `QueryEscape`d.
fn encode_raw_values(values: &RawValues) -> String {
    let mut output = String::new();
    for (key, entries) in values {
        let key = escape(key, Encoding::QueryComponent);
        for value in entries {
            if !output.is_empty() {
                output.push('&');
            }
            output.push_str(&key);
            output.push('=');
            output.push_str(&escape(value, Encoding::QueryComponent));
        }
    }
    output
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Encoding {
    Path,
    UserPassword,
    QueryComponent,
    Fragment,
}

/// Go `shouldEscape` for the non-host modes.
fn should_escape(c: u8, mode: Encoding) -> bool {
    if c.is_ascii_alphanumeric() {
        return false;
    }
    match c {
        b'-' | b'_' | b'.' | b'~' => false,
        b'$' | b'&' | b'+' | b',' | b'/' | b':' | b';' | b'=' | b'?' | b'@' => match mode {
            Encoding::Path => c == b'?',
            Encoding::UserPassword => matches!(c, b'@' | b'/' | b'?' | b':'),
            Encoding::QueryComponent => true,
            Encoding::Fragment => false,
        },
        b'!' | b'(' | b')' | b'*' if mode == Encoding::Fragment => false,
        _ => true,
    }
}

/// Go `escape`.
fn escape(value: &[u8], mode: Encoding) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut output = String::with_capacity(value.len());
    for &byte in value {
        if !should_escape(byte, mode) {
            output.push(char::from(byte));
        } else if byte == b' ' && mode == Encoding::QueryComponent {
            output.push('+');
        } else {
            output.push('%');
            output.push(char::from(HEX[usize::from(byte >> 4)]));
            output.push(char::from(HEX[usize::from(byte & 0xf)]));
        }
    }
    output
}

/// Go `unescape` for the non-host modes; `None` for a malformed escape.
fn unescape(value: &str, mode: Encoding) -> Option<Vec<u8>> {
    let bytes = value.as_bytes();
    let mut output = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' => {
                let high = char::from(*bytes.get(index + 1)?).to_digit(16)?;
                let low = char::from(*bytes.get(index + 2)?).to_digit(16)?;
                output.push((high * 16 + low) as u8);
                index += 3;
            }
            b'+' if mode == Encoding::QueryComponent => {
                output.push(b' ');
                index += 1;
            }
            other => {
                output.push(other);
                index += 1;
            }
        }
    }
    Some(output)
}

/// Go `validEncoded`.
fn valid_encoded(value: &str, mode: Encoding) -> bool {
    value.bytes().all(|byte| {
        matches!(
            byte,
            b'!' | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
                | b':'
                | b'@'
                | b'['
                | b']'
                | b'%'
        ) || !should_escape(byte, mode)
    })
}

/// Go `URL.EscapedPath` / `EscapedFragment` after a redaction: `raw` is the original raw form
/// (Go keeps it as `RawPath`/`RawFragment` only when it differs from the default escaping), and
/// both the decoded and the raw form went through [`text`].
fn escaped_component(raw: &str, decoded: &[u8], redacted: &[u8], mode: Encoding) -> String {
    let default_raw = escape(decoded, mode) == raw;
    if !default_raw {
        let raw = text(raw);
        if valid_encoded(&raw, mode) && unescape(&raw, mode).as_deref() == Some(redacted) {
            return raw;
        }
    }
    if mode == Encoding::Path && redacted == b"*" {
        return "*".to_owned();
    }
    escape(redacted, mode)
}

struct UserInfo {
    has_password: bool,
}

/// Go `url.URL`, as far as redaction needs it. Unlike `http::Url` it keeps percent-escaped
/// bytes that are not UTF-8.
struct ParsedUrl<'a> {
    scheme: String,
    opaque: Option<&'a str>,
    user: Option<UserInfo>,
    host: String,
    omit_host: bool,
    raw_path: &'a str,
    path: Vec<u8>,
    force_query: bool,
    raw_query: &'a str,
    raw_fragment: &'a str,
    fragment: Vec<u8>,
}

impl<'a> ParsedUrl<'a> {
    /// Go `url.Parse` (not via request); `None` where Go returns an error.
    fn parse(raw: &'a str) -> Option<Self> {
        let (rest, raw_fragment) = raw.split_once('#').unwrap_or((raw, ""));
        let fragment = unescape(raw_fragment, Encoding::Fragment)?;
        if rest.bytes().any(|byte| byte < 0x20 || byte == 0x7f) {
            return None;
        }
        let mut parsed = ParsedUrl {
            scheme: String::new(),
            opaque: None,
            user: None,
            host: String::new(),
            omit_host: false,
            raw_path: "",
            path: Vec::new(),
            force_query: false,
            raw_query: "",
            raw_fragment,
            fragment,
        };
        if rest == "*" {
            parsed.raw_path = rest;
            parsed.path = b"*".to_vec();
            return Some(parsed);
        }
        let (scheme, mut rest) = split_scheme(rest)?;
        parsed.scheme = scheme.to_ascii_lowercase();
        if rest.ends_with('?') && rest.matches('?').count() == 1 {
            parsed.force_query = true;
            rest = &rest[..rest.len() - 1];
        } else if let Some((before, query)) = rest.split_once('?') {
            rest = before;
            parsed.raw_query = query;
        }
        if !rest.starts_with('/') {
            if !parsed.scheme.is_empty() {
                parsed.opaque = Some(rest);
                return Some(parsed);
            }
            if rest
                .split('/')
                .next()
                .is_some_and(|segment| segment.contains(':'))
            {
                return None;
            }
        }
        if (!parsed.scheme.is_empty() || !rest.starts_with("///")) && rest.starts_with("//") {
            let authority_and_path = &rest[2..];
            let (authority, path) = match authority_and_path.find('/') {
                Some(index) => authority_and_path.split_at(index),
                None => (authority_and_path, ""),
            };
            let (userinfo, host) = match authority.rfind('@') {
                Some(index) => (Some(&authority[..index]), &authority[index + 1..]),
                None => (None, authority),
            };
            if let Some(userinfo) = userinfo {
                if !valid_userinfo(userinfo) {
                    return None;
                }
                let (username, password) = match userinfo.split_once(':') {
                    Some((username, password)) => (username, Some(password)),
                    None => (userinfo, None),
                };
                unescape(username, Encoding::UserPassword)?;
                if let Some(password) = password {
                    unescape(password, Encoding::UserPassword)?;
                }
                parsed.user = Some(UserInfo {
                    has_password: password.is_some(),
                });
            }
            parsed.host = canonical_host(&parsed.scheme, host)?;
            rest = path;
        } else if !parsed.scheme.is_empty() && rest.starts_with('/') {
            parsed.omit_host = true;
        }
        parsed.raw_path = rest;
        parsed.path = unescape(rest, Encoding::Path)?;
        Some(parsed)
    }

    /// Go `redact.URL` followed by `URL.String`.
    fn redacted_string(&self) -> String {
        let mut output = String::new();
        if !self.scheme.is_empty() {
            output.push_str(&self.scheme);
            output.push(':');
        }
        if let Some(opaque) = self.opaque {
            output.push_str(&text(opaque));
        } else {
            let path = text_bytes(&self.path);
            let user = self.user.as_ref().map(|user| {
                let marker = escape(MARKER.as_bytes(), Encoding::UserPassword);
                if user.has_password {
                    format!("{marker}:{marker}")
                } else {
                    marker
                }
            });
            let has_authority = !self.host.is_empty() || user.is_some();
            if has_authority || (!self.scheme.is_empty() && !self.omit_host) {
                if has_authority || !path.is_empty() {
                    output.push_str("//");
                }
                if let Some(user) = &user {
                    output.push_str(user);
                    output.push('@');
                }
                output.push_str(&self.host);
            }
            let escaped = escaped_component(self.raw_path, &self.path, &path, Encoding::Path);
            if !escaped.is_empty() && !escaped.starts_with('/') && !self.host.is_empty() {
                output.push('/');
            }
            if output.is_empty()
                && let Some(colon) = escaped.find(':')
                && !escaped[..colon].contains('/')
            {
                output.push_str("./");
            }
            output.push_str(&escaped);
        }

        let mut query = parse_raw_query(self.raw_query);
        for (name, values) in query.iter_mut() {
            let sensitive = sensitive_query_name(&go_lossy(name));
            for value in values.iter_mut() {
                *value = if sensitive {
                    MARKER.as_bytes().to_vec()
                } else {
                    text_bytes(value)
                };
            }
        }
        let query = encode_raw_values(&query);
        if self.force_query || !query.is_empty() {
            output.push('?');
            output.push_str(&query);
        }
        let fragment = text_bytes(&self.fragment);
        if !fragment.is_empty() {
            output.push('#');
            output.push_str(&escaped_component(
                self.raw_fragment,
                &self.fragment,
                &fragment,
                Encoding::Fragment,
            ));
        }
        output
    }
}

/// Go `getScheme`; `None` for "missing protocol scheme".
fn split_scheme(raw: &str) -> Option<(&str, &str)> {
    for (index, byte) in raw.bytes().enumerate() {
        match byte {
            b'a'..=b'z' | b'A'..=b'Z' => {}
            b'0'..=b'9' | b'+' | b'-' | b'.' if index > 0 => {}
            b':' if index == 0 => return None,
            b':' => return Some((&raw[..index], &raw[index + 1..])),
            _ => return Some(("", raw)),
        }
    }
    Some(("", raw))
}

/// Go `validUserinfo`.
fn valid_userinfo(userinfo: &str) -> bool {
    userinfo.bytes().all(|byte| {
        byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b'-' | b'.'
                    | b'_'
                    | b':'
                    | b'~'
                    | b'!'
                    | b'$'
                    | b'&'
                    | b'\''
                    | b'('
                    | b')'
                    | b'*'
                    | b'+'
                    | b','
                    | b';'
                    | b'='
                    | b'%'
                    | b'@'
            )
    })
}

/// Go `parseHost` followed by the host escaping of `URL.String`; `None` where Go rejects it.
fn canonical_host(scheme: &str, host: &str) -> Option<String> {
    match host.rfind('[') {
        Some(0) => {
            let close = host.rfind(']')?;
            let port = &host[close + 1..];
            if !valid_optional_port(port) {
                return None;
            }
            let literal = &host[1..close];
            let (address, zone) = literal.split_at(literal.find("%25").unwrap_or(literal.len()));
            // Only an IPv6 address may be bracketed, and a zone must not be empty.
            address.parse::<std::net::Ipv6Addr>().ok()?;
            if zone == "%25" {
                return None;
            }
            Some(format!(
                "[{address}{}]{port}",
                canonical_host_part(zone, true)?
            ))
        }
        Some(_) => None,
        None => {
            // http and https allow a single colon; other schemes keep Go's historical leniency.
            let colon = if matches!(scheme, "http" | "https") {
                host.find(':')
            } else {
                host.rfind(':')
            };
            if colon.is_some_and(|colon| !valid_optional_port(&host[colon..])) {
                return None;
            }
            canonical_host_part(host, false)
        }
    }
}

/// Go `unescape` then `escape` in `encodeHost` (or `encodeZone`) mode.
fn canonical_host_part(part: &str, zone: bool) -> Option<String> {
    let allowed =
        |byte: u8| byte.is_ascii_alphanumeric() || b"-_.~!$&'()*+,;=:[]<>\"".contains(&byte);
    let bytes = part.as_bytes();
    let mut output = String::with_capacity(part.len());
    let mut index = 0;
    while index < bytes.len() {
        let mut byte = bytes[index];
        index += 1;
        if byte == b'%' {
            let high = char::from(*bytes.get(index)?).to_digit(16)?;
            let low = char::from(*bytes.get(index + 1)?).to_digit(16)?;
            index += 2;
            byte = (high * 16 + low) as u8;
            let valid = if zone {
                byte == b'%' || byte == b' ' || allowed(byte)
            } else {
                byte == b'%' || byte >= 0x80
            };
            if !valid {
                return None;
            }
        } else if byte < 0x80 && !allowed(byte) {
            return None;
        }
        if allowed(byte) {
            output.push(char::from(byte));
        } else {
            output.push_str(&format!("%{byte:02X}"));
        }
    }
    Some(output)
}

/// Go `validOptionalPort`.
fn valid_optional_port(port: &str) -> bool {
    port.is_empty()
        || port
            .strip_prefix(':')
            .is_some_and(|digits| digits.bytes().all(|byte| byte.is_ascii_digit()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::{Number, Value};

    const SYNTHETIC_JWT: &str =
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjMiLCJuYW1lIjoiSmFuZSJ9.c2lnbmF0dXJl";

    fn header_values(map: &[(String, String)], name: &str) -> Vec<String> {
        map.iter()
            .filter(|(key, _)| key == name)
            .map(|(_, value)| value.clone())
            .collect()
    }

    fn header(map: &[(String, String)], name: &str) -> String {
        header_values(map, name)
            .into_iter()
            .next()
            .unwrap_or_default()
    }

    fn pairs(entries: &[(&str, &str)]) -> Vec<(String, String)> {
        entries
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect()
    }

    fn values(pairs: &[(&str, &[&str])]) -> BTreeMap<String, Vec<String>> {
        pairs
            .iter()
            .map(|(key, entries)| {
                (
                    (*key).to_owned(),
                    entries.iter().map(|entry| (*entry).to_owned()).collect(),
                )
            })
            .collect()
    }

    fn parse_query(query: &str) -> BTreeMap<String, Vec<String>> {
        parse_raw_query(query)
            .iter()
            .map(|(key, entries)| (go_lossy(key), entries.iter().map(|v| go_lossy(v)).collect()))
            .collect()
    }

    fn encode_values(values: &BTreeMap<String, Vec<String>>) -> String {
        encode_raw_values(
            &values
                .iter()
                .map(|(key, entries)| {
                    let entries = entries.iter().map(|v| v.clone().into_bytes()).collect();
                    (key.clone().into_bytes(), entries)
                })
                .collect(),
        )
    }

    /// The query of a URL string, as Go `URL.Query()` decodes it.
    fn query(url: &str) -> BTreeMap<String, Vec<String>> {
        let without_fragment = url.split('#').next().unwrap_or_default();
        parse_query(
            without_fragment
                .split_once('?')
                .map_or("", |(_, query)| query),
        )
    }

    fn query_get(url: &str, key: &str) -> String {
        query(url)
            .get(key)
            .and_then(|entries| entries.first().cloned())
            .unwrap_or_default()
    }

    /// Go `URL.User`: the decoded (username, password) of a URL string.
    fn userinfo(url: &str) -> Option<(String, Option<String>)> {
        let authority = url.split_once("//")?.1.split('/').next()?;
        let (userinfo, _) = authority.rsplit_once('@')?;
        let (username, password) = match userinfo.split_once(':') {
            Some((username, password)) => (username, Some(password)),
            None => (userinfo, None),
        };
        Some((
            go_lossy(&unescape(username, Encoding::UserPassword)?),
            password
                .and_then(|password| unescape(password, Encoding::UserPassword))
                .map(|p| go_lossy(&p)),
        ))
    }

    fn decode_object(bytes: &[u8]) -> Value {
        let value = crate::json::parse(bytes).unwrap();
        assert!(value.as_object().is_some(), "not an object: {value}");
        value
    }

    fn at<'a>(value: &'a Value, key: &str) -> &'a Value {
        value.get(key).unwrap_or(&Value::Null)
    }

    fn contains(haystack: &[u8], needle: &[u8]) -> bool {
        haystack
            .windows(needle.len())
            .any(|window| window == needle)
    }

    fn count(haystack: &[u8], needle: &[u8]) -> usize {
        haystack
            .windows(needle.len())
            .filter(|window| *window == needle)
            .count()
    }

    fn first_line_with_prefix(input: &[u8], prefix: &[u8]) -> Option<Vec<u8>> {
        input.split(|&byte| byte == b'\n').find_map(|line| {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            line.starts_with(prefix).then(|| line.to_vec())
        })
    }

    fn line_endings(input: &[u8]) -> String {
        let mut endings = String::new();
        for (index, &value) in input.iter().enumerate() {
            if value != b'\n' {
                continue;
            }
            if index > 0 && input[index - 1] == b'\r' {
                endings.push('R');
            } else {
                endings.push('N');
            }
        }
        endings
    }

    #[test]
    fn headers_returns_redacted_clone() {
        let sensitive_names = [
            "Authorization",
            "proxy-authorization",
            "COOKIE",
            "Set-Cookie",
            "X-API-Key",
            "API-Key",
            "X-Auth-Token",
            "X-Access-Token",
            "Refresh-Token",
            "ID-Token",
            "ChatGPT-Account-ID",
            "OpenAI-Account-ID",
            "X-OpenAI-Account-ID",
            "X-Client-Secret",
        ];
        let mut source: Vec<(String, String)> = Vec::new();
        for name in sensitive_names {
            source.push((name.to_owned(), "synthetic-secret-one".to_owned()));
            source.push((name.to_owned(), "synthetic-secret-two".to_owned()));
        }
        source.extend(pairs(&[
            ("X-Trace", "trace-value"),
            ("X-Safe-JWT", SYNTHETIC_JWT),
            ("X-Authorization-Mode", "oauth"),
            ("Cookie-Policy", "strict"),
            ("X-API-Key-Hint", "configured"),
        ]));
        let original = source.clone();

        let mut got = headers(&source);

        assert_eq!(source, original, "headers mutated source");
        for name in sensitive_names {
            assert_eq!(
                header_values(&got, name),
                vec![MARKER, MARKER],
                "header {name:?}: want markers preserving value count"
            );
        }
        assert!(
            header(&got, "X-Trace") == "trace-value"
                && header(&got, "X-Authorization-Mode") == "oauth"
                && header(&got, "Cookie-Policy") == "strict"
                && header(&got, "X-API-Key-Hint") == "configured",
            "benign headers changed: {got:?}"
        );
        assert_eq!(
            header(&got, "X-Safe-JWT"),
            MARKER,
            "JWT under nonsensitive header"
        );

        for (name, value) in &mut got {
            if name == "X-Trace" {
                *value = "changed".to_owned();
            }
        }
        assert_eq!(
            header(&source, "X-Trace"),
            "trace-value",
            "headers shares values with source"
        );
    }

    #[test]
    fn headers_empty_preserved() {
        // Go's nil-header case: an empty header list stays empty.
        assert!(headers(&[]).is_empty());
    }

    #[test]
    fn url_returns_redacted_clone() {
        let values = values(&[
            ("access_token", &["access-secret"]),
            ("REFRESH-TOKEN", &["refresh-secret"]),
            ("id_token", &["id-secret"]),
            ("token", &["generic-secret"]),
            ("code", &["oauth-code"]),
            ("state", &["oauth-state"]),
            ("api_key", &["api-secret"]),
            ("account-id", &["account-secret"]),
            ("chatgpt_account_id", &["chatgpt-secret"]),
            ("openai-account-id", &["openai-secret"]),
            ("safe_bearer", &["Bearer plaintext-secret"]),
            ("safe_jwt", &[SYNTHETIC_JWT]),
            ("token_count", &["42"]),
            ("state_name", &["Ohio"]),
            ("code_model", &["gpt"]),
            ("account_id_hint", &["configured"]),
            (
                "benign_dotted_versions",
                &["1.2.3", "127.0.0.1", "alpha.beta.gamma"],
            ),
        ]);
        let source = format!(
            "https://client:password-secret@example.test/responses?{}#trace",
            encode_values(&values)
        );
        let original = source.clone();

        let got = url(&source);

        assert!(
            source == original && query_get(&source, "access_token") == "access-secret",
            "url mutated source"
        );
        for key in [
            "access_token",
            "REFRESH-TOKEN",
            "id_token",
            "token",
            "code",
            "state",
            "api_key",
            "account-id",
            "chatgpt_account_id",
            "openai-account-id",
        ] {
            assert_eq!(query_get(&got, key), MARKER, "query {key:?}");
        }
        assert_eq!(query_get(&got, "safe_bearer"), format!("Bearer {MARKER}"));
        assert_eq!(query_get(&got, "safe_jwt"), MARKER);
        for (key, want) in [
            ("token_count", "42"),
            ("state_name", "Ohio"),
            ("code_model", "gpt"),
            ("account_id_hint", "configured"),
        ] {
            assert_eq!(query_get(&got, key), want, "benign query {key:?}");
        }
        assert_eq!(
            query(&got)["benign_dotted_versions"],
            vec!["1.2.3", "127.0.0.1", "alpha.beta.gamma"]
        );
        let (username, password) = userinfo(&got).expect("userinfo kept");
        assert_eq!(password.as_deref(), Some(MARKER), "URL password");
        assert_eq!(username, MARKER, "URL username");
        assert_eq!(
            got.split('?').next().unwrap(),
            "https://%3Credacted%3E:%3Credacted%3E@example.test/responses"
        );
        assert!(got.ends_with("#trace"));
    }

    #[test]
    fn url_without_credentials_or_query_is_preserved() {
        // Go's nil-URL case has no string counterpart; the nearest is a URL with
        // nothing to redact, which must round-trip unchanged.
        for source in [
            "https://example.test/responses",
            "",
            "/relative/path",
            "mailto:x",
        ] {
            assert_eq!(url(source), source);
        }
    }

    #[test]
    fn url_redacts_email_password_and_code_verifier_query() {
        let encoded = encode_values(&values(&[
            ("email", &["user@example.com"]),
            ("password", &["secret"]),
            ("code_verifier", &["pkce-secret"]),
        ]));
        let source = format!("https://example.test/?{encoded}");

        let got = url(&source);

        for key in ["email", "password", "code_verifier"] {
            assert_eq!(query_get(&got, key), MARKER, "query {key:?}");
        }
        assert_eq!(query_get(&source, "email"), "user@example.com");
    }

    #[test]
    fn json_redacts_sensitive_fields_recursively() {
        let input = format!(
            r#"{{
            "access_token":"access-secret",
            "REFRESH-TOKEN":"refresh-secret",
            "Id_Token":"id-secret",
            "api-key":["one",{{"two":"three"}}],
            "cookie":{{"session":"cookie-secret"}},
            "nested":[
                {{"Authorization":"Bearer auth-secret","account-id":{{"deep":"account-secret"}}}},
                {{"e-mail":"人@example.test","safe":null}}
            ],
            "safe":{{
                "email_verified":true,
                "api_key_hint":"configured",
                "authorization_mode":"oauth",
                "account_identity":"public",
                "client_secret_hint":"configured",
                "token_count":3,
                "message":"Hello, 世界",
                "jwt":"{SYNTHETIC_JWT}",
                "bearer":"prefix Bearer plaintext-secret suffix",
                "version":"1.2.3",
                "ip":"127.0.0.1",
                "dotted":"alpha.beta.gamma"
            }}
        }}"#
        );
        let input = input.into_bytes();
        let original = input.clone();

        let got = json(&input).unwrap();
        assert_eq!(input, original, "json mutated input");
        assert!(crate::json::is_valid(&got), "invalid JSON: {got:?}");
        for secret in [
            "access-secret",
            "refresh-secret",
            "id-secret",
            "cookie-secret",
            "auth-secret",
            "account-secret",
            "人@example.test",
            SYNTHETIC_JWT,
            "plaintext-secret",
        ] {
            assert!(
                !contains(&got, secret.as_bytes()),
                "output contains synthetic secret {secret:?}: {}",
                String::from_utf8_lossy(&got)
            );
        }

        let decoded = decode_object(&got);
        for key in [
            "access_token",
            "REFRESH-TOKEN",
            "Id_Token",
            "api-key",
            "cookie",
        ] {
            assert_eq!(at(&decoded, key).as_str(), Some(MARKER), "field {key:?}");
        }
        let nested = at(&decoded, "nested").as_array().unwrap();
        assert_eq!(at(&nested[0], "Authorization").as_str(), Some(MARKER));
        assert_eq!(at(&nested[0], "account-id").as_str(), Some(MARKER));
        assert_eq!(at(&nested[1], "e-mail").as_str(), Some(MARKER));
        let safe = at(&decoded, "safe");
        let bearer = format!("prefix Bearer {MARKER} suffix");
        let want: [(&str, Value); 12] = [
            ("email_verified", Value::Bool(true)),
            ("api_key_hint", "configured".into()),
            ("authorization_mode", "oauth".into()),
            ("account_identity", "public".into()),
            ("client_secret_hint", "configured".into()),
            ("token_count", Value::Number(Number::from(3i64))),
            ("message", "Hello, 世界".into()),
            ("jwt", MARKER.into()),
            ("bearer", bearer.as_str().into()),
            ("version", "1.2.3".into()),
            ("ip", "127.0.0.1".into()),
            ("dotted", "alpha.beta.gamma".into()),
        ];
        for (key, want) in want {
            assert_eq!(at(safe, key), &want, "safe[{key:?}]");
        }
    }

    #[test]
    fn json_redacts_every_sensitive_value_type() {
        let input = br#"{"access-token":null,"refresh_token":false,"id-token":123,"auth_token":"auth-secret","session_token":"session-secret","token":"generic-secret","authorization":[1,2],"api_key":{"nested":true},"client_secret":"client-secret","cookie":"","account_id":0,"email":null}"#;
        let decoded = decode_object(&json(input).unwrap());
        let fields = decoded.as_object().unwrap();
        assert_eq!(fields.len(), 12);
        for (key, value) in fields.iter() {
            assert_eq!(value.as_str(), Some(MARKER), "field {key:?}");
        }
    }

    #[test]
    fn sensitive_name_covers_oauth_credentials_but_not_backend_error_code() {
        for name in [
            "code_verifier",
            "authorization_code",
            "device_auth_id",
            "user_code",
            "openai_access_token",
            "client-secret",
            "password",
            "encrypted_content",
        ] {
            assert!(sensitive_name(name), "sensitive_name({name:?}) = false");
        }
        for name in ["code", "error_code", "token_count", "client_secret_hint"] {
            assert!(!sensitive_name(name), "sensitive_name({name:?}) = true");
        }
    }

    #[test]
    fn json_redacts_password() {
        let decoded = decode_object(&json(br#"{"password":"x","safe":"ok"}"#).unwrap());
        assert_eq!(at(&decoded, "password").as_str(), Some(MARKER));
        assert_eq!(at(&decoded, "safe").as_str(), Some("ok"));
    }

    #[test]
    fn json_and_sse_redact_encrypted_content_on_reasoning_item() {
        let input = r#"{"type":"reasoning","id":"rs_1","encrypted_content":"gAAAAA-ciphertext-blob","summary":[]}"#;

        let got = json(input.as_bytes()).unwrap();
        let decoded = decode_object(&got);
        assert_eq!(at(&decoded, "encrypted_content").as_str(), Some(MARKER));
        assert!(
            at(&decoded, "type").as_str() == Some("reasoning")
                && at(&decoded, "id").as_str() == Some("rs_1"),
            "reasoning envelope changed: {decoded}"
        );
        assert!(!contains(&got, b"gAAAAA-ciphertext-blob"));

        let redacted =
            sse(format!("event: response.output_item.done\ndata: {input}\n\n").as_bytes());
        assert!(!contains(&redacted, b"gAAAAA-ciphertext-blob"));
        assert!(contains(
            &redacted,
            format!(r#""encrypted_content":"{MARKER}""#).as_bytes()
        ));
    }

    #[test]
    fn json_redacts_oauth_credential_names_and_preserves_backend_error_code() {
        let input = br#"{"code_verifier":"verifier-secret","authorization_code":"authorization-secret","device_auth_id":"device-secret","user_code":"user-secret","error":{"code":"refresh_token_expired"}}"#;
        let got = json(input).unwrap();
        for secret in [
            "verifier-secret",
            "authorization-secret",
            "device-secret",
            "user-secret",
        ] {
            assert!(
                !contains(&got, secret.as_bytes()),
                "output contains {secret:?}"
            );
        }
        assert!(contains(&got, br#""code":"refresh_token_expired""#));
    }

    #[test]
    fn json_redacts_compound_sensitive_field_names() {
        let input = br#"{
            "openai_client_secret":"client-secret",
            "x_chatgpt_account_id":{"nested":"account-secret"},
            "x_api_key":["api-secret"],
            "x_authorization":"opaque-secret",
            "safe":{
                "openai_client_secret_hint":"configured",
                "x_chatgpt_account_id_hint":"configured",
                "x_api_key_hint":"configured",
                "x_authorization_mode":"oauth",
                "x_token_count":4
            }
        }"#;
        let decoded = decode_object(&json(input).unwrap());
        for key in [
            "openai_client_secret",
            "x_chatgpt_account_id",
            "x_api_key",
            "x_authorization",
        ] {
            assert_eq!(at(&decoded, key).as_str(), Some(MARKER), "field {key:?}");
        }
        let want_safe = crate::json::parse(
            r#"{"openai_client_secret_hint":"configured","x_api_key_hint":"configured","x_authorization_mode":"oauth","x_chatgpt_account_id_hint":"configured","x_token_count":4}"#,
        )
        .unwrap();
        let mut got_safe = at(&decoded, "safe").as_object().unwrap().clone();
        let mut want_safe = want_safe.as_object().unwrap().clone();
        got_safe.sort_keys();
        want_safe.sort_keys();
        assert_eq!(got_safe, want_safe, "benign compound fields changed");
    }

    #[test]
    fn url_redacts_compound_sensitive_query_names() {
        let encoded = encode_values(&values(&[
            ("openai_client_secret", &["client-secret"]),
            ("x_chatgpt_account_id", &["account-secret"]),
            ("x_api_key", &["api-secret"]),
            ("x_authorization", &["opaque-secret"]),
            ("openai_client_secret_hint", &["configured"]),
            ("x_chatgpt_account_id_hint", &["configured"]),
            ("x_api_key_hint", &["configured"]),
            ("x_authorization_mode", &["oauth"]),
            ("x_token_count", &["4"]),
        ]));
        let source = format!("https://example.test?{encoded}");
        let original = source.clone();

        let got = url(&source);

        assert_eq!(source, original, "url mutated source");
        for key in [
            "openai_client_secret",
            "x_chatgpt_account_id",
            "x_api_key",
            "x_authorization",
        ] {
            assert_eq!(query_get(&got, key), MARKER, "query {key:?}");
        }
        for (key, want) in [
            ("openai_client_secret_hint", "configured"),
            ("x_chatgpt_account_id_hint", "configured"),
            ("x_api_key_hint", "configured"),
            ("x_authorization_mode", "oauth"),
            ("x_token_count", "4"),
        ] {
            assert_eq!(query_get(&got, key), want, "benign query {key:?}");
        }
    }

    #[test]
    fn json_rejects_malformed_input_without_fake_output() {
        for input in [
            &br#"{"access_token":"synthetic""#[..],
            &br#"{"safe":true} trailing"#[..],
            &b""[..],
        ] {
            assert!(json(input).is_err(), "json({input:?}) error = nil");
        }
        assert_eq!(
            json(br#"{"safe":true} trailing"#).unwrap_err().to_string(),
            "decode JSON for redaction: trailing data: invalid character 'a' in literal true (expecting 'u')"
        );
        assert_eq!(
            json(b"{} {}").unwrap_err().to_string(),
            "decode JSON for redaction: trailing JSON value"
        );
        assert_eq!(
            json(b"").unwrap_err().to_string(),
            "decode JSON for redaction: EOF"
        );
    }

    #[test]
    fn text_redacts_openai_and_anthropic_style_api_keys() {
        for key in [
            "sk-abcdefghijklmnopqrstuvwxyz123456",
            "sk-proj-abcdefghijklmnopqrstuvwxyz123456",
            "sk-ant-abcdefghijklmnopqrstuvwxyz123456",
        ] {
            let input = format!("prefix {key} suffix");
            let got = text(&input);
            assert!(!got.contains(key), "text({input:?}) still contains API key");
            assert_eq!(got, format!("prefix {MARKER} suffix"));
        }
    }

    #[test]
    fn text_redacts_openai_api_key_assignments() {
        let tests = [
            (
                "env assignment",
                "OPENAI_API_KEY=secret-value".to_owned(),
                format!("OPENAI_API_KEY={MARKER}"),
            ),
            (
                "json field",
                r#"{"OPENAI_API_KEY":"secret-value","message":"safe"}"#.to_owned(),
                format!(r#"{{"OPENAI_API_KEY":"{MARKER}","message":"safe"}}"#),
            ),
        ];
        for (name, input, want) in tests {
            assert_eq!(text(&input), want, "{name}");
        }
    }

    #[test]
    fn headers_redacts_location_and_referer_as_urls() {
        let source = pairs(&[
            (
                "Location",
                "https://example.test/callback?code=oauth-code&safe=ok",
            ),
            (
                "Referer",
                "https://example.test/from?code=referer-code&state=oauth-state",
            ),
            ("X-Trace", "https://example.test/from?code=should-remain"),
        ]);
        let original = source.clone();

        let got = headers(&source);

        assert_eq!(source, original, "headers mutated source");
        let location = header(&got, "Location");
        assert!(
            ParsedUrl::parse(&location).is_some(),
            "redacted Location is not a URL"
        );
        assert_eq!(query_get(&location, "code"), MARKER);
        assert_eq!(query_get(&location, "safe"), "ok");
        assert!(!location.contains("oauth-code"));

        let referer = header(&got, "Referer");
        assert!(
            ParsedUrl::parse(&referer).is_some(),
            "redacted Referer is not a URL"
        );
        assert_eq!(query_get(&referer, "code"), MARKER);
        assert_eq!(query_get(&referer, "state"), MARKER);
        assert!(!referer.contains("referer-code") && !referer.contains("oauth-state"));

        assert_eq!(
            header(&got, "X-Trace"),
            "https://example.test/from?code=should-remain",
            "nonsensitive header treated as URL"
        );
    }

    #[test]
    fn headers_redacts_relative_location() {
        let got = headers(&pairs(&[("location", "/callback?code=oauth-code&safe=ok")]));
        assert_eq!(
            header(&got, "location"),
            "/callback?code=%3Credacted%3E&safe=ok"
        );
    }

    #[test]
    fn url_matches_go_string_forms() {
        for (input, want) in [
            (
                "https://u@h.test/p?a=1&a=2&b=c#f",
                "https://%3Credacted%3E@h.test/p?a=1&a=2&b=c#f",
            ),
            ("https://h.test/x?", "https://h.test/x?"),
            (
                "https://h.test/a%2Fb?token=x",
                "https://h.test/a%2Fb?token=%3Credacted%3E",
            ),
            ("https://h.test/a b", "https://h.test/a%20b"),
            ("https://h.test/x#", "https://h.test/x"),
            ("https://h.test/x?q=%zz", "https://h.test/x"),
            (
                "https://h.test/~/.codex/auth.json",
                "https://h.test/%3Credacted%3E",
            ),
            (
                "https://h.test:bad/x?token=t",
                "https://h.test:bad/x?token=<redacted>",
            ),
        ] {
            assert_eq!(url(input), want, "url({input:?})");
        }
    }

    #[test]
    fn text_redacts_bearers_and_jwts_without_corrupting_benign_dots() {
        let m = MARKER;
        let tests: Vec<(&str, String, String)> = vec![
            (
                "bearer",
                "Authorization: Bearer synthetic-token".into(),
                format!("Authorization: Bearer {m}"),
            ),
            (
                "case insensitive bearer",
                "bEaReR\tsynthetic-token".into(),
                format!("bEaReR\t{m}"),
            ),
            (
                "JWT",
                format!("token={SYNTHETIC_JWT}"),
                format!("token={m}"),
            ),
            (
                "multiple",
                format!("{SYNTHETIC_JWT} then Bearer other-secret"),
                format!("{m} then Bearer {m}"),
            ),
            (
                "structured plaintext",
                "access_token=synthetic account-id: account-secret".into(),
                format!("access_token={m} account-id: {m}"),
            ),
            (
                "generic token plaintext",
                "token=synthetic token_count=12".into(),
                format!("token={m} token_count=12"),
            ),
            (
                "password plaintext",
                "password=secret".into(),
                format!("password={m}"),
            ),
            (
                "code verifier plaintext",
                "code_verifier=pkce-secret".into(),
                format!("code_verifier={m}"),
            ),
            (
                "quoted structured plaintext",
                r#"{"api_key":"synthetic","message":"safe"}"#.into(),
                format!(r#"{{"api_key":"{m}","message":"safe"}}"#),
            ),
            (
                "versions and IPs",
                "versions 1.2.3 and 10.20.30.40".into(),
                "versions 1.2.3 and 10.20.30.40".into(),
            ),
            (
                "ordinary dotted words",
                "alpha.beta.gamma package.name and bearer".into(),
                "alpha.beta.gamma package.name and bearer".into(),
            ),
            (
                "auth json path",
                "read auth: open /Users/example/.codex/auth.json: no such file".into(),
                format!("read auth: open {m}: no such file"),
            ),
            (
                "home auth json",
                "credentials in ~/.codex/auth.json first".into(),
                format!("credentials in {m} first"),
            ),
            (
                "models cache path",
                "open /var/tmp/models_cache.json: permission denied".into(),
                format!("open {m}: permission denied"),
            ),
            (
                "Clodex models cache path",
                "open /var/tmp/models_cache.clodex.json: permission denied".into(),
                format!("open {m}: permission denied"),
            ),
            (
                "similarly named text",
                "token_count=12 authorization_mode=oauth api_key_hint=set client_secret_hint=set"
                    .into(),
                "token_count=12 authorization_mode=oauth api_key_hint=set client_secret_hint=set"
                    .into(),
            ),
            ("unicode", "Hello 世界".into(), "Hello 世界".into()),
        ];
        for (name, input, want) in tests {
            assert_eq!(text(&input), want, "{name}");
        }
    }

    #[test]
    fn sse_redacts_json_and_plaintext_while_retaining_framing() {
        let input = format!(
            "event: response.output_text.delta\r\n\
             id: 7\r\n\
             data: {{\"delta\":\"Hello 世界\",\"access_token\":\"json-secret\",\"nested\":{{\"email\":\"人@example.test\"}}}}\r\n\
             \r\n\
             : comment Bearer comment-secret\n\
             data: Bearer plaintext-secret\n\
             \n\
             data: access_token=structured-secret\n\
             \n\
             data: {SYNTHETIC_JWT}\n\
             \n"
        )
        .into_bytes();
        let original = input.clone();

        let got = sse(&input);

        assert_eq!(input, original, "sse mutated input");
        for secret in [
            "json-secret",
            "人@example.test",
            "comment-secret",
            "plaintext-secret",
            "structured-secret",
            SYNTHETIC_JWT,
        ] {
            assert!(
                !contains(&got, secret.as_bytes()),
                "SSE contains synthetic secret {secret:?}"
            );
        }
        let shown = String::from_utf8_lossy(&got);
        assert!(
            contains(&got, b"event: response.output_text.delta\r\nid: 7\r\n"),
            "{shown}"
        );
        assert!(
            contains(
                &got,
                format!("\r\n\r\n: comment Bearer {MARKER}\ndata: Bearer {MARKER}\n\n").as_bytes()
            ),
            "{shown}"
        );
        assert!(
            contains(&got, format!("data: access_token={MARKER}\n\n").as_bytes()),
            "{shown}"
        );
        assert!(
            got.ends_with(format!("data: {MARKER}\n\n").as_bytes()),
            "{shown}"
        );
        let data_line = first_line_with_prefix(&got, b"data: {").expect("JSON data line");
        assert!(
            crate::json::is_valid(&data_line[b"data: ".len()..]),
            "SSE JSON data is invalid"
        );
        assert_eq!(line_endings(&got), line_endings(&input));
    }

    #[test]
    fn sse_redacts_structured_fields_across_data_lines() {
        let input = b"event: response.completed\r\ndata: {\r\ndata: \"encrypted_content\":\r\ndata: \"synthetic-ciphertext\",\r\ndata: \"type\":\"response.completed\"}\r\n\r\n";
        let got = sse(input);
        assert!(
            !contains(&got, b"synthetic-ciphertext")
                && contains(&got, br#""encrypted_content":"<redacted>""#)
                && line_endings(&got) == line_endings(input),
            "redacted SSE did not preserve sanitized event and framing: {}",
            String::from_utf8_lossy(&got)
        );
    }

    #[test]
    fn json_fuzz_seeds() {
        // Go FuzzJSON seed corpus with the fuzz property checks.
        for input in [
            &b"null"[..],
            r#"{"access_token":"synthetic","nested":[{"email":"人@example.test"}]}"#.as_bytes(),
            br#"{"token":"synthetic","auth_token":"synthetic","session_token":"synthetic","client_secret":"synthetic"}"#,
            format!(r#"{{"safe":"{SYNTHETIC_JWT}"}}"#).as_bytes(),
            br#"{"safe":"Bearer synthetic"}"#,
            br#"{"malformed":"#,
            b"\xff\x00",
        ] {
            let original = input.to_vec();
            let got = json(input);
            assert_eq!(input, &original[..], "json mutated fuzz input");
            match got {
                Err(error) => assert!(
                    !crate::json::is_valid(input),
                    "json rejected valid input {input:?}: {error}"
                ),
                Ok(output) => assert!(crate::json::is_valid(&output), "invalid output for {input:?}"),
            }
        }
    }

    #[test]
    fn text_fuzz_seeds() {
        // Go FuzzText seed corpus with the idempotence property.
        for input in [
            String::new(),
            "Hello 世界".to_owned(),
            "Bearer synthetic-token".to_owned(),
            "token=synthetic client_secret=synthetic".to_owned(),
            SYNTHETIC_JWT.to_owned(),
            "1.2.3 127.0.0.1 alpha.beta.gamma".to_owned(),
            format!("two {SYNTHETIC_JWT} Bearer synthetic-token"),
        ] {
            let got = text(&input);
            assert_eq!(text(&got), got, "text is not idempotent for {input:?}");
        }
    }

    #[test]
    fn sse_hides_secrets_split_across_events() {
        let input = b"data: {\"type\":\"response.output_text.delta\",\"delta\":\"Bearer \"}\n\n\
data: {\"type\":\"response.output_text.delta\",\"delta\":\"private-value\"}\n\n\
data: {\"type\":\"response.function_call_arguments.delta\",\"delta\":\"private-argument\"}\n\n";
        let got = sse(input);
        assert!(
            !contains(&got, b"private-")
                && count(&got, MARKER.as_bytes()) == 3
                && contains(&got, b"response.function_call_arguments.delta"),
            "unexpected stream diagnostic: {}",
            String::from_utf8_lossy(&got)
        );
    }

    #[test]
    fn text_credential_forms() {
        for input in [
            "Authorization: Basic cHJpdmF0ZQ==",
            "Cookie: first=one; second=two",
            "contact user@example.test",
            "authorization_code=code-value",
            "device_auth_id=device-value",
            "encrypted_content=cipher-value",
            "account_id=acct-value",
        ] {
            let got = text(input);
            assert!(
                got.ends_with(MARKER) && !got.contains("two"),
                "unredacted {got:?}"
            );
        }
    }

    #[test]
    fn json_hides_media_and_signed_urls() {
        let got = json(br#"{"input":[{"image_url":"data:image/png;base64,cHJpdmF0ZQ=="},{"file_url":"https://example.test/file?sig=private"},{"file_data":"data:application/pdf;base64,cHJpdmF0ZQ=="},{"audio_url":"private"}]}"#).unwrap();
        assert!(
            count(&got, MARKER.as_bytes()) == 4
                && !contains(&got, b"private")
                && !contains(&got, b"base64"),
            "media still present: {}",
            String::from_utf8_lossy(&got)
        );
    }

    #[test]
    fn json_output_matches_go_encoding() {
        // Go writes map keys sorted, keeps json.Number literals, does not
        // escape HTML, and the last duplicate key wins.
        let got = json(br#"{"z":1.50,"a":"<b>&","a":"second","n":[1e3,null]}"#).unwrap();
        assert_eq!(got, br#"{"a":"second","n":[1e3,null],"z":1.50}"#);
    }

    #[test]
    fn query_helpers_match_go() {
        let parsed = parse_query("b=2&a=x+y&a=%41;bad=1&c=%zz&&d");
        assert_eq!(
            parsed,
            values(&[("a", &["x y"]), ("b", &["2"]), ("d", &[""])])
        );
        assert_eq!(
            encode_values(&values(&[("k y", &["a&b", "é~"])])),
            "k+y=a%26b&k+y=%C3%A9~"
        );
    }
}
