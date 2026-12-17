//! Go `mime.ParseMediaType` and `http.DetectContentType`.

use std::collections::BTreeMap;
use std::fmt;

use super::headers::is_token_byte;

/// Error from [`parse_media_type`], with Go's message text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaTypeError {
    pub message: String,
    /// Go returns the media type alongside `ErrInvalidMediaParameter`.
    pub media_type: String,
}

impl fmt::Display for MediaTypeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for MediaTypeError {}

/// Go `mime.ParseMediaType`: the lower-cased media type and its parameters
/// (names lower-cased). RFC 2231 extended parameters (`name*=`) are returned
/// under their literal names rather than decoded.
pub fn parse_media_type(value: &str) -> Result<(String, BTreeMap<String, String>), MediaTypeError> {
    let fail = |message: &str, media_type: &str| MediaTypeError {
        message: message.to_string(),
        media_type: media_type.to_string(),
    };
    let (base, mut rest) = match value.find(';') {
        Some(i) => value.split_at(i),
        None => (value, ""),
    };
    let media_type = base.trim().to_lowercase();
    check_disposition(&media_type).map_err(|message| fail(message, ""))?;
    let mut params = BTreeMap::new();
    loop {
        rest = rest.trim_start();
        if rest.is_empty() {
            return Ok((media_type, params));
        }
        let Some((name, param, after)) = consume_param(rest) else {
            if rest.trim() == ";" {
                return Ok((media_type, params)); // Trailing semicolon.
            }
            return Err(fail("mime: invalid media parameter", &media_type));
        };
        if params.get(&name).is_some_and(|old| *old != param) {
            return Err(fail("mime: duplicate parameter name", ""));
        }
        params.insert(name, param);
        rest = after;
    }
}

fn token(s: &str) -> (&str, &str) {
    s.split_at(s.bytes().take_while(|b| is_token_byte(*b)).count())
}

fn check_disposition(s: &str) -> Result<(), &'static str> {
    let (kind, rest) = token(s);
    if kind.is_empty() {
        return Err("mime: no media type");
    }
    if rest.is_empty() {
        return Ok(());
    }
    let Some(rest) = rest.strip_prefix('/') else {
        return Err("mime: expected slash after first token");
    };
    let (subtype, rest) = token(rest);
    if subtype.is_empty() {
        return Err("mime: expected token after slash");
    }
    if !rest.is_empty() {
        return Err("mime: unexpected content after media subtype");
    }
    Ok(())
}

fn consume_param(s: &str) -> Option<(String, String, &str)> {
    let rest = s.strip_prefix(';')?.trim_start();
    let (name, rest) = token(rest);
    let rest = rest.trim_start().strip_prefix('=')?.trim_start();
    if name.is_empty() {
        return None;
    }
    let (value, rest) = consume_value(rest)?;
    Some((name.to_lowercase(), value, rest))
}

fn consume_value(s: &str) -> Option<(String, &str)> {
    let Some(quoted) = s.strip_prefix('"') else {
        let (value, rest) = token(s);
        return (!value.is_empty()).then(|| (value.to_string(), rest));
    };
    let mut out = String::new();
    let mut chars = quoted.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        match c {
            '"' => return Some((out, &quoted[i + 1..])),
            '\r' | '\n' => return None,
            // Only escaped specials are unescaped, so a bare Windows path
            // like "C:\dev" survives, as in Go.
            '\\' => match chars.peek() {
                Some(&(_, next)) if "()<>@,;:\\\"/[]?=".contains(next) => {
                    out.push(next);
                    chars.next();
                }
                _ => out.push(c),
            },
            _ => out.push(c),
        }
    }
    None
}

/// Go `http.DetectContentType` for the common signatures: HTML, XML, PDF,
/// images, archives, text and the binary fallback.
pub fn detect_content_type(data: &[u8]) -> &'static str {
    const HTML: &[&str] = &[
        "<!DOCTYPE HTML",
        "<HTML",
        "<HEAD",
        "<SCRIPT",
        "<IFRAME",
        "<H1",
        "<DIV",
        "<FONT",
        "<TABLE",
        "<A",
        "<STYLE",
        "<TITLE",
        "<B",
        "<BODY",
        "<BR",
        "<P",
        "<!--",
    ];
    const EXACT: &[(&[u8], &str)] = &[
        (b"%PDF-", "application/pdf"),
        (b"%!PS-Adobe-", "application/postscript"),
        (b"\xFE\xFF", "text/plain; charset=utf-16be"),
        (b"\xFF\xFE", "text/plain; charset=utf-16le"),
        (b"\xEF\xBB\xBF", "text/plain; charset=utf-8"),
        (b"GIF87a", "image/gif"),
        (b"GIF89a", "image/gif"),
        (b"\x89PNG\x0D\x0A\x1A\x0A", "image/png"),
        (b"\xFF\xD8\xFF", "image/jpeg"),
        (b"PK\x03\x04", "application/zip"),
        (b"\x1F\x8B\x08", "application/x-gzip"),
        (b"\0asm", "application/wasm"),
    ];
    let data = &data[..data.len().min(512)];
    let trimmed = data.trim_ascii_start();
    for tag in HTML {
        if trimmed.len() > tag.len()
            && trimmed[..tag.len()].eq_ignore_ascii_case(tag.as_bytes())
            && matches!(trimmed[tag.len()], b' ' | b'>')
        {
            return "text/html; charset=utf-8";
        }
    }
    if trimmed.starts_with(b"<?xml") {
        return "text/xml; charset=utf-8";
    }
    if let Some((_, kind)) = EXACT.iter().find(|(magic, _)| data.starts_with(magic)) {
        return kind;
    }
    let binary = |b: &u8| matches!(b, 0..=8 | 0x0b | 0x0e..=0x1a | 0x1c..=0x1f);
    if trimmed.iter().any(binary) {
        "application/octet-stream"
    } else {
        "text/plain; charset=utf-8"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn media_types() {
        let (kind, params) =
            parse_media_type("Application/JSON; Charset=\"UTF-8\"; a=b ;").unwrap();
        assert_eq!(kind, "application/json");
        assert_eq!((&*params["charset"], &*params["a"]), ("UTF-8", "b"));
        let (_, params) = parse_media_type(r#"x/y; f="C:\dev\"z""#).unwrap();
        assert_eq!(params["f"], r#"C:\dev"z"#);
        for (input, want) in [
            ("", "mime: no media type"),
            ("a b", "mime: expected slash after first token"),
            ("a/", "mime: expected token after slash"),
            ("a/b c", "mime: unexpected content after media subtype"),
            ("a/b; c", "mime: invalid media parameter"),
            ("a/b; c=1; c=2", "mime: duplicate parameter name"),
        ] {
            assert_eq!(parse_media_type(input).unwrap_err().to_string(), want);
        }
    }

    #[test]
    fn sniffing() {
        for (input, want) in [
            (&b""[..], "text/plain; charset=utf-8"),
            (b"{\"a\":1}", "text/plain; charset=utf-8"),
            (b"  <!doctype html><p>", "text/html; charset=utf-8"),
            (b"<?xml ?>", "text/xml; charset=utf-8"),
            (b"\x00\x01", "application/octet-stream"),
            (b"\x89PNG\r\n\x1a\n..", "image/png"),
        ] {
            assert_eq!(detect_content_type(input), want);
        }
    }

    #[test]
    fn fuzz_media_types_and_sniffing() {
        let seed = b"text/event-stream; charset=\"utf-8\"; a*=UTF-8''%e2%82%ac; b*0=x; b*1*=%41";
        crate::tls::exercise_decoder(seed, 2048, |input| {
            let _ = parse_media_type(&String::from_utf8_lossy(input));
            let _ = detect_content_type(input);
        });
    }
}
