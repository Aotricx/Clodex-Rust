//! A streaming JSON decoder reproducing Go's `json.Decoder` (with `UseNumber`)
//! as used by `redact.JSON`: one value per `decode` call, `EOF` versus
//! `unexpected EOF`, and Go syntax-error texts. Values are redacted bottom-up as each container completes, and objects
//! become Go maps (last duplicate wins, keys sorted). The tree is built with an
//! explicit stack so Go's 10,000-level nesting limit cannot overflow ours.

use std::fmt;

use crate::json::{Map, Number, Value};

/// Go's `encoding/json` maximum nesting depth.
const MAX_NESTING_DEPTH: usize = 10_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DecodeError {
    Eof,
    UnexpectedEof,
    Syntax(String),
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DecodeError::Eof => f.write_str("EOF"),
            DecodeError::UnexpectedEof => f.write_str("unexpected EOF"),
            DecodeError::Syntax(message) => f.write_str(message),
        }
    }
}

fn syntax(c: u8, context: &str) -> DecodeError {
    DecodeError::Syntax(format!("invalid character {} {context}", quote_char(c)))
}

/// Go `encoding/json` `quoteChar`.
fn quote_char(c: u8) -> String {
    match c {
        b'\'' => r"'\''".to_owned(),
        b'"' => "'\"'".to_owned(),
        _ => format!("'{}'", go_quote_rune(char::from(c))),
    }
}

/// The inside of Go `strconv.Quote` for a single rune in U+0000..=U+00FF.
fn go_quote_rune(c: char) -> String {
    match c {
        '\u{7}' => r"\a".to_owned(),
        '\u{8}' => r"\b".to_owned(),
        '\u{c}' => r"\f".to_owned(),
        '\n' => r"\n".to_owned(),
        '\r' => r"\r".to_owned(),
        '\t' => r"\t".to_owned(),
        '\u{b}' => r"\v".to_owned(),
        '\\' => r"\\".to_owned(),
        '"' => "\\\"".to_owned(),
        c if (c as u32) < 0x20 || c as u32 == 0x7f => format!("\\x{:02x}", c as u32),
        c if (0x80..=0xa0).contains(&(c as u32)) || c as u32 == 0xad => {
            format!("\\u{:04x}", c as u32)
        }
        c => c.to_string(),
    }
}

/// Converts bytes to a string the way Go's UTF-8 decoding sees them: each
/// byte of an invalid sequence becomes one U+FFFD.
pub(crate) fn go_lossy(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len());
    for chunk in bytes.utf8_chunks() {
        output.push_str(chunk.valid());
        for _ in chunk.invalid() {
            output.push('\u{fffd}');
        }
    }
    output
}

enum Frame {
    Array(Vec<Value>),
    Object(Map, String),
}

/// A streaming decoder over one buffer, like Go's `json.Decoder` with `UseNumber`.
pub(crate) struct Decoder<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Decoder<'a> {
    /// A decoder that redacts each completed value.
    pub(crate) fn redacting(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn peek(&self) -> Option<u8> {
        self.data.get(self.pos).copied()
    }

    fn skip_whitespace(&mut self) {
        while let Some(b' ' | b'\t' | b'\r' | b'\n') = self.peek() {
            self.pos += 1;
        }
    }

    /// Decodes the next value. `Eof` means only whitespace remained.
    pub(crate) fn decode(&mut self) -> Result<Value, DecodeError> {
        self.skip_whitespace();
        if self.pos >= self.data.len() {
            return Err(DecodeError::Eof);
        }
        let mut stack: Vec<Frame> = Vec::new();
        'value: loop {
            self.skip_whitespace();
            let c = self.peek().ok_or(DecodeError::UnexpectedEof)?;
            let mut value = match c {
                b'{' => {
                    self.pos += 1;
                    if stack.len() + 1 > MAX_NESTING_DEPTH {
                        return Err(syntax(c, "exceeded max depth"));
                    }
                    self.skip_whitespace();
                    match self.peek() {
                        None => return Err(DecodeError::UnexpectedEof),
                        Some(b'}') => {
                            self.pos += 1;
                            self.finish_object(Map::new())
                        }
                        Some(b'"') => {
                            let key = self.string()?;
                            self.colon()?;
                            stack.push(Frame::Object(Map::new(), key));
                            continue 'value;
                        }
                        Some(other) => {
                            return Err(syntax(
                                other,
                                "looking for beginning of object key string",
                            ));
                        }
                    }
                }
                b'[' => {
                    self.pos += 1;
                    if stack.len() + 1 > MAX_NESTING_DEPTH {
                        return Err(syntax(c, "exceeded max depth"));
                    }
                    self.skip_whitespace();
                    match self.peek() {
                        None => return Err(DecodeError::UnexpectedEof),
                        Some(b']') => {
                            self.pos += 1;
                            self.finish_array(Vec::new())
                        }
                        Some(_) => {
                            stack.push(Frame::Array(Vec::new()));
                            continue 'value;
                        }
                    }
                }
                b'"' => Value::String(self.string()?),
                b't' => {
                    self.literal("true")?;
                    Value::Bool(true)
                }
                b'f' => {
                    self.literal("false")?;
                    Value::Bool(false)
                }
                b'n' => {
                    self.literal("null")?;
                    Value::Null
                }
                b'-' | b'0'..=b'9' => {
                    let literal = self.number()?;
                    Value::Number(Number::from_text(&literal).expect("scanned number is valid"))
                }
                other => return Err(syntax(other, "looking for beginning of value")),
            };

            loop {
                let Some(frame) = stack.last_mut() else {
                    if let Value::String(text) = &value {
                        value = Value::String(super::text(text));
                    }
                    return Ok(value);
                };
                match frame {
                    Frame::Array(items) => {
                        items.push(value);
                        self.skip_whitespace();
                        match self.peek() {
                            None => return Err(DecodeError::UnexpectedEof),
                            Some(b',') => {
                                self.pos += 1;
                                continue 'value;
                            }
                            Some(b']') => {
                                self.pos += 1;
                                let Some(Frame::Array(items)) = stack.pop() else {
                                    unreachable!("top frame is an array");
                                };
                                value = self.finish_array(items);
                            }
                            Some(other) => return Err(syntax(other, "after array element")),
                        }
                    }
                    Frame::Object(fields, key) => {
                        fields.insert(std::mem::take(key), value);
                        self.skip_whitespace();
                        match self.peek() {
                            None => return Err(DecodeError::UnexpectedEof),
                            Some(b',') => {
                                self.pos += 1;
                                self.skip_whitespace();
                                match self.peek() {
                                    None => return Err(DecodeError::UnexpectedEof),
                                    Some(b'"') => {
                                        *key = self.string()?;
                                        self.colon()?;
                                        continue 'value;
                                    }
                                    Some(other) => {
                                        return Err(syntax(
                                            other,
                                            "looking for beginning of object key string",
                                        ));
                                    }
                                }
                            }
                            Some(b'}') => {
                                self.pos += 1;
                                let Some(Frame::Object(fields, _)) = stack.pop() else {
                                    unreachable!("top frame is an object");
                                };
                                value = self.finish_object(fields);
                            }
                            Some(other) => {
                                return Err(syntax(other, "after object key:value pair"));
                            }
                        }
                    }
                }
            }
        }
    }

    fn finish_array(&self, mut items: Vec<Value>) -> Value {
        for item in &mut items {
            if let Value::String(text) = item {
                *text = super::text(text);
            }
        }
        Value::Array(items)
    }

    /// Go decodes into `map[string]any` (the last duplicate key wins, which
    /// `Map::insert` gives us) and encodes maps with sorted keys.
    fn finish_object(&self, mut fields: Map) -> Value {
        fields.sort_keys();
        let event = fields
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        for (name, value) in fields.iter_mut() {
            // Output tokens and tool arguments can split credentials across
            // frames. Keep event metadata and redact the complete done event
            // normally, but never persist the individual fragments.
            if super::sensitive_name(name) || (name == "delta" && event.ends_with(".delta")) {
                *value = Value::String(super::MARKER.to_owned());
            } else if let Value::String(text) = value {
                *text = super::text(text);
            }
        }
        Value::Object(fields)
    }

    fn colon(&mut self) -> Result<(), DecodeError> {
        self.skip_whitespace();
        match self.peek() {
            None => Err(DecodeError::UnexpectedEof),
            Some(b':') => {
                self.pos += 1;
                Ok(())
            }
            Some(other) => Err(syntax(other, "after object key")),
        }
    }

    fn literal(&mut self, word: &str) -> Result<(), DecodeError> {
        for expected in word.bytes() {
            match self.peek() {
                None => return Err(DecodeError::UnexpectedEof),
                Some(c) if c == expected => self.pos += 1,
                Some(c) => {
                    return Err(syntax(
                        c,
                        &format!("in literal {word} (expecting {})", quote_char(expected)),
                    ));
                }
            }
        }
        Ok(())
    }

    fn digits(&mut self) {
        while let Some(b'0'..=b'9') = self.peek() {
            self.pos += 1;
        }
    }

    fn number(&mut self) -> Result<String, DecodeError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
            match self.peek() {
                None => return Err(DecodeError::UnexpectedEof),
                Some(b'0'..=b'9') => {}
                Some(other) => return Err(syntax(other, "in numeric literal")),
            }
        }
        if self.peek() == Some(b'0') {
            self.pos += 1;
        } else {
            self.digits();
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            match self.peek() {
                None => return Err(DecodeError::UnexpectedEof),
                Some(b'0'..=b'9') => self.digits(),
                Some(other) => {
                    return Err(syntax(other, "after decimal point in numeric literal"));
                }
            }
        }
        if let Some(b'e' | b'E') = self.peek() {
            self.pos += 1;
            if let Some(b'+' | b'-') = self.peek() {
                self.pos += 1;
            }
            match self.peek() {
                None => return Err(DecodeError::UnexpectedEof),
                Some(b'0'..=b'9') => self.digits(),
                Some(other) => return Err(syntax(other, "in exponent of numeric literal")),
            }
        }
        Ok(String::from_utf8_lossy(&self.data[start..self.pos]).into_owned())
    }

    fn hex4(&mut self) -> Result<u32, DecodeError> {
        let mut value = 0u32;
        for _ in 0..4 {
            let c = self.peek().ok_or(DecodeError::UnexpectedEof)?;
            let digit = match c {
                b'0'..=b'9' => c - b'0',
                b'a'..=b'f' => c - b'a' + 10,
                b'A'..=b'F' => c - b'A' + 10,
                _ => return Err(syntax(c, "in \\u hexadecimal character escape")),
            };
            value = value * 16 + u32::from(digit);
            self.pos += 1;
        }
        Ok(value)
    }

    fn string(&mut self) -> Result<String, DecodeError> {
        self.pos += 1; // opening quote
        let mut buffer: Vec<u8> = Vec::new();
        let mut pending_high: Option<u32> = None;
        loop {
            let c = self.peek().ok_or(DecodeError::UnexpectedEof)?;
            if c == b'\\' {
                self.pos += 1;
                let escape = self.peek().ok_or(DecodeError::UnexpectedEof)?;
                self.pos += 1;
                if escape == b'u' {
                    let unit = self.hex4()?;
                    if let Some(high) = pending_high.take() {
                        if (0xdc00..0xe000).contains(&unit) {
                            let combined = 0x10000 + ((high - 0xd800) << 10) + (unit - 0xdc00);
                            push_char(&mut buffer, char::from_u32(combined).unwrap_or('\u{fffd}'));
                            continue;
                        }
                        push_char(&mut buffer, '\u{fffd}');
                    }
                    if (0xd800..0xdc00).contains(&unit) {
                        pending_high = Some(unit);
                    } else {
                        push_char(&mut buffer, char::from_u32(unit).unwrap_or('\u{fffd}'));
                    }
                    continue;
                }
                if pending_high.take().is_some() {
                    push_char(&mut buffer, '\u{fffd}');
                }
                let decoded = match escape {
                    b'"' => b'"',
                    b'\\' => b'\\',
                    b'/' => b'/',
                    b'b' => 0x08,
                    b'f' => 0x0c,
                    b'n' => b'\n',
                    b'r' => b'\r',
                    b't' => b'\t',
                    other => return Err(syntax(other, "in string escape code")),
                };
                buffer.push(decoded);
                continue;
            }
            if pending_high.take().is_some() {
                push_char(&mut buffer, '\u{fffd}');
            }
            if c == b'"' {
                self.pos += 1;
                return Ok(go_lossy(&buffer));
            }
            if c < 0x20 {
                return Err(syntax(c, "in string literal"));
            }
            buffer.push(c);
            self.pos += 1;
        }
    }
}

fn push_char(buffer: &mut Vec<u8>, c: char) {
    let mut encoded = [0u8; 4];
    buffer.extend_from_slice(c.encode_utf8(&mut encoded).as_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decoder_go_error_texts() {
        let cases: [(&[u8], DecodeError); 7] = [
            (b"", DecodeError::Eof),
            (b"  ", DecodeError::Eof),
            (br#"{"a":1"#, DecodeError::UnexpectedEof),
            (
                b"x",
                DecodeError::Syntax("invalid character 'x' looking for beginning of value".into()),
            ),
            (
                b"trux",
                DecodeError::Syntax("invalid character 'x' in literal true (expecting 'e')".into()),
            ),
            (
                b"[1,]",
                DecodeError::Syntax("invalid character ']' looking for beginning of value".into()),
            ),
            (
                b"[1 2]",
                DecodeError::Syntax("invalid character '2' after array element".into()),
            ),
        ];
        for (input, want) in cases {
            assert_eq!(
                Decoder::redacting(input).decode(),
                Err(want),
                "input {input:?}"
            );
        }
    }

    #[test]
    fn decoder_streams_values_and_keeps_number_literals() {
        let mut decoder = Decoder::redacting(b"{\"b\":1.50,\"a\":[1e3,true,null]} 7");
        let first = decoder.decode().unwrap();
        assert_eq!(
            crate::json::to_string_no_html_escape(&first),
            r#"{"a":[1e3,true,null],"b":1.50}"#
        );
        assert_eq!(decoder.decode().unwrap(), Value::Number(Number::from(7u32)));
        assert_eq!(decoder.decode(), Err(DecodeError::Eof));
    }

    #[test]
    fn strings_decode_escapes_surrogates_and_invalid_utf8_like_go() {
        let value = Decoder::redacting(b"\"a\\u00e9\\ud83d\\ude00\\ud800x\xff\"")
            .decode()
            .unwrap();
        assert_eq!(
            value,
            Value::String("a\u{e9}\u{1f600}\u{fffd}x\u{fffd}".into())
        );
    }

    #[test]
    fn nesting_limit_matches_go() {
        let deep = "[".repeat(10_001);
        assert_eq!(
            Decoder::redacting(deep.as_bytes()).decode(),
            Err(DecodeError::Syntax(
                "invalid character '[' exceeded max depth".into()
            ))
        );
    }
}
