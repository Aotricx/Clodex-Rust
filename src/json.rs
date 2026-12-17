//! In-house JSON (std only) with Go `encoding/json` compatible behaviour.
//!
//! * [`Value`] is a parsed document. Objects keep insertion order ([`Map`]); numbers keep their
//!   exact source text ([`Number`]), like Go's `json.Number` / `decoder.UseNumber()`.
//! * [`Raw`] is Go's `json.RawMessage`: exact bytes of one JSON value. Use [`split_object`] /
//!   [`split_array`] to get the raw members of a container (Go `map[string]json.RawMessage`,
//!   `[]json.RawMessage`).
//! * [`to_string`] encodes like Go `json.Marshal` (HTML-escaping `<`, `>`, `&`, escaping
//!   U+2028/U+2029, replacing invalid UTF-8 with U+FFFD). [`to_string_no_html_escape`] matches an
//!   encoder with `SetEscapeHTML(false)` (without the trailing newline `Encoder.Encode` adds).
//! * NOTE: Go marshals `map[...]` with keys **sorted**, and structs in field order. When porting a
//!   Go map, call [`Map::sort_keys`] (or build in sorted order) before encoding.
//! * Syntax error messages match Go's `json.Unmarshal` (`unexpected end of JSON input`,
//!   `invalid character 'x' looking for beginning of value`, ...).

pub mod decode;

use std::fmt;

/// A JSON number, stored as its exact (validated) source text.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Number(String);

impl Number {
    /// Wraps already-valid JSON number text. Returns `None` if `s` is not a valid JSON number.
    pub fn from_text(s: &str) -> Option<Number> {
        if is_valid_number(s.as_bytes()) {
            Some(Number(s.to_string()))
        } else {
            None
        }
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
    pub fn as_f64(&self) -> Option<f64> {
        self.0.parse::<f64>().ok().filter(|f| f.is_finite())
    }
    /// Integer value if the text is an integer literal that fits in i64 (Go `Number.Int64`).
    pub fn as_i64(&self) -> Option<i64> {
        self.0.parse::<i64>().ok()
    }
    pub fn as_u64(&self) -> Option<u64> {
        self.0.parse::<u64>().ok()
    }
}

impl From<i64> for Number {
    fn from(v: i64) -> Self {
        Number(v.to_string())
    }
}
impl From<u64> for Number {
    fn from(v: u64) -> Self {
        Number(v.to_string())
    }
}
impl From<i32> for Number {
    fn from(v: i32) -> Self {
        Number(v.to_string())
    }
}
impl From<u32> for Number {
    fn from(v: u32) -> Self {
        Number(v.to_string())
    }
}
impl From<usize> for Number {
    fn from(v: usize) -> Self {
        Number(v.to_string())
    }
}

impl fmt::Display for Number {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Formats an f64 exactly like Go's `encoding/json` float64 encoder.
/// Returns `None` for NaN/Inf (Go returns an `UnsupportedValueError`).
pub fn format_f64(f: f64) -> Option<String> {
    if !f.is_finite() {
        return None;
    }
    let abs = f.abs();
    if abs != 0.0 && !(1e-6..1e21).contains(&abs) {
        // Go: strconv.AppendFloat(f, 'e', -1, 64) then "e-07" -> "e-7".
        let s = format!("{:e}", f); // e.g. "1e21", "1.5e-7"
        let (mant, exp) = s.split_once('e').expect("exponent form");
        let (sign, digits) = match exp.strip_prefix('-') {
            Some(d) => ('-', d),
            None => ('+', exp),
        };
        // Go pads exponent to at least 2 digits, then json strips a single leading zero for
        // negative exponents ("e-07" -> "e-7"); positive exponents keep 2 digits ("e+21").
        let digits = if digits.len() < 2 && sign == '+' {
            format!("0{digits}")
        } else {
            digits.to_string()
        };
        Some(format!("{mant}e{sign}{digits}"))
    } else {
        // Shortest round-trip decimal, never exponent form in this range.
        let s = format!("{}", f);
        Some(if s == "-0" { "-0".to_string() } else { s })
    }
}

/// An insertion-ordered JSON object. Duplicate keys: [`Map::insert`] replaces in place.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Map {
    entries: Vec<(String, Value)>,
}

impl Map {
    pub fn new() -> Self {
        Map {
            entries: Vec::new(),
        }
    }
    pub fn with_capacity(n: usize) -> Self {
        Map {
            entries: Vec::with_capacity(n),
        }
    }
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.entries.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }
    pub fn get_mut(&mut self, key: &str) -> Option<&mut Value> {
        self.entries
            .iter_mut()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v)
    }
    pub fn contains_key(&self, key: &str) -> bool {
        self.get(key).is_some()
    }
    /// Inserts or replaces (keeping the original position). Returns the old value.
    pub fn insert(&mut self, key: impl Into<String>, value: impl Into<Value>) -> Option<Value> {
        let key = key.into();
        let value = value.into();
        if let Some(slot) = self.get_mut(&key) {
            return Some(std::mem::replace(slot, value));
        }
        self.entries.push((key, value));
        None
    }
    pub fn remove(&mut self, key: &str) -> Option<Value> {
        let idx = self.entries.iter().position(|(k, _)| k == key)?;
        Some(self.entries.remove(idx).1)
    }
    pub fn iter(&self) -> impl Iterator<Item = (&String, &Value)> {
        self.entries.iter().map(|(k, v)| (k, v))
    }
    pub fn iter_mut(&mut self) -> impl Iterator<Item = (&String, &mut Value)> {
        self.entries.iter_mut().map(|(k, v)| (&*k, v))
    }
    pub fn keys(&self) -> impl Iterator<Item = &String> {
        self.entries.iter().map(|(k, _)| k)
    }
    /// Sorts keys bytewise, matching Go's map marshalling order.
    pub fn sort_keys(&mut self) {
        self.entries
            .sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    }
}

impl IntoIterator for Map {
    type Item = (String, Value);
    type IntoIter = std::vec::IntoIter<(String, Value)>;
    fn into_iter(self) -> Self::IntoIter {
        self.entries.into_iter()
    }
}

impl FromIterator<(String, Value)> for Map {
    fn from_iter<T: IntoIterator<Item = (String, Value)>>(iter: T) -> Self {
        let mut m = Map::new();
        for (k, v) in iter {
            m.insert(k, v);
        }
        m
    }
}

/// A parsed JSON value.
#[derive(Clone, Debug, PartialEq, Default)]
pub enum Value {
    #[default]
    Null,
    Bool(bool),
    Number(Number),
    String(String),
    Array(Vec<Value>),
    Object(Map),
    /// Pre-encoded JSON emitted verbatim by the encoder (Go `json.RawMessage` field).
    /// Never produced by the parser.
    Raw(Raw),
}

impl Value {
    pub fn is_null(&self) -> bool {
        matches!(self, Value::Null)
    }
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::String(s) => Some(s),
            _ => None,
        }
    }
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            _ => None,
        }
    }
    pub fn as_number(&self) -> Option<&Number> {
        match self {
            Value::Number(n) => Some(n),
            _ => None,
        }
    }
    pub fn as_f64(&self) -> Option<f64> {
        self.as_number().and_then(Number::as_f64)
    }
    pub fn as_i64(&self) -> Option<i64> {
        self.as_number().and_then(Number::as_i64)
    }
    pub fn as_u64(&self) -> Option<u64> {
        self.as_number().and_then(Number::as_u64)
    }
    pub fn as_array(&self) -> Option<&Vec<Value>> {
        match self {
            Value::Array(a) => Some(a),
            _ => None,
        }
    }
    pub fn as_array_mut(&mut self) -> Option<&mut Vec<Value>> {
        match self {
            Value::Array(a) => Some(a),
            _ => None,
        }
    }
    pub fn as_object(&self) -> Option<&Map> {
        match self {
            Value::Object(m) => Some(m),
            _ => None,
        }
    }
    pub fn as_object_mut(&mut self) -> Option<&mut Map> {
        match self {
            Value::Object(m) => Some(m),
            _ => None,
        }
    }
    /// Object member lookup; `None` for non-objects or missing keys.
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.as_object().and_then(|m| m.get(key))
    }
    /// Go-style kind name, handy for error messages: "null", "bool", "number", "string",
    /// "array", "object".
    pub fn kind(&self) -> &'static str {
        match self {
            Value::Null => "null",
            Value::Bool(_) => "bool",
            Value::Number(_) => "number",
            Value::String(_) => "string",
            Value::Array(_) => "array",
            Value::Object(_) => "object",
            Value::Raw(r) => match r.0.as_bytes().first() {
                Some(b'{') => "object",
                Some(b'[') => "array",
                Some(b'"') => "string",
                Some(b't' | b'f') => "bool",
                Some(b'n') => "null",
                _ => "number",
            },
        }
    }
}

impl From<&str> for Value {
    fn from(s: &str) -> Self {
        Value::String(s.to_string())
    }
}
impl From<String> for Value {
    fn from(s: String) -> Self {
        Value::String(s)
    }
}
impl From<&String> for Value {
    fn from(s: &String) -> Self {
        Value::String(s.clone())
    }
}
impl From<bool> for Value {
    fn from(b: bool) -> Self {
        Value::Bool(b)
    }
}
impl From<Number> for Value {
    fn from(n: Number) -> Self {
        Value::Number(n)
    }
}
macro_rules! from_int {
    ($($t:ty),*) => {$(
        impl From<$t> for Value {
            fn from(v: $t) -> Self { Value::Number(Number(v.to_string())) }
        }
    )*};
}
from_int!(i8, i16, i32, i64, u8, u16, u32, u64, usize, isize);
impl From<f64> for Value {
    /// NaN/Inf become `null` (callers that must reject them should check first).
    fn from(f: f64) -> Self {
        match format_f64(f) {
            Some(s) => Value::Number(Number(s)),
            None => Value::Null,
        }
    }
}
impl From<Map> for Value {
    fn from(m: Map) -> Self {
        Value::Object(m)
    }
}
impl From<Vec<Value>> for Value {
    fn from(v: Vec<Value>) -> Self {
        Value::Array(v)
    }
}
impl From<Raw> for Value {
    fn from(r: Raw) -> Self {
        Value::Raw(r)
    }
}
impl<T: Into<Value>> From<Option<T>> for Value {
    fn from(o: Option<T>) -> Self {
        o.map_or(Value::Null, Into::into)
    }
}

/// Exact bytes of one JSON value (Go `json.RawMessage`). Always valid JSON when produced by this
/// module's functions; [`Raw::new_unchecked`] trusts the caller.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Default)]
pub struct Raw(String);

impl Raw {
    /// Validates `s` as exactly one JSON value (surrounding whitespace allowed and kept).
    pub fn new(s: impl Into<String>) -> Result<Raw, Error> {
        let s = s.into();
        validate(s.as_bytes())?;
        Ok(Raw(s))
    }
    pub fn new_unchecked(s: impl Into<String>) -> Raw {
        Raw(s.into())
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
    pub fn into_string(self) -> String {
        self.0
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    /// Parses the raw text into a [`Value`].
    pub fn parse(&self) -> Result<Value, Error> {
        parse(self.0.as_bytes())
    }
}

impl fmt::Display for Raw {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A JSON syntax error; `Display` matches Go's `*json.SyntaxError` text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    msg: String,
    /// Byte offset after which the error occurred (Go `SyntaxError.Offset`).
    pub offset: usize,
}

impl Error {
    pub fn message(&self) -> &str {
        &self.msg
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.msg)
    }
}

impl std::error::Error for Error {}

fn quote_char(c: u8) -> String {
    // Go: quoteChar
    match c {
        b'\'' => "'\\''".to_string(),
        b'"' => "'\"'".to_string(),
        _ => {
            let ch = c as char;
            if (0x20..0x7f).contains(&c) {
                format!("'{ch}'")
            } else {
                // Go uses strconv.Quote(string(c)) with the byte as a rune.
                let q = go_quote_rune(c as u32);
                format!("'{}'", &q[1..q.len() - 1])
            }
        }
    }
}

fn go_quote_rune(r: u32) -> String {
    // Approximates strconv.Quote for a single rune: control chars -> \x.. / \a etc.
    match r {
        0x07 => "\"\\a\"".into(),
        0x08 => "\"\\b\"".into(),
        0x0c => "\"\\f\"".into(),
        0x0a => "\"\\n\"".into(),
        0x0d => "\"\\r\"".into(),
        0x09 => "\"\\t\"".into(),
        0x0b => "\"\\v\"".into(),
        r if r < 0x20 || r == 0x7f => format!("\"\\x{:02x}\"", r),
        r => {
            let c = char::from_u32(r).unwrap_or('\u{fffd}');
            if c.is_control() {
                format!("\"\\u{:04x}\"", r)
            } else {
                format!("\"{c}\"")
            }
        }
    }
}

struct Parser<'a> {
    b: &'a [u8],
    i: usize,
    depth: usize,
}

const MAX_DEPTH: usize = 10000;

impl<'a> Parser<'a> {
    fn err_char(&self, ctx: &str) -> Error {
        if self.i >= self.b.len() {
            return Error {
                msg: "unexpected end of JSON input".into(),
                offset: self.b.len(),
            };
        }
        Error {
            msg: format!("invalid character {} {}", quote_char(self.b[self.i]), ctx),
            offset: self.i + 1,
        }
    }
    fn ws(&mut self) {
        while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\t' | b'\n' | b'\r') {
            self.i += 1;
        }
    }
    fn value(&mut self, build: bool) -> Result<Value, Error> {
        self.ws();
        let Some(&c) = self.b.get(self.i) else {
            return Err(self.err_char("looking for beginning of value"));
        };
        match c {
            b'{' => {
                self.depth += 1;
                if self.depth > MAX_DEPTH {
                    return Err(Error {
                        msg: "exceeded max depth".into(),
                        offset: self.i,
                    });
                }
                self.i += 1;
                let mut m = Map::new();
                self.ws();
                if self.b.get(self.i) == Some(&b'}') {
                    self.i += 1;
                    self.depth -= 1;
                    return Ok(Value::Object(m));
                }
                loop {
                    self.ws();
                    if self.b.get(self.i) != Some(&b'"') {
                        return Err(self.err_char("looking for beginning of object key string"));
                    }
                    let k = self.string(build)?;
                    self.ws();
                    if self.b.get(self.i) != Some(&b':') {
                        return Err(self.err_char("after object key"));
                    }
                    self.i += 1;
                    let v = self.value(build)?;
                    if build {
                        // Go map decoding: last duplicate wins.
                        m.insert(k, v);
                    }
                    self.ws();
                    match self.b.get(self.i) {
                        Some(b',') => self.i += 1,
                        Some(b'}') => {
                            self.i += 1;
                            break;
                        }
                        _ => return Err(self.err_char("after object key:value pair")),
                    }
                }
                self.depth -= 1;
                Ok(Value::Object(m))
            }
            b'[' => {
                self.depth += 1;
                if self.depth > MAX_DEPTH {
                    return Err(Error {
                        msg: "exceeded max depth".into(),
                        offset: self.i,
                    });
                }
                self.i += 1;
                let mut a = Vec::new();
                self.ws();
                if self.b.get(self.i) == Some(&b']') {
                    self.i += 1;
                    self.depth -= 1;
                    return Ok(Value::Array(a));
                }
                loop {
                    let v = self.value(build)?;
                    if build {
                        a.push(v);
                    }
                    self.ws();
                    match self.b.get(self.i) {
                        Some(b',') => self.i += 1,
                        Some(b']') => {
                            self.i += 1;
                            break;
                        }
                        _ => return Err(self.err_char("after array element")),
                    }
                }
                self.depth -= 1;
                Ok(Value::Array(a))
            }
            b'"' => Ok(Value::String(self.string(build)?)),
            b't' => self.literal(b"true", Value::Bool(true)),
            b'f' => self.literal(b"false", Value::Bool(false)),
            b'n' => self.literal(b"null", Value::Null),
            b'-' | b'0'..=b'9' => {
                let start = self.i;
                self.number()?;
                Ok(if build {
                    let s = std::str::from_utf8(&self.b[start..self.i]).expect("ascii number");
                    Value::Number(Number(s.to_string()))
                } else {
                    Value::Null
                })
            }
            _ => Err(self.err_char("looking for beginning of value")),
        }
    }
    fn literal(&mut self, lit: &[u8], v: Value) -> Result<Value, Error> {
        for (n, &want) in lit.iter().enumerate() {
            match self.b.get(self.i) {
                None => return Err(self.err_char("")),
                Some(&c) if c == want => self.i += 1,
                Some(_) => {
                    let name = std::str::from_utf8(lit).unwrap();
                    let ctx = format!("in literal {name} (expecting {})", quote_char(lit[n]));
                    return Err(self.err_char(&ctx));
                }
            }
        }
        Ok(v)
    }
    fn number(&mut self) -> Result<(), Error> {
        if self.b.get(self.i) == Some(&b'-') {
            self.i += 1;
        }
        match self.b.get(self.i) {
            Some(b'0') => self.i += 1,
            Some(b'1'..=b'9') => {
                while matches!(self.b.get(self.i), Some(b'0'..=b'9')) {
                    self.i += 1;
                }
            }
            _ => return Err(self.err_char("in numeric literal")),
        }
        if self.b.get(self.i) == Some(&b'.') {
            self.i += 1;
            if !matches!(self.b.get(self.i), Some(b'0'..=b'9')) {
                return Err(self.err_char("after decimal point in numeric literal"));
            }
            while matches!(self.b.get(self.i), Some(b'0'..=b'9')) {
                self.i += 1;
            }
        }
        if matches!(self.b.get(self.i), Some(b'e' | b'E')) {
            self.i += 1;
            if matches!(self.b.get(self.i), Some(b'+' | b'-')) {
                self.i += 1;
            }
            if !matches!(self.b.get(self.i), Some(b'0'..=b'9')) {
                return Err(self.err_char("in exponent of numeric literal"));
            }
            while matches!(self.b.get(self.i), Some(b'0'..=b'9')) {
                self.i += 1;
            }
        }
        Ok(())
    }
    fn hex4(&self, at: usize) -> Option<u32> {
        let s = self.b.get(at..at + 4)?;
        let mut v = 0u32;
        for &c in s {
            v = v * 16 + (c as char).to_digit(16)?;
        }
        Some(v)
    }
    fn string(&mut self, build: bool) -> Result<String, Error> {
        self.i += 1; // opening quote
        let mut out = Vec::new();
        loop {
            let Some(&c) = self.b.get(self.i) else {
                return Err(self.err_char(""));
            };
            match c {
                b'"' => {
                    self.i += 1;
                    break;
                }
                b'\\' => {
                    self.i += 1;
                    let Some(&e) = self.b.get(self.i) else {
                        return Err(self.err_char(""));
                    };
                    let simple = match e {
                        b'"' => Some(b'"'),
                        b'\\' => Some(b'\\'),
                        b'/' => Some(b'/'),
                        b'b' => Some(8),
                        b'f' => Some(12),
                        b'n' => Some(b'\n'),
                        b'r' => Some(b'\r'),
                        b't' => Some(b'\t'),
                        b'u' => None,
                        _ => return Err(self.err_char("in string escape code")),
                    };
                    if let Some(s) = simple {
                        out.push(s);
                        self.i += 1;
                        continue;
                    }
                    // \uXXXX
                    for k in 1..=4 {
                        match self.b.get(self.i + k) {
                            Some(h) if h.is_ascii_hexdigit() => {}
                            _ => {
                                self.i += k;
                                return Err(self.err_char("in \\u hexadecimal character escape"));
                            }
                        }
                    }
                    let mut r = self.hex4(self.i + 1).unwrap();
                    self.i += 5;
                    if (0xD800..0xDC00).contains(&r) {
                        // Try a following low surrogate.
                        if self.b.get(self.i) == Some(&b'\\')
                            && self.b.get(self.i + 1) == Some(&b'u')
                        {
                            if let Some(lo) = self.hex4(self.i + 2) {
                                if (0xDC00..0xE000).contains(&lo) {
                                    r = 0x10000 + ((r - 0xD800) << 10) + (lo - 0xDC00);
                                    self.i += 6;
                                } else {
                                    r = 0xFFFD;
                                }
                            } else {
                                r = 0xFFFD;
                            }
                        } else {
                            r = 0xFFFD;
                        }
                    } else if (0xDC00..0xE000).contains(&r) {
                        r = 0xFFFD;
                    }
                    let ch = char::from_u32(r).unwrap_or('\u{FFFD}');
                    let mut buf = [0u8; 4];
                    out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                }
                0..=0x1f => return Err(self.err_char("in string literal")),
                _ => {
                    out.push(c);
                    self.i += 1;
                }
            }
        }
        if !build {
            return Ok(String::new());
        }
        // Go replaces invalid UTF-8 with U+FFFD when decoding into a string.
        Ok(match String::from_utf8(out) {
            Ok(s) => s,
            Err(e) => String::from_utf8_lossy(e.as_bytes()).into_owned(),
        })
    }
    fn end(&mut self) -> Result<(), Error> {
        self.ws();
        if self.i < self.b.len() {
            return Err(self.err_char("after top-level value"));
        }
        Ok(())
    }
}

/// Parses exactly one JSON value (whitespace around it allowed). Like Go `json.Unmarshal` into
/// `any` with `UseNumber`.
pub fn parse(input: impl AsRef<[u8]>) -> Result<Value, Error> {
    let b = input.as_ref();
    let mut p = Parser { b, i: 0, depth: 0 };
    let v = p.value(true)?;
    p.end()?;
    Ok(v)
}

/// Checks that `input` is exactly one valid JSON value (Go `json.Valid`, with the error).
pub fn validate(input: impl AsRef<[u8]>) -> Result<(), Error> {
    let b = input.as_ref();
    let mut p = Parser { b, i: 0, depth: 0 };
    p.value(false)?;
    p.end()
}

/// Go `json.Valid`.
pub fn is_valid(input: impl AsRef<[u8]>) -> bool {
    validate(input).is_ok()
}

fn is_valid_number(b: &[u8]) -> bool {
    let mut p = Parser { b, i: 0, depth: 0 };
    p.number().is_ok() && p.i == b.len()
}

fn raw_slice(b: &[u8], s: usize, e: usize) -> Raw {
    Raw(String::from_utf8_lossy(&b[s..e]).into_owned())
}

/// Splits a JSON object into its members with each value's exact raw text (Go
/// `map[string]json.RawMessage`, but order-preserving and keeping duplicates in order).
/// Returns `Ok(None)` if the value is valid JSON but not an object (Go would report an
/// `UnmarshalTypeError`, which callers word themselves), `Ok(Some(..))` for `null`? No: `null`
/// yields `Ok(None)` too; check [`Raw`] text yourself if the distinction matters.
pub fn split_object(input: impl AsRef<[u8]>) -> Result<Option<Vec<(String, Raw)>>, Error> {
    let b = input.as_ref();
    validate(b)?;
    let mut p = Parser { b, i: 0, depth: 0 };
    p.ws();
    if p.b.get(p.i) != Some(&b'{') {
        return Ok(None);
    }
    p.i += 1;
    let mut out = Vec::new();
    p.ws();
    if p.b.get(p.i) == Some(&b'}') {
        return Ok(Some(out));
    }
    loop {
        p.ws();
        let k = p.string(true)?;
        p.ws();
        p.i += 1; // ':'
        p.ws();
        let s = p.i;
        p.value(false)?;
        out.push((k, raw_slice(b, s, p.i)));
        p.ws();
        let c = p.b[p.i];
        p.i += 1;
        if c == b'}' {
            break;
        }
    }
    Ok(Some(out))
}

/// Splits a JSON array into raw elements (Go `[]json.RawMessage`). `Ok(None)` if not an array.
pub fn split_array(input: impl AsRef<[u8]>) -> Result<Option<Vec<Raw>>, Error> {
    let b = input.as_ref();
    validate(b)?;
    let mut p = Parser { b, i: 0, depth: 0 };
    p.ws();
    if p.b.get(p.i) != Some(&b'[') {
        return Ok(None);
    }
    p.i += 1;
    let mut out = Vec::new();
    p.ws();
    if p.b.get(p.i) == Some(&b']') {
        return Ok(Some(out));
    }
    loop {
        p.ws();
        let s = p.i;
        p.value(false)?;
        out.push(raw_slice(b, s, p.i));
        p.ws();
        let c = p.b[p.i];
        p.i += 1;
        if c == b']' {
            break;
        }
    }
    Ok(Some(out))
}

/// Go `json.Compact`: removes insignificant whitespace, keeping everything else byte-exact.
pub fn compact(input: impl AsRef<[u8]>) -> Result<String, Error> {
    let b = input.as_ref();
    validate(b)?;
    let mut out = Vec::with_capacity(b.len());
    let mut in_str = false;
    let mut esc = false;
    for &c in b {
        if in_str {
            out.push(c);
            if esc {
                esc = false;
            } else if c == b'\\' {
                esc = true;
            } else if c == b'"' {
                in_str = false;
            }
        } else if c == b'"' {
            in_str = true;
            out.push(c);
        } else if !matches!(c, b' ' | b'\t' | b'\n' | b'\r') {
            out.push(c);
        }
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

/// Writes `s` as a JSON string literal like Go's encoder.
pub fn write_string(out: &mut String, s: &str, escape_html: bool) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '<' | '>' | '&' if escape_html => {
                let c = ch as u32;
                out.push_str("\\u00");
                out.push(HEX[(c >> 4) as usize] as char);
                out.push(HEX[(c & 0xf) as usize] as char);
            }
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            c if (c as u32) < 0x20 => {
                let c = c as u32;
                out.push_str("\\u00");
                out.push(HEX[(c >> 4) as usize] as char);
                out.push(HEX[(c & 0xf) as usize] as char);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Encodes a string as a JSON literal (Go `json.Marshal(string)`).
pub fn quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    write_string(&mut out, s, true);
    out
}

/// Encodes raw bytes that may not be UTF-8 as a JSON string, replacing invalid sequences with
/// U+FFFD (Go behaviour for `string` values holding invalid UTF-8).
pub fn quote_bytes(b: &[u8]) -> String {
    quote(&String::from_utf8_lossy(b))
}

fn write_value(out: &mut String, v: &Value, escape_html: bool) {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(n) => out.push_str(&n.0),
        Value::String(s) => write_string(out, s, escape_html),
        Value::Array(a) => {
            out.push('[');
            for (i, e) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_value(out, e, escape_html);
            }
            out.push(']');
        }
        Value::Object(m) => {
            out.push('{');
            for (i, (k, e)) in m.entries.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_string(out, k, escape_html);
                out.push(':');
                write_value(out, e, escape_html);
            }
            out.push('}');
        }
        Value::Raw(r) => {
            // Go compacts RawMessage when marshalling (and HTML-escapes inside it if enabled).
            let compacted = compact(r.0.as_bytes()).unwrap_or_else(|_| r.0.clone());
            if escape_html {
                out.push_str(&html_escape_raw(&compacted));
            } else {
                out.push_str(&compacted);
            }
        }
    }
}

fn html_escape_raw(s: &str) -> String {
    // Go's json.HTMLEscape-equivalent applied by Marshal to RawMessage output.
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            c => out.push(c),
        }
    }
    out
}

/// Go `json.Marshal` of a value (HTML-escaping on).
pub fn to_string(v: &Value) -> String {
    let mut out = String::new();
    write_value(&mut out, v, true);
    out
}

/// Go `json.NewEncoder` with `SetEscapeHTML(false)`, minus the trailing newline.
pub fn to_string_no_html_escape(v: &Value) -> String {
    let mut out = String::new();
    write_value(&mut out, v, false);
    out
}

/// Go `json.MarshalIndent(v, prefix, indent)`.
pub fn to_string_indent(v: &Value, prefix: &str, indent: &str) -> String {
    let compact = to_string(v);
    indent_json(&compact, prefix, indent)
}

/// Go `json.Indent` over already-compact, valid JSON.
pub fn indent_json(src: &str, prefix: &str, indent: &str) -> String {
    let mut out = String::with_capacity(src.len() * 2);
    let mut depth = 0usize;
    let mut in_str = false;
    let mut esc = false;
    let mut need_indent = false;
    let newline = |out: &mut String, depth: usize| {
        out.push('\n');
        out.push_str(prefix);
        for _ in 0..depth {
            out.push_str(indent);
        }
    };
    for ch in src.chars() {
        if in_str {
            out.push(ch);
            if esc {
                esc = false;
            } else if ch == '\\' {
                esc = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        if matches!(ch, ' ' | '\t' | '\n' | '\r') {
            continue;
        }
        if need_indent && ch != ']' && ch != '}' {
            need_indent = false;
            depth += 1;
            newline(&mut out, depth);
        }
        match ch {
            '"' => {
                in_str = true;
                out.push(ch);
            }
            '{' | '[' => {
                out.push(ch);
                need_indent = true;
            }
            ',' => {
                out.push(ch);
                newline(&mut out, depth);
            }
            ':' => out.push_str(": "),
            '}' | ']' => {
                if need_indent {
                    need_indent = false; // empty container stays "{}" / "[]"
                } else {
                    depth -= 1;
                    newline(&mut out, depth);
                }
                out.push(ch);
            }
            c => out.push(c),
        }
    }
    out
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&to_string(self))
    }
}

/// Builds an object from `(key, value)` pairs in the given order.
/// `obj([("type", "text".into()), ("text", s.into())])`
pub fn obj<const N: usize>(pairs: [(&str, Value); N]) -> Value {
    let mut m = Map::with_capacity(N);
    for (k, v) in pairs {
        m.insert(k, v);
    }
    Value::Object(m)
}

/// Failure framing the next value of a stream (Go `json.Decoder.Decode`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// Only whitespace remained (`io.EOF`).
    Eof,
    /// Input ended inside a value (`io.ErrUnexpectedEOF`).
    UnexpectedEof,
    /// A syntax error with Go's message.
    Syntax(Error),
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DecodeError::Eof => f.write_str("EOF"),
            DecodeError::UnexpectedEof => f.write_str("unexpected EOF"),
            DecodeError::Syntax(err) => fmt::Display::fmt(err, f),
        }
    }
}

impl std::error::Error for DecodeError {}

/// Frames the next JSON value of a fully buffered stream starting at `start`, the way Go's
/// `json.Decoder.Decode` does once the reader reports EOF. Returns `(value_start, value_end)`;
/// the caller continues from `value_end` for the next value.
pub fn decode_next(input: impl AsRef<[u8]>, start: usize) -> Result<(usize, usize), DecodeError> {
    let b = input.as_ref();
    let mut p = Parser {
        b,
        i: start,
        depth: 0,
    };
    p.ws();
    if p.i >= b.len() {
        return Err(DecodeError::Eof);
    }
    let value_start = p.i;
    match p.value(false) {
        Ok(_) => Ok((value_start, p.i)),
        Err(err) if err.offset >= b.len() && err.msg == "unexpected end of JSON input" => {
            Err(DecodeError::UnexpectedEof)
        }
        Err(err) => Err(DecodeError::Syntax(err)),
    }
}

/// Go struct-field key matching for `json.Unmarshal` into a struct: an exact match, or a
/// case-insensitive match under Go's folding (`foldName`). `field` must be ASCII.
pub fn field_name_matches(key: &str, field: &str) -> bool {
    if key == field {
        return true;
    }
    let mut key_chars = key.chars();
    for f in field.chars() {
        let Some(k) = key_chars.next() else {
            return false;
        };
        let folded = match k {
            '\u{17F}' => 'S',
            '\u{212A}' => 'K',
            '\u{130}' | '\u{131}' => 'I',
            _ if k.is_ascii() => k.to_ascii_uppercase(),
            _ => return false,
        };
        if folded != f.to_ascii_uppercase() {
            return false;
        }
    }
    key_chars.next().is_none()
}

/// The raw value Go `json.Unmarshal` assigns to struct field `field` from an object's members
/// (from [`split_object`]): the last member whose key matches under [`field_name_matches`].
pub fn struct_field<'a>(members: &'a [(String, Raw)], field: &str) -> Option<&'a Raw> {
    members
        .iter()
        .rev()
        .find(|(key, _)| field_name_matches(key, field))
        .map(|(_, value)| value)
}

/// Go `*json.UnmarshalTypeError` for a scalar target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnmarshalTypeError {
    /// Go's description of the JSON value ("string", "number 1.5", "object", ...).
    pub value: String,
    /// The Go target type ("string", "int64", "float64", "bool").
    pub target: &'static str,
}

impl fmt::Display for UnmarshalTypeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "json: cannot unmarshal {} into Go value of type {}",
            self.value, self.target
        )
    }
}

impl std::error::Error for UnmarshalTypeError {}

fn scalar_type_error(value: &Value, target: &'static str) -> UnmarshalTypeError {
    let value = match value {
        Value::Number(n) => format!("number {}", n.as_str()),
        other => other.kind().to_string(),
    };
    UnmarshalTypeError { value, target }
}

fn parse_raw_scalar(raw: &str, target: &'static str) -> Result<Value, UnmarshalTypeError> {
    parse(raw).map_err(|_| UnmarshalTypeError {
        value: "invalid JSON".to_string(),
        target,
    })
}

/// Go `json.Unmarshal(raw, &s)` for `s string`: `Ok(None)` for `null` (Go leaves the target
/// unchanged), the decoded string, or a type error for any other kind.
pub fn unmarshal_string(raw: &str) -> Result<Option<String>, UnmarshalTypeError> {
    match parse_raw_scalar(raw, "string")? {
        Value::Null => Ok(None),
        Value::String(s) => Ok(Some(s)),
        other => Err(scalar_type_error(&other, "string")),
    }
}

/// Go `json.Unmarshal` into an `int64` (integer literals only; overflow is an error).
pub fn unmarshal_i64(raw: &str) -> Result<Option<i64>, UnmarshalTypeError> {
    match parse_raw_scalar(raw, "int64")? {
        Value::Null => Ok(None),
        Value::Number(n) => match n.as_i64() {
            Some(v) => Ok(Some(v)),
            None => Err(scalar_type_error(&Value::Number(n), "int64")),
        },
        other => Err(scalar_type_error(&other, "int64")),
    }
}

/// Go `json.Unmarshal` into a `float64` (out-of-range values are an error).
pub fn unmarshal_f64(raw: &str) -> Result<Option<f64>, UnmarshalTypeError> {
    match parse_raw_scalar(raw, "float64")? {
        Value::Null => Ok(None),
        Value::Number(n) => match n.as_f64() {
            Some(v) => Ok(Some(v)),
            None => Err(scalar_type_error(&Value::Number(n), "float64")),
        },
        other => Err(scalar_type_error(&other, "float64")),
    }
}

/// Go `json.Unmarshal` into a `bool`.
pub fn unmarshal_bool(raw: &str) -> Result<Option<bool>, UnmarshalTypeError> {
    match parse_raw_scalar(raw, "bool")? {
        Value::Null => Ok(None),
        Value::Bool(b) => Ok(Some(b)),
        other => Err(scalar_type_error(&other, "bool")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_preserves_order_and_numbers() {
        let src = r#"{"z":1,"a":[1.50,2e10,-0,true,null],"m":{"y":"x"}}"#;
        let v = parse(src).unwrap();
        assert_eq!(to_string(&v), src);
        assert_eq!(
            v.get("a").unwrap().as_array().unwrap()[0]
                .as_number()
                .unwrap()
                .as_str(),
            "1.50"
        );
    }

    #[test]
    fn go_syntax_error_messages() {
        assert_eq!(
            parse("").unwrap_err().to_string(),
            "unexpected end of JSON input"
        );
        assert_eq!(
            parse("{").unwrap_err().to_string(),
            "unexpected end of JSON input"
        );
        assert_eq!(
            parse("x").unwrap_err().to_string(),
            "invalid character 'x' looking for beginning of value"
        );
        assert_eq!(
            parse("{} x").unwrap_err().to_string(),
            "invalid character 'x' after top-level value"
        );
        assert_eq!(
            parse("{1:2}").unwrap_err().to_string(),
            "invalid character '1' looking for beginning of object key string"
        );
        assert_eq!(
            parse(r#"{"a" 1}"#).unwrap_err().to_string(),
            "invalid character '1' after object key"
        );
        assert_eq!(
            parse(r#"{"a":1 "b"}"#).unwrap_err().to_string(),
            "invalid character '\"' after object key:value pair"
        );
        assert_eq!(
            parse("[1 2]").unwrap_err().to_string(),
            "invalid character '2' after array element"
        );
        assert_eq!(
            parse("tru").unwrap_err().to_string(),
            "unexpected end of JSON input"
        );
        assert_eq!(
            parse("trux").unwrap_err().to_string(),
            "invalid character 'x' in literal true (expecting 'e')"
        );
        assert_eq!(
            parse("01").unwrap_err().to_string(),
            "invalid character '1' after top-level value"
        );
        assert_eq!(
            parse("\"\n\"").unwrap_err().to_string(),
            "invalid character '\\n' in string literal"
        );
    }

    #[test]
    fn go_string_escaping() {
        assert_eq!(quote("<a&b>"), r#""\u003ca\u0026b\u003e""#);
        assert_eq!(to_string_no_html_escape(&Value::from("<a>")), r#""<a>""#);
        assert_eq!(
            quote("\u{1}\u{8}\u{c}\n\u{2028}"),
            r#""\u0001\b\f\n\u2028""#
        );
        assert_eq!(quote_bytes(b"a\xffb"), "\"a\u{fffd}b\"");
    }

    #[test]
    fn string_unescape_and_surrogates() {
        let v = parse(r#""\ud83d\ude00 \u00e9 \ud800x""#).unwrap();
        assert_eq!(v.as_str().unwrap(), "😀 é \u{fffd}x");
    }

    #[test]
    fn floats_like_go() {
        assert_eq!(format_f64(1.0).unwrap(), "1");
        assert_eq!(format_f64(0.5).unwrap(), "0.5");
        assert_eq!(format_f64(1e21).unwrap(), "1e+21");
        assert_eq!(format_f64(1e20).unwrap(), "100000000000000000000");
        assert_eq!(format_f64(1.5e-7).unwrap(), "1.5e-7");
        assert_eq!(format_f64(0.000001).unwrap(), "0.000001");
        assert_eq!(format_f64(1.2345e300).unwrap(), "1.2345e+300");
        assert!(format_f64(f64::NAN).is_none());
    }

    #[test]
    fn raw_split_and_compact() {
        let src = br#" { "a" : [1, 2] , "b":{"c" : "d"}, "a": 3 } "#;
        let members = split_object(src).unwrap().unwrap();
        assert_eq!(members.len(), 3);
        assert_eq!(members[0].0, "a");
        assert_eq!(members[0].1.as_str(), "[1, 2]");
        assert_eq!(members[1].1.as_str(), r#"{"c" : "d"}"#);
        assert!(split_object(b"[1]").unwrap().is_none());
        let elems = split_array(b"[ 1 , {\"x\": 2} ]").unwrap().unwrap();
        assert_eq!(elems[1].as_str(), "{\"x\": 2}");
        assert_eq!(
            compact(b"{ \"a b\" : [ 1 , 2 ] }").unwrap(),
            r#"{"a b":[1,2]}"#
        );
        // Duplicate keys: last wins when building a Value.
        assert_eq!(parse(src).unwrap().get("a").unwrap().as_i64(), Some(3));
    }

    #[test]
    fn raw_value_encoding() {
        let v = obj([
            ("p", Value::Raw(Raw::new(r#"{ "x" : "<" }"#).unwrap())),
            ("n", 1.into()),
        ]);
        assert_eq!(to_string(&v), r#"{"p":{"x":"\u003c"},"n":1}"#);
        assert_eq!(to_string_no_html_escape(&v), r#"{"p":{"x":"<"},"n":1}"#);
    }

    #[test]
    fn indent_like_go() {
        let v = parse(r#"{"a":[1,2],"b":{},"c":[]}"#).unwrap();
        assert_eq!(
            to_string_indent(&v, "", "  "),
            "{\n  \"a\": [\n    1,\n    2\n  ],\n  \"b\": {},\n  \"c\": []\n}"
        );
    }

    #[test]
    fn sort_keys_like_go_maps() {
        let mut m = Map::new();
        m.insert("b", 1);
        m.insert("a", 2);
        m.insert("B", 3);
        m.sort_keys();
        assert_eq!(to_string(&Value::Object(m)), r#"{"B":3,"a":2,"b":1}"#);
    }

    #[test]
    fn decode_next_frames_like_go_decoder() {
        assert_eq!(decode_next(b"", 0), Err(DecodeError::Eof));
        assert_eq!(decode_next(b" \n", 0), Err(DecodeError::Eof));
        assert_eq!(
            decode_next(br#"{"model":"#, 0),
            Err(DecodeError::UnexpectedEof)
        );
        assert_eq!(decode_next(b"tru", 0), Err(DecodeError::UnexpectedEof));
        assert_eq!(decode_next(b" {} {}", 0), Ok((1, 3)));
        assert_eq!(decode_next(b" {} {}", 3), Ok((4, 6)));
        assert_eq!(decode_next(b"123x", 0), Ok((0, 3)));
        assert_eq!(
            decode_next(b"{} x", 2).unwrap_err().to_string(),
            "invalid character 'x' looking for beginning of value"
        );
        assert_eq!(
            decode_next(b"{x", 0).unwrap_err().to_string(),
            "invalid character 'x' looking for beginning of object key string"
        );
    }

    #[test]
    fn struct_field_matching_folds_like_go() {
        assert!(field_name_matches("delta", "delta"));
        assert!(field_name_matches("Delta", "delta"));
        assert!(field_name_matches("\u{17F}equence", "sequence"));
        assert!(!field_name_matches("deltas", "delta"));
        let members = split_object(r#"{"delta":"a","DELTA":"b","x":1}"#)
            .unwrap()
            .unwrap();
        assert_eq!(struct_field(&members, "delta").unwrap().as_str(), r#""b""#);
        assert!(struct_field(&members, "item").is_none());
    }

    #[test]
    fn scalar_unmarshal_follows_go_null_and_type_rules() {
        assert_eq!(
            unmarshal_string(r#""a\u00e9""#),
            Ok(Some("a\u{e9}".to_string()))
        );
        assert_eq!(unmarshal_string("null"), Ok(None));
        assert_eq!(
            unmarshal_string("1").unwrap_err().to_string(),
            "json: cannot unmarshal number 1 into Go value of type string"
        );
        assert_eq!(
            unmarshal_i64("999999999999999999"),
            Ok(Some(999_999_999_999_999_999))
        );
        assert!(unmarshal_i64("1.5").is_err());
        assert!(unmarshal_i64("99999999999999999999").is_err());
        assert_eq!(unmarshal_i64("null"), Ok(None));
        assert_eq!(unmarshal_f64("0.25"), Ok(Some(0.25)));
        assert!(unmarshal_f64("1e400").is_err());
        assert!(unmarshal_f64("\"1\"").is_err());
        assert_eq!(unmarshal_bool("true"), Ok(Some(true)));
        assert!(unmarshal_bool("\"true\"").is_err());
    }
}
