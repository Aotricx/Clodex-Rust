//! Go `encoding/json` decoding of the catalog's structs, with Go's error texts, and Go's
//! `time.Time.UnmarshalJSON` (layout RFC 3339) including its parse errors.

use std::time::SystemTime;

use crate::json::{self, Raw, Value};
use crate::util::from_unix;

/// Where one struct field's value is stored, and its Go type.
pub(crate) enum Slot<'a> {
    Str(&'a mut String),
    /// Go `int`.
    Int(&'a mut i64),
    /// Go `*int`.
    OptInt(&'a mut Option<i64>),
    Bool(&'a mut bool),
    /// Go `[]string`.
    Strs(&'a mut Vec<String>),
    /// Go `[]T` for a struct `T`: (Go element type name, struct name, decoder of one element).
    Structs(&'a mut dyn StructList),
    /// Go `time.Time`.
    Time(&'a mut SystemTime),
    /// Go `[]json.RawMessage`; `None` is a nil slice.
    Raws(&'a mut Option<Vec<Raw>>),
    /// Go `any` (only the parsed value is kept).
    Any(&'a mut Option<Value>),
}

/// A slice of one of the catalog's small structs.
pub(crate) trait StructList {
    /// Go's element type, e.g. "catalog.ReasoningLevel".
    fn go_type(&self) -> &'static str;
    /// Go's struct name, e.g. "ReasoningLevel".
    fn struct_name(&self) -> &'static str;
    fn clear(&mut self);
    fn truncate(&mut self, len: usize);
    /// The fields of element `index`, appending a zero element when `index` is the length.
    /// Like Go, an existing element is decoded into in place.
    fn fields_at(&mut self, index: usize) -> Vec<(&'static str, Slot<'_>)>;
}

/// The first error of a decode. Go keeps decoding after a type mismatch and reports the first.
pub(crate) struct Errors(Option<String>);

impl Errors {
    pub fn new() -> Errors {
        Errors(None)
    }

    fn save(&mut self, message: String) {
        self.0.get_or_insert(message);
    }

    pub fn into_result(self) -> Result<(), String> {
        self.0.map_or(Ok(()), Err)
    }
}

/// Go's case folding for member names (`foldName`): ASCII letters upper-cased, and the two
/// non-ASCII runes that fold onto ASCII letters.
fn fold(name: &str) -> String {
    name.chars()
        .map(|c| match c {
            '\u{17f}' => 'S',
            '\u{212a}' => 'K',
            c => c.to_ascii_uppercase(),
        })
        .collect()
}

/// Go `json.Unmarshal(raw, &structValue)`. `raw` is one valid JSON value.
/// `struct_name` is Go's struct type name as error contexts print it ("" when anonymous);
/// `go_type` is the full type for a non-object value.
pub(crate) fn decode_struct(
    raw: &str,
    struct_name: &str,
    go_type: &str,
    fields: &mut [(&'static str, Slot<'_>)],
) -> Result<(), String> {
    let mut errors = Errors::new();
    decode_struct_into(raw, struct_name, go_type, "", fields, &mut errors);
    errors.into_result()
}

fn type_error(what: &str, struct_name: &str, path: &str, go_type: &str) -> String {
    format!(
        "json: cannot unmarshal {what} into Go struct field {struct_name}.{path} of type {go_type}"
    )
}

fn decode_struct_into(
    raw: &str,
    struct_name: &str,
    go_type: &str,
    prefix: &str,
    fields: &mut [(&'static str, Slot<'_>)],
    errors: &mut Errors,
) {
    let members = match json::split_object(raw) {
        Ok(Some(members)) => members,
        Ok(None) => {
            if raw.trim() != "null" {
                let kind = kind_of(raw);
                if prefix.is_empty() {
                    errors.save(format!(
                        "json: cannot unmarshal {kind} into Go value of type {go_type}"
                    ));
                } else {
                    errors.save(type_error(kind, struct_name, prefix, go_type));
                }
            }
            return;
        }
        Err(error) => {
            errors.save(error.to_string());
            return;
        }
    };
    for (key, value) in members {
        let index = fields
            .iter()
            .position(|(name, _)| *name == key)
            .or_else(|| {
                let folded = fold(&key);
                fields.iter().position(|(name, _)| fold(name) == folded)
            });
        let Some(index) = index else { continue };
        let (name, slot) = &mut fields[index];
        let path = if prefix.is_empty() {
            (*name).to_owned()
        } else {
            format!("{prefix}.{name}")
        };
        decode_field(value.as_str(), struct_name, &path, slot, errors);
    }
}

fn kind_of(raw: &str) -> &'static str {
    match raw.trim_start().as_bytes().first() {
        Some(b'{') => "object",
        Some(b'[') => "array",
        Some(b'"') => "string",
        Some(b't' | b'f') => "bool",
        Some(b'n') => "null",
        _ => "number",
    }
}

fn parse_string(raw: &str) -> Option<String> {
    match json::parse(raw) {
        Ok(Value::String(text)) => Some(text),
        _ => None,
    }
}

fn decode_field(
    raw: &str,
    struct_name: &str,
    path: &str,
    slot: &mut Slot<'_>,
    errors: &mut Errors,
) {
    let null = raw == "null";
    let kind = kind_of(raw);
    match slot {
        Slot::Time(target) => {
            if null {
                return;
            }
            match unmarshal_time(raw) {
                Ok(time) => **target = time,
                Err(error) => errors.save(error),
            }
        }
        Slot::Any(target) => **target = json::parse(raw).ok().filter(|v| !v.is_null()),
        Slot::Raws(target) => {
            if null {
                **target = None;
                return;
            }
            match json::split_array(raw) {
                Ok(Some(items)) => **target = Some(items),
                _ => errors.save(type_error(kind, struct_name, path, "[]json.RawMessage")),
            }
        }
        _ if null => match slot {
            Slot::OptInt(target) => **target = None,
            Slot::Strs(target) => target.clear(),
            Slot::Structs(list) => list.clear(),
            _ => {}
        },
        Slot::Str(target) => match parse_string(raw) {
            Some(text) => **target = text,
            None => errors.save(type_error(kind, struct_name, path, "string")),
        },
        Slot::Bool(target) => match raw {
            "true" => **target = true,
            "false" => **target = false,
            _ => errors.save(type_error(kind, struct_name, path, "bool")),
        },
        Slot::Int(_) | Slot::OptInt(_) => {
            let parsed = if kind == "number" {
                raw.parse::<i64>().map_err(|_| format!("number {raw}"))
            } else {
                Err(kind.to_owned())
            };
            match (parsed, slot) {
                (Ok(value), Slot::Int(target)) => **target = value,
                (Ok(value), Slot::OptInt(target)) => **target = Some(value),
                (Err(what), _) => errors.save(type_error(&what, struct_name, path, "int")),
                _ => unreachable!(),
            }
        }
        Slot::Strs(target) => match json::split_array(raw) {
            Ok(Some(items)) => {
                // Go decodes into existing elements: null and mismatches keep their values.
                target.truncate(items.len());
                for (index, item) in items.iter().enumerate() {
                    if index == target.len() {
                        target.push(String::new());
                    }
                    let item = item.as_str();
                    if item == "null" {
                        continue;
                    }
                    match parse_string(item) {
                        Some(text) => target[index] = text,
                        None => errors.save(type_error(kind_of(item), struct_name, path, "string")),
                    }
                }
            }
            _ => errors.save(type_error(kind, struct_name, path, "[]string")),
        },
        Slot::Structs(list) => match json::split_array(raw) {
            Ok(Some(items)) => {
                list.truncate(items.len());
                let element_type = list.go_type();
                let element_struct = list.struct_name();
                for (index, item) in items.iter().enumerate() {
                    let item = item.as_str();
                    let element_kind = kind_of(item);
                    let mut fields = list.fields_at(index);
                    if element_kind != "object" && element_kind != "null" {
                        errors.save(type_error(element_kind, struct_name, path, element_type));
                        continue;
                    }
                    decode_struct_into(
                        item,
                        element_struct,
                        element_type,
                        path,
                        &mut fields,
                        errors,
                    );
                }
            }
            _ => {
                let go_type = format!("[]{}", list.go_type());
                errors.save(type_error(kind, struct_name, path, &go_type));
            }
        },
    }
}

/// Go `time.Time.UnmarshalJSON`: no string unescaping, then `time.Parse(time.RFC3339, ..)`.
pub(crate) fn unmarshal_time(raw: &str) -> Result<SystemTime, String> {
    let bytes = raw.as_bytes();
    if bytes.len() < 2 || bytes[0] != b'"' || bytes[bytes.len() - 1] != b'"' {
        return Err("Time.UnmarshalJSON: input is not a JSON string".into());
    }
    parse_rfc3339(&raw[1..raw.len() - 1])
}

const RFC3339: &str = "2006-01-02T15:04:05Z07:00";

/// Go time's `quote`: non-ASCII and control bytes as `\xNN`.
fn time_quote(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        if (c as u32) >= 0x80 || c < ' ' {
            let mut buf = [0u8; 4];
            for byte in c.encode_utf8(&mut buf).bytes() {
                out.push_str(&format!("\\x{byte:02x}"));
            }
        } else {
            if c == '"' || c == '\\' {
                out.push('\\');
            }
            out.push(c);
        }
    }
    out.push('"');
    out
}

fn is_digit(s: &[u8], i: usize) -> bool {
    s.get(i).is_some_and(u8::is_ascii_digit)
}

/// Go `getnum`.
fn getnum(s: &[u8], fixed: bool) -> Option<(i64, &[u8])> {
    if !is_digit(s, 0) {
        return None;
    }
    if !is_digit(s, 1) {
        if fixed {
            return None;
        }
        return Some((i64::from(s[0] - b'0'), &s[1..]));
    }
    Some((
        i64::from(s[0] - b'0') * 10 + i64::from(s[1] - b'0'),
        &s[2..],
    ))
}

fn days_in(month: i64, year: i64) -> i64 {
    match month {
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Go `time.Parse(time.RFC3339, value)`, returning the instant or Go's `*ParseError` text.
pub(crate) fn parse_rfc3339(value: &str) -> Result<SystemTime, String> {
    let all = value;
    let cannot = |value_elem: &[u8], layout_elem: &str| {
        format!(
            "parsing time {} as {}: cannot parse {} as {}",
            time_quote(all),
            time_quote(RFC3339),
            time_quote(&String::from_utf8_lossy(value_elem)),
            time_quote(layout_elem)
        )
    };
    let range = |what: &str| format!("parsing time {}: {what} out of range", time_quote(all));
    let mut v = value.as_bytes();
    let literal = |v: &mut &[u8], prefix: u8, name: &str| -> Result<(), String> {
        if v.first() == Some(&prefix) {
            *v = &v[1..];
            Ok(())
        } else {
            Err(cannot(v, name))
        }
    };

    // 2006
    if v.len() < 4 || !is_digit(v, 0) {
        return Err(cannot(v, "2006"));
    }
    let year_text = std::str::from_utf8(&v[..4]).unwrap_or("");
    let year = match year_text.as_bytes() {
        [_, rest @ ..] if rest.iter().all(u8::is_ascii_digit) => year_text.parse::<i64>().ok(),
        _ => None,
    }
    .ok_or_else(|| cannot(v, "2006"))?;
    v = &v[4..];
    literal(&mut v, b'-', "-")?;
    let (month, rest) = getnum(v, true).ok_or_else(|| cannot(v, "01"))?;
    v = rest;
    if !(1..=12).contains(&month) {
        return Err(range("month"));
    }
    literal(&mut v, b'-', "-")?;
    let (day, rest) = getnum(v, true).ok_or_else(|| cannot(v, "02"))?;
    v = rest;
    literal(&mut v, b'T', "T")?;
    let (hour, rest) = getnum(v, false).ok_or_else(|| cannot(v, "15"))?;
    v = rest;
    if hour >= 24 {
        return Err(range("hour"));
    }
    literal(&mut v, b':', ":")?;
    let (minute, rest) = getnum(v, true).ok_or_else(|| cannot(v, "04"))?;
    v = rest;
    if minute >= 60 {
        return Err(range("minute"));
    }
    literal(&mut v, b':', ":")?;
    let (second, rest) = getnum(v, true).ok_or_else(|| cannot(v, "05"))?;
    v = rest;
    if second >= 60 {
        return Err(range("second"));
    }
    let mut nanos = 0i64;
    if v.len() >= 2 && matches!(v[0], b'.' | b',') && is_digit(v, 1) {
        let mut n = 2;
        while is_digit(v, n) {
            n += 1;
        }
        let digits = &v[1..n.min(10)];
        let mut ns: i64 = std::str::from_utf8(digits)
            .unwrap_or("0")
            .parse()
            .unwrap_or(0);
        for _ in 0..(10 - n.min(10)) {
            ns *= 10;
        }
        nanos = ns;
        v = &v[n..];
    }
    // Z07:00
    let offset = if v.first() == Some(&b'Z') {
        v = &v[1..];
        0
    } else {
        let hold = v;
        let bad = || cannot(hold, "Z07:00");
        if v.len() < 6 || v[3] != b':' {
            return Err(bad());
        }
        let (sign, hh, mm) = (v[0], &v[1..3], &v[4..6]);
        v = &v[6..];
        let (hr, _) = getnum(hh, true).ok_or_else(bad)?;
        let (mn, _) = getnum(mm, true).ok_or_else(bad)?;
        if mn > 60 {
            return Err(range("time zone offset minute"));
        }
        if hr > 24 {
            return Err(range("time zone offset hour"));
        }
        let offset = (hr * 60 + mn) * 60;
        match sign {
            b'+' => offset,
            b'-' => -offset,
            _ => return Err(bad()),
        }
    };
    if !v.is_empty() {
        let rest = String::from_utf8_lossy(v);
        return Err(format!(
            "parsing time {}: extra text: {}",
            time_quote(all),
            time_quote(&rest)
        ));
    }
    if day < 1 || day > days_in(month, year) {
        return Err(format!(
            "parsing time {}: day out of range",
            time_quote(all)
        ));
    }
    let seconds =
        days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second - offset;
    Ok(from_unix(seconds, nanos as u32))
}
