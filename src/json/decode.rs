//! Go `json.Unmarshal` into structs: unknown members are skipped, names match
//! case-insensitively when not exact, repeated members overwrite or merge, null leaves plain
//! fields alone, and the first type mismatch is reported after the rest has been decoded.

use super::{Raw, Value, split_object};

/// A destination that keeps its value where the input says nothing.
pub trait Decode {
    /// Stores `raw`, one JSON value without surrounding whitespace.
    fn decode(&mut self, raw: &Raw, decoder: &mut Decoder);
}

/// Decodes the document `source` into `target`. Errors read like Go's.
pub fn unmarshal(source: impl AsRef<[u8]>, target: &mut impl Decode) -> Result<(), String> {
    let source = source.as_ref();
    super::validate(source).map_err(|error| error.to_string())?;
    let text = String::from_utf8_lossy(source);
    let mut decoder = Decoder::default();
    target.decode(
        &Raw::new_unchecked(text.trim_matches([' ', '\t', '\r', '\n'])),
        &mut decoder,
    );
    decoder.mismatch.map_or(Ok(()), Err)
}

/// Where in the document decoding is, for error messages.
#[derive(Default)]
pub struct Decoder {
    struct_name: &'static str,
    path: Vec<&'static str>,
    mismatch: Option<String>,
}

impl Decoder {
    fn mismatch(&mut self, found: &str, expected: &str) {
        let (name, path) = (self.struct_name, self.path.join("."));
        self.mismatch.get_or_insert_with(|| {
            if path.is_empty() {
                format!("json: cannot unmarshal {found} into Go value of type {expected}")
            } else {
                format!(
                    "json: cannot unmarshal {found} into Go struct field {name}.{path} of type {expected}"
                )
            }
        });
    }

    fn scalar<T>(
        &mut self,
        raw: &Raw,
        expected: &str,
        convert: impl FnOnce(Value) -> Result<T, Value>,
    ) -> Option<T> {
        match raw.parse() {
            Ok(Value::Null) | Err(_) => None,
            Ok(value) => convert(value)
                .map_err(|value| match value {
                    Value::Number(number) if matches!(expected, "int64" | "float64") => {
                        self.mismatch(&format!("number {number}"), expected);
                    }
                    other => self.mismatch(other.kind(), expected),
                })
                .ok(),
        }
    }

    /// Decodes an object's members into `fields`. `go_type` is the package-qualified Go type.
    pub fn object(
        &mut self,
        raw: &Raw,
        go_type: &'static str,
        fields: &mut [(&'static str, &mut dyn Decode)],
    ) {
        let Ok(Some(members)) = split_object(raw.as_str()) else {
            if raw.as_str() != "null" {
                self.mismatch(Value::Raw(raw.clone()).kind(), go_type);
            }
            return;
        };
        let name = go_type.rsplit('.').next().unwrap_or(go_type);
        let outer = std::mem::replace(&mut self.struct_name, name);
        for (key, value) in members {
            let index = fields
                .iter()
                .position(|(name, _)| *name == key)
                .or_else(|| {
                    let folded = fold(&key);
                    fields.iter().position(|(name, _)| fold(name) == folded)
                });
            if let Some(index) = index {
                let (name, field) = &mut fields[index];
                self.path.push(name);
                field.decode(&value, self);
                self.path.pop();
            }
        }
        self.struct_name = outer;
    }
}

/// Go's case folding for member names, as far as it can reach an ASCII name.
fn fold(name: &str) -> String {
    name.chars()
        .map(|c| match c {
            '\u{17f}' => 's',  // long s
            '\u{212a}' => 'k', // Kelvin sign
            c => c.to_ascii_lowercase(),
        })
        .collect()
}

impl Decode for String {
    fn decode(&mut self, raw: &Raw, decoder: &mut Decoder) {
        let text = decoder.scalar(raw, "string", |value| match value {
            Value::String(text) => Ok(text),
            other => Err(other),
        });
        if let Some(text) = text {
            *self = text;
        }
    }
}

impl Decode for bool {
    fn decode(&mut self, raw: &Raw, decoder: &mut Decoder) {
        let flag = decoder.scalar(raw, "bool", |value| value.as_bool().ok_or(value));
        *self = flag.unwrap_or(*self);
    }
}

impl Decode for i64 {
    fn decode(&mut self, raw: &Raw, decoder: &mut Decoder) {
        let number = decoder.scalar(raw, "int64", |value| value.as_i64().ok_or(value));
        *self = number.unwrap_or(*self);
    }
}

impl Decode for f64 {
    fn decode(&mut self, raw: &Raw, decoder: &mut Decoder) {
        let number = decoder.scalar(raw, "float64", |value| value.as_f64().ok_or(value));
        *self = number.unwrap_or(*self);
    }
}

/// A Go pointer: null clears it.
impl<T: Decode + Default> Decode for Option<T> {
    fn decode(&mut self, raw: &Raw, decoder: &mut Decoder) {
        if raw.as_str() == "null" {
            *self = None;
        } else {
            self.get_or_insert_default().decode(raw, decoder);
        }
    }
}
