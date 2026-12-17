//! Nested Responses fields. Decode even unused typed fields to reject malformed payloads.
use super::{Error, Raw, Usage, cs, json};
use json::Value;

struct Fields(Vec<(String, Raw)>);
impl Fields {
    fn parse(raw: &Raw) -> Option<Self> {
        if raw.is_empty() || raw.as_str() == "null" {
            return Some(Self(vec![]));
        }
        Some(Self(json::split_object(raw.as_str()).ok()??))
    }
    fn raw(&self, key: &str) -> Raw {
        json::struct_field(&self.0, key)
            .cloned()
            .unwrap_or_default()
    }
    fn child(&self, key: &str) -> Option<Self> {
        Self::parse(&self.raw(key))
    }
    fn string(&self, key: &str) -> Option<String> {
        let mut result = String::new();
        for (k, v) in &self.0 {
            if json::field_name_matches(k, key)
                && let Some(s) = json::unmarshal_string(v.as_str()).ok()?
            {
                result = s
            }
        }
        Some(result)
    }
    fn int(&self, key: &str) -> Option<Option<i64>> {
        let raw = self.raw(key);
        if raw.is_empty() {
            return Some(None);
        }
        json::unmarshal_i64(raw.as_str()).ok()
    }
    fn array(&self, key: &str) -> Option<Vec<Raw>> {
        let raw = self.raw(key);
        if raw.is_empty() || raw.as_str() == "null" {
            return Some(vec![]);
        }
        json::split_array(raw.as_str()).ok()?
    }
}
pub(super) fn text(e: &cs::Event) -> Option<(i64, i64, String, String, String)> {
    let f = Fields::parse(&e.raw)?;
    Some((
        f.int("output_index")??,
        f.int("content_index")?.unwrap_or_default(),
        f.string("delta")?,
        f.string("text")?,
        f.string("refusal")?,
    ))
}
pub(super) struct Part {
    pub kind: String,
    pub text: String,
    pub refusal: String,
}
impl Part {
    pub fn parse(raw: &Raw) -> Option<Self> {
        let f = Fields::parse(raw)?;
        Some(Self {
            kind: f.string("type")?,
            text: f.string("text")?,
            refusal: f.string("refusal")?,
        })
    }
}
pub(super) struct Item {
    pub kind: String,
    pub id: String,
    pub call_id: String,
    pub name: String,
    pub arguments: String,
    pub encrypted: String,
    pub summary: Vec<String>,
    pub content: Vec<Part>,
    pub action: Raw,
}
impl Item {
    pub fn parse(raw: &Raw) -> Option<Self> {
        let f = Fields::parse(raw)?;
        let kind = f.string("type")?;
        if kind.is_empty() {
            return None;
        }
        let mut summary = vec![];
        for raw in f.array("summary")? {
            let s = Fields::parse(&raw)?;
            s.string("type")?;
            let text = s.string("text")?;
            if !text.is_empty() {
                summary.push(text)
            }
        }
        Some(Self {
            kind,
            id: f.string("id")?,
            call_id: f.string("call_id")?,
            name: f.string("name")?,
            arguments: f.string("arguments")?,
            encrypted: f.string("encrypted_content")?,
            summary,
            content: f
                .array("content")?
                .iter()
                .map(Part::parse)
                .collect::<Option<_>>()?,
            action: f.raw("action"),
        })
    }
}
pub(super) fn web_search(raw: &Raw) -> Option<(String, bool)> {
    let f = Fields::parse(raw)?;
    if f.string("type")? != "search" {
        return None;
    }
    let mut query = f.string("query")?;
    let queries = f.array("queries")?;
    let lossy = queries.len() > 1
        || f.0
            .iter()
            .any(|(k, _)| !matches!(k.as_str(), "type" | "query" | "queries"));
    for raw in queries {
        let q = json::unmarshal_string(raw.as_str())
            .ok()?
            .unwrap_or_default();
        if query.is_empty() {
            query = q
        }
    }
    if query.is_empty() {
        return None;
    }
    Some((
        json::to_string(&json::obj([("query", query.into())])),
        lossy,
    ))
}
pub(super) fn error_message(raw: &Raw) -> String {
    if let Some(f) = Fields::parse(raw) {
        for msg in [
            f.child("error").and_then(|e| e.string("message")),
            f.string("message"),
        ]
        .into_iter()
        .flatten()
        {
            if !msg.is_empty() {
                return msg;
            }
        }
    }
    "upstream error".into()
}
pub(super) struct Response {
    pub id: String,
    pub reason: String,
    pub message: String,
    input: Option<i64>,
    output: Option<i64>,
    cached: i64,
    write: i64,
}
impl Response {
    pub fn parse(raw: &Raw) -> Option<Self> {
        if raw.is_empty() {
            return None;
        }
        let f = Fields::parse(raw)?;
        let u = f.child("usage")?;
        let d = u.child("input_tokens_details")?;
        let _reasoning = u.child("output_tokens_details")?.int("reasoning_tokens")?;
        Some(Self {
            id: f.string("id")?,
            reason: f.child("incomplete_details")?.string("reason")?,
            message: f.child("error")?.string("message")?,
            input: u.int("input_tokens")?,
            output: u.int("output_tokens")?,
            cached: d.int("cached_tokens")?.unwrap_or_default(),
            write: d.int("cache_write_tokens")?.unwrap_or_default(),
        })
    }
    pub fn usage(&self, incomplete: bool) -> Result<Usage, Error> {
        let Some((input, output)) = self.input.zip(self.output) else {
            return if incomplete {
                Ok(Usage::default())
            } else {
                Err(Error::MissingUsage)
            };
        };
        if self.cached < 0 || self.write < 0 || input < self.cached || output < 0 {
            return Err(Error::MissingUsage);
        }
        Ok(Usage {
            input_tokens: input - self.cached,
            output_tokens: output,
            cache_read_input_tokens: self.cached,
            cache_creation_input_tokens: self.write,
        })
    }
}

// Go's interface{} equality ignores object order and compares numbers as float64.
pub(super) fn equal(a: &Raw, b: &Raw) -> bool {
    fn same(a: &Value, b: &Value) -> bool {
        match (a, b) {
            (Value::Number(a), Value::Number(b)) => {
                a.as_f64().is_some_and(|x| Some(x) == b.as_f64())
            }
            (Value::Array(a), Value::Array(b)) => {
                a.len() == b.len() && a.iter().zip(b).all(|(x, y)| same(x, y))
            }
            (Value::Object(a), Value::Object(b)) => {
                a.len() == b.len() && a.iter().all(|(k, x)| b.get(k).is_some_and(|y| same(x, y)))
            }
            _ => a == b,
        }
    }
    matches!((a.parse(),b.parse()),(Ok(x),Ok(y)) if same(&x,&y))
}
