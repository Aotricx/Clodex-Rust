//! Go `net/http.Header` / `net/textproto.MIMEHeader`: a case-insensitive,
//! multi-valued header map whose keys are stored in canonical form and written
//! sorted, as Go's `Header.Write` does.

use std::collections::BTreeMap;

/// Go `textproto.CanonicalMIMEHeaderKey` (= `http.CanonicalHeaderKey`): the
/// first letter and any letter following a hyphen are upper-cased, the rest
/// lower-cased. A key containing a byte that is not a valid header-field
/// token byte (space included) is returned unchanged.
pub fn canonical_header_key(key: &str) -> String {
    if !key.bytes().all(is_token_byte) {
        return key.to_string();
    }
    let mut out = String::with_capacity(key.len());
    let mut upper = true;
    for b in key.bytes() {
        let c = if upper {
            b.to_ascii_uppercase()
        } else {
            b.to_ascii_lowercase()
        };
        out.push(c as char);
        upper = b == b'-';
    }
    out
}

/// RFC 7230 `tchar`: the bytes Go accepts in a header field name.
pub(crate) fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// Go `httpguts.ValidHeaderFieldName`.
pub(crate) fn valid_header_field_name(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(is_token_byte)
}

/// Go `httpguts.ValidHeaderFieldValue`: no CTLs except horizontal tab.
pub(crate) fn valid_header_field_value(value: &str) -> bool {
    value
        .bytes()
        .all(|b| b == b'\t' || (b >= 0x20 && b != 0x7f))
}

/// A Go-compatible header map. Keys are canonicalized by every accessor
/// except [`Headers::insert_raw`]; iteration is sorted by key.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Headers {
    map: BTreeMap<String, Vec<String>>,
}

impl Headers {
    pub fn new() -> Self {
        Headers::default()
    }

    /// The first value for `key` (Go `Header.Get`, `None` for Go's "").
    pub fn get(&self, key: &str) -> Option<&str> {
        self.map
            .get(&canonical_header_key(key))
            .and_then(|values| values.first())
            .map(String::as_str)
    }

    /// The first value for `key`, or "" exactly like Go's `Header.Get`.
    pub fn get_str(&self, key: &str) -> &str {
        self.get(key).unwrap_or("")
    }

    /// All values for `key` (Go `Header.Values`).
    pub fn values(&self, key: &str) -> &[String] {
        self.map
            .get(&canonical_header_key(key))
            .map_or(&[], Vec::as_slice)
    }

    /// Replaces the values for `key` with `value` (Go `Header.Set`).
    pub fn set(&mut self, key: &str, value: impl Into<String>) {
        self.map
            .insert(canonical_header_key(key), vec![value.into()]);
    }

    /// Replaces the values for `key` with `values` (Go
    /// `h[http.CanonicalHeaderKey(k)] = values`).
    pub fn set_values(&mut self, key: &str, values: Vec<String>) {
        self.map.insert(canonical_header_key(key), values);
    }

    /// Appends `value` to `key` (Go `Header.Add`).
    pub fn add(&mut self, key: &str, value: impl Into<String>) {
        self.map
            .entry(canonical_header_key(key))
            .or_default()
            .push(value.into());
    }

    /// Removes `key` (Go `Header.Del`).
    pub fn del(&mut self, key: &str) {
        self.map.remove(&canonical_header_key(key));
    }

    /// Whether `key` is present, even with no values.
    pub fn contains(&self, key: &str) -> bool {
        self.map.contains_key(&canonical_header_key(key))
    }

    /// Inserts `key` exactly as given (Go `h[k] = v` with a non-canonical k).
    pub fn insert_raw(&mut self, key: impl Into<String>, values: Vec<String>) {
        self.map.insert(key.into(), values);
    }

    /// Exact-key lookup without canonicalization (Go `h[k]`).
    pub fn get_raw(&self, key: &str) -> Option<&Vec<String>> {
        self.map.get(key)
    }

    /// Removes `key` exactly as given.
    pub fn remove_raw(&mut self, key: &str) -> Option<Vec<String>> {
        self.map.remove(key)
    }

    /// Sorted `(key, values)` pairs.
    pub fn iter(&self) -> impl Iterator<Item = (&String, &Vec<String>)> {
        self.map.iter()
    }

    /// Sorted keys.
    pub fn keys(&self) -> impl Iterator<Item = &String> {
        self.map.keys()
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Whether any comma-separated element of any value for `key` equals
    /// `token` case-insensitively (Go `httpguts.HeaderValuesContainsToken`).
    pub fn has_token(&self, key: &str, token: &str) -> bool {
        self.values(key).iter().any(|value| {
            value
                .split(',')
                .any(|part| part.trim_matches([' ', '\t']).eq_ignore_ascii_case(token))
        })
    }

    /// Writes the headers as Go's `Header.WriteSubset` does: sorted by key,
    /// values with CR/LF replaced by spaces and trimmed, skipping `exclude`
    /// (canonical keys).
    pub(crate) fn write_subset(&self, out: &mut Vec<u8>, exclude: &[&str]) {
        for (key, values) in &self.map {
            if exclude.iter().any(|name| key.eq_ignore_ascii_case(name)) {
                continue;
            }
            for value in values {
                let cleaned: String = value
                    .chars()
                    .map(|c| if c == '\r' || c == '\n' { ' ' } else { c })
                    .collect();
                out.extend_from_slice(key.as_bytes());
                out.extend_from_slice(b": ");
                out.extend_from_slice(cleaned.trim_matches([' ', '\t']).as_bytes());
                out.extend_from_slice(b"\r\n");
            }
        }
    }
}

impl<'a> IntoIterator for &'a Headers {
    type Item = (&'a String, &'a Vec<String>);
    type IntoIter = std::collections::btree_map::Iter<'a, String, Vec<String>>;
    fn into_iter(self) -> Self::IntoIter {
        self.map.iter()
    }
}

impl<K: AsRef<str>, V: Into<String>> FromIterator<(K, V)> for Headers {
    fn from_iter<I: IntoIterator<Item = (K, V)>>(iter: I) -> Self {
        let mut headers = Headers::new();
        for (k, v) in iter {
            headers.add(k.as_ref(), v);
        }
        headers
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_key_matches_go() {
        for (input, want) in [
            ("a-b-c", "A-B-C"),
            ("a-1-c", "A-1-C"),
            ("User-Agent", "User-Agent"),
            ("uSER-aGENT", "User-Agent"),
            ("user-agent", "User-Agent"),
            ("USER-AGENT", "User-Agent"),
            ("x-clodex-retry", "X-Clodex-Retry"),
            ("session-id", "Session-Id"),
            ("ChatGPT-Account-ID", "Chatgpt-Account-Id"),
            ("foo bar", "foo bar"),
            ("foo\nbar", "foo\nbar"),
            ("", ""),
            ("üser-agent", "üser-agent"),
            ("_foo", "_foo"),
            ("foo-", "Foo-"),
        ] {
            assert_eq!(canonical_header_key(input), want, "{input:?}");
        }
    }

    #[test]
    fn get_set_add_del_are_case_insensitive() {
        let mut h = Headers::new();
        h.set("content-type", "a");
        h.add("Content-TYPE", "b");
        assert_eq!(h.get("CONTENT-TYPE"), Some("a"));
        assert_eq!(h.values("content-type"), ["a", "b"]);
        assert_eq!(h.keys().next().unwrap(), "Content-Type");
        h.del("content-type");
        assert!(h.is_empty());
        assert_eq!(h.get_str("x"), "");
    }

    #[test]
    fn write_subset_sorts_and_sanitizes() {
        let mut h = Headers::new();
        h.set("zeta", "1");
        h.set("alpha", " a\r\nb ");
        h.set("Skip", "x");
        let mut out = Vec::new();
        h.write_subset(&mut out, &["Skip"]);
        assert_eq!(out, b"Alpha: a  b\r\nZeta: 1\r\n");
    }

    #[test]
    fn has_token() {
        let mut h = Headers::new();
        h.add("Connection", "keep-alive, Close");
        assert!(h.has_token("connection", "close"));
        assert!(!h.has_token("connection", "upgrade"));
    }

    #[test]
    fn fuzz_header_keys_and_tokens() {
        let seed = b"x-forwarded-for: a, b\tc\r\nConnection: keep-alive, close";
        crate::tls::exercise_decoder(seed, 2048, |input| {
            let text = String::from_utf8_lossy(input);
            let key = canonical_header_key(&text);
            let _ = (
                valid_header_field_name(&key),
                valid_header_field_value(&text),
            );
            let mut h = Headers::new();
            h.add("Connection", text.as_ref());
            let _ = h.has_token("connection", "close");
        });
    }
}
