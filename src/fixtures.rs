//! Strict loader for source-backed protocol fixtures.
use crate::{
    auth::fsutil,
    json::{self, Raw, Value, field_name_matches as field},
    redact,
    util::go_quote as quote,
};
use std::{
    fmt,
    path::{Path, PathBuf},
};

#[derive(Debug, Default)]
pub struct Manifest {
    pub version: i64,
    pub fixtures: Vec<Fixture>,
}
#[derive(Debug, Default)]
pub struct Fixture {
    pub name: String,
    pub kind: String,
    pub file: String,
    pub provenance: String,
    pub events: Vec<Event>,
}
#[derive(Debug)]
pub struct Event {
    pub r#type: String,
    pub data: Raw,
}

#[derive(Debug)]
pub struct Error(String);
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for Error {}

pub fn load(root: impl AsRef<Path>) -> Result<Manifest, Error> {
    let root = std::path::absolute(root)
        .map_err(|e| Error(format!("resolve fixture root: {}", fsutil::error_text(&e))))?;
    let root = fsutil::eval_symlinks(&fsutil::clean(&root))
        .map_err(|e| Error(e.context("resolve fixture root").to_string()))?;
    let data = fsutil::read_file(&root.join("manifest.json"))
        .map_err(|e| Error(format!("read fixture manifest: {e}")))?;
    reject_secrets(&data)
        .map_err(|e| Error(format!("fixture manifest contains sensitive data: {e}")))?;
    let mut manifest =
        decode_manifest(&data).map_err(|e| Error(format!("decode fixture manifest: {e}")))?;
    if manifest.version != 1 {
        return Err(Error(format!(
            "unsupported fixture version {}; want 1",
            manifest.version
        )));
    }
    for f in &mut manifest.fixtures {
        let name = quote(&f.name);
        if f.provenance.trim().is_empty() {
            return Err(Error(format!("fixture {name} has empty provenance")));
        }
        if !matches!(f.kind.as_str(), "capture" | "regression") {
            return Err(Error(format!(
                "fixture {name} has unrecognized kind {}",
                quote(&f.kind)
            )));
        }
        let path = safe_path(&root, &f.file).map_err(|e| Error(format!("fixture {name}: {e}")))?;
        let data = fsutil::read_file(&path)
            .map_err(|e| Error(format!("fixture {name} read {}: {e}", quote(&f.file))))?;
        reject_secrets(&data)
            .map_err(|e| Error(format!("fixture {name} contains sensitive data: {e}")))?;
        f.events = parse_sse(&String::from_utf8_lossy(&data))
            .map_err(|e| Error(format!("fixture {name}: {e}")))?;
    }
    Ok(manifest)
}
fn safe_path(root: &Path, name: &str) -> Result<PathBuf, String> {
    let path = Path::new(name);
    if name.is_empty()
        || path.is_absolute()
        || name.contains(['\0', '\\'])
        || fsutil::clean(path).as_os_str() != path.as_os_str()
        || name == "."
        || path.starts_with("..")
    {
        return Err(format!("file {} is not a safe relative path", quote(name)));
    }
    let resolved = fsutil::eval_symlinks(&root.join(path))
        .map_err(|e| e.context(&format!("read {}", quote(name))).to_string())?;
    if !resolved.starts_with(root) {
        return Err(format!(
            "file {} is not a safe relative path beneath fixture root",
            quote(name)
        ));
    }
    Ok(resolved)
}

fn members(raw: &str, target: &str) -> Result<Vec<(String, Raw)>, String> {
    if raw == "null" {
        return Ok(vec![]);
    }
    json::split_object(raw)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| {
            format!(
                "json: cannot unmarshal {} into {target}",
                json::parse(raw).unwrap().kind()
            )
        })
}
fn decode_manifest(data: &[u8]) -> Result<Manifest, String> {
    let (start, end) = json::decode_next(data, 0).map_err(|e| e.to_string())?;
    let mut m = Manifest::default();
    for (key, v) in members(
        &String::from_utf8_lossy(&data[start..end]),
        "Go value of type fixtures.Manifest",
    )? {
        if field(&key, "version") {
            if let Some(n) = json::unmarshal_i64(v.as_str()).map_err(|e| {
                format!(
                    "json: cannot unmarshal {} into Go struct field Manifest.version of type int",
                    e.value
                )
            })? {
                m.version = n
            }
        } else if field(&key, "fixtures") {
            m.fixtures.clear();
            if v.as_str() == "null" {
                continue;
            }
            let arr=json::split_array(v.as_str()).map_err(|e|e.to_string())?.ok_or_else(||format!("json: cannot unmarshal {} into Go struct field Manifest.fixtures of type []fixtures.Fixture",v.parse().unwrap().kind()))?;
            for raw in arr {
                let mut f = Fixture::default();
                for (key, v) in members(
                    raw.as_str(),
                    "Go struct field Manifest.fixtures of type fixtures.Fixture",
                )? {
                    let (name, dst) = if field(&key, "name") {
                        ("name", &mut f.name)
                    } else if field(&key, "kind") {
                        ("kind", &mut f.kind)
                    } else if field(&key, "file") {
                        ("file", &mut f.file)
                    } else if field(&key, "provenance") {
                        ("provenance", &mut f.provenance)
                    } else {
                        return Err(format!("json: unknown field {}", quote(&key)));
                    };
                    if let Some(s)=json::unmarshal_string(v.as_str()).map_err(|e|format!("json: cannot unmarshal {} into Go struct field Fixture.fixtures.{name} of type string",e.value))?{*dst=s}
                }
                m.fixtures.push(f)
            }
        } else {
            return Err(format!("json: unknown field {}", quote(&key)));
        }
    }
    if data[end..]
        .iter()
        .find(|b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
        .is_some_and(|b| !matches!(b, b']' | b'}'))
    {
        return Err("trailing JSON value".into());
    }
    Ok(m)
}
fn parse_sse(data: &str) -> Result<Vec<Event>, String> {
    let body = data
        .strip_suffix("\n\n")
        .filter(|_| !data.contains('\r'))
        .ok_or("invalid SSE framing: records must use LF and end with a blank line")?;
    let mut events = vec![];
    for (i, block) in body.split("\n\n").enumerate() {
        let n = i + 1;
        let Some((typ, payload)) = block
            .strip_prefix("event: ")
            .and_then(|b| b.split_once("\ndata: "))
            .filter(|(t, p)| !t.contains('\n') && !p.contains('\n'))
        else {
            return Err(format!(
                "invalid SSE framing in record {n}: want event/data pair"
            ));
        };
        if typ.is_empty() {
            return Err(format!(
                "invalid SSE framing in record {n}: empty event type"
            ));
        }
        let value = json::parse(payload)
            .map_err(|_| format!("invalid JSON data payload in SSE record {n}"))?;
        validate_numbers(&value).map_err(|s|format!("invalid JSON data payload in SSE record {n}: json: cannot unmarshal number {s} into Go value of type float64"))?;
        reject_values(&value, "data")
            .map_err(|e| format!("sensitive data in SSE record {n}: {e}"))?;
        events.push(Event {
            r#type: typ.into(),
            data: Raw::new_unchecked(payload),
        })
    }
    Ok(events)
}
fn validate_numbers(value: &Value) -> Result<(), &str> {
    match value {
        Value::Number(n) if n.as_f64().is_none() => Err(n.as_str()),
        Value::Array(a) => a.iter().try_for_each(validate_numbers),
        Value::Object(m) => m.iter().try_for_each(|(_, v)| validate_numbers(v)),
        _ => Ok(()),
    }
}
fn reject_values(v: &Value, path: &str) -> Result<(), String> {
    match v {
        Value::Object(m) => {
            for (k, child) in m.iter() {
                let child_path = format!("{path}.{k}");
                let normalized = k.to_lowercase().replace(['_', '-', '.', ' '], "");
                let sensitive = matches!(
                    normalized.as_str(),
                    "account"
                        | "accountid"
                        | "accesstoken"
                        | "apikey"
                        | "auth"
                        | "authorization"
                        | "credential"
                        | "credentials"
                        | "email"
                        | "encryptedcontent"
                        | "password"
                        | "refreshtoken"
                ) || redact::sensitive_name(k);
                if sensitive
                    && let Some(s) = child.as_str()
                    && !matches!(s, "[REDACTED]" | redact::MARKER)
                {
                    return Err(format!("{child_path} must be literal [REDACTED]"));
                }
                reject_values(child, &child_path)?
            }
        }
        Value::Array(a) => {
            for (i, child) in a.iter().enumerate() {
                reject_values(child, &format!("{path}[{i}]"))?
            }
        }
        _ => {}
    }
    Ok(())
}

// Byte classes and ASCII word boundaries used by the four Go regular expressions.
fn word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}
fn token(b: u8) -> bool {
    word(b) || b == b'-'
}
fn run(bytes: &[u8], pred: impl Fn(u8) -> bool) -> usize {
    bytes.iter().take_while(|&&b| pred(b)).count()
}
fn jwt(mut s: &[u8]) -> bool {
    for _ in 0..2 {
        let Some(rest) = s.strip_prefix(b"eyJ") else {
            return false;
        };
        let len = run(rest, token);
        if len < 5 || rest.get(len) != Some(&b'.') {
            return false;
        }
        s = &rest[len + 1..]
    }
    s.first().is_some_and(|&b| token(b))
}
fn email(data: &[u8], at: usize) -> bool {
    let mut start = at;
    while start > 0 && (token(data[start - 1]) || b".%+".contains(&data[start - 1])) {
        start -= 1
    }
    if !(start..at).any(|j| word(data[j]) != (j > 0 && word(data[j - 1]))) {
        return false;
    }
    let domain = &data[at + 1..];
    for (j, &b) in domain.iter().enumerate() {
        if !b.is_ascii_alphanumeric() && !b".-".contains(&b) {
            break;
        }
        if b == b'.' && j > 0 {
            let tld = &domain[j + 1..];
            let n = run(tld, |b| b.is_ascii_alphabetic());
            if n >= 2 && !tld.get(n).is_some_and(|&b| word(b)) {
                return true;
            }
        }
    }
    false
}
fn reject_secrets(data: &[u8]) -> Result<(), String> {
    let mut found = None;
    for (i, &b) in data.iter().enumerate() {
        let s = &data[i..];
        if b == b'@' && found.is_none() && email(data, i) {
            found = Some("email")
        }
        if i > 0 && word(data[i - 1]) {
            continue;
        }
        if let Some(rest) = s.strip_prefix(b"sk-")
            && run(rest, token) >= 20
        {
            found = Some("API key");
            break;
        }
        if jwt(s) {
            found = Some("JWT")
        }
        if found != Some("JWT")
            && s.get(..6)
                .is_some_and(|p| p.eq_ignore_ascii_case(b"bearer"))
        {
            let n = run(&s[6..], |b| matches!(b, b' ' | b'\t'));
            if n > 0 && run(&s[6 + n..], |b| token(b) || b".~+/=".contains(&b)) >= 8 {
                found = Some("bearer credential")
            }
        }
    }
    match found {
        Some(name) => Err(format!("detected {name} pattern")),
        None => Ok(()),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{codexstream as cs, reducer, testutil::TempDir, util::Cancel};
    use std::fs;

    #[test]
    fn load_testdata() {
        let m = load("testdata").unwrap();
        assert_eq!(m.version, 1);
        assert_eq!(m.fixtures.len(), 9);
        let want: &[(&str, &[&str])] = &[
            (
                "real_text_http",
                &[
                    "response.output_item.added",
                    "response.output_item.done",
                    "response.output_item.added",
                    "response.content_part.added",
                    "response.output_text.delta",
                    "response.output_text.delta",
                    "response.output_text.delta",
                    "response.output_text.delta",
                    "response.output_text.delta",
                    "response.output_text.delta",
                    "response.output_text.done",
                    "response.content_part.done",
                    "response.output_item.done",
                    "response.completed",
                ],
            ),
            (
                "real_tool_roundtrip",
                &[
                    "response.output_item.added",
                    "response.output_item.done",
                    "response.output_item.added",
                    "response.function_call_arguments.done",
                    "response.output_item.done",
                    "response.completed",
                    "response.output_item.added",
                    "response.output_text.done",
                    "response.output_item.done",
                    "response.completed",
                ],
            ),
            (
                "real_parallel_function_calls",
                &[
                    "response.output_item.added",
                    "response.reasoning_summary_text.done",
                    "response.output_item.done",
                    "response.output_item.added",
                    "response.function_call_arguments.done",
                    "response.output_item.done",
                    "response.output_item.added",
                    "response.function_call_arguments.done",
                    "response.output_item.done",
                    "response.completed",
                ],
            ),
            (
                "real_web_search",
                &[
                    "response.output_item.added",
                    "response.output_item.done",
                    "response.output_item.added",
                    "response.web_search_call.searching",
                    "response.output_item.done",
                    "response.output_item.added",
                    "response.reasoning_summary_text.done",
                    "response.output_item.done",
                    "response.output_item.added",
                    "response.output_text.done",
                    "response.output_item.done",
                    "response.completed",
                ],
            ),
            (
                "real_dog_image",
                &[
                    "response.output_item.added",
                    "response.reasoning_summary_text.done",
                    "response.output_item.done",
                    "response.output_item.added",
                    "response.output_text.done",
                    "response.output_item.done",
                    "response.completed",
                ],
            ),
            (
                "regression_credited_rate_limit",
                &[
                    "codex.rate_limits",
                    "response.output_item.added",
                    "response.output_text.delta",
                    "response.output_item.done",
                    "response.completed",
                ],
            ),
            (
                "regression_terminal_only_completed",
                &["response.completed"],
            ),
            ("regression_terminal_only_done", &["response.done"]),
            ("regression_incomplete", &["response.incomplete"]),
        ];
        assert_eq!(want.len(), m.fixtures.len());
        for &(name, expected) in want {
            let f = m.fixtures.iter().find(|f| f.name == name).unwrap();
            assert!(!f.provenance.trim().is_empty());
            assert_eq!(
                f.events
                    .iter()
                    .map(|e| e.r#type.as_str())
                    .collect::<Vec<_>>(),
                expected,
                "{name}"
            );
        }
    }
    #[test]
    fn real_capture_semantics() {
        let m = load("testdata").unwrap();
        let fixture = |name: &str| m.fixtures.iter().find(|f| f.name == name).unwrap();
        let item = |f: &Fixture, i: usize| {
            f.events[i]
                .data
                .parse()
                .unwrap()
                .get("item")
                .unwrap()
                .clone()
        };
        let total = |f: &Fixture, i: usize| {
            f.events[i]
                .data
                .parse()
                .unwrap()
                .get("response")
                .unwrap()
                .get("usage")
                .unwrap()
                .get("total_tokens")
                .unwrap()
                .as_i64()
                .unwrap()
        };
        fn s<'a>(v: &'a Value, k: &str) -> &'a str {
            v.get(k).unwrap().as_str().unwrap()
        }
        fn text(v: &Value) -> &str {
            let a = v.get("content").unwrap().as_array().unwrap();
            assert_eq!(a.len(), 1);
            s(&a[0], "text")
        }
        let f = fixture("real_tool_roundtrip");
        let r = item(f, 1);
        assert_eq!(s(&r, "type"), "reasoning");
        assert_eq!(s(&r, "encrypted_content"), "[REDACTED]");
        let c = item(f, 4);
        assert_eq!(s(&c, "name"), "exec_command");
        assert_eq!(s(&c, "call_id"), "call_J9SBcdmlpAKgDYST6TYxKlZu");
        assert_eq!(
            s(&c, "arguments"),
            r#"{"cmd":"pwd","login":true,"max_output_tokens":2000,"workdir":"[REDACTED_PATH]","yield_time_ms":1000}"#
        );
        let msg = item(f, 8);
        assert_eq!(s(&msg, "type"), "message");
        assert_eq!(text(&msg), "[REDACTED_PATH]");
        assert_eq!(total(f, 9), 17312);
        let f = fixture("real_parallel_function_calls");
        for (i, id, args) in [
            (5, "call_pPjUcB7YQAzjsrCqZMNFSb76", r#"{"label":"FIRST"}"#),
            (8, "call_9TUpiLhd0rskL8wXXbIA56Di", r#"{"label":"SECOND"}"#),
        ] {
            let c = item(f, i);
            assert_eq!(s(&c, "name"), "lookup");
            assert_eq!(s(&c, "call_id"), id);
            assert_eq!(s(&c, "arguments"), args)
        }
        assert_eq!(total(f, 9), 152);
        let f = fixture("real_web_search");
        let search = item(f, 4);
        assert_eq!(s(&search, "type"), "web_search_call");
        let action = search.get("action").unwrap();
        assert_eq!(s(action, "type"), "search");
        assert_eq!(
            s(action, "query"),
            "site:go.dev/dl Go release stable newest go.dev today"
        );
        assert!(text(&item(f, 10)).contains("Go 1.26.5"));
        let f = fixture("real_dog_image");
        assert_eq!(s(&item(f, 2), "encrypted_content"), "[REDACTED]");
        assert_eq!(text(&item(f, 5)), "This is a Great Dane dog.");
        assert_eq!(total(f, 6), 356)
    }
    fn root(version: i64, kind: &str, file: &str, source: &str, data: Option<&str>) -> TempDir {
        let dir = TempDir::new();
        fs::write(dir.join("manifest.json"),format!(r#"{{"version":{version},"fixtures":[{{"name":"case","kind":"{kind}","file":"{file}","provenance":"{source}"}}]}}"#)).unwrap();
        if let Some(data) = data {
            fs::write(dir.join(file), data).unwrap()
        }
        dir
    }
    #[test]
    fn load_rejects_invalid_manifest_or_fixture() {
        let valid = Some("event: response.completed\ndata: {\"type\":\"response.completed\"}\n\n");
        let src = "test source";
        let file = "fixture.sse";
        let kind = "regression";
        for (version, k, f, p, d, want) in [
            (2, kind, file, src, valid, "version"),
            (1, kind, file, "  ", valid, "provenance"),
            (1, kind, "../fixture.sse", src, None, "safe relative path"),
            (
                1,
                kind,
                file,
                src,
                Some("event: response.completed\ndata: {}\nevent: response.done\ndata: {}\n\n"),
                "framing",
            ),
            (
                1,
                kind,
                file,
                src,
                Some("event: response.completed\ndata: {invalid}\n\n"),
                "JSON",
            ),
            (1, kind, "missing.sse", src, None, "read"),
            (1, "invented", file, src, valid, "kind"),
        ] {
            let dir = root(version, k, f, p, d);
            let e = load(dir.path()).unwrap_err().to_string();
            assert!(e.contains(want), "{e}");
        }
    }
    #[test]
    fn load_rejects_secrets() {
        for payload in [
            r#"{"key":"sk-proj-abcdefghijklmnopqrstuvwxyz123456"}"#,
            r#"{"token":"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature"}"#,
            r#"{"refresh_token":"live-refresh-token"}"#,
            r#"{"account_id":"account-123"}"#,
            r#"{"email":"person@example.com"}"#,
            r#"{"id_token":"live-id-token"}"#,
            r#"{"client_secret":"live-client-secret"}"#,
            r#"{"chatgpt_account_id":"acct-live-id"}"#,
            r#"{"token":"live-generic-token"}"#,
            r#"{"header":"BeArEr xxyyzz=="}"#,
        ] {
            let dir = root(
                1,
                "regression",
                "fixture.sse",
                "test source",
                Some(&format!("event: response.completed\ndata: {payload}\n\n")),
            );
            assert!(
                load(dir.path())
                    .unwrap_err()
                    .to_string()
                    .contains("sensitive"),
                "{payload}"
            )
        }
    }
    #[cfg(unix)]
    #[test]
    fn refuses_symlink_escape() {
        let dir = root(1, "capture", "fixture.sse", "test source", None);
        let other = TempDir::new();
        std::os::unix::fs::symlink(other.path(), dir.join("fixture.sse")).unwrap();
        assert!(
            load(dir.path())
                .unwrap_err()
                .to_string()
                .contains("beneath fixture root")
        );
    }
    #[test]
    fn golden_fixtures_reduce() {
        for f in load("testdata").unwrap().fixtures {
            let bytes = fs::read(Path::new("testdata").join(f.file)).unwrap();
            let mut parser = cs::Parser::new(Cancel::new(), &bytes[..], cs::Options::default());
            let mut r = reducer::Reducer::new();
            loop {
                let event = match parser.next_event() {
                    Err(cs::Error::Eof) => break,
                    result => result.unwrap(),
                };
                let result = r.push(&event, &mut vec![]);
                if matches!(
                    f.name.as_str(),
                    "regression_terminal_only_completed" | "regression_terminal_only_done"
                ) {
                    assert_eq!(result, Err(reducer::Error::EmptyCompletion))
                } else {
                    result.unwrap()
                }
                if f.name == "real_tool_roundtrip" && event.terminal() {
                    break;
                }
            }
        }
    }
}
