//! Go `net/url` parsing and formatting ([`Url`]), with Go's error strings.

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use crate::util::{self, Values, go_quote};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Path,
    UserPassword,
    Host,
    Zone,
    Fragment,
}

/// Go `*url.Error` as returned by `url.Parse`: `parse "raw": reason`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    pub url: String,
    pub reason: String,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "parse {}: {}", go_quote(&self.url), self.reason)
    }
}

impl std::error::Error for ParseError {}

/// Go `url.Userinfo`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Userinfo {
    pub username: String,
    /// `None` when no password was given (Go `passwordSet == false`).
    pub password: Option<String>,
}

impl Userinfo {
    /// Go `url.User`.
    pub fn new(username: impl Into<String>) -> Self {
        Userinfo {
            username: username.into(),
            password: None,
        }
    }

    /// Go `url.UserPassword`.
    pub fn with_password(username: impl Into<String>, password: impl Into<String>) -> Self {
        Userinfo {
            username: username.into(),
            password: Some(password.into()),
        }
    }
}

impl fmt::Display for Userinfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&escape(&self.username, Mode::UserPassword))?;
        if let Some(password) = &self.password {
            write!(f, ":{}", escape(password, Mode::UserPassword))?;
        }
        Ok(())
    }
}

/// Go `url.URL`. `path` and `fragment` are decoded; `raw_path` and
/// `raw_fragment` are set only when the default encoding differs.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Url {
    pub scheme: String,
    pub opaque: String,
    pub user: Option<Userinfo>,
    /// `host` or `host:port`.
    pub host: String,
    pub path: String,
    pub raw_path: String,
    pub omit_host: bool,
    pub force_query: bool,
    pub raw_query: String,
    pub fragment: String,
    pub raw_fragment: String,
}

impl Url {
    /// Go `url.Parse`.
    pub fn parse(raw: &str) -> Result<Url, ParseError> {
        let fail = |reason| ParseError {
            url: raw.to_string(),
            reason,
        };
        let (rest, fragment) = raw.split_once('#').unwrap_or((raw, ""));
        let mut url = parse(rest, false).map_err(|reason| ParseError {
            url: rest.to_string(),
            reason,
        })?;
        if !fragment.is_empty() {
            url.fragment = unescape(fragment, Mode::Fragment).map_err(fail)?;
            if escape(&url.fragment, Mode::Fragment) != fragment {
                url.raw_fragment = fragment.to_string();
            }
        }
        Ok(url)
    }

    /// Go `url.ParseRequestURI`: an absolute URI or absolute path; `#` is not
    /// treated as a fragment separator.
    pub fn parse_request_uri(raw: &str) -> Result<Url, ParseError> {
        parse(raw, true).map_err(|reason| ParseError {
            url: raw.to_string(),
            reason,
        })
    }

    /// Go `URL.Hostname`: the host without port or IPv6 brackets.
    pub fn hostname(&self) -> &str {
        split_host_port(&self.host).0
    }

    /// Go `URL.Port`: the numeric port, or "".
    pub fn port(&self) -> &str {
        split_host_port(&self.host).1
    }

    /// Go `URL.Query`: parsed query values; malformed pairs are dropped.
    pub fn query(&self) -> Values {
        parse_query(&self.raw_query).0
    }

    /// Go `URL.EscapedPath`.
    pub fn escaped_path(&self) -> String {
        if !self.raw_path.is_empty()
            && valid_encoded(&self.raw_path, Mode::Path)
            && unescape(&self.raw_path, Mode::Path).as_deref() == Ok(&self.path)
        {
            return self.raw_path.clone();
        }
        if self.path == "*" {
            return "*".to_string();
        }
        escape(&self.path, Mode::Path)
    }

    /// Go `URL.EscapedFragment`.
    pub fn escaped_fragment(&self) -> String {
        if !self.raw_fragment.is_empty()
            && valid_encoded(&self.raw_fragment, Mode::Fragment)
            && unescape(&self.raw_fragment, Mode::Fragment).as_deref() == Ok(&self.fragment)
        {
            return self.raw_fragment.clone();
        }
        escape(&self.fragment, Mode::Fragment)
    }

    /// Go `URL.RequestURI`: what an origin-form request line carries.
    pub fn request_uri(&self) -> String {
        let mut out = if self.opaque.is_empty() {
            match self.escaped_path() {
                path if path.is_empty() => "/".to_string(),
                path => path,
            }
        } else if self.opaque.starts_with("//") {
            format!("{}:{}", self.scheme, self.opaque)
        } else {
            self.opaque.clone()
        };
        if self.force_query || !self.raw_query.is_empty() {
            out.push('?');
            out.push_str(&self.raw_query);
        }
        out
    }

    /// Go `URL.Redacted`: [`fmt::Display`] with any password as "xxxxx".
    pub fn redacted(&self) -> String {
        let mut url = self.clone();
        if let Some(Userinfo {
            password: Some(password),
            ..
        }) = &mut url.user
        {
            *password = "xxxxx".to_string();
        }
        url.to_string()
    }
}

impl FromStr for Url {
    type Err = ParseError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Url::parse(s)
    }
}

/// Go `URL.String`.
impl fmt::Display for Url {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut out = String::new();
        if !self.scheme.is_empty() {
            out.push_str(&self.scheme);
            out.push(':');
        }
        if !self.opaque.is_empty() {
            out.push_str(&self.opaque);
        } else {
            let has_authority =
                !self.scheme.is_empty() || !self.host.is_empty() || self.user.is_some();
            let omit = self.omit_host && self.host.is_empty() && self.user.is_none();
            if has_authority && !omit {
                if !self.host.is_empty() || !self.path.is_empty() || self.user.is_some() {
                    out.push_str("//");
                }
                if let Some(user) = &self.user {
                    out.push_str(&user.to_string());
                    out.push('@');
                }
                out.push_str(&escape(&self.host, Mode::Host));
            }
            let mut path = self.escaped_path();
            if omit && path.starts_with("//") {
                // Keep the path from being re-parsed as an authority.
                out.push_str("%2F");
                path.remove(0);
            }
            if !path.is_empty() && !path.starts_with('/') && !self.host.is_empty() {
                out.push('/');
            }
            if out.is_empty() && path.split('/').next().is_some_and(|s| s.contains(':')) {
                out.push_str("./");
            }
            out.push_str(&path);
        }
        if self.force_query || !self.raw_query.is_empty() {
            out.push('?');
            out.push_str(&self.raw_query);
        }
        if !self.fragment.is_empty() {
            out.push('#');
            out.push_str(&self.escaped_fragment());
        }
        f.write_str(&out)
    }
}

/// Go `url.ParseQuery`: every well-formed pair, plus the first error met.
pub fn parse_query(query: &str) -> (Values, Option<String>) {
    let mut values = Values::new();
    let mut first_error = None;
    for pair in query.split('&') {
        if pair.contains(';') {
            first_error.get_or_insert_with(|| "invalid semicolon separator in query".to_string());
            continue;
        }
        if pair.is_empty() {
            continue;
        }
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        match (util::query_unescape(key), util::query_unescape(value)) {
            (Ok(key), Ok(value)) => values.add(key, value),
            (Err(e), _) | (_, Err(e)) => {
                first_error.get_or_insert_with(|| e.to_string());
            }
        }
    }
    (values, first_error)
}

fn parse(raw: &str, via_request: bool) -> Result<Url, String> {
    if raw.bytes().any(|b| b < b' ' || b == 0x7f) {
        return Err("net/url: invalid control character in URL".into());
    }
    if raw.is_empty() && via_request {
        return Err("empty url".into());
    }
    let mut url = Url::default();
    if raw == "*" {
        url.path = "*".into();
        return Ok(url);
    }
    let (scheme, mut rest) = split_scheme(raw)?;
    url.scheme = scheme.to_ascii_lowercase();
    if rest.ends_with('?') && rest.matches('?').count() == 1 {
        url.force_query = true;
        rest = &rest[..rest.len() - 1];
    } else if let Some((before, query)) = rest.split_once('?') {
        rest = before;
        url.raw_query = query.to_string();
    }
    if !rest.starts_with('/') {
        if !url.scheme.is_empty() {
            url.opaque = rest.to_string();
            return Ok(url);
        }
        if via_request {
            return Err("invalid URI for request".into());
        }
        if rest.split('/').next().is_some_and(|s| s.contains(':')) {
            return Err("first path segment in URL cannot contain colon".into());
        }
    }
    if (!url.scheme.is_empty() || !via_request && !rest.starts_with("///"))
        && let Some(after) = rest.strip_prefix("//")
    {
        let split = after.find('/').unwrap_or(after.len());
        (url.user, url.host) = parse_authority(&url.scheme, &after[..split])?;
        rest = &after[split..];
    } else if !url.scheme.is_empty() && rest.starts_with('/') {
        url.omit_host = true;
    }
    url.path = unescape(rest, Mode::Path)?;
    if escape(&url.path, Mode::Path) != rest {
        url.raw_path = rest.to_string();
    }
    Ok(url)
}

fn split_scheme(raw: &str) -> Result<(&str, &str), String> {
    for (i, c) in raw.bytes().enumerate() {
        match c {
            b'a'..=b'z' | b'A'..=b'Z' => {}
            b'0'..=b'9' | b'+' | b'-' | b'.' if i > 0 => {}
            b':' if i == 0 => return Err("missing protocol scheme".into()),
            b':' => return Ok((&raw[..i], &raw[i + 1..])),
            _ => return Ok(("", raw)),
        }
    }
    Ok(("", raw))
}

fn parse_authority(scheme: &str, authority: &str) -> Result<(Option<Userinfo>, String), String> {
    let Some((userinfo, host)) = authority.rsplit_once('@') else {
        return Ok((None, parse_host(scheme, authority)?));
    };
    let host = parse_host(scheme, host)?;
    let valid = |b: u8| b.is_ascii_alphanumeric() || b"-._:~!$&'()*+,;=%@".contains(&b);
    if !userinfo.bytes().all(valid) {
        return Err("net/url: invalid userinfo".into());
    }
    let user = match userinfo.split_once(':') {
        None => Userinfo::new(unescape(userinfo, Mode::UserPassword)?),
        Some((name, password)) => Userinfo::with_password(
            unescape(name, Mode::UserPassword)?,
            unescape(password, Mode::UserPassword)?,
        ),
    };
    Ok((Some(user), host))
}

fn parse_host(scheme: &str, host: &str) -> Result<String, String> {
    let bad_port = |p: &str| format!("invalid port {} after host", go_quote(p));
    if host.rfind('[').is_some_and(|i| i > 0) {
        return Err("invalid IP-literal".into());
    }
    if let Some(literal) = host.strip_prefix('[') {
        let end = literal.rfind(']').ok_or("missing ']' in host")?;
        let (name, colon_port) = (&literal[..end], &literal[end + 1..]);
        if !valid_optional_port(colon_port) {
            return Err(bad_port(colon_port));
        }
        // RFC 6874: "%25" introduces a zone identifier.
        let zone = name.find("%25").unwrap_or(name.len());
        let address = unescape(&name[..zone], Mode::Host)?;
        let name = format!("{address}{}", unescape(&name[zone..], Mode::Zone)?);
        let quoted = go_quote(&name);
        if address.parse::<Ipv4Addr>().is_ok() {
            return Err("invalid IP-literal".into());
        }
        if address.parse::<Ipv6Addr>().is_err() {
            return Err(format!(
                "invalid host: ParseAddr({quoted}): unable to parse IP"
            ));
        }
        if name.len() == address.len() + 1 {
            return Err(format!(
                "invalid host: ParseAddr({quoted}): zone must be a non-empty string"
            ));
        }
        return Ok(format!("[{name}]{colon_port}"));
    }
    // Only HTTP URLs are strict about a single colon; others may hold lists.
    let colon = match scheme {
        "http" | "https" => host.find(':'),
        _ => host.rfind(':'),
    };
    if let Some(i) = colon
        && !valid_optional_port(&host[i..])
    {
        return Err(bad_port(&host[i..]));
    }
    unescape(host, Mode::Host)
}

fn valid_optional_port(port: &str) -> bool {
    port.is_empty()
        || port
            .strip_prefix(':')
            .is_some_and(|digits| digits.bytes().all(|b| b.is_ascii_digit()))
}

/// Splits `host:port`, unbracketing an IPv6 literal (Go `url.splitHostPort`).
pub(crate) fn split_host_port(host_port: &str) -> (&str, &str) {
    let (mut host, mut port) = (host_port, "");
    if let Some(colon) = host.rfind(':')
        && valid_optional_port(&host[colon..])
    {
        (host, port) = (&host_port[..colon], &host_port[colon + 1..]);
    }
    if let Some(inner) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        host = inner;
    }
    (host, port)
}

/// Go `url.shouldEscape`.
fn should_escape(c: u8, mode: Mode) -> bool {
    if c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.' | b'~') {
        return false;
    }
    if matches!(mode, Mode::Host | Mode::Zone) && b"!$&'()*+,;=:[]<>\"".contains(&c) {
        return false;
    }
    if b"$&+,/:;=?@".contains(&c) {
        return match mode {
            Mode::Path => c == b'?',
            Mode::UserPassword => matches!(c, b'@' | b'/' | b'?' | b':'),
            Mode::Fragment => false,
            Mode::Host | Mode::Zone => true,
        };
    }
    !(mode == Mode::Fragment && matches!(c, b'!' | b'(' | b')' | b'*'))
}

fn escape(s: &str, mode: Mode) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if should_escape(b, mode) {
            out.push_str(&format!("%{b:02X}"));
        } else {
            out.push(b as char);
        }
    }
    out
}

fn valid_encoded(s: &str, mode: Mode) -> bool {
    s.bytes()
        .all(|b| b"!$&'()*+,;=:@[]%".contains(&b) || !should_escape(b, mode))
}

fn unescape(s: &str, mode: Mode) -> Result<String, String> {
    let bytes = s.as_bytes();
    let bad = |part: &[u8]| {
        let part = String::from_utf8_lossy(part);
        format!("invalid URL escape {}", go_quote(&part))
    };
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'%' {
            let digit = |j: usize| bytes.get(j).and_then(|c| (*c as char).to_digit(16));
            let (Some(hi), Some(lo)) = (digit(i + 1), digit(i + 2)) else {
                return Err(bad(&bytes[i..bytes.len().min(i + 3)]));
            };
            let value = (hi * 16 + lo) as u8;
            let rejected = match mode {
                Mode::Host => hi < 8 && value != b'%',
                Mode::Zone => value != b'%' && value != b' ' && should_escape(value, Mode::Host),
                _ => false,
            };
            if rejected {
                return Err(bad(&bytes[i..i + 3]));
            }
            out.push(value);
            i += 3;
            continue;
        }
        if matches!(mode, Mode::Host | Mode::Zone) && b < 0x80 && should_escape(b, mode) {
            let c = go_quote(&(b as char).to_string());
            return Err(format!("invalid character {c} in host name"));
        }
        out.push(b);
        i += 1;
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_parts() {
        let u = Url::parse("HTTPS://us%40er:p%3Aw@Example.com:8443/a%20b/c?x=1&y=a+b#frag%20x")
            .unwrap();
        assert_eq!(u.scheme, "https");
        assert_eq!(u.user, Some(Userinfo::with_password("us@er", "p:w")));
        assert_eq!((u.hostname(), u.port()), ("Example.com", "8443"));
        assert_eq!(u.path, "/a b/c");
        assert_eq!(u.query().get("y"), "a b");
        assert_eq!(u.fragment, "frag x");
        assert_eq!(u.request_uri(), "/a%20b/c?x=1&y=a+b");
        assert_eq!(
            u.redacted(),
            "https://us%40er:xxxxx@Example.com:8443/a%20b/c?x=1&y=a+b#frag%20x"
        );
    }

    #[test]
    fn strings_round_trip() {
        for s in [
            "http://www.google.com",
            "http://www.google.com/",
            "http://www.google.com/file%20one%26two",
            "ftp://webmaster@www.google.com/",
            "http://www.google.com/?",
            "http://www.google.com/?q=go+language",
            "http://www.google.com/a%2Fb",
            "mailto:webmaster@golang.org",
            "/a/b?c",
            "//user@foo/path",
            "http://[fe80::1]:8080/",
            "http://[fe80::1%25en0]/",
            "http:/oauth/x",
            "a/b/c",
            "",
        ] {
            assert_eq!(Url::parse(s).unwrap().to_string(), s);
        }
        assert_eq!(
            Url::parse("http:////h/p").unwrap().to_string(),
            "http:////h/p"
        );
        assert_eq!(Url::parse("http://[::1]:80/").unwrap().hostname(), "::1");
    }

    #[test]
    fn errors_match_go() {
        for (input, want) in [
            (":x", r#"parse ":x": missing protocol scheme"#),
            (
                "a:b:c/d\n",
                r#"parse "a:b:c/d\n": net/url: invalid control character in URL"#,
            ),
            (
                "1a:b",
                r#"parse "1a:b": first path segment in URL cannot contain colon"#,
            ),
            (
                "http://a b/",
                r#"parse "http://a b/": invalid character " " in host name"#,
            ),
            (
                "http://h:x/",
                r#"parse "http://h:x/": invalid port ":x" after host"#,
            ),
            (
                "http://[::1/",
                r#"parse "http://[::1/": missing ']' in host"#,
            ),
            (
                "http://a:1:2/",
                r#"parse "http://a:1:2/": invalid port ":1:2" after host"#,
            ),
            (
                "http://a[::1]/",
                r#"parse "http://a[::1]/": invalid IP-literal"#,
            ),
            (
                "http://[1.2.3.4]/",
                r#"parse "http://[1.2.3.4]/": invalid IP-literal"#,
            ),
            (
                "http://[zz]/",
                r#"parse "http://[zz]/": invalid host: ParseAddr("zz"): unable to parse IP"#,
            ),
            ("/a%zz", r#"parse "/a%zz": invalid URL escape "%zz""#),
            ("/a%2", r#"parse "/a%2": invalid URL escape "%2""#),
            (
                "http://u\"@h/",
                r#"parse "http://u\"@h/": net/url: invalid userinfo"#,
            ),
        ] {
            assert_eq!(Url::parse(input).unwrap_err().to_string(), want);
        }
        assert_eq!(
            Url::parse_request_uri("foo").unwrap_err().to_string(),
            r#"parse "foo": invalid URI for request"#
        );
        assert!(Url::parse_request_uri("").is_err());
        assert_eq!(Url::parse_request_uri("*").unwrap().path, "*");
        // A request path may begin with two slashes; it is not an authority.
        assert_eq!(Url::parse_request_uri("//a/b").unwrap().path, "//a/b");
    }

    #[test]
    fn query_errors_keep_good_pairs() {
        let (values, error) = parse_query("a=1&b;c=2&d=%zz&e=5&f");
        assert_eq!((values.get("a"), values.get("e")), ("1", "5"));
        assert!(values.has("f") && !values.has("d"));
        assert_eq!(error.unwrap(), "invalid semicolon separator in query");
    }

    #[test]
    fn fuzz_urls_and_queries() {
        let seed = b"https://user:p%40ss@[fe80::1%25en0]:8443/a%2Fb/../c;x?q=1&r=%zz&s#frag%20";
        crate::tls::exercise_decoder(seed, 2048, |input| {
            let text = String::from_utf8_lossy(input);
            for url in [Url::parse(&text), Url::parse_request_uri(&text)]
                .into_iter()
                .flatten()
            {
                let _ = (url.hostname(), url.port(), url.query(), url.redacted());
                let _ = (
                    url.escaped_path(),
                    url.escaped_fragment(),
                    url.request_uri(),
                );
            }
            let _ = parse_query(&text);
            let _ = split_host_port(&text);
        });
    }
}
