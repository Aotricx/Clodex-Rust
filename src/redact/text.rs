//! Hand-written matchers equivalent to the Go RE2 patterns behind `redact.Text`.
//!
//! Each `find_*` function returns the leftmost-first match at or after `from`, exactly as Go's
//! `regexp` would, together with the replacement text for `ReplaceAllString`. Matching works on
//! `char`s, as RE2 does on runes. Go details that are reproduced:
//!
//! * `(?i)` uses Unicode simple case folding: `k` also matches U+212A KELVIN SIGN and `s` also
//!   matches U+017F LATIN SMALL LETTER LONG S (in literals and in case-folded `[A-Za-z]` classes);
//! * `\s` is `[\t\n\f\r ]` and `\b` is an ASCII word boundary.
//!
//! The patterns are, in `Text` order:
//!
//! ```text
//! cookie:     (?im)(^[ \t]*(?:set-)?cookie:[ \t]*)[^\r\n]+
//! secret:     (?i)(^|[^A-Za-z0-9])((?:"|')?(?:token|auth[-_]?token|...)(?:"|')?[ \t]*[:=][ \t]*)
//!             followed by "[^"\r\n]*" | '[^'\r\n]*' | [^\s,;&"']+
//! auth:       (?i)(\b(?:bearer|authorization:[ \t]*basic)[ \t]+)[A-Za-z0-9._~+/\-=]+
//! api key:    \bsk-[A-Za-z0-9_-]{20,}
//! cred path:  (?i)(?:~[/\\]|\$HOME[/\\]|[A-Za-z]:[/\\]|[/\\.][/\\]|[/\\])[^\s"'<>]*
//!             (?:auth\.json|models_cache(?:\.clodex)?\.json)
//! jwt:        [A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+
//! email:      [a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b
//! ```

use super::MARKER;

/// One match: `[start, end)` is replaced by `replacement`.
pub(super) struct Found {
    pub start: usize,
    pub end: usize,
    pub replacement: String,
}

/// Go `Regexp.ReplaceAllString` driven by a leftmost-first `find`.
pub(super) fn replace_all(
    chars: Vec<char>,
    mut find: impl FnMut(&[char], usize) -> Option<Found>,
) -> Vec<char> {
    let mut output: Vec<char> = Vec::new();
    let mut last = 0;
    let mut from = 0;
    while from <= chars.len() {
        let Some(found) = find(&chars, from) else {
            break;
        };
        if output.capacity() == 0 {
            output.reserve(chars.len());
        }
        output.extend_from_slice(&chars[last..found.start]);
        output.extend(found.replacement.chars());
        last = found.end;
        from = if found.end > found.start {
            found.end
        } else {
            found.end + 1
        };
    }
    if last == 0 {
        return chars;
    }
    output.extend_from_slice(&chars[last..]);
    output
}

/// Simple case folding of the characters that occur in the patterns' literals.
fn fold(c: char) -> char {
    match c {
        '\u{212a}' => 'k',
        '\u{17f}' => 's',
        c => c.to_ascii_lowercase(),
    }
}

/// Case-insensitive match of a lowercase ASCII literal at `at`; returns the end.
fn literal_ci(chars: &[char], at: usize, literal: &str) -> Option<usize> {
    let mut index = at;
    for expected in literal.chars() {
        if fold(*chars.get(index)?) != expected {
            return None;
        }
        index += 1;
    }
    Some(index)
}

fn literal_exact(chars: &[char], at: usize, literal: &str) -> Option<usize> {
    let mut index = at;
    for expected in literal.chars() {
        if *chars.get(index)? != expected {
            return None;
        }
        index += 1;
    }
    Some(index)
}

fn is_fold_extra(c: char) -> bool {
    c == '\u{212a}' || c == '\u{17f}'
}

/// `[A-Za-z0-9]` under `(?i)`.
fn is_alnum_ci(c: char) -> bool {
    c.is_ascii_alphanumeric() || is_fold_extra(c)
}

/// `[A-Za-z]` under `(?i)`.
fn is_alpha_ci(c: char) -> bool {
    c.is_ascii_alphabetic() || is_fold_extra(c)
}

/// RE2 `\s`.
fn is_space(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\u{c}' | '\r' | ' ')
}

fn is_blank(c: char) -> bool {
    c == ' ' || c == '\t'
}

/// RE2 ASCII word character.
fn is_word(c: Option<char>) -> bool {
    c.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// RE2 `\b` at `at`.
fn word_boundary(chars: &[char], at: usize) -> bool {
    let before = at
        .checked_sub(1)
        .and_then(|index| chars.get(index).copied());
    is_word(before) != is_word(chars.get(at).copied())
}

fn run_end(chars: &[char], at: usize, class: impl Fn(char) -> bool) -> usize {
    let mut index = at;
    while index < chars.len() && class(chars[index]) {
        index += 1;
    }
    index
}

fn is_separator(chars: &[char], at: usize) -> bool {
    matches!(chars.get(at), Some('-' | '_'))
}

fn replacement(parts: &[&[char]], suffix: &str) -> String {
    let mut output: String = parts.iter().flat_map(|part| part.iter()).collect();
    output.push_str(suffix);
    output
}

// ---------------------------------------------------------------------------------------------
// cookie: (?im)(^[ \t]*(?:set-)?cookie:[ \t]*)[^\r\n]+

pub(super) fn find_cookie(chars: &[char], from: usize) -> Option<Found> {
    let mut line_start = from;
    loop {
        let anchored = line_start == 0 || chars[line_start - 1] == '\n';
        if anchored && let Some(found) = cookie_at(chars, line_start) {
            return Some(found);
        }
        let next_newline = chars[line_start..].iter().position(|&c| c == '\n')?;
        line_start = line_start + next_newline + 1;
    }
}

fn cookie_at(chars: &[char], start: usize) -> Option<Found> {
    let index = run_end(chars, start, is_blank);
    let index = literal_ci(chars, index, "set-")
        .and_then(|after| literal_ci(chars, after, "cookie:"))
        .or_else(|| literal_ci(chars, index, "cookie:"))?;
    let spaces_end = run_end(chars, index, is_blank);
    let line_end = run_end(chars, spaces_end, |c| c != '\r' && c != '\n');
    // `[ \t]*` is greedy but must leave at least one character for `[^\r\n]+`.
    let prefix_end = if line_end > spaces_end {
        spaces_end
    } else if spaces_end > index {
        spaces_end - 1
    } else {
        return None;
    };
    Some(Found {
        start,
        end: line_end,
        replacement: replacement(&[&chars[start..prefix_end]], MARKER),
    })
}

// ---------------------------------------------------------------------------------------------
// secret assignments: (?i)(^|[^A-Za-z0-9])((?:"|')?NAME(?:"|')?[ \t]*[:=][ \t]*)VALUE

#[derive(Clone, Copy)]
pub(super) enum SecretValue {
    DoubleQuoted,
    SingleQuoted,
    Bare,
}

enum Part {
    Lit(&'static str),
    /// `[-_]?`
    Sep,
}

use Part::{Lit, Sep};

/// The secret-name alternation, in pattern order. The `account` alternative with its optional
/// `(?:chatgpt|openai)[-_]?` prefix is handled separately at its position.
const SECRET_NAMES: &[&[Part]] = &[
    &[Lit("token")],
    &[Lit("auth"), Sep, Lit("token")],
    &[Lit("session"), Sep, Lit("token")],
    &[Lit("access"), Sep, Lit("token")],
    &[Lit("refresh"), Sep, Lit("token")],
    &[Lit("id"), Sep, Lit("token")],
    &[Lit("api"), Sep, Lit("key")],
    &[Lit("cookie")],
    &[Lit("set"), Sep, Lit("cookie")],
    &[], // account id (see `account_id_end`)
    &[Lit("email")],
    &[Lit("client"), Sep, Lit("secret")],
    &[Lit("password")],
    &[Lit("code"), Sep, Lit("verifier")],
    &[Lit("authorization"), Sep, Lit("code")],
    &[Lit("device"), Sep, Lit("auth"), Sep, Lit("id")],
    &[Lit("user"), Sep, Lit("code")],
    &[Lit("encrypted"), Sep, Lit("content")],
];

fn parts_end(chars: &[char], at: usize, parts: &[Part]) -> Option<usize> {
    let mut index = at;
    for part in parts {
        match part {
            Lit(literal) => index = literal_ci(chars, index, literal)?,
            // Greedy and deterministic: the following literal starts with a letter.
            Sep => {
                if is_separator(chars, index) {
                    index += 1;
                }
            }
        }
    }
    Some(index)
}

fn account_id_end(chars: &[char], at: usize) -> Option<usize> {
    const ACCOUNT_ID: &[Part] = &[Lit("account"), Sep, Lit("id")];
    for prefix in ["chatgpt", "openai"] {
        if let Some(mut index) = literal_ci(chars, at, prefix) {
            if is_separator(chars, index) {
                index += 1;
            }
            if let Some(end) = parts_end(chars, index, ACCOUNT_ID) {
                return Some(end);
            }
        }
    }
    parts_end(chars, at, ACCOUNT_ID)
}

/// The alternatives are prefix-disjoint, so the first one that matches is the only one.
fn secret_name_end(chars: &[char], at: usize) -> Option<usize> {
    SECRET_NAMES.iter().find_map(|parts| {
        if parts.is_empty() {
            account_id_end(chars, at)
        } else {
            parts_end(chars, at, parts)
        }
    })
}

fn is_quote(c: Option<&char>) -> bool {
    matches!(c, Some('"' | '\''))
}

/// Matches group 2 and the value from `at`; returns (group 2 end, match end).
fn secret_at(chars: &[char], at: usize, value: SecretValue) -> Option<(usize, usize)> {
    let mut index = at;
    if is_quote(chars.get(index)) {
        index += 1;
    }
    index = secret_name_end(chars, index)?;
    if is_quote(chars.get(index)) {
        index += 1;
    }
    index = run_end(chars, index, is_blank);
    if !matches!(chars.get(index), Some(':' | '=')) {
        return None;
    }
    let key_end = run_end(chars, index + 1, is_blank);
    let end = match value {
        SecretValue::DoubleQuoted | SecretValue::SingleQuoted => {
            let quote = if matches!(value, SecretValue::DoubleQuoted) {
                '"'
            } else {
                '\''
            };
            if chars.get(key_end) != Some(&quote) {
                return None;
            }
            let close = run_end(chars, key_end + 1, |c| c != quote && c != '\r' && c != '\n');
            if chars.get(close) != Some(&quote) {
                return None;
            }
            close + 1
        }
        SecretValue::Bare => {
            let end = run_end(chars, key_end, |c| {
                !is_space(c) && !matches!(c, ',' | ';' | '&' | '"' | '\'')
            });
            if end == key_end {
                return None;
            }
            end
        }
    };
    Some((key_end, end))
}

pub(super) fn find_secret(chars: &[char], from: usize, value: SecretValue) -> Option<Found> {
    let marker = match value {
        SecretValue::DoubleQuoted => format!("\"{MARKER}\""),
        SecretValue::SingleQuoted => format!("'{MARKER}'"),
        SecretValue::Bare => MARKER.to_owned(),
    };
    for start in from..chars.len() {
        // `^` is tried before `[^A-Za-z0-9]` at the start of the text.
        let mut group_starts = [None, None];
        if start == 0 {
            group_starts[0] = Some(0);
        }
        if !is_alnum_ci(chars[start]) {
            group_starts[1] = Some(start + 1);
        }
        for group_two in group_starts.into_iter().flatten() {
            if let Some((key_end, end)) = secret_at(chars, group_two, value) {
                return Some(Found {
                    start,
                    end,
                    replacement: replacement(&[&chars[start..key_end]], &marker),
                });
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------------------------
// auth: (?i)(\b(?:bearer|authorization:[ \t]*basic)[ \t]+)[A-Za-z0-9._~+/\-=]+

pub(super) fn find_authorization(chars: &[char], from: usize) -> Option<Found> {
    let token_class =
        |c: char| is_alnum_ci(c) || matches!(c, '.' | '_' | '~' | '+' | '/' | '-' | '=');
    for start in from..chars.len() {
        if !matches!(fold(chars[start]), 'b' | 'a') || !word_boundary(chars, start) {
            continue;
        }
        let Some(scheme_end) = literal_ci(chars, start, "bearer").or_else(|| {
            let after = literal_ci(chars, start, "authorization:")?;
            literal_ci(chars, run_end(chars, after, is_blank), "basic")
        }) else {
            continue;
        };
        let prefix_end = run_end(chars, scheme_end, is_blank);
        if prefix_end == scheme_end {
            continue;
        }
        let end = run_end(chars, prefix_end, token_class);
        if end == prefix_end {
            continue;
        }
        return Some(Found {
            start,
            end,
            replacement: replacement(&[&chars[start..prefix_end]], MARKER),
        });
    }
    None
}

// ---------------------------------------------------------------------------------------------
// api key: \bsk-[A-Za-z0-9_-]{20,}

pub(super) fn find_api_key(chars: &[char], from: usize) -> Option<Found> {
    for start in from..chars.len() {
        if chars[start] != 's' || !word_boundary(chars, start) {
            continue;
        }
        let Some(body) = literal_exact(chars, start, "sk-") else {
            continue;
        };
        let end = run_end(chars, body, |c| {
            c.is_ascii_alphanumeric() || c == '_' || c == '-'
        });
        if end - body >= 20 {
            return Some(Found {
                start,
                end,
                replacement: MARKER.to_owned(),
            });
        }
    }
    None
}

// ---------------------------------------------------------------------------------------------
// credential path: (?i)PREFIX[^\s"'<>]*(?:auth\.json|models_cache(?:\.clodex)?\.json)

/// Precomputed body runs and suffix positions, so each start is tried in O(log n).
pub(super) struct CredentialPaths {
    body_run_end: Vec<usize>,
    /// Sorted (start, end) of every suffix match.
    suffixes: Vec<(usize, usize)>,
}

fn is_path_body(c: char) -> bool {
    !is_space(c) && !matches!(c, '"' | '\'' | '<' | '>')
}

fn is_slash(c: Option<&char>) -> bool {
    matches!(c, Some('/' | '\\'))
}

fn credential_suffix_end(chars: &[char], at: usize) -> Option<usize> {
    if let Some(end) = literal_ci(chars, at, "auth.json") {
        return Some(end);
    }
    let after = literal_ci(chars, at, "models_cache")?;
    literal_ci(chars, after, ".clodex.json").or_else(|| literal_ci(chars, after, ".json"))
}

impl CredentialPaths {
    pub(super) fn new(chars: &[char]) -> Self {
        let mut body_run_end = vec![0; chars.len() + 1];
        body_run_end[chars.len()] = chars.len();
        for index in (0..chars.len()).rev() {
            body_run_end[index] = if is_path_body(chars[index]) {
                body_run_end[index + 1]
            } else {
                index
            };
        }
        let suffixes = (0..chars.len())
            .filter(|&index| matches!(fold(chars[index]), 'a' | 'm'))
            .filter_map(|index| credential_suffix_end(chars, index).map(|end| (index, end)))
            .collect();
        Self {
            body_run_end,
            suffixes,
        }
    }

    /// The greedy body backtracks to the last suffix inside its run.
    fn body_end(&self, body_start: usize) -> Option<usize> {
        let run_end = self.body_run_end[body_start];
        let candidates = self.suffixes.partition_point(|&(start, _)| start < run_end);
        let &(start, end) = self.suffixes[..candidates].last()?;
        (start >= body_start).then_some(end)
    }

    pub(super) fn find(&self, chars: &[char], from: usize) -> Option<Found> {
        for start in from..chars.len() {
            let c = chars[start];
            let mut prefixes: [Option<usize>; 5] = [None; 5];
            if c == '~' && is_slash(chars.get(start + 1)) {
                prefixes[0] = Some(start + 2);
            }
            if literal_ci(chars, start, "$home").is_some() && is_slash(chars.get(start + 5)) {
                prefixes[1] = Some(start + 6);
            }
            if is_alpha_ci(c)
                && chars.get(start + 1) == Some(&':')
                && is_slash(chars.get(start + 2))
            {
                prefixes[2] = Some(start + 3);
            }
            if matches!(c, '/' | '\\' | '.') && is_slash(chars.get(start + 1)) {
                prefixes[3] = Some(start + 2);
            }
            if matches!(c, '/' | '\\') {
                prefixes[4] = Some(start + 1);
            }
            for body_start in prefixes.into_iter().flatten() {
                if let Some(end) = self.body_end(body_start) {
                    return Some(Found {
                        start,
                        end,
                        replacement: MARKER.to_owned(),
                    });
                }
            }
        }
        None
    }
}

// ---------------------------------------------------------------------------------------------
// jwt: [A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+

fn is_base64_url(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '-'
}

/// Returns the match `[start, end)`. Segments cannot contain `.`, so each greedy run is final.
pub(super) fn find_jwt(chars: &[char], from: usize) -> Option<(usize, usize)> {
    let mut start = from;
    while start < chars.len() {
        if !is_base64_url(chars[start]) {
            start += 1;
            continue;
        }
        let first = run_end(chars, start, is_base64_url);
        if chars.get(first) == Some(&'.') {
            let second = run_end(chars, first + 1, is_base64_url);
            if second > first + 1 && chars.get(second) == Some(&'.') {
                let third = run_end(chars, second + 1, is_base64_url);
                if third > second + 1 {
                    return Some((start, third));
                }
            }
        }
        // Every start inside this run fails the same way.
        start = first;
    }
    None
}

/// Go `jwtHasAdjacentSegment`.
pub(super) fn jwt_has_adjacent_segment(chars: &[char], start: usize, end: usize) -> bool {
    if start > 1 && chars[start - 1] == '.' && is_base64_url(chars[start - 2]) {
        return true;
    }
    end + 1 < chars.len() && chars[end] == '.' && is_base64_url(chars[end + 1])
}

// ---------------------------------------------------------------------------------------------
// email: [a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b

pub(super) fn find_email(chars: &[char], from: usize) -> Option<Found> {
    let local = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '%' | '+' | '-');
    let domain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '-');
    let mut start = from;
    while start < chars.len() {
        if !local(chars[start]) {
            start += 1;
            continue;
        }
        let at = run_end(chars, start, local);
        if chars.get(at) == Some(&'@') {
            let domain_start = at + 1;
            let domain_end = run_end(chars, domain_start, domain);
            // The greedy domain backtracks to the last `.` that leaves a valid TLD.
            for dot in (domain_start + 1..domain_end).rev() {
                if chars[dot] != '.' {
                    continue;
                }
                let tld_end = run_end(chars, dot + 1, |c| c.is_ascii_alphabetic());
                if tld_end - (dot + 1) >= 2 && !is_word(chars.get(tld_end).copied()) {
                    return Some(Found {
                        start,
                        end: tld_end,
                        replacement: MARKER.to_owned(),
                    });
                }
            }
        }
        start = at;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(input: &str, find: impl FnMut(&[char], usize) -> Option<Found>) -> String {
        replace_all(input.chars().collect(), find)
            .into_iter()
            .collect()
    }

    #[test]
    fn cookie_keeps_prefix_and_backtracks_trailing_blanks() {
        assert_eq!(
            run("x\n  Set-Cookie: a=b\r\ncookie:  \nCOOKIE:", find_cookie),
            "x\n  Set-Cookie: <redacted>\r\ncookie: <redacted>\nCOOKIE:"
        );
        assert_eq!(run("my cookie: a", find_cookie), "my cookie: a");
    }

    #[test]
    fn case_folding_matches_go() {
        // U+212A KELVIN SIGN folds to k; U+017F LONG S folds to s.
        assert_eq!(
            run("api_\u{212a}ey=v", |c, f| find_secret(
                c,
                f,
                SecretValue::Bare
            )),
            "api_\u{212a}ey=<redacted>"
        );
        assert_eq!(
            run("Authorization: Ba\u{17f}ic abc", find_authorization),
            "Authorization: Ba\u{17f}ic <redacted>"
        );
    }

    #[test]
    fn secret_group_one_and_start_anchor() {
        let bare = |c: &[char], f| find_secret(c, f, SecretValue::Bare);
        assert_eq!(
            run("token=a,token=b;xtoken=c", bare),
            "token=<redacted>,token=<redacted>;xtoken=c"
        );
        assert_eq!(
            run("\"token\" : 'x'", |c, f| find_secret(
                c,
                f,
                SecretValue::SingleQuoted
            )),
            "\"token\" : '<redacted>'"
        );
        assert_eq!(
            run("openai-account_id=1 chatgptaccountid=2", bare),
            "openai-account_id=<redacted> chatgptaccountid=<redacted>"
        );
    }

    #[test]
    fn email_and_jwt_backtracking() {
        assert_eq!(run("a@b.cc.x@y.zz", find_email), "<redacted><redacted>");
        assert_eq!(
            run("u@example.com.au x@a.b u@h.c1", find_email),
            "<redacted> x@a.b u@h.c1"
        );
        assert_eq!(
            find_jwt(&"..a.b.c.d".chars().collect::<Vec<_>>(), 0),
            Some((2, 7))
        );
    }

    #[test]
    fn credential_path_takes_last_suffix_in_run() {
        let input = "x /a/auth.json.bak/models_cache.clodex.json! y";
        let chars: Vec<char> = input.chars().collect();
        let paths = CredentialPaths::new(&chars);
        let got: String = replace_all(chars, |c, f| paths.find(c, f))
            .into_iter()
            .collect();
        assert_eq!(got, "x <redacted>! y");
    }
}
