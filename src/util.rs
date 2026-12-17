//! Small std-only helpers shared across the port, matching Go behaviour.
//!
//! * Go `time`: `Duration.String` ([`format_duration`]), `time.ParseDuration`
//!   ([`parse_duration`]), RFC 3339 formatting/parsing in UTC
//!   ([`format_rfc3339`], [`format_rfc3339_nano`], [`parse_rfc3339`]) and HTTP
//!   dates ([`format_http_date`], `net/http.ParseTime` as [`parse_http_date`]).
//! * Go `context.Context` cancellation: [`Cancel`] (with child tokens and a
//!   cancellable [`Cancel::sleep`]).
//! * Go `net/url` escaping: [`query_escape`], [`path_escape`],
//!   [`query_unescape`], [`path_unescape`] and [`Values`] (`Values.Encode`).
//! * [`go_quote`]: Go `strconv.Quote` for error messages.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, Weak};
use std::time::Instant;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const NANOSECOND: u64 = 1;
const MICROSECOND: u64 = 1_000 * NANOSECOND;
const MILLISECOND: u64 = 1_000 * MICROSECOND;
const SECOND: u64 = 1_000 * MILLISECOND;
const MINUTE: u64 = 60 * SECOND;
const HOUR: u64 = 60 * MINUTE;

/// Formats a signed nanosecond count exactly like Go's `Duration.String`.
pub fn format_duration_nanos(d: i64) -> String {
    let neg = d < 0;
    let mut u = d.unsigned_abs();
    let mut out = String::new();
    if u < SECOND {
        if u == 0 {
            return "0s".to_owned();
        }
        let (prec, unit) = if u < MICROSECOND {
            (0, "ns")
        } else if u < MILLISECOND {
            (3, "µs")
        } else {
            (6, "ms")
        };
        let frac = fmt_frac(&mut u, prec);
        out.push_str(&u.to_string());
        out.push_str(&frac);
        out.push_str(unit);
    } else {
        let frac = fmt_frac(&mut u, 9);
        let secs = u % 60;
        u /= 60;
        if u > 0 {
            let mins = u % 60;
            u /= 60;
            if u > 0 {
                out.push_str(&u.to_string());
                out.push('h');
            }
            out.push_str(&mins.to_string());
            out.push('m');
        }
        out.push_str(&secs.to_string());
        out.push_str(&frac);
        out.push('s');
    }
    if neg {
        out.insert(0, '-');
    }
    out
}

/// Formats a non-negative duration exactly like Go's `Duration.String`
/// (saturating at Go's maximum duration).
pub fn format_duration(d: Duration) -> String {
    format_duration_nanos(duration_to_nanos(d))
}

/// Converts a std duration to Go's int64 nanoseconds, saturating.
pub fn duration_to_nanos(d: Duration) -> i64 {
    i64::try_from(d.as_nanos()).unwrap_or(i64::MAX)
}

/// Removes `prec` low decimal digits from `v`, returning ".ddd" with trailing
/// zeros trimmed (empty when all are zero), as Go's fmtFrac does.
fn fmt_frac(v: &mut u64, prec: usize) -> String {
    let mut digits = Vec::with_capacity(prec);
    let mut print = false;
    for _ in 0..prec {
        let digit = (*v % 10) as u8;
        print = print || digit != 0;
        if print {
            digits.push(b'0' + digit);
        }
        *v /= 10;
    }
    if !print {
        return String::new();
    }
    digits.reverse();
    let mut s = String::with_capacity(digits.len() + 1);
    s.push('.');
    s.push_str(std::str::from_utf8(&digits).unwrap_or_default());
    s
}

/// Quotes a string like Go's `strconv.Quote` for the characters that occur in
/// practice (ASCII escapes; other printable characters are kept).
pub fn go_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '\u{7}' => out.push_str("\\a"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{b}' => out.push_str("\\v"),
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                out.push_str(&format!("\\x{:02x}", c as u32));
            }
            c if !go_is_print(c) => {
                let n = c as u32;
                if n <= 0xffff {
                    out.push_str(&format!("\\u{n:04x}"));
                } else {
                    out.push_str(&format!("\\U{n:08x}"));
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn go_is_print(character: char) -> bool {
    let codepoint = u32::from(character);
    if codepoint < 0x80 {
        return (0x20..0x7f).contains(&codepoint);
    }
    if character.is_control() || character.is_whitespace() || (codepoint & 0xfffe) == 0xfffe {
        return false;
    }
    !matches!(codepoint,
        0x00ad | 0x0600..=0x0605 | 0x061c | 0x06dd | 0x070f | 0x0890..=0x0891 | 0x08e2
        | 0x180e | 0x200b..=0x200f | 0x202a..=0x202e | 0x2060..=0x2064 | 0x2066..=0x206f
        | 0xe000..=0xf8ff | 0xfdd0..=0xfdef | 0xfeff | 0xfff0..=0xfffb | 0x110bd
        | 0x110cd | 0x13430..=0x1343f | 0x1bca0..=0x1bca3 | 0x1d173..=0x1d17a
        | 0xe0001 | 0xe0020..=0xe007f | 0xf0000..=0x10ffff)
}

pub(crate) fn go_lower(s: &str) -> String {
    s.chars()
        .map(|character| {
            if character == '\u{130}' {
                'i'.to_string()
            } else {
                character.to_lowercase().collect()
            }
        })
        .collect()
}

fn invalid_duration(orig: &str) -> String {
    format!("time: invalid duration {}", go_quote(orig))
}

/// Parses a duration exactly like Go's `time.ParseDuration`, returning signed
/// nanoseconds or Go's error text.
pub fn parse_duration(orig: &str) -> Result<i64, String> {
    let mut s = orig.as_bytes();
    let mut d: u64 = 0;
    let mut neg = false;
    if let Some(&c) = s.first()
        && (c == b'-' || c == b'+')
    {
        neg = c == b'-';
        s = &s[1..];
    }
    if s == b"0" {
        return Ok(0);
    }
    if s.is_empty() {
        return Err(invalid_duration(orig));
    }
    while !s.is_empty() {
        let mut f: u64 = 0;
        let mut scale: f64 = 1.0;
        if !(s[0] == b'.' || s[0].is_ascii_digit()) {
            return Err(invalid_duration(orig));
        }
        let pl = s.len();
        let (mut v, rest) = leading_int(s).ok_or_else(|| invalid_duration(orig))?;
        s = rest;
        let pre = pl != s.len();
        let mut post = false;
        if s.first() == Some(&b'.') {
            s = &s[1..];
            let pl = s.len();
            let (ff, sc, rest) = leading_fraction(s);
            f = ff;
            scale = sc;
            s = rest;
            post = pl != s.len();
        }
        if !pre && !post {
            return Err(invalid_duration(orig));
        }
        let i = s
            .iter()
            .position(|&c| c == b'.' || c.is_ascii_digit())
            .unwrap_or(s.len());
        if i == 0 {
            return Err(format!("time: missing unit in duration {}", go_quote(orig)));
        }
        let u = &s[..i];
        s = &s[i..];
        let unit = match u {
            b"ns" => NANOSECOND,
            b"us" => MICROSECOND,
            b"\xc2\xb5s" | b"\xce\xbcs" => MICROSECOND,
            b"ms" => MILLISECOND,
            b"s" => SECOND,
            b"m" => MINUTE,
            b"h" => HOUR,
            _ => {
                return Err(format!(
                    "time: unknown unit {} in duration {}",
                    go_quote(&String::from_utf8_lossy(u)),
                    go_quote(orig)
                ));
            }
        };
        if v > (1u64 << 63) / unit {
            return Err(invalid_duration(orig));
        }
        v *= unit;
        if f > 0 {
            v = v.wrapping_add((f as f64 * (unit as f64 / scale)) as u64);
            if v > 1u64 << 63 {
                return Err(invalid_duration(orig));
            }
        }
        d = d.wrapping_add(v);
        if d > 1u64 << 63 {
            return Err(invalid_duration(orig));
        }
    }
    if neg {
        return Ok((d as i64).wrapping_neg());
    }
    if d > (1u64 << 63) - 1 {
        return Err(invalid_duration(orig));
    }
    Ok(d as i64)
}

fn leading_int(s: &[u8]) -> Option<(u64, &[u8])> {
    let mut x: u64 = 0;
    let mut i = 0;
    while i < s.len() {
        let c = s[i];
        if !c.is_ascii_digit() {
            break;
        }
        if x > (1u64 << 63) / 10 {
            return None;
        }
        x = x * 10 + u64::from(c - b'0');
        if x > 1u64 << 63 {
            return None;
        }
        i += 1;
    }
    Some((x, &s[i..]))
}

fn leading_fraction(s: &[u8]) -> (u64, f64, &[u8]) {
    let mut x: u64 = 0;
    let mut scale = 1.0;
    let mut overflow = false;
    let mut i = 0;
    while i < s.len() {
        let c = s[i];
        if !c.is_ascii_digit() {
            break;
        }
        i += 1;
        if overflow {
            continue;
        }
        if x > ((1u64 << 63) - 1) / 10 {
            overflow = true;
            continue;
        }
        let y = x * 10 + u64::from(c - b'0');
        if y > 1u64 << 63 {
            overflow = true;
            continue;
        }
        x = y;
        scale *= 10.0;
    }
    (x, scale, &s[i..])
}

/// Splits a timestamp into floor Unix seconds and nanoseconds within the second.
pub fn unix_parts(t: SystemTime) -> (i64, u32) {
    // The minimum FILETIME is our sentinel for Go's unrepresentable zero.
    #[cfg(windows)]
    if t == zero_time() {
        return (-62_135_596_800, 0);
    }
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => (d.as_secs() as i64, d.subsec_nanos()),
        Err(e) => {
            let d = e.duration();
            let mut secs = -(d.as_secs() as i64);
            let mut nanos = d.subsec_nanos();
            if nanos > 0 {
                secs -= 1;
                nanos = 1_000_000_000 - nanos;
            }
            (secs, nanos)
        }
    }
}

/// Builds a timestamp from Unix seconds and nanoseconds. Windows has no times before 1601;
/// earlier ones (such as [`zero_time`]) become that limit there.
pub fn from_unix(secs: i64, nanos: u32) -> SystemTime {
    const WINDOWS_EPOCH: Duration = Duration::from_secs(11_644_473_600);
    if secs >= 0 {
        return UNIX_EPOCH + Duration::new(secs as u64, nanos);
    }
    match UNIX_EPOCH.checked_sub(Duration::from_secs(secs.unsigned_abs())) {
        Some(t) => t + Duration::from_nanos(nanos.into()),
        None => UNIX_EPOCH - WINDOWS_EPOCH,
    }
}

/// Go's zero `time.Time` (0001-01-01T00:00:00Z).
pub fn zero_time() -> SystemTime {
    from_unix(-62_135_596_800, 0)
}

/// Signed nanoseconds `a - b`, saturating like Go's `Time.Sub`.
pub fn sub_nanos(a: SystemTime, b: SystemTime) -> i64 {
    match a.duration_since(b) {
        Ok(d) => duration_to_nanos(d),
        Err(e) => duration_to_nanos(e.duration())
            .checked_neg()
            .unwrap_or(i64::MIN),
    }
}

/// Days since 1970-01-01 -> (year, month 1..=12, day 1..=31).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// (year, month 1..=12, day) -> days since 1970-01-01.
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = i64::from(m);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

const WEEKDAYS: [&str; 7] = [
    "Sunday",
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
];
const MONTHS: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];

/// Formats a timestamp in UTC as Go's `time.RFC3339Nano` (the layout
/// `time.Time.MarshalJSON` uses, without the surrounding quotes).
pub fn format_rfc3339_nano(t: SystemTime) -> String {
    format_parts(unix_parts(t))
}

fn format_parts((secs, nanos): (i64, u32)) -> String {
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    let mut out = format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
        y,
        m,
        d,
        sod / 3600,
        (sod / 60) % 60,
        sod % 60
    );
    if nanos > 0 {
        let frac = format!("{nanos:09}");
        out.push('.');
        out.push_str(frac.trim_end_matches('0'));
    }
    out.push('Z');
    out
}

/// Formats a timestamp as Go's `http.TimeFormat` ("Mon, 02 Jan 2006 15:04:05 GMT").
pub fn format_http_date(t: SystemTime) -> String {
    let (secs, _) = unix_parts(t);
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    let weekday = (days + 4).rem_euclid(7) as usize;
    format!(
        "{}, {:02} {} {:04} {:02}:{:02}:{:02} GMT",
        &WEEKDAYS[weekday][..3],
        d,
        &MONTHS[m as usize - 1][..3],
        y,
        sod / 3600,
        (sod / 60) % 60,
        sod % 60
    )
}

/// Parses an HTTP date like Go's `net/http.ParseTime`: RFC 1123 with GMT,
/// RFC 850, and ANSI C asctime formats, all interpreted as UTC.
pub fn parse_http_date(s: &str) -> Option<SystemTime> {
    parse_rfc1123(s)
        .or_else(|| parse_rfc850(s))
        .or_else(|| parse_asctime(s))
}

struct Cursor<'a> {
    s: &'a [u8],
}

impl<'a> Cursor<'a> {
    fn lit(&mut self, lit: &str) -> Option<()> {
        let rest = self.s.strip_prefix(lit.as_bytes())?;
        self.s = rest;
        Some(())
    }

    fn name(&mut self, names: &[&str], abbrev: bool) -> Option<usize> {
        for (i, name) in names.iter().enumerate() {
            let want = if abbrev { &name[..3] } else { name };
            if self.s.len() >= want.len()
                && self.s[..want.len()].eq_ignore_ascii_case(want.as_bytes())
            {
                self.s = &self.s[want.len()..];
                return Some(i);
            }
        }
        None
    }

    /// Exactly `n` digits.
    fn fixed(&mut self, n: usize) -> Option<u32> {
        if self.s.len() < n || !self.s[..n].iter().all(u8::is_ascii_digit) {
            return None;
        }
        let v = self.s[..n]
            .iter()
            .fold(0u32, |acc, &c| acc * 10 + u32::from(c - b'0'));
        self.s = &self.s[n..];
        Some(v)
    }

    /// One or two digits.
    fn num(&mut self) -> Option<u32> {
        let n = self
            .s
            .iter()
            .take(2)
            .take_while(|c| c.is_ascii_digit())
            .count();
        if n == 0 {
            return None;
        }
        self.fixed(n)
    }

    /// Zone abbreviation: Go accepts 3+ upper-case letters (unknown zones get
    /// a zero offset), or "UTC"/"GMT".
    fn zone(&mut self) -> Option<()> {
        let n = self.s.iter().take_while(|c| c.is_ascii_uppercase()).count();
        if n < 3 {
            return None;
        }
        self.s = &self.s[n..];
        Some(())
    }

    fn time_of_day(&mut self) -> Option<(u32, u32, u32)> {
        let h = self.num()?;
        self.lit(":")?;
        let m = self.fixed(2)?;
        self.lit(":")?;
        let s = self.fixed(2)?;
        Some((h, m, s))
    }

    fn done(&self) -> Option<()> {
        self.s.is_empty().then_some(())
    }
}

fn build(year: i64, month: u32, day: u32, (h, mi, s): (u32, u32, u32)) -> Option<SystemTime> {
    if !(1..=12).contains(&month) || h > 23 || mi > 59 || s > 59 || day < 1 {
        return None;
    }
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let dim = match month {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if day > dim {
        return None;
    }
    let secs = days_from_civil(year, month, day) * 86_400
        + i64::from(h) * 3600
        + i64::from(mi) * 60
        + i64::from(s);
    Some(from_unix(secs, 0))
}

// "Mon, 02 Jan 2006 15:04:05 GMT"
fn parse_rfc1123(s: &str) -> Option<SystemTime> {
    let mut c = Cursor { s: s.as_bytes() };
    c.name(&WEEKDAYS, true)?;
    c.lit(", ")?;
    let day = c.fixed(2)?;
    c.lit(" ")?;
    let month = c.name(&MONTHS, true)? as u32 + 1;
    c.lit(" ")?;
    let year = c.fixed(4)?;
    c.lit(" ")?;
    let tod = c.time_of_day()?;
    c.lit(" GMT")?;
    c.done()?;
    build(i64::from(year), month, day, tod)
}

// "Monday, 02-Jan-06 15:04:05 MST"
fn parse_rfc850(s: &str) -> Option<SystemTime> {
    let mut c = Cursor { s: s.as_bytes() };
    c.name(&WEEKDAYS, false)?;
    c.lit(", ")?;
    let day = c.fixed(2)?;
    c.lit("-")?;
    let month = c.name(&MONTHS, true)? as u32 + 1;
    c.lit("-")?;
    let yy = c.fixed(2)?;
    let year = if yy >= 69 { 1900 + yy } else { 2000 + yy };
    c.lit(" ")?;
    let tod = c.time_of_day()?;
    c.lit(" ")?;
    c.zone()?;
    c.done()?;
    build(i64::from(year), month, day, tod)
}

// "Mon Jan _2 15:04:05 2006"
fn parse_asctime(s: &str) -> Option<SystemTime> {
    let mut c = Cursor { s: s.as_bytes() };
    c.name(&WEEKDAYS, true)?;
    c.lit(" ")?;
    let month = c.name(&MONTHS, true)? as u32 + 1;
    c.lit(" ")?;
    if c.s.first() == Some(&b' ') {
        c.s = &c.s[1..];
    }
    let day = c.num()?;
    c.lit(" ")?;
    let tod = c.time_of_day()?;
    c.lit(" ")?;
    let year = c.fixed(4)?;
    c.done()?;
    build(i64::from(year), month, day, tod)
}

/// Formats a timestamp in UTC as Go's `time.RFC3339` (whole seconds).
pub fn format_rfc3339(t: SystemTime) -> String {
    let (secs, _) = unix_parts(t);
    format_rfc3339_nano(from_unix(secs, 0))
}

pub(crate) fn format_unix_seconds(seconds: i64) -> String {
    format_parts((seconds, 0))
}

/// Parses a Go `time.RFC3339` / `time.RFC3339Nano` timestamp
/// ("2006-01-02T15:04:05[.999999999](Z|±07:00)"), returning the UTC instant.
/// Like Go, a fractional second may use '.' or ','.
pub fn parse_rfc3339(s: &str) -> Option<SystemTime> {
    let mut c = Cursor { s: s.as_bytes() };
    let year = c.fixed(4)?;
    c.lit("-")?;
    let month = c.fixed(2)?;
    c.lit("-")?;
    let day = c.fixed(2)?;
    c.lit("T")?;
    let hour = c.fixed(2)?;
    c.lit(":")?;
    let minute = c.fixed(2)?;
    c.lit(":")?;
    let second = c.fixed(2)?;
    let mut nanos: u32 = 0;
    if matches!(c.s.first(), Some(b'.' | b',')) {
        c.s = &c.s[1..];
        let n = c.s.iter().take_while(|b| b.is_ascii_digit()).count();
        if n == 0 {
            return None;
        }
        for (i, &b) in c.s[..n].iter().enumerate() {
            if i < 9 {
                nanos += u32::from(b - b'0') * 10u32.pow(8 - i as u32);
            }
        }
        c.s = &c.s[n..];
    }
    let offset: i64 = if c.lit("Z").is_some() {
        0
    } else {
        let sign = match c.s.first()? {
            b'+' => 1,
            b'-' => -1,
            _ => return None,
        };
        c.s = &c.s[1..];
        let oh = c.fixed(2)?;
        c.lit(":")?;
        let om = c.fixed(2)?;
        if oh > 23 || om > 59 {
            return None;
        }
        sign * (i64::from(oh) * 3600 + i64::from(om) * 60)
    };
    c.done()?;
    let base = build(i64::from(year), month, day, (hour, minute, second))?;
    let (secs, _) = unix_parts(base);
    Some(from_unix(secs - offset, nanos))
}

/// Error returned by [`Cancel::sleep`] and friends: Go's `context.Canceled`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cancelled;

impl fmt::Display for Cancelled {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("context canceled")
    }
}

impl std::error::Error for Cancelled {}

trait CancelTarget: Send + Sync {
    fn cancel(&self);
}

struct Action(Mutex<Option<Box<dyn FnOnce() + Send>>>);

impl CancelTarget for Action {
    fn cancel(&self) {
        // Keep this lock through completion. Dropping the registration must
        // synchronize with shutdown before a pooled socket can be reused.
        let mut action = self.0.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(run) = action.take() {
            run();
        }
    }
}

#[must_use = "dropping the guard unregisters the interrupt"]
pub(crate) struct CancelGuard {
    action: Arc<Action>,
}

impl Drop for CancelGuard {
    fn drop(&mut self) {
        self.action
            .0
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take();
    }
}

#[derive(Default)]
struct CancelInner {
    cancelled: AtomicBool,
    children: Mutex<Vec<Weak<dyn CancelTarget>>>,
    wake: Condvar,
}

impl CancelInner {
    fn lock(&self) -> MutexGuard<'_, Vec<Weak<dyn CancelTarget>>> {
        self.children.lock().unwrap_or_else(|p| p.into_inner())
    }
}

impl CancelTarget for CancelInner {
    fn cancel(&self) {
        if self.cancelled.swap(true, Ordering::SeqCst) {
            return;
        }
        // Taking the lock after setting the flag guarantees a sleeper is
        // either before its flag check or parked in the condvar.
        let children = std::mem::take(&mut *self.lock());
        self.wake.notify_all();
        for child in children.iter().filter_map(Weak::upgrade) {
            child.cancel();
        }
    }
}

/// A cancellation token (Go `context.Context` cancellation). Clones share
/// state; [`Cancel::child`] tokens are cancelled with their parent but can
/// also be cancelled on their own.
#[derive(Clone, Default)]
pub struct Cancel {
    inner: Arc<CancelInner>,
}

impl fmt::Debug for Cancel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Cancel")
            .field("cancelled", &self.is_cancelled())
            .finish()
    }
}

impl Cancel {
    /// A fresh, uncancelled token.
    pub fn new() -> Self {
        Cancel::default()
    }

    /// Cancels this token and every child; idempotent.
    pub fn cancel(&self) {
        self.inner.cancel();
    }

    /// Reports whether the token has been cancelled.
    pub fn is_cancelled(&self) -> bool {
        self.inner.cancelled.load(Ordering::SeqCst)
    }

    /// `Err(Cancelled)` once cancelled (Go `ctx.Err()`).
    pub fn check(&self) -> Result<(), Cancelled> {
        if self.is_cancelled() {
            Err(Cancelled)
        } else {
            Ok(())
        }
    }

    /// A token cancelled when this one is (or independently).
    pub fn child(&self) -> Cancel {
        let child = Cancel::new();
        self.register(child.inner.clone());
        child
    }

    /// Register a short, nonblocking interrupt (socket shutdown or channel
    /// notification). Runs inline on cancellation, never under the tree lock.
    pub(crate) fn on_cancel(&self, action: impl FnOnce() + Send + 'static) -> CancelGuard {
        let target = Arc::new(Action(Mutex::new(Some(Box::new(action)))));
        self.register(target.clone());
        CancelGuard { action: target }
    }

    fn register(&self, target: Arc<dyn CancelTarget>) {
        let mut children = self.inner.lock();
        if self.is_cancelled() {
            drop(children);
            target.cancel();
        } else {
            children.retain(|weak| weak.strong_count() > 0);
            children.push(Arc::downgrade(&target));
        }
    }

    /// Sleeps for `duration`, returning early with `Err(Cancelled)` if the
    /// token is (or becomes) cancelled.
    pub fn sleep(&self, duration: Duration) -> Result<(), Cancelled> {
        let deadline = Instant::now().checked_add(duration);
        let mut guard = self.inner.lock();
        loop {
            if self.is_cancelled() {
                return Err(Cancelled);
            }
            let remaining = match deadline {
                Some(deadline) => {
                    let now = Instant::now();
                    if now >= deadline {
                        return Ok(());
                    }
                    deadline - now
                }
                None => Duration::from_secs(3600),
            };
            guard = self
                .inner
                .wake
                .wait_timeout(guard, remaining)
                .unwrap_or_else(|p| p.into_inner())
                .0;
        }
    }

    /// Blocks until the token is cancelled.
    pub fn wait(&self) {
        let mut guard = self.inner.lock();
        while !self.is_cancelled() {
            guard = self
                .inner
                .wake
                .wait(guard)
                .unwrap_or_else(|p| p.into_inner());
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EscapeMode {
    PathSegment,
    QueryComponent,
}

/// Go `url.shouldEscape` for the path-segment and query-component modes.
fn should_escape(c: u8, mode: EscapeMode) -> bool {
    if c.is_ascii_alphanumeric() {
        return false;
    }
    match c {
        b'-' | b'_' | b'.' | b'~' => false,
        b'$' | b'&' | b'+' | b',' | b'/' | b':' | b';' | b'=' | b'?' | b'@' => match mode {
            EscapeMode::PathSegment => matches!(c, b'/' | b';' | b',' | b'?'),
            EscapeMode::QueryComponent => true,
        },
        _ => true,
    }
}

fn escape(s: &str, mode: EscapeMode) -> String {
    const UPPER_HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(s.len());
    for &c in s.as_bytes() {
        if c == b' ' && mode == EscapeMode::QueryComponent {
            out.push('+');
        } else if should_escape(c, mode) {
            out.push('%');
            out.push(UPPER_HEX[usize::from(c >> 4)] as char);
            out.push(UPPER_HEX[usize::from(c & 15)] as char);
        } else {
            out.push(c as char);
        }
    }
    out
}

/// Go `url.QueryEscape`: escapes for a query component (space -> '+').
pub fn query_escape(s: &str) -> String {
    escape(s, EscapeMode::QueryComponent)
}

/// Go `url.PathEscape`: escapes for a single path segment (space -> "%20").
pub fn path_escape(s: &str) -> String {
    escape(s, EscapeMode::PathSegment)
}

/// Go `url.EscapeError`: "invalid URL escape \"%zz\"".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EscapeError(pub String);

impl fmt::Display for EscapeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid URL escape {}", go_quote(&self.0))
    }
}

impl std::error::Error for EscapeError {}

fn unhex(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

fn unescape(s: &str, mode: EscapeMode) -> Result<String, EscapeError> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' => {
                let decoded = (i + 2 < b.len())
                    .then(|| Some((unhex(b[i + 1])? << 4) | unhex(b[i + 2])?))
                    .flatten();
                let Some(byte) = decoded else {
                    let end = (i + 3).min(b.len());
                    return Err(EscapeError(
                        String::from_utf8_lossy(&b[i..end]).into_owned(),
                    ));
                };
                out.push(byte);
                i += 3;
            }
            b'+' if mode == EscapeMode::QueryComponent => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

/// Go `url.QueryUnescape` ('+' -> space). Invalid UTF-8 results are replaced
/// with U+FFFD.
pub fn query_unescape(s: &str) -> Result<String, EscapeError> {
    unescape(s, EscapeMode::QueryComponent)
}

/// Go `url.PathUnescape` ('+' kept).
pub fn path_unescape(s: &str) -> Result<String, EscapeError> {
    unescape(s, EscapeMode::PathSegment)
}

/// Go `url.Values`: multi-valued query parameters, encoded sorted by key.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Values(BTreeMap<String, Vec<String>>);

impl Values {
    pub fn new() -> Self {
        Values::default()
    }

    /// Appends `value` to `key`'s values.
    pub fn add(&mut self, key: impl Into<String>, value: impl Into<String>) {
        self.0.entry(key.into()).or_default().push(value.into());
    }

    /// Replaces `key`'s values with `value`.
    pub fn set(&mut self, key: impl Into<String>, value: impl Into<String>) {
        self.0.insert(key.into(), vec![value.into()]);
    }

    /// The first value for `key`, or "" (Go `Values.Get`).
    pub fn get(&self, key: &str) -> &str {
        self.0
            .get(key)
            .and_then(|values| values.first())
            .map_or("", String::as_str)
    }

    pub fn has(&self, key: &str) -> bool {
        self.0.contains_key(key)
    }

    pub fn del(&mut self, key: &str) {
        self.0.remove(key);
    }

    /// Go `Values.Encode`: "k=v&k2=v2" sorted by key, query-escaped.
    pub fn encode(&self) -> String {
        let mut out = String::new();
        for (key, values) in &self.0 {
            let key = query_escape(key);
            for value in values {
                if !out.is_empty() {
                    out.push('&');
                }
                out.push_str(&key);
                out.push('=');
                out.push_str(&query_escape(value));
            }
        }
        out
    }
}

impl<K: Into<String>, V: Into<String>> FromIterator<(K, V)> for Values {
    fn from_iter<I: IntoIterator<Item = (K, V)>>(iter: I) -> Self {
        let mut values = Values::new();
        for (k, v) in iter {
            values.add(k, v);
        }
        values
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn go_lower_matches_simple_unicode_case_mapping() {
        assert_eq!(go_lower("Tool_Use"), "tool_use");
        assert_eq!(go_lower("\u{130}MAGE"), "image");
    }

    #[test]
    fn duration_string_matches_go() {
        let cases: &[(i64, &str)] = &[
            (0, "0s"),
            (1, "1ns"),
            (1_100, "1.1µs"),
            (2_200_000, "2.2ms"),
            (1_500_000_000, "1.5s"),
            (90_000_000_000, "1m30s"),
            (60_000_000_000, "1m0s"),
            (3_600_000_000_000, "1h0m0s"),
            (3_600_000_000_001, "1h0m0.000000001s"),
            (-1_000_000_000, "-1s"),
            (250_000_000, "250ms"),
            (i64::MIN, "-2562047h47m16.854775808s"),
            (i64::MAX, "2562047h47m16.854775807s"),
        ];
        for &(nanos, want) in cases {
            assert_eq!(format_duration_nanos(nanos), want, "{nanos}");
        }
    }

    #[test]
    fn parse_duration_matches_go() {
        let ok: &[(&str, i64)] = &[
            ("0", 0),
            ("-0", 0),
            ("1ns", 1),
            ("375ms", 375_000_000),
            ("1.5s", 1_500_000_000),
            ("-1s", -1_000_000_000),
            ("+2m", 120_000_000_000),
            ("1h1ns", 3_600_000_000_001),
            ("1µs", 1_000),
            ("1μs", 1_000),
            (".5s", 500_000_000),
            ("1m1ns", 60_000_000_001),
            ("-9223372036854775808ns", i64::MIN),
        ];
        for &(input, want) in ok {
            assert_eq!(parse_duration(input), Ok(want), "{input}");
        }
        let err: &[(&str, &str)] = &[
            ("", "time: invalid duration \"\""),
            ("soon", "time: invalid duration \"soon\""),
            ("1", "time: missing unit in duration \"1\""),
            ("1x", "time: unknown unit \"x\" in duration \"1x\""),
            (".s", "time: invalid duration \".s\""),
            (
                "9223372036854775808ns",
                "time: invalid duration \"9223372036854775808ns\"",
            ),
        ];
        for &(input, want) in err {
            assert_eq!(parse_duration(input), Err(want.to_owned()), "{input}");
        }
    }

    #[test]
    fn rfc3339_and_http_dates() {
        let t = from_unix(1_784_644_200, 0); // 2026-07-21T14:30:00Z
        assert_eq!(format_rfc3339_nano(t), "2026-07-21T14:30:00Z");
        assert_eq!(
            format_rfc3339_nano(t + Duration::from_millis(1500)),
            "2026-07-21T14:30:01.5Z"
        );
        assert_eq!(unix_parts(zero_time()), (-62_135_596_800, 0));
        assert_eq!(format_rfc3339_nano(zero_time()), "0001-01-01T00:00:00Z");
        let http = format_http_date(t);
        assert_eq!(http, "Tue, 21 Jul 2026 14:30:00 GMT");
        assert_eq!(parse_http_date(&http), Some(t));
        assert_eq!(parse_http_date("Tuesday, 21-Jul-26 14:30:00 UTC"), Some(t));
        assert_eq!(parse_http_date("Tue Jul 21 14:30:00 2026"), Some(t));
        assert_eq!(
            parse_http_date("Sun Nov  6 08:49:37 1994"),
            Some(from_unix(784_111_777, 0))
        );
        assert_eq!(parse_http_date("invalid"), None);
        assert_eq!(parse_http_date("Tue, 31 Feb 2026 14:30:00 GMT"), None);
        assert_eq!(sub_nanos(t, t + Duration::from_secs(1)), -1_000_000_000);
    }

    #[test]
    fn rfc3339_round_trip_and_offsets() {
        let t = from_unix(1_784_644_200, 0);
        assert_eq!(
            format_rfc3339(t + Duration::from_millis(1500)),
            "2026-07-21T14:30:01Z"
        );
        assert_eq!(parse_rfc3339("2026-07-21T14:30:00Z"), Some(t));
        assert_eq!(parse_rfc3339("2026-07-21T16:30:00+02:00"), Some(t));
        assert_eq!(parse_rfc3339("2026-07-21T09:00:00-05:30"), Some(t));
        assert_eq!(
            parse_rfc3339("2026-07-21T14:30:00.123456789Z"),
            Some(from_unix(1_784_644_200, 123_456_789))
        );
        assert_eq!(
            parse_rfc3339("2026-07-21T14:30:00,5Z"),
            Some(from_unix(1_784_644_200, 500_000_000))
        );
        let nano = from_unix(1_784_644_200, 120_000_000);
        assert_eq!(parse_rfc3339(&format_rfc3339_nano(nano)), Some(nano));
        for bad in [
            "",
            "2026-07-21 14:30:00Z",
            "2026-07-21T14:30:00",
            "2026-13-01T00:00:00Z",
            "2026-07-21T24:00:00Z",
            "2026-07-21T14:30:00.Z",
            "2026-07-21T14:30:00+0200",
        ] {
            assert_eq!(parse_rfc3339(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn cancel_interrupts_are_synchronous_once_and_disarmable() {
        let parent = Cancel::new();
        let child = parent.child();
        let (tx, rx) = std::sync::mpsc::channel();
        let register = |value| {
            let tx = tx.clone();
            child.on_cancel(move || tx.send((value, std::thread::current().id())).unwrap())
        };
        let here = std::thread::current().id();
        let _armed = register(1);
        drop(register(2));
        parent.cancel();
        child.cancel();
        let _late = register(3);
        assert_eq!(rx.try_iter().collect::<Vec<_>>(), [(1, here), (3, here)]);
    }

    #[test]
    fn cancel_sleep_child_and_wait() {
        let token = Cancel::new();
        assert_eq!(token.sleep(Duration::from_millis(5)), Ok(()));
        assert_eq!(token.check(), Ok(()));

        let child = token.child();
        let grandchild = child.child();
        let sleeper = {
            let grandchild = grandchild.clone();
            std::thread::spawn(move || {
                let start = Instant::now();
                (grandchild.sleep(Duration::from_secs(30)), start.elapsed())
            })
        };
        std::thread::sleep(Duration::from_millis(20));
        token.cancel();
        token.cancel();
        let (result, elapsed) = sleeper.join().unwrap();
        assert_eq!(result, Err(Cancelled));
        assert!(elapsed < Duration::from_secs(5), "woke after {elapsed:?}");
        assert!(child.is_cancelled() && grandchild.is_cancelled());
        assert_eq!(token.check(), Err(Cancelled));
        assert_eq!(Cancelled.to_string(), "context canceled");
        grandchild.wait();

        // A child of a cancelled token starts cancelled.
        assert!(token.child().is_cancelled());
        // Cancelling a child leaves the parent alone.
        let parent = Cancel::new();
        let child = parent.child();
        child.cancel();
        assert!(!parent.is_cancelled());
        assert_eq!(child.sleep(Duration::ZERO), Err(Cancelled));
    }

    #[test]
    fn url_escaping_matches_go() {
        let input = "a b+c/d?e=f&g;h,i:j@k$l~m_n.o-p%é";
        assert_eq!(
            query_escape(input),
            "a+b%2Bc%2Fd%3Fe%3Df%26g%3Bh%2Ci%3Aj%40k%24l~m_n.o-p%25%C3%A9"
        );
        assert_eq!(
            path_escape(input),
            "a%20b+c%2Fd%3Fe=f&g%3Bh%2Ci:j@k$l~m_n.o-p%25%C3%A9"
        );
        assert_eq!(query_unescape(&query_escape(input)).unwrap(), input);
        assert_eq!(path_unescape(&path_escape(input)).unwrap(), input);
        assert_eq!(query_unescape("a+b").unwrap(), "a b");
        assert_eq!(path_unescape("a+b").unwrap(), "a+b");
        assert_eq!(
            query_unescape("%zz").unwrap_err().to_string(),
            "invalid URL escape \"%zz\""
        );
        assert_eq!(
            query_unescape("ab%4").unwrap_err().to_string(),
            "invalid URL escape \"%4\""
        );

        let mut values = Values::new();
        values.add("scope", "openid profile");
        values.add("b", "2");
        values.add("a", "1");
        values.add("a", "x&y");
        values.set("redirect_uri", "http://localhost:1455/auth/callback");
        assert_eq!(
            values.encode(),
            "a=1&a=x%26y&b=2&redirect_uri=http%3A%2F%2Flocalhost%3A1455%2Fauth%2Fcallback&scope=openid+profile"
        );
        assert_eq!(values.get("a"), "1");
        assert_eq!(values.get("missing"), "");
        assert_eq!(Values::new().encode(), "");
        let collected: Values = [("k", "v")].into_iter().collect();
        assert_eq!(collected.encode(), "k=v");
    }
}
