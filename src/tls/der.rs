//! A small, strict ASN.1 DER reader (X.690), enough for X.509 certificates and keys.

use std::fmt;

pub(crate) const TAG_BOOLEAN: u8 = 0x01;
pub(crate) const TAG_INTEGER: u8 = 0x02;
pub(crate) const TAG_BIT_STRING: u8 = 0x03;
pub(crate) const TAG_OCTET_STRING: u8 = 0x04;
pub(crate) const TAG_NULL: u8 = 0x05;
pub(crate) const TAG_OID: u8 = 0x06;
pub(crate) const TAG_UTF8_STRING: u8 = 0x0c;
pub(crate) const TAG_PRINTABLE_STRING: u8 = 0x13;
pub(crate) const TAG_T61_STRING: u8 = 0x14;
pub(crate) const TAG_IA5_STRING: u8 = 0x16;
pub(crate) const TAG_UTC_TIME: u8 = 0x17;
pub(crate) const TAG_GENERALIZED_TIME: u8 = 0x18;
pub(crate) const TAG_UNIVERSAL_STRING: u8 = 0x1c;
pub(crate) const TAG_BMP_STRING: u8 = 0x1e;
pub(crate) const TAG_SEQUENCE: u8 = 0x30;
pub(crate) const TAG_SET: u8 = 0x31;

/// Context-specific tag `[n]`, constructed.
pub(crate) const fn context_cons(n: u8) -> u8 {
    0xa0 | n
}

/// Context-specific tag `[n]`, primitive.
pub(crate) const fn context_prim(n: u8) -> u8 {
    0x80 | n
}

/// A DER decoding failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DerError(pub &'static str);

impl fmt::Display for DerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "asn1: {}", self.0)
    }
}

impl std::error::Error for DerError {}

pub(crate) type DerResult<T> = Result<T, DerError>;

/// One decoded element.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Tlv<'a> {
    pub tag: u8,
    pub contents: &'a [u8],
    /// The whole encoding including tag and length (used for signed TBS bytes and raw names).
    pub raw: &'a [u8],
}

/// A cursor over a sequence of DER elements.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Der<'a> {
    buf: &'a [u8],
}

impl<'a> Der<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Der { buf }
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub fn peek_tag(&self) -> Option<u8> {
        self.buf.first().copied()
    }

    pub fn read(&mut self) -> DerResult<Tlv<'a>> {
        let buf = self.buf;
        if buf.len() < 2 {
            return Err(DerError("truncated element"));
        }
        let tag = buf[0];
        if tag & 0x1f == 0x1f {
            return Err(DerError("high-tag-number form not supported"));
        }
        let (len, hdr) = match buf[1] {
            n if n < 0x80 => (usize::from(n), 2),
            0x80 => return Err(DerError("indefinite length")),
            n => {
                let nbytes = usize::from(n & 0x7f);
                if nbytes > 4 || buf.len() < 2 + nbytes {
                    return Err(DerError("bad length"));
                }
                let mut len = 0usize;
                for &b in &buf[2..2 + nbytes] {
                    len = (len << 8) | usize::from(b);
                }
                if buf[2] == 0 || len < 0x80 {
                    return Err(DerError("non-minimal length"));
                }
                (len, 2 + nbytes)
            }
        };
        let end = hdr.checked_add(len).ok_or(DerError("bad length"))?;
        if buf.len() < end {
            return Err(DerError("truncated element"));
        }
        self.buf = &buf[end..];
        Ok(Tlv {
            tag,
            contents: &buf[hdr..end],
            raw: &buf[..end],
        })
    }

    /// Reads an element that must carry `tag`, returning it whole.
    pub fn expect_tlv(&mut self, tag: u8) -> DerResult<Tlv<'a>> {
        let t = self.read()?;
        if t.tag != tag {
            return Err(DerError("unexpected tag"));
        }
        Ok(t)
    }

    /// Reads an element that must carry `tag`, returning its contents.
    pub fn expect(&mut self, tag: u8) -> DerResult<&'a [u8]> {
        Ok(self.expect_tlv(tag)?.contents)
    }

    /// Reads a SEQUENCE and returns a reader over its contents.
    pub fn sequence(&mut self) -> DerResult<Der<'a>> {
        Ok(Der::new(self.expect(TAG_SEQUENCE)?))
    }

    /// Reads the next element if it carries `tag`.
    pub fn optional(&mut self, tag: u8) -> DerResult<Option<&'a [u8]>> {
        if self.peek_tag() == Some(tag) {
            Ok(Some(self.expect(tag)?))
        } else {
            Ok(None)
        }
    }

    pub fn finish(&self) -> DerResult<()> {
        if self.buf.is_empty() {
            Ok(())
        } else {
            Err(DerError("trailing data"))
        }
    }

    pub fn boolean(&mut self) -> DerResult<bool> {
        match self.expect(TAG_BOOLEAN)? {
            [0x00] => Ok(false),
            [0xff] => Ok(true),
            _ => Err(DerError("invalid boolean")),
        }
    }

    /// Reads a non-negative INTEGER and returns its big-endian magnitude without leading zeros
    /// (an empty slice for zero).
    pub fn unsigned_integer(&mut self) -> DerResult<&'a [u8]> {
        let c = self.expect(TAG_INTEGER)?;
        integer_magnitude(c)
    }

    /// Reads a small non-negative INTEGER.
    pub fn small_uint(&mut self) -> DerResult<u64> {
        let m = self.unsigned_integer()?;
        if m.len() > 8 {
            return Err(DerError("integer too large"));
        }
        Ok(m.iter().fold(0u64, |acc, &b| (acc << 8) | u64::from(b)))
    }

    /// Reads a BIT STRING that must have no unused bits (keys and signatures).
    pub fn bit_string_bytes(&mut self) -> DerResult<&'a [u8]> {
        let c = self.expect(TAG_BIT_STRING)?;
        match c.split_first() {
            Some((0, rest)) => Ok(rest),
            _ => Err(DerError("bit string with unused bits")),
        }
    }
}

/// Validates INTEGER contents and returns the magnitude of a non-negative value.
pub(crate) fn integer_magnitude(c: &[u8]) -> DerResult<&[u8]> {
    if c.is_empty() {
        return Err(DerError("empty integer"));
    }
    if c.len() > 1 && ((c[0] == 0 && c[1] & 0x80 == 0) || (c[0] == 0xff && c[1] & 0x80 != 0)) {
        return Err(DerError("non-minimal integer"));
    }
    if c[0] & 0x80 != 0 {
        return Err(DerError("negative integer"));
    }
    let mut m = c;
    while let [0, rest @ ..] = m {
        m = rest;
    }
    Ok(m)
}

/// Decodes a BIT STRING into (unused_bits, bytes) for flag fields such as keyUsage.
pub(crate) fn bit_string_flags(c: &[u8]) -> DerResult<(u8, &[u8])> {
    match c.split_first() {
        Some((&unused, rest))
            if unused < 8
                && (unused == 0 || rest.last().is_some_and(|b| b & ((1u8 << unused) - 1) == 0)) =>
        {
            Ok((unused, rest))
        }
        _ => Err(DerError("invalid bit string")),
    }
}

/// Parses UTCTime or GeneralizedTime contents to seconds since the Unix epoch.
pub(crate) fn parse_time(tag: u8, c: &[u8]) -> DerResult<i64> {
    let s = std::str::from_utf8(c).map_err(|_| DerError("invalid time"))?;
    let digits = |r: std::ops::Range<usize>| -> DerResult<i64> {
        let part = s.get(r).ok_or(DerError("invalid time"))?;
        if !part.bytes().all(|b| b.is_ascii_digit()) {
            return Err(DerError("invalid time"));
        }
        part.parse::<i64>().map_err(|_| DerError("invalid time"))
    };
    let (year, rest) = match tag {
        TAG_UTC_TIME => {
            if s.len() != 13 {
                return Err(DerError("invalid UTCTime"));
            }
            let yy = digits(0..2)?;
            (if yy >= 50 { 1900 + yy } else { 2000 + yy }, 2)
        }
        TAG_GENERALIZED_TIME => {
            if s.len() != 15 {
                return Err(DerError("invalid GeneralizedTime"));
            }
            (digits(0..4)?, 4)
        }
        _ => return Err(DerError("unexpected time tag")),
    };
    if !s.ends_with('Z') {
        return Err(DerError("time not in UTC"));
    }
    let month = digits(rest..rest + 2)?;
    let day = digits(rest + 2..rest + 4)?;
    let hour = digits(rest + 4..rest + 6)?;
    let min = digits(rest + 6..rest + 8)?;
    let sec = digits(rest + 8..rest + 10)?;
    if !(1..=12).contains(&month)
        || day < 1
        || day > days_in_month(year, month)
        || hour > 23
        || min > 59
        || sec > 59
    {
        return Err(DerError("invalid time"));
    }
    Ok(days_from_civil(year, month, day) * 86400 + hour * 3600 + min * 60 + sec)
}

fn days_in_month(y: i64, m: i64) -> i64 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 => 29,
        _ => 28,
    }
}

/// Days since 1970-01-01 for a proleptic Gregorian date (Howard Hinnant's algorithm).
pub(crate) fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// Renders a dotted OID (for error messages).
pub(crate) fn oid_to_string(c: &[u8]) -> String {
    let mut parts: Vec<u64> = Vec::new();
    let mut acc: u64 = 0;
    for &b in c {
        acc = (acc << 7) | u64::from(b & 0x7f);
        if b & 0x80 == 0 {
            if parts.is_empty() {
                let first = (acc / 40).min(2);
                parts.push(first);
                parts.push(acc - first * 40);
            } else {
                parts.push(acc);
            }
            acc = 0;
        }
    }
    parts
        .iter()
        .map(u64::to_string)
        .collect::<Vec<_>>()
        .join(".")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_nested_sequence() {
        // SEQUENCE { INTEGER 5, BOOLEAN TRUE, OCTET STRING "hi" }
        let der = [
            0x30, 0x0a, 0x02, 0x01, 0x05, 0x01, 0x01, 0xff, 0x04, 0x02, b'h', b'i',
        ];
        let mut d = Der::new(&der);
        let mut s = d.sequence().unwrap();
        assert!(d.is_empty());
        assert_eq!(s.small_uint().unwrap(), 5);
        assert!(s.boolean().unwrap());
        assert_eq!(s.expect(TAG_OCTET_STRING).unwrap(), b"hi");
        s.finish().unwrap();
    }

    #[test]
    fn long_form_length() {
        let mut der = vec![0x04, 0x81, 0x80];
        der.extend(std::iter::repeat_n(7u8, 0x80));
        let mut d = Der::new(&der);
        assert_eq!(d.expect(TAG_OCTET_STRING).unwrap().len(), 0x80);
    }

    #[test]
    fn rejects_bad_encodings() {
        // non-minimal long form
        assert!(Der::new(&[0x04, 0x81, 0x05, 0, 0, 0, 0, 0]).read().is_err());
        // indefinite
        assert!(Der::new(&[0x30, 0x80, 0, 0]).read().is_err());
        // truncated
        assert!(Der::new(&[0x04, 0x05, 0]).read().is_err());
        // non-minimal integer
        assert!(
            Der::new(&[0x02, 0x02, 0x00, 0x05])
                .unsigned_integer()
                .is_err()
        );
        // negative integer
        assert!(Der::new(&[0x02, 0x01, 0x80]).unsigned_integer().is_err());
        // bad boolean
        assert!(Der::new(&[0x01, 0x01, 0x01]).boolean().is_err());
    }

    #[test]
    fn integer_magnitude_strips_sign_byte() {
        let mut d = Der::new(&[0x02, 0x02, 0x00, 0x80]);
        assert_eq!(d.unsigned_integer().unwrap(), &[0x80]);
    }

    #[test]
    fn parses_times() {
        assert_eq!(parse_time(TAG_UTC_TIME, b"700101000000Z").unwrap(), 0);
        assert_eq!(
            parse_time(TAG_UTC_TIME, b"491231235959Z").unwrap(),
            2524607999
        );
        assert_eq!(
            parse_time(TAG_GENERALIZED_TIME, b"20240229120000Z").unwrap(),
            1709208000
        );
        assert!(parse_time(TAG_GENERALIZED_TIME, b"20230229120000Z").is_err());
        assert!(parse_time(TAG_UTC_TIME, b"7001010000Z").is_err());
        assert!(parse_time(TAG_UTC_TIME, b"700101000000+0100").is_err());
    }

    #[test]
    fn oid_string() {
        assert_eq!(
            oid_to_string(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]),
            "1.2.840.10045.2.1"
        );
    }
}
