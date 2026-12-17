//! Byte-level helpers for the TLS presentation language (RFC 8446 section 3).

/// A cursor over a byte slice. Every accessor returns `None` when the input is short, so
/// callers can map truncation to a `decode_error` alert in one place.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Reader { buf }
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.buf.len() < n {
            return None;
        }
        let (head, tail) = self.buf.split_at(n);
        self.buf = tail;
        Some(head)
    }

    pub fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }

    pub fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }

    pub fn u24(&mut self) -> Option<usize> {
        self.take(3)
            .map(|b| (usize::from(b[0]) << 16) | (usize::from(b[1]) << 8) | usize::from(b[2]))
    }

    pub fn u32(&mut self) -> Option<u32> {
        self.take(4)
            .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// `opaque x<0..2^8-1>`
    pub fn vec8(&mut self) -> Option<&'a [u8]> {
        let n = usize::from(self.u8()?);
        self.take(n)
    }

    /// `opaque x<0..2^16-1>`
    pub fn vec16(&mut self) -> Option<&'a [u8]> {
        let n = usize::from(self.u16()?);
        self.take(n)
    }

    /// `opaque x<0..2^24-1>`
    pub fn vec24(&mut self) -> Option<&'a [u8]> {
        let n = self.u24()?;
        self.take(n)
    }
}

pub(crate) fn put_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_be_bytes());
}

pub(crate) fn put_u24(out: &mut Vec<u8>, v: usize) {
    debug_assert!(v < 1 << 24);
    out.extend_from_slice(&[(v >> 16) as u8, (v >> 8) as u8, v as u8]);
}

/// Appends `body` with a 1-byte length prefix.
pub(crate) fn put_vec8(out: &mut Vec<u8>, body: &[u8]) {
    debug_assert!(body.len() < 1 << 8);
    out.push(body.len() as u8);
    out.extend_from_slice(body);
}

/// Appends `body` with a 2-byte length prefix.
pub(crate) fn put_vec16(out: &mut Vec<u8>, body: &[u8]) {
    debug_assert!(body.len() < 1 << 16);
    put_u16(out, body.len() as u16);
    out.extend_from_slice(body);
}

/// Appends `body` with a 3-byte length prefix.
pub(crate) fn put_vec24(out: &mut Vec<u8>, body: &[u8]) {
    put_u24(out, body.len());
    out.extend_from_slice(body);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reader_roundtrip() {
        let mut out = Vec::new();
        put_u16(&mut out, 0x0102);
        put_u24(&mut out, 0x030405);
        put_vec8(&mut out, b"ab");
        put_vec16(&mut out, b"cde");
        put_vec24(&mut out, b"f");
        let mut r = Reader::new(&out);
        assert_eq!(r.u16(), Some(0x0102));
        assert_eq!(r.u24(), Some(0x030405));
        assert_eq!(r.vec8(), Some(&b"ab"[..]));
        assert_eq!(r.vec16(), Some(&b"cde"[..]));
        assert_eq!(r.vec24(), Some(&b"f"[..]));
        assert!(r.is_empty());
        assert_eq!(r.u8(), None);
    }

    #[test]
    fn reader_short_input() {
        let mut r = Reader::new(&[0, 5, 1, 2]);
        assert_eq!(r.vec16(), None);
        let mut r = Reader::new(&[1]);
        assert_eq!(r.u16(), None);
    }
}
