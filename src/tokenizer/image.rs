//! Image dimensions from a base64 payload, decoding only as far as the header.
//!
//! Go Clodex calls `image.DecodeConfig` over a streaming base64 decoder with
//! the gif, jpeg, png (Go 1.26 standard library) and webp
//! (golang.org/x/image v0.46.0) formats registered. These parsers follow each
//! `DecodeConfig` path, including the checks that make it fail, so the same
//! payloads decode (or fall back) in both implementations. Only dimensions
//! are needed; color models are not built.

use crate::http::flate::crc32;

/// Lazy base64 decoder over a data-URL payload, like Go's
/// `base64.NewDecoder` (which skips `\r` and `\n`). Decoding stops at the
/// first corrupt quantum; the bytes before it remain readable.
struct Base64Stream<'a> {
    src: &'a [u8],
    pos: usize,
    /// `RawStdEncoding` (no padding) instead of `StdEncoding`.
    raw: bool,
    out: Vec<u8>,
    read: usize,
    done: bool,
}

fn sextet(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

impl<'a> Base64Stream<'a> {
    fn new(payload: &'a str) -> Self {
        Base64Stream {
            src: payload.as_bytes(),
            pos: 0,
            raw: !payload.len().is_multiple_of(4),
            out: Vec::new(),
            read: 0,
            done: false,
        }
    }

    /// Decodes one more quantum into `out`; false once no more bytes follow.
    fn decode_quantum(&mut self) -> bool {
        if self.done {
            return false;
        }
        let mut quantum = [0u8; 4];
        let mut len = 0;
        while len < 4 && self.pos < self.src.len() {
            let c = self.src[self.pos];
            self.pos += 1;
            if c != b'\r' && c != b'\n' {
                quantum[len] = c;
                len += 1;
            }
        }
        // Without padding, a short final quantum carries 1 or 2 bytes.
        let (chars, final_quantum) = if self.raw {
            (len, len < 4)
        } else if len < 4 {
            (0, true)
        } else if quantum[2] == b'=' && quantum[3] == b'=' {
            (2, true)
        } else if quantum[3] == b'=' {
            (3, true)
        } else {
            (4, false)
        };
        let mut bits = 0u32;
        for (i, &c) in quantum[..chars].iter().enumerate() {
            match sextet(c) {
                Some(v) => bits |= u32::from(v) << (18 - 6 * i),
                None => {
                    self.done = true;
                    return false;
                }
            }
        }
        let bytes = match chars {
            4 => 3,
            3 => 2,
            2 => 1,
            _ => 0,
        };
        self.out
            .extend_from_slice(&[(bits >> 16) as u8, (bits >> 8) as u8, bits as u8][..bytes]);
        if final_quantum {
            self.done = true;
        }
        bytes > 0
    }

    /// Ensures `n` unread bytes are buffered.
    fn fill(&mut self, n: usize) -> bool {
        if self.read > 4096 {
            self.out.drain(..self.read);
            self.read = 0;
        }
        while self.out.len() - self.read < n {
            if !self.decode_quantum() && self.done {
                return self.out.len() - self.read >= n;
            }
        }
        true
    }

    fn peek(&mut self, n: usize) -> Option<&[u8]> {
        if !self.fill(n) {
            return None;
        }
        Some(&self.out[self.read..self.read + n])
    }

    fn read(&mut self, n: usize) -> Option<&[u8]> {
        if !self.fill(n) {
            return None;
        }
        let start = self.read;
        self.read += n;
        Some(&self.out[start..start + n])
    }

    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.read(N).map(|b| b.try_into().expect("N bytes"))
    }

    fn byte(&mut self) -> Option<u8> {
        self.read(1).map(|b| b[0])
    }

    /// Discards `n` bytes, feeding them to `inspect`.
    fn skip(&mut self, mut n: u64, mut inspect: impl FnMut(&[u8])) -> Option<()> {
        while n > 0 {
            let step = n.min(4096) as usize;
            inspect(self.read(step)?);
            n -= step as u64;
        }
        Some(())
    }
}

/// Width and height of the image in a base64 `payload`, as Go's
/// `image.DecodeConfig` reports them, or `None` where it fails.
pub(crate) fn dimensions(payload: &str) -> Option<(i64, i64)> {
    let mut r = Base64Stream::new(payload);
    let matches = |r: &mut Base64Stream, magic: &[u8]| {
        r.peek(magic.len())
            .is_some_and(|b| b.iter().zip(magic).all(|(&c, &m)| m == b'?' || c == m))
    };
    if matches(&mut r, b"GIF8?a") {
        gif(&mut r)
    } else if matches(&mut r, b"\xff\xd8") {
        jpeg(&mut r)
    } else if matches(&mut r, b"\x89PNG\r\n\x1a\n") {
        png(&mut r)
    } else if matches(&mut r, b"RIFF????WEBPVP8") {
        webp(&mut r)
    } else {
        None
    }
}

fn gif(r: &mut Base64Stream) -> Option<(i64, i64)> {
    let h: [u8; 13] = r.array()?;
    if &h[..6] != b"GIF87a" && &h[..6] != b"GIF89a" {
        return None;
    }
    let width = i64::from(u16::from_le_bytes([h[6], h[7]]));
    let height = i64::from(u16::from_le_bytes([h[8], h[9]]));
    if h[10] & 0x80 != 0 {
        // The global color table must be present.
        r.read(3 << (1 + (h[10] & 7)))?;
    }
    Some((width, height))
}

fn jpeg(r: &mut Base64Stream) -> Option<(i64, i64)> {
    const SOF0: u8 = 0xc0;
    const SOF2: u8 = 0xc2;
    if r.array::<2>()? != [0xff, 0xd8] {
        return None;
    }
    let mut jfif = false;
    // (components, width, height) once a SOF segment has been read.
    let mut frame: Option<(usize, i64, i64)> = None;
    loop {
        let mut tmp = r.array::<2>()?;
        // Extraneous non-marker data is skipped.
        while tmp[0] != 0xff {
            tmp = [tmp[1], r.byte()?];
        }
        let mut marker = tmp[1];
        if marker == 0 {
            continue;
        }
        while marker == 0xff {
            marker = r.byte()?;
        }
        match marker {
            0xd9 => return None, // EOI before SOS: "missing SOS marker".
            0xd0..=0xd7 => continue,
            _ => {}
        }
        let len = r.array::<2>()?;
        let n = (usize::from(len[0]) << 8 | usize::from(len[1])).checked_sub(2)?;
        match marker {
            SOF0..=SOF2 => {
                if frame.is_some() {
                    return None;
                }
                frame = Some(jpeg_sof(r, n)?);
                if jfif {
                    break;
                }
            }
            0xda => break, // SOS
            0xe0 => {
                if n >= 5 {
                    jfif = r.read(5)? == b"JFIF\0";
                    r.skip((n - 5) as u64, |_| {})?;
                } else {
                    r.skip(n as u64, |_| {})?;
                }
            }
            // DHT, DQT, DRI, APP1-APP15 (APP14's Adobe fields only affect the
            // color model) and COM are skipped.
            0xc4 | 0xdb | 0xdd | 0xe1..=0xef | 0xfe => r.skip(n as u64, |_| {})?,
            _ => return None, // Unknown or unsupported marker.
        }
    }
    let (_, width, height) = frame?;
    Some((width, height))
}

/// Go's `processSOF`: validates the frame header and returns its size.
fn jpeg_sof(r: &mut Base64Stream, n: usize) -> Option<(usize, i64, i64)> {
    let components = match n {
        9 => 1,
        15 => 3,
        18 => 4,
        _ => return None,
    };
    let t = r.read(n)?;
    if t[0] != 8 || usize::from(t[5]) != components {
        return None;
    }
    let height = i64::from(t[1]) << 8 | i64::from(t[2]);
    let width = i64::from(t[3]) << 8 | i64::from(t[4]);
    let mut ids = [0u8; 4];
    let mut hv = [(0u8, 0u8); 4];
    for i in 0..components {
        ids[i] = t[6 + 3 * i];
        if ids[..i].contains(&ids[i]) || t[8 + 3 * i] > 3 {
            return None;
        }
        let packed = t[7 + 3 * i];
        let (mut h, mut v) = (packed >> 4, packed & 0x0f);
        if !(1..=4).contains(&h) || !(1..=4).contains(&v) || h == 3 || v == 3 {
            return None;
        }
        match (components, i) {
            (1, _) => (h, v) = (1, 1),
            (3, 0) if v == 4 => return None,
            (3, 1) if hv[0].0 % h != 0 || hv[0].1 % v != 0 => return None,
            (3, 2) if hv[1] != (h, v) => return None,
            (4, 0) if packed != 0x11 && packed != 0x22 => return None,
            (4, 1 | 2) if packed != 0x11 => return None,
            (4, 3) if hv[0] != (h, v) => return None,
            _ => {}
        }
        hv[i] = (h, v);
    }
    Some((components, width, height))
}

fn png(r: &mut Base64Stream) -> Option<(i64, i64)> {
    #[derive(PartialEq, PartialOrd)]
    enum Stage {
        Start,
        SeenIhdr,
        SeenPlte,
        SeenTrns,
        SeenIdat,
    }
    #[derive(Clone, Copy, PartialEq)]
    enum ColorType {
        Gray,
        GrayAlpha,
        TrueColor,
        TrueColorAlpha,
        Paletted,
    }
    let check =
        |r: &mut Base64Stream, crc: u32| r.array::<4>().map(u32::from_be_bytes) == Some(crc);

    if r.read(8)? != b"\x89PNG\r\n\x1a\n" {
        return None;
    }
    let mut stage = Stage::Start;
    let (mut color, mut depth) = (ColorType::Gray, 0u8);
    let (mut width, mut height) = (0i64, 0i64);
    loop {
        let header = r.array::<8>()?;
        let length = u32::from_be_bytes(header[..4].try_into().expect("4 bytes"));
        let kind: [u8; 4] = header[4..].try_into().expect("4 bytes");
        let mut crc = crc32(0, &kind);
        let paletted = stage > Stage::Start && color == ColorType::Paletted;
        match &kind {
            b"IHDR" => {
                if stage != Stage::Start || length != 13 {
                    return None;
                }
                stage = Stage::SeenIhdr;
                let t: [u8; 13] = r.array()?;
                crc = crc32(crc, &t);
                if t[10] != 0 || t[11] != 0 || t[12] > 1 {
                    return None;
                }
                let w = i32::from_be_bytes(t[..4].try_into().expect("4 bytes"));
                let h = i32::from_be_bytes(t[4..8].try_into().expect("4 bytes"));
                if w <= 0 || h <= 0 {
                    return None;
                }
                let pixels = i64::from(w) * i64::from(h);
                if pixels.wrapping_mul(8) / 8 != pixels {
                    return None;
                }
                depth = t[8];
                color = match (depth, t[9]) {
                    (1 | 2 | 4 | 8 | 16, 0) => ColorType::Gray,
                    (8 | 16, 2) => ColorType::TrueColor,
                    (1 | 2 | 4 | 8, 3) => ColorType::Paletted,
                    (8 | 16, 4) => ColorType::GrayAlpha,
                    (8 | 16, 6) => ColorType::TrueColorAlpha,
                    _ => return None,
                };
                (width, height) = (i64::from(w), i64::from(h));
                if !check(r, crc) {
                    return None;
                }
            }
            b"PLTE" => {
                if stage != Stage::SeenIhdr {
                    return None;
                }
                stage = Stage::SeenPlte;
                let entries = length / 3;
                if length % 3 != 0 || entries == 0 || entries > 256 || entries > 1 << depth {
                    return None;
                }
                crc = crc32(crc, r.read(length as usize)?);
                if !matches!(
                    color,
                    ColorType::Paletted | ColorType::TrueColor | ColorType::TrueColorAlpha
                ) || !check(r, crc)
                {
                    return None;
                }
            }
            b"tRNS" => {
                let in_order = match color {
                    ColorType::Paletted => stage == Stage::SeenPlte,
                    ColorType::TrueColor => stage == Stage::SeenIhdr || stage == Stage::SeenPlte,
                    _ => stage == Stage::SeenIhdr,
                };
                if !in_order {
                    return None;
                }
                stage = Stage::SeenTrns;
                let valid = match color {
                    ColorType::Gray => length == 2,
                    ColorType::TrueColor => length == 6,
                    ColorType::Paletted => length <= 256,
                    _ => false,
                };
                if !valid {
                    return None;
                }
                crc = crc32(crc, r.read(length as usize)?);
                if !check(r, crc) {
                    return None;
                }
            }
            b"IDAT" if stage != Stage::SeenIdat => {
                if stage < Stage::SeenIhdr || (stage == Stage::SeenIhdr && paletted) {
                    return None;
                }
                stage = Stage::SeenIdat;
            }
            b"IEND" => return None, // Only valid after IDAT, which ends the loop.
            _ => {
                // Ancillary chunks (and trailing IDATs) are skipped, checksum verified.
                if length > 0x7fff_ffff {
                    return None;
                }
                r.skip(u64::from(length), |b| crc = crc32(crc, b))?;
                if !check(r, crc) {
                    return None;
                }
            }
        }
        let done = if color == ColorType::Paletted {
            stage >= Stage::SeenTrns
        } else {
            stage >= Stage::SeenIhdr
        };
        if done {
            return Some((width, height));
        }
    }
}

fn webp(r: &mut Base64Stream) -> Option<(i64, i64)> {
    let header: [u8; 12] = r.array()?;
    let riff_len = u32::from_le_bytes(header[4..8].try_into().expect("4 bytes"));
    if riff_len < 4 || &header[8..12] != b"WEBP" {
        return None;
    }
    let mut total = riff_len - 4;
    let mut padded = false;
    loop {
        if padded {
            total = total.checked_sub(1)?;
            r.byte()?;
        }
        if total < 8 {
            return None; // EOF ("invalid format") or a short chunk header.
        }
        total -= 8;
        let chunk: [u8; 8] = r.array()?;
        let len = u32::from_le_bytes(chunk[4..].try_into().expect("4 bytes"));
        if len > total {
            return None;
        }
        padded = len & 1 == 1;
        match &chunk[..4] {
            // ALPH is only accepted after VP8X, which already returned.
            b"ALPH" => return None,
            b"VP8 " => {
                if len > i32::MAX as u32 || len < 3 {
                    return None;
                }
                let frame: [u8; 3] = r.array()?;
                if frame[0] & 1 != 0 {
                    return Some((0, 0)); // Not a key frame: no dimensions.
                }
                if len < 10 {
                    return None;
                }
                let key: [u8; 7] = r.array()?;
                if key[..3] != [0x9d, 0x01, 0x2a] {
                    return None;
                }
                let width = i64::from(key[4] & 0x3f) << 8 | i64::from(key[3]);
                let height = i64::from(key[6] & 0x3f) << 8 | i64::from(key[5]);
                return Some((width, height));
            }
            b"VP8L" => {
                if len < 5 {
                    return None;
                }
                let b: [u8; 5] = r.array()?;
                let bits = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], 0, 0, 0]);
                if bits & 0xff != 0x2f || bits >> 37 & 7 != 0 {
                    return None;
                }
                let width = (bits >> 8 & 0x3fff) as i64 + 1;
                let height = (bits >> 22 & 0x3fff) as i64 + 1;
                return Some((width, height));
            }
            b"VP8X" => {
                if len != 10 {
                    return None;
                }
                let b: [u8; 10] = r.array()?;
                let width = i64::from(u32::from_le_bytes([b[4], b[5], b[6], 0])) + 1;
                let height = i64::from(u32::from_le_bytes([b[7], b[8], b[9], 0])) + 1;
                if width * height > (1 << 31) - 1 {
                    return None;
                }
                return Some((width, height));
            }
            _ => {
                r.skip(u64::from(len), |_| {})?;
                total -= len;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encoding::{RAW_STD_ENCODING, STD_ENCODING};

    fn dims(bytes: &[u8]) -> Option<(i64, i64)> {
        dimensions(&STD_ENCODING.encode(bytes))
    }

    fn png_chunk(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
        let mut out = (data.len() as u32).to_be_bytes().to_vec();
        out.extend_from_slice(kind);
        out.extend_from_slice(data);
        let crc = crc32(crc32(0, kind), data);
        out.extend_from_slice(&crc.to_be_bytes());
        out
    }

    fn png_file(width: u32, height: u32, depth: u8, color: u8, chunks: &[Vec<u8>]) -> Vec<u8> {
        let mut ihdr = width.to_be_bytes().to_vec();
        ihdr.extend_from_slice(&height.to_be_bytes());
        ihdr.extend_from_slice(&[depth, color, 0, 0, 0]);
        let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
        out.extend(png_chunk(b"IHDR", &ihdr));
        for chunk in chunks {
            out.extend_from_slice(chunk);
        }
        out
    }

    #[test]
    fn png_headers() {
        assert_eq!(dims(&png_file(640, 480, 8, 6, &[])), Some((640, 480)));
        assert_eq!(dims(&png_file(0, 480, 8, 6, &[])), None);
        assert_eq!(dims(&png_file(1, 1, 16, 3, &[])), None); // invalid depth
        let mut bad_crc = png_file(5, 7, 8, 2, &[]);
        *bad_crc.last_mut().unwrap() ^= 1;
        assert_eq!(dims(&bad_crc), None);
        // Paletted images also need PLTE and then tRNS or IDAT.
        let plte = png_chunk(b"PLTE", &[0; 6]);
        let idat = png_chunk(b"IDAT", &[1, 2, 3]);
        let text = png_chunk(b"tEXt", b"k\0v");
        assert_eq!(dims(&png_file(3, 4, 8, 3, &[])), None);
        assert_eq!(
            dims(&png_file(3, 4, 8, 3, std::slice::from_ref(&plte))),
            None
        );
        assert_eq!(
            dims(&png_file(
                3,
                4,
                8,
                3,
                &[text.clone(), plte.clone(), idat.clone()]
            )),
            Some((3, 4))
        );
        assert_eq!(
            dims(&png_file(3, 4, 1, 3, &[png_chunk(b"PLTE", &[0; 9])])),
            None // 3 entries exceed 1 << depth
        );
        assert_eq!(
            dims(&png_file(
                3,
                4,
                8,
                3,
                &[plte.clone(), png_chunk(b"tRNS", &[9])]
            )),
            Some((3, 4))
        );
        assert_eq!(dims(&png_file(3, 4, 8, 3, &[idat])), None); // IDAT before PLTE
    }

    #[test]
    fn jpeg_headers() {
        let sof = |marker: u8, components: u8| {
            let mut seg = vec![
                0xff,
                marker,
                0,
                8 + 3 * components,
                8,
                0x01,
                0x2c,
                0x00,
                0xc8,
            ];
            seg.push(components);
            for id in 1..=components {
                seg.extend_from_slice(&[id, 0x11, 0]);
            }
            seg
        };
        let app0 = [0xff, 0xe0, 0, 7, b'J', b'F', b'I', b'F', 0];
        let exif = [0xff, 0xe1, 0, 4, 1, 2];
        let sos = [0xff, 0xda, 0, 2];
        let mut jfif = vec![0xff, 0xd8];
        jfif.extend_from_slice(&app0);
        jfif.extend(sof(0xc0, 3));
        assert_eq!(dims(&jfif), Some((200, 300)));
        // Without JFIF, Go keeps reading until SOS.
        let mut plain = vec![0xff, 0xd8];
        plain.extend_from_slice(&exif);
        plain.extend(sof(0xc2, 1));
        assert_eq!(dims(&plain), None);
        plain.extend_from_slice(&[0x00, 0xff, 0xff]);
        plain.extend_from_slice(&sos[1..]);
        assert_eq!(dims(&plain), Some((200, 300)));
        let mut eoi = vec![0xff, 0xd8];
        eoi.extend(sof(0xc0, 1));
        eoi.extend_from_slice(&[0xff, 0xd9]);
        assert_eq!(dims(&eoi), None);
        let mut unsupported = vec![0xff, 0xd8];
        unsupported.extend_from_slice(&app0);
        unsupported.extend(sof(0xc3, 1));
        assert_eq!(dims(&unsupported), None);
        let mut no_sof = vec![0xff, 0xd8];
        no_sof.extend_from_slice(&sos);
        assert_eq!(dims(&no_sof), None);
    }

    #[test]
    fn gif_headers() {
        let mut gif = b"GIF89a\x40\x01\xf0\x00\x00\x00\x00".to_vec();
        assert_eq!(dims(&gif), Some((320, 240)));
        gif[10] = 0x81; // 4-entry global color table, missing.
        assert_eq!(dims(&gif), None);
        gif.extend_from_slice(&[0; 12]);
        assert_eq!(dims(&gif), Some((320, 240)));
        assert_eq!(dims(b"GIF88a\x01\x00\x01\x00\x00\x00\x00"), None);
    }

    fn riff(chunks: &[u8]) -> Vec<u8> {
        let mut out = b"RIFF".to_vec();
        out.extend_from_slice(&(chunks.len() as u32 + 4).to_le_bytes());
        out.extend_from_slice(b"WEBP");
        out.extend_from_slice(chunks);
        out
    }

    #[test]
    fn webp_headers() {
        let lossy = b"VP8 \x0a\x00\x00\x00\x10\x02\x00\x9d\x01\x2a\x20\x03\x58\x02";
        assert_eq!(dims(&riff(lossy)), Some((800, 600)));
        let lossless = b"VP8L\x05\x00\x00\x00\x2f\x1f\x40\x04\x00\x00";
        assert_eq!(dims(&riff(lossless)), Some((32, 18)));
        let extended = b"VP8X\x0a\x00\x00\x00\x10\x00\x00\x00\xff\x0f\x00\x37\x04\x00";
        assert_eq!(dims(&riff(extended)), Some((4096, 1080)));
        let mut skipped = b"VP8Z\x01\x00\x00\x00\x00\x00".to_vec();
        skipped.extend_from_slice(lossless);
        assert_eq!(dims(&riff(&skipped)), Some((32, 18)));
        let bad_sync = b"VP8 \x0a\x00\x00\x00\x10\x02\x00\x9d\x01\x2b\x20\x03\x58\x02";
        assert_eq!(dims(&riff(bad_sync)), None);
        let short = b"VP8L\x04\x00\x00\x00\x2f\x1f\x40\x04";
        assert_eq!(dims(&riff(short)), None);
    }

    /// Headers of Go and x/image test images, truncated and mutated, with the
    /// result of Go's DecodeConfig path (scripts/gen_image_corpus).
    #[test]
    fn matches_go_decode_config_corpus() {
        let corpus = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/tokenizer/image_corpus.txt"
        ))
        .expect("read corpus");
        let (mut samples, mut decoded, mut failures) = (0, 0, Vec::new());
        for line in corpus.lines() {
            let (want, payload) = line.split_once('\t').expect("tab-separated line");
            let got = match dimensions(payload) {
                Some((w, h)) => {
                    decoded += 1;
                    format!("{w} {h}")
                }
                None => "-".to_string(),
            };
            if got != want {
                failures.push(format!("want {want}, got {got}: {payload:.120}"));
            }
            samples += 1;
        }
        assert!(
            failures.is_empty(),
            "{} of {samples} differ:\n{}",
            failures.len(),
            failures.join("\n")
        );
        assert!(
            samples > 1900 && decoded > 1000,
            "{samples} samples, {decoded} decoded"
        );
    }

    #[test]
    fn base64_stream_like_go() {
        let png = png_file(9, 2, 8, 0, &[png_chunk(b"tEXt", b"k\0")]);
        let raw = RAW_STD_ENCODING.encode(&png);
        assert!(!raw.len().is_multiple_of(4));
        assert_eq!(dimensions(&raw), Some((9, 2)));
        // Line breaks are skipped; corruption after the header is never read.
        let mut wrapped = STD_ENCODING.encode(&png);
        wrapped.insert_str(8, "\r\n");
        assert_eq!(dimensions(&wrapped), Some((9, 2)));
        let corrupt = format!("{}!!!!", &STD_ENCODING.encode(&png)[..44]);
        assert_eq!(dimensions(&corrupt), Some((9, 2)));
        assert_eq!(dimensions("AQID"), None);
        assert_eq!(dimensions(""), None);
    }
}
