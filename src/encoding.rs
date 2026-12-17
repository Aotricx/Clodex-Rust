//! In-house base64 (std + URL alphabets, padded or raw) and hex, matching Go's
//! `encoding/base64` and `encoding/hex` semantics (non-`Strict()`: nonzero trailing bits are accepted).

const STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// A base64 variant, mirroring Go's `StdEncoding`, `RawStdEncoding`, `URLEncoding`,
/// `RawURLEncoding`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Base64 {
    alphabet: &'static [u8; 64],
    pad: bool,
}

pub const STD_ENCODING: Base64 = Base64 {
    alphabet: STD,
    pad: true,
};
pub const RAW_STD_ENCODING: Base64 = Base64 {
    alphabet: STD,
    pad: false,
};
pub const URL_ENCODING: Base64 = Base64 {
    alphabet: URL,
    pad: true,
};
pub const RAW_URL_ENCODING: Base64 = Base64 {
    alphabet: URL,
    pad: false,
};

/// Decode error; `Display` matches Go's `base64.CorruptInputError`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CorruptInputError(pub usize);

impl std::fmt::Display for CorruptInputError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "illegal base64 data at input byte {}", self.0)
    }
}
impl std::error::Error for CorruptInputError {}

impl Base64 {
    pub fn encode(&self, src: impl AsRef<[u8]>) -> String {
        let src = src.as_ref();
        let mut out = String::with_capacity(src.len().div_ceil(3) * 4);
        for chunk in src.chunks(3) {
            let b = [
                chunk[0],
                *chunk.get(1).unwrap_or(&0),
                *chunk.get(2).unwrap_or(&0),
            ];
            let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
            let chars = chunk.len() + 1;
            for i in 0..4 {
                if i < chars {
                    out.push(self.alphabet[((n >> (18 - 6 * i)) & 63) as usize] as char);
                } else if self.pad {
                    out.push('=');
                }
            }
        }
        out
    }

    /// Length of the encoding of `n` bytes (Go `EncodedLen`).
    pub fn encoded_len(&self, n: usize) -> usize {
        if self.pad {
            n.div_ceil(3) * 4
        } else {
            (n * 8).div_ceil(6)
        }
    }

    /// Go `DecodeString`. Like Go's default (non-`Strict()`) encodings, nonzero trailing bits
    /// are ignored. Go skips '\r' and '\n'; so do we.
    pub fn decode(&self, src: impl AsRef<[u8]>) -> Result<Vec<u8>, CorruptInputError> {
        self.decode_mode(src.as_ref(), false)
    }

    /// Go `enc.Strict().DecodeString`: also rejects nonzero trailing padding bits.
    pub fn decode_strict(&self, src: impl AsRef<[u8]>) -> Result<Vec<u8>, CorruptInputError> {
        self.decode_mode(src.as_ref(), true)
    }

    /// Mirrors Go's `decodeQuantum`, including its choice of error offsets.
    fn decode_mode(&self, src: &[u8], strict: bool) -> Result<Vec<u8>, CorruptInputError> {
        let mut rev = [0xffu8; 256];
        for (i, &c) in self.alphabet.iter().enumerate() {
            rev[c as usize] = i as u8;
        }
        let skip_newlines = |mut i: usize| {
            while matches!(src.get(i), Some(b'\r' | b'\n')) {
                i += 1;
            }
            i
        };
        let mut out = Vec::with_capacity(src.len() / 4 * 3 + 3);
        let mut si = 0usize;
        loop {
            let mut quad = [0u8; 4];
            let mut len = 0usize;
            let mut trailing = None;
            while len < 4 {
                let Some(&c) = src.get(si) else {
                    if len == 0 {
                        return Ok(out);
                    }
                    if len == 1 || self.pad {
                        return Err(CorruptInputError(si - len));
                    }
                    break;
                };
                si += 1;
                let v = rev[c as usize];
                if v != 0xff {
                    quad[len] = v;
                    len += 1;
                    continue;
                }
                if c == b'\r' || c == b'\n' {
                    continue;
                }
                if c != b'=' || !self.pad || len < 2 {
                    return Err(CorruptInputError(si - 1));
                }
                if len == 2 {
                    si = skip_newlines(si);
                    match src.get(si) {
                        None => return Err(CorruptInputError(src.len())),
                        Some(b'=') => si += 1,
                        Some(_) => return Err(CorruptInputError(si - 1)),
                    }
                }
                si = skip_newlines(si);
                if si < src.len() {
                    trailing = Some(CorruptInputError(si));
                }
                break;
            }
            let bytes = [
                (quad[0] << 2) | (quad[1] >> 4),
                (quad[1] << 4) | (quad[2] >> 2),
                (quad[2] << 6) | quad[3],
            ];
            if strict && len < 4 && bytes[len - 1] != 0 {
                return Err(CorruptInputError(si - (4 - len)));
            }
            if let Some(err) = trailing {
                return Err(err);
            }
            out.extend_from_slice(&bytes[..len - 1]);
            if len < 4 {
                return Ok(out);
            }
        }
    }
}

/// Lowercase hex (Go `hex.EncodeToString`).
pub fn hex_encode(src: impl AsRef<[u8]>) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let src = src.as_ref();
    let mut s = String::with_capacity(src.len() * 2);
    for &b in src {
        s.push(H[(b >> 4) as usize] as char);
        s.push(H[(b & 15) as usize] as char);
    }
    s
}

/// Hex decode (Go `hex.DecodeString`); accepts upper or lower case.
pub fn hex_decode(src: impl AsRef<[u8]>) -> Option<Vec<u8>> {
    let src = src.as_ref();
    if src.len() % 2 != 0 {
        return None;
    }
    src.chunks(2)
        .map(|p| {
            let h = (p[0] as char).to_digit(16)?;
            let l = (p[1] as char).to_digit(16)?;
            Some((h * 16 + l) as u8)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc4648_vectors() {
        let cases = [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ];
        for (plain, enc) in cases {
            assert_eq!(STD_ENCODING.encode(plain), enc);
            assert_eq!(STD_ENCODING.decode(enc).unwrap(), plain.as_bytes());
            let raw = enc.trim_end_matches('=');
            assert_eq!(RAW_STD_ENCODING.encode(plain), raw);
            assert_eq!(RAW_STD_ENCODING.decode(raw).unwrap(), plain.as_bytes());
        }
        assert_eq!(URL_ENCODING.encode([0xfb, 0xff]), "-_8=");
        assert_eq!(RAW_URL_ENCODING.encode([0xfb, 0xff]), "-_8");
    }

    #[test]
    fn decode_errors_and_leniency_like_go() {
        assert_eq!(
            STD_ENCODING.decode("Zg=").unwrap_err().to_string(),
            "illegal base64 data at input byte 3"
        );
        assert_eq!(STD_ENCODING.decode("Zg").unwrap_err(), CorruptInputError(0));
        assert_eq!(
            STD_ENCODING.decode("Z!==").unwrap_err(),
            CorruptInputError(1)
        );
        assert_eq!(
            RAW_STD_ENCODING.decode("Zg==").unwrap_err(),
            CorruptInputError(2)
        );
        assert_eq!(RAW_STD_ENCODING.decode("Zh").unwrap(), b"f");
        assert_eq!(STD_ENCODING.decode("Zm9=").unwrap(), b"fo");
        assert_eq!(STD_ENCODING.decode("Zm9v\nYmFy").unwrap(), b"foobar");
    }

    #[test]
    fn decode_matches_go_exhaustively() {
        // Digest of Go 1.26.12 results for every string up to 6 bytes over this alphabet, using
        // StdEncoding and RawURLEncoding, each in default and Strict() mode.
        let alphabet = b"Zh9=\n!";
        let mut hash = crate::crypto::Sha256::new();
        let mut count = 0;
        for len in 0..=6u32 {
            for x in 0..alphabet.len().pow(len) {
                let mut v = x;
                let s: Vec<u8> = (0..len)
                    .map(|_| {
                        let c = alphabet[v % alphabet.len()];
                        v /= alphabet.len();
                        c
                    })
                    .collect();
                for enc in [STD_ENCODING, RAW_URL_ENCODING] {
                    for result in [enc.decode(&s), enc.decode_strict(&s)] {
                        count += 1;
                        let line = match result {
                            Ok(bytes) => format!("{}\n", hex_encode(bytes)),
                            Err(err) => format!("E{}\n", err.0),
                        };
                        hash.update(line.as_bytes());
                    }
                }
            }
        }
        assert_eq!(count, 223_948);
        assert_eq!(
            hex_encode(hash.finalize()),
            "824b7f3c334e16ddf02e6ca50a31e7cafbd1fb7a460a91682775cfcaa61f26a9"
        );
    }

    #[test]
    fn hex_roundtrip() {
        assert_eq!(hex_encode([0, 0xab, 0xff]), "00abff");
        assert_eq!(hex_decode("00ABff").unwrap(), vec![0, 0xab, 0xff]);
        assert!(hex_decode("0").is_none());
    }
}
