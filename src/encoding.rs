//! In-house base64 (std + URL alphabets, padded or raw) and hex, matching Go's
//! `encoding/base64` and `encoding/hex` semantics (strict decoding; no whitespace).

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

    /// Strict decode (Go `DecodeString`). Go skips '\r' and '\n'; so do we.
    pub fn decode(&self, src: impl AsRef<[u8]>) -> Result<Vec<u8>, CorruptInputError> {
        let src = src.as_ref();
        let mut rev = [0xffu8; 256];
        for (i, &c) in self.alphabet.iter().enumerate() {
            rev[c as usize] = i as u8;
        }
        let mut out = Vec::with_capacity(src.len() / 4 * 3 + 3);
        let mut quad = [0u8; 4];
        let mut q = 0usize;
        let mut i = 0usize;
        let mut last_pos = [0usize; 4];
        while i < src.len() {
            let c = src[i];
            if c == b'\r' || c == b'\n' {
                i += 1;
                continue;
            }
            if c == b'=' {
                if !self.pad {
                    return Err(CorruptInputError(i));
                }
                // Padding: valid only at q==2 ("xx==") or q==3 ("xxx=").
                match q {
                    2 => {
                        // need a second '=' (skipping newlines)
                        let mut j = i + 1;
                        while j < src.len() && (src[j] == b'\r' || src[j] == b'\n') {
                            j += 1;
                        }
                        if j >= src.len() {
                            return Err(CorruptInputError(src.len()));
                        }
                        if src[j] != b'=' {
                            return Err(CorruptInputError(j));
                        }
                        i = j + 1;
                    }
                    3 => i += 1,
                    _ => return Err(CorruptInputError(i)),
                }
                while i < src.len() && (src[i] == b'\r' || src[i] == b'\n') {
                    i += 1;
                }
                if i < src.len() {
                    return Err(CorruptInputError(i));
                }
                return finish(&mut out, &quad, q, &last_pos).map(|_| out);
            }
            let v = rev[c as usize];
            if v == 0xff {
                return Err(CorruptInputError(i));
            }
            quad[q] = v;
            last_pos[q] = i;
            q += 1;
            if q == 4 {
                out.push((quad[0] << 2) | (quad[1] >> 4));
                out.push((quad[1] << 4) | (quad[2] >> 2));
                out.push((quad[2] << 6) | quad[3]);
                q = 0;
            }
            i += 1;
        }
        if q != 0 && self.pad {
            return Err(CorruptInputError(src.len()));
        }
        finish(&mut out, &quad, q, &last_pos)?;
        Ok(out)
    }
}

fn finish(
    out: &mut Vec<u8>,
    quad: &[u8; 4],
    q: usize,
    pos: &[usize; 4],
) -> Result<(), CorruptInputError> {
    match q {
        0 => Ok(()),
        1 => Err(CorruptInputError(pos[0])),
        2 => {
            if quad[1] & 0x0f != 0 {
                return Err(CorruptInputError(pos[1]));
            }
            out.push((quad[0] << 2) | (quad[1] >> 4));
            Ok(())
        }
        _ => {
            if quad[2] & 0x03 != 0 {
                return Err(CorruptInputError(pos[2]));
            }
            out.push((quad[0] << 2) | (quad[1] >> 4));
            out.push((quad[1] << 4) | (quad[2] >> 2));
            Ok(())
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
    fn strict_errors_like_go() {
        assert_eq!(
            STD_ENCODING.decode("Zg=").unwrap_err().to_string(),
            "illegal base64 data at input byte 3"
        );
        assert_eq!(STD_ENCODING.decode("Zg").unwrap_err(), CorruptInputError(2));
        assert_eq!(
            STD_ENCODING.decode("Z!==").unwrap_err(),
            CorruptInputError(1)
        );
        assert_eq!(
            RAW_STD_ENCODING.decode("Zg==").unwrap_err(),
            CorruptInputError(2)
        );
        assert_eq!(
            RAW_STD_ENCODING.decode("Zh").unwrap_err(),
            CorruptInputError(1)
        );
        assert_eq!(STD_ENCODING.decode("Zm9v\nYmFy").unwrap(), b"foobar");
    }

    #[test]
    fn hex_roundtrip() {
        assert_eq!(hex_encode([0, 0xab, 0xff]), "00abff");
        assert_eq!(hex_decode("00ABff").unwrap(), vec![0, 0xab, 0xff]);
        assert!(hex_decode("0").is_none());
    }
}
