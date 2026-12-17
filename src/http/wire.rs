//! HTTP/1.x message framing shared by the server and the client: header
//! blocks, chunked coding and body lengths.

use std::io::{self, BufRead};

use super::headers::{
    Headers, canonical_header_key, valid_header_field_name, valid_header_field_value,
};
use crate::util::go_quote;

/// Go's limit on a chunk-size line.
const MAX_CHUNK_LINE: usize = 4096;
/// Limit on the trailer section that follows a chunked body.
const MAX_TRAILER: usize = 64 * 1024;

#[derive(Debug)]
pub(crate) enum HeadError {
    /// The message head exceeds the configured limit.
    TooLarge,
    Malformed(String),
    Io(io::Error),
}

impl From<io::Error> for HeadError {
    fn from(e: io::Error) -> Self {
        HeadError::Io(e)
    }
}

pub(crate) fn unexpected_eof() -> io::Error {
    io::Error::new(io::ErrorKind::UnexpectedEof, "unexpected EOF")
}

fn malformed(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

/// Reads one line without its LF or CRLF terminator, charging `budget`.
/// `None` means the input ended before any byte.
pub(crate) fn read_line(
    reader: &mut dyn BufRead,
    budget: &mut usize,
) -> Result<Option<Vec<u8>>, HeadError> {
    let mut line = Vec::new();
    loop {
        let available = match reader.fill_buf() {
            Ok(available) => available,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        };
        if available.is_empty() {
            return match line.is_empty() {
                true => Ok(None),
                false => Err(unexpected_eof().into()),
            };
        }
        let newline = available.iter().position(|b| *b == b'\n');
        let used = newline.map_or(available.len(), |i| i + 1);
        if used > *budget {
            return Err(HeadError::TooLarge);
        }
        *budget -= used;
        line.extend_from_slice(&available[..used]);
        reader.consume(used);
        if newline.is_some() {
            line.pop();
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            return Ok(Some(line));
        }
    }
}

/// Go `textproto.Reader.ReadMIMEHeader`: header lines up to the blank line,
/// joining obsolete continuation lines.
pub(crate) fn read_headers(
    reader: &mut dyn BufRead,
    budget: &mut usize,
) -> Result<Headers, HeadError> {
    let mut lines: Vec<String> = Vec::new();
    loop {
        let line = read_line(reader, budget)?.ok_or_else(unexpected_eof)?;
        if line.is_empty() {
            break;
        }
        let text = String::from_utf8_lossy(&line);
        if !text.starts_with([' ', '\t']) {
            lines.push(text.into_owned());
        } else if let Some(previous) = lines.last_mut() {
            previous.truncate(previous.trim_end_matches([' ', '\t']).len());
            previous.push(' ');
            previous.push_str(text.trim_matches([' ', '\t']));
        } else {
            let text = format!("malformed MIME header initial line: {text}");
            return Err(HeadError::Malformed(text));
        }
    }
    let mut headers = Headers::new();
    for line in lines {
        match line.split_once(':') {
            Some((key, value))
                if valid_header_field_name(key) && valid_header_field_value(value) =>
            {
                headers.add(&canonical_header_key(key), value.trim_matches([' ', '\t']));
            }
            _ => {
                let text = format!("malformed MIME header line: {line}");
                return Err(HeadError::Malformed(text));
            }
        }
    }
    Ok(headers)
}

/// The declared body length from the Content-Length values: duplicates must
/// agree. `Ok(None)` when absent.
pub(crate) fn content_length(headers: &Headers) -> Result<Option<u64>, String> {
    // textproto.TrimString: ASCII whitespace only.
    let trim = |v: &str| v.trim_matches([' ', '\t', '\r', '\n']).to_string();
    let values = headers.values("Content-Length");
    let Some(first) = values.first().map(|v| trim(v)) else {
        return Ok(None);
    };
    if values.iter().any(|v| trim(v) != first) {
        let quoted: Vec<String> = values.iter().map(|v| go_quote(v)).collect();
        return Err(format!(
            "http: message cannot contain multiple Content-Length headers; got [{}]",
            quoted.join(" ")
        ));
    }
    if first.is_empty() {
        return Err(format!("invalid empty Content-Length {}", go_quote(&first)));
    }
    let digits = first.bytes().all(|b| b.is_ascii_digit());
    match first.parse::<u64>() {
        Ok(n) if digits && i64::try_from(n).is_ok() => Ok(Some(n)),
        _ => Err(format!("bad Content-Length {}", go_quote(&first))),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Framing {
    Length(u64),
    /// At a chunk-size line; the flag says a previous chunk's CRLF is due.
    ChunkSize(bool),
    ChunkData(u64),
    UntilClose,
    Done,
}

/// Tracks the position inside one message body on a shared `BufRead`.
#[derive(Debug)]
pub(crate) struct Framer {
    framing: Framing,
    /// Go's guard against bodies that are mostly chunk overhead.
    excess: i64,
    error: Option<(io::ErrorKind, String)>,
}

impl Framer {
    fn new(framing: Framing) -> Self {
        Framer {
            framing,
            excess: 0,
            error: None,
        }
    }

    pub fn length(n: u64) -> Self {
        Framer::new(match n {
            0 => Framing::Done,
            n => Framing::Length(n),
        })
    }

    pub fn chunked() -> Self {
        Framer::new(Framing::ChunkSize(false))
    }

    pub fn until_close() -> Self {
        Framer::new(Framing::UntilClose)
    }

    /// Whether the whole body has been consumed.
    pub fn is_done(&self) -> bool {
        self.framing == Framing::Done
    }

    /// Body bytes still to come, if declared up front.
    pub fn remaining(&self) -> Option<u64> {
        match self.framing {
            Framing::Length(n) => Some(n),
            Framing::Done => Some(0),
            _ => None,
        }
    }

    /// Returns how many body bytes sit at the front of `reader`'s buffer,
    /// blocking for at least one; 0 means the body ended. Errors repeat.
    pub fn fill(&mut self, reader: &mut dyn BufRead) -> io::Result<usize> {
        if let Some((kind, message)) = &self.error {
            return Err(io::Error::new(*kind, message.clone()));
        }
        let result = self.advance(reader);
        if let Err(e) = &result
            && !matches!(
                e.kind(),
                io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
            )
        {
            self.error = Some((e.kind(), e.to_string()));
        }
        result
    }

    fn advance(&mut self, reader: &mut dyn BufRead) -> io::Result<usize> {
        loop {
            let limit = match self.framing {
                Framing::Done => return Ok(0),
                Framing::ChunkSize(after_data) => {
                    self.chunk_size(reader, after_data)?;
                    continue;
                }
                Framing::Length(n) | Framing::ChunkData(n) => n,
                Framing::UntilClose => u64::MAX,
            };
            let available = reader.fill_buf()?.len() as u64;
            if available == 0 {
                if limit != u64::MAX {
                    return Err(unexpected_eof());
                }
                self.framing = Framing::Done;
            }
            return Ok(available.min(limit) as usize);
        }
    }

    /// Records that `n` of the bytes reported by `fill` were consumed.
    pub fn consume(&mut self, n: usize) {
        let n = n as u64;
        self.framing = match self.framing {
            Framing::Length(left) if left == n => Framing::Done,
            Framing::Length(left) => Framing::Length(left - n),
            Framing::ChunkData(left) if left == n => Framing::ChunkSize(true),
            Framing::ChunkData(left) => Framing::ChunkData(left - n),
            other => other,
        };
    }

    /// Convenience copy-out read on top of `fill`/`consume`.
    pub fn read(&mut self, reader: &mut dyn BufRead, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        let n = self.fill(reader)?.min(out.len());
        if n > 0 {
            out[..n].copy_from_slice(&reader.fill_buf()?[..n]);
            reader.consume(n);
            self.consume(n);
        }
        Ok(n)
    }

    fn chunk_size(&mut self, reader: &mut dyn BufRead, after_data: bool) -> io::Result<()> {
        if after_data {
            let mut crlf = [0u8; 2];
            reader.read_exact(&mut crlf).map_err(|e| match e.kind() {
                io::ErrorKind::UnexpectedEof => unexpected_eof(),
                _ => e,
            })?;
            if crlf != *b"\r\n" {
                return Err(malformed("malformed chunked encoding"));
            }
            self.framing = Framing::ChunkSize(false);
        }
        let mut budget = MAX_CHUNK_LINE;
        let line = match read_line(reader, &mut budget) {
            Ok(Some(line)) => line,
            Ok(None) => return Err(unexpected_eof()),
            Err(HeadError::Io(e)) => return Err(e),
            Err(_) => return Err(malformed("header line too long")),
        };
        self.excess += line.len() as i64 + 2;
        let size = line.split(|b| *b == b';').next().unwrap_or_default();
        let size = parse_hex(size.trim_ascii_end()).map_err(malformed)?;
        self.excess = (self.excess - 16 - size.saturating_mul(2).min(1 << 40) as i64).max(0);
        if self.excess > 16 * 1024 {
            return Err(malformed("chunked encoding contains too much non-data"));
        }
        self.framing = Framing::ChunkData(size);
        if size == 0 {
            let mut budget = MAX_TRAILER;
            read_headers(reader, &mut budget).map_err(|e| match e {
                HeadError::Io(e) => e,
                HeadError::TooLarge => {
                    malformed("http: suspiciously long trailer after chunked body")
                }
                HeadError::Malformed(text) => malformed(text),
            })?;
            self.framing = Framing::Done;
        }
        Ok(())
    }
}

fn parse_hex(digits: &[u8]) -> Result<u64, &'static str> {
    if digits.is_empty() {
        return Err("empty hex number for chunk length");
    }
    let mut value = 0u64;
    for (i, &b) in digits.iter().enumerate() {
        let digit = (b as char).to_digit(16);
        let digit = digit.ok_or("invalid byte in chunk length")?;
        if i == 16 {
            return Err("http chunk length too large");
        }
        value = value << 4 | u64::from(digit);
    }
    Ok(value)
}

/// Appends `data` as one chunk. Empty data is skipped: an empty chunk would
/// end the body.
pub(crate) fn write_chunk(out: &mut Vec<u8>, data: &[u8]) {
    if !data.is_empty() {
        out.extend_from_slice(format!("{:x}\r\n", data.len()).as_bytes());
        out.extend_from_slice(data);
        out.extend_from_slice(b"\r\n");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufReader, Read};

    fn drain(mut framer: Framer, input: &[u8]) -> (io::Result<Vec<u8>>, Vec<u8>) {
        let mut reader = BufReader::with_capacity(5, input);
        let (mut out, mut buf) = (Vec::new(), [0; 3]);
        let result = loop {
            match framer.read(&mut reader, &mut buf) {
                Ok(0) => break Ok(out),
                Ok(n) => out.extend_from_slice(&buf[..n]),
                Err(e) => break Err(e),
            }
        };
        let mut rest = Vec::new();
        reader.read_to_end(&mut rest).unwrap();
        (result, rest)
    }

    #[test]
    fn chunked_bodies() {
        let (body, rest) = drain(
            Framer::chunked(),
            b"5;ext=1\r\nhello\r\n006 \r\n world\r\n0\r\nX-T: 1\r\n\r\nNEXT",
        );
        assert_eq!(body.unwrap(), b"hello world");
        assert_eq!(rest, b"NEXT");
        for (input, want) in [
            (&b"5\r\nhelloXX"[..], "malformed chunked encoding"),
            (b"zz\r\n", "invalid byte in chunk length"),
            (b"\r\n", "empty hex number for chunk length"),
            (b"11111111111111111\r\n", "http chunk length too large"),
            (b"5\r\nhel", "unexpected EOF"),
            (b"5\r\nhello\r\n", "unexpected EOF"),
            (b"0\r\n", "unexpected EOF"),
        ] {
            assert_eq!(
                drain(Framer::chunked(), input).0.unwrap_err().to_string(),
                want
            );
        }
        let tiny = b"1\r\na\r\n".repeat(10);
        let mut padded = Vec::new();
        for _ in 0..2000 {
            padded.extend_from_slice(b"1;padpadpadpadpadpadpadpad\r\na\r\n");
        }
        assert!(drain(Framer::chunked(), &tiny).0.is_err());
        assert_eq!(
            drain(Framer::chunked(), &padded).0.unwrap_err().to_string(),
            "chunked encoding contains too much non-data"
        );
    }

    #[test]
    fn length_and_close_delimited() {
        let (body, rest) = drain(Framer::length(5), b"helloNEXT");
        assert_eq!((body.unwrap(), rest), (b"hello".to_vec(), b"NEXT".to_vec()));
        let (body, _) = drain(Framer::length(9), b"hello");
        assert_eq!(body.unwrap_err().to_string(), "unexpected EOF");
        assert_eq!(drain(Framer::until_close(), b"all").0.unwrap(), b"all");
    }

    #[test]
    fn header_blocks() {
        let read = |input: &[u8]| read_headers(&mut &input[..], &mut 4096);
        let headers = read(b"a-b:  1 \r\nC: 2\n  more\r\nA-B: 3\r\n\r\n").unwrap();
        assert_eq!(headers.values("A-B"), ["1", "3"]);
        assert_eq!(headers.get("c"), Some("2 more"));
        for bad in [
            &b"no colon\r\n\r\n"[..],
            b"a b: 1\r\n\r\n",
            b" lead: 1\r\n\r\n",
            b"a : 1\r\n\r\n",
        ] {
            assert!(matches!(read(bad), Err(HeadError::Malformed(_))));
        }
        assert!(matches!(
            read_headers(&mut &b"a: 123456789\r\n\r\n"[..], &mut 8),
            Err(HeadError::TooLarge)
        ));
    }

    #[test]
    fn content_lengths() {
        let parse = |values: &[&str]| {
            content_length(&values.iter().map(|v| ("content-length", *v)).collect())
        };
        assert_eq!(parse(&[]), Ok(None));
        assert_eq!(parse(&["12", "12"]), Ok(Some(12)));
        for bad in [
            &["+1"][..],
            &["-1"],
            &[""],
            &["1", "2"],
            &["99999999999999999999"],
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
        // Go's messages, and textproto.TrimString (ASCII) rather than Unicode trimming.
        assert_eq!(
            parse(&["1", "2", "1"]),
            Err(
                "http: message cannot contain multiple Content-Length headers; got [\"1\" \"2\" \"1\"]"
                    .into()
            )
        );
        assert_eq!(
            parse(&[""]),
            Err("invalid empty Content-Length \"\"".into())
        );
        assert_eq!(
            parse(&["5\u{a0}"]),
            Err("bad Content-Length \"5\\u00a0\"".into())
        );
    }

    #[test]
    fn long_folded_header_preserves_values() {
        let input = format!("X: first  \r\n{}\r\n", "  next\t\r\n".repeat(8192));
        let mut budget = input.len();
        let headers = read_headers(&mut input.as_bytes(), &mut budget).unwrap();
        assert_eq!(
            headers.get_str("X"),
            format!("first{}", " next".repeat(8192))
        );
    }
}
