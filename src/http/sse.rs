//! Server-sent event framing.

use std::io::{self, BufRead, Write};

/// Writes one `event:`/`data:` block. An empty `event` omits the event line;
/// each line of `data` gets its own `data:` field. Does not flush.
pub fn write_event(writer: &mut impl Write, event: &str, data: &str) -> io::Result<()> {
    let mut out = String::with_capacity(event.len() + data.len() + 18);
    if !event.is_empty() {
        out.push_str("event: ");
        out.push_str(event);
        out.push('\n');
    }
    for line in data.split('\n') {
        out.push_str("data: ");
        out.push_str(line.strip_suffix('\r').unwrap_or(line));
        out.push('\n');
    }
    out.push('\n');
    writer.write_all(out.as_bytes())
}

/// Writes a comment line, which clients ignore (a keep-alive). Does not flush.
pub fn write_comment(writer: &mut impl Write, comment: &str) -> io::Result<()> {
    writer.write_all(format!(": {comment}\n\n").as_bytes())
}

/// Reads one line into `line` (cleared first) without its LF or CRLF.
/// Returns `false` at the end of the stream; a final unterminated line is
/// returned first. A line longer than `max` bytes is an `InvalidData` error.
pub fn read_line(reader: &mut impl BufRead, line: &mut Vec<u8>, max: usize) -> io::Result<bool> {
    line.clear();
    loop {
        let available = match reader.fill_buf() {
            Ok(available) => available,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if available.is_empty() {
            return Ok(!line.is_empty());
        }
        let newline = available.iter().position(|b| *b == b'\n');
        let text = &available[..newline.unwrap_or(available.len())];
        if line.len() + text.len() > max {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "event stream line too long",
            ));
        }
        line.extend_from_slice(text);
        let used = text.len() + usize::from(newline.is_some());
        reader.consume(used);
        if newline.is_some() {
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            return Ok(true);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::BufReader;

    #[test]
    fn events() {
        let mut out = Vec::new();
        write_event(&mut out, "ping", "{\"type\":\"ping\"}").unwrap();
        write_event(&mut out, "", "a\r\nb").unwrap();
        write_comment(&mut out, "hi").unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "event: ping\ndata: {\"type\":\"ping\"}\n\ndata: a\ndata: b\n\n: hi\n\n"
        );
    }

    #[test]
    fn lines() {
        let mut reader = BufReader::with_capacity(3, &b"data: one\r\n\ntail"[..]);
        let (mut line, mut lines) = (Vec::new(), Vec::new());
        while read_line(&mut reader, &mut line, 100).unwrap() {
            lines.push(String::from_utf8(line.clone()).unwrap());
        }
        assert_eq!(lines, ["data: one", "", "tail"]);
        assert!(read_line(&mut &b"too long\n"[..], &mut line, 4).is_err());
    }

    #[test]
    fn fuzz_line_reader() {
        let seed = b"event: a\r\ndata: b\n\r\n: c\rdata: d";
        crate::tls::exercise_decoder(seed, 2048, |input| {
            let mut reader = BufReader::with_capacity(5, input);
            let mut line = Vec::new();
            while let Ok(true) = read_line(&mut reader, &mut line, 16) {
                assert!(line.len() <= 16);
            }
        });
    }
}
