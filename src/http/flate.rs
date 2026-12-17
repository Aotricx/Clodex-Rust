//! Streaming DEFLATE decompression (RFC 1951) and gzip (RFC 1952).
//!
//! Both readers return decoded bytes as soon as they have any and block on
//! the underlying reader only when nothing is pending, so a compressed event
//! stream is delivered event by event.

use std::io::{self, Read};

const WINDOW: usize = 32 * 1024;
const INPUT_BUFFER: usize = 8 * 1024;
const MAX_CODE_BITS: usize = 15;
const FAST_BITS: usize = 9;
/// Longest length/distance pair: 15 + 5 extra + 15 + 13 extra bits.
const MAX_SYMBOL_BITS: usize = 48;

const LENGTH_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LENGTH_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];
const CODE_LENGTH_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

const CRC_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
};

/// Continues an IEEE CRC-32 (start from 0), like Go `crc32.Update`.
pub fn crc32(crc: u32, data: &[u8]) -> u32 {
    !data.iter().fold(!crc, |c, &b| {
        CRC_TABLE[usize::from((c as u8) ^ b)] ^ (c >> 8)
    })
}

fn unexpected_eof() -> io::Error {
    io::Error::new(io::ErrorKind::UnexpectedEof, "unexpected EOF")
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// Canonical Huffman decoding table: a fast lookup for short codes and the
/// per-length counts for the rest.
struct Huffman {
    fast: [u16; 1 << FAST_BITS],
    counts: [u16; MAX_CODE_BITS + 1],
    symbols: Vec<u16>,
}

impl Huffman {
    /// `None` if the lengths do not form a complete prefix code. As in Go and
    /// zlib, an empty code and a single one-bit code are accepted.
    fn new(lengths: &[u8]) -> Option<Huffman> {
        let mut counts = [0u16; MAX_CODE_BITS + 1];
        for &len in lengths {
            counts[usize::from(len)] += 1;
        }
        counts[0] = 0;
        let used: u16 = counts.iter().sum();
        let mut left = 1i32;
        let mut offsets = [0u16; MAX_CODE_BITS + 2];
        let mut next_code = [0u16; MAX_CODE_BITS + 2];
        for len in 1..=MAX_CODE_BITS {
            left = (left << 1) - i32::from(counts[len]);
            if left < 0 {
                return None;
            }
            offsets[len + 1] = offsets[len] + counts[len];
            next_code[len + 1] = (next_code[len] + counts[len]) << 1;
        }
        if left != 0 && used != 0 && !(used == 1 && counts[1] == 1) {
            return None;
        }
        let mut symbols = vec![0u16; usize::from(used)];
        let mut fast = [0u16; 1 << FAST_BITS];
        for (symbol, &len) in lengths.iter().enumerate() {
            let len = usize::from(len);
            if len == 0 {
                continue;
            }
            symbols[usize::from(offsets[len])] = symbol as u16;
            offsets[len] += 1;
            let code = next_code[len];
            next_code[len] += 1;
            if len <= FAST_BITS {
                let mut index = usize::from(code.reverse_bits() >> (16 - len));
                while index < fast.len() {
                    fast[index] = (symbol as u16) << 4 | len as u16;
                    index += 1 << len;
                }
            }
        }
        Some(Huffman {
            fast,
            counts,
            symbols,
        })
    }

    /// Looks up the code at the bottom of `bits`, of which `available` are
    /// valid. `Ok(None)` means more bits are needed, `Err` an unused code.
    fn lookup(&self, bits: u64, available: usize) -> Result<Option<(u16, usize)>, ()> {
        let entry = self.fast[bits as usize & ((1 << FAST_BITS) - 1)];
        if entry != 0 {
            let len = usize::from(entry & 15);
            return Ok((len <= available).then_some((entry >> 4, len)));
        }
        let (mut code, mut first, mut index) = (0i32, 0i32, 0i32);
        for len in 1..=MAX_CODE_BITS {
            if len > available {
                return Ok(None);
            }
            code |= (bits >> (len - 1) & 1) as i32;
            let count = i32::from(self.counts[len]);
            if code - count < first {
                return Ok(Some((self.symbols[(index + code - first) as usize], len)));
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err(())
    }
}

/// Buffered little-endian bit reader.
struct BitReader<R> {
    inner: R,
    buffer: Box<[u8]>,
    pos: usize,
    end: usize,
    eof: bool,
    bits: u64,
    count: usize,
    /// Bytes moved from the buffer into `bits`, for error offsets.
    consumed: u64,
}

impl<R: Read> BitReader<R> {
    fn new(inner: R) -> Self {
        BitReader {
            inner,
            buffer: vec![0; INPUT_BUFFER].into_boxed_slice(),
            pos: 0,
            end: 0,
            eof: false,
            bits: 0,
            count: 0,
            consumed: 0,
        }
    }

    fn corrupt(&self) -> io::Error {
        let offset = self.consumed - (self.count / 8) as u64;
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("flate: corrupt input before offset {offset}"),
        )
    }

    /// Bits obtainable without touching the underlying reader.
    fn available(&self) -> usize {
        self.count + (self.end - self.pos) * 8
    }

    /// Moves buffered bytes into the bit accumulator.
    fn top_up(&mut self) {
        while self.count <= 56 && self.pos < self.end {
            self.bits |= u64::from(self.buffer[self.pos]) << self.count;
            self.pos += 1;
            self.count += 8;
            self.consumed += 1;
        }
    }

    /// Reads more input (blocking); `false` at end of input.
    fn fill(&mut self) -> io::Result<bool> {
        if self.pos < self.end {
            return Ok(true);
        }
        while !self.eof {
            match self.inner.read(&mut self.buffer) {
                Ok(0) => self.eof = true,
                Ok(n) => {
                    (self.pos, self.end) = (0, n);
                    return Ok(true);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(false)
    }

    fn take(&mut self, n: usize) -> io::Result<u32> {
        while self.count < n {
            if !self.fill()? {
                return Err(unexpected_eof());
            }
            self.top_up();
        }
        let value = self.bits & ((1 << n) - 1);
        self.drop_bits(n);
        Ok(value as u32)
    }

    fn drop_bits(&mut self, n: usize) {
        self.bits >>= n;
        self.count -= n;
    }

    fn align(&mut self) {
        self.drop_bits(self.count % 8);
    }

    fn symbol(&mut self, table: &Huffman) -> io::Result<u16> {
        loop {
            self.top_up();
            match table.lookup(self.bits, self.count) {
                Ok(Some((symbol, len))) => {
                    self.drop_bits(len);
                    return Ok(symbol);
                }
                Ok(None) if self.fill()? => {}
                Ok(None) => return Err(unexpected_eof()),
                Err(()) => return Err(self.corrupt()),
            }
        }
    }

    /// A byte-aligned byte, or `None` at end of input.
    fn byte(&mut self) -> io::Result<Option<u8>> {
        if self.count == 0 && !self.fill()? {
            return Ok(None);
        }
        self.take(8).map(|b| Some(b as u8))
    }
}

enum State {
    Header,
    Stored(usize),
    Codes(Box<(Huffman, Huffman)>),
    /// A back-reference with `len` bytes still to copy.
    Copy {
        tables: Box<(Huffman, Huffman)>,
        len: usize,
        dist: usize,
    },
    Done,
}

/// Resumable DEFLATE decoder over a [`BitReader`].
struct Decoder {
    state: State,
    last_block: bool,
    window: Box<[u8]>,
    window_pos: usize,
    window_len: usize,
}

impl Decoder {
    fn new() -> Self {
        Decoder {
            state: State::Header,
            last_block: false,
            window: vec![0; WINDOW].into_boxed_slice(),
            window_pos: 0,
            window_len: 0,
        }
    }

    fn reset(&mut self) {
        self.state = State::Header;
        self.last_block = false;
        self.window_pos = 0;
        self.window_len = 0;
    }

    fn emit(&mut self, byte: u8) {
        self.window[self.window_pos] = byte;
        self.window_pos = (self.window_pos + 1) % WINDOW;
        self.window_len = (self.window_len + 1).min(WINDOW);
    }

    fn end_block(&self) -> State {
        if self.last_block {
            State::Done
        } else {
            State::Header
        }
    }

    /// Decodes into `out`; `Ok(0)` (for a non-empty `out`) means the stream
    /// ended.
    fn read<R: Read>(&mut self, input: &mut BitReader<R>, out: &mut [u8]) -> io::Result<usize> {
        let mut n = 0;
        while n < out.len() {
            match std::mem::replace(&mut self.state, State::Done) {
                State::Done => break,
                State::Header => {
                    if n > 0 {
                        self.state = State::Header;
                        break;
                    }
                    self.state = self.block_header(input)?;
                }
                State::Stored(0) => self.state = self.end_block(),
                State::Stored(left) => {
                    if n > 0 && input.available() == 0 {
                        self.state = State::Stored(left);
                        break;
                    }
                    let byte = input.byte()?.ok_or_else(unexpected_eof)?;
                    self.emit(byte);
                    out[n] = byte;
                    n += 1;
                    self.state = State::Stored(left - 1);
                }
                State::Copy { tables, len, dist } => {
                    let count = len.min(out.len() - n);
                    for slot in &mut out[n..n + count] {
                        let byte = self.window[(self.window_pos + WINDOW - dist) % WINDOW];
                        self.emit(byte);
                        *slot = byte;
                    }
                    n += count;
                    self.state = match len - count {
                        0 => State::Codes(tables),
                        len => State::Copy { tables, len, dist },
                    };
                }
                State::Codes(tables) => {
                    if n > 0 && input.available() < MAX_SYMBOL_BITS && !input.eof {
                        self.state = State::Codes(tables);
                        break;
                    }
                    let symbol = input.symbol(&tables.0)?;
                    if symbol < 256 {
                        self.emit(symbol as u8);
                        out[n] = symbol as u8;
                        n += 1;
                        self.state = State::Codes(tables);
                    } else if symbol == 256 {
                        self.state = self.end_block();
                    } else {
                        let (len, dist) = self.back_reference(input, symbol, &tables.1)?;
                        self.state = State::Copy { tables, len, dist };
                    }
                }
            }
        }
        Ok(n)
    }

    fn back_reference<R: Read>(
        &self,
        input: &mut BitReader<R>,
        symbol: u16,
        distances: &Huffman,
    ) -> io::Result<(usize, usize)> {
        let index = usize::from(symbol - 257);
        let (Some(base), Some(extra)) = (LENGTH_BASE.get(index), LENGTH_EXTRA.get(index)) else {
            return Err(input.corrupt());
        };
        let len = usize::from(*base) + input.take(usize::from(*extra))? as usize;
        let index = usize::from(input.symbol(distances)?);
        let (Some(base), Some(extra)) = (DIST_BASE.get(index), DIST_EXTRA.get(index)) else {
            return Err(input.corrupt());
        };
        let dist = usize::from(*base) + input.take(usize::from(*extra))? as usize;
        if dist > self.window_len {
            return Err(input.corrupt());
        }
        Ok((len, dist))
    }

    fn block_header<R: Read>(&mut self, input: &mut BitReader<R>) -> io::Result<State> {
        self.last_block = input.take(1)? == 1;
        match input.take(2)? {
            0 => {
                input.align();
                let len = input.take(16)?;
                if len ^ input.take(16)? != 0xffff {
                    return Err(input.corrupt());
                }
                Ok(State::Stored(len as usize))
            }
            1 => {
                let mut lengths = [8u8; 288];
                lengths[144..256].fill(9);
                lengths[256..280].fill(7);
                let tables = Huffman::new(&lengths).zip(Huffman::new(&[5; 32]));
                Ok(State::Codes(Box::new(
                    tables.ok_or_else(|| input.corrupt())?,
                )))
            }
            2 => {
                let tables = dynamic_tables(input)?;
                Ok(State::Codes(Box::new(tables)))
            }
            _ => Err(input.corrupt()),
        }
    }
}

fn dynamic_tables<R: Read>(input: &mut BitReader<R>) -> io::Result<(Huffman, Huffman)> {
    let literals = input.take(5)? as usize + 257;
    let distances = input.take(5)? as usize + 1;
    let code_lengths = input.take(4)? as usize + 4;
    if literals > 286 || distances > 30 {
        return Err(input.corrupt());
    }
    let mut lengths = [0u8; 19];
    for &index in &CODE_LENGTH_ORDER[..code_lengths] {
        lengths[index] = input.take(3)? as u8;
    }
    let table = Huffman::new(&lengths).ok_or_else(|| input.corrupt())?;
    let mut lengths = [0u8; 286 + 30];
    let total = literals + distances;
    let mut i = 0;
    while i < total {
        let symbol = input.symbol(&table)?;
        let (value, repeat) = match symbol {
            0..=15 => (symbol as u8, 1),
            16 if i == 0 => return Err(input.corrupt()),
            16 => (lengths[i - 1], 3 + input.take(2)? as usize),
            17 => (0, 3 + input.take(3)? as usize),
            _ => (0, 11 + input.take(7)? as usize),
        };
        if i + repeat > total {
            return Err(input.corrupt());
        }
        lengths[i..i + repeat].fill(value);
        i += repeat;
    }
    Huffman::new(&lengths[..literals])
        .zip(Huffman::new(&lengths[literals..total]))
        .ok_or_else(|| input.corrupt())
}

/// Remembers a read error so that later reads repeat it.
#[derive(Default)]
struct Sticky(Option<(io::ErrorKind, String)>);

impl Sticky {
    fn check(&self) -> io::Result<()> {
        match &self.0 {
            Some((kind, message)) => Err(io::Error::new(*kind, message.clone())),
            None => Ok(()),
        }
    }

    fn record<T>(&mut self, result: io::Result<T>) -> io::Result<T> {
        if let Err(e) = &result {
            self.0 = Some((e.kind(), e.to_string()));
        }
        result
    }
}

/// Reads the decompressed form of a raw DEFLATE stream (Go `flate.NewReader`).
pub struct InflateReader<R> {
    input: BitReader<R>,
    decoder: Decoder,
    error: Sticky,
}

impl<R: Read> InflateReader<R> {
    pub fn new(inner: R) -> Self {
        InflateReader {
            input: BitReader::new(inner),
            decoder: Decoder::new(),
            error: Sticky::default(),
        }
    }
}

impl<R: Read> Read for InflateReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        self.error.check()?;
        let result = self.decoder.read(&mut self.input, out);
        self.error.record(result)
    }
}

/// Reads the decompressed form of a gzip stream, concatenating members and
/// verifying each CRC-32 and length (Go `gzip.Reader`). The header is read on
/// the first `read`; a completely empty input is an empty stream.
pub struct GzipReader<R> {
    input: BitReader<R>,
    decoder: Decoder,
    in_member: bool,
    finished: bool,
    crc: u32,
    size: u32,
    error: Sticky,
}

impl<R: Read> GzipReader<R> {
    pub fn new(inner: R) -> Self {
        GzipReader {
            input: BitReader::new(inner),
            decoder: Decoder::new(),
            in_member: false,
            finished: false,
            crc: 0,
            size: 0,
            error: Sticky::default(),
        }
    }

    /// Reads a member header; `false` if the input ended cleanly before it.
    fn header(&mut self) -> io::Result<bool> {
        let mut crc = 0;
        let mut next = |input: &mut BitReader<R>| -> io::Result<u8> {
            let byte = input.byte()?.ok_or_else(unexpected_eof)?;
            crc = crc32(crc, &[byte]);
            Ok(byte)
        };
        if self.input.count == 0 && !self.input.fill()? {
            return Ok(false);
        }
        let mut fixed = [0u8; 10];
        for slot in &mut fixed {
            *slot = next(&mut self.input)?;
        }
        if fixed[..3] != [0x1f, 0x8b, 8] {
            return Err(invalid("gzip: invalid header"));
        }
        let flags = fixed[3];
        if flags & 4 != 0 {
            let low = next(&mut self.input)?;
            let len = u16::from_le_bytes([low, next(&mut self.input)?]);
            for _ in 0..len {
                next(&mut self.input)?;
            }
        }
        // FNAME and FCOMMENT: NUL-terminated strings, at most 512 bytes.
        for flag in [8, 16] {
            let mut len = 0;
            while flags & flag != 0 && next(&mut self.input)? != 0 {
                len += 1;
                if len >= 512 {
                    return Err(invalid("gzip: invalid header"));
                }
            }
        }
        if flags & 2 != 0 {
            let low = self.input.byte()?.ok_or_else(unexpected_eof)?;
            let high = self.input.byte()?.ok_or_else(unexpected_eof)?;
            if u16::from_le_bytes([low, high]) != crc as u16 {
                return Err(invalid("gzip: invalid header"));
            }
        }
        Ok(true)
    }

    fn read_member(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while !self.finished {
            if !self.in_member {
                if !self.header()? {
                    self.finished = true;
                    break;
                }
                self.decoder.reset();
                (self.in_member, self.crc, self.size) = (true, 0, 0);
            }
            let n = self.decoder.read(&mut self.input, out)?;
            if n > 0 {
                self.crc = crc32(self.crc, &out[..n]);
                self.size = self.size.wrapping_add(n as u32);
                return Ok(n);
            }
            self.input.align();
            let crc = self.input.take(32)?;
            let size = self.input.take(32)?;
            if crc != self.crc || size != self.size {
                return Err(invalid("gzip: invalid checksum"));
            }
            self.in_member = false;
        }
        Ok(0)
    }
}

impl<R: Read> Read for GzipReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        self.error.check()?;
        let result = self.read_member(out);
        self.error.record(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::sha256;
    use crate::encoding::{hex_decode, hex_encode};

    // Produced by Python's zlib/gzip.
    const DYNAMIC: &str = "7d555b6e03210cfcf729384195b67fb94a15555441e9471eab865495aadebd966df0c0b22811ecc230b6c7369bbed335efc3295e2e311c638efb40219e97cf183e528ee1eda07352dceef9e5d5b679e798cebc056825d051170451987443f1c20418e21fb0cba30c78080d329f7afd95eecbed7a4f4fb7475e1ef93da79f6ca714506210ba219a11646047ca4066d3e26f34e9dd55e4ef1f1faac1da395e1408cfb632f65a182c192eddd471a7e4a721c8a56e13a17612560053a0de544f088741dba9c4556637347446e4916d35310451117f2ba452a9e68352b9121a8cc7cd3b5840434a541debb884d409c49acc68a698a634a85883dc8341748b9a06289a4fba60b8a8a73b3f319998ebda41961072e350e5ebb1c84e83fe85ae670444bcbe64a05020d6ed4b09a8e1f2d05334960349bc91bc8af9a5fe8704902cf46aabfa6b08288967a0dbde2a219ab4584f662fd592febdfc402ead7eec0158692e1b756fd2c39badebe65ceef64ae93f1db5569abbb8ae7ad1426dd6f084819aef535b7add5d02c0daecab7ed4113ba95c7f84efbed867b77ebd5047bf6ed1334cc1446f05fc03";
    const MULTI: &str = "1f8b08000000000002ff4bcb2c2a2e510000fc7af11c060000001f8b08000000000002ff030000000000000000001f8b08000000000002ff2b4e4dcecf4b010069111fb606000000";
    const FLAGS: &str = "1f8b081e00000000000003006162636e616d6500636f6d6d656e7400d0f74bccc95148cb494c2f0600bda1c8ac09000000";
    const SYNC_ONE: &str = "1f8b08000000000002134a492c49b452c8cf4be5e202000000ffff";
    const SYNC_TWO: &str = "4b01334bcaf3b9b800a20d4a3f16000000";
    const MIXED: &[u8] = include_bytes!("testdata/mixed.gz");

    /// Yields at most `step` bytes per read.
    struct Trickle<'a>(&'a [u8], usize);
    impl Read for Trickle<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = self.1.min(buf.len()).min(self.0.len());
            buf[..n].copy_from_slice(&self.0[..n]);
            self.0 = &self.0[n..];
            Ok(n)
        }
    }

    fn inflate(hex: &str) -> io::Result<Vec<u8>> {
        let data = hex_decode(hex).unwrap();
        let mut out = Vec::new();
        InflateReader::new(&data[..]).read_to_end(&mut out)?;
        Ok(out)
    }

    fn gunzip(data: &[u8]) -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        GzipReader::new(data).read_to_end(&mut out)?;
        Ok(out)
    }

    #[test]
    fn crc_check_value() {
        assert_eq!(crc32(0, b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(crc32(0, b"1234"), b"56789"), 0xCBF4_3926);
    }

    #[test]
    fn block_types() {
        let stored = "010c00f3ff73746f72656420626c6f636b";
        assert_eq!(inflate(stored).unwrap(), b"stored block");
        let fixed = "cb48cdc9c957c8402701";
        assert_eq!(inflate(fixed).unwrap(), b"hello hello hello hello");
        assert_eq!(inflate("0300").unwrap(), b"");
        let dynamic = inflate(DYNAMIC).unwrap();
        assert_eq!(dynamic.len(), 2000);
        assert_eq!(
            hex_encode(sha256(&dynamic)),
            "79fe772b6f83fe6acb345719f95d31105857c2966a66c2dd2d69c504bea7956e"
        );
    }

    #[test]
    fn mixed_blocks_at_every_granularity() {
        for (input, output) in [(1, 8192), (7, 1), (8192, 3), (100_000, 100_000)] {
            let mut reader = GzipReader::new(Trickle(MIXED, input));
            let (mut out, mut buf) = (Vec::new(), vec![0; output]);
            loop {
                match reader.read(&mut buf).unwrap() {
                    0 => break,
                    n => out.extend_from_slice(&buf[..n]),
                }
            }
            assert_eq!(out.len(), 246_344);
            assert_eq!(
                hex_encode(sha256(&out)),
                "9eb9c35f1b0476faa0fe1cb2975094df254c96182bde1954ca681a3c270dd0ff"
            );
        }
    }

    #[test]
    fn gzip_members_and_flags() {
        assert_eq!(
            gunzip(&hex_decode(MULTI).unwrap()).unwrap(),
            b"first second"
        );
        assert_eq!(gunzip(&hex_decode(FLAGS).unwrap()).unwrap(), b"all flags");
        assert_eq!(gunzip(b"").unwrap(), b"");
    }

    #[test]
    fn gzip_errors_match_go() {
        let good = hex_decode(FLAGS).unwrap();
        let error = |data: &[u8]| gunzip(data).unwrap_err().to_string();
        assert_eq!(error(b"not a gzip stream"), "gzip: invalid header");
        let mut garbage = good.clone();
        garbage.extend_from_slice(b"trailing garbage");
        assert_eq!(error(&garbage), "gzip: invalid header");
        for index in [good.len() - 1, good.len() - 8] {
            let mut bad = good.clone();
            bad[index] ^= 1;
            assert_eq!(error(&bad), "gzip: invalid checksum");
        }
        let mut bad_header_crc = good.clone();
        bad_header_crc[4] ^= 1;
        assert_eq!(error(&bad_header_crc), "gzip: invalid header");
        // Every truncation is an unexpected EOF, never a clean end.
        for end in 1..good.len() {
            assert_eq!(error(&good[..end]), "unexpected EOF", "{end}");
        }
    }

    #[test]
    fn corrupt_deflate() {
        for bad in [
            "07",                           // Reserved block type.
            "010c00f2ff",                   // Stored length mismatch.
            "030200",                       // Distance before the start of output.
            "05e0932449922449920000000000", // Over-subscribed code lengths.
        ] {
            let error = inflate(bad).unwrap_err().to_string();
            assert!(
                error.starts_with("flate: corrupt input before offset"),
                "{bad}: {error}"
            );
        }
        // Single-byte damage must never panic or loop.
        let data = hex_decode(DYNAMIC).unwrap();
        for i in 0..data.len() {
            for flip in [1u8, 0x80, 0xff] {
                let mut bad = data.clone();
                bad[i] ^= flip;
                let mut out = Vec::new();
                let _ = InflateReader::new(&bad[..])
                    .take(1 << 20)
                    .read_to_end(&mut out);
            }
        }
    }

    #[test]
    fn errors_are_sticky() {
        let mut reader = GzipReader::new(&b"nope, not gzip"[..]);
        for _ in 0..2 {
            let error = reader.read(&mut [0; 8]).unwrap_err();
            assert_eq!(error.to_string(), "gzip: invalid header");
        }
    }

    /// A sync-flushed event must be delivered without reading further input.
    #[test]
    fn flushed_data_is_delivered_before_blocking() {
        struct Parts(Vec<Vec<u8>>, usize);
        impl Read for Parts {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                self.1 += 1;
                if self.0.is_empty() {
                    return Ok(0);
                }
                let part = self.0.remove(0);
                buf[..part.len()].copy_from_slice(&part);
                Ok(part.len())
            }
        }
        let parts = [SYNC_ONE, SYNC_TWO]
            .map(|p| hex_decode(p).unwrap())
            .to_vec();
        let mut reader = GzipReader::new(Parts(parts, 0));
        let mut first = [0; 11];
        reader.read_exact(&mut first).unwrap();
        assert_eq!(&first, b"data: one\n\n");
        assert_eq!(reader.input.inner.1, 1);
        let mut rest = Vec::new();
        reader.read_to_end(&mut rest).unwrap();
        assert_eq!(rest, b"data: two\n\n");
    }

    /// Reads at most 1 MiB of output, then checks that an error stays sticky.
    fn drain(reader: &mut dyn Read) {
        let (mut buf, mut total) = ([0; 4096], 0);
        loop {
            match reader.read(&mut buf) {
                Ok(0) => return,
                Ok(n) if total + n < 1 << 20 => total += n,
                Ok(_) => return,
                Err(_) => {
                    assert!(reader.read(&mut buf).is_err());
                    return;
                }
            }
        }
    }

    #[test]
    fn fuzz_inflate_and_gzip() {
        let raw = [
            hex_decode(DYNAMIC).unwrap(),
            hex_decode("cb48cdc9c957c8402701").unwrap(),
        ];
        for seed in &raw {
            crate::tls::exercise_decoder(seed, 1024, |input| {
                drain(&mut InflateReader::new(input));
                drain(&mut InflateReader::new(Trickle(input, 1)));
            });
        }
        for seed in [MULTI, FLAGS, SYNC_ONE].map(|h| hex_decode(h).unwrap()) {
            crate::tls::exercise_decoder(&seed, 1024, |input| {
                drain(&mut GzipReader::new(input));
                drain(&mut GzipReader::new(Trickle(input, 3)));
            });
        }
        crate::tls::exercise_decoder(MIXED, 16, |input| drain(&mut GzipReader::new(input)));
    }
}
