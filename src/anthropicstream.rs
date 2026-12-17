//! Buffered Messages JSON and synchronous Anthropic SSE encoding.
#[cfg(test)]
mod parity;
#[cfg(test)]
mod tests;

use crate::{
    json::{self, Raw, Value, obj},
    reducer::{BlockType, ContentBlock, DeltaType, Event, Message, StopReason, Terminal, Usage},
    stopscan::{Scanner, StopScanError},
};
use std::{
    collections::HashMap,
    fmt,
    io::{self, Write},
};

#[derive(Debug)]
pub enum Error {
    StreamFinished,
    InvalidEvent(String),
    Create(String),
    Marshal(String),
    Io {
        operation: &'static str,
        event: &'static str,
        source: io::Error,
    },
}
impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StreamFinished => f.write_str("Anthropic stream is finished"),
            Self::InvalidEvent(s) => write!(f, "invalid Anthropic semantic event: {s}"),
            Self::Create(s) => write!(f, "create Anthropic stream: {s}"),
            Self::Marshal(s) => write!(f, "marshal Anthropic {s}"),
            Self::Io {
                operation,
                event,
                source,
            } => write!(f, "{operation} Anthropic {event}: {source}"),
        }
    }
}
#[derive(Default, Clone, Debug)]
pub struct Options {
    pub message_id: String,
    pub model: String,
    pub stop_sequences: Vec<String>,
    /// Invoke the writer's flush after each complete SSE frame.
    pub flush: bool,
}

pub struct Encoder<W> {
    writer: W,
    options: Options,
    frame: String,
    started: bool,
    finished: bool,
    matched: String,
    // Only text blocks have a scanner. Other blocks still require a matching stop.
    open: HashMap<usize, Option<Scanner>>,
    next: usize,
    deferred: HashMap<usize, Vec<Event>>,
}
const REQUIRED: &str = "message ID and model are required";
impl<W: Write> Encoder<W> {
    pub fn new(writer: W, options: Options) -> Result<Self, Error> {
        if options.message_id.is_empty() || options.model.is_empty() {
            return Err(Error::Create(REQUIRED.into()));
        }
        Scanner::new(&options.stop_sequences).map_err(|e| Error::Create(e.to_string()))?;
        Ok(Self {
            writer,
            options,
            frame: String::new(),
            started: false,
            finished: false,
            matched: String::new(),
            open: HashMap::new(),
            next: 0,
            deferred: HashMap::new(),
        })
    }
    pub fn matched_stop(&self) -> &str {
        &self.matched
    }
    pub fn writer_mut(&mut self) -> &mut W {
        &mut self.writer
    }
    pub fn into_inner(self) -> W {
        self.writer
    }
    pub fn ping(&mut self) -> Result<(), Error> {
        if self.finished {
            return Err(Error::StreamFinished);
        }
        self.start(Usage::default())?;
        self.emit("ping", obj([("type", "ping".into())]))
    }
    pub fn encode(&mut self, event: &Event) -> Result<(), Error> {
        if self.finished {
            return Err(Error::StreamFinished);
        }
        if !self.options.stop_sequences.is_empty() {
            match event {
                Event::ContentStart(i, _) | Event::ContentDelta(i, ..) | Event::ContentStop(i) => {
                    return self.ordered(*i, event);
                }
                Event::Terminal(_) if !self.deferred.is_empty() => {
                    return Err(Error::InvalidEvent(
                        "terminal with deferred content blocks".into(),
                    ));
                }
                _ => {}
            }
        }
        self.render(event)
    }
    // Later parallel blocks must remain invisible until earlier blocks can no longer match.
    fn ordered(&mut self, i: usize, event: &Event) -> Result<(), Error> {
        if i > self.next {
            if self.matched.is_empty() {
                self.deferred.entry(i).or_default().push(event.clone())
            }
            return Ok(());
        }
        let close = matches!(event, Event::ContentStop(_));
        if !self.matched.is_empty() && !close {
            return Ok(());
        }
        self.render(event)?;
        if !close {
            return Ok(());
        }
        while self.matched.is_empty() {
            self.next += 1;
            let Some(pending) = self.deferred.remove(&self.next) else {
                return Ok(());
            };
            for event in &pending {
                if self.matched.is_empty() || matches!(event, Event::ContentStop(_)) {
                    self.render(event)?
                }
            }
            if !matches!(pending.last(), Some(Event::ContentStop(_))) {
                break;
            }
        }
        if !self.matched.is_empty() {
            self.deferred.clear()
        }
        Ok(())
    }
    fn start(&mut self, usage: Usage) -> Result<(), Error> {
        if self.started {
            return Ok(());
        }
        self.started = true;
        let msg = message(
            &self.options.message_id,
            &self.options.model,
            vec![],
            None,
            "",
            usage,
        );
        self.emit(
            "message_start",
            obj([("type", "message_start".into()), ("message", msg)]),
        )
    }
    fn render(&mut self, event: &Event) -> Result<(), Error> {
        match event {
            Event::Warning(_) | Event::RateLimits(_) => Ok(()),
            Event::ContentStart(i, b) => {
                if self.open.contains_key(i) {
                    return Err(Error::InvalidEvent(format!(
                        "content index {i} opened twice"
                    )));
                }
                self.start(Usage::default())?;
                let scanner = if b.r#type == BlockType::Text {
                    Some(
                        Scanner::new(&self.options.stop_sequences)
                            .map_err(|e| Error::Create(e.to_string()))?,
                    )
                } else {
                    None
                };
                self.open.insert(*i, scanner);
                self.emit(
                    "content_block_start",
                    obj([
                        ("type", "content_block_start".into()),
                        ("index", (*i).into()),
                        ("content_block", block(b, true, *i)?),
                    ]),
                )
            }
            Event::ContentDelta(i, kind, s) => {
                let state = self
                    .open
                    .get_mut(i)
                    .ok_or_else(|| Error::InvalidEvent(format!("delta for unopened index {i}")))?;
                let result;
                let text = if *kind == DeltaType::Text {
                    let scanner = state.as_mut().ok_or_else(|| {
                        Error::InvalidEvent(format!("text delta for non-text index {i}"))
                    })?;
                    result = scanner.feed(s);
                    if !result.matched.is_empty() {
                        self.matched = result.matched
                    }
                    &result.text
                } else {
                    s
                };
                self.delta(*i, *kind, text)
            }
            Event::ContentStop(i) => {
                let state = self
                    .open
                    .get_mut(i)
                    .ok_or_else(|| Error::InvalidEvent(format!("stop for unopened index {i}")))?;
                if self.matched.is_empty()
                    && let Some(scanner) = state
                {
                    let result = scanner.finish();
                    self.matched = result.matched;
                    self.delta(*i, DeltaType::Text, &result.text)?
                }
                self.open.remove(i);
                self.emit(
                    "content_block_stop",
                    obj([
                        ("type", "content_block_stop".into()),
                        ("index", (*i).into()),
                    ]),
                )
            }
            Event::Terminal(t) => self.terminal(t),
        }
    }
    fn delta(&mut self, i: usize, kind: DeltaType, text: &str) -> Result<(), Error> {
        if text.is_empty() {
            return Ok(());
        }
        let key = match kind {
            DeltaType::Text => "text",
            DeltaType::Thinking => "thinking",
            DeltaType::Signature => "signature",
            DeltaType::InputJson => "partial_json",
        };
        self.emit(
            "content_block_delta",
            obj([
                ("type", "content_block_delta".into()),
                ("index", i.into()),
                (
                    "delta",
                    obj([("type", kind.as_str().into()), (key, text.into())]),
                ),
            ]),
        )
    }
    fn terminal(&mut self, t: &Terminal) -> Result<(), Error> {
        if !self.open.is_empty() {
            return Err(Error::InvalidEvent(format!(
                "terminal with {} open blocks",
                self.open.len()
            )));
        }
        self.start(t.usage)?;
        let (reason, sequence) = if self.matched.is_empty() {
            (t.stop_reason, &t.stop_sequence)
        } else {
            (StopReason::StopSequence, &self.matched)
        };
        let delta = obj([
            ("stop_reason", reason.as_str().into()),
            ("stop_sequence", optional(sequence)),
        ]);
        self.emit(
            "message_delta",
            obj([
                ("type", "message_delta".into()),
                ("delta", delta),
                ("usage", usage(t.usage)),
            ]),
        )?;
        self.emit("message_stop", obj([("type", "message_stop".into())]))?;
        self.finished = true;
        Ok(())
    }
    fn emit(&mut self, event: &'static str, payload: Value) -> Result<(), Error> {
        let frame = &mut self.frame;
        frame.clear();
        frame.push_str("event: ");
        frame.push_str(event);
        frame.push_str("\ndata: ");
        frame.push_str(&json::to_string(&payload));
        frame.push_str("\n\n");
        let mut bytes = frame.as_bytes();
        while !bytes.is_empty() {
            let n = self.writer.write(bytes).map_err(|source| Error::Io {
                operation: "write",
                event,
                source,
            })?;
            if n == 0 || n > bytes.len() {
                return Err(Error::Io {
                    operation: "write",
                    event,
                    source: io::Error::new(io::ErrorKind::WriteZero, "short write"),
                });
            }
            bytes = &bytes[n..];
        }
        if self.options.flush {
            self.writer.flush().map_err(|source| Error::Io {
                operation: "flush",
                event,
                source,
            })?
        }
        Ok(())
    }
}

fn optional(sequence: &str) -> Value {
    (!sequence.is_empty()).then_some(sequence).into()
}
fn usage(u: Usage) -> Value {
    obj([
        ("input_tokens", u.input_tokens.into()),
        ("output_tokens", u.output_tokens.into()),
        (
            "cache_creation_input_tokens",
            u.cache_creation_input_tokens.into(),
        ),
        ("cache_read_input_tokens", u.cache_read_input_tokens.into()),
    ])
}
fn message(
    id: &str,
    model: &str,
    content: Vec<Value>,
    reason: Option<StopReason>,
    sequence: &str,
    u: Usage,
) -> Value {
    obj([
        ("id", id.into()),
        ("type", "message".into()),
        ("role", "assistant".into()),
        ("model", model.into()),
        ("content", content.into()),
        ("stop_reason", reason.map(StopReason::as_str).into()),
        ("stop_sequence", optional(sequence)),
        ("usage", usage(u)),
    ])
}
fn block(b: &ContentBlock, start: bool, i: usize) -> Result<Value, Error> {
    let kind = b.r#type.as_str();
    let field = |s: &str| {
        if start {
            Value::from("")
        } else {
            Value::from(s)
        }
    };
    Ok(match b.r#type {
        BlockType::Thinking => obj([
            ("type", kind.into()),
            ("thinking", field(&b.thinking)),
            ("signature", field(&b.signature)),
        ]),
        BlockType::Text => obj([("type", kind.into()), ("text", field(&b.text))]),
        BlockType::ToolUse | BlockType::ServerToolUse => {
            let input = b.input.as_str().trim();
            let input = if start || input.is_empty() {
                "{}"
            } else {
                input
            };
            if !input.starts_with('{') || !json::is_valid(input) {
                return Err(Error::Marshal(format!(
                    "content block {i}: {kind} input is not a JSON object"
                )));
            }
            obj([
                ("type", kind.into()),
                ("id", (&b.id).into()),
                ("name", (&b.name).into()),
                ("input", Raw::new_unchecked(input).into()),
            ])
        }
    })
}
pub fn marshal_buffered(id: &str, model: &str, m: &Message) -> Result<String, Error> {
    if id.is_empty() || model.is_empty() {
        return Err(Error::Marshal(format!("response: {REQUIRED}")));
    }
    let content = m
        .content
        .iter()
        .enumerate()
        .map(|(i, b)| block(b, false, i))
        .collect::<Result<_, _>>()?;
    Ok(json::to_string(&message(
        id,
        model,
        content,
        Some(m.stop_reason),
        &m.stop_sequence,
        m.usage,
    )))
}
/// Stop matches are local to one text block and discard every later block.
pub fn apply_stops(source: &Message, stops: &[String]) -> Result<(Message, String), StopScanError> {
    let mut m = source.clone();
    if !stops.is_empty() {
        for (i, b) in m.content.iter_mut().enumerate() {
            if b.r#type != BlockType::Text {
                continue;
            }
            let mut scanner = Scanner::new(stops)?;
            b.text = scanner.feed(&b.text).text + &scanner.finish().text;
            if scanner.stopped() {
                m.content.truncate(i + 1);
                m.stop_reason = StopReason::StopSequence;
                m.stop_sequence = scanner.matched().into();
                return Ok((m, scanner.matched().into()));
            }
        }
    }
    Ok((m, String::new()))
}
