//! Port of Go package `internal/codexstream`: parses Codex Responses API server-sent events.
//!
//! [`Parser`] reads bounded SSE frames from any blocking [`Read`] and yields validated
//! [`Event`]s; typed `decode_*` helpers decode the pinned event families with Go
//! `json.Unmarshal` struct semantics (case-insensitive keys, `null` leaves zero values, raw
//! fields keep their exact JSON).

use crate::json::{self, Raw, Value};
use crate::util::{Cancel, go_quote};
use std::fmt;
use std::io::{self, BufRead, BufReader, Read};
use std::time::Duration;

pub const DEFAULT_MAX_EVENT_BYTES: usize = 16 << 20;

pub const TYPE_RESPONSE_CREATED: &str = "response.created";
pub const TYPE_OUTPUT_TEXT_DELTA: &str = "response.output_text.delta";
pub const TYPE_RESPONSE_COMPLETED: &str = "response.completed";

const READ_BUFFER_BYTES: usize = 32 << 10;

/// Parser and decode failures. `Display` matches the Go error text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// Go `ErrEventTooLarge`, wrapped with the configured maximum.
    EventTooLarge { max: usize },
    /// Go `ErrMalformedEvent`, wrapped with a detail.
    MalformedEvent(&'static str),
    /// Go `ErrTruncatedFrame`.
    TruncatedFrame,
    /// Go `ErrEOFWithoutTerminal`.
    EofWithoutTerminal,
    /// Go `io.EOF`: the stream ended cleanly after a terminal event.
    Eof,
    /// Go `context.Canceled`.
    Canceled,
    /// A read error from the underlying reader.
    Io {
        kind: io::ErrorKind,
        message: String,
    },
    /// Go `ErrUnexpectedEventType`, wrapped with the event type.
    UnexpectedEventType(String),
    /// Go `fmt.Errorf("decode %s: %w", type, err)`.
    Decode { event_type: String, message: String },
}

impl Error {
    /// Go `errors.Is(err, io.EOF)`.
    pub fn is_eof(&self) -> bool {
        matches!(self, Error::Eof)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::EventTooLarge { max } => {
                write!(f, "Codex SSE event exceeds size limit: maximum {max} bytes")
            }
            Error::MalformedEvent(detail) => write!(f, "malformed Codex SSE event: {detail}"),
            Error::TruncatedFrame => f.write_str("Codex SSE stream ended with a truncated frame"),
            Error::EofWithoutTerminal => {
                f.write_str("Codex SSE stream ended without a terminal event")
            }
            Error::Eof => f.write_str("EOF"),
            Error::Canceled => f.write_str("context canceled"),
            Error::Io { message, .. } => f.write_str(message),
            Error::UnexpectedEventType(event_type) => {
                write!(f, "unexpected Codex event type: {}", go_quote(event_type))
            }
            Error::Decode {
                event_type,
                message,
            } => write!(f, "decode {event_type}: {message}"),
        }
    }
}

impl std::error::Error for Error {}

/// Parser resource limits.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Options {
    /// Maximum bytes per SSE frame; zero uses [`DEFAULT_MAX_EVENT_BYTES`].
    pub max_event_bytes: usize,
}

/// One validated Codex SSE event. `raw` is the owned JSON payload.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Event {
    pub r#type: String,
    /// The SSE `event:` field ("" when absent).
    pub event: String,
    pub raw: Raw,
    pub id: String,
    pub retry: Duration,
}

const TERMINAL_TYPES: &[&str] = &[
    "response.completed",
    "response.done",
    "response.incomplete",
    "response.failed",
    "error",
];

const KNOWN_TYPES: &[&str] = &[
    "response.created",
    "response.in_progress",
    "response.output_item.added",
    "response.output_item.done",
    "response.output_text.delta",
    "response.output_text.done",
    "response.refusal.delta",
    "response.refusal.done",
    "response.reasoning_summary_part.added",
    "response.reasoning_summary_part.done",
    "response.reasoning_summary_text.delta",
    "response.reasoning_summary_text.done",
    "response.reasoning_text.delta",
    "response.reasoning_text.done",
    "response.function_call_arguments.delta",
    "response.function_call_arguments.done",
    "response.custom_tool_call_input.delta",
    "response.custom_tool_call_input.done",
    "response.content_part.added",
    "response.content_part.done",
    "response.web_search_call.in_progress",
    "response.web_search_call.searching",
    "response.web_search_call.completed",
    "response.web_search_call.failed",
    "codex.rate_limits",
    "response.completed",
    "response.done",
    "response.incomplete",
    "response.failed",
    "error",
];

impl Event {
    pub fn known(&self) -> bool {
        KNOWN_TYPES.contains(&self.r#type.as_str())
    }

    pub fn terminal(&self) -> bool {
        TERMINAL_TYPES.contains(&self.r#type.as_str())
    }

    /// Splits the payload into object members for struct-style decoding (Go
    /// `json.Unmarshal(e.Raw, &dst)` into a struct named `struct_name`).
    pub fn decode_fields(&self, struct_name: &str) -> Result<Fields<'_>, Error> {
        let decode_error = |message: String| Error::Decode {
            event_type: self.r#type.clone(),
            message,
        };
        match json::split_object(self.raw.as_str()) {
            Ok(Some(members)) => Ok(Fields {
                event_type: &self.r#type,
                struct_name: struct_name.to_string(),
                members,
            }),
            // A JSON null leaves the struct unchanged.
            Ok(None) if self.raw.as_str().trim() == "null" => Ok(Fields {
                event_type: &self.r#type,
                struct_name: struct_name.to_string(),
                members: Vec::new(),
            }),
            Ok(None) => {
                let kind = json::parse(self.raw.as_str())
                    .map(|v| v.kind())
                    .unwrap_or("value");
                Err(decode_error(format!(
                    "json: cannot unmarshal {kind} into Go value of type codexstream.{struct_name}"
                )))
            }
            Err(err) => Err(decode_error(err.to_string())),
        }
    }

    fn decode_family<'a>(
        &'a self,
        struct_name: &str,
        allowed: &[&str],
    ) -> Result<Fields<'a>, Error> {
        if !allowed.contains(&self.r#type.as_str()) {
            return Err(Error::UnexpectedEventType(self.r#type.clone()));
        }
        self.decode_fields(struct_name)
    }

    pub fn decode_response(&self) -> Result<ResponseEvent, Error> {
        let f = self.decode_family(
            "ResponseEvent",
            &[
                "response.created",
                "response.in_progress",
                "response.completed",
                "response.done",
                "response.incomplete",
                "response.failed",
            ],
        )?;
        Ok(ResponseEvent {
            r#type: f.string("type")?,
            sequence_number: f.int("sequence_number")?,
            response: f.raw("response"),
        })
    }

    pub fn decode_output_item(&self) -> Result<OutputItemEvent, Error> {
        let f = self.decode_family(
            "OutputItemEvent",
            &["response.output_item.added", "response.output_item.done"],
        )?;
        Ok(OutputItemEvent {
            r#type: f.string("type")?,
            sequence_number: f.int("sequence_number")?,
            output_index: f.int("output_index")?,
            item: f.raw("item"),
        })
    }

    pub fn decode_text(&self) -> Result<TextEvent, Error> {
        let f = self.decode_family(
            "TextEvent",
            &[
                "response.output_text.delta",
                "response.output_text.done",
                "response.refusal.delta",
                "response.refusal.done",
            ],
        )?;
        Ok(TextEvent {
            r#type: f.string("type")?,
            sequence_number: f.int("sequence_number")?,
            item_id: f.string("item_id")?,
            output_index: f.int("output_index")?,
            content_index: f.int("content_index")?,
            delta: f.string("delta")?,
            text: f.string("text")?,
        })
    }

    pub fn decode_reasoning(&self) -> Result<ReasoningEvent, Error> {
        let f = self.decode_family(
            "ReasoningEvent",
            &[
                "response.reasoning_summary_part.added",
                "response.reasoning_summary_part.done",
                "response.reasoning_summary_text.delta",
                "response.reasoning_summary_text.done",
                "response.reasoning_text.delta",
                "response.reasoning_text.done",
            ],
        )?;
        Ok(ReasoningEvent {
            r#type: f.string("type")?,
            sequence_number: f.int("sequence_number")?,
            item_id: f.string("item_id")?,
            output_index: f.int("output_index")?,
            summary_index: f.int("summary_index")?,
            content_index: f.int("content_index")?,
            delta: f.string("delta")?,
            text: f.string("text")?,
            part: f.raw("part"),
        })
    }

    pub fn decode_function_arguments(&self) -> Result<FunctionArgumentsEvent, Error> {
        let f = self.decode_family(
            "FunctionArgumentsEvent",
            &[
                "response.function_call_arguments.delta",
                "response.function_call_arguments.done",
                "response.custom_tool_call_input.delta",
                "response.custom_tool_call_input.done",
            ],
        )?;
        Ok(FunctionArgumentsEvent {
            r#type: f.string("type")?,
            sequence_number: f.int("sequence_number")?,
            item_id: f.string("item_id")?,
            call_id: f.string("call_id")?,
            output_index: f.int("output_index")?,
            delta: f.string("delta")?,
            arguments: f.string("arguments")?,
        })
    }

    pub fn decode_content_part(&self) -> Result<ContentPartEvent, Error> {
        let f = self.decode_family(
            "ContentPartEvent",
            &["response.content_part.added", "response.content_part.done"],
        )?;
        Ok(ContentPartEvent {
            r#type: f.string("type")?,
            sequence_number: f.int("sequence_number")?,
            item_id: f.string("item_id")?,
            output_index: f.int("output_index")?,
            content_index: f.int("content_index")?,
            part: f.raw("part"),
        })
    }

    pub fn decode_rate_limits(&self) -> Result<RateLimitsEvent, Error> {
        let f = self.decode_family("RateLimitsEvent", &["codex.rate_limits"])?;
        Ok(RateLimitsEvent {
            r#type: f.string("type")?,
            rate_limits: f.raw("rate_limits"),
            credits: f.raw("credits"),
        })
    }

    pub fn decode_web_search(&self) -> Result<WebSearchEvent, Error> {
        let f = self.decode_family(
            "WebSearchEvent",
            &[
                "response.web_search_call.in_progress",
                "response.web_search_call.searching",
                "response.web_search_call.completed",
                "response.web_search_call.failed",
            ],
        )?;
        Ok(WebSearchEvent {
            r#type: f.string("type")?,
            sequence_number: f.int("sequence_number")?,
            item_id: f.string("item_id")?,
            output_index: f.int("output_index")?,
        })
    }
}

/// The members of one event payload, read with Go struct-decoding rules.
pub struct Fields<'a> {
    event_type: &'a str,
    struct_name: String,
    members: Vec<(String, Raw)>,
}

impl Fields<'_> {
    fn type_error(&self, field: &str, value: &Raw, go_type: &str) -> Error {
        let value = match json::parse(value.as_str()) {
            Ok(Value::Number(n)) if go_type != "string" => format!("number {}", n.as_str()),
            Ok(other) => other.kind().to_string(),
            Err(_) => "value".to_string(),
        };
        Error::Decode {
            event_type: self.event_type.to_string(),
            message: format!(
                "json: cannot unmarshal {value} into Go struct field {}.{field} of type {go_type}",
                self.struct_name
            ),
        }
    }

    /// The raw value assigned to `field` (exact match or Go case-insensitive fold).
    pub fn get(&self, field: &str) -> Option<&Raw> {
        json::struct_field(&self.members, field)
    }

    /// A Go `string` field: missing or `null` is "".
    pub fn string(&self, field: &str) -> Result<String, Error> {
        let Some(raw) = self.get(field) else {
            return Ok(String::new());
        };
        json::unmarshal_string(raw.as_str())
            .map(Option::unwrap_or_default)
            .map_err(|_| self.type_error(field, raw, "string"))
    }

    /// A Go `*int` / `*int64` field: missing or `null` is None.
    pub fn int(&self, field: &str) -> Result<Option<i64>, Error> {
        let Some(raw) = self.get(field) else {
            return Ok(None);
        };
        json::unmarshal_i64(raw.as_str()).map_err(|_| self.type_error(field, raw, "int64"))
    }

    /// A Go `json.RawMessage` field: missing is empty (nil); `null` is kept as `null`.
    pub fn raw(&self, field: &str) -> Raw {
        self.get(field).cloned().unwrap_or_default()
    }
}

/// Response lifecycle and terminal payloads.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResponseEvent {
    pub r#type: String,
    pub sequence_number: Option<i64>,
    pub response: Raw,
}

/// An added or completed Responses output item.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OutputItemEvent {
    pub r#type: String,
    pub sequence_number: Option<i64>,
    pub output_index: Option<i64>,
    pub item: Raw,
}

/// Output text (and refusal) delta/done fields.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TextEvent {
    pub r#type: String,
    pub sequence_number: Option<i64>,
    pub item_id: String,
    pub output_index: Option<i64>,
    pub content_index: Option<i64>,
    pub delta: String,
    pub text: String,
}

/// Summary-part, summary-text, and reasoning-text fields.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReasoningEvent {
    pub r#type: String,
    pub sequence_number: Option<i64>,
    pub item_id: String,
    pub output_index: Option<i64>,
    pub summary_index: Option<i64>,
    pub content_index: Option<i64>,
    pub delta: String,
    pub text: String,
    pub part: Raw,
}

/// Streamed or completed function arguments.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FunctionArgumentsEvent {
    pub r#type: String,
    pub sequence_number: Option<i64>,
    pub item_id: String,
    pub call_id: String,
    pub output_index: Option<i64>,
    pub delta: String,
    pub arguments: String,
}

/// Message content-part boundaries.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ContentPartEvent {
    pub r#type: String,
    pub sequence_number: Option<i64>,
    pub item_id: String,
    pub output_index: Option<i64>,
    pub content_index: Option<i64>,
    pub part: Raw,
}

/// The rate-limit snapshot payload, preserved for policy and status handling.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RateLimitsEvent {
    pub r#type: String,
    pub rate_limits: Raw,
    pub credits: Raw,
}

/// Web-search lifecycle fields.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WebSearchEvent {
    pub r#type: String,
    pub sequence_number: Option<i64>,
    pub item_id: String,
    pub output_index: Option<i64>,
}

/// Incrementally reads bounded SSE events from a blocking reader.
pub struct Parser<R: Read> {
    cancel: Cancel,
    reader: BufReader<R>,
    max: usize,

    last_id: String,
    retry: Duration,
    terminal: bool,
    ended: Option<Error>,
    frame_bytes: usize,
    frame_active: bool,
    event_name: String,
    data: Option<String>,
}

enum LineError {
    /// End of input; carries the partial final line (unterminated, unvalidated).
    Eof(Vec<u8>),
    Fail(Error),
}

impl<R: Read> Parser<R> {
    /// Constructs a parser. A zero limit uses [`DEFAULT_MAX_EVENT_BYTES`].
    pub fn new(cancel: Cancel, reader: R, opts: Options) -> Self {
        let max = if opts.max_event_bytes == 0 {
            DEFAULT_MAX_EVENT_BYTES
        } else {
            opts.max_event_bytes
        };
        Parser {
            cancel,
            reader: BufReader::with_capacity(READ_BUFFER_BYTES, reader),
            max,
            last_id: String::new(),
            retry: Duration::ZERO,
            terminal: false,
            ended: None,
            frame_bytes: 0,
            frame_active: false,
            event_name: String::new(),
            data: None,
        }
    }

    pub fn terminal_seen(&self) -> bool {
        self.terminal
    }

    fn end(&mut self, err: Error) -> Error {
        self.ended = Some(err.clone());
        err
    }

    /// Returns the next data-bearing SSE event. After a terminal event and a clean end of
    /// stream it returns [`Error::Eof`]; every later call repeats the final error.
    pub fn next_event(&mut self) -> Result<Event, Error> {
        if let Some(err) = &self.ended {
            return Err(err.clone());
        }
        loop {
            if self.cancel.is_cancelled() {
                return Err(self.end(Error::Canceled));
            }
            match self.read_line() {
                Ok(line) => {
                    if line.is_empty() {
                        match self.dispatch() {
                            Err(err) => return Err(self.end(err)),
                            Ok(Some(event)) => return Ok(self.deliver(event)),
                            Ok(None) => continue,
                        }
                    }
                    let line = String::from_utf8(line).unwrap_or_default();
                    self.apply_line(&line);
                }
                Err(LineError::Eof(partial)) => {
                    if !partial.is_empty() {
                        self.apply_line(&String::from_utf8_lossy(&partial));
                    }
                    match self.dispatch_complete_at_eof() {
                        Err(err) => return Err(self.end(err)),
                        Ok(Some(event)) => return Ok(self.deliver(event)),
                        Ok(None) => return Err(self.finish(None)),
                    }
                }
                Err(LineError::Fail(err)) => return Err(self.finish(Some(err))),
            }
        }
    }

    fn deliver(&mut self, event: Event) -> Event {
        if event.terminal() {
            self.terminal = true;
        }
        event
    }

    /// Reads one line without its LF (and a preceding CR). UTF-8 is validated for terminated
    /// lines; the unterminated final line is returned as-is with EOF.
    fn read_line(&mut self) -> Result<Vec<u8>, LineError> {
        let mut line = Vec::new();
        loop {
            if self.cancel.is_cancelled() {
                return Err(LineError::Fail(Error::Canceled));
            }
            let buffer = match self.reader.fill_buf() {
                Ok(buffer) => buffer,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => {
                    if self.cancel.is_cancelled() {
                        return Err(LineError::Fail(Error::Canceled));
                    }
                    return Err(LineError::Fail(Error::Io {
                        kind: err.kind(),
                        message: err.to_string(),
                    }));
                }
            };
            if self.cancel.is_cancelled() {
                return Err(LineError::Fail(Error::Canceled));
            }
            if buffer.is_empty() {
                return Err(LineError::Eof(line));
            }
            let (take, complete) = match buffer.iter().position(|&b| b == b'\n') {
                Some(newline) => (newline + 1, true),
                None => (buffer.len(), false),
            };
            self.frame_bytes += take;
            if self.frame_bytes > self.max {
                return Err(LineError::Fail(Error::EventTooLarge { max: self.max }));
            }
            line.extend_from_slice(&buffer[..take]);
            self.reader.consume(take);
            if complete {
                line.pop();
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                if std::str::from_utf8(&line).is_err() {
                    return Err(LineError::Fail(Error::MalformedEvent("invalid UTF-8")));
                }
                return Ok(line);
            }
        }
    }

    /// Go `finish`: `err` is None for a clean end of input.
    fn finish(&mut self, err: Option<Error>) -> Error {
        if self.cancel.is_cancelled() {
            return self.end(Error::Canceled);
        }
        if let Some(err) = err {
            return self.end(err);
        }
        if self.terminal && self.data.is_none() {
            return self.end(Error::Eof);
        }
        if self.frame_active || self.frame_bytes != 0 {
            return self.end(Error::TruncatedFrame);
        }
        if self.terminal {
            self.end(Error::Eof)
        } else {
            self.end(Error::EofWithoutTerminal)
        }
    }

    fn apply_line(&mut self, line: &str) {
        self.frame_active = true;
        if line.starts_with(':') {
            return;
        }
        let (field, value) = split_field(line);
        match field {
            "event" => self.event_name = value.unwrap_or("").to_string(),
            "data" => {
                let value = value.unwrap_or("");
                match &mut self.data {
                    None => self.data = Some(value.to_string()),
                    Some(data) => {
                        data.push('\n');
                        data.push_str(value);
                    }
                }
            }
            "id" => {
                let value = value.unwrap_or("");
                if !value.contains('\0') {
                    self.last_id = value.to_string();
                }
            }
            "retry" => {
                if let Ok(millis) = value.unwrap_or("").parse::<i64>()
                    && millis >= 0
                {
                    self.retry = Duration::from_millis(millis.unsigned_abs());
                }
            }
            _ => {}
        }
    }

    fn dispatch_complete_at_eof(&mut self) -> Result<Option<Event>, Error> {
        let Some(data) = &self.data else {
            return Ok(None);
        };
        if !json::is_valid(data) || !data.trim().starts_with('{') {
            return Ok(None);
        }
        self.dispatch()
    }

    fn dispatch(&mut self) -> Result<Option<Event>, Error> {
        let data = self.data.take();
        let event_name = std::mem::take(&mut self.event_name);
        self.frame_bytes = 0;
        self.frame_active = false;
        let Some(raw) = data else {
            return Ok(None);
        };
        if !raw.trim().starts_with('{') {
            return Err(Error::MalformedEvent("JSON payload must be an object"));
        }
        let invalid = Error::MalformedEvent("invalid JSON payload");
        let members = match json::split_object(&raw) {
            Ok(Some(members)) => members,
            _ => return Err(invalid),
        };
        let envelope_type = match json::struct_field(&members, "type") {
            None => String::new(),
            Some(value) => match json::unmarshal_string(value.as_str()) {
                Ok(value) => value.unwrap_or_default(),
                Err(_) => return Err(invalid),
            },
        };
        let event_type = if envelope_type.is_empty() {
            event_name.clone()
        } else {
            envelope_type
        };
        if event_type.is_empty() {
            return Err(Error::MalformedEvent("event type is missing"));
        }
        Ok(Some(Event {
            r#type: event_type,
            event: event_name,
            raw: Raw::new_unchecked(raw),
            id: self.last_id.clone(),
            retry: self.retry,
        }))
    }
}

/// Go `splitField`: the field name and the value after the first colon (one leading space
/// removed); None when the line has no colon.
fn split_field(line: &str) -> (&str, Option<&str>) {
    match line.split_once(':') {
        None => (line, None),
        Some((field, value)) => (field, Some(value.strip_prefix(' ').unwrap_or(value))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};

    fn parser(input: &[u8]) -> Parser<&[u8]> {
        Parser::new(Cancel::new(), input, Options::default())
    }

    #[test]
    fn parser_handles_sse_framing_and_fields() {
        let input = [
            ": upstream heartbeat\r\n",
            "id: turn-7\r\n",
            "retry: 1500\r\n",
            "event: response.output_text.delta\r\n",
            "data: {\"type\":\"response.output_text.delta\",\r\n",
            "data: \"delta\":\"hello\"}\r\n",
            "\r\n",
            "event: response.future.event\n",
            "data: {\"type\":\"response.future.event\",\"value\":1}\n",
            "\n",
            "event: response.completed\n",
            "data: {\"type\":\"response.completed\",\"response\":{}}\n",
            "\n",
        ]
        .concat();
        let mut p = parser(input.as_bytes());
        let first = p.next_event().expect("first");
        assert!(
            first.r#type == TYPE_OUTPUT_TEXT_DELTA
                && first.id == "turn-7"
                && first.retry == Duration::from_millis(1500),
            "first = {first:?}"
        );
        assert_eq!(
            first.raw.as_str(),
            "{\"type\":\"response.output_text.delta\",\n\"delta\":\"hello\"}"
        );
        let fields = first.decode_fields("delta").expect("decode");
        assert_eq!(fields.string("delta").unwrap(), "hello");
        assert!(first.known() && !first.terminal(), "first classification");

        let unknown = p.next_event().expect("unknown");
        assert!(
            unknown.r#type == "response.future.event" && !unknown.known() && unknown.id == "turn-7",
            "unknown = {unknown:?}"
        );

        let terminal = p.next_event().expect("terminal");
        assert!(
            terminal.r#type == TYPE_RESPONSE_COMPLETED && terminal.terminal() && p.terminal_seen(),
            "terminal = {terminal:?}, seen={}",
            p.terminal_seen()
        );
        assert_eq!(p.next_event(), Err(Error::Eof));
    }

    #[test]
    fn parser_infers_type_from_data_and_ignores_data_less_frames() {
        let input = ": comment\n\nevent: ping\n\ndata: {\"type\":\"response.created\",\"response\":{}}\n\nevent: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{}}\n\n";
        let mut p = parser(input.as_bytes());
        let event = p.next_event().expect("event");
        assert!(
            event.r#type == TYPE_RESPONSE_CREATED && event.event.is_empty(),
            "event = {event:?}"
        );
        p.next_event().expect("second");
    }

    struct FragmentReader {
        data: Vec<u8>,
        max: usize,
    }

    impl Read for FragmentReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = buf.len().min(self.max).min(self.data.len());
            buf[..n].copy_from_slice(&self.data[..n]);
            self.data.drain(..n);
            Ok(n)
        }
    }

    #[test]
    fn parser_handles_arbitrarily_fragmented_reads() {
        let input = b"event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"ok\"}\n\nevent: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{}}\n\n";
        for size in 1..=11 {
            let reader = FragmentReader {
                data: input.to_vec(),
                max: size,
            };
            let mut p = Parser::new(Cancel::new(), reader, Options::default());
            let first = p.next_event();
            assert!(
                first
                    .as_ref()
                    .is_ok_and(|e| e.r#type == TYPE_OUTPUT_TEXT_DELTA),
                "size {size}: first = {first:?}"
            );
            let second = p.next_event();
            assert!(
                second
                    .as_ref()
                    .is_ok_and(|e| e.r#type == TYPE_RESPONSE_COMPLETED),
                "size {size}: second = {second:?}"
            );
        }
    }

    #[test]
    fn parser_honors_context_cancellation() {
        let cancel = Cancel::new();
        cancel.cancel();
        let mut p = Parser::new(
            cancel,
            &b"event: response.completed\ndata: {}\n\n"[..],
            Options::default(),
        );
        assert_eq!(p.next_event(), Err(Error::Canceled));
    }

    #[test]
    fn parser_treats_trailing_comment_after_terminal_as_eof() {
        let input = "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{}}\n\n: keepalive\n";
        let mut p = parser(input.as_bytes());
        let event = p.next_event();
        assert!(
            event
                .as_ref()
                .is_ok_and(|e| e.r#type == TYPE_RESPONSE_COMPLETED),
            "terminal = {event:?}"
        );
        assert_eq!(p.next_event(), Err(Error::Eof));
    }

    #[test]
    fn parser_dispatches_complete_event_at_eof_without_trailing_blank_line() {
        let input =
            "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{}}";
        let mut p = parser(input.as_bytes());
        let event = p.next_event();
        assert!(
            event
                .as_ref()
                .is_ok_and(|e| e.r#type == TYPE_RESPONSE_COMPLETED && e.terminal()),
            "terminal = {event:?}"
        );
        assert!(p.terminal_seen(), "terminal_seen = false, want true");
        assert_eq!(p.next_event(), Err(Error::Eof));
    }

    #[test]
    fn parser_treats_error_event_as_known_terminal() {
        let input = "event: error\ndata: {\"type\":\"error\",\"error\":{\"message\":\"boom\"}}\n\n";
        let mut p = parser(input.as_bytes());
        let event = p.next_event().expect("event");
        assert!(
            event.r#type == "error" && event.known() && event.terminal(),
            "error event = {event:?}"
        );
        assert!(p.terminal_seen(), "terminal_seen = false, want true");
        assert_eq!(p.next_event(), Err(Error::Eof));
    }

    #[test]
    fn parser_distinguishes_truncated_and_terminal_less_eof() {
        let tests = [
            (
                "truncated frame",
                "event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\"",
                Error::TruncatedFrame,
            ),
            (
                "complete json without blank line",
                "event: response.output_text.delta\ndata: {}",
                Error::EofWithoutTerminal,
            ),
            (
                "no terminal",
                "event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"x\"}\n\n",
                Error::EofWithoutTerminal,
            ),
            ("empty", "", Error::EofWithoutTerminal),
        ];
        for (name, input, want) in tests {
            let mut p = parser(input.as_bytes());
            let err = loop {
                if let Err(err) = p.next_event() {
                    break err;
                }
            };
            assert_eq!(err, want, "{name}");
        }
    }

    #[test]
    fn parser_rejects_malformed_events() {
        let tests: [(&str, &[u8]); 4] = [
            ("invalid JSON", b"event: response.created\ndata: {nope}\n\n"),
            (
                "invalid UTF-8",
                &[b'd', b'a', b't', b'a', b':', b' ', 0xff, b'\n', b'\n'],
            ),
            ("missing type", b"data: {\"value\":1}\n\n"),
            ("null payload", b"event: ping\ndata: null\n\n"),
        ];
        for (name, input) in tests {
            let err = parser(input).next_event().expect_err(name);
            assert!(matches!(err, Error::MalformedEvent(_)), "{name}: {err:?}");
        }
    }

    #[test]
    fn parser_preserves_outer_event_without_rejecting_generic_event_names() {
        let input = "event: message\ndata: {\"type\":\"response.future.event\",\"value\":1}\n\nevent: response.completed\ndata: {\"type\":\"response.completed\"}\n\n";
        let event = parser(input.as_bytes()).next_event().expect("event");
        assert!(
            event.event == "message" && event.r#type == "response.future.event" && !event.known(),
            "event = {event:?}"
        );
    }

    #[test]
    fn parser_accepts_large_events_and_rejects_configured_oversize() {
        let delta = "x".repeat(2 << 20);
        let large = format!(
            "event: response.function_call_arguments.delta\ndata: {{\"type\":\"response.function_call_arguments.delta\",\"delta\":\"{delta}\"}}\n\n"
        );
        let event = parser(large.as_bytes()).next_event().expect("large");
        let args = event.decode_function_arguments().expect("decode");
        assert_eq!(args.delta.len(), delta.len());
        assert!(args.delta == delta);

        let mut p = Parser::new(
            Cancel::new(),
            large.as_bytes(),
            Options {
                max_event_bytes: 1024,
            },
        );
        assert_eq!(p.next_event(), Err(Error::EventTooLarge { max: 1024 }));
    }

    struct FixtureEvent {
        r#type: String,
        data: String,
    }

    /// Test-only stand-in for Go `fixtures.Load`: reads the manifest and each fixture's
    /// `event:`/`data:` records from `/testdata`.
    fn load_fixtures(root: &Path) -> Vec<(String, PathBuf, Vec<FixtureEvent>)> {
        let manifest = std::fs::read_to_string(root.join("manifest.json")).expect("manifest");
        let manifest = json::parse(manifest).expect("manifest JSON");
        let fixtures = manifest
            .get("fixtures")
            .and_then(Value::as_array)
            .expect("fixtures array");
        assert!(!fixtures.is_empty(), "manifest lists no fixtures");
        fixtures
            .iter()
            .map(|fixture| {
                let name = fixture
                    .get("name")
                    .and_then(Value::as_str)
                    .expect("name")
                    .to_string();
                let file = root.join(fixture.get("file").and_then(Value::as_str).expect("file"));
                let data = std::fs::read_to_string(&file).expect("fixture file");
                assert!(
                    !data.contains('\r') && data.ends_with("\n\n"),
                    "{name}: invalid SSE framing: records must use LF and end with a blank line"
                );
                let events = data
                    .trim_end_matches("\n\n")
                    .split("\n\n")
                    .map(|block| {
                        let (event_line, data_line) =
                            block.split_once('\n').expect("event/data pair");
                        FixtureEvent {
                            r#type: event_line
                                .strip_prefix("event: ")
                                .expect("event: prefix")
                                .to_string(),
                            data: data_line
                                .strip_prefix("data: ")
                                .expect("data: prefix")
                                .to_string(),
                        }
                    })
                    .collect();
                (name, file, events)
            })
            .collect()
    }

    #[test]
    fn parser_reads_every_committed_golden_fixture() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata");
        for (name, file, want) in load_fixtures(&root) {
            let data = std::fs::read(&file).expect("read fixture");
            let mut p = parser(&data);
            let mut got = Vec::new();
            loop {
                match p.next_event() {
                    Ok(event) => got.push(event),
                    Err(Error::Eof) => break,
                    Err(err) => panic!("{name}: next_event: {err}"),
                }
            }
            assert_eq!(got.len(), want.len(), "{name}: event count");
            for (i, (got, want)) in got.iter().zip(&want).enumerate() {
                assert!(
                    got.r#type == want.r#type && got.raw.as_str() == want.data,
                    "{name}: event {i} = {:?} {}, want {:?} {}",
                    got.r#type,
                    got.raw,
                    want.r#type,
                    want.data
                );
                assert!(
                    got.known(),
                    "{name}: fixture event {i} type {:?} is not pinned",
                    got.r#type
                );
            }
        }
    }

    fn event_from(input: &str) -> Event {
        let members = json::split_object(input).unwrap().unwrap();
        let r#type = json::struct_field(&members, "type")
            .and_then(|raw| json::unmarshal_string(raw.as_str()).ok().flatten())
            .unwrap_or_default();
        Event {
            r#type,
            raw: Raw::new(input).unwrap(),
            ..Event::default()
        }
    }

    #[test]
    fn typed_decode_helpers_cover_pinned_event_families() {
        let got = event_from(
            r#"{"type":"response.in_progress","sequence_number":1,"response":{"id":"r1"}}"#,
        )
        .decode_response()
        .expect("response");
        assert!(
            got.sequence_number == Some(1) && got.response.as_str() == r#"{"id":"r1"}"#,
            "decode_response = {got:?}"
        );

        let got = event_from(r#"{"type":"response.output_item.added","output_index":2,"item":{"type":"function_call"}}"#)
            .decode_output_item()
            .expect("output item");
        assert!(
            got.output_index == Some(2) && got.item.as_str() == r#"{"type":"function_call"}"#,
            "decode_output_item = {got:?}"
        );

        let got = event_from(r#"{"type":"response.output_text.delta","item_id":"i1","output_index":0,"content_index":1,"delta":"hi"}"#)
            .decode_text()
            .expect("text");
        assert!(
            got.delta == "hi" && got.item_id == "i1",
            "decode_text = {got:?}"
        );

        let got = event_from(r#"{"type":"response.reasoning_summary_text.done","item_id":"i1","summary_index":3,"text":"summary"}"#)
            .decode_reasoning()
            .expect("reasoning");
        assert!(
            got.text == "summary" && got.summary_index == Some(3),
            "decode_reasoning = {got:?}"
        );

        let got = event_from(
            r#"{"type":"response.function_call_arguments.done","call_id":"c1","arguments":"{}"}"#,
        )
        .decode_function_arguments()
        .expect("function args");
        assert!(
            got.call_id == "c1" && got.arguments == "{}",
            "decode_function_arguments = {got:?}"
        );

        let got = event_from(r#"{"type":"response.content_part.added","content_index":1,"part":{"type":"output_text"}}"#)
            .decode_content_part()
            .expect("content part");
        assert!(
            got.content_index == Some(1) && got.part.as_str() == r#"{"type":"output_text"}"#,
            "decode_content_part = {got:?}"
        );

        let got = event_from(r#"{"type":"codex.rate_limits","rate_limits":{"limit_reached":true},"credits":{"has_credits":true}}"#)
            .decode_rate_limits()
            .expect("rate limits");
        assert!(
            got.rate_limits.as_str() == r#"{"limit_reached":true}"#
                && got.credits.as_str() == r#"{"has_credits":true}"#,
            "decode_rate_limits = {got:?}"
        );

        let event = event_from(
            r#"{"type":"response.refusal.delta","item_id":"i1","output_index":0,"content_index":0,"delta":"cannot"}"#,
        );
        assert!(
            event.known(),
            "response.refusal.delta should be a known event type"
        );
        let got = event.decode_text().expect("refusal delta");
        assert!(
            got.delta == "cannot" && got.item_id == "i1",
            "decode_text refusal delta = {got:?}"
        );

        let event = event_from(
            r#"{"type":"response.refusal.done","item_id":"i1","output_index":0,"content_index":0,"text":"cannot"}"#,
        );
        assert!(
            event.known(),
            "response.refusal.done should be a known event type"
        );
        let got = event.decode_text().expect("refusal done");
        assert!(
            got.text == "cannot" && got.item_id == "i1",
            "decode_text refusal done = {got:?}"
        );

        let got = event_from(
            r#"{"type":"response.web_search_call.searching","item_id":"w1","output_index":4}"#,
        )
        .decode_web_search()
        .expect("web search");
        assert!(
            got.item_id == "w1" && got.output_index == Some(4),
            "decode_web_search = {got:?}"
        );

        let wrong = Event {
            r#type: TYPE_RESPONSE_COMPLETED.into(),
            raw: Raw::new(r#"{"type":"response.completed"}"#).unwrap(),
            ..Event::default()
        };
        let err = wrong.decode_text().expect_err("wrong family");
        assert_eq!(
            err,
            Error::UnexpectedEventType(TYPE_RESPONSE_COMPLETED.into())
        );
        assert_eq!(
            err.to_string(),
            r#"unexpected Codex event type: "response.completed""#
        );
    }

    #[test]
    fn typed_decode_follows_go_struct_rules() {
        let event = event_from(
            r#"{"type":"response.output_text.delta","Delta":"a","item_id":null,"output_index":null,"delta":"b"}"#,
        );
        let got = event.decode_text().expect("decode");
        assert!(
            got.delta == "b" && got.item_id.is_empty() && got.output_index.is_none(),
            "{got:?}"
        );
        let event = event_from(r#"{"type":"response.output_text.delta","delta":5}"#);
        let err = event.decode_text().expect_err("type error");
        assert_eq!(
            err.to_string(),
            "decode response.output_text.delta: json: cannot unmarshal number into Go struct field TextEvent.delta of type string"
        );
        let event = event_from(r#"{"type":"response.in_progress","response":null}"#);
        assert_eq!(event.decode_response().unwrap().response.as_str(), "null");
    }

    struct CancelingReader {
        cancel: Cancel,
        data: Vec<u8>,
        done: bool,
    }

    impl Read for CancelingReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.done {
                return Ok(0);
            }
            self.done = true;
            self.cancel.cancel();
            let n = buf.len().min(self.data.len());
            buf[..n].copy_from_slice(&self.data[..n]);
            Ok(n)
        }
    }

    #[test]
    fn parser_cancellation_wins_when_read_cancels_context() {
        let cancel = Cancel::new();
        let reader = CancelingReader {
            cancel: cancel.clone(),
            data: b"event: response.completed\ndata: {\"type\":\"response.completed\"}\n\n"
                .to_vec(),
            done: false,
        };
        let mut p = Parser::new(cancel, reader, Options::default());
        assert_eq!(p.next_event(), Err(Error::Canceled));
    }

    #[test]
    fn error_text_matches_go() {
        assert_eq!(
            Error::EventTooLarge { max: 1024 }.to_string(),
            "Codex SSE event exceeds size limit: maximum 1024 bytes"
        );
        assert_eq!(
            Error::MalformedEvent("invalid UTF-8").to_string(),
            "malformed Codex SSE event: invalid UTF-8"
        );
        assert_eq!(
            Error::TruncatedFrame.to_string(),
            "Codex SSE stream ended with a truncated frame"
        );
        assert_eq!(
            Error::EofWithoutTerminal.to_string(),
            "Codex SSE stream ended without a terminal event"
        );
        assert_eq!(Error::Canceled.to_string(), "context canceled");
    }
}
