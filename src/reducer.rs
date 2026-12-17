//! Ordered semantics shared by buffered and streaming Anthropic messages.
mod payload;
#[cfg(test)]
mod tests;

pub use crate::translate::Warning;
use crate::{
    codexstream as cs,
    json::{self, Raw},
    translate::{self, ReasoningReplay},
};
use Error::MalformedContent as Bad;
use payload::{Item, Part, Response};
use std::{
    collections::{HashMap, HashSet},
    fmt,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    NotTerminal,
    EmptyCompletion,
    MissingUsage,
    UpstreamFailed(String),
    ContradictoryTerminal,
    EventAfterTerminal,
    MalformedContent(&'static str),
    MissingReasoningSignature,
    Decode(cs::Error),
}
impl From<cs::Error> for Error {
    fn from(e: cs::Error) -> Self {
        Self::Decode(e)
    }
}
impl std::error::Error for Error {}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotTerminal => "Codex response is not terminal",
            Self::EmptyCompletion => "Codex completed without producing output",
            Self::MissingUsage => "Codex terminal response is missing usage",
            Self::UpstreamFailed(s) => return write!(f, "Codex response failed: {s}"),
            Self::ContradictoryTerminal => "Codex stream contains contradictory terminal events",
            Self::EventAfterTerminal => "Codex stream contains an event after termination",
            Bad(s) => return write!(f, "Codex stream contains malformed content: {s}"),
            Self::MissingReasoningSignature => "Codex reasoning item is missing encrypted content",
            Self::Decode(e) => return e.fmt(f),
        })
    }
}
macro_rules! wire_enum {
 ($name:ident {$($k:ident=>$v:literal),+})=>{
 #[derive(Debug,Clone,Copy,PartialEq,Eq)]
 pub enum $name {$($k),+}
 impl $name {pub fn as_str(self)->&'static str {match self {$(Self::$k=>$v),+}}}
 };
}
wire_enum!(BlockType{Thinking=>"thinking",Text=>"text",ToolUse=>"tool_use",ServerToolUse=>"server_tool_use"});
wire_enum!(DeltaType{Thinking=>"thinking_delta",Signature=>"signature_delta",Text=>"text_delta",InputJson=>"input_json_delta"});
wire_enum!(StopReason{EndTurn=>"end_turn",ToolUse=>"tool_use",MaxTokens=>"max_tokens",StopSequence=>"stop_sequence",Refusal=>"refusal"});

pub const WARNING_UNKNOWN_SERVER_TOOL: &str = "response.unknown_server_tool";
pub const WARNING_UNKNOWN_EVENT: &str = "response.unknown_event";
pub const WARNING_WEB_SEARCH_ACTION: &str = "response.web_search.unmappable_action";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContentBlock {
    pub r#type: BlockType,
    pub thinking: String,
    pub signature: String,
    pub text: String,
    pub id: String,
    pub name: String,
    pub input: Raw,
}
impl ContentBlock {
    pub fn new(kind: BlockType) -> Self {
        Self {
            r#type: kind,
            thinking: String::new(),
            signature: String::new(),
            text: String::new(),
            id: String::new(),
            name: String::new(),
            input: Raw::default(),
        }
    }
    pub fn tool(kind: BlockType, id: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            ..Self::new(kind)
        }
    }
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Usage {
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cache_read_input_tokens: i64,
    pub cache_creation_input_tokens: i64,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Terminal {
    pub stop_reason: StopReason,
    pub response_id: String,
    pub usage: Usage,
    pub stop_sequence: String,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    ContentStart(usize, ContentBlock),
    ContentDelta(usize, DeltaType, String),
    ContentStop(usize),
    Warning(Warning),
    RateLimits(Raw),
    Terminal(Terminal),
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub content: Vec<ContentBlock>,
    pub stop_reason: StopReason,
    pub stop_sequence: String,
    pub usage: Usage,
    pub response_id: String,
    pub warnings: Vec<Warning>,
    pub rate_limit_snapshots: Vec<Raw>,
}

struct Cursor {
    index: i64,
    summary: bool,
    offset: usize,
}
struct Block {
    value: ContentBlock,
    output: i64,
    closed: bool,
    incomplete: bool,
    replay: ReasoningReplay,
    cursor: Option<Cursor>,
    // Arguments can span arbitrarily many fragments. Convert to Raw only on close.
    input: String,
}
#[derive(Default)]
pub struct Reducer {
    blocks: Vec<Block>,
    by_output: HashMap<i64, usize>,
    by_content: HashMap<(i64, i64, bool), usize>,
    by_call: HashMap<String, usize>,
    skipped: HashSet<i64>,
    skipped_content: HashSet<(i64, i64)>,
    warnings: Vec<Warning>,
    rate_limits: Vec<Raw>,
    semantic: bool,
    tool_use: bool,
    refusal: bool,
    terminal: Option<Terminal>,
    term_raw: Raw,
    term_type: String,
    final_err: Option<Error>,
}

impl Reducer {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn result(&self) -> Result<Message, Error> {
        if let Some(e) = &self.final_err {
            return Err(e.clone());
        }
        let t = self.terminal.as_ref().ok_or(Error::NotTerminal)?;
        Ok(Message {
            content: self
                .blocks
                .iter()
                .filter(|b| !b.incomplete)
                .map(|b| b.value.clone())
                .collect(),
            stop_reason: t.stop_reason,
            stop_sequence: t.stop_sequence.clone(),
            usage: t.usage,
            response_id: t.response_id.clone(),
            warnings: self.warnings.clone(),
            rate_limit_snapshots: self.rate_limits.clone(),
        })
    }

    /// Append semantic events in order. Even a failed terminal can close open blocks.
    pub fn push(&mut self, e: &cs::Event, out: &mut Vec<Event>) -> Result<(), Error> {
        if let Some(err) = &self.final_err {
            return Err(err.clone());
        }
        let typ = e.r#type.as_str();
        if self.terminal.is_some() {
            if !e.terminal() {
                return Err(Error::EventAfterTerminal);
            }
            let raw = e.decode_response()?.response;
            let equivalent = typ == self.term_type
                || matches!(
                    (typ, self.term_type.as_str()),
                    ("response.done", "response.completed")
                        | ("response.completed", "response.done")
                );
            return if equivalent && payload::equal(&raw, &self.term_raw) {
                Ok(())
            } else {
                Err(Error::ContradictoryTerminal)
            };
        }
        let done = typ.ends_with(".done");
        match typ {
            "response.created"
            | "response.in_progress"
            | "response.reasoning_summary_part.done"
            | "response.web_search_call.in_progress"
            | "response.web_search_call.searching"
            | "response.web_search_call.completed" => {}
            "response.output_item.added" | "response.output_item.done" => {
                self.item(e, done, out)?
            }
            "response.output_text.delta"
            | "response.output_text.done"
            | "response.refusal.delta"
            | "response.refusal.done" => {
                let (output, content, delta, text, refusal) =
                    payload::text(e).ok_or(Bad("text delta lacks output index"))?;
                let refused = typ.starts_with("response.refusal");
                let i = self.text(output, content, refused, out);
                self.append(
                    i,
                    DeltaType::Text,
                    if !done {
                        &delta
                    } else if refused {
                        &refusal
                    } else {
                        &text
                    },
                    done,
                    out,
                );
            }
            "response.reasoning_summary_part.added"
            | "response.reasoning_summary_text.delta"
            | "response.reasoning_summary_text.done"
            | "response.reasoning_text.delta"
            | "response.reasoning_text.done" => self.reasoning(e, done, out)?,
            "response.function_call_arguments.delta"
            | "response.function_call_arguments.done"
            | "response.custom_tool_call_input.delta"
            | "response.custom_tool_call_input.done" => {
                let d = e.decode_function_arguments()?;
                let i = *d
                    .output_index
                    .and_then(|o| self.by_output.get(&o))
                    .or_else(|| self.by_call.get(&d.call_id))
                    .filter(|&&i| self.blocks[i].value.r#type == BlockType::ToolUse)
                    .ok_or(Bad("arguments lack a function-call item"))?;
                self.append(
                    i,
                    DeltaType::InputJson,
                    if done { &d.arguments } else { &d.delta },
                    done,
                    out,
                );
            }
            "response.content_part.added" | "response.content_part.done" => {
                self.part(e, done, out)?
            }
            "response.web_search_call.failed" => self.warn(WARNING_WEB_SEARCH_ACTION, out),
            "codex.rate_limits" => {
                self.rate_limits.push(e.raw.clone());
                out.push(Event::RateLimits(e.raw.clone()))
            }
            "error" => return self.fail(payload::error_message(&e.raw), out),
            "response.completed" | "response.done" | "response.incomplete" | "response.failed" => {
                let raw = e.decode_response()?.response;
                let response = Response::parse(&raw).ok_or(Bad("invalid terminal response"))?;
                self.term_raw = raw;
                self.term_type = typ.into();
                if let Err(err) = self.finish(typ, response, out) {
                    self.final_err = Some(err.clone());
                    return Err(err);
                }
            }
            _ => self.warn(WARNING_UNKNOWN_EVENT, out),
        }
        Ok(())
    }

    fn warn(&mut self, kind: &str, out: &mut Vec<Event>) {
        if let Some(w) = self.warnings.iter_mut().find(|w| w.kind == kind) {
            w.count += 1;
            out.push(Event::Warning(w.clone()))
        } else {
            let w = Warning {
                kind: kind.into(),
                count: 1,
            };
            self.warnings.push(w.clone());
            out.push(Event::Warning(w))
        }
    }
    fn open(&mut self, value: ContentBlock, output: i64, out: &mut Vec<Event>) -> usize {
        let i = self.blocks.len();
        out.push(Event::ContentStart(i, value.clone()));
        self.blocks.push(Block {
            value,
            output,
            closed: false,
            incomplete: false,
            replay: ReasoningReplay::default(),
            cursor: None,
            input: String::new(),
        });
        i
    }
    fn thinking(&mut self, o: i64, id: String, out: &mut Vec<Event>) -> usize {
        let i = if let Some(&i) = self.by_output.get(&o) {
            i
        } else {
            let i = self.open(ContentBlock::new(BlockType::Thinking), o, out);
            self.by_output.insert(o, i);
            i
        };
        if self.blocks[i].replay.id.is_empty() {
            self.blocks[i].replay.id = id
        }
        i
    }
    fn text(&mut self, o: i64, c: i64, refusal: bool, out: &mut Vec<Event>) -> usize {
        let key = (o, c, refusal);
        if let Some(&i) = self.by_content.get(&key) {
            return i;
        }
        let i = self.open(ContentBlock::new(BlockType::Text), o, out);
        self.by_content.insert(key, i);
        self.refusal |= refusal;
        i
    }
    fn append(&mut self, i: usize, kind: DeltaType, s: &str, full: bool, out: &mut Vec<Event>) {
        let b = &mut self.blocks[i];
        if b.closed {
            return;
        }
        let buf = match kind {
            DeltaType::Thinking => &mut b.value.thinking,
            DeltaType::Text => &mut b.value.text,
            DeltaType::InputJson => &mut b.input,
            DeltaType::Signature => &mut b.value.signature,
        };
        // A completion can only repair a prefix already seen by the client.
        let s = if full {
            s.strip_prefix(buf.as_str()).unwrap_or_default()
        } else {
            s
        };
        if !s.is_empty() {
            buf.push_str(s);
            self.semantic = true;
            out.push(Event::ContentDelta(i, kind, s.into()))
        }
    }
    fn reasoning(&mut self, e: &cs::Event, done: bool, out: &mut Vec<Event>) -> Result<(), Error> {
        let d = e.decode_reasoning()?;
        let part = e.r#type == "response.reasoning_summary_part.added";
        let o = d.output_index.ok_or(Bad(if part {
            "reasoning summary part lacks output index"
        } else {
            "reasoning delta lacks output index"
        }))?;
        let i = self.thinking(o, d.item_id, out);
        let b = &mut self.blocks[i];
        if b.closed {
            return Ok(());
        }
        if part {
            if !b.value.thinking.is_empty() {
                self.append(i, DeltaType::Thinking, "\n\n", false, out)
            }
            return Ok(());
        }
        let summary = e.r#type.starts_with("response.reasoning_summary_");
        let index = if summary {
            d.summary_index
        } else {
            d.content_index
        }
        .unwrap_or_default();
        let offset = match &b.cursor {
            Some(c) if summary == c.summary && index < c.index => return Ok(()),
            Some(c) if summary == c.summary && index == c.index => c.offset,
            _ => {
                let offset = b.value.thinking.len();
                b.cursor = Some(Cursor {
                    summary,
                    index,
                    offset,
                });
                offset
            }
        };
        let s = if done {
            d.text
                .strip_prefix(&b.value.thinking[offset..])
                .unwrap_or_default()
        } else {
            &d.delta
        };
        self.append(i, DeltaType::Thinking, s, false, out);
        Ok(())
    }
    fn part(&mut self, e: &cs::Event, done: bool, out: &mut Vec<Event>) -> Result<(), Error> {
        let d = e.decode_content_part()?;
        let (o, c) = d
            .output_index
            .zip(d.content_index)
            .ok_or(Bad("content part lacks indexes"))?;
        if self.skipped_content.contains(&(o, c)) {
            return Ok(());
        }
        let part = Part::parse(&d.part).ok_or(Bad("invalid content part"))?;
        if done && part.kind.is_empty() {
            for refusal in [false, true] {
                if let Some(&i) = self.by_content.get(&(o, c, refusal)) {
                    return self.close(i, out);
                }
            }
        }
        self.message_part(o, c, part, done, out)
    }
    fn message_part(
        &mut self,
        o: i64,
        c: i64,
        part: Part,
        done: bool,
        out: &mut Vec<Event>,
    ) -> Result<(), Error> {
        let refused = part.kind == "refusal";
        if !refused && part.kind != "output_text" {
            if self.skipped_content.insert((o, c)) {
                self.warn(WARNING_UNKNOWN_SERVER_TOOL, out)
            }
            return Ok(());
        }
        let i = self.text(o, c, refused, out);
        self.append(
            i,
            DeltaType::Text,
            if refused { &part.refusal } else { &part.text },
            true,
            out,
        );
        if done {
            self.close(i, out)?
        }
        Ok(())
    }
    fn item(&mut self, e: &cs::Event, done: bool, out: &mut Vec<Event>) -> Result<(), Error> {
        let d = e.decode_output_item()?;
        let o = d
            .output_index
            .filter(|_| !d.item.is_empty())
            .ok_or(Bad("output item lacks index or item"))?;
        let item = Item::parse(&d.item).ok_or(Bad("invalid output item"))?;
        if self.skipped.contains(&o) {
            return Ok(());
        }
        let i = match item.kind.as_str() {
            "reasoning" => {
                let i = self.thinking(o, item.id, out);
                let b = &mut self.blocks[i];
                if !item.encrypted.is_empty() {
                    b.replay.encrypted_content = item.encrypted
                }
                if !done || b.closed {
                    return Ok(());
                }
                if b.value.thinking.is_empty() {
                    for (n, s) in item.summary.iter().enumerate() {
                        if n > 0 {
                            self.append(i, DeltaType::Thinking, "\n\n", false, out)
                        }
                        self.append(i, DeltaType::Thinking, s, false, out)
                    }
                } else {
                    self.append(
                        i,
                        DeltaType::Thinking,
                        &item.summary.join("\n\n"),
                        true,
                        out,
                    )
                }
                i
            }
            "function_call" => {
                let i = if let Some(&i) = self.by_output.get(&o) {
                    let b = &mut self.blocks[i].value;
                    if b.id.is_empty() {
                        b.id = item.call_id
                    }
                    if b.name.is_empty() {
                        b.name = item.name
                    }
                    i
                } else {
                    if item.call_id.is_empty() || item.name.is_empty() {
                        return Err(Bad("function call lacks id or name"));
                    }
                    let i = self.open(
                        ContentBlock::tool(BlockType::ToolUse, &item.call_id, item.name),
                        o,
                        out,
                    );
                    self.by_output.insert(o, i);
                    self.by_call.insert(item.call_id, i);
                    self.semantic = true;
                    self.tool_use = true;
                    i
                };
                self.append(i, DeltaType::InputJson, &item.arguments, true, out);
                i
            }
            "message" => {
                if done {
                    for (c, part) in item.content.into_iter().enumerate() {
                        self.message_part(o, c as i64, part, true, out)?
                    }
                    for i in 0..self.blocks.len() {
                        let b = &self.blocks[i];
                        if b.output == o && b.value.r#type == BlockType::Text {
                            self.close(i, out)?
                        }
                    }
                }
                return Ok(());
            }
            "web_search_call" => {
                let i = if let Some(&i) = self.by_output.get(&o) {
                    i
                } else {
                    let source = if item.id.is_empty() {
                        format!("web_search_{o}")
                    } else {
                        item.id
                    };
                    let id = translate::server_tool_use_id(&source);
                    let i = self.open(
                        ContentBlock::tool(BlockType::ServerToolUse, &id, "web_search"),
                        o,
                        out,
                    );
                    self.blocks[i].replay.id = id;
                    self.by_output.insert(o, i);
                    self.semantic = true;
                    i
                };
                if !done || self.blocks[i].closed {
                    return Ok(());
                }
                if let Some((input, lossy)) = payload::web_search(&item.action) {
                    self.blocks[i].input = input.clone();
                    out.push(Event::ContentDelta(i, DeltaType::InputJson, input));
                    if lossy {
                        self.warn(WARNING_WEB_SEARCH_ACTION, out)
                    }
                } else {
                    self.warn(WARNING_WEB_SEARCH_ACTION, out);
                    self.blocks[i].input = "{}".into()
                }
                i
            }
            _ => {
                self.skipped.insert(o);
                self.warn(WARNING_UNKNOWN_SERVER_TOOL, out);
                return Ok(());
            }
        };
        if done {
            self.close(i, out)?
        }
        Ok(())
    }

    fn close(&mut self, i: usize, out: &mut Vec<Event>) -> Result<(), Error> {
        let b = &mut self.blocks[i];
        if b.closed {
            return Ok(());
        }
        match b.value.r#type {
            BlockType::Text => {}
            BlockType::Thinking => {
                let sig = translate::encode_reasoning_signature(&b.replay)
                    .ok_or(Error::MissingReasoningSignature)?;
                b.value.signature = sig.clone();
                self.semantic = true;
                out.push(Event::ContentDelta(i, DeltaType::Signature, sig))
            }
            BlockType::ToolUse | BlockType::ServerToolUse => {
                if b.input.is_empty() {
                    b.input = "{}".into()
                }
                if !valid_object(&b.input) {
                    return Err(Bad(if b.value.r#type == BlockType::ToolUse {
                        "function arguments are not a JSON object"
                    } else {
                        "server-tool input is not a JSON object"
                    }));
                }
                b.value.input = Raw::new_unchecked(std::mem::take(&mut b.input));
            }
        }
        b.closed = true;
        out.push(Event::ContentStop(i));
        Ok(())
    }
    fn fail(&mut self, message: String, out: &mut Vec<Event>) -> Result<(), Error> {
        for (i, b) in self.blocks.iter_mut().enumerate() {
            if !b.closed {
                b.closed = true;
                out.push(Event::ContentStop(i))
            }
        }
        let err = Error::UpstreamFailed(message);
        self.final_err = Some(err.clone());
        Err(err)
    }
    fn finish(&mut self, typ: &str, response: Response, out: &mut Vec<Event>) -> Result<(), Error> {
        if typ == "response.failed" {
            return self.fail(
                if response.message.is_empty() {
                    "upstream response failed".into()
                } else {
                    response.message
                },
                out,
            );
        }
        let incomplete = typ == "response.incomplete";
        for i in 0..self.blocks.len() {
            let b = &mut self.blocks[i];
            if incomplete
                && !b.closed
                && b.value.r#type == BlockType::ToolUse
                && !valid_object(&b.input)
            {
                // Partial arguments have already streamed, but cannot form a buffered JSON object.
                b.incomplete = true;
                b.closed = true;
                out.push(Event::ContentStop(i))
            } else {
                self.close(i, out)?
            }
        }
        if !self.semantic && !incomplete {
            return Err(Error::EmptyCompletion);
        }
        let usage = response.usage(incomplete)?;
        let stop_reason = if incomplete {
            if response.reason == "content_filter" {
                StopReason::Refusal
            } else {
                StopReason::MaxTokens
            }
        } else if self.refusal {
            StopReason::Refusal
        } else if self.tool_use {
            StopReason::ToolUse
        } else {
            StopReason::EndTurn
        };
        let t = Terminal {
            stop_reason,
            usage,
            response_id: response.id,
            stop_sequence: String::new(),
        };
        self.terminal = Some(t.clone());
        out.push(Event::Terminal(t));
        Ok(())
    }
}
fn valid_object(s: &str) -> bool {
    let s = s.trim();
    s.starts_with('{') && json::is_valid(s)
}
