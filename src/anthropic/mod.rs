//! Port of Go package `internal/anthropic`: the validated Anthropic Messages wire model used by
//! the proxy boundary.

mod decode;
mod goparse;
#[cfg(test)]
mod tests;

pub use decode::{decode_count_tokens_request, decode_request};
pub(crate) use goparse::quote as go_quote;

use crate::json::{self, Raw, Value};
use std::collections::BTreeMap;
use std::fmt;

/// One decoded Anthropic Messages request. Ordered content is represented by vectors; raw JSON
/// remains available wherever tolerant decoding may need a later translation warning.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct MessageRequest {
    pub model: String,
    pub max_tokens: i64,
    pub messages: Vec<Message>,
    pub system: Vec<ContentBlock>,
    pub tools: Vec<Tool>,
    /// Whether `tools` was present (Go: `Tools` is nil only when the field was absent; an empty
    /// array decodes to an empty non-nil slice, which translation forwards as `"tools":[]`).
    pub tools_present: bool,
    pub tool_choice: Option<ToolChoice>,
    pub thinking: Option<ThinkingConfig>,
    pub output_config: Option<OutputConfig>,
    pub stop_sequences: Vec<String>,
    pub temperature: Option<f64>,
    pub top_p: Option<f64>,
    pub stream: bool,
    pub metadata: Option<Metadata>,
    pub cache_control: Option<CacheControl>,
    /// Unknown top-level fields with their raw values (Go `map[string]json.RawMessage`).
    pub extra: BTreeMap<String, Raw>,
}

/// One user, assistant, or system turn.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Message {
    pub unknown_fields: usize,
    pub role: String,
    pub content: Vec<ContentBlock>,
    pub raw: Raw,
}

/// The ordered content union. Unknown and server-side variants retain their original `type` and
/// raw JSON so translation can map or warn later.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ContentBlock {
    pub unknown_fields: usize,
    pub r#type: String,
    pub text: Option<TextBlock>,
    pub image: Option<ImageBlock>,
    pub audio: Option<AudioBlock>,
    pub document: Option<DocumentBlock>,
    pub search_result: Option<SearchResultBlock>,
    pub tool_use: Option<ToolUseBlock>,
    pub tool_result: Option<ToolResultBlock>,
    pub thinking: Option<ThinkingBlock>,
    pub redacted_thinking: Option<RedactedThinkingBlock>,
    pub raw: Raw,
}

impl ContentBlock {
    /// Reports whether a block has no locally decoded semantic variant.
    pub fn unknown(&self) -> bool {
        self.text.is_none()
            && self.image.is_none()
            && self.audio.is_none()
            && self.document.is_none()
            && self.search_result.is_none()
            && self.tool_use.is_none()
            && self.tool_result.is_none()
            && self.thinking.is_none()
            && self.redacted_thinking.is_none()
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct TextBlock {
    pub text: String,
    pub cache_control: Option<CacheControl>,
}

/// The Clodex inline-audio extension for audio-capable models.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct AudioBlock {
    pub source: DocumentSource,
    pub cache_control: Option<CacheControl>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ImageBlock {
    pub source: ImageSource,
    pub cache_control: Option<CacheControl>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImageSource {
    pub unknown_fields: usize,
    pub r#type: String,
    pub media_type: String,
    pub data: String,
    pub url: String,
}

impl From<DocumentSource> for ImageSource {
    fn from(source: DocumentSource) -> Self {
        ImageSource {
            unknown_fields: source.unknown_fields,
            r#type: source.r#type,
            media_type: source.media_type,
            data: source.data,
            url: source.url,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct DocumentBlock {
    pub source: DocumentSource,
    pub title: String,
    pub cache_control: Option<CacheControl>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DocumentSource {
    pub unknown_fields: usize,
    pub r#type: String,
    pub media_type: String,
    pub data: String,
    pub url: String,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct SearchResultBlock {
    pub source: String,
    pub title: String,
    pub content: Vec<ContentBlock>,
    pub cache_control: Option<CacheControl>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ToolUseBlock {
    pub id: String,
    pub name: String,
    pub input: Raw,
    pub cache_control: Option<CacheControl>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ToolResultBlock {
    pub tool_use_id: String,
    /// `None` when the block had no `content` field.
    pub content: Option<Vec<ContentBlock>>,
    pub is_error: Option<bool>,
    pub cache_control: Option<CacheControl>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ThinkingBlock {
    pub thinking: String,
    pub signature: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RedactedThinkingBlock {
    pub data: String,
}

/// Either a decoded custom tool or an opaque server tool (`unknown`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Tool {
    pub unknown_fields: usize,
    pub r#type: String,
    pub name: String,
    pub description: String,
    pub input_schema: Raw,
    pub strict: bool,
    pub cache_control: Option<CacheControl>,
    pub unknown: bool,
    pub raw: Raw,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ToolChoice {
    pub unknown_fields: usize,
    pub r#type: String,
    pub name: String,
    pub disable_parallel_tool_use: Option<bool>,
    pub raw: Raw,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ThinkingConfig {
    pub unknown_fields: usize,
    pub r#type: String,
    pub budget_tokens: i64,
    pub display: String,
    pub raw: Raw,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct OutputConfig {
    pub unknown_fields: usize,
    pub effort: String,
    pub format: Option<JsonOutputFormat>,
    pub raw: Raw,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct JsonOutputFormat {
    pub unknown_fields: usize,
    pub schema: Raw,
    pub raw: Raw,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Metadata {
    pub user_id: String,
    pub raw: Raw,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct CacheControl {
    pub unknown_fields: usize,
    pub r#type: String,
    pub ttl: String,
    pub raw: Raw,
}

/// The Anthropic JSON error envelope.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ErrorResponse {
    pub r#type: String,
    pub error: ErrorDetail,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ErrorDetail {
    pub r#type: String,
    pub message: String,
}

impl ErrorResponse {
    /// Go `json.Marshal(ErrorResponse)`: `{"type":...,"error":{"type":...,"message":...}}`.
    pub fn to_json(&self) -> Value {
        json::obj([
            ("type", self.r#type.as_str().into()),
            (
                "error",
                json::obj([
                    ("type", self.error.r#type.as_str().into()),
                    ("message", self.error.message.as_str().into()),
                ]),
            ),
        ])
    }
}

/// A decoder/validation failure ready for an HTTP handler.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestError {
    pub status_code: u16,
    pub response: ErrorResponse,
}

impl fmt::Display for RequestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "anthropic request: {}", self.response.error.message)
    }
}

impl std::error::Error for RequestError {}
