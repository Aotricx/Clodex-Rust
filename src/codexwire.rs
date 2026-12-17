//! Port of Go package `internal/codexwire`: the concrete ChatGPT Codex Responses request wire.
//!
//! Every type has a `to_json` producing a [`json::Value`] whose encoding with
//! [`json::to_string`] is byte-identical to Go's `json.Marshal` of the Go type (field order,
//! `omitempty` rules, nil slices as `[]`, nil raw JSON as `null`, sorted map keys).

use crate::json::{self, Map, Raw, Value};
use std::collections::BTreeMap;

const REASONING_ENCRYPTED_CONTENT: &str = "reasoning.encrypted_content";

/// Go marshals a nil `json.RawMessage` as `null`.
fn raw_value(raw: &Raw) -> Value {
    if raw.is_empty() {
        Value::Null
    } else {
        Value::Raw(raw.clone())
    }
}

fn typed(kind: &str) -> Map {
    let mut map = Map::new();
    map.insert("type", kind);
    map
}

/// The Responses `input_image` detail value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImageDetail {
    Auto,
    Low,
    High,
    Original,
}

impl ImageDetail {
    pub fn as_str(self) -> &'static str {
        match self {
            ImageDetail::Auto => "auto",
            ImageDetail::Low => "low",
            ImageDetail::High => "high",
            ImageDetail::Original => "original",
        }
    }
}

/// The proven Responses text verbosity value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verbosity {
    Low,
    Medium,
    High,
}

impl Verbosity {
    pub fn as_str(self) -> &'static str {
        match self {
            Verbosity::Low => "low",
            Verbosity::Medium => "medium",
            Verbosity::High => "high",
        }
    }
}

/// Proven Responses text output controls.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct TextControls {
    /// `None` is Go's empty Verbosity (omitted).
    pub verbosity: Option<Verbosity>,
    pub format: Option<JsonSchemaFormat>,
}

impl TextControls {
    pub fn to_json(&self) -> Value {
        let mut map = Map::new();
        if let Some(verbosity) = self.verbosity {
            map.insert("verbosity", verbosity.as_str());
        }
        if let Some(format) = &self.format {
            map.insert("format", format.to_json());
        }
        Value::Object(map)
    }
}

/// Requests output matching a JSON schema.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct JsonSchemaFormat {
    pub strict: bool,
    pub schema: Raw,
}

impl JsonSchemaFormat {
    pub fn to_json(&self) -> Value {
        let mut map = typed("json_schema");
        map.insert("strict", self.strict);
        map.insert("schema", raw_value(&self.schema));
        map.insert("name", "codex_output_schema");
        Value::Object(map)
    }
}

/// Message content in request history.
#[derive(Clone, Debug, PartialEq)]
pub enum ContentItem {
    InputText(InputText),
    InputImage(InputImage),
    InputAudio(InputAudio),
    InputFile(InputFile),
    OutputText(OutputText),
}

impl ContentItem {
    pub fn to_json(&self) -> Value {
        match self {
            ContentItem::InputText(item) => item.to_json(),
            ContentItem::InputImage(item) => item.to_json(),
            ContentItem::InputAudio(item) => item.to_json(),
            ContentItem::InputFile(item) => item.to_json(),
            ContentItem::OutputText(item) => item.to_json(),
        }
    }
}

/// One reasoning summary part.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReasoningSummary {
    SummaryText(SummaryText),
}

impl ReasoningSummary {
    pub fn to_json(&self) -> Value {
        match self {
            ReasoningSummary::SummaryText(item) => item.to_json(),
        }
    }
}

/// Raw reasoning content retained in request history.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReasoningContent {
    ReasoningText(ReasoningText),
}

impl ReasoningContent {
    pub fn to_json(&self) -> Value {
        match self {
            ReasoningContent::ReasoningText(item) => item.to_json(),
        }
    }
}

/// The `function_call_output` output wire value.
#[derive(Clone, Debug, PartialEq)]
pub enum FunctionOutput {
    /// Serializes as the plain string form (Go `FunctionOutputText`).
    Text(String),
    /// Serializes as the ordered structured output array (Go `FunctionOutputContent`).
    Content(Vec<FunctionOutputContentItem>),
}

impl FunctionOutput {
    pub fn to_json(&self) -> Value {
        match self {
            FunctionOutput::Text(text) => text.as_str().into(),
            FunctionOutput::Content(items) => Value::Array(
                items
                    .iter()
                    .map(FunctionOutputContentItem::to_json)
                    .collect(),
            ),
        }
    }
}

/// Structured function result content.
#[derive(Clone, Debug, PartialEq)]
pub enum FunctionOutputContentItem {
    InputText(InputText),
    InputImage(InputImage),
    InputAudio(InputAudio),
    InputFile(InputFile),
    EncryptedContent(EncryptedContent),
}

impl FunctionOutputContentItem {
    pub fn to_json(&self) -> Value {
        match self {
            FunctionOutputContentItem::InputText(item) => item.to_json(),
            FunctionOutputContentItem::InputImage(item) => item.to_json(),
            FunctionOutputContentItem::InputAudio(item) => item.to_json(),
            FunctionOutputContentItem::InputFile(item) => item.to_json(),
            FunctionOutputContentItem::EncryptedContent(item) => item.to_json(),
        }
    }
}

/// One ordered item in the stateless Responses history replay.
#[derive(Clone, Debug, PartialEq)]
pub enum InputItem {
    AdditionalTools(AdditionalTools),
    Message(Message),
    Reasoning(ReasoningItem),
    FunctionCall(FunctionCall),
    FunctionCallOutput(FunctionCallOutput),
    WebSearchCall(WebSearchCall),
}

impl InputItem {
    pub fn to_json(&self) -> Value {
        match self {
            InputItem::AdditionalTools(item) => item.to_json(),
            InputItem::Message(item) => item.to_json(),
            InputItem::Reasoning(item) => item.to_json(),
            InputItem::FunctionCall(item) => item.to_json(),
            InputItem::FunctionCallOutput(item) => item.to_json(),
            InputItem::WebSearchCall(item) => item.to_json(),
        }
    }
}

/// The Responses Lite developer-prefix tool item.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct AdditionalTools {
    pub role: String,
    pub tools: Vec<Tool>,
}

impl AdditionalTools {
    pub fn to_json(&self) -> Value {
        let mut map = typed("additional_tools");
        map.insert("role", self.role.as_str());
        map.insert(
            "tools",
            Value::Array(self.tools.iter().map(Tool::to_json).collect()),
        );
        Value::Object(map)
    }
}

/// A user, developer, or assistant history message.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Message {
    pub role: String,
    pub content: Vec<ContentItem>,
}

impl Message {
    pub fn to_json(&self) -> Value {
        let mut map = typed("message");
        map.insert("role", self.role.as_str());
        map.insert(
            "content",
            Value::Array(self.content.iter().map(ContentItem::to_json).collect()),
        );
        Value::Object(map)
    }
}

/// User or developer text content.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InputText {
    pub text: String,
}

impl InputText {
    pub fn to_json(&self) -> Value {
        let mut map = typed("input_text");
        map.insert("text", self.text.as_str());
        Value::Object(map)
    }
}

/// URL or data-URL image content.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InputImage {
    pub image_url: String,
    /// `None` is Go's empty ImageDetail (omitted).
    pub detail: Option<ImageDetail>,
}

impl InputImage {
    pub fn to_json(&self) -> Value {
        let mut map = typed("input_image");
        map.insert("image_url", self.image_url.as_str());
        if let Some(detail) = self.detail {
            map.insert("detail", detail.as_str());
        }
        Value::Object(map)
    }
}

/// Inline audio in user messages and function results.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InputAudio {
    pub audio_url: String,
}

impl InputAudio {
    pub fn to_json(&self) -> Value {
        let mut map = typed("input_audio");
        map.insert("audio_url", self.audio_url.as_str());
        Value::Object(map)
    }
}

/// PDF or other document content on the Responses wire.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InputFile {
    pub filename: String,
    pub file_data: String,
    pub file_url: String,
}

impl InputFile {
    pub fn to_json(&self) -> Value {
        let mut map = typed("input_file");
        for (key, value) in [
            ("filename", &self.filename),
            ("file_data", &self.file_data),
            ("file_url", &self.file_url),
        ] {
            if !value.is_empty() {
                map.insert(key, value.as_str());
            }
        }
        Value::Object(map)
    }
}

/// Assistant text retained in request history.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OutputText {
    pub text: String,
}

impl OutputText {
    pub fn to_json(&self) -> Value {
        let mut map = typed("output_text");
        map.insert("text", self.text.as_str());
        Value::Object(map)
    }
}

/// Text within a reasoning item's summary.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SummaryText {
    pub text: String,
}

impl SummaryText {
    pub fn to_json(&self) -> Value {
        let mut map = typed("summary_text");
        map.insert("text", self.text.as_str());
        Value::Object(map)
    }
}

/// Optional raw reasoning retained by the Responses API.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReasoningText {
    pub text: String,
}

impl ReasoningText {
    pub fn to_json(&self) -> Value {
        let mut map = typed("reasoning_text");
        map.insert("text", self.text.as_str());
        Value::Object(map)
    }
}

/// Preserves reasoning continuity across stateless requests.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReasoningItem {
    pub summary: Vec<ReasoningSummary>,
    pub content: Vec<ReasoningContent>,
    pub encrypted_content: Option<String>,
}

impl ReasoningItem {
    pub fn to_json(&self) -> Value {
        let mut map = typed("reasoning");
        map.insert(
            "summary",
            Value::Array(self.summary.iter().map(ReasoningSummary::to_json).collect()),
        );
        if !self.content.is_empty() {
            map.insert(
                "content",
                Value::Array(self.content.iter().map(ReasoningContent::to_json).collect()),
            );
        }
        map.insert("encrypted_content", self.encrypted_content.as_deref());
        Value::Object(map)
    }
}

/// An assistant function invocation retained in history.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FunctionCall {
    pub name: String,
    pub arguments: String,
    pub call_id: String,
}

impl FunctionCall {
    pub fn to_json(&self) -> Value {
        let mut map = typed("function_call");
        map.insert("name", self.name.as_str());
        map.insert("arguments", self.arguments.as_str());
        map.insert("call_id", self.call_id.as_str());
        Value::Object(map)
    }
}

/// A tool result retained in history.
#[derive(Clone, Debug, PartialEq)]
pub struct FunctionCallOutput {
    pub call_id: String,
    pub output: FunctionOutput,
}

impl FunctionCallOutput {
    pub fn to_json(&self) -> Value {
        let mut map = typed("function_call_output");
        map.insert("call_id", self.call_id.as_str());
        map.insert("output", self.output.to_json());
        Value::Object(map)
    }
}

/// Encrypted structured function output content.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EncryptedContent {
    pub encrypted_content: String,
}

impl EncryptedContent {
    pub fn to_json(&self) -> Value {
        let mut map = typed("encrypted_content");
        map.insert("encrypted_content", self.encrypted_content.as_str());
        Value::Object(map)
    }
}

/// An assistant-hosted web search retained in request history.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WebSearchCall {
    pub id: String,
    pub status: String,
    pub action: WebSearchAction,
}

impl WebSearchCall {
    pub fn to_json(&self) -> Value {
        let mut map = typed("web_search_call");
        map.insert("id", self.id.as_str());
        map.insert("status", self.status.as_str());
        map.insert("action", self.action.to_json());
        Value::Object(map)
    }
}

/// The search action carried by a `web_search_call` item.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WebSearchAction {
    pub r#type: String,
    pub query: String,
}

impl WebSearchAction {
    pub fn to_json(&self) -> Value {
        let mut map = typed(&self.r#type);
        map.insert("query", self.query.as_str());
        Value::Object(map)
    }
}

/// One tool definition sent to the Responses endpoint.
#[derive(Clone, Debug, PartialEq)]
pub enum Tool {
    Function(FunctionTool),
    WebSearch(WebSearchTool),
}

impl Tool {
    pub fn to_json(&self) -> Value {
        match self {
            Tool::Function(tool) => tool.to_json(),
            Tool::WebSearch(tool) => tool.to_json(),
        }
    }
}

/// One Responses function definition.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FunctionTool {
    pub name: String,
    pub description: String,
    pub strict: bool,
    pub parameters: Raw,
}

impl FunctionTool {
    pub fn to_json(&self) -> Value {
        let mut map = typed("function");
        map.insert("name", self.name.as_str());
        map.insert("description", self.description.as_str());
        map.insert("strict", self.strict);
        map.insert("parameters", raw_value(&self.parameters));
        Value::Object(map)
    }
}

/// The backend-hosted web search tool. Unsupported Anthropic server-tool controls are
/// warning-accounted before this wire type is built.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WebSearchTool {
    pub external_web_access: Option<bool>,
    pub allowed_domains: Vec<String>,
    pub search_content_types: Vec<String>,
}

impl WebSearchTool {
    pub fn to_json(&self) -> Value {
        let mut map = typed("web_search");
        if let Some(access) = self.external_web_access {
            map.insert("external_web_access", access);
        }
        if !self.allowed_domains.is_empty() {
            let domains: Vec<Value> = self
                .allowed_domains
                .iter()
                .map(|d| d.as_str().into())
                .collect();
            map.insert(
                "filters",
                json::obj([("allowed_domains", Value::Array(domains))]),
            );
        }
        if !self.search_content_types.is_empty() {
            let types: Vec<Value> = self
                .search_content_types
                .iter()
                .map(|t| t.as_str().into())
                .collect();
            map.insert("search_content_types", Value::Array(types));
        }
        Value::Object(map)
    }
}

/// A string tool choice accepted by the Codex backend.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ToolChoiceMode {
    Auto,
    None,
    Required,
}

impl ToolChoiceMode {
    pub fn as_str(self) -> &'static str {
        match self {
            ToolChoiceMode::Auto => "auto",
            ToolChoiceMode::None => "none",
            ToolChoiceMode::Required => "required",
        }
    }
}

/// One live-proven Responses tool-selection form.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ToolChoice {
    Mode(ToolChoiceMode),
    /// Forces one named function tool.
    Function(FunctionToolChoice),
    /// Forces the registered backend web-search tool. This is the only named hosted-tool form
    /// proven to work on the ChatGPT Codex backend.
    WebSearch(WebSearchToolChoice),
}

impl ToolChoice {
    pub fn to_json(&self) -> Value {
        match self {
            ToolChoice::Mode(mode) => mode.as_str().into(),
            ToolChoice::Function(choice) => choice.to_json(),
            ToolChoice::WebSearch(choice) => choice.to_json(),
        }
    }
}

/// Forces one named function tool.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FunctionToolChoice {
    pub name: String,
}

impl FunctionToolChoice {
    pub fn to_json(&self) -> Value {
        let mut map = typed("function");
        map.insert("name", self.name.as_str());
        Value::Object(map)
    }
}

/// Forces the registered backend web-search tool.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WebSearchToolChoice;

impl WebSearchToolChoice {
    pub fn to_json(&self) -> Value {
        Value::Raw(Raw::new_unchecked(
            r#"{"type":"allowed_tools","mode":"required","tools":[{"type":"web_search"}]}"#,
        ))
    }
}

/// Which turns Responses Lite may reason across.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReasoningContext {
    AllTurns,
}

impl ReasoningContext {
    pub fn as_str(self) -> &'static str {
        match self {
            ReasoningContext::AllTurns => "all_turns",
        }
    }
}

/// Backend reasoning effort and summary generation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Reasoning {
    pub effort: String,
    pub summary: String,
    /// `None` is Go's empty ReasoningContext (omitted).
    pub context: Option<ReasoningContext>,
}

impl Reasoning {
    pub fn to_json(&self) -> Value {
        let mut map = Map::new();
        if !self.effort.is_empty() {
            map.insert("effort", self.effort.as_str());
        }
        if !self.summary.is_empty() {
            map.insert("summary", self.summary.as_str());
        }
        if let Some(context) = self.context {
            map.insert("context", context.as_str());
        }
        Value::Object(map)
    }
}

/// The one concrete ChatGPT Codex Responses request. Store, stream and include are fixed by
/// [`Request::to_json`] to their pinned Codex values.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Request {
    pub model: String,
    pub instructions: String,
    pub input: Vec<InputItem>,
    /// `None` omits `tools` (Go nil slice); `Some(vec![])` sends `[]`.
    pub tools: Option<Vec<Tool>>,
    /// `None` sends `"auto"`.
    pub tool_choice: Option<ToolChoice>,
    pub parallel_tool_calls: bool,
    pub reasoning: Option<Reasoning>,
    /// Retained as input compatibility but deliberately ignored: Clodex always consumes
    /// upstream SSE, including for buffered Anthropic calls.
    pub stream: bool,
    pub service_tier: String,
    pub prompt_cache_key: String,
    pub text: Option<TextControls>,
    /// `None` omits `client_metadata`; keys are emitted sorted like a Go map.
    pub client_metadata: Option<BTreeMap<String, String>>,
}

impl Request {
    /// Fixes ChatGPT-only invariants and preserves the pinned field order.
    pub fn to_json(&self) -> Value {
        let mut map = Map::new();
        map.insert("model", self.model.as_str());
        if !self.instructions.is_empty() {
            map.insert("instructions", self.instructions.as_str());
        }
        map.insert(
            "input",
            Value::Array(self.input.iter().map(InputItem::to_json).collect()),
        );
        if let Some(tools) = &self.tools {
            map.insert(
                "tools",
                Value::Array(tools.iter().map(Tool::to_json).collect()),
            );
        }
        let tool_choice = match &self.tool_choice {
            Some(choice) => choice.to_json(),
            None => ToolChoiceMode::Auto.as_str().into(),
        };
        map.insert("tool_choice", tool_choice);
        map.insert("parallel_tool_calls", self.parallel_tool_calls);
        map.insert("reasoning", self.reasoning.as_ref().map(Reasoning::to_json));
        map.insert("store", false);
        map.insert("stream", true);
        let include: Vec<Value> = if self.reasoning.is_some() {
            vec![REASONING_ENCRYPTED_CONTENT.into()]
        } else {
            Vec::new()
        };
        map.insert("include", Value::Array(include));
        if !self.service_tier.is_empty() {
            map.insert("service_tier", self.service_tier.as_str());
        }
        if !self.prompt_cache_key.is_empty() {
            map.insert("prompt_cache_key", self.prompt_cache_key.as_str());
        }
        if let Some(text) = &self.text {
            map.insert("text", text.to_json());
        }
        if let Some(metadata) = &self.client_metadata {
            let entries: Map = metadata
                .iter()
                .map(|(key, value)| (key.clone(), Value::from(value.as_str())))
                .collect();
            map.insert("client_metadata", Value::Object(entries));
        }
        Value::Object(map)
    }

    /// Go `json.Marshal(request)`.
    pub fn marshal(&self) -> String {
        json::to_string(&self.to_json())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw(text: &str) -> Raw {
        Raw::new(text).expect("valid raw JSON")
    }

    fn text(text: &str) -> InputText {
        InputText {
            text: text.to_string(),
        }
    }

    #[test]
    fn request_marshal_json_golden() {
        let req = Request {
            model: "gpt-5.4-mini".into(),
            instructions: "Answer precisely.".into(),
            parallel_tool_calls: true,
            reasoning: Some(Reasoning {
                effort: "low".into(),
                summary: "auto".into(),
                context: None,
            }),
            tools: Some(vec![]),
            stream: true,
            service_tier: "priority".into(),
            prompt_cache_key: "thread-123".into(),
            ..Request::default()
        };
        let want = r#"{"model":"gpt-5.4-mini","instructions":"Answer precisely.","input":[],"tools":[],"tool_choice":"auto","parallel_tool_calls":true,"reasoning":{"effort":"low","summary":"auto"},"store":false,"stream":true,"include":["reasoning.encrypted_content"],"service_tier":"priority","prompt_cache_key":"thread-123"}"#;
        assert_eq!(req.marshal(), want);
    }

    #[test]
    fn request_marshal_json_responses_lite() {
        let tool = FunctionTool {
            name: "lookup".into(),
            description: "Look up a value.".into(),
            strict: false,
            parameters: raw(r#"{"type":"object","properties":{}}"#),
        };
        let req = Request {
            model: "gpt-5.6-sol".into(),
            input: vec![
                InputItem::AdditionalTools(AdditionalTools {
                    role: "developer".into(),
                    tools: vec![Tool::Function(tool)],
                }),
                InputItem::Message(Message {
                    role: "developer".into(),
                    content: vec![ContentItem::InputText(text("Use the provided tool."))],
                }),
                InputItem::Message(Message {
                    role: "user".into(),
                    content: vec![ContentItem::InputText(text("Find it."))],
                }),
            ],
            reasoning: Some(Reasoning {
                effort: "max".into(),
                summary: "auto".into(),
                context: Some(ReasoningContext::AllTurns),
            }),
            stream: true,
            prompt_cache_key: "thread-lite".into(),
            ..Request::default()
        };
        let want = r#"{"model":"gpt-5.6-sol","input":[{"type":"additional_tools","role":"developer","tools":[{"type":"function","name":"lookup","description":"Look up a value.","strict":false,"parameters":{"type":"object","properties":{}}}]},{"type":"message","role":"developer","content":[{"type":"input_text","text":"Use the provided tool."}]},{"type":"message","role":"user","content":[{"type":"input_text","text":"Find it."}]}],"tool_choice":"auto","parallel_tool_calls":false,"reasoning":{"effort":"max","summary":"auto","context":"all_turns"},"store":false,"stream":true,"include":["reasoning.encrypted_content"],"prompt_cache_key":"thread-lite"}"#;
        assert_eq!(req.marshal(), want);
    }

    #[test]
    fn request_marshal_json_preserves_full_history() {
        let req = Request {
            model: "gpt-5.4".into(),
            instructions: "Use tools when needed.".into(),
            input: vec![
                InputItem::Message(Message {
                    role: "user".into(),
                    content: vec![
                        ContentItem::InputText(text("Inspect this.")),
                        ContentItem::InputImage(InputImage {
                            image_url: "https://example.test/image.png".into(),
                            detail: Some(ImageDetail::High),
                        }),
                    ],
                }),
                InputItem::Message(Message {
                    role: "assistant".into(),
                    content: vec![ContentItem::OutputText(OutputText {
                        text: "I will inspect it.".into(),
                    })],
                }),
                InputItem::Reasoning(ReasoningItem {
                    summary: vec![ReasoningSummary::SummaryText(SummaryText {
                        text: "Checked image.".into(),
                    })],
                    content: vec![ReasoningContent::ReasoningText(ReasoningText {
                        text: "Visual evidence.".into(),
                    })],
                    encrypted_content: Some("encrypted-reasoning".into()),
                }),
                InputItem::FunctionCall(FunctionCall {
                    name: "lookup".into(),
                    arguments: r#"{"query":"release"}"#.into(),
                    call_id: "call-1".into(),
                }),
                InputItem::FunctionCallOutput(FunctionCallOutput {
                    call_id: "call-1".into(),
                    output: FunctionOutput::Text("Go 1.26".into()),
                }),
            ],
            tools: Some(vec![Tool::Function(FunctionTool {
                name: "lookup".into(),
                description: "Look up a release.".into(),
                strict: true,
                parameters: raw(
                    r#"{"type":"object","properties":{"query":{"type":"string"}},"required":["query"],"additionalProperties":false}"#,
                ),
            })]),
            parallel_tool_calls: true,
            reasoning: Some(Reasoning {
                effort: "high".into(),
                summary: "detailed".into(),
                context: None,
            }),
            stream: false,
            prompt_cache_key: "thread-456".into(),
            ..Request::default()
        };
        let want = r#"{"model":"gpt-5.4","instructions":"Use tools when needed.","input":[{"type":"message","role":"user","content":[{"type":"input_text","text":"Inspect this."},{"type":"input_image","image_url":"https://example.test/image.png","detail":"high"}]},{"type":"message","role":"assistant","content":[{"type":"output_text","text":"I will inspect it."}]},{"type":"reasoning","summary":[{"type":"summary_text","text":"Checked image."}],"content":[{"type":"reasoning_text","text":"Visual evidence."}],"encrypted_content":"encrypted-reasoning"},{"type":"function_call","name":"lookup","arguments":"{\"query\":\"release\"}","call_id":"call-1"},{"type":"function_call_output","call_id":"call-1","output":"Go 1.26"}],"tools":[{"type":"function","name":"lookup","description":"Look up a release.","strict":true,"parameters":{"type":"object","properties":{"query":{"type":"string"}},"required":["query"],"additionalProperties":false}}],"tool_choice":"auto","parallel_tool_calls":true,"reasoning":{"effort":"high","summary":"detailed"},"store":false,"stream":true,"include":["reasoning.encrypted_content"],"prompt_cache_key":"thread-456"}"#;
        assert_eq!(req.marshal(), want);
    }

    #[test]
    fn request_marshal_json_tool_choices_and_fixed_streaming_transport() {
        let tests = [
            ("default auto", None, r#""auto""#),
            (
                "none",
                Some(ToolChoice::Mode(ToolChoiceMode::None)),
                r#""none""#,
            ),
            (
                "required",
                Some(ToolChoice::Mode(ToolChoiceMode::Required)),
                r#""required""#,
            ),
            (
                "named function",
                Some(ToolChoice::Function(FunctionToolChoice {
                    name: "lookup".into(),
                })),
                r#"{"type":"function","name":"lookup"}"#,
            ),
            (
                "named web search",
                Some(ToolChoice::WebSearch(WebSearchToolChoice)),
                r#"{"type":"allowed_tools","mode":"required","tools":[{"type":"web_search"}]}"#,
            ),
        ];
        for (name, choice, want) in tests {
            let got = Request {
                model: "gpt-5.4-mini".into(),
                tool_choice: choice,
                stream: false,
                ..Request::default()
            }
            .marshal();
            let fields = json::split_object(&got).unwrap().unwrap();
            let field = |key: &str| {
                fields
                    .iter()
                    .find(|(k, _)| k == key)
                    .map(|(_, v)| v.as_str().to_string())
            };
            assert_eq!(
                field("tool_choice").as_deref(),
                Some(want),
                "{name}: tool_choice"
            );
            assert_eq!(field("stream").as_deref(), Some("true"), "{name}: stream");
        }
    }

    #[test]
    fn request_marshal_json_web_search_call() {
        let got = json::to_string(
            &WebSearchCall {
                id: "ws_1".into(),
                status: "completed".into(),
                action: WebSearchAction {
                    r#type: "search".into(),
                    query: "golang".into(),
                },
            }
            .to_json(),
        );
        assert_eq!(
            got,
            r#"{"type":"web_search_call","id":"ws_1","status":"completed","action":{"type":"search","query":"golang"}}"#
        );
    }

    #[test]
    fn web_search_tool_marshal_json() {
        let tool = WebSearchTool {
            external_web_access: Some(true),
            allowed_domains: vec!["example.com".into()],
            search_content_types: vec!["text".into(), "image".into()],
        };
        assert_eq!(
            json::to_string(&tool.to_json()),
            r#"{"type":"web_search","external_web_access":true,"filters":{"allowed_domains":["example.com"]},"search_content_types":["text","image"]}"#
        );
    }

    #[test]
    fn function_call_output_marshal_json_forms() {
        let tests = [
            (
                "plain text",
                FunctionOutput::Text("ok".into()),
                r#"{"type":"function_call_output","call_id":"call-1","output":"ok"}"#,
            ),
            (
                "ordered structured content",
                FunctionOutput::Content(vec![
                    FunctionOutputContentItem::InputText(text("before")),
                    FunctionOutputContentItem::InputImage(InputImage {
                        image_url: "data:image/png;base64,AAAA".into(),
                        detail: Some(ImageDetail::Low),
                    }),
                    FunctionOutputContentItem::EncryptedContent(EncryptedContent {
                        encrypted_content: "ciphertext".into(),
                    }),
                    FunctionOutputContentItem::InputText(text("after")),
                ]),
                r#"{"type":"function_call_output","call_id":"call-1","output":[{"type":"input_text","text":"before"},{"type":"input_image","image_url":"data:image/png;base64,AAAA","detail":"low"},{"type":"encrypted_content","encrypted_content":"ciphertext"},{"type":"input_text","text":"after"}]}"#,
            ),
        ];
        for (name, output, want) in tests {
            let got = json::to_string(
                &FunctionCallOutput {
                    call_id: "call-1".into(),
                    output,
                }
                .to_json(),
            );
            assert_eq!(got, want, "{name}");
        }
    }

    #[test]
    fn request_marshal_json_proven_output_controls() {
        let req = Request {
            model: "gpt-5.4".into(),
            input: vec![],
            tools: Some(vec![]),
            stream: true,
            text: Some(TextControls {
                verbosity: Some(Verbosity::High),
                format: Some(JsonSchemaFormat {
                    strict: true,
                    schema: raw(
                        r#"{"type":"object","properties":{"answer":{"type":"string"}},"required":["answer"],"additionalProperties":false}"#,
                    ),
                }),
            }),
            client_metadata: Some(BTreeMap::from([
                ("thread_id".to_string(), "thread-789".to_string()),
                ("session_id".to_string(), "session-789".to_string()),
            ])),
            ..Request::default()
        };
        let got = req.marshal();
        let want = r#"{"model":"gpt-5.4","input":[],"tools":[],"tool_choice":"auto","parallel_tool_calls":false,"reasoning":null,"store":false,"stream":true,"include":[],"text":{"verbosity":"high","format":{"type":"json_schema","strict":true,"schema":{"type":"object","properties":{"answer":{"type":"string"}},"required":["answer"],"additionalProperties":false},"name":"codex_output_schema"}},"client_metadata":{"session_id":"session-789","thread_id":"thread-789"}}"#;
        assert_eq!(got, want);

        let fields = json::split_object(&got).unwrap().unwrap();
        for unsupported in [
            "temperature",
            "top_p",
            "stop",
            "max_output_tokens",
            "metadata",
            "previous_response_id",
        ] {
            assert!(
                !fields.iter().any(|(k, _)| k == unsupported),
                "unsupported field {unsupported:?} was serialized"
            );
        }
        let mut got_fields: Vec<&str> = fields.iter().map(|(k, _)| k.as_str()).collect();
        got_fields.sort_unstable();
        assert_eq!(
            got_fields,
            [
                "client_metadata",
                "include",
                "input",
                "model",
                "parallel_tool_calls",
                "reasoning",
                "store",
                "stream",
                "text",
                "tool_choice",
                "tools"
            ]
        );
    }

    #[test]
    fn marshal_escapes_html_and_compacts_raw_like_go() {
        let req = Request {
            model: "m<&>".into(),
            tools: Some(vec![Tool::Function(FunctionTool {
                name: "t".into(),
                description: "a < b && c\u{2028}".into(),
                strict: false,
                parameters: raw("{ \"x\" : \"<y>\" }"),
            })]),
            ..Request::default()
        };
        let got = req.marshal();
        assert!(got.starts_with(r#"{"model":"m\u003c\u0026\u003e","input":[],"tools":[{"type":"function","name":"t","description":"a \u003c b \u0026\u0026 c\u2028","strict":false,"parameters":{"x":"\u003cy\u003e"}}]"#), "{got}");
        let nil = json::to_string(&FunctionTool::default().to_json());
        assert_eq!(
            nil,
            r#"{"type":"function","name":"","description":"","strict":false,"parameters":null}"#
        );
    }
}
