//! Port of Go package `internal/translate`: converts validated Anthropic Messages requests into
//! the concrete ChatGPT Codex Responses wire protocol.

mod signature;
#[cfg(test)]
mod tests;

pub use signature::{ReasoningReplay, decode_reasoning_signature, encode_reasoning_signature};

use crate::anthropic::{self, CacheControl, ContentBlock, MessageRequest};
use crate::codexwire::{
    self, AdditionalTools, ContentItem, FunctionCall, FunctionCallOutput, FunctionOutput,
    FunctionOutputContentItem, FunctionTool, FunctionToolChoice, ImageDetail, InputAudio,
    InputFile, InputImage, InputItem, InputText, JsonSchemaFormat, OutputText, Reasoning,
    ReasoningContext, ReasoningItem, ReasoningSummary, SummaryText, TextControls, ToolChoice,
    ToolChoiceMode, WebSearchAction, WebSearchCall, WebSearchTool, WebSearchToolChoice,
};
use crate::crypto::Sha256;
use crate::encoding::{RAW_URL_ENCODING, hex_encode};
use crate::json::{self, Raw};
use crate::model::Selection;
use crate::unicode;
use std::collections::HashMap;
use std::fmt;

pub const WARNING_MAX_TOKENS_UNSUPPORTED: &str = "request.max_tokens_unsupported";
pub const WARNING_TEMPERATURE_UNSUPPORTED: &str = "request.temperature_unsupported";
pub const WARNING_TOP_P_UNSUPPORTED: &str = "request.top_p_unsupported";
pub const WARNING_METADATA_UNSUPPORTED: &str = "request.metadata_unsupported";
pub const WARNING_UNKNOWN_REQUEST_FIELD: &str = "request.unknown_field";
pub const WARNING_UNKNOWN_CONTENT_BLOCK: &str = "content.unknown_block";
pub const WARNING_UNKNOWN_CONTENT_FIELD: &str = "content.unknown_field";
pub const WARNING_UNKNOWN_IMAGE_SOURCE_FIELD: &str = "content.image.unknown_source_field";
pub const WARNING_UNKNOWN_TOOL: &str = "tool.unknown";
pub const WARNING_UNKNOWN_TOOL_FIELD: &str = "tool.unknown_field";
pub const WARNING_WEB_SEARCH_UNMAPPABLE_FIELD: &str = "tool.web_search.unmappable_field";
pub const WARNING_FOREIGN_THINKING_SIGNATURE: &str = "thinking.foreign_signature";
pub const WARNING_THINKING_TYPE_UNSUPPORTED: &str = "thinking.type_unsupported";
pub const WARNING_THINKING_DISPLAY_UNSUPPORTED: &str = "thinking.display_unsupported";

/// Per-session transport state that is not part of an Anthropic request. `prompt_cache_key`
/// should normally be the stable thread ID.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Options {
    pub prompt_cache_key: String,
}

/// A stable translation-warning kind with an aggregate occurrence count. Aggregation keeps
/// status output bounded without hiding frequency.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Warning {
    pub kind: String,
    pub count: usize,
}

/// Proves every semantic unit observed by the translator was either mapped or
/// warning-accounted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Accounting {
    pub source: usize,
    pub mapped: usize,
    pub warned: usize,
}

/// The concrete upstream request plus controls enforced later by the response stream reducer.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct TranslateResult {
    pub request: codexwire::Request,
    pub stop_sequences: Vec<String>,
    pub warnings: Vec<Warning>,
    pub accounting: Accounting,
}

/// A translation failure; `Display` is Go's error text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TranslateError(String);

impl TranslateError {
    pub fn message(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for TranslateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for TranslateError {}

struct Translator<'a> {
    options: &'a Options,
    warnings: Vec<Warning>,
    by_kind: HashMap<&'static str, usize>,
    account: Accounting,
    has_audio: bool,
}

/// Converts one validated Anthropic request into a stateless full-history Codex Responses
/// request. Unsupported controls are omitted from the wire and returned as visible warnings.
///
/// Go's `nil` request error ("translate request: nil Anthropic request") cannot occur: the
/// request is a reference.
pub fn translate_request(
    req: &MessageRequest,
    selection: &Selection,
    options: &Options,
) -> Result<TranslateResult, TranslateError> {
    if selection.model.slug.is_empty() {
        return Err(TranslateError(
            "translate request: selected model slug is empty".into(),
        ));
    }
    let mut t = Translator {
        options,
        warnings: Vec::new(),
        by_kind: HashMap::new(),
        account: Accounting::default(),
        has_audio: false,
    };

    t.mapped(); // model
    if req.max_tokens > 0 {
        t.warn(WARNING_MAX_TOKENS_UNSUPPORTED);
    }
    if req.temperature.is_some() {
        t.warn(WARNING_TEMPERATURE_UNSUPPORTED);
    }
    if req.top_p.is_some() {
        t.warn(WARNING_TOP_P_UNSUPPORTED);
    }
    if req.metadata.is_some() {
        t.warn(WARNING_METADATA_UNSUPPORTED);
    }
    if !req.stop_sequences.is_empty() {
        t.mapped();
    }
    if let Some(thinking) = &req.thinking {
        t.account_thinking(thinking);
    }
    if let Some(choice) = &req.tool_choice {
        t.mapped();
        t.warn_count(WARNING_UNKNOWN_REQUEST_FIELD, choice.unknown_fields);
    }
    t.warn_count(WARNING_UNKNOWN_REQUEST_FIELD, req.extra.len());
    t.account_cache_controls(req);

    let instructions = t.instructions(&req.system);
    let tools = t.tools(req);
    let mut input = t.input(&req.messages);
    if t.has_audio
        && !selection
            .model
            .input_modalities
            .iter()
            .any(|m| m == "audio")
    {
        return Err(TranslateError(format!(
            "model {} does not support audio input",
            anthropic::go_quote(&selection.model.slug)
        )));
    }
    let tool_choice = tool_choice(req.tool_choice.as_ref(), &req.tools);
    let mut parallel = selection.model.supports_parallel_tool_calls;
    if req
        .tool_choice
        .as_ref()
        .and_then(|choice| choice.disable_parallel_tool_use)
        == Some(true)
    {
        parallel = false;
    }

    let mut reasoning = if selection.effort.is_empty() {
        None
    } else {
        Some(Reasoning {
            effort: selection.responses_effort(),
            summary: "auto".into(),
            context: None,
        })
    };
    let prompt_cache_key = t.prompt_cache_key(req);
    let text = t.output_config(req.output_config.as_ref());

    let has_tools = tools.as_ref().is_some_and(|tools| !tools.is_empty());
    let mut wire_instructions = instructions;
    let mut wire_tools = tools;
    let mut wire_parallel = parallel;
    // The backend rejects the Responses Lite path outright unless parallel_tool_calls is false
    // ("X-OpenAI-Internal-Codex-Responses-Lite requires `parallel_tool_calls` to be false"), so
    // a request that actually wants parallel tool calls has to use the full Responses protocol
    // to keep that capability. Lite still applies whenever parallelism is moot (no tools
    // offered) or the client disabled it.
    if selection.model.use_responses_lite && !(parallel && has_tools) {
        input = responses_lite_input(
            &wire_instructions,
            wire_tools.take().unwrap_or_default(),
            input,
        );
        wire_instructions = String::new();
        wire_parallel = false;
        reasoning.get_or_insert_with(Reasoning::default).context = Some(ReasoningContext::AllTurns);
        strip_image_details(&mut input);
    }

    let wire = codexwire::Request {
        model: selection.model.slug.clone(),
        instructions: wire_instructions,
        input,
        tools: wire_tools,
        tool_choice: Some(tool_choice),
        parallel_tool_calls: wire_parallel,
        reasoning,
        stream: false,
        service_tier: selection.service_tier.clone(),
        prompt_cache_key,
        text,
        client_metadata: None,
    };

    Ok(TranslateResult {
        request: wire,
        stop_sequences: req.stop_sequences.clone(),
        warnings: t.warnings,
        accounting: t.account,
    })
}

impl Translator<'_> {
    fn output_config(&mut self, config: Option<&anthropic::OutputConfig>) -> Option<TextControls> {
        let config = config?;
        self.warn_count(WARNING_UNKNOWN_REQUEST_FIELD, config.unknown_fields);
        if !config.effort.is_empty() {
            self.mapped();
        }
        let format = config.format.as_ref()?;
        self.mapped();
        self.warn_count(WARNING_UNKNOWN_REQUEST_FIELD, format.unknown_fields);
        Some(TextControls {
            verbosity: None,
            format: Some(JsonSchemaFormat {
                strict: true,
                schema: format.schema.clone(),
            }),
        })
    }

    fn mapped(&mut self) {
        self.account.source += 1;
        self.account.mapped += 1;
    }

    fn account_thinking(&mut self, thinking: &anthropic::ThinkingConfig) {
        let type_unsupported = thinking.r#type == "disabled" || thinking.r#type == "adaptive";
        // Codex streams reasoning summaries, so only "summarized" (or no preference) maps;
        // "omitted", "updates" and future values warn.
        let display_unsupported = !thinking.display.is_empty() && thinking.display != "summarized";
        if type_unsupported {
            self.warn(WARNING_THINKING_TYPE_UNSUPPORTED);
        }
        if display_unsupported {
            self.warn(WARNING_THINKING_DISPLAY_UNSUPPORTED);
        }
        if !type_unsupported && !display_unsupported {
            self.mapped();
        }
        self.warn_count(WARNING_UNKNOWN_REQUEST_FIELD, thinking.unknown_fields);
    }

    fn warn(&mut self, kind: &'static str) {
        self.warn_count(kind, 1);
    }

    fn warn_count(&mut self, kind: &'static str, count: usize) {
        if count == 0 {
            return;
        }
        self.account.source += count;
        self.account.warned += count;
        if let Some(&index) = self.by_kind.get(kind) {
            self.warnings[index].count += count;
            return;
        }
        self.by_kind.insert(kind, self.warnings.len());
        self.warnings.push(Warning {
            kind: kind.to_string(),
            count,
        });
    }

    fn instructions(&mut self, blocks: &[ContentBlock]) -> String {
        let mut parts: Vec<&str> = Vec::with_capacity(blocks.len());
        for block in blocks {
            let Some(text) = &block.text else {
                self.warn(WARNING_UNKNOWN_CONTENT_BLOCK);
                continue;
            };
            self.mapped();
            self.warn_unknown_block_fields(block);
            parts.push(&text.text);
        }
        parts.join("\n\n")
    }

    fn tools(&mut self, req: &MessageRequest) -> Option<Vec<codexwire::Tool>> {
        if !req.tools_present {
            return None;
        }
        let mut out = Vec::with_capacity(req.tools.len());
        for tool in &req.tools {
            if !tool.unknown {
                self.mapped();
                self.warn_count(WARNING_UNKNOWN_TOOL_FIELD, tool.unknown_fields);
                if let Some(cache) = &tool.cache_control {
                    self.warn_count(WARNING_UNKNOWN_TOOL_FIELD, cache.unknown_fields);
                }
                out.push(codexwire::Tool::Function(FunctionTool {
                    name: tool.name.clone(),
                    description: tool.description.clone(),
                    strict: tool.strict,
                    parameters: tool.input_schema.clone(),
                }));
                continue;
            }
            if is_web_search_type(&tool.r#type) {
                self.mapped();
                let mapped = self.web_search_tool(tool);
                out.push(codexwire::Tool::WebSearch(mapped));
                continue;
            }
            self.warn(WARNING_UNKNOWN_TOOL);
        }
        Some(out)
    }

    fn web_search_tool(&mut self, tool: &anthropic::Tool) -> WebSearchTool {
        let object = unmarshal_raw_map(&tool.raw).unwrap_or_default();
        let mut result = WebSearchTool {
            external_web_access: Some(true),
            allowed_domains: Vec::new(),
            search_content_types: vec!["text".into(), "image".into()],
        };
        if let Some(raw) = object.get("external_web_access") {
            match json::unmarshal_bool(raw.as_str()) {
                Err(_) => {
                    self.warn(WARNING_WEB_SEARCH_UNMAPPABLE_FIELD);
                    result.external_web_access = None;
                }
                // Go leaves the zero value for a JSON null.
                Ok(value) => result.external_web_access = Some(value.unwrap_or(false)),
            }
        }
        if let Some(raw) = object.get("allowed_domains") {
            match unmarshal_string_slice(raw) {
                Err(()) => self.warn(WARNING_WEB_SEARCH_UNMAPPABLE_FIELD),
                Ok(domains) => result.allowed_domains = domains.unwrap_or_default(),
            }
        }
        if let Some(raw) = object.get("search_content_types") {
            match unmarshal_string_slice(raw) {
                Err(()) => {
                    self.warn(WARNING_WEB_SEARCH_UNMAPPABLE_FIELD);
                    result.search_content_types = Vec::new();
                }
                Ok(types) => result.search_content_types = types.unwrap_or_default(),
            }
        }
        const KNOWN: [&str; 5] = [
            "type",
            "name",
            "external_web_access",
            "allowed_domains",
            "search_content_types",
        ];
        for key in object.keys() {
            if !KNOWN.contains(&key.as_str()) {
                self.warn(WARNING_WEB_SEARCH_UNMAPPABLE_FIELD);
            }
        }
        result
    }

    fn input(&mut self, messages: &[anthropic::Message]) -> Vec<InputItem> {
        let mut out = Vec::with_capacity(messages.len());
        for message in messages {
            self.warn_count(WARNING_UNKNOWN_REQUEST_FIELD, message.unknown_fields);
            match message.role.as_str() {
                "user" => self.user_message(&mut out, &message.content),
                "system" => self.system_message(&mut out, &message.content),
                _ => self.assistant_message(&mut out, &message.content),
            }
        }
        out
    }

    /// Maps an in-array system entry (Claude Code 2.1.x agent-types listing and the like) onto
    /// the developer role, the same channel top-level system instructions ride, preserving its
    /// position in the conversation. Decode already restricts system content to text blocks.
    fn system_message(&mut self, out: &mut Vec<InputItem>, blocks: &[ContentBlock]) {
        let mut parts = Vec::with_capacity(blocks.len());
        for block in blocks {
            let Some(text) = &block.text else {
                self.warn(WARNING_UNKNOWN_CONTENT_BLOCK);
                continue;
            };
            self.mapped();
            self.warn_unknown_block_fields(block);
            parts.push(ContentItem::InputText(input_text(&text.text)));
        }
        if !parts.is_empty() {
            out.push(InputItem::Message(codexwire::Message {
                role: "developer".into(),
                content: parts,
            }));
        }
    }

    fn user_message(&mut self, out: &mut Vec<InputItem>, blocks: &[ContentBlock]) {
        let mut parts: Vec<ContentItem> = Vec::with_capacity(blocks.len());
        let flush = |out: &mut Vec<InputItem>, parts: &mut Vec<ContentItem>| {
            if parts.is_empty() {
                return;
            }
            out.push(InputItem::Message(codexwire::Message {
                role: "user".into(),
                content: std::mem::take(parts),
            }));
        };
        for block in blocks {
            if let Some(text) = &block.text {
                self.mapped();
                self.warn_unknown_block_fields(block);
                parts.push(ContentItem::InputText(input_text(&text.text)));
            } else if let Some(image) = &block.image {
                self.mapped();
                self.warn_unknown_block_fields(block);
                parts.push(ContentItem::InputImage(image_item(image)));
            } else if block.audio.is_some() {
                parts.push(ContentItem::InputAudio(self.audio(block)));
            } else if let Some(document) = &block.document {
                self.mapped();
                self.warn_unknown_block_fields(block);
                parts.push(ContentItem::InputFile(document_item(document)));
            } else if block.search_result.is_some() {
                parts.push(ContentItem::InputText(self.search_result(block)));
            } else if let Some(result) = &block.tool_result {
                self.mapped();
                self.warn_unknown_block_fields(block);
                flush(out, &mut parts);
                let output = self.tool_result(result);
                out.push(InputItem::FunctionCallOutput(FunctionCallOutput {
                    call_id: result.tool_use_id.clone(),
                    output,
                }));
            } else {
                self.warn(WARNING_UNKNOWN_CONTENT_BLOCK);
            }
        }
        flush(out, &mut parts);
    }

    fn assistant_message(&mut self, out: &mut Vec<InputItem>, blocks: &[ContentBlock]) {
        let mut parts: Vec<ContentItem> = Vec::with_capacity(blocks.len());
        let flush = |out: &mut Vec<InputItem>, parts: &mut Vec<ContentItem>| {
            if parts.is_empty() {
                return;
            }
            out.push(InputItem::Message(codexwire::Message {
                role: "assistant".into(),
                content: std::mem::take(parts),
            }));
        };
        for block in blocks {
            if let Some(text) = &block.text {
                self.mapped();
                self.warn_unknown_block_fields(block);
                parts.push(ContentItem::OutputText(OutputText {
                    text: text.text.clone(),
                }));
            } else if let Some(tool_use) = &block.tool_use {
                self.mapped();
                self.warn_unknown_block_fields(block);
                flush(out, &mut parts);
                out.push(InputItem::FunctionCall(FunctionCall {
                    name: tool_use.name.clone(),
                    arguments: compact_json(&tool_use.input),
                    call_id: tool_use.id.clone(),
                }));
            } else if let Some(thinking) = &block.thinking {
                self.mapped();
                self.warn_unknown_block_fields(block);
                flush(out, &mut parts);
                let mut reasoning = ReasoningItem::default();
                if !thinking.thinking.is_empty() {
                    reasoning.summary = vec![ReasoningSummary::SummaryText(SummaryText {
                        text: thinking.thinking.clone(),
                    })];
                }
                match decode_reasoning_signature(&thinking.signature) {
                    Some(replay) => reasoning.encrypted_content = Some(replay.encrypted_content),
                    None => self.warn(WARNING_FOREIGN_THINKING_SIGNATURE),
                }
                out.push(InputItem::Reasoning(reasoning));
            } else if let Some(redacted) = &block.redacted_thinking {
                self.mapped();
                self.warn_unknown_block_fields(block);
                flush(out, &mut parts);
                let mut reasoning = ReasoningItem::default();
                match decode_reasoning_signature(&redacted.data) {
                    Some(replay) => reasoning.encrypted_content = Some(replay.encrypted_content),
                    None => self.warn(WARNING_FOREIGN_THINKING_SIGNATURE),
                }
                out.push(InputItem::Reasoning(reasoning));
            } else if let Some(call) = web_search_call(block) {
                self.mapped();
                self.warn_unknown_block_fields(block);
                flush(out, &mut parts);
                out.push(InputItem::WebSearchCall(call));
            } else {
                self.warn(WARNING_UNKNOWN_CONTENT_BLOCK);
            }
        }
        flush(out, &mut parts);
    }

    fn tool_result(&mut self, result: &anthropic::ToolResultBlock) -> FunctionOutput {
        let content = result.content.as_deref().unwrap_or_default();
        let mut items = Vec::with_capacity(content.len() + 1);
        if result.is_error == Some(true) {
            items.push(FunctionOutputContentItem::InputText(input_text(
                "[tool execution error]",
            )));
        }
        for block in content {
            if let Some(text) = &block.text {
                self.mapped();
                self.warn_unknown_block_fields(block);
                items.push(FunctionOutputContentItem::InputText(input_text(&text.text)));
            } else if let Some(image) = &block.image {
                self.mapped();
                self.warn_unknown_block_fields(block);
                items.push(FunctionOutputContentItem::InputImage(image_item(image)));
            } else if block.audio.is_some() {
                items.push(FunctionOutputContentItem::InputAudio(self.audio(block)));
            } else if let Some(document) = &block.document {
                self.mapped();
                self.warn_unknown_block_fields(block);
                items.push(FunctionOutputContentItem::InputFile(document_item(
                    document,
                )));
            } else if block.search_result.is_some() {
                items.push(FunctionOutputContentItem::InputText(
                    self.search_result(block),
                ));
            } else {
                self.warn(WARNING_UNKNOWN_CONTENT_BLOCK);
            }
        }
        match items.as_slice() {
            [] => FunctionOutput::Text(String::new()),
            [FunctionOutputContentItem::InputText(text)] => FunctionOutput::Text(text.text.clone()),
            _ => FunctionOutput::Content(items),
        }
    }

    fn audio(&mut self, block: &ContentBlock) -> InputAudio {
        self.mapped();
        self.has_audio = true;
        self.warn_unknown_block_fields(block);
        let source = &block.audio.as_ref().expect("audio block").source;
        InputAudio {
            audio_url: format!("data:{};base64,{}", source.media_type, source.data),
        }
    }

    fn search_result(&mut self, block: &ContentBlock) -> InputText {
        self.mapped();
        // Citation generation has no equivalent on Codex input text. The usual unknown-field
        // warning accounts for a requested citation configuration.
        self.warn_unknown_block_fields(block);
        let result = block.search_result.as_ref().expect("search result block");
        let text = self.instructions(&result.content);
        input_text(&format!(
            "Title: {}\nSource: {}\n\n{}",
            result.title, result.source, text
        ))
    }

    fn warn_unknown_block_fields(&mut self, block: &ContentBlock) {
        self.warn_count(WARNING_UNKNOWN_CONTENT_FIELD, block.unknown_fields);
        if let Some(cache) = block_cache_control(block) {
            self.warn_count(WARNING_UNKNOWN_CONTENT_FIELD, cache.unknown_fields);
        }
        if let Some(image) = &block.image {
            self.warn_count(
                WARNING_UNKNOWN_IMAGE_SOURCE_FIELD,
                image.source.unknown_fields,
            );
        }
    }

    fn account_cache_controls(&mut self, req: &MessageRequest) {
        if let Some(cache) = &req.cache_control {
            self.mapped();
            self.warn_count(WARNING_UNKNOWN_REQUEST_FIELD, cache.unknown_fields);
        }
        for block in &req.system {
            if block_cache_control(block).is_some() {
                self.mapped();
            }
        }
        for tool in &req.tools {
            if tool.cache_control.is_some() {
                self.mapped();
            }
        }
        for message in &req.messages {
            for block in &message.content {
                if block_cache_control(block).is_some() {
                    self.mapped();
                }
                for nested in tool_result_content(block) {
                    if block_cache_control(nested).is_some() {
                        self.mapped();
                    }
                }
            }
        }
    }

    fn prompt_cache_key(&self, req: &MessageRequest) -> String {
        if !self.options.prompt_cache_key.is_empty() {
            return self.options.prompt_cache_key.clone();
        }
        let mut parts: Vec<&[u8]> = Vec::new();
        if req.cache_control.is_some() {
            parts.push(req.model.as_bytes());
            parts.extend(req.system.iter().map(|block| block.raw.as_str().as_bytes()));
            parts.extend(req.tools.iter().map(|tool| tool.raw.as_str().as_bytes()));
            if let Some(first) = req.messages.first() {
                parts.extend(
                    first
                        .content
                        .iter()
                        .map(|block| block.raw.as_str().as_bytes()),
                );
            }
        }
        for block in &req.system {
            if block_cache_control(block).is_some() {
                parts.push(block.raw.as_str().as_bytes());
            }
        }
        for tool in &req.tools {
            if tool.cache_control.is_some() {
                parts.push(tool.raw.as_str().as_bytes());
            }
        }
        for message in &req.messages {
            for block in &message.content {
                if block_cache_control(block).is_some() {
                    parts.push(block.raw.as_str().as_bytes());
                }
                for nested in tool_result_content(block) {
                    if block_cache_control(nested).is_some() {
                        parts.push(nested.raw.as_str().as_bytes());
                    }
                }
            }
        }
        if req.cache_control.is_none() && parts.is_empty() {
            return String::new();
        }
        let mut digest = Sha256::new();
        for part in parts {
            digest.update(&[0]);
            digest.update(part);
        }
        let sum = digest.finalize();
        format!("clodex-cache-v1-{}", hex_encode(&sum[..16]))
    }
}

fn tool_result_content(block: &ContentBlock) -> &[ContentBlock] {
    block
        .tool_result
        .as_ref()
        .and_then(|result| result.content.as_deref())
        .unwrap_or_default()
}

fn block_cache_control(block: &ContentBlock) -> Option<&CacheControl> {
    if let Some(text) = &block.text {
        text.cache_control.as_ref()
    } else if let Some(image) = &block.image {
        image.cache_control.as_ref()
    } else if let Some(audio) = &block.audio {
        audio.cache_control.as_ref()
    } else if let Some(tool_use) = &block.tool_use {
        tool_use.cache_control.as_ref()
    } else if let Some(result) = &block.tool_result {
        result.cache_control.as_ref()
    } else if let Some(document) = &block.document {
        document.cache_control.as_ref()
    } else if let Some(search) = &block.search_result {
        search.cache_control.as_ref()
    } else {
        None
    }
}

fn input_text(text: &str) -> InputText {
    InputText {
        text: text.to_string(),
    }
}

fn image_item(image: &anthropic::ImageBlock) -> InputImage {
    let image_url = if image.source.r#type == "base64" {
        format!(
            "data:{};base64,{}",
            image.source.media_type, image.source.data
        )
    } else {
        image.source.url.clone()
    };
    InputImage {
        image_url,
        detail: Some(ImageDetail::Auto),
    }
}

fn document_item(document: &anthropic::DocumentBlock) -> InputFile {
    let trimmed = go_trim_space(&document.title);
    let filename = if trimmed.is_empty() {
        "document.pdf".to_string()
    } else {
        trimmed.to_string()
    };
    if document.source.r#type == "url" {
        return InputFile {
            filename,
            file_data: String::new(),
            file_url: document.source.url.clone(),
        };
    }
    InputFile {
        filename,
        file_data: format!(
            "data:{};base64,{}",
            document.source.media_type, document.source.data
        ),
        file_url: String::new(),
    }
}

/// Go `strings.TrimSpace`: trims Unicode `White_Space` (Go `unicode.IsSpace`).
fn go_trim_space(s: &str) -> &str {
    s.trim_matches(unicode::is_space)
}

fn is_web_search_type(value: &str) -> bool {
    value.starts_with("web_search_") || value == "web_search"
}

fn web_search_call(block: &ContentBlock) -> Option<WebSearchCall> {
    if block.r#type != "server_tool_use" {
        return None;
    }
    let object = unmarshal_raw_map(&block.raw).ok()?;
    let name = json_string(object.get("name"))?;
    if name != "web_search" {
        return None;
    }
    let id = json_string(object.get("id"))?;
    if id.is_empty() {
        return None;
    }
    let input = unmarshal_raw_map(object.get("input")?).ok()?;
    let query = web_search_query(&input)?;
    Some(WebSearchCall {
        id: invert_server_tool_use_id(&id),
        status: "completed".into(),
        action: WebSearchAction {
            r#type: "search".into(),
            query,
        },
    })
}

const SERVER_TOOL_USE_PREFIX: &str = "srvtoolu_";

/// The dash distinguishes encoded IDs from original Clodex IDs, which used only letters,
/// numbers and "_" after the prefix.
const ENCODED_SERVER_TOOL_USE_PREFIX: &str = "srvtoolu_clodex-";

/// Wraps a Codex ID in an Anthropic server tool ID.
pub fn server_tool_use_id(source: &str) -> String {
    if legacy_server_tool_suffix(source) {
        return format!("{SERVER_TOOL_USE_PREFIX}{source}");
    }
    format!(
        "{ENCODED_SERVER_TOOL_USE_PREFIX}{}",
        RAW_URL_ENCODING.encode(source.as_bytes())
    )
}

fn invert_server_tool_use_id(id: &str) -> String {
    if let Some(encoded) = id.strip_prefix(ENCODED_SERVER_TOOL_USE_PREFIX)
        && let Ok(decoded) = RAW_URL_ENCODING.decode_strict(encoded)
    {
        let decoded = go_string(&decoded);
        if !decoded.is_empty() && !legacy_server_tool_suffix(&decoded) {
            return decoded;
        }
    }
    if let Some(suffix) = id.strip_prefix(SERVER_TOOL_USE_PREFIX)
        && legacy_server_tool_suffix(suffix)
    {
        return suffix.to_string();
    }
    id.to_string()
}

fn legacy_server_tool_suffix(suffix: &str) -> bool {
    !suffix.is_empty()
        && suffix
            .chars()
            .all(|c| unicode::is_letter(c) || unicode::is_number(c) || c == '_')
}

/// Go `string(bytes)` as later marshalled: every byte of an invalid UTF-8 sequence becomes one
/// U+FFFD, like Go's `range` over a string and its JSON encoder.
fn go_string(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    let mut rest = bytes;
    loop {
        match std::str::from_utf8(rest) {
            Ok(valid) => {
                out.push_str(valid);
                return out;
            }
            Err(err) => {
                let valid = err.valid_up_to();
                out.push_str(std::str::from_utf8(&rest[..valid]).expect("valid prefix"));
                let bad = err.error_len().unwrap_or(rest.len() - valid);
                for _ in 0..bad {
                    out.push('\u{FFFD}');
                }
                rest = &rest[valid + bad..];
            }
        }
    }
}

fn web_search_query(input: &RawMap) -> Option<String> {
    let mut query = String::new();
    if let Some(raw) = input.get("query") {
        query = json_string(Some(raw))?;
    }
    if !query.is_empty() {
        return Some(query);
    }
    let raw = input.get("queries")?;
    let queries = unmarshal_string_slice(raw).ok()?.unwrap_or_default();
    queries.into_iter().find(|value| !value.is_empty())
}

/// Go `jsonString`: only a JSON string literal decodes (a `null` does not).
fn json_string(raw: Option<&Raw>) -> Option<String> {
    let raw = raw?;
    if !raw.as_str().trim_start().starts_with('"') {
        return None;
    }
    json::unmarshal_string(raw.as_str()).ok().flatten()
}

fn tool_choice(choice: Option<&anthropic::ToolChoice>, tools: &[anthropic::Tool]) -> ToolChoice {
    let Some(choice) = choice else {
        return ToolChoice::Mode(ToolChoiceMode::Auto);
    };
    match choice.r#type.as_str() {
        "none" => ToolChoice::Mode(ToolChoiceMode::None),
        "any" => ToolChoice::Mode(ToolChoiceMode::Required),
        "tool" => {
            if named_web_search(tools, &choice.name) {
                ToolChoice::WebSearch(WebSearchToolChoice)
            } else {
                ToolChoice::Function(FunctionToolChoice {
                    name: choice.name.clone(),
                })
            }
        }
        _ => ToolChoice::Mode(ToolChoiceMode::Auto),
    }
}

fn named_web_search(tools: &[anthropic::Tool], name: &str) -> bool {
    tools.iter().any(|tool| {
        if !is_web_search_type(&tool.r#type) {
            return false;
        }
        let Ok(object) = unmarshal_raw_map(&tool.raw) else {
            return false;
        };
        let Some(raw) = object.get("name") else {
            return false;
        };
        // Go `json.Unmarshal` into a string: null leaves "".
        matches!(json::unmarshal_string(raw.as_str()), Ok(value) if value.as_deref().unwrap_or_default() == name)
    })
}

fn responses_lite_input(
    instructions: &str,
    tools: Vec<codexwire::Tool>,
    input: Vec<InputItem>,
) -> Vec<InputItem> {
    let mut prefix = Vec::with_capacity(input.len() + 2);
    prefix.push(InputItem::AdditionalTools(AdditionalTools {
        role: "developer".into(),
        tools,
    }));
    if !instructions.is_empty() {
        prefix.push(InputItem::Message(codexwire::Message {
            role: "developer".into(),
            content: vec![ContentItem::InputText(input_text(instructions))],
        }));
    }
    prefix.extend(input);
    prefix
}

fn strip_image_details(items: &mut [InputItem]) {
    for item in items {
        match item {
            InputItem::Message(message) => {
                for content in &mut message.content {
                    if let ContentItem::InputImage(image) = content {
                        image.detail = None;
                    }
                }
            }
            InputItem::FunctionCallOutput(output) => {
                if let FunctionOutput::Content(parts) = &mut output.output {
                    for part in parts {
                        if let FunctionOutputContentItem::InputImage(image) = part {
                            image.detail = None;
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

/// Go `json.Compact`, falling back to the raw text when it is not valid JSON.
fn compact_json(raw: &Raw) -> String {
    json::compact(raw.as_str()).unwrap_or_else(|_| raw.as_str().to_string())
}

/// Go `map[string]json.RawMessage`: later duplicate keys win; `null` is an empty map.
#[derive(Default)]
struct RawMap(Vec<(String, Raw)>);

impl RawMap {
    fn get(&self, key: &str) -> Option<&Raw> {
        self.0.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }
    fn keys(&self) -> impl Iterator<Item = &String> {
        self.0.iter().map(|(k, _)| k)
    }
}

/// Go `json.Unmarshal(raw, &map[string]json.RawMessage{})`.
fn unmarshal_raw_map(raw: &Raw) -> Result<RawMap, ()> {
    match json::split_object(raw.as_str()) {
        Ok(Some(members)) => {
            let mut map: Vec<(String, Raw)> = Vec::with_capacity(members.len());
            for (key, value) in members {
                match map.iter_mut().find(|(k, _)| *k == key) {
                    Some(slot) => slot.1 = value,
                    None => map.push((key, value)),
                }
            }
            Ok(RawMap(map))
        }
        Ok(None) if raw.as_str().trim() == "null" => Ok(RawMap::default()),
        _ => Err(()),
    }
}

/// Go `json.Unmarshal(raw, &[]string{})`: `Ok(None)` for `null` (nil slice); `null` elements
/// decode as `""`; any other element kind is an error.
fn unmarshal_string_slice(raw: &Raw) -> Result<Option<Vec<String>>, ()> {
    match json::parse(raw.as_str()).map_err(|_| ())? {
        json::Value::Null => Ok(None),
        json::Value::Array(values) => {
            let mut out = Vec::with_capacity(values.len());
            for value in values {
                match value {
                    json::Value::String(s) => out.push(s),
                    json::Value::Null => out.push(String::new()),
                    _ => return Err(()),
                }
            }
            Ok(Some(out))
        }
        _ => Err(()),
    }
}
