//! Decoding and validation of Anthropic Messages requests (Go `decode.go`).

use super::*;
use crate::encoding::STD_ENCODING;
use crate::http::Url;
use crate::json::{
    DecodeError, decode_next, split_array, split_object, unmarshal_bool, unmarshal_f64,
    unmarshal_i64, unmarshal_string,
};
use crate::util::{go_lower, go_quote as quote};

const KNOWN_REQUEST_FIELDS: &[&str] = &[
    "model",
    "max_tokens",
    "messages",
    "system",
    "tools",
    "tool_choice",
    "thinking",
    "stop_sequences",
    "temperature",
    "top_p",
    "stream",
    "metadata",
    "cache_control",
    "output_config",
];

/// A decoded JSON object: Go `map[string]json.RawMessage` (later duplicates win).
struct Object {
    members: Vec<(String, Raw)>,
}

impl Object {
    fn get(&self, key: &str) -> Option<&Raw> {
        self.members
            .iter()
            .rev()
            .find(|(k, _)| k == key)
            .map(|(_, value)| value)
    }

    /// Counts extensions (distinct keys outside `known`) while the object is decoded so
    /// translation can report them without parsing large payloads again.
    fn unknown_fields(&self, known: &[&str]) -> usize {
        let mut seen: Vec<&str> = Vec::new();
        for (key, _) in &self.members {
            if !known.contains(&key.as_str()) && !seen.contains(&key.as_str()) {
                seen.push(key);
            }
        }
        seen.len()
    }
}

fn invalid_request(message: impl Into<String>) -> RequestError {
    RequestError {
        status_code: 400,
        response: ErrorResponse {
            r#type: "error".to_string(),
            error: ErrorDetail {
                r#type: "invalid_request_error".to_string(),
                message: message.into(),
            },
        },
    }
}

type Result<T> = std::result::Result<T, RequestError>;

/// Decodes and validates one Anthropic Messages request body. Unknown JSON fields and
/// unknown/server content variants remain available for later translation warnings.
pub fn decode_request(body: &[u8]) -> Result<MessageRequest> {
    decode(body, true)
}

/// Decodes the token-counting request shape emitted by Claude Code. It is identical to Messages
/// input except `max_tokens` is optional.
pub fn decode_count_tokens_request(body: &[u8]) -> Result<MessageRequest> {
    decode(body, false)
}

fn is_null(raw: &Raw) -> bool {
    raw.as_str().trim() == "null"
}

fn decode(body: &[u8], require_max_tokens: bool) -> Result<MessageRequest> {
    let (start, end) = match decode_next(body, 0) {
        Ok(span) => span,
        Err(err) => {
            return Err(invalid_request(format!(
                "body must contain valid JSON: {err}"
            )));
        }
    };
    match decode_next(body, end) {
        Err(DecodeError::Eof) => {}
        Ok(_) => return Err(invalid_request("body must contain exactly one JSON value")),
        Err(err) => {
            return Err(invalid_request(format!(
                "body has invalid trailing data: {err}"
            )));
        }
    }
    // A JSON null decodes to a nil map; any other non-object is an UnmarshalTypeError.
    let members = match split_object(&body[start..end]) {
        Ok(Some(members)) => members,
        _ => return Err(invalid_request("request must be an object")),
    };
    let object = Object { members };
    let mut req = MessageRequest {
        model: required_nonempty_string(&object, "model", "model")?,
        ..MessageRequest::default()
    };
    match object.get("max_tokens") {
        None if require_max_tokens => return Err(invalid_request("max_tokens is required")),
        None => {}
        Some(raw) => {
            if is_null(raw) {
                return Err(invalid_request("max_tokens must be an integer"));
            }
            req.max_tokens = match unmarshal_i64(raw.as_str()) {
                Ok(value) => value.unwrap_or(0),
                Err(_) => return Err(invalid_request("max_tokens must be an integer")),
            };
            if req.max_tokens <= 0 {
                return Err(invalid_request("max_tokens must be positive"));
            }
        }
    }

    let Some(messages_raw) = object.get("messages") else {
        return Err(invalid_request("messages is required"));
    };
    let message_values =
        raw_array(messages_raw).ok_or_else(|| invalid_request("messages must be an array"))?;
    if message_values.is_empty() {
        return Err(invalid_request("messages must not be empty"));
    }
    for (i, value) in message_values.into_iter().enumerate() {
        req.messages
            .push(decode_message(value, &format!("messages[{i}]"))?);
    }

    if let Some(system_raw) = object.get("system") {
        req.system = decode_content(system_raw, "system")?;
        if req.system.is_empty() {
            return Err(invalid_request("system must not be empty"));
        }
        validate_content_placement(&req.system, "system", "system")?;
    }
    if let Some(tools_raw) = object.get("tools") {
        req.tools = decode_tools(tools_raw)?;
        req.tools_present = true;
    }
    if let Some(choice_raw) = object.get("tool_choice") {
        req.tool_choice = Some(decode_tool_choice(choice_raw)?);
    }
    if let Some(thinking_raw) = object.get("thinking") {
        req.thinking = Some(decode_thinking_config(thinking_raw)?);
    }
    if let Some(output_raw) = object.get("output_config")
        && !is_null(output_raw)
    {
        req.output_config = Some(decode_output_config(output_raw)?);
    }
    if let Some(stop_raw) = object.get("stop_sequences") {
        let message = "stop_sequences must be an array of strings";
        let elements = raw_array(stop_raw).ok_or_else(|| invalid_request(message))?;
        for element in elements {
            match unmarshal_string(element.as_str()) {
                Ok(Some(stop)) if !stop.is_empty() => req.stop_sequences.push(stop),
                _ => return Err(invalid_request(message)),
            }
        }
    }
    if let Some(raw) = object.get("temperature") {
        req.temperature = Some(decode_probability(raw, "temperature")?);
    }
    if let Some(raw) = object.get("top_p") {
        req.top_p = Some(decode_probability(raw, "top_p")?);
    }
    if let Some(raw) = object.get("stream") {
        req.stream = match unmarshal_bool(raw.as_str()) {
            Ok(Some(stream)) => stream,
            _ => return Err(invalid_request("stream must be a boolean")),
        };
    }
    if let Some(raw) = object.get("metadata") {
        req.metadata = Some(decode_metadata(raw)?);
    }
    req.cache_control = optional_cache_control(&object, "cache_control", "cache_control")?;
    for (key, value) in &object.members {
        if !KNOWN_REQUEST_FIELDS.contains(&key.as_str()) {
            req.extra.insert(key.clone(), value.clone());
        }
    }
    Ok(req)
}

/// Go `json.Unmarshal(raw, &[]json.RawMessage{})` guarded by `isNull`: None for null or any
/// non-array.
fn raw_array(raw: &Raw) -> Option<Vec<Raw>> {
    if is_null(raw) {
        return None;
    }
    split_array(raw.as_str()).ok().flatten()
}

fn decode_message(raw: Raw, path: &str) -> Result<Message> {
    let object = decode_object(&raw, path)?;
    let role = required_nonempty_string(&object, "role", &format!("{path}.role"))?;
    // "system" appears INSIDE messages[] from Claude Code 2.1.x (e.g. the agent-types listing
    // in headless mode); the real Anthropic API accepts it, so the proxy must too. Content
    // rules follow the system placement (text only), enforced below.
    if role != "user" && role != "assistant" && role != "system" {
        return Err(invalid_request(format!(
            "{path}.role must be user, assistant, or system"
        )));
    }
    let Some(content_raw) = object.get("content") else {
        return Err(invalid_request(format!("{path}.content is required")));
    };
    let content = decode_content(content_raw, &format!("{path}.content"))?;
    if content.is_empty() {
        return Err(invalid_request(format!("{path}.content must not be empty")));
    }
    validate_content_placement(&content, &role, &format!("{path}.content"))?;
    Ok(Message {
        unknown_fields: object.unknown_fields(&["role", "content"]),
        role,
        content,
        raw,
    })
}

fn decode_content(raw: &Raw, path: &str) -> Result<Vec<ContentBlock>> {
    let not_content = || invalid_request(format!("{path} must be a string or content-block array"));
    let trimmed = raw.as_str().trim();
    if trimmed.is_empty() {
        return Err(not_content());
    }
    if trimmed.starts_with('"') {
        let text = match unmarshal_string(raw.as_str()) {
            Ok(Some(text)) => text,
            _ => return Err(not_content()),
        };
        let block_raw = json::to_string(&json::obj([
            ("type", "text".into()),
            ("text", text.as_str().into()),
        ]));
        return Ok(vec![ContentBlock {
            r#type: "text".to_string(),
            text: Some(TextBlock {
                text,
                cache_control: None,
            }),
            raw: Raw::new_unchecked(block_raw),
            ..ContentBlock::default()
        }]);
    }
    let values = raw_array(raw).ok_or_else(not_content)?;
    let mut blocks = Vec::with_capacity(values.len());
    for (i, value) in values.into_iter().enumerate() {
        blocks.push(decode_content_block(value, &format!("{path}[{i}]"))?);
    }
    Ok(blocks)
}

fn decode_content_block(raw: Raw, path: &str) -> Result<ContentBlock> {
    let object = decode_object(&raw, path)?;
    let block_type = required_nonempty_string(&object, "type", &format!("{path}.type"))?;
    let decoded_type = go_lower(&block_type);
    let mut block = ContentBlock {
        r#type: block_type,
        ..ContentBlock::default()
    };
    match decoded_type.as_str() {
        "text" => {
            block.unknown_fields = object.unknown_fields(&["type", "text", "cache_control"]);
            let text = required_string(&object, "text", &format!("{path}.text"))?;
            let cache_control =
                optional_cache_control(&object, "cache_control", &format!("{path}.cache_control"))?;
            block.text = Some(TextBlock {
                text,
                cache_control,
            });
        }
        "audio" => {
            block.unknown_fields = object.unknown_fields(&["type", "source", "cache_control"]);
            let source = decode_base64_or_url_source(&object, path, |mime| {
                mime == "audio/wav" || mime == "audio/mpeg"
            })?;
            if source.r#type != "base64" {
                return Err(invalid_request(format!(
                    "{path}.audio requires a base64 source"
                )));
            }
            let cache_control =
                optional_cache_control(&object, "cache_control", &format!("{path}.cache_control"))?;
            block.audio = Some(AudioBlock {
                source,
                cache_control,
            });
        }
        "image" => {
            block.unknown_fields = object.unknown_fields(&["type", "source", "cache_control"]);
            block.image = Some(decode_image_block(&object, path)?);
        }
        "document" => {
            block.unknown_fields =
                object.unknown_fields(&["type", "source", "title", "cache_control"]);
            block.document = Some(decode_document_block(&object, path)?);
        }
        "search_result" => {
            block.unknown_fields =
                object.unknown_fields(&["type", "source", "title", "content", "cache_control"]);
            block.search_result = Some(decode_search_result_block(&object, path)?);
        }
        "tool_use" => {
            block.unknown_fields =
                object.unknown_fields(&["type", "id", "name", "input", "cache_control"]);
            block.tool_use = Some(decode_tool_use_block(&object, path)?);
        }
        "tool_result" => {
            block.unknown_fields = object.unknown_fields(&[
                "type",
                "tool_use_id",
                "content",
                "is_error",
                "cache_control",
            ]);
            block.tool_result = Some(decode_tool_result_block(&object, path)?);
        }
        "thinking" => {
            block.unknown_fields = object.unknown_fields(&["type", "thinking", "signature"]);
            let thinking = required_string(&object, "thinking", &format!("{path}.thinking"))?;
            let signature =
                required_nonempty_string(&object, "signature", &format!("{path}.signature"))?;
            block.thinking = Some(ThinkingBlock {
                thinking,
                signature,
            });
        }
        "server_tool_use" => {
            block.unknown_fields = object.unknown_fields(&["type", "id", "name", "input"]);
        }
        "redacted_thinking" => {
            block.unknown_fields = object.unknown_fields(&["type", "data"]);
            let data = required_nonempty_string(&object, "data", &format!("{path}.data"))?;
            block.redacted_thinking = Some(RedactedThinkingBlock { data });
        }
        _ => {}
    }
    if !block.unknown() {
        block.r#type = decoded_type;
    }
    block.raw = raw;
    Ok(block)
}

fn decode_image_block(object: &Object, path: &str) -> Result<ImageBlock> {
    let source = decode_base64_or_url_source(object, path, supported_image_media_type)?;
    let cache_control =
        optional_cache_control(object, "cache_control", &format!("{path}.cache_control"))?;
    Ok(ImageBlock {
        source: source.into(),
        cache_control,
    })
}

fn decode_document_block(object: &Object, path: &str) -> Result<DocumentBlock> {
    let source = decode_base64_or_url_source(object, path, supported_document_media_type)?;
    let mut document = DocumentBlock {
        source,
        ..DocumentBlock::default()
    };
    if let Some(title_raw) = object.get("title")
        && !is_null(title_raw)
    {
        match unmarshal_string(title_raw.as_str()) {
            Ok(title) => document.title = title.unwrap_or_default(),
            Err(_) => return Err(invalid_request(format!("{path}.title must be a string"))),
        }
    }
    document.cache_control =
        optional_cache_control(object, "cache_control", &format!("{path}.cache_control"))?;
    Ok(document)
}

fn decode_search_result_block(object: &Object, path: &str) -> Result<SearchResultBlock> {
    let source = required_nonempty_string(object, "source", &format!("{path}.source"))?;
    let title = required_string(object, "title", &format!("{path}.title"))?;
    let Some(content_raw) = object.get("content") else {
        return Err(invalid_request(format!("{path}.content is required")));
    };
    let content = decode_content(content_raw, &format!("{path}.content"))?;
    validate_content_placement(&content, "search_result", &format!("{path}.content"))?;
    let cache_control =
        optional_cache_control(object, "cache_control", &format!("{path}.cache_control"))?;
    Ok(SearchResultBlock {
        source,
        title,
        content,
        cache_control,
    })
}

fn decode_base64_or_url_source(
    object: &Object,
    path: &str,
    supported_media: impl Fn(&str) -> bool,
) -> Result<DocumentSource> {
    let Some(source_raw) = object.get("source") else {
        return Err(invalid_request(format!("{path}.source is required")));
    };
    let source_object = decode_object(source_raw, &format!("{path}.source"))?;
    let source_type =
        required_nonempty_string(&source_object, "type", &format!("{path}.source.type"))?;
    let mut source = DocumentSource {
        unknown_fields: source_object.unknown_fields(&["type", "media_type", "data", "url"]),
        r#type: source_type.clone(),
        ..DocumentSource::default()
    };
    match source_type.as_str() {
        "base64" => {
            source.media_type = required_nonempty_string(
                &source_object,
                "media_type",
                &format!("{path}.source.media_type"),
            )?;
            if !supported_media(&source.media_type) {
                return Err(invalid_request(format!(
                    "{path}.source.media_type is unsupported"
                )));
            }
            source.data =
                required_nonempty_string(&source_object, "data", &format!("{path}.source.data"))?;
            if source.data.contains([' ', '\t', '\r', '\n']) {
                return Err(invalid_request(format!(
                    "{path}.source.data must be strict base64"
                )));
            }
            if let Err(err) = STD_ENCODING.decode_strict(source.data.as_bytes()) {
                return Err(invalid_request(format!(
                    "{path}.source.data must be strict base64: {err}"
                )));
            }
        }
        "url" => {
            source.url =
                required_nonempty_string(&source_object, "url", &format!("{path}.source.url"))?;
            let absolute_http = Url::parse(&source.url).is_ok_and(|parsed| {
                (parsed.scheme.eq_ignore_ascii_case("http")
                    || parsed.scheme.eq_ignore_ascii_case("https"))
                    && !parsed.host.is_empty()
                    && !parsed.hostname().is_empty()
            });
            if !absolute_http {
                return Err(invalid_request(format!(
                    "{path}.source.url must be an absolute HTTP or HTTPS URL"
                )));
            }
        }
        _ => {
            return Err(invalid_request(format!(
                "{path}.source.type {} is unsupported",
                quote(&source_type)
            )));
        }
    }
    Ok(source)
}

fn decode_tool_use_block(object: &Object, path: &str) -> Result<ToolUseBlock> {
    let id = required_nonempty_string(object, "id", &format!("{path}.id"))?;
    let name = required_nonempty_string(object, "name", &format!("{path}.name"))?;
    let Some(input) = object.get("input") else {
        return Err(invalid_request(format!("{path}.input is required")));
    };
    decode_object(input, &format!("{path}.input"))?;
    let cache_control =
        optional_cache_control(object, "cache_control", &format!("{path}.cache_control"))?;
    Ok(ToolUseBlock {
        id,
        name,
        input: input.clone(),
        cache_control,
    })
}

fn decode_tool_result_block(object: &Object, path: &str) -> Result<ToolResultBlock> {
    let tool_use_id =
        required_nonempty_string(object, "tool_use_id", &format!("{path}.tool_use_id"))?;
    let mut result = ToolResultBlock {
        tool_use_id,
        ..ToolResultBlock::default()
    };
    if let Some(raw) = object.get("is_error") {
        match unmarshal_bool(raw.as_str()) {
            Ok(Some(is_error)) => result.is_error = Some(is_error),
            _ => {
                return Err(invalid_request(format!(
                    "{path}.is_error must be a boolean"
                )));
            }
        }
    }
    if let Some(content_raw) = object.get("content") {
        if is_null(content_raw) {
            return Err(invalid_request(format!(
                "{path}.content must be a string or content-block array"
            )));
        }
        let content = decode_content(content_raw, &format!("{path}.content"))?;
        validate_content_placement(&content, "tool_result", &format!("{path}.content"))?;
        result.content = Some(content);
    }
    result.cache_control =
        optional_cache_control(object, "cache_control", &format!("{path}.cache_control"))?;
    Ok(result)
}

fn decode_tools(raw: &Raw) -> Result<Vec<Tool>> {
    let values = raw_array(raw).ok_or_else(|| invalid_request("tools must be an array"))?;
    let mut tools = Vec::with_capacity(values.len());
    for (i, value) in values.into_iter().enumerate() {
        let path = format!("tools[{i}]");
        let object = decode_object(&value, &path)?;
        let mut tool = Tool::default();
        if let Some(type_raw) = object.get("type") {
            match unmarshal_string(type_raw.as_str()) {
                Ok(Some(kind)) if !kind.is_empty() => tool.r#type = kind,
                _ => {
                    return Err(invalid_request(format!(
                        "{path}.type must be a nonempty string"
                    )));
                }
            }
        }
        if !tool.r#type.is_empty() && tool.r#type != "custom" {
            tool.unknown = true;
            tool.raw = value;
            tools.push(tool);
            continue;
        }
        tool.name = required_nonempty_string(&object, "name", &format!("{path}.name"))?;
        if let Some(description_raw) = object.get("description") {
            match unmarshal_string(description_raw.as_str()) {
                Ok(Some(description)) => tool.description = description,
                _ => {
                    return Err(invalid_request(format!(
                        "{path}.description must be a string"
                    )));
                }
            }
        }
        let Some(schema) = object.get("input_schema") else {
            return Err(invalid_request(format!("{path}.input_schema is required")));
        };
        decode_object(schema, &format!("{path}.input_schema"))?;
        tool.input_schema = schema.clone();
        tool.unknown_fields = object.unknown_fields(&[
            "type",
            "name",
            "description",
            "input_schema",
            "strict",
            "cache_control",
        ]);
        if let Some(strict) = object.get("strict")
            && !is_null(strict)
        {
            match unmarshal_bool(strict.as_str()) {
                Ok(value) => tool.strict = value.unwrap_or(false),
                Err(_) => return Err(invalid_request(format!("{path}.strict must be a boolean"))),
            }
        }
        tool.cache_control =
            optional_cache_control(&object, "cache_control", &format!("{path}.cache_control"))?;
        tool.raw = value;
        tools.push(tool);
    }
    Ok(tools)
}

fn decode_tool_choice(raw: &Raw) -> Result<ToolChoice> {
    let object = decode_object(raw, "tool_choice")?;
    let choice_type = required_nonempty_string(&object, "type", "tool_choice.type")?;
    if !matches!(choice_type.as_str(), "auto" | "any" | "tool" | "none") {
        return Err(invalid_request(format!(
            "tool_choice.type {} is unsupported",
            quote(&choice_type)
        )));
    }
    let mut choice = ToolChoice {
        unknown_fields: object.unknown_fields(&["type", "name", "disable_parallel_tool_use"]),
        r#type: choice_type,
        raw: raw.clone(),
        ..ToolChoice::default()
    };
    if choice.r#type == "tool" {
        choice.name = required_nonempty_string(&object, "name", "tool_choice.name")?;
    }
    if let Some(disable_raw) = object.get("disable_parallel_tool_use") {
        match unmarshal_bool(disable_raw.as_str()) {
            Ok(Some(disable)) => choice.disable_parallel_tool_use = Some(disable),
            _ => {
                return Err(invalid_request(
                    "tool_choice.disable_parallel_tool_use must be a boolean",
                ));
            }
        }
    }
    Ok(choice)
}

fn decode_thinking_config(raw: &Raw) -> Result<ThinkingConfig> {
    let object = decode_object(raw, "thinking")?;
    let thinking_type = required_nonempty_string(&object, "type", "thinking.type")?;
    if !matches!(thinking_type.as_str(), "enabled" | "disabled" | "adaptive") {
        return Err(invalid_request(format!(
            "thinking.type {} is unsupported",
            quote(&thinking_type)
        )));
    }
    let mut thinking = ThinkingConfig {
        unknown_fields: object.unknown_fields(&["type", "budget_tokens", "display"]),
        r#type: thinking_type,
        raw: raw.clone(),
        ..ThinkingConfig::default()
    };
    if thinking.r#type == "enabled" {
        let budget = object
            .get("budget_tokens")
            .map(|raw| unmarshal_i64(raw.as_str()));
        match budget {
            Some(Ok(value)) => thinking.budget_tokens = value.unwrap_or(0),
            _ => {
                return Err(invalid_request(
                    "thinking.budget_tokens is required and must be an integer",
                ));
            }
        }
        if thinking.budget_tokens <= 0 {
            return Err(invalid_request("thinking.budget_tokens must be positive"));
        }
    }
    if let Some(display_raw) = object.get("display") {
        // display only chooses how thinking is rendered, and Claude Code adds new values behind
        // betas (2.1.350 sends "updates"). Refusing an unknown value makes Claude Code turn
        // optional betas off for the session, so any string is accepted here and translation
        // warns.
        match unmarshal_string(display_raw.as_str()) {
            Ok(Some(display)) if !display.is_empty() => thinking.display = display,
            _ => {
                return Err(invalid_request(
                    "thinking.display must be a non-empty string",
                ));
            }
        }
    }
    Ok(thinking)
}

fn decode_output_config(raw: &Raw) -> Result<OutputConfig> {
    const PATH: &str = "output_config";
    let object = decode_object(raw, PATH)?;
    let mut config = OutputConfig {
        unknown_fields: object.unknown_fields(&["effort", "format"]),
        raw: raw.clone(),
        ..OutputConfig::default()
    };
    if let Some(effort) = object.get("effort")
        && !is_null(effort)
    {
        match unmarshal_string(effort.as_str()) {
            Ok(value) => config.effort = value.unwrap_or_default(),
            Err(_) => return Err(invalid_request(format!("{PATH}.effort must be a string"))),
        }
        if !matches!(
            config.effort.as_str(),
            "low" | "medium" | "high" | "xhigh" | "max"
        ) {
            return Err(invalid_request(format!(
                "{PATH}.effort must be low, medium, high, xhigh, or max"
            )));
        }
    }
    if let Some(format) = object.get("format")
        && !is_null(format)
    {
        let format_path = format!("{PATH}.format");
        let fields = decode_object(format, &format_path)?;
        let kind = required_nonempty_string(&fields, "type", &format!("{format_path}.type"))?;
        if kind != "json_schema" {
            return Err(invalid_request(format!(
                "{format_path}.type must be json_schema"
            )));
        }
        let Some(schema) = fields.get("schema") else {
            return Err(invalid_request(format!("{format_path}.schema is required")));
        };
        decode_object(schema, &format!("{format_path}.schema"))?;
        config.format = Some(JsonOutputFormat {
            unknown_fields: fields.unknown_fields(&["type", "schema"]),
            schema: schema.clone(),
            raw: format.clone(),
        });
    }
    Ok(config)
}

fn decode_metadata(raw: &Raw) -> Result<Metadata> {
    let object = decode_object(raw, "metadata")?;
    let mut metadata = Metadata {
        raw: raw.clone(),
        ..Metadata::default()
    };
    if let Some(user_id) = object.get("user_id") {
        match unmarshal_string(user_id.as_str()) {
            Ok(Some(value)) => metadata.user_id = value,
            _ => return Err(invalid_request("metadata.user_id must be a string")),
        }
    }
    Ok(metadata)
}

fn optional_cache_control(
    object: &Object,
    field: &str,
    path: &str,
) -> Result<Option<CacheControl>> {
    let Some(raw) = object.get(field) else {
        return Ok(None);
    };
    if is_null(raw) {
        return Ok(None);
    }
    let cache_object = decode_object(raw, path)?;
    let cache_type = required_nonempty_string(&cache_object, "type", &format!("{path}.type"))?;
    if cache_type != "ephemeral" {
        return Err(invalid_request(format!("{path}.type must be ephemeral")));
    }
    let mut cache = CacheControl {
        unknown_fields: cache_object.unknown_fields(&["type", "ttl"]),
        r#type: cache_type,
        raw: raw.clone(),
        ..CacheControl::default()
    };
    if let Some(ttl_raw) = cache_object.get("ttl") {
        match unmarshal_string(ttl_raw.as_str()) {
            Ok(ttl) => cache.ttl = ttl.unwrap_or_default(),
            Err(_) => return Err(invalid_request(format!("{path}.ttl must be 5m or 1h"))),
        }
        if cache.ttl != "5m" && cache.ttl != "1h" {
            return Err(invalid_request(format!("{path}.ttl must be 5m or 1h")));
        }
    }
    Ok(Some(cache))
}

fn decode_probability(raw: &Raw, path: &str) -> Result<f64> {
    match unmarshal_f64(raw.as_str()) {
        Ok(Some(value)) if (0.0..=1.0).contains(&value) => Ok(value),
        _ => Err(invalid_request(format!(
            "{path} must be a number from 0 through 1"
        ))),
    }
}

fn validate_content_placement(blocks: &[ContentBlock], placement: &str, path: &str) -> Result<()> {
    for (i, block) in blocks.iter().enumerate() {
        if block.unknown() {
            continue;
        }
        let allowed = match placement {
            "system" => block.text.is_some(),
            "user" => {
                block.text.is_some()
                    || block.image.is_some()
                    || block.audio.is_some()
                    || block.document.is_some()
                    || block.search_result.is_some()
                    || block.tool_result.is_some()
            }
            "assistant" => {
                block.text.is_some()
                    || block.tool_use.is_some()
                    || block.thinking.is_some()
                    || block.redacted_thinking.is_some()
            }
            "tool_result" => {
                block.text.is_some()
                    || block.image.is_some()
                    || block.audio.is_some()
                    || block.document.is_some()
                    || block.search_result.is_some()
            }
            "search_result" => block.text.is_some(),
            _ => false,
        };
        if !allowed {
            return Err(invalid_request(format!(
                "{path}[{i}] type {} is not valid in {placement} content",
                quote(&block.r#type)
            )));
        }
    }
    Ok(())
}

fn required_nonempty_string(object: &Object, field: &str, path: &str) -> Result<String> {
    let value = required_string(object, field, path)?;
    if value.is_empty() {
        return Err(invalid_request(format!("{path} must not be empty")));
    }
    Ok(value)
}

fn required_string(object: &Object, field: &str, path: &str) -> Result<String> {
    let Some(raw) = object.get(field) else {
        return Err(invalid_request(format!("{path} is required")));
    };
    match unmarshal_string(raw.as_str()) {
        Ok(Some(value)) => Ok(value),
        _ => Err(invalid_request(format!("{path} must be a string"))),
    }
}

fn decode_object(raw: &Raw, path: &str) -> Result<Object> {
    let trimmed = raw.as_str().trim();
    if trimmed == "null" || !trimmed.starts_with('{') {
        return Err(invalid_request(format!("{path} must be an object")));
    }
    match split_object(raw.as_str()) {
        Ok(Some(members)) => Ok(Object { members }),
        Ok(None) => Err(invalid_request(format!("{path} must be an object"))),
        Err(err) => Err(invalid_request(format!("{path} must be an object: {err}"))),
    }
}

fn supported_image_media_type(media_type: &str) -> bool {
    matches!(
        media_type,
        "image/jpeg" | "image/png" | "image/gif" | "image/webp"
    )
}

fn supported_document_media_type(media_type: &str) -> bool {
    media_type == "application/pdf"
}
