//! Port of `internal/anthropic/decode_test.go`.

use super::*;
use crate::encoding::STD_ENCODING;
use crate::json::is_valid;

fn decode_ok(body: &str) -> MessageRequest {
    match decode_request(body.as_bytes()) {
        Ok(req) => req,
        Err(err) => panic!("decode_request() error = {err}\nbody: {body}"),
    }
}

fn decode_invalid(body: &str) -> RequestError {
    let Err(err) = decode_request(body.as_bytes()) else {
        panic!("decode_request() returned no error for {body}");
    };
    assert!(
        err.status_code == 400
            && err.response.r#type == "error"
            && err.response.error.r#type == "invalid_request_error"
            && !err.response.error.message.is_empty(),
        "request error = {err:?}"
    );
    err
}

fn request_with_block(block: &str) -> String {
    format!(r#"{{"model":"m","max_tokens":1,"messages":[{{"role":"user","content":[{block}]}}]}}"#)
}

const VALID: &str = r#""model":"m","max_tokens":1,"messages":[{"role":"user","content":"x"}]"#;

fn with_valid(extra: &str) -> String {
    format!("{{{VALID},{extra}}}")
}

#[test]
fn decode_request_normalizes_string_content_and_system() {
    let req = decode_ok(
        r#"{
		"model":"claude-opus-4-1",
		"max_tokens":1024,
		"system":"be precise",
		"messages":[{"role":"user","content":"hello"}]
	}"#,
    );
    assert!(
        req.model == "claude-opus-4-1" && req.max_tokens == 1024,
        "identity = {req:?}"
    );
    assert!(
        req.system.len() == 1
            && req.system[0].r#type == "text"
            && req.system[0]
                .text
                .as_ref()
                .is_some_and(|t| t.text == "be precise"),
        "system = {:?}",
        req.system
    );
    assert!(
        req.messages.len() == 1
            && req.messages[0].role == "user"
            && req.messages[0].content.len() == 1,
        "messages = {:?}",
        req.messages
    );
    let block = &req.messages[0].content[0];
    assert!(
        block.r#type == "text" && block.text.as_ref().is_some_and(|t| t.text == "hello"),
        "message content = {block:?}"
    );
    assert_eq!(block.raw.as_str(), r#"{"type":"text","text":"hello"}"#);
}

#[test]
fn decode_count_tokens_request_matches_claude_code_shape_without_max_tokens() {
    let req = decode_count_tokens_request(
        br#"{
		"model":"clodex-custom-model",
		"messages":[{"role":"user","content":"foo"}],
		"tools":[]
	}"#,
    )
    .expect("decode_count_tokens_request");
    assert!(
        req.model == "clodex-custom-model"
            && req.max_tokens == 0
            && req.messages.len() == 1
            && req.messages[0].content[0].text.as_ref().unwrap().text == "foo",
        "count request = {req:?}"
    );
    for body in [
        r#"{"model":"m","max_tokens":null,"messages":[{"role":"user","content":"x"}]}"#,
        r#"{"model":"m","max_tokens":0,"messages":[{"role":"user","content":"x"}]}"#,
    ] {
        assert!(
            decode_count_tokens_request(body.as_bytes()).is_err(),
            "{body} accepted"
        );
    }
}

#[test]
fn decode_request_preserves_ordered_content_block_union() {
    let req = decode_ok(
        r#"{
		"model":"claude-opus-4-1",
		"max_tokens":4096,
		"system":[{"type":"text","text":"rules","cache_control":{"type":"ephemeral","ttl":"1h"}}],
		"messages":[{"role":"user","content":[
			{"type":"text","text":"before","future_text_field":true},
			{"type":"image","source":{"type":"base64","media_type":"image/png","data":"AQID"}},
			{"type":"image","source":{"type":"url","url":"https://example.com/a.png"}},
			{"type":"tool_result","tool_use_id":"toolu_1","is_error":false,"content":[
				{"type":"text","text":"result"},
				{"type":"image","source":{"type":"url","url":"http://example.com/result.webp"}}
			]}
		]},{"role":"assistant","content":[
			{"type":"tool_use","id":"toolu_1","name":"read","input":{"path":"a"},"cache_control":{"type":"ephemeral"}},
			{"type":"thinking","thinking":"","signature":"encrypted-signature"},
			{"type":"redacted_thinking","data":"opaque"},
			{"type":"server_tool_use","id":"srv_1","name":"web_search","input":{"query":"x"}},
			{"type":"future_block","value":7}
		]}]
	}"#,
    );
    assert!(
        req.system.len() == 1
            && req.system[0]
                .text
                .as_ref()
                .and_then(|t| t.cache_control.as_ref())
                .is_some_and(|c| c.ttl == "1h"),
        "system blocks = {:?}",
        req.system
    );
    let blocks: Vec<&ContentBlock> = req.messages[0]
        .content
        .iter()
        .chain(req.messages[1].content.iter())
        .collect();
    let want_types = [
        "text",
        "image",
        "image",
        "tool_result",
        "tool_use",
        "thinking",
        "redacted_thinking",
        "server_tool_use",
        "future_block",
    ];
    assert_eq!(blocks.len(), want_types.len(), "block count");
    for (i, want) in want_types.iter().enumerate() {
        assert_eq!(blocks[i].r#type, *want, "block {i} type");
        assert!(
            is_valid(blocks[i].raw.as_str()),
            "block {i} raw JSON invalid: {:?}",
            blocks[i].raw
        );
    }
    assert!(
        blocks[0].text.is_some() && blocks[0].raw.as_str().contains("future_text_field"),
        "text/raw = {:?}",
        blocks[0]
    );
    let image = blocks[1].image.as_ref().expect("base64 image");
    assert!(
        image.source.r#type == "base64"
            && image.source.media_type == "image/png"
            && image.source.data == "AQID",
        "base64 image = {image:?}"
    );
    let image = blocks[2].image.as_ref().expect("URL image");
    assert!(
        image.source.r#type == "url" && image.source.url == "https://example.com/a.png",
        "URL image = {image:?}"
    );
    let result = blocks[3].tool_result.as_ref().expect("tool result");
    let content = result.content.as_ref().expect("tool result content");
    assert!(
        result.tool_use_id == "toolu_1"
            && result.is_error == Some(false)
            && content.len() == 2
            && content[0].text.is_some()
            && content[1].image.is_some(),
        "tool result = {result:?}"
    );
    let tool_use = blocks[4].tool_use.as_ref().expect("tool use");
    assert!(
        tool_use.id == "toolu_1"
            && tool_use.name == "read"
            && tool_use.input.as_str() == r#"{"path":"a"}"#
            && tool_use.cache_control.is_some(),
        "tool use = {tool_use:?}"
    );
    let thinking = blocks[5].thinking.as_ref().expect("thinking");
    assert!(
        thinking.thinking.is_empty() && thinking.signature == "encrypted-signature",
        "thinking = {thinking:?}"
    );
    assert_eq!(
        blocks[6].redacted_thinking.as_ref().expect("redacted").data,
        "opaque"
    );
    for i in [7, 8] {
        assert!(
            blocks[i].unknown() && !blocks[i].raw.is_empty(),
            "unknown block {i} = {:?}",
            blocks[i]
        );
    }
}

#[test]
fn decode_request_accepts_tool_result_string_and_omitted_content() {
    let req = decode_ok(
        r#"{
		"model":"m","max_tokens":1,"messages":[{"role":"user","content":[
			{"type":"tool_result","tool_use_id":"a","content":"plain"},
			{"type":"tool_result","tool_use_id":"b"}
		]}]
	}"#,
    );
    let first = req.messages[0].content[0]
        .tool_result
        .as_ref()
        .expect("first");
    let second = req.messages[0].content[1]
        .tool_result
        .as_ref()
        .expect("second");
    let content = first.content.as_ref().expect("string tool result content");
    assert!(
        content.len() == 1 && content[0].text.as_ref().is_some_and(|t| t.text == "plain"),
        "string tool result = {first:?}"
    );
    assert!(second.content.is_none(), "omitted tool result = {second:?}");
}

#[test]
fn decode_request_accepts_supported_image_media_without_byte_cap() {
    for media_type in ["image/jpeg", "image/png", "image/gif", "image/webp"] {
        let body = request_with_block(&format!(
            r#"{{"type":"image","source":{{"type":"base64","media_type":"{media_type}","data":"AQID"}}}}"#
        ));
        let req = decode_ok(&body);
        assert_eq!(
            req.messages[0].content[0]
                .image
                .as_ref()
                .unwrap()
                .source
                .media_type,
            media_type
        );
    }

    let large = STD_ENCODING.encode(vec![0u8; 2 << 20]);
    let body = request_with_block(&format!(
        r#"{{"type":"image","source":{{"type":"base64","media_type":"image/png","data":"{large}"}}}}"#
    ));
    let req = decode_ok(&body);
    assert_eq!(
        req.messages[0].content[0]
            .image
            .as_ref()
            .unwrap()
            .source
            .data
            .len(),
        large.len()
    );
}

#[test]
fn decode_request_rejects_malformed_image_sources() {
    let tests = [
        (
            "missing source type",
            r#"{"type":"image","source":{"media_type":"image/png","data":"AQID"}}"#,
        ),
        (
            "unsupported source type",
            r#"{"type":"image","source":{"type":"file","file_id":"file_1"}}"#,
        ),
        (
            "missing media type",
            r#"{"type":"image","source":{"type":"base64","data":"AQID"}}"#,
        ),
        (
            "unsupported media type",
            r#"{"type":"image","source":{"type":"base64","media_type":"image/bmp","data":"AQID"}}"#,
        ),
        (
            "missing base64 data",
            r#"{"type":"image","source":{"type":"base64","media_type":"image/png"}}"#,
        ),
        (
            "invalid alphabet",
            r#"{"type":"image","source":{"type":"base64","media_type":"image/png","data":"%%%"}}"#,
        ),
        (
            "missing padding",
            r#"{"type":"image","source":{"type":"base64","media_type":"image/png","data":"YQ"}}"#,
        ),
        (
            "noncanonical trailing bits",
            r#"{"type":"image","source":{"type":"base64","media_type":"image/png","data":"AB=="}}"#,
        ),
        ("missing URL", r#"{"type":"image","source":{"type":"url"}}"#),
        (
            "relative URL",
            r#"{"type":"image","source":{"type":"url","url":"/image.png"}}"#,
        ),
        (
            "FTP URL",
            r#"{"type":"image","source":{"type":"url","url":"ftp://example.com/a.png"}}"#,
        ),
        (
            "URL missing host",
            r#"{"type":"image","source":{"type":"url","url":"https:///a.png"}}"#,
        ),
    ];
    for (name, block) in tests {
        let err = decode_invalid(&request_with_block(block));
        assert!(!err.response.error.message.is_empty(), "{name}");
    }
}

#[test]
fn decode_request_error_messages_match_go_text() {
    // Messages produced by the Go decoder for the same inputs.
    let cases = [
        (r#"{"model":"#.to_string(), "body must contain valid JSON: unexpected EOF"),
        ("".to_string(), "body must contain valid JSON: EOF"),
        (r#"{"model":x}"#.to_string(), "body must contain valid JSON: invalid character 'x' looking for beginning of value"),
        (format!("{{{VALID}}} {{}}"), "body must contain exactly one JSON value"),
        (format!("{{{VALID}}} x"), "body has invalid trailing data: invalid character 'x' looking for beginning of value"),
        ("[]".to_string(), "request must be an object"),
        ("null".to_string(), "request must be an object"),
        (r#"{"max_tokens":1}"#.to_string(), "model is required"),
        (r#"{"model":"","max_tokens":1}"#.to_string(), "model must not be empty"),
        (r#"{"model":"m","max_tokens":1.5}"#.to_string(), "max_tokens must be an integer"),
        (r#"{"model":"m","max_tokens":1,"messages":[{"role":"tool","content":"x"}]}"#.to_string(), "messages[0].role must be user, assistant, or system"),
        (
            request_with_block(r#"{"type":"image","source":{"type":"file","file_id":"f"}}"#),
            r#"messages[0].content[0].source.type "file" is unsupported"#,
        ),
        (
            request_with_block(r#"{"type":"image","source":{"type":"base64","media_type":"image/png","data":"YQ"}}"#),
            "messages[0].content[0].source.data must be strict base64: illegal base64 data at input byte 0",
        ),
        (
            request_with_block(r#"{"type":"image","source":{"type":"base64","media_type":"image/png","data":"AB=="}}"#),
            "messages[0].content[0].source.data must be strict base64: illegal base64 data at input byte 2",
        ),
        (
            request_with_block(r#"{"type":"image","source":{"type":"base64","media_type":"image/png","data":"A B"}}"#),
            "messages[0].content[0].source.data must be strict base64",
        ),
        (
            request_with_block(r#"{"type":"image","source":{"type":"url","url":"https:///a.png"}}"#),
            "messages[0].content[0].source.url must be an absolute HTTP or HTTPS URL",
        ),
        (
            r#"{"model":"m","max_tokens":1,"messages":[{"role":"user","content":[{"type":"Tool_Use","id":"u","name":"n","input":{}}]}]}"#.to_string(),
            r#"messages[0].content[0] type "tool_use" is not valid in user content"#,
        ),
        (with_valid(r#""tool_choice":{"type":"fut\"ure"}"#), r#"tool_choice.type "fut\"ure" is unsupported"#),
        (with_valid(r#""thinking":{"type":"enabled"}"#), "thinking.budget_tokens is required and must be an integer"),
        (with_valid(r#""temperature":1.1"#), "temperature must be a number from 0 through 1"),
        (with_valid(r#""cache_control":{"type":"ephemeral","ttl":"2h"}"#), "cache_control.ttl must be 5m or 1h"),
        (with_valid(r#""metadata":"x""#), "metadata must be an object"),
        (with_valid(r#""output_config":{"effort":"unknown"}"#), "output_config.effort must be low, medium, high, xhigh, or max"),
    ];
    for (body, want) in cases {
        let err = decode_invalid(&body);
        assert_eq!(err.response.error.message, want, "body: {body}");
        assert_eq!(err.to_string(), format!("anthropic request: {want}"));
    }
}

#[test]
fn decode_request_accepts_http_and_https_images() {
    for image_url in [
        "http://example.com/a.png",
        "https://example.com/a.png?x=1#fragment",
    ] {
        let body = request_with_block(&format!(
            r#"{{"type":"image","source":{{"type":"url","url":"{image_url}"}}}}"#
        ));
        assert_eq!(
            decode_ok(&body).messages[0].content[0]
                .image
                .as_ref()
                .unwrap()
                .source
                .url,
            image_url
        );
    }
}

#[test]
fn decode_request_tools_tool_choice_thinking_and_controls() {
    let tests: [(&str, &str, &str, &str, Option<bool>); 4] = [
        ("auto", r#"{"type":"auto"}"#, "auto", "", None),
        (
            "any parallel disabled",
            r#"{"type":"any","disable_parallel_tool_use":true}"#,
            "any",
            "",
            Some(true),
        ),
        (
            "named tool",
            r#"{"type":"tool","name":"read","disable_parallel_tool_use":false}"#,
            "tool",
            "read",
            Some(false),
        ),
        ("none", r#"{"type":"none"}"#, "none", "", None),
    ];
    for (name, choice, want_type, want_name, want_disable) in tests {
        let body = format!(
            r#"{{
				"model":"m","max_tokens":999999999999999999,
				"messages":[{{"role":"user","content":"go"}}],
				"tools":[
					{{"name":"read","description":"read file","input_schema":{{"type":"object","properties":{{"path":{{"type":"string"}}}},"required":["path"]}},"cache_control":{{"type":"ephemeral","ttl":"5m"}},"future":1}},
					{{"type":"web_search_20250305","name":"web_search","max_uses":3}}
				],
				"tool_choice":{choice},
				"thinking":{{"type":"enabled","budget_tokens":2048}},
				"stop_sequences":["END","STOP"],
				"temperature":0,"top_p":1,"stream":true,
				"metadata":{{"user_id":"opaque-user","future":"kept"}},
				"cache_control":{{"type":"ephemeral"}},
				"future_top_level":{{"a":1}}
			}}"#
        );
        let req = decode_ok(&body);
        let tc = req
            .tool_choice
            .as_ref()
            .unwrap_or_else(|| panic!("{name}: no tool_choice"));
        assert!(
            req.max_tokens == 999_999_999_999_999_999
                && tc.r#type == want_type
                && tc.name == want_name,
            "{name}: controls = max={} choice={tc:?}",
            req.max_tokens
        );
        assert_eq!(
            tc.disable_parallel_tool_use, want_disable,
            "{name}: disable_parallel_tool_use"
        );
        assert!(
            req.tools.len() == 2
                && !req.tools[0].unknown
                && req.tools[0].name == "read"
                && req.tools[0].cache_control.is_some()
                && is_valid(req.tools[0].input_schema.as_str()),
            "{name}: tools = {:?}",
            req.tools
        );
        assert_eq!(
            req.tools[0].unknown_fields, 1,
            "{name}: tool unknown fields"
        );
        assert!(
            req.tools[1].unknown
                && req.tools[1].r#type == "web_search_20250305"
                && is_valid(req.tools[1].raw.as_str()),
            "{name}: server tool = {:?}",
            req.tools[1]
        );
        let thinking = req.thinking.as_ref().expect("thinking");
        assert!(
            thinking.r#type == "enabled" && thinking.budget_tokens == 2048,
            "{name}: thinking = {thinking:?}"
        );
        assert!(
            req.stop_sequences.len() == 2
                && req.temperature == Some(0.0)
                && req.top_p == Some(1.0)
                && req.stream,
            "{name}: sampling/stream controls = {req:?}"
        );
        let metadata = req.metadata.as_ref().expect("metadata");
        assert!(
            metadata.user_id == "opaque-user"
                && metadata.raw.as_str().contains("future")
                && req.cache_control.is_some(),
            "{name}: metadata/cache = {metadata:?} / {:?}",
            req.cache_control
        );
        assert!(
            req.extra.contains_key("future_top_level"),
            "{name}: extra fields = {:?}",
            req.extra
        );
    }
}

#[test]
fn decode_request_accepts_thinking_config_variants() {
    let tests = [
        (
            "enabled",
            r#"{"type":"enabled","budget_tokens":1024,"display":"omitted"}"#,
            "enabled",
            "omitted",
            1024,
        ),
        ("disabled", r#"{"type":"disabled"}"#, "disabled", "", 0),
        (
            "adaptive",
            r#"{"type":"adaptive","display":"summarized"}"#,
            "adaptive",
            "summarized",
            0,
        ),
        // Claude Code 2.1.350 sends this with beta thinking-display-updates-2026-08-18.
        (
            "adaptive updates",
            r#"{"type":"adaptive","display":"updates"}"#,
            "adaptive",
            "updates",
            0,
        ),
        (
            "future display",
            r#"{"type":"adaptive","display":"full"}"#,
            "adaptive",
            "full",
            0,
        ),
    ];
    for (name, raw, want_type, want_display, want_budget) in tests {
        let body = format!(
            r#"{{"model":"m","max_tokens":1,"messages":[{{"role":"user","content":"x"}}],"thinking":{raw}}}"#
        );
        let got = decode_ok(&body)
            .thinking
            .unwrap_or_else(|| panic!("{name}: no thinking"));
        assert!(
            got.r#type == want_type
                && got.display == want_display
                && got.budget_tokens == want_budget,
            "{name}: thinking = {got:?}"
        );
    }
}

#[test]
fn decode_request_validates_required_fields_and_union_types() {
    let tests = [
        ("malformed JSON", r#"{"model":"#.to_string()),
        ("trailing JSON", format!("{{{VALID}}} {{}}")),
        ("root must be object", "[]".to_string()),
        ("model required", r#"{"max_tokens":1,"messages":[{"role":"user","content":"x"}]}"#.to_string()),
        ("max tokens required", r#"{"model":"m","messages":[{"role":"user","content":"x"}]}"#.to_string()),
        ("negative max tokens", r#"{"model":"m","max_tokens":-1,"messages":[{"role":"user","content":"x"}]}"#.to_string()),
        ("zero max tokens", r#"{"model":"m","max_tokens":0,"messages":[{"role":"user","content":"x"}]}"#.to_string()),
        ("messages required", r#"{"model":"m","max_tokens":1}"#.to_string()),
        ("messages nonempty", r#"{"model":"m","max_tokens":1,"messages":[]}"#.to_string()),
        ("role required", r#"{"model":"m","max_tokens":1,"messages":[{"content":"x"}]}"#.to_string()),
        ("role valid", r#"{"model":"m","max_tokens":1,"messages":[{"role":"tool","content":"x"}]}"#.to_string()),
        ("message content required", r#"{"model":"m","max_tokens":1,"messages":[{"role":"user"}]}"#.to_string()),
        ("block type required", r#"{"model":"m","max_tokens":1,"messages":[{"role":"user","content":[{"text":"x"}]}]}"#.to_string()),
        ("text required", r#"{"model":"m","max_tokens":1,"messages":[{"role":"user","content":[{"type":"text"}]}]}"#.to_string()),
        ("tool use fields required", request_with_block(r#"{"type":"tool_use","name":"read","input":{}}"#)),
        (
            "tool use input object",
            r#"{"model":"m","max_tokens":1,"messages":[{"role":"assistant","content":[{"type":"tool_use","id":"u","name":"read","input":[]}]}]}"#.to_string(),
        ),
        ("tool result ID required", request_with_block(r#"{"type":"tool_result","content":"x"}"#)),
        ("tool result null content", request_with_block(r#"{"type":"tool_result","tool_use_id":"u","content":null}"#)),
        ("thinking fields required", request_with_block(r#"{"type":"thinking","thinking":"x"}"#)),
        ("redacted data required", request_with_block(r#"{"type":"redacted_thinking"}"#)),
        ("tool name required", with_valid(r#""tools":[{"input_schema":{"type":"object"}}]"#)),
        ("tool schema required", with_valid(r#""tools":[{"name":"read"}]"#)),
        ("tool schema object", with_valid(r#""tools":[{"name":"read","input_schema":[]}]"#)),
        ("tool choice type required", with_valid(r#""tool_choice":{}"#)),
        ("tool choice type valid", with_valid(r#""tool_choice":{"type":"future"}"#)),
        ("named tool choice name required", with_valid(r#""tool_choice":{"type":"tool"}"#)),
        ("thinking type required", with_valid(r#""thinking":{}"#)),
        ("thinking type valid", with_valid(r#""thinking":{"type":"future"}"#)),
        ("enabled thinking budget required", with_valid(r#""thinking":{"type":"enabled"}"#)),
        ("enabled thinking positive budget", with_valid(r#""thinking":{"type":"enabled","budget_tokens":0}"#)),
        ("thinking display string", with_valid(r#""thinking":{"type":"adaptive","display":1}"#)),
        ("thinking display non-empty", with_valid(r#""thinking":{"type":"adaptive","display":""}"#)),
        ("temperature range", with_valid(r#""temperature":1.1"#)),
        ("top p range", with_valid(r#""top_p":-0.1"#)),
        ("metadata object", with_valid(r#""metadata":"x""#)),
        ("cache type", with_valid(r#""cache_control":{"type":"forever"}"#)),
        ("cache ttl", with_valid(r#""cache_control":{"type":"ephemeral","ttl":"2h"}"#)),
    ];
    for (name, body) in tests {
        let err = decode_invalid(&body);
        assert!(!err.response.error.message.is_empty(), "{name}");
    }
}

#[test]
fn decode_request_rejects_null_and_non_string_stop_sequence_elements() {
    for (name, stops) in [
        ("null element", "[null]"),
        ("string then null", r#"["END", null]"#),
        ("number element", "[1]"),
        ("empty string", r#"[""]"#),
        ("string then empty", r#"["END", ""]"#),
    ] {
        let err = decode_invalid(&with_valid(&format!(r#""stop_sequences":{stops}"#)));
        assert_eq!(
            err.response.error.message, "stop_sequences must be an array of strings",
            "{name}"
        );
    }
}

#[test]
fn decode_request_rejects_empty_message_and_system_content_arrays() {
    decode_invalid(r#"{"model":"m","max_tokens":1,"messages":[{"role":"user","content":[]}]}"#);
    decode_invalid(
        r#"{"model":"m","max_tokens":1,"system":[],"messages":[{"role":"user","content":"x"}]}"#,
    );

    let req = decode_ok(
        r#"{
		"model":"m","max_tokens":1,"messages":[{"role":"user","content":[
			{"type":"tool_result","tool_use_id":"b"}
		]}]
	}"#,
    );
    let got = req.messages[0].content[0].tool_result.as_ref();
    assert!(
        got.is_some_and(|r| r.content.is_none()),
        "omitted tool result content = {got:?}, want None"
    );
}

#[test]
fn decode_request_preserves_raw_extras_on_message_tool_choice_thinking_and_cache_control() {
    let req = decode_ok(
        r#"{
		"model":"m","max_tokens":1,
		"messages":[{"role":"user","future":1,"content":"x"}],
		"tool_choice":{"type":"auto","future_choice":true},
		"thinking":{"type":"disabled","future_thinking":true},
		"cache_control":{"type":"ephemeral","foo":1}
	}"#,
    );
    assert!(
        req.messages[0].raw.as_str().contains(r#""future":1"#),
        "message raw = {:?}",
        req.messages[0].raw
    );
    assert_eq!(req.messages[0].unknown_fields, 1);
    let choice = req.tool_choice.as_ref().expect("tool_choice");
    assert!(
        choice.raw.as_str().contains(r#""future_choice":true"#),
        "tool_choice raw = {choice:?}"
    );
    let thinking = req.thinking.as_ref().expect("thinking");
    assert!(
        thinking.raw.as_str().contains(r#""future_thinking":true"#),
        "thinking raw = {thinking:?}"
    );
    let cache = req.cache_control.as_ref().expect("cache_control");
    assert!(
        cache.raw.as_str().contains(r#""foo":1"#),
        "cache_control raw = {cache:?}"
    );
}

#[test]
fn decode_request_rejects_null_scalars() {
    let tests = [
        (
            "max tokens",
            r#"{"model":"m","max_tokens":null,"messages":[{"role":"user","content":"x"}]}"#
                .to_string(),
        ),
        ("text", request_with_block(r#"{"type":"text","text":null}"#)),
        (
            "image data",
            request_with_block(
                r#"{"type":"image","source":{"type":"base64","media_type":"image/png","data":null}}"#,
            ),
        ),
        (
            "thinking",
            request_with_block(r#"{"type":"thinking","thinking":null,"signature":"s"}"#),
        ),
        ("stream", with_valid(r#""stream":null"#)),
        ("temperature", with_valid(r#""temperature":null"#)),
        (
            "metadata user",
            with_valid(r#""metadata":{"user_id":null}"#),
        ),
        (
            "tool description",
            with_valid(
                r#""tools":[{"name":"read","description":null,"input_schema":{"type":"object"}}]"#,
            ),
        ),
        (
            "tool choice parallel flag",
            with_valid(r#""tool_choice":{"type":"auto","disable_parallel_tool_use":null}"#),
        ),
        (
            "tool result error flag",
            request_with_block(r#"{"type":"tool_result","tool_use_id":"u","is_error":null}"#),
        ),
    ];
    for (name, body) in tests {
        let err = decode_invalid(&body);
        assert!(!err.response.error.message.is_empty(), "{name}");
    }
}

#[test]
fn decode_request_accepts_unknown_fields_and_empty_required_strings() {
    let req = decode_ok(
        r#"{
		"model":"m","max_tokens":1,"unknown":true,
		"messages":[{"role":"assistant","future":1,"content":[
			{"type":"text","text":""},
			{"type":"thinking","thinking":"","signature":"opaque"},
			{"type":"redacted_thinking","data":"opaque"}
		]}]
	}"#,
    );
    assert!(
        req.max_tokens == 1 && req.messages[0].content.len() == 3,
        "request = {req:?}"
    );
}

#[test]
fn decode_request_rejects_known_blocks_in_invalid_roles_and_placements() {
    for body in [
        r#"{"model":"m","max_tokens":1,"system":[{"type":"image","source":{"type":"url","url":"https://example.com/a.png"}}],"messages":[{"role":"user","content":"x"}]}"#,
        r#"{"model":"m","max_tokens":1,"messages":[{"role":"user","content":[{"type":"tool_use","id":"u","name":"n","input":{}}]}]}"#,
        r#"{"model":"m","max_tokens":1,"messages":[{"role":"user","content":[{"type":"Tool_Use","id":"u","name":"n","input":{}}]}]}"#,
        r#"{"model":"m","max_tokens":1,"messages":[{"role":"user","content":[{"type":"thinking","thinking":"x","signature":"s"}]}]}"#,
        r#"{"model":"m","max_tokens":1,"messages":[{"role":"assistant","content":[{"type":"image","source":{"type":"url","url":"https://example.com/a.png"}}]}]}"#,
        r#"{"model":"m","max_tokens":1,"messages":[{"role":"assistant","content":[{"type":"tool_result","tool_use_id":"u","content":"x"}]}]}"#,
        r#"{"model":"m","max_tokens":1,"messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"u","content":[{"type":"tool_use","id":"nested","name":"n","input":{}}]}]}]}"#,
    ] {
        decode_invalid(body);
    }
}

#[test]
fn decode_request_rejects_empty_opaque_and_image_payloads() {
    for body in [
        request_with_block(r#"{"type":"image","source":{"type":"base64","media_type":"image/png","data":""}}"#),
        r#"{"model":"m","max_tokens":1,"messages":[{"role":"assistant","content":[{"type":"thinking","thinking":"","signature":""}]}]}"#.to_string(),
        r#"{"model":"m","max_tokens":1,"messages":[{"role":"assistant","content":[{"type":"redacted_thinking","data":""}]}]}"#.to_string(),
    ] {
        decode_invalid(&body);
    }
}

#[test]
fn decode_request_cache_control_at_known_legal_locations() {
    let req = decode_ok(
        r#"{
		"model":"m","max_tokens":1,"cache_control":{"type":"ephemeral","ttl":"1h"},
		"system":[{"type":"text","text":"s","cache_control":{"type":"ephemeral"}}],
		"messages":[{"role":"user","content":[
			{"type":"text","text":"t","cache_control":{"type":"ephemeral"}},
			{"type":"image","source":{"type":"url","url":"https://example.com/a"},"cache_control":{"type":"ephemeral"}},
			{"type":"tool_result","tool_use_id":"u","content":"r","cache_control":{"type":"ephemeral"}}
		]},{"role":"assistant","content":[
			{"type":"tool_use","id":"u","name":"n","input":{},"cache_control":{"type":"ephemeral"}}
		]}],
		"tools":[{"name":"n","input_schema":{"type":"object"},"cache_control":{"type":"ephemeral"}}]
	}"#,
    );
    let user = &req.messages[0].content;
    let assistant = &req.messages[1].content;
    assert!(
        req.cache_control.is_some()
            && req.system[0].text.as_ref().unwrap().cache_control.is_some()
            && user[0].text.as_ref().unwrap().cache_control.is_some()
            && user[1].image.as_ref().unwrap().cache_control.is_some()
            && user[2]
                .tool_result
                .as_ref()
                .unwrap()
                .cache_control
                .is_some()
            && assistant[0]
                .tool_use
                .as_ref()
                .unwrap()
                .cache_control
                .is_some()
            && req.tools[0].cache_control.is_some(),
        "cache controls not retained: {req:?}"
    );
}

#[test]
fn decode_rejects_malformed_output_config_and_tool_strict() {
    let prefix = r#"{"model":"m","max_tokens":64,"messages":[{"role":"user","content":"x"}],"#;
    for invalid in [
        r#""output_config":[]"#,
        r#""output_config":{"effort":true}"#,
        r#""output_config":{"effort":"unknown"}"#,
        r#""output_config":{"format":[]}"#,
        r#""output_config":{"format":{"type":"text","schema":{}}}"#,
        r#""output_config":{"format":{"type":"json_schema"}}"#,
        r#""output_config":{"format":{"type":"json_schema","schema":[]}}"#,
        r#""tools":[{"name":"lookup","input_schema":{},"strict":"true"}]"#,
    ] {
        let body = format!("{prefix}{invalid}}}");
        assert!(
            decode_request(body.as_bytes()).is_err(),
            "malformed request was accepted: {invalid}"
        );
    }
}

#[test]
fn decode_accepts_in_array_system_message() {
    // Claude Code 2.1.x (headless -p with agent definitions present) sends a role:"system"
    // entry INSIDE messages[] — the agent-types listing. The real Anthropic API accepts it;
    // rejecting it hard-fails every such session through the proxy.
    let body = r#"{"model":"m","max_tokens":1,"messages":[
		{"role":"user","content":"hi"},
		{"role":"system","content":[{"type":"text","text":"Available agent types..."}]},
		{"role":"assistant","content":"ok"}
	]}"#;
    let request = decode_request(body.as_bytes()).expect("decode_request");
    assert!(
        request.messages.len() == 3 && request.messages[1].role == "system",
        "messages = {:?}, want system entry preserved at index 1",
        request.messages
    );
    assert!(
        request.messages[1].content[0].text.is_some(),
        "system message content = {:?}",
        request.messages[1].content
    );
}

#[test]
fn decode_rejects_tool_blocks_in_system_message() {
    let body = r#"{"model":"m","max_tokens":1,"messages":[
		{"role":"system","content":[{"type":"tool_use","id":"t","name":"n","input":{}}]}
	]}"#;
    assert!(
        decode_request(body.as_bytes()).is_err(),
        "decode_request accepted tool_use in system content"
    );
}

// Claude Code PDF Read emits type:document with a base64 application/pdf source, often nested in
// tool_result. cache_control:null is treated as absent.
const DOCUMENT_PDF_FIXTURE: &str = r#"{
	"model":"claude-opus-4-1",
	"max_tokens":1024,
	"messages":[{"role":"user","content":[
		{"type":"text","text":"Read this PDF"},
		{"type":"document","source":{"type":"base64","media_type":"application/pdf","data":"JVBERi0xLjQ="},"title":"notes.pdf","cache_control":null},
		{"type":"document","source":{"type":"url","url":"https://example.com/spec.pdf"}},
		{"type":"tool_result","tool_use_id":"toolu_read_pdf","content":[
			{"type":"document","source":{"type":"base64","media_type":"application/pdf","data":"JVBERi0xLjQ="},"cache_control":null}
		]},
		{"type":"search_result","source":"https://example.com/page","title":"Example","content":[{"type":"text","text":"snippet"}],"cache_control":null},
		{"type":"future_block","value":7}
	]}]
}"#;

#[test]
fn decode_request_decodes_document_pdf_and_search_result_as_first_class() {
    let req = decode_ok(DOCUMENT_PDF_FIXTURE);
    let blocks = &req.messages[0].content;
    assert_eq!(blocks.len(), 6, "block count: {blocks:?}");

    let pdf = &blocks[1];
    let document = pdf.document.as_ref().expect("document");
    assert!(
        pdf.r#type == "document" && !pdf.unknown(),
        "document block = {pdf:?}"
    );
    let source = &document.source;
    assert!(
        source.r#type == "base64"
            && source.media_type == "application/pdf"
            && source.data == "JVBERi0xLjQ="
            && source.url.is_empty(),
        "base64 document source = {source:?}"
    );
    assert_eq!(document.title, "notes.pdf");
    assert!(
        document.cache_control.is_none(),
        "cache_control:null should be absent"
    );
    assert!(
        is_valid(pdf.raw.as_str()) && pdf.raw.as_str().contains(r#""type":"document""#),
        "document raw = {:?}",
        pdf.raw
    );

    let url_doc = blocks[2].document.as_ref().expect("URL document");
    assert!(
        url_doc.source.r#type == "url" && url_doc.source.url == "https://example.com/spec.pdf",
        "URL document = {url_doc:?}"
    );

    let nested = blocks[3].tool_result.as_ref().expect("tool_result");
    let nested_content = nested.content.as_ref().expect("nested content");
    assert!(
        nested_content.len() == 1
            && nested_content[0].document.is_some()
            && !nested_content[0].unknown(),
        "tool_result nested document = {nested:?}"
    );
    let nested_doc = nested_content[0].document.as_ref().unwrap();
    assert!(
        nested_doc.source.r#type == "base64"
            && nested_doc.source.media_type == "application/pdf"
            && nested_doc.source.data == "JVBERi0xLjQ=",
        "nested document source = {:?}",
        nested_doc.source
    );
    assert!(
        nested_doc.cache_control.is_none(),
        "nested cache_control:null should be absent"
    );

    let search = &blocks[4];
    let result = search.search_result.as_ref().expect("search_result");
    assert!(
        search.r#type == "search_result" && !search.unknown(),
        "search_result block = {search:?}"
    );
    assert!(
        result.source == "https://example.com/page" && result.title == "Example",
        "search_result identity = {result:?}"
    );
    assert!(
        result.content.len() == 1
            && result.content[0]
                .text
                .as_ref()
                .is_some_and(|t| t.text == "snippet"),
        "search_result content = {result:?}"
    );
    assert!(
        result.cache_control.is_none(),
        "search_result cache_control:null should be absent"
    );

    assert!(
        blocks[5].unknown() && blocks[5].r#type == "future_block",
        "future block = {:?}",
        blocks[5]
    );
}

#[test]
fn decode_request_rejects_document_and_search_result_in_system_and_assistant() {
    let pdf = r#"{"type":"document","source":{"type":"base64","media_type":"application/pdf","data":"JVBERi0xLjQ="}}"#;
    let search = r#"{"type":"search_result","source":"https://example.com/page","title":"Example","content":[{"type":"text","text":"snippet"}]}"#;
    for body in [
        format!(
            r#"{{"model":"m","max_tokens":1,"system":[{pdf}],"messages":[{{"role":"user","content":"x"}}]}}"#
        ),
        format!(
            r#"{{"model":"m","max_tokens":1,"messages":[{{"role":"system","content":[{pdf}]}}]}}"#
        ),
        format!(
            r#"{{"model":"m","max_tokens":1,"messages":[{{"role":"assistant","content":[{pdf}]}}]}}"#
        ),
        format!(
            r#"{{"model":"m","max_tokens":1,"system":[{search}],"messages":[{{"role":"user","content":"x"}}]}}"#
        ),
        format!(
            r#"{{"model":"m","max_tokens":1,"messages":[{{"role":"assistant","content":[{search}]}}]}}"#
        ),
    ] {
        decode_invalid(&body);
    }
}

#[test]
fn decode_request_rejects_malformed_document_sources() {
    let tests = [
        ("missing source", r#"{"type":"document"}"#),
        (
            "missing source type",
            r#"{"type":"document","source":{"media_type":"application/pdf","data":"JVBERi0xLjQ="}}"#,
        ),
        (
            "unsupported source type",
            r#"{"type":"document","source":{"type":"file","file_id":"file_1"}}"#,
        ),
        (
            "missing media type",
            r#"{"type":"document","source":{"type":"base64","data":"JVBERi0xLjQ="}}"#,
        ),
        (
            "unsupported media type",
            r#"{"type":"document","source":{"type":"base64","media_type":"application/msword","data":"JVBERi0xLjQ="}}"#,
        ),
        (
            "missing base64 data",
            r#"{"type":"document","source":{"type":"base64","media_type":"application/pdf"}}"#,
        ),
        (
            "invalid alphabet",
            r#"{"type":"document","source":{"type":"base64","media_type":"application/pdf","data":"%%%"}}"#,
        ),
        (
            "empty data",
            r#"{"type":"document","source":{"type":"base64","media_type":"application/pdf","data":""}}"#,
        ),
        (
            "missing URL",
            r#"{"type":"document","source":{"type":"url"}}"#,
        ),
        (
            "relative URL",
            r#"{"type":"document","source":{"type":"url","url":"/doc.pdf"}}"#,
        ),
        (
            "FTP URL",
            r#"{"type":"document","source":{"type":"url","url":"ftp://example.com/a.pdf"}}"#,
        ),
    ];
    for (name, block) in tests {
        let err = decode_invalid(&request_with_block(block));
        assert!(!err.response.error.message.is_empty(), "{name}");
    }
}

#[test]
fn decode_accepts_lone_surrogate_escapes_like_go() {
    // JavaScript's JSON.stringify emits lone surrogates as \udXXX escapes; Go decodes them as
    // U+FFFD instead of rejecting the request.
    let req = decode_ok(
        r#"{"model":"m","max_tokens":1,"messages":[{"role":"user","content":"a\ud83db"}]}"#,
    );
    assert_eq!(
        req.messages[0].content[0].text.as_ref().unwrap().text,
        "a\u{FFFD}b"
    );
}

#[test]
fn error_response_marshals_like_go() {
    let err = decode_invalid(r#"{"max_tokens":1}"#);
    assert_eq!(
        json::to_string(&err.response.to_json()),
        r#"{"type":"error","error":{"type":"invalid_request_error","message":"model is required"}}"#
    );
}

#[test]
fn image_url_validation_matches_go_url_parse() {
    // Accept/reject verdicts checked against Go 1.26.12 url.Parse + the decoder's
    // http/https, Host and Hostname() conditions.
    for (url, ok) in [
        ("http://example.com/a.png", true),
        ("https://example.com/a.png?x=1#fragment", true),
        ("HTTPS://Example.com:8443/x", true),
        ("https://user:pa%20ss@example.com/", true),
        ("https://[::1]:80/x", true),
        ("https://[fe80::1%25en0]/", true),
        ("https://ex%C3%A9.com/", true),
        ("/image.png", false),
        ("ftp://example.com/a.png", false),
        ("https:///a.png", false),
        ("https:example.com", false),
        ("https://exa mple.com/", false),
        ("https://example.com:80:90/", false),
        ("https://example.com:port/", false),
        ("https://[1.2.3.4]/", false),
        ("https://[::1/", false),
        ("https://x[::1]/", false),
        ("https://example.com/%zz", false),
        ("https://example.com/#%zz", false),
        ("https://%41.com/", false),
        ("https://exa\u{7}mple.com/", false),
        ("https://:80/", false),
        ("https://us er@example.com/", false),
        (":foo", false),
    ] {
        let body = request_with_block(&format!(
            r#"{{"type":"image","source":{{"type":"url","url":{}}}}}"#,
            json::quote(url)
        ));
        assert_eq!(decode_request(body.as_bytes()).is_ok(), ok, "{url}");
    }
}

#[test]
fn strict_base64_errors_match_go() {
    // Offsets checked against Go base64.StdEncoding.Strict().DecodeString.
    for (data, want) in [
        ("Zg", Some(0)),
        ("Zg=", Some(3)),
        ("AB==", Some(2)),
        ("%%%", Some(0)),
        ("AAAAA", Some(4)),
        ("Zm9vYg", Some(4)),
        ("AA==AAAA", Some(4)),
        ("AQID", None),
    ] {
        let body = request_with_block(&format!(
            r#"{{"type":"image","source":{{"type":"base64","media_type":"image/png","data":"{data}"}}}}"#
        ));
        let got = decode_request(body.as_bytes())
            .err()
            .map(|e| e.response.error.message);
        let want = want.map(|n| {
            format!("messages[0].content[0].source.data must be strict base64: illegal base64 data at input byte {n}")
        });
        assert_eq!(got, want, "{data}");
    }
}
