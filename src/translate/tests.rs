use super::*;
use crate::anthropic::{decode_count_tokens_request, decode_request};
use crate::json::Value;

fn decode(body: &str) -> MessageRequest {
    match decode_request(body.as_bytes()) {
        Ok(req) => req,
        Err(err) => panic!("DecodeRequest() error = {err}"),
    }
}

fn normal_selection() -> Selection {
    let mut selection = Selection::default();
    selection.model.slug = "gpt-5.4-mini".into();
    selection.model.supports_parallel_tool_calls = true;
    selection.model.supports_image_detail_original = true;
    selection.effort = "low".into();
    selection
}

fn translate_ok(req: &MessageRequest, selection: &Selection, options: &Options) -> TranslateResult {
    match translate_request(req, selection, options) {
        Ok(result) => result,
        Err(err) => panic!("TranslateRequest() error = {err}"),
    }
}

fn no_options() -> Options {
    Options::default()
}

fn warning_count(warnings: &[Warning], kind: &str) -> usize {
    warnings
        .iter()
        .find(|warning| warning.kind == kind)
        .map_or(0, |warning| warning.count)
}

fn wire(result: &TranslateResult) -> String {
    result.request.marshal()
}

/// Go `map[string]json.RawMessage` of the marshalled request.
fn fields(wire: &str) -> Vec<(String, String)> {
    json::split_object(wire)
        .expect("valid JSON")
        .expect("object")
        .into_iter()
        .map(|(k, v)| (k, v.into_string()))
        .collect()
}

fn field<'a>(fields: &'a [(String, String)], key: &str) -> Option<&'a str> {
    fields
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

fn make_signature(id: &str, encrypted: &str) -> String {
    encode_reasoning_signature(&ReasoningReplay {
        id: id.into(),
        encrypted_content: encrypted.into(),
    })
    .expect("EncodeReasoningSignature failed")
}

#[test]
fn reasoning_signature_round_trip_and_bounds() {
    let replay = ReasoningReplay {
        id: "rs_1".into(),
        encrypted_content: "gAAAAopaque".into(),
    };
    let signature = encode_reasoning_signature(&replay).expect("encoded");
    assert!(signature.starts_with("clodex:codex:v1:"), "{signature}");
    assert_eq!(decode_reasoning_signature(&signature), Some(replay));
    for malformed in [
        "anthropic-signature",
        "clodex:codex:v1:not-base64",
        "clodex:codex:v1:cnNfMQ:",
        "clodex:codex:v1::opaque",
    ] {
        assert_eq!(decode_reasoning_signature(malformed), None, "{malformed}");
    }
    assert!(
        encode_reasoning_signature(&ReasoningReplay {
            id: "i".repeat(4097),
            encrypted_content: "x".into(),
        })
        .is_none(),
        "oversize ID was encoded"
    );
    assert!(
        encode_reasoning_signature(&ReasoningReplay {
            id: "rs".into(),
            encrypted_content: "x".repeat((8 << 20) + 1),
        })
        .is_none(),
        "oversize encrypted content was encoded"
    );
}

#[test]
fn translate_structured_output_and_strict_tools() {
    let schema = r#"{"type":"object","properties":{"value":{"type":"string"}},"required":["value"],"additionalProperties":false}"#;
    let req = decode(&format!(
        r#"{{
		"model":"m","max_tokens":64,"messages":[{{"role":"user","content":"x"}}],
		"output_config":{{"format":{{"type":"json_schema","schema":{schema}}}}},
		"tools":[{{"name":"lookup","strict":true,"input_schema":{schema}}}]
	}}"#
    ));
    for lite in [false, true] {
        let mut selection = normal_selection();
        selection.model.use_responses_lite = lite;
        selection.model.supports_parallel_tool_calls = false;
        let wire = wire(&translate_ok(&req, &selection, &no_options()));
        for want in [
            format!(
                r#""format":{{"type":"json_schema","strict":true,"schema":{schema},"name":"codex_output_schema"}}"#
            ),
            format!(r#""name":"lookup","description":"","strict":true,"parameters":{schema}"#),
        ] {
            assert!(
                wire.contains(&want),
                "Lite {lite}: missing {want} from {wire}"
            );
        }
    }
}

#[test]
fn translate_request_full_history_golden() {
    let signature = make_signature("rs_1", "encrypted-reasoning");
    let req = decode(&format!(
        r#"{{
		"model":"claude-opus-4-1","max_tokens":4096,
		"system":[{{"type":"text","text":"Rule one."}},{{"type":"text","text":"Rule two."}}],
		"messages":[
			{{"role":"user","content":[
				{{"type":"text","text":"before"}},
				{{"type":"image","source":{{"type":"base64","media_type":"image/png","data":"AQID"}}}},
				{{"type":"tool_result","tool_use_id":"call_0","is_error":true,"content":[
					{{"type":"text","text":"bad"}},
					{{"type":"image","source":{{"type":"url","url":"https://example.com/result.webp"}}}},
					{{"type":"text","text":"after"}}
				]}},
				{{"type":"text","text":"continue"}}
			]}},
			{{"role":"assistant","content":[
				{{"type":"text","text":"checking"}},
				{{"type":"thinking","thinking":"I checked.","signature":"{signature}"}},
				{{"type":"tool_use","id":"call_1","name":"lookup","input":{{"q":"go"}}}},
				{{"type":"tool_use","id":"call_2","name":"lookup","input":{{"q":"rust"}}}},
				{{"type":"text","text":"done"}}
			]}},
			{{"role":"user","content":[
				{{"type":"tool_result","tool_use_id":"call_1","content":"Go"}},
				{{"type":"tool_result","tool_use_id":"call_2","content":[{{"type":"image","source":{{"type":"base64","media_type":"image/jpeg","data":"AQID"}}}}]}}
			]}}
		],
		"tools":[{{"name":"lookup","description":"Look up a language.","input_schema":{{"type":"object","properties":{{"q":{{"type":"string"}}}},"required":["q"]}}}}]
	}}"#
    ));
    let result = translate_ok(
        &req,
        &normal_selection(),
        &Options {
            prompt_cache_key: "thread-1".into(),
        },
    );
    let want = r#"{"model":"gpt-5.4-mini","instructions":"Rule one.\n\nRule two.","input":[{"type":"message","role":"user","content":[{"type":"input_text","text":"before"},{"type":"input_image","image_url":"data:image/png;base64,AQID","detail":"auto"}]},{"type":"function_call_output","call_id":"call_0","output":[{"type":"input_text","text":"[tool execution error]"},{"type":"input_text","text":"bad"},{"type":"input_image","image_url":"https://example.com/result.webp","detail":"auto"},{"type":"input_text","text":"after"}]},{"type":"message","role":"user","content":[{"type":"input_text","text":"continue"}]},{"type":"message","role":"assistant","content":[{"type":"output_text","text":"checking"}]},{"type":"reasoning","summary":[{"type":"summary_text","text":"I checked."}],"encrypted_content":"encrypted-reasoning"},{"type":"function_call","name":"lookup","arguments":"{\"q\":\"go\"}","call_id":"call_1"},{"type":"function_call","name":"lookup","arguments":"{\"q\":\"rust\"}","call_id":"call_2"},{"type":"message","role":"assistant","content":[{"type":"output_text","text":"done"}]},{"type":"function_call_output","call_id":"call_1","output":"Go"},{"type":"function_call_output","call_id":"call_2","output":[{"type":"input_image","image_url":"data:image/jpeg;base64,AQID","detail":"auto"}]}],"tools":[{"type":"function","name":"lookup","description":"Look up a language.","strict":false,"parameters":{"type":"object","properties":{"q":{"type":"string"}},"required":["q"]}}],"tool_choice":"auto","parallel_tool_calls":true,"reasoning":{"effort":"low","summary":"auto"},"store":false,"stream":true,"include":["reasoning.encrypted_content"],"prompt_cache_key":"thread-1"}"#;
    assert_eq!(wire(&result), want);
    assert_eq!(
        result.warnings,
        vec![Warning {
            kind: WARNING_MAX_TOKENS_UNSUPPORTED.into(),
            count: 1
        }]
    );
}

#[test]
fn translate_count_tokens_request_does_not_invent_max_token_warning() {
    let req = decode_count_tokens_request(
        br#"{"model":"m","messages":[{"role":"user","content":"count me"}],"tools":[]}"#,
    )
    .expect("decode");
    let result = translate_ok(&req, &normal_selection(), &no_options());
    assert_eq!(
        warning_count(&result.warnings, WARNING_MAX_TOKENS_UNSUPPORTED),
        0
    );
}

#[test]
fn translate_request_signature_only_and_redacted_thinking() {
    let signature = make_signature("rs_only", "opaque-one");
    let redacted = make_signature("rs_redacted", "opaque-redacted");
    let req = decode(&format!(
        r#"{{
		"model":"m","max_tokens":1,"messages":[{{"role":"assistant","content":[
			{{"type":"thinking","thinking":"","signature":"{signature}"}},
			{{"type":"redacted_thinking","data":"opaque-two"}},
			{{"type":"redacted_thinking","data":"{redacted}"}},
			{{"type":"thinking","thinking":"visible","signature":"foreign-signature"}}
		]}}]
	}}"#
    ));
    let result = translate_ok(&req, &normal_selection(), &no_options());
    let got = wire(&result);
    assert!(
        got.contains(r#"{"type":"reasoning","summary":[],"encrypted_content":"opaque-one"}"#),
        "signature-only reasoning absent: {got}"
    );
    assert!(
        got.contains(r#"{"type":"reasoning","summary":[],"encrypted_content":null}"#),
        "foreign redacted thinking should omit/null encrypted_content: {got}"
    );
    assert!(
        !got.contains(r#""encrypted_content":"opaque-two""#),
        "opaque-two must not be forwarded as encrypted_content: {got}"
    );
    assert!(
        got.contains(r#"{"type":"reasoning","summary":[],"encrypted_content":"opaque-redacted"}"#),
        "valid redacted envelope did not round-trip: {got}"
    );
    assert!(
        got.contains(r#"{"type":"reasoning","summary":[{"type":"summary_text","text":"visible"}],"encrypted_content":null}"#),
        "foreign-signature visible reasoning absent: {got}"
    );
    assert_eq!(
        warning_count(&result.warnings, WARNING_FOREIGN_THINKING_SIGNATURE),
        2,
        "{:?}",
        result.warnings
    );
}

fn assert_balanced(accounting: Accounting) {
    assert_eq!(
        accounting.source,
        accounting.mapped + accounting.warned,
        "{accounting:?}"
    );
}

#[test]
fn translate_request_thinking_type_honesty() {
    let disabled = decode(
        r#"{
		"model":"m","max_tokens":1,"messages":[{"role":"user","content":"x"}],
		"thinking":{"type":"disabled"}
	}"#,
    );
    let disabled_result = translate_ok(&disabled, &normal_selection(), &no_options());
    assert_eq!(
        disabled_result
            .request
            .reasoning
            .as_ref()
            .map(|r| r.effort.as_str()),
        Some("low")
    );
    assert_eq!(
        warning_count(&disabled_result.warnings, WARNING_THINKING_TYPE_UNSUPPORTED),
        1
    );
    assert_balanced(disabled_result.accounting);

    let adaptive = decode(
        r#"{
		"model":"m","max_tokens":1,"messages":[{"role":"user","content":"x"}],
		"thinking":{"type":"adaptive","display":"summarized"}
	}"#,
    );
    let adaptive_result = translate_ok(&adaptive, &normal_selection(), &no_options());
    assert_eq!(
        warning_count(&adaptive_result.warnings, WARNING_THINKING_TYPE_UNSUPPORTED),
        1
    );

    let omitted = decode(
        r#"{
		"model":"m","max_tokens":1,"messages":[{"role":"user","content":"x"}],
		"thinking":{"type":"enabled","budget_tokens":1024,"display":"omitted"}
	}"#,
    );
    let omitted_result = translate_ok(&omitted, &normal_selection(), &no_options());
    assert_eq!(
        warning_count(
            &omitted_result.warnings,
            WARNING_THINKING_DISPLAY_UNSUPPORTED
        ),
        1
    );
    assert_eq!(
        warning_count(&omitted_result.warnings, WARNING_THINKING_TYPE_UNSUPPORTED),
        0
    );

    let updates = decode(
        r#"{
		"model":"m","max_tokens":1,"messages":[{"role":"user","content":"x"}],
		"thinking":{"type":"enabled","budget_tokens":1024,"display":"updates"}
	}"#,
    );
    let updates_result = translate_ok(&updates, &normal_selection(), &no_options());
    assert_eq!(
        warning_count(
            &updates_result.warnings,
            WARNING_THINKING_DISPLAY_UNSUPPORTED
        ),
        1
    );

    let enabled = decode(
        r#"{
		"model":"m","max_tokens":1,"messages":[{"role":"user","content":"x"}],
		"thinking":{"type":"enabled","budget_tokens":2048}
	}"#,
    );
    let enabled_result = translate_ok(&enabled, &normal_selection(), &no_options());
    assert_eq!(
        enabled_result
            .request
            .reasoning
            .as_ref()
            .map(|r| r.effort.as_str()),
        Some("low")
    );
    assert_eq!(
        warning_count(&enabled_result.warnings, WARNING_THINKING_TYPE_UNSUPPORTED),
        0
    );
    assert_eq!(
        warning_count(
            &enabled_result.warnings,
            WARNING_THINKING_DISPLAY_UNSUPPORTED
        ),
        0
    );
}

#[test]
fn translate_request_warns_nested_raw_extras() {
    let req = decode(
        r#"{
		"model":"m","max_tokens":1,
		"thinking":{"type":"enabled","budget_tokens":1024,"future_think":1},
		"tool_choice":{"type":"auto","future_choice":true},
		"messages":[{"role":"user","future":1,"content":"x"}]
	}"#,
    );
    let result = translate_ok(&req, &normal_selection(), &no_options());
    assert!(
        warning_count(&result.warnings, WARNING_UNKNOWN_REQUEST_FIELD) >= 3,
        "{:?}",
        result.warnings
    );
}

#[test]
fn translate_request_controls_and_warnings() {
    struct Case {
        name: &'static str,
        choice: &'static str,
        tools: &'static str,
        want_choice: &'static str,
        want_parallel: bool,
        want_warning_counts: &'static [(&'static str, usize)],
    }
    let lookup = r#"[{"name":"lookup","input_schema":{"type":"object"}}]"#;
    let cases = [
        Case {
            name: "auto",
            choice: r#"{"type":"auto"}"#,
            tools: lookup,
            want_choice: r#""auto""#,
            want_parallel: true,
            want_warning_counts: &[],
        },
        Case {
            name: "none",
            choice: r#"{"type":"none"}"#,
            tools: lookup,
            want_choice: r#""none""#,
            want_parallel: true,
            want_warning_counts: &[],
        },
        Case {
            name: "any disables parallel",
            choice: r#"{"type":"any","disable_parallel_tool_use":true}"#,
            tools: lookup,
            want_choice: r#""required""#,
            want_parallel: false,
            want_warning_counts: &[],
        },
        Case {
            name: "named function",
            choice: r#"{"type":"tool","name":"lookup"}"#,
            tools: lookup,
            want_choice: r#"{"type":"function","name":"lookup"}"#,
            want_parallel: true,
            want_warning_counts: &[],
        },
        Case {
            name: "named web search",
            choice: r#"{"type":"tool","name":"web_search"}"#,
            tools: r#"[{"type":"web_search_20250305","name":"web_search","allowed_domains":["example.com"],"blocked_domains":["spam.test"],"max_uses":3,"user_location":{"type":"approximate","country":"US"}}]"#,
            want_choice: r#"{"type":"allowed_tools","mode":"required","tools":[{"type":"web_search"}]}"#,
            want_parallel: true,
            want_warning_counts: &[(WARNING_WEB_SEARCH_UNMAPPABLE_FIELD, 3)],
        },
    ];
    for tc in cases {
        let req = decode(&format!(
            r#"{{
				"model":"m","max_tokens":123,"messages":[{{"role":"user","content":"go"}}],
				"tools":{},"tool_choice":{},
				"temperature":0.2,"top_p":0.8,"metadata":{{"user_id":"u"}},
				"stop_sequences":["END","STOP"],"future_control":true
			}}"#,
            tc.tools, tc.choice
        ));
        let result = translate_ok(&req, &normal_selection(), &no_options());
        let wire = wire(&result);
        let fields = fields(&wire);
        assert_eq!(
            field(&fields, "tool_choice"),
            Some(tc.want_choice),
            "{}",
            tc.name
        );
        assert_eq!(
            field(&fields, "parallel_tool_calls"),
            Some(if tc.want_parallel { "true" } else { "false" }),
            "{}",
            tc.name
        );
        if tc.name == "named web search" {
            assert_eq!(
                field(&fields, "tools"),
                Some(
                    r#"[{"type":"web_search","external_web_access":true,"filters":{"allowed_domains":["example.com"]},"search_content_types":["text","image"]}]"#
                )
            );
        }
        for unsupported in [
            "max_output_tokens",
            "temperature",
            "top_p",
            "metadata",
            "stop",
        ] {
            assert!(
                field(&fields, unsupported).is_none(),
                "{}: unsupported field {unsupported} present",
                tc.name
            );
        }
        for (kind, want) in [
            (WARNING_MAX_TOKENS_UNSUPPORTED, 1),
            (WARNING_TEMPERATURE_UNSUPPORTED, 1),
            (WARNING_TOP_P_UNSUPPORTED, 1),
            (WARNING_METADATA_UNSUPPORTED, 1),
            (WARNING_UNKNOWN_REQUEST_FIELD, 1),
        ] {
            assert_eq!(
                warning_count(&result.warnings, kind),
                want,
                "{}: {kind} ({:?})",
                tc.name,
                result.warnings
            );
        }
        for &(kind, want) in tc.want_warning_counts {
            assert_eq!(
                warning_count(&result.warnings, kind),
                want,
                "{}: {kind}",
                tc.name
            );
        }
        assert_eq!(result.stop_sequences, vec!["END", "STOP"]);
    }
}

#[test]
fn translate_request_responses_lite_exact_prefix_and_detail_stripping() {
    let req = decode(
        r#"{
		"model":"m","max_tokens":1,"system":"instructions",
		"messages":[{"role":"user","content":[
			{"type":"image","source":{"type":"url","url":"https://example.com/input.png"}},
			{"type":"tool_result","tool_use_id":"call_1","content":[{"type":"image","source":{"type":"url","url":"https://example.com/result.png"}}]}
		]}],
		"tools":[{"name":"read","input_schema":{"type":"object"}}],
		"tool_choice":{"type":"auto","disable_parallel_tool_use":true}
	}"#,
    );
    let mut selection = normal_selection();
    selection.model.slug = "gpt-5.6-sol".into();
    selection.model.use_responses_lite = true;
    selection.effort = "ultra".into();
    selection.service_tier = "priority".into();
    let wire = wire(&translate_ok(&req, &selection, &no_options()));
    let want_prefix = r#""input":[{"type":"additional_tools","role":"developer","tools":[{"type":"function","name":"read","description":"","strict":false,"parameters":{"type":"object"}}]},{"type":"message","role":"developer","content":[{"type":"input_text","text":"instructions"}]},"#;
    assert!(
        wire.contains(want_prefix),
        "Responses Lite prefix mismatch: {wire}"
    );
    let fields = fields(&wire);
    assert!(field(&fields, "instructions").is_none(), "{wire}");
    assert!(field(&fields, "tools").is_none(), "{wire}");
    assert!(!wire.contains(r#""detail""#), "{wire}");
    assert_eq!(field(&fields, "parallel_tool_calls"), Some("false"));
    assert_eq!(field(&fields, "service_tier"), Some(r#""priority""#));
    assert_eq!(
        field(&fields, "reasoning"),
        Some(r#"{"effort":"max","summary":"auto","context":"all_turns"}"#)
    );
}

#[test]
fn translate_request_stable_cache_key_from_cache_control() {
    let first = decode(
        r#"{
		"model":"m","max_tokens":1,
		"system":[{"type":"text","text":"stable","cache_control":{"type":"ephemeral"}}],
		"messages":[{"role":"user","content":"one"}]
	}"#,
    );
    let second = decode(
        r#"{
		"model":"m","max_tokens":1,
		"system":[{"type":"text","text":"stable","cache_control":{"type":"ephemeral"}}],
		"messages":[{"role":"user","content":"one"},{"role":"assistant","content":"two"},{"role":"user","content":"three"}]
	}"#,
    );
    let one = translate_ok(&first, &normal_selection(), &no_options());
    let two = translate_ok(&second, &normal_selection(), &no_options());
    let key = &one.request.prompt_cache_key;
    assert!(
        !key.is_empty()
            && *key == two.request.prompt_cache_key
            && key.starts_with("clodex-cache-v1-"),
        "cache keys = {key:?} / {:?}",
        two.request.prompt_cache_key
    );
    assert_balanced(one.accounting);
}

#[test]
fn translate_request_document_cache_control_enters_prompt_cache_key() {
    let req = decode(
        r#"{
		"model":"m","max_tokens":1,
		"messages":[{"role":"user","content":[{"type":"document","source":{"type":"base64","media_type":"application/pdf","data":"JVBERi0xLjQ="},"title":"notes.pdf","cache_control":{"type":"ephemeral"}}]}]
	}"#,
    );
    let result = translate_ok(&req, &normal_selection(), &no_options());
    assert!(
        result
            .request
            .prompt_cache_key
            .starts_with("clodex-cache-v1-"),
        "{:?}",
        result.request.prompt_cache_key
    );
    assert_ne!(result.accounting.mapped, 0);
}

#[test]
fn translate_request_unknown_semantic_items_are_warning_accounted() {
    let req = decode(
        r#"{
		"model":"m","max_tokens":1,"future_top":true,
		"system":[{"type":"future_system","value":1}],
		"messages":[
			{"role":"user","content":[{"type":"future_user","value":2},{"type":"text","text":"go","future_text":true}]},
			{"role":"assistant","content":[{"type":"server_tool_use","id":"s","name":"web_search","input":{"query":"x"}},{"type":"future_assistant","value":3}]}
		],
		"tools":[{"type":"future_tool_20260101","name":"future"}]
	}"#,
    );
    let result = translate_ok(&req, &normal_selection(), &no_options());
    for (kind, want) in [
        (WARNING_UNKNOWN_REQUEST_FIELD, 1),
        (WARNING_UNKNOWN_CONTENT_BLOCK, 3),
        (WARNING_UNKNOWN_CONTENT_FIELD, 1),
        (WARNING_UNKNOWN_TOOL, 1),
    ] {
        assert_eq!(
            warning_count(&result.warnings, kind),
            want,
            "{kind} ({:?})",
            result.warnings
        );
    }
    let wire = wire(&result);
    assert!(
        wire.contains(r#""type":"web_search_call""#) && wire.contains(r#""query":"x""#),
        "{wire}"
    );
    assert_ne!(result.accounting.source, 0);
    assert_balanced(result.accounting);
}

#[test]
fn translate_request_inverts_server_tool_use_web_search_id() {
    let req = decode(
        r#"{
		"model":"m","max_tokens":1,
		"messages":[{"role":"assistant","content":[
			{"type":"server_tool_use","id":"srvtoolu_ws_1","name":"web_search","input":{"query":"golang"}}
		]}]
	}"#,
    );
    let wire = wire(&translate_ok(&req, &normal_selection(), &no_options()));
    assert!(
        wire.contains(r#""type":"web_search_call","id":"ws_1""#),
        "{wire}"
    );
    assert!(!wire.contains(r#""id":"srvtoolu_ws_1""#), "{wire}");
}

#[test]
fn translate_request_passes_through_non_rewritten_web_search_ids() {
    for (id, want) in [
        ("s", r#""id":"s""#),
        ("ws_1", r#""id":"ws_1""#),
        ("srvtoolu_ws-1", r#""id":"srvtoolu_ws-1""#),
        ("srvtoolu_clodex-d3MtMS94", r#""id":"ws-1/x""#),
    ] {
        let req = decode(&format!(
            r#"{{
				"model":"m","max_tokens":1,
				"messages":[{{"role":"assistant","content":[
					{{"type":"server_tool_use","id":{},"name":"web_search","input":{{"query":"x"}}}}
				]}}]
			}}"#,
            json::quote(id)
        ));
        let wire = wire(&translate_ok(&req, &normal_selection(), &no_options()));
        assert!(
            wire.contains(r#""type":"web_search_call""#) && wire.contains(want),
            "id {id:?} wire = {wire}, want {want}"
        );
    }
}

#[test]
fn translate_request_maps_document_pdf_to_input_file() {
    let req = decode(
        r#"{
		"model":"m","max_tokens":1,
		"messages":[{"role":"user","content":[
			{"type":"document","source":{"type":"base64","media_type":"application/pdf","data":"JVBERi0xLjQ="},"title":"notes.pdf"},
			{"type":"text","text":"summarize"},
			{"type":"document","source":{"type":"url","url":"https://example.com/spec.pdf"}}
		]}]
	}"#,
    );
    let result = translate_ok(&req, &normal_selection(), &no_options());
    let got = wire(&result);
    assert_eq!(
        warning_count(&result.warnings, WARNING_UNKNOWN_CONTENT_BLOCK),
        0,
        "{got}"
    );
    assert!(got.contains(r#""type":"input_file""#) && got.contains(r#""filename":"notes.pdf""#));
    assert!(got.contains(r#""file_data":"data:application/pdf;base64,JVBERi0xLjQ=""#));
    assert!(got.contains(r#""file_url":"https://example.com/spec.pdf""#));
    assert!(got.contains(r#""type":"input_text","text":"summarize""#));
}

#[test]
fn translate_request_maps_nested_document_in_tool_result() {
    let req = decode(
        r#"{
		"model":"m","max_tokens":1,
		"messages":[{"role":"user","content":[
			{"type":"tool_result","tool_use_id":"call_1","content":[
				{"type":"document","source":{"type":"base64","media_type":"application/pdf","data":"JVBERi0xLjQ="},"title":"tool.pdf"}
			]}
		]}]
	}"#,
    );
    let result = translate_ok(&req, &normal_selection(), &no_options());
    let got = wire(&result);
    assert_eq!(
        warning_count(&result.warnings, WARNING_UNKNOWN_CONTENT_BLOCK),
        0,
        "{got}"
    );
    assert!(got.contains(r#""type":"input_file""#) && got.contains(r#""filename":"tool.pdf""#));
}

#[test]
fn translate_request_keeps_search_result_content() {
    let search = r#"{"type":"search_result","title":"Result title","source":"https://example.com/result","content":[{"type":"text","text":"first snippet"},{"type":"text","text":"second snippet"}]}"#;
    let req = decode(&format!(
        r#"{{
		"model":"m","max_tokens":1,
		"messages":[{{"role":"user","content":[{search},{{"type":"tool_result","tool_use_id":"call_1","content":[{search}]}}]}}]
	}}"#
    ));
    let result = translate_ok(&req, &normal_selection(), &no_options());
    assert_eq!(result.request.input.len(), 2, "{:?}", result.request.input);
    let InputItem::Message(message) = &result.request.input[0] else {
        panic!("first item is not a message");
    };
    let ContentItem::InputText(inline) = &message.content[0] else {
        panic!("first content is not input text");
    };
    let InputItem::FunctionCallOutput(tool) = &result.request.input[1] else {
        panic!("second item is not a function call output");
    };
    let FunctionOutput::Text(nested) = &tool.output else {
        panic!("tool output is not text");
    };
    for text in [&inline.text, nested] {
        for want in [
            "Result title",
            "https://example.com/result",
            "first snippet",
            "second snippet",
        ] {
            assert!(text.contains(want), "missing {want:?} from {text:?}");
        }
    }
}

fn web_search_query_from_block(block: &ContentBlock) -> Option<String> {
    let object = unmarshal_raw_map(&block.raw).ok()?;
    let input = unmarshal_raw_map(object.get("input")?).ok()?;
    web_search_query(&input)
}

#[test]
fn translate_request_maps_web_search_queries_when_query_absent() {
    let req = decode(
        r#"{
		"model":"m","max_tokens":1,
		"messages":[{"role":"assistant","content":[
			{"type":"server_tool_use","id":"srvtoolu_ws_1","name":"web_search","input":{"queries":["golang","docs"]}}
		]}]
	}"#,
    );
    assert_eq!(req.messages.len(), 1);
    assert_eq!(req.messages[0].content.len(), 1);
    let block = &req.messages[0].content[0];
    assert_eq!(
        web_search_query_from_block(block).as_deref(),
        Some("golang"),
        "raw={}",
        block.raw
    );
    let result = translate_ok(&req, &normal_selection(), &no_options());
    let wire = wire(&result);
    assert!(
        wire.contains(r#""type":"web_search_call","id":"ws_1""#),
        "{wire} warnings={:?}",
        result.warnings
    );
    assert!(wire.contains(r#""query":"golang""#), "{wire}");
}

#[test]
fn translate_request_malformed_web_search_server_tool_use_stays_unknown() {
    for block in [
        r#"{"type":"server_tool_use","id":"s","name":"web_search","input":["not","object"]}"#,
        r#"{"type":"server_tool_use","id":"s","name":"web_search","input":{}}"#,
        r#"{"type":"server_tool_use","id":"s","name":"code_execution","input":{"query":"x"}}"#,
    ] {
        let req = decode(&format!(
            r#"{{"model":"m","max_tokens":1,"messages":[{{"role":"assistant","content":[{block}]}}]}}"#
        ));
        let result = translate_ok(&req, &normal_selection(), &no_options());
        let wire = wire(&result);
        assert!(
            !wire.contains(r#""type":"web_search_call""#),
            "{block}: {wire}"
        );
        assert_eq!(
            warning_count(&result.warnings, WARNING_UNKNOWN_CONTENT_BLOCK),
            1,
            "{block}: {:?}",
            result.warnings
        );
    }
}

#[test]
fn translate_request_web_search_cache_control_is_warned() {
    let req = decode(
        r#"{
		"model":"m","max_tokens":1,"messages":[{"role":"user","content":"go"}],
		"tools":[{"type":"web_search_20250305","name":"web_search","cache_control":{"type":"ephemeral"}}]
	}"#,
    );
    let result = translate_ok(&req, &normal_selection(), &no_options());
    assert_eq!(
        warning_count(&result.warnings, WARNING_WEB_SEARCH_UNMAPPABLE_FIELD),
        1,
        "{:?}",
        result.warnings
    );
}

#[test]
fn translate_request_web_search_tool_invalid_fields_are_warned_not_invented() {
    let req = decode(
        r#"{
		"model":"m","max_tokens":1,"messages":[{"role":"user","content":"go"}],
		"tools":[{"type":"web_search_20250305","name":"web_search","external_web_access":"yes","allowed_domains":"example.com","search_content_types":{"text":true}}]
	}"#,
    );
    let result = translate_ok(&req, &normal_selection(), &no_options());
    assert!(
        warning_count(&result.warnings, WARNING_WEB_SEARCH_UNMAPPABLE_FIELD) >= 3,
        "{:?}",
        result.warnings
    );
    let wire = wire(&result);
    assert!(!wire.contains(r#""external_web_access":true"#), "{wire}");
    assert!(
        !wire.contains(r#""search_content_types":["text","image"]"#),
        "{wire}"
    );
    assert!(!wire.contains(r#""allowed_domains""#), "{wire}");
}

#[test]
fn translate_request_cache_control_unknown_fields_are_warned() {
    let req = decode(
        r#"{
		"model":"m","max_tokens":1,
		"cache_control":{"type":"ephemeral","foo":1},
		"messages":[{"role":"user","content":[{"type":"text","text":"go","cache_control":{"type":"ephemeral","foo":1}}]}]
	}"#,
    );
    let result = translate_ok(&req, &normal_selection(), &no_options());
    assert_eq!(
        warning_count(&result.warnings, WARNING_UNKNOWN_CONTENT_FIELD),
        1,
        "{:?}",
        result.warnings
    );
    assert_eq!(
        warning_count(&result.warnings, WARNING_UNKNOWN_REQUEST_FIELD),
        1,
        "{:?}",
        result.warnings
    );
}

#[test]
fn translate_in_array_system_message_becomes_developer_message() {
    // Claude Code 2.1.x can place a role:"system" entry inside messages[] (agent-types listing
    // in headless mode). It maps to the same channel as top-level system text, a
    // developer-role message, at its position.
    let req = decode(
        r#"{
		"model":"m","max_tokens":1,
		"messages":[
			{"role":"user","content":"hi"},
			{"role":"system","content":[{"type":"text","text":"Available agent types: reviewer."}]},
			{"role":"assistant","content":"ok"}
		]
	}"#,
    );
    let result = translate_ok(&req, &normal_selection(), &no_options());
    let text = wire(&result);
    let want = r#"{"type":"message","role":"developer","content":[{"type":"input_text","text":"Available agent types: reviewer."}]}"#;
    let dev_idx = text
        .find(want)
        .unwrap_or_else(|| panic!("developer message missing: {text}"));
    let user_idx = text.find(r#""role":"user""#).expect("user");
    let assistant_idx = text.find(r#""role":"assistant""#).expect("assistant");
    assert!(
        user_idx < dev_idx && dev_idx < assistant_idx,
        "order wrong in {text}"
    );
    assert_eq!(
        warning_count(&result.warnings, WARNING_UNKNOWN_CONTENT_BLOCK),
        0
    );
}

/// A Lite-marked model must leave the Lite path when the client actually wants parallel tool
/// calls, because the backend rejects Lite unless parallel_tool_calls is false.
#[test]
fn translate_request_leaves_responses_lite_for_parallel_tool_calls() {
    let body = |extra: &str| {
        format!(
            r#"{{
		"model":"m","max_tokens":1,"system":"instructions",
		"messages":[{{"role":"user","content":"go"}}],
		"tools":[{{"name":"read_alpha","input_schema":{{"type":"object"}}}},{{"name":"read_beta","input_schema":{{"type":"object"}}}}]{extra}
	}}"#
        )
    };
    let lite_selection = || {
        let mut selection = normal_selection();
        selection.model.slug = "gpt-5.6-sol".into();
        selection.model.use_responses_lite = true;
        selection.model.supports_parallel_tool_calls = true;
        selection
    };

    // parallel wanted uses full Responses protocol
    let result = translate_ok(&decode(&body("")), &lite_selection(), &no_options());
    assert!(result.request.parallel_tool_calls);
    assert_eq!(result.request.instructions, "instructions");
    assert_eq!(result.request.tools.as_ref().map(Vec::len), Some(2));
    // An empty reasoning context is what keeps the Lite request header off.
    assert_eq!(
        result.request.reasoning.as_ref().map(|r| r.context),
        Some(None)
    );
    assert!(
        !result
            .request
            .input
            .iter()
            .any(|item| matches!(item, InputItem::AdditionalTools(_))),
        "input still carries the Lite additional_tools carrier"
    );

    // parallel disabled stays on Lite
    let result = translate_ok(
        &decode(&body(
            r#","tool_choice":{"type":"auto","disable_parallel_tool_use":true}"#,
        )),
        &lite_selection(),
        &no_options(),
    );
    assert!(!result.request.parallel_tool_calls);
    assert_eq!(
        result.request.reasoning.as_ref().map(|r| r.context),
        Some(Some(ReasoningContext::AllTurns))
    );

    // no tools stays on Lite
    let result = translate_ok(
        &decode(r#"{"model":"m","max_tokens":1,"messages":[{"role":"user","content":"go"}]}"#),
        &lite_selection(),
        &no_options(),
    );
    assert_eq!(
        result.request.reasoning.as_ref().map(|r| r.context),
        Some(Some(ReasoningContext::AllTurns))
    );
}

#[test]
fn translate_request_reports_go_errors() {
    let req = decode(r#"{"model":"m","max_tokens":1,"messages":[{"role":"user","content":"x"}]}"#);
    let err = translate_request(&req, &Selection::default(), &no_options()).unwrap_err();
    assert_eq!(
        err.to_string(),
        "translate request: selected model slug is empty"
    );
}

#[test]
fn server_tool_use_id_round_trips() {
    assert_eq!(server_tool_use_id("ws_1"), "srvtoolu_ws_1");
    assert_eq!(server_tool_use_id("ws-1/x"), "srvtoolu_clodex-d3MtMS94");
    assert_eq!(
        invert_server_tool_use_id("srvtoolu_clodex-d3MtMS94"),
        "ws-1/x"
    );
    assert_eq!(invert_server_tool_use_id("srvtoolu_ws_1"), "ws_1");
}

/// Replays `testdata/translate/corpus.jsonl` (Go reference output from
/// `scripts/gen_translate_corpus`): every Go test input plus seeded random variations, across
/// several model selections. The Codex request bytes, warnings, accounting, stop sequences and
/// errors must all match Go exactly.
#[test]
fn translate_matches_go_reference_corpus() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/translate/corpus.jsonl"
    );
    let corpus = std::fs::read_to_string(path).expect("read corpus");
    let mut checked = 0;
    for line in corpus.lines() {
        let record = json::parse(line).expect("corpus line");
        let str_field = |key: &str| record.get(key).and_then(Value::as_str).unwrap_or_default();
        let name = str_field("name");
        let body = str_field("body");
        let req = if record.get("count_tokens").and_then(Value::as_bool) == Some(true) {
            decode_count_tokens_request(body.as_bytes())
        } else {
            decode_request(body.as_bytes())
        };
        let req = req.unwrap_or_else(|err| panic!("{name}: Go decoded but Rust failed: {err}"));
        let spec = record.get("selection").expect("selection");
        let spec_str = |key: &str| spec.get(key).and_then(Value::as_str).unwrap_or_default();
        let spec_bool = |key: &str| spec.get(key).and_then(Value::as_bool).unwrap_or_default();
        let spec_list = |key: &str| -> Vec<String> {
            spec.get(key)
                .and_then(Value::as_array)
                .map(|values| {
                    values
                        .iter()
                        .map(|v| v.as_str().unwrap_or_default().to_string())
                        .collect()
                })
                .unwrap_or_default()
        };
        let mut selection = Selection::default();
        selection.model.slug = spec_str("slug").into();
        selection.model.supports_parallel_tool_calls = spec_bool("supports_parallel_tool_calls");
        selection.model.use_responses_lite = spec_bool("use_responses_lite");
        selection.model.input_modalities = spec_list("input_modalities");
        selection.model.multi_agent_reasoning_effort =
            spec_str("multi_agent_reasoning_effort").into();
        selection.model.supported_reasoning_levels = spec_list("supported_reasoning_levels")
            .into_iter()
            .map(|effort| crate::catalog::ReasoningLevel {
                effort,
                ..Default::default()
            })
            .collect();
        selection.effort = spec_str("effort").into();
        selection.service_tier = spec_str("service_tier").into();
        let options = Options {
            prompt_cache_key: str_field("prompt_cache_key").into(),
        };
        match translate_request(&req, &selection, &options) {
            Err(err) => assert_eq!(err.to_string(), str_field("error"), "{name}: {body}"),
            Ok(result) => {
                assert_eq!(
                    str_field("error"),
                    "",
                    "{name}: Rust succeeded where Go failed"
                );
                assert_eq!(
                    result.request.marshal(),
                    str_field("wire"),
                    "{name}: {body}"
                );
                let warnings: Vec<(String, usize)> = record
                    .get("warnings")
                    .and_then(Value::as_array)
                    .expect("warnings")
                    .iter()
                    .map(|pair| {
                        let pair = pair.as_array().expect("pair");
                        (
                            pair[0].as_str().expect("kind").to_string(),
                            pair[1].as_u64().expect("count") as usize,
                        )
                    })
                    .collect();
                let got: Vec<(String, usize)> = result
                    .warnings
                    .iter()
                    .map(|w| (w.kind.clone(), w.count))
                    .collect();
                assert_eq!(got, warnings, "{name}: {body}");
                let accounting: Vec<usize> = record
                    .get("accounting")
                    .and_then(Value::as_array)
                    .expect("accounting")
                    .iter()
                    .map(|v| v.as_u64().expect("count") as usize)
                    .collect();
                let a = result.accounting;
                assert_eq!(vec![a.source, a.mapped, a.warned], accounting, "{name}");
                let stops: Vec<String> = record
                    .get("stop_sequences")
                    .and_then(Value::as_array)
                    .map(|values| {
                        values
                            .iter()
                            .map(|v| v.as_str().unwrap_or_default().to_string())
                            .collect()
                    })
                    .unwrap_or_default();
                assert_eq!(result.stop_sequences, stops, "{name}");
            }
        }
        checked += 1;
    }
    assert!(checked >= 800, "only {checked} corpus records");
}
