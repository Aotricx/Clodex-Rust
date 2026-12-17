use super::*;
use Event::*;
use StopReason::*;
fn event(s: &str) -> cs::Event {
    let raw = Raw::new(s).unwrap();
    cs::Event {
        r#type: raw
            .parse()
            .unwrap()
            .get("type")
            .unwrap()
            .as_str()
            .unwrap()
            .into(),
        raw,
        ..Default::default()
    }
}
fn run(input: &[&str]) -> (Vec<Event>, Message) {
    let mut r = Reducer::new();
    let mut out = vec![];
    for s in input {
        r.push(&event(s), &mut out).unwrap()
    }
    (out, r.result().unwrap())
}
fn warning(kind: &str) -> translate::Warning {
    translate::Warning {
        kind: kind.into(),
        count: 1,
    }
}
fn signature(id: &str, s: &str) -> String {
    translate::encode_reasoning_signature(&ReasoningReplay {
        id: id.into(),
        encrypted_content: s.into(),
    })
    .unwrap()
}

#[test]
fn preserves_interleaved_content_order() {
    let (out, m) = run(&[
        r#"{"type":"response.output_item.added","output_index":0,"item":{"id":"rs_1","type":"reasoning","encrypted_content":"opaque","summary":[]}}"#,
        r#"{"type":"response.reasoning_summary_text.delta","output_index":0,"summary_index":0,"delta":"think"}"#,
        r#"{"type":"response.output_item.done","output_index":0,"item":{"id":"rs_1","type":"reasoning","encrypted_content":"opaque","summary":[{"type":"summary_text","text":"think"}]}}"#,
        r#"{"type":"response.output_item.added","output_index":1,"item":{"id":"fc_1","type":"function_call","call_id":"call_1","name":"lookup","arguments":""}}"#,
        r#"{"type":"response.function_call_arguments.delta","output_index":1,"call_id":"call_1","delta":"{\"q\":"}"#,
        r#"{"type":"response.function_call_arguments.delta","output_index":1,"call_id":"call_1","delta":"\"one\"}"}"#,
        r#"{"type":"response.output_item.done","output_index":1,"item":{"id":"fc_1","type":"function_call","call_id":"call_1","name":"lookup","arguments":"{\"q\":\"one\"}"}}"#,
        r#"{"type":"response.output_item.added","output_index":2,"item":{"id":"rs_2","type":"reasoning","encrypted_content":"opaque-2","summary":[]}}"#,
        r#"{"type":"response.reasoning_summary_text.done","output_index":2,"summary_index":0,"text":"between"}"#,
        r#"{"type":"response.output_item.done","output_index":2,"item":{"id":"rs_2","type":"reasoning","encrypted_content":"opaque-2","summary":[{"type":"summary_text","text":"between"}]}}"#,
        r#"{"type":"response.output_item.added","output_index":3,"item":{"id":"fc_2","type":"function_call","call_id":"call_2","name":"lookup","arguments":""}}"#,
        r#"{"type":"response.function_call_arguments.done","output_index":3,"call_id":"call_2","arguments":"{\"q\":\"two\"}"}"#,
        r#"{"type":"response.output_item.done","output_index":3,"item":{"id":"fc_2","type":"function_call","call_id":"call_2","name":"lookup","arguments":"{\"q\":\"two\"}"}}"#,
        r#"{"type":"response.output_text.done","output_index":4,"content_index":0,"text":"answer"}"#,
        r#"{"type":"response.output_item.done","output_index":4,"item":{"id":"msg_1","type":"message","role":"assistant","content":[{"type":"output_text","text":"answer"}]}}"#,
        r#"{"type":"response.completed","response":{"id":"resp_1","usage":{"input_tokens":10,"input_tokens_details":{"cached_tokens":3},"output_tokens":9,"output_tokens_details":{"reasoning_tokens":4},"total_tokens":19}}}"#,
    ]);
    let a = signature("rs_1", "opaque");
    let b = signature("rs_2", "opaque-2");
    use DeltaType::*;
    assert_eq!(
        out,
        [
            ContentStart(0, ContentBlock::new(BlockType::Thinking)),
            ContentDelta(0, Thinking, "think".into()),
            ContentDelta(0, Signature, a.clone()),
            ContentStop(0),
            ContentStart(
                1,
                ContentBlock::tool(BlockType::ToolUse, "call_1", "lookup")
            ),
            ContentDelta(1, InputJson, r#"{"q":"#.into()),
            ContentDelta(1, InputJson, r#""one"}"#.into()),
            ContentStop(1),
            ContentStart(2, ContentBlock::new(BlockType::Thinking)),
            ContentDelta(2, Thinking, "between".into()),
            ContentDelta(2, Signature, b),
            ContentStop(2),
            ContentStart(
                3,
                ContentBlock::tool(BlockType::ToolUse, "call_2", "lookup")
            ),
            ContentDelta(3, InputJson, r#"{"q":"two"}"#.into()),
            ContentStop(3),
            ContentStart(4, ContentBlock::new(BlockType::Text)),
            ContentDelta(4, Text, "answer".into()),
            ContentStop(4),
            Terminal(super::Terminal {
                stop_reason: ToolUse,
                response_id: "resp_1".into(),
                usage: Usage {
                    input_tokens: 7,
                    output_tokens: 9,
                    cache_read_input_tokens: 3,
                    cache_creation_input_tokens: 0
                },
                stop_sequence: String::new()
            })
        ]
    );
    assert_eq!(m.stop_reason, ToolUse);
    assert_eq!(m.usage.output_tokens, 9);
    assert_eq!(m.usage.cache_read_input_tokens, 3);
    assert_eq!(m.content.len(), 5);
    assert_eq!(m.content[0].thinking, "think");
    assert_eq!(m.content[0].signature, a);
    assert_eq!(m.content[1].input.as_str(), r#"{"q":"one"}"#);
    assert_eq!(m.content[4].text, "answer");
}
#[test]
fn preserves_parallel_function_argument_streams() {
    let (out, m) = run(&[
        r#"{"type":"response.output_item.added","output_index":0,"item":{"type":"function_call","call_id":"a","name":"one","arguments":""}}"#,
        r#"{"type":"response.output_item.added","output_index":1,"item":{"type":"function_call","call_id":"b","name":"two","arguments":""}}"#,
        r#"{"type":"response.function_call_arguments.delta","output_index":1,"call_id":"b","delta":"{\"b\":2}"}"#,
        r#"{"type":"response.function_call_arguments.delta","output_index":0,"call_id":"a","delta":"{\"a\":1}"}"#,
        r#"{"type":"response.output_item.done","output_index":1,"item":{"type":"function_call","call_id":"b","name":"two","arguments":"{\"b\":2}"}}"#,
        r#"{"type":"response.output_item.done","output_index":0,"item":{"type":"function_call","call_id":"a","name":"one","arguments":"{\"a\":1}"}}"#,
        r#"{"type":"response.completed","response":{"id":"r","usage":{"input_tokens":1,"output_tokens":2,"total_tokens":3}}}"#,
    ]);
    assert_eq!(m.content.len(), 2);
    assert!(matches!(
        &out[..],
        [
            ContentStart(0, _),
            ContentStart(1, _),
            ContentDelta(1, ..),
            ContentDelta(0, ..),
            ContentStop(1),
            ContentStop(0),
            Terminal(_)
        ]
    ));
}
#[test]
fn recovers_unstreamed_text_and_function_suffixes() {
    let (out, m) = run(&[
        r#"{"type":"response.output_text.delta","output_index":0,"content_index":0,"delta":"pre"}"#,
        r#"{"type":"response.output_text.done","output_index":0,"content_index":0,"text":"prefix"}"#,
        r#"{"type":"response.content_part.done","output_index":0,"content_index":0,"part":{"type":"output_text","text":"prefix"}}"#,
        r#"{"type":"response.output_text.delta","output_index":1,"content_index":0,"delta":"com"}"#,
        r#"{"type":"response.output_item.done","output_index":1,"item":{"type":"message","content":[{"type":"output_text","text":"complete"}]}}"#,
        r#"{"type":"response.output_item.added","output_index":2,"item":{"type":"function_call","call_id":"call_a","name":"lookup","arguments":""}}"#,
        r#"{"type":"response.function_call_arguments.delta","output_index":2,"delta":"{\"q\":"}"#,
        r#"{"type":"response.function_call_arguments.done","output_index":2,"arguments":"{\"q\":1}"}"#,
        r#"{"type":"response.output_item.done","output_index":2,"item":{"type":"function_call","call_id":"call_a","name":"lookup","arguments":"{\"q\":1}"}}"#,
        r#"{"type":"response.output_item.added","output_index":3,"item":{"type":"function_call","call_id":"call_b","name":"lookup","arguments":""}}"#,
        r#"{"type":"response.function_call_arguments.delta","output_index":3,"delta":"{\"q\":"}"#,
        r#"{"type":"response.output_item.done","output_index":3,"item":{"type":"function_call","call_id":"call_b","name":"lookup","arguments":"{\"q\":2}"}}"#,
        r#"{"type":"response.completed","response":{"usage":{"input_tokens":1,"output_tokens":2}}}"#,
    ]);
    let mut streamed = [const { String::new() }; 4];
    for e in out {
        if let ContentDelta(i, _, s) = e {
            streamed[i].push_str(&s)
        }
    }
    let want = ["prefix", "complete", r#"{"q":1}"#, r#"{"q":2}"#];
    assert_eq!(streamed, want);
    assert_eq!(m.content.len(), 4);
    for (b, s) in m.content.into_iter().zip(want) {
        assert_eq!(b.text + b.input.as_str(), s)
    }
}
#[test]
fn refusal() {
    let (_, m) = run(&[
        r#"{"type":"response.refusal.delta","output_index":0,"content_index":0,"delta":"cannot"}"#,
        r#"{"type":"response.refusal.done","output_index":0,"content_index":0,"refusal":"cannot"}"#,
        r#"{"type":"response.completed","response":{"id":"r","usage":{"input_tokens":2,"output_tokens":1,"total_tokens":3}}}"#,
    ]);
    assert_eq!(m.stop_reason, Refusal);
    assert_eq!(m.content.len(), 1);
    assert_eq!(m.content[0].text, "cannot");
}
#[test]
fn web_search() {
    let (out, m) = run(&[
        r#"{"type":"response.output_item.added","output_index":0,"item":{"id":"ws_1","type":"web_search_call","status":"in_progress"}}"#,
        r#"{"type":"response.web_search_call.searching","item_id":"ws_1","output_index":0}"#,
        r#"{"type":"response.output_item.done","output_index":0,"item":{"id":"ws_1","type":"web_search_call","status":"completed","action":{"type":"search","query":"golang"}}}"#,
        r#"{"type":"response.completed","response":{"id":"r","usage":{"input_tokens":2,"output_tokens":1,"total_tokens":3}}}"#,
    ]);
    assert_eq!(m.content.len(), 1);
    let block = &m.content[0];
    assert_eq!(block.r#type, BlockType::ServerToolUse);
    assert_eq!(block.id, "srvtoolu_ws_1");
    assert_eq!(block.input.as_str(), r#"{"query":"golang"}"#);
    assert!(matches!(out.last(),Some(Terminal(t)) if t.stop_reason==EndTurn));
}
#[test]
fn unknown_server_tool() {
    let (out, m) = run(&[
        r#"{"type":"response.output_item.added","output_index":0,"item":{"id":"srv_1","type":"future_server_tool","status":"in_progress"}}"#,
        r#"{"type":"response.output_text.done","output_index":1,"content_index":0,"text":"fallback"}"#,
        r#"{"type":"response.completed","response":{"id":"r","usage":{"input_tokens":2,"output_tokens":1,"total_tokens":3}}}"#,
    ]);
    assert_eq!(m.warnings, [warning(WARNING_UNKNOWN_SERVER_TOOL)]);
    assert_eq!(
        out.iter()
            .filter_map(|e| if let Warning(w) = e {
                Some(w.clone())
            } else {
                None
            })
            .collect::<Vec<_>>(),
        m.warnings
    );
}
#[test]
fn maps_web_search_query_array_and_preserves_server_tool_id() {
    let (_, m) = run(&[
        r#"{"type":"response.output_item.added","output_index":0,"item":{"id":"ws-1/x","type":"web_search_call"}}"#,
        r#"{"type":"response.output_item.done","output_index":0,"item":{"id":"ws-1/x","type":"web_search_call","action":{"type":"search","queries":["first","second"]}}}"#,
        r#"{"type":"response.completed","response":{"id":"r","usage":{"input_tokens":1,"output_tokens":1,"total_tokens":2}}}"#,
    ]);
    assert_eq!(m.content.len(), 1);
    assert_eq!(m.content[0].id, "srvtoolu_clodex-d3MtMS94");
    assert_eq!(m.content[0].input.as_str(), r#"{"query":"first"}"#);
    assert_eq!(m.warnings, [warning(WARNING_WEB_SEARCH_ACTION)]);
}
#[test]
fn repairs_reasoning_done_by_part() {
    let (out, m) = run(&[
        r#"{"type":"response.output_item.added","output_index":0,"item":{"id":"rs_1","type":"reasoning","encrypted_content":"opaque"}}"#,
        r#"{"type":"response.reasoning_summary_text.delta","output_index":0,"summary_index":0,"delta":"fir"}"#,
        r#"{"type":"response.reasoning_summary_text.done","output_index":0,"summary_index":0,"text":"first"}"#,
        r#"{"type":"response.reasoning_summary_part.added","output_index":0,"summary_index":1}"#,
        r#"{"type":"response.reasoning_summary_text.delta","output_index":0,"summary_index":1,"delta":"sec"}"#,
        r#"{"type":"response.reasoning_summary_text.done","output_index":0,"summary_index":0,"text":"first"}"#,
        r#"{"type":"response.reasoning_summary_text.done","output_index":0,"summary_index":1,"text":"second"}"#,
        r#"{"type":"response.completed","response":{"id":"r","usage":{"input_tokens":1,"output_tokens":2}}}"#,
    ]);
    assert_eq!(m.content.len(), 1);
    assert_eq!(m.content[0].thinking, "first\n\nsecond");
    let mut streamed = String::new();
    for e in out {
        if let ContentDelta(_, DeltaType::Thinking, s) = e {
            streamed.push_str(&s)
        }
    }
    assert_eq!(streamed, m.content[0].thinking);
}
#[test]
fn ignores_duplicate_web_search_done() {
    let mut r = Reducer::new();
    let mut out = vec![];
    let e = event(
        r#"{"type":"response.output_item.done","output_index":0,"item":{"type":"web_search_call","id":"ws_1","action":{"type":"search","query":"golang"}}}"#,
    );
    r.push(&e, &mut out).unwrap();
    assert!(!out.is_empty());
    out.clear();
    r.push(&e, &mut out).unwrap();
    assert!(out.is_empty());
}
#[test]
fn strips_unknown_content_part_with_warning() {
    let (out, m) = run(&[
        r#"{"type":"response.content_part.added","output_index":0,"content_index":0,"part":{"type":"future_server_result","value":1}}"#,
        r#"{"type":"response.content_part.done","output_index":0,"content_index":0,"part":{"type":"future_server_result","value":1}}"#,
        r#"{"type":"response.output_item.done","output_index":0,"item":{"type":"message","content":[{"type":"future_server_result","value":1}]}}"#,
        r#"{"type":"response.output_text.done","output_index":1,"content_index":0,"text":"fallback"}"#,
        r#"{"type":"response.completed","response":{"id":"r","usage":{"input_tokens":1,"output_tokens":1,"total_tokens":2}}}"#,
    ]);
    assert_eq!(m.content.len(), 1);
    assert_eq!(m.content[0].text, "fallback");
    assert_eq!(m.warnings, [warning(WARNING_UNKNOWN_SERVER_TOOL)]);
    for e in out {
        if let ContentStart(i, _) | ContentDelta(i, ..) | ContentStop(i) = e {
            assert_eq!(i, 0)
        }
    }
}
#[test]
fn terminal_table() {
    let cases: &[Case] = &[
        (
            "completed end turn",
            &[
                r#"{"type":"response.output_text.done","output_index":0,"content_index":0,"text":"ok"}"#,
            ],
            r#"{"type":"response.completed","response":{"id":"c","usage":{"input_tokens":4,"output_tokens":2,"total_tokens":6}}}"#,
            Ok(EndTurn),
        ),
        (
            "done end turn",
            &[
                r#"{"type":"response.output_text.delta","output_index":0,"content_index":0,"delta":"ok"}"#,
            ],
            r#"{"type":"response.done","response":{"id":"d","usage":{"input_tokens":4,"output_tokens":2,"total_tokens":6}}}"#,
            Ok(EndTurn),
        ),
        (
            "tool use",
            &[
                r#"{"type":"response.output_item.added","output_index":0,"item":{"type":"function_call","call_id":"c","name":"run","arguments":""}}"#,
                r#"{"type":"response.function_call_arguments.done","output_index":0,"arguments":"{}"}"#,
                r#"{"type":"response.output_item.done","output_index":0,"item":{"type":"function_call","call_id":"c","name":"run","arguments":"{}"}}"#,
            ],
            r#"{"type":"response.completed","response":{"id":"t","usage":{"input_tokens":1,"output_tokens":1,"total_tokens":2}}}"#,
            Ok(ToolUse),
        ),
        (
            "incomplete max output",
            &[
                r#"{"type":"response.output_text.delta","output_index":0,"content_index":0,"delta":"partial"}"#,
            ],
            r#"{"type":"response.incomplete","response":{"id":"i","incomplete_details":{"reason":"max_output_tokens"},"usage":{"input_tokens":5,"output_tokens":7,"total_tokens":12}}}"#,
            Ok(MaxTokens),
        ),
        (
            "empty incomplete remains nonretryable",
            &[],
            r#"{"type":"response.incomplete","response":{"id":"i","incomplete_details":{"reason":"max_output_tokens"},"usage":{"input_tokens":5,"output_tokens":0,"total_tokens":5}}}"#,
            Ok(MaxTokens),
        ),
        (
            "empty completed",
            &[],
            r#"{"type":"response.completed","response":{"id":"e","usage":{"input_tokens":1,"output_tokens":0,"total_tokens":1}}}"#,
            Err(Error::EmptyCompletion),
        ),
        (
            "empty done",
            &[],
            r#"{"type":"response.done","response":{"id":"e","usage":{"input_tokens":1,"output_tokens":0,"total_tokens":1}}}"#,
            Err(Error::EmptyCompletion),
        ),
        (
            "semantic missing usage",
            &[
                r#"{"type":"response.output_text.done","output_index":0,"content_index":0,"text":"ok"}"#,
            ],
            r#"{"type":"response.completed","response":{"id":"m","usage":{}}}"#,
            Err(Error::MissingUsage),
        ),
        (
            "failed",
            &[],
            r#"{"type":"response.failed","response":{"id":"f","error":{"message":"backend exploded"}}}"#,
            Err(Error::UpstreamFailed("backend exploded".into())),
        ),
    ];
    for (label, content, terminal, want) in cases {
        let mut r = Reducer::new();
        let mut out = vec![];
        for s in *content {
            r.push(&event(s), &mut out).unwrap()
        }
        out.clear();
        let result = r.push(&event(terminal), &mut out);
        match want {
            Err(e) => {
                assert_eq!(result, Err(e.clone()), "{label}");
                assert_eq!(r.result(), Err(e.clone()), "{label}")
            }
            Ok(reason) => {
                result.unwrap();
                assert!(
                    matches!(out.last(),Some(Terminal(t)) if &t.stop_reason==reason),
                    "{label}"
                );
                let m = r.result().unwrap();
                assert_eq!(&m.stop_reason, reason, "{label}");
            }
        }
    }
}
#[test]
fn incomplete_missing_usage_is_max_tokens() {
    let cases: &[Case] = &[
        (
            "empty usage object",
            &[],
            r#"{"type":"response.incomplete","response":{"id":"i","incomplete_details":{"reason":"max_output_tokens"},"usage":{}}}"#,
            Ok(MaxTokens),
        ),
        (
            "omitted usage",
            &[],
            r#"{"type":"response.incomplete","response":{"id":"i","incomplete_details":{"reason":"max_output_tokens"}}}"#,
            Ok(MaxTokens),
        ),
        (
            "semantic text with empty usage",
            &[
                r#"{"type":"response.output_text.delta","output_index":0,"content_index":0,"delta":"partial"}"#,
            ],
            r#"{"type":"response.incomplete","response":{"id":"i","incomplete_details":{"reason":"max_output_tokens"},"usage":{}}}"#,
            Ok(MaxTokens),
        ),
    ];
    for (label, content, terminal, want) in cases {
        let mut r = Reducer::new();
        let mut out = vec![];
        for s in *content {
            r.push(&event(s), &mut out).unwrap()
        }
        out.clear();
        let result = r.push(&event(terminal), &mut out);
        match want {
            Err(e) => {
                assert_eq!(result, Err(e.clone()), "{label}");
                assert_eq!(r.result(), Err(e.clone()), "{label}")
            }
            Ok(reason) => {
                result.unwrap();
                assert!(
                    matches!(out.last(),Some(Terminal(t)) if &t.stop_reason==reason),
                    "{label}"
                );
                let m = r.result().unwrap();
                assert_eq!(&m.stop_reason, reason, "{label}");
                assert_eq!(m.usage, Usage::default());
            }
        }
    }
}
#[test]
fn incomplete_content_filter_is_refusal() {
    let (_, m) = run(&[
        r#"{"type":"response.incomplete","response":{"id":"r","incomplete_details":{"reason":"content_filter"}}}"#,
    ]);
    assert_eq!(m.stop_reason, Refusal);
}
#[test]
fn usage_uses_upstream_totals_without_double_counting_reasoning() {
    let (_, m) = run(&[
        r#"{"type":"response.output_text.done","output_index":0,"content_index":0,"text":"ok"}"#,
        r#"{"type":"response.completed","response":{"id":"r","usage":{"input_tokens":100,"input_tokens_details":{"cached_tokens":40,"cache_write_tokens":7},"output_tokens":30,"output_tokens_details":{"reasoning_tokens":20},"total_tokens":130}}}"#,
    ]);
    assert_eq!(
        m.usage,
        Usage {
            input_tokens: 60,
            output_tokens: 30,
            cache_read_input_tokens: 40,
            cache_creation_input_tokens: 7
        }
    );
}
#[test]
fn signature_only_reasoning_is_semantic_output() {
    let (_, m) = run(&[
        r#"{"type":"response.output_item.added","output_index":0,"item":{"id":"rs","type":"reasoning","encrypted_content":"opaque","summary":[]}}"#,
        r#"{"type":"response.output_item.done","output_index":0,"item":{"id":"rs","type":"reasoning","encrypted_content":"opaque","summary":[]}}"#,
        r#"{"type":"response.completed","response":{"id":"r","usage":{"input_tokens":1,"output_tokens":2,"total_tokens":3}}}"#,
    ]);
    assert_eq!(m.content.len(), 1);
    assert!(m.content[0].thinking.is_empty());
    assert!(!m.content[0].signature.is_empty());
}
#[test]
fn separates_multiple_reasoning_summary_parts() {
    let (out, m) = run(&[
        r#"{"type":"response.output_item.added","output_index":0,"item":{"id":"rs","type":"reasoning","encrypted_content":"opaque","summary":[]}}"#,
        r#"{"type":"response.reasoning_summary_text.delta","output_index":0,"summary_index":0,"delta":"first"}"#,
        r#"{"type":"response.reasoning_summary_part.added","output_index":0,"summary_index":1,"part":{"type":"summary_text","text":""}}"#,
        r#"{"type":"response.reasoning_summary_text.delta","output_index":0,"summary_index":1,"delta":"second"}"#,
        r#"{"type":"response.output_item.done","output_index":0,"item":{"id":"rs","type":"reasoning","encrypted_content":"opaque","summary":[{"type":"summary_text","text":"first"},{"type":"summary_text","text":"second"}]}}"#,
        r#"{"type":"response.completed","response":{"id":"r","usage":{"input_tokens":1,"output_tokens":2,"total_tokens":3}}}"#,
    ]);
    assert_eq!(m.content.len(), 1);
    assert_eq!(m.content[0].thinking, "first\n\nsecond");
    assert!(out.contains(&ContentDelta(0, DeltaType::Thinking, "\n\n".into())));
}
#[test]
fn merges_later_reasoning_summary_parts_after_partial_stream() {
    let (_, m) = run(&[
        r#"{"type":"response.output_item.added","output_index":0,"item":{"id":"rs","type":"reasoning","encrypted_content":"opaque","summary":[]}}"#,
        r#"{"type":"response.reasoning_summary_text.delta","output_index":0,"summary_index":0,"delta":"first"}"#,
        r#"{"type":"response.output_item.done","output_index":0,"item":{"id":"rs","type":"reasoning","encrypted_content":"opaque","summary":[{"type":"summary_text","text":"first"},{"type":"summary_text","text":"second"}]}}"#,
        r#"{"type":"response.completed","response":{"id":"r","usage":{"input_tokens":1,"output_tokens":2,"total_tokens":3}}}"#,
    ]);
    assert_eq!(m.content.len(), 1);
    assert_eq!(m.content[0].thinking, "first\n\nsecond");
}
#[test]
fn treats_error_event_as_upstream_failure() {
    let mut r = Reducer::new();
    let mut out = vec![];
    assert!(
        matches!(r.push(&event(r#"{"type":"error","error":{"status":400,"message":"standalone error event"}}"#),&mut out),Err(Error::UpstreamFailed(s)) if s.contains("standalone error event"))
    );
}
#[test]
fn ignores_text_delta_after_content_part_closed() {
    let (_, m) = run(&[
        r#"{"type":"response.output_text.delta","output_index":0,"content_index":0,"delta":"ok"}"#,
        r#"{"type":"response.content_part.done","output_index":0,"content_index":0,"part":{"type":"output_text","text":"ok"}}"#,
        r#"{"type":"response.output_text.delta","output_index":0,"content_index":0,"delta":"late"}"#,
        r#"{"type":"response.completed","response":{"id":"r","usage":{"input_tokens":1,"output_tokens":1,"total_tokens":2}}}"#,
    ]);
    assert_eq!(m.content.len(), 1);
    assert_eq!(m.content[0].text, "ok");
}
#[test]
fn separates_buffered_reasoning_summary_parts() {
    let (_, m) = run(&[
        r#"{"type":"response.output_item.done","output_index":0,"item":{"id":"rs","type":"reasoning","encrypted_content":"opaque","summary":[{"type":"summary_text","text":"first"},{"type":"summary_text","text":"second"}]}}"#,
        r#"{"type":"response.completed","response":{"id":"r","usage":{"input_tokens":1,"output_tokens":2,"total_tokens":3}}}"#,
    ]);
    assert_eq!(m.content.len(), 1);
    assert_eq!(m.content[0].thinking, "first\n\nsecond");
}
#[test]
fn duplicate_terminal_rules() {
    let mut r = Reducer::new();
    let mut out = vec![];
    r.push(&event(r#"{"type":"response.output_text.done","output_index":0,"content_index":0,"text":"ok"}"#),&mut out).unwrap();
    let response = r#"{"id":"r","usage":{"input_tokens":1,"output_tokens":1,"total_tokens":2}}"#;
    for typ in ["response.completed", "response.done"] {
        out.clear();
        r.push(
            &event(&format!(r#"{{"type":"{typ}","response":{response}}}"#)),
            &mut out,
        )
        .unwrap()
    }
    assert!(out.is_empty());
    assert_eq!(r.push(&event(r#"{"type":"response.done","response":{"id":"r","usage":{"input_tokens":1,"output_tokens":2,"total_tokens":3}}}"#),&mut out),Err(Error::ContradictoryTerminal));
    assert_eq!(
        r.push(
            &event(r#"{"type":"response.output_text.delta","output_index":0,"delta":"late"}"#),
            &mut out
        ),
        Err(Error::EventAfterTerminal)
    );
}
#[test]
fn push_after_final_err_keeps_returning_that_error() {
    let mut r = Reducer::new();
    let mut out = vec![];
    for s in [
        r#"{"type":"response.completed","response":{"id":"e","usage":{"input_tokens":1,"output_tokens":0,"total_tokens":1}}}"#,
        r#"{"type":"response.completed","response":{"id":"e","usage":{"input_tokens":1,"output_tokens":0,"total_tokens":1}}}"#,
        r#"{"type":"response.output_text.delta","output_index":0,"delta":"late"}"#,
    ] {
        assert_eq!(r.push(&event(s), &mut out), Err(Error::EmptyCompletion));
        assert!(out.is_empty())
    }
}
#[test]
fn preserves_informational_rate_limit_snapshot() {
    let mut r = Reducer::new();
    let mut out = vec![];
    let snapshot = event(
        r#"{"type":"codex.rate_limits","rate_limits":{"limit_reached":true},"credits":{"has_credits":true}}"#,
    );
    r.push(&snapshot, &mut out).unwrap();
    assert!(matches!(&out[..],[RateLimits(raw)] if json::is_valid(raw.as_str())));
    assert_eq!(r.result(), Err(Error::NotTerminal));
    for s in &[
        r#"{"type":"response.output_text.done","output_index":0,"content_index":0,"text":"ok"}"#,
        r#"{"type":"response.completed","response":{"id":"r","usage":{"input_tokens":1,"output_tokens":1,"total_tokens":2}}}"#,
    ] {
        r.push(&event(s), &mut out).unwrap()
    }
    assert_eq!(r.result().unwrap().rate_limit_snapshots, [snapshot.raw]);
}
#[test]
fn failed_terminal_dominates_unfinished_content() {
    let mut r = Reducer::new();
    let mut out = vec![];
    r.push(&event(r#"{"type":"response.output_item.added","output_index":0,"item":{"id":"rs","type":"reasoning","summary":[]}}"#),&mut out).unwrap();
    assert!(
        matches!(r.push(&event(r#"{"type":"response.failed","response":{"id":"r","error":{"message":"real upstream failure"}}}"#),&mut out),Err(Error::UpstreamFailed(s)) if s.contains("real upstream failure"))
    );
}
type Case = (
    &'static str,
    &'static [&'static str],
    &'static str,
    Result<StopReason, Error>,
);
