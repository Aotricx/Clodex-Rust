use super::*;
use Event::{ContentDelta as Delta, ContentStart as Start, ContentStop as Stop};
use StopReason::{EndTurn, StopSequence, ToolUse};

fn options(stops: &[&str]) -> Options {
    Options {
        message_id: "m".into(),
        model: "gpt".into(),
        stop_sequences: stops.iter().map(|s| s.to_string()).collect(),
        flush: false,
    }
}
fn text(i: usize) -> Event {
    Start(i, ContentBlock::new(BlockType::Text))
}
fn delta(i: usize, s: &str) -> Event {
    Delta(i, DeltaType::Text, s.into())
}
fn tool(i: usize, id: &str) -> Event {
    Start(i, ContentBlock::tool(BlockType::ToolUse, id, "lookup"))
}
fn args(i: usize) -> Event {
    Delta(i, DeltaType::InputJson, r#"{"q":1}"#.into())
}
fn totals(input_tokens: i64, output_tokens: i64) -> Usage {
    Usage {
        input_tokens,
        output_tokens,
        ..Default::default()
    }
}
fn known() -> Usage {
    Usage {
        cache_read_input_tokens: 3,
        cache_creation_input_tokens: 2,
        ..totals(7, 9)
    }
}
fn end(stop_reason: StopReason, usage: Usage) -> Event {
    Event::Terminal(Terminal {
        stop_reason,
        usage,
        response_id: String::new(),
        stop_sequence: String::new(),
    })
}
fn stream(stops: &[&str], events: &[Event]) -> (String, String) {
    let mut enc = Encoder::new(vec![], options(stops)).unwrap();
    for event in events {
        enc.encode(event).unwrap()
    }
    let matched = enc.matched_stop().to_string();
    (String::from_utf8(enc.into_inner()).unwrap(), matched)
}
fn order(s: &str, expected: &[&str]) {
    assert_eq!(
        s.lines()
            .filter_map(|l| l.strip_prefix("event: "))
            .collect::<Vec<_>>(),
        expected
    );
}
fn frame(kind: &str, data: &str) -> String {
    format!("event: {kind}\ndata: {data}\n\n")
}
fn stop_frame(i: usize) -> String {
    frame(
        "content_block_stop",
        &format!(r#"{{"type":"content_block_stop","index":{i}}}"#),
    )
}
#[derive(Default)]
struct Writer {
    bytes: Vec<u8>,
    flushes: usize,
    fail_write: bool,
    fail_flush: bool,
}
impl Write for Writer {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        if self.fail_write {
            return Err(io::Error::other("boom"));
        }
        self.bytes.write(b)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.flushes += 1;
        if self.fail_flush {
            return Err(io::Error::other("flush failed"));
        }
        Ok(())
    }
}
#[test]
fn exact_anthropic_sse_order() {
    let mut enc = Encoder::new(
        Writer::default(),
        Options {
            message_id: "msg_1".into(),
            model: "gpt-5.6-sol:xhigh".into(),
            flush: true,
            ..Default::default()
        },
    )
    .unwrap();
    let events = [
        Start(0, ContentBlock::new(BlockType::Thinking)),
        Delta(0, DeltaType::Thinking, "plan".into()),
        Delta(0, DeltaType::Signature, "clodex:sig".into()),
        Stop(0),
        Start(1, ContentBlock::tool(BlockType::ToolUse, "call_1", "run")),
        Delta(1, DeltaType::InputJson, r#"{"cmd":"#.into()),
        Delta(1, DeltaType::InputJson, r#""go test"}"#.into()),
        Stop(1),
        text(2),
        delta(2, "done"),
        Stop(2),
        end(ToolUse, known()),
    ];
    for event in &events {
        enc.encode(event).unwrap()
    }
    let w = enc.into_inner();
    assert_eq!(w.flushes, events.len() + 2);
    let want=[
frame("message_start",r#"{"type":"message_start","message":{"id":"msg_1","type":"message","role":"assistant","model":"gpt-5.6-sol:xhigh","content":[],"stop_reason":null,"stop_sequence":null,"usage":{"input_tokens":0,"output_tokens":0,"cache_creation_input_tokens":0,"cache_read_input_tokens":0}}}"#),
frame("content_block_start",r#"{"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":"","signature":""}}"#),
frame("content_block_delta",r#"{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"plan"}}"#),
frame("content_block_delta",r#"{"type":"content_block_delta","index":0,"delta":{"type":"signature_delta","signature":"clodex:sig"}}"#),
frame("content_block_stop",r#"{"type":"content_block_stop","index":0}"#),
frame("content_block_start",r#"{"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"call_1","name":"run","input":{}}}"#),
frame("content_block_delta",r#"{"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{\"cmd\":"}}"#),
frame("content_block_delta",r#"{"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"\"go test\"}"}}"#),
frame("content_block_stop",r#"{"type":"content_block_stop","index":1}"#),
frame("content_block_start",r#"{"type":"content_block_start","index":2,"content_block":{"type":"text","text":""}}"#),
frame("content_block_delta",r#"{"type":"content_block_delta","index":2,"delta":{"type":"text_delta","text":"done"}}"#),
frame("content_block_stop",r#"{"type":"content_block_stop","index":2}"#),
frame("message_delta",r#"{"type":"message_delta","delta":{"stop_reason":"tool_use","stop_sequence":null},"usage":{"input_tokens":7,"output_tokens":9,"cache_creation_input_tokens":2,"cache_read_input_tokens":3}}"#),
frame("message_stop",r#"{"type":"message_stop"}"#),
].concat();
    assert_eq!(String::from_utf8(w.bytes).unwrap(), want);
}
#[test]
fn terminal_only_message_start_uses_known_usage() {
    let (s, _) = stream(&[], &[end(EndTurn, known())]);
    assert!(s.contains(&frame("message_start",r#"{"type":"message_start","message":{"id":"m","type":"message","role":"assistant","model":"gpt","content":[],"stop_reason":null,"stop_sequence":null,"usage":{"input_tokens":7,"output_tokens":9,"cache_creation_input_tokens":2,"cache_read_input_tokens":3}}}"#)));
    assert!(s.contains(&frame("message_delta",r#"{"type":"message_delta","delta":{"stop_reason":"end_turn","stop_sequence":null},"usage":{"input_tokens":7,"output_tokens":9,"cache_creation_input_tokens":2,"cache_read_input_tokens":3}}"#)));
}
#[test]
fn ping_ensures_message_start_first() {
    let mut enc = Encoder::new(vec![], options(&[])).unwrap();
    enc.ping().unwrap();
    enc.ping().unwrap();
    let ping = frame("ping", r#"{"type":"ping"}"#);
    assert_eq!(
        String::from_utf8(enc.into_inner()).unwrap(),
        frame(
            "message_start",
            r#"{"type":"message_start","message":{"id":"m","type":"message","role":"assistant","model":"gpt","content":[],"stop_reason":null,"stop_sequence":null,"usage":{"input_tokens":0,"output_tokens":0,"cache_creation_input_tokens":0,"cache_read_input_tokens":0}}}"#
        ) + &ping
            + &ping
    );
}
const MATCH: &str = r#""stop_reason":"stop_sequence","stop_sequence":"END""#;
const ARGS: &str = r#""partial_json":"{\"q\":1}""#;
#[test]
fn stop_sequence_across_text_deltas() {
    let (s, m) = stream(
        &["END"],
        &[
            text(0),
            delta(0, "hello EN"),
            delta(0, "D ignored"),
            Stop(0),
            Start(1, ContentBlock::tool(BlockType::ToolUse, "late", "late")),
            Stop(1),
            end(ToolUse, totals(3, 4)),
        ],
    );
    assert!(s.contains(r#""text":"hello ""#));
    assert!(!s.contains("ignored"));
    assert!(!s.contains(r#""id":"late""#));
    assert!(s.contains(MATCH));
    assert_eq!(m, "END");
    order(
        &s,
        &[
            "message_start",
            "content_block_start",
            "content_block_delta",
            "content_block_stop",
            "message_delta",
            "message_stop",
        ],
    );
}
fn source(content: Vec<ContentBlock>, usage: Usage) -> Message {
    Message {
        content,
        usage,
        stop_reason: ToolUse,
        stop_sequence: String::new(),
        response_id: String::new(),
        warnings: vec![],
        rate_limit_snapshots: vec![],
    }
}
fn text_block(s: &str) -> ContentBlock {
    ContentBlock {
        text: s.into(),
        ..ContentBlock::new(BlockType::Text)
    }
}
#[test]
fn stop_match_aligns_dropped_blocks_with_apply_stops() {
    let u = totals(3, 4);
    for early in [false, true] {
        let id = if early { "early" } else { "late" };
        let t = ContentBlock {
            input: Raw::new_unchecked(r#"{"q":1}"#),
            ..ContentBlock::tool(BlockType::ToolUse, id, "lookup")
        };
        let s = "hello END extra";
        let (events, blocks) = if early {
            (
                vec![
                    tool(0, id),
                    args(0),
                    text(1),
                    delta(1, s),
                    Stop(1),
                    Stop(0),
                    end(ToolUse, u),
                ],
                vec![t, text_block(s)],
            )
        } else {
            (
                vec![
                    text(0),
                    tool(1, id),
                    args(1),
                    delta(0, s),
                    Stop(0),
                    Stop(1),
                    end(ToolUse, u),
                ],
                vec![text_block(s), t],
            )
        };
        let (stream, m) = stream(&["END"], &events);
        assert_eq!(m, "END");
        let (truncated, _) = apply_stops(&source(blocks, u), &["END".into()]).unwrap();
        let body = marshal_buffered("m", "gpt", &truncated).unwrap();
        assert_eq!(truncated.stop_reason, StopSequence);
        assert_eq!(truncated.stop_sequence, "END");
        assert_eq!(truncated.content.len(), if early { 2 } else { 1 });
        assert_eq!(truncated.content.last().unwrap().text, "hello ");
        if early {
            assert!(body.contains(r#""id":"early""#));
            assert!(body.contains(r#""text":"hello ""#))
        } else {
            assert!(!body.contains(r#""id":"late""#));
            assert!(stream.contains(r#""text":"hello ""#));
            assert!(!stream.contains(r#""index":1"#))
        }
        assert!(stream.contains(MATCH));
        assert!(stream.contains(&stop_frame(0)));
    }
}
#[test]
fn first_text_block_wins_even_when_events_interleave() {
    let (s, m) = stream(
        &["ENDING", "END", "NEXT"],
        &[
            text(0),
            delta(0, "first END"),
            text(1),
            delta(1, "second NEXT"),
            Stop(1),
            Stop(0),
            end(EndTurn, Usage::default()),
        ],
    );
    assert_eq!(m, "END");
    assert!(!s.contains("second"));
    assert!(!s.contains(r#""index":1"#))
}
#[test]
fn drains_deferred_blocks_after_unmatched_text() {
    let (s, m) = stream(
        &["END"],
        &[
            text(0),
            delta(0, "prefix EN"),
            tool(1, "call_1"),
            args(1),
            Stop(1),
            Stop(0),
            end(ToolUse, Usage::default()),
        ],
    );
    assert!(m.is_empty());
    assert!(s.contains(ARGS));
    assert!(s.contains(r#""text":"EN""#));
    order(
        &s,
        &[
            "message_start",
            "content_block_start",
            "content_block_delta",
            "content_block_delta",
            "content_block_stop",
            "content_block_start",
            "content_block_delta",
            "content_block_stop",
            "message_delta",
            "message_stop",
        ],
    )
}
#[test]
fn keeps_earlier_deltas_after_stop_match() {
    let (s, _) = stream(
        &["END"],
        &[
            tool(0, "early"),
            text(1),
            delta(1, "hello END extra"),
            args(0),
            delta(1, "dropped"),
            Stop(1),
            Stop(0),
            end(EndTurn, totals(3, 4)),
        ],
    );
    assert!(s.contains(ARGS));
    assert!(!s.contains("dropped"));
    assert!(s.contains(&stop_frame(0)));
    assert!(s.contains(&stop_frame(1)));
}
#[test]
fn flushes_unmatched_stop_prefix_before_block_stop() {
    let (s, m) = stream(
        &["STOP"],
        &[
            text(0),
            delta(0, "ends ST"),
            Stop(0),
            end(EndTurn, totals(1, 2)),
        ],
    );
    assert!(s.contains(r#""text":"ends ""#));
    assert!(s.contains(r#""text":"ST""#));
    assert!(m.is_empty())
}
#[test]
fn ping_write_flush_errors_and_terminal_guard() {
    let mut enc = Encoder::new(
        Writer {
            fail_flush: true,
            ..Default::default()
        },
        Options {
            flush: true,
            ..options(&[])
        },
    )
    .unwrap();
    assert!(
        matches!(enc.ping(),Err(Error::Io{operation:"flush",source,..}) if source.to_string()=="flush failed")
    );
    let mut enc = Encoder::new(
        Writer {
            fail_write: true,
            ..Default::default()
        },
        options(&[]),
    )
    .unwrap();
    assert!(enc.ping().unwrap_err().to_string().contains("write"));
    let mut enc = Encoder::new(
        vec![],
        Options {
            message_id: "m2".into(),
            ..options(&[])
        },
    )
    .unwrap();
    let t = end(EndTurn, Usage::default());
    enc.encode(&t).unwrap();
    assert!(matches!(enc.ping(), Err(Error::StreamFinished)));
    assert!(matches!(enc.encode(&t), Err(Error::StreamFinished)));
}
#[test]
fn marshal_buffered_and_apply_stops_use_reducer_result() {
    let src = source(
        vec![
            ContentBlock {
                thinking: "plan".into(),
                signature: "sig".into(),
                ..ContentBlock::new(BlockType::Thinking)
            },
            text_block("before END after"),
            ContentBlock {
                input: Raw::new_unchecked("{}"),
                ..ContentBlock::tool(BlockType::ToolUse, "late", "late")
            },
        ],
        Usage {
            cache_read_input_tokens: 2,
            ..totals(8, 5)
        },
    );
    let (t, m) = apply_stops(&src, &["END".into()]).unwrap();
    assert_eq!(m, "END");
    assert_eq!(t.stop_reason, StopSequence);
    assert_eq!(t.stop_sequence, "END");
    assert_eq!(t.content.len(), 2);
    assert_eq!(t.content[1].text, "before ");
    assert_eq!(
        marshal_buffered("msg_1", "gpt:model", &t).unwrap(),
        r#"{"id":"msg_1","type":"message","role":"assistant","model":"gpt:model","content":[{"type":"thinking","thinking":"plan","signature":"sig"},{"type":"text","text":"before "}],"stop_reason":"stop_sequence","stop_sequence":"END","usage":{"input_tokens":8,"output_tokens":5,"cache_creation_input_tokens":0,"cache_read_input_tokens":2}}"#
    )
}
