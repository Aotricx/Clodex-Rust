//! Mirror Go's exported reducer structs for the byte comparison. The wire encoder
//! itself is exercised directly, including whitespace and SSE delimiters.
use super::*;
use crate::{
    codexstream as cs, fixtures,
    reducer::{Reducer, Warning},
    util::Cancel,
};
use std::{fs, path::Path};

fn counts(u: Usage) -> Value {
    obj([
        ("InputTokens", u.input_tokens.into()),
        ("OutputTokens", u.output_tokens.into()),
        ("CacheReadInputTokens", u.cache_read_input_tokens.into()),
        (
            "CacheCreationInputTokens",
            u.cache_creation_input_tokens.into(),
        ),
    ])
}
fn warning(w: &Warning) -> Value {
    obj([("Kind", (&w.kind).into()), ("Count", w.count.into())])
}
fn content(b: Option<&ContentBlock>) -> Value {
    obj([
        ("Type", b.map_or("", |b| b.r#type.as_str()).into()),
        ("Thinking", b.map_or("", |b| &b.thinking).into()),
        ("Signature", b.map_or("", |b| &b.signature).into()),
        ("Text", b.map_or("", |b| &b.text).into()),
        ("ID", b.map_or("", |b| &b.id).into()),
        ("Name", b.map_or("", |b| &b.name).into()),
        (
            "Input",
            b.filter(|b| !b.input.is_empty())
                .map(|b| b.input.clone())
                .into(),
        ),
    ])
}
fn semantic(e: &Event) -> Value {
    let mut b = None;
    let mut d = ("", "");
    let mut w = Value::Null;
    let mut rates = Value::Null;
    let mut term = Value::Null;
    let (kind, index) = match e {
        Event::ContentStart(i, block) => {
            b = Some(block);
            (1, *i)
        }
        Event::ContentDelta(i, k, s) => {
            d = (k.as_str(), s);
            (2, *i)
        }
        Event::ContentStop(i) => (3, *i),
        Event::Warning(v) => {
            w = warning(v);
            (4, 0)
        }
        Event::RateLimits(v) => {
            rates = obj([("Raw", v.clone().into())]);
            (5, 0)
        }
        Event::Terminal(t) => {
            term = obj([
                ("StopReason", t.stop_reason.as_str().into()),
                ("ResponseID", (&t.response_id).into()),
                ("Usage", counts(t.usage)),
                ("StopSequence", (&t.stop_sequence).into()),
            ]);
            (6, 0)
        }
    };
    obj([
        ("Kind", kind.into()),
        ("Index", index.into()),
        ("Block", content(b)),
        ("Delta", obj([("Type", d.0.into()), ("Text", d.1.into())])),
        ("Warning", w),
        ("RateLimits", rates),
        ("Terminal", term),
    ])
}
fn result(m: &Message) -> Value {
    obj([
        (
            "Content",
            Value::Array(m.content.iter().map(|b| content(Some(b))).collect()),
        ),
        ("StopReason", m.stop_reason.as_str().into()),
        ("StopSequence", (&m.stop_sequence).into()),
        ("Usage", counts(m.usage)),
        ("ResponseID", (&m.response_id).into()),
        (
            "Warnings",
            (!m.warnings.is_empty())
                .then(|| Value::Array(m.warnings.iter().map(warning).collect()))
                .into(),
        ),
        (
            "RateLimitSnapshots",
            Value::Array(
                m.rate_limit_snapshots
                    .iter()
                    .cloned()
                    .map(Value::Raw)
                    .collect(),
            ),
        ),
    ])
}
fn replay(name: &str, turn: &[cs::Event], stops: Vec<String>) -> String {
    let mut r = Reducer::new();
    let mut enc = Encoder::new(
        Vec::new(),
        Options {
            message_id: "msg_1".into(),
            model: "gpt".into(),
            stop_sequences: stops.clone(),
            flush: false,
        },
    )
    .unwrap();
    let mut pushes = vec![];
    for e in turn {
        let mut out = vec![];
        let err = r
            .push(e, &mut out)
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        let events = (!out.is_empty()).then(|| Value::Array(out.iter().map(semantic).collect()));
        pushes.push(Value::Array(vec![events.into(), err.into()]));
        for e in out {
            enc.encode(&e).unwrap()
        }
    }
    let (value, error, buffered) = match r.result() {
        Ok(m) => {
            let truncated = apply_stops(&m, &stops).unwrap().0;
            (
                result(&m),
                String::new(),
                marshal_buffered("msg_1", "gpt", &truncated).unwrap(),
            )
        }
        Err(e) => (Value::Null, e.to_string(), String::new()),
    };
    let sse = String::from_utf8(enc.into_inner()).unwrap();
    json::to_string(&Value::Array(vec![
        name.into(),
        Value::Array(stops.into_iter().map(Value::from).collect()),
        pushes.into(),
        value,
        error.into(),
        sse.into(),
        buffered.into(),
    ]))
}
#[test]
fn byte_identical_reducer_and_encoder() {
    let mut expected = include_str!("streams.jsonl").lines();
    for f in fixtures::load("testdata").unwrap().fixtures {
        let data = fs::read(Path::new("testdata").join(&f.file)).unwrap();
        let mut parser = cs::Parser::new(Cancel::new(), data.as_slice(), cs::Options::default());
        let mut turn = vec![];
        loop {
            let e = match parser.next_event() {
                Err(cs::Error::Eof) => break,
                v => v.unwrap(),
            };
            let end = e.terminal();
            turn.push(e);
            if end {
                for stops in [vec![], vec!["Dane".into(), "Go".into(), "END".into()]] {
                    let got = replay(&f.name, &turn, stops);
                    assert_eq!(got, expected.next().unwrap(), "{}", f.name);
                }
                turn.clear()
            }
        }
        assert!(turn.is_empty())
    }
    assert_eq!(expected.next(), None)
}
