//! Explicitly opted-in proxy integration tests.
use crate::{
    encoding::STD_ENCODING,
    http,
    json::{self, Value, obj},
};
use std::{
    io::{BufRead, BufReader, Read},
    time::Duration,
};
const MODEL: &str = "gpt-5.6-luna:low";
#[test]
fn cheap_model_is_on_live_catalog() {
    assert_eq!(MODEL, "gpt-5.6-luna:low")
}
fn env(k: &str) -> String {
    std::env::var(k).unwrap_or_default()
}
fn field<'a>(v: &'a Value, key: &str) -> &'a Value {
    v.get(key).unwrap()
}
fn string<'a>(v: &'a Value, key: &str) -> &'a str {
    field(v, key).as_str().unwrap()
}
fn blocks(v: &Value) -> &[Value] {
    field(v, "content").as_array().unwrap()
}
fn text(v: &Value) -> String {
    blocks(v)
        .iter()
        .filter(|b| string(b, "type") == "text")
        .map(|b| string(b, "text"))
        .collect()
}
fn message(role: &str, content: Value) -> Value {
    obj([("role", role.into()), ("content", content)])
}
fn send(client: &http::Client, url: &str, body: Option<&Value>) -> http::Response {
    let r = match body {
        Some(b) => http::Request::new("POST", url)
            .unwrap()
            .header("Content-Type", "application/json")
            .body(json::to_string(b)),
        None => http::Request::new("GET", url).unwrap(),
    };
    client.send(r.timeout(Duration::from_secs(90))).unwrap()
}
fn decode(r: http::Response) -> Value {
    let mut data = vec![];
    r.body.take(16 << 20).read_to_end(&mut data).unwrap();
    assert!(
        (200..300).contains(&r.status),
        "HTTP {}: {}",
        r.status,
        String::from_utf8_lossy(&data)
    );
    json::parse(data).unwrap()
}
fn input(v: &Value) -> i64 {
    field(v, "input_tokens").as_i64().unwrap()
}
#[test]
#[ignore = "requires CLODEX_LIVE_TESTS and a running proxy"]
fn live_proxy_smoke() {
    if env("CLODEX_LIVE_TESTS").is_empty() {
        return;
    }
    let mut model = env("CLODEX_LIVE_MODEL");
    if model.is_empty() {
        model = MODEL.into()
    }
    let base = env("CLODEX_LIVE_BASE_URL");
    let base = base.trim_end_matches('/');
    assert!(
        !base.is_empty(),
        "CLODEX_LIVE_BASE_URL is required when live tests are enabled"
    );
    let client = http::Client::default();
    let catalog = decode(send(&client, &format!("{base}/v1/models"), None));
    let data = field(&catalog, "data").as_array().unwrap();
    assert!(data.len() >= 7 && !string(&data[0], "id").is_empty());
    assert!(data.iter().any(|v| string(v, "id") == model));
    let url = format!("{base}/v1/messages");
    let post = |b: &Value| decode(send(&client, &url, Some(b)));
    let count = |b: &Value| {
        let mut copy = b.clone();
        let m = copy.as_object_mut().unwrap();
        m.remove("max_tokens");
        m.remove("stream");
        let n = input(&decode(send(
            &client,
            &format!("{url}/count_tokens"),
            Some(&copy),
        )));
        assert!(n > 0);
        n
    };
    let request = |max: i64, content: Value| {
        obj([
            ("model", (&model).into()),
            ("max_tokens", max.into()),
            ("messages", Value::Array(vec![message("user", content)])),
        ])
    };
    let mut b = request(64, "Reply exactly CLODEX_LIVE_OK".into());
    b.as_object_mut()
        .unwrap()
        .insert("system", "Return exactly the requested marker.");
    let n = count(&b);
    let v = post(&b);
    assert_eq!(text(&v).trim(), "CLODEX_LIVE_OK");
    assert_eq!(string(&v, "stop_reason"), "end_turn");
    assert!(n.abs_diff(input(field(&v, "usage"))) <= 64);

    let mut b = request(64, "Reply exactly STREAM_LIVE_OK".into());
    b.as_object_mut().unwrap().insert("stream", true);
    let r = send(&client, &url, Some(&b));
    assert_eq!(r.status, 200);
    let mut events = vec![];
    let mut output = String::new();
    for line in BufReader::new(r.body).lines() {
        let line = line.unwrap();
        assert!(line.len() < 1 << 20);
        if let Some(e) = line.strip_prefix("event: ") {
            events.push(e.to_string())
        } else if let Some(data) = line.strip_prefix("data: ") {
            let v = json::parse(data).unwrap();
            if string(&v, "type") == "content_block_delta"
                && string(field(&v, "delta"), "type") == "text_delta"
            {
                output.push_str(string(field(&v, "delta"), "text"))
            }
        }
    }
    assert!(events.len() >= 2);
    assert_eq!(events[0], "message_start");
    assert_eq!(events.last().unwrap(), "message_stop");
    assert_eq!(output.trim(), "STREAM_LIVE_OK");

    let tool=json::parse(r#"{"name":"echo_value","description":"Returns the supplied value","input_schema":{"type":"object","properties":{"value":{"type":"string"}},"required":["value"],"additionalProperties":false}}"#).unwrap();
    let prompt =
        "Use echo_value exactly once with value live-tool. Do not answer without the tool.";
    let mut b = request(128, prompt.into());
    let m = b.as_object_mut().unwrap();
    m.insert("tools", Value::Array(vec![tool]));
    m.insert(
        "tool_choice",
        obj([("type", "tool".into()), ("name", "echo_value".into())]),
    );
    let first = post(&b);
    assert_eq!(string(&first, "stop_reason"), "tool_use");
    let call = blocks(&first)
        .iter()
        .find(|v| string(v, "type") == "tool_use" && string(v, "name") == "echo_value")
        .expect("tool_use block missing");
    assert_eq!(string(field(call, "input"), "value"), "live-tool");
    let result = obj([
        ("type", "tool_result".into()),
        ("tool_use_id", string(call, "id").into()),
        ("content", "Tool returned: live-tool".into()),
    ]);
    let m = b.as_object_mut().unwrap();
    m.remove("tool_choice");
    m.insert(
        "messages",
        Value::Array(vec![
            message("user", prompt.into()),
            message("assistant", field(&first, "content").clone()),
            message("user", Value::Array(vec![result])),
        ]),
    );
    let second = post(&b);
    assert!(text(&second).contains("live-tool"));
    assert_eq!(string(&second, "stop_reason"), "end_turn");

    let mut b=request(256,"Call read_alpha with path alpha and read_beta with path beta together in one response before any results.".into());
    let m = b.as_object_mut().unwrap();
    m.insert("tools",Value::Array(["read_alpha","read_beta"].map(|name|obj([("name",name.into()),("description",format!("Returns the independent {name} marker").into()),("input_schema",json::parse(r#"{"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}"#).unwrap())])).into()));
    m.insert("tool_choice", obj([("type", "any".into())]));
    let v = post(&b);
    assert_eq!(string(&v, "stop_reason"), "tool_use");
    let mut names = blocks(&v)
        .iter()
        .filter(|b| string(b, "type") == "tool_use")
        .map(|b| string(b, "name"))
        .collect::<Vec<_>>();
    names.sort();
    assert_eq!(names, ["read_alpha", "read_beta"]);

    let path = env("CLODEX_LIVE_IMAGE");
    if path.is_empty() {
        return;
    }
    let source = obj([
        ("type", "base64".into()),
        ("media_type", "image/jpeg".into()),
        (
            "data",
            STD_ENCODING.encode(std::fs::read(path).unwrap()).into(),
        ),
    ]);
    let b=request(64,Value::Array(vec![obj([("type","image".into()),("source",source)]),obj([("type","text".into()),("text","What dog breed is shown? Answer with the breed and one short confidence phrase.".into())])]));
    let n = count(&b);
    let v = post(&b);
    assert!(text(&v).to_lowercase().contains("great dane"));
    let used = input(field(&v, "usage"));
    assert!(n.abs_diff(used) <= 64.max(used / 5) as u64)
}
