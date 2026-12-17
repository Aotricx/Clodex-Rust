//! Port of Go `count_test.go`.

use super::*;
use crate::codexwire::{
    FunctionCall, FunctionTool, ImageDetail, InputText, OutputText, ReasoningItem,
    ReasoningSummary, SummaryText, Tool,
};
use crate::json::Raw;
use std::time::Instant;

const RESIZED_IMAGE_TOKENS: usize = 1844;
const ONE_PIXEL_PNG: &str =
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=";
/// 1x1 lossy WebP generated with Pillow. Anthropic accepts image/webp; the
/// tokenizer must decode it instead of falling back to 1844 resized tokens.
const ONE_PIXEL_WEBP: &str =
    "UklGRjwAAABXRUJQVlA4IDAAAADQAQCdASoBAAEAAUAmJaACdLoB+AADsAD+8ut//NgVzXPv9//S4P0uD9Lg/9KQAAA=";

fn user(content: ContentItem) -> InputItem {
    InputItem::Message(Message {
        role: "user".into(),
        content: vec![content],
    })
}

fn text(text: &str) -> ContentItem {
    ContentItem::InputText(InputText { text: text.into() })
}

fn image(url: &str, detail: ImageDetail) -> InputImage {
    InputImage {
        image_url: url.into(),
        detail: Some(detail),
    }
}

fn lookup_tool() -> Tool {
    Tool::Function(FunctionTool {
        name: "lookup".into(),
        description: "Look up a language.".into(),
        strict: false,
        parameters: Raw::new(
            r#"{"type":"object","properties":{"q":{"type":"string"}},"required":["q"]}"#,
        )
        .expect("valid raw JSON"),
    })
}

fn function_call() -> InputItem {
    InputItem::FunctionCall(FunctionCall {
        name: "lookup".into(),
        arguments: r#"{"q":"go"}"#.into(),
        call_id: "call_1".into(),
    })
}

fn function_output(call_id: &str, output: FunctionOutput) -> InputItem {
    InputItem::FunctionCallOutput(FunctionCallOutput {
        call_id: call_id.into(),
        output,
    })
}

fn reasoning(summary: &str, encrypted: Option<String>) -> InputItem {
    InputItem::Reasoning(ReasoningItem {
        summary: vec![ReasoningSummary::SummaryText(SummaryText {
            text: summary.into(),
        })],
        content: Vec::new(),
        encrypted_content: encrypted,
    })
}

fn input(items: Vec<InputItem>) -> Request {
    Request {
        input: items,
        ..Request::default()
    }
}

#[test]
fn count_request_captured_semantic_inputs() {
    let counter = Counter::new();
    let tests: Vec<(&str, Request, usize)> = vec![
        ("empty request", Request::default(), 0),
        (
            "system instructions",
            Request {
                instructions: "Rule one.\n\nRule two.".into(),
                ..Request::default()
            },
            6,
        ),
        ("text", input(vec![user(text("hello"))]), 22),
        (
            "tool and schema",
            Request {
                tools: Some(vec![lookup_tool()]),
                ..Request::default()
            },
            40,
        ),
        ("tool use", input(vec![function_call()]), 26),
        (
            "tool result",
            input(vec![function_output(
                "call_1",
                FunctionOutput::Text("Go".into()),
            )]),
            18,
        ),
        (
            "visible thinking",
            input(vec![reasoning("visible", None)]),
            24,
        ),
        (
            "encrypted thinking",
            input(vec![reasoning(
                "hidden by encrypted estimate",
                Some("x".repeat(2000)),
            )]),
            213,
        ),
        (
            "base64 image",
            input(vec![user(ContentItem::InputImage(image(
                "data:image/png;base64,AQID",
                ImageDetail::Auto,
            )))]),
            32 + RESIZED_IMAGE_TOKENS,
        ),
        (
            "tool result base64 image",
            input(vec![function_output(
                "call_2",
                FunctionOutput::Content(vec![FunctionOutputContentItem::InputImage(image(
                    "data:image/jpeg;base64,AQID",
                    ImageDetail::Auto,
                ))]),
            )]),
            37 + RESIZED_IMAGE_TOKENS,
        ),
        (
            "URL image",
            input(vec![user(ContentItem::InputImage(image(
                "https://example.com/input.png",
                ImageDetail::Auto,
            )))]),
            32,
        ),
        (
            "Unicode",
            input(vec![user(text("你好, café 👋🏽 — مرحبا"))]),
            31,
        ),
    ];
    for (name, request, want) in tests {
        let got = counter.count_request(&request).expect(name);
        assert_eq!(got, want, "{name}: count_request() = {got}, want {want}");
    }
}

#[test]
fn count_request_image_payload_is_not_tokenized() {
    let counter = Counter::new();
    let count_image = |payload: &str, detail: ImageDetail| {
        let url = format!("data:image/png;base64,{payload}");
        counter
            .count_request(&input(vec![user(ContentItem::InputImage(image(
                &url, detail,
            )))]))
            .expect("count_request")
    };
    assert_eq!(
        count_image("AQID", ImageDetail::Auto),
        32 + RESIZED_IMAGE_TOKENS
    );
    assert_eq!(
        count_image(&"A".repeat(1 << 20), ImageDetail::Auto),
        32 + RESIZED_IMAGE_TOKENS
    );
    assert_eq!(count_image(ONE_PIXEL_PNG, ImageDetail::Auto), 33);
    assert_eq!(count_image(ONE_PIXEL_PNG, ImageDetail::Original), 33);
}

#[test]
fn count_request_webp_image_uses_decoded_patches() {
    let counter = Counter::new();
    let count = |url: &str| {
        counter
            .count_request(&input(vec![user(ContentItem::InputImage(image(
                url,
                ImageDetail::Auto,
            )))]))
            .expect("count_request")
    };
    let png = count(&format!("data:image/png;base64,{ONE_PIXEL_PNG}"));
    assert_eq!(png, 33, "one-pixel png count");
    let webp = count(&format!("data:image/webp;base64,{ONE_PIXEL_WEBP}"));
    assert!(
        webp < RESIZED_IMAGE_TOKENS,
        "one-pixel webp count = {webp}, want decoded 1x1 patches, not resized fallback"
    );
    // 1x1 WebP is one 32px patch, same as 1x1 PNG. The MIME in the stripped
    // data-URL prefix may differ by at most one o200k token.
    assert!(
        webp.abs_diff(png) <= 1,
        "one-pixel webp count = {webp}, png count = {png}, want ~1 patch each"
    );
}

#[test]
fn count_request_cache_markers_do_not_add_tokens() {
    let counter = Counter::new();
    let mut request = Request {
        instructions: "stable".into(),
        input: vec![user(text("same"))],
        prompt_cache_key: "cache-control-fingerprint".into(),
        ..Request::default()
    };
    let got = counter.count_request(&request).expect("count_request");
    request.prompt_cache_key = String::new();
    let want = counter.count_request(&request).expect("without cache key");
    assert!(
        got == want && got == 23,
        "cache-key counts = {got}/{want}, want both 23"
    );

    // A follow-up reuses the session key and history, with new text.
    request.prompt_cache_key = "cache-control-fingerprint".into();
    request.input.push(InputItem::Message(Message {
        role: "assistant".into(),
        content: vec![ContentItem::OutputText(OutputText {
            text: "Here is the result.".into(),
        })],
    }));
    let warm = counter.count_request(&request).expect("warm");
    let cold = Counter::new().count_request(&request).expect("cold");
    assert!(
        warm == cold && warm > got,
        "follow-up counts = {warm} warm, {cold} cold"
    );
}

#[test]
fn count_request_deterministic_concurrent() {
    let counter = Counter::new();
    let request = captured_request();
    const WANT: usize = 2075;
    for _ in 0..100 {
        assert_eq!(counter.count_request(&request), Ok(WANT));
    }
    let errors: Vec<String> = std::thread::scope(|scope| {
        let workers: Vec<_> = (0..16)
            .map(|worker| {
                let (counter, request) = (&counter, &request);
                scope.spawn(move || {
                    for iteration in 0..100 {
                        let got = counter.count_request(request);
                        if got != Ok(WANT) {
                            return Some(format!(
                                "worker {worker} iteration {iteration}: got {got:?}; want {WANT}"
                            ));
                        }
                    }
                    None
                })
            })
            .collect();
        workers
            .into_iter()
            .filter_map(|w| w.join().expect("worker panicked"))
            .collect()
    });
    assert!(errors.is_empty(), "{}", errors.join("\n"));
}

#[test]
fn new_offline_subprocess() {
    if std::env::var("CLODEX_TOKENIZER_OFFLINE_HELPER").as_deref() == Ok("1") {
        let got = Counter::new().count_request(&input(vec![user(text("hello"))]));
        if got != Ok(22) {
            eprintln!("CountRequest() = {got:?}; want 22, nil");
            std::process::exit(3);
        }
        return;
    }
    let empty_home =
        std::env::temp_dir().join(format!("clodex-tokenizer-offline-{}", std::process::id()));
    std::fs::create_dir_all(&empty_home).expect("create temp home");
    let output = std::process::Command::new(std::env::current_exe().expect("test binary"))
        .args(["--exact", "tokenizer::tests::new_offline_subprocess"])
        .env_clear()
        .env("CLODEX_TOKENIZER_OFFLINE_HELPER", "1")
        .env("HOME", &empty_home)
        .env("XDG_CACHE_HOME", empty_home.join("cache"))
        .env("HTTP_PROXY", "http://127.0.0.1:1")
        .env("HTTPS_PROXY", "http://127.0.0.1:1")
        .env("NO_PROXY", "")
        .output()
        .expect("run offline helper");
    let _ = std::fs::remove_dir_all(&empty_home);
    assert!(
        output.status.success(),
        "offline helper failed: {}\n{}{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Semantic fragments pinned by translate's full-history golden: system,
/// text, tool calls/results, thinking, images, and tool schema.
fn captured_request() -> Request {
    Request {
        instructions: "Rule one.\n\nRule two.".into(),
        input: vec![
            user(text("hello")),
            function_call(),
            function_output("call_1", FunctionOutput::Text("Go".into())),
            reasoning("visible", None),
            user(ContentItem::InputImage(image(
                "data:image/png;base64,AQID",
                ImageDetail::Auto,
            ))),
            user(ContentItem::InputImage(image(
                "https://example.com/input.png",
                ImageDetail::Auto,
            ))),
            user(text("你好, café 👋🏽 — مرحبا")),
        ],
        tools: Some(vec![lookup_tool()]),
        prompt_cache_key: "thread-1".into(),
        ..Request::default()
    }
}

/// Go `BenchmarkCountRequest`: `cargo test --release -- --ignored bench_`.
#[test]
#[ignore = "benchmark"]
fn bench_count_request() {
    let counter = Counter::new();
    let request = captured_request();
    let iterations = 10_000;
    let start = Instant::now();
    for _ in 0..iterations {
        counter.count_request(&request).expect("count_request");
    }
    eprintln!("count_request: {:?}/op", start.elapsed() / iterations);
}

/// Go `BenchmarkCountFollowUp`: each follow-up keeps the same read results
/// but has a new final question.
#[test]
#[ignore = "benchmark"]
fn bench_count_follow_up() {
    let counter = Counter::new();
    let mut request = captured_request();
    for i in 0..8 {
        request.input.push(function_output(
            &format!("call_{}", i + 2),
            FunctionOutput::Text("if err != nil { return err }\n".repeat(128)),
        ));
    }
    request.input.push(user(text("")));
    let iterations = 2_000u32;
    let start = Instant::now();
    for turn in 1..=iterations {
        *request.input.last_mut().expect("final question") =
            user(text(&format!("Explain line {turn}")));
        counter.count_request(&request).expect("count_request");
    }
    eprintln!("count follow-up: {:?}/op", start.elapsed() / iterations);
}

#[test]
fn inline_image_url_parsing_matches_go() {
    assert_eq!(
        inline_base64_image("DATA:Image/PNG;charset=x;BASE64,AQID"),
        Some(("DATA:Image/PNG;charset=x;BASE64,", "AQID"))
    );
    // Go's ToLower maps U+0130 to 'i'; EqualFold folds U+017F to 's'.
    assert!(inline_base64_image("data:\u{130}mage/png;base64,AQID").is_some());
    assert!(inline_base64_image("data:image/png;ba\u{17F}e64,AQID").is_some());
    assert_eq!(inline_base64_image("data:image/png,AQID"), None);
    assert_eq!(inline_base64_image("data:text/plain;base64,AQID"), None);
    assert_eq!(inline_base64_image("https://x/y.png"), None);
    assert_eq!(encoded_function_output_tokens(100), 15);
    assert_eq!(encoded_reasoning_tokens(866), 0);
    assert_eq!(add_tokens(MAX_INT, 1), Err(CountError::Overflow));
    assert_eq!(
        CountError::Overflow.to_string(),
        "tokenizer: token count overflow"
    );
}
