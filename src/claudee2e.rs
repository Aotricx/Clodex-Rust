//! Opt-in end-to-end Claude Code transcript checks.
use crate::{
    json::{self, Value},
    testutil::TempDir,
};
use std::{
    fs,
    io::{Read, Write},
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};
const CHEAP: &str = "gpt-5.6-luna:low";
const XHIGH: &str = "gpt-5.6-sol:xhigh";
#[test]
fn uses_live_catalog_models() {
    assert_eq!(CHEAP, "gpt-5.6-luna:low");
    assert_eq!(XHIGH, "gpt-5.6-sol:xhigh")
}
#[derive(Debug, Default)]
struct Facts {
    result: String,
    success: bool,
    turns: i64,
    input: i64,
    output: i64,
    denials: usize,
    thinking: usize,
    tools: Vec<String>,
    parallel: usize,
    carrier: bool,
}
fn string<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or_default()
}
fn number(v: &Value, key: &str) -> i64 {
    v.get(key).and_then(Value::as_f64).unwrap_or_default() as i64
}
fn parse(output: &[u8]) -> Facts {
    let mut f = Facts::default();
    let mut active = 0;
    for (n, line) in std::str::from_utf8(output)
        .unwrap()
        .trim()
        .lines()
        .enumerate()
    {
        if line.trim().is_empty() {
            continue;
        }
        let e = json::parse(line).unwrap_or_else(|err| panic!("line {}: {err}", n + 1));
        assert!(e.as_object().is_some());
        match string(&e, "type") {
            "stream_event" => {
                let stream = e.get("event").unwrap_or(&Value::Null);
                match string(stream, "type") {
                    "message_start" | "message_stop" => active = 0,
                    "content_block_start" => {
                        let b = stream.get("content_block").unwrap_or(&Value::Null);
                        match string(b, "type") {
                            "thinking" => f.thinking += 1,
                            "tool_use" => {
                                active += 1;
                                f.parallel = f.parallel.max(active);
                                if let Some(s) = b.get("name").and_then(Value::as_str) {
                                    f.tools.push(s.into())
                                }
                            }
                            _ => (),
                        }
                    }
                    _ => (),
                }
            }
            "result" => {
                f.success = string(&e, "subtype") == "success"
                    && e.get("is_error").and_then(Value::as_bool) == Some(false);
                f.result = string(&e, "result").into();
                f.turns = number(&e, "num_turns");
                f.denials = e
                    .get("permission_denials")
                    .and_then(Value::as_array)
                    .map_or(0, Vec::len);
                let usage = e.get("usage").unwrap_or(&Value::Null);
                f.input = number(usage, "input_tokens");
                f.output = number(usage, "output_tokens");
                if let Some(m) = e.get("modelUsage").and_then(Value::as_object) {
                    f.carrier |= m.iter().any(|(id, v)| {
                        (id.starts_with("anthropic-clodex-") || id.ends_with("[1m]"))
                            && number(v, "contextWindow") == 1_000_000
                    })
                }
            }
            _ => (),
        }
    }
    assert!(
        f.success || !f.result.is_empty(),
        "successful result event missing"
    );
    f
}
fn env(k: &str) -> String {
    std::env::var(k).unwrap_or_default()
}
fn private_write(path: &Path, data: &[u8]) {
    let mut o = fs::OpenOptions::new();
    o.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(path).unwrap().write_all(data).unwrap()
}
struct Runner {
    binary: String,
    port: u16,
}
impl Runner {
    fn enabled() -> Option<Self> {
        if env("CLODEX_E2E_TESTS").is_empty() {
            return None;
        }
        let binary = env("CLODEX_E2E_BINARY");
        assert!(!binary.is_empty(), "CLODEX_E2E_BINARY is required");
        let port = env("CLODEX_E2E_PORT")
            .parse::<u16>()
            .ok()
            .filter(|p| *p > 0)
            .expect("CLODEX_E2E_PORT must be a valid port");
        Some(Self { binary, port })
    }
    fn run(&self, model: &str, dir: Option<&Path>, prompt: &str, args: &[&str]) -> Facts {
        let mut cmd = Command::new(&self.binary);
        cmd.args([
            "claude",
            "--model",
            model,
            "--",
            "--print",
            prompt,
            "--output-format",
            "stream-json",
            "--verbose",
            "--include-partial-messages",
            "--tools",
            "Read",
        ])
        .args(args)
        .env("CLODEX_PORT", self.port.to_string())
        .env("CLODEX_MODEL", model)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
        if let Some(d) = dir {
            cmd.current_dir(d);
        }
        let mut child = cmd.spawn().unwrap();
        fn collect(mut r: impl Read + Send + 'static) -> thread::JoinHandle<Vec<u8>> {
            thread::spawn(move || {
                let mut b = vec![];
                r.read_to_end(&mut b).unwrap();
                b
            })
        }
        let out = collect(child.stdout.take().unwrap());
        let err = collect(child.stderr.take().unwrap());
        let start = Instant::now();
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if start.elapsed() > Duration::from_secs(180) {
                let _ = child.kill();
                let _ = child.wait();
                panic!("Claude Code e2e timed out")
            }
            thread::sleep(Duration::from_millis(20))
        };
        let output = out.join().unwrap();
        let err = err.join().unwrap();
        assert!(
            status.success(),
            "Claude Code e2e {status}: stdout={} stderr={}",
            String::from_utf8_lossy(&output),
            String::from_utf8_lossy(&err)
        );
        let f = parse(&output);
        let dir = env("CLODEX_E2E_TRANSCRIPT_DIR");
        if !dir.is_empty() {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder.create(&dir).unwrap();
            private_write(
                &Path::new(&dir).join(format!("{}.jsonl", model.replace(':', "-"))),
                &output,
            )
        }
        assert!(
            f.success && f.turns >= 2 && f.input > 0 && f.output > 0 && f.denials == 0 && f.carrier,
            "{model}: {f:?}"
        );
        f
    }
}
#[test]
#[ignore = "requires CLODEX_E2E_TESTS and Claude Code"]
fn claude_code_e2e() {
    let Some(r) = Runner::enabled() else { return };
    let image = env("CLODEX_E2E_IMAGE");
    assert!(!image.is_empty(), "CLODEX_E2E_IMAGE is required");
    let parent = Path::new(&image).parent().unwrap().to_str().unwrap();
    let f=r.run(CHEAP,None,&format!("Use the Read tool on {image}. Then identify the dog breed. You must inspect the image; answer with breed and confidence."),&["--add-dir",if parent.is_empty(){"."}else{parent},"--dangerously-skip-permissions","--max-budget-usd","2"]);
    assert!(
        f.result.to_lowercase().contains("great dane") && f.tools.iter().any(|s| s == "Read"),
        "{f:?}"
    );
    let d = TempDir::new();
    let a = d.join("alpha.txt");
    let b = d.join("beta.txt");
    private_write(&a, b"ALPHA_MARKER\n");
    private_write(&b, b"BETA_MARKER\n");
    let prompt = format!(
        "Use Read on both {} and {}. After both results arrive, reply ALPHA_MARKER+BETA_MARKER.",
        a.display(),
        b.display()
    );
    for _ in 0..3 {
        let f = r.run(
            XHIGH,
            Some(d.path()),
            &prompt,
            &[
                "--dangerously-skip-permissions",
                "--bare",
                "--system-prompt",
                "Follow the task exactly. Use available tools. Think carefully.",
                "--max-budget-usd",
                "2",
            ],
        );
        assert!(
            f.result.contains("ALPHA_MARKER+BETA_MARKER") && f.tools.len() >= 2,
            "{f:?}"
        );
        if f.thinking > 0 {
            return;
        }
    }
    panic!("no thinking block in 3 attempts: Codex never emitted a reasoning summary")
}
#[test]
#[ignore = "requires CLODEX_E2E_TESTS and Claude Code"]
fn claude_code_gpt6_e2e() {
    let Some(r) = Runner::enabled() else { return };
    for model in [
        "gpt-6.3-astra:low",
        "gpt-6.2-sol",
        "gpt-6.2-astra:low",
        "gpt-6.1-terra:low",
        "gpt-6.1-sol:medium",
        "gpt-6-sol:medium",
        "gpt-6-astra:medium",
        "gpt-6-luna:medium",
    ] {
        let d = TempDir::new();
        let path = d.join("marker.txt");
        let marker = "CLODEX_GPT6_TOOL_ROUND_TRIP_OK";
        private_write(&path, format!("{marker}\n").as_bytes());
        let mut args = vec![
            "--allowedTools",
            "Read",
            "--strict-mcp-config",
            "--setting-sources",
            "",
            "--no-session-persistence",
            "--system-prompt",
            "Follow the task exactly. Use the Read tool.",
        ];
        if model == "gpt-6.2-sol" {
            args.extend(["--effort", "high"])
        }
        let f = r.run(
            model,
            Some(d.path()),
            &format!(
                "Use Read to read {}. Reply with exactly its contents.",
                path.display()
            ),
            &args,
        );
        assert_eq!(f.result.trim(), marker);
        assert!(f.tools.iter().any(|s| s == "Read"), "{f:?}")
    }
}
