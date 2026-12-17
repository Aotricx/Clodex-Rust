# Features

| Capability | Status | Source path(s) |
| --- | --- | --- |
| Anthropic routes on forced `127.0.0.1` | implemented | `src/server.rs` |
| Stateless full-history request translation | implemented | `src/anthropic/`, `src/requestprep.rs`, `src/translate.rs` |
| Text, thinking/signatures, tools/results, images, PDF input mapping, inline audio, web search | implemented | `src/translate.rs`, `src/reducer.rs` |
| Claude output effort, structured outputs, and strict function tools | maps to Codex effort and supported JSON Schema | `src/requestprep.rs`, `src/translate.rs` |
| Search result blocks in user messages and tool results | preserves source, title, and snippets as model input text | `src/translate.rs` |
| Exact ordered Anthropic SSE and buffered reducer | implemented | `src/codexstream.rs`, `src/reducer.rs`, `src/anthropicstream.rs` |
| Parallel tool blocks and interleaved reasoning | implemented | `src/reducer.rs` |
| Honest errors, bounded retries, breaker behavior | implemented | `src/failure.rs`, `src/retry.rs`, `src/engine.rs` |
| Cooperative ChatGPT OAuth/browser/device/status/logout | implemented | `src/auth/`, `src/oauth/`, `src/commandauth.rs` |
| Live catalog, effort/fast IDs, Claude model discovery | implemented | `src/catalog/`, `src/model.rs`, `src/server.rs` |
| Offline o200k `count_tokens` | implemented | `src/tokenizer/` |
| One-command Claude launcher with real compaction budget | implemented | `src/launcher.rs`, `src/main.rs` |
| Status telemetry and redacted diagnostics | implemented | `src/status.rs`, `src/redact/`, `src/upstream.rs` |
| Six-target public-safe CI and release automation | implemented | `.github/workflows`, checked by `tests/workflowpolicy.rs` |
