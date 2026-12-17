# Porting guide: Go Clodex -> Rust

Source of truth: the Go project at `../Clodex` (read-only; never edit it).
Read its `OVERVIEW.md` (invariants), `ARCHITECTURE.md`, and the package you port, tests included.

## Rules
- One Go package `internal/<pkg>` -> one Rust module `src/<pkg>.rs` (or `src/<pkg>/mod.rs` + submodules
  if large). `cmd/clodex` -> `src/main.rs` (+ `src/cli.rs` if needed).
- Port behaviour exactly: same wire formats, JSON field order, header names/values, error strings and
  messages, status codes, env var names (`CLODEX_*`), file paths and file permissions, timeouts, limits.
  User-visible strings and wire bytes must match the Go output byte for byte.
- Port EVERY Go test to a Rust `#[cfg(test)] mod tests` in the same module (same cases, same
  assertions). Tests that need the network or a real Claude Code binary (`livesmoke`, `claudee2e`)
  become `#[ignore]` tests gated by the same env vars. Fixtures live in `/testdata` (copied from
  `internal/fixtures/testdata`).
- No stubs, no `todo!()`, no `unimplemented!()`, no placeholder success, no weakened tests.
- Idiomatic Rust names (snake_case fns, CamelCase types). Go `context.Context` -> tokio cancellation
  (`tokio_util::sync::CancellationToken` or dropping futures); goroutines -> tokio tasks; `sync.Mutex`
  -> `std::sync::Mutex` (or tokio's if held across .await). Errors: `thiserror` enums or a struct that
  preserves the Go error message text.
- Async runtime: tokio. HTTP server: hyper 1 + hyper-util. HTTP client: reqwest (rustls).
  JSON: serde_json with `preserve_order` (order matters on the wire). Tokenizer: tiktoken-rs o200k.
- Dependencies are pinned in Cargo.toml. Only add a crate if truly necessary; say so in your report.
- Modules already ported on `main` are the API you build on; do not rewrite them. If you need a small
  addition/fix in one, make it minimal and mention it in your report.

## Build and test (use the 48-core dev server, not the laptop)
    scripts/remote.sh cargo build --all-targets
    scripts/remote.sh cargo test --lib <module>::
    scripts/remote.sh cargo clippy --all-targets -- -D warnings
    scripts/remote.sh cargo fmt --check      # or run `cargo fmt` locally to format
Finish condition for every module: its tests all pass, `cargo clippy --all-targets -- -D warnings`
is clean, `cargo fmt --check` is clean. Commit on your branch with a clear message ending with
`Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
