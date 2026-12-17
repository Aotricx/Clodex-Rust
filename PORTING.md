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
- **ZERO third-party dependencies.** No crates at all (not even dev-dependencies, proc macros or
  build deps). Only `std`, plus thin `extern "C"` FFI to OS system libraries/frameworks where the
  platform demands it (as `src/crypto/random.rs` does). Everything else is built in-house in this
  crate:
  - `crate::json` - JSON Value/Map/Number/Raw, Go-compatible parse errors and encoding
    (HTML escaping, sorted map keys via `Map::sort_keys`, `Raw` = Go `json.RawMessage`,
    `split_object`/`split_array` for `map[string]json.RawMessage`). No serde: write explicit
    `to_json(&self) -> json::Value` / `from_json(&json::Value) -> Result<..>` functions.
  - `crate::encoding` - base64 (Go's four encodings) and hex.
  - `crate::crypto` - `sha256`, `Sha256`, `random_bytes`/`fill_random` now; HMAC/HKDF/AES-GCM/
    ChaCha20-Poly1305/X25519/ECDSA/RSA are being added by the TLS workstream.
  - `crate::http` (coming) - HTTP/1.1 server + client with chunked/SSE streaming over plain TCP or
    `crate::tls`. `crate::tls` (coming) - TLS 1.3 client with OS-trust certificate verification.
  - `crate::unicode` + `crate::tokenizer` (coming) - o200k BPE with embedded rank data.
  - Small helpers (time formatting, URL encoding, sleeping with cancellation, etc.) go in
    `crate::util` or the module that needs them. Write them; do not add crates.
- **Concurrency model: std threads, blocking I/O** (like Go's goroutine-per-connection). No async.
  Go `context.Context` -> a `crate::util::Cancel`-style token (an `Arc<AtomicBool>` + Condvar, or
  socket shutdown) passed explicitly; goroutines -> `std::thread::spawn` / scoped threads;
  channels -> `std::sync::mpsc`; `sync.Mutex` -> `std::sync::Mutex`; deadlines -> socket
  read/write timeouts plus `Instant` checks.
- If you need a helper that another workstream also owns (e.g. `util`), keep it private to your
  module and mention it in your report; I will deduplicate at merge.

## Build and test (use the 48-core dev server, not the laptop)
    scripts/remote.sh cargo build --all-targets
    scripts/remote.sh cargo test --lib <module>::
    scripts/remote.sh cargo clippy --all-targets -- -D warnings
    scripts/remote.sh cargo fmt --check      # or run `cargo fmt` locally to format
Finish condition for every module: its tests all pass, `cargo clippy --all-targets -- -D warnings`
is clean, `cargo fmt --check` is clean. Commit on your branch with a clear message ending with
`Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
