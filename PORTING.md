# Porting guide: Go Clodex -> Rust

Source of truth: the Go edition, https://github.com/Aotricx/Clodex (read-only; never edit it).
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
- Idiomatic Rust names (snake_case fns, CamelCase types). Errors: hand-written enums/structs
  implementing `std::error::Error` + `Display`, preserving the Go error message text exactly.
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

## Build and test (use the remote build host, not the laptop)
    scripts/remote.sh cargo build --all-targets
    scripts/remote.sh cargo test --lib <module>::
    scripts/remote.sh cargo clippy --all-targets -- -D warnings
    scripts/remote.sh cargo fmt --check      # or run `cargo fmt` locally to format
Finish condition for every module: its tests all pass, `cargo clippy --all-targets -- -D warnings`
is clean, `cargo fmt --check` is clean. Commit on your branch with a clear message. Commits are authored ONLY by the repo-configured
identity (Aotricx): no `Co-Authored-By` trailers, no other names/emails/orgs anywhere in commits,
code, comments or docs.

## Constant-time checks (dudect harness)
`src/crypto/dudect.rs` (plus `dudect_*` entries next to other secret comparisons, e.g. the OAuth
`state` check) holds `#[ignore]` timing tests: each one times a primitive on two interleaved
classes of secret input (fixed or specially shaped vs random, or a mismatch in the first vs the
last byte) and runs Welch's t-test on raw, percentile-cropped and second-order data. A sustained
|t| > 4.5 (all of 3 attempts of 1e6 measurements) fails the test. Rerun after touching
`src/crypto`, the TLS secret paths or any comparison of secrets, on both platforms, release mode,
one test at a time, on an otherwise quiet machine:

    scripts/remote.sh taskset -c 7 cargo test --release --locked --lib dudect -- --ignored --nocapture --test-threads=1
    CLODEX_LOCAL=1 scripts/remote.sh cargo test --release --locked --lib dudect -- --ignored --nocapture --test-threads=1

The full run takes about 15 minutes per platform; filter by name (e.g. `dudect x25519`) to rerun one
entry. `CLODEX_DUDECT_SAMPLES=300000` shortens a run for diagnosis, and `CLODEX_DUDECT_DIT=1` (arm64)
sets the CPU's data-independent-timing bit for the whole run, to tell whether an effect comes from the
hardware. Counters: TSC on x86_64, `cntvct_el0` on arm64 (about 1 GHz on recent Apple silicon), so
fast operations are timed in batches. Entries marked "report only" print their result but never fail:
SHA-256 over all-zero blocks everywhere, and the SHA-2 based entries (SHA-256, HMAC key, HKDF PRK) on
x86_64, where the Zen 4 build host times SHA-256 by operand value with no switch to turn that off
(the `null_random_vs_random` and `sha256_fixed_a_vs_fixed_b` calibration entries show the harness is
sound and the effect is the CPU's).

Rules the harness established (keep them when changing the crypto):
- Masks derived from secrets go through `ct::value_barrier` before use. LLVM turned the final masked
  reduction of a P-256 point addition into a branch on x86_64 (invisible to the timing test, found in
  the assembly), and may do so wherever it can prove a value is 0 or all ones.
- Every entry point that computes on secrets holds a `ct::DitGuard` (AEAD key setup, seal and open,
  X25519, P-256 scalar multiplication, HMAC/HKDF, `constant_time_eq`). Without DIT, Apple silicon
  times X25519 and P-256 differently for low-weight or short scalars despite branch-free code.
- Compare secrets with `crypto::constant_time_eq`, never `==` (the OAuth `state` check leaked through
  `!=`).
- After changes, also scan the release assembly of the hot functions for conditional branches that
  are not loop counters or public lengths (`cargo rustc --release --lib -- --emit asm`).
