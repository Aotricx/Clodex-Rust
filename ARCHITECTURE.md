# Architecture

Clodex is one Rust binary with zero third-party crates and one concrete backend pipeline. It uses blocking HTTP/1.1 upstream requests over its in-house TLS 1.3 client:

```
Claude Code --Anthropic HTTP/SSE--> Clodex --Responses HTTP/SSE--> ChatGPT Codex
            <--ordered reducer-----        <--real usage/errors----
```

## Components

Grouped by where each package sits in a request's path, entry to exit.

**Entry, composition, and CLI**
- `src/main.rs`: command entry point; `src/app.rs`: application composition.
- `src/config.rs`: loads and validates runtime configuration (`CLODEX_*`).
- `src/launcher.rs`: healthy-proxy reuse/spawn and Claude Code environment.
- `src/commandauth.rs`: the user-facing `clodex auth` command surface.
- `src/server.rs`: loopback listener and Anthropic routes.

**The wire pipeline** (translate in → transport → reduce out)
- `src/anthropic/`: request unions and schema errors.
- `src/engine.rs`: orchestrates one translated Anthropic Messages turn against
  the concrete Codex transport — the retry/breaker seam sits here.
- `src/requestprep.rs`, `src/translate.rs`, `src/codexwire.rs`: catalog
  resolution and complete stateless request translation.
- `src/upstream.rs`, `src/codexstream.rs`: authenticated backend HTTP/SSE.
- `src/reducer.rs`, `src/anthropicstream.rs`, `src/stopscan.rs`: one ordered
  semantic reducer used by streaming and buffered responses.

**Auth and model catalog**
- `src/auth/`, `src/oauth/`: cooperative Codex-compatible OAuth state.
- `src/catalog/`, `src/model.rs`: live/fallback catalog, effort/tier IDs,
  and reversible Claude discovery carriers.

**Reliability, telemetry, and safety**
- `src/retry.rs`, `src/failure.rs`, `src/ratelimit.rs`, `src/status.rs`:
  honest failures and bounded process telemetry (including per-call latency —
  see `src/status.rs`'s timing ring).
- `src/redact/`: strips credentials and account identifiers from wire data
  before anything reaches logs, captures, or diagnostic dumps.
- `src/tokenizer/`: embedded offline o200k counting and image estimation.

**Supporting and test-only**
- `src/notices.rs`: embedded third-party notices served by `clodex licenses`.
- `src/fixtures.rs`: loads and validates the protocol fixtures tests replay.
- opt-in live backend smoke and real Claude Code end-to-end tests, plus
  `tests/workflowpolicy.rs` (asserts `.gitattributes`
  LF pinning, commit-pinned first-party actions, and the six-target
  test/release workflow gates) — test-only, never imported by runtime code.

## Where state lives
Every backend request replays full history with `store:false`. Persistent state is
limited to shared `~/.codex/auth.json`, Clodex's `~/.codex/models_cache.clodex.json`, and redacted
wire diagnostics under `~/.clodex/wire`. Process state is bounded telemetry,
a single parsed disk catalog, coalesced discovery, retry budget/breaker state,
active sessions, and up to 4,096 SHA-256 digests with offline token counts.
The counter retains no prompt text. Image and audio estimates are computed
separately from cached text counts.

## To change X, edit Y
- Request mapping: `src/translate.rs` and `src/requestprep.rs`.
- SSE/terminal mapping: `src/reducer.rs`, `src/anthropicstream.rs`.
- Retry honesty/regressions: `src/engine.rs`, `src/retry.rs`, `src/failure.rs`.
- OAuth compatibility: `src/auth/`, `src/oauth/`, `src/commandauth.rs`.
- Routes/lifecycle: `src/server.rs`, composition in `src/app.rs`.
- CLI/launcher: `src/main.rs`, `src/launcher.rs`.
