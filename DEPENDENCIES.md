# Dependencies

Clodex has zero third-party Rust crates, including development and build
dependencies. `Cargo.toml` and the trivial `Cargo.lock` record this policy.

The implementation uses `std` for threads, synchronization, blocking I/O,
processes, and filesystem operations. The crate contains its own JSON
implementation (`src/json.rs`), base64 and hex (`src/encoding.rs), cryptographic
primitives (`src/crypto/`), HTTP/1.1 and TLS 1.3 (`src/http/` and `src/tls/`),
Unicode support (`src/unicode/`), and o200k tokenizer (`src/tokenizer/`). Platform
system interfaces are used for operating-system facilities where required.

The embedded OpenAI tiktoken `o200k_base` rank data is covered by its MIT
attribution in [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md). The tokenizer
reproduces relevant `tiktoken-go` and regexp2 behavior in Rust. Crypto test
vectors under `testdata/crypto` are test data only. See the notices for design
references and required attributions.

## External services

| Service | Purpose | Credential | Fallback |
| --- | --- | --- | --- |
| ChatGPT Codex backend | Inference and live model catalog | ChatGPT OAuth in `~/.codex/auth.json` | Discovery can use the compiled catalog; inference errors surface directly |
| OpenAI OAuth authority | Browser/device login and refresh | Tokens in the shared auth file | Login and refresh failures surface directly |

## Secrets

- Clodex supports ChatGPT subscription OAuth only; `OPENAI_API_KEY` is never used.
- `~/.codex/auth.json` is protected with mode 0600 and updated atomically.
- Credentials must not appear in source, fixtures, status, wire dumps, errors, or evidence.
