# Benchmarks

Rust edition vs Go edition, measured side by side on the same machine with the
same requests. The charts in the README are generated from these numbers by
`scripts/readme_art.py`.

## Setup

- **Machine:** Apple M5 Max (macOS, arm64), loopback only.
- **Builds:** release builds of both editions. Go 1.26.12 with `CGO_ENABLED=0 -trimpath -ldflags "-s -w"`;
  Rust with the repository's release profile (LTO, one codegen unit, stripped).
- **Upstream:** a local fake Codex backend that speaks the Responses SSE protocol
  (`tests/load.rs`), so no request reaches OpenAI and results are not affected by network jitter.
- **Harness:** `tests/load.rs` (ignored by default). It drives both binaries with identical
  traffic and samples RSS, threads and file descriptors with `ps`/`lsof`.

## Concurrency (240 clients)

200 streaming and 40 buffered `/v1/messages` requests at once against a fake
upstream that waits 300 ms before answering. "Added latency" is the time each
request took on top of those 300 ms. Median of five isolated rounds.

| Metric | Rust | Go |
|---|---:|---:|
| Added latency p50 | 31.70 ms | 30.89 ms |
| Added latency p99 | 42.67 ms | 40.47 ms |
| Throughput | 699.8 req/s | 704.6 req/s |
| Threads waiting on upstream headers | 245 | n/a (goroutines) |
| Threads / fds after the burst | 5 / 6 | n/a |

Both editions made exactly one upstream attempt per request and handled 50 of
50 mid-stream client cancellations by tearing down the upstream connection.

## 30-minute soak

Six clients alternating streaming and buffered requests against a 100 ms fake
upstream, sampled every 30 seconds. RSS in KiB / threads / open descriptors.

| Time | Rust | Go |
|---|---|---|
| Idle | 15,744 / 3 / 4 | 35,728 / 15 / 7 |
| 30 s | 11,376 / 24 / 22 | 43,600 / 19 / 19 |
| 5 min | 10,400 / 24 / 22 | 42,528 / 22 / 19 |
| 10 min | 10,480 / 24 / 22 | 43,616 / 23 / 19 |
| 15 min | 10,496 / 24 / 22 | 44,144 / 23 / 19 |
| 20 min | 10,560 / 24 / 20 | 44,208 / 23 / 19 |
| 25 min | 10,608 / 24 / 22 | 44,288 / 23 / 19 |
| 30 min | 10,656 / 3 / 4 | 44,304 / 23 / 7 |
| Peak | 11,408 / 26 / 22 | 44,896 / 23 / 19 |
| Requests | 102,534 | 102,875 |
| Errors | 0 | 0 |

macOS `leaks` reported one fixed 6.3 MiB block in the Rust edition: the
tokenizer table, loaded once. Its address and size did not change during the run.
The Rust soak above ran before the latency work in `c207a09`; a separate
15-minute soak of the optimized build served 51,306 requests with zero errors and
held RSS at about 17.4 MiB.

## Size and startup

| Metric | Rust | Go |
|---|---:|---:|
| Release binary, macOS arm64 | 3.8 MB | 22.2 MB |
| Warm startup to listening | 12.6 ms | 24.0 ms |

Release binaries for the other targets range from 3.8 MB (macOS arm64) to 5.3 MB
(static Linux x86_64).

## Caveats

- Loopback with a fake upstream measures the proxy's own overhead. In real use
  the Codex backend's response time dominates every number here.
- One machine, one OS. Linux and Windows were covered for correctness by CI, not timed.
