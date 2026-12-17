#!/usr/bin/env bash
# Run from repo root. SOAK_SECONDS=1800 scripts/load.sh /path/to/Go/Clodex
# PROFILE_ROUNDS=5 scripts/load.sh /path/to/Go/Clodex traces one warm
# request and alternates isolated 240-client bursts on the same machine.
set -euo pipefail
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp"/{go,rust}
(cd "$1"; cp -R cmd internal go.mod go.sum "$tmp/go/")
cp -R Cargo.toml Cargo.lock build.rs src testdata "$tmp/rust/"
# Production deliberately has no configurable backend. Only change the two
# defaults in disposable builds, preserving loopback validation.
(
 cd "$tmp/go"
 sed -i.bak 's/value = DefaultEndpoint$/value = "http:\/\/127.0.0.1:" + os.Getenv("LOAD_PORT") + "\/responses"/' internal/upstream/client.go
 sed -i.bak 's/value = ModelsEndpoint$/value = "http:\/\/127.0.0.1:" + os.Getenv("LOAD_PORT") + "\/models"/' internal/catalog/discovery.go
 grep -q LOAD_PORT internal/upstream/client.go
 grep -q LOAD_PORT internal/catalog/discovery.go
 GOTOOLCHAIN=go1.26.12 go build -o ../reference ./cmd/clodex
) &
pid=$!
(
 cd "$tmp/rust"
 sed -i.bak 's/^            DEFAULT_ENDPOINT$/            \&format!("http:\/\/127.0.0.1:{}\/responses", std::env::var("LOAD_PORT").unwrap())/' src/upstream.rs
 sed -i.bak 's/^            MODELS_ENDPOINT$/            \&format!("http:\/\/127.0.0.1:{}\/models", std::env::var("LOAD_PORT").unwrap())/' src/catalog/discovery.rs
 grep -q LOAD_PORT src/upstream.rs
 grep -q LOAD_PORT src/catalog/discovery.rs
 cargo build --release --locked
)
wait "$pid"
LOAD_GO="$tmp/reference" LOAD_RUST="$tmp/rust/target/release/clodex" cargo test --release --locked --test load -- --ignored --nocapture
