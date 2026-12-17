use std::fs;

fn read(path: &str) -> String {
    fs::read_to_string(path).unwrap_or_else(|error| panic!("read {path}: {error}"))
}

#[test]
fn repository_pins_text_files_to_lf() {
    let attributes = read(".gitattributes");
    for pattern in ["*.json", "*.md", "*.rs", "*.toml", "*.lock", "*.yml"] {
        assert!(
            attributes
                .lines()
                .any(|line| line == format!("{pattern} text eol=lf"))
        );
    }
}

#[test]
fn workflows_use_commit_pinned_first_party_actions() {
    for file in [
        ".github/workflows/test.yml",
        ".github/workflows/release.yml",
    ] {
        for line in read(file)
            .lines()
            .filter(|line| line.trim_start().starts_with("uses:"))
        {
            let reference = line
                .split_once("uses:")
                .unwrap()
                .1
                .split_whitespace()
                .next()
                .unwrap();
            let (action, commit) = reference.split_once('@').unwrap();
            assert!(action.starts_with("actions/"), "{file}: {line}");
            assert_eq!(commit.len(), 40, "{file}: {line}");
            assert!(
                commit.bytes().all(|byte| byte.is_ascii_hexdigit()),
                "{file}: {line}"
            );
        }
    }
}

#[test]
fn workflows_cover_quality_and_release_assets() {
    let test = read(".github/workflows/test.yml");
    for required in [
        "cargo fmt",
        "cargo test",
        "cargo clippy",
        "x86_64-apple-darwin",
        "aarch64-apple-darwin",
        "x86_64-unknown-linux-gnu",
        "aarch64-unknown-linux-gnu",
        "x86_64-pc-windows-msvc",
        "aarch64-pc-windows-msvc",
        "macos-latest",
        "windows-latest",
        "ubuntu-24.04-arm",
        "windows-11-arm",
    ] {
        assert!(test.contains(required), "test.yml missing {required}");
    }
    let release = read(".github/workflows/release.yml");
    for required in [
        "- 'v*'",
        "cargo build --release --locked",
        "CLODEX_VERSION",
        "RUSTFLAGS=-C target-feature=+crt-static",
        "cargo test --locked --target \"${{ matrix.target }}\"",
        "readelf -lW -d",
        "INTERP|NEEDED",
        "shasum -a 256 --check",
        "sha256sum --check",
        "gh release create",
        "--draft=false",
    ] {
        assert!(release.contains(required), "release.yml missing {required}");
    }
    for required in [
        "runner: macos-15-intel, target: x86_64-apple-darwin, asset: clodex-darwin-amd64",
        "runner: macos-latest, target: aarch64-apple-darwin, asset: clodex-darwin-arm64",
        "runner: ubuntu-latest, target: x86_64-unknown-linux-gnu, asset: clodex-linux-amd64",
        "runner: ubuntu-24.04-arm, target: aarch64-unknown-linux-gnu, asset: clodex-linux-arm64",
        "runner: windows-latest, target: x86_64-pc-windows-msvc, asset: clodex-windows-amd64.exe",
        "runner: windows-11-arm, target: aarch64-pc-windows-msvc, asset: clodex-windows-arm64.exe",
        "sha256sum \"$asset\"",
        "diff -u expected-assets.txt actual-assets.txt",
    ] {
        assert!(release.contains(required), "release.yml missing {required}");
    }
}
