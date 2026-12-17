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
        "x86_64-pc-windows-gnu",
        "aarch64-pc-windows-gnullvm",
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
        "sha256sum --check",
        "gh release create",
        "--draft=false",
    ] {
        assert!(release.contains(required), "release.yml missing {required}");
    }
    for required in [
        "darwin amd64",
        "darwin arm64",
        "linux amd64",
        "linux arm64",
        "windows amd64",
        "windows arm64",
        "clodex-${goos}-${goarch}${suffix}",
        "sha256sum \"$asset\"",
    ] {
        assert!(release.contains(required), "release.yml missing {required}");
    }
}
