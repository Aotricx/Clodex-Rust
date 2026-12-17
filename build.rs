fn main() {
    let version = std::env::var("CLODEX_VERSION").unwrap_or_else(|_| "dev".to_owned());
    println!("cargo:rustc-env=CLODEX_VERSION={version}");
    println!("cargo:rerun-if-env-changed=CLODEX_VERSION");
}
