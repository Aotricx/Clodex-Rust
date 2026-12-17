use std::env;

use crate::auth::{CODEX_CLI_SOURCE, Store, resolve_codex_auth_path};
use crate::util::format_rfc3339;

#[test]
#[ignore = "set CLODEX_LIVE_TESTS=1 to read the local Codex auth file"]
fn live_auth_status() {
    if env::var("CLODEX_LIVE_TESTS").unwrap_or_default().is_empty() {
        return;
    }
    let home = env::home_dir().unwrap();
    let store = Store::new(resolve_codex_auth_path(home).unwrap());
    let file = store.read().unwrap();
    let summary = file.summary().unwrap();
    assert!(
        summary.source == CODEX_CLI_SOURCE
            && !summary.account.is_empty()
            && !summary.plan.is_empty()
            && summary.expiry.is_some(),
        "incomplete redacted summary: source={:?} account_present={} plan={:?} expiry_present={}",
        summary.source,
        !summary.account.is_empty(),
        summary.plan,
        summary.expiry.is_some()
    );
    println!(
        "auth_mode={} source={} account={} plan={} expiry={}",
        file.auth_mode,
        summary.source,
        summary.account,
        summary.plan,
        format_rfc3339(summary.expiry.unwrap())
    );
}
