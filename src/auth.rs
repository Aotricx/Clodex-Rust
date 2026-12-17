//! Port of Go package `internal/auth`: reads and updates Codex CLI ChatGPT OAuth state.
//!
//! The auth file is shared with the official Codex CLI, so unknown JSON fields survive every
//! rewrite, files are replaced atomically, and a sibling `auth.json.lock` serialises refresh,
//! login and logout across processes.

mod claims;
mod error;
pub(crate) mod fsutil;
mod lock;
mod login;
mod refresh;
mod store;
#[cfg(test)]
mod tests;

pub use claims::{CODEX_CLI_SOURCE, Claims, Summary, normalize_plan, parse_jwt_claims};
pub use error::AuthError;
pub use refresh::{Coordinator, Credentials};
#[cfg(test)]
pub(crate) use store::RawFields;
pub use store::{
    File, Store, Tokens, codex_auth_path, codex_auth_path_from_env, resolve_codex_auth_path,
};
