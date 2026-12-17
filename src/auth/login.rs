//! Persisting a completed OAuth login.

use std::time::SystemTime;

use super::claims::{first_non_empty, parse_jwt_claims};
use super::error::AuthError;
use super::store::{File, Store, is_representable};
use crate::oauth::TokenSet;
use crate::util::zero_time;

impl Store {
    /// Persists one complete browser or device OAuth login in Codex's auth.json format. OAuth
    /// response-only fields, such as `expires_in`, are not part of that format and are
    /// intentionally ignored.
    pub fn save_login(&self, tokens: &TokenSet, now: SystemTime) -> Result<File, AuthError> {
        self.validate_path()?;
        let account_id = validate_login(tokens, now)?;
        self.update(true, |current| {
            current.auth_mode = "chatgpt".to_owned();
            current.openai_api_key = None;
            current.tokens.id_token.clone_from(&tokens.id_token);
            current.tokens.access_token.clone_from(&tokens.access_token);
            current
                .tokens
                .refresh_token
                .clone_from(&tokens.refresh_token);
            current.tokens.account_id.clone_from(&account_id);
            current.last_refresh = now;
            Ok(())
        })
    }
}

/// Returns the account ID, which may come from the token claims.
fn validate_login(tokens: &TokenSet, now: SystemTime) -> Result<Option<String>, AuthError> {
    let fail = |reason: &str| AuthError::Message(format!("save login: {reason}"));
    if tokens.id_token.trim().is_empty() {
        return Err(fail("id_token is required"));
    }
    let id = parse_jwt_claims(&tokens.id_token).map_err(|_| fail("id_token is invalid"))?;
    if tokens.access_token.trim().is_empty() {
        return Err(fail("access_token is required"));
    }
    let access =
        parse_jwt_claims(&tokens.access_token).map_err(|_| fail("access_token is invalid"))?;
    if tokens.refresh_token.trim().is_empty() {
        return Err(fail("refresh_token is required"));
    }
    let account_id = first_non_empty([
        tokens.account_id.clone(),
        id.chatgpt_account_id,
        access.chatgpt_account_id,
    ]);
    if !account_id.is_empty() && account_id.trim().is_empty() {
        return Err(fail("account_id is invalid"));
    }
    if now == zero_time() {
        return Err(fail("timestamp is required"));
    }
    if !is_representable(now) {
        return Err(fail("timestamp is outside RFC3339 range"));
    }
    Ok((!account_id.is_empty()).then_some(account_id))
}
