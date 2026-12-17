//! Unverified Codex JWT claims and the redacted status derived from them.

use std::time::{Duration, SystemTime};

use super::error::AuthError;
use super::store::File;
use crate::crypto::sha256;
use crate::encoding::{RAW_URL_ENCODING, hex_encode};
use crate::json::{self, Raw, Value};
use crate::redact::go_lossy;
use crate::util::{format_rfc3339_nano, from_unix, go_quote};

pub const CODEX_CLI_SOURCE: &str = "codex-cli";
const ACCESS_TOKEN_SKEW: Duration = Duration::from_secs(5 * 60);
const REFRESH_MAX_AGE: Duration = Duration::from_secs(8 * 24 * 60 * 60);
/// Years 1 through 9999 as Unix seconds.
const EXPIRATION_RANGE: std::ops::Range<i64> = -62_135_596_800..253_402_300_800;

/// The unverified subset of Codex JWT claims needed by Clodex. Parsing checks JWT structure and
/// payload encoding only; it does not verify a signature, issuer, audience, or trust chain.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Claims {
    pub expires_at: Option<SystemTime>,
    pub email: String,
    pub plan: String,
    pub chatgpt_account_id: String,
    pub chatgpt_user_id: String,
    pub chatgpt_account_is_fedramp: bool,
}

/// Non-credential, redacted auth status.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Summary {
    pub source: String,
    pub account: String,
    pub plan: String,
    pub expiry: Option<SystemTime>,
}

impl Summary {
    pub fn to_json(&self) -> Value {
        json::obj([
            ("source", Value::from(&self.source)),
            ("account", Value::from(&self.account)),
            ("plan", Value::from(&self.plan)),
            ("expiry", self.expiry.map(format_rfc3339_nano).into()),
        ])
    }

    /// Whether the expiry is at or before `now`.
    pub fn expired(&self, now: SystemTime) -> bool {
        self.expiry.is_some_and(|expiry| expiry <= now)
    }
}

#[derive(Default)]
struct Profile {
    email: String,
}

#[derive(Default)]
struct AuthClaims {
    plan: String,
    account_id: String,
    chatgpt_user_id: String,
    user_id: String,
    fedramp: bool,
}

/// Where a claim is stored.
enum Field<'a> {
    Text(&'a mut String),
    Flag(&'a mut bool),
    Seconds(&'a mut Option<i64>),
    Profile(&'a mut Option<Profile>),
    Auth(&'a mut Option<AuthClaims>),
}

struct Mismatch;

/// Go's `json.Unmarshal` into a struct: unknown members are skipped, names match
/// case-insensitively when not exact, repeated members overwrite or merge, and null leaves
/// plain fields alone.
fn decode_object(source: &str, fields: &mut [(&str, Field<'_>)]) -> Result<(), Mismatch> {
    let members = json::split_object(source)
        .map_err(|_| Mismatch)?
        .ok_or(Mismatch)?;
    for (key, value) in members {
        let index = fields
            .iter()
            .position(|(name, _)| *name == key)
            .or_else(|| {
                let folded = fold_name(&key);
                fields.iter().position(|(name, _)| *name == folded)
            });
        if let Some(index) = index {
            fields[index].1.store(&value)?;
        }
    }
    Ok(())
}

/// Go's case folding for JSON member names, as far as it can reach an ASCII name.
fn fold_name(name: &str) -> String {
    name.chars()
        .map(|c| match c {
            '\u{17f}' => 's',  // long s
            '\u{212a}' => 'k', // Kelvin sign
            c => c.to_ascii_lowercase(),
        })
        .collect()
}

impl Field<'_> {
    fn store(&mut self, raw: &Raw) -> Result<(), Mismatch> {
        let null = raw.as_str() == "null";
        match self {
            Field::Profile(slot) if null => **slot = None,
            Field::Auth(slot) if null => **slot = None,
            Field::Seconds(slot) if null => **slot = None,
            Field::Text(_) | Field::Flag(_) if null => {}
            Field::Profile(slot) => {
                let profile = slot.get_or_insert_default();
                decode_object(
                    raw.as_str(),
                    &mut [("email", Field::Text(&mut profile.email))],
                )?;
            }
            Field::Auth(slot) => {
                let auth = slot.get_or_insert_default();
                decode_object(raw.as_str(), &mut auth.fields())?;
            }
            Field::Text(slot) => match raw.parse() {
                Ok(Value::String(text)) => **slot = text,
                _ => return Err(Mismatch),
            },
            Field::Flag(slot) => match raw.parse() {
                Ok(Value::Bool(flag)) => **slot = flag,
                _ => return Err(Mismatch),
            },
            Field::Seconds(slot) => **slot = Some(raw.as_str().parse().map_err(|_| Mismatch)?),
        }
        Ok(())
    }
}

impl AuthClaims {
    fn fields(&mut self) -> [(&'static str, Field<'_>); 5] {
        [
            ("chatgpt_plan_type", Field::Text(&mut self.plan)),
            ("chatgpt_account_id", Field::Text(&mut self.account_id)),
            ("chatgpt_user_id", Field::Text(&mut self.chatgpt_user_id)),
            ("user_id", Field::Text(&mut self.user_id)),
            ("chatgpt_account_is_fedramp", Field::Flag(&mut self.fedramp)),
        ]
    }

    fn merge(self, fallback: AuthClaims) -> AuthClaims {
        AuthClaims {
            plan: first_non_empty([self.plan, fallback.plan]),
            account_id: first_non_empty([self.account_id, fallback.account_id]),
            chatgpt_user_id: first_non_empty([self.chatgpt_user_id, fallback.chatgpt_user_id]),
            user_id: first_non_empty([self.user_id, fallback.user_id]),
            fedramp: self.fedramp,
        }
    }
}

/// Decodes an unverified JWT payload using unpadded base64url, matching Codex token-data
/// parsing. Errors never include token material.
pub fn parse_jwt_claims(token: &str) -> Result<Claims, AuthError> {
    let invalid = |text: &str| AuthError::message(text);
    let parts: Vec<&str> = token.split('.').collect();
    let [header, payload, signature] = parts[..] else {
        return Err(invalid("invalid JWT format"));
    };
    if header.is_empty() || payload.is_empty() || signature.is_empty() {
        return Err(invalid("invalid JWT format"));
    }
    let payload = RAW_URL_ENCODING
        .decode(payload)
        .map_err(|_| invalid("invalid JWT payload encoding"))?;
    let payload = go_lossy(&payload);
    if !payload.trim().starts_with('{') {
        return Err(invalid("invalid JWT payload JSON object"));
    }

    let mut expires_at = None;
    let mut email = String::new();
    let mut profile: Option<Profile> = None;
    let mut auth: Option<AuthClaims> = None;
    let mut direct = AuthClaims::default();
    let mut fields = vec![
        ("exp", Field::Seconds(&mut expires_at)),
        ("email", Field::Text(&mut email)),
        (
            "https://api.openai.com/profile",
            Field::Profile(&mut profile),
        ),
        ("https://api.openai.com/auth", Field::Auth(&mut auth)),
    ];
    fields.extend(direct.fields());
    decode_object(&payload, &mut fields).map_err(|_| invalid("invalid JWT payload JSON"))?;

    let selected = match auth {
        Some(auth) => auth.merge(direct),
        None => direct,
    };
    let expires_at = match expires_at {
        Some(seconds) if !EXPIRATION_RANGE.contains(&seconds) => {
            return Err(invalid("JWT expiration is outside RFC3339 range"));
        }
        other => other.map(|seconds| from_unix(seconds, 0)),
    };
    Ok(Claims {
        expires_at,
        email: first_non_empty([email, profile.unwrap_or_default().email]),
        plan: selected.plan,
        chatgpt_account_id: selected.account_id,
        chatgpt_user_id: first_non_empty([selected.chatgpt_user_id, selected.user_id]),
        chatgpt_account_is_fedramp: selected.fedramp,
    })
}

pub(super) fn first_non_empty<const N: usize>(values: [String; N]) -> String {
    values
        .into_iter()
        .find(|value| !value.is_empty())
        .unwrap_or_default()
}

/// Applies pinned Codex plan labels while keeping unknown backend values readable.
pub fn normalize_plan(raw: &str) -> String {
    let trimmed = raw.trim();
    // Go lowercases rune by rune.
    let lower: String = trimmed
        .chars()
        .filter_map(|c| c.to_lowercase().next())
        .collect();
    match lower.as_str() {
        "free" => "Free",
        "go" => "Go",
        "plus" => "Plus",
        "pro" => "Pro",
        "prolite" => "Pro Lite",
        "team" => "Team",
        "self_serve_business_usage_based" => "Self Serve Business Usage Based",
        "business" => "Business",
        "enterprise_cbp_usage_based" => "Enterprise CBP Usage Based",
        "enterprise" | "hc" => "Enterprise",
        "education" | "edu" => "Edu",
        "" => "Unknown",
        _ => trimmed,
    }
    .to_owned()
}

impl File {
    /// Redacted status derived from this auth file.
    pub fn summary(&self) -> Result<Summary, AuthError> {
        let access = parse_jwt_claims(&self.tokens.access_token).map_err(|error| {
            AuthError::Message(format!("summarize auth: invalid access_token: {error}"))
        })?;
        let id = parse_jwt_claims(&self.tokens.id_token).map_err(|error| {
            AuthError::Message(format!("summarize auth: invalid id_token: {error}"))
        })?;
        let identity = first_non_empty([
            self.tokens.account_id.clone().unwrap_or_default(),
            id.chatgpt_account_id,
            access.chatgpt_account_id,
            id.email,
            access.email,
            id.chatgpt_user_id,
            access.chatgpt_user_id,
        ]);
        Ok(Summary {
            source: CODEX_CLI_SOURCE.to_owned(),
            account: if identity.is_empty() {
                "unknown".to_owned()
            } else {
                mask_identity(&identity)
            },
            plan: normalize_plan(&first_non_empty([id.plan, access.plan])),
            expiry: access.expires_at.or(id.expires_at),
        })
    }

    /// Whether the best available access/ID expiry is at or before `now`. A JWT without either
    /// expiration is not reported as expired.
    pub fn expired(&self, now: SystemTime) -> Result<bool, AuthError> {
        Ok(self.summary()?.expired(now))
    }

    /// Codex's proactive refresh rules: an access-token expiration at or within five minutes
    /// wins; without one, a refresh more than eight days ago is due. ID-token expiry is
    /// intentionally not used here.
    pub fn refresh_due(&self, now: SystemTime) -> Result<bool, AuthError> {
        let access = parse_jwt_claims(&self.tokens.access_token).map_err(|error| {
            AuthError::Message(format!("check refresh: invalid access_token: {error}"))
        })?;
        Ok(match access.expires_at {
            Some(expires_at) => expires_at <= now + ACCESS_TOKEN_SKEW,
            None => self.last_refresh < now - REFRESH_MAX_AGE,
        })
    }
}

fn mask_identity(identity: &str) -> String {
    format!("sha256:{}", hex_encode(&sha256(identity)[..6]))
}

/// Binds a cached model catalog to the workspace, user, and plan of the access credentials
/// without serializing these claims or the bearer.
pub(super) fn catalog_scope(account: &str, user: &str, plan: &str) -> String {
    if account.is_empty() && user.is_empty() {
        return String::new();
    }
    let identity = [account, user, plan].map(go_quote).join("\n");
    hex_encode(sha256(identity))
}
