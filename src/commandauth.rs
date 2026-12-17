//! Port of Go package `internal/commandauth`: Clodex's user-facing OAuth commands.

use std::borrow::Cow;
use std::error::Error;
use std::fmt;
use std::io::Write;
use std::path::PathBuf;
use std::time::SystemTime;

use crate::auth::{AuthError, Store, Summary, resolve_codex_auth_path};
use crate::json;
use crate::oauth::{self, Clock, DeviceCode, OAuthError, Opener, TokenSet};
use crate::redact;
use crate::util::{Cancel, format_rfc3339};

#[cfg(test)]
mod tests;

/// Selects the auth status output encoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusFormat(pub Cow<'static, str>);

impl StatusFormat {
    pub const TEXT: StatusFormat = StatusFormat(Cow::Borrowed("text"));
    pub const JSON: StatusFormat = StatusFormat(Cow::Borrowed("json"));
}

/// The login subset of [`oauth::Client`] used by auth commands.
pub trait OAuthClient: Send + Sync {
    fn login(&self, cancel: &Cancel, opener: Option<Opener>) -> Result<TokenSet, OAuthError>;
    fn start_device(&self, cancel: &Cancel) -> Result<DeviceCode, OAuthError>;
    fn poll_device(&self, cancel: &Cancel, device: &DeviceCode) -> Result<TokenSet, OAuthError>;
}

impl OAuthClient for oauth::Client {
    fn login(&self, cancel: &Cancel, opener: Option<Opener>) -> Result<TokenSet, OAuthError> {
        oauth::Client::login(self, cancel, opener)
    }

    fn start_device(&self, cancel: &Cancel) -> Result<DeviceCode, OAuthError> {
        oauth::Client::start_device(self, cancel)
    }

    fn poll_device(&self, cancel: &Cancel, device: &DeviceCode) -> Result<TokenSet, OAuthError> {
        oauth::Client::poll_device(self, cancel, device)
    }
}

/// Why a command failed. Causes are redacted when displayed and kept for inspection.
#[derive(Debug)]
pub enum CommandError {
    /// The caller's `Cancel` fired before the command started.
    Canceled,
    Message(String),
    /// `operation` failed because of `cause`.
    Failed {
        operation: &'static str,
        cause: Box<dyn Error + Send + Sync>,
    },
}

impl CommandError {
    fn failed(operation: &'static str, cause: impl Into<Box<dyn Error + Send + Sync>>) -> Self {
        CommandError::Failed {
            operation,
            cause: cause.into(),
        }
    }

    /// Go `errors.Is(err, context.Canceled)`.
    pub fn is_canceled(&self) -> bool {
        match self {
            CommandError::Canceled => true,
            CommandError::Message(_) => false,
            CommandError::Failed { cause, .. } => {
                if let Some(error) = cause.downcast_ref::<AuthError>() {
                    error.is_canceled()
                } else if let Some(error) = cause.downcast_ref::<OAuthError>() {
                    error.is_canceled()
                } else {
                    false
                }
            }
        }
    }
}

impl fmt::Display for CommandError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CommandError::Canceled => f.write_str("context canceled"),
            CommandError::Message(text) => f.write_str(text),
            CommandError::Failed { operation, cause } => {
                let message = redact::text(&cause.to_string());
                if message.is_empty() {
                    f.write_str(operation)
                } else {
                    write!(f, "{operation}: {message}")
                }
            }
        }
    }
}

impl Error for CommandError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            CommandError::Failed { cause, .. } => Some(cause.as_ref()),
            _ => None,
        }
    }
}

fn message(text: &str) -> CommandError {
    CommandError::Message(text.to_owned())
}

/// Runs auth commands with explicitly injected dependencies. `None` stands for Go's nil.
#[derive(Default)]
pub struct Service {
    pub oauth: Option<Box<dyn OAuthClient>>,
    pub store: Option<Store>,
    /// `None`: the system clock.
    pub now: Option<Clock>,
    pub writer: Option<Box<dyn Write + Send>>,
    /// `None`: the system browser.
    pub opener: Option<Opener>,
}

/// Go `os.UserHomeDir`.
fn user_home_dir() -> Result<PathBuf, String> {
    let (name, missing) = if cfg!(windows) {
        ("USERPROFILE", "%userprofile% is not defined")
    } else {
        ("HOME", "$HOME is not defined")
    };
    match std::env::var_os(name) {
        Some(home) if !home.is_empty() => Ok(home.into()),
        _ => Err(missing.to_owned()),
    }
}

/// Codex CLI's cross-platform ChatGPT OAuth path.
pub fn default_auth_path() -> Result<PathBuf, CommandError> {
    let home = user_home_dir()
        .map_err(|error| CommandError::Message(format!("resolve user home: {error}")))?;
    resolve_codex_auth_path(home).map_err(|error| CommandError::Message(error.to_string()))
}

impl Service {
    /// Completes browser PKCE login and persists Codex-compatible auth.
    pub fn browser_login(&mut self, cancel: &Cancel) -> Result<Summary, CommandError> {
        let (client, store) = validate_login(cancel, &self.oauth, &self.store)?;
        let tokens = client
            .login(cancel, self.opener.clone())
            .map_err(|error| CommandError::failed("browser login", error))?;
        let file = store
            .save_login(&tokens, self.now())
            .map_err(|error| CommandError::failed("persist browser login", error))?;
        file.summary()
            .map_err(|error| CommandError::failed("summarize browser login", error))
    }

    /// Completes headless device-code login and persists Codex auth.
    pub fn device_login(&mut self, cancel: &Cancel) -> Result<Summary, CommandError> {
        let (client, store) = validate_login(cancel, &self.oauth, &self.store)?;
        let writer = self
            .writer
            .as_mut()
            .ok_or_else(|| message("auth output writer is nil"))?;
        let device = client
            .start_device(cancel)
            .map_err(|error| CommandError::failed("start device login", error))?;
        let instructions = format!(
            "Open {} and enter code {}\n",
            device.verification_uri, device.user_code
        );
        writer
            .write_all(instructions.as_bytes())
            .map_err(|error| CommandError::failed("write device login instructions", error))?;
        let tokens = client
            .poll_device(cancel, &device)
            .map_err(|error| CommandError::failed("poll device login", error))?;
        let file = store
            .save_login(&tokens, self.now())
            .map_err(|error| CommandError::failed("persist device login", error))?;
        file.summary()
            .map_err(|error| CommandError::failed("summarize device login", error))
    }

    /// Reads Codex auth and writes credential-free account status.
    pub fn status(
        &mut self,
        cancel: &Cancel,
        format: &StatusFormat,
    ) -> Result<Summary, CommandError> {
        cancel.check().map_err(|_| CommandError::Canceled)?;
        let store = self
            .store
            .as_ref()
            .ok_or_else(|| message("auth store is nil"))?;
        let writer = self
            .writer
            .as_mut()
            .ok_or_else(|| message("auth output writer is nil"))?;
        let file = store
            .read()
            .map_err(|error| CommandError::failed("read auth status", error))?;
        let summary = file
            .summary()
            .map_err(|error| CommandError::failed("summarize auth status", error))?;
        if *format == StatusFormat::JSON {
            let encoded = json::to_string(&summary.to_json()) + "\n";
            writer
                .write_all(encoded.as_bytes())
                .map_err(|error| CommandError::failed("write auth status JSON", error))?;
        } else if *format == StatusFormat::TEXT {
            let expiry = summary
                .expiry
                .map_or_else(|| "unknown".to_owned(), format_rfc3339);
            let text = format!(
                "source={} account={} plan={} expiry={expiry}\n",
                summary.source, summary.account, summary.plan
            );
            writer
                .write_all(text.as_bytes())
                .map_err(|error| CommandError::failed("write auth status text", error))?;
        } else {
            return Err(message("unsupported auth status format"));
        }
        Ok(summary)
    }

    /// Removes the persisted Codex auth.json, waiting for any refresh or login to finish.
    pub fn logout(&mut self, cancel: &Cancel) -> Result<(), CommandError> {
        let result = match &self.store {
            Some(store) => store.remove(cancel),
            None => cancel
                .check()
                .map_err(AuthError::from)
                .and(Err(AuthError::Message("auth store is nil".to_owned()))),
        };
        result.map_err(|error| CommandError::failed("logout", error))
    }

    fn now(&self) -> SystemTime {
        self.now.as_ref().map_or_else(SystemTime::now, |now| now())
    }
}

fn validate_login<'a>(
    cancel: &Cancel,
    oauth: &'a Option<Box<dyn OAuthClient>>,
    store: &'a Option<Store>,
) -> Result<(&'a dyn OAuthClient, &'a Store), CommandError> {
    cancel.check().map_err(|_| CommandError::Canceled)?;
    let client = oauth
        .as_deref()
        .ok_or_else(|| message("OAuth client is nil"))?;
    let store = store.as_ref().ok_or_else(|| message("auth store is nil"))?;
    Ok((client, store))
}
