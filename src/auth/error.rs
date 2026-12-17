//! Errors of the auth module. Messages never contain token material.

use std::error::Error;
use std::sync::Arc;
use std::{fmt, io};

use crate::oauth::{HttpError, OAuthError};
use crate::util::Cancelled;

/// Why an auth operation failed. Cloneable because every caller that joined a refresh receives
/// its result.
#[derive(Debug, Clone)]
pub enum AuthError {
    /// The caller's `Cancel` fired (Go `context.Canceled`).
    Canceled,
    /// A filesystem failure; `message` already includes the reason.
    Io {
        message: String,
        source: Arc<io::Error>,
    },
    /// The OAuth authority's answer, unchanged.
    OAuth(Arc<OAuthError>),
    /// A failure whose cause might quote credentials: only `message` is displayed.
    Hidden {
        message: &'static str,
        cause: Arc<dyn Error + Send + Sync>,
    },
    Message(String),
}

impl AuthError {
    pub(super) fn message(text: impl Into<String>) -> Self {
        AuthError::Message(text.into())
    }

    /// Go `safeWrap`.
    pub(super) fn hidden(
        message: &'static str,
        cause: impl Into<Box<dyn Error + Send + Sync>>,
    ) -> Self {
        AuthError::Hidden {
            message,
            cause: Arc::from(cause.into()),
        }
    }

    fn innermost(&self) -> &AuthError {
        match self {
            AuthError::Hidden { cause, .. } => cause
                .downcast_ref::<AuthError>()
                .map_or(self, AuthError::innermost),
            other => other,
        }
    }

    /// Go `errors.Is(err, os.ErrNotExist)`: there is no auth file.
    pub fn is_not_found(&self) -> bool {
        matches!(self.innermost(), AuthError::Io { source, .. }
            if source.kind() == io::ErrorKind::NotFound)
    }

    /// Go `errors.Is(err, context.Canceled)`.
    pub fn is_canceled(&self) -> bool {
        match self.innermost() {
            AuthError::Canceled => true,
            AuthError::OAuth(error) => error.is_canceled(),
            _ => false,
        }
    }

    /// Go `errors.Is(err, context.DeadlineExceeded)`.
    pub fn is_deadline_exceeded(&self) -> bool {
        self.oauth_error()
            .is_some_and(OAuthError::is_deadline_exceeded)
    }

    pub fn oauth_error(&self) -> Option<&OAuthError> {
        match self.innermost() {
            AuthError::OAuth(error) => Some(error),
            _ => None,
        }
    }

    /// Go `errors.As(err, **oauth.HTTPError)`.
    pub fn http_error(&self) -> Option<&HttpError> {
        self.oauth_error().and_then(OAuthError::http_error)
    }
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AuthError::Canceled => Cancelled.fmt(f),
            AuthError::Io { message, .. } | AuthError::Message(message) => f.write_str(message),
            AuthError::OAuth(error) => error.fmt(f),
            AuthError::Hidden { message, .. } => f.write_str(message),
        }
    }
}

impl Error for AuthError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            AuthError::Io { source, .. } => Some(source.as_ref()),
            AuthError::OAuth(error) => Some(error.as_ref()),
            AuthError::Hidden { cause, .. } => Some(cause.as_ref()),
            AuthError::Canceled | AuthError::Message(_) => None,
        }
    }
}

impl From<Cancelled> for AuthError {
    fn from(_: Cancelled) -> Self {
        AuthError::Canceled
    }
}

impl From<OAuthError> for AuthError {
    fn from(error: OAuthError) -> Self {
        AuthError::OAuth(Arc::new(error))
    }
}
