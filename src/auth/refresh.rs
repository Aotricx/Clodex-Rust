//! Keeping the access token fresh, in cooperation with Codex CLI and other processes.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError};
use std::time::SystemTime;
use std::{error, fmt};

use super::claims::{catalog_scope, first_non_empty, parse_jwt_claims};
use super::error::AuthError;
use super::fsutil::clean;
use super::lock::lock_auth;
use super::store::{File, Store, absolute};
use crate::http::Response;
use crate::oauth::{self, Clock};
use crate::util::Cancel;

/// Backend credentials. Formatting never reveals their values.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Credentials {
    access_token: String,
    account_id: String,
    catalog_scope: String,
}

impl Credentials {
    /// The bearer token for a concrete backend request.
    pub fn access_token(&self) -> &str {
        &self.access_token
    }

    /// The ChatGPT account/workspace identifier, or "".
    pub fn account_id(&self) -> &str {
        &self.account_id
    }

    /// Binds a cached model catalog to the workspace, user, and plan of these credentials
    /// without revealing them; "" when they carry no identity.
    pub fn catalog_scope(&self) -> &str {
        &self.catalog_scope
    }
}

impl fmt::Display for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Credentials{access_token:<redacted>, account_id:<redacted>}")
    }
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// Cooperates with Codex CLI auth state and one concrete OAuth authority.
#[derive(Clone, Default)]
pub struct Coordinator {
    pub store: Arc<Store>,
    /// Without a client, credentials that need a refresh are an error.
    pub oauth: Option<oauth::Client>,
    /// `None`: the system clock.
    pub now: Option<Clock>,
}

type Outcome = Result<Credentials, AuthError>;

/// One refresh in progress, which later callers for the same file join.
#[derive(Default)]
pub(super) struct Flight {
    state: Mutex<FlightState>,
}

#[derive(Default)]
struct FlightState {
    outcome: Option<Outcome>,
    /// Cancelled to wake each waiter.
    pub waiters: Vec<Cancel>,
}

impl Flight {
    fn state(&self) -> MutexGuard<'_, FlightState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn finish(&self, outcome: Outcome) {
        let waiters = {
            let mut state = self.state();
            state.outcome = Some(outcome);
            std::mem::take(&mut state.waiters)
        };
        for waiter in waiters {
            waiter.cancel();
        }
    }

    fn wait(&self, cancel: &Cancel) -> Outcome {
        // Fires when the caller is cancelled or the flight finishes.
        let wake = cancel.child();
        {
            let mut state = self.state();
            if let Some(outcome) = &state.outcome {
                return outcome.clone();
            }
            state.waiters.push(wake.clone());
        }
        wake.wait();
        self.state()
            .outcome
            .clone()
            .unwrap_or(Err(AuthError::Canceled))
    }

    #[cfg(test)]
    pub fn waiter_count(&self) -> usize {
        self.state().waiters.len()
    }
}

static FLIGHTS: LazyLock<Mutex<HashMap<PathBuf, Arc<Flight>>>> = LazyLock::new(Mutex::default);

pub(super) fn flights() -> MutexGuard<'static, HashMap<PathBuf, Arc<Flight>>> {
    FLIGHTS.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The mutator's way of reporting that another process refreshed first.
#[derive(Debug)]
struct RefreshSuperseded;

impl fmt::Display for RefreshSuperseded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("auth refresh superseded by disk state")
    }
}

impl error::Error for RefreshSuperseded {}

impl Coordinator {
    /// Rereads disk and refreshes only when Codex's expiry/age rules say it is due.
    pub fn ensure(&self, cancel: &Cancel) -> Result<Credentials, AuthError> {
        cancel.check()?;
        let current = self.store.read()?;
        if !current.refresh_due(self.now())? {
            return credentials_from_file(&current);
        }
        self.coalesce(cancel, "", || {
            self.refresh_if(cancel, |file| file.refresh_due(self.now()))
        })
    }

    /// Refreshes after a failed bearer token. Disk is reread first; when another process already
    /// rotated the access token, its winner is returned without contacting the authority.
    pub fn force(
        &self,
        cancel: &Cancel,
        failed_access_token: &str,
    ) -> Result<Credentials, AuthError> {
        cancel.check()?;
        self.coalesce(cancel, failed_access_token, || {
            self.refresh_if(cancel, |file| {
                Ok(failed_access_token.is_empty()
                    || file.tokens.access_token == failed_access_token)
            })
        })
    }

    /// The explicit unauthorized-recovery spelling of [`force`](Self::force).
    pub fn recover_401(
        &self,
        cancel: &Cancel,
        failed_access_token: &str,
    ) -> Result<Credentials, AuthError> {
        self.force(cancel, failed_access_token)
    }

    /// Go `Coordinator.Do`: performs one attempt; on a 401, closes the body, forces recovery,
    /// then performs exactly one retry. A second 401 is returned to the caller unchanged.
    /// `attempt`'s errors and non-401 responses are never retried here.
    pub fn run<E: From<AuthError>>(
        &self,
        cancel: &Cancel,
        mut attempt: impl FnMut(&Cancel, &Credentials) -> Result<Response, E>,
    ) -> Result<Response, E> {
        let credentials = self.ensure(cancel)?;
        let mut response = attempt(cancel, &credentials)?;
        if response.status != 401 {
            return Ok(response);
        }
        response.body.close();
        drop(response);
        let credentials = self.recover_401(cancel, credentials.access_token())?;
        attempt(cancel, &credentials)
    }

    fn refresh_if(
        &self,
        cancel: &Cancel,
        should_refresh: impl FnOnce(&File) -> Result<bool, AuthError>,
    ) -> Result<Credentials, AuthError> {
        cancel.check()?;
        self.store.validate_path()?;
        let _held = lock_auth(cancel, &self.store.path)?;

        let base = self.store.read()?;
        if !should_refresh(&base)? {
            return credentials_from_file(&base);
        }
        let oauth = self
            .oauth
            .as_ref()
            .ok_or_else(|| AuthError::message("auth coordinator OAuth client is nil"))?;
        cancel.check()?;

        let refreshed = oauth.refresh(cancel, &base.tokens.refresh_token)?;
        let updated = self.store.update_atomically(|current| {
            if !same_refresh_state(current, &base) {
                return Err(Box::new(RefreshSuperseded));
            }
            let tokens = &mut current.tokens;
            tokens.access_token.clone_from(&refreshed.access_token);
            if !refreshed.id_token.is_empty() {
                tokens.id_token.clone_from(&refreshed.id_token);
            }
            if !refreshed.refresh_token.is_empty() {
                tokens.refresh_token.clone_from(&refreshed.refresh_token);
            }
            if !refreshed.account_id.is_empty() {
                tokens.account_id = Some(refreshed.account_id.clone());
            }
            current.last_refresh = self.now();
            Ok(())
        });
        match updated {
            Err(AuthError::Hidden { cause, .. }) if cause.is::<RefreshSuperseded>() => {
                credentials_from_file(&self.store.read()?)
            }
            updated => credentials_from_file(&updated?),
        }
    }

    /// Runs `operation` unless one is already running for the same file, in which case its
    /// result is shared.
    pub(super) fn coalesce(
        &self,
        cancel: &Cancel,
        rejected_token: &str,
        operation: impl FnOnce() -> Result<Credentials, AuthError>,
    ) -> Result<Credentials, AuthError> {
        struct Finish {
            key: PathBuf,
            flight: Arc<Flight>,
            outcome: Option<Outcome>,
        }
        impl Drop for Finish {
            fn drop(&mut self) {
                let mut flights = flights();
                if flights
                    .get(&self.key)
                    .is_some_and(|current| Arc::ptr_eq(current, &self.flight))
                {
                    flights.remove(&self.key);
                }
                // Still empty if the operation panicked.
                let outcome = self
                    .outcome
                    .take()
                    .unwrap_or_else(|| Err(AuthError::message("auth refresh aborted")));
                self.flight.finish(outcome);
            }
        }

        let key = coalescing_path(&self.store.path);
        let flight = loop {
            cancel.check()?;
            let existing = {
                let mut flights = flights();
                match flights.get(&key) {
                    Some(existing) => Arc::clone(existing),
                    None => {
                        let flight = Arc::new(Flight::default());
                        flights.insert(key.clone(), Arc::clone(&flight));
                        break flight;
                    }
                }
            };
            match existing.wait(cancel) {
                // The leader gave up, or this caller did: the next round tells which.
                Err(error) if error.is_canceled() || error.is_deadline_exceeded() => {}
                // A proactive check may return the current token without refreshing.
                Ok(credentials)
                    if !rejected_token.is_empty() && credentials.access_token == rejected_token => {
                }
                outcome => return outcome,
            }
        };
        let mut finish = Finish {
            key,
            flight,
            outcome: None,
        };
        let outcome = operation();
        finish.outcome = Some(outcome.clone());
        outcome
    }

    fn now(&self) -> SystemTime {
        self.now.as_ref().map_or_else(SystemTime::now, |now| now())
    }
}

pub(super) fn credentials_from_file(file: &File) -> Result<Credentials, AuthError> {
    let id = parse_jwt_claims(&file.tokens.id_token)
        .map_err(|_| AuthError::message("derive credentials: invalid id_token"))?;
    let access = parse_jwt_claims(&file.tokens.access_token)
        .map_err(|_| AuthError::message("derive credentials: invalid access_token"))?;
    let account_id = first_non_empty([
        file.tokens.account_id.clone().unwrap_or_default(),
        id.chatgpt_account_id,
        access.chatgpt_account_id,
    ]);
    let user = first_non_empty([id.chatgpt_user_id, access.chatgpt_user_id]);
    let plan = first_non_empty([id.plan, access.plan]);
    Ok(Credentials {
        access_token: file.tokens.access_token.clone(),
        catalog_scope: catalog_scope(&account_id, &user, &plan),
        account_id,
    })
}

/// Whether the fields that a refresh replaces are still those it started from.
fn same_refresh_state(current: &File, base: &File) -> bool {
    current.tokens.id_token == base.tokens.id_token
        && current.tokens.access_token == base.tokens.access_token
        && current.tokens.refresh_token == base.tokens.refresh_token
        && current.tokens.account_id == base.tokens.account_id
        && current.last_refresh == base.last_refresh
}

pub(super) fn coalescing_path(path: &Path) -> PathBuf {
    let path = absolute(path).unwrap_or_else(|_| clean(path));
    if cfg!(windows) {
        return path.to_string_lossy().to_lowercase().into();
    }
    path
}
