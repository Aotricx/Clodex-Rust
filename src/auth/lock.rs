//! The advisory exclusive lock next to a resolved auth.json path.
//!
//! The lock file stays in place, so Codex CLI readers of auth.json are unaffected. It is
//! `flock(LOCK_EX | LOCK_NB)` on Unix and `LockFileEx` over the whole range on Windows: what
//! `File::try_lock` does, and what the Go implementation does.

use std::collections::HashSet;
use std::fs::{File, OpenOptions, TryLockError};
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex, MutexGuard, PoisonError};
use std::thread::{self, ThreadId};
use std::time::Duration;

use super::error::AuthError;
use super::fsutil::{error_text, make_private, open_private};
use super::store::resolve_auth_write_path;
use crate::util::Cancel;

const RETRY_INTERVAL: Duration = Duration::from_millis(20);

static HOLDERS: LazyLock<Mutex<HashSet<(PathBuf, ThreadId)>>> = LazyLock::new(Mutex::default);

fn holders() -> MutexGuard<'static, HashSet<(PathBuf, ThreadId)>> {
    HOLDERS.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A held lock, released on drop.
///
/// Not reentrant: the OS locks belong to a file handle, so locking again from the same thread
/// blocks. `Store::update_atomically` skips locking when its thread already holds the lock.
#[derive(Debug)]
pub(super) struct AuthLock {
    held: Option<(File, (PathBuf, ThreadId))>,
}

fn lock_path(auth_path: &Path) -> Result<PathBuf, AuthError> {
    let mut path = resolve_auth_write_path(auth_path)?.into_os_string();
    path.push(".lock");
    Ok(path.into())
}

/// Waits for the lock by polling, so that a cancelled waiter returns at once.
pub(super) fn lock_auth(cancel: &Cancel, auth_path: &Path) -> Result<AuthLock, AuthError> {
    cancel.check()?;
    let path = lock_path(auth_path)?;
    let file = open_private(
        &path,
        OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false),
    )
    .map_err(|error| error.context("open auth lock"))?;
    make_private(&file, &path).map_err(|error| error.context("secure auth lock"))?;
    loop {
        cancel.check()?;
        match file.try_lock() {
            Ok(()) => break,
            Err(TryLockError::WouldBlock) => cancel.sleep(RETRY_INTERVAL)?,
            Err(TryLockError::Error(error)) => {
                return Err(AuthError::Io {
                    message: format!("lock auth: {}", error_text(&error)),
                    source: error.into(),
                });
            }
        }
    }
    let holder = (path, thread::current().id());
    holders().insert(holder.clone());
    Ok(AuthLock {
        held: Some((file, holder)),
    })
}

pub(super) fn held_by_current_thread(auth_path: &Path) -> bool {
    lock_path(auth_path).is_ok_and(|path| holders().contains(&(path, thread::current().id())))
}

impl AuthLock {
    pub fn unlock(&mut self) -> Result<(), AuthError> {
        let Some((file, holder)) = self.held.take() else {
            return Ok(());
        };
        holders().remove(&holder);
        file.unlock().map_err(|error| AuthError::Io {
            message: format!("unlock auth: {}", error_text(&error)),
            source: error.into(),
        })
    }
}

impl Drop for AuthLock {
    fn drop(&mut self) {
        // Closing the file releases the lock even if unlocking failed.
        let _ = self.unlock();
    }
}
