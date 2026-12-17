//! The auth.json file and its atomic updates.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{PoisonError, RwLock};
use std::time::SystemTime;

use super::claims::{Summary, parse_jwt_claims};
use super::error::AuthError;
use super::fsutil;
use super::lock::{held_by_current_thread, lock_auth};
use super::refresh::credentials_from_file;
use crate::crypto::sha256;
use crate::encoding::hex_encode;
use crate::json::{self, Raw, Value};
use crate::oauth::BoxError;
use crate::util::{Cancel, format_rfc3339_nano, parse_rfc3339, unix_parts, zero_time};

const MAX_UPDATE_ATTEMPTS: usize = 256;
/// Years 0 through 9999 as Unix seconds, the range of RFC 3339.
const TIMESTAMP_RANGE: std::ops::Range<i64> = -62_167_219_200..253_402_300_800;

/// Closes the compare/rename gap between [`Store`] instances in this process. User mutators
/// always run before this lock is acquired.
pub(super) static PROCESS_UPDATE: RwLock<()> = RwLock::new(());

pub(super) type RawFields = BTreeMap<String, Raw>;

/// The Codex CLI auth.json shape used by ChatGPT OAuth. Unknown fields remain attached to
/// `File` and [`Tokens`] across read/update/write cycles.
#[derive(Clone)]
pub struct File {
    pub auth_mode: String,
    pub openai_api_key: Option<String>,
    pub tokens: Tokens,
    pub last_refresh: SystemTime,
    pub(super) raw: RawFields,
}

impl Default for File {
    fn default() -> Self {
        File {
            auth_mode: String::new(),
            openai_api_key: None,
            tokens: Tokens::default(),
            last_refresh: zero_time(),
            raw: RawFields::new(),
        }
    }
}

impl fmt::Debug for File {
    /// Credentials are not shown.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("File")
            .field("auth_mode", &self.auth_mode)
            .field("last_refresh", &self.last_refresh)
            .finish_non_exhaustive()
    }
}

/// The Codex ChatGPT token record. `account_id` is source-valid when null; account identity can
/// also be recovered from JWT claims.
#[derive(Clone, Default)]
pub struct Tokens {
    pub id_token: String,
    pub access_token: String,
    pub refresh_token: String,
    pub account_id: Option<String>,
    pub(super) raw: RawFields,
}

impl fmt::Debug for Tokens {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Tokens { <redacted> }")
    }
}

fn fields_of(source: impl AsRef<[u8]>, not_an_object: &'static str) -> Result<RawFields, BoxError> {
    let members = json::split_object(source)?.ok_or(not_an_object)?;
    Ok(members.into_iter().collect())
}

/// Removes `name` and decodes it as a string; absent and null are `None`.
fn take_string(fields: &mut RawFields, name: &str) -> Result<Option<String>, BoxError> {
    match fields.remove(name).map(|raw| raw.parse()).transpose()? {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => Ok(Some(text)),
        Some(other) => Err(format!(
            "decode {name}: json: cannot unmarshal {} into Go value of type string",
            other.kind()
        )
        .into()),
    }
}

/// Go `json.Marshal` of a map of raw messages: an empty one is null, a malformed one fails.
fn marshal_fields<const N: usize>(
    raw: &RawFields,
    known: [(&str, Value); N],
) -> Result<Value, json::Error> {
    let mut fields: BTreeMap<String, Value> = BTreeMap::new();
    for (name, value) in raw {
        if !known.iter().any(|(known, _)| known == name) {
            if !value.is_empty() {
                json::validate(value.as_str())?;
            }
            let value = (!value.is_empty()).then(|| value.clone());
            fields.insert(name.clone(), value.into());
        }
    }
    fields.extend(known.map(|(name, value)| (name.to_owned(), value)));
    Ok(Value::Object(fields.into_iter().collect()))
}

/// Go `time.Time.UnmarshalJSON`, which does not process string escapes.
fn parse_timestamp(raw: &str) -> Option<SystemTime> {
    let text = raw.strip_prefix('"')?.strip_suffix('"')?;
    if text.contains(',') {
        return None;
    }
    parse_rfc3339(text)
}

/// Whether `timestamp` can be written as RFC 3339.
pub(super) fn is_representable(timestamp: SystemTime) -> bool {
    TIMESTAMP_RANGE.contains(&unix_parts(timestamp).0)
}

impl File {
    /// Decodes an auth.json document. Fields are not validated beyond their types.
    pub fn from_json(source: impl AsRef<[u8]>) -> Result<File, BoxError> {
        let mut fields = fields_of(source, "auth file must be a JSON object")?;
        let mut file = File {
            auth_mode: take_string(&mut fields, "auth_mode")?.unwrap_or_default(),
            openai_api_key: take_string(&mut fields, "OPENAI_API_KEY")?,
            ..File::default()
        };
        if let Some(raw) = fields.remove("tokens")
            && raw.as_str() != "null"
        {
            file.tokens = Tokens::from_json(raw.as_str())
                .map_err(|error| format!("decode tokens: {error}"))?;
        }
        if let Some(raw) = fields.remove("last_refresh")
            && raw.as_str() != "null"
        {
            file.last_refresh =
                parse_timestamp(raw.as_str()).ok_or("decode last_refresh: not an RFC 3339 time")?;
        }
        file.raw = fields;
        Ok(file)
    }

    /// Go `json.Marshal(file)`; fails if an unknown field was set to malformed JSON or the
    /// timestamp has no RFC 3339 form.
    pub fn to_json(&self) -> Result<Value, BoxError> {
        if !is_representable(self.last_refresh) {
            return Err("Time.MarshalJSON: year outside of range [0,9999]".into());
        }
        let value = marshal_fields(
            &self.raw,
            [
                ("auth_mode", (&self.auth_mode).into()),
                ("OPENAI_API_KEY", self.openai_api_key.as_ref().into()),
                ("tokens", self.tokens.to_json()?),
                (
                    "last_refresh",
                    format_rfc3339_nano(self.last_refresh).into(),
                ),
            ],
        )?;
        Ok(value)
    }

    fn validate(&self) -> Result<(), String> {
        if self.auth_mode != "chatgpt" {
            return Err("auth_mode must be chatgpt".into());
        }
        let tokens = &self.tokens;
        for (name, token) in [
            ("id_token", &tokens.id_token),
            ("access_token", &tokens.access_token),
        ] {
            if token.trim().is_empty() {
                return Err(format!("tokens.{name} is required"));
            }
            parse_jwt_claims(token)
                .map_err(|error| format!("tokens.{name} is invalid: {error}"))?;
        }
        if tokens.refresh_token.trim().is_empty() {
            return Err("tokens.refresh_token is required".into());
        }
        if tokens
            .account_id
            .as_ref()
            .is_some_and(|id| id.trim().is_empty())
        {
            return Err("tokens.account_id must be nonempty when present".into());
        }
        if self.last_refresh == zero_time() {
            return Err("last_refresh is required".into());
        }
        if !is_representable(self.last_refresh) {
            return Err("last_refresh is outside RFC3339 range".into());
        }
        Ok(())
    }

    /// The catalog scope of these credentials, or "" if they are unusable.
    pub fn catalog_scope(&self) -> String {
        credentials_from_file(self)
            .map(|credentials| credentials.catalog_scope().to_owned())
            .unwrap_or_default()
    }
}

impl Tokens {
    fn from_json(source: &str) -> Result<Tokens, BoxError> {
        let mut fields = fields_of(source, "tokens must be a JSON object")?;
        Ok(Tokens {
            id_token: take_string(&mut fields, "id_token")?.unwrap_or_default(),
            access_token: take_string(&mut fields, "access_token")?.unwrap_or_default(),
            refresh_token: take_string(&mut fields, "refresh_token")?.unwrap_or_default(),
            account_id: take_string(&mut fields, "account_id")?,
            raw: fields,
        })
    }

    fn to_json(&self) -> Result<Value, json::Error> {
        marshal_fields(
            &self.raw,
            [
                ("id_token", (&self.id_token).into()),
                ("access_token", (&self.access_token).into()),
                ("refresh_token", (&self.refresh_token).into()),
                ("account_id", self.account_id.as_ref().into()),
            ],
        )
    }
}

/// Resolves ~/.codex/auth.json from an explicit home directory. It intentionally never consults
/// the environment.
pub fn codex_auth_path(home: impl AsRef<Path>) -> Result<PathBuf, AuthError> {
    let home = home.as_ref();
    if home.as_os_str().is_empty() {
        return Err(AuthError::message("resolve Codex auth path: home is empty"));
    }
    Ok(fsutil::clean(&home.join(".codex").join("auth.json")))
}

/// `$CODEX_HOME/auth.json` when CODEX_HOME is nonempty. Codex treats CODEX_HOME as the config
/// directory itself, not as a parent of .codex. Otherwise falls back to [`codex_auth_path`].
pub fn resolve_codex_auth_path(home: impl AsRef<Path>) -> Result<PathBuf, AuthError> {
    codex_auth_path_from_env(home, |name| std::env::var_os(name))
}

/// The testable form of [`resolve_codex_auth_path`].
pub fn codex_auth_path_from_env(
    home: impl AsRef<Path>,
    getenv: impl Fn(&str) -> Option<OsString>,
) -> Result<PathBuf, AuthError> {
    match getenv("CODEX_HOME") {
        Some(directory) if !directory.is_empty() => {
            Ok(fsutil::clean(&Path::new(&directory).join("auth.json")))
        }
        _ => codex_auth_path(home),
    }
}

#[cfg(test)]
pub(super) type RenameHook =
    std::sync::Arc<dyn Fn(&Path, &Path) -> Result<(), BoxError> + Send + Sync>;

/// Cooperatively reads and atomically updates one explicit auth.json.
#[derive(Clone, Default)]
pub struct Store {
    pub path: PathBuf,
    /// Runs between writing the temporary file and renaming it, to provoke races.
    #[cfg(test)]
    pub(super) before_rename: Option<RenameHook>,
}

impl fmt::Debug for Store {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Store")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

enum PersistError {
    /// Another writer got in between reading and renaming.
    Changed,
    Failed(AuthError),
}

impl<E: Into<AuthError>> From<E> for PersistError {
    fn from(error: E) -> Self {
        PersistError::Failed(error.into())
    }
}

impl Store {
    pub fn new(path: impl Into<PathBuf>) -> Store {
        Store {
            path: path.into(),
            #[cfg(test)]
            before_rename: None,
        }
    }

    /// Returns a validated ChatGPT OAuth file with unknown JSON fields retained.
    pub fn read(&self) -> Result<File, AuthError> {
        self.read_snapshot(false).map(|(file, _)| file)
    }

    /// Unlinks the configured auth file without following a symlink. A missing file is fine.
    pub fn remove(&self, cancel: &Cancel) -> Result<(), AuthError> {
        cancel.check()?;
        self.validate_path()?;
        // Serialize with refresh and login through their final rename. Otherwise a refresh can
        // restore credentials after logout has reported success.
        let metadata = match fsutil::lstat(&self.path).map_err(AuthError::from) {
            Err(error) if error.is_not_found() => return Ok(()),
            result => result?,
        };
        // For symlinks, remove only the link. The target can be missing or owned by another
        // profile, and its directory need not be writable.
        let _held = if metadata.is_symlink() {
            None
        } else {
            Some(lock_auth(cancel, &self.path)?)
        };
        let _updating = PROCESS_UPDATE
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        cancel.check()?;
        match fsutil::remove(&self.path).map_err(AuthError::from) {
            Err(error) if !error.is_not_found() => Err(error),
            _ => Ok(()),
        }
    }

    /// Reads current disk state and returns only redacted status.
    pub fn summary(&self) -> Result<Summary, AuthError> {
        self.read()?.summary()
    }

    /// Reads the current catalog scope without refreshing credentials; "" if unavailable.
    pub fn catalog_scope(&self) -> String {
        self.read()
            .map(|file| file.catalog_scope())
            .unwrap_or_default()
    }

    /// Distinguishes simultaneous CODEX_HOME profiles during local proxy reuse without
    /// disclosing a filesystem path or account identifier.
    pub fn store_id(&self) -> Result<String, AuthError> {
        let path = absolute(&self.path).map_err(|error| AuthError::Io {
            message: fsutil::error_text(&error),
            source: error.into(),
        })?;
        Ok(hex_encode(sha256(path.as_os_str().as_encoded_bytes())))
    }

    /// Re-reads disk, passes a copy to `mutator`, validates it, then persists with a temporary
    /// file in the same directory, fsync and rename.
    ///
    /// `mutator` runs without any lock and is called again when the disk changed meanwhile, so
    /// it must be free of side effects. Only the compare-and-rename critical section is locked,
    /// across processes and within this one. Retries are bounded.
    ///
    /// A missing file supplies an empty [`File`]. API-key auth is never accepted.
    pub fn update_atomically(
        &self,
        mutator: impl FnMut(&mut File) -> Result<(), BoxError>,
    ) -> Result<File, AuthError> {
        self.update(false, mutator)
    }

    pub(super) fn update(
        &self,
        allow_api_key_replacement: bool,
        mut mutator: impl FnMut(&mut File) -> Result<(), BoxError>,
    ) -> Result<File, AuthError> {
        self.validate_path()?;
        for _ in 0..MAX_UPDATE_ATTEMPTS {
            let (mut candidate, original) = match self.read_snapshot(allow_api_key_replacement) {
                Ok((file, data)) => (file, Some(data)),
                Err(error) if error.is_not_found() => (File::default(), None),
                Err(error) => return Err(error),
            };
            mutator(&mut candidate)
                .map_err(|error| AuthError::hidden("update auth: mutator failed", error))?;
            candidate
                .validate()
                .map_err(|error| AuthError::Message(format!("update auth: {error}")))?;
            let encoded = candidate
                .to_json()
                .map_err(|error| AuthError::hidden("update auth: serialize failed", error))?;
            let encoded = json::to_string_indent(&encoded, "", "  ");
            match self.persist_atomic(encoded.as_bytes(), original.as_deref()) {
                Ok(()) => return Ok(candidate),
                Err(PersistError::Changed) => {}
                Err(PersistError::Failed(error)) => return Err(error),
            }
        }
        Err(AuthError::message("update auth: contention limit exceeded"))
    }

    fn persist_atomic(&self, encoded: &[u8], original: Option<&[u8]>) -> Result<(), PersistError> {
        let write_path = resolve_auth_write_path(&self.path)?;
        prepare_directory(directory_of(&write_path))?;
        // Skip the lock when a refresh on this thread already holds it: locks belong to file
        // handles, so nesting would never succeed. Other threads still wait.
        let _held = if held_by_current_thread(&self.path) {
            None
        } else {
            Some(lock_auth(&Cancel::new(), &self.path)?)
        };
        let _updating = PROCESS_UPDATE
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        self.write_atomic(encoded, original)
    }

    fn read_snapshot(&self, allow_api_key_replacement: bool) -> Result<(File, Vec<u8>), AuthError> {
        self.validate_path()?;
        let _reading = PROCESS_UPDATE
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        let data =
            fsutil::read_file(&self.path).map_err(|error| error.context("read auth file"))?;
        let file = File::from_json(&data)
            .map_err(|error| AuthError::hidden("decode auth file failed", error))?;
        let api_key_mode = file.auth_mode == "apikey"
            || (file.auth_mode.is_empty() && file.openai_api_key.is_some());
        if !(allow_api_key_replacement && api_key_mode) {
            file.validate()
                .map_err(|error| AuthError::Message(format!("read auth file: {error}")))?;
        }
        Ok((file, data))
    }

    pub(super) fn validate_path(&self) -> Result<(), AuthError> {
        if self.path.as_os_str().is_empty() {
            return Err(AuthError::message("auth store path is empty"));
        }
        Ok(())
    }

    /// `expected` is the content the update is based on, `None` if there was no file.
    fn write_atomic(&self, encoded: &[u8], expected: Option<&[u8]>) -> Result<(), PersistError> {
        struct RemoveOnDrop(PathBuf);
        impl Drop for RemoveOnDrop {
            fn drop(&mut self) {
                let _ = fsutil::remove(&self.0);
            }
        }

        let write_path = resolve_auth_write_path(&self.path)?;
        let directory = directory_of(&write_path);
        prepare_directory(directory)?;
        let mut prefix = OsString::from(".");
        prefix.push(write_path.file_name().unwrap_or(OsStr::new(".")));
        prefix.push(".tmp-");
        let (file, temp_path) = fsutil::create_temp(directory, &prefix)
            .map_err(|error| error.context("create auth temporary file"))?;
        // Declared before `file`, hence runs after it is closed.
        let temp = RemoveOnDrop(temp_path);
        let mut file = file;

        fsutil::make_private(&file, &temp.0)
            .map_err(|error| error.context("secure auth temporary file"))?;
        fsutil::write(&mut file, &temp.0, encoded)
            .map_err(|error| error.context("write auth temporary file"))?;
        fsutil::sync(&file, &temp.0).map_err(|error| error.context("sync auth temporary file"))?;
        drop(file);

        #[cfg(test)]
        if let Some(hook) = &self.before_rename {
            hook(&temp.0, &write_path)
                .map_err(|error| AuthError::hidden("prepare auth rename failed", error))?;
        }
        if target_changed(&write_path, expected)? {
            return Err(PersistError::Changed);
        }
        fsutil::rename(&temp.0, &write_path)
            .map_err(|error| error.context("rename auth temporary file"))?;
        fsutil::sync_directory(directory).map_err(|error| error.context("sync auth directory"))?;
        Ok(())
    }
}

/// Go `filepath.Dir`.
fn directory_of(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

fn prepare_directory(directory: &Path) -> Result<(), AuthError> {
    fsutil::mkdir_all(directory).map_err(|error| error.context("prepare auth directory"))
}

/// Go `filepath.Abs`.
pub(super) fn absolute(path: &Path) -> std::io::Result<PathBuf> {
    std::path::absolute(if path.as_os_str().is_empty() {
        Path::new(".")
    } else {
        path
    })
    .map(|path| fsutil::clean(&path))
}

/// The path that an atomic rename must replace. A symlink is resolved so the write lands on the
/// target file and leaves the link in place. A missing path is created at `path`. A regular file
/// is used as-is, including when an ancestor directory is itself a symlink.
pub(super) fn resolve_auth_write_path(path: &Path) -> Result<PathBuf, AuthError> {
    match fsutil::lstat(path) {
        Err(error) if error.source.kind() == std::io::ErrorKind::NotFound => Ok(path.to_owned()),
        Err(error) => Err(error.context("stat auth path")),
        Ok(metadata) if metadata.is_symlink() => {
            fsutil::eval_symlinks(path).map_err(|error| error.context("resolve auth symlink"))
        }
        Ok(_) => Ok(path.to_owned()),
    }
}

fn target_changed(path: &Path, expected: Option<&[u8]>) -> Result<bool, AuthError> {
    match fsutil::read_file(path) {
        Ok(actual) => Ok(expected != Some(&actual)),
        Err(error) if error.source.kind() == std::io::ErrorKind::NotFound => Ok(expected.is_some()),
        Err(error) => Err(error.context("compare auth file before rename")),
    }
}
