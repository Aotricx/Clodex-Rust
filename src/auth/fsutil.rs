//! Filesystem operations with the semantics and error texts of Go's `os` and `path/filepath`.

use std::collections::VecDeque;
use std::ffi::OsString;
use std::fmt;
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use super::error::AuthError;
use crate::crypto::fill_random;

/// Go `*fs.PathError` (or `*os.LinkError`): `subject` is the operation and its path(s).
pub(crate) struct PathError {
    subject: String,
    pub source: io::Error,
}

impl PathError {
    pub(crate) fn new(operation: &str, path: &Path, source: io::Error) -> Self {
        PathError {
            subject: format!("{operation} {}", path.display()),
            source,
        }
    }

    /// Go `fmt.Errorf("context: %w", err)`.
    pub fn context(self, context: &str) -> AuthError {
        AuthError::Io {
            message: format!("{context}: {self}"),
            source: Arc::new(self.source),
        }
    }
}

impl fmt::Display for PathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.subject, error_text(&self.source))
    }
}

impl From<PathError> for AuthError {
    fn from(error: PathError) -> Self {
        AuthError::Io {
            message: error.to_string(),
            source: Arc::new(error.source),
        }
    }
}

/// The system's message as Go words it: no "(os error N)", lowercase on Unix.
pub(crate) fn error_text(error: &io::Error) -> String {
    let text = error.to_string();
    let Some(code) = error.raw_os_error() else {
        return text;
    };
    let text = text
        .strip_suffix(&format!(" (os error {code})"))
        .unwrap_or(&text);
    let mut chars = text.chars();
    match (chars.next(), chars.clone().next()) {
        // Keep acronyms ("RPC struct is bad").
        (Some(first), second) if cfg!(unix) && !second.is_some_and(char::is_uppercase) => {
            format!("{}{}", first.to_ascii_lowercase(), chars.as_str())
        }
        _ => text.to_owned(),
    }
}

fn not_a_directory() -> io::Error {
    io::Error::new(io::ErrorKind::NotADirectory, "not a directory")
}

pub(crate) fn read_file(path: &Path) -> Result<Vec<u8>, PathError> {
    let mut file = File::open(path).map_err(|error| PathError::new("open", path, error))?;
    let mut data = Vec::new();
    file.read_to_end(&mut data)
        .map_err(|error| PathError::new("read", path, error))?;
    Ok(data)
}

pub(crate) fn lstat(path: &Path) -> Result<Metadata, PathError> {
    fs::symlink_metadata(path).map_err(|error| PathError::new("lstat", path, error))
}

/// Go `os.Remove`: a file, a symlink itself, or an empty directory.
pub(crate) fn remove(path: &Path) -> Result<(), PathError> {
    let Err(file_error) = fs::remove_file(path) else {
        return Ok(());
    };
    let Err(directory_error) = fs::remove_dir(path) else {
        return Ok(());
    };
    let error = if directory_error.kind() == io::ErrorKind::NotADirectory {
        file_error
    } else {
        directory_error
    };
    Err(PathError::new("remove", path, error))
}

/// Go `os.MkdirAll(path, 0o700)`.
pub(crate) fn mkdir_all(path: &Path) -> Result<(), PathError> {
    if let Ok(metadata) = fs::metadata(path) {
        return if metadata.is_dir() {
            Ok(())
        } else {
            Err(PathError::new("mkdir", path, not_a_directory()))
        };
    }
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        mkdir_all(parent)?;
    }
    #[cfg_attr(windows, allow(unused_mut))]
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(path).or_else(|error| {
        // Someone else may have created it meanwhile.
        match fs::symlink_metadata(path) {
            Ok(metadata) if metadata.is_dir() => Ok(()),
            _ => Err(PathError::new("mkdir", path, error)),
        }
    })
}

/// Opens with mode 0600 for files it creates.
pub(crate) fn open_private(path: &Path, options: &mut OpenOptions) -> Result<File, PathError> {
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(options, 0o600);
    options
        .open(path)
        .map_err(|error| PathError::new("open", path, error))
}

/// Go `file.Chmod(0o600)`. Windows modes only carry the read-only flag, unset on these files.
pub(crate) fn make_private(file: &File, path: &Path) -> Result<(), PathError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|error| PathError::new("chmod", path, error))?;
    }
    #[cfg(not(unix))]
    let _ = (file, path);
    Ok(())
}

/// Go `os.CreateTemp(directory, prefix + "*")`.
pub(crate) fn create_temp(
    directory: &Path,
    prefix: &OsString,
) -> Result<(File, PathBuf), PathError> {
    let mut attempt = 0;
    loop {
        let mut random = [0u8; 4];
        fill_random(&mut random);
        let mut name = prefix.clone();
        name.push(u32::from_ne_bytes(random).to_string());
        let path = directory.join(name);
        match open_private(
            &path,
            OpenOptions::new().read(true).write(true).create_new(true),
        ) {
            Ok(file) => return Ok((file, path)),
            Err(error) if error.source.kind() == io::ErrorKind::AlreadyExists => {
                attempt += 1;
                if attempt == 10_000 {
                    return Err(error);
                }
            }
            Err(error) => return Err(error),
        }
    }
}

pub(crate) fn write(file: &mut File, path: &Path, data: &[u8]) -> Result<(), PathError> {
    file.write_all(data)
        .map_err(|error| PathError::new("write", path, error))
}

pub(crate) fn sync(file: &File, path: &Path) -> Result<(), PathError> {
    file.sync_all()
        .map_err(|error| PathError::new("sync", path, error))
}

pub(crate) fn rename(from: &Path, to: &Path) -> Result<(), PathError> {
    fs::rename(from, to).map_err(|source| PathError {
        subject: format!("rename {} {}", from.display(), to.display()),
        source,
    })
}

/// Makes a rename inside `path` durable. Directories cannot be synced on Windows.
pub(crate) fn sync_directory(path: &Path) -> Result<(), PathError> {
    if cfg!(windows) {
        return Ok(());
    }
    let directory = File::open(path).map_err(|error| PathError::new("open", path, error))?;
    sync(&directory, path)
}

/// Go `filepath.Clean`.
pub(crate) fn clean(path: &Path) -> PathBuf {
    let mut cleaned = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => push_parent(&mut cleaned),
            other => cleaned.push(other),
        }
    }
    if cleaned.as_os_str().is_empty() {
        cleaned.push(".");
    }
    cleaned
}

fn push_parent(path: &mut PathBuf) {
    match path.components().next_back() {
        Some(Component::Normal(_)) => {
            path.pop();
        }
        Some(Component::RootDir) => {}
        _ => path.push(".."),
    }
}

/// Go `filepath.EvalSymlinks`: unlike `fs::canonicalize`, relative paths stay relative and
/// Windows paths get no `\\?\` prefix.
pub(crate) fn eval_symlinks(path: &Path) -> Result<PathBuf, EvalError> {
    let split = |path: &Path| -> Vec<OsString> {
        path.components()
            .map(|component| component.as_os_str().to_owned())
            .collect()
    };
    let mut pending: VecDeque<OsString> = split(path).into();
    let mut resolved = PathBuf::new();
    let mut links = 0;
    while let Some(name) = pending.pop_front() {
        match Path::new(&name).components().next() {
            Some(Component::Normal(_)) => {}
            Some(Component::ParentDir) => {
                push_parent(&mut resolved);
                continue;
            }
            Some(Component::CurDir) | None => continue,
            // A root or prefix restarts the path.
            Some(_) => {
                resolved.push(&name);
                continue;
            }
        }
        let parent = resolved.clone();
        resolved.push(&name);
        let metadata = lstat(&resolved).map_err(EvalError::Path)?;
        if metadata.is_symlink() {
            links += 1;
            if links > 255 {
                return Err(EvalError::TooManyLinks);
            }
            let target = fs::read_link(&resolved)
                .map_err(|error| EvalError::Path(PathError::new("readlink", &resolved, error)))?;
            for component in split(&target).into_iter().rev() {
                pending.push_front(component);
            }
            resolved = parent;
        } else if !metadata.is_dir() && !pending.is_empty() {
            return Err(EvalError::NotADirectory);
        }
    }
    Ok(clean(&resolved))
}

pub(crate) enum EvalError {
    Path(PathError),
    TooManyLinks,
    NotADirectory,
}

impl EvalError {
    pub fn context(self, context: &str) -> AuthError {
        match self {
            EvalError::Path(error) => error.context(context),
            EvalError::TooManyLinks => {
                AuthError::Message(format!("{context}: EvalSymlinks: too many links"))
            }
            EvalError::NotADirectory => {
                let source = not_a_directory();
                AuthError::Io {
                    message: format!("{context}: {}", error_text(&source)),
                    source: Arc::new(source),
                }
            }
        }
    }
}
