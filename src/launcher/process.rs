//! Spawning real child processes (Go `os/exec`).

use std::fmt;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ExitStatus, Stdio};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use super::{Command, Error, Input, Output, Process};
use crate::auth::fsutil::error_text;
use crate::util::{Cancel, go_quote};

/// How a child process ended badly (Go `*exec.ExitError` or another `Wait` error).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProcessError {
    Exit(ExitStatus),
    Other(String),
}

impl ProcessError {
    /// The exit code of a normal, failed exit (Go `ExitError.ExitCode()` when not signalled).
    pub fn exit_code(&self) -> Option<i32> {
        match self {
            ProcessError::Exit(status) => status.code(),
            ProcessError::Other(_) => None,
        }
    }
}

impl fmt::Display for ProcessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProcessError::Other(message) => f.write_str(message),
            ProcessError::Exit(status) => {
                if let Some(code) = status.code() {
                    return write!(f, "exit status {code}");
                }
                #[cfg(unix)]
                {
                    use std::os::unix::process::ExitStatusExt;
                    if let Some(signal) = status.signal() {
                        return write!(f, "signal: {}", signal_name(signal));
                    }
                }
                write!(f, "{status}")
            }
        }
    }
}

impl std::error::Error for ProcessError {}

/// Go `syscall.Signal.String()` for the signals a child commonly dies of.
#[cfg(unix)]
fn signal_name(signal: i32) -> String {
    match signal {
        1 => "hangup".into(),
        2 => "interrupt".into(),
        3 => "quit".into(),
        4 => "illegal instruction".into(),
        6 => "abort trap".into(),
        8 => "floating point exception".into(),
        9 => "killed".into(),
        11 => "segmentation fault".into(),
        13 => "broken pipe".into(),
        14 => "alarm clock".into(),
        15 => "terminated".into(),
        other => format!("signal {other}"),
    }
}

/// Stops this process's standard handles from leaking into every child.
///
/// Rust spawns with `bInheritHandles`, so a child inherits every inheritable handle, not just the
/// ones it was given. When the caller's stdout is a pipe, the detached `clodex serve` would hold
/// its write end and the caller (a script capturing `clodex claude` output) would wait forever.
/// Go limits inheritance with `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`; clearing the flag here gets the
/// same result, since `Stdio::inherit` hands a child its own inheritable duplicate.
#[cfg(windows)]
pub(super) fn std_handles_not_inheritable() {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetStdHandle(id: u32) -> isize;
        fn SetHandleInformation(handle: isize, mask: u32, flags: u32) -> i32;
    }
    const HANDLE_FLAG_INHERIT: u32 = 1;
    // STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE as u32 (-10, -11, -12).
    for id in [0xFFFF_FFF6u32, 0xFFFF_FFF5, 0xFFFF_FFF4] {
        // SAFETY: plain Win32 calls; a null or invalid handle makes them fail harmlessly.
        unsafe {
            let handle = GetStdHandle(id);
            if handle != 0 && handle != -1 {
                SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0);
            }
        }
    }
}

/// The process-group setting a detached child gets: a new process group (`setpgid(0, 0)`) on
/// Unix, `CREATE_NEW_PROCESS_GROUP` on Windows. `None` when not detached.
pub(super) fn process_group(detach: bool) -> Option<u32> {
    if !detach {
        return None;
    }
    if cfg!(windows) {
        Some(0x0000_0200)
    } else {
        Some(0)
    }
}

/// A real child. `wait` polls so that `kill` can run concurrently.
struct CommandProcess {
    child: Mutex<Child>,
    outcome: Mutex<Option<Result<(), ProcessError>>>,
    copiers: Mutex<Vec<JoinHandle<()>>>,
    /// Cancelled once the child has been waited for; stops the cancellation watcher.
    done: Cancel,
}

impl Process for CommandProcess {
    fn wait(&self) -> Result<(), ProcessError> {
        loop {
            if let Some(outcome) = self
                .outcome
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
            {
                return outcome;
            }
            let status = self
                .child
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .try_wait();
            let outcome = match status {
                Ok(None) => {
                    thread::sleep(Duration::from_millis(5));
                    continue;
                }
                Ok(Some(status)) if status.success() => Ok(()),
                Ok(Some(status)) => Err(ProcessError::Exit(status)),
                Err(error) => Err(ProcessError::Other(error.to_string())),
            };
            let copiers =
                std::mem::take(&mut *self.copiers.lock().unwrap_or_else(PoisonError::into_inner));
            for copier in copiers {
                let _ = copier.join();
            }
            self.done.cancel();
            *self.outcome.lock().unwrap_or_else(PoisonError::into_inner) = Some(outcome.clone());
            return outcome;
        }
    }

    fn kill(&self) -> Result<(), ProcessError> {
        let mut child = self.child.lock().unwrap_or_else(PoisonError::into_inner);
        if matches!(child.try_wait(), Ok(Some(_))) {
            return Ok(());
        }
        child
            .kill()
            .map_err(|error| ProcessError::Other(error_text(&error)))
    }
}

/// Go `exec.CommandContext(...).Start()`: starts `command` and kills it when `cancel` fires
/// before it exits.
pub fn spawn_command(cancel: &Cancel, command: Command) -> Result<Arc<dyn Process>, Error> {
    if command.path.trim().is_empty() {
        return Err(Error::new("spawn command: executable path is required"));
    }
    cancel.check().map_err(|_| Error::canceled())?;
    #[cfg(windows)]
    std_handles_not_inheritable();
    let mut child = std::process::Command::new(&command.path);
    child.args(&command.args).env_clear();
    // Go os/exec.addCriticalEnv preserves SYSTEMROOT for Winsock and
    // other system DLLs. An explicit value (even empty) takes precedence.
    #[cfg(windows)]
    if let Some(root) = std::env::var_os("SYSTEMROOT") {
        child.env("SYSTEMROOT", root);
    }
    for entry in &command.env {
        // Go passes entries verbatim; entries without '=' cannot be expressed here.
        if let Some((key, value)) = entry.split_once('=')
            && !key.is_empty()
        {
            child.env(key, value);
        }
    }
    child.stdin(match &command.stdin {
        Input::Null => Stdio::null(),
        Input::Inherit => Stdio::inherit(),
        Input::Reader(_) => Stdio::piped(),
    });
    child.stdout(output_stdio(&command.stdout));
    child.stderr(output_stdio(&command.stderr));
    if let Some(group) = process_group(command.detach_process_group) {
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            child.process_group(group as i32);
        }
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            child.creation_flags(group);
        }
    }
    let mut spawned = child.spawn().map_err(|error| {
        Error::new(format!(
            "fork/exec {}: {}",
            command.path,
            error_text(&error)
        ))
    })?;

    let mut copiers = Vec::new();
    if let (Input::Reader(reader), Some(stdin)) = (&command.stdin, spawned.stdin.take()) {
        let reader = Arc::clone(reader);
        // Not joined: like Go, a reader that never ends must not block Wait forever.
        thread::spawn(move || copy_input(&reader, stdin));
    }
    if let (Output::Writer(writer), Some(stdout)) = (&command.stdout, spawned.stdout.take()) {
        let writer = Arc::clone(writer);
        copiers.push(thread::spawn(move || copy_output(stdout, &writer)));
    }
    if let (Output::Writer(writer), Some(stderr)) = (&command.stderr, spawned.stderr.take()) {
        let writer = Arc::clone(writer);
        copiers.push(thread::spawn(move || copy_output(stderr, &writer)));
    }
    let process = Arc::new(CommandProcess {
        child: Mutex::new(spawned),
        outcome: Mutex::new(None),
        copiers: Mutex::new(copiers),
        done: Cancel::new(),
    });
    let watch = cancel.child();
    let finished = process.done.clone();
    {
        // Wake the watcher when the child finishes, without cancelling the caller.
        let watch = watch.clone();
        let finished = finished.clone();
        thread::spawn(move || {
            finished.wait();
            watch.cancel();
        });
    }
    let watched = Arc::clone(&process);
    let outer = cancel.clone();
    thread::spawn(move || {
        watch.wait();
        if outer.is_cancelled() && !finished.is_cancelled() {
            let _ = watched.kill();
        }
    });
    Ok(process)
}

fn output_stdio(output: &Output) -> Stdio {
    match output {
        Output::Null => Stdio::null(),
        Output::Inherit => Stdio::inherit(),
        Output::Writer(_) => Stdio::piped(),
    }
}

fn copy_input(reader: &Mutex<dyn Read + Send>, mut stdin: ChildStdin) {
    let mut buffer = [0u8; 8192];
    loop {
        let read = reader
            .lock()
            .map(|mut reader| reader.read(&mut buffer))
            .unwrap_or(Ok(0));
        match read {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                if stdin.write_all(&buffer[..n]).is_err() {
                    return;
                }
            }
        }
    }
}

fn copy_output(mut source: impl Read, writer: &Mutex<dyn Write + Send>) {
    let mut buffer = [0u8; 8192];
    loop {
        match source.read(&mut buffer) {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                if let Ok(mut writer) = writer.lock() {
                    let _ = writer.write_all(&buffer[..n]);
                }
            }
        }
    }
}

/// Go `exec.LookPath`: `name` itself when it contains a separator, else the first executable
/// match in `PATH`. Matches relative to the current directory are refused, as in Go.
pub fn look_path(name: &str) -> Result<String, String> {
    let not_found = || {
        format!(
            "exec: {}: executable file not found in {}",
            go_quote(name),
            if cfg!(windows) { "%PATH%" } else { "$PATH" }
        )
    };
    if name.contains('/') || (cfg!(windows) && name.contains('\\')) {
        return match find_executable(Path::new(name)) {
            Ok(found) => Ok(found.to_string_lossy().into_owned()),
            Err(error) => Err(format!("exec: {}: {error}", go_quote(name))),
        };
    }
    let path = std::env::var_os("PATH").unwrap_or_default();
    for directory in std::env::split_paths(&path) {
        let directory = if directory.as_os_str().is_empty() {
            PathBuf::from(".")
        } else {
            directory
        };
        if let Ok(found) = find_executable(&directory.join(name)) {
            if !found.is_absolute() {
                return Err(format!(
                    "exec: {}: cannot run executable found relative to current directory",
                    go_quote(&found.to_string_lossy())
                ));
            }
            return Ok(found.to_string_lossy().into_owned());
        }
    }
    Err(not_found())
}

#[cfg(unix)]
fn find_executable(path: &Path) -> Result<PathBuf, String> {
    use std::os::unix::fs::PermissionsExt;
    let metadata = std::fs::metadata(path).map_err(|e| error_text(&e))?;
    if metadata.is_dir() {
        return Err("is a directory".into());
    }
    if metadata.permissions().mode() & 0o111 == 0 {
        return Err(error_text(&std::io::Error::from_raw_os_error(13)));
    }
    Ok(path.to_path_buf())
}

#[cfg(windows)]
fn find_executable(path: &Path) -> Result<PathBuf, String> {
    let extensions = std::env::var("PATHEXT").unwrap_or_else(|_| ".com;.exe;.bat;.cmd".into());
    let has_extension = path.extension().is_some();
    let candidates = std::iter::once(path.to_path_buf())
        .filter(|_| has_extension)
        .chain(
            extensions
                .split(';')
                .filter(|e| !e.is_empty())
                .map(|extension| {
                    let mut candidate = path.as_os_str().to_owned();
                    candidate.push(extension);
                    PathBuf::from(candidate)
                }),
        );
    for candidate in candidates {
        if std::fs::metadata(&candidate).is_ok_and(|m| m.is_file()) {
            return Ok(candidate);
        }
    }
    Err(if has_extension {
        "file does not exist"
    } else {
        "executable file not found in %PATH%"
    }
    .to_owned())
}
