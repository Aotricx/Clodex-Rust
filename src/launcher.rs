//! Port of Go package `internal/launcher`: starts or reuses Clodex and runs the real Claude Code
//! process against its loopback Anthropic-compatible endpoint.

mod process;
mod proxy;
#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::fmt;
use std::io::{self, Read, Write};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::catalog::{self, Catalog, Resolution};
use crate::config;
use crate::model::{self, Selection};
use crate::util::{Cancel, go_quote};

pub use process::{ProcessError, look_path, spawn_command};
pub use proxy::{ERR_FOREIGN_LISTENER, ERR_PROXY_UNAVAILABLE, Health, ProbeContext, probe_health};

/// Deliberately non-secret. Claude Code requires a token in custom-base mode; Clodex
/// authenticates separately with Codex credentials.
pub const DUMMY_AUTH_TOKEN: &str = "clodex-loopback-dummy";

/// Covers tokenizer/handler construction after a worst-case live catalog fetch
/// ([`catalog::HTTP_TIMEOUT`]) so a spawned serve can fall back and bind instead of being
/// killed at the fetch deadline.
const CATALOG_READY_SLACK: Duration = Duration::from_secs(15);
const DEFAULT_PROBE_INTERVAL: Duration = Duration::from_millis(50);
const DEFAULT_READY_TIMEOUT: Duration =
    Duration::from_secs(catalog::HTTP_TIMEOUT.as_secs() + CATALOG_READY_SLACK.as_secs());

const CLAUDE_ENVIRONMENT_KEYS: [&str; 5] = [
    "ANTHROPIC_BASE_URL",
    "ANTHROPIC_AUTH_TOKEN",
    "ANTHROPIC_MODEL",
    "ANTHROPIC_SMALL_FAST_MODEL",
    "CLAUDE_CODE_AUTO_COMPACT_WINDOW",
];

/// Dropped so Claude Code uses the loopback HTTP backend and its context size.
const REMOVED_CLAUDE_ENVIRONMENT_KEYS: [&str; 9] = [
    "CLAUDE_CODE_MAX_CONTEXT_TOKENS",
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_UNIX_SOCKET",
    "CLAUDE_CODE_USE_ANTHROPIC_AWS",
    "CLAUDE_CODE_USE_ANTHROPIC_GOOGLE_CLOUD",
    "CLAUDE_CODE_USE_BEDROCK",
    "CLAUDE_CODE_USE_FOUNDRY",
    "CLAUDE_CODE_USE_MANTLE",
    "CLAUDE_CODE_USE_VERTEX",
];

/// Removes auto mode from the session, from the start mode and from the shift+tab cycle, and
/// leaves any other configured default mode.
const AUTO_MODE_OFF_SETTINGS: &str = r#"{"permissions":{"disableAutoMode":"disable"}}"#;

/// A launcher failure; Display is the Go error text.
#[derive(Debug, Clone)]
pub struct Error {
    message: String,
    kind: ErrorKind,
}

#[derive(Debug, Clone)]
enum ErrorKind {
    Other,
    ProxyUnavailable,
    ForeignListener,
    Canceled,
    DeadlineExceeded,
    Process(ProcessError),
}

impl Error {
    pub(crate) fn new(message: impl Into<String>) -> Error {
        Error {
            message: message.into(),
            kind: ErrorKind::Other,
        }
    }

    fn with_kind(message: impl Into<String>, kind: ErrorKind) -> Error {
        Error {
            message: message.into(),
            kind,
        }
    }

    pub(crate) fn canceled() -> Error {
        Error::with_kind("context canceled", ErrorKind::Canceled)
    }

    fn deadline_exceeded() -> Error {
        Error::with_kind("context deadline exceeded", ErrorKind::DeadlineExceeded)
    }

    /// Go `fmt.Errorf("context: %w", err)`.
    fn wrap(self, context: &str) -> Error {
        Error {
            message: format!("{context}: {}", self.message),
            kind: self.kind,
        }
    }

    /// Go `errors.Join(first, second)`.
    fn join(first: Error, second: Option<Error>) -> Error {
        match second {
            None => first,
            Some(second) => Error {
                message: format!("{}\n{}", first.message, second.message),
                kind: first.kind,
            },
        }
    }

    /// Go `errors.Is(err, ErrProxyUnavailable)`.
    pub fn is_proxy_unavailable(&self) -> bool {
        matches!(self.kind, ErrorKind::ProxyUnavailable)
    }

    /// Go `errors.Is(err, ErrForeignListener)`.
    pub fn is_foreign_listener(&self) -> bool {
        matches!(self.kind, ErrorKind::ForeignListener)
    }

    /// Go `errors.Is(err, context.Canceled)`.
    pub fn is_canceled(&self) -> bool {
        matches!(self.kind, ErrorKind::Canceled)
    }

    /// Go `errors.Is(err, context.DeadlineExceeded)`.
    pub fn is_deadline_exceeded(&self) -> bool {
        matches!(self.kind, ErrorKind::DeadlineExceeded)
    }

    /// The child process failure this error wraps, if any (Go `errors.As(err, *exec.ExitError)`
    /// and friends), so callers can preserve exit codes.
    pub fn process_error(&self) -> Option<&ProcessError> {
        match &self.kind {
            ErrorKind::Process(error) => Some(error),
            _ => None,
        }
    }

    /// The child's exit code when it exited normally with a failure.
    pub fn exit_code(&self) -> Option<i32> {
        self.process_error().and_then(ProcessError::exit_code)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Error {}

/// Launcher overrides and untouched Claude Code arguments.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Arguments {
    pub model: String,
    pub small_fast_model: String,
    pub claude_args: Vec<String>,
    model_override: bool,
    small_fast_override: bool,
}

/// Implemented by [`catalog::Manager`].
pub trait CatalogResolver: Send + Sync {
    fn resolve(&self, cancel: &Cancel) -> Result<Resolution, catalog::Error>;
}

impl CatalogResolver for catalog::Manager {
    fn resolve(&self, cancel: &Cancel) -> Result<Resolution, catalog::Error> {
        catalog::Manager::resolve(self, cancel)
    }
}

pub type SharedReader = Arc<Mutex<dyn Read + Send>>;
pub type SharedWriter = Arc<Mutex<dyn Write + Send>>;

/// A child's standard input. Go's nil reader is [`Input::Null`].
#[derive(Clone, Default)]
pub enum Input {
    /// The null device.
    #[default]
    Null,
    /// This process's own stdin (Go `os.Stdin`).
    Inherit,
    /// Copied into a pipe.
    Reader(SharedReader),
}

/// A child's standard output or error. Go's nil writer is [`Output::Null`].
#[derive(Clone, Default)]
pub enum Output {
    /// The null device.
    #[default]
    Null,
    /// This process's own stream (Go `os.Stdout` / `os.Stderr`).
    Inherit,
    /// Copied from a pipe.
    Writer(SharedWriter),
}

impl Input {
    #[cfg(test)]
    fn same(&self, other: &Input) -> bool {
        match (self, other) {
            (Input::Null, Input::Null) | (Input::Inherit, Input::Inherit) => true,
            (Input::Reader(a), Input::Reader(b)) => Arc::ptr_eq(a, b),
            _ => false,
        }
    }
}

impl Output {
    #[cfg(test)]
    fn same(&self, other: &Output) -> bool {
        match (self, other) {
            (Output::Null, Output::Null) | (Output::Inherit, Output::Inherit) => true,
            (Output::Writer(a), Output::Writer(b)) => Arc::ptr_eq(a, b),
            _ => false,
        }
    }

    /// Go `fmt.Fprintln(writer, line)`.
    fn println(&self, line: &str) {
        let text = format!("{line}\n");
        match self {
            Output::Null => {}
            Output::Inherit => {
                let _ = io::stderr().write_all(text.as_bytes());
            }
            Output::Writer(writer) => {
                if let Ok(mut writer) = writer.lock() {
                    let _ = writer.write_all(text.as_bytes());
                }
            }
        }
    }
}

impl fmt::Debug for Input {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Input::Null => "Null",
            Input::Inherit => "Inherit",
            Input::Reader(_) => "Reader",
        })
    }
}

impl fmt::Debug for Output {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Output::Null => "Null",
            Output::Inherit => "Inherit",
            Output::Writer(_) => "Writer",
        })
    }
}

/// One directly spawned executable. `args` excludes argv[0].
#[derive(Clone, Debug, Default)]
pub struct Command {
    pub path: String,
    pub args: Vec<String>,
    pub env: Vec<String>,
    pub stdin: Input,
    pub stdout: Output,
    pub stderr: Output,
    pub detach_process_group: bool,
}

/// The lifecycle surface required from a spawned child. `wait` and `kill` may run
/// concurrently from different threads.
pub trait Process: Send + Sync {
    fn wait(&self) -> Result<(), ProcessError>;
    /// Go `os.ErrProcessDone` is reported as `Ok`.
    fn kill(&self) -> Result<(), ProcessError>;
}

/// Starts one command. Proxy starts receive a never-cancelled token so a ready proxy may remain
/// reusable; Claude starts receive the caller's token, which kills the child when cancelled.
pub type SpawnFn = Arc<dyn Fn(&Cancel, Command) -> Result<Arc<dyn Process>, Error> + Send + Sync>;
/// Probes one exact health URL.
pub type ProbeFn = Arc<dyn Fn(&ProbeContext, &str) -> Result<Health, Error> + Send + Sync>;

/// Go `exec.LookPath`.
pub type LookPathFn = Arc<dyn Fn(&str) -> Result<String, String> + Send + Sync>;
/// Go `os.Executable`.
pub type ExecutableFn = Arc<dyn Fn() -> Result<String, String> + Send + Sync>;
/// Go `os.Environ`.
pub type EnvironFn = Arc<dyn Fn() -> Vec<String> + Send + Sync>;

/// Every external effect used by [`run`]. `None` selects the real one.
#[derive(Clone)]
pub struct Dependencies {
    pub catalog: Option<Arc<dyn CatalogResolver>>,
    pub look_path: Option<LookPathFn>,
    pub executable: Option<ExecutableFn>,
    pub spawn: Option<SpawnFn>,
    pub probe: Option<ProbeFn>,
    pub environ: Option<EnvironFn>,
    /// Go's nil default is this process's own stream: [`Input::Inherit`].
    pub stdin: Input,
    pub stdout: Output,
    pub stderr: Output,
}

impl Default for Dependencies {
    fn default() -> Dependencies {
        Dependencies {
            catalog: None,
            look_path: None,
            executable: None,
            spawn: None,
            probe: None,
            environ: None,
            stdin: Input::Inherit,
            stdout: Output::Inherit,
            stderr: Output::Inherit,
        }
    }
}

/// Configured defaults and bounded proxy-start timing. Zero values select the defaults.
#[derive(Clone, Default)]
pub struct Options {
    pub auth_store_id: String,
    pub port: i64,
    pub model: String,
    pub model_explicit: bool,
    pub small_fast_model: String,
    pub small_fast_model_explicit: bool,
    pub ready_timeout: Duration,
    pub probe_interval: Duration,
    pub dependencies: Dependencies,
}

/// Dependencies with every effect present.
struct Resolved {
    catalog: Arc<dyn CatalogResolver>,
    look_path: LookPathFn,
    executable: ExecutableFn,
    spawn: SpawnFn,
    probe: ProbeFn,
    environ: EnvironFn,
    stdin: Input,
    stdout: Output,
    stderr: Output,
}

/// Consumes launcher flags only before `--`. Everything following `--` is passed unchanged as
/// separate arguments to Claude Code.
pub fn parse(
    args: &[String],
    default_model: &str,
    default_small_fast_model: &str,
) -> Result<Arguments, Error> {
    let mut parsed = Arguments {
        model: default_model.to_owned(),
        small_fast_model: default_small_fast_model.to_owned(),
        ..Arguments::default()
    };
    let fail = |text: &str| Err(Error::new(format!("parse claude launcher: {text}")));
    if parsed.model.trim().is_empty() {
        return fail("default model must not be empty");
    }
    if parsed.small_fast_model.trim().is_empty() {
        return fail("default small-fast model must not be empty");
    }
    let mut index = 0;
    while index < args.len() {
        let argument = args[index].as_str();
        if argument == "--" {
            parsed.claude_args = args[index + 1..].to_vec();
            return Ok(parsed);
        }
        if let Some(value) = argument.strip_prefix("--model=") {
            if value.is_empty() {
                return fail("--model must not be empty");
            }
            parsed.model = value.to_owned();
            parsed.model_override = true;
        } else if let Some(value) = argument.strip_prefix("--small-fast-model=") {
            if value.is_empty() {
                return fail("--small-fast-model must not be empty");
            }
            parsed.small_fast_model = value.to_owned();
            parsed.small_fast_override = true;
        } else if argument == "--model" || argument == "--small-fast-model" {
            index += 1;
            let Some(value) = args.get(index) else {
                return fail(&format!("{argument} requires a value"));
            };
            if value.is_empty() {
                return fail(&format!("{argument} must not be empty"));
            }
            if argument == "--model" {
                parsed.model.clone_from(value);
                parsed.model_override = true;
            } else {
                parsed.small_fast_model.clone_from(value);
                parsed.small_fast_override = true;
            }
        } else {
            return fail(&format!(
                "Claude arguments must follow --; unexpected {}",
                go_quote(argument)
            ));
        }
        index += 1;
    }
    Ok(parsed)
}

/// Resolves launcher models, ensures a healthy loopback proxy, and waits for Claude Code. Child
/// exit failures stay attached ([`Error::process_error`]) so callers can preserve exit codes
/// and signal information.
pub fn run(cancel: &Cancel, args: &[String], options: Options) -> Result<(), Error> {
    cancel.check().map_err(|_| Error::canceled())?;
    let options = normalize_options(options)?;
    let dependencies = normalize_dependencies(&options.dependencies)?;
    let parsed = parse(args, &options.model, &options.small_fast_model)?;

    let resolution = dependencies.catalog.resolve(cancel).map_err(|e| {
        Error::with_kind(
            format!("run Claude Code: resolve model catalog: {e}"),
            if e.is_canceled() {
                ErrorKind::Canceled
            } else {
                ErrorKind::Other
            },
        )
    })?;
    let main_selection = resolve_launcher_model(
        &resolution.catalog,
        &parsed.model,
        &options.model,
        options.model_explicit,
        parsed.model_override,
    )
    .map_err(|e| Error::new(format!("run Claude Code: resolve main model: {e}")))?;
    let small_selection = resolve_launcher_model(
        &resolution.catalog,
        &parsed.small_fast_model,
        &options.small_fast_model,
        options.small_fast_model_explicit,
        parsed.small_fast_override,
    )
    .map_err(|e| Error::new(format!("run Claude Code: resolve small-fast model: {e}")))?;
    if main_selection.model.context_window <= 0 {
        return Err(Error::new(format!(
            "run Claude Code: model {} has invalid context window {}",
            go_quote(&main_selection.model.slug),
            main_selection.model.context_window
        )));
    }

    let claude_path = (dependencies.look_path)("claude")
        .map_err(|e| Error::new(format!("run Claude Code: find claude executable: {e}")))?;
    if claude_path.trim().is_empty() {
        return Err(Error::new(
            "run Claude Code: claude executable lookup returned an empty path",
        ));
    }

    let base_url = format!("http://127.0.0.1:{}", options.port);
    let health_url = format!("{base_url}/healthz");
    let base_environment = (dependencies.environ)();
    // Current Claude Code strips native [1m] markers itself. Clodex therefore launches with
    // canonical GPT ids plus [1m] and still accepts anthropic-prefixed carriers from older
    // pickers and /v1/models twins.
    let context_window = main_selection.model.context_window.to_string();
    let overrides = HashMap::from([
        ("ANTHROPIC_BASE_URL", base_url.clone()),
        ("ANTHROPIC_AUTH_TOKEN", DUMMY_AUTH_TOKEN.to_owned()),
        ("ANTHROPIC_MODEL", main_selection.launcher_id()),
        ("ANTHROPIC_SMALL_FAST_MODEL", small_selection.launcher_id()),
        ("CLAUDE_CODE_AUTO_COMPACT_WINDOW", context_window),
    ]);
    let claude_environment = replace_environment(&base_environment, &overrides);

    proxy::ensure_proxy(
        cancel,
        &health_url,
        &base_environment,
        &options,
        &dependencies,
    )?;
    let (claude_args, notice) = with_auto_mode_off(&parsed.claude_args);
    if !notice.is_empty() {
        dependencies.stderr.println(notice);
    }
    let process = (dependencies.spawn)(
        cancel,
        Command {
            path: claude_path,
            args: claude_args,
            env: claude_environment,
            stdin: dependencies.stdin.clone(),
            stdout: dependencies.stdout.clone(),
            stderr: dependencies.stderr.clone(),
            detach_process_group: false,
        },
    )
    .map_err(|e| e.wrap("run Claude Code: start claude"))?;
    process.wait().map_err(|e| {
        Error::with_kind(
            format!("run Claude Code: claude exited: {e}"),
            ErrorKind::Process(e),
        )
    })
}

fn normalize_options(mut options: Options) -> Result<Options, Error> {
    let defaults = config::defaults();
    if options.port == 0 {
        options.port = i64::from(defaults.port);
    }
    if options.model.is_empty() {
        options.model.clone_from(&defaults.model);
    }
    options.model_explicit = options.model_explicit || options.model != defaults.model;
    if options.small_fast_model.is_empty() {
        options
            .small_fast_model
            .clone_from(&defaults.small_fast_model);
    }
    options.small_fast_model_explicit =
        options.small_fast_model_explicit || options.small_fast_model != defaults.small_fast_model;
    if options.ready_timeout.is_zero() {
        options.ready_timeout = DEFAULT_READY_TIMEOUT;
    }
    if options.probe_interval.is_zero() {
        options.probe_interval = DEFAULT_PROBE_INTERVAL;
    }
    if !(1..=65535).contains(&options.port) {
        return Err(Error::new(format!(
            "run Claude Code: port must be between 1 and 65535, got {}",
            options.port
        )));
    }
    Ok(options)
}

fn resolve_launcher_model(
    cat: &Catalog,
    id: &str,
    default_id: &str,
    explicit: bool,
    override_: bool,
) -> Result<Selection, model::Error> {
    let resolved = model::resolve_configured_default(cat, default_id, explicit)?;
    let id = if override_ { id } else { resolved.as_str() };
    model::resolve(cat, id, &resolved, 0)
}

fn normalize_dependencies(dependencies: &Dependencies) -> Result<Resolved, Error> {
    let Some(catalog) = dependencies.catalog.clone() else {
        return Err(Error::new("run Claude Code: catalog resolver is required"));
    };
    Ok(Resolved {
        catalog,
        look_path: dependencies
            .look_path
            .clone()
            .unwrap_or_else(|| Arc::new(|name: &str| look_path(name))),
        executable: dependencies.executable.clone().unwrap_or_else(|| {
            Arc::new(|| {
                std::env::current_exe()
                    .map(|path| path.to_string_lossy().into_owned())
                    .map_err(|e| e.to_string())
            })
        }),
        spawn: dependencies
            .spawn
            .clone()
            .unwrap_or_else(|| Arc::new(spawn_command)),
        probe: dependencies
            .probe
            .clone()
            .unwrap_or_else(|| Arc::new(probe_health)),
        environ: dependencies.environ.clone().unwrap_or_else(|| {
            Arc::new(|| {
                std::env::vars_os()
                    .map(|(key, value)| {
                        format!("{}={}", key.to_string_lossy(), value.to_string_lossy())
                    })
                    .collect()
            })
        }),
        stdin: dependencies.stdin.clone(),
        stdout: dependencies.stdout.clone(),
        stderr: dependencies.stderr.clone(),
    })
}

/// Turns Claude Code's auto permission mode off unless the user chose a permission mode.
/// Auto mode's safety checks run on Anthropic's servers or fall back to Claude-model classifier
/// requests; a GPT backend can honestly provide neither, and Claude Code blocks the first
/// checked action with a gateway-billing dialog. Starting without auto mode keeps every action
/// on Claude Code's own permission rules instead of an unchecked mode.
///
/// A second --settings replaces the first, so when the user passes their own settings the
/// launcher asks for the default mode instead of overriding them.
fn with_auto_mode_off(claude_args: &[String]) -> (Vec<String>, &'static str) {
    let mut user_settings = false;
    for argument in claude_args {
        if argument == "--" {
            break;
        }
        let name = argument
            .split_once('=')
            .map_or(argument.as_str(), |(name, _)| name);
        match name {
            "--permission-mode" | "--dangerously-skip-permissions" => {
                return (claude_args.to_vec(), "");
            }
            "--settings" => user_settings = true,
            _ => {}
        }
    }
    let (injected, notice) = if user_settings {
        (
            ["--permission-mode", "default"],
            "clodex: starting in the default permission mode: auto mode's safety checks need a Claude model. Pass -- --permission-mode <mode> to choose.",
        )
    } else {
        (
            ["--settings", AUTO_MODE_OFF_SETTINGS],
            "clodex: auto mode is off: its safety checks need a Claude model. Pass -- --permission-mode auto to use it anyway.",
        )
    };
    let mut args: Vec<String> = injected.iter().map(|s| (*s).to_owned()).collect();
    args.extend_from_slice(claude_args);
    (args, notice)
}

fn replace_environment(environment: &[String], overrides: &HashMap<&str, String>) -> Vec<String> {
    let mut result = Vec::with_capacity(environment.len() + CLAUDE_ENVIRONMENT_KEYS.len() + 1);
    let mut has_proxy = false;
    for entry in environment {
        if let Some((key, value)) = entry.split_once('=') {
            if is_claude_environment_key(key) {
                continue;
            }
            if is_http_proxy_key(key) && !value.is_empty() {
                has_proxy = true;
            }
        }
        result.push(entry.clone());
    }
    for key in CLAUDE_ENVIRONMENT_KEYS {
        let value = overrides.get(key).map_or("", String::as_str);
        result.push(format!("{key}={value}"));
    }
    if has_proxy {
        ensure_loopback_no_proxy(&mut result);
    }
    result
}

fn is_http_proxy_key(key: &str) -> bool {
    equal_fold(key, "HTTP_PROXY") || equal_fold(key, "HTTPS_PROXY")
}

/// Go `strings.EqualFold` against an ASCII `target`: besides ASCII case, the Kelvin sign folds
/// to K and the long s to S.
fn equal_fold(key: &str, target: &str) -> bool {
    let fold = |c: char| match c {
        '\u{212a}' => 'K',
        '\u{17f}' => 'S',
        c => c.to_ascii_uppercase(),
    };
    key.chars().map(fold).eq(target.chars().map(fold))
}

fn ensure_loopback_no_proxy(environment: &mut Vec<String>) {
    let mut found = false;
    for entry in environment.iter_mut() {
        let Some((key, value)) = entry.split_once('=') else {
            continue;
        };
        if !equal_fold(key, "NO_PROXY") {
            continue;
        }
        // Clients may prefer different casing when both variants are present.
        *entry = format!("{key}={}", merge_loopback_no_proxy(value));
        found = true;
    }
    if !found {
        environment.push(format!("NO_PROXY={}", merge_loopback_no_proxy("")));
    }
}

fn merge_loopback_no_proxy(existing: &str) -> String {
    let mut seen = std::collections::HashSet::new();
    let mut kept = Vec::new();
    for part in existing
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|part| !part.is_empty())
    {
        if seen.insert(part.to_lowercase()) {
            kept.push(part.to_owned());
        }
    }
    for host in ["127.0.0.1", "localhost"] {
        if !seen.contains(host) {
            kept.push(host.to_owned());
        }
    }
    kept.join(",")
}

fn is_claude_environment_key(key: &str) -> bool {
    CLAUDE_ENVIRONMENT_KEYS
        .iter()
        .chain(&REMOVED_CLAUDE_ENVIRONMENT_KEYS)
        .any(|target| equal_fold(key, target))
}
