//! Port of Go package `internal/config`: loads and validates Clodex runtime
//! configuration.

use std::fmt;
use std::time::Duration;

use crate::util::{format_duration_nanos, go_quote, parse_duration};

/// The complete configuration for the Clodex proxy. Values returned by
/// [`load_serve`] are validated, so the narrower integer types always fit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub port: u16,
    pub model: String,
    pub model_explicit: bool,
    pub small_fast_model: String,
    pub small_fast_model_explicit: bool,
    pub debug_wire: bool,
    pub empty_completion_retries: u32,
    pub transient_retries: u32,
    pub retry_base_delay: Duration,
    pub retry_max_delay: Duration,
    pub global_retry_budget: u32,
    pub retry_budget_window: Duration,
    pub circuit_failure_threshold: u32,
    pub circuit_cooldown: Duration,
}

/// Returns the default Clodex configuration.
pub fn defaults() -> Config {
    Config {
        port: 8484,
        model: "gpt-6.2-sol".to_owned(),
        model_explicit: false,
        small_fast_model: "gpt-6-luna:low".to_owned(),
        small_fast_model_explicit: false,
        debug_wire: false,
        empty_completion_retries: 10,
        transient_retries: 3,
        retry_base_delay: Duration::from_millis(250),
        retry_max_delay: Duration::from_secs(5),
        global_retry_budget: 100,
        retry_budget_window: Duration::from_secs(60),
        circuit_failure_threshold: 8,
        circuit_cooldown: Duration::from_secs(30),
    }
}

impl Default for Config {
    fn default() -> Self {
        defaults()
    }
}

impl Config {
    /// Returns the fixed loopback listen address.
    pub fn listen_addr(&self) -> String {
        format!("127.0.0.1:{}", self.port)
    }
}

/// A configuration error. `Help` corresponds to Go's `flag.ErrHelp` (wrapped
/// with the usage text); every other failure carries Go's exact message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    /// `--help`/`-h` was requested; the message is the trimmed usage text.
    Help { usage: String },
    /// Any other invalid environment value, argument, or setting.
    Invalid(String),
}

impl ConfigError {
    /// Reports whether this is the help request (Go: `errors.Is(err, flag.ErrHelp)`).
    pub fn is_help(&self) -> bool {
        matches!(self, ConfigError::Help { .. })
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfigError::Help { usage } if usage.is_empty() => f.write_str("flag: help requested"),
            ConfigError::Help { usage } => f.write_str(usage),
            ConfigError::Invalid(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for ConfigError {}

fn invalid(message: impl Into<String>) -> ConfigError {
    ConfigError::Invalid(message.into())
}

/// Looks up a process environment variable (Go: `os.LookupEnv`).
pub fn os_lookup_env(key: &str) -> Option<String> {
    std::env::var_os(key).map(|value| value.to_string_lossy().into_owned())
}

/// Unvalidated configuration with Go's integer and duration ranges, so
/// out-of-range values can be reported exactly as Go reports them.
struct RawConfig {
    port: i64,
    model: String,
    model_explicit: bool,
    small_fast_model: String,
    small_fast_model_explicit: bool,
    debug_wire: bool,
    empty_completion_retries: i64,
    transient_retries: i64,
    retry_base_delay: i64,
    retry_max_delay: i64,
    global_retry_budget: i64,
    retry_budget_window: i64,
    circuit_failure_threshold: i64,
    circuit_cooldown: i64,
}

const NANOS_PER_SECOND: i64 = 1_000_000_000;
const NANOS_PER_MINUTE: i64 = 60 * NANOS_PER_SECOND;
const NANOS_PER_HOUR: i64 = 60 * NANOS_PER_MINUTE;

impl RawConfig {
    fn from_defaults() -> Self {
        let d = defaults();
        RawConfig {
            port: d.port.into(),
            model: d.model,
            model_explicit: d.model_explicit,
            small_fast_model: d.small_fast_model,
            small_fast_model_explicit: d.small_fast_model_explicit,
            debug_wire: d.debug_wire,
            empty_completion_retries: d.empty_completion_retries.into(),
            transient_retries: d.transient_retries.into(),
            retry_base_delay: nanos(d.retry_base_delay),
            retry_max_delay: nanos(d.retry_max_delay),
            global_retry_budget: d.global_retry_budget.into(),
            retry_budget_window: nanos(d.retry_budget_window),
            circuit_failure_threshold: d.circuit_failure_threshold.into(),
            circuit_cooldown: nanos(d.circuit_cooldown),
        }
    }

    fn validate(&self) -> Result<(), ConfigError> {
        let dur = |n: i64| format_duration_nanos(n);
        if self.port < 1 || self.port > 65535 {
            return Err(invalid(format!(
                "port must be between 1 and 65535, got {}",
                self.port
            )));
        }
        if self.model.trim().is_empty() {
            return Err(invalid("model must not be empty"));
        }
        if self.small_fast_model.trim().is_empty() {
            return Err(invalid("small fast model must not be empty"));
        }
        if self.empty_completion_retries < 0 || self.empty_completion_retries > 100 {
            return Err(invalid(format!(
                "empty completion retries must be between 0 and 100, got {}",
                self.empty_completion_retries
            )));
        }
        if self.transient_retries < 0 || self.transient_retries > 10 {
            return Err(invalid(format!(
                "transient retries must be between 0 and 10, got {}",
                self.transient_retries
            )));
        }
        if self.retry_base_delay <= 0 {
            return Err(invalid(format!(
                "retry base delay must be greater than zero, got {}",
                dur(self.retry_base_delay)
            )));
        }
        if self.retry_base_delay > self.retry_max_delay {
            return Err(invalid(format!(
                "retry base delay {} must not exceed retry max delay {}",
                dur(self.retry_base_delay),
                dur(self.retry_max_delay)
            )));
        }
        if self.retry_max_delay > NANOS_PER_MINUTE {
            return Err(invalid(format!(
                "retry max delay must not exceed 1m, got {}",
                dur(self.retry_max_delay)
            )));
        }
        if self.global_retry_budget < 1 || self.global_retry_budget > 10000 {
            return Err(invalid(format!(
                "global retry budget must be between 1 and 10000, got {}",
                self.global_retry_budget
            )));
        }
        if self.retry_budget_window < NANOS_PER_SECOND || self.retry_budget_window > NANOS_PER_HOUR
        {
            return Err(invalid(format!(
                "retry budget window must be between 1s and 1h, got {}",
                dur(self.retry_budget_window)
            )));
        }
        if self.circuit_failure_threshold < 1 || self.circuit_failure_threshold > 100 {
            return Err(invalid(format!(
                "circuit failure threshold must be between 1 and 100, got {}",
                self.circuit_failure_threshold
            )));
        }
        if self.circuit_cooldown < NANOS_PER_SECOND || self.circuit_cooldown > 10 * NANOS_PER_MINUTE
        {
            return Err(invalid(format!(
                "circuit cooldown must be between 1s and 10m, got {}",
                dur(self.circuit_cooldown)
            )));
        }
        Ok(())
    }

    /// Converts validated values; every range was checked by `validate`.
    fn into_config(self) -> Config {
        let int = |v: i64| u32::try_from(v).unwrap_or(u32::MAX);
        let dur = |v: i64| Duration::from_nanos(u64::try_from(v).unwrap_or(0));
        Config {
            port: u16::try_from(self.port).unwrap_or(u16::MAX),
            model: self.model,
            model_explicit: self.model_explicit,
            small_fast_model: self.small_fast_model,
            small_fast_model_explicit: self.small_fast_model_explicit,
            debug_wire: self.debug_wire,
            empty_completion_retries: int(self.empty_completion_retries),
            transient_retries: int(self.transient_retries),
            retry_base_delay: dur(self.retry_base_delay),
            retry_max_delay: dur(self.retry_max_delay),
            global_retry_budget: int(self.global_retry_budget),
            retry_budget_window: dur(self.retry_budget_window),
            circuit_failure_threshold: int(self.circuit_failure_threshold),
            circuit_cooldown: dur(self.circuit_cooldown),
        }
    }
}

fn nanos(d: Duration) -> i64 {
    crate::util::duration_to_nanos(d)
}

/// Loads serve configuration with command-line values taking precedence over
/// environment values and defaults.
pub fn load_serve<A, F>(args: &[A], lookup_env: F) -> Result<Config, ConfigError>
where
    A: AsRef<str>,
    F: Fn(&str) -> Option<String>,
{
    let mut cfg = RawConfig::from_defaults();

    if let Some(value) = env_int(&lookup_env, "CLODEX_PORT")? {
        cfg.port = value;
    }
    if let Some(value) = lookup_env("CLODEX_MODEL") {
        cfg.model = value.trim().to_owned();
        cfg.model_explicit = true;
        if cfg.model.is_empty() {
            return Err(invalid("CLODEX_MODEL: model must not be empty"));
        }
    }
    if let Some(value) = lookup_env("CLODEX_SMALL_FAST_MODEL") {
        cfg.small_fast_model = value.trim().to_owned();
        cfg.small_fast_model_explicit = true;
        if cfg.small_fast_model.is_empty() {
            return Err(invalid(
                "CLODEX_SMALL_FAST_MODEL: small fast model must not be empty",
            ));
        }
    }
    if let Some(value) = env_bool(&lookup_env, "CLODEX_DEBUG_WIRE")? {
        cfg.debug_wire = value;
    }
    if let Some(value) = env_int(&lookup_env, "CLODEX_EMPTY_RETRIES")? {
        cfg.empty_completion_retries = value;
    }
    if let Some(value) = env_int(&lookup_env, "CLODEX_TRANSIENT_RETRIES")? {
        cfg.transient_retries = value;
    }
    if let Some(value) = env_duration(&lookup_env, "CLODEX_RETRY_BASE_DELAY")? {
        cfg.retry_base_delay = value;
    }
    if let Some(value) = env_duration(&lookup_env, "CLODEX_RETRY_MAX_DELAY")? {
        cfg.retry_max_delay = value;
    }
    if let Some(value) = env_int(&lookup_env, "CLODEX_GLOBAL_RETRY_BUDGET")? {
        cfg.global_retry_budget = value;
    }
    if let Some(value) = env_duration(&lookup_env, "CLODEX_RETRY_BUDGET_WINDOW")? {
        cfg.retry_budget_window = value;
    }
    if let Some(value) = env_int(&lookup_env, "CLODEX_CIRCUIT_FAILURES")? {
        cfg.circuit_failure_threshold = value;
    }
    if let Some(value) = env_duration(&lookup_env, "CLODEX_CIRCUIT_COOLDOWN")? {
        cfg.circuit_cooldown = value;
    }

    let positional = parse_serve_flags(args, &mut cfg)?;
    if !positional.is_empty() {
        return Err(invalid(format!(
            "unexpected positional arguments: {}",
            positional.join(" ")
        )));
    }
    cfg.validate()?;
    Ok(cfg.into_config())
}

/// Usage text Go's flag package prints for the serve flag set
/// (`flags.Usage` followed by `PrintDefaults`), trimmed.
fn serve_usage(default_port: i64, default_debug_wire: bool) -> String {
    let mut usage = String::from("Usage: clodex serve [--port N] [--debug-wire]\n");
    // PrintDefaults lists flags sorted by name.
    usage.push_str("  -debug-wire\n    \tsave all wire dumps (may include private content)");
    if default_debug_wire {
        usage.push_str(" (default true)");
    }
    usage.push('\n');
    usage.push_str("  -port value\n    \tloopback listen port");
    if default_port != 0 {
        usage.push_str(&format!(" (default {default_port})"));
    }
    usage.push('\n');
    usage.trim().to_owned()
}

/// Parses `--port N` and `--debug-wire` with Go `flag` package semantics
/// (single or double dash, `=value` forms, stop at the first non-flag or
/// `--`), returning the remaining positional arguments.
fn parse_serve_flags<A: AsRef<str>>(
    args: &[A],
    cfg: &mut RawConfig,
) -> Result<Vec<String>, ConfigError> {
    let usage = serve_usage(cfg.port, cfg.debug_wire);
    let wrap = |message: String| invalid(format!("serve arguments: {message}"));
    let mut index = 0;
    while index < args.len() {
        let s = args[index].as_ref();
        if s.len() < 2 || !s.starts_with('-') {
            break;
        }
        let mut minuses = 1;
        if s.as_bytes()[1] == b'-' {
            minuses += 1;
            if s.len() == 2 {
                index += 1;
                break;
            }
        }
        let mut name = &s[minuses..];
        if name.is_empty() || name.starts_with('-') || name.starts_with('=') {
            return Err(wrap(format!("bad flag syntax: {s}")));
        }
        index += 1;
        let mut value: Option<&str> = None;
        // An equals sign cannot be first.
        if let Some(pos) = name.as_bytes()[1..].iter().position(|&b| b == b'=') {
            let eq = pos + 1;
            value = Some(&name[eq + 1..]);
            name = &name[..eq];
        }
        match name {
            "debug-wire" => match value {
                Some(value) => match parse_go_bool(value) {
                    Some(parsed) => cfg.debug_wire = parsed,
                    None => {
                        return Err(wrap(format!(
                            "invalid boolean value {} for -{name}: parse error",
                            go_quote(value)
                        )));
                    }
                },
                None => cfg.debug_wire = true,
            },
            "port" => {
                let value = match value {
                    Some(value) => value,
                    None if index < args.len() => {
                        index += 1;
                        args[index - 1].as_ref()
                    }
                    None => return Err(wrap(format!("flag needs an argument: -{name}"))),
                };
                match atoi(value) {
                    Ok(parsed) => cfg.port = parsed,
                    Err(err) => {
                        return Err(wrap(format!(
                            "invalid value {} for flag -{name}: {err}",
                            go_quote(value)
                        )));
                    }
                }
            }
            "help" | "h" => return Err(ConfigError::Help { usage }),
            _ => return Err(wrap(format!("flag provided but not defined: -{name}"))),
        }
    }
    Ok(args[index..]
        .iter()
        .map(|arg| arg.as_ref().to_owned())
        .collect())
}

/// Go `strconv.Atoi` (64-bit `int`), with its error text.
fn atoi(s: &str) -> Result<i64, String> {
    use std::num::IntErrorKind;
    s.parse::<i64>().map_err(|err| {
        let reason = match err.kind() {
            IntErrorKind::PosOverflow | IntErrorKind::NegOverflow => "value out of range",
            _ => "invalid syntax",
        };
        format!("strconv.Atoi: parsing {}: {reason}", go_quote(s))
    })
}

/// Go `strconv.ParseBool` accepted spellings.
fn parse_go_bool(s: &str) -> Option<bool> {
    match s {
        "1" | "t" | "T" | "TRUE" | "true" | "True" => Some(true),
        "0" | "f" | "F" | "FALSE" | "false" | "False" => Some(false),
        _ => None,
    }
}

fn env_int<F: Fn(&str) -> Option<String>>(
    lookup_env: &F,
    key: &str,
) -> Result<Option<i64>, ConfigError> {
    let Some(value) = lookup_env(key) else {
        return Ok(None);
    };
    atoi(&value)
        .map(Some)
        .map_err(|err| invalid(format!("{key}: parse integer: {err}")))
}

fn env_bool<F: Fn(&str) -> Option<String>>(
    lookup_env: &F,
    key: &str,
) -> Result<Option<bool>, ConfigError> {
    let Some(value) = lookup_env(key) else {
        return Ok(None);
    };
    match parse_go_bool(&value) {
        Some(parsed) => Ok(Some(parsed)),
        None => Err(invalid(format!(
            "{key}: parse boolean: strconv.ParseBool: parsing {}: invalid syntax",
            go_quote(&value)
        ))),
    }
}

fn env_duration<F: Fn(&str) -> Option<String>>(
    lookup_env: &F,
    key: &str,
) -> Result<Option<i64>, ConfigError> {
    let Some(value) = lookup_env(key) else {
        return Ok(None);
    };
    parse_duration(&value)
        .map(Some)
        .map_err(|err| invalid(format!("{key}: parse duration: {err}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn env_lookup(values: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> + use<> {
        let map: HashMap<String, String> = values
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        move |key| map.get(key).cloned()
    }

    const NO_ARGS: &[&str] = &[];

    type Env<'a> = &'a [(&'a str, &'a str)];

    #[test]
    fn load_serve_defaults() {
        let want = Config {
            port: 8484,
            model: "gpt-6.2-sol".to_owned(),
            model_explicit: false,
            small_fast_model: "gpt-6-luna:low".to_owned(),
            small_fast_model_explicit: false,
            debug_wire: false,
            empty_completion_retries: 10,
            transient_retries: 3,
            retry_base_delay: Duration::from_millis(250),
            retry_max_delay: Duration::from_secs(5),
            global_retry_budget: 100,
            retry_budget_window: Duration::from_secs(60),
            circuit_failure_threshold: 8,
            circuit_cooldown: Duration::from_secs(30),
        };
        assert_eq!(defaults(), want, "Defaults()");
        let got = load_serve(NO_ARGS, env_lookup(&[])).expect("LoadServe()");
        assert_eq!(got, want, "LoadServe()");
    }

    #[test]
    fn load_serve_environment_overrides() {
        type Mutate = fn(&mut Config);
        let tests: &[(&str, &str, &str, Mutate)] = &[
            ("port integer", "CLODEX_PORT", "9494", |c| c.port = 9494),
            (
                "model string is trimmed",
                "CLODEX_MODEL",
                "  gpt-custom:high  ",
                |c| {
                    c.model = "gpt-custom:high".to_owned();
                    c.model_explicit = true;
                },
            ),
            (
                "small model string is trimmed",
                "CLODEX_SMALL_FAST_MODEL",
                "  gpt-small:low  ",
                |c| {
                    c.small_fast_model = "gpt-small:low".to_owned();
                    c.small_fast_model_explicit = true;
                },
            ),
            ("debug boolean", "CLODEX_DEBUG_WIRE", "TRUE", |c| {
                c.debug_wire = true
            }),
            ("empty retries integer", "CLODEX_EMPTY_RETRIES", "12", |c| {
                c.empty_completion_retries = 12
            }),
            (
                "transient retries integer",
                "CLODEX_TRANSIENT_RETRIES",
                "4",
                |c| c.transient_retries = 4,
            ),
            (
                "retry base duration",
                "CLODEX_RETRY_BASE_DELAY",
                "375ms",
                |c| c.retry_base_delay = Duration::from_millis(375),
            ),
            ("retry max duration", "CLODEX_RETRY_MAX_DELAY", "7s", |c| {
                c.retry_max_delay = Duration::from_secs(7)
            }),
            (
                "global retry budget integer",
                "CLODEX_GLOBAL_RETRY_BUDGET",
                "250",
                |c| c.global_retry_budget = 250,
            ),
            (
                "retry budget window duration",
                "CLODEX_RETRY_BUDGET_WINDOW",
                "90s",
                |c| c.retry_budget_window = Duration::from_secs(90),
            ),
            (
                "circuit failures integer",
                "CLODEX_CIRCUIT_FAILURES",
                "12",
                |c| c.circuit_failure_threshold = 12,
            ),
            (
                "circuit cooldown duration",
                "CLODEX_CIRCUIT_COOLDOWN",
                "45s",
                |c| c.circuit_cooldown = Duration::from_secs(45),
            ),
        ];
        for (name, key, value, mutate) in tests {
            let mut want = defaults();
            mutate(&mut want);
            let got = load_serve(NO_ARGS, env_lookup(&[(key, value)]))
                .unwrap_or_else(|err| panic!("{name}: LoadServe() error = {err}"));
            assert_eq!(got, want, "{name}");
        }
    }

    #[test]
    fn load_serve_cli_overrides_environment() {
        type Mutate = fn(&mut Config);
        let tests: &[(&str, &[&str], Env, Mutate)] = &[
            ("port", &["--port=9292"], &[("CLODEX_PORT", "9191")], |c| {
                c.port = 9292
            }),
            (
                "explicit false boolean",
                &["--debug-wire=false"],
                &[("CLODEX_DEBUG_WIRE", "true")],
                |c| c.debug_wire = false,
            ),
            (
                "bare true boolean",
                &["--debug-wire"],
                &[("CLODEX_DEBUG_WIRE", "false")],
                |c| c.debug_wire = true,
            ),
        ];
        for (name, args, env, mutate) in tests {
            let mut want = defaults();
            mutate(&mut want);
            let got = load_serve(args, env_lookup(env))
                .unwrap_or_else(|err| panic!("{name}: LoadServe() error = {err}"));
            assert_eq!(got, want, "{name}");
        }
    }

    #[test]
    fn load_serve_always_listens_on_loopback() {
        let cfg = load_serve(&["--port", "4321"], env_lookup(&[])).expect("LoadServe()");
        assert_eq!(cfg.listen_addr(), "127.0.0.1:4321");
    }

    #[test]
    fn load_serve_accepts_validation_boundaries() {
        let tests: &[(&str, &[(&str, &str)])] = &[
            (
                "lower bounds",
                &[
                    ("CLODEX_PORT", "1"),
                    ("CLODEX_MODEL", "m"),
                    ("CLODEX_SMALL_FAST_MODEL", "s"),
                    ("CLODEX_EMPTY_RETRIES", "0"),
                    ("CLODEX_TRANSIENT_RETRIES", "0"),
                    ("CLODEX_RETRY_BASE_DELAY", "1ns"),
                    ("CLODEX_RETRY_MAX_DELAY", "1ns"),
                    ("CLODEX_GLOBAL_RETRY_BUDGET", "1"),
                    ("CLODEX_RETRY_BUDGET_WINDOW", "1s"),
                    ("CLODEX_CIRCUIT_FAILURES", "1"),
                    ("CLODEX_CIRCUIT_COOLDOWN", "1s"),
                ],
            ),
            (
                "upper bounds",
                &[
                    ("CLODEX_PORT", "65535"),
                    ("CLODEX_EMPTY_RETRIES", "100"),
                    ("CLODEX_TRANSIENT_RETRIES", "10"),
                    ("CLODEX_RETRY_BASE_DELAY", "1m"),
                    ("CLODEX_RETRY_MAX_DELAY", "1m"),
                    ("CLODEX_GLOBAL_RETRY_BUDGET", "10000"),
                    ("CLODEX_RETRY_BUDGET_WINDOW", "1h"),
                    ("CLODEX_CIRCUIT_FAILURES", "100"),
                    ("CLODEX_CIRCUIT_COOLDOWN", "10m"),
                ],
            ),
        ];
        for (name, env) in tests {
            if let Err(err) = load_serve(NO_ARGS, env_lookup(env)) {
                panic!("{name}: LoadServe() error = {err}");
            }
        }
    }

    #[test]
    fn load_serve_rejects_invalid_environment() {
        let tests: &[(&str, (&str, &str), &str)] = &[
            ("port not integer", ("CLODEX_PORT", "nope"), "CLODEX_PORT"),
            ("port below range", ("CLODEX_PORT", "0"), "port"),
            ("port above range", ("CLODEX_PORT", "65536"), "port"),
            ("model empty", ("CLODEX_MODEL", ""), "CLODEX_MODEL"),
            ("model whitespace", ("CLODEX_MODEL", " \t "), "model"),
            (
                "small model empty",
                ("CLODEX_SMALL_FAST_MODEL", ""),
                "CLODEX_SMALL_FAST_MODEL",
            ),
            (
                "small model whitespace",
                ("CLODEX_SMALL_FAST_MODEL", " \t "),
                "small fast model",
            ),
            (
                "debug invalid",
                ("CLODEX_DEBUG_WIRE", "sometimes"),
                "CLODEX_DEBUG_WIRE",
            ),
            (
                "empty retries not integer",
                ("CLODEX_EMPTY_RETRIES", "many"),
                "CLODEX_EMPTY_RETRIES",
            ),
            (
                "empty retries below range",
                ("CLODEX_EMPTY_RETRIES", "-1"),
                "empty completion retries",
            ),
            (
                "empty retries above range",
                ("CLODEX_EMPTY_RETRIES", "101"),
                "empty completion retries",
            ),
            (
                "transient retries not integer",
                ("CLODEX_TRANSIENT_RETRIES", "many"),
                "CLODEX_TRANSIENT_RETRIES",
            ),
            (
                "transient retries below range",
                ("CLODEX_TRANSIENT_RETRIES", "-1"),
                "transient retries",
            ),
            (
                "transient retries above range",
                ("CLODEX_TRANSIENT_RETRIES", "11"),
                "transient retries",
            ),
            (
                "base delay invalid",
                ("CLODEX_RETRY_BASE_DELAY", "soon"),
                "CLODEX_RETRY_BASE_DELAY",
            ),
            (
                "base delay zero",
                ("CLODEX_RETRY_BASE_DELAY", "0s"),
                "retry base delay",
            ),
            (
                "base delay negative",
                ("CLODEX_RETRY_BASE_DELAY", "-1s"),
                "retry base delay",
            ),
            (
                "base delay exceeds max",
                ("CLODEX_RETRY_BASE_DELAY", "6s"),
                "retry base delay",
            ),
            (
                "max delay invalid",
                ("CLODEX_RETRY_MAX_DELAY", "later"),
                "CLODEX_RETRY_MAX_DELAY",
            ),
            (
                "max delay below base",
                ("CLODEX_RETRY_MAX_DELAY", "249ms"),
                "retry base delay",
            ),
            (
                "max delay above range",
                ("CLODEX_RETRY_MAX_DELAY", "1m1ns"),
                "retry max delay",
            ),
            (
                "global budget not integer",
                ("CLODEX_GLOBAL_RETRY_BUDGET", "many"),
                "CLODEX_GLOBAL_RETRY_BUDGET",
            ),
            (
                "global budget below range",
                ("CLODEX_GLOBAL_RETRY_BUDGET", "0"),
                "global retry budget",
            ),
            (
                "global budget above range",
                ("CLODEX_GLOBAL_RETRY_BUDGET", "10001"),
                "global retry budget",
            ),
            (
                "budget window invalid",
                ("CLODEX_RETRY_BUDGET_WINDOW", "later"),
                "CLODEX_RETRY_BUDGET_WINDOW",
            ),
            (
                "budget window below range",
                ("CLODEX_RETRY_BUDGET_WINDOW", "999ms"),
                "retry budget window",
            ),
            (
                "budget window above range",
                ("CLODEX_RETRY_BUDGET_WINDOW", "1h1ns"),
                "retry budget window",
            ),
            (
                "circuit failures not integer",
                ("CLODEX_CIRCUIT_FAILURES", "many"),
                "CLODEX_CIRCUIT_FAILURES",
            ),
            (
                "circuit failures below range",
                ("CLODEX_CIRCUIT_FAILURES", "0"),
                "circuit failure threshold",
            ),
            (
                "circuit failures above range",
                ("CLODEX_CIRCUIT_FAILURES", "101"),
                "circuit failure threshold",
            ),
            (
                "circuit cooldown invalid",
                ("CLODEX_CIRCUIT_COOLDOWN", "later"),
                "CLODEX_CIRCUIT_COOLDOWN",
            ),
            (
                "circuit cooldown below range",
                ("CLODEX_CIRCUIT_COOLDOWN", "999ms"),
                "circuit cooldown",
            ),
            (
                "circuit cooldown above range",
                ("CLODEX_CIRCUIT_COOLDOWN", "10m1ns"),
                "circuit cooldown",
            ),
        ];
        for (name, env, want_err) in tests {
            let err = load_serve(NO_ARGS, env_lookup(&[*env]))
                .expect_err(&format!("{name}: LoadServe() error = nil, want error"));
            assert!(
                err.to_string()
                    .to_lowercase()
                    .contains(&want_err.to_lowercase()),
                "{name}: LoadServe() error = {err:?}, want it to name {want_err:?}"
            );
        }
    }

    #[test]
    fn load_serve_rejects_every_set_but_empty_environment_value() {
        let keys = [
            "CLODEX_PORT",
            "CLODEX_MODEL",
            "CLODEX_SMALL_FAST_MODEL",
            "CLODEX_DEBUG_WIRE",
            "CLODEX_EMPTY_RETRIES",
            "CLODEX_TRANSIENT_RETRIES",
            "CLODEX_RETRY_BASE_DELAY",
            "CLODEX_RETRY_MAX_DELAY",
            "CLODEX_GLOBAL_RETRY_BUDGET",
            "CLODEX_RETRY_BUDGET_WINDOW",
            "CLODEX_CIRCUIT_FAILURES",
            "CLODEX_CIRCUIT_COOLDOWN",
        ];
        for key in keys {
            let err = load_serve(NO_ARGS, env_lookup(&[(key, "")]))
                .expect_err(&format!("{key}: LoadServe() error = nil, want error"));
            assert!(
                err.to_string().contains(key),
                "LoadServe() error = {err:?}, want it to name {key:?}"
            );
        }
    }

    #[test]
    fn load_serve_help_unwraps_flag_err_help_and_includes_usage() {
        let err = load_serve(&["--help"], env_lookup(&[])).expect_err("want flag.ErrHelp");
        assert!(
            err.is_help(),
            "LoadServe(--help) error = {err:?}, want help"
        );
        assert!(
            err.to_string().contains("--port"),
            "LoadServe(--help) error = {err:?}, want usage mentioning --port"
        );
    }

    #[test]
    fn load_serve_help_usage_matches_go_flag_output() {
        let err = load_serve(&["-h"], env_lookup(&[])).unwrap_err();
        assert_eq!(
            err.to_string(),
            "Usage: clodex serve [--port N] [--debug-wire]\n  -debug-wire\n    \tsave all wire dumps (may include private content)\n  -port value\n    \tloopback listen port (default 8484)"
        );
    }

    #[test]
    fn load_serve_cli_port_parses_base10_decimal_only() {
        // leading zero is decimal ten not octal eight
        let got = load_serve(&["--port", "010"], env_lookup(&[])).expect("LoadServe()");
        assert_eq!(
            got.port, 10,
            "Port = {}, want 10 (decimal), not octal 8",
            got.port
        );
        // hexadecimal is rejected
        let err = load_serve(&["--port", "0x21"], env_lookup(&[]))
            .expect_err("LoadServe() error = nil, want error rejecting hex port");
        assert!(
            err.to_string().to_lowercase().contains("port"),
            "LoadServe() error = {err:?}, want it to name port"
        );
    }

    #[test]
    fn load_serve_rejects_invalid_arguments() {
        let tests: &[(&str, &[&str], &str)] = &[
            ("unknown flag", &["--bind", "0.0.0.0"], "bind"),
            ("positional argument", &["surprise"], "positional"),
            ("port not integer", &["--port", "nope"], "port"),
            ("port below range", &["--port", "0"], "port"),
            ("port above range", &["--port", "65536"], "port"),
            ("debug invalid", &["--debug-wire=maybe"], "debug-wire"),
        ];
        for (name, args, want_err) in tests {
            let err = load_serve(args, env_lookup(&[]))
                .expect_err(&format!("{name}: LoadServe() error = nil, want error"));
            assert!(
                err.to_string()
                    .to_lowercase()
                    .contains(&want_err.to_lowercase()),
                "{name}: LoadServe() error = {err:?}, want it to name {want_err:?}"
            );
        }
    }

    #[test]
    fn load_serve_error_messages_match_go() {
        let cases: &[(&[&str], Env, &str)] = &[
            (
                &[],
                &[("CLODEX_PORT", "nope")],
                "CLODEX_PORT: parse integer: strconv.Atoi: parsing \"nope\": invalid syntax",
            ),
            (
                &[],
                &[("CLODEX_PORT", "99999999999999999999")],
                "CLODEX_PORT: parse integer: strconv.Atoi: parsing \"99999999999999999999\": value out of range",
            ),
            (
                &[],
                &[("CLODEX_DEBUG_WIRE", "sometimes")],
                "CLODEX_DEBUG_WIRE: parse boolean: strconv.ParseBool: parsing \"sometimes\": invalid syntax",
            ),
            (
                &[],
                &[("CLODEX_RETRY_BASE_DELAY", "soon")],
                "CLODEX_RETRY_BASE_DELAY: parse duration: time: invalid duration \"soon\"",
            ),
            (
                &[],
                &[("CLODEX_RETRY_BASE_DELAY", "-1s")],
                "retry base delay must be greater than zero, got -1s",
            ),
            (
                &[],
                &[("CLODEX_RETRY_MAX_DELAY", "249ms")],
                "retry base delay 250ms must not exceed retry max delay 249ms",
            ),
            (
                &[],
                &[("CLODEX_RETRY_BUDGET_WINDOW", "1h1ns")],
                "retry budget window must be between 1s and 1h, got 1h0m0.000000001s",
            ),
            (
                &["--bind", "x"],
                &[],
                "serve arguments: flag provided but not defined: -bind",
            ),
            (
                &["--port", "nope"],
                &[],
                "serve arguments: invalid value \"nope\" for flag -port: strconv.Atoi: parsing \"nope\": invalid syntax",
            ),
            (
                &["--port"],
                &[],
                "serve arguments: flag needs an argument: -port",
            ),
            (
                &["--debug-wire=maybe"],
                &[],
                "serve arguments: invalid boolean value \"maybe\" for -debug-wire: parse error",
            ),
            (&["---x"], &[], "serve arguments: bad flag syntax: ---x"),
            (
                &["--port", "0"],
                &[],
                "port must be between 1 and 65535, got 0",
            ),
            (
                &["a", "--port", "1"],
                &[],
                "unexpected positional arguments: a --port 1",
            ),
        ];
        for (args, env, want) in cases {
            let err = load_serve(args, env_lookup(env)).unwrap_err();
            assert_eq!(err.to_string(), *want, "args={args:?} env={env:?}");
        }
        // `--` ends flag parsing; later arguments are positional.
        let err = load_serve(&["--", "--port"], env_lookup(&[])).unwrap_err();
        assert_eq!(err.to_string(), "unexpected positional arguments: --port");
        // Single-dash flags work like Go's flag package.
        let cfg = load_serve(&["-port", "9000", "-debug-wire"], env_lookup(&[])).unwrap();
        assert_eq!((cfg.port, cfg.debug_wire), (9000, true));
    }
}
