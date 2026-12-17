//! Port of Go package `internal/catalog`: the Codex model catalog, its on-disk cache, the
//! embedded fallback, live discovery and the resolution order between them.

pub(crate) mod decode;
mod discovery;
#[cfg(test)]
mod tests;

use std::fmt;
use std::fs::OpenOptions;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use crate::auth::fsutil::{self, PathError};
use crate::crypto::fill_random;
use crate::json::{self, Map, Raw, Value};
use crate::util::{format_rfc3339_nano, go_quote, sub_nanos, zero_time};
use decode::{Slot, StructList, decode_struct};

pub use discovery::{
    DiscoveryClient, DiscoveryHttpError, HTTP_TIMEOUT, MODELS_ENDPOINT, Manager, Resolution,
};
pub(crate) use discovery::{go_arch, go_os};

pub const BACKEND_URL: &str = "https://chatgpt.com/backend-api/codex";
/// Must match the version advertised by the Responses transport.
pub const CLIENT_VERSION: &str = "0.177.3";
pub const DEFAULT_TTL: Duration = Duration::from_secs(5 * 60);

/// Permits small differences between local and server clocks.
const CLOCK_SKEW_TOLERANCE_NANOS: i64 = 30_000_000_000;
const DEFAULT_EFFECTIVE_CONTEXT_WINDOW_PERCENT: i64 = 95;

static FALLBACK_JSON: &str = include_str!("catalog/fallback.json");

/// Where a catalog came from. `Unset` is Go's empty `Source`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Source {
    #[default]
    Unset,
    Live,
    Fallback,
    Cache,
}

impl Source {
    pub fn as_str(self) -> &'static str {
        match self {
            Source::Unset => "",
            Source::Live => "live",
            Source::Fallback => "fallback",
            Source::Cache => "cache",
        }
    }
}

impl fmt::Display for Source {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A catalog failure. Display is the Go error text.
#[derive(Debug, Clone)]
pub struct Error {
    message: String,
    kind: ErrorKind,
}

#[derive(Debug, Clone)]
enum ErrorKind {
    Other,
    /// Go `context.Canceled` somewhere in the chain.
    Canceled,
    Http(DiscoveryHttpError),
}

impl Error {
    pub(crate) fn new(message: impl Into<String>) -> Error {
        Error {
            message: message.into(),
            kind: ErrorKind::Other,
        }
    }

    pub(crate) fn canceled() -> Error {
        Error {
            message: "context canceled".into(),
            kind: ErrorKind::Canceled,
        }
    }

    /// Go `fmt.Errorf("context: %w", err)`.
    pub(crate) fn wrap(self, context: &str) -> Error {
        Error {
            message: format!("{context}: {}", self.message),
            kind: self.kind,
        }
    }

    /// Go `errors.Join(a, b)` for optional errors.
    pub(crate) fn join(first: Option<Error>, second: Error) -> Error {
        match first {
            None => second,
            Some(first) => Error {
                message: format!("{}\n{}", first.message, second.message),
                kind: first.kind,
            },
        }
    }

    /// Go `errors.Is(err, context.Canceled)`.
    pub fn is_canceled(&self) -> bool {
        matches!(self.kind, ErrorKind::Canceled)
    }

    /// Go `errors.As(err, **DiscoveryHTTPError)`.
    pub fn http_error(&self) -> Option<&DiscoveryHttpError> {
        match &self.kind {
            ErrorKind::Http(error) => Some(error),
            _ => None,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Error {}

impl From<PathError> for Error {
    fn from(error: PathError) -> Error {
        Error::new(error.to_string())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReasoningLevel {
    pub effort: String,
    pub description: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ServiceTier {
    pub id: String,
    pub name: String,
    pub description: String,
}

/// One catalog model. `raw` keeps the exact JSON it was decoded from (never serialized).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Model {
    pub slug: String,
    pub display_name: String,
    pub description: String,
    pub default_reasoning_level: String,
    pub supported_reasoning_levels: Vec<ReasoningLevel>,
    pub multi_agent_reasoning_effort: String,
    pub context_window: i64,
    pub max_context_window: i64,
    pub auto_compact_token_limit: Option<i64>,
    pub effective_context_window_percent: i64,
    pub additional_speed_tiers: Vec<String>,
    pub service_tiers: Vec<ServiceTier>,
    pub default_service_tier: String,
    pub supports_parallel_tool_calls: bool,
    pub supports_image_detail_original: bool,
    pub input_modalities: Vec<String>,
    pub use_responses_lite: bool,
    pub visibility: String,
    pub priority: i64,
    pub raw: Raw,
}

impl StructList for Vec<ReasoningLevel> {
    fn go_type(&self) -> &'static str {
        "catalog.ReasoningLevel"
    }
    fn struct_name(&self) -> &'static str {
        "ReasoningLevel"
    }
    fn clear(&mut self) {
        Vec::clear(self);
    }
    fn truncate(&mut self, len: usize) {
        Vec::truncate(self, len);
    }
    fn fields_at(&mut self, index: usize) -> Vec<(&'static str, Slot<'_>)> {
        if index == self.len() {
            self.push(ReasoningLevel::default());
        }
        let level = &mut self[index];
        vec![
            ("effort", Slot::Str(&mut level.effort)),
            ("description", Slot::Str(&mut level.description)),
        ]
    }
}

impl StructList for Vec<ServiceTier> {
    fn go_type(&self) -> &'static str {
        "catalog.ServiceTier"
    }
    fn struct_name(&self) -> &'static str {
        "ServiceTier"
    }
    fn clear(&mut self) {
        Vec::clear(self);
    }
    fn truncate(&mut self, len: usize) {
        Vec::truncate(self, len);
    }
    fn fields_at(&mut self, index: usize) -> Vec<(&'static str, Slot<'_>)> {
        if index == self.len() {
            self.push(ServiceTier::default());
        }
        let tier = &mut self[index];
        vec![
            ("id", Slot::Str(&mut tier.id)),
            ("name", Slot::Str(&mut tier.name)),
            ("description", Slot::Str(&mut tier.description)),
        ]
    }
}

impl Model {
    /// Go `Model.UnmarshalJSON`: mirrors Codex's serde default for catalogs that omit
    /// effective_context_window_percent. An explicit zero remains zero and is rejected by
    /// [`Catalog::validate`]. `raw` is not set here.
    pub fn from_json(raw: &str) -> Result<Model, String> {
        let mut model = Model {
            effective_context_window_percent: DEFAULT_EFFECTIVE_CONTEXT_WINDOW_PERCENT,
            ..Model::default()
        };
        let m = &mut model;
        decode_struct(
            raw,
            "modelWithoutMethods",
            "catalog.modelWithoutMethods",
            &mut [
                ("slug", Slot::Str(&mut m.slug)),
                ("display_name", Slot::Str(&mut m.display_name)),
                ("description", Slot::Str(&mut m.description)),
                (
                    "default_reasoning_level",
                    Slot::Str(&mut m.default_reasoning_level),
                ),
                (
                    "supported_reasoning_levels",
                    Slot::Structs(&mut m.supported_reasoning_levels),
                ),
                (
                    "multi_agent_reasoning_effort",
                    Slot::Str(&mut m.multi_agent_reasoning_effort),
                ),
                ("context_window", Slot::Int(&mut m.context_window)),
                ("max_context_window", Slot::Int(&mut m.max_context_window)),
                (
                    "auto_compact_token_limit",
                    Slot::OptInt(&mut m.auto_compact_token_limit),
                ),
                (
                    "effective_context_window_percent",
                    Slot::Int(&mut m.effective_context_window_percent),
                ),
                (
                    "additional_speed_tiers",
                    Slot::Strs(&mut m.additional_speed_tiers),
                ),
                ("service_tiers", Slot::Structs(&mut m.service_tiers)),
                (
                    "default_service_tier",
                    Slot::Str(&mut m.default_service_tier),
                ),
                (
                    "supports_parallel_tool_calls",
                    Slot::Bool(&mut m.supports_parallel_tool_calls),
                ),
                (
                    "supports_image_detail_original",
                    Slot::Bool(&mut m.supports_image_detail_original),
                ),
                ("input_modalities", Slot::Strs(&mut m.input_modalities)),
                ("use_responses_lite", Slot::Bool(&mut m.use_responses_lite)),
                ("visibility", Slot::Str(&mut m.visibility)),
                ("priority", Slot::Int(&mut m.priority)),
            ],
        )?;
        Ok(model)
    }

    /// Go `json.Marshal(model)` with the struct tags (omitempty, `raw` excluded).
    pub fn to_json(&self) -> Value {
        fn strings(values: &[String]) -> Value {
            Value::Array(values.iter().map(Value::from).collect())
        }
        let mut map = Map::new();
        let put_nonempty = |map: &mut Map, name: &str, value: &str| {
            if !value.is_empty() {
                map.insert(name, value);
            }
        };
        map.insert("slug", self.slug.as_str());
        put_nonempty(&mut map, "display_name", &self.display_name);
        put_nonempty(&mut map, "description", &self.description);
        map.insert(
            "default_reasoning_level",
            self.default_reasoning_level.as_str(),
        );
        let levels = self
            .supported_reasoning_levels
            .iter()
            .map(|level| {
                let mut entry = Map::new();
                entry.insert("effort", level.effort.as_str());
                if !level.description.is_empty() {
                    entry.insert("description", level.description.as_str());
                }
                Value::Object(entry)
            })
            .collect();
        map.insert("supported_reasoning_levels", Value::Array(levels));
        put_nonempty(
            &mut map,
            "multi_agent_reasoning_effort",
            &self.multi_agent_reasoning_effort,
        );
        map.insert("context_window", int(self.context_window));
        map.insert("max_context_window", int(self.max_context_window));
        if let Some(limit) = self.auto_compact_token_limit {
            map.insert("auto_compact_token_limit", int(limit));
        }
        map.insert(
            "effective_context_window_percent",
            int(self.effective_context_window_percent),
        );
        if !self.additional_speed_tiers.is_empty() {
            map.insert(
                "additional_speed_tiers",
                strings(&self.additional_speed_tiers),
            );
        }
        if !self.service_tiers.is_empty() {
            let tiers = self
                .service_tiers
                .iter()
                .map(|tier| {
                    let mut entry = Map::new();
                    entry.insert("id", tier.id.as_str());
                    if !tier.name.is_empty() {
                        entry.insert("name", tier.name.as_str());
                    }
                    if !tier.description.is_empty() {
                        entry.insert("description", tier.description.as_str());
                    }
                    Value::Object(entry)
                })
                .collect();
            map.insert("service_tiers", Value::Array(tiers));
        }
        put_nonempty(&mut map, "default_service_tier", &self.default_service_tier);
        map.insert(
            "supports_parallel_tool_calls",
            self.supports_parallel_tool_calls,
        );
        map.insert(
            "supports_image_detail_original",
            self.supports_image_detail_original,
        );
        map.insert("input_modalities", strings(&self.input_modalities));
        map.insert("use_responses_lite", self.use_responses_lite);
        put_nonempty(&mut map, "visibility", &self.visibility);
        if self.priority != 0 {
            map.insert("priority", int(self.priority));
        }
        Value::Object(map)
    }
}

fn int(value: i64) -> Value {
    Value::Number(value.into())
}

/// A validated set of models with its provenance.
#[derive(Clone, Debug, PartialEq)]
pub struct Catalog {
    pub models: Vec<Model>,
    /// Go's zero time ([`zero_time`]) when unknown.
    pub fetched_at: SystemTime,
    pub etag: String,
    pub client_version: String,
    pub backend: String,
    pub cache_scope: String,
    pub source: Source,
}

impl Default for Catalog {
    fn default() -> Catalog {
        Catalog {
            models: Vec::new(),
            fetched_at: zero_time(),
            etag: String::new(),
            client_version: String::new(),
            backend: String::new(),
            cache_scope: String::new(),
            source: Source::Unset,
        }
    }
}

impl Catalog {
    pub fn find(&self, slug: &str) -> Option<&Model> {
        self.models.iter().find(|model| model.slug == slug)
    }

    /// `now - fetched_at` in nanoseconds (Go `time.Duration`; negative for future times).
    pub fn age(&self, now: SystemTime) -> i64 {
        sub_nanos(now, self.fetched_at)
    }

    pub fn fresh(
        &self,
        now: SystemTime,
        ttl: Duration,
        expected_client_version: &str,
        expected_backend: &str,
    ) -> bool {
        if self.fetched_at == zero_time() {
            return false;
        }
        if self.client_version != expected_client_version || self.backend != expected_backend {
            return false;
        }
        let age = self.age(now);
        if age < -CLOCK_SKEW_TOLERANCE_NANOS {
            return false;
        }
        i128::from(age) <= ttl.as_nanos() as i128
    }

    pub fn validate(&self) -> Result<(), Error> {
        if self.source != Source::Fallback && self.fetched_at == zero_time() {
            return Err(Error::new(
                "catalog fetched_at is required outside fallback",
            ));
        }
        if self.models.is_empty() {
            return Err(Error::new("catalog models must not be empty"));
        }
        let mut slugs = std::collections::HashSet::new();
        for (i, model) in self.models.iter().enumerate() {
            let prefix = format!("model {i}");
            if model.slug.is_empty() {
                return Err(Error::new(format!("{prefix} slug must not be empty")));
            }
            if !slugs.insert(model.slug.as_str()) {
                return Err(Error::new(format!(
                    "duplicate model slug {}",
                    go_quote(&model.slug)
                )));
            }
            let prefix = format!("model {}", go_quote(&model.slug));
            let fail = |text: String| Err(Error::new(format!("{prefix} {text}")));
            if model.context_window <= 0 {
                return fail("context_window must be positive".into());
            }
            if model.max_context_window < model.context_window {
                return fail(format!(
                    "max_context_window ({}) must be at least context_window ({})",
                    model.max_context_window, model.context_window
                ));
            }
            if !(1..=100).contains(&model.effective_context_window_percent) {
                return fail("effective_context_window_percent must be between 1 and 100".into());
            }
            if model.supported_reasoning_levels.is_empty() {
                return fail("supported_reasoning_levels must not be empty".into());
            }
            let mut efforts = std::collections::HashSet::new();
            for level in &model.supported_reasoning_levels {
                if level.effort.is_empty() {
                    return fail("reasoning effort must not be empty".into());
                }
                if !efforts.insert(level.effort.as_str()) {
                    return fail(format!(
                        "has duplicate reasoning effort {}",
                        go_quote(&level.effort)
                    ));
                }
            }
            if !efforts.contains(model.default_reasoning_level.as_str()) {
                return fail(format!(
                    "default_reasoning_level {} is not supported",
                    go_quote(&model.default_reasoning_level)
                ));
            }
            let mut tiers = std::collections::HashSet::new();
            for tier in &model.service_tiers {
                if tier.id.is_empty() {
                    return fail("service tier ID must not be empty".into());
                }
                if !tiers.insert(tier.id.as_str()) {
                    return fail(format!(
                        "has duplicate service tier ID {}",
                        go_quote(&tier.id)
                    ));
                }
            }
            if !model.default_service_tier.is_empty()
                && !tiers.contains(model.default_service_tier.as_str())
            {
                return fail(format!(
                    "default_service_tier {} is not supported",
                    go_quote(&model.default_service_tier)
                ));
            }
            if model.input_modalities.is_empty() {
                return fail("input_modalities must not be empty".into());
            }
        }
        Ok(())
    }
}

/// The wire envelope (Go `envelope`).
struct Envelope {
    fetched_at: SystemTime,
    etag: String,
    client_version: String,
    backend: String,
    cache_scope: String,
    models: Option<Vec<Raw>>,
}

impl Default for Envelope {
    fn default() -> Envelope {
        Envelope {
            fetched_at: zero_time(),
            etag: String::new(),
            client_version: String::new(),
            backend: String::new(),
            cache_scope: String::new(),
            models: None,
        }
    }
}

/// What follows the first JSON value of a stream.
enum Trailing {
    /// Only whitespace (the second Go `Decode` hits EOF).
    None,
    /// A complete second value.
    Value,
    /// The second `Decode`'s error.
    Error(String),
}

/// Go Decoder's wording: truncated input is `unexpected EOF`, empty input `EOF`.
fn stream_error(error: &json::Error) -> String {
    if error.message() == "unexpected end of JSON input" {
        "unexpected EOF".into()
    } else {
        error.to_string()
    }
}

/// Go `json.NewDecoder(data).Decode(&v)`: splits off the first JSON value.
fn split_stream(text: &str) -> Result<(&str, Trailing), String> {
    if text.trim_matches([' ', '\t', '\n', '\r']).is_empty() {
        return Err("EOF".into());
    }
    let (value, rest) = match json::validate(text) {
        Ok(()) => (text, ""),
        Err(error) if error.message().ends_with("after top-level value") => {
            let at = error.offset - 1;
            (&text[..at], &text[at..])
        }
        Err(error) => return Err(stream_error(&error)),
    };
    if rest.is_empty() {
        return Ok((value, Trailing::None));
    }
    let trailing = match json::validate(rest) {
        Ok(()) => Trailing::Value,
        Err(error) if error.message().ends_with("after top-level value") => Trailing::Value,
        Err(error) => Trailing::Error(stream_error(&error)),
    };
    Ok((value, trailing))
}

fn decode_envelope(value: &str, struct_name: &str, go_type: &str) -> Result<Envelope, String> {
    let mut wire = Envelope::default();
    let w = &mut wire;
    decode_struct(
        value,
        struct_name,
        go_type,
        &mut [
            ("fetched_at", Slot::Time(&mut w.fetched_at)),
            ("etag", Slot::Str(&mut w.etag)),
            ("client_version", Slot::Str(&mut w.client_version)),
            ("backend", Slot::Str(&mut w.backend)),
            ("cache_scope", Slot::Str(&mut w.cache_scope)),
            ("models", Slot::Raws(&mut w.models)),
        ],
    )?;
    Ok(wire)
}

/// Go `Parse`: one JSON envelope, nothing after it, then [`Catalog::validate`].
pub fn parse(data: &[u8], source: Source) -> Result<Catalog, Error> {
    let text = String::from_utf8_lossy(data);
    let (value, trailing) =
        split_stream(&text).map_err(|e| Error::new(format!("parse catalog JSON: {e}")))?;
    let wire = decode_envelope(value, "envelope", "catalog.envelope")
        .map_err(|e| Error::new(format!("parse catalog JSON: {e}")))?;
    match trailing {
        Trailing::None => {}
        Trailing::Value => return Err(Error::new("parse catalog JSON: trailing JSON value")),
        Trailing::Error(e) => {
            return Err(Error::new(format!(
                "parse catalog JSON: trailing data: {e}"
            )));
        }
    }
    parse_envelope(wire, source)
}

fn parse_envelope(wire: Envelope, source: Source) -> Result<Catalog, Error> {
    let raws = wire.models.unwrap_or_default();
    let mut catalog = Catalog {
        models: Vec::with_capacity(raws.len()),
        fetched_at: wire.fetched_at,
        etag: wire.etag,
        client_version: wire.client_version,
        backend: wire.backend,
        cache_scope: wire.cache_scope,
        source,
    };
    for (i, raw) in raws.into_iter().enumerate() {
        let mut model = Model::from_json(raw.as_str())
            .map_err(|e| Error::new(format!("parse model {i}: {e}")))?;
        model.raw = raw;
        catalog.models.push(model);
    }
    catalog.validate()?;
    Ok(catalog)
}

/// Go `LoadFallback`: the embedded catalog, scanned for credential-like fields first.
pub fn load_fallback() -> Result<Catalog, Error> {
    // Scan and parse immutable bytes once. Each caller still owns an independent
    // catalog and can stamp its account scope without sharing mutable state.
    static FALLBACK: std::sync::OnceLock<Result<Catalog, Error>> = std::sync::OnceLock::new();
    FALLBACK
        .get_or_init(|| {
            reject_forbidden_fields(FALLBACK_JSON.as_bytes())
                .map_err(|e| e.wrap("unsafe embedded fallback"))?;
            parse(FALLBACK_JSON.as_bytes(), Source::Fallback)
        })
        .clone()
}

pub fn load_file(path: impl AsRef<Path>, source: Source) -> Result<Catalog, Error> {
    let path = path.as_ref();
    let quoted = go_quote(&path.to_string_lossy());
    let data =
        fsutil::read_file(path).map_err(|e| Error::new(format!("read catalog {quoted}: {e}")))?;
    parse(&data, source).map_err(|e| e.wrap(&format!("load catalog {quoted}")))
}

/// Go `Save`: validates, then atomically replaces `path` with an indented cache envelope
/// (mode 0600, directory 0700).
pub fn save(path: impl AsRef<Path>, catalog: &Catalog) -> Result<(), Error> {
    let path = path.as_ref();
    catalog.validate().map_err(|e| e.wrap("save catalog"))?;
    let backend = if catalog.backend.is_empty() {
        BACKEND_URL
    } else {
        &catalog.backend
    };
    let mut wire = Map::new();
    wire.insert("fetched_at", format_rfc3339_nano(catalog.fetched_at));
    if !catalog.etag.is_empty() {
        wire.insert("etag", catalog.etag.as_str());
    }
    wire.insert("client_version", catalog.client_version.as_str());
    wire.insert("backend", backend);
    if !catalog.cache_scope.is_empty() {
        wire.insert("cache_scope", catalog.cache_scope.as_str());
    }
    let models = catalog.models.iter().map(Model::to_json).collect();
    wire.insert("models", Value::Array(models));
    let mut data = json::to_string_indent(&Value::Object(wire), "", "  ");
    data.push('\n');

    let dir = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => PathBuf::from("."),
    };
    fsutil::mkdir_all(&dir).map_err(|e| {
        Error::new(format!(
            "create catalog directory {}: {e}",
            go_quote(&dir.to_string_lossy())
        ))
    })?;
    let (mut temp, temp_name) =
        create_temp(&dir).map_err(|e| Error::new(format!("create temporary catalog: {e}")))?;
    struct Remove<'a>(&'a Path);
    impl Drop for Remove<'_> {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(self.0);
        }
    }
    let _remove = Remove(&temp_name);
    fsutil::make_private(&temp, &temp_name)
        .map_err(|e| Error::new(format!("set temporary catalog permissions: {e}")))?;
    fsutil::write(&mut temp, &temp_name, data.as_bytes())
        .map_err(|e| Error::new(format!("write temporary catalog: {e}")))?;
    fsutil::sync(&temp, &temp_name)
        .map_err(|e| Error::new(format!("sync temporary catalog: {e}")))?;
    drop(temp);
    fsutil::rename(&temp_name, path).map_err(|e| {
        Error::new(format!(
            "replace catalog {}: {e}",
            go_quote(&path.to_string_lossy())
        ))
    })?;
    if !cfg!(windows) {
        let directory = std::fs::File::open(&dir).map_err(|e| {
            Error::new(format!(
                "open catalog directory for sync: {}",
                PathError::new("open", &dir, e)
            ))
        })?;
        fsutil::sync(&directory, &dir)
            .map_err(|e| Error::new(format!("sync catalog directory: {e}")))?;
    }
    Ok(())
}

/// Go `os.CreateTemp(dir, ".catalog-*.tmp")`.
fn create_temp(dir: &Path) -> Result<(std::fs::File, PathBuf), PathError> {
    let mut attempt = 0;
    loop {
        let mut random = [0u8; 4];
        fill_random(&mut random);
        let name = dir.join(format!(".catalog-{}.tmp", u32::from_ne_bytes(random)));
        match fsutil::open_private(
            &name,
            OpenOptions::new().read(true).write(true).create_new(true),
        ) {
            Err(error) if error.source.kind() == io::ErrorKind::AlreadyExists => {
                attempt += 1;
                if attempt == 10_000 {
                    return Err(error);
                }
            }
            result => return result.map(|file| (file, name)),
        }
    }
}

/// Go `rejectForbiddenFields`: no credential-like member names anywhere.
fn reject_forbidden_fields(data: &[u8]) -> Result<(), Error> {
    const FORBIDDEN: [&str; 6] = [
        "authorization",
        "token",
        "account",
        "email",
        "base_instructions",
        "instructions",
    ];
    let text = String::from_utf8_lossy(data);
    let value = match split_stream(&text) {
        Ok((value, _)) => json::parse(value).map_err(|e| e.to_string()),
        Err(e) => Err(e),
    }
    .map_err(|e| Error::new(format!("parse fallback for safety scan: {e}")))?;
    fn scan(value: &Value) -> Result<(), Error> {
        match value {
            Value::Object(map) => {
                for (key, child) in map.iter() {
                    if FORBIDDEN.contains(&key.to_lowercase().as_str()) {
                        return Err(Error::new(format!("forbidden field {}", go_quote(key))));
                    }
                    scan(child)?;
                }
            }
            Value::Array(items) => {
                for child in items {
                    scan(child)?;
                }
            }
            _ => {}
        }
        Ok(())
    }
    scan(&value)
}
