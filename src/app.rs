//! Composition of shared credentials, catalog discovery and the loopback proxy.
use crate::{
    auth, catalog, config, model, oauth, redact, retry, server, status, tokenizer, upstream,
    util::Cancel,
};
use std::{
    fmt,
    io::{self, Read, Write},
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};
#[derive(Debug)]
pub struct Error {
    message: String,
    pub canceled: bool,
}
impl Error {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            canceled: false,
        }
    }
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}
impl std::error::Error for Error {}
#[derive(Debug, Default)]
pub struct Paths {
    pub auth: PathBuf,
    pub catalog: PathBuf,
    pub dump: PathBuf,
}
pub type HomeDir = Box<dyn FnOnce() -> Result<PathBuf, String> + Send>;
pub fn default_paths(home: Option<HomeDir>) -> Result<Paths, Error> {
    let home = match home {
        Some(f) => f(),
        None => {
            let (var, msg) = if cfg!(windows) {
                ("USERPROFILE", "%userprofile% is not defined")
            } else {
                ("HOME", "$HOME is not defined")
            };
            std::env::var_os(var)
                .filter(|p| !p.is_empty())
                .map(PathBuf::from)
                .ok_or_else(|| msg.to_owned())
        }
    };
    paths_from(home, std::env::var_os("CODEX_HOME"))
}
fn paths_from(
    home: Result<PathBuf, String>,
    codex_home: Option<std::ffi::OsString>,
) -> Result<Paths, Error> {
    let home = home.map_err(|e| Error::new(format!("resolve Clodex home directory: {e}")))?;
    if home.as_os_str().is_empty() {
        return Err(Error::new("resolve Clodex home directory: empty path"));
    }
    let auth = auth::codex_auth_path_from_env(&home, |_| codex_home.clone())
        .map_err(|e| Error::new(e.to_string()))?;
    Ok(Paths {
        catalog: auth.with_file_name("models_cache.clodex.json"),
        auth,
        dump: auth::fsutil::clean(&home.join(".clodex").join("wire")),
    })
}
#[derive(Default)]
pub struct ServeOptions {
    pub config: config::Config,
    pub version: String,
    pub auth_path: PathBuf,
    pub catalog_path: PathBuf,
    pub dump_dir: PathBuf,
    pub home_dir: Option<HomeDir>,
    pub stderr: Option<Box<dyn Write + Send>>,
    pub ready: Option<server::Ready>,
    pub entropy: Option<Box<dyn Read + Send>>,
}
impl ServeOptions {
    fn paths(&mut self) -> Result<Paths, Error> {
        let mut p = if [&self.auth_path, &self.catalog_path, &self.dump_dir]
            .iter()
            .any(|v| v.as_os_str().is_empty())
        {
            default_paths(self.home_dir.take())?
        } else {
            Paths::default()
        };
        for (target, source) in [
            (&mut p.auth, &mut self.auth_path),
            (&mut p.catalog, &mut self.catalog_path),
            (&mut p.dump, &mut self.dump_dir),
        ] {
            if !source.as_os_str().is_empty() {
                *target = std::mem::take(source)
            }
        }
        Ok(p)
    }
}
pub fn coordinator(store: Arc<auth::Store>) -> auth::Coordinator {
    auth::Coordinator {
        store,
        oauth: Some(oauth::Client::default()),
        now: None,
    }
}
pub fn manager(path: PathBuf, auth: auth::Coordinator) -> catalog::Manager {
    catalog::Manager::new(
        path,
        Some(catalog::DiscoveryClient {
            auth: Some(auth),
            ..Default::default()
        }),
    )
}
fn refresh_auth_status(store: &auth::Store, state: &status::State) -> Result<(), String> {
    let summary = match store.read() {
        Err(e) if e.is_not_found() => status::AuthSummary {
            source: "none".into(),
            account: "unknown".into(),
            plan: "Unknown".into(),
            ..Default::default()
        },
        Err(e) => return Err(format!("read auth: {e}")),
        Ok(file) => {
            let s = file.summary().map_err(|e| format!("summarize auth: {e}"))?;
            status::AuthSummary {
                scope: file.catalog_scope(),
                source: s.source,
                account: s.account,
                plan: s.plan,
                expiry: s.expiry,
            }
        }
    };
    state.set_auth(summary);
    Ok(())
}
fn refresh_http_status(
    ctx: &Cancel,
    store: &auth::Store,
    state: &status::State,
    retry: &retry::Controller,
) -> Result<(), String> {
    ctx.check().map_err(|e| e.to_string())?;
    refresh_auth_status(store, state)?;
    server::sync_retry_status(state, retry.snapshot());
    Ok(())
}
fn crypto_float64(entropy: &mut Option<Box<dyn Read + Send>>) -> io::Result<f64> {
    let buf = server::entropy(entropy.as_mut())?;
    Ok((u64::from_le_bytes(buf) >> 11) as f64 / (1u64 << 53) as f64)
}
fn start_error(stage: &str) -> impl FnOnce(String) -> Error + '_ {
    move |e| Error::new(format!("start Clodex: {stage}: {e}"))
}
fn controller(
    cfg: &config::Config,
    mut entropy: Option<Box<dyn Read + Send>>,
) -> Result<retry::Controller, Error> {
    crypto_float64(&mut entropy).map_err(|e| start_error("random source")(e.to_string()))?;
    retry::Controller::new_real(
        retry::Config {
            base_delay: cfg.retry_base_delay,
            max_delay: cfg.retry_max_delay,
            retry_after_limit: Duration::from_secs(300),
            budget: cfg.global_retry_budget,
            budget_window: cfg.retry_budget_window,
            failure_threshold: cfg.circuit_failure_threshold,
            circuit_cooldown: cfg.circuit_cooldown,
        },
        Box::new(move || crypto_float64(&mut entropy).unwrap_or(0.5)),
    )
    .map_err(|e| start_error("retry controller")(e.to_string()))
}
struct Runtime {
    store: Arc<auth::Store>,
    state: Arc<status::State>,
    catalog: Arc<catalog::Manager>,
    counter: Arc<tokenizer::Counter>,
    retry: Arc<retry::Controller>,
    transport: upstream::Client,
    explicit: bool,
}
impl Runtime {
    fn new(ctx: &Cancel, o: &mut ServeOptions) -> Result<Self, Error> {
        if o.version.is_empty() {
            return Err(Error::new("start Clodex: version is required"));
        }
        let paths = o.paths()?;
        let store = Arc::new(auth::Store::new(paths.auth));
        let state = Arc::new(status::State::new(&o.version));
        refresh_auth_status(&store, &state)
            .map_err(|e| Error::new(format!("start Clodex: {e}")))?;
        let auth = coordinator(store.clone());
        let catalog = Arc::new(manager(paths.catalog, auth.clone()));
        let res = catalog.resolve(ctx).map_err(|e| Error {
            message: format!("start Clodex: resolve model catalog: {e}"),
            canceled: e.is_canceled(),
        })?;
        state.set_catalog(res.source.to_string(), res.catalog.fetched_at);
        let cfg = &o.config;
        let defaults = config::defaults();
        let explicit = cfg.model_explicit || cfg.model != defaults.model;
        let small_explicit =
            cfg.small_fast_model_explicit || cfg.small_fast_model != defaults.small_fast_model;
        for (name, id, pinned) in [
            ("default model", &cfg.model, explicit),
            ("small fast model", &cfg.small_fast_model, small_explicit),
        ] {
            model::resolve_configured_default(&res.catalog, id, pinned)
                .map_err(|e| start_error(name)(e.to_string()))?;
        }
        let counter = Arc::new(tokenizer::Counter::new());
        let retry = Arc::new(controller(cfg, o.entropy.take())?);
        server::sync_retry_status(&state, retry.snapshot());
        let stderr = Mutex::new(o.stderr.take().unwrap_or_else(|| Box::new(io::sink())));
        let mut transport = upstream::Client::default();
        transport.auth = Some(auth);
        transport.dump_dir = paths.dump;
        transport.debug_wire = cfg.debug_wire;
        transport.on_dump_error = Some(Arc::new(move |err| {
            let _ = writeln!(
                stderr.lock().unwrap(),
                "clodex: diagnostic dump failed: {}",
                redact::text(&err.to_string())
            );
        }));
        Ok(Self {
            store,
            state,
            catalog,
            counter,
            retry,
            transport,
            explicit,
        })
    }
}

#[cfg(test)]
mod tests;

/// Compose a proxy and serve until cancellation or a listener failure.
pub fn serve(ctx: Option<&Cancel>, mut options: ServeOptions) -> Result<(), Error> {
    let ctx = ctx.ok_or_else(|| Error::new("start Clodex: nil context"))?;
    let Runtime {
        store,
        state,
        catalog,
        counter,
        retry,
        transport,
        explicit,
    } = Runtime::new(ctx, &mut options)?;
    let cfg = options.config;
    let mut engine = crate::engine::Engine::new(Arc::new(transport), retry.clone());
    engine.max_empty_retries = Some(cfg.empty_completion_retries as i32);
    engine.max_transient_retries = Some(cfg.transient_retries as i32);
    let retry_state = state.clone();
    let controller = retry.clone();
    engine.dump = Some(Arc::new(move |trigger| {
        retry_state.record_retry(trigger.reason.as_str());
        server::sync_retry_status(&retry_state, controller.snapshot())
    }));
    let rate_state = state.clone();
    engine.rate_limit = Some(Arc::new(move |snapshot| {
        rate_state.set_rate_limit(snapshot)
    }));
    let messages = server::MessagesService::new(server::MessagesOptions {
        catalog: Some(catalog.clone()),
        status: Some(state.clone()),
        default_model: cfg.model.clone(),
        default_model_explicit: explicit,
        engine: Some(engine),
        random: None,
    })
    .map_err(|e| start_error("messages service")(e.to_string()))?;
    let auth_store_id = store
        .store_id()
        .map_err(|e| Error::new(format!("resolve proxy auth store: {e}")))?;
    let handler = server::Handler::new(server::Options {
        auth_store_id,
        version: options.version,
        status: Some(state.clone()),
        catalog: Some(catalog),
        counter: Some(counter),
        default_model: cfg.model,
        default_model_explicit: explicit,
        messages: Some(Box::new(messages)),
        before_status: Some(Box::new(move |c| {
            refresh_http_status(c, &store, &state, &retry)
        })),
    })
    .map_err(|e| start_error("HTTP handler")(e.to_string()))?;
    server::serve(
        Some(ctx),
        cfg.port.into(),
        Some(Box::new(handler)),
        options.ready,
    )
    .map_err(|e| Error {
        canceled: matches!(e, server::Error::Canceled),
        message: e.to_string(),
    })
}
