//! Clodex proxy, OAuth commands and Claude Code launcher.
mod cli;
use cli::{Action, Failure};
use clodex::{
    app, auth, commandauth, config, launcher, oauth,
    util::{self, Cancel},
};
use std::{
    io::{self, Write},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

const VERSION: &str = env!("CLODEX_VERSION");
static INTERRUPTED: AtomicBool = AtomicBool::new(false);

#[cfg(unix)]
fn install_signals() {
    extern "C" fn interrupt(_: i32) {
        INTERRUPTED.store(true, Ordering::Relaxed)
    }
    unsafe extern "C" {
        fn signal(sig: i32, handler: extern "C" fn(i32)) -> usize;
    }
    // SAFETY: the handlers have process lifetime and only store an atomic flag.
    unsafe {
        signal(2, interrupt);
        signal(15, interrupt);
    }
}
#[cfg(windows)]
fn install_signals() {
    extern "system" fn interrupt(event: u32) -> i32 {
        if event <= 2 || matches!(event, 5 | 6) {
            INTERRUPTED.store(true, Ordering::Relaxed);
            1
        } else {
            0
        }
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn SetConsoleCtrlHandler(handler: extern "system" fn(u32) -> i32, add: i32) -> i32;
    }
    // SAFETY: the handler has process lifetime and the console callback ABI.
    unsafe {
        SetConsoleCtrlHandler(interrupt, 1);
    }
}
fn main() {
    install_signals();
    let ctx = Cancel::new();
    let signal = ctx.clone();
    std::thread::spawn(move || {
        while !INTERRUPTED.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_millis(10))
        }
        signal.cancel()
    });
    let args = std::env::args_os()
        .skip(1)
        .map(|s| s.to_string_lossy().into_owned())
        .collect::<Vec<_>>();
    if let Err(e) = cli::run(
        Some(&ctx),
        &args,
        VERSION,
        &mut io::stdout(),
        config::os_lookup_env,
        execute,
    ) {
        std::process::exit(e.report(&mut io::stderr()))
    }
}
fn execute(ctx: &Cancel, action: Action<'_>) -> Result<(), Failure> {
    match action {
        Action::Serve(config) => app::serve(
            Some(ctx),
            app::ServeOptions {
                config,
                version: VERSION.into(),
                stderr: Some(Box::new(io::stderr())),
                ready: Some(Box::new(|addr| {
                    let _ = writeln!(io::stderr(), "clodex {VERSION} listening on http://{addr}");
                })),
                ..Default::default()
            },
        )
        .map_err(|e| Failure::command(&e, e.canceled)),
        Action::Claude(args, cfg) => run_claude(ctx, args, cfg),
        auth => run_auth(ctx, auth),
    }
}
fn run_claude(ctx: &Cancel, args: &[String], cfg: config::Config) -> Result<(), Failure> {
    let paths = app::default_paths(None).map_err(Failure::new)?;
    let store = Arc::new(auth::Store::new(paths.auth));
    cli::require_codex_auth(&store).map_err(Failure::new)?;
    let catalog = app::manager(paths.catalog, app::coordinator(store.clone()));
    let auth_store_id = store
        .store_id()
        .map_err(|e| Failure::new(format!("resolve launcher auth store: {e}")))?;
    launcher::run(
        ctx,
        args,
        launcher::Options {
            auth_store_id,
            port: cfg.port.into(),
            model: cfg.model,
            model_explicit: cfg.model_explicit,
            small_fast_model: cfg.small_fast_model,
            small_fast_model_explicit: cfg.small_fast_model_explicit,
            dependencies: launcher::Dependencies {
                catalog: Some(Arc::new(catalog)),
                ..Default::default()
            },
            ..Default::default()
        },
    )
    .map_err(Failure::launcher)
}
fn run_auth(ctx: &Cancel, action: Action<'_>) -> Result<(), Failure> {
    let failed = |e: commandauth::CommandError| Failure::command(&e, e.is_canceled());
    let path = commandauth::default_auth_path().map_err(failed)?;
    let mut service = commandauth::Service {
        oauth: Some(Box::<oauth::Client>::default()),
        store: Some(auth::Store::new(path)),
        writer: Some(Box::new(io::stdout())),
        ..Default::default()
    };
    match action {
        Action::Login | Action::Device => {
            let s = if matches!(action, Action::Login) {
                service.browser_login(ctx)
            } else {
                service.device_login(ctx)
            }
            .map_err(failed)?;
            let expiry = s
                .expiry
                .map(util::format_rfc3339)
                .unwrap_or_else(|| "unknown".into());
            writeln!(
                io::stdout(),
                "authenticated source={} account={} plan={} expiry={expiry}",
                s.source,
                s.account,
                s.plan
            )
            .map_err(Failure::new)
        }
        Action::Status => service
            .status(ctx, &commandauth::StatusFormat::TEXT)
            .map(|_| ())
            .map_err(failed),
        Action::Logout => {
            service.logout(ctx).map_err(failed)?;
            writeln!(io::stdout(), "logged out").map_err(Failure::new)
        }
        _ => unreachable!("auth subcommand"),
    }
}
