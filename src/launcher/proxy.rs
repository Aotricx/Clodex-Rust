//! Loopback proxy identity probing, reuse and spawning.

use std::io::Read;
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use super::{Command, Error, ErrorKind, Options, ProbeFn, Process, ProcessError, Resolved};
use crate::catalog::decode::{Slot, decode_struct};
use crate::http;
use crate::json::{Map, Value};
use crate::util::{Cancel, format_duration, go_quote};

pub(super) const MAX_HEALTH_RESPONSE_BYTES: u64 = 64 << 10;
const HEALTH_REQUEST_TIMEOUT: Duration = Duration::from_secs(1);
const PROXY_CLEANUP_TIMEOUT: Duration = Duration::from_secs(5);

/// No HTTP service answered the loopback probe (Go `ErrProxyUnavailable`).
pub const ERR_PROXY_UNAVAILABLE: &str = "Clodex proxy unavailable";
/// The port answered but did not prove Clodex identity (Go `ErrForeignListener`).
pub const ERR_FOREIGN_LISTENER: &str = "foreign listener on Clodex port";

/// The exact identity contract served by Clodex `/healthz`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Health {
    pub auth_store_id: String,
    pub service: String,
    pub status: String,
    pub version: String,
}

impl Health {
    /// Go `json.Marshal(health)`.
    pub fn to_json(&self) -> Value {
        let mut map = Map::new();
        map.insert("auth_store", self.auth_store_id.as_str());
        map.insert("service", self.service.as_str());
        map.insert("status", self.status.as_str());
        map.insert("version", self.version.as_str());
        Value::Object(map)
    }

    /// Go `json.Unmarshal(data, &health)`.
    pub fn from_json(data: &str) -> Result<Health, String> {
        let mut health = Health::default();
        let h = &mut health;
        decode_struct(
            data,
            "Health",
            "launcher.Health",
            &mut [
                ("auth_store", Slot::Str(&mut h.auth_store_id)),
                ("service", Slot::Str(&mut h.service)),
                ("status", Slot::Str(&mut h.status)),
                ("version", Slot::Str(&mut h.version)),
            ],
        )?;
        Ok(health)
    }
}

/// What a probe may spend: Go's request context. `cancel` also fires at `deadline`.
#[derive(Clone, Debug, Default)]
pub struct ProbeContext {
    pub cancel: Cancel,
    pub deadline: Option<Instant>,
}

impl ProbeContext {
    /// Go `ctx.Err()`.
    pub fn err(&self) -> Option<Error> {
        if !self.cancel.is_cancelled() {
            return None;
        }
        if self
            .deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            Some(Error::deadline_exceeded())
        } else {
            Some(Error::canceled())
        }
    }
}

fn foreign(target: &str, detail: &str) -> Error {
    Error::with_kind(
        format!("{ERR_FOREIGN_LISTENER} at {target}: {detail}"),
        ErrorKind::ForeignListener,
    )
}

/// Performs one bounded GET and accepts only an HTTP 200 JSON Clodex identity with status ok
/// and a non-empty version.
pub fn probe_health(context: &ProbeContext, target: &str) -> Result<Health, Error> {
    if let Some(error) = context.err() {
        return Err(error);
    }
    let mut request = http::Request::new("GET", target)
        .map_err(|e| Error::new(format!("probe Clodex health: create request: {e}")))?
        .cancel(&context.cancel);
    request.deadline = context.deadline;
    let client = http::Client::default().with_timeout(HEALTH_REQUEST_TIMEOUT);
    let mut response = match client.send(request) {
        Ok(response) => response,
        Err(error) => {
            if let Some(context_error) = context.err() {
                return Err(context_error);
            }
            let (text, kind) = if error.is_timeout() {
                (ERR_FOREIGN_LISTENER, ErrorKind::ForeignListener)
            } else {
                (ERR_PROXY_UNAVAILABLE, ErrorKind::ProxyUnavailable)
            };
            return Err(Error::with_kind(
                format!("{text} at {target}: {error}"),
                kind,
            ));
        }
    };
    if response.status != 200 {
        return Err(foreign(target, &format!("HTTP {}", response.status)));
    }
    let mut body = Vec::new();
    if let Err(error) = (&mut response.body)
        .take(MAX_HEALTH_RESPONSE_BYTES + 1)
        .read_to_end(&mut body)
    {
        return Err(foreign(
            target,
            &format!("read health response: {}", crate::errno::error_text(&error)),
        ));
    }
    if body.len() as u64 > MAX_HEALTH_RESPONSE_BYTES {
        return Err(foreign(target, "oversized health response"));
    }
    let health = Health::from_json(&String::from_utf8_lossy(&body))
        .map_err(|e| foreign(target, &format!("invalid health JSON: {e}")))?;
    validate_health(target, &health)?;
    Ok(health)
}

fn validate_health(target: &str, health: &Health) -> Result<(), Error> {
    if health.service != "clodex" || health.status != "ok" || health.version.trim().is_empty() {
        return Err(foreign(
            target,
            &format!(
                "service={} status={} version={}",
                go_quote(&health.service),
                go_quote(&health.status),
                go_quote(&health.version)
            ),
        ));
    }
    Ok(())
}

pub(super) fn ensure_proxy(
    cancel: &Cancel,
    health_url: &str,
    environment: &[String],
    options: &Options,
    dependencies: &Resolved,
) -> Result<(), Error> {
    let mut probe: ProbeFn = Arc::clone(&dependencies.probe);
    if !options.auth_store_id.is_empty() {
        let (inner, expected) = (probe, options.auth_store_id.clone());
        probe = Arc::new(move |context: &ProbeContext, target: &str| {
            let health = inner(context, target)?;
            if health.auth_store_id != expected {
                return Err(Error::new(
                    "proxy uses a different CODEX_HOME or predates profile checks. Restart the proxy or select a different CLODEX_PORT",
                ));
            }
            Ok(health)
        });
    }
    let context = ProbeContext {
        cancel: cancel.clone(),
        deadline: None,
    };
    let error = match probe_once(&context, health_url, &probe) {
        Ok(()) => return Ok(()),
        Err(error) => error,
    };
    if !error.is_proxy_unavailable() {
        return Err(error.wrap("run Claude Code: refusing proxy reuse"));
    }

    let executable = (dependencies.executable)().map_err(|e| {
        Error::new(format!(
            "run Claude Code: resolve current Clodex executable: {e}"
        ))
    })?;
    if executable.trim().is_empty() {
        return Err(Error::new(
            "run Claude Code: current executable lookup returned an empty path",
        ));
    }
    // Null streams: a launcher-owned pipe would close on exit and leave the reusable proxy
    // writing to a dead pipe.
    let process = (dependencies.spawn)(
        &Cancel::new(),
        Command {
            path: executable,
            args: vec!["serve".into(), "--port".into(), options.port.to_string()],
            env: environment.to_vec(),
            detach_process_group: true,
            ..Command::default()
        },
    )
    .map_err(|e| e.wrap("run Claude Code: start Clodex proxy"))?;

    let (sender, exited) = mpsc::channel();
    let waiting = Arc::clone(&process);
    thread::spawn(move || {
        let _ = sender.send(waiting.wait());
    });
    wait_for_proxy(cancel, health_url, &*process, &exited, options, &probe)
}

fn wait_for_proxy(
    cancel: &Cancel,
    health_url: &str,
    process: &dyn Process,
    exited: &Receiver<Result<(), ProcessError>>,
    options: &Options,
    probe: &ProbeFn,
) -> Result<(), Error> {
    let deadline = Instant::now() + options.ready_timeout;
    let ready = ProbeContext {
        cancel: cancel.child(),
        deadline: Some(deadline),
    };
    // Fires `ready` at the deadline; stopped when this function returns.
    let stop = Cancel::new();
    let timer = {
        let (stop, ready, timeout) = (stop.clone(), ready.cancel.clone(), options.ready_timeout);
        thread::spawn(move || {
            if stop.sleep(timeout).is_ok() {
                ready.cancel();
            }
        })
    };
    struct StopTimer(Cancel, Option<thread::JoinHandle<()>>);
    impl Drop for StopTimer {
        fn drop(&mut self) {
            self.0.cancel();
            if let Some(timer) = self.1.take() {
                let _ = timer.join();
            }
        }
    }
    let _stop = StopTimer(stop, Some(timer));

    let timeout_error = || {
        if cancel.is_cancelled() {
            return Error::canceled();
        }
        Error::new(format!(
            "run Claude Code: proxy did not become healthy within {}",
            format_duration(options.ready_timeout)
        ))
    };
    let mut next_tick = Instant::now() + options.probe_interval;
    loop {
        let result = probe_once(&ready, health_url, probe);
        if ready.cancel.is_cancelled() {
            return Err(Error::join(
                timeout_error(),
                stop_failed_proxy(process, exited),
            ));
        }
        let error = match result {
            Ok(()) => return Ok(()),
            Err(error) => error,
        };
        if !error.is_proxy_unavailable() {
            let cleanup = stop_failed_proxy(process, exited);
            return Err(Error::join(
                error.wrap("run Claude Code: spawned proxy failed identity check"),
                cleanup,
            ));
        }

        // Go's select over readiness, the child's exit and the ticker.
        loop {
            if ready.cancel.is_cancelled() {
                return Err(Error::join(
                    timeout_error(),
                    stop_failed_proxy(process, exited),
                ));
            }
            let now = Instant::now();
            if now >= next_tick {
                next_tick = now + options.probe_interval;
                break;
            }
            let slice = (next_tick - now).min(Duration::from_millis(5));
            match exited.recv_timeout(slice) {
                Err(RecvTimeoutError::Timeout) => continue,
                Err(RecvTimeoutError::Disconnected) => {
                    thread::sleep(slice);
                    continue;
                }
                Ok(wait_result) => {
                    let probe_result = probe_once(&ready, health_url, probe);
                    if ready.cancel.is_cancelled() {
                        return Err(timeout_error());
                    }
                    let probe_error = match probe_result {
                        Ok(()) => return Ok(()),
                        Err(error) => error,
                    };
                    if !probe_error.is_proxy_unavailable() {
                        return Err(probe_error
                            .wrap("run Claude Code: spawned proxy failed identity check"));
                    }
                    return Err(match wait_result {
                        Ok(()) => {
                            Error::new("run Claude Code: proxy exited before becoming healthy")
                        }
                        Err(error) => Error::new(format!(
                            "run Claude Code: proxy exited before becoming healthy: {error}"
                        )),
                    });
                }
            }
        }
    }
}

fn probe_once(context: &ProbeContext, target: &str, probe: &ProbeFn) -> Result<(), Error> {
    let health = probe(context, target)?;
    validate_health(target, &health)
}

fn stop_failed_proxy(
    process: &dyn Process,
    exited: &Receiver<Result<(), ProcessError>>,
) -> Option<Error> {
    let kill_error = process.kill().err();
    match exited.recv_timeout(PROXY_CLEANUP_TIMEOUT) {
        Ok(_) | Err(RecvTimeoutError::Disconnected) => {
            kill_error.map(|e| Error::new(format!("kill failed proxy: {e}")))
        }
        Err(RecvTimeoutError::Timeout) => Some(match kill_error {
            Some(e) => Error::new(format!(
                "kill failed proxy: {e}\nwait for failed proxy timed out"
            )),
            None => Error::new("wait for failed proxy timed out"),
        }),
    }
}
