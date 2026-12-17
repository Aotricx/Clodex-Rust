//! The interactive browser login: a loopback HTTP server receives the OAuth redirect.

use std::io::{self, Write};
use std::net::{Ipv4Addr, Ipv6Addr, TcpListener};
use std::process::{Command, Stdio};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::Duration;

use super::{
    BoxError, Client, OAuthCallbackError, OAuthError, RandomSource, TokenSet, generate_pkce,
    read_random,
};
use crate::encoding::RAW_URL_ENCODING;
use crate::http::{ResponseWriter, Server, ServerConfig, ServerRequest, Url, status};
use crate::util::{Cancel, go_quote};

pub const DEFAULT_CALLBACK_PORT: u16 = 1455;
pub const FALLBACK_CALLBACK_PORT: u16 = 1457;

const READ_HEADER_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a finished login waits for its page to reach the browser.
const PAGE_TIMEOUT: Duration = Duration::from_secs(5);

/// Shows the authorization URL to the user. Runs on its own thread and may block: the login
/// completes, fails or is cancelled without waiting for it.
pub type Opener = Arc<dyn Fn(&str) -> Result<(), BoxError> + Send + Sync>;

/// A terminal request on the callback route.
enum Callback {
    Code {
        code: String,
        /// Tells the browser whether the exchange succeeded; dropping it means cancelled.
        reply: mpsc::Sender<bool>,
        /// Disconnects once the browser's page has been written.
        done: mpsc::Receiver<()>,
    },
    Failed(OAuthError),
}

enum Event {
    Callback(Callback),
    Opener(Result<(), BoxError>),
    ServerStopped(String),
    Cancelled,
}

impl Client {
    /// Runs the authorization-code login. `None` opens the system browser.
    pub fn login(&self, cancel: &Cancel, opener: Option<Opener>) -> Result<TokenSet, OAuthError> {
        self.login_tracked(cancel, opener, &Arc::new(()))
    }

    /// [`Client::login`], where every spawned thread holds a clone of `threads`.
    pub(super) fn login_tracked(
        &self,
        cancel: &Cancel,
        opener: Option<Opener>,
        threads: &Arc<()>,
    ) -> Result<TokenSet, OAuthError> {
        let pkce = generate_pkce(self.random.as_ref())?;
        let state = generate_state(self.random.as_ref())?;
        let (listener, port) =
            listen_for_callback(&callback_port_candidates(&self.callback_ports))?;
        let ipv6_listener = TcpListener::bind((Ipv6Addr::LOCALHOST, port)).ok();

        let (events, received) = mpsc::channel();
        let login_cancel = cancel.child();
        let _server = CallbackServer::start(
            [Some(listener), ipv6_listener].into_iter().flatten(),
            login_cancel.clone(),
            state.clone(),
            events.clone(),
            threads,
        );

        let redirect_uri = format!("http://localhost:{port}/auth/callback");
        let authorize_url = self.authorize_url(&redirect_uri, &pkce, &state)?;
        let opener = opener.unwrap_or_else(|| {
            let cancel = login_cancel.clone();
            Arc::new(move |url: &str| {
                open_browser_with(current_os(), url, |name, args| {
                    run_browser_command(&cancel, name, args)
                })
                .map_err(BoxError::from)
            })
        });
        spawn_tracked(threads, {
            let events = events.clone();
            move || {
                let _ = events.send(Event::Opener(opener(&authorize_url)));
            }
        });
        spawn_tracked(threads, {
            let login_cancel = login_cancel.clone();
            move || {
                login_cancel.wait();
                let _ = events.send(Event::Cancelled);
            }
        });

        loop {
            match received.recv() {
                Ok(Event::Opener(Ok(()))) => {}
                Ok(Event::Opener(Err(error))) => return Err(OAuthError::OpenBrowser(error)),
                Ok(Event::ServerStopped(error)) => {
                    return Err(OAuthError::Message(format!(
                        "serve OAuth callback: {error}"
                    )));
                }
                Ok(Event::Callback(Callback::Failed(error))) => return Err(error),
                Ok(Event::Callback(Callback::Code { code, reply, done })) => {
                    let exchanged = self.exchange_code(&login_cancel, &code, &redirect_uri, &pkce);
                    if reply.send(exchanged.is_ok()).is_ok() {
                        let _ = done.recv_timeout(PAGE_TIMEOUT);
                    }
                    return exchanged.map_err(|error| OAuthError::Exchange(Box::new(error)));
                }
                Ok(Event::Cancelled) | Err(_) => return Err(OAuthError::Canceled),
            }
        }
    }
}

fn spawn_tracked<T: Send + 'static>(
    threads: &Arc<()>,
    work: impl FnOnce() -> T + Send + 'static,
) -> thread::JoinHandle<T> {
    let token = Arc::clone(threads);
    thread::spawn(move || {
        let _token = token;
        work()
    })
}

fn callback_port_candidates(configured: &[u16]) -> Vec<u16> {
    if configured.is_empty() {
        vec![DEFAULT_CALLBACK_PORT, FALLBACK_CALLBACK_PORT]
    } else {
        configured.to_vec()
    }
}

fn listen_for_callback(ports: &[u16]) -> Result<(TcpListener, u16), OAuthError> {
    let mut failures = Vec::new();
    for &port in ports {
        let bound = TcpListener::bind((Ipv4Addr::LOCALHOST, port))
            .and_then(|listener| Ok((listener.local_addr()?.port(), listener)));
        match bound {
            Ok((actual_port, listener)) => return Ok((listener, actual_port)),
            Err(error) => failures.push(format!(
                "bind OAuth callback 127.0.0.1:{port}: listen tcp4 127.0.0.1:{port}: bind: {}",
                errno_text(&error)
            )),
        }
    }
    if failures.is_empty() {
        return Err(OAuthError::message("no OAuth callback ports configured"));
    }
    Err(OAuthError::Message(failures.join("\n")))
}

/// An OS error the way Go's `syscall.Errno` prints it: no code, lower-case start.
fn errno_text(error: &io::Error) -> String {
    let text = error.to_string();
    let text = text.split(" (os error ").next().unwrap_or_default();
    let mut chars = text.chars();
    chars.next().map_or(String::new(), |first| {
        first.to_lowercase().chain(chars).collect()
    })
}

fn generate_state(random: Option<&RandomSource>) -> Result<String, OAuthError> {
    let mut buffer = [0u8; 32];
    read_random(random, &mut buffer)
        .map_err(|error| OAuthError::Message(format!("generate OAuth state: {error}")))?;
    Ok(RAW_URL_ENCODING.encode(buffer))
}

// ---------------------------------------------------------------------------------------------
// Callback server

/// Serves the callback route until dropped. Dropping it cancels the login, releases the port
/// and closes every connection.
struct CallbackServer {
    server: Server,
    cancel: Cancel,
    serving: Vec<thread::JoinHandle<()>>,
}

impl CallbackServer {
    fn start(
        listeners: impl Iterator<Item = TcpListener>,
        cancel: Cancel,
        expected_state: String,
        events: mpsc::Sender<Event>,
        threads: &Arc<()>,
    ) -> Self {
        let config = ServerConfig {
            read_header_timeout: READ_HEADER_TIMEOUT,
            base: cancel.clone(),
            ..ServerConfig::default()
        };
        // Every connection thread keeps the handler, and so this token, alive.
        let token = Arc::clone(threads);
        let callbacks = events.clone();
        let handler = move |request: &mut ServerRequest, writer: &mut ResponseWriter| {
            let _token = &token;
            handle_callback(request, writer, &expected_state, &callbacks);
        };
        let server = Server::new(handler, config);
        let serving = listeners
            .map(|listener| {
                let (server, events) = (server.clone(), events.clone());
                spawn_tracked(threads, move || {
                    if let Err(error) = server.serve(listener) {
                        let _ = events.send(Event::ServerStopped(errno_text(&error)));
                    }
                })
            })
            .collect();
        CallbackServer {
            server,
            cancel,
            serving,
        }
    }
}

impl Drop for CallbackServer {
    fn drop(&mut self) {
        self.cancel.cancel();
        self.server.close();
        for handle in self.serving.drain(..) {
            let _ = handle.join();
        }
    }
}

/// Compares the callback's `state` with ours in time that does not depend on where they differ
/// (only on their lengths, which are public), so the secret cannot be recovered byte by byte.
fn state_matches(got: &str, expected: &str) -> bool {
    crate::crypto::constant_time_eq(got.as_bytes(), expected.as_bytes())
}

/// Go `callbackHandler`.
fn handle_callback(
    request: &ServerRequest,
    writer: &mut ResponseWriter,
    expected_state: &str,
    events: &mpsc::Sender<Event>,
) {
    if request.url.path != "/auth/callback" {
        return writer.error("Not Found", status::NOT_FOUND);
    }
    if request.method != "GET" {
        writer.headers().set("Allow", "GET");
        return writer.error("Method Not Allowed", status::METHOD_NOT_ALLOWED);
    }
    let query = request.url.query();
    if !state_matches(query.get("state"), expected_state) {
        return writer.error("State mismatch", status::BAD_REQUEST);
    }
    let fail = |writer: &mut ResponseWriter, title, message, error| {
        // The page comes first: the login ends, closing this connection, on the event.
        write_login_page(writer, status::BAD_REQUEST, title, message);
        let _ = events.send(Event::Callback(Callback::Failed(error)));
    };
    if !query.get("error").is_empty() {
        let error = OAuthError::Callback(OAuthCallbackError {
            code: query.get("error").to_owned(),
            description: query.get("error_description").to_owned(),
        });
        let message = "Authorization was not completed.";
        return fail(writer, "Login failed", message, error);
    }
    let code = query.get("code");
    if code.is_empty() {
        let title = "Missing authorization code";
        let error = OAuthError::message("missing authorization code");
        return fail(writer, title, "Sign-in could not be completed.", error);
    }

    let (reply, replied) = mpsc::channel();
    let (_done, done) = mpsc::channel();
    let sent = events.send(Event::Callback(Callback::Code {
        code: code.to_owned(),
        reply,
        done,
    }));
    let (status, title, message) = match sent.ok().and_then(|()| replied.recv().ok()) {
        Some(true) => (status::OK, "Login successful", "You may close this window."),
        Some(false) => (
            status::BAD_GATEWAY,
            "Login failed",
            "The authorization code could not be exchanged.",
        ),
        None => (
            status::REQUEST_TIMEOUT,
            "Login cancelled",
            "The login request is no longer active.",
        ),
    };
    write_login_page(writer, status, title, message);
}

fn write_login_page(writer: &mut ResponseWriter, status: u16, title: &str, message: &str) {
    let (title, message) = (escape_html(title), escape_html(message));
    let page = format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>{title}</title></head><body><h1>{title}</h1><p>{message}</p></body></html>"
    );
    let headers = writer.headers();
    headers.set("Content-Type", "text/html; charset=utf-8");
    headers.set("Cache-Control", "no-store");
    headers.set("Connection", "close");
    // Unlike Go's chunked page, complete once flushed: the login then closes the connection.
    headers.set("Content-Length", page.len().to_string());
    writer.write_header(status);
    let _ = writer
        .write_all(page.as_bytes())
        .and_then(|()| writer.flush());
}

/// Go `html.EscapeString`.
fn escape_html(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('\'', "&#39;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&#34;")
}

// ---------------------------------------------------------------------------------------------
// Browser

/// Opens `raw_url` in the system browser.
pub fn open_browser(raw_url: &str) -> Result<(), OAuthError> {
    open_browser_with(current_os(), raw_url, |name, args| {
        run_browser_command(&Cancel::new(), name, args)
    })
}

/// The host OS under Go's `runtime.GOOS` name.
fn current_os() -> &'static str {
    match std::env::consts::OS {
        "macos" => "darwin",
        other => other,
    }
}

fn open_browser_with(
    os: &str,
    raw_url: &str,
    run: impl FnOnce(&str, &[&str]) -> Result<(), String>,
) -> Result<(), OAuthError> {
    let valid = Url::parse_request_uri(raw_url).is_ok_and(|url| {
        matches!(url.scheme.as_str(), "http" | "https")
            && !url.host.is_empty()
            && url.user.is_none()
    });
    if !valid {
        return Err(OAuthError::message(
            "browser URL must be an absolute http or https URL without credentials",
        ));
    }
    let result = match os {
        "darwin" => run("open", &[raw_url]),
        "linux" => run("xdg-open", &[raw_url]),
        "windows" => run("rundll32", &["url.dll,FileProtocolHandler", raw_url]),
        _ => {
            return Err(OAuthError::Message(format!(
                "open browser: unsupported operating system {}",
                go_quote(os)
            )));
        }
    };
    result.map_err(|error| OAuthError::Message(format!("start browser command: {error}")))
}

/// Go `exec.CommandContext(ctx, name, args...).Run()`.
fn run_browser_command(cancel: &Cancel, name: &str, args: &[&str]) -> Result<(), String> {
    cancel.check().map_err(|error| error.to_string())?;
    let mut child = Command::new(name)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| match error.kind() {
            io::ErrorKind::NotFound => {
                format!(
                    "exec: {}: executable file not found in $PATH",
                    go_quote(name)
                )
            }
            _ => format!("fork/exec {name}: {}", errno_text(&error)),
        })?;
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => return Ok(()),
            Ok(Some(status)) => {
                return Err(match status.code() {
                    Some(code) => format!("exit status {code}"),
                    None => status.to_string(),
                });
            }
            Ok(None) => {
                if let Err(error) = cancel.sleep(Duration::from_millis(20)) {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(error.to_string());
                }
            }
            Err(error) => return Err(errno_text(&error)),
        }
    }
}

#[cfg(test)]
mod tests;
