use clodex::{
    auth, config, launcher, notices, redact,
    util::{Cancel, go_quote},
};
use std::io::{self, Write};

#[derive(Debug)]
pub enum Action<'a> {
    Serve(config::Config),
    Claude(&'a [String], config::Config),
    Login,
    Device,
    Status,
    Logout,
}
#[derive(Debug)]
pub struct Failure {
    pub message: String,
    pub canceled: bool,
    pub code: i32,
}
impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}
impl std::error::Error for Failure {}
impl Failure {
    pub fn new(e: impl std::fmt::Display) -> Self {
        Self {
            message: e.to_string(),
            canceled: false,
            code: 1,
        }
    }
    pub fn command(e: impl std::fmt::Display, canceled: bool) -> Self {
        Self {
            canceled,
            ..Self::new(e)
        }
    }
    pub fn launcher(e: launcher::Error) -> Self {
        Self {
            code: exit_code(e.process_error()),
            ..Self::command(&e, e.is_canceled())
        }
    }
    pub fn report(self, w: &mut impl Write) -> i32 {
        if self.canceled {
            return 130;
        }
        let _ = writeln!(w, "clodex: {}", redact::text(&self.message));
        self.code
    }
}
fn exit_code(error: Option<&launcher::ProcessError>) -> i32 {
    #[cfg(unix)]
    if let Some(launcher::ProcessError::Exit(status)) = error {
        use std::os::unix::process::ExitStatusExt;
        if let Some(signal) = status.signal() {
            return 128 + signal;
        }
    }
    error
        .and_then(launcher::ProcessError::exit_code)
        .unwrap_or(1)
}
pub fn run(
    ctx: Option<&Cancel>,
    args: &[String],
    version: &str,
    out: &mut impl Write,
    lookup: impl Fn(&str) -> Option<String>,
    execute: impl FnOnce(&Cancel, Action<'_>) -> Result<(), Failure>,
) -> Result<(), Failure> {
    let ctx = ctx.ok_or_else(|| Failure::new("nil command context"))?;
    let Some((command, args)) = args.split_first() else {
        return Err(Failure::new("command is required; run clodex help"));
    };
    let usage = |out: &mut dyn Write| out.write_all(USAGE.as_bytes()).map_err(Failure::new);
    let action = match command.as_str() {
        "serve" => match config::load_serve(args, lookup) {
            Ok(c) => Action::Serve(c),
            Err(e) if e.is_help() => return writeln!(out, "{e}").map_err(Failure::new),
            Err(e) => return Err(Failure::new(e)),
        },
        "auth" | "claude" if args.len() == 1 && matches!(args[0].as_str(), "--help" | "-h") => {
            return usage(out);
        }
        "auth" => match args {
            [] => {
                return Err(Failure::new(
                    "auth command is required: login, device, status, or logout",
                ));
            }
            [a] => match a.as_str() {
                "login" => Action::Login,
                "device" => Action::Device,
                "status" => Action::Status,
                "logout" => Action::Logout,
                _ => {
                    return Err(Failure::new(format!(
                        "unknown auth command {}",
                        go_quote(a)
                    )));
                }
            },
            [a, ..] => return Err(Failure::new(format!("auth {a} takes no arguments"))),
        },
        "claude" => Action::Claude(
            args,
            config::load_serve::<String, _>(&[], lookup).map_err(Failure::new)?,
        ),
        "version" | "licenses" | "help" | "-h" | "--help" => {
            let cmd = match command.as_str() {
                "version" | "licenses" => command.as_str(),
                _ => "help",
            };
            if !args.is_empty() {
                return Err(Failure::new(format!("{cmd} takes no arguments")));
            }
            return match cmd {
                "version" => writeln!(out, "{version}").map_err(Failure::new),
                "licenses" => out
                    .write_all(notices::text().as_bytes())
                    .map_err(Failure::new),
                _ => usage(out),
            };
        }
        _ => {
            return Err(Failure::new(format!(
                "unknown command {}; run clodex help",
                go_quote(command)
            )));
        }
    };
    execute(ctx, action)
}
pub fn require_codex_auth(store: &auth::Store) -> io::Result<()> {
    match store.read() {
        Ok(_) => Ok(()),
        Err(e) if e.is_not_found() => {
            let path = store.path.display();
            let message = format!(
                "clodex claude requires credentials in {path}; run clodex auth login or clodex auth device first: {e}"
            );
            Err(io::Error::new(io::ErrorKind::NotFound, message))
        }
        Err(e) => Err(io::Error::other(e)),
    }
}
const USAGE: &str = r#"Clodex runs GPT/Codex models inside Claude Code through a local proxy.

Usage:
  clodex serve [--port N] [--debug-wire]
  clodex auth login
  clodex auth device
  clodex auth status
  clodex auth logout    Remove the login file shared with Codex CLI
  clodex claude [--model MODEL] [--small-fast-model MODEL] [-- <claude args>]
  clodex version
  clodex licenses
  clodex help

The proxy always binds 127.0.0.1. Configuration also accepts CLODEX_PORT,
CLODEX_MODEL, CLODEX_SMALL_FAST_MODEL, CLODEX_DEBUG_WIRE, and retry variables.
"#;
#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        time::{Duration, SystemTime},
    };
    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }
    fn dispatch(
        a: &[&str],
        f: impl FnOnce(Action<'_>) -> Result<(), Failure>,
    ) -> Result<(), Failure> {
        run(
            Some(&Cancel::new()),
            &args(a),
            "test-version",
            &mut vec![],
            |_| None,
            |_, action| f(action),
        )
    }
    #[test]
    fn serve_environment_and_flags() {
        let mut got = None;
        run(
            Some(&Cancel::new()),
            &args(&["serve", "--port", "9002", "--debug-wire"]),
            "",
            &mut vec![],
            |k| match k {
                "CLODEX_MODEL" => Some("gpt-5.5:xhigh".into()),
                "CLODEX_PORT" => Some("9001".into()),
                _ => None,
            },
            |_, a| {
                let Action::Serve(c) = a else { panic!() };
                got = Some(c);
                Ok(())
            },
        )
        .unwrap();
        let c = got.unwrap();
        assert_eq!(c.port, 9002);
        assert_eq!(c.model, "gpt-5.5:xhigh");
        assert!(c.debug_wire)
    }
    #[test]
    fn auth_commands() {
        for cmd in ["login", "device", "status", "logout"] {
            let mut called = "";
            dispatch(&["auth", cmd], |a| {
                called = match a {
                    Action::Login => "login",
                    Action::Device => "device",
                    Action::Status => "status",
                    Action::Logout => "logout",
                    _ => panic!(),
                };
                Ok(())
            })
            .unwrap();
            assert_eq!(called, cmd)
        }
    }
    #[test]
    fn claude_preserves_arguments_and_defaults() {
        let a = args(&["claude", "--model", "gpt-5.4:high", "--", "-p", "say hi"]);
        let mut got = None;
        run(
            Some(&Cancel::new()),
            &a,
            "",
            &mut vec![],
            |k| (k == "CLODEX_MODEL").then(|| "gpt-5.6-terra:high".into()),
            |_, action| {
                let Action::Claude(args, c) = action else {
                    panic!()
                };
                got = Some((args.to_vec(), c));
                Ok(())
            },
        )
        .unwrap();
        let (args, c) = got.unwrap();
        assert_eq!(args, a[1..]);
        assert_eq!(c.model, "gpt-5.6-terra:high")
    }
    #[test]
    fn metadata_and_errors() {
        for (a, want, err) in [
            ("version", "test-version", false),
            ("licenses", "Third-Party Notices", false),
            ("help", "clodex auth logout", false),
            ("auth --help", "clodex auth logout", false),
            ("claude --help", "clodex claude", false),
            ("", "command is required", true),
            ("wat", "unknown command", true),
            ("version extra", "version takes no arguments", true),
            ("auth wat", "unknown auth command", true),
        ] {
            let mut out = vec![];
            let result = run(
                Some(&Cancel::new()),
                &args(&a.split_whitespace().collect::<Vec<_>>()),
                "test-version",
                &mut out,
                |_| None,
                |_, _| panic!("unexpected dispatch"),
            );
            if err {
                assert!(result.unwrap_err().to_string().contains(want))
            } else {
                result.unwrap();
                assert!(String::from_utf8(out).unwrap().contains(want))
            }
        }
    }
    #[test]
    fn serve_help_prints_to_stdout() {
        let mut output = vec![];
        run(
            Some(&Cancel::new()),
            &args(&["serve", "--help"]),
            "test-version",
            &mut output,
            |_| None,
            |_, _| panic!("serve started despite --help"),
        )
        .unwrap();
        assert!(String::from_utf8(output).unwrap().contains("--port"));
    }
    fn with_store(f: impl FnOnce(&auth::Store)) {
        let dir = std::env::temp_dir().join(clodex::encoding::hex_encode(
            clodex::crypto::random_bytes(16),
        ));
        fs::create_dir(&dir).unwrap();
        f(&auth::Store::new(dir.join("auth.json")));
        fs::remove_dir_all(dir).unwrap()
    }
    #[test]
    fn missing_credentials() {
        with_store(|s| {
            let s = auth::Store::new(s.path.parent().unwrap().join("missing/auth.json"));
            let e = require_codex_auth(&s).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::NotFound);
            assert!(e.to_string().contains(&format!("clodex claude requires credentials in {}; run clodex auth login or clodex auth device first",s.path.display())));
            assert!(
                e.to_string().contains("open")
                    || e.to_string().contains(&s.path.display().to_string())
            )
        })
    }
    #[test]
    fn valid_credentials() {
        with_store(|s| {
            use clodex::{encoding::RAW_URL_ENCODING as B, util};
            let now = SystemTime::now();
            let exp = util::unix_parts(now + Duration::from_secs(3600)).0;
            let token=format!("{}.{}.sig",B.encode(r#"{"alg":"none"}"#),B.encode(format!(r#"{{"email":"claude-auth@example.test","https://api.openai.com/auth":{{"chatgpt_plan_type":"plus"}},"exp":{exp}}}"#)));
            fs::write(&s.path,format!(r#"{{"auth_mode":"chatgpt","tokens":{{"id_token":"{token}","access_token":"{token}","refresh_token":"refresh-token","account_id":null}},"last_refresh":"{}"}}"#,util::format_rfc3339_nano(now))).unwrap();
            require_codex_auth(s).unwrap()
        })
    }
    #[test]
    fn corrupt_credentials() {
        with_store(|s| {
            fs::write(&s.path, r#"{"auth_mode":"chatgpt","tokens":{}}"#).unwrap();
            assert_ne!(
                require_codex_auth(s).unwrap_err().kind(),
                io::ErrorKind::NotFound
            )
        })
    }
    #[test]
    fn canceled_is_quiet() {
        let mut out = vec![];
        assert_eq!(
            Failure::command("run Claude Code: claude exited: context canceled", true)
                .report(&mut out),
            130
        );
        assert!(out.is_empty())
    }
    #[test]
    fn prints_other_failures() {
        let mut out = vec![];
        assert_eq!(Failure::new("serve failed").report(&mut out), 1);
        assert_eq!(out, b"clodex: serve failed\n")
    }
    #[test]
    #[cfg(unix)]
    fn signaled_child() {
        if std::env::var("CLODEX_SIGNAL_EXIT_HELPER").as_deref() == Ok("1") {
            loop {
                std::thread::park()
            }
        }
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("signaled_child")
            .env("CLODEX_SIGNAL_EXIT_HELPER", "1")
            .spawn()
            .unwrap();
        child.kill().unwrap();
        assert_eq!(
            exit_code(Some(&launcher::ProcessError::Exit(child.wait().unwrap()))),
            137
        )
    }
    #[test]
    fn propagates_subcommand_failure() {
        let e = Failure::new("serve failed");
        let p = e.message.as_ptr();
        assert_eq!(
            dispatch(&["serve"], |_| Err(e))
                .unwrap_err()
                .message
                .as_ptr(),
            p
        )
    }
}
