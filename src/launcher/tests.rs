use std::io::{Cursor, Write as _};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::Duration;

use super::proxy::MAX_HEALTH_RESPONSE_BYTES;
use super::*;
use crate::catalog::{Model, ReasoningLevel, Source};
use crate::http::server::{ResponseWriter, Server, ServerConfig, ServerRequest};
use crate::http::testing::TestServer;
use crate::json::{self, Value};
use crate::testutil::TempDir;

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

fn unavailable() -> Error {
    Error::with_kind(ERR_PROXY_UNAVAILABLE, ErrorKind::ProxyUnavailable)
}

fn foreign_listener() -> Error {
    Error::with_kind(ERR_FOREIGN_LISTENER, ErrorKind::ForeignListener)
}

#[test]
fn parse_claude_args() {
    struct Case {
        name: &'static str,
        args: Vec<String>,
        want: Arguments,
        want_err: &'static str,
    }
    let ok = |name, args: &[&str], want| Case {
        name,
        args: strings(args),
        want,
        want_err: "",
    };
    let fail = |name, args: &[&str], want_err| Case {
        name,
        args: strings(args),
        want: Arguments::default(),
        want_err,
    };
    let cases = [
        ok(
            "defaults and passthrough",
            &["--", "-p", "write a file", "--model", "belongs-to-claude"],
            Arguments {
                model: "gpt-main:medium".into(),
                small_fast_model: "gpt-small:low".into(),
                claude_args: strings(&["-p", "write a file", "--model", "belongs-to-claude"]),
                ..Arguments::default()
            },
        ),
        ok(
            "launcher overrides",
            &[
                "--model",
                "gpt-main:xhigh",
                "--small-fast-model=gpt-small:medium",
                "--",
                "--verbose",
            ],
            Arguments {
                model: "gpt-main:xhigh".into(),
                small_fast_model: "gpt-small:medium".into(),
                claude_args: strings(&["--verbose"]),
                model_override: true,
                small_fast_override: true,
            },
        ),
        ok(
            "no Claude arguments",
            &[],
            Arguments {
                model: "gpt-main:medium".into(),
                small_fast_model: "gpt-small:low".into(),
                ..Arguments::default()
            },
        ),
        fail("missing model", &["--model"], "--model requires"),
        fail("empty model", &["--model="], "--model must not be empty"),
        fail(
            "missing small model",
            &["--small-fast-model"],
            "--small-fast-model requires",
        ),
        fail(
            "unknown launcher flag",
            &["--verbose"],
            "Claude arguments must follow --",
        ),
        fail(
            "positional before delimiter",
            &["hello"],
            "Claude arguments must follow --",
        ),
    ];
    for case in cases {
        let got = parse(&case.args, "gpt-main:medium", "gpt-small:low");
        if !case.want_err.is_empty() {
            match got {
                Err(e) if e.to_string().contains(case.want_err) => {}
                other => panic!(
                    "{}: parse() = {other:?}, want error containing {:?}",
                    case.name, case.want_err
                ),
            }
            continue;
        }
        assert_eq!(got.unwrap(), case.want, "{}", case.name);
    }
}

#[test]
fn probe_health_table() {
    struct Case {
        name: &'static str,
        status: u16,
        body: String,
        want: Option<Health>,
    }
    let case = |name, status, body: &str, want| Case {
        name,
        status,
        body: body.to_owned(),
        want,
    };
    let cases = [
        case(
            "healthy",
            200,
            r#"{"service":"clodex","status":"ok","version":"v0.1.0"}"#,
            Some(Health {
                service: "clodex".into(),
                status: "ok".into(),
                version: "v0.1.0".into(),
                ..Health::default()
            }),
        ),
        case(
            "foreign service",
            200,
            r#"{"service":"other","status":"ok","version":"v"}"#,
            None,
        ),
        case(
            "empty version",
            200,
            r#"{"service":"clodex","status":"ok","version":" "}"#,
            None,
        ),
        case(
            "wrong status",
            200,
            r#"{"service":"clodex","status":"starting","version":"v"}"#,
            None,
        ),
        case("HTTP status", 404, "{}", None),
        case("malformed", 200, "{", None),
        case(
            "trailing JSON",
            200,
            r#"{"service":"clodex","status":"ok","version":"v"}{}"#,
            None,
        ),
        Case {
            name: "oversized response",
            status: 200,
            body: format!(
                r#"{{"service":"clodex","status":"ok","version":"v"}}{}"#,
                " ".repeat(usize::try_from(MAX_HEALTH_RESPONSE_BYTES).unwrap())
            ),
            want: None,
        },
    ];
    let handles: Vec<_> = cases
        .into_iter()
        .map(|case| {
            thread::spawn(move || {
                let bad_request = Arc::new(AtomicBool::new(false));
                let flag = Arc::clone(&bad_request);
                let (status, body) = (case.status, case.body.clone());
                let server = TestServer::new(
                    move |request: &mut ServerRequest, writer: &mut ResponseWriter| {
                        if request.method != "GET" || request.url.path != "/healthz" {
                            flag.store(true, Ordering::SeqCst);
                        }
                        writer.write_header(status);
                        let _ = writer.write_all(body.as_bytes());
                    },
                );
                let got = probe_health(
                    &ProbeContext::default(),
                    &format!("{}/healthz", server.url()),
                );
                assert!(
                    !bad_request.load(Ordering::SeqCst),
                    "{}: probe request",
                    case.name
                );
                match case.want {
                    Some(want) => assert_eq!(got.unwrap(), want, "{}", case.name),
                    None => {
                        let error = got.expect_err(case.name);
                        assert!(error.is_foreign_listener(), "{}: {error}", case.name);
                    }
                }
            })
        })
        .collect();
    for handle in handles {
        handle.join().unwrap();
    }

    let address = {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap()
    };
    let error = probe_health(
        &ProbeContext::default(),
        &format!("http://{address}/healthz"),
    )
    .unwrap_err();
    assert!(
        error.is_proxy_unavailable(),
        "unavailable probe_health() error = {error}"
    );
}

fn write_health(writer: &mut ResponseWriter, health: &Health) {
    writer.headers().set("Content-Type", "application/json");
    writer.write_header(200);
    let _ = writer.write_all(format!("{}\n", json::to_string(&health.to_json())).as_bytes());
}

#[test]
fn probe_health_does_not_follow_redirects() {
    let healthy_server = TestServer::new(|_: &mut ServerRequest, writer: &mut ResponseWriter| {
        write_health(writer, &healthy());
    });
    let location = format!("{}/healthz", healthy_server.url());
    let redirect_server = TestServer::new(
        move |request: &mut ServerRequest, writer: &mut ResponseWriter| {
            writer.redirect(request, &location, 302);
        },
    );
    let error = probe_health(
        &ProbeContext::default(),
        &format!("{}/healthz", redirect_server.url()),
    )
    .unwrap_err();
    assert!(
        error.is_foreign_listener(),
        "probe_health() error = {error}"
    );
}

#[test]
fn probe_health_hang_is_foreign_listener() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let (done, held) = mpsc::channel::<()>();
    let holder = thread::spawn(move || {
        if let Ok((connection, _)) = listener.accept() {
            let _ = held.recv();
            drop(connection);
        }
    });
    let result = probe_health(
        &ProbeContext::default(),
        &format!("http://{address}/healthz"),
    );
    drop(done);
    holder.join().unwrap();
    let error = result.unwrap_err();
    assert!(
        error.is_foreign_listener(),
        "probe_health() error = {error}"
    );
}

#[test]
fn run_reuses_healthy_proxy_and_builds_claude_environment() {
    let commands = Arc::new(Mutex::new(Vec::<Command>::new()));
    let mut options = test_options(8484);
    options.dependencies = test_dependencies();
    options.dependencies.probe = Some(Arc::new(|_: &ProbeContext, target: &str| {
        assert_eq!(target, "http://127.0.0.1:8484/healthz", "probe target");
        Ok(healthy())
    }));
    options.dependencies.executable = Some(Arc::new(|| {
        panic!("current executable resolved while reusing proxy")
    }));
    options.dependencies.environ = Some(Arc::new(|| {
        strings(&[
            "KEEP=present",
            "ANTHROPIC_MODEL=stale",
            "anthropic_model=duplicate",
            "ANTHROPIC_BASE_URL=http://wrong",
            "CLAUDE_CODE_AUTO_COMPACT_WINDOW=100000",
            "ANTHROPIC_API_KEY=sk-ant-real",
            "ANTHROPIC_UNIX_SOCKET=/tmp/anthropic.sock",
            "CLAUDE_CODE_USE_BEDROCK=1",
            "CLAUDE_CODE_USE_VERTEX=1",
            "CLAUDE_CODE_USE_FOUNDRY=1",
            "CLAUDE_CODE_USE_MANTLE=1",
            "CLAUDE_CODE_USE_ANTHROPIC_AWS=1",
            "CLAUDE_CODE_USE_ANTHROPIC_GOOGLE_CLOUD=1",
            "HTTP_PROXY=http://proxy.example:8080",
            "no_proxy=local.test other.test",
            "NO_PROXY=service.test",
        ])
    }));
    options.dependencies.spawn = Some(recording_spawn(&commands));

    run(
        &Cancel::new(),
        &strings(&["--", "-p", "task with spaces"]),
        options,
    )
    .unwrap();
    let commands = commands.lock().unwrap();
    assert_eq!(commands.len(), 1, "want Claude only");
    let command = &commands[0];
    assert_eq!(command.path, "/test/claude");
    assert_eq!(
        command.args,
        strings(&[
            "--settings",
            AUTO_MODE_OFF_SETTINGS,
            "-p",
            "task with spaces"
        ])
    );
    assert_env(
        &command.env,
        &[
            ("KEEP", "present"),
            ("ANTHROPIC_BASE_URL", "http://127.0.0.1:8484"),
            ("ANTHROPIC_AUTH_TOKEN", DUMMY_AUTH_TOKEN),
            ("ANTHROPIC_MODEL", "gpt-main:medium[1m]"),
            ("ANTHROPIC_SMALL_FAST_MODEL", "gpt-small:low[1m]"),
            ("CLAUDE_CODE_AUTO_COMPACT_WINDOW", "272000"),
            ("HTTP_PROXY", "http://proxy.example:8080"),
        ],
    );
    for key in [
        "ANTHROPIC_API_KEY",
        "ANTHROPIC_UNIX_SOCKET",
        "CLAUDE_CODE_USE_BEDROCK",
        "CLAUDE_CODE_USE_VERTEX",
        "CLAUDE_CODE_USE_FOUNDRY",
        "CLAUDE_CODE_USE_MANTLE",
        "CLAUDE_CODE_USE_ANTHROPIC_AWS",
        "CLAUDE_CODE_USE_ANTHROPIC_GOOGLE_CLOUD",
        "CLAUDE_CODE_MAX_CONTEXT_TOKENS",
    ] {
        assert!(
            environment_value(&command.env, key).is_none(),
            "{key} survived launcher environment"
        );
    }
    for want in [
        "no_proxy=local.test,other.test,127.0.0.1,localhost",
        "NO_PROXY=service.test,127.0.0.1,localhost",
    ] {
        assert!(
            command.env.iter().any(|entry| entry == want),
            "launcher did not pass {want:?}"
        );
    }
    for key in TARGET_ENVIRONMENT_KEYS {
        assert_eq!(
            env_key_count(&command.env, key),
            1,
            "environment key {key} ({:?})",
            command.env
        );
    }
}

#[test]
fn run_uses_catalog_fallback_context_for_configured_and_unknown_models() {
    struct Case {
        name: &'static str,
        args: &'static [&'static str],
        model: &'static str,
        small: &'static str,
        context: &'static str,
        want_err: &'static str,
    }
    let cases = [
        Case {
            name: "known override",
            args: &["--model", "gpt-small:low"],
            model: "gpt-small:low",
            small: "gpt-small:low",
            context: "128000",
            want_err: "",
        },
        Case {
            name: "bare override allows Claude effort",
            args: &["--model", "gpt-small", "--", "--effort", "high"],
            model: "gpt-small",
            small: "gpt-small:low",
            context: "128000",
            want_err: "",
        },
        Case {
            name: "unknown aliases fallback",
            args: &[
                "--model",
                "claude-haiku-4:xhigh",
                "--small-fast-model",
                "claude-haiku-4",
            ],
            model: "gpt-main:xhigh",
            small: "gpt-small:low",
            context: "272000",
            want_err: "",
        },
        Case {
            name: "unknown requested model",
            args: &["--model", "future-model:xhigh"],
            model: "",
            small: "",
            context: "",
            want_err: "not present in catalog",
        },
        Case {
            name: "invalid known effort",
            args: &["--model", "gpt-small:ultra"],
            model: "",
            small: "",
            context: "",
            want_err: "does not support effort",
        },
    ];
    for case in cases {
        let commands = Arc::new(Mutex::new(Vec::new()));
        let mut options = test_options(8484);
        options.dependencies = test_dependencies();
        options.dependencies.probe = Some(always_healthy());
        options.dependencies.spawn = Some(recording_spawn(&commands));
        let result = run(&Cancel::new(), &strings(case.args), options);
        if !case.want_err.is_empty() {
            match result {
                Err(e) if e.to_string().contains(case.want_err) => {}
                other => panic!("{}: run() = {other:?}", case.name),
            }
            continue;
        }
        result.unwrap_or_else(|e| panic!("{}: run() error = {e}", case.name));
        let commands = commands.lock().unwrap();
        assert_env(
            &commands.last().unwrap().env,
            &[
                ("ANTHROPIC_MODEL", &model::claude_code_id(case.model)),
                (
                    "ANTHROPIC_SMALL_FAST_MODEL",
                    &model::claude_code_id(case.small),
                ),
                ("CLAUDE_CODE_AUTO_COMPACT_WINDOW", case.context),
            ],
        );
    }
}

#[test]
fn run_rejects_foreign_listener_without_spawning() {
    let mut options = test_options(8484);
    options.dependencies = test_dependencies();
    options.dependencies.probe = Some(Arc::new(|_: &ProbeContext, _: &str| {
        Ok(Health {
            service: "other".into(),
            status: "ok".into(),
            version: "v".into(),
            ..Health::default()
        })
    }));
    let spawned = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&spawned);
    options.dependencies.spawn = Some(Arc::new(move |_: &Cancel, _: Command| {
        flag.store(true, Ordering::SeqCst);
        Err(Error::new("unexpected spawn"))
    }));
    let error = run(&Cancel::new(), &[], options).unwrap_err();
    assert!(
        error.is_foreign_listener() && error.to_string().contains("127.0.0.1:8484"),
        "run() error = {error}, want clear foreign-listener error"
    );
    assert!(
        !spawned.load(Ordering::SeqCst),
        "foreign listener caused spawn"
    );
}

#[test]
fn run_spawns_current_executable_and_waits_for_readiness() {
    let commands = Arc::new(Mutex::new(Vec::<Command>::new()));
    let probe_calls = Arc::new(AtomicUsize::new(0));
    let proxy = ProcessStub::new();
    let mut options = test_options(9753);
    options.dependencies = test_dependencies();
    let calls = Arc::clone(&probe_calls);
    options.dependencies.probe = Some(Arc::new(move |_: &ProbeContext, target: &str| {
        assert_eq!(target, "http://127.0.0.1:9753/healthz", "probe target");
        if calls.fetch_add(1, Ordering::SeqCst) + 1 < 3 {
            return Err(unavailable());
        }
        Ok(healthy())
    }));
    let (recorded, spawned_proxy) = (Arc::clone(&commands), Arc::clone(&proxy));
    options.dependencies.spawn = Some(Arc::new(move |_: &Cancel, command: Command| {
        let mut commands = recorded.lock().unwrap();
        commands.push(command);
        if commands.len() == 1 {
            return Ok(Arc::clone(&spawned_proxy) as Arc<dyn Process>);
        }
        Ok(ProcessStub::completed(Ok(())) as Arc<dyn Process>)
    }));

    run(&Cancel::new(), &strings(&["--", "--print"]), options).unwrap();
    let commands = commands.lock().unwrap();
    assert_eq!(commands.len(), 2, "want proxy and Claude");
    assert_eq!(commands[0].path, "/test/clodex");
    assert_eq!(commands[0].args, strings(&["serve", "--port", "9753"]));
    assert_eq!(commands[1].path, "/test/claude");
    assert_eq!(
        commands[1].args,
        strings(&["--settings", AUTO_MODE_OFF_SETTINGS, "--print"])
    );
    assert!(
        commands[0].detach_process_group,
        "proxy spawn missing detach"
    );
    assert!(!commands[1].detach_process_group, "Claude spawn detached");
    assert!(!proxy.killed(), "healthy spawned proxy was killed");
    proxy.complete(Ok(()));
}

#[test]
fn run_spawned_proxy_does_not_inherit_parent_stdio() {
    let parent_in: SharedReader = Arc::new(Mutex::new(Cursor::new(b"parent-stdin".to_vec())));
    let parent_out: SharedWriter = Arc::new(Mutex::new(Vec::<u8>::new()));
    let parent_err: SharedWriter = Arc::new(Mutex::new(Vec::<u8>::new()));
    let commands = Arc::new(Mutex::new(Vec::<Command>::new()));
    let mut options = test_options(9754);
    options.dependencies = test_dependencies();
    options.dependencies.stdin = Input::Reader(Arc::clone(&parent_in));
    options.dependencies.stdout = Output::Writer(Arc::clone(&parent_out));
    options.dependencies.stderr = Output::Writer(Arc::clone(&parent_err));
    let seen = Arc::clone(&commands);
    options.dependencies.probe = Some(Arc::new(move |_: &ProbeContext, _: &str| {
        if seen.lock().unwrap().is_empty() {
            return Err(unavailable());
        }
        Ok(healthy())
    }));
    let recorded = Arc::clone(&commands);
    options.dependencies.spawn = Some(Arc::new(move |_: &Cancel, command: Command| {
        let mut commands = recorded.lock().unwrap();
        commands.push(command);
        let process = ProcessStub::new();
        if commands.len() > 1 {
            process.complete(Ok(()));
        }
        Ok(process as Arc<dyn Process>)
    }));

    run(&Cancel::new(), &strings(&["--", "--print"]), options).unwrap();
    let commands = commands.lock().unwrap();
    assert_eq!(commands.len(), 2, "want proxy and Claude");
    let (proxy, claude) = (&commands[0], &commands[1]);
    assert!(
        proxy.stdin.same(&Input::Null)
            && proxy.stdout.same(&Output::Null)
            && proxy.stderr.same(&Output::Null),
        "proxy stdio should use the null device: {:?} {:?} {:?}",
        proxy.stdin,
        proxy.stdout,
        proxy.stderr
    );
    assert!(
        claude.stdin.same(&Input::Reader(parent_in))
            && claude.stdout.same(&Output::Writer(parent_out))
            && claude.stderr.same(&Output::Writer(parent_err)),
        "claude stdio should be the parent streams"
    );
}

#[test]
fn default_ready_timeout_exceeds_catalog_discovery_timeout() {
    // Spawned `clodex serve` fetches the catalog before it binds, so the launcher must wait
    // longer than that fetch or it kills a child that would have fallen back and become
    // healthy a moment later.
    assert!(
        DEFAULT_READY_TIMEOUT > catalog::HTTP_TIMEOUT,
        "DEFAULT_READY_TIMEOUT = {DEFAULT_READY_TIMEOUT:?}, want greater than {:?}",
        catalog::HTTP_TIMEOUT
    );
}

#[test]
fn run_kills_and_waits_for_failed_proxy_start() {
    let proxy = ProcessStub::new();
    let mut options = test_options(8484);
    options.ready_timeout = Duration::from_millis(20);
    options.probe_interval = Duration::from_millis(1);
    options.dependencies = test_dependencies();
    options.dependencies.probe = Some(Arc::new(|_: &ProbeContext, _: &str| Err(unavailable())));
    let spawn_count = Arc::new(AtomicUsize::new(0));
    let (count, spawned) = (Arc::clone(&spawn_count), Arc::clone(&proxy));
    options.dependencies.spawn = Some(Arc::new(move |_: &Cancel, _: Command| {
        count.fetch_add(1, Ordering::SeqCst);
        Ok(Arc::clone(&spawned) as Arc<dyn Process>)
    }));

    let error = run(&Cancel::new(), &[], options).unwrap_err();
    assert!(
        error.to_string().contains("did not become healthy"),
        "run() error = {error}, want readiness timeout"
    );
    assert_eq!(spawn_count.load(Ordering::SeqCst), 1, "want proxy only");
    assert!(
        proxy.killed() && proxy.waited(),
        "failed proxy cleanup killed={} waited={}",
        proxy.killed(),
        proxy.waited()
    );
}

#[test]
fn run_bounds_in_flight_readiness_probe() {
    let cancel = Cancel::new();
    let proxy = ProcessStub::new();
    let mut options = test_options(8484);
    options.ready_timeout = Duration::from_millis(20);
    options.dependencies = test_dependencies();
    let spawned = Arc::clone(&proxy);
    options.dependencies.spawn = Some(Arc::new(move |_: &Cancel, _: Command| {
        Ok(Arc::clone(&spawned) as Arc<dyn Process>)
    }));
    let calls = Arc::new(AtomicUsize::new(0));
    options.dependencies.probe = Some(Arc::new(move |context: &ProbeContext, _: &str| {
        if calls.fetch_add(1, Ordering::SeqCst) == 0 {
            return Err(unavailable());
        }
        if context.deadline.is_none() {
            return Err(Error::new("in-flight health probe has no deadline"));
        }
        context.cancel.wait();
        Err(context.err().unwrap())
    }));
    let error = run(&cancel, &[], options).unwrap_err();
    assert!(
        error.to_string().contains("did not become healthy within"),
        "run() = {error}, want readiness timeout"
    );
    assert!(
        proxy.killed() && proxy.waited(),
        "timed-out proxy was not cleaned up"
    );
    cancel.cancel();
}

#[test]
fn run_reports_proxy_exit_before_readiness() {
    let proxy = ProcessStub::new();
    proxy.complete(Err(ProcessError::Other("serve exited 23".into())));
    let mut options = test_options(8484);
    options.dependencies = test_dependencies();
    options.dependencies.probe = Some(Arc::new(|_: &ProbeContext, _: &str| Err(unavailable())));
    let spawned = Arc::clone(&proxy);
    options.dependencies.spawn = Some(Arc::new(move |_: &Cancel, _: Command| {
        Ok(Arc::clone(&spawned) as Arc<dyn Process>)
    }));

    let error = run(&Cancel::new(), &[], options).unwrap_err().to_string();
    assert!(
        error.contains("exited before becoming healthy") && error.contains("serve exited 23"),
        "run() error = {error}"
    );
    assert!(
        !proxy.killed() && proxy.waited(),
        "exited proxy killed={} waited={}",
        proxy.killed(),
        proxy.waited()
    );
}

/// Probes for the spawned-proxy-exits tests: unavailable, then the proxy exits, then `after`.
fn exiting_proxy_probe(
    proxy: &Arc<ProcessStub>,
    after: impl Fn(&ProcessStub) -> Result<Health, Error> + Send + Sync + 'static,
) -> ProbeFn {
    let probes = AtomicUsize::new(0);
    let proxy = Arc::clone(proxy);
    Arc::new(
        move |_: &ProbeContext, _: &str| match probes.fetch_add(1, Ordering::SeqCst) + 1 {
            1 => Err(unavailable()),
            2 => {
                proxy.complete(Err(ProcessError::Other("serve exited 23".into())));
                Err(unavailable())
            }
            _ => after(&proxy),
        },
    )
}

#[test]
fn run_reuses_healthy_listener_when_spawned_proxy_exits() {
    let proxy = ProcessStub::new();
    let mut options = test_options(8484);
    options.ready_timeout = Duration::from_secs(2);
    options.probe_interval = Duration::from_secs(3600);
    options.dependencies = test_dependencies();
    options.dependencies.probe = Some(exiting_proxy_probe(&proxy, |proxy| {
        if proxy.waited() {
            Ok(healthy())
        } else {
            Err(unavailable())
        }
    }));
    let spawned = Arc::clone(&proxy);
    options.dependencies.spawn = Some(Arc::new(move |_: &Cancel, command: Command| {
        if command.path == "/test/clodex" {
            return Ok(Arc::clone(&spawned) as Arc<dyn Process>);
        }
        Ok(ProcessStub::completed(Ok(())) as Arc<dyn Process>)
    }));

    if let Err(error) = run(&Cancel::new(), &[], options) {
        panic!("run() error = {error}, want reuse after spawned proxy exit");
    }
    assert!(
        !proxy.killed() && proxy.waited(),
        "exited proxy killed={} waited={}",
        proxy.killed(),
        proxy.waited()
    );
}

#[test]
fn run_reports_foreign_listener_when_spawned_proxy_exits() {
    let proxy = ProcessStub::new();
    let mut options = test_options(8484);
    options.ready_timeout = Duration::from_secs(2);
    options.probe_interval = Duration::from_secs(3600);
    options.dependencies = test_dependencies();
    options.dependencies.probe = Some(exiting_proxy_probe(&proxy, |_| Err(foreign_listener())));
    let spawned = Arc::clone(&proxy);
    options.dependencies.spawn = Some(Arc::new(move |_: &Cancel, _: Command| {
        Ok(Arc::clone(&spawned) as Arc<dyn Process>)
    }));

    let error = run(&Cancel::new(), &[], options).unwrap_err();
    assert!(error.is_foreign_listener(), "run() error = {error}");
}

#[test]
fn run_preserves_claude_wait_error() {
    let want = ProcessError::Other("Claude exit 17".into());
    let mut options = test_options(8484);
    options.dependencies = test_dependencies();
    options.dependencies.probe = Some(always_healthy());
    let failure = want.clone();
    options.dependencies.spawn = Some(Arc::new(move |_: &Cancel, _: Command| {
        Ok(ProcessStub::completed(Err(failure.clone())) as Arc<dyn Process>)
    }));

    let error = run(&Cancel::new(), &[], options).unwrap_err();
    assert_eq!(error.process_error(), Some(&want), "run() error = {error}");
}

/// Go runs the test binary as a child that exits 17; a fake `claude` script does the same here
/// through the real spawner.
#[cfg(unix)]
#[test]
fn run_preserves_subprocess_exit_code() {
    use std::os::unix::fs::PermissionsExt;
    let directory = TempDir::new();
    let script = directory.join("claude");
    std::fs::write(&script, "#!/bin/sh\nexit 17\n").unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
    let script = script.to_string_lossy().into_owned();

    let mut options = test_options(8484);
    options.dependencies = test_dependencies();
    options.dependencies.probe = Some(always_healthy());
    options.dependencies.look_path = Some(Arc::new(move |_: &str| Ok(script.clone())));
    options.dependencies.spawn = None; // Exercise the real spawner.
    let error = run(&Cancel::new(), &strings(&["--", "-p", "x"]), options).unwrap_err();
    assert_eq!(
        error.exit_code(),
        Some(17),
        "run() error = {error}, want preserved subprocess exit code 17"
    );
    assert!(error.to_string().ends_with("exit status 17"), "{error}");
}

#[test]
fn run_uses_shipping_model_defaults() {
    let fallback = catalog::load_fallback().unwrap();
    let commands = Arc::new(Mutex::new(Vec::new()));
    let mut options = Options {
        port: 8484,
        dependencies: test_dependencies(),
        ..Options::default()
    };
    options.dependencies.catalog = Some(static_resolver(fallback));
    options.dependencies.probe = Some(always_healthy());
    options.dependencies.spawn = Some(recording_spawn(&commands));

    run(&Cancel::new(), &[], options.clone()).unwrap();
    assert_env(
        &commands.lock().unwrap().last().unwrap().env,
        &[
            ("ANTHROPIC_MODEL", "gpt-6.2-sol[1m]"),
            ("ANTHROPIC_SMALL_FAST_MODEL", "gpt-6-luna:low[1m]"),
            ("CLAUDE_CODE_AUTO_COMPACT_WINDOW", "500000"),
        ],
    );
    run(
        &Cancel::new(),
        &strings(&["--model", "gpt-6.3-astra:persistent:fast"]),
        options,
    )
    .unwrap();
    assert_env(
        &commands.lock().unwrap().last().unwrap().env,
        &[
            ("ANTHROPIC_MODEL", "gpt-6.3-astra:persistent:fast[1m]"),
            ("CLAUDE_CODE_AUTO_COMPACT_WINDOW", "272000"),
        ],
    );
}

#[test]
fn run_uses_available_model_only_for_implicit_defaults() {
    for name in ["implicit", "environment", "flag"] {
        let commands = Arc::new(Mutex::new(Vec::<Command>::new()));
        let mut options = Options {
            port: 8484,
            dependencies: test_dependencies(),
            ..Options::default()
        };
        options.dependencies.probe = Some(always_healthy());
        options.dependencies.spawn = Some(recording_spawn(&commands));
        let mut args = Vec::new();
        if name == "environment" {
            options.model_explicit = true;
        }
        if name == "flag" {
            args = vec!["--model".to_owned(), config::defaults().model];
        }
        let result = run(&Cancel::new(), &args, options);
        if name != "implicit" {
            assert!(
                result.is_err() && commands.lock().unwrap().is_empty(),
                "{name}: launcher accepted an unavailable explicit model"
            );
            continue;
        }
        result.unwrap_or_else(|e| panic!("{name}: run: {e}"));
        assert_env(
            &commands.lock().unwrap()[0].env,
            &[
                ("ANTHROPIC_MODEL", "gpt-main[1m]"),
                ("ANTHROPIC_SMALL_FAST_MODEL", "gpt-main[1m]"),
            ],
        );
    }
}

const HELPER_TEST: &str = "launcher::tests::run_subprocess_pass_through_and_spawned_health";

#[test]
fn run_subprocess_pass_through_and_spawned_health() {
    if std::env::var("CLODEX_LAUNCHER_HELPER").is_ok_and(|v| v == "1") {
        run_launcher_helper();
        return;
    }

    let port = free_port();
    let directory = TempDir::new();
    let capture_path = directory.join("claude.json").to_string_lossy().into_owned();
    let health_targets = Arc::new(Mutex::new(Vec::<String>::new()));
    let spawned = Arc::new(Mutex::new(Vec::<Command>::new()));
    let proxy_process = Arc::new(Mutex::new(None::<Arc<dyn Process>>));
    let mut options = test_options(i64::from(port));
    options.ready_timeout = Duration::from_secs(2);
    options.probe_interval = Duration::from_millis(10);
    options.dependencies = test_dependencies();
    let targets = Arc::clone(&health_targets);
    options.dependencies.probe = Some(Arc::new(move |context: &ProbeContext, target: &str| {
        targets.lock().unwrap().push(target.to_owned());
        probe_health(context, target)
    }));
    options.dependencies.environ = Some(Arc::new(|| {
        strings(&[
            "KEEP=subprocess",
            "ANTHROPIC_MODEL=old",
            "anthropic_model=duplicate",
        ])
    }));
    let (recorded, proxy_slot, capture) = (
        Arc::clone(&spawned),
        Arc::clone(&proxy_process),
        capture_path.clone(),
    );
    options.dependencies.spawn = Some(Arc::new(move |cancel: &Cancel, command: Command| {
        recorded.lock().unwrap().push(command.clone());
        let role = if command.path == "/test/clodex" {
            "proxy"
        } else {
            "claude"
        };
        let encoded_args = json::to_string(&Value::Array(
            command
                .args
                .iter()
                .map(|a| Value::from(a.as_str()))
                .collect(),
        ));
        let mut env = command.env.clone();
        env.extend([
            "CLODEX_LAUNCHER_HELPER=1".to_owned(),
            format!("CLODEX_LAUNCHER_HELPER_ROLE={role}"),
            format!("CLODEX_LAUNCHER_HELPER_ARGS={encoded_args}"),
            format!("CLODEX_LAUNCHER_HELPER_CAPTURE={capture}"),
            format!("CLODEX_LAUNCHER_HELPER_PORT={port}"),
        ]);
        let helper = Command {
            path: std::env::current_exe()
                .unwrap()
                .to_string_lossy()
                .into_owned(),
            args: strings(&[HELPER_TEST, "--exact", "--test-threads=1"]),
            env,
            ..command
        };
        let process = spawn_command(cancel, helper)?;
        if role == "proxy" {
            *proxy_slot.lock().unwrap() = Some(Arc::clone(&process));
        }
        Ok(process)
    }));

    let result = run(
        &Cancel::new(),
        &strings(&["--model", "gpt-main:xhigh", "--", "-p", "task with spaces"]),
        options,
    );
    if let Some(proxy) = proxy_process.lock().unwrap().take() {
        let _ = proxy.kill();
        let _ = proxy.wait();
    }
    result.unwrap();
    let spawned = spawned.lock().unwrap();
    assert_eq!(spawned.len(), 2, "want proxy and Claude");
    assert_eq!(
        spawned[0].args,
        strings(&["serve", "--port", &port.to_string()])
    );
    let want_target = format!("http://127.0.0.1:{port}/healthz");
    for target in health_targets.lock().unwrap().iter() {
        assert_eq!(target, &want_target);
    }

    let data = std::fs::read_to_string(&capture_path).expect("read Claude capture");
    let capture = json::parse(&data).expect("decode Claude capture");
    let args: Vec<&str> = capture
        .get("args")
        .and_then(Value::as_array)
        .unwrap()
        .iter()
        .map(|a| a.as_str().unwrap())
        .collect();
    assert_eq!(
        args,
        [
            "--settings",
            AUTO_MODE_OFF_SETTINGS,
            "-p",
            "task with spaces"
        ]
    );
    let env = |key: &str| {
        capture
            .get("env")
            .and_then(|env| env.get(key))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    assert!(
        env("KEEP") == "subprocess"
            && env("ANTHROPIC_MODEL") == "gpt-main:xhigh[1m]"
            && env("ANTHROPIC_BASE_URL") == format!("http://127.0.0.1:{port}")
            && env("CLAUDE_CODE_AUTO_COMPACT_WINDOW") == "272000"
            && env("CLAUDE_CODE_MAX_CONTEXT_TOKENS").is_empty(),
        "Claude env = {data}"
    );
    for key in TARGET_ENVIRONMENT_KEYS {
        assert_eq!(
            env_key_count(&spawned[1].env, key),
            1,
            "spawn environment key {key}"
        );
    }
}

fn run_launcher_helper() {
    let role = std::env::var("CLODEX_LAUNCHER_HELPER_ROLE").unwrap_or_default();
    if role == "proxy" {
        let port: u16 = std::env::var("CLODEX_LAUNCHER_HELPER_PORT")
            .unwrap()
            .parse()
            .unwrap();
        let listener = TcpListener::bind(("127.0.0.1", port)).unwrap();
        let server = Server::new(
            |request: &mut ServerRequest, writer: &mut ResponseWriter| {
                if request.url.path != "/healthz" {
                    writer.not_found();
                    return;
                }
                let _ = writer
                    .write_all(format!("{}\n", json::to_string(&healthy().to_json())).as_bytes());
            },
            ServerConfig::default(),
        );
        let closer = server.clone();
        thread::spawn(move || {
            thread::sleep(Duration::from_secs(5));
            closer.close();
        });
        let _ = server.serve(listener);
        return;
    }
    assert_eq!(role, "claude", "unknown helper role {role:?}");
    let args = json::parse(std::env::var("CLODEX_LAUNCHER_HELPER_ARGS").unwrap()).unwrap();
    let mut env = json::Map::new();
    for key in ["KEEP", "CLAUDE_CODE_MAX_CONTEXT_TOKENS"]
        .into_iter()
        .chain(TARGET_ENVIRONMENT_KEYS)
    {
        env.insert(key, std::env::var(key).unwrap_or_default());
    }
    let mut capture = json::Map::new();
    capture.insert("args", args);
    capture.insert("env", Value::Object(env));
    std::fs::write(
        std::env::var("CLODEX_LAUNCHER_HELPER_CAPTURE").unwrap(),
        json::to_string(&Value::Object(capture)),
    )
    .unwrap();
}

#[test]
fn with_auto_mode_off_table() {
    const OFF: &str = "clodex: auto mode is off: its safety checks need a Claude model. Pass -- --permission-mode auto to use it anyway.";
    const DEFAULT: &str = "clodex: starting in the default permission mode: auto mode's safety checks need a Claude model. Pass -- --permission-mode <mode> to choose.";
    let s = AUTO_MODE_OFF_SETTINGS;
    let cases: [(&str, &[&str], &[&str], &str); 8] = [
        ("no args", &[], &["--settings", s], OFF),
        (
            "prompt only",
            &["-p", "hi"],
            &["--settings", s, "-p", "hi"],
            OFF,
        ),
        (
            "explicit auto",
            &["--permission-mode", "auto"],
            &["--permission-mode", "auto"],
            "",
        ),
        (
            "explicit equals form",
            &["--permission-mode=plan", "-p", "x"],
            &["--permission-mode=plan", "-p", "x"],
            "",
        ),
        (
            "bypass",
            &["--dangerously-skip-permissions"],
            &["--dangerously-skip-permissions"],
            "",
        ),
        (
            "user settings",
            &["--settings", "s.json", "-p", "x"],
            &[
                "--permission-mode",
                "default",
                "--settings",
                "s.json",
                "-p",
                "x",
            ],
            DEFAULT,
        ),
        (
            "user settings equals form",
            &["--settings={}"],
            &["--permission-mode", "default", "--settings={}"],
            DEFAULT,
        ),
        (
            "flag after end of options is a prompt",
            &["-p", "--", "--permission-mode"],
            &["--settings", s, "-p", "--", "--permission-mode"],
            OFF,
        ),
    ];
    for (name, args, want, notice) in cases {
        let (got, got_notice) = with_auto_mode_off(&strings(args));
        assert_eq!((got, got_notice), (strings(want), notice), "{name}");
    }
}

#[test]
fn run_prints_auto_mode_notice_on_stderr() {
    let stderr = Arc::new(Mutex::new(Vec::<u8>::new()));
    let commands = Arc::new(Mutex::new(Vec::<Command>::new()));
    let mut options = test_options(8484);
    options.dependencies = test_dependencies();
    options.dependencies.stderr = Output::Writer(Arc::clone(&stderr) as SharedWriter);
    options.dependencies.probe = Some(always_healthy());
    options.dependencies.spawn = Some(recording_spawn(&commands));
    run(&Cancel::new(), &[], options).unwrap();
    assert_eq!(
        commands.lock().unwrap()[0].args,
        strings(&["--settings", AUTO_MODE_OFF_SETTINGS])
    );
    let stderr = String::from_utf8(stderr.lock().unwrap().clone()).unwrap();
    assert!(
        stderr.matches('\n').count() == 1 && stderr.starts_with("clodex: auto mode is off"),
        "stderr = {stderr:?}, want one auto-mode line"
    );
}

#[test]
fn run_rejects_proxy_from_another_codex_home() {
    let mut options = test_options(8484);
    options.dependencies = test_dependencies();
    options.auth_store_id = "profile-B".into();
    options.dependencies.probe = Some(Arc::new(|_: &ProbeContext, _: &str| {
        Ok(Health {
            auth_store_id: "profile-A".into(),
            ..healthy()
        })
    }));
    options.dependencies.environ = Some(Arc::new(|| strings(&["CODEX_HOME=/other/profile"])));
    let launched = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&launched);
    options.dependencies.spawn = Some(Arc::new(move |_: &Cancel, _: Command| {
        flag.store(true, Ordering::SeqCst);
        Ok(ProcessStub::completed(Ok(())) as Arc<dyn Process>)
    }));
    let result = run(&Cancel::new(), &[], options);
    assert!(
        !launched.load(Ordering::SeqCst)
            && result
                .as_ref()
                .is_err_and(|e| e.to_string().contains("CLODEX_PORT")),
        "launched={} result={result:?}",
        launched.load(Ordering::SeqCst)
    );
}

#[test]
fn process_group_setting() {
    assert_eq!(process::process_group(false), None);
    #[cfg(unix)]
    assert_eq!(
        process::process_group(true),
        Some(0),
        "want a new process group"
    );
    #[cfg(windows)]
    assert_eq!(
        process::process_group(true),
        Some(0x200),
        "want CREATE_NEW_PROCESS_GROUP"
    );
}

/// The real spawner kills its child when the caller's token is cancelled.
#[cfg(unix)]
#[test]
fn spawn_command_kills_child_on_cancel() {
    let cancel = Cancel::new();
    let process = spawn_command(
        &cancel,
        Command {
            path: "/bin/sleep".into(),
            args: strings(&["30"]),
            ..Command::default()
        },
    )
    .unwrap();
    cancel.cancel();
    let error = process.wait().unwrap_err();
    assert_eq!(error.to_string(), "signal: killed");
    assert_eq!(error.exit_code(), None);
}

#[test]
fn spawn_command_rejects_missing_executable() {
    let Err(error) = spawn_command(&Cancel::new(), Command::default()) else {
        panic!("spawned a command without an executable");
    };
    assert_eq!(
        error.to_string(),
        "spawn command: executable path is required"
    );
}

// --- helpers -------------------------------------------------------------------------------

struct StaticResolver {
    resolution: Resolution,
}

impl CatalogResolver for StaticResolver {
    fn resolve(&self, _: &Cancel) -> Result<Resolution, catalog::Error> {
        Ok(self.resolution.clone())
    }
}

fn static_resolver(catalog: Catalog) -> Arc<dyn CatalogResolver> {
    Arc::new(StaticResolver {
        resolution: Resolution {
            catalog,
            source: Source::Fallback,
            ..Resolution::default()
        },
    })
}

/// Go's processStub: `wait` blocks until `complete` (or `kill`) runs once.
struct ProcessStub {
    outcome: Mutex<Option<Result<(), ProcessError>>>,
    done: Condvar,
    killed: AtomicBool,
    waited: AtomicBool,
}

impl ProcessStub {
    fn new() -> Arc<ProcessStub> {
        Arc::new(ProcessStub {
            outcome: Mutex::new(None),
            done: Condvar::new(),
            killed: AtomicBool::new(false),
            waited: AtomicBool::new(false),
        })
    }

    fn completed(outcome: Result<(), ProcessError>) -> Arc<ProcessStub> {
        let process = ProcessStub::new();
        process.complete(outcome);
        process
    }

    fn complete(&self, outcome: Result<(), ProcessError>) {
        let mut slot = self.outcome.lock().unwrap();
        if slot.is_none() {
            *slot = Some(outcome);
            self.done.notify_all();
        }
    }

    fn killed(&self) -> bool {
        self.killed.load(Ordering::SeqCst)
    }

    fn waited(&self) -> bool {
        self.waited.load(Ordering::SeqCst)
    }
}

impl Process for ProcessStub {
    fn wait(&self) -> Result<(), ProcessError> {
        self.waited.store(true, Ordering::SeqCst);
        let mut slot = self.outcome.lock().unwrap();
        loop {
            if let Some(outcome) = slot.clone() {
                return outcome;
            }
            slot = self.done.wait(slot).unwrap();
        }
    }

    fn kill(&self) -> Result<(), ProcessError> {
        self.killed.store(true, Ordering::SeqCst);
        self.complete(Err(ProcessError::Other("killed".into())));
        Ok(())
    }
}

/// Records each command and returns an already-completed process.
fn recording_spawn(commands: &Arc<Mutex<Vec<Command>>>) -> SpawnFn {
    let commands = Arc::clone(commands);
    Arc::new(move |_: &Cancel, command: Command| {
        commands.lock().unwrap().push(command);
        Ok(ProcessStub::completed(Ok(())) as Arc<dyn Process>)
    })
}

fn always_healthy() -> ProbeFn {
    Arc::new(|_: &ProbeContext, _: &str| Ok(healthy()))
}

fn test_options(port: i64) -> Options {
    Options {
        port,
        model: "gpt-main:medium".into(),
        small_fast_model: "gpt-small:low".into(),
        ready_timeout: Duration::from_millis(200),
        probe_interval: Duration::from_millis(1),
        ..Options::default()
    }
}

fn test_dependencies() -> Dependencies {
    Dependencies {
        catalog: Some(static_resolver(test_catalog())),
        look_path: Some(Arc::new(|name: &str| {
            if name != "claude" {
                return Err(format!("unexpected executable {}", go_quote(name)));
            }
            Ok("/test/claude".to_owned())
        })),
        executable: Some(Arc::new(|| Ok("/test/clodex".to_owned()))),
        spawn: None,
        probe: None,
        environ: Some(Arc::new(|| strings(&["KEEP=default"]))),
        stdin: Input::Null,
        stdout: Output::Null,
        stderr: Output::Null,
    }
}

fn test_catalog() -> Catalog {
    let levels = |efforts: &[&str]| {
        efforts
            .iter()
            .map(|effort| ReasoningLevel {
                effort: (*effort).to_owned(),
                ..ReasoningLevel::default()
            })
            .collect()
    };
    Catalog {
        source: Source::Fallback,
        models: vec![
            Model {
                slug: "gpt-main".into(),
                default_reasoning_level: "medium".into(),
                supported_reasoning_levels: levels(&["low", "medium", "xhigh"]),
                context_window: 272_000,
                max_context_window: 400_000,
                effective_context_window_percent: 95,
                input_modalities: strings(&["text"]),
                ..Model::default()
            },
            Model {
                slug: "gpt-small".into(),
                default_reasoning_level: "low".into(),
                supported_reasoning_levels: levels(&["low", "medium"]),
                context_window: 128_000,
                max_context_window: 256_000,
                effective_context_window_percent: 95,
                input_modalities: strings(&["text"]),
                ..Model::default()
            },
        ],
        ..Catalog::default()
    }
}

fn healthy() -> Health {
    Health {
        service: "clodex".into(),
        status: "ok".into(),
        version: "test-version".into(),
        ..Health::default()
    }
}

fn assert_env(environment: &[String], want: &[(&str, &str)]) {
    let got: HashMap<&str, &str> = environment
        .iter()
        .filter_map(|entry| entry.split_once('='))
        .collect();
    for (key, value) in want {
        assert_eq!(
            got.get(key).copied().unwrap_or_default(),
            *value,
            "environment {key} ({environment:?})"
        );
    }
}

fn env_key_count(environment: &[String], target: &str) -> usize {
    environment
        .iter()
        .filter(|entry| {
            let key = entry.split_once('=').map_or(entry.as_str(), |(key, _)| key);
            key.eq_ignore_ascii_case(target)
        })
        .count()
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

const TARGET_ENVIRONMENT_KEYS: [&str; 5] = CLAUDE_ENVIRONMENT_KEYS;

fn environment_value<'a>(environment: &'a [String], target: &str) -> Option<&'a str> {
    environment.iter().find_map(|entry| {
        let (key, value) = entry.split_once('=')?;
        key.eq_ignore_ascii_case(target).then_some(value)
    })
}

#[cfg(windows)]
#[test]
fn spawning_clears_inheritance_on_std_handles() {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetStdHandle(id: u32) -> isize;
        fn GetHandleInformation(handle: isize, flags: *mut u32) -> i32;
    }
    process::std_handles_not_inheritable();
    for id in [0xFFFF_FFF6u32, 0xFFFF_FFF5, 0xFFFF_FFF4] {
        let mut flags = 0u32;
        // SAFETY: plain Win32 queries on this process's own standard handles.
        let ok = unsafe {
            let handle = GetStdHandle(id);
            handle != 0 && handle != -1 && GetHandleInformation(handle, &mut flags) != 0
        };
        if ok {
            assert_eq!(flags & 1, 0, "std handle {id:#x} is still inheritable");
        }
    }
}
