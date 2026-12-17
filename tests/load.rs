//! Opt-in local comparison. See scripts/load.sh.
use clodex::{encoding::RAW_URL_ENCODING, fixtures, util};
use std::{
    env, fs,
    io::{self, BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::{
        Arc, Barrier, Mutex,
        atomic::{AtomicUsize, Ordering::SeqCst},
    },
    thread,
    time::{Duration, Instant, SystemTime},
};
const HOST: &str = "127.0.0.1";
const SEC: Duration = Duration::from_secs(1);
fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}
#[derive(Clone, Copy, Debug, Default, PartialEq)]
enum Mode {
    #[default]
    Normal,
    Delay(Duration),
    Drip(Duration),
    Stall(Duration),
    Disconnect,
    WaitForCancel,
    Retry(u16),
}

#[derive(Default)]
struct State {
    mode: Mutex<Mode>,
    calls: AtomicUsize,
    closed: AtomicUsize,
    arrivals: Mutex<Vec<(Instant, Instant)>>,
}
fn respond(sock: TcpStream, state: &State) -> io::Result<()> {
    sock.set_read_timeout(Some(5 * SEC))?;
    let mut input = BufReader::new(sock);
    let mut line = String::new();
    input.read_line(&mut line)?;
    let models = line.starts_with("GET /models");
    let mut len = 0;
    loop {
        line.clear();
        if input.read_line(&mut line)? == 0 {
            return Ok(());
        }
        if line == "\r\n" {
            break;
        }
        if let Some(s) = line.to_lowercase().strip_prefix("content-length:") {
            len = s.trim().parse().unwrap();
        }
    }
    input.read_exact(&mut vec![0; len])?;
    let mut s = input.into_inner();
    if models {
        return s
            .write_all(b"HTTP/1.1 404 Missing\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    }
    let mode = *state.mode.lock().unwrap();
    let attempt = state.calls.fetch_add(1, SeqCst);
    if let Mode::Retry(code) = mode
        && attempt == 0
    {
        return write!(
            s,
            "HTTP/1.1 {code} Busy\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbusy"
        );
    }
    if let Mode::Delay(d) = mode {
        let received = Instant::now();
        thread::sleep(d);
        if env::var_os("PROFILE_ROUNDS").is_some() {
            state
                .arrivals
                .lock()
                .unwrap()
                .push((received, Instant::now()));
        }
    }
    s.write_all(
        b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
    )?;
    for (i, event) in include_str!("../testdata/real_text_http.sse")
        .split_inclusive("\n\n")
        .enumerate()
    {
        s.write_all(event.as_bytes())?;
        // Stop at the first delta. A later write could race the client
        // closing and obscure the peer's FIN or reset.
        if mode == Mode::WaitForCancel && event.starts_with("event: response.output_text.delta") {
            match s.read(&mut [0]) {
                Ok(0) => {}
                Err(e) if e.kind() == io::ErrorKind::ConnectionReset => {}
                other => panic!("expected upstream disconnect, got {other:?}"),
            }
            state.closed.fetch_add(1, SeqCst);
            return Ok(());
        }
        if let Mode::Drip(d) = mode {
            thread::sleep(d)
        }
        if i == 6 {
            match mode {
                Mode::Disconnect => return Ok(()),
                Mode::Stall(d) => thread::sleep(d),
                _ => {}
            }
        }
    }
    Ok(())
}
struct Run {
    child: Child,
    dir: PathBuf,
    port: u16,
    state: Arc<State>,
    name: String,
    up: u16,
}
impl Drop for Run {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.dir);
        let _ = TcpStream::connect((HOST, self.up));
    }
}
fn listen() -> TcpListener {
    TcpListener::bind((HOST, 0)).unwrap()
}
impl Run {
    fn new(bin: &str, lane: &str) -> Self {
        let name = format!("{bin}-{lane}");
        let dir = env::temp_dir().join(format!("load-{}-{name}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let token = [
            r#"{"alg":"none","typ":"JWT"}"#,
            r#"{"exp":4102444800,"chatgpt_account_id":"fixture"}"#,
            "synthetic-signature",
        ]
        .map(|s| RAW_URL_ENCODING.encode(s))
        .join(".");
        let now = util::format_rfc3339_nano(SystemTime::now());
        fs::write(dir.join("auth.json"),format!(r#"{{"auth_mode":"chatgpt","tokens":{{"id_token":"{token}","access_token":"{token}","refresh_token":"fixture","account_id":"fixture"}},"last_refresh":"{now}"}}"#)).unwrap();
        let state = Arc::new(State::default());
        let weak = Arc::downgrade(&state);
        let fake = listen();
        let up = fake.local_addr().unwrap().port();
        // A burst can exceed the platform listen backlog if the fake
        // waits for a new thread to start before accepting each socket.
        let (tx, rx) = std::sync::mpsc::channel();
        thread::spawn(move || {
            for socket in fake.incoming() {
                let Some(st) = weak.upgrade() else { break };
                tx.send((socket.unwrap(), st)).unwrap();
            }
        });
        thread::spawn(move || {
            for (s, st) in rx {
                thread::spawn(move || {
                    let _ = respond(s, &st);
                });
            }
        });
        let port = listen().local_addr().unwrap().port();
        let start = Instant::now();
        let child = Command::new(env::var(format!("LOAD_{bin}")).unwrap())
            .env_clear()
            .env("HOME", &dir)
            .env("CODEX_HOME", &dir)
            .env("LOAD_PORT", up.to_string())
            .env("CLODEX_PORT", port.to_string())
            .arg("serve")
            .stdout(Stdio::null())
            .stderr(Stdio::from(fs::File::create(dir.join("log")).unwrap()))
            .spawn()
            .unwrap();
        let run = Self {
            child,
            dir,
            port,
            state,
            name,
            up,
        };
        while TcpStream::connect((HOST, port)).is_err() {
            assert!(
                start.elapsed() < 10 * SEC,
                "{}",
                fs::read_to_string(run.dir.join("log")).unwrap()
            );
            thread::sleep(ms(1))
        }
        println!("{} ready {:?}", run.name, start.elapsed());
        run.sample("idle");
        run
    }
    fn sample(&self, label: &str) -> (usize, usize) {
        let pid = self.child.id().to_string();
        let output = |cmd: &str, args: &[&str]| {
            String::from_utf8(Command::new(cmd).args(args).output().unwrap().stdout).unwrap()
        };
        let rss = output("ps", &["-o", "rss=", "-p", &pid]);
        let threads = output(
            "ps",
            &[
                if cfg!(target_os = "macos") {
                    "-M"
                } else {
                    "-L"
                },
                "-p",
                &pid,
            ],
        )
        .lines()
        .count()
            - 1;
        let fds = output("lsof", &["-nP", "-p", &pid, "-Ff"])
            .lines()
            .filter(|x| x.starts_with('f') && x[1..].parse::<usize>().is_ok())
            .count();
        println!(
            "{} {label} rssKiB={} threads={threads} fds={fds}",
            self.name,
            rss.trim()
        );
        assert!(threads > 0 && fds > 0);
        (threads, fds)
    }
    fn open(&self) -> TcpStream {
        let s = TcpStream::connect((HOST, self.port)).unwrap();
        s.set_read_timeout(Some(15 * SEC)).unwrap();
        s.set_write_timeout(Some(15 * SEC)).unwrap();
        s
    }
    fn send(&self, stream: bool) -> TcpStream {
        let mut s = self.open();
        let body = format!(
            r#"{{"model":"claude-sonnet-4-5","stream":{stream},"max_tokens":100,"messages":[{{"role":"user","content":"hello"}}]}}"#
        );
        write!(s,"POST /v1/messages HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",body.len()).unwrap();
        s
    }
    fn request(&self, stream: bool) -> String {
        let mut out = String::new();
        self.send(stream).read_to_string(&mut out).unwrap();
        out
    }
    fn check(&self, stream: bool) {
        Self::validate(&self.request(stream), stream)
    }
    fn validate(out: &str, stream: bool) {
        assert!(
            out.starts_with("HTTP/1.1 200")
                && out.contains("[REDACTED]")
                && out.contains(if stream {
                    "event: message_stop"
                } else {
                    "\"stop_reason\":\"end_turn\""
                }),
            "{out}"
        )
    }
    fn mode(&self, m: Mode) {
        self.state.calls.store(0, SeqCst);
        *self.state.mode.lock().unwrap() = m;
    }
    // Times are relative to one gate release. Each phase is sorted
    // independently, so the one-client run also gives an exact trace.
    fn batch(&self, streams: usize, buffered: usize, delay: usize) {
        self.measure(streams, buffered, delay, false);
    }

    fn measure(
        &self,
        streams: usize,
        buffered: usize,
        delay: usize,
        committed: bool,
    ) -> (usize, usize) {
        let n = streams + buffered;
        self.mode(if committed {
            Mode::Stall(ms(delay as u64))
        } else {
            Mode::Delay(ms(delay as u64))
        });
        self.state.arrivals.lock().unwrap().clear();
        let ready = Barrier::new(n + 1);
        let gate = std::sync::OnceLock::new();
        thread::scope(|scope| {
            let workers: Vec<_> = (0..n)
                .map(|i| {
                    let (ready, gate) = (&ready, &gate);
                    scope.spawn(move || {
                        ready.wait();
                        let start: &Instant = gate.wait();
                        let mut socket = self.send(i < streams);
                        let sent = start.elapsed();
                        let mut first = [0];
                        socket.read_exact(&mut first).unwrap();
                        let headers = start.elapsed();
                        let mut out = String::from(first[0] as char);
                        socket.read_to_string(&mut out).unwrap();
                        let end = start.elapsed();
                        Self::validate(&out, i < streams);
                        [sent, headers, end]
                    })
                })
                .collect();
            ready.wait();
            let start = Instant::now();
            gate.set(start).unwrap();
            if delay >= 200 {
                thread::sleep(ms((delay / 2) as u64));
                self.sample(if committed { "mid-stream" } else { "busy" });
            }
            let results: Vec<_> = workers.into_iter().map(|w| w.join()).collect();
            println!(
                "{} clients={n} upstream_attempts={}",
                self.name,
                self.state.calls.load(SeqCst)
            );
            let times: Vec<_> = results.into_iter().map(Result::unwrap).collect();
            let mut done: Vec<_> = times.iter().map(|t| t[2]).collect();
            done.sort();
            println!(
                "{} streams={streams} buffered={buffered} delay={delay} p50={:?} p99={:?} rps={:.1}",
                self.name,
                done[n / 2],
                done[(99 * n).div_ceil(100) - 1],
                n as f64 / done[n - 1].as_secs_f64()
            );
            if !committed && env::var_os("PROFILE_ROUNDS").is_some() {
                let arrivals = self.state.arrivals.lock().unwrap();
                assert_eq!(arrivals.len(), n);
                let median = |mut v: Vec<Duration>| {
                    v.sort();
                    v[n / 2]
                };
                println!(
                    "{} p50 sent={:?} upstream_in={:?} upstream_out={:?} first_byte={:?} done={:?}",
                    self.name,
                    median(times.iter().map(|t| t[0]).collect()),
                    median(arrivals.iter().map(|t| t.0 - start).collect()),
                    median(arrivals.iter().map(|t| t.1 - start).collect()),
                    median(times.iter().map(|t| t[1]).collect()),
                    done[n / 2]
                );
            }
        });
        self.sample("drained")
    }
    fn soak(&self, seconds: u64) {
        self.mode(Mode::Delay(ms(100)));
        let start = Instant::now();
        let count = AtomicUsize::new(0);
        thread::scope(|scope| {
            for _ in 0..6 {
                scope.spawn(|| {
                    while start.elapsed() < Duration::from_secs(seconds) {
                        self.check(count.fetch_add(1, SeqCst).is_multiple_of(2));
                    }
                });
            }
            for tick in (30..=seconds).step_by(30) {
                thread::sleep(Duration::from_secs(tick).saturating_sub(start.elapsed()));
                self.sample(&tick.to_string());
            }
        });
        println!("{} count={}", self.name, count.load(SeqCst));
        self.sample("drained");
    }
}
#[test]
#[ignore = "scripts/load.sh builds isolated binaries"]
fn comparison() {
    fixtures::load("testdata").unwrap();
    if let Ok(rounds) = env::var("PROFILE_ROUNDS") {
        // Run the same isolated batch on each server in turn so they do
        // not compete for CPU while servicing several hundred connections.
        let rust = Run::new("RUST", "profile");
        let go = Run::new("GO", "profile");
        for r in [&rust, &go] {
            r.check(true);
            r.batch(1, 0, 0);
        }
        let baseline = rust.sample("warm");
        for _ in 0..rounds.parse::<usize>().unwrap() {
            assert_eq!(
                rust.measure(200, 40, 300, false),
                baseline,
                "resources after burst"
            );
            go.batch(200, 40, 300);
        }
        // A committed stream also owns an idle heartbeat timer.
        assert_eq!(rust.measure(200, 40, 300, true), baseline);
        go.measure(200, 40, 300, true);
        return;
    }
    let seconds = env::var("SOAK_SECONDS")
        .unwrap_or_default()
        .parse()
        .unwrap_or(0);
    thread::scope(|scope| {
        for bin in ["GO", "RUST"] {
            scope.spawn(move || Run::new(bin, "cancel").cancel());
            scope.spawn(move || Run::new(bin, "faults").faults());
            scope.spawn(move || Run::new(bin, "slow").slow());
            if seconds > 0 {
                scope.spawn(move || Run::new(bin, "soak").soak(seconds));
            }
            scope.spawn(move || {
                let r = Run::new(bin, "main");
                r.check(true);
                r.check(false);
                r.batch(50, 10, 300);
                r.batch(200, 40, 300);
            });
        }
    });
}

impl Run {
    fn cancel(&self) {
        self.mode(Mode::WaitForCancel);
        for _ in 0..50 {
            let mut client = BufReader::new(self.send(true));
            let mut line = String::new();
            while !line.contains("event: content_block_delta") {
                line.clear();
                assert_ne!(client.read_line(&mut line).unwrap(), 0)
            }
        }
        let start = Instant::now();
        while self.state.closed.load(SeqCst) != 50 && start.elapsed() < 3 * SEC {
            thread::sleep(ms(10))
        }
        self.sample("after-cancel");
        println!(
            "{} closed={} {:?}",
            self.name,
            self.state.closed.load(SeqCst),
            start.elapsed()
        );
        assert_eq!(self.state.closed.load(SeqCst), 50);
    }
    fn slow(&self) {
        let mut partial: Vec<_> = (0..50)
            .map(|_| {
                let mut s = self.open();
                s.write_all(b"POST /v1/messages HTTP/1.1\r\nHost: localhost\r\nX-Test: ")
                    .unwrap();
                s
            })
            .collect();
        for _ in 0..4 {
            for s in &mut partial {
                s.write_all(b"a").unwrap()
            }
            thread::sleep(ms(200));
            self.check(true);
        }
        let mut big = self.open();
        let size = (32 << 20) + 1;
        write!(big,"POST /v1/messages HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {size}\r\n\r\n").unwrap();

        let mut response = String::new();
        big.read_to_string(&mut response).unwrap();
        assert!(
            response.starts_with("HTTP/1.1 413") && response.contains("request_too_large"),
            "{response}"
        );
        assert!(big.write_all(&vec![0; size]).is_err());
        self.check(false);
        for mut s in partial {
            assert_eq!(s.read(&mut [0]).unwrap(), 0)
        }
        self.sample("after-slow");
        self.check(true)
    }
    fn faults(&self) {
        for m in [
            Mode::Drip(ms(25)),
            Mode::Stall(2 * SEC),
            Mode::Retry(429),
            Mode::Retry(503),
            Mode::Disconnect,
        ] {
            for stream in [true, false] {
                self.mode(m);
                let out = self.request(stream);
                let calls = self.state.calls.load(SeqCst);
                println!(
                    "{} mode={m:?} stream={stream} calls={calls} status={} tail={:?}",
                    self.name,
                    &out[..12],
                    &out[out.len().saturating_sub(180)..]
                );
                assert_eq!(
                    calls,
                    match (m, stream) {
                        (Mode::Disconnect, false) => 4,
                        (Mode::Retry(_), _) => 2,
                        _ => 1,
                    }
                );
                if m == Mode::Disconnect {
                    assert!(out.contains("Codex SSE stream ended without a terminal event"));
                    if stream {
                        assert!(
                            out.starts_with("HTTP/1.1 200")
                                && out.contains("event: error")
                                && !out.contains("event: message_stop")
                        );
                    } else {
                        assert!(out.starts_with("HTTP/1.1 503"));
                    }
                } else {
                    assert!(out.starts_with("HTTP/1.1 200"));
                    assert!(out.contains(if stream {
                        "event: message_stop"
                    } else {
                        "\"stop_reason\":\"end_turn\""
                    }))
                }
            }
        }
    }
}
