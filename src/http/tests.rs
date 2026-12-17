//! Loopback integration tests of the server and client together, and of each
//! against hand-written peers.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, channel};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use super::testing::TestServer;
use super::*;
use crate::encoding::hex_decode;
use crate::util::Cancel;

const SECOND: Duration = Duration::from_secs(1);

fn config() -> TransportConfig {
    TransportConfig {
        proxy: ProxyConfig::none(),
        ..TransportConfig::default()
    }
}

fn client() -> Client {
    Client::new(Transport::new(config()))
}

fn text(mut response: Response) -> String {
    let mut out = String::new();
    response.body.read_to_string(&mut out).unwrap();
    out
}

fn echo(request: &mut ServerRequest, writer: &mut ResponseWriter) {
    let mut body = Vec::new();
    request.body().read_to_end(&mut body).unwrap();
    let length = request.content_length;
    writer.headers().set("X-Length", length.to_string());
    writer
        .headers()
        .set("X-Remote", request.remote_addr.clone());
    writer.write_all(&body).unwrap();
}

/// Sends raw bytes and returns everything the server answers until it closes
/// (the client half-closes its side only if asked).
fn raw(server: &TestServer, input: &str) -> String {
    let mut stream = TcpStream::connect(server.address()).unwrap();
    stream.set_read_timeout(Some(5 * SECOND)).unwrap();
    stream.write_all(input.as_bytes()).unwrap();
    let mut out = String::new();
    stream.read_to_string(&mut out).unwrap();
    out
}

fn without_date(response: &str) -> String {
    let lines = response.split_inclusive("\r\n");
    lines.filter(|line| !line.starts_with("Date: ")).collect()
}

/// Accepts connections and hands each to `serve` with its index.
fn raw_server(serve: impl Fn(usize, BufReader<TcpStream>) + Send + Sync + 'static) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let serve = Arc::new(serve);
    thread::spawn(move || {
        for (i, stream) in listener.incoming().enumerate() {
            let (serve, stream) = (serve.clone(), stream.unwrap());
            thread::spawn(move || serve(i, BufReader::new(stream)));
        }
    });
    url
}

/// Reads a request head; empty at end of input.
fn read_head(stream: &mut BufReader<TcpStream>) -> String {
    let mut head = String::new();
    while !head.ends_with("\r\n\r\n") {
        if stream.read_line(&mut head).unwrap_or(0) == 0 {
            break;
        }
    }
    head
}

fn canned(response: &'static [u8]) -> String {
    raw_server(move |_, mut stream| {
        read_head(&mut stream);
        stream.get_mut().write_all(response).unwrap();
    })
}

// ---- framing and headers ----

#[test]
fn small_responses_have_go_headers() {
    let server =
        TestServer::new(|request: &mut ServerRequest, w: &mut ResponseWriter| {
            match request.url.path.as_str() {
                "/json" => {
                    w.headers().set("Content-Type", "application/json");
                    w.headers().set("clodex-version", "1");
                    w.write_header(status::CREATED);
                    w.write_all(b"{}").unwrap();
                }
                "/sniff" => w.write_all(b"<html>").unwrap(),
                "/empty" => {}
                "/none" => {
                    w.write_header(status::NO_CONTENT);
                    assert!(w.write(b"x").is_err());
                }
                "/error" => w.error("nope", status::BAD_GATEWAY),
                "/odd" => w.write_header(599),
                _ => w.not_found(),
            }
        });
    let get = |path: &str| {
        let input = format!("GET {path} HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n");
        let response = raw(&server, &input);
        assert!(response.contains("\r\nDate: "), "{response}");
        without_date(&response)
    };
    for (path, want) in [
        (
            "/json",
            "HTTP/1.1 201 Created\r\nClodex-Version: 1\r\nContent-Type: application/json\r\n\
             Content-Length: 2\r\nConnection: close\r\n\r\n{}",
        ),
        (
            "/sniff",
            "HTTP/1.1 200 OK\r\nContent-Length: 6\r\nContent-Type: text/html; charset=utf-8\r\n\
             Connection: close\r\n\r\n<html>",
        ),
        (
            "/empty",
            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        ),
        (
            "/none",
            "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n",
        ),
        (
            "/error",
            "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain; charset=utf-8\r\n\
             X-Content-Type-Options: nosniff\r\nContent-Length: 5\r\nConnection: close\r\n\r\nnope\n",
        ),
        (
            "/odd",
            "HTTP/1.1 599 status code 599\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        ),
    ] {
        assert_eq!(get(path), want);
    }
}

#[test]
fn body_size_selects_content_length_or_chunked() {
    let server = TestServer::new(|request: &mut ServerRequest, w: &mut ResponseWriter| {
        let n: usize = request.url.path[1..].parse().unwrap();
        w.headers().set("Content-Type", "x/y");
        for _ in 0..n {
            w.write_all(b"a").unwrap();
        }
    });
    let client = client();
    for (n, length) in [(0, 0), (1, 1), (2048, 2048), (2049, -1), (9000, -1)] {
        let response = client.get(&format!("{}/{n}", server.url())).unwrap();
        assert_eq!(response.content_length, length, "{n}");
        assert_eq!(text(response).len(), n);
    }
    let response = raw(&server, "GET /2049 HTTP/1.0\r\n\r\n");
    assert!(response.starts_with("HTTP/1.0 200 OK\r\n"));
    assert!(!response.contains("Transfer-Encoding") && !response.contains("Connection"));
}

#[test]
fn head_has_headers_only() {
    let server = TestServer::new(|request: &mut ServerRequest, w: &mut ResponseWriter| {
        if request.url.path == "/body" {
            w.write_all(b"hello").unwrap();
        }
    });
    let request = |path: &str| {
        let request = Request::new("HEAD", &format!("{}{path}", server.url())).unwrap();
        client().send(request).unwrap()
    };
    let response = request("/body");
    assert_eq!(response.headers.get("Content-Length"), Some("5"));
    assert_eq!(text(response), "");
    assert_eq!(request("/").headers.get("Content-Length"), None);
}

#[test]
fn declared_length_is_enforced() {
    let server = TestServer::new(|request: &mut ServerRequest, w: &mut ResponseWriter| {
        w.headers().set("Content-Length", "5");
        if request.url.path == "/short" {
            w.write_all(b"abc").unwrap();
            return;
        }
        w.write_all(b"hello").unwrap();
        let e = w.write(b"!").unwrap_err().to_string();
        assert_eq!(e, "http: wrote more than the declared Content-Length");
    });
    let client = client();
    assert_eq!(text(client.get(&server.url()).unwrap()), "hello");
    let mut response = client.get(&format!("{}/short", server.url())).unwrap();
    let e = response.body.read_to_end(&mut Vec::new()).unwrap_err();
    assert_eq!(e.to_string(), "unexpected EOF");
}

#[test]
fn bodies_in_both_directions() {
    let server = TestServer::new(echo);
    let client = client();
    let large: Vec<u8> = (0..3_000_000u32).map(|i| ((i * 7) >> 3) as u8).collect();
    for size in [0, 1, 4096, 20_000, large.len()] {
        for length in [None, Some(size as u64)] {
            let reader = io::Cursor::new(large[..size].to_vec());
            let mut request = Request::new("POST", &server.url()).unwrap();
            request.body = RequestBody::Stream {
                reader: Box::new(reader),
                length,
            };
            let mut response = client.send(request).unwrap();
            let want = length.map_or(-1, |n| n as i64).to_string();
            assert_eq!(response.headers.get("X-Length"), Some(&*want));
            let mut got = Vec::new();
            response.body.read_to_end(&mut got).unwrap();
            assert!(got == large[..size], "{size} {length:?}");
        }
        let request = Request::new("POST", &server.url()).unwrap();
        let mut response = client.send(request.body(large[..size].to_vec())).unwrap();
        let mut got = Vec::new();
        response.body.read_to_end(&mut got).unwrap();
        assert!(got == large[..size]);
    }
}

#[test]
fn request_wire_format_matches_go() {
    let (sender, receiver) = channel();
    let url = raw_server(move |_, mut stream| {
        sender.send(read_head(&mut stream)).unwrap();
        stream
            .get_mut()
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            .unwrap();
    });
    let host = url.strip_prefix("http://").unwrap();
    let client = client();
    let request = Request::new("POST", &format!("{url}/a%20b?q=1"))
        .unwrap()
        .header("session-id", "s")
        .header("Accept", "text/event-stream")
        .body("{}");
    client.send(request).unwrap();
    assert_eq!(
        receiver.recv().unwrap(),
        format!(
            "POST /a%20b?q=1 HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Go-http-client/1.1\r\n\
             Content-Length: 2\r\nAccept: text/event-stream\r\nSession-Id: s\r\n\
             Accept-Encoding: gzip\r\n\r\n"
        )
    );
    let url = url.replace("http://", "http://user:p%3Ass@");
    let request = Request::new("GET", &url)
        .unwrap()
        .header("User-Agent", "mine")
        .header("Range", "bytes=0-1");
    client.send(request).unwrap();
    assert_eq!(
        receiver.recv().unwrap(),
        format!(
            "GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: mine\r\n\
             Authorization: Basic dXNlcjpwOnNz\r\nRange: bytes=0-1\r\n\r\n"
        )
    );
}

// ---- connection reuse ----

#[test]
fn connections_are_reused_after_full_reads() {
    let server = TestServer::new(echo);
    let client = client();
    let remote = |read_all: bool| {
        let request = Request::new("POST", &server.url()).unwrap();
        let mut response = client.send(request.body("x".repeat(5000))).unwrap();
        if read_all {
            io::copy(&mut response.body, &mut io::sink()).unwrap();
        }
        response.headers.get("X-Remote").unwrap().to_string()
    };
    let first = remote(true);
    assert_eq!(remote(true), first);
    // Dropping an unread body closes its connection.
    assert_eq!(remote(false), first);
    assert_ne!(remote(true), first);
}

#[test]
fn stale_connections_are_replaced() {
    // Each connection serves one request, then closes despite keep-alive.
    let url = raw_server(|i, mut stream| {
        read_head(&mut stream);
        let response = format!("HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n{i}");
        stream.get_mut().write_all(response.as_bytes()).unwrap();
    });
    let client = client();
    for i in 0..3 {
        let request = Request::new("POST", &url).unwrap().body("b");
        assert_eq!(text(client.send(request).unwrap()), i.to_string());
        thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn idempotent_requests_are_retried_on_a_reused_connection() {
    // The first connection closes only after receiving its second request.
    let url = || {
        raw_server(|i, mut stream| {
            read_head(&mut stream);
            let response = format!("HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n{i}");
            stream.get_mut().write_all(response.as_bytes()).unwrap();
            read_head(&mut stream);
        })
    };
    let client = client();
    let target = url();
    assert_eq!(text(client.get(&target).unwrap()), "0");
    assert_eq!(text(client.get(&target).unwrap()), "1");
    let target = url();
    let post = || Request::new("POST", &target).unwrap().body("");
    assert_eq!(text(client.send(post()).unwrap()), "0");
    let e = client.send(post()).unwrap_err();
    assert_eq!(e.to_string(), format!("Post \"{target}\": EOF"));
}

#[test]
fn pipelined_requests_are_answered_in_order() {
    let server = TestServer::new(|request: &mut ServerRequest, w: &mut ResponseWriter| {
        let path = request.url.path.clone();
        w.write_all(path.as_bytes()).unwrap();
    });
    let response = raw(
        &server,
        "GET /1 HTTP/1.1\r\nHost: h\r\n\r\nPOST /2 HTTP/1.1\r\nHost: h\r\nContent-Length: 3\r\n\r\nabc\
         \r\nGET /3 HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n",
    );
    let at = |path| response.find(path).unwrap();
    assert!(at("\r\n\r\n/1") < at("\r\n\r\n/2") && at("\r\n\r\n/2") < at("\r\n\r\n/3"));
}

#[test]
fn unread_request_bodies_do_not_corrupt_the_connection() {
    let server = TestServer::new(|request: &mut ServerRequest, w: &mut ResponseWriter| {
        let path = request.url.path.clone();
        w.write_all(path.as_bytes()).unwrap();
    });
    // Small bodies are drained; the connection carries another request.
    let small = "GET /x HTTP/1.1\r\n".repeat(10);
    let response = raw(
        &server,
        &format!(
            "POST /a HTTP/1.1\r\nHost: h\r\nContent-Length: {}\r\n\r\n{small}\
             GET /b HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n",
            small.len()
        ),
    );
    assert_eq!(response.matches("HTTP/1.1 200 OK").count(), 2);
    // Large ones close it, but the response still arrives.
    let request = Request::new("POST", &format!("{}/big", server.url())).unwrap();
    let response = client().send(request.body(vec![0; 5_000_000])).unwrap();
    assert_eq!(response.headers.get("Connection"), Some("close"));
    assert_eq!(text(response), "/big");
}

// ---- streaming ----

#[test]
fn flushed_events_arrive_immediately() {
    let (step, steps) = channel::<()>();
    let steps = Mutex::new(steps);
    let server = TestServer::new(move |_: &mut ServerRequest, w: &mut ResponseWriter| {
        w.headers().set("Content-Type", "text/event-stream");
        w.headers().set("Connection", "keep-alive");
        w.write_header(status::OK);
        for i in 0..3 {
            sse::write_event(w, "tick", &i.to_string()).unwrap();
            w.flush().unwrap();
            // Continue only once the client has seen the event.
            steps.lock().unwrap().recv_timeout(5 * SECOND).unwrap();
        }
    });
    let mut response = client().get(&server.url()).unwrap();
    assert_eq!(response.headers.get("Connection"), Some("keep-alive"));
    assert_eq!(response.content_length, -1);
    let mut line = Vec::new();
    for i in 0..3 {
        for want in [
            "event: tick".to_string(),
            format!("data: {i}"),
            String::new(),
        ] {
            assert!(sse::read_line(&mut response.body, &mut line, 100).unwrap());
            assert_eq!(line, want.as_bytes());
        }
        step.send(()).unwrap();
    }
    assert!(!sse::read_line(&mut response.body, &mut line, 100).unwrap());
}

#[test]
fn gzip_is_transparent() {
    let parts = [
        "1f8b08000000000002134a492c49b452c8cf4be5e202000000ffff",
        "4b01334bcaf3b9b800a20d4a3f16000000",
    ]
    .map(|part| hex_decode(part).unwrap());
    let (step, steps) = channel::<()>();
    let steps = Mutex::new(steps);
    let server = TestServer::new(move |request: &mut ServerRequest, w: &mut ResponseWriter| {
        let accept = request.headers.get_str("Accept-Encoding").to_string();
        w.headers().set("X-Accept", accept);
        w.headers().set("Content-Encoding", "gzip");
        if request.url.path == "/length" {
            w.headers().set("Content-Length", "44");
            w.write_all(&parts.concat()).unwrap();
            return;
        }
        w.write_all(&parts[0]).unwrap();
        w.flush().unwrap();
        steps.lock().unwrap().recv_timeout(5 * SECOND).unwrap();
        w.write_all(&parts[1]).unwrap();
    });
    let client = client();
    let mut response = client.get(&server.url()).unwrap();
    assert!(response.uncompressed);
    assert_eq!(response.headers.get("Content-Encoding"), None);
    let mut first = [0; 11];
    response.body.read_exact(&mut first).unwrap();
    assert_eq!(&first, b"data: one\n\n");
    step.send(()).unwrap();
    assert_eq!(text(response), "data: two\n\n");

    let url = format!("{}/length", server.url());
    let response = client.get(&url).unwrap();
    assert_eq!(response.headers.get("X-Accept"), Some("gzip"));
    assert_eq!(response.headers.get("Content-Length"), None);
    assert_eq!(response.content_length, -1);
    assert_eq!(text(response), "data: one\n\ndata: two\n\n");
    // A caller that negotiates encoding itself gets the raw bytes.
    let request = Request::new("GET", &url).unwrap();
    let response = client
        .send(request.header("Accept-Encoding", "gzip"))
        .unwrap();
    assert!(!response.uncompressed);
    assert_eq!(response.headers.get("Content-Encoding"), Some("gzip"));
    assert_eq!(response.content_length, 44);
}

#[test]
fn close_delimited_and_interim_responses() {
    let url = canned(
        b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nA: b\r\n\r\n\
          HTTP/1.0 200 Fine\r\n\r\nuntil close",
    );
    let response = client().get(&url).unwrap();
    assert_eq!(response.status_line, "200 Fine");
    assert_eq!(text(response), "until close");
}

// ---- cancellation, disconnects and timeouts ----

/// A handler that streams one event, then waits for its token.
fn waiting_server() -> (TestServer, Receiver<bool>) {
    let (sender, receiver) = channel();
    let server = TestServer::new(move |request: &mut ServerRequest, w: &mut ResponseWriter| {
        io::copy(request.body(), &mut io::sink()).unwrap();
        if request.url.path != "/silent" {
            w.write_all(b"hi\n").unwrap();
            w.flush().unwrap();
        }
        let cancelled = request.cancel().sleep(5 * SECOND).is_err();
        sender.send(cancelled).unwrap();
    });
    (server, receiver)
}

#[test]
fn client_disconnect_cancels_the_handler() {
    let (server, cancelled) = waiting_server();
    for method in ["GET", "POST"] {
        let request = Request::new(method, &server.url()).unwrap().body("{}");
        let mut response = client().send(request).unwrap();
        response.body.read_exact(&mut [0; 3]).unwrap();
        let start = Instant::now();
        drop(response);
        assert!(cancelled.recv_timeout(5 * SECOND).unwrap());
        assert!(start.elapsed() < SECOND);
    }
}

#[test]
fn disconnects_wake_only_their_own_handlers() {
    let (tx, rx) = channel();
    let server = TestServer::new(move |r: &mut ServerRequest, w: &mut ResponseWriter| {
        w.write_all(b"ready").unwrap();
        w.flush().unwrap();
        if r.cancel().sleep(10 * SECOND).is_err() {
            tx.send(r.url.path.clone()).unwrap();
        }
    });
    let client = client();
    let mut responses: Vec<_> = (0..24)
        .map(|i| {
            let mut response = client.get(&format!("{}/{i}", server.url())).unwrap();
            response.body.read_exact(&mut [0; 5]).unwrap();
            Some(response)
        })
        .collect();
    // Exercise removal in the middle of the monitored socket set.
    for i in (0..24).step_by(2).chain((1..24).step_by(2)) {
        drop(responses[i].take());
        assert_eq!(rx.recv_timeout(2 * SECOND).unwrap(), format!("/{i}"));
    }
}

#[test]
fn writes_fail_after_disconnect() {
    let (sender, receiver) = channel();
    let server = TestServer::new(move |request: &mut ServerRequest, w: &mut ResponseWriter| {
        let deadline = Instant::now() + 5 * SECOND;
        let error = loop {
            if let Err(e) = w.write_all(&[0; 4096]).and_then(|()| w.flush()) {
                break Some(e);
            }
            if Instant::now() > deadline {
                break None;
            }
        };
        sender
            .send((error.is_some(), request.cancel().is_cancelled()))
            .unwrap();
    });
    drop(client().get(&server.url()).unwrap());
    assert_eq!(receiver.recv_timeout(5 * SECOND).unwrap(), (true, true));
}

#[test]
fn cancel_interrupts_every_phase() {
    let (server, cancelled) = waiting_server();
    let client = client();
    // Before sending.
    let cancel = Cancel::new();
    cancel.cancel();
    let request = Request::new("GET", &server.url()).unwrap().cancel(&cancel);
    let e = client.send(request).unwrap_err();
    assert!(e.is_cancelled());
    let want = format!("Get \"{}\": context canceled", server.url());
    assert_eq!(e.to_string(), want);

    let cancel_soon = || {
        let cancel = Cancel::new();
        let token = cancel.clone();
        thread::spawn(move || {
            thread::sleep(Duration::from_millis(100));
            token.cancel();
        });
        cancel
    };
    // While awaiting headers.
    let start = Instant::now();
    let url = format!("{}/silent", server.url());
    let request = Request::new("GET", &url).unwrap().cancel(&cancel_soon());
    assert!(client.send(request).unwrap_err().is_cancelled());
    assert!(cancelled.recv_timeout(5 * SECOND).unwrap());
    // While reading the body; the error repeats.
    let request = Request::new("GET", &server.url()).unwrap();
    let mut response = client.send(request.cancel(&cancel_soon())).unwrap();
    let mut out = Vec::new();
    for _ in 0..2 {
        let e = response.body.read_to_end(&mut out).unwrap_err();
        assert_eq!(e.to_string(), "context canceled");
        assert_eq!(body_error_kind(&e), ErrorKind::Cancelled);
    }
    assert_eq!(out, b"hi\n");
    assert!(cancelled.recv_timeout(5 * SECOND).unwrap());
    assert!(start.elapsed() < 2 * SECOND);
}

#[test]
fn cancel_after_completion_leaves_the_pool_alone() {
    let server = TestServer::new(echo);
    let client = client();
    let mut remotes = Vec::new();
    for _ in 0..20 {
        let cancel = Cancel::new();
        let request = Request::new("GET", &server.url()).unwrap().cancel(&cancel);
        let response = client.send(request).unwrap();
        remotes.push(response.headers.get("X-Remote").unwrap().to_string());
        text(response);
        cancel.cancel();
    }
    remotes.dedup();
    assert_eq!(remotes.len(), 1);
}

#[test]
fn client_timeouts_read_like_go() {
    let (server, _cancelled) = waiting_server();
    let short = Duration::from_millis(100);
    let client = client();
    let silent = format!("{}/silent", server.url());
    let e = client.clone().with_timeout(short).get(&silent).unwrap_err();
    assert!(e.is_timeout());
    assert_eq!(
        e.message(),
        "context deadline exceeded (Client.Timeout exceeded while awaiting headers)"
    );
    let request = Request::new("GET", &silent).unwrap().timeout(short);
    let e = client.send(request).unwrap_err();
    assert_eq!(e.message(), "context deadline exceeded");

    let mut response = client.with_timeout(short).get(&server.url()).unwrap();
    let e = response.body.read_to_end(&mut Vec::new()).unwrap_err();
    assert_eq!(body_error_kind(&e), ErrorKind::Timeout);
    assert_eq!(
        e.to_string(),
        "context deadline exceeded (Client.Timeout or context cancellation while reading body)"
    );

    let transport = Transport::new(TransportConfig {
        response_header_timeout: short,
        ..config()
    });
    let e = Client::new(transport.clone()).get(&silent).unwrap_err();
    assert!(e.is_timeout());
    assert_eq!(e.message(), "net/http: timeout awaiting response headers");
    // The header timeout does not apply to the body.
    let mut response = Client::new(transport).get(&server.url()).unwrap();
    response.body.read_exact(&mut [0; 3]).unwrap();
    let start = Instant::now();
    let request_deadline = response.body.read(&mut [0; 1]);
    assert!(start.elapsed() > 2 * short, "{request_deadline:?}");
}

#[test]
fn server_timeouts_close_silently() {
    let server = TestServer::with_config(
        echo,
        ServerConfig {
            read_header_timeout: Duration::from_millis(150),
            idle_timeout: Duration::from_millis(400),
            ..ServerConfig::default()
        },
    );
    for input in ["", "GET / HTTP/1.1\r\nHost"] {
        let start = Instant::now();
        assert_eq!(raw(&server, input), "");
        let elapsed = start.elapsed();
        assert!(elapsed >= Duration::from_millis(100) && elapsed < 2 * SECOND);
    }
    // After a response the longer idle timeout applies.
    let start = Instant::now();
    let response = raw(&server, "GET / HTTP/1.1\r\nHost: h\r\n\r\n");
    assert!(response.ends_with("\r\n\r\n"));
    assert!(start.elapsed() >= Duration::from_millis(350));
}

// ---- request validation ----

#[test]
fn malformed_requests_get_go_replies() {
    let server = TestServer::with_config(
        echo,
        ServerConfig {
            max_header_bytes: 1024,
            ..ServerConfig::default()
        },
    );
    let huge = format!(
        "GET / HTTP/1.1\r\nHost: h\r\nA: {}\r\n\r\n",
        "x".repeat(8000)
    );
    let reply = |status: &str, body: &str| {
        format!(
            "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\n\
             Connection: close\r\n\r\n{body}"
        )
    };
    let same = |text: &str| reply(text, text);
    let bad = same("400 Bad Request");
    for (input, want) in [
        ("nonsense\r\n\r\n", bad.clone()),
        ("G@T / HTTP/1.1\r\nHost: h\r\n\r\n", bad.clone()),
        ("GET x HTTP/1.1\r\nHost: h\r\n\r\n", bad.clone()),
        ("GET / HTTP/1.1\r\nHost: h\r\nno colon\r\n\r\n", bad.clone()),
        ("GET / HTTP/1.1\r\nHost: h\r\nHost: i\r\n\r\n", bad.clone()),
        (
            "POST / HTTP/1.1\r\nHost: h\r\nContent-Length: x\r\n\r\n",
            bad.clone(),
        ),
        (
            "POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n",
            bad.clone(),
        ),
        // Go validates Content-Length even when chunked framing then discards it.
        (
            "POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\nContent-Length: x\r\n\r\n0\r\n\r\n",
            bad.clone(),
        ),
        (
            "POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n0\r\n\r\n",
            bad.clone(),
        ),
        (
            "GET / HTTP/1.1\r\n\r\n",
            same("400 Bad Request: missing required Host header"),
        ),
        (
            "GET / HTTP/1.1\r\nHost: a/b\r\n\r\n",
            same("400 Bad Request: malformed Host header"),
        ),
        (
            "GET / HTTP/2.0\r\nHost: h\r\n\r\n",
            same("505 HTTP Version Not Supported: unsupported protocol version"),
        ),
        (
            "POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: gzip\r\n\r\n",
            reply("501 Not Implemented", "Unsupported transfer encoding"),
        ),
        (&huge, same("431 Request Header Fields Too Large")),
    ] {
        assert_eq!(raw(&server, input), want, "{input:.60}");
    }
}

#[test]
fn request_fields_are_populated() {
    let (sender, receiver) = channel();
    let server = TestServer::new(move |request: &mut ServerRequest, _: &mut ResponseWriter| {
        let fields = (
            request.host.clone(),
            request.url.path.clone(),
            request.url.query().get("q").to_string(),
            request.headers.contains("Host"),
            request.content_length,
        );
        sender.send(fields).unwrap();
    });
    raw(
        &server,
        "GET http://other:81/p?q=a+b HTTP/1.1\r\nHost: h:80\r\nConnection: close\r\n\r\n",
    );
    let want = ("other:81".into(), "/p".into(), "a b".into(), false, 0);
    assert_eq!(receiver.recv().unwrap(), want);
    raw(
        &server,
        "POST /%41 HTTP/1.1\r\nHost: h:80\r\nTransfer-Encoding: chunked\r\nContent-Length: 9\r\n\
         Connection: close\r\n\r\n0\r\n\r\n",
    );
    let want = ("h:80".into(), "/A".into(), String::new(), false, -1);
    assert_eq!(receiver.recv().unwrap(), want);
}

#[test]
fn body_limits_and_chunked_errors() {
    let server = TestServer::new(|request: &mut ServerRequest, w: &mut ResponseWriter| {
        request.limit_body(10);
        let mut body = Vec::new();
        match request.body().read_to_end(&mut body) {
            Ok(n) => write!(w, "read {n}").unwrap(),
            Err(e) if MaxBytesError::from_io(&e).is_some_and(|e| e.limit == 10) => {
                assert_eq!(e.to_string(), "http: request body too large");
                w.error("too large", status::REQUEST_ENTITY_TOO_LARGE);
            }
            Err(e) => w.error(&e.to_string(), status::BAD_REQUEST),
        }
    });
    let client = client();
    let send = |n: usize| {
        let request = Request::new("POST", &server.url()).unwrap();
        client.send(request.body(vec![b'x'; n])).unwrap()
    };
    assert_eq!(text(send(10)), "read 10");
    let response = send(1_000_000);
    assert_eq!(response.status, 413);
    assert_eq!(response.headers.get("Connection"), Some("close"));
    assert_eq!(text(response), "too large\n");
    let response = raw(
        &server,
        "POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n",
    );
    assert!(response.starts_with("HTTP/1.1 400"), "{response}");
    assert!(response.contains("Connection: close"));
    assert!(response.ends_with("invalid byte in chunk length\n"));
}

#[test]
fn expect_continue() {
    let server = TestServer::new(|request: &mut ServerRequest, w: &mut ResponseWriter| {
        if request.url.path == "/read" {
            echo(request, w);
        }
    });
    let head = |path: &str, expect: &str| {
        format!("POST {path} HTTP/1.1\r\nHost: h\r\nContent-Length: 2\r\nExpect: {expect}\r\n\r\n")
    };
    let mut stream = BufReader::new(TcpStream::connect(server.address()).unwrap());
    let request = head("/read", "100-continue");
    stream.get_mut().write_all(request.as_bytes()).unwrap();
    assert_eq!(read_head(&mut stream), "HTTP/1.1 100 Continue\r\n\r\n");
    stream.get_mut().write_all(b"ok").unwrap();
    assert!(read_head(&mut stream).contains("Content-Length: 2\r\n"));
    // Unread: no interim response, and the connection closes.
    let response = raw(&server, &head("/skip", "100-continue"));
    assert!(response.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(response.contains("Connection: close\r\n"));
    let response = raw(&server, &head("/read", "magic"));
    assert!(response.starts_with("HTTP/1.1 417 Expectation Failed\r\n"));
}

#[test]
fn cross_origin_checks() {
    let check = |method: &str, headers: &[(&str, &str)]| {
        let mut request = ServerRequest::new_test(method, "http://127.0.0.1:1/x", "");
        request.headers = headers.iter().copied().collect();
        check_cross_origin(&request).is_ok()
    };
    assert!(check("GET", &[("Sec-Fetch-Site", "cross-site")]));
    assert!(check("POST", &[]));
    assert!(check("POST", &[("Sec-Fetch-Site", "same-origin")]));
    assert!(!check("POST", &[("Sec-Fetch-Site", "same-site")]));
    assert!(check("POST", &[("Origin", "http://127.0.0.1:1")]));
    assert!(!check("POST", &[("Origin", "http://evil.example")]));
    assert!(!check("POST", &[("Origin", "null")]));
}

// ---- server lifecycle ----

#[test]
fn handler_panic_cuts_only_its_connection() {
    let server = TestServer::new(|request: &mut ServerRequest, w: &mut ResponseWriter| {
        assert_ne!(request.url.path, "/panic", "expected by the test");
        w.write_all(b"fine").unwrap();
    });
    let client = client();
    let url = format!("{}/panic", server.url());
    let e = client.get(&url).unwrap_err();
    assert_eq!(e.to_string(), format!("Get \"{url}\": EOF"));
    assert_eq!(text(client.get(&server.url()).unwrap()), "fine");
}

#[test]
fn shutdown_waits_for_active_requests() {
    let (started, starts) = channel();
    let server = TestServer::new(move |_: &mut ServerRequest, w: &mut ResponseWriter| {
        started.send(()).unwrap();
        thread::sleep(Duration::from_millis(300));
        w.write_all(b"done").unwrap();
    });
    // An idle kept-alive connection must not delay shutdown.
    let idle = client();
    text(idle.get(&server.url()).unwrap());
    starts.recv().unwrap();
    let url = server.url();
    let active = thread::spawn(move || {
        let response = client().get(&url).unwrap();
        let connection = response.headers.get("Connection").map(str::to_string);
        (connection, text(response))
    });
    starts.recv().unwrap();
    let start = Instant::now();
    server.server().shutdown(5 * SECOND).unwrap();
    assert!(start.elapsed() < 2 * SECOND);
    let want = (Some("close".to_string()), "done".to_string());
    assert_eq!(active.join().unwrap(), want);
    let e = idle.get(&server.url()).unwrap_err();
    let address = server.address();
    assert_eq!(
        e.message(),
        format!("dial tcp {address}: {}", refused_reason())
    );
}

#[test]
fn shutdown_deadline_close_and_base_token() {
    let base = Cancel::new();
    let (sender, receiver) = channel();
    let server = TestServer::with_config(
        move |request: &mut ServerRequest, _: &mut ResponseWriter| {
            sender.send(0).unwrap();
            request.cancel().wait();
            sender.send(1).unwrap();
        },
        ServerConfig {
            base: base.clone(),
            ..ServerConfig::default()
        },
    );
    let start_request = || {
        let url = server.url();
        thread::spawn(move || client().get(&url).is_ok())
    };
    let first = start_request();
    assert_eq!(receiver.recv().unwrap(), 0);
    let second = start_request();
    assert_eq!(receiver.recv().unwrap(), 0);
    let e = server.server().shutdown(Duration::from_millis(100));
    assert_eq!(e.unwrap_err().to_string(), "context deadline exceeded");
    base.cancel();
    assert_eq!((receiver.recv(), receiver.recv()), (Ok(1), Ok(1)));
    assert!(first.join().unwrap() && second.join().unwrap());
    server.server().shutdown(5 * SECOND).unwrap();
    // Serving again after shutdown returns at once.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    server.server().serve(listener).unwrap();
}

#[test]
fn close_cuts_active_requests() {
    let (server, cancelled) = waiting_server();
    let mut response = client().get(&server.url()).unwrap();
    response.body.read_exact(&mut [0; 3]).unwrap();
    server.server().close();
    assert!(cancelled.recv_timeout(5 * SECOND).unwrap());
    assert!(response.body.read_to_end(&mut Vec::new()).is_err());
}

#[test]
fn connection_limit_queues() {
    let peak = Arc::new((AtomicUsize::new(0), AtomicUsize::new(0)));
    let counters = peak.clone();
    let server = TestServer::with_config(
        move |_: &mut ServerRequest, _: &mut ResponseWriter| {
            let now = counters.0.fetch_add(1, Ordering::SeqCst) + 1;
            counters.1.fetch_max(now, Ordering::SeqCst);
            thread::sleep(Duration::from_millis(20));
            counters.0.fetch_sub(1, Ordering::SeqCst);
        },
        ServerConfig {
            max_connections: 3,
            ..ServerConfig::default()
        },
    );
    thread::scope(|scope| {
        for _ in 0..12 {
            scope.spawn(|| {
                let request = Request::new("GET", &server.url()).unwrap();
                let request = request.header("Connection", "close");
                assert_eq!(client().send(request).unwrap().status, 200);
            });
        }
    });
    assert_eq!(peak.1.load(Ordering::SeqCst), 3);
}

#[test]
fn concurrent_keep_alive_clients() {
    let server = TestServer::new(echo);
    let shared = client();
    thread::scope(|scope| {
        for t in 0..16 {
            let (server, shared) = (&server, &shared);
            scope.spawn(move || {
                for i in 0..50 {
                    let body = format!("{t}-{i}-").repeat(i * 10);
                    let request = Request::new("POST", &server.url()).unwrap();
                    let response = shared.send(request.body(body.clone())).unwrap();
                    assert_eq!(text(response), body);
                }
            });
        }
    });
}

// ---- client errors ----

#[test]
fn invalid_requests() {
    let client = client();
    let e = Request::new("A B", "http://h/").unwrap_err();
    assert_eq!(e.to_string(), "net/http: invalid method \"A B\"");
    let e = Request::new("GET", "http://h:x/").unwrap_err().to_string();
    assert_eq!(e, "parse \"http://h:x/\": invalid port \":x\" after host");
    for (url, want) in [
        (
            "ftp://u:secret@h/",
            "Get \"ftp://u:***@h/\": unsupported protocol scheme \"ftp\"",
        ),
        ("http:/x", "Get \"http:/x\": http: no Host in request URL"),
    ] {
        assert_eq!(client.get(url).unwrap_err().to_string(), want);
    }
    let request = Request::new("GET", "http://h/")
        .unwrap()
        .header("X-A", "a\nb");
    let e = client.send(request).unwrap_err();
    assert_eq!(
        e.message(),
        "net/http: invalid header field value for \"X-A\""
    );
    assert_eq!(e.kind(), ErrorKind::InvalidRequest);
}

#[test]
fn malformed_responses() {
    for (response, want) in [
        (&b""[..], "EOF"),
        (b"HTTP/1.1 200 OK\r\nA", "unexpected EOF"),
        (b"garbage\r\n\r\n", "malformed HTTP response \"garbage\""),
        (
            b"HTTP/1.1 20x OK\r\n\r\n",
            "malformed HTTP status code \"20x\"",
        ),
        (
            b"HTTP/9 200 OK\r\n\r\n",
            "malformed HTTP version \"HTTP/9\"",
        ),
        (
            b"HTTP/1.1 200 OK\r\nno colon\r\n\r\n",
            "malformed MIME header line: no colon",
        ),
        (
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: x\r\n\r\n0\r\n\r\n",
            "net/http: HTTP/1.x transport connection broken: bad Content-Length \"x\"",
        ),
    ] {
        assert_eq!(client().get(&canned(response)).unwrap_err().message(), want);
    }
    let url = canned(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhel");
    let e = client()
        .get(&url)
        .unwrap()
        .body
        .read_to_end(&mut Vec::new());
    assert_eq!(e.unwrap_err().to_string(), "unexpected EOF");
}

#[test]
fn early_response_to_an_unfinished_upload() {
    let url = raw_server(|_, mut stream| {
        read_head(&mut stream);
        let response = b"HTTP/1.1 413 Too Big\r\nContent-Length: 2\r\n\r\nno";
        stream.get_mut().write_all(response).unwrap();
        let _ = stream.get_ref().shutdown(Shutdown::Write);
        // Read a little, so that the response precedes any reset.
        let _ = stream.read(&mut [0; 1024]);
        thread::sleep(Duration::from_millis(100));
        io::copy(&mut stream, &mut io::sink()).ok();
    });
    let request = Request::new("POST", &url).unwrap();
    let response = client().send(request.body(vec![0; 8 << 20])).unwrap();
    assert_eq!((response.status, text(response)), (413, "no".to_string()));
}

#[test]
fn closures_act_as_round_trippers() {
    let client = Client::new(|request: Request| {
        assert_eq!(request.url.host, "fake");
        if request.method == "GET" {
            return Err(Error::new(ErrorKind::Timeout, "slow"));
        }
        let headers = [("Content-Type", "text/plain")].into_iter().collect();
        Ok(Response::new(429, headers, "later"))
    });
    let e = client.get("http://fake/").unwrap_err();
    assert_eq!(e.to_string(), "Get \"http://fake/\": slow");
    let response = client.send(Request::new("POST", "http://fake/").unwrap());
    let mut response = response.unwrap();
    assert_eq!(response.status_line, "429 Too Many Requests");
    response.body.close();
    let e = response.body.read(&mut [0; 1]).unwrap_err();
    assert_eq!(e.to_string(), "http: read on closed response body");
}

#[test]
fn recorder_behaves_like_httptest() {
    let mut request = ServerRequest::new_test("POST", "/v1?x=1", "body");
    assert_eq!((&*request.host, request.content_length), ("example.com", 4));
    let mut writer = ResponseWriter::recorder();
    echo(&mut request, &mut writer);
    writer.headers().set("Late", "1");
    writer.flush().unwrap();
    assert_eq!(writer.status(), 200);
    let recorded = writer.recorded().unwrap();
    assert_eq!(recorded.body, b"body");
    assert!(recorded.flushed && !recorded.headers.contains("Late"));
    let kind = recorded.headers.get("Content-Type");
    assert_eq!(kind, Some("text/plain; charset=utf-8"));
}

#[test]
fn redirects_are_returned_not_followed() {
    let server = TestServer::new(|request: &mut ServerRequest, w: &mut ResponseWriter| {
        assert_eq!(request.url.path, "/");
        w.redirect(request, "/next?a&b", status::TEMPORARY_REDIRECT);
    });
    let response = client().get(&server.url()).unwrap();
    assert_eq!(response.status, 307);
    assert_eq!(response.headers.get("Location"), Some("/next?a&b"));
    assert_eq!(
        text(response),
        "<a href=\"/next?a&amp;b\">Temporary Redirect</a>.\n\n"
    );
}

// ---- proxies ----

/// Stands in for TLS so that tunnelled "https" requests can be tested: the
/// "handshake" is one line naming the server.
struct FakeTls;

impl Connector for FakeTls {
    fn start_tls(&self, mut stream: Box<dyn Stream>, name: &str) -> io::Result<Box<dyn Stream>> {
        stream.write_all(format!("tls {name}\n").as_bytes())?;
        Ok(stream)
    }
}

fn proxied(proxy: &str, scheme_var: &str) -> Client {
    let proxy = ProxyConfig::from_lookup(|name| (name == scheme_var).then(|| proxy.to_string()));
    let config = TransportConfig { proxy, ..config() };
    Client::new(Transport::with_connector(config, FakeTls))
}

const OK_REPLY: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\ntunnel";

#[test]
fn connect_proxy_tunnels_https() {
    let (sender, receiver) = channel();
    let url = raw_server(move |_, mut stream| {
        sender.send(read_head(&mut stream)).unwrap();
        stream
            .get_mut()
            .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
            .unwrap();
        let mut hello = String::new();
        stream.read_line(&mut hello).unwrap();
        sender.send(hello).unwrap();
        for _ in 0..2 {
            sender.send(read_head(&mut stream)).unwrap();
            stream.get_mut().write_all(OK_REPLY).unwrap();
        }
    });
    let client = proxied(&url.replace("//", "//user:pw@"), "HTTPS_PROXY");
    for _ in 0..2 {
        let mut request = Request::new("GET", "https://example.com/path")
            .unwrap()
            .header("Proxy-Authorization", "Basic private");
        request
            .headers
            .insert_raw("proxy-authorization", vec!["Basic private".into()]);
        let response = client.send(request).unwrap();
        assert_eq!(text(response), "tunnel");
    }
    assert_eq!(
        receiver.recv().unwrap(),
        "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\
         User-Agent: Go-http-client/1.1\r\nProxy-Authorization: Basic dXNlcjpwdw==\r\n\r\n"
    );
    assert_eq!(receiver.recv().unwrap(), "tls example.com\n");
    // Both requests share the tunnel and never see the proxy credentials.
    for _ in 0..2 {
        let head = receiver.recv().unwrap();
        assert!(head.starts_with("GET /path HTTP/1.1\r\nHost: example.com\r\n"));
        assert!(!head.to_ascii_lowercase().contains("proxy-authorization"));
    }
}

fn refused_reason() -> &'static str {
    if cfg!(windows) {
        "connectex: No connection could be made because the target machine actively refused it."
    } else {
        "connect: connection refused"
    }
}

#[test]
fn proxy_failures() {
    let url = canned(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n");
    let e = proxied(&url, "https_proxy").get("https://example.com/");
    assert_eq!(e.unwrap_err().message(), "Proxy Authentication Required");
    let closed = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let e = proxied(&closed.to_string(), "HTTPS_PROXY").get("https://example.com/");
    assert_eq!(
        e.unwrap_err().message(),
        format!("proxyconnect tcp: dial tcp {closed}: {}", refused_reason())
    );
}

#[test]
fn http_proxy_gets_absolute_requests() {
    let (sender, receiver) = channel();
    let url = raw_server(move |_, mut stream| {
        sender.send(read_head(&mut stream)).unwrap();
        stream.get_mut().write_all(OK_REPLY).unwrap();
    });
    let client = proxied(&url.replace("//", "//u@"), "HTTP_PROXY");
    let response = client.get("http://example.com:81/p?q").unwrap();
    assert_eq!(text(response), "tunnel");
    let head = receiver.recv().unwrap();
    assert!(head.starts_with("GET http://example.com:81/p?q HTTP/1.1\r\nHost: example.com:81\r\n"));
    assert!(head.ends_with("\r\nProxy-Authorization: Basic dTo=\r\n\r\n"));
}

#[test]
fn socks5_proxy() {
    let url = raw_server(|_, mut stream| {
        let mut expect = |want: &[u8], reply: &[u8]| {
            let mut got = vec![0; want.len()];
            stream.read_exact(&mut got).unwrap();
            assert_eq!(got, want);
            stream.get_mut().write_all(reply).unwrap();
        };
        expect(&[5, 2, 0, 2], &[5, 2]);
        expect(b"\x01\x01u\x03pwd", &[1, 0]);
        expect(
            b"\x05\x01\x00\x03\x0bexample.com\x00\x50",
            &[5, 0, 0, 1, 0, 0, 0, 0, 0, 0],
        );
        assert!(read_head(&mut stream).starts_with("GET / HTTP/1.1\r\n"));
        stream.get_mut().write_all(OK_REPLY).unwrap();
    });
    let client = proxied(&url.replace("http://", "socks5://u:pwd@"), "HTTP_PROXY");
    assert_eq!(text(client.get("http://example.com/").unwrap()), "tunnel");
}

#[test]
fn rejected_upload_stops_at_socket_backpressure() {
    let server = TestServer::new(|_: &mut ServerRequest, w: &mut ResponseWriter| {
        w.error("too large", status::REQUEST_ENTITY_TOO_LARGE);
    });
    let mut stream = TcpStream::connect(server.address()).unwrap();
    stream.set_write_timeout(Some(3 * SECOND)).unwrap();
    stream.set_read_timeout(Some(3 * SECOND)).unwrap();
    // Windows completes a large blocking send once it is copied into the
    // kernel, before the peer has read anything. A zero send buffer makes the
    // send wait for acknowledgement, as Unix blocking sends do once full.
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        #[link(name = "ws2_32")]
        unsafe extern "system" {
            fn setsockopt(s: usize, level: i32, name: i32, value: *const u8, len: i32) -> i32;
        }
        const SOL_SOCKET: i32 = 0xffff;
        const SO_SNDBUF: i32 = 0x1001;
        let zero = 0i32.to_ne_bytes();
        // SAFETY: live socket and a 4-byte option value.
        let status = unsafe {
            setsockopt(
                stream.as_raw_socket() as usize,
                SOL_SOCKET,
                SO_SNDBUF,
                zero.as_ptr(),
                4,
            )
        };
        assert_eq!(status, 0);
    }
    let size = 32 << 20;
    write!(
        stream,
        "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: {size}\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    assert!(response.starts_with("HTTP/1.1 413"));
    // Go half-closes and waits without reading the rejected body. A sender
    // that ignores the response must not be able to finish a large upload.
    assert!(stream.write_all(&vec![0; size]).is_err());
}
