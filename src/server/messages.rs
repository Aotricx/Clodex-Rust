//! A single Messages turn, including the downstream SSE commit boundary.
use super::*;
use crate::{anthropicstream as stream, engine, reducer};
use std::{
    sync::{Mutex, mpsc},
    time::Instant,
};

#[derive(Default)]
pub struct MessagesOptions {
    pub catalog: Option<Arc<dyn CatalogResolver>>,
    pub status: Option<Arc<status::State>>,
    pub default_model: String,
    pub default_model_explicit: bool,
    pub engine: Option<engine::Engine>,
    pub random: Option<Box<dyn Read + Send>>,
}
pub struct MessagesService {
    catalog: Arc<dyn CatalogResolver>,
    pub(super) status: Arc<status::State>,
    default_model: String,
    explicit: bool,
    pub(super) engine: engine::Engine,
    random: Mutex<Option<Box<dyn Read + Send>>>,
    pub(super) heartbeat: Duration,
    pub(super) now: Arc<dyn Fn() -> Instant + Send + Sync>,
}
struct Turn {
    request: engine::Request,
    output: stream::Options,
    received: Instant,
}
// Tests can interpose a blocked write at the same point as a slow socket.
pub(super) trait Output: Write {
    fn response(&mut self) -> &mut Writer;
}
impl Output for Writer {
    fn response(&mut self) -> &mut Writer {
        self
    }
}

impl http::Handler for MessagesService {
    fn serve(&self, r: &mut Request, w: &mut Writer) {
        self.serve_to(r, w)
    }
}
impl MessagesService {
    pub fn new(o: MessagesOptions) -> Result<Self, Error> {
        let (Some(catalog), Some(status), Some(engine)) = (o.catalog, o.status, o.engine) else {
            return Err(Error::Message(
                "create Messages service: catalog, status, and engine are required".into(),
            ));
        };
        if o.default_model.trim().is_empty() {
            return Err(Error::Message(
                "create Messages service: default model is required".into(),
            ));
        }
        let service = Self {
            catalog,
            status,
            engine,
            default_model: o.default_model,
            explicit: o.default_model_explicit,
            random: Mutex::new(o.random),
            heartbeat: Duration::from_secs(10),
            now: Arc::new(Instant::now),
        };
        service.sync_retry();
        Ok(service)
    }
    fn sync_retry(&self) {
        sync_retry_status(&self.status, self.engine.retry.snapshot())
    }
    fn random(&self) -> Result<[u8; 16], String> {
        entropy(self.random.lock().unwrap().as_mut()).map_err(|e| e.to_string())
    }
    pub(super) fn serve_to(&self, r: &mut Request, out: &mut impl Output) {
        self.handle(r, out);
        self.sync_retry()
    }
    fn handle(&self, r: &mut Request, out: &mut impl Output) {
        let received = (self.now)();
        let w = out.response();
        let Some(body) = read_body(r, w) else { return };
        let decoded = match anthropic::decode_request(&body) {
            Ok(d) => d,
            Err(e) => return request_error(w, e),
        };
        drop(body);
        let Some((p, session)) = prepare(
            r,
            w,
            &decoded,
            Pipeline {
                catalog: self.catalog.as_ref(),
                state: &self.status,
                model: &self.default_model,
                explicit: self.explicit,
            },
            false,
            || self.random(),
        ) else {
            return;
        };
        let message_id = match self.random() {
            Ok(b) => format!("msg_{}", hex_encode(b)),
            Err(e) => return api(w, 500, format!("generate Anthropic message ID: {e}")),
        };
        let anthropic::MessageRequest {
            model,
            stream: streaming,
            ..
        } = decoded;
        let selected = p.selection.model;
        let request = engine::Request {
            session,
            wire: p.translation.request,
            streaming,
            floor_effort: Some(Box::new(move |wire| {
                let mut request = wire.clone();
                let changed = floor_effort(&selected, &mut request);
                Ok(changed.then_some(request))
            })),
        };
        let output = stream::Options {
            message_id,
            model,
            stop_sequences: p.translation.stop_sequences,
            flush: true,
        };
        let turn = Turn {
            request,
            output,
            received,
        };
        if streaming {
            self.stream(r.cancel(), out, turn)
        } else {
            self.buffered(r.cancel(), w, turn)
        }
    }
    fn warnings(&self, m: &reducer::Message) {
        for warning in &m.warnings {
            self.status
                .record_warnings(&warning.kind, warning.count as i64)
        }
    }
    fn timing(&self, received: Instant, first: Option<Instant>, result: &engine::Turn) {
        let finished = (self.now)();
        let millis = |d: Duration| d.as_millis() as i64;
        self.status.record_timing(status::TimingSample {
            ttft_millis: first.map_or(0, |t| millis(t.duration_since(received))),
            total_millis: millis(finished.duration_since(received)),
            upstream_millis: millis(result.timing.transport_wait),
            first_event_millis: millis(result.timing.first_event),
            commit_millis: millis(result.timing.commit),
            attempts: result.attempts,
        })
    }
    fn buffered(&self, ctx: &Cancel, w: &mut Writer, t: Turn) {
        let result = match self
            .engine
            .run(ctx, t.request, engine::StreamHooks::default())
        {
            Ok(r) => r,
            Err(e) => return engine_error(w, &e),
        };
        self.warnings(&result.response);
        let truncated;
        let response = if t.output.stop_sequences.is_empty() {
            &result.response
        } else {
            truncated = match stream::apply_stops(&result.response, &t.output.stop_sequences) {
                Ok((m, _)) => m,
                Err(e) => return api(w, 500, e),
            };
            &truncated
        };
        let body = match stream::marshal_buffered(&t.output.message_id, &t.output.model, response) {
            Ok(b) => b,
            Err(e) => return api(w, 502, e),
        };
        copy_headers(w, &result.headers);
        w.headers().set("Content-Type", "application/json");
        w.write_header(200);
        let first = (self.now)();
        let _ = w.write_all(body.as_bytes());
        self.timing(t.received, Some(first), &result)
    }

    fn stream(&self, parent: &Cancel, out: &mut impl Output, t: Turn) {
        let ctx = parent.child();
        let mut encoder = match stream::Encoder::new(&mut *out, t.output) {
            Ok(e) => e,
            Err(e) => return api(out.response(), 500, e),
        };
        // Rendezvous sends keep the reader at most one event ahead of the writer.
        // Dropping the receiver wakes a blocked send before the scope joins the reader.
        std::thread::scope(|scope| {
            let (tx, rx) = mpsc::sync_channel(0);
            let token = ctx.clone();
            scope.spawn(move || {
                let send = |signal| tx.send(signal).map_err(|_| engine::Error::Canceled);
                let hooks = engine::StreamHooks {
                    ready: Some(&mut |h| send(Signal::Ready(h))),
                    emit: Some(&mut |event| send(Signal::Event(event))),
                };
                let result = self.engine.run(&token, t.request, hooks);
                let _ = tx.send(Signal::Done(Box::new(result)));
            });
            let mut first = None;
            let mut heartbeat = false;
            loop {
                let signal = if heartbeat {
                    match rx.recv_timeout(self.heartbeat) {
                        Ok(s) => Some(s),
                        Err(mpsc::RecvTimeoutError::Disconnected) => None,
                        Err(mpsc::RecvTimeoutError::Timeout) => {
                            if parent.is_cancelled() {
                                break;
                            }
                            match encoder.ping() {
                                Ok(()) => continue,
                                Err(stream::Error::StreamFinished) => {
                                    heartbeat = false;
                                    continue;
                                }
                                Err(_) => break,
                            }
                        }
                    }
                } else {
                    rx.recv().ok()
                };
                if parent.is_cancelled() {
                    if first.is_none() {
                        api(encoder.writer_mut().response(), 500, "context canceled")
                    }
                    break;
                }
                match signal {
                    Some(Signal::Ready(headers)) => {
                        let w = encoder.writer_mut().response();
                        copy_headers(w, &headers);
                        w.headers().set("Content-Type", "text/event-stream");
                        w.headers().set("Connection", "keep-alive");
                        w.write_header(200);
                        first = Some((self.now)());
                        heartbeat = true;
                    }
                    Some(Signal::Event(event)) => {
                        if encoder.encode(&event).is_err() {
                            break;
                        }
                        heartbeat = true
                    }
                    Some(Signal::Done(result)) => {
                        match *result {
                            Ok(result) => {
                                self.warnings(&result.response);
                                self.timing(t.received, first, &result);
                                if first.is_none() {
                                    api(encoder.writer_mut().response(), 500, "context canceled")
                                }
                            }
                            Err(e) if first.is_none() => {
                                engine_error(encoder.writer_mut().response(), &e)
                            }
                            Err(e) => {
                                let w = encoder.writer_mut();
                                let body = json::to_string(&engine_response(&e).to_json());
                                let _ = write!(w, "event: error\ndata: {body}\n\n")
                                    .and_then(|_| w.flush());
                            }
                        }
                        break;
                    }
                    None => break,
                }
            }
            ctx.cancel();
            drop(rx);
        })
    }
}
enum Signal {
    Ready(http::Headers),
    Event(reducer::Event),
    Done(Box<Result<engine::Turn, engine::Error>>),
}
fn engine_response(e: &engine::Error) -> ErrorResponse {
    if let Some(f) = e.failure() {
        f.anthropic_response()
    } else {
        envelope("api_error", &redact::text(&e.to_string()))
    }
}
fn engine_error(w: &mut Writer, e: &engine::Error) {
    let mut code = 500;
    if let Some(f) = e.failure() {
        code = f.status_code;
        if !f.retry_after.is_empty() {
            w.headers().set("Retry-After", &f.retry_after)
        }
    }
    write_json(w, code, engine_response(e).to_json(), false)
}
fn copy_headers(w: &mut Writer, headers: &http::Headers) {
    for (key, values) in headers.iter() {
        let name = http::canonical_header_key(key);
        if name.starts_with("X-Clodex-") {
            w.headers().set_values(&name, values.clone())
        }
    }
}
fn floor_effort(selected: &catalog::Model, r: &mut codexwire::Request) -> bool {
    let Some(reasoning) = r.reasoning.as_mut() else {
        return false;
    };
    if reasoning.effort.is_empty() {
        return false;
    }
    let Ok(floor) = model::nearest_supported_floor(selected, &reasoning.effort) else {
        return false;
    };
    reasoning.effort = floor;
    true
}
