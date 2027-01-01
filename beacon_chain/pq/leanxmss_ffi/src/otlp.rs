// beacon_chain
// Copyright (c) 2026 Status Research & Development GmbH
// Licensed and distributed under either of
//   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
//   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
// at your option. This file may not be copied, modified, or distributed except according to those terms.

//! Transport of OTLP log export requests for the measurement events of
//! nimbus-eth2 (`--telemetry-events`).
//!
//! The caller encodes `ExportLogsServiceRequest` messages and hands them
//! over with `otlp_submit`, which never waits: requests go to a bounded
//! queue that one thread of its own empties, one request at a time, over
//! OTLP/gRPC (HTTP/2 without TLS) or OTLP/HTTP with a protobuf body. What
//! became of a request is read back with `otlp_poll`:
//!
//! * a full acknowledgement, or a valid partial one with the number of log
//!   records that the receiver rejected: neither is sent again;
//! * a failure that is not worth another call, including an acknowledgement
//!   that cannot be decoded;
//! * retries that ran out of time, or a shutdown that ended them.
//!
//! Every failed call is counted, whether or not the request is sent again.

use bytes::{BufMut, Bytes, BytesMut};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::{http1, http2};
use hyper::header::{HeaderMap, HeaderName, HeaderValue};
use hyper::{Request, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::sync::{Notify, mpsc};

pub const PROTOCOL_GRPC: u32 = 0;
pub const PROTOCOL_HTTP_PROTOBUF: u32 = 1;

/// Every log record of the request was acknowledged.
pub const OUTCOME_ACKNOWLEDGED: u32 = 0;
/// The receiver answered with a populated, valid `partial_success`.
pub const OUTCOME_PARTIAL: u32 = 1;
/// The call failed in a way that another call would not repair.
pub const OUTCOME_FAILED: u32 = 2;
/// Calls kept failing until the time for retries was used up.
pub const OUTCOME_RETRIES_EXHAUSTED: u32 = 3;
/// The exporter was shut down before the request was delivered.
pub const OUTCOME_SHUTDOWN: u32 = 4;

const GRPC_EXPORT_PATH: &str = "/opentelemetry.proto.collector.logs.v1.LogsService/Export";
const RETRY_INITIAL: Duration = Duration::from_millis(500);
const RETRY_MAX: Duration = Duration::from_secs(5);

type Error = Box<dyn std::error::Error + Send + Sync>;

#[derive(Clone, Debug)]
pub struct Config {
    pub protocol: u32,
    pub host: String,
    pub port: u16,
    /// Path of the request: that of the service method for gRPC under any
    /// path prefix of the endpoint, the endpoint's own for HTTP
    pub path: String,
    pub gzip: bool,
    pub timeout: Duration,
    /// Time after the first failed call of a request during which it is
    /// sent again
    pub retry_for: Duration,
    pub headers: Vec<(String, String)>,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Outcome {
    pub id: u64,
    pub status: u32,
    /// Log records the receiver rejected, for `OUTCOME_PARTIAL`
    pub rejected: u64,
}

/// What one call told about the request it carried.
#[derive(Debug, PartialEq, Eq)]
enum Call {
    Acknowledged,
    Partial(u64),
    Retryable,
    Failed,
}

struct Client {
    config: Config,
    h2: Option<http2::SendRequest<Full<Bytes>>>,
    h1: Option<http1::SendRequest<Full<Bytes>>>,
}

fn gzip(data: &[u8]) -> Result<Vec<u8>, Error> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    encoder.write_all(data)?;
    Ok(encoder.finish()?)
}

fn read_varint(buf: &mut &[u8]) -> Option<u64> {
    let mut value = 0u64;
    for i in 0..10 {
        let byte = *buf.first()?;
        *buf = &buf[1..];
        value |= u64::from(byte & 0x7f) << (7 * i);
        if byte & 0x80 == 0 {
            return Some(value);
        }
    }
    None
}

/// The next field of a protobuf message: its number, and its value as a
/// varint or as bytes.
fn read_field<'a>(buf: &mut &'a [u8]) -> Option<(u64, Option<u64>, &'a [u8])> {
    let tag = read_varint(buf)?;
    let take = |buf: &mut &'a [u8], len: usize| -> Option<&'a [u8]> {
        if buf.len() < len {
            return None;
        }
        let (head, tail) = buf.split_at(len);
        *buf = tail;
        Some(head)
    };
    match tag & 7 {
        0 => Some((tag >> 3, Some(read_varint(buf)?), &[])),
        1 => Some((tag >> 3, None, take(buf, 8)?)),
        2 => {
            let len = usize::try_from(read_varint(buf)?).ok()?;
            Some((tag >> 3, None, take(buf, len)?))
        }
        5 => Some((tag >> 3, None, take(buf, 4)?)),
        _ => None,
    }
}

/// The acknowledgement in an `ExportLogsServiceResponse`: the signed count
/// of rejected log records and whether a message came with it. `None` when
/// the response does not decode.
fn parse_response(mut buf: &[u8]) -> Option<(i64, bool)> {
    let mut rejected = 0i64;
    let mut message = false;
    while !buf.is_empty() {
        let (field, _, mut value) = read_field(&mut buf)?;
        if field != 1 {
            continue;
        }
        while !value.is_empty() {
            match read_field(&mut value)? {
                (1, Some(count), _) => rejected = count as i64,
                (2, None, text) => message = !text.is_empty(),
                _ => {}
            }
        }
    }
    Some((rejected, message))
}

/// Classify a decoded acknowledgement of a request of `records` log records.
fn acknowledgement(body: &[u8], records: u64) -> Call {
    match parse_response(body) {
        None => Call::Failed,
        Some((0, false)) => Call::Acknowledged,
        Some((rejected, _)) => match u64::try_from(rejected) {
            Ok(rejected) if rejected <= records => Call::Partial(rejected),
            // A count outside `0 ..= records` tells nothing about the request
            _ => Call::Failed,
        },
    }
}

fn grpc_status(headers: &HeaderMap) -> Option<u32> {
    headers
        .get("grpc-status")?
        .to_str()
        .ok()?
        .trim()
        .parse()
        .ok()
}

fn http_retryable(status: StatusCode) -> bool {
    matches!(status.as_u16(), 429 | 502 | 503 | 504)
}

impl Client {
    fn new(config: Config) -> Self {
        Self {
            config,
            h2: None,
            h1: None,
        }
    }

    async fn connect(&self) -> Result<TcpStream, Error> {
        let stream = TcpStream::connect((self.config.host.as_str(), self.config.port)).await?;
        stream.set_nodelay(true)?;
        Ok(stream)
    }

    fn authority(&self) -> String {
        if self.config.host.contains(':') {
            format!("[{}]:{}", self.config.host, self.config.port)
        } else {
            format!("{}:{}", self.config.host, self.config.port)
        }
    }

    fn add_headers(&self, request: &mut Request<Full<Bytes>>) -> Result<(), Error> {
        for (name, value) in &self.config.headers {
            request.headers_mut().insert(
                HeaderName::from_bytes(name.as_bytes())?,
                HeaderValue::from_str(value)?,
            );
        }
        Ok(())
    }

    async fn call_grpc(&mut self, message: &[u8], records: u64) -> Result<Call, Error> {
        if self.h2.as_ref().is_some_and(|sender| sender.is_closed()) {
            self.h2 = None;
        }
        if self.h2.is_none() {
            let stream = self.connect().await?;
            let (sender, connection) =
                http2::handshake(TokioExecutor::new(), TokioIo::new(stream)).await?;
            tokio::spawn(async move {
                let _ = connection.await;
            });
            self.h2 = Some(sender);
        }

        let payload = if self.config.gzip {
            gzip(message)?
        } else {
            message.to_vec()
        };
        let mut framed = BytesMut::with_capacity(payload.len() + 5);
        framed.put_u8(u8::from(self.config.gzip));
        framed.put_u32(u32::try_from(payload.len())?);
        framed.put_slice(&payload);

        let uri = format!("http://{}{}", self.authority(), self.config.path);
        let mut request = Request::post(uri)
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .header("grpc-accept-encoding", "identity")
            .header(
                "grpc-timeout",
                format!("{}m", self.config.timeout.as_millis().max(1)),
            )
            .header("user-agent", "nimbus-eth2-telemetry")
            .body(Full::new(framed.freeze()))?;
        if self.config.gzip {
            request
                .headers_mut()
                .insert("grpc-encoding", HeaderValue::from_static("gzip"));
        }
        self.add_headers(&mut request)?;

        let sender = self.h2.as_mut().ok_or("no connection")?;
        sender.ready().await?;
        let response = sender.send_request(request).await?;
        let status = response.status();
        let headers = response.headers().clone();
        let collected = response.into_body().collect().await?;
        let code = collected
            .trailers()
            .and_then(grpc_status)
            .or_else(|| grpc_status(&headers));
        let body = collected.to_bytes();

        Ok(match code {
            Some(0) => {
                // One message: a flag, its length, the response
                if body.len() < 5 || body[0] != 0 {
                    return Ok(Call::Failed);
                }
                let len = u32::from_be_bytes([body[1], body[2], body[3], body[4]]) as usize;
                if body.len() != len + 5 {
                    return Ok(Call::Failed);
                }
                acknowledgement(&body[5..], records)
            }
            // CANCELLED, DEADLINE_EXCEEDED, ABORTED, OUT_OF_RANGE, UNAVAILABLE
            // and DATA_LOSS are worth another call
            Some(1 | 4 | 10 | 11 | 14 | 15) => Call::Retryable,
            Some(_) => Call::Failed,
            None if http_retryable(status) => Call::Retryable,
            None => Call::Failed,
        })
    }

    async fn call_http(&mut self, message: &[u8], records: u64) -> Result<Call, Error> {
        if self.h1.as_ref().is_some_and(|sender| sender.is_closed()) {
            self.h1 = None;
        }
        if self.h1.is_none() {
            let stream = self.connect().await?;
            let (sender, connection) = http1::handshake(TokioIo::new(stream)).await?;
            tokio::spawn(async move {
                let _ = connection.await;
            });
            self.h1 = Some(sender);
        }

        let payload = if self.config.gzip {
            gzip(message)?
        } else {
            message.to_vec()
        };
        let mut request = Request::post(self.config.path.as_str())
            .header("host", self.authority())
            .header("content-type", "application/x-protobuf")
            .header("user-agent", "nimbus-eth2-telemetry")
            .body(Full::new(Bytes::from(payload)))?;
        if self.config.gzip {
            request
                .headers_mut()
                .insert("content-encoding", HeaderValue::from_static("gzip"));
        }
        self.add_headers(&mut request)?;

        let sender = self.h1.as_mut().ok_or("no connection")?;
        sender.ready().await?;
        let response = sender.send_request(request).await?;
        let status = response.status();
        let body = response.into_body().collect().await?.to_bytes();
        Ok(if status == StatusCode::OK {
            acknowledgement(&body, records)
        } else if http_retryable(status) {
            Call::Retryable
        } else {
            Call::Failed
        })
    }

    /// One call with `message`, a request of `records` log records.
    async fn call(&mut self, message: &[u8], records: u64) -> Call {
        let result = tokio::time::timeout(self.config.timeout, async {
            if self.config.protocol == PROTOCOL_GRPC {
                self.call_grpc(message, records).await
            } else {
                self.call_http(message, records).await
            }
        })
        .await;
        match result {
            Ok(Ok(call)) => call,
            // No answer in time, or no connection: the receiver may come back
            _ => {
                self.h2 = None;
                self.h1 = None;
                Call::Retryable
            }
        }
    }
}

struct Job {
    id: u64,
    records: u64,
    message: Vec<u8>,
}

struct Shared {
    outcomes: Mutex<Vec<Outcome>>,
    failed_calls: AtomicU64,
    stopping: AtomicBool,
    stop: Notify,
}

impl Shared {
    fn new() -> Self {
        Self {
            outcomes: Mutex::new(Vec::new()),
            failed_calls: AtomicU64::new(0),
            stopping: AtomicBool::new(false),
            stop: Notify::new(),
        }
    }

    fn done(&self, id: u64, status: u32, rejected: u64) {
        self.outcomes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(Outcome {
                id,
                status,
                rejected,
            });
    }
}

/// Deliver `job`, calling again while that can help and time remains.
async fn export(client: &mut Client, shared: &Shared, job: &Job) {
    let mut first_failure: Option<Instant> = None;
    let mut delay = RETRY_INITIAL;
    loop {
        match client.call(&job.message, job.records).await {
            Call::Acknowledged => return shared.done(job.id, OUTCOME_ACKNOWLEDGED, 0),
            Call::Partial(rejected) => return shared.done(job.id, OUTCOME_PARTIAL, rejected),
            Call::Failed => {
                shared.failed_calls.fetch_add(1, Ordering::Relaxed);
                return shared.done(job.id, OUTCOME_FAILED, 0);
            }
            Call::Retryable => {
                shared.failed_calls.fetch_add(1, Ordering::Relaxed);
                if shared.stopping.load(Ordering::Relaxed) {
                    return shared.done(job.id, OUTCOME_SHUTDOWN, 0);
                }
                let since = *first_failure.get_or_insert_with(Instant::now);
                if since.elapsed() + delay > client.config.retry_for {
                    return shared.done(job.id, OUTCOME_RETRIES_EXHAUSTED, 0);
                }
                tokio::select! {
                    _ = tokio::time::sleep(delay) => {}
                    _ = shared.stop.notified() => {
                        // Keep the request for the last calls of the shutdown
                        shared.stop.notify_one();
                    }
                }
                delay = (delay * 2).min(RETRY_MAX);
            }
        }
    }
}

async fn run(
    mut client: Client,
    shared: Arc<Shared>,
    mut jobs: mpsc::Receiver<Job>,
    stopped: std::sync::mpsc::Sender<()>,
) {
    loop {
        tokio::select! {
            biased;
            _ = shared.stop.notified() => break,
            job = jobs.recv() => match job {
                Some(job) => export(&mut client, &shared, &job).await,
                None => break,
            },
        }
    }
    // What is still queued gets one call each
    jobs.close();
    while let Some(job) = jobs.recv().await {
        export(&mut client, &shared, &job).await;
    }
    let _ = stopped.send(());
}

pub struct Exporter {
    shared: Arc<Shared>,
    jobs: mpsc::Sender<Job>,
    stopped: Mutex<std::sync::mpsc::Receiver<()>>,
}

impl Exporter {
    /// Start the thread that sends requests; `queue` of them can wait.
    pub fn start(config: Config, queue: usize) -> Result<Self, Error> {
        let shared = Arc::new(Shared::new());
        let (jobs, receiver) = mpsc::channel(queue.max(1));
        let (stopped_sender, stopped) = std::sync::mpsc::channel();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()?;
        let worker = shared.clone();
        std::thread::Builder::new()
            .name("telemetry-export".into())
            .spawn(move || {
                runtime.block_on(run(Client::new(config), worker, receiver, stopped_sender));
            })?;
        Ok(Self {
            shared,
            jobs,
            stopped: Mutex::new(stopped),
        })
    }

    /// Queue a request; `false` when the queue is full or the exporter is
    /// shutting down.
    pub fn submit(&self, id: u64, records: u64, message: Vec<u8>) -> bool {
        !self.shared.stopping.load(Ordering::Relaxed)
            && self
                .jobs
                .try_send(Job {
                    id,
                    records,
                    message,
                })
                .is_ok()
    }

    /// Move the outcomes known so far into `out`, as many as fit.
    pub fn poll(&self, out: &mut [Outcome]) -> usize {
        let mut outcomes = self
            .shared
            .outcomes
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let count = outcomes.len().min(out.len());
        for (slot, outcome) in out.iter_mut().zip(outcomes.drain(..count)) {
            *slot = outcome;
        }
        count
    }

    pub fn failed_calls(&self) -> u64 {
        self.shared.failed_calls.load(Ordering::Relaxed)
    }

    /// Stop taking requests and give those queued one last call each;
    /// `false` when that is not done after `deadline`.
    pub fn shutdown(&self, deadline: Duration) -> bool {
        self.shared.stopping.store(true, Ordering::Relaxed);
        self.shared.stop.notify_one();
        self.stopped
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .recv_timeout(deadline)
            .is_ok()
    }
}

static EXPORTER: OnceLock<Exporter> = OnceLock::new();

unsafe fn text(data: *const u8, len: usize) -> Option<String> {
    if len == 0 {
        return Some(String::new());
    }
    if data.is_null() {
        return None;
    }
    String::from_utf8(unsafe { std::slice::from_raw_parts(data, len) }.to_vec()).ok()
}

/// Start the exporter of this process. `headers` holds names and values in
/// turn, each followed by a zero byte. Returns 1, or 0 when the arguments
/// are not usable or an exporter is running already.
///
/// # Safety
/// Each pointer must be valid for reads of the length that follows it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otlp_start(
    protocol: u32,
    host: *const u8,
    host_len: usize,
    port: u16,
    path: *const u8,
    path_len: usize,
    gzip: u32,
    timeout_ms: u64,
    retry_ms: u64,
    headers: *const u8,
    headers_len: usize,
    queue: usize,
) -> i32 {
    let result = std::panic::catch_unwind(|| {
        if protocol != PROTOCOL_GRPC && protocol != PROTOCOL_HTTP_PROTOBUF {
            return 0;
        }
        let (Some(host), Some(path), Some(headers)) = (
            unsafe { text(host, host_len) },
            unsafe { text(path, path_len) },
            unsafe { text(headers, headers_len) },
        ) else {
            return 0;
        };
        if host.is_empty() {
            return 0;
        }
        let mut fields = headers.split_terminator('\0');
        let mut pairs = Vec::new();
        while let Some(name) = fields.next() {
            let Some(value) = fields.next() else { return 0 };
            if HeaderName::from_bytes(name.as_bytes()).is_err()
                || HeaderValue::from_str(value).is_err()
            {
                return 0;
            }
            pairs.push((name.to_ascii_lowercase(), value.to_string()));
        }
        let path = if protocol == PROTOCOL_GRPC {
            format!("{}{}", path.trim_end_matches('/'), GRPC_EXPORT_PATH)
        } else if path.is_empty() {
            "/".to_string()
        } else {
            path
        };
        let config = Config {
            protocol,
            host,
            port,
            path,
            gzip: gzip != 0,
            timeout: Duration::from_millis(timeout_ms.max(1)),
            retry_for: Duration::from_millis(retry_ms),
            headers: pairs,
        };
        if EXPORTER.get().is_some() {
            return 0;
        }
        match Exporter::start(config, queue) {
            Ok(exporter) => i32::from(EXPORTER.set(exporter).is_ok()),
            Err(_) => 0,
        }
    });
    result.unwrap_or(0)
}

/// Queue the encoded request `data` of `records` log records under `id`.
/// Returns 1, or 0 when it was not taken: no exporter, or its queue is full.
///
/// # Safety
/// `data` must be valid for reads of `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otlp_submit(id: u64, records: u64, data: *const u8, len: usize) -> i32 {
    let Some(exporter) = EXPORTER.get() else {
        return 0;
    };
    if data.is_null() || len == 0 {
        return 0;
    }
    let message = unsafe { std::slice::from_raw_parts(data, len) }.to_vec();
    i32::from(exporter.submit(id, records, message))
}

/// Write the outcomes of finished requests to `out`, at most `capacity` of
/// them, and return their number.
///
/// # Safety
/// `out` must be valid for writes of `capacity` outcomes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otlp_poll(out: *mut Outcome, capacity: usize) -> usize {
    let Some(exporter) = EXPORTER.get() else {
        return 0;
    };
    if out.is_null() || capacity == 0 {
        return 0;
    }
    exporter.poll(unsafe { std::slice::from_raw_parts_mut(out, capacity) })
}

/// Number of calls that failed since the exporter was started.
#[unsafe(no_mangle)]
pub extern "C" fn otlp_failed_calls() -> u64 {
    EXPORTER.get().map_or(0, Exporter::failed_calls)
}

/// Stop the exporter: requests still queued get one call each. Returns 1
/// when that is done within `deadline_ms`, else 0.
#[unsafe(no_mangle)]
pub extern "C" fn otlp_shutdown(deadline_ms: u64) -> i32 {
    EXPORTER.get().map_or(1, |exporter| {
        i32::from(exporter.shutdown(Duration::from_millis(deadline_ms)))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::combinators::BoxBody;
    use hyper::body::{Frame, Incoming};
    use hyper::service::service_fn;
    use hyper::{Response, server::conn};
    use std::convert::Infallible;
    use std::sync::atomic::AtomicUsize;

    fn varint(mut value: u64, out: &mut Vec<u8>) {
        while value >= 0x80 {
            out.push(value as u8 | 0x80);
            value >>= 7;
        }
        out.push(value as u8);
    }

    /// An `ExportLogsServiceResponse` with a `partial_success`.
    fn partial(rejected: i64, message: &str) -> Vec<u8> {
        let mut inner = Vec::new();
        if rejected != 0 {
            inner.push(0x08);
            varint(rejected as u64, &mut inner);
        }
        if !message.is_empty() {
            inner.push(0x12);
            varint(message.len() as u64, &mut inner);
            inner.extend_from_slice(message.as_bytes());
        }
        let mut out = vec![0x0a];
        varint(inner.len() as u64, &mut out);
        out.extend_from_slice(&inner);
        out
    }

    #[test]
    fn acknowledgements_are_classified() {
        assert_eq!(acknowledgement(&[], 10), Call::Acknowledged);
        // `partial_success` present with default values
        assert_eq!(acknowledgement(&partial(0, ""), 10), Call::Acknowledged);
        assert_eq!(
            acknowledgement(&partial(0, "slow down"), 10),
            Call::Partial(0)
        );
        assert_eq!(
            acknowledgement(&partial(3, "bad records"), 10),
            Call::Partial(3)
        );
        assert_eq!(acknowledgement(&partial(10, ""), 10), Call::Partial(10));
        // Counts outside the request, and bytes that do not decode
        assert_eq!(acknowledgement(&partial(11, ""), 10), Call::Failed);
        assert_eq!(acknowledgement(&partial(-1, ""), 10), Call::Failed);
        assert_eq!(acknowledgement(&[0x0a, 0x05, 0x08], 10), Call::Failed);
        assert_eq!(acknowledgement(&[0xff], 10), Call::Failed);
    }

    #[derive(Clone)]
    enum Reply {
        /// A gRPC status without a message, or a message when the status is 0
        Grpc(u32, Vec<u8>),
        Http(u16, Vec<u8>),
        /// No answer before the client gives up
        Stall,
    }

    struct Server {
        port: u16,
        requests: Arc<Mutex<Vec<(String, HeaderMap, Vec<u8>)>>>,
    }

    /// A receiver that answers request `n` with `replies[n]`, and with the
    /// last of them from then on.
    async fn serve(grpc: bool, replies: Vec<Reply>) -> Server {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let seen = requests.clone();
        let calls = Arc::new(AtomicUsize::new(0));
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let (seen, calls, replies) = (seen.clone(), calls.clone(), replies.clone());
                let service = service_fn(move |request: Request<Incoming>| {
                    let (seen, calls, replies) = (seen.clone(), calls.clone(), replies.clone());
                    async move {
                        let path = request.uri().path().to_string();
                        let headers = request.headers().clone();
                        let body = request
                            .into_body()
                            .collect()
                            .await
                            .unwrap()
                            .to_bytes()
                            .to_vec();
                        seen.lock().unwrap().push((path, headers, body));
                        let n = calls.fetch_add(1, Ordering::SeqCst).min(replies.len() - 1);
                        let response: Response<BoxBody<Bytes, Infallible>> = match &replies[n] {
                            Reply::Stall => {
                                tokio::time::sleep(Duration::from_secs(3600)).await;
                                unreachable!()
                            }
                            Reply::Http(status, body) => Response::builder()
                                .status(*status)
                                .body(Full::new(Bytes::from(body.clone())).boxed())
                                .unwrap(),
                            Reply::Grpc(status, message) => {
                                let mut trailers = HeaderMap::new();
                                trailers.insert("grpc-status", HeaderValue::from(*status));
                                let mut frames = Vec::new();
                                if *status == 0 {
                                    let mut framed = vec![0u8];
                                    framed.extend_from_slice(&(message.len() as u32).to_be_bytes());
                                    framed.extend_from_slice(message);
                                    frames.push(Ok(Frame::data(Bytes::from(framed))));
                                }
                                frames.push(Ok(Frame::trailers(trailers)));
                                Response::builder()
                                    .header("content-type", "application/grpc")
                                    .body(BoxBody::new(http_body_util::StreamBody::new(
                                        futures_util::stream::iter(frames),
                                    )))
                                    .unwrap()
                            }
                        };
                        Ok::<_, Infallible>(response)
                    }
                });
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    if grpc {
                        let _ = conn::http2::Builder::new(TokioExecutor::new())
                            .serve_connection(io, service)
                            .await;
                    } else {
                        let _ = conn::http1::Builder::new()
                            .serve_connection(io, service)
                            .await;
                    }
                });
            }
        });
        Server { port, requests }
    }

    fn test_config(protocol: u32, port: u16) -> Config {
        Config {
            protocol,
            host: "127.0.0.1".into(),
            port,
            path: if protocol == PROTOCOL_GRPC {
                GRPC_EXPORT_PATH.into()
            } else {
                "/v1/logs".into()
            },
            gzip: false,
            timeout: Duration::from_millis(300),
            retry_for: Duration::from_secs(4),
            headers: vec![("authorization".into(), "Bearer test".into())],
        }
    }

    async fn outcome_of(
        protocol: u32,
        replies: Vec<Reply>,
        gzipped: bool,
    ) -> (Outcome, u64, Server) {
        let server = serve(protocol == PROTOCOL_GRPC, replies).await;
        let mut config = test_config(protocol, server.port);
        config.gzip = gzipped;
        let mut client = Client::new(config);
        let shared = Shared::new();
        export(
            &mut client,
            &shared,
            &Job {
                id: 7,
                records: 10,
                message: b"request".to_vec(),
            },
        )
        .await;
        let outcome = shared.outcomes.lock().unwrap()[0];
        (outcome, shared.failed_calls.load(Ordering::Relaxed), server)
    }

    #[tokio::test]
    async fn grpc_requests_are_acknowledged() {
        let (outcome, failed, server) =
            outcome_of(PROTOCOL_GRPC, vec![Reply::Grpc(0, vec![])], false).await;
        assert_eq!(
            outcome,
            Outcome {
                id: 7,
                status: OUTCOME_ACKNOWLEDGED,
                rejected: 0
            }
        );
        assert_eq!(failed, 0);
        let requests = server.requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        let (path, headers, body) = &requests[0];
        assert_eq!(path, GRPC_EXPORT_PATH);
        assert_eq!(headers["content-type"], "application/grpc");
        assert_eq!(headers["te"], "trailers");
        assert_eq!(headers["authorization"], "Bearer test");
        assert_eq!(body, &[&[0u8, 0, 0, 0, 7][..], b"request"].concat());
    }

    #[tokio::test]
    async fn grpc_requests_can_be_compressed() {
        let (outcome, _, server) =
            outcome_of(PROTOCOL_GRPC, vec![Reply::Grpc(0, vec![])], true).await;
        assert_eq!(outcome.status, OUTCOME_ACKNOWLEDGED);
        let requests = server.requests.lock().unwrap();
        let (_, headers, body) = &requests[0];
        assert_eq!(headers["grpc-encoding"], "gzip");
        assert_eq!(body[0], 1);
        let mut decoder = flate2::write::GzDecoder::new(Vec::new());
        decoder.write_all(&body[5..]).unwrap();
        assert_eq!(decoder.finish().unwrap(), b"request");
    }

    #[tokio::test]
    async fn partial_acknowledgements_are_not_sent_again() {
        for (reply, rejected) in [
            (partial(4, "bad"), 4),
            (partial(10, ""), 10),
            (partial(0, "warning"), 0),
        ] {
            let (outcome, failed, server) = outcome_of(
                PROTOCOL_GRPC,
                vec![Reply::Grpc(0, reply), Reply::Grpc(0, vec![])],
                false,
            )
            .await;
            assert_eq!(
                outcome,
                Outcome {
                    id: 7,
                    status: OUTCOME_PARTIAL,
                    rejected
                }
            );
            assert_eq!(failed, 0);
            assert_eq!(server.requests.lock().unwrap().len(), 1);
        }
    }

    #[tokio::test]
    async fn failed_calls_are_retried_when_that_can_help() {
        // UNAVAILABLE twice, then an acknowledgement
        let replies = vec![
            Reply::Grpc(14, vec![]),
            Reply::Grpc(14, vec![]),
            Reply::Grpc(0, vec![]),
        ];
        let (outcome, failed, server) = outcome_of(PROTOCOL_GRPC, replies, false).await;
        assert_eq!(outcome.status, OUTCOME_ACKNOWLEDGED);
        assert_eq!(failed, 2);
        assert_eq!(server.requests.lock().unwrap().len(), 3);

        // INVALID_ARGUMENT is final
        let (outcome, failed, server) = outcome_of(
            PROTOCOL_GRPC,
            vec![Reply::Grpc(3, vec![]), Reply::Grpc(0, vec![])],
            false,
        )
        .await;
        assert_eq!(outcome.status, OUTCOME_FAILED);
        assert_eq!(failed, 1);
        assert_eq!(server.requests.lock().unwrap().len(), 1);

        // So is an acknowledgement that does not decode
        let (outcome, failed, server) = outcome_of(
            PROTOCOL_GRPC,
            vec![Reply::Grpc(0, partial(11, "")), Reply::Grpc(0, vec![])],
            false,
        )
        .await;
        assert_eq!(outcome.status, OUTCOME_FAILED);
        assert_eq!(failed, 1);
        assert_eq!(server.requests.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn retries_end() {
        let server = serve(true, vec![Reply::Stall]).await;
        let mut config = test_config(PROTOCOL_GRPC, server.port);
        config.timeout = Duration::from_millis(100);
        config.retry_for = Duration::from_millis(900);
        let mut client = Client::new(config);
        let shared = Shared::new();
        export(
            &mut client,
            &shared,
            &Job {
                id: 1,
                records: 1,
                message: b"x".to_vec(),
            },
        )
        .await;
        assert_eq!(
            shared.outcomes.lock().unwrap()[0].status,
            OUTCOME_RETRIES_EXHAUSTED
        );
        assert!(shared.failed_calls.load(Ordering::Relaxed) >= 2);

        // Nothing listens on the port of a receiver that is gone
        let port = {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            listener.local_addr().unwrap().port()
        };
        let mut config = test_config(PROTOCOL_HTTP_PROTOBUF, port);
        config.retry_for = Duration::from_millis(600);
        let mut client = Client::new(config);
        let shared = Shared::new();
        export(
            &mut client,
            &shared,
            &Job {
                id: 2,
                records: 1,
                message: b"x".to_vec(),
            },
        )
        .await;
        assert_eq!(
            shared.outcomes.lock().unwrap()[0].status,
            OUTCOME_RETRIES_EXHAUSTED
        );
    }

    #[tokio::test]
    async fn http_requests_are_acknowledged() {
        let (outcome, failed, server) = outcome_of(
            PROTOCOL_HTTP_PROTOBUF,
            vec![Reply::Http(200, vec![])],
            false,
        )
        .await;
        assert_eq!(
            outcome,
            Outcome {
                id: 7,
                status: OUTCOME_ACKNOWLEDGED,
                rejected: 0
            }
        );
        assert_eq!(failed, 0);
        {
            let requests = server.requests.lock().unwrap();
            let (path, headers, body) = &requests[0];
            assert_eq!(path, "/v1/logs");
            assert_eq!(headers["content-type"], "application/x-protobuf");
            assert_eq!(headers["authorization"], "Bearer test");
            assert_eq!(body, b"request");
        }

        let (outcome, failed, _) = outcome_of(
            PROTOCOL_HTTP_PROTOBUF,
            vec![Reply::Http(200, partial(2, "bad"))],
            false,
        )
        .await;
        assert_eq!(
            outcome,
            Outcome {
                id: 7,
                status: OUTCOME_PARTIAL,
                rejected: 2
            }
        );
        assert_eq!(failed, 0);

        // 503 is worth another call, 400 is not
        let (outcome, failed, server) = outcome_of(
            PROTOCOL_HTTP_PROTOBUF,
            vec![Reply::Http(503, vec![]), Reply::Http(200, vec![])],
            true,
        )
        .await;
        assert_eq!(outcome.status, OUTCOME_ACKNOWLEDGED);
        assert_eq!(failed, 1);
        assert_eq!(
            server.requests.lock().unwrap()[1].1["content-encoding"],
            "gzip"
        );

        let (outcome, failed, server) = outcome_of(
            PROTOCOL_HTTP_PROTOBUF,
            vec![Reply::Http(400, vec![]), Reply::Http(200, vec![])],
            false,
        )
        .await;
        assert_eq!(outcome.status, OUTCOME_FAILED);
        assert_eq!(failed, 1);
        assert_eq!(server.requests.lock().unwrap().len(), 1);
    }

    #[test]
    fn the_exporter_queues_delivers_and_stops() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let server = runtime.block_on(serve(true, vec![Reply::Grpc(0, vec![])]));
        let exporter = Exporter::start(test_config(PROTOCOL_GRPC, server.port), 4).unwrap();
        assert!(exporter.submit(1, 3, b"one".to_vec()));
        assert!(exporter.submit(2, 5, b"two".to_vec()));
        assert!(exporter.shutdown(Duration::from_secs(10)));
        assert!(!exporter.submit(3, 1, b"three".to_vec()));
        let mut outcomes = [Outcome {
            id: 0,
            status: 0,
            rejected: 0,
        }; 8];
        assert_eq!(exporter.poll(&mut outcomes), 2);
        assert_eq!(
            outcomes[0],
            Outcome {
                id: 1,
                status: OUTCOME_ACKNOWLEDGED,
                rejected: 0
            }
        );
        assert_eq!(
            outcomes[1],
            Outcome {
                id: 2,
                status: OUTCOME_ACKNOWLEDGED,
                rejected: 0
            }
        );
        assert_eq!(exporter.poll(&mut outcomes), 0);
        assert_eq!(exporter.failed_calls(), 0);
    }

    #[test]
    fn a_full_queue_refuses_requests() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let server = runtime.block_on(serve(true, vec![Reply::Stall]));
        let mut config = test_config(PROTOCOL_GRPC, server.port);
        config.timeout = Duration::from_secs(30);
        let exporter = Exporter::start(config, 2).unwrap();
        // One request is taken off the queue and waits for its answer
        assert!(exporter.submit(1, 1, b"x".to_vec()));
        std::thread::sleep(Duration::from_millis(300));
        assert!(exporter.submit(2, 1, b"x".to_vec()));
        assert!(exporter.submit(3, 1, b"x".to_vec()));
        assert!(!exporter.submit(4, 1, b"x".to_vec()));
        // ... and holds up the shutdown
        assert!(!exporter.shutdown(Duration::from_millis(200)));
    }
}
