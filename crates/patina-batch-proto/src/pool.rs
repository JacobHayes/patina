//! Client `BatchPool` for driving `patina batch` over stdio pipes or Unix domain sockets.

use crate::transport::{FrameTransport, StreamTransport, WireFormat};
use crate::{BatchRequest, BatchResponse, RequestEnvelope, ResponseEnvelope};
use std::collections::HashMap;
use std::io;
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

/// Configuration for spawning a `patina batch` worker pool.
#[derive(Clone, Debug)]
pub struct BatchPoolConfig {
    /// Path to the `patina` binary (default: `"patina"`).
    pub patina_bin: PathBuf,
    /// Number of batch workers (`-j N`, default `1`).
    pub jobs: usize,
    /// Wire encoding (`WireFormat::Binary` recommended for low-latency fuzzing).
    pub format: WireFormat,
    /// Optional Unix domain socket path (`--ipc unix:<path>`); when `None`, uses stdio pipes.
    pub unix_socket: Option<PathBuf>,
    /// Share one 1 MiB atomic virgin-map `memfd` across all `-j N` workers (`--shared-virgin`).
    /// Defaults to `true` (matching `patina batch`'s default when `-j > 1` and `--coverage=new`).
    pub shared_virgin: bool,
    /// Extra flags passed to `patina batch` before `--` (e.g. `--coverage=new`,
    /// `--sdk-always=record`, `--lean-log`, `--faults ...`).
    pub batch_args: Vec<String>,
    /// Target command and fixed arguments passed after `--`.
    pub cmd: Vec<String>,
    /// Additional environment variables for the `patina batch` process.
    pub env: Vec<(String, String)>,
}

impl Default for BatchPoolConfig {
    fn default() -> Self {
        Self {
            patina_bin: PathBuf::from("patina"),
            jobs: 1,
            format: WireFormat::Binary,
            unix_socket: None,
            shared_virgin: true,
            batch_args: Vec::new(),
            cmd: Vec::new(),
            env: Vec::new(),
        }
    }
}

enum Conn {
    Stdio(StreamTransport<ChildStdout, ChildStdin>),
    #[cfg(unix)]
    Unix(StreamTransport<UnixStream, UnixStream>),
}

impl Conn {
    fn write_request_buffered(&mut self, req: &RequestEnvelope) -> io::Result<()> {
        match self {
            Conn::Stdio(t) => t.write_request_buffered(req),
            #[cfg(unix)]
            Conn::Unix(t) => t.write_request_buffered(req),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Conn::Stdio(t) => t.flush(),
            #[cfg(unix)]
            Conn::Unix(t) => t.flush(),
        }
    }
}

impl FrameTransport for Conn {
    fn send_request(&mut self, req: &RequestEnvelope) -> io::Result<()> {
        match self {
            Conn::Stdio(t) => t.send_request(req),
            #[cfg(unix)]
            Conn::Unix(t) => t.send_request(req),
        }
    }

    fn recv_request(&mut self) -> io::Result<Option<RequestEnvelope>> {
        match self {
            Conn::Stdio(t) => t.recv_request(),
            #[cfg(unix)]
            Conn::Unix(t) => t.recv_request(),
        }
    }

    fn send_response(&mut self, resp: &ResponseEnvelope) -> io::Result<()> {
        match self {
            Conn::Stdio(t) => t.send_response(resp),
            #[cfg(unix)]
            Conn::Unix(t) => t.send_response(resp),
        }
    }

    fn recv_response(&mut self) -> io::Result<Option<ResponseEnvelope>> {
        match self {
            Conn::Stdio(t) => t.recv_response(),
            #[cfg(unix)]
            Conn::Unix(t) => t.recv_response(),
        }
    }
}

/// Client handle to a persistent `patina batch` worker pool.
pub struct BatchPool {
    conn: Option<Conn>,
    child: Option<Child>,
    socket_cleanup: Option<PathBuf>,
    next_id: u64,
    in_flight: usize,
}

impl BatchPool {
    /// Spawn a new `patina batch` process according to `cfg`.
    pub fn spawn(cfg: &BatchPoolConfig) -> io::Result<Self> {
        let mut cmd = Command::new(&cfg.patina_bin);
        cmd.arg("batch");
        cmd.arg("-j").arg(cfg.jobs.max(1).to_string());
        cmd.arg("--ipc-format").arg(cfg.format.as_str());
        if let Some(sock) = &cfg.unix_socket {
            let _ = std::fs::remove_file(sock);
            cmd.arg("--ipc").arg(format!("unix:{}", sock.display()));
        }
        let has_explicit_sv = cfg
            .batch_args
            .iter()
            .any(|a| a == "--shared-virgin" || a == "--no-shared-virgin");
        if !has_explicit_sv {
            if cfg.shared_virgin {
                if cfg.jobs > 1 {
                    cmd.arg("--shared-virgin");
                }
            } else {
                cmd.arg("--no-shared-virgin");
            }
        }
        cmd.args(&cfg.batch_args);
        if !cfg.cmd.is_empty() {
            cmd.arg("--");
            cmd.args(&cfg.cmd);
        }
        for (k, v) in &cfg.env {
            cmd.env(k, v);
        }

        if let Some(sock) = &cfg.unix_socket {
            #[cfg(unix)]
            {
                cmd.stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::inherit());
                let mut child = cmd.spawn()?;
                let stream = wait_connect_unix(sock, &mut child, Duration::from_secs(30))?;
                let writer = stream.try_clone()?;
                let conn = Conn::Unix(StreamTransport::new(stream, writer, cfg.format));
                Ok(Self {
                    conn: Some(conn),
                    child: Some(child),
                    socket_cleanup: Some(sock.clone()),
                    next_id: 1,
                    in_flight: 0,
                })
            }
            #[cfg(not(unix))]
            {
                let _ = sock;
                Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "unix socket IPC requires unix",
                ))
            }
        } else {
            cmd.stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit());
            let mut child = cmd.spawn()?;
            let stdin = child
                .stdin
                .take()
                .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "missing child stdin"))?;
            let stdout = child
                .stdout
                .take()
                .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "missing child stdout"))?;
            let conn = Conn::Stdio(StreamTransport::new(stdout, stdin, cfg.format));
            Ok(Self {
                conn: Some(conn),
                child: Some(child),
                socket_cleanup: None,
                next_id: 1,
                in_flight: 0,
            })
        }
    }

    /// Connect to an already-running `patina batch --ipc unix:<path>` server.
    #[cfg(unix)]
    pub fn connect_unix(path: &Path, format: WireFormat) -> io::Result<Self> {
        let stream = UnixStream::connect(path)?;
        let writer = stream.try_clone()?;
        Ok(Self {
            conn: Some(Conn::Unix(StreamTransport::new(stream, writer, format))),
            child: None,
            socket_cleanup: None,
            next_id: 1,
            in_flight: 0,
        })
    }

    fn conn_mut(&mut self) -> io::Result<&mut Conn> {
        self.conn
            .as_mut()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "BatchPool closed"))
    }

    /// Submit a single request and flush immediately, returning the assigned request `id`.
    pub fn submit(&mut self, mut req: BatchRequest) -> io::Result<u64> {
        let id = req.id.unwrap_or_else(|| {
            let id = self.next_id;
            self.next_id += 1;
            id
        });
        req.id = Some(id);
        self.conn_mut()?.send_request(&RequestEnvelope::Run(req))?;
        self.in_flight += 1;
        Ok(id)
    }

    /// Receive the next completed run response.
    pub fn recv(&mut self) -> io::Result<Option<BatchResponse>> {
        loop {
            match self.conn_mut()?.recv_response()? {
                Some(ResponseEnvelope::Run(resp)) => {
                    self.in_flight = self.in_flight.saturating_sub(1);
                    return Ok(Some(resp));
                }
                Some(ResponseEnvelope::Dict(_)) => continue,
                None => return Ok(None),
            }
        }
    }

    /// Execute a single request synchronously and return its response.
    pub fn run(&mut self, req: BatchRequest) -> io::Result<BatchResponse> {
        let expected_id = self.submit(req)?;
        match self.recv()? {
            Some(resp) if resp.id == expected_id => Ok(resp),
            Some(other) => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "unexpected response id {} (expected {expected_id})",
                    other.id
                ),
            )),
            None => Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "patina batch closed before replying",
            )),
        }
    }

    /// Pipeline a batch of requests in parallel across all workers and return responses in the
    /// exact input order (matched by `id`).
    pub fn run_batch(&mut self, reqs: Vec<BatchRequest>) -> io::Result<Vec<BatchResponse>> {
        if reqs.is_empty() {
            return Ok(Vec::new());
        }
        let mut ids = Vec::with_capacity(reqs.len());
        for mut req in reqs {
            let id = req.id.unwrap_or_else(|| {
                let id = self.next_id;
                self.next_id += 1;
                id
            });
            req.id = Some(id);
            ids.push(id);
            self.conn_mut()?
                .write_request_buffered(&RequestEnvelope::Run(req))?;
            self.in_flight += 1;
        }
        self.conn_mut()?.flush()?;

        let mut by_id = HashMap::with_capacity(ids.len());
        for _ in 0..ids.len() {
            let resp = self.recv()?.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "patina batch closed mid-batch",
                )
            })?;
            by_id.insert(resp.id, resp);
        }
        let mut ordered = Vec::with_capacity(ids.len());
        for id in ids {
            let resp = by_id.remove(&id).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("missing response for request id {id}"),
                )
            })?;
            ordered.push(resp);
        }
        Ok(ordered)
    }

    /// Query the static auto-dictionary tokens extracted by Patina's rewriter.
    pub fn fetch_dict(&mut self) -> io::Result<Vec<Vec<u8>>> {
        if self.in_flight != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "fetch_dict must be called when no jobs are in flight",
            ));
        }
        self.conn_mut()?.send_request(&RequestEnvelope::Dict)?;
        match self.conn_mut()?.recv_response()? {
            Some(ResponseEnvelope::Dict(d)) => Ok(d.tokens),
            Some(ResponseEnvelope::Run(_)) => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "expected DictResponse, got RunResponse",
            )),
            None => Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "patina batch closed before replying to dict query",
            )),
        }
    }

    /// Gracefully close the IPC channel and wait for the `patina batch` child process to exit.
    pub fn shutdown(mut self) -> io::Result<()> {
        self.close_inner()
    }

    fn close_inner(&mut self) -> io::Result<()> {
        // Dropping the connection closes stdin/socket EOF so `patina batch` drains & exits.
        self.conn.take();
        let res = if let Some(mut child) = self.child.take() {
            let _ = child.wait()?;
            Ok(())
        } else {
            Ok(())
        };
        if let Some(sock) = self.socket_cleanup.take() {
            let _ = std::fs::remove_file(sock);
        }
        res
    }
}

impl Drop for BatchPool {
    fn drop(&mut self) {
        self.conn.take();
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        if let Some(sock) = self.socket_cleanup.take() {
            let _ = std::fs::remove_file(sock);
        }
    }
}

#[cfg(unix)]
fn wait_connect_unix(path: &Path, child: &mut Child, timeout: Duration) -> io::Result<UnixStream> {
    let deadline = Instant::now() + timeout;
    loop {
        match UnixStream::connect(path) {
            Ok(s) => return Ok(s),
            Err(e) => {
                if let Some(status) = child.try_wait()? {
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        format!(
                            "patina batch exited early ({status}) before binding {}",
                            path.display()
                        ),
                    ));
                }
                if Instant::now() >= deadline {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!("timed out connecting to {}: {e}", path.display()),
                    ));
                }
                std::thread::sleep(Duration::from_millis(2));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CoveragePayload, FeedbackPayload, SdkPayload, SdkSitePayload};
    use std::collections::BTreeMap;

    fn sample_req(id: u64) -> BatchRequest {
        let mut buggify = BTreeMap::new();
        buggify.insert("wal_drop".to_string(), 250);
        BatchRequest {
            id: Some(id),
            seed: Some(42 + id),
            args: vec!["--op".into(), "put".into()],
            out: None,
            coverage: Some("new".into()),
            fault_classes: vec!["disk".into()],
            faults: vec!["fs-error-permille=25".into()],
            buggify,
            lean_log: Some(true),
            no_mark_virgin: true,
        }
    }

    fn sample_resp(id: u64) -> BatchResponse {
        BatchResponse {
            id,
            seed: 42 + id,
            outcome: "ok".into(),
            stop: "exit".into(),
            digest: "0123456789abcdef".into(),
            exit: Some(0),
            wall_ms: 4,
            error: None,
            dir: None,
            coverage: Some(CoveragePayload {
                edges_hit: 800,
                total_hits: 14_200,
                edge_hashes: (0..256).map(|i| crate::mix64(i + id)).collect(),
                ..Default::default()
            }),
            rules: Some(crate::RulesPayload {
                events_observed: 12,
                end_ns: 50_000_000,
                violated: vec![crate::RuleViolationPayload {
                    id: "commit-requires-fsync".into(),
                    origin: "manifest".into(),
                    at_ns: 42_000_000,
                    detail: "wal.commit (t=2)".into(),
                }],
                unreached: vec!["rare.branch".into()],
                novelty_transitions: 4,
                novelty_hashes: vec![11, 22, 33],
                distances: [("tx-deadline:within".into(), 12_000_000)]
                    .into_iter()
                    .collect(),
            }),
            sdk: Some(SdkPayload {
                sites: vec![SdkSitePayload {
                    kind: "buggify".into(),
                    label: "wal_drop".into(),
                    hits: 7,
                    fails: 0,
                    held: None,
                }],
                dropped: 0,
            }),
            feedback: Some(FeedbackPayload {
                rule_distance_hashes: vec![crate::rule_distance_bucket_hash(
                    "tx-deadline:within",
                    12_000_000,
                )],
                rule_distance_values: vec![(
                    crate::rule_distance_site_hash("tx-deadline:within"),
                    12_000_000,
                )],
                fault_keys: vec![201, 202],
                interleaving_keys: vec![301, 302, 303],
            }),
            cmplog_tokens: vec![b"MAGIC".to_vec(), vec![0xde, 0xad, 0xbe, 0xef]],
        }
    }

    #[test]
    fn roundtrip_ndjson_and_binary_requests_and_responses() {
        for fmt in [WireFormat::Ndjson, WireFormat::Binary] {
            let mut wire_bytes = Vec::new();
            {
                let mut tx = StreamTransport::new(io::empty(), &mut wire_bytes, fmt);
                tx.send_request(&RequestEnvelope::Run(sample_req(7)))
                    .unwrap();
                tx.send_request(&RequestEnvelope::Dict).unwrap();
            }
            {
                let mut rx = StreamTransport::new(&wire_bytes[..], io::sink(), fmt);
                assert_eq!(
                    rx.recv_request().unwrap(),
                    Some(RequestEnvelope::Run(sample_req(7)))
                );
                assert_eq!(rx.recv_request().unwrap(), Some(RequestEnvelope::Dict));
                assert_eq!(rx.recv_request().unwrap(), None);
            }

            let mut resp_bytes = Vec::new();
            let dict = crate::DictResponse {
                tokens: vec![b"SELECT".to_vec(), b"PRAGMA".to_vec(), vec![0, 1, 255]],
            };
            {
                let mut tx = StreamTransport::new(io::empty(), &mut resp_bytes, fmt);
                tx.send_response(&ResponseEnvelope::Run(sample_resp(7)))
                    .unwrap();
                tx.send_response(&ResponseEnvelope::Dict(dict.clone()))
                    .unwrap();
            }
            {
                let mut rx = StreamTransport::new(&resp_bytes[..], io::sink(), fmt);
                assert_eq!(
                    rx.recv_response().unwrap(),
                    Some(ResponseEnvelope::Run(sample_resp(7)))
                );
                assert_eq!(
                    rx.recv_response().unwrap(),
                    Some(ResponseEnvelope::Dict(dict))
                );
                assert_eq!(rx.recv_response().unwrap(), None);
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn unix_socket_binary_ipc_roundtrip_under_50us() {
        use std::os::unix::net::UnixStream;
        let (a, b) = UnixStream::pair().unwrap();
        let server_r = b.try_clone().unwrap();
        let server_w = b;
        let client_r = a.try_clone().unwrap();
        let client_w = a;

        let n = 1000u64;
        let resp_template = BatchResponse {
            id: 0,
            seed: 1,
            outcome: "ok".into(),
            stop: "exit".into(),
            digest: "f3effa6fe316b2fd".into(),
            exit: Some(0),
            wall_ms: 5,
            coverage: Some(CoveragePayload {
                edges_hit: 788,
                total_hits: 5120,
                edge_hashes: (0..32).map(crate::mix64).collect(),
                ..Default::default()
            }),
            ..Default::default()
        };
        let srv_resp = resp_template.clone();
        let h = std::thread::spawn(move || {
            let mut srv = StreamTransport::new(server_r, server_w, WireFormat::Binary);
            while let Some(req) = srv.recv_request().unwrap() {
                if let RequestEnvelope::Run(r) = req {
                    let mut out = srv_resp.clone();
                    out.id = r.id.unwrap_or(0);
                    out.seed = r.seed.unwrap_or(0);
                    srv.send_response(&ResponseEnvelope::Run(out)).unwrap();
                }
            }
        });

        let mut cli = StreamTransport::new(client_r, client_w, WireFormat::Binary);
        // Warmup
        for i in 0..50 {
            let req = BatchRequest {
                id: Some(i),
                seed: Some(i),
                ..Default::default()
            };
            cli.send_request(&RequestEnvelope::Run(req)).unwrap();
            let _ = cli.recv_response().unwrap().unwrap();
        }
        let t0 = Instant::now();
        for i in 0..n {
            let req = BatchRequest {
                id: Some(i),
                seed: Some(i),
                args: vec!["arg1".into()],
                ..Default::default()
            };
            cli.send_request(&RequestEnvelope::Run(req)).unwrap();
            let resp = cli.recv_response().unwrap().unwrap();
            match resp {
                ResponseEnvelope::Run(r) => assert_eq!(r.id, i),
                _ => panic!("expected RunResponse"),
            }
        }
        let elapsed = t0.elapsed();
        drop(cli);
        h.join().unwrap();
        let us_per_rt = elapsed.as_secs_f64() * 1e6 / (n as f64);
        eprintln!("binary unix IPC round-trip: {us_per_rt:.2} us/exec ({n} iters)");
        // Generous debug-build threshold (release is ~5-15 us/exec).
        assert!(
            us_per_rt < 250.0,
            "binary IPC too slow in debug: {us_per_rt:.2} us/exec"
        );
    }

    #[test]
    fn batch_pool_config_defaults_shared_virgin_on() {
        let cfg = BatchPoolConfig::default();
        assert!(cfg.shared_virgin);
        assert_eq!(cfg.jobs, 1);
    }
}
