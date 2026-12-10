//! Transport trait and NDJSON / Binary stream implementations (stdio pipes & Unix sockets).

use crate::wire;
use crate::{BatchRequest, BatchResponse, DictResponse, RequestEnvelope, ResponseEnvelope};
use serde::{Deserialize, Serialize};
use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};

/// Wire encoding format negotiated between client and `patina batch`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum WireFormat {
    /// Human-readable newline-delimited JSON (default on `patina batch` CLI).
    #[default]
    Ndjson,
    /// Compact length-prefixed binary frames (`patina batch --ipc-format bin` / `--binary`).
    Binary,
}

impl WireFormat {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "ndjson" | "json" => Ok(Self::Ndjson),
            "bin" | "binary" => Ok(Self::Binary),
            other => Err(format!("expected ndjson or bin, not {other}")),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ndjson => "ndjson",
            Self::Binary => "bin",
        }
    }
}

/// Transport abstraction shared by client (`BatchPool`) and server (`patina batch`).
pub trait FrameTransport {
    fn send_request(&mut self, req: &RequestEnvelope) -> io::Result<()>;
    fn recv_request(&mut self) -> io::Result<Option<RequestEnvelope>>;
    fn send_response(&mut self, resp: &ResponseEnvelope) -> io::Result<()>;
    fn recv_response(&mut self) -> io::Result<Option<ResponseEnvelope>>;
}

/// Buffered reader/writer transport supporting both NDJSON and compact binary frames over
/// any `(Read, Write)` pair (stdio pipes, `UnixStream`, in-memory buffers).
pub struct StreamTransport<R: Read, W: Write> {
    format: WireFormat,
    reader: BufReader<R>,
    writer: BufWriter<W>,
    line_buf: String,
    scratch: Vec<u8>,
}

impl<R: Read, W: Write> StreamTransport<R, W> {
    pub fn new(reader: R, writer: W, format: WireFormat) -> Self {
        Self {
            format,
            reader: BufReader::with_capacity(64 << 10, reader),
            writer: BufWriter::with_capacity(64 << 10, writer),
            line_buf: String::with_capacity(1024),
            scratch: Vec::with_capacity(4096),
        }
    }

    pub fn format(&self) -> WireFormat {
        self.format
    }

    /// Write a request without flushing yet (for pipelined batch submission).
    pub fn write_request_buffered(&mut self, req: &RequestEnvelope) -> io::Result<()> {
        match self.format {
            WireFormat::Binary => {
                wire::encode_request(req, &mut self.scratch);
                self.writer.write_all(&self.scratch)
            }
            WireFormat::Ndjson => {
                match req {
                    RequestEnvelope::Run(r) => serde_json::to_writer(&mut self.writer, r)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?,
                    RequestEnvelope::Dict => {
                        self.writer.write_all(br#"{"op":"dict"}"#)?;
                    }
                }
                self.writer.write_all(b"\n")
            }
        }
    }

    pub fn flush(&mut self) -> io::Result<()> {
        self.writer.flush()
    }
}

#[derive(Deserialize)]
struct NdjsonOpProbe {
    #[serde(default)]
    op: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct NdjsonDictResponse {
    op: String,
    tokens: Vec<Vec<u8>>,
}

impl<R: Read, W: Write> FrameTransport for StreamTransport<R, W> {
    fn send_request(&mut self, req: &RequestEnvelope) -> io::Result<()> {
        self.write_request_buffered(req)?;
        self.writer.flush()
    }

    fn recv_request(&mut self) -> io::Result<Option<RequestEnvelope>> {
        match self.format {
            WireFormat::Binary => {
                let Some(kind) = wire::read_frame(&mut self.reader, &mut self.scratch)? else {
                    return Ok(None);
                };
                wire::decode_request(kind, &self.scratch).map(Some)
            }
            WireFormat::Ndjson => loop {
                self.line_buf.clear();
                let n = self.reader.read_line(&mut self.line_buf)?;
                if n == 0 {
                    return Ok(None);
                }
                let trimmed = self.line_buf.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Ok(probe) = serde_json::from_str::<NdjsonOpProbe>(trimmed) {
                    if probe.op.as_deref() == Some("dict") {
                        return Ok(Some(RequestEnvelope::Dict));
                    }
                }
                let req: BatchRequest = serde_json::from_str(trimmed)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                return Ok(Some(RequestEnvelope::Run(req)));
            },
        }
    }

    fn send_response(&mut self, resp: &ResponseEnvelope) -> io::Result<()> {
        match self.format {
            WireFormat::Binary => {
                wire::encode_response(resp, &mut self.scratch);
                wire::write_frame(&mut self.writer, &self.scratch)
            }
            WireFormat::Ndjson => {
                match resp {
                    ResponseEnvelope::Run(r) => serde_json::to_writer(&mut self.writer, r)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?,
                    ResponseEnvelope::Dict(d) => {
                        let wire_d = NdjsonDictResponse {
                            op: "dict".to_string(),
                            tokens: d.tokens.clone(),
                        };
                        serde_json::to_writer(&mut self.writer, &wire_d)
                            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                    }
                }
                self.writer.write_all(b"\n")?;
                self.writer.flush()
            }
        }
    }

    fn recv_response(&mut self) -> io::Result<Option<ResponseEnvelope>> {
        match self.format {
            WireFormat::Binary => {
                let Some(kind) = wire::read_frame(&mut self.reader, &mut self.scratch)? else {
                    return Ok(None);
                };
                wire::decode_response(kind, &self.scratch).map(Some)
            }
            WireFormat::Ndjson => loop {
                self.line_buf.clear();
                let n = self.reader.read_line(&mut self.line_buf)?;
                if n == 0 {
                    return Ok(None);
                }
                let trimmed = self.line_buf.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Ok(probe) = serde_json::from_str::<NdjsonOpProbe>(trimmed) {
                    if probe.op.as_deref() == Some("dict") {
                        let d: NdjsonDictResponse = serde_json::from_str(trimmed)
                            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                        return Ok(Some(ResponseEnvelope::Dict(DictResponse {
                            tokens: d.tokens,
                        })));
                    }
                }
                let resp: BatchResponse = serde_json::from_str(trimmed)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                return Ok(Some(ResponseEnvelope::Run(resp)));
            },
        }
    }
}
