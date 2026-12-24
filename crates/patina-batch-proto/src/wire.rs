//! Compact length-prefixed binary wire codec (zero extra crate dependencies).
//!
//! Frame layout (little-endian):
//! ```text
//! [magic: 2B ("PB" = 0x50, 0x42)]
//! [kind: u8 (1=RunReq, 2=RunResp, 3=DictReq, 4=DictResp)]
//! [version: u8 (PROTOCOL_VERSION = 1)]
//! [payload_len: u32 LE]
//! [payload: payload_len bytes]
//! ```
//!
//! `u64` arrays (`edge_hashes`, `fault_keys`, `interleaving_keys`, etc.) are written as
//! contiguous little-endian words so encoding/decoding 1,000+ edges takes ~1 us.

use crate::{
    BatchRequest, BatchResponse, CoveragePayload, DictResponse, FeedbackPayload,
    ImageCoveragePayload, RequestEnvelope, ResponseEnvelope, RuleViolationPayload, RulesPayload,
    SdkPayload, SdkSitePayload,
};
use std::collections::BTreeMap;
use std::io::{self, Read, Write};

pub const WIRE_MAGIC: [u8; 2] = *b"PB";
pub const PROTOCOL_VERSION: u8 = 1;
pub const HEADER_LEN: usize = 8;
/// Guard against corrupted length prefixes (64 MiB max frame).
pub const MAX_FRAME_LEN: usize = 64 << 20;

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameKind {
    RunRequest = 1,
    RunResponse = 2,
    DictRequest = 3,
    DictResponse = 4,
}

impl FrameKind {
    fn from_u8(v: u8) -> io::Result<Self> {
        match v {
            1 => Ok(Self::RunRequest),
            2 => Ok(Self::RunResponse),
            3 => Ok(Self::DictRequest),
            4 => Ok(Self::DictResponse),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unknown patina-batch-proto frame kind {other}"),
            )),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameHeader {
    pub kind: FrameKind,
    pub version: u8,
    pub payload_len: u32,
}

impl FrameHeader {
    pub fn to_bytes(self) -> [u8; HEADER_LEN] {
        let mut h = [0u8; HEADER_LEN];
        h[0] = WIRE_MAGIC[0];
        h[1] = WIRE_MAGIC[1];
        h[2] = self.kind as u8;
        h[3] = self.version;
        h[4..8].copy_from_slice(&self.payload_len.to_le_bytes());
        h
    }

    pub fn from_bytes(h: [u8; HEADER_LEN]) -> io::Result<Self> {
        if h[0..2] != WIRE_MAGIC {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("bad patina-batch-proto magic {:02x?}", &h[0..2]),
            ));
        }
        let kind = FrameKind::from_u8(h[2])?;
        let version = h[3];
        if version != PROTOCOL_VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "unsupported patina-batch-proto version {version} (expected {PROTOCOL_VERSION})"
                ),
            ));
        }
        let payload_len = u32::from_le_bytes([h[4], h[5], h[6], h[7]]);
        if (payload_len as usize) > MAX_FRAME_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("frame too large: {payload_len} bytes"),
            ));
        }
        Ok(Self {
            kind,
            version,
            payload_len,
        })
    }
}

// ---------------------------------------------------------------------------
// Low-level LE buffer encoder/decoder
// ---------------------------------------------------------------------------

struct Enc<'a> {
    buf: &'a mut Vec<u8>,
}

impl<'a> Enc<'a> {
    fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    fn u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    fn i32(&mut self, v: i32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    fn u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    fn bytes(&mut self, b: &[u8]) {
        self.u32(b.len() as u32);
        self.buf.extend_from_slice(b);
    }

    fn str(&mut self, s: &str) {
        self.bytes(s.as_bytes());
    }

    fn opt_str(&mut self, s: Option<&str>) {
        match s {
            Some(v) => {
                self.u8(1);
                self.str(v);
            }
            None => self.u8(0),
        }
    }

    fn strs(&mut self, xs: &[String]) {
        self.u32(xs.len() as u32);
        for s in xs {
            self.str(s);
        }
    }

    fn u64s(&mut self, xs: &[u64]) {
        self.u32(xs.len() as u32);
        #[cfg(target_endian = "little")]
        {
            let byte_len = xs.len() * 8;
            let start = self.buf.len();
            self.buf.reserve(byte_len);
            // Safe zero-overhead copy on LE hosts (arm64/x86_64 Linux).
            for &x in xs {
                self.buf.extend_from_slice(&x.to_le_bytes());
            }
            debug_assert_eq!(self.buf.len(), start + byte_len);
        }
        #[cfg(not(target_endian = "little"))]
        {
            for &x in xs {
                self.u64(x);
            }
        }
    }
}

struct Dec<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Dec<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn take(&mut self, n: usize) -> io::Result<&'a [u8]> {
        if self.pos.saturating_add(n) > self.buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated binary frame",
            ));
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    fn u8(&mut self) -> io::Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn u32(&mut self) -> io::Result<u32> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn i32(&mut self) -> io::Result<i32> {
        let b = self.take(4)?;
        Ok(i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn u64(&mut self) -> io::Result<u64> {
        let b = self.take(8)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn bytes(&mut self) -> io::Result<Vec<u8>> {
        let n = self.u32()? as usize;
        Ok(self.take(n)?.to_vec())
    }

    fn str(&mut self) -> io::Result<String> {
        let n = self.u32()? as usize;
        let b = self.take(n)?;
        String::from_utf8(b.to_vec()).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }

    fn opt_str(&mut self) -> io::Result<Option<String>> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.str()?)),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("bad opt_str tag {other}"),
            )),
        }
    }

    fn strs(&mut self) -> io::Result<Vec<String>> {
        let n = self.u32()? as usize;
        let mut out = Vec::with_capacity(n.min(1024));
        for _ in 0..n {
            out.push(self.str()?);
        }
        Ok(out)
    }

    fn u64s(&mut self) -> io::Result<Vec<u64>> {
        let n = self.u32()? as usize;
        let b = self.take(n.checked_mul(8).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "u64 array length overflow")
        })?)?;
        let mut out = Vec::with_capacity(n);
        for &chunk in b.as_chunks::<8>().0 {
            out.push(u64::from_le_bytes(chunk));
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// Request / Response encoding & decoding
// ---------------------------------------------------------------------------

const REQ_HAS_ID: u8 = 1 << 0;
const REQ_HAS_SEED: u8 = 1 << 1;
const REQ_HAS_LEAN_LOG: u8 = 1 << 2;
const REQ_LEAN_LOG_VAL: u8 = 1 << 3;
const REQ_NO_MARK_VIRGIN: u8 = 1 << 4;

pub fn encode_request(env: &RequestEnvelope, out: &mut Vec<u8>) {
    out.clear();
    out.resize(HEADER_LEN, 0);
    let kind = match env {
        RequestEnvelope::Run(req) => {
            let mut e = Enc { buf: out };
            let mut flags = 0u8;
            if req.id.is_some() {
                flags |= REQ_HAS_ID;
            }
            if req.seed.is_some() {
                flags |= REQ_HAS_SEED;
            }
            if let Some(ll) = req.lean_log {
                flags |= REQ_HAS_LEAN_LOG;
                if ll {
                    flags |= REQ_LEAN_LOG_VAL;
                }
            }
            if req.no_mark_virgin {
                flags |= REQ_NO_MARK_VIRGIN;
            }
            e.u8(flags);
            if let Some(id) = req.id {
                e.u64(id);
            }
            if let Some(seed) = req.seed {
                e.u64(seed);
            }
            e.strs(&req.args);
            e.opt_str(req.out.as_deref());
            e.opt_str(req.coverage.as_deref());
            e.strs(&req.fault_classes);
            e.strs(&req.faults);
            e.u32(req.buggify.len() as u32);
            for (k, &v) in &req.buggify {
                e.str(k);
                e.u32(v);
            }
            FrameKind::RunRequest
        }
        RequestEnvelope::Dict => FrameKind::DictRequest,
    };
    let payload_len = (out.len() - HEADER_LEN) as u32;
    let hdr = FrameHeader {
        kind,
        version: PROTOCOL_VERSION,
        payload_len,
    };
    out[..HEADER_LEN].copy_from_slice(&hdr.to_bytes());
}

pub fn decode_request(kind: FrameKind, payload: &[u8]) -> io::Result<RequestEnvelope> {
    match kind {
        FrameKind::DictRequest => Ok(RequestEnvelope::Dict),
        FrameKind::RunRequest => {
            let mut d = Dec::new(payload);
            let flags = d.u8()?;
            let id = if flags & REQ_HAS_ID != 0 {
                Some(d.u64()?)
            } else {
                None
            };
            let seed = if flags & REQ_HAS_SEED != 0 {
                Some(d.u64()?)
            } else {
                None
            };
            let lean_log = if flags & REQ_HAS_LEAN_LOG != 0 {
                Some(flags & REQ_LEAN_LOG_VAL != 0)
            } else {
                None
            };
            let no_mark_virgin = flags & REQ_NO_MARK_VIRGIN != 0;
            let args = d.strs()?;
            let out = d.opt_str()?;
            let coverage = d.opt_str()?;
            let fault_classes = d.strs()?;
            let faults = d.strs()?;
            let buggify_n = d.u32()? as usize;
            let mut buggify = BTreeMap::new();
            for _ in 0..buggify_n {
                let k = d.str()?;
                let v = d.u32()?;
                buggify.insert(k, v);
            }
            Ok(RequestEnvelope::Run(BatchRequest {
                id,
                seed,
                args,
                out,
                coverage,
                fault_classes,
                faults,
                buggify,
                lean_log,
                no_mark_virgin,
            }))
        }
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected request frame kind {other:?}"),
        )),
    }
}

const RESP_HAS_EXIT: u8 = 1 << 0;
const RESP_HAS_ERROR: u8 = 1 << 1;
const RESP_HAS_DIR: u8 = 1 << 2;
const RESP_HAS_COV: u8 = 1 << 3;
const RESP_HAS_RULES: u8 = 1 << 4;
const RESP_HAS_SDK: u8 = 1 << 5;
const RESP_HAS_FEEDBACK: u8 = 1 << 6;
const RESP_HAS_CMPLOG: u8 = 1 << 7;

pub fn encode_response(env: &ResponseEnvelope, out: &mut Vec<u8>) {
    out.clear();
    out.resize(HEADER_LEN, 0);
    let kind = match env {
        ResponseEnvelope::Run(resp) => {
            let mut e = Enc { buf: out };
            let mut flags = 0u8;
            if resp.exit.is_some() {
                flags |= RESP_HAS_EXIT;
            }
            if resp.error.is_some() {
                flags |= RESP_HAS_ERROR;
            }
            if resp.dir.is_some() {
                flags |= RESP_HAS_DIR;
            }
            if resp.coverage.is_some() {
                flags |= RESP_HAS_COV;
            }
            if resp.rules.is_some() {
                flags |= RESP_HAS_RULES;
            }
            if resp.sdk.is_some() {
                flags |= RESP_HAS_SDK;
            }
            if resp.feedback.as_ref().is_some_and(|f| !f.is_empty()) {
                flags |= RESP_HAS_FEEDBACK;
            }
            if !resp.cmplog_tokens.is_empty() {
                flags |= RESP_HAS_CMPLOG;
            }
            e.u8(flags);
            e.u64(resp.id);
            e.u64(resp.seed);
            e.u64(resp.wall_ms);
            e.str(&resp.outcome);
            e.str(&resp.stop);
            e.str(&resp.digest);
            if let Some(code) = resp.exit {
                e.i32(code);
            }
            if let Some(err) = &resp.error {
                e.str(err);
            }
            if let Some(dir) = &resp.dir {
                e.str(dir);
            }
            if let Some(cov) = &resp.coverage {
                e.u64(cov.edges_hit);
                e.u64(cov.total_hits);
                e.u64s(&cov.edge_hashes);
                e.u64(cov.instrumented_sites);
                e.u64(cov.sites_hit);
                e.u32(cov.images.len() as u32);
                for img in &cov.images {
                    e.str(&img.path);
                    e.str(&img.sha256);
                    e.u64(img.instrumented_sites);
                    e.u64(img.sites_hit);
                    e.u64(img.instrumented_edges);
                    e.u64(img.edges_hit);
                }
            }
            if let Some(rules) = &resp.rules {
                e.u64(rules.events_observed);
                e.u64(rules.end_ns);
                e.u32(rules.violated.len() as u32);
                for v in &rules.violated {
                    e.str(&v.id);
                    e.str(&v.origin);
                    e.u64(v.at_ns);
                    e.str(&v.detail);
                }
                e.strs(&rules.unreached);
                e.u64(rules.novelty_transitions);
                e.u64s(&rules.novelty_hashes);
                e.u32(rules.distances.len() as u32);
                for (k, &d) in &rules.distances {
                    e.str(k);
                    e.u64(d);
                }
            }
            if let Some(sdk) = &resp.sdk {
                e.u64(sdk.dropped);
                e.u32(sdk.sites.len() as u32);
                for s in &sdk.sites {
                    e.str(&s.kind);
                    e.str(&s.label);
                    e.u64(s.hits);
                    e.u64(s.fails);
                }
            }
            if flags & RESP_HAS_FEEDBACK != 0 {
                let fb = resp.feedback.as_ref().unwrap();
                e.u64s(&fb.rule_distance_hashes);
                e.u32(fb.rule_distance_values.len() as u32);
                for &(k, v) in &fb.rule_distance_values {
                    e.u64(k);
                    e.u64(v);
                }
                e.u64s(&fb.fault_keys);
                e.u64s(&fb.interleaving_keys);
            }
            if flags & RESP_HAS_CMPLOG != 0 {
                e.u32(resp.cmplog_tokens.len() as u32);
                for tok in &resp.cmplog_tokens {
                    e.bytes(tok);
                }
            }
            FrameKind::RunResponse
        }
        ResponseEnvelope::Dict(dict) => {
            let mut e = Enc { buf: out };
            e.u32(dict.tokens.len() as u32);
            for tok in &dict.tokens {
                e.bytes(tok);
            }
            FrameKind::DictResponse
        }
    };
    let payload_len = (out.len() - HEADER_LEN) as u32;
    let hdr = FrameHeader {
        kind,
        version: PROTOCOL_VERSION,
        payload_len,
    };
    out[..HEADER_LEN].copy_from_slice(&hdr.to_bytes());
}

pub fn decode_response(kind: FrameKind, payload: &[u8]) -> io::Result<ResponseEnvelope> {
    match kind {
        FrameKind::DictResponse => {
            let mut d = Dec::new(payload);
            let n = d.u32()? as usize;
            let mut tokens = Vec::with_capacity(n.min(4096));
            for _ in 0..n {
                tokens.push(d.bytes()?);
            }
            Ok(ResponseEnvelope::Dict(DictResponse { tokens }))
        }
        FrameKind::RunResponse => {
            let mut d = Dec::new(payload);
            let flags = d.u8()?;
            let id = d.u64()?;
            let seed = d.u64()?;
            let wall_ms = d.u64()?;
            let outcome = d.str()?;
            let stop = d.str()?;
            let digest = d.str()?;
            let exit = if flags & RESP_HAS_EXIT != 0 {
                Some(d.i32()?)
            } else {
                None
            };
            let error = if flags & RESP_HAS_ERROR != 0 {
                Some(d.str()?)
            } else {
                None
            };
            let dir = if flags & RESP_HAS_DIR != 0 {
                Some(d.str()?)
            } else {
                None
            };
            let coverage = if flags & RESP_HAS_COV != 0 {
                let edges_hit = d.u64()?;
                let total_hits = d.u64()?;
                let edge_hashes = d.u64s()?;
                let instrumented_sites = d.u64()?;
                let sites_hit = d.u64()?;
                let n = d.u32()? as usize;
                let mut images = Vec::with_capacity(n.min(256));
                for _ in 0..n {
                    images.push(ImageCoveragePayload {
                        path: d.str()?,
                        sha256: d.str()?,
                        instrumented_sites: d.u64()?,
                        sites_hit: d.u64()?,
                        instrumented_edges: d.u64()?,
                        edges_hit: d.u64()?,
                    });
                }
                Some(CoveragePayload {
                    edges_hit,
                    total_hits,
                    edge_hashes,
                    instrumented_sites,
                    sites_hit,
                    images,
                })
            } else {
                None
            };
            let rules = if flags & RESP_HAS_RULES != 0 {
                let events_observed = d.u64()?;
                let end_ns = d.u64()?;
                let v_n = d.u32()? as usize;
                let mut violated = Vec::with_capacity(v_n.min(256));
                for _ in 0..v_n {
                    violated.push(RuleViolationPayload {
                        id: d.str()?,
                        origin: d.str()?,
                        at_ns: d.u64()?,
                        detail: d.str()?,
                    });
                }
                let unreached = d.strs()?;
                let novelty_transitions = d.u64()?;
                let novelty_hashes = d.u64s()?;
                let d_n = d.u32()? as usize;
                let mut distances = BTreeMap::new();
                for _ in 0..d_n {
                    let k = d.str()?;
                    let v = d.u64()?;
                    distances.insert(k, v);
                }
                Some(RulesPayload {
                    events_observed,
                    end_ns,
                    violated,
                    unreached,
                    novelty_transitions,
                    novelty_hashes,
                    distances,
                })
            } else {
                None
            };
            let sdk = if flags & RESP_HAS_SDK != 0 {
                let dropped = d.u64()?;
                let s_n = d.u32()? as usize;
                let mut sites = Vec::with_capacity(s_n.min(512));
                for _ in 0..s_n {
                    sites.push(SdkSitePayload {
                        kind: d.str()?,
                        label: d.str()?,
                        hits: d.u64()?,
                        fails: d.u64()?,
                        held: None,
                    });
                }
                Some(SdkPayload { sites, dropped })
            } else {
                None
            };
            let feedback = if flags & RESP_HAS_FEEDBACK != 0 {
                let rule_distance_hashes = d.u64s()?;
                let dv_n = d.u32()? as usize;
                let mut rule_distance_values = Vec::with_capacity(dv_n.min(512));
                for _ in 0..dv_n {
                    let k = d.u64()?;
                    let v = d.u64()?;
                    rule_distance_values.push((k, v));
                }
                let fault_keys = d.u64s()?;
                let interleaving_keys = d.u64s()?;
                Some(FeedbackPayload {
                    rule_distance_hashes,
                    rule_distance_values,
                    fault_keys,
                    interleaving_keys,
                })
            } else {
                None
            };
            let cmplog_tokens = if flags & RESP_HAS_CMPLOG != 0 {
                let n = d.u32()? as usize;
                let mut toks = Vec::with_capacity(n.min(512));
                for _ in 0..n {
                    toks.push(d.bytes()?);
                }
                toks
            } else {
                Vec::new()
            };
            Ok(ResponseEnvelope::Run(BatchResponse {
                id,
                seed,
                outcome,
                stop,
                digest,
                exit,
                wall_ms,
                error,
                dir,
                coverage,
                rules,
                sdk,
                feedback,
                cmplog_tokens,
            }))
        }
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected response frame kind {other:?}"),
        )),
    }
}

/// Read one binary frame header + payload into `scratch`. Returns `Ok(None)` on clean EOF.
pub fn read_frame<R: Read>(r: &mut R, scratch: &mut Vec<u8>) -> io::Result<Option<FrameKind>> {
    let mut hdr = [0u8; HEADER_LEN];
    let mut got = 0usize;
    while got < HEADER_LEN {
        match r.read(&mut hdr[got..]) {
            Ok(0) => {
                if got == 0 {
                    return Ok(None);
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF mid binary frame header",
                ));
            }
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    let header = FrameHeader::from_bytes(hdr)?;
    scratch.resize(header.payload_len as usize, 0);
    r.read_exact(scratch)?;
    Ok(Some(header.kind))
}

pub fn write_frame<W: Write>(w: &mut W, frame: &[u8]) -> io::Result<()> {
    w.write_all(frame)?;
    w.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binary_response_round_trips_relative_coverage_images() {
        let resp = BatchResponse {
            id: 7,
            seed: 42,
            outcome: "ok".into(),
            stop: "exit".into(),
            digest: "abcdef0123456789".into(),
            exit: Some(0),
            wall_ms: 3,
            coverage: Some(CoveragePayload {
                edges_hit: 12,
                total_hits: 99,
                edge_hashes: vec![1, 2, 3],
                instrumented_sites: 50,
                sites_hit: 11,
                images: vec![ImageCoveragePayload {
                    path: "/bin/sut".into(),
                    sha256: "ab".repeat(32),
                    instrumented_sites: 50,
                    sites_hit: 11,
                    instrumented_edges: 64,
                    edges_hit: 12,
                }],
            }),
            ..Default::default()
        };
        let mut frame = Vec::new();
        encode_response(&ResponseEnvelope::Run(resp.clone()), &mut frame);
        let mut cursor = std::io::Cursor::new(frame);
        let mut payload = Vec::new();
        let kind = read_frame(&mut cursor, &mut payload).unwrap().unwrap();
        let decoded = decode_response(kind, &payload).unwrap();
        assert_eq!(decoded, ResponseEnvelope::Run(resp));
    }
}
