//! Versioned request/response protocol, compact binary + NDJSON transports, and client
//! [`BatchPool`] for `patina batch` persistent worker IPC.

pub mod pool;
pub mod transport;
pub mod wire;

pub use pool::{BatchPool, BatchPoolConfig};
pub use transport::{FrameTransport, StreamTransport, WireFormat};
pub use wire::{FrameHeader, FrameKind, PROTOCOL_VERSION};

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Per-request batch execution payload (NDJSON and binary).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seed: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub out: Option<String>,
    /// Optional per-request coverage mode override (`"full"` or `"new"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coverage: Option<String>,
    /// Optional per-request fault classes (e.g. `["disk", "buggify"]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fault_classes: Vec<String>,
    /// Optional per-request fault key=value overrides (e.g. `["fs-error-permille=50", "buggify:drop=200"]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub faults: Vec<String>,
    /// Optional per-request named buggify permille overrides (sugar for `buggify:LABEL=P`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub buggify: BTreeMap<String, u32>,
    /// Optional per-request lean-log override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lean_log: Option<bool>,
    /// When `true`, extract coverage without mutating the worker's or shared virgin map.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub no_mark_virgin: bool,
}

/// Top-level request envelope sent from client to `patina batch`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RequestEnvelope {
    Run(BatchRequest),
    /// Query static auto-dictionary tokens extracted by the rewriter.
    Dict,
}

/// Per-image relative coverage breakdown returned in [`CoveragePayload`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageCoveragePayload {
    pub path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sha256: String,
    pub instrumented_sites: u64,
    pub sites_hit: u64,
    #[serde(default)]
    pub instrumented_edges: u64,
    #[serde(default)]
    pub edges_hit: u64,
}

/// Coverage feedback summary returned per batch execution.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoveragePayload {
    pub edges_hit: u64,
    pub total_hits: u64,
    #[serde(default)]
    pub edge_hashes: Vec<u64>,
    #[serde(default)]
    pub instrumented_sites: u64,
    #[serde(default)]
    pub sites_hit: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub images: Vec<ImageCoveragePayload>,
}

/// One violated temporal/safety rule summary.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleViolationPayload {
    pub id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub origin: String,
    #[serde(default)]
    pub at_ns: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
}

/// Compact rule evaluation summary for batch IPC.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RulesPayload {
    #[serde(default)]
    pub events_observed: u64,
    #[serde(default)]
    pub end_ns: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub violated: Vec<RuleViolationPayload>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unreached: Vec<String>,
    #[serde(default)]
    pub novelty_transitions: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub novelty_hashes: Vec<u64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub distances: BTreeMap<String, u64>,
}

/// Compact SDK site summary for batch IPC.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SdkSitePayload {
    pub kind: String,
    pub label: String,
    #[serde(default, alias = "evaluated")]
    pub hits: u64,
    #[serde(default)]
    pub fails: u64,
    /// Optional `held` count when deserialized from `result.json`-compatible NDJSON.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub held: Option<u64>,
}

impl SdkSitePayload {
    /// Total failures observed at this SDK site (supports both binary `fails` and NDJSON `held`).
    pub fn fail_count(&self) -> u64 {
        if self.fails > 0 {
            return self.fails;
        }
        if let Some(held) = self.held {
            return match self.kind.as_str() {
                "always" => self.hits.saturating_sub(held),
                "unreachable" => self.hits,
                _ => 0,
            };
        }
        0
    }
}

/// Compact SDK summary for batch IPC.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SdkPayload {
    #[serde(default)]
    pub sites: Vec<SdkSitePayload>,
    #[serde(default)]
    pub dropped: u64,
}

/// Rich feedback keys emitted by `patina batch` for guided search.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeedbackPayload {
    /// Log2-bucketed rule distance novelty keys: `hash(rule_site, log2_bucket(d))`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rule_distance_hashes: Vec<u64>,
    /// Continuous rule distances `(site_hash, distance)`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rule_distance_values: Vec<(u64, u64)>,
    /// Injected-fault novelty keys: `hash(kind, class, caller_rip)`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fault_keys: Vec<u64>,
    /// Preemption interleaving novelty keys: `hash(rip_out, rip_in)`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub interleaving_keys: Vec<u64>,
}

impl FeedbackPayload {
    pub fn is_empty(&self) -> bool {
        self.rule_distance_hashes.is_empty()
            && self.rule_distance_values.is_empty()
            && self.fault_keys.is_empty()
            && self.interleaving_keys.is_empty()
    }
}

/// Batch execution response returned by `patina batch` (both NDJSON and binary).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchResponse {
    pub id: u64,
    #[serde(default)]
    pub seed: u64,
    pub outcome: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub stop: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit: Option<i32>,
    #[serde(default)]
    pub wall_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coverage: Option<CoveragePayload>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rules: Option<RulesPayload>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sdk: Option<SdkPayload>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub feedback: Option<FeedbackPayload>,
    /// Compact deduplicated runtime CmpLog comparison operands (`--cmplog`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cmplog_tokens: Vec<Vec<u8>>,
}

/// Static auto-dictionary response.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DictResponse {
    pub tokens: Vec<Vec<u8>>,
}

/// Top-level response envelope sent from `patina batch` to client.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResponseEnvelope {
    Run(BatchResponse),
    Dict(DictResponse),
}

/// Hash helper (FNV-1a 64-bit) shared across Patina feedback key extraction and batch clients.
#[inline]
pub fn fnv1a_bytes(seed: u64, bytes: &[u8]) -> u64 {
    let mut h = seed;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

/// SplitMix64 mixer for compact integer tuple keys `(kind, class, rip)` and `(rip_out, rip_in)`.
#[inline]
pub fn mix64(mut x: u64) -> u64 {
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

/// Compute `log2` bucket with `d == 0 -> 0`, `d == 1 -> 1`, `2..=3 -> 2`, etc.
#[inline]
pub fn log2_distance_bucket(d: u64) -> u8 {
    if d == 0 {
        0
    } else {
        (64 - d.leading_zeros()) as u8
    }
}

/// Stable key hash for a rule distance site (`rule_site`).
#[inline]
pub fn rule_distance_site_hash(rule_site: &str) -> u64 {
    mix64(fnv1a_bytes(0xcbf2_9ce4_8422_2325, rule_site.as_bytes()) ^ 0x5255_4c45_4449_5354)
}

/// Log2-bucketed rule distance novelty key `(rule_site, bucket)`.
#[inline]
pub fn rule_distance_bucket_hash(rule_site: &str, d: u64) -> u64 {
    let base = rule_distance_site_hash(rule_site);
    let bucket = log2_distance_bucket(d) as u64;
    mix64(base ^ bucket.wrapping_mul(0x9e37_79b9_7f4a_7c15))
}

/// Injected-fault novelty key `(kind, class, caller_rip)`.
#[inline]
pub fn fault_novelty_key(kind: u64, class: u64, caller_rip: u64) -> u64 {
    let a =
        mix64(kind.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ class.wrapping_mul(0xd6e8_feb8_6659_fd93));
    mix64(a ^ caller_rip.rotate_left(17) ^ 0x4641_554c_544b_4559)
}

/// Preemption interleaving novelty key `(rip_out, rip_in)`.
#[inline]
pub fn interleaving_novelty_key(rip_out: u64, rip_in: u64) -> u64 {
    mix64(
        mix64(rip_out ^ 0x494e_5445_524c_5631)
            ^ rip_in.rotate_left(23).wrapping_mul(0x9e37_79b9_7f4a_7c15),
    )
}
