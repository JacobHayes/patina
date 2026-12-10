//! Ephyra-to-Patina bridge for joint workload and environment search:
//!
//! - [`PatinaEnv`] + [`JointGen`]: composable `Gen<(W, PatinaEnv)>` generator supporting
//!   workload-only, environment-only, and joint mutations, structural splicing, and shrinking
//!   over `(env_seed, fault_classes, fault_rates, buggify)`.
//! - [`PatinaDriver`] (also aliased as [`EphyraPatinaDriver`]): manages a persistent
//!   [`patina_batch_proto::BatchPool`] (defaulting to compact binary IPC), wires static
//!   auto-dictionary tokens and runtime CmpLog tokens into Ephyra, and routes Patina ELF edge
//!   coverage, SDK sites, injected-fault keys, and preemption interleaving keys into Ephyra's
//!   [`ephyra::Lane::Code`] and [`ephyra::Lane::Frontier`] lanes with strict key domain
//!   separation.

pub mod driver;
pub mod env;

pub use driver::{
    DOMAIN_CODE, DOMAIN_FAULT_KEY, DOMAIN_INTERLEAVING_KEY, DOMAIN_RULE_DISTANCE_BUCKET,
    DOMAIN_RULE_NOVELTY, DOMAIN_RULE_TARGET, DOMAIN_SDK_FAIL, DOMAIN_SDK_SITE, EphyraPatinaDriver,
    FeedbackStats, FeedbackWeights, PatinaDriver, domain_key, record_response_feedback,
};
pub use env::{JointGen, MutationMix, PatinaEnv, PatinaEnvGen, PatinaEnvSpec};
pub use patina_batch_proto::{BatchPool, BatchPoolConfig, BatchRequest, BatchResponse, WireFormat};
