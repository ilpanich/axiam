//! AXIAM AuthZ — Permission evaluation engine with resource hierarchy inheritance.

pub mod config;
pub mod decision_cache;
pub mod engine;
pub mod invalidation;
pub mod invalidation_retry;
pub mod network_gate;
pub mod types;

pub use config::{AuthzConfig, BatchStrategy};
pub use decision_cache::{CacheGeneration, DecisionCache, DecisionCacheConfig, DecisionCacheStats};
pub use engine::AuthorizationEngine;
pub use invalidation::{InvalidationBroadcaster, InvalidationEvent};
pub use invalidation_retry::{RetryTask, RetryingBroadcaster};
pub use network_gate::{
    GateClearance, GateRefusal, GateVerdict, GateWriter, Grantee, NetworkWrite, RefusalStatus,
    authorize_network_write,
};
pub use types::{AccessDecision, AccessRequest};
