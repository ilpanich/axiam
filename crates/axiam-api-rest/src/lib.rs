//! AXIAM REST API — HTTP extractors, authorization guards, server bootstrap,
//! and error handling.

pub mod audit_organization;
pub mod authz;
pub mod backchannel_logout;
mod browser_handle;
pub mod ciba_list_limiter;
pub mod cimd;
pub mod client_managed_by_cache;
pub mod config;
pub mod cors;
pub mod directory_address_notice;
pub mod error;
pub mod extractors;
pub mod grant_approval;
pub mod handlers;
pub mod health;
pub mod login_hop_record;
pub mod middleware;
pub mod network_decide_guard;
pub mod network_gate;
pub mod openapi;
pub mod permissions;
pub mod reactor_hooks;
pub mod scope_policy;
pub mod server;
pub mod short_cache;
pub mod ssf_emitter;
pub mod state;
pub mod subject_credentials;
pub mod tenant_org_cache;
pub mod token_exchange;
mod trust_anchors;
pub mod uma;
pub mod webhook;
pub mod webhook_consumer;

pub use authz::{AuthzChecker, AuthzData, RequirePermission};
pub use config::{RateLimitConfig, RateLimitPosture, RateLimitProfile, ServerConfig};
pub use cors::{CorsPolicy, build_cors, check_origin_lists};
pub use error::AxiamApiError;
pub use extractors::auth::{
    ACTIVE_TENANT_HEADER, AuthenticatedPrincipal, AuthenticatedUser, ConsoleSignIn,
    DpopReplayGuard, PrincipalReachResolver, SessionValidator, TenantScope, TenantScopeResolver,
};
pub use extractors::cert_auth::{CertificateAuthenticated, VerifiedClientCert};
pub use extractors::scim_token::{ScimTokenPrincipal, ScimTokenResolver, SurrealScimTokenResolver};
pub use extractors::tenant::TenantContext;
pub use health::HealthChecker;
pub use openapi::ApiDoc;
pub use server::{
    RouteOptions, api_v1_routes, build_governor, health_routes, openapi_routes,
    register_api_v1_routes, register_api_v1_routes_with,
};
pub use state::AppState;
pub use trust_anchors::{ListenerAnchors, TrustAnchorsReloaded};

#[cfg(test)]
mod tests;

/// Re-applies the mTLS trust anchor bundle to the running TLS listener.
///
/// # Why a trait here rather than a call there
///
/// The handler that flags a CA as a trust anchor runs *inside* the server that
/// would have to reload, and `axiam-api-rest` sits below `axiam-server` in the
/// crate layering, so it cannot name the listener. This is the seam: the server
/// registers an implementation at startup, and the handler asks for one.
///
/// Boxed future because the implementation reads the CA rows, and the
/// repository methods are native `async fn` — the same reason
/// [`crate::authz::AuthzChecker`] is shaped this way.
pub trait TrustAnchorReloader: Send + Sync {
    /// Rebuild the anchor set from the database, install it on every live
    /// listener that follows the flagged CAs, have the others read the
    /// operator's bundle again, and write the bundle.
    ///
    /// Not fallible: the flag is stored, whatever happens here. A listener that
    /// could not be reloaded, or none because the database could not be read,
    /// keeps the set it had, which the answer says. The reason is logged and
    /// the reload tried again. A process without a listener that verifies
    /// clients, a plaintext deployment for one, has nothing to reload.
    fn reload<'a>(
        &'a self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = TrustAnchorsReloaded> + Send + 'a>>;
}
