//! OIDC federation management endpoints (tenant-scoped via JWT).
//!
//! Provides CRUD for federation configurations, the OIDC authorization
//! and callback flow, and federation link management.

use actix_web::{HttpRequest, HttpResponse, web};
use axiam_auth::config::AuthConfig;
use axiam_core::at_rest::Location;
use axiam_core::id::new_id;
use axiam_core::models::audit::{ActorType, AuditOutcome, CreateAuditLogEntry};
use axiam_core::models::federation::{
    CallbackUrlMode, CreateFederationConfig, EncryptedClientSecret, FederationConfig,
    FederationLink, FederationProtocol, NativeLoginTrust, ProviderKind, SubjectMapping,
    TokenExchangeTrust, UpdateFederationConfig,
};
use axiam_core::models::session::{Amr, AuthenticationEvidence};
use axiam_core::repository::{
    AuditLogRepository, FederationConfigRepository, FederationLinkRepository,
    OAuth2ClientRepository, PaginatedResult, Pagination, UserRepository,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use surrealdb::Connection;
use uuid::Uuid;

use axiam_core::error::AxiamError;
use axiam_core::repository::FederationLoginStateRepository;
use axiam_federation::secrets::{current_key_version, encrypt_client_secret};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use crate::authz::{AuthzData, RequirePermission};
use crate::error::AxiamApiError;
use crate::extractors::auth::{AuthenticatedUser, ConsoleSignIn};
use crate::extractors::body::DeferredJson;
use crate::extractors::client_info::client_ip;
use crate::read_or_return;
use crate::state::AppState;

use super::federation_link_offer::{Door, LinkOfferConflictResponse, refuse_with_offer};

/// Audit action: a SAML federation config was set to accept SHA-1-signed IdP
/// responses (#531, D-3) — at creation, or by an update that turned it on.
pub const AUDIT_SHA1_SIGNATURES_ALLOWED: &str = "federation.sha1_signatures_allowed";

/// Audit action: an update cleared a SAML federation config's metadata
/// signing certificate, turning the metadata signature check off (#530
/// follow-up, T-474).
pub const AUDIT_METADATA_SIGNING_CERT_CLEARED: &str = "federation.metadata_signing_cert_cleared";

/// Audit action: an update replaced a SAML federation config's metadata
/// signing certificate with a different one, re-pointing the metadata
/// signature check (#530 follow-up, T-474).
pub const AUDIT_METADATA_SIGNING_CERT_CHANGED: &str = "federation.metadata_signing_cert_changed";

/// Audit action: an update cleared a SAML federation config's assertion
/// signing certificate (`idp_signing_cert_pem`), the anchor of every federated
/// sign-in (#611). The config then fails closed (`ConfigIncomplete`) at
/// assertion verification, so this row marks an outage as much as a weakening.
pub const AUDIT_IDP_SIGNING_CERT_CLEARED: &str = "federation.idp_signing_cert_cleared";

/// Audit action: an update replaced a SAML federation config's assertion
/// signing certificate with a different one, re-anchoring which key every
/// federated sign-in is verified against (#611).
pub const AUDIT_IDP_SIGNING_CERT_CHANGED: &str = "federation.idp_signing_cert_changed";

/// Audit action: a refetch of a SAML IdP's metadata named an SSO URL on
/// another host than the copy it replaced (#530, P23W3-07).
pub const AUDIT_SAML_SSO_HOST_CHANGED: &str = "federation.saml_sso_host_changed";

/// Audit action: which clients may exchange an OIDC provider's tokens, or
/// whether each token is accepted once, was changed (H-092).
pub const AUDIT_TOKEN_EXCHANGE_RESTRICTIONS_CHANGED: &str =
    "federation.token_exchange_restrictions_changed";

/// Audit action: a provider starts or stops managing its accounts
/// (LINK-MANAGED).
pub const AUDIT_MANAGES_ACCOUNTS_CHANGED: &str = "federation.manages_accounts_changed";
/// F-09: a provider moved to its own callback URL, or back to the shared one.
pub const AUDIT_SHARED_CALLBACK_URL_CHANGED: &str = "federation.shared_callback_url_changed";
/// N-071: a change of where a provider's subjects come from. Links are keyed by
/// configuration and subject, so it can give an existing link to somebody else.
pub const AUDIT_IDENTITY_SOURCE_CHANGED: &str = "federation.identity_source_changed";
/// V-06: a SAML response named another issuer than the provider's IdP entity
/// ID, or there is none to compare with.
pub const AUDIT_SAML_ISSUER_MISMATCH: &str = "federation.saml_issuer_mismatch";

// ---------------------------------------------------------------------------
// Request / response DTOs
// ---------------------------------------------------------------------------

/// X4 trust for exchanging this provider's tokens (RFC 8693, external issuer).
///
/// Mirrors [`TokenExchangeTrust`] on the wire rather than reusing it directly
/// so the API surface can carry its own defaults: an admin PUTting a partial
/// block gets the documented default for anything they omitted, instead of a
/// deserialization error listing fields they have never heard of.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct TokenExchangeTrustRequest {
    /// Off unless explicitly enabled. Configuring a provider for *login* is
    /// not agreement to accept its tokens as API credentials.
    #[serde(default)]
    pub enabled: bool,
    /// Audiences an incoming subject token may name. Required (non-empty)
    /// when `enabled`; there is deliberately no accept-all value.
    #[serde(default)]
    pub accepted_audiences: Vec<String>,
    /// `linked_only` (default) or `jit_provision`.
    #[serde(default)]
    pub subject_mapping: Option<String>,
    /// External asserted value -> AXIAM scopes. Deny-by-default: an external
    /// value with no entry contributes nothing.
    #[serde(default)]
    pub scope_map: std::collections::BTreeMap<String, Vec<String>>,
    /// Bound on `now - iat`, independent of the token's own `exp`.
    #[serde(default)]
    pub max_token_age_secs: Option<i64>,
    /// Per-provider ceiling on the issued AXIAM token's lifetime.
    #[serde(default)]
    pub max_lifetime_secs: Option<i64>,
    /// The OAuth2 clients (`client_id`) that may exchange this provider's
    /// tokens. Empty means any client registered for the exchange grant. At
    /// most 64 entries, none blank, each a client of this tenant. **Omitted on
    /// an update, the stored list is kept**, unlike the other members; send
    /// `[]` to clear it.
    #[serde(default)]
    pub allowed_client_ids: Option<Vec<String>>,
    /// Accept each token of this provider for one exchange only. `false` by
    /// default. **Omitted on an update, the stored value is kept.**
    #[serde(default)]
    pub single_use: Option<bool>,
}

impl TokenExchangeTrustRequest {
    /// Convert and validate in one step.
    ///
    /// Validation happens **here**, at the edge, rather than in the
    /// repository: this is the only layer that can tell an operator *which*
    /// field they got wrong, and a trust block that reaches storage malformed
    /// is one an admin later enables without being told.
    ///
    /// `stored` is the block the write replaces. Only the two restrictions of
    /// H-092 are taken from it when omitted: a caller written before they
    /// existed re-sends the block without them, and must not lift them so.
    fn into_domain(self, stored: &TokenExchangeTrust) -> Result<TokenExchangeTrust, AxiamApiError> {
        let subject_mapping = match self.subject_mapping.as_deref() {
            None => SubjectMapping::default(),
            Some(raw) => SubjectMapping::from_wire(raw).ok_or_else(|| {
                validation_err(
                    "token_exchange.subject_mapping must be 'linked_only' or 'jit_provision'",
                )
            })?,
        };
        let trust = TokenExchangeTrust {
            enabled: self.enabled,
            accepted_audiences: self.accepted_audiences,
            subject_mapping,
            scope_map: self.scope_map,
            max_token_age_secs: self
                .max_token_age_secs
                .unwrap_or(axiam_core::models::federation::DEFAULT_MAX_TOKEN_AGE_SECS),
            max_lifetime_secs: self.max_lifetime_secs,
            allowed_client_ids: self
                .allowed_client_ids
                .unwrap_or_else(|| stored.allowed_client_ids.clone()),
            single_use: self.single_use.unwrap_or(stored.single_use),
        };
        trust
            .validate()
            .map_err(|e| validation_err(e.to_string()))?;
        Ok(trust)
    }
}

/// X4 trust as returned. Same shape as the request; nothing here is secret —
/// an operator reading a provider needs to see exactly what it trusts.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct TokenExchangeTrustResponse {
    pub enabled: bool,
    pub accepted_audiences: Vec<String>,
    pub subject_mapping: String,
    pub scope_map: std::collections::BTreeMap<String, Vec<String>>,
    pub max_token_age_secs: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_lifetime_secs: Option<i64>,
    /// Empty: any client registered for the exchange grant.
    pub allowed_client_ids: Vec<String>,
    pub single_use: bool,
}

impl From<TokenExchangeTrust> for TokenExchangeTrustResponse {
    fn from(t: TokenExchangeTrust) -> Self {
        Self {
            enabled: t.enabled,
            accepted_audiences: t.accepted_audiences,
            subject_mapping: t.subject_mapping.as_str().to_owned(),
            scope_map: t.scope_map,
            max_token_age_secs: t.max_token_age_secs,
            max_lifetime_secs: t.max_lifetime_secs,
            allowed_client_ids: t.allowed_client_ids,
            single_use: t.single_use,
        }
    }
}

/// Native sign-in trust (G-A): which ID tokens this provider issued to an
/// app are accepted as a sign-in at the token endpoint.
///
/// Mirrors the domain block on the wire, as `TokenExchangeTrustRequest` does,
/// so an omitted member takes its documented default rather than failing
/// deserialization. Only an `OidcConnect` provider may enable it.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct NativeLoginTrustRequest {
    /// Off unless explicitly enabled. Configuring a provider for browser
    /// login is not agreement to accept its ID tokens from apps.
    #[serde(default)]
    pub enabled: bool,
    /// The audiences a presented ID token may carry: the iOS bundle ID,
    /// Android client ID or Apple app ID the native SDK was configured with.
    /// Required (non-empty) when `enabled`; at most 64 entries of at most 512
    /// characters, none blank, none repeated. The web `client_id` is accepted
    /// only when it is listed here.
    #[serde(default)]
    pub client_ids: Vec<String>,
    /// Bound on `now - iat` for a presented ID token, 1 to 3600 seconds.
    /// Omitted: 300.
    #[serde(default)]
    pub max_token_age_secs: Option<i64>,
}

impl NativeLoginTrustRequest {
    /// Convert and validate the block on its own. The protocol rule needs
    /// the provider, so the callers apply it through
    /// `NativeLoginTrust::validate_for_protocol` once the protocol is known.
    fn into_domain(self) -> Result<NativeLoginTrust, AxiamApiError> {
        let trust = NativeLoginTrust {
            enabled: self.enabled,
            client_ids: self.client_ids,
            max_token_age_secs: self
                .max_token_age_secs
                .unwrap_or(axiam_core::models::federation::DEFAULT_MAX_TOKEN_AGE_SECS),
        };
        trust
            .validate()
            .map_err(|e| validation_err(e.to_string()))?;
        Ok(trust)
    }
}

/// Native sign-in trust as returned to an administrator. Nothing here is
/// secret; it is never part of the unauthenticated providers listing.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct NativeLoginTrustResponse {
    /// Whether ID tokens from apps are accepted as a sign-in.
    pub enabled: bool,
    /// The accepted ID-token audiences.
    pub client_ids: Vec<String>,
    /// Bound on `now - iat`, in seconds.
    pub max_token_age_secs: i64,
}

impl From<NativeLoginTrust> for NativeLoginTrustResponse {
    fn from(t: NativeLoginTrust) -> Self {
        Self {
            enabled: t.enabled,
            client_ids: t.client_ids,
            max_token_age_secs: t.max_token_age_secs,
        }
    }
}

/// Apply the protocol rule to the block a write would leave on the provider.
fn validate_native_login_for(
    block: &NativeLoginTrust,
    protocol: FederationProtocol,
) -> Result<(), AxiamApiError> {
    block
        .validate_for_protocol(protocol)
        .map_err(|e| validation_err(e.to_string()))
}

#[derive(Deserialize, utoipa::ToSchema)]
pub struct CreateFederationConfigRequest {
    /// Display name for the identity provider (e.g., "Google", "Okta").
    pub provider: String,
    /// Federation protocol: "OidcConnect" or "Saml".
    pub protocol: String,
    /// OIDC discovery URL or SAML metadata URL.
    pub metadata_url: Option<String>,
    /// OAuth2 client ID registered with the external IdP.
    pub client_id: String,
    /// OAuth2 client secret registered with the external IdP.
    pub client_secret: String,
    /// Maps external IdP attributes to AXIAM user fields.
    pub attribute_map: Option<serde_json::Value>,
    /// PEM-encoded X.509 certificate for verifying SAML assertions or
    /// OIDC signatures (CQ-B40/REQ-14 AC-5).  Required for SAML configs.
    pub idp_signing_cert_pem: Option<String>,
    /// Accepted JWT signing algorithms (OIDC) or signature algorithms (SAML).
    /// Defaults to `["RS256"]` when not provided (CQ-B40/REQ-14 AC-5).
    pub allowed_algorithms: Option<Vec<String>>,
    /// X4 external token-exchange trust. Omitted means disabled.
    pub token_exchange: Option<TokenExchangeTrustRequest>,
    /// Native sign-in trust (G-A). Omitted means disabled. Refused when
    /// enabled on a `Saml` or `OAuth2` provider.
    pub native_login: Option<NativeLoginTrustRequest>,
    // --- login-provider fields ---
    /// Which provider this is: `google`, `github`, `facebook`, `apple`,
    /// `microsoft`, `generic_oidc`, `generic_oauth2` or `generic_saml`.
    ///
    /// Selects the sign-in button's branding, the per-kind defaults, and the
    /// key on which a tenant config overrides an inherited organization one.
    /// Omitted ⇒ derived from `protocol`, which is what every config written
    /// before this field existed means.
    pub provider_kind: Option<String>,
    /// Operator-chosen identifier, **required** for the `generic_*` kinds and
    /// refused for the branded ones.
    pub provider_slug: Option<String>,
    /// Whether tenants of this organization may inherit this provider. Only
    /// meaningful on a config in the organization-scope tenant.
    pub allow_tenant_inheritance: Option<bool>,
    /// Scopes to request. Omitted or empty ⇒ the per-kind default.
    pub scopes: Option<Vec<String>>,
    /// OAuth2-variant authorization endpoint. Required for `OAuth2`.
    pub authorization_endpoint: Option<String>,
    /// OAuth2-variant token endpoint. Required for `OAuth2`.
    pub token_endpoint: Option<String>,
    /// OAuth2-variant userinfo endpoint. Required for `OAuth2`.
    pub userinfo_endpoint: Option<String>,
    /// External IdP tenant identifiers accepted when the provider publishes a
    /// templated issuer (Entra ID's `{tenantid}`).
    pub allowed_issuer_tenants: Option<Vec<String>>,
    /// Apple Team ID (10 characters).
    pub apple_team_id: Option<String>,
    /// Apple Key ID of the `.p8` signing key (10 characters). With both Apple
    /// identifiers set, `client_secret` is the `.p8` key itself and AXIAM mints
    /// a fresh five-minute client secret per token exchange.
    pub apple_key_id: Option<String>,
    /// Send PKCE on the authorization request. Forced on for `OAuth2`.
    pub require_pkce: Option<bool>,
    /// Sign-in-button icon for a **generic** provider, as a base64 raster data
    /// URL (`data:image/png;base64,…`), already cropped to
    /// `PROVIDER_ICON_SIZE_PX` square by the client.
    ///
    /// Refused for the branded kinds: Google, Apple and Microsoft all publish
    /// sign-in-button rules that require their own mark, so substituting a
    /// picture would produce a button that breaks the guidelines it exists to
    /// follow.
    pub button_icon: Option<String>,
    /// SAML only: accept IdP responses signed with SHA-1 (`rsa-sha1`). Default
    /// `false` — since 1.0.0 the SP verifier accepts only SHA-2 signatures.
    /// The escape hatch for an IdP that cannot sign with SHA-2 yet; refused on
    /// a non-SAML config, and audited (`federation.sha1_signatures_allowed`)
    /// when set to `true`.
    pub allow_sha1_signatures: Option<bool>,
    /// The provider manages its accounts: a person whose account is linked to
    /// it adds and removes no provider link themselves (`403`, `reason_code`
    /// `managed_by_provider`), and gets no first password by reset mail.
    /// Default `false`. For an organization's own provider. Holds while the
    /// provider is disabled; a change is audited
    /// (`federation.manages_accounts_changed`).
    pub manages_accounts: Option<bool>,
    /// SAML only: the PEM certificate the IdP signs its metadata document
    /// with (#530). When set, the metadata must carry one SHA-2 signature on
    /// its `EntityDescriptor` root that verifies against it, or no sign-in
    /// starts. Omitted: the metadata is not signature-checked.
    pub idp_metadata_signing_cert_pem: Option<String>,
    /// SAML only: the IdP's entity ID, which the `Issuer` of its responses has
    /// to equal. Omitted, it is taken from the metadata at the first sign-in.
    #[serde(default)]
    pub idp_entity_id: Option<String>,
    /// SAML only: Assertion Consumer Service URLs outside AXIAM that the
    /// signed-in link (`/api/v1/federation/saml/authn-request`) may use,
    /// compared exactly. The server's own ACS URL needs no entry.
    #[serde(default)]
    pub extra_acs_urls: Option<Vec<String>>,
}
axiam_core::redacted_debug!(CreateFederationConfigRequest);

#[derive(Deserialize, utoipa::ToSchema)]
pub struct UpdateFederationConfigRequest {
    pub provider: Option<String>,
    /// OIDC discovery or SAML metadata URL. Explicit `null` clears it;
    /// omitted leaves it.
    #[serde(default, deserialize_with = "super::directory::double_option")]
    #[schema(value_type = Option<String>, nullable)]
    pub metadata_url: Option<Option<String>>,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
    pub attribute_map: Option<serde_json::Value>,
    pub enabled: Option<bool>,
    /// PEM-encoded X.509 certificate for verifying SAML assertions
    /// (CQ-B40/REQ-14 AC-5). Explicit `null` clears the stored cert;
    /// omitted leaves it.
    #[serde(default, deserialize_with = "super::directory::double_option")]
    #[schema(value_type = Option<String>, nullable)]
    pub idp_signing_cert_pem: Option<Option<String>>,
    /// Accepted signature algorithms (CQ-B40/REQ-14 AC-5).
    pub allowed_algorithms: Option<Vec<String>>,
    /// X4 external token-exchange trust. Replaced **wholesale** when present:
    /// a partial merge of a trust configuration is how an operator ends up
    /// keeping an `accepted_audiences` entry they believed they had removed.
    pub token_exchange: Option<TokenExchangeTrustRequest>,
    /// Native sign-in trust (G-A). Replaced **wholesale** when present, as
    /// `token_exchange` is; omitted leaves it. Refused when enabled on a
    /// `Saml` or `OAuth2` provider.
    pub native_login: Option<NativeLoginTrustRequest>,
    // --- login-provider fields ---
    //
    // `provider_kind` is deliberately absent: it selects the protocol and the
    // override key, and changing it on a live config would silently re-point
    // which inherited provider a tenant is shadowing. Delete and recreate.
    /// Operator-chosen identifier for a `generic_*` kind. Explicit `null`
    /// clears it.
    #[serde(default, deserialize_with = "super::directory::double_option")]
    #[schema(value_type = Option<String>, nullable)]
    pub provider_slug: Option<Option<String>>,
    /// Whether tenants may inherit this organization-level provider.
    pub allow_tenant_inheritance: Option<bool>,
    /// Scopes to request. Replaced wholesale; empty restores the per-kind default.
    pub scopes: Option<Vec<String>>,
    /// OAuth2-variant authorization endpoint. Explicit `null` clears it.
    #[serde(default, deserialize_with = "super::directory::double_option")]
    #[schema(value_type = Option<String>, nullable)]
    pub authorization_endpoint: Option<Option<String>>,
    /// OAuth2-variant token endpoint. Explicit `null` clears it.
    #[serde(default, deserialize_with = "super::directory::double_option")]
    #[schema(value_type = Option<String>, nullable)]
    pub token_endpoint: Option<Option<String>>,
    /// OAuth2-variant userinfo endpoint. Explicit `null` clears it.
    #[serde(default, deserialize_with = "super::directory::double_option")]
    #[schema(value_type = Option<String>, nullable)]
    pub userinfo_endpoint: Option<Option<String>>,
    /// Accepted external IdP tenants for a templated issuer. Replaced wholesale.
    pub allowed_issuer_tenants: Option<Vec<String>>,
    /// Apple Team ID. Explicit `null` clears it.
    #[serde(default, deserialize_with = "super::directory::double_option")]
    #[schema(value_type = Option<String>, nullable)]
    pub apple_team_id: Option<Option<String>>,
    /// Apple Key ID. Explicit `null` clears it.
    #[serde(default, deserialize_with = "super::directory::double_option")]
    #[schema(value_type = Option<String>, nullable)]
    pub apple_key_id: Option<Option<String>>,
    /// Send PKCE on the authorization request.
    pub require_pkce: Option<bool>,
    /// Sign-in-button icon for a generic provider. Explicit `null` clears it.
    #[serde(default, deserialize_with = "super::directory::double_option")]
    #[schema(value_type = Option<String>, nullable)]
    pub button_icon: Option<Option<String>>,
    /// SAML only: accept IdP responses signed with SHA-1. Refused on a
    /// non-SAML config; turning it on is audited
    /// (`federation.sha1_signatures_allowed`).
    pub allow_sha1_signatures: Option<bool>,
    /// The provider manages its accounts; see the create request. Omitted
    /// leaves it.
    pub manages_accounts: Option<bool>,
    /// Migration flag for a provider from before 1.10.0: `true` keeps the
    /// callback URL such providers share, `false` moves this one to its own,
    /// which has to be registered at the provider first. `true` is refused for
    /// a provider created since. A change is audited
    /// (`federation.shared_callback_url_changed`).
    pub shared_callback_url: Option<bool>,
    /// SAML only: the IdP metadata signing certificate (#530). Explicit
    /// `null` clears it; omitted leaves it. Clearing it is audited
    /// (`federation.metadata_signing_cert_cleared`), and so is replacing it
    /// with a different certificate (`federation.metadata_signing_cert_changed`).
    #[serde(default, deserialize_with = "super::directory::double_option")]
    #[schema(value_type = Option<String>, nullable)]
    pub idp_metadata_signing_cert_pem: Option<Option<String>>,
    /// SAML only: the IdP's entity ID. Explicit `null` clears it, and the next
    /// fetch of the metadata fills it again; omitted leaves it. A change is
    /// audited (`federation.identity_source_changed`).
    #[serde(default, deserialize_with = "super::directory::double_option")]
    #[schema(value_type = Option<String>, nullable)]
    pub idp_entity_id: Option<Option<String>>,
    /// SAML only: `true` refuses responses with another issuer than
    /// `idp_entity_id`, for a provider from before 1.10.0. It cannot be turned
    /// off again.
    pub enforce_idp_issuer: Option<bool>,
    /// SAML only: replaces the extra ACS URLs; see the create request.
    pub extra_acs_urls: Option<Vec<String>>,
}
axiam_core::redacted_debug!(UpdateFederationConfigRequest);

/// Federation config response -- omits client_secret.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct FederationConfigResponse {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub provider: String,
    pub protocol: String,
    pub metadata_url: Option<String>,
    pub client_id: String,
    pub attribute_map: serde_json::Value,
    pub enabled: bool,
    /// X4 external token-exchange trust.
    pub token_exchange: TokenExchangeTrustResponse,
    /// Native sign-in trust (G-A).
    pub native_login: NativeLoginTrustResponse,
    // --- login-provider fields ---
    /// Which provider this is. Derived from `protocol` for a config written
    /// before the field existed.
    pub provider_kind: String,
    /// Operator-chosen identifier for a `generic_*` kind.
    pub provider_slug: Option<String>,
    /// Whether tenants of this organization may inherit this provider.
    pub allow_tenant_inheritance: bool,
    /// Scopes as stored. Empty means "use the per-kind default"; see
    /// `effective_scopes`.
    pub scopes: Vec<String>,
    /// The per-kind default that an empty `scopes` resolves to. Returned so the
    /// admin UI can show what will actually be requested without duplicating
    /// the table.
    pub effective_scopes: Vec<String>,
    /// OAuth2-variant authorization endpoint.
    pub authorization_endpoint: Option<String>,
    /// OAuth2-variant token endpoint.
    pub token_endpoint: Option<String>,
    /// OAuth2-variant userinfo endpoint.
    pub userinfo_endpoint: Option<String>,
    /// Accepted external IdP tenants for a templated issuer.
    pub allowed_issuer_tenants: Vec<String>,
    /// Accepted signing algorithms. Returned for OIDC and SAML; meaningless,
    /// and therefore empty, for the OAuth2 variant.
    pub allowed_algorithms: Vec<String>,
    /// Apple Team ID. Not secret — the `.p8` key is, and it is never returned.
    pub apple_team_id: Option<String>,
    /// Apple Key ID.
    pub apple_key_id: Option<String>,
    /// Whether AXIAM mints this provider's client secret itself, per exchange,
    /// rather than sending a stored one. True only for an Apple config with
    /// both identifiers set.
    pub mints_client_secret: bool,
    /// Whether PKCE is sent on the authorization request. Always true for the
    /// OAuth2 variant regardless of the stored flag.
    pub pkce_required: bool,
    /// Custom sign-in-button icon, when one is set.
    pub button_icon: Option<String>,
    /// Whether AXIAM ships this provider's own mark. When true the button uses
    /// it and `button_icon` is refused; when false the button reads
    /// "Sign in with <provider>" and may carry a custom icon.
    pub has_bundled_mark: bool,
    /// SAML only: whether IdP responses signed with SHA-1 are accepted
    /// (default `false`; #531).
    pub allow_sha1_signatures: bool,
    /// Whether the provider manages its accounts: the people linked to it
    /// change none of their provider links themselves (default `false`).
    pub manages_accounts: bool,
    /// Whether the provider returns the browser to the callback URL that
    /// providers from before 1.10.0 share, instead of to its own.
    pub shared_callback_url: bool,
    /// Whether `shared_callback_url` may be turned on.
    pub shared_callback_url_available: bool,
    /// SAML only: the certificate the IdP's metadata must be signed with
    /// (#530); `null` when the metadata is not signature-checked.
    pub idp_metadata_signing_cert_pem: Option<String>,
    /// SAML only: the IdP's entity ID; `null` until the metadata was fetched.
    pub idp_entity_id: Option<String>,
    /// SAML only: whether a response with another issuer is refused. `false`
    /// for a provider from before 1.10.0 until it is turned on.
    pub enforce_idp_issuer: bool,
    /// SAML only: the ACS URLs outside AXIAM the signed-in link may use.
    pub extra_acs_urls: Vec<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl From<FederationConfig> for FederationConfigResponse {
    fn from(c: FederationConfig) -> Self {
        // Derived values first: they read the whole struct, and the field moves
        // below would otherwise leave it partially consumed.
        let effective_scopes = c.effective_scopes();
        let mints_client_secret = c.mints_client_secret();
        let pkce_required = c.pkce_required();
        let has_callback_url = c.protocol != FederationProtocol::Saml;
        let enforce_idp_issuer = c.protocol == FederationProtocol::Saml && c.enforce_idp_issuer;
        Self {
            id: c.id,
            tenant_id: c.tenant_id,
            provider: c.provider,
            protocol: protocol_to_string(&c.protocol).to_owned(),
            metadata_url: c.metadata_url,
            client_id: c.client_id,
            attribute_map: c.attribute_map,
            enabled: c.enabled,
            provider_kind: c.provider_kind.as_str().to_owned(),
            provider_slug: c.provider_slug.clone(),
            allow_tenant_inheritance: c.allow_tenant_inheritance,
            effective_scopes,
            scopes: c.scopes.clone(),
            authorization_endpoint: c.authorization_endpoint.clone(),
            token_endpoint: c.token_endpoint.clone(),
            userinfo_endpoint: c.userinfo_endpoint.clone(),
            allowed_issuer_tenants: c.allowed_issuer_tenants.clone(),
            allowed_algorithms: c.allowed_algorithms.clone(),
            apple_team_id: c.apple_team_id.clone(),
            apple_key_id: c.apple_key_id.clone(),
            mints_client_secret,
            pkce_required,
            has_bundled_mark: c.provider_kind.has_bundled_mark(),
            button_icon: c.button_icon.clone(),
            allow_sha1_signatures: c.allow_sha1_signatures,
            manages_accounts: c.manages_accounts,
            shared_callback_url: has_callback_url && c.callback_url_mode.is_shared(),
            shared_callback_url_available: has_callback_url && c.callback_url_mode.may_be_shared(),
            idp_metadata_signing_cert_pem: c.idp_metadata_signing_cert_pem.clone(),
            idp_entity_id: c.idp_entity_id,
            enforce_idp_issuer,
            extra_acs_urls: c.extra_acs_urls,
            token_exchange: c.token_exchange.into(),
            native_login: c.native_login.into(),
            created_at: c.created_at,
            updated_at: c.updated_at,
        }
    }
}

#[derive(Deserialize, utoipa::ToSchema)]
pub struct OidcAuthorizeRequest {
    /// ID of the federation config to use.
    pub config_id: Uuid,
    /// Redirect URI the external IdP should return the user to: an origin this
    /// deployment's console is served from (U-bundle review L4), as for
    /// `/users/me/federation-links/start`.
    pub redirect_uri: String,
    /// Accepted for compatibility and **ignored** (U-bundle review L4): the
    /// server generates the `state`, writes it into the authorization URL and
    /// returns it in the response. A caller-chosen value would let whoever
    /// chose it plant a link attempt another session completes.
    /// **Deprecated**: do not send it.
    #[serde(default)]
    #[schema(deprecated)]
    pub state: String,
    /// Nonce for replay protection (generated by the caller). Ignored: the
    /// server generates and keeps its own.
    pub nonce: String,
    /// U-2b — the caller's current password (step-up). Required: linking a
    /// provider adds a way to sign in to the caller's account.
    #[serde(default)]
    pub current_password: Option<String>,
    /// Proof of a second factor of the account. Required when it has one.
    #[serde(default)]
    pub factor_proof: Option<super::factor_proof::FactorProof>,
}

impl std::fmt::Debug for OidcAuthorizeRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OidcAuthorizeRequest")
            .field("config_id", &self.config_id)
            .field("redirect_uri", &self.redirect_uri)
            .finish_non_exhaustive()
    }
}

#[derive(Deserialize, utoipa::ToSchema)]
pub struct OidcCallbackRequest {
    /// ID of the federation config used in the authorization request.
    pub config_id: Uuid,
    /// Authorization code returned by the external IdP.
    pub code: String,
    /// Redirect URI that was used in the authorization request.
    pub redirect_uri: String,
    /// CSRF state value from the authorization request. Used to look up the
    /// server-side `FederationLoginState` row that holds the real nonce
    /// (SECHRD-07/D-04) — required so the callback can find its login state.
    pub state: String,
    /// Client-supplied nonce (SECHRD-07/D-04: retained for backward
    /// compatibility with older callers, but IGNORED for verification —
    /// `expected_nonce` always comes from the server-side `FederationLoginState`
    /// row looked up via `state`, never from this field).
    pub nonce: String,
    /// The provider id at the end of the callback path the browser came back
    /// to (T-65). Required when the provider has a callback URL of its own.
    #[serde(default)]
    pub callback_config_id: Option<Uuid>,
    /// The `iss` parameter of the provider's answer (RFC 9207), as received.
    /// Required when the provider announces that it sends it.
    #[serde(default)]
    pub iss: Option<String>,
}
axiam_core::redacted_debug!(OidcCallbackRequest);

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct OidcAuthorizeResponse {
    /// The full authorization URL to redirect the user to.
    pub url: String,
    /// The `state` the server generated and put in `url` (U-bundle review
    /// L4). The provider returns it; pass it to `oidc/callback`.
    pub state: String,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct OidcCallbackResponse {
    /// The caller, to whose account the identity is linked (U-2b).
    pub user_id: Uuid,
    pub federation_link_id: Uuid,
    pub newly_provisioned: bool,
    /// The provider account that was linked, as its owner can recognise it:
    /// the email the provider reported, or its subject masked to the last
    /// four characters (U-bundle review M2).
    pub external_account: String,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct FederationLinkResponse {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub user_id: Uuid,
    pub federation_config_id: Uuid,
    pub external_subject: String,
    pub external_email: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl From<FederationLink> for FederationLinkResponse {
    fn from(l: FederationLink) -> Self {
        Self {
            id: l.id,
            tenant_id: l.tenant_id,
            user_id: l.user_id,
            federation_config_id: l.federation_config_id,
            external_subject: l.external_subject,
            external_email: l.external_email,
            created_at: l.created_at,
            updated_at: l.updated_at,
        }
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

pub(crate) fn validation_err(msg: impl Into<String>) -> AxiamApiError {
    axiam_core::error::AxiamError::Validation {
        message: msg.into(),
    }
    .into()
}

/// Seal a client secret for the provider `id` of `tenant_id` (SEC-045); refused
/// while no federation encryption key is configured.
fn seal_client_secret(
    config: &AuthConfig,
    tenant_id: Uuid,
    id: Uuid,
    plaintext: &str,
) -> Result<EncryptedClientSecret, AxiamApiError> {
    let keyring = config
        .federation_keyring()
        .ok_or_else(|| validation_err("federation encryption key not configured"))?;
    let at = Location::federation_client_secret(tenant_id, id);
    let sealed = encrypt_client_secret(&keyring, &at, plaintext).map_err(|e| {
        AxiamApiError(AxiamError::Internal(format!(
            "failed to encrypt federation secret: {e}"
        )))
    })?;
    Ok(EncryptedClientSecret {
        nonce: sealed.nonce,
        ciphertext: sealed.ciphertext,
        key_version: current_key_version(),
    })
}

fn protocol_to_string(p: &FederationProtocol) -> &'static str {
    p.as_str()
}

/// The login-provider fields, validated together.
///
/// One function because the rules are *relational* — a slug is required for one
/// set of kinds and refused for the others, the OAuth2 endpoints are required
/// for one protocol and meaningless for the rest — and rules like that stop
/// agreeing with each other the moment they are written twice, once in `create`
/// and once in `update`.
struct LoginProviderFields {
    provider_kind: ProviderKind,
    provider_slug: Option<String>,
    scopes: Option<Vec<String>>,
    authorization_endpoint: Option<String>,
    token_endpoint: Option<String>,
    userinfo_endpoint: Option<String>,
    allowed_issuer_tenants: Option<Vec<String>>,
    apple_team_id: Option<String>,
    apple_key_id: Option<String>,
    button_icon: Option<String>,
}

/// Bound on how many scopes or accepted issuer tenants a config may carry.
///
/// Both are read on every login and one of them ends up in a URL, so an
/// unbounded list is an unbounded per-login cost — and an authorize URL long
/// enough to be rejected by the provider — that an admin can set.
const MAX_LIST_ENTRIES: usize = 64;

fn validate_login_provider_fields(
    protocol: FederationProtocol,
    fields: &LoginProviderFields,
) -> Result<(), AxiamApiError> {
    axiam_core::models::federation::validate_protocol_for_kind(fields.provider_kind, protocol)
        .map_err(|e| validation_err(e.to_string()))?;

    // A slug is what distinguishes two generic providers of the same kind. It
    // is **optional**, not required: a request that omits `provider_kind`
    // altogether — which every client written before this change does — derives
    // a generic kind, and demanding a slug there would turn a working create
    // call into a 400. A slug-less generic config simply keys on its kind, the
    // same way a branded one does.
    //
    // It stays refused for a branded kind, where the kind is already the key and
    // a slug would only create the illusion that a tenant could hold two Googles.
    match (
        fields.provider_kind.uses_slug(),
        fields.provider_slug.as_deref().filter(|s| !s.is_empty()),
    ) {
        (true, Some(slug)) => {
            axiam_core::models::federation::validate_provider_slug(slug).map_err(validation_err)?;
        }
        (false, Some(_)) => {
            return Err(validation_err(
                "provider_slug applies only to the generic provider kinds; a branded \
                 kind is already its own key",
            ));
        }
        (true, None) | (false, None) => {}
    }

    if let Some(scopes) = &fields.scopes {
        if scopes.len() > MAX_LIST_ENTRIES {
            return Err(validation_err(format!(
                "scopes has {} entries; the maximum is {MAX_LIST_ENTRIES}",
                scopes.len()
            )));
        }
        if scopes.iter().any(|s| s.trim().is_empty()) {
            return Err(validation_err("scopes must not contain blank entries"));
        }
    }

    if let Some(tenants) = &fields.allowed_issuer_tenants {
        if tenants.len() > MAX_LIST_ENTRIES {
            return Err(validation_err(format!(
                "allowed_issuer_tenants has {} entries; the maximum is {MAX_LIST_ENTRIES}",
                tenants.len()
            )));
        }
        if tenants.iter().any(|t| t.trim().is_empty()) {
            return Err(validation_err(
                "allowed_issuer_tenants must not contain blank entries",
            ));
        }
    }

    // The OAuth2 variant has no discovery document, so the three endpoints are
    // the config. Each is checked for HTTPS here rather than at first login: an
    // operator finds out while looking at the form, not from a failed sign-in.
    if protocol == FederationProtocol::OAuth2 {
        for (name, value) in [
            ("authorization_endpoint", &fields.authorization_endpoint),
            ("token_endpoint", &fields.token_endpoint),
            ("userinfo_endpoint", &fields.userinfo_endpoint),
        ] {
            let Some(url) = value.as_deref().filter(|u| !u.trim().is_empty()) else {
                return Err(validation_err(format!(
                    "{name} is required for an OAuth2 provider — there is no discovery \
                     document to derive it from"
                )));
            };
            require_https_endpoint(name, url)?;
        }
        // The userinfo call *is* the authentication here, so scopes that reach
        // it have to be stated: guessing a provider's scope names produces an
        // authorize URL that fails at the provider.
        let effective_empty = fields.scopes.as_ref().map(|s| s.is_empty()).unwrap_or(true)
            && fields.provider_kind.default_scopes().is_empty();
        if effective_empty {
            return Err(validation_err(
                "scopes are required for a generic OAuth2 provider — a provider's scope \
                 names are its own",
            ));
        }
    } else {
        for (name, value) in [
            ("authorization_endpoint", &fields.authorization_endpoint),
            ("token_endpoint", &fields.token_endpoint),
            ("userinfo_endpoint", &fields.userinfo_endpoint),
        ] {
            if value.as_deref().is_some_and(|u| !u.trim().is_empty()) {
                return Err(validation_err(format!(
                    "{name} applies only to the OAuth2 protocol; an OIDC provider's \
                     endpoints come from its discovery document"
                )));
            }
        }
    }

    // Apple's identifiers come as a pair or not at all: one alone produces a
    // config that looks configured and mints nothing.
    match (
        fields.apple_team_id.as_deref(),
        fields.apple_key_id.as_deref(),
    ) {
        (Some(team), Some(key)) => {
            if fields.provider_kind != ProviderKind::Apple {
                return Err(validation_err(
                    "apple_team_id and apple_key_id apply only to the `apple` provider kind",
                ));
            }
            axiam_federation::apple::validate_apple_identifier("apple_team_id", team)
                .map_err(validation_err)?;
            axiam_federation::apple::validate_apple_identifier("apple_key_id", key)
                .map_err(validation_err)?;
        }
        (None, None) => {}
        _ => {
            return Err(validation_err(
                "apple_team_id and apple_key_id must be set together — with both, the \
                 stored secret is the .p8 key and AXIAM mints a client secret per \
                 exchange; with neither, the stored secret is sent verbatim",
            ));
        }
    }

    // A custom mark belongs only where AXIAM ships none. Google, Apple and
    // Microsoft publish sign-in-button rules that require their own logo,
    // wording and colours; accepting a replacement here would let an operator
    // build a button that breaks the guidelines it is meant to follow, on a
    // page their users are asked to trust.
    if let Some(icon) = fields.button_icon.as_deref().filter(|i| !i.is_empty()) {
        if fields.provider_kind.has_bundled_mark() {
            return Err(validation_err(format!(
                "button_icon applies only to the generic provider kinds; '{}' ships \
                 its own mark, and its sign-in button must use it",
                fields.provider_kind.as_str()
            )));
        }
        axiam_core::models::federation::validate_provider_icon(icon).map_err(validation_err)?;
    }

    Ok(())
}

/// Absolute HTTPS, or plain HTTP for loopback.
///
/// The same rule `validate_metadata_url` applies to the OIDC discovery URL, and
/// for the same reason: these endpoints carry the decrypted client secret and
/// the access token that stands in for the whole authentication.
fn require_https_endpoint(name: &str, url: &str) -> Result<(), AxiamApiError> {
    let parsed =
        url::Url::parse(url).map_err(|_| validation_err(format!("{name} is not a valid URL")))?;
    let host = parsed.host_str().unwrap_or("");
    let is_loopback = host == "localhost" || host == "127.0.0.1" || host == "::1";
    if parsed.scheme() == "https" || (parsed.scheme() == "http" && is_loopback) {
        Ok(())
    } else {
        Err(validation_err(format!(
            "{name} must use HTTPS (or HTTP for localhost)"
        )))
    }
}

/// #531: `allow_sha1_signatures` means something only to the SAML verifier. On
/// any other protocol `true` would claim a relaxation that nothing applies.
/// P-5: a name no verifier knows is refused when written, not at every sign-in.
/// OIDC only: nothing reads the list of a SAML or OAuth2 provider.
fn validate_algorithm_names(
    protocol: FederationProtocol,
    names: Option<&[String]>,
) -> Result<(), AxiamApiError> {
    match names.and_then(axiam_federation::oidc::unknown_algorithm) {
        Some(name) if protocol == FederationProtocol::OidcConnect => Err(validation_err(format!(
            "allowed_algorithms names {name:?}, which is not a supported algorithm (RS256, \
             RS384, RS512, PS256, PS384, PS512, ES256, ES384, EdDSA)"
        ))),
        _ => Ok(()),
    }
}

fn validate_allow_sha1(
    protocol: FederationProtocol,
    allow_sha1_signatures: Option<bool>,
) -> Result<(), AxiamApiError> {
    if allow_sha1_signatures == Some(true) && protocol != FederationProtocol::Saml {
        return Err(validation_err(
            "allow_sha1_signatures is only supported for Saml providers",
        ));
    }
    Ok(())
}

/// #531 (D-3): the audit row for a federation config that now accepts SHA-1
/// signatures — which config, and who. Never fails the request: the write it
/// describes has been done.
async fn audit_sha1_allowed<C: Connection + Clone>(
    state: &AppState<C>,
    http_req: &HttpRequest,
    user: &AuthenticatedUser,
    config: &FederationConfig,
) {
    if let Err(error) = state
        .audit_repo
        .append(CreateAuditLogEntry {
            tenant_id: user.tenant_id,
            actor_id: user.user_id,
            actor_type: ActorType::User,
            action: AUDIT_SHA1_SIGNATURES_ALLOWED.to_string(),
            resource_id: Some(config.id),
            outcome: AuditOutcome::Success,
            ip_address: client_ip(http_req),
            metadata: Some(serde_json::json!({
                "federation_config_id": config.id,
                "provider": config.provider,
                "provider_kind": config.provider_kind.as_str(),
                "allow_sha1_signatures": true,
            })),
            organization_id: None,
        })
        .await
    {
        tracing::error!(
            tenant_id = %user.tenant_id,
            config_id = %config.id,
            %error,
            "a federation SHA-1 audit row could not be written"
        );
    }
}

/// H-092: every client id a write adds to a provider's token-exchange list must
/// name an OAuth2 client of the provider's own tenant. One already stored is
/// not looked up again, so deleting a client does not block later saves.
async fn validate_allowed_clients<C: Connection + Clone>(
    state: &AppState<C>,
    tenant_id: Uuid,
    trust: &TokenExchangeTrust,
    stored: &TokenExchangeTrust,
) -> Result<(), AxiamApiError> {
    for client_id in &trust.allowed_client_ids {
        if stored.allowed_client_ids.contains(client_id) {
            continue;
        }
        match state
            .oauth2_client_repo
            .get_by_client_id(tenant_id, client_id)
            .await
        {
            Ok(_) => {}
            Err(AxiamError::NotFound { .. }) => {
                return Err(validation_err(format!(
                    "token_exchange.allowed_client_ids: '{client_id}' is not an OAuth2 client \
                     of this tenant"
                )));
            }
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

/// H-092: the audit row for a changed client list or single-use switch, with
/// both values. Never fails the request: the write it describes has been done.
async fn audit_exchange_restrictions<C: Connection + Clone>(
    state: &AppState<C>,
    http_req: &HttpRequest,
    user: &AuthenticatedUser,
    config: &FederationConfig,
    previous: &TokenExchangeTrust,
) {
    let current = &config.token_exchange;
    if previous.allowed_client_ids == current.allowed_client_ids
        && previous.single_use == current.single_use
    {
        return;
    }
    if let Err(error) = state
        .audit_repo
        .append(CreateAuditLogEntry {
            tenant_id: user.tenant_id,
            actor_id: user.user_id,
            actor_type: ActorType::User,
            action: AUDIT_TOKEN_EXCHANGE_RESTRICTIONS_CHANGED.to_string(),
            resource_id: Some(config.id),
            outcome: AuditOutcome::Success,
            ip_address: client_ip(http_req),
            metadata: Some(serde_json::json!({
                "federation_config_id": config.id,
                "provider": config.provider,
                "previous_allowed_client_ids": previous.allowed_client_ids,
                "allowed_client_ids": current.allowed_client_ids,
                "previous_single_use": previous.single_use,
                "single_use": current.single_use,
            })),
            organization_id: None,
        })
        .await
    {
        tracing::error!(
            tenant_id = %user.tenant_id,
            config_id = %config.id,
            %error,
            "a token-exchange restriction audit row could not be written"
        );
    }
}

/// LINK-MANAGED: the audit row for a provider that starts or stops managing its
/// accounts, for the given `reason` if it is not a change of the setting.
/// Never fails the request: the write it describes has been done.
async fn audit_manages_accounts<C: Connection + Clone>(
    state: &AppState<C>,
    http_req: &HttpRequest,
    user: &AuthenticatedUser,
    config: &FederationConfig,
    previous: bool,
    reason: Option<&str>,
) {
    if previous == config.manages_accounts {
        return;
    }
    let mut metadata = serde_json::json!({
        "federation_config_id": config.id,
        "provider": config.provider,
        "previous_manages_accounts": previous,
        "manages_accounts": config.manages_accounts,
    });
    if let Some(reason) = reason {
        metadata["reason"] = reason.into();
    }
    if let Err(error) = state
        .audit_repo
        .append(CreateAuditLogEntry {
            tenant_id: user.tenant_id,
            actor_id: user.user_id,
            actor_type: ActorType::User,
            action: AUDIT_MANAGES_ACCOUNTS_CHANGED.to_string(),
            resource_id: Some(config.id),
            outcome: AuditOutcome::Success,
            ip_address: client_ip(http_req),
            metadata: Some(metadata),
            organization_id: None,
        })
        .await
    {
        tracing::error!(
            tenant_id = %user.tenant_id,
            config_id = %config.id,
            %error,
            "the audit row of a changed manages_accounts could not be written"
        );
    }
}

/// V-06 / V-05: the two SAML fields, and the switch that only goes one way.
fn validate_saml_identity_fields(
    protocol: FederationProtocol,
    idp_entity_id: Option<&str>,
    extra_acs_urls: Option<&[String]>,
) -> Result<(), AxiamApiError> {
    let saml = protocol == FederationProtocol::Saml;
    if let Some(id) = idp_entity_id {
        if !saml {
            return Err(validation_err(
                "idp_entity_id is only supported for Saml providers",
            ));
        }
        if id.is_empty()
            || id.len() > axiam_core::models::federation::MAX_IDP_ENTITY_ID_BYTES
            || id.trim() != id
            || id.chars().any(char::is_control)
        {
            return Err(validation_err(
                "idp_entity_id must be the entity ID exactly as the IdP writes it: not empty, \
                 at most 1024 bytes, no surrounding space or control character",
            ));
        }
    }
    if let Some(urls) = extra_acs_urls.filter(|urls| !urls.is_empty()) {
        if !saml {
            return Err(validation_err(
                "extra_acs_urls is only supported for Saml providers",
            ));
        }
        if urls.len() > MAX_LIST_ENTRIES {
            return Err(validation_err(format!(
                "extra_acs_urls has {} entries; the maximum is {MAX_LIST_ENTRIES}",
                urls.len()
            )));
        }
        for url in urls {
            if url.len() > 2048 || url.contains('#') || url.trim() != url {
                return Err(validation_err(
                    "extra_acs_urls entries must be at most 2048 bytes, without a fragment \
                     or surrounding space",
                ));
            }
            require_https_endpoint("extra_acs_urls", url)?;
        }
    }
    Ok(())
}

/// The mode an update's `shared_callback_url` asks for, or `None` to leave it.
///
/// Only a provider that used the shared URL may use it: one that never did has
/// nothing to migrate, and could be there to receive another one's codes.
fn requested_callback_url_mode(
    existing: &FederationConfig,
    shared: Option<bool>,
) -> Result<Option<CallbackUrlMode>, AxiamApiError> {
    let current = existing.callback_url_mode;
    match shared {
        Some(true) if existing.protocol == FederationProtocol::Saml => Err(validation_err(
            "shared_callback_url is not supported for Saml providers",
        )),
        Some(true) if !current.may_be_shared() => Err(validation_err(
            "shared_callback_url is only for providers created before 1.10.0",
        )),
        Some(true) if !current.is_shared() => Ok(Some(CallbackUrlMode::Shared)),
        Some(false) if current.is_shared() => Ok(Some(CallbackUrlMode::Moved)),
        _ => Ok(None),
    }
}

/// What an update changed of the settings that decide whose subject a sign-in
/// yields, and for the URLs among them the hosts.
fn identity_source_change(
    old: &FederationConfig,
    new: &FederationConfig,
) -> (Vec<&'static str>, serde_json::Value) {
    let mut changed = Vec::new();
    let mut hosts = serde_json::Map::new();
    let host = |url: &Option<String>| {
        url.as_deref()
            .and_then(|u| url::Url::parse(u).ok())
            .and_then(|u| u.host_str().map(str::to_owned))
    };
    for (name, before, after) in [
        ("metadata_url", &old.metadata_url, &new.metadata_url),
        ("token_endpoint", &old.token_endpoint, &new.token_endpoint),
        (
            "userinfo_endpoint",
            &old.userinfo_endpoint,
            &new.userinfo_endpoint,
        ),
    ] {
        if before != after {
            changed.push(name);
            hosts.insert(
                name.into(),
                serde_json::json!({ "old_host": host(before), "new_host": host(after) }),
            );
        }
    }
    // A first value taken from the metadata is not written by an update.
    if old.idp_entity_id != new.idp_entity_id {
        changed.push("idp_entity_id");
    }
    if old.client_id != new.client_id {
        changed.push("client_id");
    }
    if old.allowed_issuer_tenants != new.allowed_issuer_tenants {
        changed.push("allowed_issuer_tenants");
    }
    if old.attribute_map.get("external_subject") != new.attribute_map.get("external_subject") {
        changed.push("attribute_map.external_subject");
    }
    (changed, hosts.into())
}

/// The audit rows of an update for F-09 and N-071. Never fails the request: the
/// write they describe has been done.
async fn audit_provider_binding<C: Connection + Clone>(
    state: &AppState<C>,
    http_req: &HttpRequest,
    user: &AuthenticatedUser,
    old: &FederationConfig,
    new: &FederationConfig,
) {
    let mut rows = Vec::new();
    if old.callback_url_mode.is_shared() != new.callback_url_mode.is_shared() {
        rows.push((
            AUDIT_SHARED_CALLBACK_URL_CHANGED,
            serde_json::json!({ "shared_callback_url": new.callback_url_mode.is_shared() }),
        ));
    }
    let (changed, hosts) = identity_source_change(old, new);
    if !changed.is_empty() {
        rows.push((
            AUDIT_IDENTITY_SOURCE_CHANGED,
            serde_json::json!({ "changed": changed, "hosts": hosts }),
        ));
    }
    for (action, mut metadata) in rows {
        metadata["federation_config_id"] = serde_json::json!(new.id);
        metadata["provider"] = serde_json::json!(new.provider);
        if let Err(error) = state
            .audit_repo
            .append(CreateAuditLogEntry {
                tenant_id: user.tenant_id,
                actor_id: user.user_id,
                actor_type: ActorType::User,
                action: action.to_owned(),
                resource_id: Some(new.id),
                outcome: AuditOutcome::Success,
                ip_address: client_ip(http_req),
                metadata: Some(metadata),
                organization_id: None,
            })
            .await
        {
            tracing::error!(
                tenant_id = %user.tenant_id,
                config_id = %new.id,
                action,
                %error,
                "an audit row of a changed federation provider could not be written"
            );
        }
    }
}

/// Which of a SAML config's two signing certificates an audit row is about.
#[derive(Clone, Copy)]
enum SigningCertKind {
    /// `idp_metadata_signing_cert_pem` — checks the IdP metadata document (T-474).
    Metadata,
    /// `idp_signing_cert_pem` — verifies every assertion (#611).
    Assertion,
}

/// T-474 / #611: the audit row for a signing certificate an update cleared or
/// replaced — which config, which change, and who. Never fails the request:
/// the write it describes has been done. The PEM itself is never recorded.
async fn audit_signing_cert_change<C: Connection + Clone>(
    state: &AppState<C>,
    http_req: &HttpRequest,
    user: &AuthenticatedUser,
    config: &FederationConfig,
    kind: SigningCertKind,
    action: &'static str,
) {
    let mut metadata = serde_json::json!({
        "federation_config_id": config.id,
        "provider": config.provider,
        "provider_kind": config.provider_kind.as_str(),
    });
    // Only the metadata certificate has a "signature checked" state to report;
    // the assertion certificate row carries no such key.
    let metadata_signature_checked: Option<bool> = match kind {
        SigningCertKind::Metadata => Some(config.idp_metadata_signing_cert_pem.is_some()),
        SigningCertKind::Assertion => None,
    };
    if let Some(checked) = metadata_signature_checked {
        metadata["metadata_signature_checked"] = serde_json::json!(checked);
    }
    if let Err(error) = state
        .audit_repo
        .append(CreateAuditLogEntry {
            tenant_id: user.tenant_id,
            actor_id: user.user_id,
            actor_type: ActorType::User,
            action: action.to_string(),
            resource_id: Some(config.id),
            outcome: AuditOutcome::Success,
            ip_address: client_ip(http_req),
            metadata: Some(metadata),
            organization_id: None,
        })
        .await
    {
        tracing::error!(
            tenant_id = %user.tenant_id,
            config_id = %config.id,
            action,
            %error,
            "a federation signing-certificate audit row could not be written"
        );
    }
}

/// #530: the metadata signing certificate means something only to the SAML
/// SP's metadata fetch, and must be a certificate.
fn validate_metadata_signing_cert(
    protocol: FederationProtocol,
    pem: Option<&str>,
) -> Result<(), AxiamApiError> {
    let Some(pem) = pem else {
        return Ok(());
    };
    if protocol != FederationProtocol::Saml {
        return Err(validation_err(
            "idp_metadata_signing_cert_pem is only supported for Saml providers",
        ));
    }
    axiam_federation::cert::validate_pem_cert(pem)
        .map_err(|e| validation_err(format!("idp_metadata_signing_cert_pem is invalid: {e}")))
}

/// #530 (P23W3-07): the audit row for a refetch of a SAML IdP's metadata that
/// moved its SSO URL to another host. Written by the system (no administrator
/// made the change; the metadata host did), in the configuration's tenant.
/// Never fails the sign-in: the redirect it describes is already built.
#[cfg(feature = "saml")]
pub(crate) async fn audit_sso_host_change<C: Connection + Clone>(
    state: &AppState<C>,
    http_req: &HttpRequest,
    tenant_id: Uuid,
    config_id: Uuid,
    change: &axiam_federation::saml_metadata::SsoHostChange,
) {
    if let Err(error) = state
        .audit_repo
        .append(CreateAuditLogEntry {
            tenant_id,
            actor_id: Uuid::nil(),
            actor_type: ActorType::System,
            action: AUDIT_SAML_SSO_HOST_CHANGED.to_string(),
            resource_id: Some(config_id),
            outcome: AuditOutcome::Success,
            ip_address: client_ip(http_req),
            metadata: Some(serde_json::json!({
                "federation_config_id": config_id,
                "old_host": change.old_host,
                "new_host": change.new_host,
            })),
            organization_id: None,
        })
        .await
    {
        tracing::error!(
            %tenant_id,
            %config_id,
            %error,
            "a SAML SSO host change audit row could not be written"
        );
    }
}

// ---------------------------------------------------------------------------
// Federation Config CRUD
// ---------------------------------------------------------------------------

/// `POST /api/v1/federation-configs`
#[utoipa::path(
    post,
    path = "/api/v1/federation-configs",
    tag = "federation",
    request_body = CreateFederationConfigRequest,
    responses(
        (status = 201, description = "Federation config created",
         body = FederationConfigResponse),
    ),
    security(("bearer" = []))
)]
pub async fn create<C: Connection + Clone>(
    http_req: HttpRequest,
    user: AuthenticatedUser,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    body: DeferredJson<CreateFederationConfigRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("federation:create", Uuid::nil())
        .check(&user, authz.get_ref().as_ref())
        .await?;
    let req = read_or_return!(body).into_inner();

    if req.provider.is_empty() {
        return Err(validation_err("provider must not be empty"));
    }
    if req.client_id.is_empty() {
        return Err(validation_err("client_id must not be empty"));
    }
    if req.client_secret.is_empty() {
        return Err(validation_err("client_secret must not be empty"));
    }
    if let Some(ref url) = req.metadata_url
        && url.is_empty()
    {
        return Err(validation_err("metadata_url must not be empty"));
    }

    let protocol = FederationProtocol::from_wire(&req.protocol)
        .ok_or_else(|| validation_err("protocol must be 'OidcConnect', 'Saml' or 'OAuth2'"))?;

    // Omitted `provider_kind` derives from the protocol, which is what every
    // config written before the field existed means.
    let provider_kind = match req.provider_kind.as_deref() {
        None => ProviderKind::from_legacy_protocol(protocol),
        Some(raw) => ProviderKind::from_wire(raw).ok_or_else(|| {
            validation_err(
                "provider_kind must be one of google, github, facebook, apple, microsoft, \
                 generic_oidc, generic_oauth2, generic_saml",
            )
        })?,
    };

    let login_fields = LoginProviderFields {
        provider_kind,
        provider_slug: req.provider_slug.clone(),
        scopes: req.scopes.clone(),
        authorization_endpoint: req.authorization_endpoint.clone(),
        token_endpoint: req.token_endpoint.clone(),
        userinfo_endpoint: req.userinfo_endpoint.clone(),
        allowed_issuer_tenants: req.allowed_issuer_tenants.clone(),
        apple_team_id: req.apple_team_id.clone(),
        apple_key_id: req.apple_key_id.clone(),
        button_icon: req.button_icon.clone(),
    };
    validate_login_provider_fields(protocol, &login_fields)?;
    validate_allow_sha1(protocol, req.allow_sha1_signatures)?;
    validate_metadata_signing_cert(protocol, req.idp_metadata_signing_cert_pem.as_deref())?;
    validate_saml_identity_fields(
        protocol,
        req.idp_entity_id.as_deref(),
        req.extra_acs_urls.as_deref(),
    )?;

    // The attribute map is validated now that something reads it. Before this
    // change it was stored unchecked and consulted by nothing, so a typo was
    // invisible in both directions.
    if let Some(ref map) = req.attribute_map {
        axiam_core::models::federation_claims::validate_attribute_map(map)
            .map_err(|e| validation_err(e.to_string()))?;
    }

    // X4: validated before anything is written, and refused outright on SAML.
    // A SAML provider has no issuer to match and no JWKS to verify against, so
    // an enabled trust block on one is not a harmless no-op — it is a claim in
    // the admin UI that tokens are being accepted when nothing could accept
    // them.
    let unrestricted = TokenExchangeTrust::default();
    let token_exchange = req
        .token_exchange
        .map(|t| t.into_domain(&unrestricted))
        .transpose()?;
    if let Some(ref t) = token_exchange
        && t.enabled
        && protocol != FederationProtocol::OidcConnect
    {
        return Err(validation_err(
            "token_exchange is only supported for OidcConnect providers",
        ));
    }
    if let Some(ref t) = token_exchange {
        validate_allowed_clients(&state, user.tenant_id, t, &unrestricted).await?;
    }

    // G-A: the native sign-in block is validated on its own and then against
    // the protocol. Only an OIDC provider issues the ID token native sign-in
    // verifies; enabling it on SAML or on the OAuth2 variant is refused.
    let native_login = req
        .native_login
        .map(NativeLoginTrustRequest::into_domain)
        .transpose()?;
    if let Some(ref block) = native_login {
        validate_native_login_for(block, protocol)?;
    }
    validate_algorithm_names(protocol, req.allowed_algorithms.as_deref())?;

    // Validate IdP signing cert PEM before storage so garbage certs are
    // rejected at upload rather than at assertion-verification time (CQ-B40).
    if let Some(ref pem) = req.idp_signing_cert_pem {
        axiam_federation::cert::validate_pem_cert(pem)
            .map_err(|e| validation_err(format!("idp_signing_cert_pem is invalid: {e}")))?;
    }

    // Encrypt the client_secret before any DB write (SEC-045).
    // Plaintext never reaches the DB layer.
    let id = new_id();
    let encrypted_client_secret =
        seal_client_secret(&state.auth_config, user.tenant_id, id, &req.client_secret)?;

    // One write: the row is never there without its secret. The legacy
    // plaintext column is required by the schema and stays empty.
    let config = state
        .federation
        .federation_config_repo
        .create(CreateFederationConfig {
            id: Some(id),
            tenant_id: user.tenant_id,
            provider: req.provider,
            protocol,
            metadata_url: req.metadata_url,
            client_id: req.client_id,
            client_secret: String::new(), // plaintext never stored
            encrypted_client_secret: Some(encrypted_client_secret),
            attribute_map: req.attribute_map,
            idp_signing_cert_pem: req.idp_signing_cert_pem,
            allowed_algorithms: req.allowed_algorithms,
            token_exchange,
            native_login,
            provider_kind: Some(provider_kind),
            provider_slug: req.provider_slug,
            allow_tenant_inheritance: req.allow_tenant_inheritance,
            scopes: req.scopes,
            authorization_endpoint: req.authorization_endpoint,
            token_endpoint: req.token_endpoint,
            userinfo_endpoint: req.userinfo_endpoint,
            allowed_issuer_tenants: req.allowed_issuer_tenants,
            apple_team_id: req.apple_team_id,
            apple_key_id: req.apple_key_id,
            require_pkce: req.require_pkce,
            button_icon: req.button_icon,
            allow_sha1_signatures: req.allow_sha1_signatures,
            manages_accounts: req.manages_accounts,
            idp_metadata_signing_cert_pem: req.idp_metadata_signing_cert_pem,
            idp_entity_id: req.idp_entity_id,
            extra_acs_urls: req.extra_acs_urls,
        })
        .await?;

    if config.allow_sha1_signatures {
        audit_sha1_allowed(&state, &http_req, &user, &config).await;
    }
    audit_exchange_restrictions(&state, &http_req, &user, &config, &unrestricted).await;
    audit_manages_accounts(&state, &http_req, &user, &config, false, None).await;

    Ok(HttpResponse::Created().json(FederationConfigResponse::from(config)))
}

/// `GET /api/v1/federation-configs`
#[utoipa::path(
    get,
    path = "/api/v1/federation-configs",
    tag = "federation",
    params(Pagination),
    responses(
        (status = 200, description = "List of federation configs",
         body = inline(PaginatedResult<FederationConfigResponse>)),
    ),
    security(("bearer" = []))
)]
pub async fn list<C: Connection + Clone>(
    user: AuthenticatedUser,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    pagination: web::Query<Pagination>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("federation:list", Uuid::nil())
        .check(&user, authz.get_ref().as_ref())
        .await?;
    let result = state
        .federation
        .federation_config_repo
        .list(user.tenant_id, pagination.into_inner())
        .await?;
    let response = super::common::map_page(result, FederationConfigResponse::from);
    Ok(HttpResponse::Ok().json(response))
}

/// `GET /api/v1/federation-configs/{id}`
#[utoipa::path(
    get,
    path = "/api/v1/federation-configs/{id}",
    tag = "federation",
    params(("id" = Uuid, Path, description = "Federation config ID")),
    responses(
        (status = 200, description = "Federation config found",
         body = FederationConfigResponse),
        (status = 404, description = "Federation config not found"),
    ),
    security(("bearer" = []))
)]
pub async fn get<C: Connection + Clone>(
    user: AuthenticatedUser,
    authz: AuthzData,
    path: web::Path<Uuid>,
    state: web::Data<AppState<C>>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("federation:get", Uuid::nil())
        .check(&user, authz.get_ref().as_ref())
        .await?;
    let id = path.into_inner();
    let config = state
        .federation
        .federation_config_repo
        .get_by_id(user.tenant_id, id)
        .await?;
    Ok(HttpResponse::Ok().json(FederationConfigResponse::from(config)))
}

/// `PUT /api/v1/federation-configs/{id}`
#[utoipa::path(
    put,
    path = "/api/v1/federation-configs/{id}",
    tag = "federation",
    params(("id" = Uuid, Path, description = "Federation config ID")),
    request_body = UpdateFederationConfigRequest,
    responses(
        (status = 200, description = "Federation config updated",
         body = FederationConfigResponse),
        (status = 400, description = "`validation_error`: an invalid field, or a non-SAML config's `metadata_url`, `token_endpoint` or `userinfo_endpoint` moved to a new value without `client_secret` in the same request, or `apple_team_id` and `apple_key_id` set or cleared without it (the stored secret is the `.p8` key with them and is sent as it is without them)"),
        (status = 404, description = "Federation config not found"),
    ),
    security(("bearer" = []))
)]
pub async fn update<C: Connection + Clone>(
    http_req: HttpRequest,
    user: AuthenticatedUser,
    authz: AuthzData,
    path: web::Path<Uuid>,
    state: web::Data<AppState<C>>,
    body: DeferredJson<UpdateFederationConfigRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("federation:update", Uuid::nil())
        .check(&user, authz.get_ref().as_ref())
        .await?;
    let id = path.into_inner();
    let req = read_or_return!(body).into_inner();

    if let Some(ref provider) = req.provider
        && provider.is_empty()
    {
        return Err(validation_err("provider must not be empty"));
    }
    if let Some(ref client_id) = req.client_id
        && client_id.is_empty()
    {
        return Err(validation_err("client_id must not be empty"));
    }
    if let Some(ref client_secret) = req.client_secret
        && client_secret.is_empty()
    {
        return Err(validation_err("client_secret must not be empty"));
    }
    if let Some(Some(ref url)) = req.metadata_url
        && url.is_empty()
    {
        return Err(validation_err("metadata_url must not be empty"));
    }

    // Validate new IdP signing cert PEM if provided (CQ-B40).
    if let Some(Some(ref pem)) = req.idp_signing_cert_pem {
        axiam_federation::cert::validate_pem_cert(pem)
            .map_err(|e| validation_err(format!("idp_signing_cert_pem is invalid: {e}")))?;
    }

    if let Some(ref map) = req.attribute_map {
        axiam_core::models::federation_claims::validate_attribute_map(map)
            .map_err(|e| validation_err(e.to_string()))?;
    }

    // The existing row is the authority for protocol and kind — both are
    // immutable after creation — so it is loaded once here and every relational
    // rule is checked against the row as it *will* be, not as it was submitted.
    let existing = state
        .federation
        .federation_config_repo
        .get_by_id(user.tenant_id, id)
        .await?;

    // N18: the stored upstream secret is bound to the endpoints it is sent to.
    // OIDC discovery (`metadata_url`) decides where the code is redeemed, and
    // an OAuth2 provider redeems it at `token_endpoint` (and sends the user's
    // upstream token to `userinfo_endpoint`); moving any of them without
    // re-supplying the secret would send the kept secret to the new host on
    // the next sign-in. Same rule as the directory, e-mail, SCIM and SSF
    // siblings. Re-sending the unchanged value is not a move.
    if existing.protocol != FederationProtocol::Saml && req.client_secret.is_none() {
        let moved = |patch: &Option<Option<String>>, current: &Option<String>| matches!(patch, Some(Some(new)) if current.as_deref() != Some(new.as_str()));
        if moved(&req.metadata_url, &existing.metadata_url) {
            return Err(validation_err(
                "changing metadata_url requires client_secret in the same request",
            ));
        }
        if moved(&req.token_endpoint, &existing.token_endpoint) {
            return Err(validation_err(
                "changing token_endpoint requires client_secret in the same request",
            ));
        }
        // Wave-5 review F6: an OAuth2 provider's userinfo endpoint receives
        // every signing-in user's upstream access token, so it is bound the
        // same way.
        if moved(&req.userinfo_endpoint, &existing.userinfo_endpoint) {
            return Err(validation_err(
                "changing userinfo_endpoint requires client_secret in the same request",
            ));
        }
    }

    let token_exchange = req
        .token_exchange
        .map(|t| t.into_domain(&existing.token_exchange))
        .transpose()?;
    if let Some(ref t) = token_exchange
        && t.enabled
        && existing.protocol != FederationProtocol::OidcConnect
    {
        return Err(validation_err(
            "token_exchange is only supported for OidcConnect providers",
        ));
    }
    if let Some(ref t) = token_exchange {
        validate_allowed_clients(&state, user.tenant_id, t, &existing.token_exchange).await?;
    }

    // G-A: checked against the block the row will hold after this write —
    // the submitted one, or the stored one when the request leaves it alone —
    // and the row's own protocol, which is immutable. A gate that ran only on
    // create would be a gate with an update around it (the T-241 lesson).
    let native_login = req
        .native_login
        .map(NativeLoginTrustRequest::into_domain)
        .transpose()?;
    validate_native_login_for(
        native_login.as_ref().unwrap_or(&existing.native_login),
        existing.protocol,
    )?;

    /// Fold an `Option<Option<T>>` patch over the current value.
    fn patched<T: Clone>(patch: &Option<Option<T>>, current: &Option<T>) -> Option<T> {
        match patch {
            Some(v) => v.clone(),
            None => current.clone(),
        }
    }

    let login_fields = LoginProviderFields {
        provider_kind: existing.provider_kind,
        provider_slug: patched(&req.provider_slug, &existing.provider_slug),
        scopes: Some(
            req.scopes
                .clone()
                .unwrap_or_else(|| existing.scopes.clone()),
        ),
        authorization_endpoint: patched(
            &req.authorization_endpoint,
            &existing.authorization_endpoint,
        ),
        token_endpoint: patched(&req.token_endpoint, &existing.token_endpoint),
        userinfo_endpoint: patched(&req.userinfo_endpoint, &existing.userinfo_endpoint),
        allowed_issuer_tenants: Some(
            req.allowed_issuer_tenants
                .clone()
                .unwrap_or_else(|| existing.allowed_issuer_tenants.clone()),
        ),
        apple_team_id: patched(&req.apple_team_id, &existing.apple_team_id),
        apple_key_id: patched(&req.apple_key_id, &existing.apple_key_id),
        button_icon: patched(&req.button_icon, &existing.button_icon),
    };
    validate_login_provider_fields(existing.protocol, &login_fields)?;
    // H-155 follow-up: with both identifiers the stored secret is Apple's
    // `.p8` signing key and never leaves AXIAM; without them it is sent to the
    // token endpoint as it is. Kept across the change, the key would be sent.
    let will_mint = existing.provider_kind == ProviderKind::Apple
        && login_fields.apple_team_id.is_some()
        && login_fields.apple_key_id.is_some();
    if will_mint != existing.mints_client_secret() && req.client_secret.is_none() {
        return Err(validation_err(
            "setting or clearing apple_team_id and apple_key_id changes what the stored \
             secret is, and requires client_secret in the same request",
        ));
    }
    validate_allow_sha1(existing.protocol, req.allow_sha1_signatures)?;
    validate_algorithm_names(existing.protocol, req.allowed_algorithms.as_deref())?;
    let callback_url_mode = requested_callback_url_mode(&existing, req.shared_callback_url)?;
    validate_saml_identity_fields(
        existing.protocol,
        req.idp_entity_id.as_ref().and_then(Option::as_deref),
        req.extra_acs_urls.as_deref(),
    )?;
    match req.enforce_idp_issuer {
        Some(true) if existing.protocol != FederationProtocol::Saml => {
            return Err(validation_err(
                "enforce_idp_issuer is only supported for Saml providers",
            ));
        }
        Some(false) if existing.enforce_idp_issuer => {
            return Err(validation_err("enforce_idp_issuer cannot be turned off"));
        }
        _ => {}
    }
    validate_metadata_signing_cert(
        existing.protocol,
        req.idp_metadata_signing_cert_pem
            .as_ref()
            .and_then(Option::as_deref),
    )?;
    // Audited on the transition only: re-saving a form that already allows
    // SHA-1 changes nothing and writes no row.
    let sha1_turned_on = req.allow_sha1_signatures == Some(true) && !existing.allow_sha1_signatures;
    // T-474: turning the metadata signature check off, or pointing it at
    // another certificate, weakens or re-anchors what decides where users are
    // sent to sign in. Setting one where there was none strengthens it and
    // writes no row; re-saving the same certificate changes nothing.
    let metadata_cert_change = match (
        &req.idp_metadata_signing_cert_pem,
        existing.idp_metadata_signing_cert_pem.as_deref(),
    ) {
        (Some(None), Some(_)) => Some(AUDIT_METADATA_SIGNING_CERT_CLEARED),
        (Some(Some(new)), Some(old)) if new.trim() != old.trim() => {
            Some(AUDIT_METADATA_SIGNING_CERT_CHANGED)
        }
        _ => None,
    };
    // #611: the assertion certificate (`idp_signing_cert_pem`) gets the same
    // pair, on the same rule: cleared and replaced are audited; setting one
    // where there was none, re-saving the same PEM and clearing an absent one
    // are not.
    let idp_cert_change = match (
        &req.idp_signing_cert_pem,
        existing.idp_signing_cert_pem.as_deref(),
    ) {
        (Some(None), Some(_)) => Some(AUDIT_IDP_SIGNING_CERT_CLEARED),
        (Some(Some(new)), Some(old)) if new.trim() != old.trim() => {
            Some(AUDIT_IDP_SIGNING_CERT_CHANGED)
        }
        _ => None,
    };

    // If the caller is rotating the client_secret, encrypt it before storage
    // (SEC-045): plaintext never reaches the DB layer. It is stored by the same
    // write as the fields it belongs to, so no failure leaves the old secret
    // beside a new endpoint.
    let encrypted_client_secret = match &req.client_secret {
        Some(plaintext) => Some(seal_client_secret(
            &state.auth_config,
            user.tenant_id,
            id,
            plaintext,
        )?),
        None => None,
    };

    let config = state
        .federation
        .federation_config_repo
        .update(
            user.tenant_id,
            id,
            UpdateFederationConfig {
                provider: req.provider,
                metadata_url: req.metadata_url,
                client_id: req.client_id,
                client_secret: None, // plaintext never stored
                encrypted_client_secret,
                attribute_map: req.attribute_map,
                enabled: req.enabled,
                idp_signing_cert_pem: req.idp_signing_cert_pem,
                allowed_algorithms: req.allowed_algorithms,
                token_exchange,
                native_login,
                provider_slug: req.provider_slug,
                allow_tenant_inheritance: req.allow_tenant_inheritance,
                scopes: req.scopes,
                authorization_endpoint: req.authorization_endpoint,
                token_endpoint: req.token_endpoint,
                userinfo_endpoint: req.userinfo_endpoint,
                allowed_issuer_tenants: req.allowed_issuer_tenants,
                apple_team_id: req.apple_team_id,
                apple_key_id: req.apple_key_id,
                require_pkce: req.require_pkce,
                button_icon: req.button_icon,
                allow_sha1_signatures: req.allow_sha1_signatures,
                manages_accounts: req.manages_accounts,
                callback_url_mode,
                idp_metadata_signing_cert_pem: req.idp_metadata_signing_cert_pem,
                idp_entity_id: req.idp_entity_id,
                enforce_idp_issuer: req.enforce_idp_issuer,
                extra_acs_urls: req.extra_acs_urls,
            },
        )
        .await?;

    // Reload to return canonical state.
    let config = state
        .federation
        .federation_config_repo
        .get_by_id(user.tenant_id, config.id)
        .await?;
    if sha1_turned_on {
        audit_sha1_allowed(&state, &http_req, &user, &config).await;
    }
    audit_exchange_restrictions(&state, &http_req, &user, &config, &existing.token_exchange).await;
    audit_manages_accounts(
        &state,
        &http_req,
        &user,
        &config,
        existing.manages_accounts,
        None,
    )
    .await;
    audit_provider_binding(&state, &http_req, &user, &existing, &config).await;
    if let Some(action) = metadata_cert_change {
        audit_signing_cert_change(
            &state,
            &http_req,
            &user,
            &config,
            SigningCertKind::Metadata,
            action,
        )
        .await;
    }
    if let Some(action) = idp_cert_change {
        audit_signing_cert_change(
            &state,
            &http_req,
            &user,
            &config,
            SigningCertKind::Assertion,
            action,
        )
        .await;
    }
    Ok(HttpResponse::Ok().json(FederationConfigResponse::from(config)))
}

/// `DELETE /api/v1/federation-configs/{id}`
#[utoipa::path(
    delete,
    path = "/api/v1/federation-configs/{id}",
    tag = "federation",
    params(("id" = Uuid, Path, description = "Federation config ID")),
    responses(
        (status = 204, description = "Federation config deleted"),
        (status = 404, description = "Federation config not found"),
    ),
    security(("bearer" = []))
)]
pub async fn delete<C: Connection + Clone>(
    user: AuthenticatedUser,
    authz: AuthzData,
    path: web::Path<Uuid>,
    state: web::Data<AppState<C>>,
    http_req: HttpRequest,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("federation:delete", Uuid::nil())
        .check(&user, authz.get_ref().as_ref())
        .await?;
    let id = path.into_inner();
    // From the deleted row: an update a moment before the delete counts.
    let mut config = state
        .federation
        .federation_config_repo
        .delete_returning(user.tenant_id, id)
        .await?;
    // The accounts linked to it are managed no longer.
    let managed = std::mem::take(&mut config.manages_accounts);
    audit_manages_accounts(&state, &http_req, &user, &config, managed, Some("deleted")).await;
    Ok(HttpResponse::NoContent().finish())
}

// ---------------------------------------------------------------------------
// OIDC Flow
// ---------------------------------------------------------------------------

/// `POST /api/v1/federation/oidc/authorize`
///
/// Start linking an OIDC provider to the **caller's own** account (U-2b).
///
/// The older, application-driven half of the browser link flow; the console
/// uses `POST /api/v1/users/me/federation-links/start`. Both write the same
/// single-use link row naming the signed-in caller, and the matching callback
/// links the provider identity to that caller and nobody else. Requires the
/// caller's `current_password` (step-up), like every change to how an
/// account is signed into.
///
/// Takes a console sign-in only: a token AXIAM minted for an OAuth2 client is
/// refused with `403` (U-bundle review H1), as on `/users/me/federation-links/*`.
/// The step-up is the link step-up (a directory account binds to its
/// directory; an account without a password of its own is refused with
/// `403`). `redirect_uri` must be on an origin this deployment's console is
/// served from. `state` in the body is ignored: the server generates one and
/// returns it (U-bundle review L4); `nonce` is ignored — a server nonce is
/// generated and kept server-side (SECHRD-07). A PKCE pair is always added,
/// and the provider is asked to authenticate the user again.
#[utoipa::path(
    post,
    path = "/api/v1/federation/oidc/authorize",
    tag = "federation",
    request_body = OidcAuthorizeRequest,
    responses(
        (status = 200, description = "Authorization URL built successfully",
         body = OidcAuthorizeResponse),
        (status = 400, description = "Missing step-up or invalid request"),
        (status = 401, description = "Wrong current password, or provider not available"),
        (status = 403, description = "Not a console sign-in, or the account has no password \
         of its own (`step_up_required` or `step_up_unavailable`): this operation takes no \
         step-up token, `/api/v1/users/me/federation-links/start` does; or \
         `step_up_required` with `reason_code` `second_factor`: the account has a second \
         factor and `factor_proof` is missing"),
    ),
    security(("bearer" = []))
)]
#[allow(clippy::too_many_arguments)]
pub async fn oidc_authorize<C: Connection + Clone>(
    ConsoleSignIn(user): ConsoleSignIn,
    state: web::Data<AppState<C>>,
    http_req: HttpRequest,
    body: DeferredJson<OidcAuthorizeRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    super::federation_account_links::refuse_if_managed(&state, &http_req, &user).await?;
    let req = read_or_return!(body).into_inner();

    if req.redirect_uri.is_empty() {
        return Err(validation_err("redirect_uri must not be empty"));
    }
    if req.nonce.is_empty() {
        return Err(validation_err("nonce must not be empty"));
    }
    validate_redirect_uri(&req.redirect_uri)?;
    super::federation_login::require_deployment_spa_origin(&state, &req.redirect_uri)?;
    // Linking adds a way into the account: the current password first, before
    // anything is stored or any provider is contacted (U-2b, H1).
    super::factor_proof::require(
        &state,
        &user,
        super::factor_proof::SentProof {
            current_password: req.current_password.as_deref(),
            step_up_token: None,
            factor_proof: req.factor_proof.as_ref(),
        },
        "link a sign-in provider",
    )
    .await?;

    // #837 — deliberately unbound to a browser: this path is driven by an
    // application holding a bearer token, and completes at the authenticated
    // callback, which reads no browser cookie. The row is bound to the
    // signed-in caller instead (`link_user_id`), and every sign-in completion
    // refuses a link row. The `state` is the server's (L4), never the
    // caller's.
    let started = super::federation_account_links::start_browser_link(
        &state,
        &user,
        req.config_id,
        &req.redirect_uri,
        random_base64url(),
        None,
        false,
    )
    .await?;

    Ok(HttpResponse::Ok().json(OidcAuthorizeResponse {
        url: started.authorize_url,
        state: started.state,
    }))
}

/// `POST /api/v1/federation/oidc/callback`
///
/// Finish linking a provider to the **caller's own** account (U-2b).
///
/// The `state` must name a link row started by the signed-in caller through
/// `oidc/authorize` (or the console's start), for `config_id`. The identity
/// the provider returns is linked to the caller: `409` if it is linked to
/// another account, success without a write if it is already the caller's.
/// Nothing is provisioned and no session is issued. `redirect_uri` and
/// `nonce` in the body are ignored; the stored values are used.
#[utoipa::path(
    post,
    path = "/api/v1/federation/oidc/callback",
    tag = "federation",
    request_body = OidcCallbackRequest,
    responses(
        (status = 200, description = "Identity linked to the caller",
         body = OidcCallbackResponse),
        (status = 401, description = "Unknown, expired, used, or another account's link attempt"),
        (status = 403, description = "Not a console sign-in"),
        (status = 409, description = "The provider identity is linked to another account"),
    ),
    security(("bearer" = []))
)]
#[allow(clippy::too_many_arguments)]
pub async fn oidc_callback<C: Connection + Clone>(
    ConsoleSignIn(user): ConsoleSignIn,
    state: web::Data<AppState<C>>,
    http_req: HttpRequest,
    body: DeferredJson<OidcCallbackRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    use super::federation_callback::{ProviderAnswer, check_provider_answer};

    super::federation_account_links::refuse_if_managed(&state, &http_req, &user).await?;
    let req = read_or_return!(body).into_inner();

    if req.code.is_empty() {
        return Err(validation_err("code must not be empty"));
    }
    if req.redirect_uri.is_empty() {
        return Err(validation_err("redirect_uri must not be empty"));
    }
    if req.state.is_empty() {
        return Err(validation_err("state must not be empty"));
    }
    // An unconfigured deployment says so before any state is spent.
    super::federation_login::oidc_service(&state)?;

    check_provider_answer(
        &state,
        &http_req,
        &req.state,
        ProviderAnswer {
            callback_config_id: req.callback_config_id,
            iss: req.iss.as_deref(),
        },
    )
    .await?;
    let row = super::federation_account_links::consume_link_state(
        &state,
        &http_req,
        &user,
        &req.state,
        Some(req.config_id),
        &[None],
    )
    .await?;
    // A row of `oidc/authorize` names no browser. One the console started does,
    // and this door finishes it in that browser only (N-026).
    if row.browser_binding_hash.is_some() {
        super::federation_login::require_browser_binding(
            &http_req,
            state.auth_config.cookie_secure,
            row.browser_binding_hash.as_deref(),
        )?;
    }
    let (link, _already, _config) = super::federation_account_links::complete_browser_link(
        &state, &http_req, &user, &row, &req.code,
    )
    .await?;

    Ok(HttpResponse::Ok().json(OidcCallbackResponse {
        user_id: user.user_id,
        federation_link_id: link.id,
        newly_provisioned: false,
        external_account: super::federation_account_links::external_account(
            link.external_email.as_deref(),
            &link.external_subject,
        ),
    }))
}

// ---------------------------------------------------------------------------
// Federation Links
// ---------------------------------------------------------------------------

/// `GET /api/v1/federation-links/user/{user_id}`
#[utoipa::path(
    get,
    path = "/api/v1/federation-links/user/{user_id}",
    tag = "federation",
    params(("user_id" = Uuid, Path, description = "User ID")),
    responses(
        (status = 200, description = "Federation links for the user",
         body = Vec<FederationLinkResponse>),
    ),
    security(("bearer" = []))
)]
pub async fn list_user_links<C: Connection + Clone>(
    user: AuthenticatedUser,
    authz: AuthzData,
    path: web::Path<Uuid>,
    state: web::Data<AppState<C>>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("federation:list", Uuid::nil())
        .check(&user, authz.get_ref().as_ref())
        .await?;
    let target_user_id = path.into_inner();
    let links = state
        .federation
        .federation_link_repo
        .get_by_user_id(user.tenant_id, target_user_id)
        .await?;
    let response: Vec<FederationLinkResponse> = links
        .into_iter()
        .map(FederationLinkResponse::from)
        .collect();
    Ok(HttpResponse::Ok().json(response))
}

/// `DELETE /api/v1/federation-links/{id}`
///
/// An administrator's unlink. It keeps no last-way-in rule — an administrator
/// may remove an account's only sign-in method, for instance to cut off a
/// compromised provider account — and its audit row
/// (`federation.identity_unlinked`, `by_administrator: true`) records that the
/// rule was not applied (U-bundle review L3). Ends the sessions and OAuth2
/// refresh tokens of the account, so that the provider account cut off keeps
/// none (TA-30).
#[utoipa::path(
    delete,
    path = "/api/v1/federation-links/{id}",
    tag = "federation",
    params(("id" = Uuid, Path, description = "Federation link ID")),
    responses(
        (status = 204, description = "Federation link deleted"),
        (status = 404, description = "Federation link not found"),
        (status = 500, description = "Link deleted, but ending the account's sessions or \
         revoking its refresh tokens failed"),
    ),
    security(("bearer" = []))
)]
pub async fn delete_link<C: Connection + Clone>(
    user: AuthenticatedUser,
    authz: AuthzData,
    path: web::Path<Uuid>,
    state: web::Data<AppState<C>>,
    http_req: HttpRequest,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("federation:delete", Uuid::nil())
        .check(&user, authz.get_ref().as_ref())
        .await?;
    let id = path.into_inner();
    let removed = state
        .federation
        .federation_link_repo
        .delete_returning(user.tenant_id, id)
        .await?;
    if let Err(error) = state
        .audit_repo
        .append(CreateAuditLogEntry {
            tenant_id: user.tenant_id,
            actor_id: user.user_id,
            actor_type: ActorType::User,
            action: super::federation_account_links::AUDIT_IDENTITY_UNLINKED.to_owned(),
            resource_id: Some(removed.user_id),
            outcome: AuditOutcome::Success,
            ip_address: client_ip(&http_req),
            metadata: Some(serde_json::json!({
                "user_id": removed.user_id,
                "federation_config_id": removed.federation_config_id,
                "federation_link_id": removed.id,
                "by_administrator": true,
                "last_way_in_rule": "not_applied",
            })),
            organization_id: None,
        })
        .await
    {
        tracing::error!(%error, "administrator unlink: audit row not written");
    }
    crate::ssf_emitter::with_cause(
        Some(axiam_oauth2::ssf::InitiatingEntity::Admin),
        super::factor_proof::end_other_sessions(&state, &user, user.tenant_id, removed.user_id),
    )
    .await?;
    Ok(HttpResponse::NoContent().finish())
}

// ---------------------------------------------------------------------------
// SAML SP Flow — DTOs
// ---------------------------------------------------------------------------

/// Request to build a SAML AuthnRequest.
#[cfg(feature = "saml")]
#[derive(Deserialize, utoipa::ToSchema)]
pub struct SamlAuthnRequestRequest {
    /// ID of the SAML federation config.
    pub config_id: Uuid,
    /// Assertion Consumer Service URL where the IdP will POST the
    /// response.
    pub acs_url: String,
    /// Optional relay state to pass through the SSO flow.
    pub relay_state: Option<String>,
    /// The caller's current password (link step-up, U-bundle review L5).
    /// Required: the response this request is answered with links the
    /// asserted identity to the caller.
    #[serde(default)]
    pub current_password: Option<String>,
    /// Proof of a second factor of the account. Required when it has one.
    #[serde(default)]
    pub factor_proof: Option<super::factor_proof::FactorProof>,
}

#[cfg(feature = "saml")]
impl std::fmt::Debug for SamlAuthnRequestRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SamlAuthnRequestRequest")
            .field("config_id", &self.config_id)
            .field("acs_url", &self.acs_url)
            .finish_non_exhaustive()
    }
}

/// Response containing the SAML AuthnRequest details.
#[cfg(feature = "saml")]
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct SamlAuthnRequestResponse {
    /// Full redirect URL (HTTP-Redirect) or IdP SSO URL (HTTP-POST).
    pub url: String,
    /// Base64-encoded AuthnRequest XML.
    pub saml_request: String,
    /// SAML binding URI (e.g.,
    /// `urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST`).
    pub binding: String,
    /// Relay state, if provided.
    pub relay_state: Option<String>,
}

/// Request to handle a SAML Response at the ACS endpoint.
#[cfg(feature = "saml")]
#[derive(Deserialize, utoipa::ToSchema)]
pub struct SamlAcsRequest {
    /// ID of the SAML federation config.
    pub config_id: Uuid,
    /// Base64-encoded SAML Response XML from the IdP.
    pub saml_response: String,
    /// Relay state returned by the IdP.
    pub relay_state: Option<String>,
    /// The real Assertion Consumer Service URL this response was posted to.
    ///
    /// Required so the handler can validate `Response.Destination` against it
    /// (SECFIX-04/SEC-005) instead of skipping the check, and — since R1.5 —
    /// also the signed
    /// `SubjectConfirmationData/@Recipient` inside the assertion. This field is
    /// the single source of truth for both checks: `Destination` sits on the
    /// unsigned `<samlp:Response>` root and is attacker-rewritable, so the
    /// signed `@Recipient` is what actually proves the assertion was minted for
    /// *this* SP rather than relayed from another one.
    pub acs_url: String,
}
#[cfg(feature = "saml")]
axiam_core::redacted_debug!(SamlAcsRequest);

/// Query parameters for SP metadata generation.
#[cfg(feature = "saml")]
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct SamlMetadataQuery {
    /// ID of the SAML federation config.
    pub config_id: Uuid,
    /// Assertion Consumer Service URL for the generated metadata.
    /// Must match the actual ACS endpoint URL for the deployment.
    pub acs_url: String,
}

// ---------------------------------------------------------------------------
// SAML SP Flow — Handlers
// ---------------------------------------------------------------------------

/// What the SAML verifier reports about an IdP's entity ID, as audit rows of
/// the tenant that owns the provider. A metadata change is a change of where
/// subjects come from, so it takes that action; it is reported, never applied.
#[cfg(feature = "saml")]
pub fn saml_issuer_reporter<C: Connection + Clone + 'static>(
    audit_repo: axiam_db::SurrealAuditLogRepository<C>,
) -> axiam_federation::saml::IdpIssuerReporter {
    use axiam_federation::saml::IdpIssuerMismatch;

    std::sync::Arc::new(move |finding| {
        let audit_repo = audit_repo.clone();
        Box::pin(async move {
            let (action, reason) = match finding.mismatch {
                IdpIssuerMismatch::NoStoredEntityId => {
                    (AUDIT_SAML_ISSUER_MISMATCH, "no_stored_entity_id")
                }
                IdpIssuerMismatch::AssertionIssuer => {
                    (AUDIT_SAML_ISSUER_MISMATCH, "assertion_issuer")
                }
                IdpIssuerMismatch::ResponseIssuer => {
                    (AUDIT_SAML_ISSUER_MISMATCH, "response_issuer")
                }
                IdpIssuerMismatch::Metadata => (AUDIT_IDENTITY_SOURCE_CHANGED, "metadata"),
            };
            let mut metadata = serde_json::json!({
                "federation_config_id": finding.config_id,
                "reason": reason,
                "refused": finding.refused,
                "idp_entity_id": finding.stored,
                "presented": finding.presented,
            });
            if finding.mismatch == IdpIssuerMismatch::Metadata {
                metadata["changed"] = serde_json::json!(["idp_entity_id"]);
                metadata["applied"] = serde_json::json!(false);
            }
            if let Err(error) = audit_repo
                .append(CreateAuditLogEntry {
                    tenant_id: finding.tenant_id,
                    actor_id: Uuid::nil(),
                    actor_type: ActorType::System,
                    action: action.to_owned(),
                    resource_id: Some(finding.config_id),
                    outcome: if finding.refused {
                        AuditOutcome::Failure
                    } else {
                        AuditOutcome::Success
                    },
                    ip_address: None,
                    metadata: Some(metadata),
                    organization_id: None,
                })
                .await
            {
                tracing::error!(
                    tenant_id = %finding.tenant_id,
                    config_id = %finding.config_id,
                    %error,
                    "a SAML issuer audit row could not be written"
                );
            }
        })
    })
}

/// V-05: where a signed-in link may have its response delivered — this
/// server's ACS, or a URL the operator listed for the provider, compared
/// exactly. A caller-chosen URL would let somebody else's assertion reach the
/// caller and be linked to their account.
#[cfg(feature = "saml")]
fn require_admitted_acs_url<C: Connection + Clone>(
    state: &AppState<C>,
    config: &FederationConfig,
    acs_url: &str,
) -> Result<(), AxiamApiError> {
    if config.extra_acs_urls.iter().any(|url| url == acs_url)
        || super::federation_login::saml_acs_url(state).is_ok_and(|own| own == acs_url)
    {
        return Ok(());
    }
    Err(validation_err(
        "acs_url is neither this server's SAML ACS URL nor one of the provider's extra_acs_urls",
    ))
}

/// `POST /api/v1/federation/saml/authn-request`
///
/// Builds a SAML AuthnRequest for the specified federation config, to link
/// the identity the IdP asserts to the **caller's own** account (U-bundle
/// review L5). Returns the SSO URL, encoded request, and binding type for the
/// caller to initiate the redirect or POST to the IdP.
///
/// `acs_url` is this server's SAML ACS URL or one of the provider's
/// `extra_acs_urls`; any other answers `400` before the step-up is checked.
///
/// Console sign-in only (`403` for a token minted for an OAuth2 client), and
/// the link step-up first. The request asks the IdP to authenticate the user
/// again (`ForceAuthn`), and its ID is recorded, single-use for ten minutes,
/// for the caller: `saml/acs` accepts only a response to it.
#[cfg(feature = "saml")]
#[utoipa::path(
    post,
    path = "/api/v1/federation/saml/authn-request",
    tag = "federation",
    request_body = SamlAuthnRequestRequest,
    responses(
        (status = 200, description = "SAML AuthnRequest built",
         body = SamlAuthnRequestResponse),
        (status = 400, description = "Missing step-up or invalid request"),
        (status = 401, description = "Wrong current password"),
        (status = 403, description = "Not a console sign-in, or the account has no password \
         of its own (`step_up_required` or `step_up_unavailable`): this operation takes no \
         step-up token, `/api/v1/users/me/federation-links/start` does; or \
         `step_up_required` with `reason_code` `second_factor`: the account has a second \
         factor and `factor_proof` is missing"),
        (status = 404, description = "No such provider is available to the caller's tenant, \
         its own or inherited from the organization"),
    ),
    security(("bearer" = []))
)]
pub async fn saml_authn_request<C: Connection + Clone>(
    http_req: HttpRequest,
    ConsoleSignIn(user): ConsoleSignIn,
    state: web::Data<AppState<C>>,
    body: DeferredJson<SamlAuthnRequestRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    super::federation_account_links::refuse_if_managed(&state, &http_req, &user).await?;
    let req = read_or_return!(body).into_inner();

    if req.acs_url.is_empty() {
        return Err(validation_err("acs_url must not be empty"));
    }
    let tenant_id = user.principal_tenant_id;
    // H-138: as at sign-in, a provider inherited from the organization is the
    // tenant's too. Its configuration lives in the tenant that owns it; the
    // request is recorded for the caller's.
    // A provider that does not resolve is answered after the step-up, as ever.
    let resolved =
        super::federation_account_links::resolve_config_for_link(&state, tenant_id, req.config_id)
            .await;
    if let Ok(resolved) = &resolved {
        require_admitted_acs_url(&state, &resolved.config, &req.acs_url)?;
    }
    super::factor_proof::require(
        &state,
        &user,
        super::factor_proof::SentProof {
            current_password: req.current_password.as_deref(),
            step_up_token: None,
            factor_proof: req.factor_proof.as_ref(),
        },
        "link a sign-in provider",
    )
    .await?;
    let resolved = resolved?;
    let owner_tenant_id = resolved.config.tenant_id;

    // QUAL-07: SamlFederationService is now a hoisted AppState singleton.
    let result = state
        .federation
        .saml_federation_service
        .build_authn_request_with(
            owner_tenant_id,
            req.config_id,
            &req.acs_url,
            req.relay_state,
            true,
        )
        .await
        .map_err(axiam_core::error::AxiamError::from)?;
    if let Some(change) = &result.sso_host_change {
        audit_sso_host_change(&state, &http_req, owner_tenant_id, req.config_id, change).await;
    }
    state
        .federation
        .federation_login_state_repo
        .insert(&axiam_core::repository::FederationLoginState {
            state: saml_link_state_key(&result.request_id),
            nonce: String::new(),
            tenant_id,
            federation_config_id: req.config_id,
            redirect_uri: String::new(),
            expires_at: Utc::now() + chrono::Duration::minutes(10),
            request_id: result.request_id.clone(),
            code_verifier: None,
            idp_redirect_uri: Some(req.acs_url.clone()),
            browser_binding_hash: None,
            reauthenticate_after: Some(Utc::now()),
            link_user_id: Some(user.user_id),
            purpose: None,
            step_up_link_id: None,
            lineage_id: None,
        })
        .await?;

    Ok(HttpResponse::Ok().json(SamlAuthnRequestResponse {
        url: result.url,
        saml_request: result.saml_request,
        binding: result.binding,
        relay_state: result.relay_state,
    }))
}

/// `POST /api/v1/federation/saml/acs`
///
/// Links the identity a SAML Response asserts to the **caller's own** account
/// (U-bundle review L5): link-to-caller semantics, as `oidc/callback`.
///
/// Console sign-in only. The response's `InResponseTo` must name a request
/// `saml/authn-request` issued to this caller (single use: the record is
/// spent whether or not the response then verifies, and a record another
/// account started is refused and spent). The response is then verified in
/// full against that request's ID and ACS URL, and the asserted identity is
/// linked to the caller: `409` if it is linked to another account, success
/// without a write if it is already the caller's. Nothing is provisioned and
/// no session is issued, so `newly_provisioned` is always `false`.
#[cfg(feature = "saml")]
#[utoipa::path(
    post,
    path = "/api/v1/federation/saml/acs",
    tag = "federation",
    request_body = SamlAcsRequest,
    responses(
        (status = 200, description = "Identity linked to the caller",
         body = OidcCallbackResponse),
        (status = 401, description = "No request issued to the caller answered, or the \
         response did not verify"),
        (status = 403, description = "Not a console sign-in"),
        (status = 404, description = "The provider is no longer available to the caller's tenant"),
        (status = 409, description = "The asserted identity is linked to another account"),
    ),
    security(("bearer" = []))
)]
pub async fn saml_acs<C: Connection + Clone>(
    ConsoleSignIn(user): ConsoleSignIn,
    state: web::Data<AppState<C>>,
    http_req: HttpRequest,
    body: DeferredJson<SamlAcsRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    super::federation_account_links::refuse_if_managed(&state, &http_req, &user).await?;
    let req = read_or_return!(body).into_inner();

    if req.saml_response.is_empty() {
        return Err(validation_err("saml_response must not be empty"));
    }
    if req.acs_url.is_empty() {
        return Err(validation_err("acs_url must not be empty"));
    }
    let unanswered = || {
        AxiamApiError(AxiamError::AuthenticationFailed {
            reason: "this SAML response answers no request issued to the signed-in account; \
                     start the link again"
                .into(),
        })
    };
    // Unauthenticated, so only a lookup key: the response is verified in full
    // against the request the row records.
    let in_response_to = axiam_federation::saml::peek_in_response_to(&req.saml_response)
        .map_err(AxiamError::from)?
        .filter(|id| !id.is_empty())
        .ok_or_else(unanswered)?;
    let row = super::federation_account_links::consume_link_state(
        &state,
        &http_req,
        &user,
        &saml_link_state_key(&in_response_to),
        Some(req.config_id),
        &[None],
    )
    .await?;
    let acs_url = row.idp_redirect_uri.clone().unwrap_or_default();
    if acs_url != req.acs_url {
        return Err(unanswered());
    }
    // Resolved again (H-138): the provider may have been disabled, or no
    // longer be inherited, since the request was built.
    let config = super::federation_account_links::resolve_config_for_link(
        &state,
        row.tenant_id,
        row.federation_config_id,
    )
    .await?
    .config;
    // Again: the list may have changed since the request was built.
    require_admitted_acs_url(&state, &config, &acs_url)?;
    let verified = state
        .federation
        .saml_federation_service
        .verify_saml_response_for(
            &config,
            &req.saml_response,
            Some(&row.request_id),
            // SECFIX-04 + R1.5/SEC-005: checked against the unsigned
            // `Response@Destination` AND the signed
            // `SubjectConfirmationData@Recipient`.
            Some(&acs_url),
            true,
        )
        .await
        .map_err(AxiamError::from)?;
    // N-027: as the link offer does. The next sign-in would bring another one.
    if verified.transient_name_id {
        return Err(validation_err(
            "the provider sent a transient NameID, which cannot be linked; configure it to \
             send a persistent one",
        ));
    }
    super::federation_login::require_fresh_upstream(
        &config,
        row.reauthenticate_after,
        verified_upstream_auth_time(&config, verified.authn_instant),
    )?;
    let email = verified.email.clone().or_else(|| {
        verified
            .name_id
            .contains('@')
            .then(|| verified.name_id.clone())
    });
    let identity = axiam_core::models::federation_claims::MappedIdentity {
        external_subject: verified.name_id.clone(),
        username: None,
        email,
        email_verified: false,
        display_name: verified.display_name.clone(),
        ..Default::default()
    };
    let (link, _already) = super::federation_account_links::bind_identity(
        &state,
        &http_req,
        row.tenant_id,
        user.user_id,
        &config,
        &identity,
        "saml",
        false,
    )
    .await?;
    Ok(HttpResponse::Ok().json(OidcCallbackResponse {
        user_id: user.user_id,
        federation_link_id: link.id,
        newly_provisioned: false,
        external_account: super::federation_account_links::external_account(
            link.external_email.as_deref(),
            &link.external_subject,
        ),
    }))
}

/// The login-state key of a signed-in SAML link request: the request's ID,
/// namespaced so it can never be a sign-in `state`.
#[cfg(feature = "saml")]
fn saml_link_state_key(request_id: &str) -> String {
    format!("saml-link:{request_id}")
}

/// `GET /api/v1/federation/saml/metadata`
///
/// Generates the SP metadata XML for the specified SAML federation
/// config. Returns XML with content type `application/samlmetadata+xml`.
#[cfg(feature = "saml")]
#[utoipa::path(
    get,
    path = "/api/v1/federation/saml/metadata",
    tag = "federation",
    params(
        ("config_id" = Uuid, Query, description = "SAML federation config ID"),
        ("acs_url" = String, Query, description = "ACS URL for the SP metadata"),
    ),
    responses(
        (status = 200, description = "SP metadata XML",
         content_type = "application/samlmetadata+xml"),
    ),
    security(("bearer" = []))
)]
pub async fn saml_metadata<C: Connection + Clone>(
    user: AuthenticatedUser,
    state: web::Data<AppState<C>>,
    query: web::Query<SamlMetadataQuery>,
) -> Result<HttpResponse, AxiamApiError> {
    if query.acs_url.is_empty() {
        return Err(validation_err("acs_url must not be empty"));
    }

    // #1118: an inherited provider lives in the organization's tenant, and is
    // found by the rule sign-in uses. Anything sign-in does not resolve stays
    // with the caller's own tenant: its disabled providers are described as
    // before, and every other id is a 404.
    use super::federation_login::{resolve_config_for_login, workspace_for_tenant};
    let workspace = workspace_for_tenant(&state, user.tenant_id).await?;
    let owner = match resolve_config_for_login(&state, workspace, query.config_id).await {
        Ok(provider) => provider.config.tenant_id,
        Err(AxiamApiError(AxiamError::AuthenticationFailed { .. })) => user.tenant_id,
        Err(e) => return Err(e),
    };

    // QUAL-07: SamlFederationService is now a hoisted AppState singleton.
    let xml = state
        .federation
        .saml_federation_service
        .generate_sp_metadata(owner, query.config_id, &query.acs_url)
        .await
        .map_err(axiam_core::error::AxiamError::from)?;

    Ok(HttpResponse::Ok()
        .content_type("application/samlmetadata+xml")
        .body(xml))
}

// ---------------------------------------------------------------------------
// First-time SSO — PUBLIC endpoints (D-22)
//
// These four handlers are reachable WITHOUT a valid JWT (listed in
// PUBLIC_PATHS).  They are DISTINCT from the authenticated link-account
// endpoints above (/api/v1/federation/*), which continue to work unchanged.
//
// redirect_uri note: there are two kinds of redirect URI in this flow —
//   1. The IdP callback URL (server-side AXIAM endpoint): hard-coded from
//      the request Host header.  Not stored in the state row.
//   2. The SPA post-login destination: supplied by the caller and stored in
//      the state row so the callback can return it in the response body.
//      The SPA reads this field and routes the user after receiving cookies.
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// AuthSvc type alias (mirrors the one in handlers/auth.rs)
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Request / response DTOs for the public SSO flow
// ---------------------------------------------------------------------------

/// Request body for `POST /api/v1/auth/federation/oidc/start`.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct OidcStartRequest {
    pub org_id: Option<Uuid>,
    pub org_slug: Option<String>,
    pub tenant_id: Option<Uuid>,
    pub tenant_slug: Option<String>,
    pub federation_config_id: Uuid,
    /// SPA post-login destination (stored server-side; returned in callback
    /// response body so the SPA can route after receiving cookies).
    pub redirect_uri: String,
    /// #838 — `true` when the sign-in page is answering a re-authentication
    /// hop (`fresh=1` or `reauth=1` on `/login`): a relying party asked for
    /// `prompt=login`, a `max_age` the current session cannot meet, a step-up,
    /// or a different user.
    ///
    /// The upstream request then asks the provider to authenticate the user
    /// again — `prompt=login` and/or `max_age=0` for OpenID Connect,
    /// `ForceAuthn="true"` for SAML, the provider's own parameter for a
    /// plain-OAuth2 provider that has one — and the callback refuses an
    /// assertion whose authentication instant predates this start. Omitted or
    /// `false`: an ordinary sign-in, exactly as before.
    #[serde(default)]
    pub reauthenticate: bool,
}

/// Response body for `POST /api/v1/auth/federation/oidc/start`.
/// The nonce is intentionally omitted — it stays server-side (T-04-31).
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct OidcStartResponse {
    /// The IdP authorization URL to redirect the user to.
    pub authorize_url: String,
    /// CSRF state value (must be round-tripped through the IdP).
    pub state: String,
    /// Remaining TTL in seconds (10 min = 600).
    pub expires_in_secs: i64,
}

/// Request body for `POST /api/v1/auth/federation/oidc/callback`.
#[derive(Deserialize, utoipa::ToSchema)]
pub struct OidcPublicCallbackRequest {
    pub state: String,
    pub code: String,
    /// The provider id at the end of the callback path the browser came back
    /// to (T-65). Required when the provider has a callback URL of its own.
    #[serde(default)]
    pub callback_config_id: Option<Uuid>,
    /// The `iss` parameter of the provider's answer (RFC 9207), as received.
    /// Required when the provider announces that it sends it.
    #[serde(default)]
    pub iss: Option<String>,
}
axiam_core::redacted_debug!(OidcPublicCallbackRequest);

/// Request body for `POST /api/v1/auth/federation/saml/login`.
#[cfg(feature = "saml")]
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct SamlLoginRequest {
    pub org_id: Option<Uuid>,
    pub org_slug: Option<String>,
    pub tenant_id: Option<Uuid>,
    pub tenant_slug: Option<String>,
    pub federation_config_id: Uuid,
    /// SPA post-login destination (stored server-side).
    pub redirect_uri: String,
    /// #838 — `true` when the sign-in page is answering a re-authentication
    /// hop (`fresh=1` or `reauth=1` on `/login`): a relying party asked for
    /// `prompt=login`, a `max_age` the current session cannot meet, a step-up,
    /// or a different user.
    ///
    /// The upstream request then asks the provider to authenticate the user
    /// again — `prompt=login` and/or `max_age=0` for OpenID Connect,
    /// `ForceAuthn="true"` for SAML, the provider's own parameter for a
    /// plain-OAuth2 provider that has one — and the callback refuses an
    /// assertion whose authentication instant predates this start. Omitted or
    /// `false`: an ordinary sign-in, exactly as before.
    #[serde(default)]
    pub reauthenticate: bool,
}

/// Response body for `POST /api/v1/auth/federation/saml/login`.
#[cfg(feature = "saml")]
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct SamlLoginResponse {
    /// SAML binding URI.
    pub binding: String,
    /// IdP SSO URL to POST to.
    pub sso_url: String,
    /// Base64-encoded SAML AuthnRequest XML.
    pub saml_request_b64: String,
    /// RelayState carries our `state` value through the IdP round-trip.
    pub relay_state: String,
}

/// Request body for `POST /api/v1/auth/federation/saml/acs`.
#[cfg(feature = "saml")]
#[derive(Deserialize, utoipa::ToSchema)]
pub struct SamlAcsPublicRequest {
    pub saml_response_b64: String,
    pub relay_state: String,
}
#[cfg(feature = "saml")]
axiam_core::redacted_debug!(SamlAcsPublicRequest);

/// Returned by both OIDC callback and SAML ACS on success (alongside
/// Set-Cookie headers). The `redirect_uri` field allows the SPA to route
/// the user to the originally requested destination.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct SsoLoginSuccessResponse {
    pub user_id: Uuid,
    pub session_id: Uuid,
    pub expires_in: u64,
    /// SPA destination URL stored during start/login.
    pub redirect_uri: String,
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Generate 32 random bytes encoded as base64url (no padding).
pub(crate) fn random_base64url() -> String {
    use rand::Rng;
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Validate that a `redirect_uri` is a well-formed absolute HTTPS (or HTTP
/// localhost) URL.
///
/// This is the **first, cheap** check, not the whole rule. It answers "is this
/// a URL a browser could be sent to at all", which is worth saying separately
/// because the message a caller gets for `not-a-url` should not be the message
/// they get for `wrong-origin`.
///
/// The rule that decides *where* a browser may be sent is
/// [`federation_login::require_deployment_spa_origin`], and since R-3 every one
/// of the four federated start operations applies it — SAML, Apple, OIDC and
/// OAuth2 alike. The `TODO(T19.14)` that used to sit here proposed a
/// per-`FederationConfig` registered-redirect allowlist instead; that is
/// deliberately **not** what landed. A second list to keep in sync with the
/// deployment-origin rule is a second place to get wrong, and the origin rule
/// already answers the question the allowlist was for. See
/// `claude_dev/remediation-plan-2026-09-04.md` §4.
pub(crate) fn validate_redirect_uri(uri: &str) -> Result<(), AxiamApiError> {
    let parsed = url::Url::parse(uri).map_err(|_| {
        AxiamApiError(AxiamError::Validation {
            message: "redirect_uri is not a valid URL".into(),
        })
    })?;
    let scheme = parsed.scheme();
    let host = parsed.host_str().unwrap_or("");
    let is_localhost = host == "localhost" || host == "127.0.0.1" || host == "::1";
    if scheme == "https" || (scheme == "http" && is_localhost) {
        Ok(())
    } else {
        Err(AxiamApiError(AxiamError::Validation {
            message: "redirect_uri must use HTTPS (or HTTP for localhost)".into(),
        }))
    }
}

/// Fire `login.post_auth` on a federated sign-in (SEC-095).
///
/// # Why this exists
///
/// The reactor gate was wired into `AuthService::login` and nowhere else, so
/// the two public SSO handlers below — SAML ACS and the OIDC callback — issued
/// a full session plus access/refresh tokens without the gate ever being
/// consulted. Nothing in the event registry
/// (`axiam_core::models::reactor::events`) or in `sdks/CONTRACT.md` §22.5
/// scoped `login.post_auth` to password authentication; both describe it as
/// "After credentials verify, before session issuance". An operator who
/// registered the feature's own worked example — an embargoed-region login
/// veto — got a control that "Sign in with Okta" walked straight past.
///
/// It was latent at the time it was found only because
/// `UnavailableReactorTransport` meant no reactor reply could be produced at
/// all. R2.4 merged the lapin transport, so it is live now — closing it before
/// then is why it was closed at all rather than filed against the transport.
///
/// # What it is not
///
/// It is not a second implementation of the verdict logic. The payload and the
/// `ReactorOutcome` match live once, in
/// `AuthService::intercept_login_post_auth`, so all three sign-in paths get a
/// byte-identical payload and a new outcome variant is a compile error at one
/// site rather than a silent no-op at three. This function is only the
/// call-site adapter: it pulls the client IP and user agent off the request —
/// which the SSO handlers did not previously look at, and which a
/// region-based veto needs — and delegates.
///
/// `require_mfa` is refused rather than dropped, because a federated sign-in
/// has no step-up branch to route it into. See
/// `AuthService::intercept_federated_login_post_auth`.
///
/// Not asked about an account this sign-in has just created
/// (`newly_provisioned`): [`sso_new_account_gate`] asked before it existed.
pub(crate) async fn sso_login_post_auth<C: Connection + Clone>(
    state: &web::Data<AppState<C>>,
    http_req: &actix_web::HttpRequest,
    tenant_id: Uuid,
    user: &axiam_core::models::user::User,
    newly_provisioned: bool,
) -> Result<(), AxiamApiError> {
    use crate::extractors::client_info::{client_ip, user_agent};
    // F4 P23W1-04 — the account, before anything else. A federated callback
    // resolves the linked user and never read its status, so suspending an
    // account in AXIAM (by hand, or through SCIM `active: false`) was undone by
    // the next "Sign in with …": the upstream account is not ours to suspend.
    // Every federated sign-in passes through here before a session or a
    // handoff code exists, so this is the one place to ask. The rule is
    // `account_may_be_issued_a_token`, shared with the native ID-token grant
    // and the token exchange: suspended statuses and a running failed-login
    // lockout (#1037) are refused, `PendingVerification` is not, because every
    // federated account holds it for life. The refusal is the sign-in refusal a
    // password login gets, and it is shown only to whoever the identity provider
    // has just authenticated.
    //
    // U-5: that refusal is `invalid credentials`, as a wrong password gets, and
    // the real status goes to the audit trail — never to the caller.
    state
        .auth_service
        .admit_federated_account(user, "federation", client_ip(http_req).as_deref())
        .await
        .map_err(AxiamApiError)?;
    if newly_provisioned {
        return Ok(());
    }
    state
        .auth_service
        .intercept_federated_login_post_auth(
            tenant_id,
            // Nil for the same reason `create_session_and_tokens` is called
            // with a nil org below — see the T19.15 TODO at each call site.
            Uuid::nil(),
            user,
            client_ip(http_req).as_deref(),
            user_agent(http_req).as_deref(),
        )
        .await
        .map_err(AxiamApiError)
}

/// What the reactors are asked before a federated callback creates the account
/// of a first sign-in (PC-1, H-153): `user.pre_create`, then `login.post_auth`
/// with the payload [`sso_login_post_auth`] sends for an account that existed.
pub(crate) fn sso_new_account_gate<C: Connection + Clone>(
    state: &web::Data<AppState<C>>,
    http_req: &actix_web::HttpRequest,
) -> axiam_auth::new_account::NewAccountGate {
    use crate::extractors::client_info::{client_ip, user_agent};
    state
        .auth_service
        .new_account_gate(Uuid::nil(), client_ip(http_req), user_agent(http_req))
}

/// Bound an upstream identity provider's authentication instant by the moment
/// AXIAM verified its assertion, and say so when the provider is well ahead of
/// us (T23.1.2, D-10).
///
/// Called at every callback that has just verified an assertion, before the
/// instant is used for anything — recorded on a session, or carried across the
/// 60-second handoff hop on the handoff row. `idp` is the provider's display
/// name, so the log line names the system whose clock is wrong.
///
/// The result is `min(upstream, verified_at)`; an absent instant stays absent
/// and the session falls back to the verification moment, as before. An
/// instant ahead of `verified_at` by more than the federation path's existing
/// clock-skew allowance ([`axiam_federation::oidc::CLOCK_SKEW_LEEWAY_SECS`])
/// is also logged at `warn`. A few seconds of skew is ordinary and clamped
/// silently.
pub(crate) fn verified_upstream_auth_time(
    config: &FederationConfig,
    upstream: Option<DateTime<Utc>>,
) -> Option<DateTime<Utc>> {
    bound_upstream_auth_time(&config.provider, config.id, upstream, Utc::now())
}

/// [`verified_upstream_auth_time`] with the verification instant supplied, so
/// the bound and the log line are testable against fixed instants.
fn bound_upstream_auth_time(
    idp: &str,
    config_id: Uuid,
    upstream: Option<DateTime<Utc>>,
    verified_at: DateTime<Utc>,
) -> Option<DateTime<Utc>> {
    if let Some(ahead) = AuthenticationEvidence::upstream_ahead_by(upstream, verified_at)
        && ahead > chrono::Duration::seconds(axiam_federation::oidc::CLOCK_SKEW_LEEWAY_SECS as i64)
    {
        tracing::warn!(
            idp = %idp,
            federation_config_id = %config_id,
            ahead_by_secs = ahead.num_seconds(),
            allowance_secs = axiam_federation::oidc::CLOCK_SKEW_LEEWAY_SECS,
            "identity provider asserted an authentication instant in AXIAM's future; \
             recording the verification instant instead"
        );
    }
    upstream.map(|t| t.min(verified_at))
}

/// Issue a session for a federated sign-in and return the `Set-Cookie`
/// response.
///
/// Factored out because three public paths end this way — the OIDC callback,
/// the OAuth2 callback and the handoff exchange — and a fourth copy is how one
/// of them ends up with a differently-scoped cookie or a missing CSRF header.
///
/// It deliberately does **not** fire `login.post_auth`. That gate belongs where
/// the credentials were verified, which for the handoff path is minutes earlier
/// and on a different request; firing it here as well would ask a reactor to
/// adjudicate one sign-in twice.
///
/// `upstream_auth_time` is what the identity provider said about *when* it
/// authenticated the user (X7.2, plan §4.3): OIDC's `auth_time`, SAML's
/// `AuthnInstant`, or the instant carried across a handoff hop. `None` — a
/// provider that said nothing — falls back to this moment, which is when
/// AXIAM verified the assertion. It is never simply "now", because a provider
/// replaying an SSO session it established this morning would otherwise have
/// that login recorded as having happened just now, and every freshness
/// answer downstream would inherit the overstatement. Nor is it ever *later*
/// than now: an instant the provider dates in AXIAM's future is recorded as
/// the verification moment (T23.1.2, D-10; see [`verified_upstream_auth_time`]).
pub(crate) async fn issue_sso_session<C: Connection + Clone>(
    state: &web::Data<AppState<C>>,
    tenant_id: Uuid,
    user: &axiam_core::models::user::User,
    spa_redirect_uri: String,
    upstream_auth_time: Option<chrono::DateTime<chrono::Utc>>,
) -> Result<HttpResponse, AxiamApiError> {
    // R-3: checked again here, not only at login start — the same reason
    // `mint_handoff_and_redirect` re-checks. This is the single point every
    // OIDC and OAuth2 sign-in passes through, and a `federation_login_state`
    // row written by an older binary, before the start-path check existed, must
    // not be honoured by this one. It costs one URL parse per federated login.
    super::federation_login::require_deployment_spa_origin(state, &spa_redirect_uri)?;

    // TODO(T19.15): resolve real org_id from the tenant instead of Uuid::nil().
    // SSO-provisioned access tokens currently carry an empty org_id claim.
    let auth_out = state
        .auth_service
        .create_session_and_tokens(
            user.id,
            tenant_id,
            Uuid::nil(),
            None,
            None,
            // X7.2 — `fed` and nothing else: AXIAM verified an assertion, and
            // what the provider did to produce it is the provider's claim, not
            // AXIAM's evidence. Mapping an upstream `amr` into this list is
            // the honour lane's business (plan §4.4) and is deliberately not
            // done here, where it would be indistinguishable from evidence
            // AXIAM gathered itself.
            // T23.1.2, D-10 — `min(upstream, now)`: the provider's clock is not
            // ours, and an authentication it dates in AXIAM's future is
            // recorded as having happened when AXIAM verified it. The
            // callbacks have already clamped (and logged) at the moment of
            // verification; this is the same bound at the point of record, and
            // the only one a handoff redemption — a minute after the assertion
            // — would otherwise lack.
            AuthenticationEvidence::upstream(upstream_auth_time, Utc::now(), vec![Amr::Fed]),
            // SR10-1: no AXIAM credential was verified here — the upstream
            // provider's assertion was — so there is no version to carry. The
            // account's status is still re-read after the session commits.
            None,
        )
        .await?;

    let csrf_token = crate::middleware::csrf::generate_csrf_token();
    let user_detail = state
        .user_repo
        .get_by_id(tenant_id, user.id)
        .await
        .map_err(|_| AxiamError::AuthenticationFailed {
            reason: "user not found after federation login".into(),
        })?;

    let mut response = HttpResponse::Ok();
    // W3 (plan §4.0): the OP browser session. A federated sign-in is a
    // browser sign-in like any other, and a user who arrived through an
    // upstream identity provider must be able to complete
    // `/oauth2/authorize`'s login hop afterwards — otherwise the hop would
    // work for password and passkey users and silently not for federated
    // ones, which is a difference nobody would think to look for.
    //
    // T23.1.8 (D-11): one copy per path `op_session_cookies` names for the
    // tenant the session was just created in — the same rule, for the same
    // reason, on the per-tenant issuer path too.
    for cookie in crate::middleware::csrf::op_session_cookies(
        &auth_out.browser_session_token,
        auth_out.refresh_expires_in,
        tenant_id,
        &state.auth_config,
    ) {
        response.cookie_0_18(cookie);
    }
    Ok(response
        .cookie_0_18(crate::middleware::csrf::access_cookie(
            &auth_out.access_token,
            auth_out.expires_in,
            state.auth_config.cookie_secure,
        ))
        .cookie_0_18(crate::middleware::csrf::refresh_cookie(
            &auth_out.refresh_token,
            auth_out.refresh_expires_in,
            state.auth_config.cookie_secure,
        ))
        .cookie_0_18(crate::middleware::csrf::csrf_cookie(
            &csrf_token,
            // Session lifetime, not access-token lifetime — see the note in
            // `handlers::auth`'s login response.
            auth_out.refresh_expires_in,
            state.auth_config.cookie_secure,
        ))
        // See the matching comment on handlers/auth.rs's login handler —
        // non-browser SDKs capture the CSRF token from this header (the same
        // value already exposed via the non-httpOnly cookie above).
        .insert_header((crate::middleware::csrf::HEADER_CSRF, csrf_token.clone()))
        .json(SsoLoginSuccessResponse {
            user_id: user_detail.id,
            session_id: auth_out.session_id,
            expires_in: auth_out.expires_in,
            redirect_uri: spa_redirect_uri,
        }))
}

/// What a public (unauthenticated) federated login start names.
struct PublicLogin<'a> {
    redirect_uri: &'a str,
    org_id: Option<Uuid>,
    org_slug: Option<&'a str>,
    tenant_id: Option<Uuid>,
    tenant_slug: Option<&'a str>,
    federation_config_id: Uuid,
}

/// The first steps of `oidc_start_public` and `saml_login_public`, in their
/// order: the redirect URI is validated, the workspace resolved (`401` on a
/// slug miss, deliberately, so the endpoint does not enumerate organizations or
/// tenants — D-22), then the provider, which must use `protocol` (named
/// `protocol_label` in the refusal).
///
/// Resolution honours org→tenant inheritance, so a tenant can start a login
/// through a provider its organization configured. The user and the link are
/// still created in the workspace's tenant — see `handle_callback_for`.
async fn resolve_public_login<C: Connection + Clone>(
    app_state: &AppState<C>,
    login: PublicLogin<'_>,
    protocol: FederationProtocol,
    protocol_label: &str,
) -> Result<
    (
        super::federation_login::Workspace,
        super::federation_login::EffectiveProvider,
    ),
    AxiamApiError,
> {
    use super::federation_login::{resolve_config_for_login, resolve_workspace};

    if login.redirect_uri.is_empty() {
        return Err(validation_err("redirect_uri must not be empty"));
    }
    validate_redirect_uri(login.redirect_uri)?;

    let workspace = resolve_workspace(
        app_state,
        login.org_id,
        login.org_slug,
        login.tenant_id,
        login.tenant_slug,
    )
    .await
    .map_err(super::federation_login::workspace_error)?;

    let resolved =
        resolve_config_for_login(app_state, workspace, login.federation_config_id).await?;
    if resolved.config.protocol != protocol {
        return Err(validation_err(format!(
            "this provider does not use the {protocol_label} protocol; \
             start the flow at the endpoint its protocol names",
        )));
    }
    Ok((workspace, resolved))
}

// ---------------------------------------------------------------------------
// POST /api/v1/auth/federation/oidc/start  (public)
// ---------------------------------------------------------------------------

/// `POST /api/v1/auth/federation/oidc/start`
///
/// Generates a server-side state+nonce pair, persists it in
/// `federation_login_state` (10-min TTL), and returns the IdP authorization
/// URL.  No JWT required — this is the first step of first-time SSO (D-22).
#[utoipa::path(
    post,
    path = "/api/v1/auth/federation/oidc/start",
    tag = "federation-sso",
    request_body = OidcStartRequest,
    responses(
        (status = 200, description = "OIDC start: authorize URL returned",
         body = OidcStartResponse),
        (status = 401, description = "Unknown org/tenant slug"),
        (status = 400, description = "Validation error"),
    )
)]
#[allow(clippy::too_many_arguments)]
pub async fn oidc_start_public<C: Connection + Clone>(
    // Named `app_state` (not `state`) — this handler already has a local
    // `state` variable (the OAuth2 CSRF state value).
    app_state: web::Data<AppState<C>>,
    http_req: HttpRequest,
    body: web::Json<OidcStartRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    use super::federation_login::{
        browser_binding_for_start, idp_redirect_uri_for, oidc_service,
        require_deployment_spa_origin,
    };

    let b = body.into_inner();

    // 401 on a slug miss, deliberately, so the endpoint does not enumerate
    // organizations or tenants (D-22).
    // Resolution honours org→tenant inheritance, so a tenant can start a login
    // through a provider its organization configured. The user and the link are
    // still created in `workspace.tenant_id` — see `handle_callback_for`.
    let (workspace, resolved) = resolve_public_login(
        &app_state,
        PublicLogin {
            redirect_uri: &b.redirect_uri,
            org_id: b.org_id,
            org_slug: b.org_slug.as_deref(),
            tenant_id: b.tenant_id,
            tenant_slug: b.tenant_slug.as_deref(),
            federation_config_id: b.federation_config_id,
        },
        FederationProtocol::OidcConnect,
        "OpenID Connect",
    )
    .await?;

    // R-3: the same deployment-origin rule the SAML and Apple paths apply.
    //
    // Until now this path relied on the provider's own registered-redirect
    // check, which does see this URI and does compare it — but that backstop is
    // only ever as strict as each provider's registration hygiene, and several
    // accept wildcard or prefix registrations. It is also a control AXIAM does
    // not own: nothing here can tell whether it was configured well. The rule
    // the server *does* own should be uniform across all four start operations,
    // and the provider's check remains as a second, independent layer.
    //
    // Placed after workspace and config resolution so that an unknown slug
    // still answers the uniform 401 rather than being told which check it
    // failed (D-22).
    require_deployment_spa_origin(&app_state, &b.redirect_uri)?;

    // Generate server-side state + nonce (256 bits each).
    let state = random_base64url();
    let nonce = random_base64url();
    let expires_at = chrono::Utc::now() + chrono::Duration::minutes(10);

    // PKCE is opt-in on this path (the server-side nonce already binds the
    // code), so a config written before the column existed behaves unchanged.
    let pkce = resolved
        .config
        .pkce_required()
        .then(axiam_federation::pkce::generate);

    // Apple posts its response cross-site instead of redirecting the browser,
    // so the URI it is given is an AXIAM server endpoint rather than the SPA
    // route. The value is stored because the token exchange must echo the exact
    // string the authorize request carried.
    let (idp_redirect_uri, stored_idp_redirect_uri) =
        idp_redirect_uri_for(&app_state, &resolved.config, &b.redirect_uri)?;

    let service = oidc_service(&app_state)?;

    let auth_url = service
        .build_authorization_url_for(
            &resolved.config,
            &idp_redirect_uri,
            &state,
            &nonce,
            pkce.as_ref().map(|p| p.challenge.as_str()),
            b.reauthenticate,
        )
        .await
        .map_err(axiam_core::error::AxiamError::from)?;

    // #837 — bind the sign-in to this browser; see `browser_binding_for_start`.
    let binding = browser_binding_for_start(&http_req, app_state.auth_config.cookie_secure);

    // Persist the state row (single-use, 10-min TTL).
    app_state
        .federation
        .federation_login_state_repo
        .insert(&axiam_core::repository::FederationLoginState {
            state: state.clone(),
            nonce,
            tenant_id: workspace.tenant_id,
            federation_config_id: b.federation_config_id,
            redirect_uri: b.redirect_uri,
            expires_at,
            request_id: String::new(), // OIDC — no request ID
            code_verifier: pkce.map(|p| p.verifier),
            idp_redirect_uri: stored_idp_redirect_uri,
            browser_binding_hash: Some(binding.hash),
            // #838 — the start moment, so an `auth_time` from before it is
            // recognisably an upstream session that was reused.
            reauthenticate_after: b.reauthenticate.then(chrono::Utc::now),
            link_user_id: None,
            purpose: None,
            step_up_link_id: None,
            lineage_id: None,
        })
        .await?;

    Ok(HttpResponse::Ok()
        .cookie_0_18(binding.cookie)
        .json(OidcStartResponse {
            authorize_url: auth_url.url,
            state,
            expires_in_secs: 600,
        }))
}

// ---------------------------------------------------------------------------
// POST /api/v1/auth/federation/oidc/callback  (public)
// ---------------------------------------------------------------------------

/// `POST /api/v1/auth/federation/oidc/callback`
///
/// Consumes the state row (single-use), runs the verified OIDC flow from
/// plan 04-02 (nonce from DB — not caller-supplied), provisions or links the
/// user, and returns Set-Cookie response (no token in body).
#[utoipa::path(
    post,
    path = "/api/v1/auth/federation/oidc/callback",
    tag = "federation-sso",
    request_body = OidcPublicCallbackRequest,
    responses(
        (status = 200, description = "OIDC callback: cookies set",
         body = SsoLoginSuccessResponse),
        (status = 401, description = "State not found or expired"),
        (status = 409, description = "The address already has an account that is not linked to \
         this provider; `link_offer`, when present, offers to link it",
         body = LinkOfferConflictResponse),
        (status = 503, description = "`service_unavailable`: the first sign-in creates the account, and the password-hash gate gave no permit within the bounded wait. Start the sign-in again later"),
    )
)]
#[allow(clippy::too_many_arguments)]
pub async fn oidc_callback_public<C: Connection + Clone>(
    http_req: actix_web::HttpRequest,
    state: web::Data<AppState<C>>,
    body: web::Json<OidcPublicCallbackRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    use super::federation_callback::{ProviderAnswer, check_provider_answer};
    use super::federation_login::{
        consume_login_state, oidc_service, require_browser_binding, require_fresh_upstream,
        resolve_config_for_login, workspace_for_tenant,
    };

    let b = body.into_inner();

    if b.state.is_empty() {
        return Err(validation_err("state must not be empty"));
    }
    if b.code.is_empty() {
        return Err(validation_err("code must not be empty"));
    }

    // Then atomically consume the state row (single-use; expired → None → 401).
    check_provider_answer(
        &state,
        &http_req,
        &b.state,
        ProviderAnswer {
            callback_config_id: b.callback_config_id,
            iss: b.iss.as_deref(),
        },
    )
    .await?;
    let login_state = consume_login_state(&state, &b.state).await?;
    crate::handlers::auth::attribute_sign_in_tenant(&state, &http_req, login_state.tenant_id).await;
    // #837 — before the code is redeemed: this browser must be the one that
    // started the sign-in.
    require_browser_binding(
        &http_req,
        state.auth_config.cookie_secure,
        login_state.browser_binding_hash.as_deref(),
    )?;

    let tenant_id = login_state.tenant_id;
    // Nonce comes from the state row — NOT from the HTTP body (T-04-30).
    let expected_nonce = login_state.nonce.clone();
    let spa_redirect_uri = login_state.redirect_uri.clone();

    // Re-resolved rather than loaded by id alone: the config may be inherited
    // from the organization, and the same visibility rules that let the login
    // start must decide whether it may finish.
    let workspace = workspace_for_tenant(&state, tenant_id).await?;
    let resolved =
        resolve_config_for_login(&state, workspace, login_state.federation_config_id).await?;

    let service = oidc_service(&state)?;

    let callback_result = match service
        .handle_callback_for(
            &resolved.config,
            tenant_id,
            &b.code,
            // The exact string the authorize request carried. For every
            // provider but Apple that is the SPA redirect_uri; for Apple it is
            // the server form-post endpoint, recorded at start time.
            login_state.token_exchange_redirect_uri(),
            &expected_nonce,
            login_state.code_verifier.as_deref(),
            None,
            &sso_new_account_gate(&state, &http_req),
        )
        .await
    {
        Ok(result) => result,
        Err(e) => {
            return refuse_with_offer(&state, &http_req, &login_state, e, Door::Json).await;
        }
    };

    let callback_upstream_auth_time =
        verified_upstream_auth_time(&resolved.config, callback_result.upstream_auth_time);
    // #838 — a re-authentication hop must not be answered by an upstream
    // session older than the sign-in itself.
    let callback_upstream_auth_time = require_fresh_upstream(
        &resolved.config,
        login_state.reauthenticate_after,
        callback_upstream_auth_time,
    )?;
    let newly_provisioned = callback_result.newly_provisioned;
    let user = callback_result.user;

    // SEC-095: `login.post_auth` fires here too, not only on the password
    // path. The IdP has just verified the credentials and no session exists
    // yet, which is exactly the contract the event's registry entry states —
    // "After credentials verify, before session issuance". Before this, a
    // reactor registered to veto logins (the feature's own worked example is
    // an embargoed-region veto) was bypassed by clicking "Sign in with Okta".
    sso_login_post_auth(&state, &http_req, tenant_id, &user, newly_provisioned).await?;

    issue_sso_session(
        &state,
        tenant_id,
        &user,
        spa_redirect_uri,
        callback_upstream_auth_time,
    )
    .await
}

// ---------------------------------------------------------------------------
// POST /api/v1/auth/federation/saml/login  (public)
// ---------------------------------------------------------------------------

/// `POST /api/v1/auth/federation/saml/login`
///
/// Builds a SAML AuthnRequest, persists state, and returns the POST-binding
/// payload for the client to submit to the IdP.
#[cfg(feature = "saml")]
#[utoipa::path(
    post,
    path = "/api/v1/auth/federation/saml/login",
    tag = "federation-sso",
    request_body = SamlLoginRequest,
    responses(
        (status = 200, description = "SAML login: AuthnRequest payload",
         body = SamlLoginResponse),
        (status = 401, description = "Unknown org/tenant slug"),
        (status = 400, description = "Validation error"),
    )
)]
#[allow(clippy::too_many_arguments)]
pub async fn saml_login_public<C: Connection + Clone>(
    // Named `app_state` (not `state`) — this handler already has a local
    // `state` variable (the RelayState CSRF value).
    app_state: web::Data<AppState<C>>,
    http_req: HttpRequest,
    body: web::Json<SamlLoginRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    use super::federation_login::{
        browser_binding_for_start, require_deployment_spa_origin, saml_acs_url,
    };

    let b = body.into_inner();

    // 401 on a slug miss (mirrors Phase 1 login and `oidc_start_public`).
    let (workspace, resolved) = resolve_public_login(
        &app_state,
        PublicLogin {
            redirect_uri: &b.redirect_uri,
            org_id: b.org_id,
            org_slug: b.org_slug.as_deref(),
            tenant_id: b.tenant_id,
            tenant_slug: b.tenant_slug.as_deref(),
            federation_config_id: b.federation_config_id,
        },
        FederationProtocol::Saml,
        "SAML",
    )
    .await?;

    // Generate state (SAML uses RelayState; nonce is unused for SAML).
    let state = random_base64url();
    let expires_at = chrono::Utc::now() + chrono::Duration::minutes(10);

    // The AuthnRequest now names this deployment's real ACS URL — the
    // form-encoded one an IdP can actually post to. It was previously empty,
    // which is why `handle_saml_response` had no Recipient value to compare.
    // A SAML IdP posts its assertion to AXIAM's ACS — the URL built on the next
    // line — and never sees `redirect_uri`, so its own registered-redirect
    // allowlist cannot reject an attacker's host. This check is the only one
    // there is; see `require_deployment_spa_origin`. It runs after the
    // workspace and config have resolved so that an unknown slug still answers
    // the uniform 401 rather than being told which check it failed.
    require_deployment_spa_origin(&app_state, &b.redirect_uri)?;

    let acs_url = saml_acs_url(&app_state)?;

    // QUAL-07: SamlFederationService is now a hoisted AppState singleton.
    // Pass state as RelayState so the IdP echoes it back in the SAML response.
    let result = app_state
        .federation
        .saml_federation_service
        .build_authn_request_with(
            resolved.config.tenant_id,
            b.federation_config_id,
            &acs_url,
            Some(state.clone()),
            // #838 — `ForceAuthn="true"` on a re-authentication hop.
            b.reauthenticate,
        )
        .await
        .map_err(axiam_core::error::AxiamError::from)?;
    if let Some(change) = &result.sso_host_change {
        audit_sso_host_change(
            &app_state,
            &http_req,
            resolved.config.tenant_id,
            b.federation_config_id,
            change,
        )
        .await;
    }

    // #837 — bind the sign-in to this browser; see `browser_binding_for_start`.
    let binding = browser_binding_for_start(&http_req, app_state.auth_config.cookie_secure);

    // Persist state row (nonce = "" for SAML — unused but required by schema).
    // Store the AuthnRequest ID for InResponseTo verification (SEC-005/REQ-14 AC-5).
    app_state
        .federation
        .federation_login_state_repo
        .insert(&axiam_core::repository::FederationLoginState {
            state: state.clone(),
            nonce: String::new(),
            tenant_id: workspace.tenant_id,
            federation_config_id: b.federation_config_id,
            redirect_uri: b.redirect_uri,
            expires_at,
            request_id: result.request_id.clone(),
            code_verifier: None,
            idp_redirect_uri: Some(acs_url),
            browser_binding_hash: Some(binding.hash),
            reauthenticate_after: b.reauthenticate.then(chrono::Utc::now),
            link_user_id: None,
            purpose: None,
            step_up_link_id: None,
            lineage_id: None,
        })
        .await?;

    Ok(HttpResponse::Ok()
        .cookie_0_18(binding.cookie)
        .json(SamlLoginResponse {
            binding: result.binding,
            sso_url: result.url,
            saml_request_b64: result.saml_request,
            relay_state: state,
        }))
}

// ---------------------------------------------------------------------------
// POST /api/v1/auth/federation/saml/acs  (public)
// ---------------------------------------------------------------------------

/// `POST /api/v1/auth/federation/saml/acs`
///
/// Assertion Consumer Service endpoint for first-time SSO.  Consumes the
/// RelayState (maps to our state row), runs the verified SAML flow from
/// plan 04-03, provisions or links the user, and returns Set-Cookie response.
#[cfg(feature = "saml")]
#[utoipa::path(
    post,
    path = "/api/v1/auth/federation/saml/acs",
    tag = "federation-sso",
    request_body = SamlAcsPublicRequest,
    responses(
        (status = 200, description = "SAML ACS: cookies set",
         body = SsoLoginSuccessResponse),
        (status = 401, description = "State not found or expired"),
        (status = 409, description = "The address already has an account that is not linked to \
         this provider; `link_offer`, when present, offers to link it",
         body = LinkOfferConflictResponse),
    )
)]
#[allow(clippy::too_many_arguments)]
pub async fn saml_acs_public<C: Connection + Clone>(
    http_req: actix_web::HttpRequest,
    state: web::Data<AppState<C>>,
    body: web::Json<SamlAcsPublicRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    use super::federation_login::{
        consume_login_state, require_browser_binding, require_fresh_upstream,
        resolve_config_for_login, workspace_for_tenant,
    };

    let b = body.into_inner();

    if b.relay_state.is_empty() {
        return Err(validation_err("relay_state must not be empty"));
    }
    if b.saml_response_b64.is_empty() {
        return Err(validation_err("saml_response_b64 must not be empty"));
    }

    // Atomically consume the state row (single-use; expired → 401).
    let login_state = consume_login_state(&state, &b.relay_state).await?;
    crate::handlers::auth::attribute_sign_in_tenant(&state, &http_req, login_state.tenant_id).await;
    // #837 — as `oidc_callback_public`: before the assertion is used.
    require_browser_binding(
        &http_req,
        state.auth_config.cookie_secure,
        login_state.browser_binding_hash.as_deref(),
    )?;

    let tenant_id = login_state.tenant_id;
    let spa_redirect_uri = login_state.redirect_uri.clone();

    // Re-resolved rather than loaded by id alone, exactly as
    // `oidc_callback_public` does: an organization-level config with
    // `allow_tenant_inheritance` is not found by a `get_by_id` scoped to the
    // requesting tenant, so a login that *started* would fail here. The same
    // visibility rules that let it start decide whether it may finish.
    let workspace = workspace_for_tenant(&state, tenant_id).await?;
    let resolved =
        resolve_config_for_login(&state, workspace, login_state.federation_config_id).await?;

    // QUAL-07: SamlFederationService is now a hoisted AppState singleton.
    // Run the verified SAML flow (04-03): signature verify + replay check.
    let callback_result = match state
        .federation
        .saml_federation_service
        .handle_saml_response_for(
            &resolved.config,
            tenant_id,
            &b.saml_response_b64,
            Some(&b.relay_state),
            // Pass stored request_id for InResponseTo check (SEC-005/REQ-14 AC-5).
            Some(login_state.request_id.as_str()),
            // Destination / SubjectConfirmationData@Recipient check: the ACS URL
            // this deployment publishes is now recorded on the state row
            // (`idp_redirect_uri`), so a row written after that change is
            // checked against it. A row written before carries `None`, which
            // preserves the previous behaviour — the bearer
            // `<SubjectConfirmationData>` is still REQUIRED and its
            // `@NotOnOrAfter`/`@InResponseTo` are still validated; only the
            // `@Recipient` *value* comparison is skipped there. SEC-005
            // residual SAML-01 in claude_dev/security-audit.md §7.
            login_state.idp_redirect_uri.as_deref(),
            // require_in_response_to has no effect when expected_request_id is
            // Some (this path already enforces presence-and-equality above) —
            // pass false for clarity.
            false,
            &sso_new_account_gate(&state, &http_req),
        )
        .await
    {
        Ok(result) => result,
        Err(e) => {
            return refuse_with_offer(&state, &http_req, &login_state, e, Door::Json).await;
        }
    };

    let callback_upstream_auth_time =
        verified_upstream_auth_time(&resolved.config, callback_result.upstream_auth_time);
    // #838 — `ForceAuthn` was asked for; `AuthnInstant` must show it happened.
    let callback_upstream_auth_time = require_fresh_upstream(
        &resolved.config,
        login_state.reauthenticate_after,
        callback_upstream_auth_time,
    )?;
    let newly_provisioned = callback_result.newly_provisioned;
    let user = callback_result.user;

    // SEC-095 — see the identical call in `oidc_callback_public`.
    sso_login_post_auth(&state, &http_req, tenant_id, &user, newly_provisioned).await?;

    issue_sso_session(
        &state,
        tenant_id,
        &user,
        spa_redirect_uri,
        callback_upstream_auth_time,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    /// In-memory `MakeWriter`, as in `config::rate_limit`'s tests: assert on
    /// what a real subscriber would print.
    #[derive(Clone)]
    struct BufWriter(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for BufWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for BufWriter {
        type Writer = BufWriter;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    /// Runs the bound under a capturing subscriber and returns what it logged
    /// alongside what it returned.
    fn bound_and_logged(
        upstream: Option<DateTime<Utc>>,
        verified_at: DateTime<Utc>,
    ) -> (Option<DateTime<Utc>>, String) {
        let buf = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .with_writer(BufWriter(buf.clone()))
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .finish();
        let bounded = tracing::subscriber::with_default(subscriber, || {
            bound_upstream_auth_time("Okta", Uuid::nil(), upstream, verified_at)
        });
        let out = String::from_utf8(buf.lock().unwrap().clone()).expect("utf-8");
        (bounded, out)
    }

    /// D-10: a far-future instant is replaced by the verification instant, and
    /// the log line names the provider.
    #[test]
    fn a_far_future_instant_is_bounded_and_warned_with_the_idp_named() {
        let verified_at = Utc::now();
        let far = verified_at + chrono::Duration::days(30);
        let (bounded, log) = bound_and_logged(Some(far), verified_at);
        assert_eq!(bounded, Some(verified_at));
        assert!(log.contains("WARN"), "must warn: {log}");
        assert!(log.contains("Okta"), "must name the IdP: {log}");
    }

    /// A past instant is kept as asserted, silently.
    #[test]
    fn a_past_instant_is_kept_and_not_warned() {
        let verified_at = Utc::now();
        let past = verified_at - chrono::Duration::hours(9);
        let (bounded, log) = bound_and_logged(Some(past), verified_at);
        assert_eq!(bounded, Some(past));
        assert!(log.is_empty(), "no log expected: {log}");
    }

    /// Inside the existing skew allowance the instant is clamped with no warn;
    /// at exactly the allowance still none; one second beyond it warns.
    #[test]
    fn an_instant_within_the_skew_allowance_is_clamped_without_a_warning() {
        let verified_at = Utc::now();
        let allowance = axiam_federation::oidc::CLOCK_SKEW_LEEWAY_SECS as i64;

        for ahead in [1, allowance / 2, allowance] {
            let upstream = verified_at + chrono::Duration::seconds(ahead);
            let (bounded, log) = bound_and_logged(Some(upstream), verified_at);
            assert_eq!(bounded, Some(verified_at), "{ahead}s ahead is clamped");
            assert!(log.is_empty(), "{ahead}s ahead must not warn: {log}");
        }

        let beyond = verified_at + chrono::Duration::seconds(allowance + 1);
        let (bounded, log) = bound_and_logged(Some(beyond), verified_at);
        assert_eq!(bounded, Some(verified_at));
        assert!(log.contains("WARN"), "one second past the allowance: {log}");
    }

    /// An absent instant stays absent: the session's fallback is the
    /// verification moment, as before, and nothing is logged.
    #[test]
    fn an_absent_instant_stays_absent() {
        let (bounded, log) = bound_and_logged(None, Utc::now());
        assert_eq!(bounded, None);
        assert!(log.is_empty(), "{log}");
    }
}
