//! SAML Service Provider federation service.
//!
//! Handles SAML 2.0 SP-initiated SSO: building AuthnRequests, parsing
//! SAML Responses, extracting assertions, and provisioning or linking
//! local users to external IdP identities via SAML NameIDs.

use std::collections::HashMap;
use std::future::Future;
use std::io::Write;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axiam_auth::new_account::NewAccountGate;
use axiam_core::error::AxiamError;
use axiam_core::models::federation::{
    FederationConfig, FederationProtocol, MAX_IDP_ENTITY_ID_BYTES,
};
use axiam_core::models::federation_claims::{MappedIdentity, map_identity};
use axiam_core::models::tenant::SharedTenantAdmission;
use axiam_core::models::user::PLACEHOLDER_EMAIL_DOMAIN;
use axiam_core::repository::{
    AssertionReplayRepository, FederationConfigRepository, FederationLinkRepository, UserRepository,
};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use chrono::{self, Utc};
use flate2::Compression;
use flate2::write::DeflateEncoder;
use samael::metadata::{HTTP_POST_BINDING, HTTP_REDIRECT_BINDING};
use samael::schema::{AuthnRequest, Issuer, NameIdPolicy};
use samael::traits::ToXml;
use serde::Serialize;
use tokio::sync::Semaphore;
use tracing::{info, warn};
use uuid::Uuid;

use crate::error::FederationError;
use crate::oidc::{FederationCallbackResult, unmapped_username};
use crate::provisioning::{NewAccount, Provisioning};
use crate::saml_gate::CryptoGate;
use crate::saml_idp::request::{
    ALLOWED_XML_SIGNATURE_ALGORITHMS, RequestError, admit_document, receiver_parser_options,
    signature_transforms_admitted, sole_algorithm,
};
use crate::saml_metadata::{
    MetadataFetcher, ResolvedIdpMetadata, SamlMetadataCache, SsoHostChange,
    guarded_metadata_fetcher, parse_idp_metadata_off_worker,
};

/// SAML success status URI.
const SAML_STATUS_SUCCESS: &str = "urn:oasis:names:tc:SAML:2.0:status:Success";

/// Transient NameID format URI.
const NAMEID_FORMAT_TRANSIENT: &str = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient";

/// Persistent NameID format URI.
const NAMEID_FORMAT_PERSISTENT: &str = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent";

/// SAML 2.0 "bearer" subject-confirmation method URI.
///
/// The Web-Browser-SSO profile (§4.1.4.2) REQUIRES the assertion to carry at
/// least one `<SubjectConfirmation>` with exactly this `Method`; everything the
/// SP is entitled to trust about *who* the assertion was minted for hangs off
/// that confirmation's `<SubjectConfirmationData>`.
const SUBJECT_CONFIRMATION_METHOD_BEARER: &str = "urn:oasis:names:tc:SAML:2.0:cm:bearer";

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

/// Parsed IdP metadata extracted from SAML metadata XML.
#[derive(Debug, Clone)]
pub struct IdpMetadata {
    /// The IdP's entity ID from the metadata document.
    pub entity_id: String,
    /// The SSO endpoint URL.
    pub sso_url: String,
    /// The binding type for the SSO endpoint.
    pub sso_binding: String,
    /// The HTTP-Redirect SSO endpoint, if the document names an HTTPS one,
    /// whichever binding `sso_url` prefers.
    pub redirect_sso_url: Option<String>,
}

/// Result of building a SAML AuthnRequest.
#[derive(Debug, Clone, Serialize)]
pub struct SamlAuthnRequestResult {
    /// Full redirect URL (HTTP-Redirect) or IdP SSO URL (HTTP-POST).
    pub url: String,
    /// Base64-encoded AuthnRequest XML.
    pub saml_request: String,
    /// Binding type used for this request.
    pub binding: String,
    /// Relay state passed through the SSO flow.
    pub relay_state: Option<String>,
    /// The AuthnRequest ID (`_<uuid>` format).
    ///
    /// Callers MUST store this in `FederationLoginState.request_id` so the
    /// ACS handler can verify `Response.InResponseTo` (SEC-005/REQ-14 AC-5).
    pub request_id: String,
    /// #530: set when building this request fetched the IdP's metadata again
    /// and its SSO URL now names another host than the copy it replaced. The
    /// caller audits it; it is never sent to the browser.
    #[serde(skip)]
    pub sso_host_change: Option<SsoHostChange>,
}

/// A SAML assertion [`SamlFederationService::verify_saml_response_for`]
/// verified: the subject and what the config's `attribute_map` resolved, not
/// yet bound to any AXIAM account.
#[derive(Debug, Clone)]
pub struct VerifiedSamlAssertion {
    /// The assertion's `NameID` — the key a federation link is stored under.
    pub name_id: String,
    /// Whether the provider marked the `NameID` as `transient`: another one
    /// comes with each sign-in.
    pub transient_name_id: bool,
    /// The email the `attribute_map` resolved, if any.
    pub email: Option<String>,
    /// The display name the `attribute_map` resolved, if any.
    pub display_name: Option<String>,
    /// `AuthnStatement/@AuthnInstant`, if the assertion carried one (X7.2).
    pub authn_instant: Option<chrono::DateTime<chrono::Utc>>,
}

/// The `InResponseTo` a SAML Response names, read **before** it is verified
/// (U-bundle review L5).
///
/// Unauthenticated, so it is only ever a lookup key: the account-linking ACS
/// uses it to find the single-use request row AXIAM wrote for the signed-in
/// caller, then verifies the whole response against that row's request id
/// ([`SamlFederationService::verify_saml_response_for`]), which fails unless
/// the signed values match. The same refusals as the full parse run first: a
/// response that is not plain UTF-8, or that declares a DTD or an entity, is
/// not parsed at all.
pub fn peek_in_response_to(saml_response_b64: &str) -> Result<Option<String>, FederationError> {
    let decoded = STANDARD
        .decode(saml_response_b64)
        .map_err(|e| FederationError::SamlResponseFailed(format!("Base64 decode failed: {e}")))?;
    let decoded_xml = String::from_utf8(decoded).map_err(|e| {
        FederationError::SamlResponseFailed(format!("Invalid UTF-8 in SAML response: {e}"))
    })?;
    let xml = admit_response(&decoded_xml)?;
    let response: samael::schema::Response = xml.parse().map_err(|e| {
        FederationError::SamlResponseFailed(format!("Failed to parse SAML Response XML: {e}"))
    })?;
    Ok(response.in_response_to)
}

/// [`admit_document`] for a decoded `SAMLResponse`, before any parser sees it.
fn admit_response(decoded_xml: &str) -> Result<&str, FederationError> {
    admit_document(decoded_xml).map_err(|refusal| {
        FederationError::SamlResponseFailed(
            match refusal {
                RequestError::Dtd => "SAML response declares a DTD or an entity",
                RequestError::TooManyAttributes => {
                    "an element of the SAML response has too many attributes"
                }
                _ => "SAML response is not well-formed UTF-8 XML",
            }
            .into(),
        )
    })
}

/// Claims extracted from a SAML assertion.
#[derive(Debug, Clone)]
pub struct SamlAssertionClaims {
    /// The NameID value from the assertion subject.
    pub name_id: String,
    /// Session index from the AuthnStatement, if present.
    pub session_index: Option<String>,
    /// X7.2 — `AuthnStatement/@AuthnInstant`: when the IdP says it
    /// authenticated the subject.
    ///
    /// Read for the same reason OIDC's `auth_time` is: an IdP replaying a
    /// long-lived SSO session must not have that login dated by AXIAM's clock.
    /// `None` when the assertion carries no `AuthnStatement`, which SAML 2.0
    /// permits.
    pub authn_instant: Option<chrono::DateTime<chrono::Utc>>,
    /// All attributes keyed by attribute name, with multiple values.
    pub attributes: HashMap<String, Vec<String>>,
}

// ---------------------------------------------------------------------------
// The IdP's identity (V-06)
// ---------------------------------------------------------------------------

/// One finding per configuration and kind is reported in this interval. Several
/// entities can sign with one key, and each of their answers would otherwise
/// write a row.
const ISSUER_REPORT_INTERVAL: Duration = Duration::from_secs(3600);

/// How the IdP AXIAM was told about and the one that answered differ.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IdpIssuerMismatch {
    /// The configuration has no entity ID to compare with.
    NoStoredEntityId,
    /// The signed assertion's `Issuer`.
    AssertionIssuer,
    /// The `Issuer` of the response.
    ResponseIssuer,
    /// The metadata names another entity ID than the stored one, which stays.
    Metadata,
}

/// A difference to log and audit.
#[derive(Debug, Clone)]
pub struct IdpIssuerFinding {
    /// The tenant that owns the configuration.
    pub tenant_id: Uuid,
    /// The configuration.
    pub config_id: Uuid,
    /// What differs.
    pub mismatch: IdpIssuerMismatch,
    /// Whether the response was refused for it.
    pub refused: bool,
    /// The stored entity ID.
    pub stored: Option<String>,
    /// What was presented instead, shortened.
    pub presented: Option<String>,
}

/// Where findings are written besides the log.
pub type IdpIssuerReporter =
    Arc<dyn Fn(IdpIssuerFinding) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

/// The `Issuer` values of a response, read from the signed document.
#[derive(Debug)]
struct Issuers {
    /// Direct children of the assertion the signature covers.
    assertion: Vec<String>,
    /// Direct children of the `Response`.
    response: Vec<String>,
}

/// Exact string comparison: the signed assertion must name `stored` once, and
/// a response `Issuer`, when present, must too.
fn issuer_mismatch(
    stored: Option<&str>,
    issuers: &Issuers,
) -> Option<(IdpIssuerMismatch, Option<String>)> {
    let Some(stored) = stored else {
        return Some((
            IdpIssuerMismatch::NoStoredEntityId,
            issuers.assertion.first().cloned(),
        ));
    };
    if !matches!(issuers.assertion.as_slice(), [one] if one == stored) {
        let presented = issuers.assertion.iter().find(|v| *v != stored).cloned();
        return Some((IdpIssuerMismatch::AssertionIssuer, presented));
    }
    issuers
        .response
        .iter()
        .find(|v| *v != stored)
        .map(|v| (IdpIssuerMismatch::ResponseIssuer, Some(v.clone())))
}

fn shortened(value: String) -> String {
    value.chars().take(256).collect()
}

// ---------------------------------------------------------------------------
// Service
// ---------------------------------------------------------------------------

/// SAML Federation Service that handles external SAML IdP integration.
///
/// Generic over repository implementations for testability.
///
/// `Clone` (QUAL-07, axiam-api-rest): hoisted `AppState<C>` singleton,
/// constructed once at startup and cloned per Actix worker.
#[derive(Clone)]
pub struct SamlFederationService<FC, FL, UR, AR> {
    federation_config_repo: FC,
    federation_link_repo: FL,
    user_repo: UR,
    replay_repo: AR,
    /// Retained for constructor API stability across the ~9 call sites in
    /// `axiam-api-rest::handlers::federation` and the `axiam-server`
    /// integration tests (out of this plan's scope). No longer read
    /// directly: the metadata fetch routes through `ssrf::guarded_fetch`,
    /// which builds its own fresh, IP-pinned client per request rather than
    /// reusing an injected pooled client (D-01c).
    #[allow(dead_code)]
    http_client: reqwest::Client,
    /// #530: parsed IdP metadata, per federation configuration. Shared by
    /// every clone of the service, so one process holds one copy.
    metadata_cache: SamlMetadataCache,
    /// #530: how a metadata document is fetched — [`guarded_metadata_fetcher`]
    /// everywhere but tests.
    metadata_fetcher: MetadataFetcher,
    /// R101W2-01: XML signature verification — the response's at the ACS and
    /// the metadata's — runs on the blocking pool under this gate, never on an
    /// async worker. The composition root passes the deployment's crypto
    /// semaphore and its acquire timeout ([`Self::with_crypto_gate`]); until
    /// then the service holds a semaphore of its own. The wait is bounded
    /// (#654), as every other waiter on the semaphore is.
    crypto_gate: CryptoGate,
    /// SA-13 / #877 — the requesting tenant's admission, asked once the
    /// assertion has verified and before the user and the federation link
    /// are written; see [`crate::oidc::admit_tenant`].
    tenant_admission: Option<SharedTenantAdmission>,
    /// V-06: where a wrong or missing IdP issuer is audited.
    issuer_reporter: Option<IdpIssuerReporter>,
    /// When each finding was last reported; shared by every clone.
    issuer_reports: Arc<Mutex<HashMap<(Uuid, IdpIssuerMismatch), Instant>>>,
}

/// Build the `<AuthnRequest>` for `config`, for the SSO endpoint `sso_url` over
/// `binding`.
fn authn_request(
    config: &FederationConfig,
    resolved: ResolvedIdpMetadata,
    sso_url: String,
    binding: String,
    acs_url: &str,
    relay_state: Option<String>,
    force_authn: bool,
) -> Result<SamlAuthnRequestResult, FederationError> {
    // Deliberately v4, not `new_id()`: the AuthnRequest ID is echoed back
    // in `InResponseTo` and gates replay detection, so it must not be
    // predictable from the request's timing.
    let authn_request_id = format!("_{}", Uuid::new_v4());
    let authn_request = AuthnRequest {
        id: authn_request_id.clone(),
        version: "2.0".into(),
        issue_instant: Utc::now(),
        destination: Some(sso_url.clone()),
        issuer: Some(Issuer {
            value: Some(config.client_id.clone()),
            ..Default::default()
        }),
        assertion_consumer_service_url: Some(acs_url.to_string()),
        protocol_binding: Some(HTTP_POST_BINDING.to_string()),
        name_id_policy: Some(NameIdPolicy {
            allow_create: Some(true),
            format: Some(NAMEID_FORMAT_PERSISTENT.into()),
            ..Default::default()
        }),
        // Absent rather than `false` on an ordinary sign-in, so the
        // request an IdP receives is byte-identical to the one it always
        // received unless a re-authentication was asked for.
        force_authn: force_authn.then_some(true),
        ..Default::default()
    };

    let xml = authn_request.to_string().map_err(|e| {
        FederationError::Internal(format!("Failed to serialize AuthnRequest to XML: {e:?}"))
    })?;

    let (saml_request, url) = if binding == HTTP_REDIRECT_BINDING {
        // HTTP-Redirect: DEFLATE compress then base64 encode.
        let deflated = deflate_encode(xml.as_bytes())?;
        let encoded = STANDARD.encode(&deflated);

        let mut redirect_url = url::Url::parse(&sso_url)
            .map_err(|e| FederationError::SamlMetadataFailed(format!("Invalid SSO URL: {e}")))?;

        redirect_url
            .query_pairs_mut()
            .append_pair("SAMLRequest", &encoded);

        if let Some(ref rs) = relay_state {
            redirect_url.query_pairs_mut().append_pair("RelayState", rs);
        }

        (encoded, redirect_url.to_string())
    } else {
        // HTTP-POST: base64 encode the raw XML (no deflate).
        let encoded = STANDARD.encode(xml.as_bytes());
        (encoded, sso_url.clone())
    };

    info!(
        tenant_id = %config.tenant_id,
        config_id = %config.id,
        binding = %binding,
        "Built SAML AuthnRequest"
    );

    Ok(SamlAuthnRequestResult {
        url,
        saml_request,
        binding,
        relay_state,
        request_id: authn_request_id,
        sso_host_change: resolved.sso_host_change,
    })
}

/// What a signature that does not verify reads as (xmlsec's verdict as samael
/// words it). A busy or closed crypto gate (#654) is not a verdict on the
/// document, but it carries this text too, so the ACS's response says nothing
/// about which of the two happened.
const INVALID_SIGNATURE: &str = "Encountered an invalid signature";

/// The permits of a service's own verification gate when none is passed:
/// the CPU count, at most four — the crypto semaphore's own default.
fn default_verification_permits() -> usize {
    std::thread::available_parallelism().map_or(1, |n| n.get().min(4))
}

impl<FC, FL, UR, AR> SamlFederationService<FC, FL, UR, AR>
where
    FC: FederationConfigRepository,
    FL: FederationLinkRepository,
    UR: UserRepository,
    AR: AssertionReplayRepository,
{
    /// Create a new SAML federation service.
    pub fn new(
        federation_config_repo: FC,
        federation_link_repo: FL,
        user_repo: UR,
        replay_repo: AR,
        http_client: reqwest::Client,
    ) -> Self {
        let crypto_gate = CryptoGate::new(
            Arc::new(Semaphore::new(default_verification_permits())),
            CryptoGate::DEFAULT_WAIT,
        );
        Self {
            federation_config_repo,
            federation_link_repo,
            user_repo,
            replay_repo,
            http_client,
            metadata_cache: SamlMetadataCache::new().with_crypto_gate(crypto_gate.clone()),
            metadata_fetcher: guarded_metadata_fetcher(),
            crypto_gate,
            tenant_admission: None,
            issuer_reporter: None,
            issuer_reports: Arc::default(),
        }
    }

    /// Attach the tenant lifecycle check (SA-13, #877): an ACS for a tenant
    /// that does not admit its principals is refused
    /// [`FederationError::TenantSuspended`] once the assertion has verified,
    /// before any user or federation link is written. The composition root
    /// always attaches the tenant repository.
    #[must_use]
    pub fn with_tenant_admission(mut self, admission: SharedTenantAdmission) -> Self {
        self.tenant_admission = Some(admission);
        self
    }

    /// Write what [`IdpIssuerFinding`] reports to `reporter` as well as the
    /// log. The composition root always attaches the audit log.
    #[must_use]
    pub fn with_idp_issuer_reporter(mut self, reporter: IdpIssuerReporter) -> Self {
        self.issuer_reporter = Some(reporter);
        self
    }

    /// Log and audit a finding, at most once per interval for its kind.
    async fn report_issuer(
        &self,
        config: &FederationConfig,
        mismatch: IdpIssuerMismatch,
        refused: bool,
        presented: Option<String>,
    ) {
        {
            let mut reports = self
                .issuer_reports
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let now = Instant::now();
            if reports
                .get(&(config.id, mismatch))
                .is_some_and(|at| now.duration_since(*at) < ISSUER_REPORT_INTERVAL)
            {
                return;
            }
            reports.insert((config.id, mismatch), now);
        }
        let finding = IdpIssuerFinding {
            tenant_id: config.tenant_id,
            config_id: config.id,
            mismatch,
            refused,
            stored: config.idp_entity_id.clone(),
            presented: presented.map(shortened),
        };
        warn!(
            tenant_id = %finding.tenant_id,
            config_id = %finding.config_id,
            mismatch = ?finding.mismatch,
            refused,
            stored = ?finding.stored,
            presented = ?finding.presented,
            "the SAML IdP's entity ID does not match"
        );
        if let Some(reporter) = &self.issuer_reporter {
            reporter(finding).await;
        }
    }

    /// Verify XML signatures under `gate` — the deployment's crypto semaphore,
    /// which bounds every other CPU-heavy operation too (R101W2-01), with the
    /// wait the other waiters give it (`hash_acquire_timeout_secs`, #654).
    /// Keeps the metadata cache's entries.
    #[must_use]
    pub fn with_crypto_gate(mut self, gate: CryptoGate) -> Self {
        self.metadata_cache = self.metadata_cache.with_crypto_gate(gate.clone());
        self.crypto_gate = gate;
        self
    }

    /// Test seam: fetch IdP metadata with `fetcher` instead of over HTTPS.
    ///
    /// The production fetch refuses every non-HTTPS URL and every private or
    /// loopback address, so no test can serve it a document; this lets an
    /// integration test serve one from memory and count the fetches. It also
    /// starts an empty cache. Production code never calls it.
    #[doc(hidden)]
    #[must_use]
    pub fn with_metadata_fetcher(mut self, fetcher: MetadataFetcher) -> Self {
        self.metadata_fetcher = fetcher;
        self.metadata_cache = SamlMetadataCache::new().with_crypto_gate(self.crypto_gate.clone());
        self
    }

    /// Fetch and parse the IdP SAML metadata from the given URL, uncached.
    ///
    /// Only HTTPS URLs are accepted, through the SSRF guard. With
    /// `signing_cert_pem` the document is read only through its signature
    /// (#530; see [`crate::saml_metadata`]). Sign-in goes through the cache
    /// instead ([`Self::build_authn_request`]).
    pub async fn fetch_idp_metadata(
        &self,
        metadata_url: &str,
        signing_cert_pem: Option<&str>,
    ) -> Result<IdpMetadata, FederationError> {
        let text = (self.metadata_fetcher)(metadata_url.to_owned()).await?;
        parse_idp_metadata_off_worker(
            text,
            signing_cert_pem.map(str::to_owned),
            Utc::now(),
            Some(self.crypto_gate.clone()),
        )
        .await
        .map(|parsed| parsed.metadata)
    }

    /// Build a SAML AuthnRequest for the specified federation config.
    ///
    /// Returns the SSO URL, base64-encoded request, binding type, and
    /// optional relay state for the caller to use in the redirect or
    /// POST form.
    pub async fn build_authn_request(
        &self,
        tenant_id: Uuid,
        config_id: Uuid,
        acs_url: &str,
        relay_state: Option<String>,
    ) -> Result<SamlAuthnRequestResult, FederationError> {
        self.build_authn_request_with(tenant_id, config_id, acs_url, relay_state, false)
            .await
    }

    /// [`Self::build_authn_request`], optionally with `ForceAuthn="true"`.
    ///
    /// SAML 2.0 Core §3.4.1: an IdP receiving `ForceAuthn="true"` MUST
    /// authenticate the presenter directly rather than rely on a previous
    /// security context. It is how a re-authentication hop asks a SAML IdP for
    /// what `prompt=login` asks of an OpenID provider (#838); the assertion's
    /// `AuthnInstant` is then checked by the caller.
    pub async fn build_authn_request_with(
        &self,
        tenant_id: Uuid,
        config_id: Uuid,
        acs_url: &str,
        relay_state: Option<String>,
        force_authn: bool,
    ) -> Result<SamlAuthnRequestResult, FederationError> {
        let config = self.saml_config(tenant_id, config_id).await?;
        let resolved = self.resolve_metadata(&config).await?;
        let (sso_url, binding) = (
            resolved.metadata.sso_url.clone(),
            resolved.metadata.sso_binding.clone(),
        );
        authn_request(
            &config,
            resolved,
            sso_url,
            binding,
            acs_url,
            relay_state,
            force_authn,
        )
    }

    /// [`Self::build_authn_request_with`] with `ForceAuthn="true"` over the
    /// HTTP-Redirect binding, whichever binding the IdP's metadata puts first:
    /// for a caller that can only send the browser to a URL (H-134). `None`
    /// when the IdP offers no such endpoint.
    pub async fn build_redirect_authn_request(
        &self,
        tenant_id: Uuid,
        config_id: Uuid,
        acs_url: &str,
        relay_state: String,
    ) -> Result<Option<SamlAuthnRequestResult>, FederationError> {
        let config = self.saml_config(tenant_id, config_id).await?;
        let resolved = self.resolve_metadata(&config).await?;
        let Some(sso_url) = resolved.metadata.redirect_sso_url.clone() else {
            return Ok(None);
        };
        authn_request(
            &config,
            resolved,
            sso_url,
            HTTP_REDIRECT_BINDING.to_owned(),
            acs_url,
            Some(relay_state),
            true,
        )
        .map(Some)
    }

    /// The enabled SAML configuration a request is built for.
    async fn saml_config(
        &self,
        tenant_id: Uuid,
        config_id: Uuid,
    ) -> Result<FederationConfig, FederationError> {
        let config = self
            .federation_config_repo
            .get_by_id(tenant_id, config_id)
            .await
            .map_err(|e| match e {
                AxiamError::NotFound { id, .. } => FederationError::ConfigNotFound(id),
                other => FederationError::Internal(other.to_string()),
            })?;

        if !config.enabled {
            return Err(FederationError::ConfigDisabled);
        }

        if config.protocol != FederationProtocol::Saml {
            return Err(FederationError::ProtocolMismatch(
                "expected Saml protocol".into(),
            ));
        }
        Ok(config)
    }

    async fn resolve_metadata(
        &self,
        config: &FederationConfig,
    ) -> Result<ResolvedIdpMetadata, FederationError> {
        // #530: the parsed metadata from this process's cache while it is
        // fresh and the configuration unchanged; otherwise fetched, verified
        // against the configuration's metadata certificate if it has one, and
        // cached.
        let resolved = self
            .metadata_cache
            .resolve(config, Utc::now(), |url| (self.metadata_fetcher)(url))
            .await?;
        // The entity ID is taken from the metadata once. A later change is
        // reported and not followed: existing links would move with it.
        let named = &resolved.metadata.entity_id;
        match config.idp_entity_id.as_deref() {
            None if named.len() <= MAX_IDP_ENTITY_ID_BYTES => {
                if let Err(error) = self
                    .federation_config_repo
                    .set_idp_entity_id_if_unset(config.tenant_id, config.id, named)
                    .await
                {
                    warn!(config_id = %config.id, %error, "IdP entity ID not stored");
                }
            }
            Some(stored) if stored != named => {
                self.report_issuer(
                    config,
                    IdpIssuerMismatch::Metadata,
                    false,
                    Some(named.clone()),
                )
                .await;
            }
            _ => {}
        }
        if let Some(change) = &resolved.sso_host_change {
            tracing::warn!(
                tenant_id = %config.tenant_id,
                config_id = %config.id,
                old_host = %change.old_host,
                new_host = %change.new_host,
                "SAML IdP metadata names a new SSO host"
            );
        }
        Ok(resolved)
    }

    /// Handle a SAML Response received at the Assertion Consumer Service.
    ///
    /// Decodes, parses, validates the response, extracts the assertion
    /// claims, and provisions or links the local user.
    ///
    /// `expected_request_id` — if `Some`, checked against `Response.InResponseTo`
    /// (SEC-005/REQ-14 AC-5).  Pass the ID stored in `FederationLoginState.request_id`.
    ///
    /// `expected_destination` — the SP's real ACS URL. If `Some` and non-empty
    /// it is checked against **both** `Response.Destination` (SEC-005/REQ-14
    /// AC-5) and the signed
    /// `Subject/SubjectConfirmation[@Method=…cm:bearer]/SubjectConfirmationData/@Recipient`
    /// (R1.5). One argument, one source of truth — the two checks can never
    /// drift onto separate config paths.
    ///
    /// `require_in_response_to` — if `true` and `expected_request_id` is `None`,
    /// reject a response with no `InResponseTo` at all (unsolicited-response
    /// defense for callers, such as the authenticated ACS path, that have no
    /// stored request ID to compare against but still must not accept an
    /// out-of-band response). Has no effect when `expected_request_id` is
    /// `Some` — that already enforces presence-and-equality (SECFIX-04/SEC-005).
    ///
    /// Independently of these arguments, the assertion MUST carry a bearer
    /// `<SubjectConfirmation>` with usable `<SubjectConfirmationData>`; see
    /// `validate_bearer_subject_confirmation` for the fail-closed rules and for
    /// AXIAM's IdP-initiated-SSO posture (R1.5/SEC-005).
    ///
    /// Asks no reactor about an account it creates: the public ACS endpoints,
    /// which must, call [`handle_saml_response_for`](Self::handle_saml_response_for).
    pub async fn handle_saml_response(
        &self,
        tenant_id: Uuid,
        config_id: Uuid,
        saml_response_b64: &str,
        relay_state: Option<&str>,
        expected_request_id: Option<&str>,
        expected_destination: Option<&str>,
        require_in_response_to: bool,
    ) -> Result<FederationCallbackResult, FederationError> {
        let config = self
            .federation_config_repo
            .get_by_id(tenant_id, config_id)
            .await
            .map_err(|e| match e {
                AxiamError::NotFound { id, .. } => FederationError::ConfigNotFound(id),
                other => FederationError::Internal(other.to_string()),
            })?;

        self.handle_saml_response_for(
            &config,
            tenant_id,
            saml_response_b64,
            relay_state,
            expected_request_id,
            expected_destination,
            require_in_response_to,
            &NewAccountGate::open(),
        )
        .await
    }

    /// Handle a SAML Response against a config the caller has already resolved.
    ///
    /// The two-tenant form of [`handle_saml_response`](Self::handle_saml_response),
    /// and the one the public ACS uses. An organization-level config with
    /// `allow_tenant_inheritance` is reachable from a tenant that does not own
    /// it, so "which tenant" has two answers and they are not interchangeable:
    ///
    /// * `config.tenant_id` owns the assertion-replay row. Recording a replay
    ///   under the config's tenant is a no-op for a config the requesting
    ///   tenant owns, and strictly stronger for an inherited one — an assertion
    ///   spent in one tenant cannot be spent again in a sibling.
    /// * `requesting_tenant_id` owns the user and the federation link. A person
    ///   signing in to tenant B through the organization's IdP gets an account
    ///   in tenant B, never in the organization tenant.
    ///
    /// See `claude_dev/federation-sso-login-design.md` §4.4 and threat-model
    /// T-224. `new_account` is asked before a first sign-in's account is
    /// created (PC-1); its verdict covers `login.post_auth`, so the caller asks
    /// that event only for an account that existed. Every other argument
    /// behaves exactly as documented on
    /// [`handle_saml_response`](Self::handle_saml_response).
    #[allow(clippy::too_many_arguments)]
    pub async fn handle_saml_response_for(
        &self,
        config: &FederationConfig,
        requesting_tenant_id: Uuid,
        saml_response_b64: &str,
        _relay_state: Option<&str>,
        expected_request_id: Option<&str>,
        expected_destination: Option<&str>,
        require_in_response_to: bool,
        new_account: &NewAccountGate,
    ) -> Result<FederationCallbackResult, FederationError> {
        let verified = self
            .verify_saml_response_for(
                config,
                saml_response_b64,
                expected_request_id,
                expected_destination,
                require_in_response_to,
            )
            .await?;
        info!(
            tenant_id = %requesting_tenant_id,
            config_tenant_id = %config.tenant_id,
            config_id = %config.id,
            name_id = %verified.name_id,
            "SAML ACS: assertion validated successfully"
        );

        // #877 — the assertion has verified (and is spent); nothing has been
        // written in the requesting tenant yet. See `crate::oidc::admit_tenant`.
        crate::oidc::admit_tenant(self.tenant_admission.as_ref(), requesting_tenant_id).await?;

        // X7.2 — attached where the assertion is still in hand, exactly as the
        // OIDC path attaches `auth_time`.
        let mut result = self
            .provision_or_link_user(requesting_tenant_id, config.id, &verified, new_account)
            .await?;
        result.upstream_auth_time = verified.authn_instant;
        Ok(result)
    }

    /// Every check [`Self::handle_saml_response_for`] makes of a SAML
    /// Response — signature, XSW binding, IdP issuer, `InResponseTo`, `Destination`,
    /// status, conditions and audience, the bearer `SubjectConfirmation`, the
    /// assertion-replay record — and **nothing it then writes in a tenant**:
    /// no admission check, no provisioning, no link. Answers the verified
    /// subject (U-bundle review L5).
    ///
    /// The account-linking ACS uses this and binds the subject to the
    /// signed-in caller itself; the sign-in paths go on to provision.
    /// The assertion is spent (its replay row written) on success.
    pub async fn verify_saml_response_for(
        &self,
        config: &FederationConfig,
        saml_response_b64: &str,
        expected_request_id: Option<&str>,
        expected_destination: Option<&str>,
        require_in_response_to: bool,
    ) -> Result<VerifiedSamlAssertion, FederationError> {
        if !config.enabled {
            return Err(FederationError::ConfigDisabled);
        }

        if config.protocol != FederationProtocol::Saml {
            return Err(FederationError::ProtocolMismatch(
                "expected Saml protocol".into(),
            ));
        }

        // Decode base64 SAML response.
        let decoded = STANDARD.decode(saml_response_b64).map_err(|e| {
            FederationError::SamlResponseFailed(format!("Base64 decode failed: {e}"))
        })?;

        let decoded_xml = String::from_utf8(decoded).map_err(|e| {
            FederationError::SamlResponseFailed(format!("Invalid UTF-8 in SAML response: {e}"))
        })?;

        // #531 (P23W3-08): the IdP receiver's rule, on the decoded bytes and
        // before either parser sees them. A response needs no markup
        // declaration (`<!DOCTYPE`, `<!ENTITY`, `<!ELEMENT`, `<!ATTLIST`), so
        // one is refused rather than handed to libxml's or quick-xml's DTD
        // handling; and a NUL or a declared encoding other than UTF-8 — the
        // two ways to hide a declaration from that scan — is refused first.
        // Neither depends on `allow_sha1_signatures`.
        //
        // R101W2-02: `xml` is the accepted text without its one leading
        // byte-order mark, if it had one. It is the only binding read below —
        // the samael parse, `verify_signature` and `bind_signature_to_assertion`
        // all read these same characters.
        let xml = admit_response(&decoded_xml)?;

        let response: samael::schema::Response = xml.parse().map_err(|e| {
            FederationError::SamlResponseFailed(format!("Failed to parse SAML Response XML: {e}"))
        })?;

        // Step 1 — XML signature verification (D-06/D-07/D-08, D-23).
        // MUST run before any claims are trusted. Fails closed when:
        //   - idp_signing_cert_pem is None (config incomplete)
        //   - a <ds:Signature> sits anywhere but the enveloped child of the
        //     Response root or of its Assertion (XSW, D-23)
        //   - <ds:Signature> is absent from the document
        //   - the digest or signature value of ANY signature does not verify
        //
        // R101W2-01: on the blocking pool, under the crypto gate, so no
        // verification — even one the transform allow-list admits — holds an
        // async worker.
        self.verify_signature_off_worker(xml, config).await?;

        // Step 1a — Protocol binding checks (SEC-005/REQ-14 AC-5).
        // These run after signature verification so we only check authentic responses.

        // InResponseTo: reject unsolicited responses when a request ID is available.
        if let Some(expected_id) = expected_request_id
            && !expected_id.is_empty()
        {
            match response.in_response_to.as_deref() {
                None => {
                    return Err(FederationError::SamlResponseFailed(
                        "SAML Response missing InResponseTo (unsolicited response rejected)".into(),
                    ));
                }
                Some(actual_id) if actual_id != expected_id => {
                    return Err(FederationError::SamlResponseFailed(format!(
                        "SAML Response InResponseTo mismatch: expected {expected_id}, \
                         got {actual_id}"
                    )));
                }
                _ => {}
            }
        } else if require_in_response_to && response.in_response_to.is_none() {
            // No stored expected_request_id is available (e.g. the authenticated
            // ACS path has no FederationLoginState row), but the caller still
            // requires presence to reject unsolicited responses (SECFIX-04/SEC-005).
            return Err(FederationError::SamlResponseFailed(
                "SAML Response missing InResponseTo (unsolicited response rejected)".into(),
            ));
        }

        // Destination: reject responses not addressed to this ACS URL.
        if let Some(expected_dest) = expected_destination
            && !expected_dest.is_empty()
        {
            match response.destination.as_deref() {
                None => {
                    return Err(FederationError::SamlResponseFailed(
                        "SAML Response missing Destination".into(),
                    ));
                }
                Some(actual_dest) if actual_dest != expected_dest => {
                    return Err(FederationError::SamlResponseFailed(format!(
                        "SAML Response Destination mismatch: expected {expected_dest}, \
                         got {actual_dest}"
                    )));
                }
                _ => {}
            }
        }

        // Validate status.
        let status = response.status.as_ref().ok_or_else(|| {
            FederationError::SamlResponseFailed("SAML Response missing Status element".into())
        })?;

        let status_value = status.status_code.value.as_deref().unwrap_or("");
        if status_value != SAML_STATUS_SUCCESS {
            return Err(FederationError::SamlResponseFailed(format!(
                "SAML Response status is not Success: {status_value}"
            )));
        }

        // Extract assertion.
        let assertion = response.assertion.as_ref().ok_or_else(|| {
            FederationError::SamlResponseFailed("SAML Response missing Assertion".into())
        })?;

        // Step 2 — XSW (XML Signature Wrapping) binding check (SECFIX-04/SEC-005,
        // D-23). `verify_signature` above proves every signature the placement
        // rule admits verified, but not which element `response.assertion` (a
        // scalar field) bound to. Bind THIS consumed assertion to a verified
        // signature by raw-XML introspection: exactly one <Assertion> must exist
        // document-wide, it must be the root's child, and its own enveloped
        // <ds:Signature> must reference its ID. Must run AFTER verify_signature
        // and AFTER the assertion is read (above), BEFORE any of its claims are
        // trusted.
        let issuers = bind_signature_to_assertion(xml.as_bytes(), &assertion.id)?;

        // Validate conditions — REQUIRED (SEC-005/REQ-14 AC-5).
        // An assertion without a Conditions block has no validity window and no
        // audience restriction, so it must be rejected to prevent XSW attacks.
        let conditions = assertion.conditions.as_ref().ok_or_else(|| {
            FederationError::SamlResponseFailed(
                "Assertion missing required Conditions element".into(),
            )
        })?;

        // One wall-clock reading, shared by the `<Conditions>` window below and
        // the `<SubjectConfirmationData>` window in Step 2b, so both apply the
        // identical strict "no leeway" policy (R1.5/SEC-005) and can never
        // disagree about *when* "now" was.
        let now = Utc::now();

        {
            if let Some(not_before) = conditions.not_before
                && now < not_before
            {
                return Err(FederationError::SamlResponseFailed(format!(
                    "Assertion not yet valid (NotBefore: {not_before})"
                )));
            }
            if let Some(not_on_or_after) = conditions.not_on_or_after
                && now >= not_on_or_after
            {
                return Err(FederationError::SamlResponseFailed(format!(
                    "Assertion expired (NotOnOrAfter: {not_on_or_after})"
                )));
            }

            // Audience restriction is MANDATORY (Web-Browser-SSO profile;
            // SA-11/N21, D-5): nothing else would bind the assertion to this
            // SP. SAML Core 2.5.1.4: every restriction has to name it.
            let sp_entity_id = &config.client_id;
            let audience_restrictions = conditions
                .audience_restrictions
                .as_deref()
                .filter(|ars| !ars.is_empty())
                .ok_or_else(|| {
                    FederationError::SamlResponseFailed(
                        "Assertion Conditions missing required AudienceRestriction".into(),
                    )
                })?;
            let audience_matches = audience_restrictions
                .iter()
                .all(|ar| ar.audience.iter().any(|aud| aud == sp_entity_id));
            if !audience_matches {
                return Err(FederationError::SamlResponseFailed(format!(
                    "Audience restriction does not match \
                         SP entity ID: {sp_entity_id}"
                )));
            }
        }

        // Step 2b — Bearer <SubjectConfirmationData> validation
        // (R1.5, closing the SEC-005 residual; Web-Browser-SSO profile §4.1.4.3).
        //
        // Runs AFTER signature verification and the XSW binding check (so the
        // confirmation we read is provably the signed one) and BEFORE the replay
        // insert, so a profile-invalid assertion never burns a replay row.
        //
        // `expected_destination` is deliberately reused as the expected
        // `@Recipient`: it IS the SP's real ACS URL, supplied by
        // `SamlAcsRequest.acs_url` at the one authenticated ACS call site. Using
        // the same argument for both checks keeps "which endpoint are we?" on a
        // single source of truth.
        validate_bearer_subject_confirmation(
            assertion,
            now,
            response.in_response_to.as_deref(),
            expected_request_id,
            expected_destination,
            require_in_response_to,
        )?;

        // V-06: one key may sign for several IdP entities, so the signature
        // alone does not say which one spoke. Before the replay insert: a
        // refused assertion burns no row.
        if let Some((mismatch, presented)) =
            issuer_mismatch(config.idp_entity_id.as_deref(), &issuers)
        {
            let refused = config.enforce_idp_issuer;
            self.report_issuer(config, mismatch, refused, presented)
                .await;
            if refused {
                return Err(FederationError::SamlResponseFailed(
                    "the Issuer is not this provider's IdP entity ID".into(),
                ));
            }
        }

        // Step 3 — Assertion replay protection (D-09).
        // Record the assertion ID in saml_assertion_replay. Returns
        // ReplayDetected on UNIQUE violation (same tenant_id + assertion_id).
        // Use NotOnOrAfter as the row TTL (Conditions is now required above;
        // fall back to 1 hour from now if NotOnOrAfter is not set).
        let replay_expires_at = conditions
            .not_on_or_after
            .unwrap_or_else(|| Utc::now() + chrono::Duration::hours(1));

        // Under the CONFIG's tenant, not the requesting one: see this method's
        // doc comment. For a non-inherited config the two are the same value.
        self.replay_repo
            .insert_assertion(config.tenant_id, &assertion.id, replay_expires_at)
            .await
            .map_err(|e| match e {
                AxiamError::ReplayDetected => FederationError::AssertionReplay,
                other => FederationError::Internal(other.to_string()),
            })?;

        // Extract claims from assertion.
        let claims = extract_assertion_claims(assertion)?;
        let transient_name_id = assertion
            .subject
            .as_ref()
            .and_then(|s| s.name_id.as_ref())
            .and_then(|n| n.format.as_deref())
            .is_some_and(|format| format.trim() == NAMEID_FORMAT_TRANSIENT);

        // Apply attribute_map to resolve email and display name.
        let (email, display_name) = apply_attribute_map(&claims, &config.attribute_map);

        Ok(VerifiedSamlAssertion {
            name_id: claims.name_id,
            transient_name_id,
            email,
            display_name,
            authn_instant: claims.authn_instant,
        })
    }

    /// Generate SP metadata XML for the given federation config.
    pub async fn generate_sp_metadata(
        &self,
        tenant_id: Uuid,
        config_id: Uuid,
        acs_url: &str,
    ) -> Result<String, FederationError> {
        let config = self
            .federation_config_repo
            .get_by_id(tenant_id, config_id)
            .await
            .map_err(|e| match e {
                AxiamError::NotFound { id, .. } => FederationError::ConfigNotFound(id),
                other => FederationError::Internal(other.to_string()),
            })?;

        if config.protocol != FederationProtocol::Saml {
            return Err(FederationError::ProtocolMismatch(
                "expected Saml protocol".into(),
            ));
        }

        let sp_entity_id = xml_escape(&config.client_id);
        let acs_escaped = xml_escape(acs_url);

        // SEC-005/REQ-14 AC-5: advertise that we require signed assertions and
        // signed authn requests so compliant IdPs enforce these controls.
        Ok(format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"
    entityID="{sp_entity_id}">
  <md:SPSSODescriptor
      AuthnRequestsSigned="true"
      WantAssertionsSigned="true"
      protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:NameIDFormat>{NAMEID_FORMAT_PERSISTENT}</md:NameIDFormat>
    <md:AssertionConsumerService
        Binding="{HTTP_POST_BINDING}"
        Location="{acs_escaped}"
        index="0"
        isDefault="true"/>
  </md:SPSSODescriptor>
</md:EntityDescriptor>"#
        ))
    }

    /// [`verify_signature`] on the blocking pool, under the service's
    /// crypto gate (R101W2-01): no verification — even one the transform
    /// allow-list admits — holds an async worker.
    async fn verify_signature_off_worker(
        &self,
        xml: &str,
        config: &FederationConfig,
    ) -> Result<(), FederationError> {
        // #654: a bounded wait. A busy gate is answered as the invalid
        // signature the ACS already answers for a verification that cannot run
        // — the permit is taken before the document is looked at, so the
        // answer reveals nothing about the signature, and an attacker cannot
        // tell "invalid" from "busy".
        let permit = self
            .crypto_gate
            .acquire("saml_acs")
            .await
            .map_err(|_| FederationError::SamlSignatureInvalid(INVALID_SIGNATURE.into()))?;
        let xml = xml.to_owned();
        let config = config.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            verify_signature(xml.as_bytes(), &config)
        })
        .await
        .map_err(|_| {
            FederationError::SamlSignatureInvalid("signature verification did not complete".into())
        })?
    }

    /// Provision a new user or link an existing one to the external
    /// SAML IdP identity.
    async fn provision_or_link_user(
        &self,
        tenant_id: Uuid,
        config_id: Uuid,
        verified: &VerifiedSamlAssertion,
        new_account: &NewAccountGate,
    ) -> Result<FederationCallbackResult, FederationError> {
        let name_id = verified.name_id.as_str();
        let email = verified.email.as_deref();

        // Prefer the email as the username (likely unique per tenant),
        // otherwise use config_id + name_id. Display names are neither stable
        // nor unique, so they are not used.
        let username = email
            .map(String::from)
            .unwrap_or_else(|| unmapped_username(config_id, name_id));

        // Prefer an explicit email attribute; otherwise, if the SAML NameID is
        // itself email-shaped (the common `emailAddress` NameID format), use it
        // directly. Only fall back to a synthetic, namespaced address when the
        // NameID is opaque (e.g. a persistent/transient identifier).
        let user_email = email
            .map(String::from)
            .or_else(|| name_id.contains('@').then(|| name_id.to_string()))
            .unwrap_or_else(|| format!("{name_id}.{config_id}@{PLACEHOLDER_EMAIL_DOMAIN}"));

        Provisioning {
            link_repo: &self.federation_link_repo,
            user_repo: &self.user_repo,
            tenant_id,
            config_id,
            external_subject: name_id,
            // The token exchange takes no SAML provider.
            refuse_raw_link: false,
        }
        .link_or_create(
            NewAccount {
                user_id: axiam_core::id::new_id(),
                username,
                email: user_email.clone(),
                link_email: Some(user_email),
                person: verified.display_name.clone(),
                transient_subject: verified.transient_name_id,
                metadata: serde_json::json!({
                    "federation_config_id": config_id.to_string(),
                    "external_subject": name_id,
                    "provisioned_by": "saml_federation",
                }),
            },
            new_account,
        )
        .await
    }
}

/// Verify the XML signature(s) in a SAML response against the configured
/// IdP signing certificate.
///
/// Behaviour (D-06/D-07/D-08, and D-23 since T23.2.2):
/// - If `config.idp_signing_cert_pem` is `None` → `ConfigIncomplete` (fail
///   closed: the config is not finished).
/// - A `ds:Signature` is accepted in exactly two places — the enveloped
///   child of the `Response` root, or of the `Assertion` that is the
///   root's child — at most one per parent, each with one `Reference` to
///   its parent's `ID` ([`check_signature_placement`]). A signature
///   anywhere else refuses the whole document (`SamlResponseFailed`,
///   XSW).
/// - An accepted signature may name only `enveloped-signature` and the
///   canonicalizations without comments; anything else refuses the document
///   before xmlsec runs (`SamlResponseFailed`, R101W2-01,
///   [`signature_transforms_admitted`]).
/// - If no signature is present → `SamlSignatureInvalid`.
/// - **Every** signature is verified on its own node with xmlsec
///   (`reduce_xml_to_signed_with_allowed_algorithms`, which walks each
///   `ds:Signature` and verifies it individually); any one that does not
///   verify → `SamlSignatureInvalid`. IDs must be unique `NCName`s.
/// - Since #531 only the SHA-2 RSA and ECDSA algorithms verify, unless the
///   config sets `allow_sha1_signatures`; that adds `rsa-sha1`,
///   `ecdsa-sha1` and the SHA-1 digest and nothing else (#606,
///   [`check_sha1_escape_hatch_algorithms`]).
///
/// Before D-23 this called `verify_signed_xml`, which verifies only the
/// **first** `ds:Signature` in document order: a document the IdP signed
/// for another purpose (a logout message, an error response) placed ahead
/// of a forged assertion made the forged one pass.
///
/// Must be called BEFORE `validate_conditions` so that a forged/unsigned
/// assertion is rejected before any claims are trusted, and before
/// [`bind_signature_to_assertion`], which relies on every signature in the
/// document having verified here.
///
/// CPU-bound: the ACS calls it through
/// `SamlFederationService::verify_signature_off_worker`.
fn verify_signature(xml_bytes: &[u8], config: &FederationConfig) -> Result<(), FederationError> {
    let pem = config
        .idp_signing_cert_pem
        .as_deref()
        .ok_or(FederationError::ConfigIncomplete)?;

    let der = crate::cert::pem_cert_to_der(pem)?;
    let cert = samael::crypto::CertificateDer::from(der);

    let xml = std::str::from_utf8(xml_bytes)
        .map_err(|_| FederationError::SamlSignatureInvalid("SAML response is not UTF-8".into()))?;
    let doc = libxml::parser::Parser::default()
        .parse_string_with_options(xml_bytes, receiver_parser_options())
        .map_err(|e| {
            FederationError::SamlSignatureInvalid(format!("SAML response is not XML: {e}"))
        })?;
    if check_signature_placement(&doc)? == 0 {
        return Err(FederationError::SamlSignatureInvalid(
            "SAML response carries no signature".into(),
        ));
    }

    // Every ds:Signature node — after the placement check, exactly the
    // accepted ones — is verified individually against the certificate.
    // PreDigest is the strictest reduce mode: it also refuses a document
    // whose verified references are not one element, or one assertion
    // inside one response.
    //
    // #531 (D-3): only the SHA-2 algorithms the IdP receiver accepts, for
    // the signature and its digests. `allow_sha1_signatures` is the
    // per-federation escape hatch for an IdP that still signs with SHA-1.
    //
    // #606: samael's list has no SHA-1 member, and `None` means "every
    // algorithm xmlsec verifies" (MD5, HMAC, DSA, ...), not "SHA-1 too".
    // So the escape hatch checks the URIs itself, on this document, before
    // samael runs: the SHA-2 list plus `rsa-sha1`/`ecdsa-sha1` and the
    // SHA-1 digest, nothing else. Only then is samael called unrestricted.
    let allowed = if config.allow_sha1_signatures {
        check_sha1_escape_hatch_algorithms(&doc)?;
        None
    } else {
        Some(&ALLOWED_XML_SIGNATURE_ALGORITHMS[..])
    };
    <samael::crypto::XmlSec as samael::crypto::CryptoProvider>::reduce_xml_to_signed_with_allowed_algorithms(
        xml,
        &[cert],
        samael::crypto::ReduceMode::PreDigest,
        allowed,
    )
    .map(|_| ())
    .map_err(|e| FederationError::SamlSignatureInvalid(e.to_string()))
}

// ---------------------------------------------------------------------------
// Helper functions
// ---------------------------------------------------------------------------

const XMLNS_DSIG: &str = "http://www.w3.org/2000/09/xmldsig#";
const XMLNS_SAML_PROTOCOL: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
const XMLNS_SAML_ASSERTION: &str = "urn:oasis:names:tc:SAML:2.0:assertion";

fn xsw_rejected(what: &str) -> FederationError {
    FederationError::SamlResponseFailed(format!(
        "{what} (possible XML Signature Wrapping (XSW) attack rejected)"
    ))
}

fn is_element(node: &libxml::tree::Node, namespace: &str, name: &str) -> bool {
    node.get_name() == name
        && node
            .get_namespace()
            .is_some_and(|ns| ns.get_href() == namespace)
}

/// The signature placement rule (D-23): every element named `Signature`, in
/// any namespace, must be a `ds:Signature` that is the direct child of the
/// `samlp:Response` root or of a `saml:Assertion` that is itself the root's
/// child; at most one per parent; and each must carry exactly one
/// `SignedInfo/Reference`, whose `URI` is `#` + its parent's `ID`.
///
/// Anything else — a signed logout message or error response embedded in
/// `Extensions`, beside the assertion or in its `Advice`; a dummy signature at
/// the root that names the assertion; a second signature in one parent — is an
/// XSW shape and refuses the whole document. So does an accepted signature
/// that names a transform or canonicalization outside
/// [`signature_transforms_admitted`]'s set (R101W2-01). Returns how many
/// signatures were accepted (zero, one or two).
pub(crate) fn check_signature_placement(
    doc: &libxml::tree::Document,
) -> Result<usize, FederationError> {
    let root = doc
        .get_root_element()
        .ok_or_else(|| xsw_rejected("SAML response has no root element"))?;
    if !is_element(&root, XMLNS_SAML_PROTOCOL, "Response") {
        return Err(xsw_rejected("the document root is not a samlp:Response"));
    }
    let mut context = libxml::xpath::Context::new(doc).map_err(|()| {
        FederationError::SamlResponseFailed("XSW check: failed to create XPath context".into())
    })?;
    let signatures = context
        .findnodes("//*[local-name()='Signature']", None)
        .map_err(|()| {
            FederationError::SamlResponseFailed("XSW check: XPath evaluation failed".into())
        })?;

    let mut parents_seen: Vec<*mut libxml::bindings::xmlNode> = Vec::new();
    for signature in &signatures {
        if !is_element(signature, XMLNS_DSIG, "Signature") {
            return Err(xsw_rejected(
                "a Signature element outside the XML-DSig namespace",
            ));
        }
        let parent = signature
            .get_parent()
            .ok_or_else(|| xsw_rejected("a ds:Signature with no parent"))?;
        let parent_is_root = parent.node_ptr() == root.node_ptr();
        let parent_is_root_assertion = is_element(&parent, XMLNS_SAML_ASSERTION, "Assertion")
            && parent
                .get_parent()
                .is_some_and(|grandparent| grandparent.node_ptr() == root.node_ptr());
        if !parent_is_root && !parent_is_root_assertion {
            return Err(xsw_rejected(
                "a ds:Signature outside the Response root and its Assertion",
            ));
        }
        if parents_seen.contains(&parent.node_ptr()) {
            return Err(xsw_rejected("a second ds:Signature under one parent"));
        }
        parents_seen.push(parent.node_ptr());

        let references: Vec<_> = signature
            .get_child_elements()
            .into_iter()
            .filter(|c| is_element(c, XMLNS_DSIG, "SignedInfo"))
            .flat_map(|info| info.get_child_elements())
            .filter(|c| is_element(c, XMLNS_DSIG, "Reference"))
            .collect();
        let parent_id = parent.get_attribute("ID").unwrap_or_default();
        let bound = matches!(
            references.as_slice(),
            [reference] if !parent_id.is_empty()
                && reference.get_attribute("URI").as_deref() == Some(format!("#{parent_id}").as_str())
        );
        if !bound {
            return Err(xsw_rejected(
                "a ds:Signature whose Reference is not exactly its parent element",
            ));
        }
        // R101W2-01: xmlsec evaluates a reference's transforms and the
        // canonicalization before it checks the signature value, so they are
        // held to the set a SAML signature needs before samael runs — on the
        // SHA-2 default path and the SHA-1 escape hatch alike.
        let admitted = signature_transforms_admitted(&mut context, signature).map_err(|()| {
            FederationError::SamlResponseFailed("XSW check: XPath evaluation failed".into())
        })?;
        if !admitted {
            return Err(FederationError::SamlResponseFailed(
                SIGNATURE_TRANSFORMS_REFUSED.into(),
            ));
        }
    }
    Ok(signatures.len())
}

/// The refusal of a signature naming a transform or canonicalization outside
/// the admitted set (R101W2-01). Fixed: nothing the sender wrote is echoed.
const SIGNATURE_TRANSFORMS_REFUSED: &str =
    "a ds:Signature names a transform or canonicalization method outside the admitted set";

/// `rsa-sha1`, the one SHA-1 RSA `SignatureMethod` (XML-DSig 1.0).
const XMLDSIG_RSA_SHA1: &str = "http://www.w3.org/2000/09/xmldsig#rsa-sha1";
/// `ecdsa-sha1`, the one SHA-1 ECDSA `SignatureMethod` (RFC 6931 §2.3.6).
const XMLDSIG_ECDSA_SHA1: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha1";
/// `sha1`, the SHA-1 `DigestMethod` (XML-DSig 1.0).
const XMLDSIG_SHA1: &str = "http://www.w3.org/2000/09/xmldsig#sha1";

/// What `allow_sha1_signatures` admits (#606): the `SignatureMethod` and
/// `DigestMethod` URIs of [`ALLOWED_XML_SIGNATURE_ALGORITHMS`] — the SHA-2 set
/// the default path hands samael, derived from that list so the two cannot
/// drift — plus [`XMLDSIG_RSA_SHA1`], [`XMLDSIG_ECDSA_SHA1`] and
/// [`XMLDSIG_SHA1`]. Like samael's own check, a digest is admitted on its own,
/// not paired with its signature method.
///
/// Checked on **every** element named `Signature`, in any namespace (the
/// placement rule has already refused any that is not an accepted
/// `ds:Signature`), and on every `Reference` of its `SignedInfo`. Exactly one
/// `SignedInfo`, one `SignatureMethod`, at least one `Reference` and one
/// `DigestMethod` per `Reference`, each method with exactly one attribute
/// named `Algorithm` (in any namespace, so the value read here is the one
/// xmlsec's `xmlGetProp` reads) whose value is compared to the admitted URIs
/// exactly. Anything else refuses the document before xmlsec sees it.
fn check_sha1_escape_hatch_algorithms(doc: &libxml::tree::Document) -> Result<(), FederationError> {
    fn refused(what: &str) -> FederationError {
        FederationError::SamlSignatureInvalid(format!(
            "{what} (allow_sha1_signatures admits the SHA-2 algorithms, rsa-sha1, \
             ecdsa-sha1 and the sha1 digest only)"
        ))
    }
    fn dsig_children<'a>(
        node: &'a libxml::tree::Node,
        name: &'a str,
    ) -> impl Iterator<Item = libxml::tree::Node> + 'a {
        node.get_child_elements()
            .into_iter()
            .filter(move |c| is_element(c, XMLNS_DSIG, name))
    }
    fn exactly_one<I: Iterator<Item = libxml::tree::Node>>(
        mut nodes: I,
        what: &str,
    ) -> Result<libxml::tree::Node, FederationError> {
        match (nodes.next(), nodes.next()) {
            (Some(node), None) => Ok(node),
            _ => Err(refused(&format!("not exactly one {what}"))),
        }
    }
    fn algorithm(
        context: &mut libxml::xpath::Context,
        method: &libxml::tree::Node,
        what: &str,
    ) -> Result<String, FederationError> {
        sole_algorithm(context, method)
            .map_err(|()| refused("algorithm check: XPath evaluation failed"))?
            .ok_or_else(|| refused(&format!("a {what} without exactly one Algorithm attribute")))
    }

    let signature_admitted = |uri: &str| {
        uri == XMLDSIG_RSA_SHA1
            || uri == XMLDSIG_ECDSA_SHA1
            || ALLOWED_XML_SIGNATURE_ALGORITHMS
                .iter()
                .any(|a| a.signature_uri() == uri)
    };
    let digest_admitted = |uri: &str| {
        uri == XMLDSIG_SHA1
            || ALLOWED_XML_SIGNATURE_ALGORITHMS
                .iter()
                .any(|a| a.digest_uri() == uri)
    };

    let mut context = libxml::xpath::Context::new(doc)
        .map_err(|()| refused("algorithm check: failed to create XPath context"))?;
    let signatures = context
        .findnodes("//*[local-name()='Signature']", None)
        .map_err(|()| refused("algorithm check: XPath evaluation failed"))?;
    for signature in &signatures {
        if !is_element(signature, XMLNS_DSIG, "Signature") {
            return Err(refused(
                "a Signature element outside the XML-DSig namespace",
            ));
        }
        let signed_info = exactly_one(
            dsig_children(signature, "SignedInfo"),
            "SignedInfo in a ds:Signature",
        )?;
        let method = exactly_one(
            dsig_children(&signed_info, "SignatureMethod"),
            "SignatureMethod in a SignedInfo",
        )?;
        if !signature_admitted(&algorithm(&mut context, &method, "SignatureMethod")?) {
            return Err(refused(
                "a SignatureMethod algorithm outside the admitted set",
            ));
        }
        let references: Vec<_> = dsig_children(&signed_info, "Reference").collect();
        if references.is_empty() {
            return Err(refused("a ds:Signature without a Reference"));
        }
        for reference in &references {
            let digest = exactly_one(
                dsig_children(reference, "DigestMethod"),
                "DigestMethod in a Reference",
            )?;
            if !digest_admitted(&algorithm(&mut context, &digest, "DigestMethod")?) {
                return Err(refused("a DigestMethod algorithm outside the admitted set"));
            }
        }
    }
    Ok(())
}

/// Bind the cryptographically verified XML signature to the assertion actually
/// consumed by `handle_saml_response` (SECFIX-04/SEC-005, tightened by D-23 —
/// XML Signature Wrapping defense).
///
/// `samael::schema::Response` exposes `assertion` as a *scalar*
/// `Option<Assertion>`, so the element whose claims are trusted is whichever
/// one the deserializer bound; this proves, by an independent raw-XML pass
/// (`libxml`, never regex), that it is the signed one:
///
/// 1. Exactly one `<Assertion>` element (namespace-agnostic local name) exists
///    anywhere in the document — rejects the wrapped/duplicated payload shape
///    outright, regardless of signature status.
/// 2. Every signature in the document obeys [`check_signature_placement`].
/// 3. The consumed assertion is the root's child, carries `claimed_assertion_id`,
///    and has its **own enveloped** `ds:Signature` whose single `Reference` is
///    `#claimed_assertion_id`.
///
/// Before D-23, step 3 accepted *any* `Reference` anywhere naming the
/// assertion, verified or not. It now accepts only the assertion's own
/// signature; and since [`SamlFederationService::verify_signature`] verifies
/// every signature the placement rule admits, the reference it reads here is
/// one that verified. Must run AFTER `verify_signature`.
fn bind_signature_to_assertion(
    xml_bytes: &[u8],
    claimed_assertion_id: &str,
) -> Result<Issuers, FederationError> {
    let parser = libxml::parser::Parser::default();
    let doc = parser
        .parse_string_with_options(xml_bytes, receiver_parser_options())
        .map_err(|e| {
            FederationError::SamlResponseFailed(format!(
                "XSW binding check: failed to re-parse SAML response XML: {e}"
            ))
        })?;

    let mut context = libxml::xpath::Context::new(&doc).map_err(|()| {
        FederationError::SamlResponseFailed(
            "XSW binding check: failed to create XPath context".into(),
        )
    })?;

    // 1. Exactly one Assertion element must exist anywhere in the document.
    let assertions = context
        .findnodes("//*[local-name()='Assertion']", None)
        .map_err(|()| {
            FederationError::SamlResponseFailed(
                "XSW binding check: XPath evaluation failed (Assertion)".into(),
            )
        })?;
    if assertions.len() != 1 {
        return Err(FederationError::SamlResponseFailed(format!(
            "expected exactly 1 Assertion element in SAML Response, found {} \
             (possible XML Signature Wrapping attack)",
            assertions.len()
        )));
    }

    // 2. Signatures only where D-23 allows them.
    check_signature_placement(&doc)?;

    // 3. The assertion's own enveloped signature references it.
    let assertion = &assertions[0];
    let root = doc.get_root_element();
    let is_root_child = assertion
        .get_parent()
        .zip(root)
        .is_some_and(|(parent, root)| parent.node_ptr() == root.node_ptr());
    let expected_reference = format!("#{claimed_assertion_id}");
    let own_signature_binds = is_root_child
        && assertion.get_attribute("ID").as_deref() == Some(claimed_assertion_id)
        && assertion
            .get_child_elements()
            .iter()
            .filter(|c| is_element(c, XMLNS_DSIG, "Signature"))
            .flat_map(|sig| sig.get_child_elements())
            .filter(|c| is_element(c, XMLNS_DSIG, "SignedInfo"))
            .flat_map(|info| info.get_child_elements())
            .filter(|c| is_element(c, XMLNS_DSIG, "Reference"))
            .any(|r| r.get_attribute("URI").as_deref() == Some(expected_reference.as_str()));
    if !own_signature_binds {
        return Err(FederationError::SamlResponseFailed(
            "no verified Signature references the consumed Assertion \
             (XML Signature Wrapping rejected)"
                .into(),
        ));
    }

    let issuers_of = |node: &libxml::tree::Node| {
        node.get_child_elements()
            .iter()
            .filter(|c| is_element(c, XMLNS_SAML_ASSERTION, "Issuer"))
            .map(|c| c.get_content())
            .collect()
    };
    Ok(Issuers {
        assertion: issuers_of(assertion),
        response: doc
            .get_root_element()
            .map(|root| issuers_of(&root))
            .unwrap_or_default(),
    })
}

/// Validate the assertion's bearer `<SubjectConfirmation>` /
/// `<SubjectConfirmationData>` (R1.5, closing the SEC-005 residual).
///
/// SAML 2.0 Web-Browser-SSO profile §4.1.4.2-3 requires the SP to reject an
/// assertion unless it carries **at least one** bearer `<SubjectConfirmation>`
/// whose `<SubjectConfirmationData>`
///   * has a `@Recipient` matching the ACS URL the response was delivered to,
///   * has a `@NotOnOrAfter` that has not passed, and
///   * has an `@InResponseTo` matching the SP's outstanding `AuthnRequest`.
///
/// **Why this is not redundant with the checks already done in
/// `handle_saml_response`.** `Response@Destination` and `Response@InResponseTo`
/// live on the `<samlp:Response>` root, which is *outside* the enveloped
/// signature — the IdP signs the `<Assertion>` (see `bind_signature_to_assertion`).
/// An attacker relaying an assertion that the same IdP legitimately minted for a
/// **different** SP can rewrite both attributes for free and pass those checks.
/// `<SubjectConfirmationData>` sits *inside* the signed assertion, so it is the
/// only tamper-proof statement of who the assertion was for and which request it
/// answers. Without this function the cross-SP relay of §4.1.4.3 succeeds.
///
/// **Fail closed.** A missing `<Subject>`, no bearer `<SubjectConfirmation>`, a
/// bearer confirmation with no `<SubjectConfirmationData>`, or confirmation data
/// missing `@Recipient`/`@NotOnOrAfter` are all rejections — never a pass.
/// Bearer confirmation is REQUIRED by the profile, so "the IdP did not send one"
/// describes an unusable assertion, not a permissive default.
///
/// **IdP-initiated (unsolicited) SSO posture.** §4.1.4.2 says `@InResponseTo`
/// MUST be absent for an unsolicited response. AXIAM's posture is that it
/// **does not accept unsolicited/IdP-initiated SSO at all**, on either ACS path,
/// so that branch is unreachable by construction and this function mirrors the
/// posture rather than duplicating it:
///   * the public first-time-SSO path passes the `FederationLoginState.request_id`
///     it stored when it built the `AuthnRequest` (`expected_request_id`), and
///   * the authenticated ACS path, which has no state row, passes
///     `require_in_response_to = true`, which already rejects a `<Response>`
///     without `InResponseTo` before we are reached.
///
/// So `@InResponseTo` is REQUIRED here and must equal the outstanding request id
/// — the caller's stored id when it has one, otherwise the `Response@InResponseTo`
/// the caller insisted on (which cross-binds the unsigned root attribute to the
/// signed assertion). No constraint is imposed only when the caller opted out of
/// both, a configuration no production ACS call site uses. Should AXIAM ever
/// support IdP-initiated SSO, the change belongs here *and* at the caller flags
/// together: accept the absence of `@InResponseTo` and reject its presence.
fn validate_bearer_subject_confirmation(
    assertion: &samael::schema::Assertion,
    now: chrono::DateTime<Utc>,
    response_in_response_to: Option<&str>,
    expected_request_id: Option<&str>,
    expected_recipient: Option<&str>,
    require_in_response_to: bool,
) -> Result<(), FederationError> {
    let subject = assertion.subject.as_ref().ok_or_else(|| {
        FederationError::SamlResponseFailed(
            "Assertion missing required Subject (no bearer SubjectConfirmation possible)".into(),
        )
    })?;

    let bearer: Vec<&samael::schema::SubjectConfirmation> = subject
        .subject_confirmations
        .as_deref()
        .unwrap_or_default()
        .iter()
        .filter(|c| c.method.as_deref() == Some(SUBJECT_CONFIRMATION_METHOD_BEARER))
        .collect();

    if bearer.is_empty() {
        return Err(FederationError::SamlResponseFailed(format!(
            "Assertion carries no bearer SubjectConfirmation \
             (Method=\"{SUBJECT_CONFIRMATION_METHOD_BEARER}\" is REQUIRED by the \
             SAML 2.0 Web-Browser-SSO profile)"
        )));
    }

    // Which AuthnRequest must this confirmation answer? Prefer the caller's
    // stored request id; otherwise fall back to the `Response@InResponseTo` the
    // caller already required to be present. See the posture note above.
    let required_in_response_to: Option<&str> = match expected_request_id {
        Some(id) if !id.is_empty() => Some(id),
        _ if require_in_response_to => response_in_response_to,
        _ => None,
    };

    let expected_recipient = expected_recipient.filter(|r| !r.is_empty());

    // The profile requires only that ONE bearer confirmation satisfy every
    // constraint. Try each, keeping the last failure so the rejection names a
    // concrete violation rather than a generic "nothing matched".
    let mut last_error: Option<FederationError> = None;
    for confirmation in bearer {
        match check_bearer_confirmation_data(
            confirmation,
            now,
            required_in_response_to,
            expected_recipient,
        ) {
            Ok(()) => return Ok(()),
            Err(e) => last_error = Some(e),
        }
    }

    Err(last_error.unwrap_or_else(|| {
        FederationError::SamlResponseFailed(
            "no bearer SubjectConfirmationData satisfied the Web-Browser-SSO profile".into(),
        )
    }))
}

/// Check one bearer `<SubjectConfirmation>`'s `<SubjectConfirmationData>`.
///
/// Every branch is a rejection; `validate_bearer_subject_confirmation` accepts
/// the assertion on the first `Ok`.
fn check_bearer_confirmation_data(
    confirmation: &samael::schema::SubjectConfirmation,
    now: chrono::DateTime<Utc>,
    required_in_response_to: Option<&str>,
    expected_recipient: Option<&str>,
) -> Result<(), FederationError> {
    let data = confirmation
        .subject_confirmation_data
        .as_ref()
        .ok_or_else(|| {
            FederationError::SamlResponseFailed(
                "bearer SubjectConfirmation missing required SubjectConfirmationData".into(),
            )
        })?;

    // --- @Recipient — this assertion must have been minted for THIS SP. ------
    // Presence is REQUIRED unconditionally (§4.1.4.2). The value is compared
    // whenever the caller knows its own ACS URL. Both ACS call sites (the
    // authenticated one and the public form ACS) now supply it (SA-11/N21).
    let recipient = data
        .recipient
        .as_deref()
        .filter(|r| !r.is_empty())
        .ok_or_else(|| {
            FederationError::SamlResponseFailed(
                "SubjectConfirmationData missing required Recipient".into(),
            )
        })?;
    if let Some(expected) = expected_recipient
        && recipient != expected
    {
        return Err(FederationError::SamlResponseFailed(format!(
            "SubjectConfirmationData Recipient mismatch: expected {expected}, got {recipient} \
             (assertion was issued for a different service provider)"
        )));
    }

    // --- @NotOnOrAfter — strict, no leeway; identical to <Conditions>. -------
    let not_on_or_after = data.not_on_or_after.ok_or_else(|| {
        FederationError::SamlResponseFailed(
            "SubjectConfirmationData missing required NotOnOrAfter".into(),
        )
    })?;
    if now >= not_on_or_after {
        return Err(FederationError::SamlResponseFailed(format!(
            "SubjectConfirmationData expired (NotOnOrAfter: {not_on_or_after})"
        )));
    }
    // §4.1.4.2 says @NotBefore MUST NOT be present. We do not reject its mere
    // presence (real IdPs emit it and rejecting would break interop for no
    // security gain), but we do honour it: a confirmation that is not yet valid
    // is not a confirmation.
    if let Some(not_before) = data.not_before
        && now < not_before
    {
        return Err(FederationError::SamlResponseFailed(format!(
            "SubjectConfirmationData not yet valid (NotBefore: {not_before})"
        )));
    }

    // --- @InResponseTo — must answer OUR outstanding AuthnRequest. -----------
    if let Some(expected) = required_in_response_to {
        match data.in_response_to.as_deref() {
            None => {
                return Err(FederationError::SamlResponseFailed(format!(
                    "SubjectConfirmationData missing InResponseTo (expected {expected}; \
                     AXIAM does not accept unsolicited/IdP-initiated responses)"
                )));
            }
            Some(actual) if actual != expected => {
                return Err(FederationError::SamlResponseFailed(format!(
                    "SubjectConfirmationData InResponseTo mismatch: expected {expected}, \
                     got {actual}"
                )));
            }
            _ => {}
        }
    }

    Ok(())
}

/// Extract NameID, session index, and attributes from a SAML assertion.
fn extract_assertion_claims(
    assertion: &samael::schema::Assertion,
) -> Result<SamlAssertionClaims, FederationError> {
    let name_id = assertion
        .subject
        .as_ref()
        .and_then(|s| s.name_id.as_ref())
        .map(|n| n.value.clone())
        .ok_or_else(|| {
            FederationError::SamlResponseFailed("Assertion missing Subject/NameID".into())
        })?;

    let session_index = assertion
        .authn_statements
        .as_ref()
        .and_then(|stmts| stmts.first())
        .and_then(|stmt| stmt.session_index.clone());

    let authn_instant = assertion
        .authn_statements
        .as_ref()
        .and_then(|stmts| stmts.first())
        .and_then(|stmt| stmt.authn_instant);

    let mut attributes: HashMap<String, Vec<String>> = HashMap::new();
    if let Some(attr_statements) = &assertion.attribute_statements {
        for statement in attr_statements {
            for attr in &statement.attributes {
                let attr_name = attr
                    .name
                    .as_deref()
                    .or(attr.friendly_name.as_deref())
                    .unwrap_or("unknown");

                let values: Vec<String> =
                    attr.values.iter().filter_map(|v| v.value.clone()).collect();

                attributes
                    .entry(attr_name.to_string())
                    .or_default()
                    .extend(values);
            }
        }
    }

    Ok(SamlAssertionClaims {
        name_id,
        session_index,
        authn_instant,
        attributes,
    })
}

/// Apply the federation config's attribute_map to resolve email and
/// display name from SAML assertion attributes.
///
/// The attribute_map is a JSON object mapping AXIAM field names to SAML
/// attribute names, e.g.: `{"email": "mail", "name": "displayName"}`.
fn apply_attribute_map(
    claims: &SamlAssertionClaims,
    attribute_map: &serde_json::Value,
) -> (Option<String>, Option<String>) {
    let identity = map_saml_identity(claims, attribute_map);
    (identity.email, identity.display_name)
}

/// Flatten a SAML assertion into the claim object the shared mapper reads.
///
/// The NameID becomes `sub`, so one default map covers OIDC's `sub` and SAML's
/// NameID without a protocol-specific special case. Each attribute contributes
/// its **first** value: SAML attributes are multi-valued and AXIAM's fields are
/// not, and picking the first is what `apply_attribute_map` has always done.
fn saml_claims_object(claims: &SamlAssertionClaims) -> serde_json::Value {
    let mut obj = serde_json::Map::new();
    obj.insert(
        "sub".to_string(),
        serde_json::Value::String(claims.name_id.clone()),
    );
    for (name, values) in &claims.attributes {
        if let Some(first) = values.first() {
            // The NameID is authoritative for `sub`; an IdP that also sends an
            // attribute literally called `sub` must not be able to redefine who
            // signed in.
            if name == "sub" {
                continue;
            }
            obj.insert(name.clone(), serde_json::Value::String(first.clone()));
        }
    }
    serde_json::Value::Object(obj)
}

/// Map a validated SAML assertion onto an AXIAM identity.
///
/// Routed through the same `federation_claims` mapper as OIDC and OAuth2 rather
/// than a third private copy: an operator writing an attribute map should not
/// have to learn which protocol they are configuring, and a mapping bug should
/// be fixable once.
fn map_saml_identity(
    claims: &SamlAssertionClaims,
    attribute_map: &serde_json::Value,
) -> MappedIdentity {
    let obj = saml_claims_object(claims);
    map_identity(
        axiam_core::models::federation::ProviderKind::GenericSaml,
        attribute_map,
        &obj,
    )
    // Infallible in practice: `sub` is always present because the NameID is
    // always present (the assertion validator rejects one without it). The
    // fallback keeps this total rather than panicking on a shape that would be
    // a bug elsewhere.
    .unwrap_or_else(|| MappedIdentity {
        external_subject: claims.name_id.clone(),
        username: None,
        email: None,
        email_verified: true,
        ..MappedIdentity::default()
    })
}

/// Escape XML special characters in attribute values and text content.
fn xml_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// DEFLATE-compress the input bytes (raw deflate, no zlib/gzip headers).
fn deflate_encode(input: &[u8]) -> Result<Vec<u8>, FederationError> {
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(input)
        .map_err(|e| FederationError::Internal(format!("DEFLATE compression failed: {e}")))?;
    encoder
        .finish()
        .map_err(|e| FederationError::Internal(format!("DEFLATE finish failed: {e}")))
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
pub(crate) mod tests {
    // `pub(crate)` so the SAML IdP tests (`saml_idp::tests`) can drive the
    // issuer's output through this SP's own `handle_saml_response_for` — the
    // strongest verifier in the tree — with these same repository stubs.
    use super::*;
    use axiam_core::models::federation::FederationProtocol;

    // -----------------------------------------------------------------------
    // Helpers
    // -----------------------------------------------------------------------

    fn test_cert_pem() -> String {
        std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/saml/signing_cert.pem"),
        )
        .expect("signing_cert.pem must be present in tests/fixtures/saml/")
    }

    fn load_fixture(name: &str) -> Vec<u8> {
        std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/saml")
                .join(name),
        )
        .unwrap_or_else(|_| panic!("fixture {name} must be present"))
    }

    pub(crate) fn test_federation_config(
        cert_pem: Option<String>,
    ) -> axiam_core::models::federation::FederationConfig {
        axiam_core::models::federation::FederationConfig {
            id: Uuid::new_v4(),
            tenant_id: Uuid::new_v4(),
            provider: "test-idp".into(),
            protocol: FederationProtocol::Saml,
            metadata_url: None,
            client_id: "https://sp.example.com".into(),
            client_secret: String::new(),
            attribute_map: serde_json::json!({}),
            enabled: true,
            allowed_algorithms: vec![],
            idp_signing_cert_pem: cert_pem,
            client_secret_ciphertext: None,
            client_secret_nonce: None,
            client_secret_key_version: None,
            native_login: Default::default(),
            token_exchange: Default::default(),
            created_at: Utc::now(),
            updated_at: Utc::now(),
            provider_kind: axiam_core::models::federation::ProviderKind::GenericOidc,
            provider_slug: None,
            allow_tenant_inheritance: false,
            scopes: Vec::new(),
            authorization_endpoint: None,
            token_endpoint: None,
            userinfo_endpoint: None,
            allowed_issuer_tenants: Vec::new(),
            apple_team_id: None,
            apple_key_id: None,
            require_pkce: false,
            button_icon: None,
            allow_sha1_signatures: false,
            manages_accounts: false,
            callback_url_mode: Default::default(),
            idp_metadata_signing_cert_pem: None,
            idp_entity_id: None,
            enforce_idp_issuer: false,
            extra_acs_urls: Vec::new(),
        }
    }

    // Minimal in-memory replay repo for unit tests.
    pub(crate) struct MemReplayRepo(std::sync::Mutex<std::collections::HashSet<(Uuid, String)>>);

    impl MemReplayRepo {
        pub(crate) fn new() -> Self {
            Self(std::sync::Mutex::new(std::collections::HashSet::new()))
        }
    }

    impl axiam_core::repository::AssertionReplayRepository for MemReplayRepo {
        async fn insert_assertion(
            &self,
            tenant_id: Uuid,
            assertion_id: &str,
            _expires_at: chrono::DateTime<Utc>,
        ) -> axiam_core::error::AxiamResult<()> {
            let key = (tenant_id, assertion_id.to_string());
            let mut set = self.0.lock().unwrap();
            if set.contains(&key) {
                Err(axiam_core::error::AxiamError::ReplayDetected)
            } else {
                set.insert(key);
                Ok(())
            }
        }

        async fn cleanup_expired(&self) -> axiam_core::error::AxiamResult<u64> {
            Ok(0)
        }
    }

    // Minimal in-memory repo shims for the other generic params.
    use axiam_core::models::federation::{
        CreateFederationConfig, CreateFederationLink, FederationConfig, FederationLink,
        UpdateFederationConfig,
    };
    use axiam_core::models::user::{CreateUser, UpdateUser, User};
    use axiam_core::repository::{
        FederationConfigRepository, FederationLinkRepository, PaginatedResult, Pagination,
        UserRepository,
    };

    struct NoopFedConfigRepo;
    impl FederationConfigRepository for NoopFedConfigRepo {
        async fn create(
            &self,
            _: CreateFederationConfig,
        ) -> axiam_core::error::AxiamResult<FederationConfig> {
            unimplemented!()
        }
        async fn get_by_id(
            &self,
            _: Uuid,
            _: Uuid,
        ) -> axiam_core::error::AxiamResult<FederationConfig> {
            unimplemented!()
        }
        async fn update(
            &self,
            _: Uuid,
            _: Uuid,
            _: UpdateFederationConfig,
        ) -> axiam_core::error::AxiamResult<FederationConfig> {
            unimplemented!()
        }
        async fn set_idp_entity_id_if_unset(
            &self,
            _: Uuid,
            _: Uuid,
            _: &str,
        ) -> axiam_core::error::AxiamResult<()> {
            Ok(())
        }
        async fn delete(&self, _: Uuid, _: Uuid) -> axiam_core::error::AxiamResult<()> {
            unimplemented!()
        }
        async fn list(
            &self,
            _: Uuid,
            _: Pagination,
        ) -> axiam_core::error::AxiamResult<PaginatedResult<FederationConfig>> {
            unimplemented!()
        }
        async fn list_token_exchange_enabled(
            &self,
            _tenant_id: Uuid,
        ) -> axiam_core::error::AxiamResult<Vec<FederationConfig>> {
            Ok(Vec::new())
        }
        async fn list_all(
            &self,
            _tenant_id: Uuid,
        ) -> axiam_core::error::AxiamResult<Vec<FederationConfig>> {
            Ok(Vec::new())
        }
        async fn list_with_legacy_plaintext_secret(
            &self,
        ) -> axiam_core::error::AxiamResult<Vec<FederationConfig>> {
            unimplemented!()
        }
        async fn set_encrypted_secret(
            &self,
            _: Uuid,
            _: Uuid,
            _: Option<String>,
            _: String,
            _: i64,
        ) -> axiam_core::error::AxiamResult<()> {
            unimplemented!()
        }
    }

    struct NoopFedLinkRepo;
    impl FederationLinkRepository for NoopFedLinkRepo {
        async fn create(
            &self,
            _: CreateFederationLink,
        ) -> axiam_core::error::AxiamResult<FederationLink> {
            unimplemented!()
        }
        async fn get_by_external_subject(
            &self,
            _: Uuid,
            _: Uuid,
            _: &str,
        ) -> axiam_core::error::AxiamResult<FederationLink> {
            unimplemented!()
        }
        async fn get_by_user_id(
            &self,
            _: Uuid,
            _: Uuid,
        ) -> axiam_core::error::AxiamResult<Vec<FederationLink>> {
            unimplemented!()
        }
        async fn link_protocols(
            &self,
            _: Uuid,
            _: Uuid,
        ) -> axiam_core::error::AxiamResult<axiam_core::models::federation::LinkProtocols> {
            unimplemented!()
        }
        async fn delete(&self, _: Uuid, _: Uuid) -> axiam_core::error::AxiamResult<()> {
            unimplemented!()
        }
    }

    struct NoopUserRepo;
    impl UserRepository for NoopUserRepo {
        async fn create(&self, _: CreateUser) -> axiam_core::error::AxiamResult<User> {
            unimplemented!()
        }
        async fn get_by_id(&self, _: Uuid, _: Uuid) -> axiam_core::error::AxiamResult<User> {
            unimplemented!()
        }
        async fn get_by_username(&self, _: Uuid, _: &str) -> axiam_core::error::AxiamResult<User> {
            unimplemented!()
        }
        async fn get_by_email(&self, _: Uuid, _: &str) -> axiam_core::error::AxiamResult<User> {
            unimplemented!()
        }
        async fn update(
            &self,
            _: Uuid,
            _: Uuid,
            _: UpdateUser,
        ) -> axiam_core::error::AxiamResult<User> {
            unimplemented!()
        }
        async fn delete(&self, _: Uuid, _: Uuid) -> axiam_core::error::AxiamResult<()> {
            unimplemented!()
        }
        async fn update_totp_step(
            &self,
            _: Uuid,
            _: Uuid,
            _: u64,
        ) -> axiam_core::error::AxiamResult<bool> {
            unimplemented!()
        }
        async fn list(
            &self,
            _: Uuid,
            _: Pagination,
        ) -> axiam_core::error::AxiamResult<PaginatedResult<User>> {
            unimplemented!()
        }
        async fn increment_failed_logins(
            &self,
            _: Uuid,
            _: Uuid,
            _: u32,
            _: i64,
            _: f64,
            _: i64,
        ) -> axiam_core::error::AxiamResult<()> {
            unimplemented!()
        }
        async fn anonymize_user(
            &self,
            _: Uuid,
            _: Uuid,
            _: &str,
            _: &str,
        ) -> axiam_core::error::AxiamResult<()> {
            unimplemented!()
        }
    }

    fn make_service()
    -> SamlFederationService<NoopFedConfigRepo, NoopFedLinkRepo, NoopUserRepo, MemReplayRepo> {
        SamlFederationService::new(
            NoopFedConfigRepo,
            NoopFedLinkRepo,
            NoopUserRepo,
            MemReplayRepo::new(),
            reqwest::Client::new(),
        )
    }

    /// R101W2-01: the ACS verifies on the blocking pool under the service's
    /// crypto gate — with no permit free it waits, holding no worker, and it
    /// completes as soon as one is.
    #[tokio::test]
    async fn r101w2_01_acs_verification_waits_for_the_crypto_gate() {
        let gate = Arc::new(Semaphore::new(0));
        let svc = make_service().with_crypto_gate(CryptoGate::new(
            Arc::clone(&gate),
            std::time::Duration::from_secs(30),
        ));
        let xml = String::from_utf8(load_fixture("well_signed_response.xml")).unwrap();
        let config = test_federation_config(Some(test_cert_pem()));
        let pending = svc.verify_signature_off_worker(&xml, &config);
        tokio::pin!(pending);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(200), &mut pending)
                .await
                .is_err(),
            "no permit, no verification"
        );
        gate.add_permits(1);
        pending.await.expect("verifies once a permit is free");
        assert_eq!(gate.available_permits(), 1, "the permit is returned");
    }

    /// #654 (R101-02): with every permit held the ACS's verification gives up
    /// after the configured wait — within it plus a margin — and answers the
    /// refusal it already has for a signature that did not verify, so a busy
    /// gate and an invalid signature read alike. A bounded waiter queued behind
    /// it (the CRL re-sign's shape) then gets the next permit released.
    #[tokio::test]
    async fn r101_02_acs_verification_gives_up_when_the_gate_is_held() {
        let gate = Arc::new(Semaphore::new(1));
        let held = Arc::clone(&gate).acquire_owned().await.unwrap();
        let wait = std::time::Duration::from_millis(500);
        let svc = make_service().with_crypto_gate(CryptoGate::new(Arc::clone(&gate), wait));
        let xml = String::from_utf8(load_fixture("well_signed_response.xml")).unwrap();
        let config = test_federation_config(Some(test_cert_pem()));

        let started = std::time::Instant::now();
        let err = svc
            .verify_signature_off_worker(&xml, &config)
            .await
            .expect_err("a held gate refuses");
        let took = started.elapsed();
        assert!(
            matches!(err, FederationError::SamlSignatureInvalid(_)),
            "the invalid-signature refusal, got {err:?}"
        );
        // The refusal reads as the one a signature that does not verify gets,
        // word for word: the ACS puts the reason in its body.
        let tampered = load_fixture("tampered_response.xml");
        let invalid = verify_signature(&tampered, &config).unwrap_err();
        assert_eq!(
            err.to_string(),
            invalid.to_string(),
            "a busy gate reads like an invalid signature"
        );
        assert!(took >= wait, "waited the bound ({took:?})");
        assert!(
            took < wait + std::time::Duration::from_secs(2),
            "within the bound plus a margin ({took:?})"
        );

        // A bounded waiter behind the timed-out ACS is served on release.
        let waiter = {
            let gate = Arc::clone(&gate);
            tokio::spawn(async move {
                tokio::time::timeout(std::time::Duration::from_secs(5), gate.acquire_owned())
                    .await
                    .map(|p| p.is_ok())
            })
        };
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        drop(held);
        assert_eq!(waiter.await.unwrap(), Ok(true), "the next permit is served");
        assert_eq!(gate.available_permits(), 1, "no permit leaked");
    }

    // -----------------------------------------------------------------------
    // Signature verification tests (compiled with the `saml` feature, which
    // pulls samael's xmlsec backend; needs Debian libxmlsec1 1.2.x at build time)
    // -----------------------------------------------------------------------

    /// Verifies that a well-formed, correctly-signed SAML response passes.
    #[test]
    fn verify_accepts_well_signed_response() {
        let xml = load_fixture("well_signed_response.xml");
        let config = test_federation_config(Some(test_cert_pem()));
        verify_signature(&xml, &config).expect("well-signed response should pass verification");
    }

    /// Verifies that a response with a tampered body is rejected (digest mismatch).
    #[test]
    fn verify_rejects_tampered_body() {
        let xml = load_fixture("tampered_response.xml");
        let config = test_federation_config(Some(test_cert_pem()));
        let err = verify_signature(&xml, &config).expect_err("tampered response must be rejected");
        assert!(
            matches!(err, FederationError::SamlSignatureInvalid(_)),
            "expected SamlSignatureInvalid, got: {err:?}"
        );
    }

    /// Verifies that a response with the signature block stripped is rejected.
    #[test]
    fn verify_rejects_missing_signature() {
        let raw = load_fixture("well_signed_response.xml");
        let xml_str = String::from_utf8(raw).unwrap();
        // Strip the ds:Signature block.
        let stripped = xml_str
            .lines()
            .filter(|l| !l.contains("<ds:Signature") && !l.contains("</ds:Signature"))
            .collect::<Vec<_>>()
            .join("\n");
        let config = test_federation_config(Some(test_cert_pem()));
        let err = verify_signature(stripped.as_bytes(), &config)
            .expect_err("unsigned response must be rejected");
        assert!(
            matches!(err, FederationError::SamlSignatureInvalid(_)),
            "expected SamlSignatureInvalid, got: {err:?}"
        );
    }

    /// Verifies that ConfigIncomplete is returned when no cert is configured.
    #[test]
    fn verify_rejects_when_no_cert_configured() {
        let xml = b"<whatever/>";
        let config = test_federation_config(None);
        let err =
            verify_signature(xml, &config).expect_err("missing cert must return ConfigIncomplete");
        assert!(
            matches!(err, FederationError::ConfigIncomplete),
            "expected ConfigIncomplete, got: {err:?}"
        );
    }

    /// #606: the escape hatch's URI check on its own, over the shapes samael's
    /// deserializer usually refuses before it (so the check does not lean on
    /// that), and over a signature anywhere in the document.
    #[test]
    fn the_sha1_escape_hatch_check_refuses_malformed_methods() {
        const RSA_SHA1: &str = r#"Algorithm="http://www.w3.org/2000/09/xmldsig#rsa-sha1""#;
        const SHA1: &str = r#"Algorithm="http://www.w3.org/2000/09/xmldsig#sha1""#;
        const MD5: &str = r#"Algorithm="http://www.w3.org/2001/04/xmldsig-more#md5""#;
        fn doc(signed_info: &str) -> String {
            format!(
                r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" xmlns:x="urn:x"><saml:Assertion><ds:Signature>{signed_info}</ds:Signature></saml:Assertion></samlp:Response>"#
            )
        }
        fn check(xml: &str) -> Result<(), FederationError> {
            let doc = libxml::parser::Parser::default()
                .parse_string_with_options(xml.as_bytes(), receiver_parser_options())
                .expect("parse");
            check_sha1_escape_hatch_algorithms(&doc)
        }
        let reference = |digest: &str| {
            format!(r##"<ds:Reference URI="#a"><ds:DigestMethod {digest}/></ds:Reference>"##)
        };

        let good = format!(
            r#"<ds:SignedInfo><ds:SignatureMethod {RSA_SHA1}/>{}</ds:SignedInfo>"#,
            reference(SHA1)
        );
        check(&doc(&good)).expect("rsa-sha1 over sha1 is admitted");

        let refused = [
            ("no SignedInfo", String::new(), "SignedInfo"),
            (
                "two SignedInfos",
                format!("{good}{good}"),
                "SignedInfo in a ds:Signature",
            ),
            (
                "no SignatureMethod",
                format!("<ds:SignedInfo>{}</ds:SignedInfo>", reference(SHA1)),
                "SignatureMethod in a SignedInfo",
            ),
            (
                "a SignatureMethod with no Algorithm",
                format!(
                    "<ds:SignedInfo><ds:SignatureMethod/>{}</ds:SignedInfo>",
                    reference(SHA1)
                ),
                "Algorithm attribute",
            ),
            (
                "a second, namespaced Algorithm",
                format!(
                    r#"<ds:SignedInfo><ds:SignatureMethod x:{} {RSA_SHA1}/>{}</ds:SignedInfo>"#,
                    MD5,
                    reference(SHA1)
                ),
                "Algorithm attribute",
            ),
            (
                "no Reference",
                format!(r#"<ds:SignedInfo><ds:SignatureMethod {RSA_SHA1}/></ds:SignedInfo>"#),
                "without a Reference",
            ),
            (
                "an MD5 digest on the second Reference",
                format!(
                    r#"<ds:SignedInfo><ds:SignatureMethod {RSA_SHA1}/>{}{}</ds:SignedInfo>"#,
                    reference(SHA1),
                    reference(MD5)
                ),
                "DigestMethod algorithm",
            ),
            (
                "two DigestMethods",
                format!(
                    r##"<ds:SignedInfo><ds:SignatureMethod {RSA_SHA1}/><ds:Reference URI="#a"><ds:DigestMethod {SHA1}/><ds:DigestMethod {MD5}/></ds:Reference></ds:SignedInfo>"##
                ),
                "DigestMethod in a Reference",
            ),
            (
                "methods outside the XML-DSig namespace",
                format!(
                    r#"<ds:SignedInfo><x:SignatureMethod {RSA_SHA1}/>{}</ds:SignedInfo>"#,
                    reference(SHA1)
                ),
                "SignatureMethod in a SignedInfo",
            ),
        ];
        for (shape, signed_info, what) in refused {
            let result = check(&doc(&signed_info));
            assert!(
                matches!(&result, Err(FederationError::SamlSignatureInvalid(m)) if m.contains(what)),
                "{shape}: refused ({what}): {result:?}"
            );
        }

        // A second signature, anywhere, is checked as well; a `Signature` in
        // another namespace is refused rather than skipped.
        let md5_signed_info = format!(
            r#"<ds:SignedInfo><ds:SignatureMethod {RSA_SHA1}/>{}</ds:SignedInfo>"#,
            reference(MD5)
        );
        for xml in [
            doc(&good).replace(
                "<saml:Assertion>",
                &format!("<ds:Signature>{md5_signed_info}</ds:Signature><saml:Assertion>"),
            ),
            doc(&good).replace(
                "</saml:Assertion>",
                &format!("</saml:Assertion><x:Signature>{good}</x:Signature>"),
            ),
        ] {
            assert!(
                matches!(check(&xml), Err(FederationError::SamlSignatureInvalid(_))),
                "{xml}"
            );
        }
    }

    // -----------------------------------------------------------------------
    // Replay detection test (no xmlsec dependency — uses MemReplayRepo)
    // -----------------------------------------------------------------------

    /// Tests that `insert_assertion` is called and the second submission of
    /// the same assertion ID returns AssertionReplay.
    ///
    /// This test works without the xmlsec feature because it bypasses
    /// `verify_signature` by calling the replay repo directly on the service's
    /// internal `replay_repo`.
    #[tokio::test]
    async fn acs_rejects_replayed_assertion_via_replay_repo() {
        let tenant_id = Uuid::new_v4();
        let assertion_id = "replay-victim-1";
        let expires_at = Utc::now() + chrono::Duration::hours(1);

        let repo = MemReplayRepo::new();

        // First insertion must succeed.
        repo.insert_assertion(tenant_id, assertion_id, expires_at)
            .await
            .expect("first insert should succeed");

        // Second insertion of the same ID must fail with ReplayDetected.
        let err = repo
            .insert_assertion(tenant_id, assertion_id, expires_at)
            .await
            .expect_err("second insert should return ReplayDetected");

        assert!(
            matches!(err, axiam_core::error::AxiamError::ReplayDetected),
            "expected ReplayDetected, got: {err:?}"
        );
    }

    // -----------------------------------------------------------------------
    // R5 additions — stateful repo stubs + non-xmlsec logic coverage
    //
    // These drive `handle_saml_response` end-to-end against the committed
    // xmlsec fixtures (the ONLY source of signed XML) plus stateful in-memory
    // repos, and unit-test the pure helpers (`extract_assertion_claims`,
    // `apply_attribute_map`, `bind_signature_to_assertion`, `deflate_encode`,
    // `xml_escape`) and the guard clauses of `build_authn_request` /
    // `generate_sp_metadata` that run before any network I/O.
    // -----------------------------------------------------------------------

    use std::str::FromStr;
    use std::sync::Mutex;

    use axiam_core::models::user::{CollisionAttribute, IdentityCollision, UserStatus};

    /// Config repo that returns a preset config (or NotFound if `None`).
    pub(crate) struct MapConfigRepo {
        pub(crate) config: Option<FederationConfig>,
    }
    impl FederationConfigRepository for MapConfigRepo {
        async fn create(
            &self,
            _: CreateFederationConfig,
        ) -> axiam_core::error::AxiamResult<FederationConfig> {
            unimplemented!()
        }
        async fn get_by_id(
            &self,
            _: Uuid,
            _: Uuid,
        ) -> axiam_core::error::AxiamResult<FederationConfig> {
            self.config.clone().ok_or(AxiamError::NotFound {
                entity: "federation_config".into(),
                id: "missing-cfg".into(),
            })
        }
        async fn update(
            &self,
            _: Uuid,
            _: Uuid,
            _: UpdateFederationConfig,
        ) -> axiam_core::error::AxiamResult<FederationConfig> {
            unimplemented!()
        }
        async fn set_idp_entity_id_if_unset(
            &self,
            _: Uuid,
            _: Uuid,
            _: &str,
        ) -> axiam_core::error::AxiamResult<()> {
            Ok(())
        }
        async fn delete(&self, _: Uuid, _: Uuid) -> axiam_core::error::AxiamResult<()> {
            unimplemented!()
        }
        async fn list(
            &self,
            _: Uuid,
            _: Pagination,
        ) -> axiam_core::error::AxiamResult<PaginatedResult<FederationConfig>> {
            unimplemented!()
        }
        async fn list_token_exchange_enabled(
            &self,
            _tenant_id: Uuid,
        ) -> axiam_core::error::AxiamResult<Vec<FederationConfig>> {
            Ok(Vec::new())
        }
        async fn list_all(
            &self,
            _tenant_id: Uuid,
        ) -> axiam_core::error::AxiamResult<Vec<FederationConfig>> {
            Ok(Vec::new())
        }
        async fn list_with_legacy_plaintext_secret(
            &self,
        ) -> axiam_core::error::AxiamResult<Vec<FederationConfig>> {
            unimplemented!()
        }
        async fn set_encrypted_secret(
            &self,
            _: Uuid,
            _: Uuid,
            _: Option<String>,
            _: String,
            _: i64,
        ) -> axiam_core::error::AxiamResult<()> {
            unimplemented!()
        }
    }

    /// Link repo that records created links and can be configured to return an
    /// existing link, a NotFound (→ provisioning path), a generic DB error, or
    /// a create failure.
    pub(crate) struct RecordingLinkRepo {
        existing: Option<FederationLink>,
        get_returns_db_error: bool,
        fail_create: bool,
        created: Mutex<Vec<CreateFederationLink>>,
    }
    impl RecordingLinkRepo {
        pub(crate) fn provisioning() -> Self {
            Self {
                existing: None,
                get_returns_db_error: false,
                fail_create: false,
                created: Mutex::new(Vec::new()),
            }
        }
    }
    impl FederationLinkRepository for RecordingLinkRepo {
        async fn create(
            &self,
            input: CreateFederationLink,
        ) -> axiam_core::error::AxiamResult<FederationLink> {
            if self.fail_create {
                return Err(AxiamError::Database("link create boom".into()));
            }
            let link = FederationLink {
                id: Uuid::new_v4(),
                tenant_id: input.tenant_id,
                user_id: input.user_id,
                federation_config_id: input.federation_config_id,
                external_subject: input.external_subject.clone(),
                external_email: input.external_email.clone(),
                created_at: Utc::now(),
                updated_at: Utc::now(),
            };
            self.created.lock().unwrap().push(input);
            Ok(link)
        }
        async fn get_by_external_subject(
            &self,
            _: Uuid,
            _: Uuid,
            _: &str,
        ) -> axiam_core::error::AxiamResult<FederationLink> {
            if self.get_returns_db_error {
                return Err(AxiamError::Database("link lookup boom".into()));
            }
            self.existing.clone().ok_or(AxiamError::NotFound {
                entity: "federation_link".into(),
                id: "no-link".into(),
            })
        }
        async fn get_by_user_id(
            &self,
            _: Uuid,
            _: Uuid,
        ) -> axiam_core::error::AxiamResult<Vec<FederationLink>> {
            unimplemented!()
        }
        async fn link_protocols(
            &self,
            _: Uuid,
            _: Uuid,
        ) -> axiam_core::error::AxiamResult<axiam_core::models::federation::LinkProtocols> {
            unimplemented!()
        }
        async fn delete(&self, _: Uuid, _: Uuid) -> axiam_core::error::AxiamResult<()> {
            unimplemented!()
        }
    }

    /// User repo that records created users and can be configured with a preset
    /// user for `get_by_id` (existing-link path) or a create failure.
    pub(crate) struct RecordingUserRepo {
        preset: Option<User>,
        fail_create: bool,
        /// The username and address of accounts that are there already.
        taken: Vec<(&'static str, &'static str)>,
        created: Mutex<Vec<CreateUser>>,
    }
    /// The row `input` makes.
    fn stored(id: Uuid, input: &CreateUser) -> User {
        User {
            id,
            tenant_id: input.tenant_id,
            username: input.username.clone(),
            email: input.email.clone(),
            password_hash: "x".into(),
            status: UserStatus::Active,
            mfa_enabled: false,
            mfa_secret: None,
            totp_last_used_step: None,
            failed_login_attempts: 0,
            last_failed_login_at: None,
            locked_until: None,
            password_failures: 0,
            email_verified_at: None,
            email_provenance: None,
            deletion_pending: false,
            scheduled_purge_at: None,
            phone_number: None,
            phone_number_verified_at: None,
            address: None,
            directory_external_id: None,
            credential_changed_at: None,
            credential_version: 0,
            metadata: input.metadata.clone().unwrap_or(serde_json::Value::Null),
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }
    impl RecordingUserRepo {
        fn holder(
            &self,
            held: impl Fn(&(&'static str, &'static str)) -> bool,
        ) -> axiam_core::error::AxiamResult<User> {
            let (name, email) =
                self.taken
                    .iter()
                    .find(|account| held(account))
                    .ok_or(AxiamError::NotFound {
                        entity: "user".into(),
                        id: "free".into(),
                    })?;
            Ok(stored(
                Uuid::new_v4(),
                &CreateUser {
                    tenant_id: Uuid::new_v4(),
                    username: (*name).into(),
                    email: (*email).into(),
                    password: String::new(),
                    metadata: None,
                },
            ))
        }

        pub(crate) fn provisioning() -> Self {
            Self {
                preset: None,
                fail_create: false,
                taken: Vec::new(),
                created: Mutex::new(Vec::new()),
            }
        }
    }
    impl UserRepository for RecordingUserRepo {
        async fn find_identity_collision(
            &self,
            _: Uuid,
            names: &[String],
        ) -> axiam_core::error::AxiamResult<Option<IdentityCollision>> {
            let named = |held: &str| names.iter().any(|n| n.eq_ignore_ascii_case(held));
            Ok(self
                .taken
                .iter()
                .find(|(name, email)| named(name) || named(email))
                .map(|(name, _)| IdentityCollision {
                    user_id: Uuid::new_v4(),
                    attribute: if named(name) {
                        CollisionAttribute::Username
                    } else {
                        CollisionAttribute::Email
                    },
                }))
        }
        async fn create(&self, input: CreateUser) -> axiam_core::error::AxiamResult<User> {
            self.create_with_id(Uuid::new_v4(), input).await
        }
        async fn create_with_id(
            &self,
            id: Uuid,
            input: CreateUser,
        ) -> axiam_core::error::AxiamResult<User> {
            if self.fail_create {
                return Err(AxiamError::Database("user create boom".into()));
            }
            if self
                .taken
                .iter()
                .any(|(name, email)| input.username == *name || input.email == *email)
            {
                return Err(AxiamError::AlreadyExists {
                    entity: "user".into(),
                });
            }
            let user = stored(id, &input);
            self.created.lock().unwrap().push(input);
            Ok(user)
        }
        async fn get_by_id(&self, _: Uuid, _: Uuid) -> axiam_core::error::AxiamResult<User> {
            self.preset.clone().ok_or(AxiamError::NotFound {
                entity: "user".into(),
                id: "no-user".into(),
            })
        }
        async fn get_by_username(
            &self,
            _: Uuid,
            wanted: &str,
        ) -> axiam_core::error::AxiamResult<User> {
            self.holder(|(name, _)| *name == wanted)
        }
        async fn get_by_email(
            &self,
            _: Uuid,
            wanted: &str,
        ) -> axiam_core::error::AxiamResult<User> {
            self.holder(|(_, email)| *email == wanted)
        }
        async fn update(
            &self,
            _: Uuid,
            _: Uuid,
            _: UpdateUser,
        ) -> axiam_core::error::AxiamResult<User> {
            unimplemented!()
        }
        async fn delete(&self, _: Uuid, _: Uuid) -> axiam_core::error::AxiamResult<()> {
            unimplemented!()
        }
        async fn update_totp_step(
            &self,
            _: Uuid,
            _: Uuid,
            _: u64,
        ) -> axiam_core::error::AxiamResult<bool> {
            unimplemented!()
        }
        async fn list(
            &self,
            _: Uuid,
            _: Pagination,
        ) -> axiam_core::error::AxiamResult<PaginatedResult<User>> {
            unimplemented!()
        }
        async fn increment_failed_logins(
            &self,
            _: Uuid,
            _: Uuid,
            _: u32,
            _: i64,
            _: f64,
            _: i64,
        ) -> axiam_core::error::AxiamResult<()> {
            unimplemented!()
        }
        async fn anonymize_user(
            &self,
            _: Uuid,
            _: Uuid,
            _: &str,
            _: &str,
        ) -> axiam_core::error::AxiamResult<()> {
            unimplemented!()
        }
    }

    pub(crate) type AcsService =
        SamlFederationService<MapConfigRepo, RecordingLinkRepo, RecordingUserRepo, MemReplayRepo>;

    /// A federation config wired to the committed fixtures: `client_id` matches
    /// the fixture Audience (`https://sp.example.com`), cert matches the
    /// fixture signature, attribute_map resolves `email`.
    fn acs_config() -> FederationConfig {
        let mut c = test_federation_config(Some(test_cert_pem()));
        c.attribute_map = serde_json::json!({ "email": "email", "display_name": "displayName" });
        c.provider_kind = axiam_core::models::federation::ProviderKind::GenericSaml;
        // A provider created since 1.10.0, with the fixtures' issuer.
        c.idp_entity_id = Some("https://idp.example.com".into());
        c.enforce_idp_issuer = true;
        c
    }

    pub(crate) fn make_acs_service(
        config: Option<FederationConfig>,
        link: RecordingLinkRepo,
        user: RecordingUserRepo,
    ) -> AcsService {
        SamlFederationService::new(
            MapConfigRepo { config },
            link,
            user,
            MemReplayRepo::new(),
            reqwest::Client::new(),
        )
    }

    fn well_signed_b64() -> String {
        STANDARD.encode(load_fixture("well_signed_response.xml"))
    }

    // ----- handle_saml_response: full happy-path provisioning -----

    #[tokio::test]
    async fn handle_saml_response_provisions_new_user() {
        let tenant = Uuid::new_v4();
        let cfg = acs_config();
        let cfg_id = cfg.id;
        let svc = make_acs_service(
            Some(cfg),
            RecordingLinkRepo::provisioning(),
            RecordingUserRepo::provisioning(),
        );

        let result = svc
            .handle_saml_response(tenant, cfg_id, &well_signed_b64(), None, None, None, false)
            .await
            .expect("well-signed fixture should provision a user");

        assert!(
            result.newly_provisioned,
            "expected a freshly provisioned user"
        );
        // NameID in the fixture is `user@example.com`; the `email` attribute
        // maps to the same value, so username and email both resolve to it.
        assert_eq!(result.user.email, "user@example.com");
        assert_eq!(result.user.username, "user@example.com");
        assert_eq!(result.federation_link.external_subject, "user@example.com");
    }

    // ----- handle_saml_response: a name or an address that is taken (A-O4) -----

    /// The fixture's person, beside an account holding `name` and `email`.
    async fn first_sign_in_beside(
        name: &'static str,
        email: &'static str,
    ) -> (
        AcsService,
        Result<FederationCallbackResult, FederationError>,
    ) {
        let cfg = acs_config();
        let cfg_id = cfg.id;
        let svc = make_acs_service(
            Some(cfg),
            RecordingLinkRepo::provisioning(),
            RecordingUserRepo {
                taken: vec![(name, email)],
                ..RecordingUserRepo::provisioning()
            },
        );
        let result = svc
            .handle_saml_response(
                Uuid::new_v4(),
                cfg_id,
                &well_signed_b64(),
                None,
                None,
                None,
                false,
            )
            .await;
        (svc, result)
    }

    /// A username alone is nobody's identity: the newcomer gets a variant of
    /// it, as through an OIDC provider, and the other account is not joined.
    #[tokio::test]
    async fn a_first_saml_sign_in_whose_username_is_taken_gets_a_free_variant() {
        let (svc, result) = first_sign_in_beside("user@example.com", "other@example.com").await;
        let user = result.expect("provisioned").user;
        assert!(
            user.username.starts_with("user@example.com-"),
            "the newcomer gets a variant of the taken name"
        );
        assert_eq!(user.email, "user@example.com");
        let links = svc.federation_link_repo.created.lock().unwrap();
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].user_id, user.id);
    }

    /// TA-02: a mapped username that is another account's address, in any
    /// letter case, would take that person's sign-in by address: the sign-in
    /// looks names up first. The newcomer gets a variant.
    #[tokio::test]
    async fn ta_02_a_mapped_username_that_is_anothers_address_is_not_taken() {
        let links = RecordingLinkRepo::provisioning();
        let users = RecordingUserRepo {
            taken: vec![("bob", "bob@corp.test")],
            ..RecordingUserRepo::provisioning()
        };
        let user = crate::provisioning::Provisioning {
            link_repo: &links,
            user_repo: &users,
            tenant_id: Uuid::new_v4(),
            config_id: Uuid::new_v4(),
            external_subject: "nid-1",
            refuse_raw_link: false,
        }
        .link_or_create(
            crate::provisioning::NewAccount {
                user_id: Uuid::new_v4(),
                username: "Bob@corp.test".into(),
                email: "mallory@corp.test".into(),
                link_email: None,
                person: None,
                transient_subject: false,
                metadata: serde_json::json!({}),
            },
            &NewAccountGate::open(),
        )
        .await
        .expect("provisioned")
        .user;
        assert!(
            user.username.starts_with("Bob@corp.test-"),
            "got {}",
            user.username
        );
    }

    /// An address that has an account is the clear refusal OIDC gives. Nothing
    /// is written.
    #[tokio::test]
    async fn a_first_saml_sign_in_whose_address_is_taken_is_a_conflict() {
        let (svc, result) = first_sign_in_beside("other", "user@example.com").await;
        let error = result.map(|_| ()).unwrap_err();
        assert!(
            matches!(error, FederationError::ProvisioningConflict { .. }),
            "{error:?}"
        );
        assert!(svc.user_repo.created.lock().unwrap().is_empty());
        assert!(svc.federation_link_repo.created.lock().unwrap().is_empty());
    }

    /// LINK-AT-SIGN-IN: whom the refusal names. The address must be the
    /// provider's own, and the subject one that comes again.
    #[tokio::test]
    async fn the_conflict_names_a_candidate_only_for_an_address_and_subject_that_last() {
        use crate::error::LinkCandidate;

        async fn candidate(verified: VerifiedSamlAssertion) -> Option<Box<LinkCandidate>> {
            let svc = make_acs_service(
                Some(acs_config()),
                RecordingLinkRepo::provisioning(),
                RecordingUserRepo {
                    taken: vec![
                        ("ada", "ada@example.com"),
                        ("made-up", "x@federated.local"),
                        ("made-up-2", "x@FEDERATED.local"),
                    ],
                    ..RecordingUserRepo::provisioning()
                },
            );
            let result = svc
                .provision_or_link_user(
                    Uuid::new_v4(),
                    Uuid::new_v4(),
                    &verified,
                    &NewAccountGate::open(),
                )
                .await;
            match result.map(|_| ()) {
                Err(FederationError::ProvisioningConflict { candidate, .. }) => candidate,
                other => panic!("expected a conflict: {other:?}"),
            }
        }
        let assertion =
            |name_id: &str, email: Option<&str>, name: Option<&str>| VerifiedSamlAssertion {
                name_id: name_id.into(),
                transient_name_id: false,
                email: email.map(Into::into),
                display_name: name.map(Into::into),
                authn_instant: None,
            };

        let by_attribute = assertion("nid-1", Some("ada@example.com"), Some("Ada L."));
        let found = candidate(by_attribute.clone()).await.expect("a candidate");
        assert_eq!(found.external_subject, "nid-1");
        assert_eq!(found.email, "ada@example.com");
        assert_eq!(found.display_name.as_deref(), Some("Ada L."));

        // The address may be the NameID itself; the address again is no name.
        for name in [None, Some("ADA@example.com"), Some(" ")] {
            let found = candidate(assertion("ada@example.com", None, name))
                .await
                .expect("a candidate");
            assert_eq!(found.external_subject, "ada@example.com");
            assert_eq!(found.display_name, None, "{name:?}");
        }

        let transient = VerifiedSamlAssertion {
            transient_name_id: true,
            ..by_attribute
        };
        assert_eq!(candidate(transient).await, None);
        for made_up in ["x@federated.local", "x@FEDERATED.local"] {
            assert_eq!(candidate(assertion("n", Some(made_up), None)).await, None);
        }
    }

    // ----- handle_saml_response: existing link returns the linked user -----

    #[tokio::test]
    async fn handle_saml_response_returns_existing_link() {
        let tenant = Uuid::new_v4();
        let cfg = acs_config();
        let cfg_id = cfg.id;
        let user_id = Uuid::new_v4();

        let preset_user = User {
            id: user_id,
            tenant_id: tenant,
            username: "existing".into(),
            email: "existing@example.com".into(),
            password_hash: "x".into(),
            status: UserStatus::Active,
            mfa_enabled: false,
            mfa_secret: None,
            totp_last_used_step: None,
            failed_login_attempts: 0,
            last_failed_login_at: None,
            locked_until: None,
            password_failures: 0,
            email_verified_at: None,
            email_provenance: None,
            deletion_pending: false,
            scheduled_purge_at: None,
            phone_number: None,
            phone_number_verified_at: None,
            address: None,
            directory_external_id: None,
            credential_changed_at: None,
            credential_version: 0,
            metadata: serde_json::Value::Null,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        let existing_link = FederationLink {
            id: Uuid::new_v4(),
            tenant_id: tenant,
            user_id,
            federation_config_id: cfg_id,
            external_subject: "user@example.com".into(),
            external_email: Some("existing@example.com".into()),
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };

        let link_repo = RecordingLinkRepo {
            existing: Some(existing_link),
            get_returns_db_error: false,
            fail_create: false,
            created: Mutex::new(Vec::new()),
        };
        let user_repo = RecordingUserRepo {
            taken: Vec::new(),
            preset: Some(preset_user),
            fail_create: false,
            created: Mutex::new(Vec::new()),
        };

        let svc = make_acs_service(Some(cfg), link_repo, user_repo);
        let result = svc
            .handle_saml_response(tenant, cfg_id, &well_signed_b64(), None, None, None, false)
            .await
            .expect("existing link should resolve");

        assert!(
            !result.newly_provisioned,
            "existing link must not re-provision"
        );
        assert_eq!(result.user.id, user_id);
    }

    // ----- handle_saml_response: replay is rejected on second submit -----

    #[tokio::test]
    async fn handle_saml_response_rejects_replayed_assertion() {
        let tenant = Uuid::new_v4();
        let cfg = acs_config();
        let cfg_id = cfg.id;
        let svc = make_acs_service(
            Some(cfg),
            RecordingLinkRepo::provisioning(),
            RecordingUserRepo::provisioning(),
        );

        // First submit succeeds and records the assertion ID.
        svc.handle_saml_response(tenant, cfg_id, &well_signed_b64(), None, None, None, false)
            .await
            .expect("first submit should succeed");

        // Second submit of the SAME assertion (same tenant + assertion_id
        // `well-signed-1`) must be rejected. WHY: `insert_assertion` returns
        // `AxiamError::ReplayDetected` on the duplicate, mapped to
        // `FederationError::AssertionReplay` — and this fires BEFORE any claims
        // are re-trusted or the user re-provisioned.
        let err = svc
            .handle_saml_response(tenant, cfg_id, &well_signed_b64(), None, None, None, false)
            .await
            .expect_err("replayed assertion must be rejected");
        assert!(
            matches!(err, FederationError::AssertionReplay),
            "expected AssertionReplay, got: {err:?}"
        );
    }

    // ----- handle_saml_response: tampered signature is rejected (security) ---

    #[tokio::test]
    async fn handle_saml_response_rejects_tampered_signature() {
        let tenant = Uuid::new_v4();
        let cfg = acs_config();
        let cfg_id = cfg.id;
        let svc = make_acs_service(
            Some(cfg),
            RecordingLinkRepo::provisioning(),
            RecordingUserRepo::provisioning(),
        );

        let b64 = STANDARD.encode(load_fixture("tampered_response.xml"));
        let err = svc
            .handle_saml_response(tenant, cfg_id, &b64, None, None, None, false)
            .await
            .expect_err("tampered fixture must be rejected");
        // WHY: xmlsec digest/signature verification fails on the mutated body,
        // surfaced as SamlSignatureInvalid BEFORE claims/replay are touched.
        assert!(
            matches!(err, FederationError::SamlSignatureInvalid(_)),
            "expected SamlSignatureInvalid, got: {err:?}"
        );
    }

    // ----- handle_saml_response: InResponseTo / Destination / Audience binds -

    #[tokio::test]
    async fn handle_saml_response_rejects_missing_in_response_to() {
        let tenant = Uuid::new_v4();
        let cfg = acs_config();
        let cfg_id = cfg.id;
        let svc = make_acs_service(
            Some(cfg),
            RecordingLinkRepo::provisioning(),
            RecordingUserRepo::provisioning(),
        );

        // The fixture carries no InResponseTo; supplying an expected request ID
        // must reject it as an unsolicited response (SEC-005). Runs AFTER
        // signature verification, so the rejection is on the binding, not crypto.
        let err = svc
            .handle_saml_response(
                tenant,
                cfg_id,
                &well_signed_b64(),
                None,
                Some("_expected-req-id"),
                None,
                false,
            )
            .await
            .expect_err("missing InResponseTo must be rejected when an ID is expected");
        match err {
            FederationError::SamlResponseFailed(msg) => {
                assert!(
                    msg.contains("InResponseTo"),
                    "expected InResponseTo rejection, got: {msg}"
                );
            }
            other => panic!("expected SamlResponseFailed, got: {other:?}"),
        }
    }

    #[tokio::test]
    async fn handle_saml_response_require_in_response_to_flag_rejects() {
        let tenant = Uuid::new_v4();
        let cfg = acs_config();
        let cfg_id = cfg.id;
        let svc = make_acs_service(
            Some(cfg),
            RecordingLinkRepo::provisioning(),
            RecordingUserRepo::provisioning(),
        );

        // No expected ID, but `require_in_response_to = true` and the fixture
        // has no InResponseTo → unsolicited-response rejection (SECFIX-04).
        let err = svc
            .handle_saml_response(tenant, cfg_id, &well_signed_b64(), None, None, None, true)
            .await
            .expect_err("require_in_response_to must reject a response with no InResponseTo");
        assert!(
            matches!(err, FederationError::SamlResponseFailed(ref m) if m.contains("InResponseTo")),
            "expected SamlResponseFailed(InResponseTo), got: {err:?}"
        );
    }

    #[tokio::test]
    async fn handle_saml_response_rejects_destination_mismatch() {
        let tenant = Uuid::new_v4();
        let cfg = acs_config();
        let cfg_id = cfg.id;
        let svc = make_acs_service(
            Some(cfg),
            RecordingLinkRepo::provisioning(),
            RecordingUserRepo::provisioning(),
        );

        // Fixture Response has no Destination attribute; requiring one rejects it.
        let err = svc
            .handle_saml_response(
                tenant,
                cfg_id,
                &well_signed_b64(),
                None,
                None,
                Some("https://acs.example.com/expected"),
                false,
            )
            .await
            .expect_err("missing Destination must be rejected when one is expected");
        assert!(
            matches!(err, FederationError::SamlResponseFailed(ref m) if m.contains("Destination")),
            "expected SamlResponseFailed(Destination), got: {err:?}"
        );
    }

    #[tokio::test]
    async fn handle_saml_response_rejects_audience_mismatch() {
        let tenant = Uuid::new_v4();
        let mut cfg = acs_config();
        // Break the audience match: fixture Audience is `https://sp.example.com`.
        cfg.client_id = "https://not-the-sp.example.com".into();
        let cfg_id = cfg.id;
        let svc = make_acs_service(
            Some(cfg),
            RecordingLinkRepo::provisioning(),
            RecordingUserRepo::provisioning(),
        );

        // Signature still verifies (cert-based, independent of client_id), but
        // the AudienceRestriction no longer matches our SP entity ID → reject
        // BEFORE replay insertion or provisioning.
        let err = svc
            .handle_saml_response(tenant, cfg_id, &well_signed_b64(), None, None, None, false)
            .await
            .expect_err("audience mismatch must be rejected");
        assert!(
            matches!(err, FederationError::SamlResponseFailed(ref m) if m.contains("Audience")),
            "expected SamlResponseFailed(Audience), got: {err:?}"
        );
    }

    // -----------------------------------------------------------------------
    // R1.5 / SEC-005 residual — bearer <SubjectConfirmationData> validation
    // (Web-Browser-SSO profile §4.1.4.3)
    //
    // Every test below drives `handle_saml_response` with the EXACT parameter
    // shape the authenticated ACS handler uses
    // (`crates/axiam-api-rest/src/handlers/federation.rs`, `saml_acs`):
    //
    //     expected_request_id     = None          (no stored login-state row)
    //     expected_destination    = Some(acs_url) (the SP's real ACS URL)
    //     require_in_response_to  = true          (unsolicited SSO refused)
    //
    // The `scd_*` fixtures are built so that EVERY pre-existing control
    // (signature, XSW binding, Response/@Destination, Response/@InResponseTo,
    // <Conditions> validity, <AudienceRestriction>) passes. `Destination` and
    // `Response/@InResponseTo` sit on the UNSIGNED <samlp:Response> root, so a
    // relaying attacker rewrites them for free; only the signed
    // <SubjectConfirmationData> can catch the three negatives below. Before
    // this fix all three assertions were accepted.
    // -----------------------------------------------------------------------

    /// The SP's real ACS URL — the single source of truth shared by the
    /// `Destination` check and the new `Recipient` check (both read the
    /// `expected_destination` argument, which `saml_acs` fills from
    /// `SamlAcsRequest.acs_url`).
    const TEST_ACS_URL: &str = "https://sp.example.com/api/v1/federation/saml/acs";

    fn scd_fixture_b64(name: &str) -> String {
        STANDARD.encode(load_fixture(name))
    }

    /// Positive vector: a fully profile-conformant bearer confirmation —
    /// `@Recipient` = our ACS URL, `@NotOnOrAfter` in the future,
    /// `@InResponseTo` = the outstanding request — is accepted.
    #[tokio::test]
    async fn handle_saml_response_accepts_valid_subject_confirmation() {
        let tenant = Uuid::new_v4();
        let cfg = acs_config();
        let cfg_id = cfg.id;
        let svc = make_acs_service(
            Some(cfg),
            RecordingLinkRepo::provisioning(),
            RecordingUserRepo::provisioning(),
        );

        let result = svc
            .handle_saml_response(
                tenant,
                cfg_id,
                &scd_fixture_b64("scd_valid_response.xml"),
                None,
                None,
                Some(TEST_ACS_URL),
                true,
            )
            .await
            .expect("a conformant bearer SubjectConfirmationData must be accepted");

        assert!(result.newly_provisioned);
        assert_eq!(result.user.email, "user@example.com");
    }

    /// Positive vector, SP-initiated shape: when the caller DOES have a stored
    /// request id (the public ACS path), the same fixture still validates —
    /// `SubjectConfirmationData/@InResponseTo` equals it.
    #[tokio::test]
    async fn handle_saml_response_accepts_valid_scd_with_stored_request_id() {
        let tenant = Uuid::new_v4();
        let cfg = acs_config();
        let cfg_id = cfg.id;
        let svc = make_acs_service(
            Some(cfg),
            RecordingLinkRepo::provisioning(),
            RecordingUserRepo::provisioning(),
        );

        svc.handle_saml_response(
            tenant,
            cfg_id,
            &scd_fixture_b64("scd_valid_response.xml"),
            None,
            Some("_axiam-req-1"),
            Some(TEST_ACS_URL),
            false,
        )
        .await
        .expect("matching stored request id must validate against the SCD InResponseTo");
    }

    /// NEGATIVE 1 — the assertion was minted by the same IdP for a DIFFERENT
    /// SP: the signed `@Recipient` names `https://other-sp.example.com/...`
    /// while the (unsigned, attacker-rewritable) `Destination` still says us.
    /// Web-Browser-SSO profile §4.1.4.3 requires the SP to reject this.
    #[tokio::test]
    async fn handle_saml_response_rejects_subject_confirmation_recipient_mismatch() {
        let tenant = Uuid::new_v4();
        let cfg = acs_config();
        let cfg_id = cfg.id;
        let svc = make_acs_service(
            Some(cfg),
            RecordingLinkRepo::provisioning(),
            RecordingUserRepo::provisioning(),
        );

        let err = svc
            .handle_saml_response(
                tenant,
                cfg_id,
                &scd_fixture_b64("scd_wrong_recipient_response.xml"),
                None,
                None,
                Some(TEST_ACS_URL),
                true,
            )
            .await
            .expect_err(
                "an assertion whose SubjectConfirmationData/@Recipient names another SP \
                 must be rejected (SEC-005, profile §4.1.4.3)",
            );

        assert!(
            matches!(err, FederationError::SamlResponseFailed(ref m) if m.contains("Recipient")),
            "expected SamlResponseFailed naming Recipient, got: {err:?}"
        );
    }

    /// NEGATIVE 2 — the bearer confirmation window has closed
    /// (`SubjectConfirmationData/@NotOnOrAfter` = 2020) even though
    /// `<Conditions>` is still valid until 2099. The Conditions check cannot
    /// see this; the SCD clock check must.
    #[tokio::test]
    async fn handle_saml_response_rejects_expired_subject_confirmation_data() {
        let tenant = Uuid::new_v4();
        let cfg = acs_config();
        let cfg_id = cfg.id;
        let svc = make_acs_service(
            Some(cfg),
            RecordingLinkRepo::provisioning(),
            RecordingUserRepo::provisioning(),
        );

        let err = svc
            .handle_saml_response(
                tenant,
                cfg_id,
                &scd_fixture_b64("scd_expired_response.xml"),
                None,
                None,
                Some(TEST_ACS_URL),
                true,
            )
            .await
            .expect_err("an expired bearer SubjectConfirmationData must be rejected");

        assert!(
            matches!(
                err,
                FederationError::SamlResponseFailed(ref m)
                    if m.contains("SubjectConfirmationData") && m.contains("NotOnOrAfter")
            ),
            "expected SamlResponseFailed naming the SCD expiry, got: {err:?}"
        );
    }

    /// NEGATIVE 3 — the signed `@InResponseTo` answers a FOREIGN AuthnRequest
    /// (`_attacker-req-9`) while the unsigned `Response/@InResponseTo` has been
    /// rewritten to our own `_axiam-req-1`. Only the signed value proves the
    /// IdP actually issued this assertion for our request.
    #[tokio::test]
    async fn handle_saml_response_rejects_foreign_subject_confirmation_in_response_to() {
        let tenant = Uuid::new_v4();
        let cfg = acs_config();
        let cfg_id = cfg.id;
        let svc = make_acs_service(
            Some(cfg),
            RecordingLinkRepo::provisioning(),
            RecordingUserRepo::provisioning(),
        );

        let err = svc
            .handle_saml_response(
                tenant,
                cfg_id,
                &scd_fixture_b64("scd_foreign_in_response_to_response.xml"),
                None,
                None,
                Some(TEST_ACS_URL),
                true,
            )
            .await
            .expect_err(
                "a SubjectConfirmationData answering a foreign AuthnRequest must be rejected",
            );

        assert!(
            matches!(
                err,
                FederationError::SamlResponseFailed(ref m)
                    if m.contains("SubjectConfirmationData") && m.contains("InResponseTo")
            ),
            "expected SamlResponseFailed naming the SCD InResponseTo, got: {err:?}"
        );
    }

    /// FAIL-CLOSED — bearer confirmation is REQUIRED. An authentic, correctly
    /// signed assertion carrying no `<SubjectConfirmation>` at all is a
    /// rejection, never a pass.
    #[tokio::test]
    async fn handle_saml_response_rejects_missing_bearer_subject_confirmation() {
        let tenant = Uuid::new_v4();
        let cfg = acs_config();
        let cfg_id = cfg.id;
        let svc = make_acs_service(
            Some(cfg),
            RecordingLinkRepo::provisioning(),
            RecordingUserRepo::provisioning(),
        );

        let err = svc
            .handle_saml_response(
                tenant,
                cfg_id,
                &scd_fixture_b64("scd_missing_confirmation_response.xml"),
                None,
                None,
                Some(TEST_ACS_URL),
                true,
            )
            .await
            .expect_err("a missing bearer SubjectConfirmation must fail closed");

        assert!(
            matches!(
                err,
                FederationError::SamlResponseFailed(ref m) if m.contains("SubjectConfirmation")
            ),
            "expected SamlResponseFailed naming SubjectConfirmation, got: {err:?}"
        );
    }

    // -----------------------------------------------------------------------
    // SA-11 / N21 — the assertion must be bound to THIS SP (D-5).
    //
    // `form_acs_response` drives `handle_saml_response_for` with the argument
    // shape the public form ACS used before the fix: a stored request id, NO
    // expected destination, `require_in_response_to = false`.
    // -----------------------------------------------------------------------

    /// Re-sign `scd_valid_response.xml` with a test key: `(response_xml,
    /// signing_cert_pem)`. `edit` changes the fixture before it is signed;
    /// `after` changes the unsigned `<Response>` part.
    fn resigned(
        edit: &dyn Fn(String) -> String,
        after: &dyn Fn(String) -> String,
    ) -> (String, String) {
        use crate::saml_idp::test_support::{Material, rsa_material, sign_document};
        static M: std::sync::OnceLock<Material> = std::sync::OnceLock::new();
        let key = M.get_or_init(|| rsa_material(2048, "re-signed test IdP", 2));
        let source = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/saml/scd_valid_response.xml"),
        )
        .unwrap();
        let cert =
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &key.cert_der);
        let mut template = source;
        for (tag, value) in [
            ("ds:DigestValue", ""),
            ("ds:SignatureValue", ""),
            ("ds:X509Certificate", cert.as_str()),
        ] {
            let (open, close) = (format!("<{tag}>"), format!("</{tag}>"));
            let a = template.find(&open).unwrap() + open.len();
            let b = template.find(&close).unwrap();
            template.replace_range(a..b, value);
        }
        let signed = sign_document(&edit(template), &key.pkcs8_der);
        (after(signed), key.cert_pem.clone())
    }

    /// V-06: a signed response whose Issuer is not the configured IdP.
    #[tokio::test]
    async fn v06_a_response_from_another_issuer_is_refused() {
        const OURS: &str = "<saml:Issuer>https://idp.example.com</saml:Issuer>";
        const OTHER: &str = "<saml:Issuer>https://other-idp.example.net</saml:Issuer>";
        let mut accepted = Vec::new();
        for case in [
            "control",
            "foreign assertion and response issuer",
            "response issuer differs",
        ] {
            let (xml, cert) = resigned(
                &|t| match case {
                    "foreign assertion and response issuer" => t.replace(OURS, OTHER),
                    _ => t,
                },
                // The first Issuer is the Response's, outside the signature.
                &|s| match case {
                    "response issuer differs" => s.replacen(OURS, OTHER, 1),
                    _ => s,
                },
            );
            let mut cfg = acs_config();
            cfg.idp_signing_cert_pem = Some(cert);
            let svc = make_acs_service(
                Some(cfg.clone()),
                RecordingLinkRepo::provisioning(),
                RecordingUserRepo::provisioning(),
            );
            let result = svc
                .handle_saml_response_for(
                    &cfg,
                    Uuid::new_v4(),
                    &STANDARD.encode(xml),
                    None,
                    Some("_axiam-req-1"),
                    Some(TEST_ACS_URL),
                    false,
                    &NewAccountGate::open(),
                )
                .await;
            println!(
                "{case}: {}",
                match &result {
                    Ok(r) => format!(
                        "ACCEPTED newly_provisioned={} email={}",
                        r.newly_provisioned, r.user.email
                    ),
                    Err(e) => format!("refused: {e}"),
                }
            );
            if case != "control" && result.is_ok() {
                accepted.push(case);
            }
        }
        assert!(accepted.is_empty(), "accepted {accepted:?}");
    }

    /// Re-sign the fixture after `edit` and run it through the form ACS.
    async fn resigned_acs(
        edit: &dyn Fn(String) -> String,
    ) -> Result<FederationCallbackResult, FederationError> {
        let (xml, cert) = resigned(edit, &|s| s);
        let mut cfg = acs_config();
        cfg.idp_signing_cert_pem = Some(cert);
        let svc = make_acs_service(
            Some(cfg.clone()),
            RecordingLinkRepo::provisioning(),
            RecordingUserRepo::provisioning(),
        );
        svc.handle_saml_response_for(
            &cfg,
            Uuid::new_v4(),
            &STANDARD.encode(xml),
            None,
            Some("_axiam-req-1"),
            Some(TEST_ACS_URL),
            false,
            &NewAccountGate::open(),
        )
        .await
    }

    /// TA-58: refused before either parser, at the ACS and where the linking
    /// ACS looks up its request row.
    #[tokio::test]
    async fn a_response_with_too_many_attributes_on_one_element_is_refused() {
        use crate::saml_idp::test_support::{attributes, namespaces};
        for extra in [attributes(257), namespaces(257), namespaces(129)] {
            let crowd = |t: String| t.replacen(" ID=", &format!("{extra} ID="), 1);
            let err = resigned_acs(&crowd)
                .await
                .expect_err("the ACS refuses the response");
            assert!(err.to_string().contains("attributes"), "{err}");
            let (xml, _) = resigned(&crowd, &|s| s);
            let err = peek_in_response_to(&STANDARD.encode(xml)).unwrap_err();
            assert!(err.to_string().contains("attributes"), "{err}");
        }
    }

    /// N-070, SAML Core 2.5.1.4: every `AudienceRestriction` must name this SP.
    #[tokio::test]
    async fn every_audience_restriction_must_name_this_sp() {
        let second = |audience: &str| {
            let added = format!(
                "<saml:AudienceRestriction><saml:Audience>{audience}</saml:Audience>\
                 </saml:AudienceRestriction></saml:Conditions>"
            );
            move |t: String| t.replace("</saml:Conditions>", &added)
        };
        resigned_acs(&second("https://sp.example.com"))
            .await
            .expect("both name this SP");
        let refused = resigned_acs(&second("https://other-sp.example.net")).await;
        assert!(
            refused.is_err(),
            "one restriction excludes this SP: {refused:?}"
        );
    }

    /// H-068: text split by a CDATA section is read whole, as it was signed.
    #[tokio::test]
    async fn a_nameid_split_by_cdata_is_read_whole() {
        let result = resigned_acs(&|t| {
            t.replace(
                ">user@example.com</saml:NameID>",
                ">user@<![CDATA[example]]>.com</saml:NameID>",
            )
        })
        .await
        .expect("accepted");
        assert_eq!(result.federation_link.external_subject, "user@example.com");
    }

    type Findings = Arc<Mutex<Vec<IdpIssuerFinding>>>;

    /// A service that collects what it reports.
    fn reporting_service(cfg: &FederationConfig) -> (AcsService, Findings) {
        let findings = Findings::default();
        let sink = Arc::clone(&findings);
        let service = make_acs_service(
            Some(cfg.clone()),
            RecordingLinkRepo::provisioning(),
            RecordingUserRepo::provisioning(),
        )
        .with_idp_issuer_reporter(Arc::new(move |finding| {
            sink.lock().unwrap().push(finding);
            Box::pin(async {})
        }));
        (service, findings)
    }

    async fn verify(
        svc: &AcsService,
        cfg: &FederationConfig,
        xml: &str,
    ) -> Result<VerifiedSamlAssertion, FederationError> {
        svc.verify_saml_response_for(
            cfg,
            &STANDARD.encode(xml),
            Some("_axiam-req-1"),
            Some(TEST_ACS_URL),
            false,
        )
        .await
    }

    /// V-06: refused before the replay row is written, so the same assertion is
    /// still unspent for a configuration that names its issuer.
    #[tokio::test]
    async fn a_refused_issuer_writes_no_replay_row() {
        let (xml, cert) = resigned(&|t| t, &|s| s);
        let mut cfg = acs_config();
        cfg.idp_signing_cert_pem = Some(cert);
        let (svc, findings) = reporting_service(&cfg);
        for stored in [
            None,
            Some("https://idp.example.com/"),
            Some("HTTPS://idp.example.com"),
        ] {
            cfg.idp_entity_id = stored.map(Into::into);
            let err = verify(&svc, &cfg, &xml).await.expect_err("refused");
            assert!(err.to_string().contains("Issuer"), "{stored:?}: {err}");
        }
        cfg.idp_entity_id = Some("https://idp.example.com".into());
        verify(&svc, &cfg, &xml).await.expect("unspent");
        let findings = findings.lock().unwrap();
        assert!(findings.iter().all(|f| f.refused));
        let kinds: Vec<_> = findings.iter().map(|f| f.mismatch).collect();
        assert_eq!(
            kinds,
            [
                IdpIssuerMismatch::NoStoredEntityId,
                IdpIssuerMismatch::AssertionIssuer
            ],
            "one report per kind and interval"
        );
    }

    /// P-3: a provider from before 1.10.0 accepts and reports, once.
    #[tokio::test]
    async fn an_older_provider_reports_a_wrong_issuer_once() {
        let mut cfg = acs_config();
        cfg.enforce_idp_issuer = false;
        cfg.idp_entity_id = Some("https://other-idp.example.net".into());
        let (first, cert) = resigned(&|t| t, &|s| s);
        cfg.idp_signing_cert_pem = Some(cert);
        let (svc, findings) = reporting_service(&cfg);
        verify(&svc, &cfg, &first).await.expect("accepted");
        let (second, cert) = resigned(&|t| t.replace("scd-valid-1", "scd-valid-2"), &|s| s);
        cfg.idp_signing_cert_pem = Some(cert);
        verify(&svc, &cfg, &second).await.expect("accepted again");
        let findings = findings.lock().unwrap();
        assert_eq!(findings.len(), 1);
        assert!(!findings[0].refused);
        assert_eq!(
            findings[0].presented.as_deref(),
            Some("https://idp.example.com")
        );
    }

    /// A change of the metadata's entity ID is reported and changes nothing.
    #[tokio::test]
    async fn metadata_naming_another_entity_id_is_reported() {
        let mut cfg = acs_config();
        cfg.metadata_url = Some("https://idp.example.com/metadata".into());
        let (svc, findings) = reporting_service(&cfg);
        let svc = svc.with_metadata_fetcher(Arc::new(|_| {
            Box::pin(async {
                Ok(r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://new.example.com"><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://sso.example.com/saml"/></md:IDPSSODescriptor></md:EntityDescriptor>"#.to_owned())
            })
        }));
        for _ in 0..2 {
            svc.build_authn_request(cfg.tenant_id, cfg.id, TEST_ACS_URL, None)
                .await
                .expect("the request is still built");
        }
        let findings = findings.lock().unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].mismatch, IdpIssuerMismatch::Metadata);
        assert_eq!(
            findings[0].stored.as_deref(),
            Some("https://idp.example.com")
        );
        assert_eq!(
            findings[0].presented.as_deref(),
            Some("https://new.example.com")
        );
    }

    async fn form_acs_response(
        fixture: &str,
        expected_destination: Option<&str>,
    ) -> Result<FederationCallbackResult, FederationError> {
        let cfg = acs_config();
        let svc = make_acs_service(
            Some(cfg.clone()),
            RecordingLinkRepo::provisioning(),
            RecordingUserRepo::provisioning(),
        );
        svc.handle_saml_response_for(
            &cfg,
            Uuid::new_v4(),
            &scd_fixture_b64(fixture),
            Some("relay-state"),
            Some("_axiam-req-1"),
            expected_destination,
            false,
            &NewAccountGate::open(),
        )
        .await
    }

    /// N21 report fixture: no `<AudienceRestriction>` and a signed `@Recipient`
    /// naming another SP, posted in the form-ACS shape (no expected
    /// destination). Must be rejected by the SP itself.
    #[tokio::test]
    async fn form_acs_shape_rejects_no_audience_foreign_recipient_assertion() {
        let err = form_acs_response("scd_no_audience_foreign_recipient_response.xml", None)
            .await
            .expect_err("an assertion bound to neither this SP's audience nor Recipient must fail");
        assert!(
            matches!(err, FederationError::SamlResponseFailed(_)),
            "got: {err:?}"
        );
    }

    /// The audience is mandatory on its own: correct `@Recipient`, but the
    /// `<Conditions>` carries no `<AudienceRestriction>` (Web-SSO profile).
    #[tokio::test]
    async fn assertion_without_audience_restriction_is_rejected() {
        let err = form_acs_response("scd_no_audience_response.xml", Some(TEST_ACS_URL))
            .await
            .expect_err("a missing AudienceRestriction must be rejected");
        assert!(
            matches!(err, FederationError::SamlResponseFailed(ref m) if m.contains("Audience")),
            "expected SamlResponseFailed(Audience), got: {err:?}"
        );
    }

    /// An `<AudienceRestriction>` that does not list the SP entity ID is
    /// rejected even when `@Recipient` is correct.
    #[tokio::test]
    async fn assertion_with_foreign_audience_is_rejected() {
        let err = form_acs_response("scd_foreign_audience_response.xml", Some(TEST_ACS_URL))
            .await
            .expect_err("an audience that omits the SP entity ID must be rejected");
        assert!(
            matches!(err, FederationError::SamlResponseFailed(ref m) if m.contains("Audience")),
            "expected SamlResponseFailed(Audience), got: {err:?}"
        );
    }

    /// With the form ACS URL supplied (what the handler now passes), a foreign
    /// `@Recipient` is rejected on the Recipient comparison. The fixture's
    /// audience is this SP's, so nothing before Step 2b refuses it: without
    /// the comparison it would be accepted (QR1-4).
    #[tokio::test]
    async fn form_acs_with_expected_destination_rejects_foreign_recipient() {
        let err = form_acs_response("scd_wrong_recipient_response.xml", Some(TEST_ACS_URL))
            .await
            .expect_err("foreign Recipient must be rejected");
        assert!(
            matches!(err, FederationError::SamlResponseFailed(ref m) if m.contains("Recipient")),
            "expected SamlResponseFailed naming Recipient, got: {err:?}"
        );
    }

    /// A conformant assertion (audience = SP entity ID, Recipient = form ACS)
    /// still signs in through the form-ACS shape once the destination is passed.
    #[tokio::test]
    async fn form_acs_with_expected_destination_accepts_conformant_assertion() {
        form_acs_response("scd_valid_response.xml", Some(TEST_ACS_URL))
            .await
            .expect("conformant assertion must be accepted");
    }

    /// Hardening note (h06-federation-sp): a `NameID` with an interior XML
    /// comment parses, through samael, to its full concatenated text. A
    /// truncated value would let `alice<!---->@evil` and `alice@evil` diverge
    /// between the signed (exc-c14n, comments dropped) and the consumed text.
    #[test]
    fn nameid_with_interior_comment_parses_to_full_text() {
        let xml = r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="a1" Version="2.0" IssueInstant="2099-01-01T00:00:00Z">
  <saml:Issuer>https://idp.example.com</saml:Issuer>
  <saml:Subject>
    <saml:NameID Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent">user@<!-- injected -->example.com</saml:NameID>
  </saml:Subject>
</saml:Assertion>"#;
        let assertion = samael::schema::Assertion::from_str(xml).expect("assertion should parse");
        let claims = extract_assertion_claims(&assertion).expect("claims should extract");
        assert_eq!(claims.name_id, "user@example.com");
    }

    // ----- handle_saml_response: config guard clauses -----

    #[tokio::test]
    async fn handle_saml_response_rejects_disabled_config() {
        let tenant = Uuid::new_v4();
        let mut cfg = acs_config();
        cfg.enabled = false;
        let cfg_id = cfg.id;
        let svc = make_acs_service(
            Some(cfg),
            RecordingLinkRepo::provisioning(),
            RecordingUserRepo::provisioning(),
        );
        let err = svc
            .handle_saml_response(tenant, cfg_id, &well_signed_b64(), None, None, None, false)
            .await
            .expect_err("disabled config must be rejected");
        assert!(
            matches!(err, FederationError::ConfigDisabled),
            "got: {err:?}"
        );
    }

    #[tokio::test]
    async fn handle_saml_response_rejects_protocol_mismatch() {
        let tenant = Uuid::new_v4();
        let mut cfg = acs_config();
        cfg.protocol = FederationProtocol::OidcConnect;
        let cfg_id = cfg.id;
        let svc = make_acs_service(
            Some(cfg),
            RecordingLinkRepo::provisioning(),
            RecordingUserRepo::provisioning(),
        );
        let err = svc
            .handle_saml_response(tenant, cfg_id, &well_signed_b64(), None, None, None, false)
            .await
            .expect_err("protocol mismatch must be rejected");
        assert!(
            matches!(err, FederationError::ProtocolMismatch(_)),
            "got: {err:?}"
        );
    }

    #[tokio::test]
    async fn handle_saml_response_rejects_bad_base64() {
        let tenant = Uuid::new_v4();
        let cfg = acs_config();
        let cfg_id = cfg.id;
        let svc = make_acs_service(
            Some(cfg),
            RecordingLinkRepo::provisioning(),
            RecordingUserRepo::provisioning(),
        );
        let err = svc
            .handle_saml_response(tenant, cfg_id, "!!!not-base64!!!", None, None, None, false)
            .await
            .expect_err("invalid base64 must be rejected");
        assert!(
            matches!(err, FederationError::SamlResponseFailed(ref m) if m.contains("Base64")),
            "got: {err:?}"
        );
    }

    // ----- build_authn_request: guard clauses (run before any network I/O) --

    #[tokio::test]
    async fn build_authn_request_rejects_config_not_found() {
        let svc = make_acs_service(
            None, // repo returns NotFound
            RecordingLinkRepo::provisioning(),
            RecordingUserRepo::provisioning(),
        );
        let err = svc
            .build_authn_request(Uuid::new_v4(), Uuid::new_v4(), "https://acs", None)
            .await
            .expect_err("unknown config must map to ConfigNotFound");
        assert!(
            matches!(err, FederationError::ConfigNotFound(_)),
            "got: {err:?}"
        );
    }

    #[tokio::test]
    async fn build_authn_request_rejects_disabled_config() {
        let mut cfg = acs_config();
        cfg.enabled = false;
        let cfg_id = cfg.id;
        let svc = make_acs_service(
            Some(cfg),
            RecordingLinkRepo::provisioning(),
            RecordingUserRepo::provisioning(),
        );
        let err = svc
            .build_authn_request(Uuid::new_v4(), cfg_id, "https://acs", None)
            .await
            .expect_err("disabled config must be rejected");
        assert!(
            matches!(err, FederationError::ConfigDisabled),
            "got: {err:?}"
        );
    }

    #[tokio::test]
    async fn build_authn_request_rejects_protocol_mismatch() {
        let mut cfg = acs_config();
        cfg.protocol = FederationProtocol::OidcConnect;
        let cfg_id = cfg.id;
        let svc = make_acs_service(
            Some(cfg),
            RecordingLinkRepo::provisioning(),
            RecordingUserRepo::provisioning(),
        );
        let err = svc
            .build_authn_request(Uuid::new_v4(), cfg_id, "https://acs", None)
            .await
            .expect_err("non-SAML config must be rejected");
        assert!(
            matches!(err, FederationError::ProtocolMismatch(_)),
            "got: {err:?}"
        );
    }

    #[tokio::test]
    async fn build_authn_request_rejects_missing_metadata_url() {
        let mut cfg = acs_config();
        cfg.metadata_url = None; // already None in the base config, explicit here
        let cfg_id = cfg.id;
        let svc = make_acs_service(
            Some(cfg),
            RecordingLinkRepo::provisioning(),
            RecordingUserRepo::provisioning(),
        );
        let err = svc
            .build_authn_request(Uuid::new_v4(), cfg_id, "https://acs", None)
            .await
            .expect_err("missing metadata URL must be rejected");
        assert!(
            matches!(err, FederationError::SamlMetadataFailed(ref m) if m.contains("metadata URL")),
            "got: {err:?}"
        );
    }

    // ----- generate_sp_metadata -----

    #[tokio::test]
    async fn generate_sp_metadata_emits_expected_fields() {
        let cfg = acs_config();
        let cfg_id = cfg.id;
        let svc = make_acs_service(
            Some(cfg),
            RecordingLinkRepo::provisioning(),
            RecordingUserRepo::provisioning(),
        );
        let xml = svc
            .generate_sp_metadata(Uuid::new_v4(), cfg_id, "https://acs.example.com/saml")
            .await
            .expect("metadata generation should succeed");
        assert!(xml.contains("entityID=\"https://sp.example.com\""), "{xml}");
        assert!(xml.contains("https://acs.example.com/saml"), "{xml}");
        assert!(xml.contains("WantAssertionsSigned=\"true\""), "{xml}");
        assert!(xml.contains("AuthnRequestsSigned=\"true\""), "{xml}");
    }

    #[tokio::test]
    async fn generate_sp_metadata_rejects_protocol_mismatch() {
        let mut cfg = acs_config();
        cfg.protocol = FederationProtocol::OidcConnect;
        let cfg_id = cfg.id;
        let svc = make_acs_service(
            Some(cfg),
            RecordingLinkRepo::provisioning(),
            RecordingUserRepo::provisioning(),
        );
        let err = svc
            .generate_sp_metadata(Uuid::new_v4(), cfg_id, "https://acs")
            .await
            .expect_err("non-SAML config must be rejected");
        assert!(
            matches!(err, FederationError::ProtocolMismatch(_)),
            "got: {err:?}"
        );
    }

    // ----- extract_assertion_claims (parsed, unsigned assertion XML) -----

    #[test]
    fn extract_assertion_claims_reads_nameid_session_and_attributes() {
        // Unsigned assertion XML — extract_assertion_claims performs no crypto,
        // so crafting the shape here (NOT a signed document) is legitimate.
        let xml = r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="a1" Version="2.0" IssueInstant="2099-01-01T00:00:00Z">
  <saml:Issuer>https://idp.example.com</saml:Issuer>
  <saml:Subject>
    <saml:NameID Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent">nid-value-123</saml:NameID>
  </saml:Subject>
  <saml:AuthnStatement AuthnInstant="2099-01-01T00:00:00Z" SessionIndex="sess-42">
    <saml:AuthnContext>
      <saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:Password</saml:AuthnContextClassRef>
    </saml:AuthnContext>
  </saml:AuthnStatement>
  <saml:AttributeStatement>
    <saml:Attribute Name="mail">
      <saml:AttributeValue>a@b.com</saml:AttributeValue>
      <saml:AttributeValue>a2@b.com</saml:AttributeValue>
    </saml:Attribute>
    <saml:Attribute FriendlyName="fn-only">
      <saml:AttributeValue>fv</saml:AttributeValue>
    </saml:Attribute>
  </saml:AttributeStatement>
</saml:Assertion>"#;
        let assertion = samael::schema::Assertion::from_str(xml).expect("assertion should parse");
        let claims = extract_assertion_claims(&assertion).expect("claims should extract");
        assert_eq!(claims.name_id, "nid-value-123");
        assert_eq!(claims.session_index.as_deref(), Some("sess-42"));
        // X7.2 — `AuthnInstant` is read from the same statement as
        // `SessionIndex`, and is what dates a SAML-federated session rather
        // than AXIAM's clock at the moment the ACS request arrived.
        assert_eq!(
            claims.authn_instant.map(|t| t.to_rfc3339()),
            Some("2099-01-01T00:00:00+00:00".to_owned())
        );
        assert_eq!(
            claims.attributes.get("mail").map(Vec::as_slice),
            Some(["a@b.com".to_string(), "a2@b.com".to_string()].as_slice())
        );
        // No Name → falls back to FriendlyName as the key.
        assert_eq!(
            claims.attributes.get("fn-only").map(Vec::as_slice),
            Some(["fv".to_string()].as_slice())
        );
    }

    #[test]
    fn extract_assertion_claims_rejects_missing_nameid() {
        let xml = r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="a1" Version="2.0" IssueInstant="2099-01-01T00:00:00Z">
  <saml:Issuer>https://idp.example.com</saml:Issuer>
</saml:Assertion>"#;
        let assertion = samael::schema::Assertion::from_str(xml).expect("assertion should parse");
        let err = extract_assertion_claims(&assertion)
            .expect_err("assertion without Subject/NameID must be rejected");
        assert!(
            matches!(err, FederationError::SamlResponseFailed(ref m) if m.contains("NameID")),
            "got: {err:?}"
        );
    }

    // ----- apply_attribute_map (pure) -----

    #[test]
    fn apply_attribute_map_resolves_email_and_name() {
        let mut attributes = HashMap::new();
        attributes.insert("mail".to_string(), vec!["u@example.com".to_string()]);
        attributes.insert("cn".to_string(), vec!["Full Name".to_string()]);
        let claims = SamlAssertionClaims {
            name_id: "nid".into(),
            session_index: None,
            attributes,
            authn_instant: None,
        };
        let map = serde_json::json!({ "email": "mail", "name": "cn" });
        let (email, name) = apply_attribute_map(&claims, &map);
        assert_eq!(email.as_deref(), Some("u@example.com"));
        assert_eq!(name.as_deref(), Some("Full Name"));
    }

    #[test]
    fn apply_attribute_map_falls_back_to_display_name_key() {
        let mut attributes = HashMap::new();
        attributes.insert("displayName".to_string(), vec!["Disp".to_string()]);
        let claims = SamlAssertionClaims {
            name_id: "nid".into(),
            session_index: None,
            attributes,
            authn_instant: None,
        };
        // No "name" mapping; the code then tries the "displayName" field key.
        let map = serde_json::json!({ "displayName": "displayName" });
        let (email, name) = apply_attribute_map(&claims, &map);
        assert!(email.is_none());
        assert_eq!(name.as_deref(), Some("Disp"));
    }

    #[test]
    fn apply_attribute_map_returns_none_when_unmapped() {
        let claims = SamlAssertionClaims {
            name_id: "nid".into(),
            session_index: None,
            attributes: HashMap::new(),
            authn_instant: None,
        };
        let (email, name) = apply_attribute_map(&claims, &serde_json::json!({}));
        assert!(email.is_none());
        assert!(name.is_none());
    }

    // ----- bind_signature_to_assertion (XSW defense; pure introspection) -----

    #[test]
    fn bind_signature_accepts_single_assertion_with_matching_reference() {
        // R101W2-01: a signature names its canonicalization (XML-DSig requires
        // one, and the transform allow-list reads it).
        let xml = r##"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
  <saml:Assertion ID="asrt-1">
    <ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:Reference URI="#asrt-1"/></ds:SignedInfo></ds:Signature>
  </saml:Assertion>
</samlp:Response>"##;
        bind_signature_to_assertion(xml.as_bytes(), "asrt-1")
            .expect("single assertion with matching reference must bind");
    }

    #[test]
    fn bind_signature_rejects_two_assertions_xsw() {
        // Two <Assertion> elements is the classic XML Signature Wrapping shape.
        let xml = r##"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
  <saml:Assertion ID="asrt-1">
    <ds:Signature><ds:SignedInfo><ds:Reference URI="#asrt-1"/></ds:SignedInfo></ds:Signature>
  </saml:Assertion>
  <saml:Assertion ID="asrt-forged"/>
</samlp:Response>"##;
        let err = bind_signature_to_assertion(xml.as_bytes(), "asrt-forged")
            .expect_err("two assertions must be rejected");
        assert!(
            matches!(err, FederationError::SamlResponseFailed(ref m) if m.contains("exactly 1 Assertion")),
            "got: {err:?}"
        );
    }

    #[test]
    fn bind_signature_rejects_reference_not_pointing_at_assertion() {
        // One assertion, but the signature reference points elsewhere → the
        // verified signature is not bound to the consumed assertion.
        let xml = r##"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
  <saml:Assertion ID="asrt-1">
    <ds:Signature><ds:SignedInfo><ds:Reference URI="#some-other-element"/></ds:SignedInfo></ds:Signature>
  </saml:Assertion>
</samlp:Response>"##;
        let err = bind_signature_to_assertion(xml.as_bytes(), "asrt-1")
            .expect_err("non-matching reference must be rejected");
        assert!(
            matches!(err, FederationError::SamlResponseFailed(ref m) if m.contains("XML Signature Wrapping")),
            "got: {err:?}"
        );
    }

    // ----- pure helpers: deflate_encode + xml_escape -----

    #[test]
    fn deflate_encode_roundtrips() {
        use flate2::read::DeflateDecoder;
        use std::io::Read;

        let original = b"<AuthnRequest>redirect-binding-deflate-payload</AuthnRequest>";
        let deflated = deflate_encode(original).expect("deflate must succeed");
        assert!(!deflated.is_empty());
        assert_ne!(deflated.as_slice(), original.as_slice());

        let mut decoder = DeflateDecoder::new(deflated.as_slice());
        let mut out = Vec::new();
        decoder.read_to_end(&mut out).expect("inflate must succeed");
        assert_eq!(out.as_slice(), original.as_slice());
    }

    #[test]
    fn xml_escape_escapes_all_special_chars() {
        let escaped = xml_escape(r#"a&b"c'd<e>f"#);
        assert_eq!(escaped, "a&amp;b&quot;c&apos;d&lt;e&gt;f");
    }
}

// ---------------------------------------------------------------------------
// Bearer SubjectConfirmation — SAML 2.0 Web-Browser-SSO profile §4.1.4.2
// ---------------------------------------------------------------------------
//
// The existing tests in this file drive whole responses through fixtures, which
// proves the happy path and the signature handling but leaves the bearer
// confirmation checks reachable only in combination. These build the
// `SubjectConfirmation` values directly so each REJECTION can be pinned on its
// own — and every branch in `check_bearer_confirmation_data` is a rejection.
//
// Two of them are the ones an attacker actually needs:
//
//  * `@Recipient` mismatch — an assertion the IdP minted for a DIFFERENT
//    service provider. Without this check, a malicious (or merely
//    multi-tenant) SP could forward an assertion it legitimately received and
//    log in as that user here.
//  * `@InResponseTo` missing or mismatched — an assertion that does not answer
//    an AuthnRequest AXIAM actually sent. That is the unsolicited /
//    IdP-initiated flow, which is exactly how a stolen assertion is replayed.

#[cfg(test)]
mod bearer_confirmation_tests {
    use super::*;
    use samael::schema::{Subject, SubjectConfirmation, SubjectConfirmationData};

    fn ts(s: &str) -> chrono::DateTime<Utc> {
        chrono::DateTime::parse_from_rfc3339(s)
            .expect("fixture timestamp parses")
            .with_timezone(&Utc)
    }

    /// "Now" for every case below; the validity windows are written around it.
    fn now() -> chrono::DateTime<Utc> {
        ts("2026-06-01T12:00:00Z")
    }

    /// A confirmation that satisfies every constraint — each test then breaks
    /// exactly one field, so a failure names the check that fired.
    fn valid_data() -> SubjectConfirmationData {
        SubjectConfirmationData {
            not_before: None,
            not_on_or_after: Some(ts("2026-06-01T12:05:00Z")),
            recipient: Some("https://axiam.example/acs".into()),
            in_response_to: Some("req-123".into()),
            address: None,
            content: None,
        }
    }

    fn bearer(data: Option<SubjectConfirmationData>) -> SubjectConfirmation {
        SubjectConfirmation {
            method: Some(SUBJECT_CONFIRMATION_METHOD_BEARER.into()),
            name_id: None,
            subject_confirmation_data: data,
        }
    }

    fn check(
        data: Option<SubjectConfirmationData>,
        in_response_to: Option<&str>,
        recipient: Option<&str>,
    ) -> Result<(), FederationError> {
        check_bearer_confirmation_data(&bearer(data), now(), in_response_to, recipient)
    }

    #[test]
    fn a_fully_conforming_confirmation_is_accepted() {
        assert!(
            check(
                Some(valid_data()),
                Some("req-123"),
                Some("https://axiam.example/acs")
            )
            .is_ok()
        );
    }

    #[test]
    fn an_assertion_minted_for_another_service_provider_is_refused() {
        let err = check(
            Some(SubjectConfirmationData {
                recipient: Some("https://someone-else.example/acs".into()),
                ..valid_data()
            }),
            Some("req-123"),
            Some("https://axiam.example/acs"),
        )
        .unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("Recipient mismatch"), "{msg}");
        // The message names both sides, so an operator debugging a federation
        // rollout can see which SP the IdP actually addressed.
        assert!(msg.contains("someone-else.example"), "{msg}");
    }

    #[test]
    fn recipient_must_be_present_even_when_the_caller_cannot_compare_it() {
        // The public first-time-SSO path passes `None` because it has no ACS
        // URL to compare against. Presence is still REQUIRED by §4.1.4.2, so a
        // missing or empty Recipient is refused on that path too — otherwise
        // "we don't know our own URL" would silently become "any recipient".
        for recipient in [None, Some(String::new())] {
            let err = check(
                Some(SubjectConfirmationData {
                    recipient,
                    ..valid_data()
                }),
                Some("req-123"),
                None,
            )
            .unwrap_err();
            assert!(err.to_string().contains("missing required Recipient"));
        }
    }

    #[test]
    fn an_expired_confirmation_is_refused_with_no_leeway() {
        // NotOnOrAfter is exclusive: at exactly the boundary the assertion is
        // already invalid, and there is deliberately no clock skew allowance.
        let err = check(
            Some(SubjectConfirmationData {
                not_on_or_after: Some(now()),
                ..valid_data()
            }),
            Some("req-123"),
            Some("https://axiam.example/acs"),
        )
        .unwrap_err();
        assert!(err.to_string().contains("expired"));
    }

    #[test]
    fn a_missing_not_on_or_after_is_refused_rather_than_treated_as_unbounded() {
        let err = check(
            Some(SubjectConfirmationData {
                not_on_or_after: None,
                ..valid_data()
            }),
            Some("req-123"),
            Some("https://axiam.example/acs"),
        )
        .unwrap_err();
        assert!(err.to_string().contains("missing required NotOnOrAfter"));
    }

    #[test]
    fn a_not_yet_valid_confirmation_is_refused() {
        // §4.1.4.2 says NotBefore MUST NOT be present, but real IdPs emit it.
        // The posture is to honour it rather than reject its presence.
        let err = check(
            Some(SubjectConfirmationData {
                not_before: Some(ts("2026-06-01T12:01:00Z")),
                ..valid_data()
            }),
            Some("req-123"),
            Some("https://axiam.example/acs"),
        )
        .unwrap_err();
        assert!(err.to_string().contains("not yet valid"));

        // A NotBefore already in the past is fine — presence alone is not a
        // rejection.
        assert!(
            check(
                Some(SubjectConfirmationData {
                    not_before: Some(ts("2026-06-01T11:59:00Z")),
                    ..valid_data()
                }),
                Some("req-123"),
                Some("https://axiam.example/acs"),
            )
            .is_ok()
        );
    }

    #[test]
    fn an_unsolicited_assertion_is_refused_when_a_request_id_is_expected() {
        let err = check(
            Some(SubjectConfirmationData {
                in_response_to: None,
                ..valid_data()
            }),
            Some("req-123"),
            Some("https://axiam.example/acs"),
        )
        .unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("missing InResponseTo"), "{msg}");
        assert!(msg.contains("IdP-initiated"), "{msg}");
    }

    #[test]
    fn an_assertion_answering_a_different_request_is_refused() {
        let err = check(
            Some(SubjectConfirmationData {
                in_response_to: Some("some-other-request".into()),
                ..valid_data()
            }),
            Some("req-123"),
            Some("https://axiam.example/acs"),
        )
        .unwrap_err();
        assert!(err.to_string().contains("InResponseTo mismatch"));
    }

    #[test]
    fn in_response_to_is_not_checked_when_the_caller_expects_none() {
        // The caller decides whether a request id is required; when it passes
        // None, an assertion carrying any InResponseTo (or none) still passes
        // this particular check.
        assert!(check(Some(valid_data()), None, Some("https://axiam.example/acs")).is_ok());
        assert!(
            check(
                Some(SubjectConfirmationData {
                    in_response_to: None,
                    ..valid_data()
                }),
                None,
                Some("https://axiam.example/acs"),
            )
            .is_ok()
        );
    }

    #[test]
    fn a_confirmation_with_no_data_element_is_refused() {
        let err = check(None, Some("req-123"), Some("https://axiam.example/acs")).unwrap_err();
        assert!(
            err.to_string()
                .contains("missing required SubjectConfirmationData")
        );
    }

    // -- the assertion-level wrapper ---------------------------------------

    fn assertion_with(subject: Option<Subject>) -> samael::schema::Assertion {
        samael::schema::Assertion {
            id: "assertion-1".into(),
            issue_instant: now(),
            version: "2.0".into(),
            issuer: samael::schema::Issuer {
                value: Some("https://idp.example".into()),
                ..Default::default()
            },
            signature: None,
            subject,
            conditions: None,
            authn_statements: None,
            attribute_statements: None,
        }
    }

    fn validate(subject: Option<Subject>) -> Result<(), FederationError> {
        validate_bearer_subject_confirmation(
            &assertion_with(subject),
            now(),
            Some("req-123"),
            Some("req-123"),
            Some("https://axiam.example/acs"),
            true,
        )
    }

    #[test]
    fn an_assertion_with_no_subject_is_refused() {
        let err = validate(None).unwrap_err();
        assert!(err.to_string().contains("missing required Subject"));
    }

    #[test]
    fn an_assertion_with_no_bearer_confirmation_is_refused() {
        // A holder-of-key confirmation is a valid SAML construct, but it is not
        // the Web-Browser-SSO profile and must not authenticate a browser flow.
        let holder_of_key = SubjectConfirmation {
            method: Some("urn:oasis:names:tc:SAML:2.0:cm:holder-of-key".into()),
            name_id: None,
            subject_confirmation_data: Some(valid_data()),
        };
        for confirmations in [Some(vec![]), None, Some(vec![holder_of_key])] {
            let err = validate(Some(Subject {
                name_id: None,
                subject_confirmations: confirmations,
            }))
            .unwrap_err();
            assert!(
                err.to_string().contains("no bearer SubjectConfirmation"),
                "got: {err}"
            );
        }
    }

    #[test]
    fn one_satisfying_confirmation_among_several_is_enough() {
        // §4.1.4.2 requires only that ONE bearer confirmation satisfy the
        // profile. An IdP that emits a stale one alongside a good one must not
        // be rejected — but the good one has to actually be there.
        let stale = bearer(Some(SubjectConfirmationData {
            not_on_or_after: Some(ts("2026-06-01T11:00:00Z")),
            ..valid_data()
        }));
        let good = bearer(Some(valid_data()));

        assert!(
            validate(Some(Subject {
                name_id: None,
                subject_confirmations: Some(vec![stale.clone(), good]),
            }))
            .is_ok()
        );

        // With only the stale one, the rejection names the concrete violation
        // rather than a generic "nothing matched".
        let err = validate(Some(Subject {
            name_id: None,
            subject_confirmations: Some(vec![stale]),
        }))
        .unwrap_err();
        assert!(err.to_string().contains("expired"), "got: {err}");
    }

    #[test]
    fn the_response_in_response_to_is_the_fallback_when_no_request_id_is_stored() {
        // The public first-time-SSO path has no stored request id, so the
        // Response's own InResponseTo becomes the required value — the
        // confirmation must still answer the same request, not any request.
        let subject = Some(Subject {
            name_id: None,
            subject_confirmations: Some(vec![bearer(Some(valid_data()))]),
        });
        let call = |expected_request_id, response_in_response_to| {
            validate_bearer_subject_confirmation(
                &assertion_with(subject.clone()),
                now(),
                response_in_response_to,
                expected_request_id,
                Some("https://axiam.example/acs"),
                true,
            )
        };

        assert!(call(None, Some("req-123")).is_ok());
        assert!(
            call(Some(""), Some("req-123")).is_ok(),
            "an empty stored id falls back too"
        );
        assert!(call(None, Some("a-different-request")).is_err());
    }
}

// ---------------------------------------------------------------------------
// Claim extraction and attribute mapping
// ---------------------------------------------------------------------------
//
// These run on every successful SSO, after the signature and the confirmation
// checks have passed, and they decide WHO the caller is. The fixture-driven
// tests above exercise them only through whole assertions that happen to be
// well-shaped; what is pinned here is the behaviour on the shapes real IdPs
// actually vary in — multiple AttributeStatements, friendlyName-only
// attributes, multi-valued attributes, and an attribute_map that names a claim
// the IdP did not send.

#[cfg(test)]
mod claim_extraction_tests {
    use super::*;
    use samael::attribute::{Attribute, AttributeValue};
    use samael::schema::{AttributeStatement, AuthnStatement, Subject, SubjectNameID};
    use serde_json::json;

    fn value(v: &str) -> AttributeValue {
        AttributeValue {
            attribute_type: None,
            value: Some(v.into()),
        }
    }

    fn attribute(name: Option<&str>, friendly: Option<&str>, values: &[&str]) -> Attribute {
        Attribute {
            friendly_name: friendly.map(str::to_owned),
            name: name.map(str::to_owned),
            name_format: None,
            values: values.iter().map(|v| value(v)).collect(),
        }
    }

    fn assertion(
        name_id: Option<&str>,
        authn: Option<Vec<AuthnStatement>>,
        attrs: Option<Vec<AttributeStatement>>,
    ) -> samael::schema::Assertion {
        samael::schema::Assertion {
            id: "a-1".into(),
            issue_instant: chrono::Utc::now(),
            version: "2.0".into(),
            issuer: samael::schema::Issuer {
                value: Some("https://idp.example".into()),
                ..Default::default()
            },
            signature: None,
            subject: name_id.map(|v| Subject {
                name_id: Some(SubjectNameID {
                    format: None,
                    value: v.into(),
                }),
                subject_confirmations: None,
            }),
            conditions: None,
            authn_statements: authn,
            attribute_statements: attrs,
        }
    }

    fn authn_statement(session_index: Option<&str>) -> AuthnStatement {
        AuthnStatement {
            authn_instant: None,
            session_index: session_index.map(str::to_owned),
            session_not_on_or_after: None,
            subject_locality: None,
            authn_context: None,
        }
    }

    #[test]
    fn an_assertion_without_a_name_id_identifies_nobody_and_is_refused() {
        // The NameID is the federated identity. Defaulting it — to the empty
        // string, or to the issuer — would let an assertion that names no one
        // resolve to *some* account.
        let err = extract_assertion_claims(&assertion(None, None, None)).unwrap_err();
        assert!(err.to_string().contains("missing Subject/NameID"));

        // Present-but-subjectless is the same failure.
        let mut a = assertion(Some("u"), None, None);
        a.subject = Some(Subject {
            name_id: None,
            subject_confirmations: None,
        });
        assert!(extract_assertion_claims(&a).is_err());
    }

    #[test]
    fn the_session_index_comes_from_the_first_authn_statement() {
        // It is what Single Logout later correlates on, so an assertion
        // carrying several statements must not silently pick a later one.
        let claims = extract_assertion_claims(&assertion(
            Some("user@example.test"),
            Some(vec![
                authn_statement(Some("session-A")),
                authn_statement(Some("session-B")),
            ]),
            None,
        ))
        .unwrap();
        assert_eq!(claims.name_id, "user@example.test");
        assert_eq!(claims.session_index.as_deref(), Some("session-A"));
    }

    #[test]
    fn an_absent_session_index_is_none_rather_than_an_error() {
        // SLO is optional; an IdP that omits SessionIndex must still log in.
        for authn in [None, Some(vec![]), Some(vec![authn_statement(None)])] {
            let claims = extract_assertion_claims(&assertion(Some("u"), authn, None)).unwrap();
            assert!(claims.session_index.is_none());
        }
    }

    #[test]
    fn attributes_are_keyed_by_name_and_fall_back_to_friendly_name() {
        let claims = extract_assertion_claims(&assertion(
            Some("u"),
            None,
            Some(vec![AttributeStatement {
                attributes: vec![
                    attribute(
                        Some("urn:oid:0.9.2342.19200300.100.1.3"),
                        Some("mail"),
                        &["a@x.test"],
                    ),
                    // name absent — friendlyName is the key instead.
                    attribute(None, Some("displayName"), &["Ada"]),
                    // neither — the documented "unknown" bucket.
                    attribute(None, None, &["orphan"]),
                ],
            }]),
        ))
        .unwrap();

        assert_eq!(
            claims.attributes.get("urn:oid:0.9.2342.19200300.100.1.3"),
            Some(&vec!["a@x.test".to_string()])
        );
        assert_eq!(
            claims.attributes.get("displayName"),
            Some(&vec!["Ada".to_string()])
        );
        assert_eq!(
            claims.attributes.get("unknown"),
            Some(&vec!["orphan".to_string()])
        );
    }

    #[test]
    fn repeated_attributes_accumulate_across_statements() {
        // Group membership is the case that matters: an IdP may emit one
        // `memberOf` per group, spread over several AttributeStatements. Taking
        // only the last would silently drop a user's groups.
        let claims = extract_assertion_claims(&assertion(
            Some("u"),
            None,
            Some(vec![
                AttributeStatement {
                    attributes: vec![attribute(Some("memberOf"), None, &["admins"])],
                },
                AttributeStatement {
                    attributes: vec![attribute(Some("memberOf"), None, &["auditors", "staff"])],
                },
            ]),
        ))
        .unwrap();

        assert_eq!(
            claims.attributes.get("memberOf"),
            Some(&vec![
                "admins".to_string(),
                "auditors".to_string(),
                "staff".to_string()
            ])
        );
    }

    #[test]
    fn valueless_attribute_entries_are_dropped_not_turned_into_empty_strings() {
        let claims = extract_assertion_claims(&assertion(
            Some("u"),
            None,
            Some(vec![AttributeStatement {
                attributes: vec![Attribute {
                    friendly_name: None,
                    name: Some("mail".into()),
                    name_format: None,
                    values: vec![
                        AttributeValue {
                            attribute_type: None,
                            value: None,
                        },
                        value("a@x.test"),
                    ],
                }],
            }]),
        ))
        .unwrap();
        assert_eq!(
            claims.attributes.get("mail"),
            Some(&vec!["a@x.test".to_string()])
        );
    }

    // -- attribute_map ------------------------------------------------------

    fn claims_with(pairs: &[(&str, &[&str])]) -> SamlAssertionClaims {
        SamlAssertionClaims {
            name_id: "u".into(),
            session_index: None,
            authn_instant: None,
            attributes: pairs
                .iter()
                .map(|(k, vs)| {
                    (
                        (*k).to_string(),
                        vs.iter().map(|v| (*v).to_string()).collect(),
                    )
                })
                .collect(),
        }
    }

    #[test]
    fn the_attribute_map_resolves_email_and_display_name() {
        let claims = claims_with(&[("mail", &["a@x.test"]), ("displayName", &["Ada"])]);
        let (email, name) =
            apply_attribute_map(&claims, &json!({"email": "mail", "name": "displayName"}));
        assert_eq!(email.as_deref(), Some("a@x.test"));
        assert_eq!(name.as_deref(), Some("Ada"));
    }

    #[test]
    fn display_name_falls_back_to_the_display_name_key() {
        // Two spellings are accepted for the same thing; `name` wins when both
        // are configured.
        let claims = claims_with(&[("dn", &["Ada"]), ("cn", &["Ada Lovelace"])]);

        let (_, only_fallback) = apply_attribute_map(&claims, &json!({"displayName": "cn"}));
        assert_eq!(only_fallback.as_deref(), Some("Ada Lovelace"));

        let (_, both) = apply_attribute_map(&claims, &json!({"name": "dn", "displayName": "cn"}));
        assert_eq!(both.as_deref(), Some("Ada"), "`name` takes precedence");
    }

    #[test]
    fn a_map_naming_an_attribute_the_idp_did_not_send_yields_none() {
        // Not an error: the caller decides whether a missing email is fatal.
        // Inventing one here would be worse than returning nothing.
        let claims = claims_with(&[("mail", &["a@x.test"])]);
        let (email, name) = apply_attribute_map(
            &claims,
            &json!({"email": "someOtherAttribute", "name": "alsoMissing"}),
        );
        assert!(email.is_none());
        assert!(name.is_none());
    }

    #[test]
    fn a_non_string_or_absent_mapping_is_ignored_rather_than_coerced() {
        let claims = claims_with(&[("mail", &["a@x.test"]), ("42", &["nope"])]);
        for map in [
            json!({}),
            json!({"email": 42}),
            json!({"email": null}),
            json!([]),
        ] {
            let (email, _) = apply_attribute_map(&claims, &map);
            assert!(email.is_none(), "map {map} must not resolve an email");
        }
    }

    #[test]
    fn only_the_first_value_of_a_multi_valued_attribute_is_used() {
        let claims = claims_with(&[("mail", &["first@x.test", "second@x.test"])]);
        let (email, _) = apply_attribute_map(&claims, &json!({"email": "mail"}));
        assert_eq!(email.as_deref(), Some("first@x.test"));
    }

    // -- serialization helpers ---------------------------------------------

    #[test]
    fn xml_escape_replaces_the_ampersand_first() {
        // Ordering is the whole correctness content of this function: if `&`
        // were replaced after `<`, the `&` introduced by `&lt;` would itself be
        // escaped and the output would read `&amp;lt;`.
        assert_eq!(xml_escape("<a>"), "&lt;a&gt;");
        assert_eq!(xml_escape("a & b"), "a &amp; b");
        assert_eq!(
            xml_escape(r#"<tag attr="v" o='p'>x & y</tag>"#),
            "&lt;tag attr=&quot;v&quot; o=&apos;p&apos;&gt;x &amp; y&lt;/tag&gt;"
        );
        // The escaped form must be a fixed point in the sense that escaping
        // never produces a bare `&` for a later pass to double-escape.
        assert!(!xml_escape("<&>").contains("&amp;lt;"));
        assert_eq!(xml_escape(""), "");
        assert_eq!(xml_escape("nothing to do"), "nothing to do");
    }

    #[test]
    fn deflate_encode_produces_raw_deflate_that_inflates_back() {
        use flate2::read::DeflateDecoder;
        use std::io::Read;

        let original =
            b"<samlp:AuthnRequest xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\"/>";
        let compressed = deflate_encode(original).unwrap();

        // Raw deflate, no zlib header — the HTTP-Redirect binding requires it,
        // and a zlib-wrapped payload would be rejected by every IdP.
        assert_ne!(
            compressed.first(),
            Some(&0x78),
            "zlib header must be absent"
        );

        let mut out = Vec::new();
        DeflateDecoder::new(&compressed[..])
            .read_to_end(&mut out)
            .expect("raw deflate round-trips");
        assert_eq!(out, original);
    }
}

/// This file and the registry agree (CA-05).
#[cfg(test)]
mod crypto_policy_tests {
    use super::*;
    use axiam_core::crypto_policy::{Alg, find};

    use samael::crypto::AllowedSignatureAlgorithm as Xml;

    const SHA2: [(Alg, Xml); 6] = [
        (Alg::RsaPkcs1Sha256, Xml::RsaSha256),
        (Alg::RsaPkcs1Sha384, Xml::RsaSha384),
        (Alg::RsaPkcs1Sha512, Xml::RsaSha512),
        (Alg::EcdsaSha256, Xml::EcdsaSha256),
        (Alg::EcdsaSha384, Xml::EcdsaSha384),
        (Alg::EcdsaSha512, Xml::EcdsaSha512),
    ];

    /// By default: the registry's list without the deprecated ones.
    #[test]
    fn the_registry_lists_the_signatures_admitted_by_default() {
        let entry = find("saml-signature-in").unwrap();
        let old: Vec<_> = entry.deprecated.iter().map(|d| d.alg).collect();
        let listed: Vec<_> = entry
            .allowed
            .iter()
            .filter(|alg| !old.contains(alg))
            .map(|alg| {
                SHA2.iter()
                    .find(|(a, _)| a == alg)
                    .unwrap()
                    .1
                    .signature_uri()
            })
            .collect();
        let ours: Vec<_> = ALLOWED_XML_SIGNATURE_ALGORITHMS
            .iter()
            .map(|a| a.signature_uri())
            .collect();
        assert_eq!(ours, listed);
    }

    /// With `allow_sha1_signatures`: the whole list, and nothing else.
    #[test]
    fn the_registry_lists_what_the_sha1_opt_in_admits() {
        let entry = find("saml-signature-in").unwrap();
        let admitted = |uri: &str| {
            let xml = format!(
                r##"<r xmlns:ds="{XMLNS_DSIG}"><ds:Signature><ds:SignedInfo><ds:SignatureMethod Algorithm="{uri}"/><ds:Reference URI="#a"><ds:DigestMethod Algorithm="{XMLDSIG_SHA1}"/></ds:Reference></ds:SignedInfo></ds:Signature></r>"##
            );
            let doc = libxml::parser::Parser::default()
                .parse_string(xml.as_bytes())
                .unwrap();
            check_sha1_escape_hatch_algorithms(&doc).is_ok()
        };
        let sha1 = [
            (Alg::RsaPkcs1Sha1, XMLDSIG_RSA_SHA1),
            (Alg::EcdsaSha1, XMLDSIG_ECDSA_SHA1),
        ];
        let known = SHA2.iter().map(|(alg, xml)| (*alg, xml.signature_uri()));
        for (alg, uri) in known.chain(sha1) {
            assert_eq!(admitted(uri), entry.allowed.contains(&alg), "{alg:?}");
        }
        assert_eq!(entry.allowed.len(), SHA2.len() + sha1.len());
        assert_eq!(entry.deprecated.len(), sha1.len());
        for other in ["rsa-md5", "rsa-sha224", "hmac-sha256"] {
            assert!(
                !admitted(&format!("http://www.w3.org/2001/04/xmldsig-more#{other}")),
                "{other}"
            );
        }
    }
}
