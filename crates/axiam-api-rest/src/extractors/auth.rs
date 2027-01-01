//! JWT-based authentication extractor.
//!
//! [`AuthenticatedUser`] implements Actix-Web's `FromRequest` trait.
//! It extracts the JWT from the `axiam_access` httpOnly cookie (browser clients)
//! or falls back to `Authorization: Bearer <token>` header (service clients).

use axiam_authz::types::SubjectScope;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use actix_web::dev::Payload;
use actix_web::web;
use actix_web::{HttpMessage, HttpRequest};
use axiam_auth::config::AuthConfig;
use axiam_auth::machine::{MachineAdmission, TokenPrincipal};
use axiam_auth::token::{
    AUD_M2M, AUD_USER, AccessTokenClaims, CachedUserIdentity, SubjectKind, ValidatedClaims,
    validate_access_token,
};
use axiam_core::error::{AxiamError, AxiamResult};
use axiam_core::models::notification_rule::route_without_mount;
use axiam_core::models::role::{TenantReach, tenant_reach_of};
use axiam_core::models::user::User;
use axiam_db::SurrealSessionRepository;
use surrealdb::Connection;
use uuid::Uuid;

use crate::error::AxiamApiError;

/// Object-safe per-request session-validity check (D-15 / REQ-7).
///
/// Access tokens are stateless JWTs, so revoking a session (deleting its row)
/// has no effect unless every authenticated request re-checks that the session
/// behind the token's `jti` (= `session.id`) is still active. This trait is the
/// object-safe seam that lets the connection-agnostic [`AuthenticatedUser`]
/// extractor perform that check without being generic over the DB `Connection`.
///
/// Mirrors the [`crate::authz::AuthzChecker`] boxed-future pattern because the
/// underlying repository methods are native `async fn` (RPITIT, not dyn-safe).
pub trait SessionValidator: Send + Sync {
    /// Returns `true` if a non-expired session with `session_id` exists for
    /// `tenant_id` and belongs to `user_id`, the token's subject (H-041). A
    /// revoked session (row deleted), an expired one or another user's is
    /// considered inactive, without saying which.
    fn is_session_active<'a>(
        &'a self,
        tenant_id: Uuid,
        session_id: Uuid,
        user_id: Uuid,
    ) -> Pin<Box<dyn Future<Output = bool> + Send + 'a>>;

    /// [`Self::is_session_active`] — the same check, the same answer — and,
    /// when the implementation can read it in the same round trip, the account
    /// `user_id` names in `tenant_id`, as `UserRepository::get_by_id` would
    /// return it.
    ///
    /// Asked only on a route that will read that account anyway
    /// ([`PrefetchAccount`]), so no other route pays for the read. The
    /// default makes the session check alone and returns no account; the
    /// handler then reads it itself, as before.
    fn is_session_active_with_account<'a>(
        &'a self,
        tenant_id: Uuid,
        session_id: Uuid,
        user_id: Uuid,
    ) -> SessionAndAccount<'a> {
        Box::pin(async move {
            let active = self.is_session_active(tenant_id, session_id, user_id).await;
            (active, None)
        })
    }
}

/// What [`SessionValidator::is_session_active_with_account`] resolves to: the
/// session verdict, and the account when it was read.
pub type SessionAndAccount<'a> =
    Pin<Box<dyn Future<Output = (bool, Option<AxiamResult<User>>)> + Send + 'a>>;

/// Route marker (`.app_data(PrefetchAccount)`): this route reads the
/// authenticated principal's own account, so the session check may read it in
/// the same round trip ([`SessionValidator::is_session_active_with_account`]).
///
/// It changes **what is read with** the session check, never the check: the
/// session is verified in the same place, by the same validator, with the same
/// answer, and an account is handed on only for a request that check admitted.
/// The handler takes it with [`take_prefetched_account`] and falls back to its
/// own read when there is none.
#[derive(Debug, Clone, Copy)]
pub struct PrefetchAccount;

/// The account read alongside an admitted request's session check, waiting in
/// the request's extensions for the handler.
struct PrefetchedAccount {
    tenant_id: Uuid,
    user_id: Uuid,
    read: AxiamResult<User>,
}

/// The account the session check read for this request
/// ([`PrefetchAccount`]), if it is the one asked for: `user_id` in
/// `tenant_id`. `None` — read it yourself — otherwise. Takes it, so it is used
/// at most once.
pub fn take_prefetched_account(
    req: &HttpRequest,
    tenant_id: Uuid,
    user_id: Uuid,
) -> Option<AxiamResult<User>> {
    let prefetched = req.extensions_mut().remove::<PrefetchedAccount>()?;
    (prefetched.tenant_id == tenant_id && prefetched.user_id == user_id).then_some(prefetched.read)
}

/// Left in a request's extensions when the session extractor refused the
/// request's credential (#754): [`AuthenticatedUser`] or [`ConsoleSignIn`]
/// answered `401`/`403` for the token itself, so the handler never ran.
///
/// Its reader is the shared rate-limit counter
/// ([`crate::middleware::rate_limit_shared`]), which refunds a principal-keyed
/// charge only when this is present: a refusal by the extractor is not an
/// attempt at anything the bucket protects, a `401`/`403` from a handler is.
/// The active-tenant decision ([`act_on_requested_tenant`]) does not set it:
/// that is a decision about a principal the extractor admitted, not a refusal
/// of its credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionCredentialRefused;

/// Record [`SessionCredentialRefused`] on `req` and hand the refusal back.
fn refused(req: &HttpRequest, refusal: AxiamApiError) -> AxiamApiError {
    req.extensions_mut().insert(SessionCredentialRefused);
    mark_refused(req, refusal)
}

/// Record the D-12 verdict ([`axiam_auth::carrier::AuthVerdict::Refused`]) on
/// `req` and hand the refusal back: the audit middleware's `authenticated` is
/// then `false` for a validly signed token an extractor refused (#787).
///
/// The verdict only. [`SessionCredentialRefused`] is the session family's
/// separate claim on the shared rate-limit counter's refund, and an extractor
/// outside that family (a machine token's, the UMA PAT's, the SSF receiver's)
/// does not make it, so its refusals are charged exactly as before.
pub(crate) fn mark_refused(req: &HttpRequest, refusal: AxiamApiError) -> AxiamApiError {
    // The audit middleware's `authenticated` (D-12, #758 (c)).
    req.extensions_mut()
        .insert(axiam_auth::carrier::AuthVerdict::Refused);
    refusal
}

/// Object-safe per-request DPoP replay guard (RFC 9449 §11.1).
///
/// Here for the same reason [`SessionValidator`] is: the check belongs to the
/// connection-agnostic extractors, and `ProofReplayRepository::insert_proof_jti`
/// is a native `async fn` (RPITIT), which is not dyn-safe. Same boxed-future
/// seam, same registration.
///
/// # Why the resource server needs its own
///
/// The token endpoint has recorded proof `jti`s since X5.1. The resource
/// endpoint did not, and `enforce_sender_constraint` documented the gap
/// honestly rather than hiding it: within the freshness window a captured
/// proof for the same method and URI, replayed with the same token, was
/// accepted a second time. RFC 9449 §11.1 is what closes it, and the OIDF
/// module `dpop-negative-tests` measures it — "DPoP reuse, Second use of the
/// same jti" expected 400 or 401 and got 200.
pub trait DpopReplayGuard: Send + Sync {
    /// Record a verified proof's `jti`, scoped to its key.
    ///
    /// `Ok(())` the first time the tuple is seen, `Err(ReplayDetected)` on
    /// every later one — decided by a UNIQUE index rather than a preceding
    /// read, so two concurrent replays cannot both win.
    fn record_proof<'a>(
        &'a self,
        tenant_id: Uuid,
        jkt: &'a str,
        jti: &'a str,
        expires_at: chrono::DateTime<chrono::Utc>,
    ) -> Pin<Box<dyn Future<Output = Result<(), AxiamError>> + Send + 'a>>;
}

impl<C: Connection> DpopReplayGuard for axiam_db::SurrealProofReplayRepository<C> {
    fn record_proof<'a>(
        &'a self,
        tenant_id: Uuid,
        jkt: &'a str,
        jti: &'a str,
        expires_at: chrono::DateTime<chrono::Utc>,
    ) -> Pin<Box<dyn Future<Output = Result<(), AxiamError>> + Send + 'a>> {
        use axiam_core::repository::{ProofKind, ProofReplayRepository};
        // The same table, kind and scope the token endpoint writes. One
        // namespace on purpose: a proof is single-use, not single-use *per
        // endpoint*, and two namespaces would let a proof minted for the token
        // endpoint be replayed once more at the resource endpoint.
        Box::pin(self.insert_proof_jti(tenant_id, ProofKind::DpopProof, jkt, jti, expires_at))
    }
}

/// A DPoP proof that [`enforce_sender_constraint`] verified, waiting to be
/// made single-use by [`record_verified_proof`].
///
/// Stashed on the request rather than returned, because verification happens
/// in a synchronous helper called from several places and the recording is an
/// `await` that can only happen in the extractor's async tail. Carrying the
/// *verified* proof means the async half never re-verifies and never has to
/// trust anything it did not check itself.
#[derive(Clone)]
pub(crate) struct PendingDpopProof {
    pub(crate) tenant_id: Uuid,
    pub(crate) proof: axiam_oauth2::dpop::VerifiedDpopProof,
}

/// [`record_verified_proof`] for an extractor that holds only the request: reads
/// the stashed [`PendingDpopProof`] and the registered [`DpopReplayGuard`].
pub(crate) async fn record_pending_dpop_proof(req: &HttpRequest) -> Result<(), AxiamApiError> {
    let pending = req.extensions().get::<PendingDpopProof>().cloned();
    let guard = req
        .app_data::<web::Data<Arc<dyn DpopReplayGuard>>>()
        .map(|d| d.get_ref().clone());
    record_verified_proof(pending, guard).await
}

/// Make a verified DPoP proof single-use (RFC 9449 §11.1).
///
/// A no-op for every request that presented no proof, which is every request
/// to an unbound token — so this adds no read, no write and no latency to the
/// ordinary path.
///
/// # Fail-closed, deliberately
///
/// A proof that verified but whose `jti` cannot be recorded is **refused**,
/// including when no [`DpopReplayGuard`] is registered at all. This is the
/// token endpoint's rule (`PresentedDpopProof::spend`: "failing open would turn a
/// database blip into an unlimited replay window") applied at the other end of
/// the same mechanism. It costs nothing on any deployment that wires the
/// guard, and it means a deployment that forgets to cannot quietly serve
/// replayable proofs.
pub(crate) async fn record_verified_proof(
    pending: Option<PendingDpopProof>,
    guard: Option<Arc<dyn DpopReplayGuard>>,
) -> Result<(), AxiamApiError> {
    let Some(pending) = pending else {
        return Ok(());
    };

    let Some(guard) = guard else {
        tracing::error!(
            "a DPoP proof verified but no DpopReplayGuard is registered; refusing rather \
             than accepting a proof that cannot be made single-use (RFC 9449 §11.1)"
        );
        return Err(AxiamError::AuthenticationFailed {
            reason: "DPoP replay protection is unavailable".into(),
        }
        .into());
    };

    let expires_at = pending
        .proof
        .replay_expiry(axiam_oauth2::dpop::DEFAULT_PROOF_MAX_AGE_SECS);
    match guard
        .record_proof(
            pending.tenant_id,
            &pending.proof.jkt,
            &pending.proof.jti,
            expires_at,
        )
        .await
    {
        Ok(()) => Ok(()),
        Err(AxiamError::ReplayDetected) => {
            tracing::warn!(
                jkt = %pending.proof.jkt,
                "a DPoP proof was replayed at a resource endpoint; refusing"
            );
            Err(AxiamError::AuthenticationFailed {
                reason: "this DPoP proof has already been used".into(),
            }
            .into())
        }
        Err(e) => {
            tracing::error!(
                error = %e,
                "could not record a DPoP proof's jti at a resource endpoint; refusing"
            );
            Err(AxiamError::AuthenticationFailed {
                reason: "the DPoP proof could not be verified".into(),
            }
            .into())
        }
    }
}

impl<C: Connection> SessionValidator for SurrealSessionRepository<C> {
    fn is_session_active<'a>(
        &'a self,
        tenant_id: Uuid,
        session_id: Uuid,
        user_id: Uuid,
    ) -> Pin<Box<dyn Future<Output = bool> + Send + 'a>> {
        // I6: delegate to the repository, which answers from its optional
        // short-TTL validity cache when one is attached and otherwise performs
        // exactly the read this used to inline. Keeping the logic there is what
        // guarantees the cache is invalidated by the same methods that delete
        // the rows — see `axiam_db::session_validation_cache`.
        Box::pin(self.is_session_active_checked(tenant_id, session_id, user_id))
    }

    fn is_session_active_with_account<'a>(
        &'a self,
        tenant_id: Uuid,
        session_id: Uuid,
        user_id: Uuid,
    ) -> SessionAndAccount<'a> {
        Box::pin(self.is_session_active_checked_with_account(tenant_id, session_id, user_id))
    }
}

/// The header a client uses to say which tenant it is acting on.
///
/// Only meaningful for an organization-level principal, which is the only kind
/// that has more than one answer. Honoured for anyone else would be a request
/// asking to be treated as belonging to a tenant it does not belong to.
pub const ACTIVE_TENANT_HEADER: &str = "X-Axiam-Tenant";

/// What the authorization layer needs to know about a tenant to decide whether
/// a principal may act on it.
#[derive(Debug, Clone, Copy)]
pub struct TenantScope {
    pub organization_id: Uuid,
    /// Whether this is the organization's own reserved tenant.
    pub is_organization: bool,
    /// Whether the tenant admits principals
    /// ([`axiam_core::models::tenant::tenant_accepts_principals`]): `false`
    /// for a suspended tenant, on which an organization principal may only
    /// read and change its status (SA-13, OD-13b).
    pub accepts_principals: bool,
}

/// Object-safe tenant lookup for the authentication extractor.
///
/// The same boxed-future seam as [`SessionValidator`], and for the same reason:
/// the extractor is not generic over the DB `Connection` and the repository
/// methods are native `async fn`.
///
/// # Why this cannot be answered from the token
///
/// The token says which tenant the principal *lives in*. Whether some **other**
/// tenant belongs to the same organization is a fact about that other tenant,
/// and a client that could assert it could name a tenant in an organization it
/// has nothing to do with. An organization-level principal's global grants
/// carry across tenant boundaries by design; without this check they would
/// carry across *organization* boundaries too, which is the one thing an
/// organization is.
pub trait TenantScopeResolver: Send + Sync {
    fn resolve<'a>(
        &'a self,
        tenant_id: Uuid,
    ) -> Pin<Box<dyn Future<Output = Option<TenantScope>> + Send + 'a>>;

    /// SA-13 (N16, D-3): whether `tenant_id` — the tenant an authenticated
    /// principal **lives in** — still admits its principals
    /// ([`axiam_core::models::tenant::tenant_accepts_principals`]).
    ///
    /// `Err(TenantSuspended)` refuses the request; a tenant that is not stored
    /// — tombstoned or never created, one answer for both — is
    /// `Err(AuthenticationFailed)`, `401` (SB-03, C3: a service account's
    /// machine token and an OAuth2 client's token have no session for the
    /// tombstone to revoke, so this is the check that refuses them); a
    /// datastore error is that error, so "could not tell" never reads as an
    /// admission. The default admits: a resolver that cannot tell (a test
    /// double) changes nothing.
    ///
    /// One tenant read per authenticated request, uncached: the only tenant
    /// cache in the process (`tenant_org_cache`) holds the organization
    /// mapping, which never changes, and a suspension must take effect at the
    /// next request on every replica.
    fn admit_principals<'a>(
        &'a self,
        tenant_id: Uuid,
    ) -> Pin<Box<dyn Future<Output = Result<(), AxiamError>> + Send + 'a>> {
        let _ = tenant_id;
        Box::pin(async { Ok(()) })
    }
}

impl<C: Connection> TenantScopeResolver for axiam_db::SurrealTenantRepository<C> {
    fn resolve<'a>(
        &'a self,
        tenant_id: Uuid,
    ) -> Pin<Box<dyn Future<Output = Option<TenantScope>> + Send + 'a>> {
        Box::pin(async move {
            use axiam_core::repository::TenantRepository as _;
            self.get_by_id(tenant_id).await.ok().map(|t| TenantScope {
                organization_id: t.organization_id,
                is_organization: t.is_organization_scope(),
                accepts_principals: axiam_core::models::tenant::tenant_accepts_principals(&t),
            })
        })
    }

    fn admit_principals<'a>(
        &'a self,
        tenant_id: Uuid,
    ) -> Pin<Box<dyn Future<Output = Result<(), AxiamError>> + Send + 'a>> {
        axiam_core::models::tenant::TenantAdmission::admit(self, tenant_id)
    }
}

/// SA-13 (N16, D-3): refuse a principal whose own tenant is suspended, and
/// (SB-03, C3) one whose tenant no longer exists.
///
/// Asked of the tenant the principal **lives in** (`principal_tenant_id`), not
/// the one a request acts on: an organization principal acting on a suspended
/// tenant through [`ACTIVE_TENANT_HEADER`] lives in the organization's own
/// tenant and keeps reading it, and can set it back (D-3). Without a registered
/// resolver nothing is asked, as the session check is skipped without a
/// validator; the composition root registers both.
pub(crate) async fn admit_principal_tenant(
    tenants: Option<&Arc<dyn TenantScopeResolver>>,
    principal_tenant_id: Uuid,
) -> Result<(), AxiamApiError> {
    match tenants {
        Some(tenants) => Ok(tenants.admit_principals(principal_tenant_id).await?),
        None => Ok(()),
    }
}

/// The registered [`MachineAdmission`], if any.
pub(crate) fn machine_admission_of(req: &HttpRequest) -> Option<Arc<dyn MachineAdmission>> {
    req.app_data::<web::Data<Arc<dyn MachineAdmission>>>()
        .map(|d| d.get_ref().clone())
}

/// H-026, #1112: refuse a token whose service account is disabled or gone or had
/// its secret rotated since, and any token, a user's too, whose OAuth2 client is
/// deleted ([`axiam_auth::machine`]).
///
/// The machine counterpart of the session check: no session backs a machine
/// token, and a deleted client does not end the user's session, so without it
/// such a token stays good until its `exp`. `tenant_id` is the principal's own
/// tenant, not the one a request acts on. A datastore error refuses too.
/// Without a registered check nothing is asked, as the session check is skipped
/// without a validator; the composition root registers both.
pub(crate) async fn admit_machine_principal(
    machines: Option<&Arc<dyn MachineAdmission>>,
    tenant_id: Uuid,
    claims: &AccessTokenClaims,
) -> Result<(), AxiamApiError> {
    match machines {
        Some(machines) => Ok(machines
            .admit(tenant_id, TokenPrincipal::of(claims))
            .await?),
        None => Ok(()),
    }
}

/// SA-13 / SR1-7, H-026: what the machine branch asks about a token's tenant
/// and principal, for an extractor that holds only the request — the UMA
/// Protection API's and the SSF receiver's, whose OAuth2 client tokens no
/// session backs, so the session check never refuses them. Both checks are the
/// ones the composition root registers for the principal extractors; without
/// one nothing is asked, as there.
pub(crate) async fn admit_client_token(
    req: &HttpRequest,
    tenant_id: Uuid,
    claims: &AccessTokenClaims,
) -> Result<(), AxiamApiError> {
    let tenants = req
        .app_data::<web::Data<Arc<dyn TenantScopeResolver>>>()
        .map(|d| d.get_ref().clone());
    admit_principal_tenant(tenants.as_ref(), tenant_id).await?;
    admit_machine_principal(machine_admission_of(req).as_ref(), tenant_id, claims).await
}

/// Object-safe lookup of how far a principal's roles reach across the tenants
/// of its organization.
///
/// The same boxed-future seam as [`TenantScopeResolver`], for the same reason:
/// the extractor is not generic over the DB `Connection`.
///
/// # Why the extractor asks at all
///
/// `axiam_authz` is the authority here — it drops every assignment that does
/// not reach the tenant being acted on, so a principal that names a tenant
/// outside its reach is refused every single action inside it. That is correct
/// and it is unusable: the operator switches tenant, the switch appears to
/// work, and every page then fails one request at a time with a different
/// message.
///
/// Refusing the header itself turns that into one answer, at the moment the
/// caller asked for something it may not have.
///
/// # Why an absent resolver means "unrestricted"
///
/// [`TenantScopeResolver`] fails closed when unregistered, because it is the
/// only check that keeps organization scope inside an organization — nothing
/// else would catch it. This one is not that: the engine still enforces the
/// same restriction on every action, so an unregistered resolver costs the
/// clear early refusal and nothing else. Failing closed here would instead
/// break every organization-level tenant switch in any harness that did not
/// register it, which is a real outage in exchange for no security.
pub trait PrincipalReachResolver: Send + Sync {
    fn reach<'a>(
        &'a self,
        principal_tenant_id: Uuid,
        subject_id: Uuid,
    ) -> Pin<Box<dyn Future<Output = Option<TenantReach>> + Send + 'a>>;
}

impl<C: Connection> PrincipalReachResolver for axiam_db::SurrealRoleRepository<C> {
    fn reach<'a>(
        &'a self,
        principal_tenant_id: Uuid,
        subject_id: Uuid,
    ) -> Pin<Box<dyn Future<Output = Option<TenantReach>> + Send + 'a>> {
        Box::pin(async move {
            use axiam_core::repository::RoleRepository as _;
            self.get_user_role_assignments(principal_tenant_id, subject_id)
                .await
                .ok()
                .map(|assignments| tenant_reach_of(&assignments))
        })
    }
}

/// Authenticated user context extracted from a valid JWT.
///
/// Use this as a handler parameter to require authentication.
/// If the audit middleware has already validated the token, the cached
/// claims are reused to avoid double verification.
///
/// **Audience narrowing (D-19 / D-21):** only tokens with `aud = axiam:user`
/// are accepted on user-facing routes. M2M tokens are rejected with 401.
/// When `aud` is absent and `AuthConfig.allow_missing_aud_as_user` is `true`,
/// the token is accepted with a `WARN` log on every request. No in-process
/// rate limit is applied — operator-side log filtering (Loki dedup, fluent-bit
/// rewrite_tag, etc.) handles burst noise. This trade-off keeps the extractor
/// allocation-free and avoids shared mutable state.
#[derive(Debug, Clone)]
pub struct AuthenticatedUser {
    pub user_id: Uuid,
    /// The tenant being **acted upon**.
    ///
    /// Equal to [`Self::principal_tenant_id`] for every ordinary principal,
    /// which is why the ~100 handlers that read this field did not change when
    /// organization scope arrived. For an organization-level principal it is
    /// whichever tenant the request named in [`ACTIVE_TENANT_HEADER`],
    /// validated to be in the caller's own organization.
    pub tenant_id: Uuid,
    /// The tenant the caller's own record and grants live in.
    ///
    /// The organization tenant for an organization-level principal, and the
    /// same as [`Self::tenant_id`] for everyone else.
    pub principal_tenant_id: Uuid,
    /// Whether [`Self::principal_tenant_id`] was **verified** to be the
    /// organization's reserved scope.
    ///
    /// Set only by [`act_on_requested_tenant`], which reads the tenant record and
    /// checks its `kind`. `false` until then, so a request that never named
    /// another tenant is evaluated as an ordinary tenant principal — which it
    /// is, as far as this request is concerned.
    ///
    /// This is the flag that becomes
    /// [`axiam_authz::types::SubjectScope::Organization`], and it is the whole
    /// reason that claim is trustworthy: it cannot be reached without the
    /// lookup that justifies it.
    pub organization_level: bool,
    pub org_id: Uuid,
    /// The session ID — equals the JWT `jti` claim which is set to
    /// `session.id` for user-facing tokens (D-15). Use this for
    /// selective session invalidation on password change.
    pub session_id: Uuid,
    pub claims: ValidatedClaims,
}

impl AuthenticatedUser {
    /// How the authorization engine should read this caller's grants.
    ///
    /// [`SubjectScope::Organization`] only when
    /// [`Self::organization_level`] was set by the tenant lookup in
    /// [`act_on_requested_tenant`], so the claim can never be made on the
    /// strength of request input alone.
    pub fn subject_scope(&self) -> SubjectScope {
        if self.organization_level {
            SubjectScope::Organization {
                tenant_id: self.principal_tenant_id,
            }
        } else {
            SubjectScope::Tenant
        }
    }

    /// Whether AXIAM minted this token for an OAuth2 client — through the
    /// code, refresh, CIBA or device grant — rather than for a console
    /// sign-in, whose token carries no `client_id`.
    ///
    /// A code, refresh or CIBA token names the user and a live session, and
    /// this extractor admits it like a console sign-in's (it reads `sid` so
    /// that the token works at UserInfo). A device-grant token names no
    /// session and is refused `401` here, as it always was (#681). An approval
    /// surface — the CIBA approval page, the device verification page — is the
    /// person's own act and refuses every one of them with `403` (T-447): a
    /// relying party holding one of its user's tokens must not approve in the
    /// user's name. The device page does it through [`ConsoleSignIn`], before
    /// the session check, so the refusal does not depend on a session.
    pub fn minted_for_client(&self) -> bool {
        self.claims.0.client_id.is_some()
    }

    /// Refuse a token AXIAM minted for an OAuth2 client, with the same `403`
    /// [`ConsoleSignIn`] answers. For a handler whose first-party-sign-in
    /// requirement depends on the target (SR4-1 "Own account only": the MFA
    /// removal and reset routes demand it only when the caller acts on their
    /// own account).
    pub fn require_console_sign_in(&self) -> Result<(), AxiamApiError> {
        if self.minted_for_client() {
            return Err(console_sign_in_required());
        }
        Ok(())
    }
}

impl actix_web::FromRequest for AuthenticatedUser {
    type Error = AxiamApiError;
    type Future = Pin<Box<dyn Future<Output = Result<Self, Self::Error>>>>;

    fn from_request(req: &HttpRequest, _payload: &mut Payload) -> Self::Future {
        // Synchronous JWT/aud/jti extraction first (ends the `req` borrow before
        // the async block). [`RequestScopeHandles`] clones the optional
        // resolvers (each an `Arc`) so the returned future is `'static`.
        let user_result = extract_user(req).map_err(|e| refused(req, e));
        let handles = RequestScopeHandles::read(req);
        Box::pin(async move { handles.apply(user_result?, Admit::AnyUserToken).await })
    }
}

/// An [`AuthenticatedUser`] whose token is a console sign-in's: one AXIAM did
/// **not** mint for an OAuth2 client (T-447, #681).
///
/// For an approval surface — the device verification page, the OIDC
/// scope-consent grant and withdraw (`/account/consents/oidc-scopes`, S-3), the
/// consent screen's client lookup (`/account/consents/oidc-client`, #1114),
/// and the GDPR export request, export download and erasure request
/// (`/account/export`, `/account/export/{token}`, `/account/delete`, S-3b), and
/// the credential-management routes (WebAuthn registration start and finish,
/// MFA enroll and confirm, password change) — which is the person's own act.
/// The full list of these is CONTRACT §34.11 (a). Creating an organization, the
/// one act that concerns the whole deployment, takes it too (S4-AB9). A token from the code, refresh, CIBA or device grant is
/// refused `403 authorization_denied`, and refused **before** the session
/// check: the refusal rests on [`AuthenticatedUser::minted_for_client`], which
/// every such token answers, and not on whether the token happens to name a
/// live session. A device-grant token names none, and was refused `401` by the
/// session check alone until it carried its `client_id`; a client token that
/// did name one would have reached the handler. Both now get the one answer.
///
/// Everything else is [`AuthenticatedUser`]'s, in its order: the token's
/// signature, audience and binding, the DPoP proof's single use, then the
/// session, then the active tenant. A console sign-in's token carries no
/// `client_id` and is admitted exactly as it is by [`AuthenticatedUser`].
pub struct ConsoleSignIn(pub AuthenticatedUser);

impl actix_web::FromRequest for ConsoleSignIn {
    type Error = AxiamApiError;
    type Future = Pin<Box<dyn Future<Output = Result<Self, Self::Error>>>>;

    fn from_request(req: &HttpRequest, _payload: &mut Payload) -> Self::Future {
        let user_result = extract_user(req).map_err(|e| refused(req, e));
        let handles = RequestScopeHandles::read(req);
        Box::pin(async move {
            handles
                .apply(user_result?, Admit::ConsoleSignInOnly)
                .await
                .map(Self)
        })
    }
}

/// Which user tokens [`RequestScopeHandles::apply`] admits.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Admit {
    /// Every user token, a client's included ([`AuthenticatedUser`]).
    AnyUserToken,
    /// A console sign-in's only ([`ConsoleSignIn`]).
    ConsoleSignInOnly,
}

/// The request-scoped inputs the second half of authentication needs, lifted
/// off the request while it is still borrowed.
///
/// It exists so that the asynchronous half of [`AuthenticatedUser`]'s
/// extraction — session revocation, then active-tenant resolution — is *one*
/// piece of code with two callers rather than two pieces that agree today.
/// The second caller is [`authenticate_presented_token`], which authenticates a
/// token that arrived in a request **body** (W6, plan §4.9 G10) and must reach
/// exactly the same principal as the same token in a header would.
struct RequestScopeHandles {
    validator: Option<Arc<dyn SessionValidator>>,
    tenants: Option<Arc<dyn TenantScopeResolver>>,
    machines: Option<Arc<dyn MachineAdmission>>,
    reach: Option<Arc<dyn PrincipalReachResolver>>,
    requested_tenant: Option<Uuid>,
    /// SA-13 (OD-13b): what the request would do to the tenant it acts on.
    request_kind: RequestKind,
    /// RFC 9449 §11.1 — the proof `extract_user` verified, and the guard that
    /// makes it single-use. Lifted here for the same reason everything else
    /// is: the recording is an `await`, and the request is only borrowed on
    /// the synchronous side.
    dpop: Option<PendingDpopProof>,
    replay_guard: Option<Arc<dyn DpopReplayGuard>>,
    /// The request itself (a reference-counted handle), so a refusal of the
    /// credential can be recorded on it ([`SessionCredentialRefused`], #754).
    request: HttpRequest,
    /// The route reads the principal's account ([`PrefetchAccount`]).
    prefetch_account: bool,
}

impl RequestScopeHandles {
    fn read(req: &HttpRequest) -> Self {
        Self {
            request: req.clone(),
            prefetch_account: req.app_data::<PrefetchAccount>().is_some(),
            validator: req
                .app_data::<web::Data<Arc<dyn SessionValidator>>>()
                .map(|d| d.get_ref().clone()),
            tenants: req
                .app_data::<web::Data<Arc<dyn TenantScopeResolver>>>()
                .map(|d| d.get_ref().clone()),
            machines: machine_admission_of(req),
            reach: req
                .app_data::<web::Data<Arc<dyn PrincipalReachResolver>>>()
                .map(|d| d.get_ref().clone()),
            // Read the header here, while `req` is still borrowed. A malformed
            // value is dropped rather than refused: it names a tenant that
            // cannot exist, so the request falls back to the caller's own
            // tenant and is then denied by RBAC like any other over-reach.
            requested_tenant: req
                .headers()
                .get(ACTIVE_TENANT_HEADER)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| Uuid::parse_str(v.trim()).ok()),
            request_kind: RequestKind::of(req),
            // Read AFTER `extract_user` has run, which is the order
            // `from_request` establishes — the stash does not exist before it.
            dpop: req.extensions().get::<PendingDpopProof>().cloned(),
            replay_guard: req
                .app_data::<web::Data<Arc<dyn DpopReplayGuard>>>()
                .map(|d| d.get_ref().clone()),
        }
    }

    async fn apply(
        self,
        mut user: AuthenticatedUser,
        admit: Admit,
    ) -> Result<AuthenticatedUser, AxiamApiError> {
        let Self {
            validator,
            tenants,
            machines,
            reach,
            requested_tenant,
            request_kind,
            dpop,
            replay_guard,
            request,
            prefetch_account,
        } = self;

        // #754: every check up to and including the session refuses the
        // credential itself, so its refusal is recorded on the request for the
        // shared rate-limit counter's refund. The active-tenant decision below
        // is about a principal already admitted, and is not.
        let admitted = async {
            let account = admit_credential(
                &user,
                admit,
                dpop,
                replay_guard,
                validator,
                prefetch_account,
                tenants.as_ref(),
            )
            .await?;
            // #1112: a token issued through a client that is deleted since.
            admit_machine_principal(machines.as_ref(), user.principal_tenant_id, &user.claims.0)
                .await?;
            Ok(account)
        }
        .await;
        let account = match admitted {
            Ok(account) => account,
            Err(refusal) => return Err(refused(&request, refusal)),
        };
        request
            .extensions_mut()
            .insert(axiam_auth::carrier::AuthVerdict::Admitted);
        // Handed on only now, for a request the credential checks admitted.
        if let Some(read) = account {
            request.extensions_mut().insert(PrefetchedAccount {
                tenant_id: user.principal_tenant_id,
                user_id: user.user_id,
                read,
            });
        }

        if let Some(target) = act_on_requested_tenant(
            &request,
            user.principal_tenant_id,
            user.user_id,
            requested_tenant,
            request_kind,
            tenants.as_ref(),
            reach.as_ref(),
        )
        .await?
        {
            user.tenant_id = target;
            user.organization_level = true;
        }

        Ok(user)
    }
}

/// The credential half of [`RequestScopeHandles::apply`], in its order: the
/// DPoP proof's single use, an approval surface's refusal of a client's token,
/// then the session. Each refusal here is about the token, not about what the
/// admitted principal asked for (#754, [`SessionCredentialRefused`]).
async fn admit_credential(
    user: &AuthenticatedUser,
    admit: Admit,
    dpop: Option<PendingDpopProof>,
    replay_guard: Option<Arc<dyn DpopReplayGuard>>,
    validator: Option<Arc<dyn SessionValidator>>,
    prefetch_account: bool,
    tenants: Option<&Arc<dyn TenantScopeResolver>>,
) -> Result<Option<AxiamResult<User>>, AxiamApiError> {
    // RFC 9449 §11.1, first: it is the credential check, and a replayed
    // proof should be refused before the session store is consulted on its
    // behalf. Reached only when a proof actually verified — see
    // `record_verified_proof`, which is a no-op otherwise, so no request to
    // an unbound token pays anything for this.
    record_verified_proof(dpop, replay_guard).await?;

    // T-447 / #681 — an approval surface refuses a client's token on what
    // it is, before the session store is asked about it: see
    // [`ConsoleSignIn`].
    if admit == Admit::ConsoleSignInOnly {
        user.require_console_sign_in()?;
    }

    // REQ-7 / D-15: reject access tokens whose session has been revoked
    // (row deleted on password change/reset/MFA reset) or expired. The
    // validator is optional so non-session test harnesses are unaffected;
    // the production server (and session-security tests) always register it.
    //
    // Checked against the *principal's* tenant, which is where the
    // session row is. It is the same value as `tenant_id` at this point
    // — the header is applied after this — but ordering matters: resolving
    // the active tenant first would look the session up in whichever
    // tenant the request asked to act on, and find none.
    //
    // On a [`PrefetchAccount`] route the same check also reads the
    // principal's account in its round trip; the verdict is the same either
    // way, and the account is returned only when the session is active.
    let mut account = None;
    if let Some(validator) = validator {
        let active = if prefetch_account {
            let (active, read) = validator
                .is_session_active_with_account(
                    user.principal_tenant_id,
                    user.session_id,
                    user.user_id,
                )
                .await;
            account = read;
            active
        } else {
            validator
                .is_session_active(user.principal_tenant_id, user.session_id, user.user_id)
                .await
        };
        if !active {
            return Err(AxiamError::AuthenticationFailed {
                reason: "session revoked or expired".into(),
            }
            .into());
        }
    }

    // SA-13 (N16, D-3): and the principal's tenant still admits it — a session
    // written by a sign-in that raced the suspension, or a token whose session
    // check is not registered, is refused here.
    admit_principal_tenant(tenants, user.principal_tenant_id).await?;

    Ok(account)
}

/// The active-tenant half of authentication, for every kind of principal.
///
/// `Some(target)` when the request named a tenant other than the caller's own
/// **and** the caller was verified to be allowed to act on it: its own tenant is
/// the organization scope, the target is in the same organization
/// ([`resolve_active_tenant_scope`]), and — for a principal whose roles name the
/// tenants they reach — the target is one of them. `None` when the request named
/// no other tenant. An error otherwise.
///
/// One function, two callers — [`RequestScopeHandles::apply`] for users and the
/// machine branch of [`AuthenticatedPrincipal`] for service accounts — because
/// a service account in the organization scope is an organization-level
/// principal on exactly the terms a user there is, and a second copy of this
/// check is a second place for the two to disagree.
///
/// Once accepted, the target is also where the request is audited (M-11),
/// unless [`concerns_the_home_tenant`].
async fn act_on_requested_tenant(
    request: &HttpRequest,
    home_tenant_id: Uuid,
    subject_id: Uuid,
    requested_tenant: Option<Uuid>,
    request_kind: RequestKind,
    tenants: Option<&Arc<dyn TenantScopeResolver>>,
    reach: Option<&Arc<dyn PrincipalReachResolver>>,
) -> Result<Option<Uuid>, AxiamApiError> {
    let Some(target) = requested_tenant.filter(|t| *t != home_tenant_id) else {
        return Ok(None);
    };
    let scope = resolve_active_tenant_scope(home_tenant_id, target, tenants).await?;
    // ...and, for a principal whose roles name the tenants they reach, that the
    // tenant named is one of them. See [`PrincipalReachResolver`] for why this
    // is a courtesy refusal rather than the enforcement.
    if let Some(reach) = reach
        && let Some(reach) = reach.reach(home_tenant_id, subject_id).await
        && !reach.includes(target)
    {
        return Err(AxiamError::AuthorizationDenied {
            reason: "this account's roles do not reach the requested tenant".into(),
            action: None,
            resource_id: None,
        }
        .into());
    }
    // SA-13 (OD-13b): on a suspended tenant an organization principal reads
    // and changes its status, and nothing else. Decided here, once, for every
    // route that acts on a tenant through the header — after the checks above,
    // so only a caller that may act on the tenant learns it is suspended.
    if !scope.accepts_principals && !request_kind.allowed_on_suspended(target) {
        return Err(AxiamError::TenantSuspended.into());
    }
    // Reached only when the resolution above confirmed the caller's own tenant
    // is the organization scope — it refuses otherwise.
    if !concerns_the_home_tenant(request, subject_id) {
        request
            .extensions_mut()
            .insert(axiam_audit::AuditAttribution {
                tenant_id: target,
                org_id: scope.organization_id,
            });
    }
    Ok(Some(target))
}

/// Routes, with everything below them, whose handlers ignore
/// [`ACTIVE_TENANT_HEADER`]: the caller's own account, or the organization
/// (`docs/admin/organization-scope.md`). The console sends the header on every
/// request, so their audit rows stay in the caller's home tenant. Matched on
/// the route pattern without its mount.
///
/// `/account/*` is here for the caller's own requests; the GDPR handlers
/// attribute one about somebody else themselves.
const HOME_TENANT_ROUTES: &[&str] = &[
    "/auth",
    "/account",
    "/ciba/requests",
    "/organizations",
    "/audit-logs/system",
    "/mds/refresh",
    "/users/me",
    "/federation/saml/authn-request",
    "/oauth2/userinfo",
];

/// Routes that answer from the home tenant when `{user_id}` is the caller, and
/// from the acting tenant otherwise. `/users/{user_id}` does so for a read and
/// an update, not for a `DELETE`.
const OWN_USER_ROUTES: &[&str] = &[
    "/users/{user_id}",
    "/users/{user_id}/mfa-methods",
    "/users/{user_id}/mfa-methods/{method_id}",
    "/users/{user_id}/reset-mfa",
    "/users/{user_id}/sessions",
];

/// Whether the request is about the caller's own account or the organization
/// rather than the tenant it asked to act on ([`HOME_TENANT_ROUTES`],
/// [`OWN_USER_ROUTES`]).
fn concerns_the_home_tenant(req: &HttpRequest, subject_id: Uuid) -> bool {
    let Some(pattern) = req.match_pattern() else {
        return false;
    };
    let route = route_without_mount(&pattern).unwrap_or(&pattern);
    if HOME_TENANT_ROUTES.iter().any(|home| {
        route
            .strip_prefix(home)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    }) {
        return true;
    }
    if !OWN_USER_ROUTES.contains(&route)
        || (route == OWN_USER_ROUTES[0] && *req.method() == actix_web::http::Method::DELETE)
    {
        return false;
    }
    #[derive(serde::Deserialize)]
    struct Target {
        user_id: Uuid,
    }
    // Decoded as the handler's own extractor decodes it, so that no spelling
    // of the caller's id moves the row.
    <web::Path<Target> as actix_web::FromRequest>::extract(req)
        .into_inner()
        .is_ok_and(|target| target.user_id == subject_id)
}

/// [`AuthenticatedUser`], or the 401 that would have been returned instead
/// (W3, plan §4.0).
///
/// One endpoint needs to *decide* what an unauthenticated request means rather
/// than have the decision made for it by extractor failure: `/oauth2/authorize`,
/// where the answer depends on a per-client registration field the handler has
/// not read yet. Everything else keeps taking [`AuthenticatedUser`] and keeps
/// getting the 401.
///
/// # Why it carries the error rather than an `Option`
///
/// Because invariant 4 of `claude_dev/basic-op-gap-plan.md` says a client
/// registered today must see a byte-identical answer, and the only way to be
/// certain of that is to return *the same object* actix would have returned.
/// `Option<AuthenticatedUser>` would have thrown the error away and left the
/// handler to reconstruct a 401 that merely looks similar — a body that drifts
/// by one field is exactly the kind of thing a golden test catches a year later.
/// [`AxiamApiError::error_response`] here is the same call actix makes when an
/// extractor fails, so the two cannot differ.
///
/// # It never fails
///
/// Its `Error` is [`std::convert::Infallible`]: the whole point is to hand the
/// handler a decision, not to make one. A handler taking this extractor is
/// responsible for answering an unauthenticated request itself, and gets no
/// help from the framework if it forgets.
pub struct MaybeAuthenticatedUser(Result<AuthenticatedUser, AxiamApiError>);

impl MaybeAuthenticatedUser {
    /// The authenticated principal, or the error that would have been the
    /// response.
    pub fn into_result(self) -> Result<AuthenticatedUser, AxiamApiError> {
        self.0
    }
}

impl actix_web::FromRequest for MaybeAuthenticatedUser {
    type Error = std::convert::Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Self, Self::Error>>>>;

    fn from_request(req: &HttpRequest, payload: &mut Payload) -> Self::Future {
        let inner = <AuthenticatedUser as actix_web::FromRequest>::from_request(req, payload);
        Box::pin(async move { Ok(Self(inner.await)) })
    }
}

/// Service-account context extracted from a valid M2M JWT.
///
/// Use this as a handler parameter to require M2M authentication.
/// Accepts only tokens with `aud = axiam:m2m`; user tokens are rejected.
#[derive(Debug, Clone)]
pub struct AuthenticatedServiceAccount {
    /// The token's `sub` claim — the **subject** of the machine token.
    ///
    /// **Its meaning depends on which principal obtained the token**, so do not
    /// treat it as an OAuth2 `client_id` without checking `claims.sub_kind`:
    ///
    /// * `sub_kind = oauth2_client` → the OAuth2 `client_id` (`oa_…`), because
    ///   `issue_client_credentials_token` stamps the client id as `sub`.
    /// * `sub_kind = service_account` → the service-account **UUID**, because a
    ///   service account's grants are resolved by subject id (§16.6). It is
    ///   *not* the `sa_…` client id.
    ///
    /// Named `subject` rather than `client_id` for exactly that reason
    /// (§17.2 residual 7): the old name was accurate for only one of the two
    /// principals and invited the first consumer to treat a UUID as a client
    /// id. No route consumes this extractor today, so the rename is free —
    /// which is why it happens now rather than after something depends on it.
    pub subject: String,
    pub tenant_id: Uuid,
    pub claims: ValidatedClaims,
}

impl actix_web::FromRequest for AuthenticatedServiceAccount {
    type Error = AxiamApiError;
    type Future = Pin<Box<dyn Future<Output = Result<Self, Self::Error>>>>;

    fn from_request(req: &HttpRequest, _payload: &mut Payload) -> Self::Future {
        // Was `Ready`, i.e. wholly synchronous, until RFC 9449 §11.1 needed a
        // write. A machine token can carry `cnf` exactly as a user token can —
        // `extract_service_account` goes through the same
        // `validate_presented_token` — so leaving this one synchronous would
        // have left every m2m route as the replayable way in, which is the
        // shape of gap this change exists to close.
        let account = extract_service_account(req).map_err(|e| mark_refused(req, e));
        let request = req.clone();
        let dpop = req.extensions().get::<PendingDpopProof>().cloned();
        let replay_guard = req
            .app_data::<web::Data<Arc<dyn DpopReplayGuard>>>()
            .map(|d| d.get_ref().clone());
        let tenants = req
            .app_data::<web::Data<Arc<dyn TenantScopeResolver>>>()
            .map(|d| d.get_ref().clone());
        let machines = machine_admission_of(req);
        Box::pin(async move {
            let account = account?;
            record_verified_proof(dpop, replay_guard)
                .await
                .map_err(|e| mark_refused(&request, e))?;
            // SA-13 (N16, D-3): a suspended tenant's machine token is refused.
            admit_principal_tenant(tenants.as_ref(), account.tenant_id)
                .await
                .map_err(|e| mark_refused(&request, e))?;
            admit_machine_principal(machines.as_ref(), account.tenant_id, &account.claims.0)
                .await
                .map_err(|e| mark_refused(&request, e))?;
            Ok(account)
        })
    }
}

// ---------------------------------------------------------------------------
// Shared token extraction
// ---------------------------------------------------------------------------

/// The refusal of a client-minted token where a console sign-in is required.
fn console_sign_in_required() -> AxiamApiError {
    AxiamError::AuthorizationDenied {
        reason: "a console sign-in is required; this token was minted for an OAuth2 client".into(),
        action: None,
        resource_id: None,
    }
    .into()
}

/// The refusal a request carrying no credential at all gets: `401
/// authentication_failed`, "missing authentication credentials".
///
/// Shared so that a caller which must answer "as if anonymous" — the
/// authorization endpoint treating a client-minted token as no sign-in (SA-04,
/// N6) — produces the anonymous answer byte for byte instead of a look-alike.
pub(crate) fn missing_credentials() -> AxiamApiError {
    AxiamError::AuthenticationFailed {
        reason: "missing authentication credentials".into(),
    }
    .into()
}

/// Decode and validate the JWT from the request — shared between the
/// extractors. Does not apply audience narrowing.
pub(crate) fn parse_validated_claims(req: &HttpRequest) -> Result<ValidatedClaims, AxiamApiError> {
    let config = req
        .app_data::<web::Data<AuthConfig>>()
        .ok_or(AxiamError::Internal("missing auth config".into()))?;

    // One carrier rule shared with the audit middleware (#751): the
    // `axiam_access` cookie first (browser clients), then `Authorization`
    // with a `Bearer` or `DPoP` scheme (RFC 9449 §7.1) for service clients.
    let cookie = req.cookie_0_18(axiam_auth::carrier::ACCESS_COOKIE);
    let authorization = req
        .headers()
        .get("Authorization")
        .and_then(|v| v.to_str().ok());
    let token = match axiam_auth::carrier::access_token_carrier(
        cookie.as_ref().map(|c| c.value()),
        authorization,
    ) {
        Some((_, token)) => token.to_owned(),
        None if req.headers().contains_key("Authorization") => {
            return Err(AxiamError::AuthenticationFailed {
                reason: "invalid Authorization scheme, expected Bearer or DPoP".into(),
            }
            .into());
        }
        None => return Err(missing_credentials()),
    };

    validate_presented_token(req, &token, config)
}

/// Validate a token this request presented, whatever carried it.
///
/// The tail of [`parse_validated_claims`], named so that it has a second caller:
/// [`authenticate_presented_token`], for the RFC 6750 §2.2 form field that only
/// `POST /oauth2/userinfo` accepts (W6, plan §4.9 G10). Splitting it changes
/// nothing about the header and cookie carriers — the same two calls run in the
/// same order, after the same `AuthConfig` lookup — and it means the body
/// carrier cannot drift into being the lenient one, because there is no second
/// copy of the signature check or of the `cnf` sender-constraint check to be
/// lenient in.
pub(crate) fn validate_presented_token(
    req: &HttpRequest,
    token: &str,
    config: &AuthConfig,
) -> Result<ValidatedClaims, AxiamApiError> {
    let validated = validate_access_token(token, config).map_err(AxiamError::from)?;
    enforce_sender_constraint(req, token, &validated.0)?;
    Ok(validated)
}

/// Enforce a token's `cnf` sender constraint against what this request actually
/// proved (X5.1; RFC 8705 §3.2 and RFC 9449 §7.1).
///
/// AXIAM's own API is a resource server for its own tokens, so it owes the same
/// obligation the SDK contract's §10.1 rule 9 places on every SDK: **a token
/// carrying `cnf` is not a bearer token, and a `cnf` naming a method this
/// validator cannot check is refused rather than read as unbound.**
///
/// # Ordinary callers are untouched
///
/// A token with no `cnf` — which is every token AXIAM issued before X5.1 and
/// every token it issues to a client that has not asked for binding — returns
/// `Ok` here without any evidence being gathered, and without either header
/// being read. That is the property `an_unbound_token_is_never_asked_for_a_proof`
/// pins, and it is the one this function is most likely to break.
///
/// # Replay protection is the async half's job
///
/// The proof's signature, `typ`, `alg`, `htm`, `htu`, `iat` freshness, `ath` and
/// `jkt` are all checked *here*, synchronously, because every caller of this
/// function is synchronous. Making the proof **single-use** needs a write, so
/// it happens in [`record_verified_proof`], which the extractors await after
/// this returns; this function's part is to leave the verified proof behind in
/// a [`PendingDpopProof`] for it.
///
/// Until that split existed, the `jti` was not recorded on this path at all —
/// documented at the time as a known limitation, and measured as one by the
/// OIDF `dpop-negative-tests` module, which replayed a proof inside the
/// freshness window and got 200 where DPOP-7.1 wants 400 or 401. The two
/// halves are deliberately ordered: verification first, recording second, so
/// that a forged proof carrying somebody else's `jwk` and an arbitrary `jti`
/// cannot burn that victim's `jti` space.
fn enforce_sender_constraint(
    req: &HttpRequest,
    token: &str,
    claims: &axiam_auth::token::AccessTokenClaims,
) -> Result<(), AxiamApiError> {
    use axiam_auth::token::{PresentedProofs, verify_token_binding};

    // The fast path, and the common one: nothing to enforce, nothing read.
    if claims.cnf.is_none() {
        return Ok(());
    }

    let certificate_thumbprint = req
        .conn_data::<crate::extractors::cert_auth::VerifiedClientCert>()
        .map(|v| axiam_oauth2::mtls::thumbprint_s256(&v.der));

    // The whole proof, not just its thumbprint: the `jti` is what
    // `record_verified_proof` needs, and re-deriving it there would mean
    // verifying the proof twice — or, worse, reading a `jti` off a proof this
    // half had not checked.
    let verified_proof = verified_dpop_proof(req, token);
    let dpop_thumbprint = verified_proof.as_ref().map(|p| p.jkt.clone());
    if let Some(proof) = verified_proof {
        // An unparseable `tenant_id` cannot be stashed, and a proof that
        // cannot be scoped to a tenant cannot be recorded — so it is refused
        // here rather than left to be silently skipped later. A token whose
        // own `tenant_id` will not parse has already failed
        // `validate_access_token`, so this arm is unreachable in practice and
        // is written as a refusal rather than an `unwrap` for that reason.
        let tenant_id =
            Uuid::parse_str(&claims.tenant_id).map_err(|_| AxiamError::AuthenticationFailed {
                reason: "token carries an unusable tenant".into(),
            })?;
        req.extensions_mut()
            .insert(PendingDpopProof { tenant_id, proof });
    }

    verify_token_binding(
        claims,
        PresentedProofs {
            certificate_thumbprint: certificate_thumbprint.as_deref(),
            dpop_thumbprint: dpop_thumbprint.as_deref(),
        },
    )
    .map_err(AxiamError::from)?;
    Ok(())
}

/// A DPoP proof on this request that **verified**, or `None`.
///
/// `None` for "no proof", "malformed proof" and "proof that failed
/// verification" alike, which is the correct collapsing: every one of them means
/// the caller has not proved possession, and
/// [`axiam_auth::token::verify_token_binding`] refuses a `jkt`-bound token for
/// all three. Returning a thumbprint from an unverified proof — the obvious
/// shortcut, since the `jkt` is right there in the header — would turn DPoP
/// into a self-signed permission slip.
///
/// The whole proof is returned rather than its `jkt` because
/// [`record_verified_proof`] needs the `jti` and `iat` too, and the one thing it
/// must never do is read them from a proof nobody checked. Only a `Some` from
/// here is ever recorded.
fn verified_dpop_proof(
    req: &HttpRequest,
    token: &str,
) -> Option<axiam_oauth2::dpop::VerifiedDpopProof> {
    use axiam_oauth2::dpop::{DpopExpectation, verify_dpop_proof};

    let raw = req
        .headers()
        .get("DPoP")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| !v.is_empty())?;
    // RFC 9449 §4.3 step 2: more than one proof is a malformed request, not a
    // choice of proofs.
    if req.headers().get_all("DPoP").count() > 1 {
        return None;
    }

    // SEC-102: the authority comes from the configured issuer, never from the
    // request's `Forwarded` / `X-Forwarded-Host` / `Host` headers, which
    // `HttpRequest::full_url()` would prefer in that order and none of which a
    // trusted-proxy layer normalises here. Same reasoning as
    // `handlers::oauth2::dpop_htu`, at the resource-server end of the same
    // comparison: with a request-derived authority the caller chooses both
    // sides of RFC 9449 §4.3 step 9.
    //
    // A deployment with no `AuthConfig` in scope cannot compute the server's
    // own view of its URI, so no proof verifies — the fail-closed direction: a
    // `jkt`-bound token is then refused by `verify_token_binding` rather than
    // accepted against an attacker-chosen `htu`.
    let config = req.app_data::<web::Data<AuthConfig>>()?;
    let htu = format!("{}{}", config.effective_issuer(), req.path());
    let expect = DpopExpectation::at_resource_server(
        req.method().as_str(),
        &htu,
        token,
        chrono::Utc::now().timestamp(),
    );

    match verify_dpop_proof(raw, &expect) {
        Ok(proof) => Some(proof),
        Err(e) => {
            tracing::debug!(error = %e, "a DPoP proof on a resource request did not verify");
            None
        }
    }
}

// ---------------------------------------------------------------------------
// AuthenticatedUser extractor
// ---------------------------------------------------------------------------

/// Decide whether `target` may be this request's active tenant.
///
/// Two conditions, both required, and both refusals rather than silent
/// fallbacks — a caller that named a tenant it may not act on should be told
/// so, not served a different tenant's data under a header it thinks was
/// honoured.
///
/// 1. The caller must be **organization-level**: its own record lives in the
///    organization's reserved tenant. A tenant user has exactly one tenant it
///    can act on, and a request asking otherwise is asking to be somebody else.
/// 2. `target` must belong to the **caller's own organization**. This is the
///    check that keeps organization scope inside an organization: an
///    organization-level principal's global grants deliberately cross tenant
///    boundaries, so without it they would cross organization boundaries too.
///
/// With no resolver registered — the shape most test harnesses use — the header
/// is refused rather than trusted. Failing closed is the only safe default for
/// a check whose entire job is to say no.
// Its production caller became `act_on_requested_tenant` (S-9), which both
// principal kinds share; the unit tests below still state their cases in terms
// of an `AuthenticatedUser`, which this adapts.
#[cfg(test)]
async fn resolve_active_tenant(
    user: &AuthenticatedUser,
    target: Uuid,
    tenants: Option<&Arc<dyn TenantScopeResolver>>,
) -> Result<Uuid, AxiamApiError> {
    resolve_active_tenant_for(user.principal_tenant_id, target, tenants).await
}

/// The organization-scope half of [`act_on_requested_tenant`], keyed on the
/// caller's home tenant rather than on a whole [`AuthenticatedUser`].
///
/// Both principal extractors resolve organization scope, and they must resolve
/// it identically: the check that the caller's own tenant really is the
/// organization scope is the only thing standing between "acting on another
/// tenant" and "asserting another tenant's grants". One implementation, two
/// callers, no room for the two to drift.
// Since SA-13 its production caller is [`resolve_active_tenant_scope`], which
// also hands back the target's scope; the unit tests keep asking this one.
#[cfg(test)]
async fn resolve_active_tenant_for(
    home_tenant_id: Uuid,
    target: Uuid,
    tenants: Option<&Arc<dyn TenantScopeResolver>>,
) -> Result<Uuid, AxiamApiError> {
    resolve_active_tenant_scope(home_tenant_id, target, tenants)
        .await
        .map(|_| target)
}

/// [`resolve_active_tenant_for`], returning the target's [`TenantScope`] as
/// well — read by the same lookup — so [`act_on_requested_tenant`] can ask
/// whether it is suspended without reading it again (SA-13, OD-13b).
async fn resolve_active_tenant_scope(
    home_tenant_id: Uuid,
    target: Uuid,
    tenants: Option<&Arc<dyn TenantScopeResolver>>,
) -> Result<TenantScope, AxiamApiError> {
    let deny = |reason: &str| -> AxiamApiError {
        AxiamError::AuthorizationDenied {
            reason: reason.to_string(),
            action: None,
            resource_id: None,
        }
        .into()
    };

    let Some(tenants) = tenants else {
        return Err(deny(
            "cannot verify the requested tenant: no tenant resolver is configured",
        ));
    };

    let Some(home) = tenants.resolve(home_tenant_id).await else {
        return Err(deny("the caller's own tenant could not be resolved"));
    };
    if !home.is_organization {
        return Err(deny(
            "only organization-level principals may act on another tenant",
        ));
    }

    let Some(scope) = tenants.resolve(target).await else {
        return Err(deny("the requested tenant does not exist"));
    };
    // Compare against the *home tenant's* organization rather than the token's
    // `org_id` claim: both should agree, and if they ever do not, the one
    // backed by a row the caller cannot edit is the one to trust.
    if scope.organization_id != home.organization_id {
        return Err(deny(
            "the requested tenant belongs to a different organization",
        ));
    }

    Ok(scope)
}

/// What a request would do to the tenant it acts on, for the one decision that
/// depends on it: an organization principal acting on a **suspended** tenant
/// through [`ACTIVE_TENANT_HEADER`] (SA-13, owner decision OD-13b).
///
/// Read from the method and the matched route, never from the body, which the
/// extractor has not read: the tenant update handler makes the body half of
/// the decision (it accepts a suspended tenant's update only when the body
/// changes nothing but `status`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RequestKind {
    /// `GET` or `HEAD`, or a `POST` on one of
    /// [`Self::READ_ONLY_POST_ROUTES`]: a read, allowed on a suspended tenant.
    Read,
    /// `PUT` or `DELETE /organizations/{org_id}/tenants/{tenant_id}` for this
    /// tenant: its status change (the un-suspend) or its deletion, the two
    /// lifecycle acts allowed on a suspended tenant (OD-13b, OD-13c; QR1-1 —
    /// the `DELETE` was refused here, through the header the admin UI sends,
    /// although the docs and the contract allow it).
    TenantLifecycle(Uuid),
    /// Anything else: refused on a suspended tenant.
    Write,
}

impl RequestKind {
    /// The route pattern of the tenant update and delete, as actix reports it
    /// under any scope prefix.
    const TENANT_UPDATE_ROUTE: &'static str = "/organizations/{org_id}/tenants/{tenant_id}";

    /// The `POST` routes that only read (SA-13, owner decision OD-13c), by the
    /// suffix of the matched route pattern. Each was checked to write nothing
    /// into the tenant beyond the audit row a read leaves:
    ///
    /// * `/authz/check`, `/authz/check/batch` — an access decision;
    /// * `/organizations/{org_id}/tenants/{tenant_id}/audit-export` — streams
    ///   the trail; its receipt is the audit of that read;
    /// * `/tenants/{tenant_id}/saml/parse-sp-metadata` — parses an SP's
    ///   metadata into a draft the caller may then save (the save is a write);
    /// * `/pgp-keys/{id}/encrypt` — encrypts the body for one of the tenant's
    ///   keys and returns it;
    /// * `/oauth2/userinfo` — the `POST` form of the userinfo read (RFC 6750
    ///   §2.2).
    ///
    /// Not here, though no row of the tenant changes: `/tenants/{tenant_id}/
    /// email-config/test` (it sends mail through the tenant's relay) and
    /// `/account/export` (it queues an export job). A `POST` added later is a
    /// write until it is listed.
    const READ_ONLY_POST_ROUTES: &'static [&'static str] = &[
        "/authz/check",
        "/authz/check/batch",
        "/organizations/{org_id}/tenants/{tenant_id}/audit-export",
        "/tenants/{tenant_id}/saml/parse-sp-metadata",
        "/pgp-keys/{id}/encrypt",
        "/oauth2/userinfo",
    ];

    fn of(req: &HttpRequest) -> Self {
        use actix_web::http::Method;
        let method = req.method();
        if *method == Method::GET || *method == Method::HEAD {
            return Self::Read;
        }
        if *method == Method::POST
            && req.match_pattern().is_some_and(|p| {
                Self::READ_ONLY_POST_ROUTES
                    .iter()
                    .any(|route| p.ends_with(route))
            })
        {
            return Self::Read;
        }
        if (*method == Method::PUT || *method == Method::DELETE)
            && req
                .match_pattern()
                .is_some_and(|p| p.ends_with(Self::TENANT_UPDATE_ROUTE))
            && let Some(tenant) = req
                .match_info()
                .get("tenant_id")
                .and_then(|t| Uuid::parse_str(t).ok())
        {
            return Self::TenantLifecycle(tenant);
        }
        Self::Write
    }

    /// Whether this request may act on `target` while it is suspended.
    fn allowed_on_suspended(self, target: Uuid) -> bool {
        match self {
            Self::Read => true,
            Self::TenantLifecycle(tenant) => tenant == target,
            Self::Write => false,
        }
    }
}

/// The audit middleware's cached identity, with the check a cache must not skip.
///
/// Signature, expiry and issuer are facts about the token and are not rechecked
/// — that is what the cache is for. The `cnf` sender constraint is a fact about
/// *this request*: which certificate the connection presented, which DPoP proof
/// accompanied it. Reading it from a cache would be reading it from the wrong
/// request, so it is enforced here every time the cache is used.
///
/// Both callers go through this rather than reading the extension directly,
/// because the version that read it directly is the version that shipped the
/// hole: a certificate-bound token was accepted through the plain front door
/// with no certificate anywhere near it.
fn cached_identity(req: &HttpRequest) -> Result<Option<Arc<CachedUserIdentity>>, AxiamApiError> {
    let cached = req.extensions().get::<Arc<CachedUserIdentity>>().cloned();
    let Some(cached) = cached else {
        return Ok(None);
    };
    enforce_sender_constraint(req, &cached.token, &cached.claims.0)?;
    Ok(Some(cached))
}

/// Refuse a principal whose tenant is not the tenant the path named (T21.6).
///
/// Inert on every request that did not arrive through the `/t/{tenant_id}`
/// scope, which is every request on a deployment with
/// `AXIAM__AUTH__TENANT_ISSUER_PATHS` unset: there is no binding to read, so
/// this returns `Ok` without looking at anything.
///
/// # Why this is here and not in the scope middleware
///
/// The middleware cannot decode a token — the key, the audience rules and the
/// sender-constraint check all live behind this extractor — so the only place
/// that knows both "which tenant the path named" and "which tenant the caller
/// proved" is here, after validation. Putting it at the funnel every
/// `AuthenticatedUser` passes through means a route mounted under the tenant
/// scope later inherits the check rather than having to remember it.
///
/// # Why a path selector needs a check at all
///
/// The JWKS is shared: one key set signs every tenant's tokens. A token minted
/// for tenant `A` therefore verifies perfectly on a request addressed to
/// tenant `B` — the signature says nothing about which tenant was meant.
/// `decode_access_token` already refuses an `iss` that disagrees with the
/// `tenant_id` claim, so the token is internally coherent; this is the other
/// half, that the token's tenant is the one the *request* addressed. Without
/// it, a path-shaped tenant selector would be a selector the caller and the
/// token could disagree about, which on a multi-tenant authorization server is
/// the whole ball game.
fn enforce_tenant_path_binding(
    req: &HttpRequest,
    principal_tenant_id: Uuid,
) -> Result<(), AxiamApiError> {
    let Some(binding) = crate::middleware::tenant_path::binding_of(req) else {
        return Ok(());
    };
    if binding.tenant_id == principal_tenant_id {
        return Ok(());
    }
    // The same refusal an unauthenticated caller gets, and deliberately so: a
    // distinguishable answer here would tell the holder of a tenant-`A` token
    // that tenant `B` exists.
    Err(AxiamApiError(AxiamError::AuthenticationFailed {
        reason: "authentication required".into(),
    }))
}

fn extract_user(req: &HttpRequest) -> Result<AuthenticatedUser, AxiamApiError> {
    // Try to reuse claims cached by the audit middleware.
    if let Some(cached) = cached_identity(req)? {
        let config = req
            .app_data::<web::Data<AuthConfig>>()
            .ok_or(AxiamError::Internal("missing auth config".into()))?;

        let session_id = check_user_aud_and_parse_jti(&cached.claims, config)?;
        enforce_tenant_path_binding(req, cached.tenant_id)?;
        return Ok(AuthenticatedUser {
            user_id: cached.user_id,
            tenant_id: cached.tenant_id,
            // The token's tenant is the home tenant until the header
            // resolution in `from_request` says otherwise.
            principal_tenant_id: cached.tenant_id,
            organization_level: false,
            org_id: cached.org_id,
            session_id,
            claims: cached.claims.clone(),
        });
    }

    let config = req
        .app_data::<web::Data<AuthConfig>>()
        .ok_or(AxiamError::Internal("missing auth config".into()))?;

    let validated = parse_validated_claims(req)?;
    let user = user_from_validated(validated, config)?;
    enforce_tenant_path_binding(req, user.principal_tenant_id)?;
    Ok(user)
}

/// Turn validated claims into the principal they describe.
///
/// Audience narrowing, then the three identifier claims, in that order — the
/// order matters, because it is what makes a machine token's refusal say
/// "audience mismatch" rather than something about its `sub`.
fn user_from_validated(
    validated: ValidatedClaims,
    config: &AuthConfig,
) -> Result<AuthenticatedUser, AxiamApiError> {
    let session_id = check_user_aud_and_parse_jti(&validated, config)?;

    let user_id =
        Uuid::parse_str(&validated.0.sub).map_err(|_| AxiamError::AuthenticationFailed {
            reason: "invalid sub claim".into(),
        })?;

    let tenant_id =
        Uuid::parse_str(&validated.0.tenant_id).map_err(|_| AxiamError::AuthenticationFailed {
            reason: "invalid tenant_id claim".into(),
        })?;

    let org_id =
        Uuid::parse_str(&validated.0.org_id).map_err(|_| AxiamError::AuthenticationFailed {
            reason: "invalid org_id claim".into(),
        })?;

    Ok(AuthenticatedUser {
        user_id,
        tenant_id,
        principal_tenant_id: tenant_id,
        organization_level: false,
        org_id,
        session_id,
        claims: validated,
    })
}

/// Authenticate a request whose access token arrived in the request **body**
/// (RFC 6750 §2.2) — the carrier `POST /oauth2/userinfo` accepts and no other
/// route does (W6, plan §4.9 G10).
///
/// # Why this is a function and not an extractor
///
/// An extractor cannot see the body without consuming it, and the body of this
/// route belongs to `web::Form`. More importantly, an extractor would sit in
/// the chain that `GET /oauth2/userinfo` also uses, and the property this wave
/// owes is that GET is *unchanged* — not "unchanged as far as we tested".
/// Leaving [`AuthenticatedUser`]'s `FromRequest` impl exactly as it was makes
/// that a property of the code rather than a claim about it.
///
/// # What it deliberately does not do
///
/// It does **not** consult the [`CachedUserIdentity`] the audit middleware
/// leaves behind. That cache is keyed to nothing — it is whatever token the
/// middleware found in the `Authorization` header or the `axiam_access` cookie
/// — so honouring it here would authenticate a body-carried token as whoever
/// the *header* named. The caller (`handlers::oauth2::userinfo_post`) already
/// refuses a request that presents a token by more than one carrier, so the
/// two can never disagree in practice; not reading the cache is what makes that
/// a defence in depth rather than the only defence.
///
/// Everything after "where did the token come from" is the same code the
/// extractor runs: [`validate_presented_token`] (signature, expiry, and the
/// `cnf` sender-constraint check — so a DPoP- or mTLS-bound token is verified
/// on POST exactly as on GET), [`user_from_validated`] (audience narrowing and
/// the identifier claims), then [`RequestScopeHandles::apply`] (session
/// revocation and active-tenant resolution).
pub(crate) async fn authenticate_presented_token(
    req: &HttpRequest,
    token: &str,
) -> Result<AuthenticatedUser, AxiamApiError> {
    let config = req
        .app_data::<web::Data<AuthConfig>>()
        .ok_or(AxiamError::Internal("missing auth config".into()))?;
    let validated = validate_presented_token(req, token, config)?;
    let user = user_from_validated(validated, config)?;
    // T21.6 — the same check the extractor makes, on the one route that
    // authenticates from the body rather than through it (`POST
    // /oauth2/userinfo`, RFC 6750 §2.2).
    enforce_tenant_path_binding(req, user.principal_tenant_id)?;
    RequestScopeHandles::read(req)
        .apply(user, Admit::AnyUserToken)
        .await
}

/// Enforce the audience narrowing policy for user-facing routes and
/// parse the `jti` claim as a `Uuid` (= session ID).
///
/// Audience rules (D-19, D-21):
/// - `aud = axiam:user` → accepted.
/// - `aud` absent AND `allow_missing_aud_as_user = true` → accepted; a
///   `WARN` is emitted on every such request. No in-process rate limiting is
///   applied here — operator-side log deduplication (Loki, fluent-bit, etc.)
///   handles burst noise, keeping this hot path allocation-free and
///   lock-free.
/// - `aud` absent AND `allow_missing_aud_as_user = false` → 401.
/// - `aud = axiam:m2m` → 401 (audience mismatch — wrong token type for
///   this route).
/// - Any other `aud` value → 401 (unknown audience).
fn check_user_aud_and_parse_jti(
    validated: &ValidatedClaims,
    config: &AuthConfig,
) -> Result<Uuid, AxiamApiError> {
    if validated.0.aud.is_none() && config.allow_missing_aud_as_user {
        // Back-compat window: treat as axiam:user, but warn unconditionally.
        // TRADE-OFF: no in-process rate limit on this warn. Operator-side
        // log filtering (e.g. Loki `rate()` alert, fluent-bit rewrite_tag
        // dedup) is the intended mechanism for suppressing burst noise
        // during the rollout window. Keeping this path lock-free is
        // intentional — auth hot paths must not contend on shared atomics.
        let jti = &validated.0.jti;
        tracing::warn!(
            token_jti = %jti,
            "accepted access token without aud — backward-compat window active"
        );
    }
    user_session_of(validated, config.allow_missing_aud_as_user).map_err(|reason| {
        AxiamError::AuthenticationFailed {
            reason: reason.into(),
        }
        .into()
    })
}

/// [`check_user_aud_and_parse_jti`]'s decision without its log line: the
/// session a user-audience token names, or the extractor's reason for refusing
/// it. Shared with [`admissible_session`], so the rate limiter and the
/// extractor cannot disagree about the audience rules.
fn user_session_of(
    validated: &ValidatedClaims,
    allow_missing_aud_as_user: bool,
) -> Result<Uuid, &'static str> {
    // Wave-5 review F1: an RPT (a token carrying UMA `permissions`) is never a
    // user credential here. Since N3 it names its session as `sid` and, like a
    // console sign-in's token, carries no `client_id`, so without this it
    // passed the session check and [`ConsoleSignIn`] and was admitted as its
    // user for up to 300 s. It authorizes the resource-server permissions it
    // lists and nothing else; introspection still reads it. Here, rather than
    // in one extractor, so the extractor (both carriers, and the cached path)
    // and the principal rate limiter ([`admissible_session`]) all refuse it.
    if validated.0.is_rpt() {
        return Err("an RPT is not a user credential");
    }
    match validated.0.aud.as_deref() {
        // Expected audience — accept.
        Some(AUD_USER) => {}
        // Back-compat window (the caller warns).
        None if allow_missing_aud_as_user => {}
        None => return Err("aud required"),
        Some(AUD_M2M) => return Err("audience mismatch — this route requires axiam:user audience"),
        Some(_) => return Err("unknown audience"),
    }

    // `sid` first, `jti` second — and the order is the fix, not a preference.
    //
    // A login-issued token sets `jti` to its session's id, which is the
    // contract `AccessTokenClaims::jti` documents and what this function
    // originally read. An OAuth2 access token cannot: `jti` must be unique per
    // token and one session issues many, so the authorization-code path minted
    // a random one. `is_session_active` then looked up a session that had never
    // existed and refused every OAuth2 token with "session revoked or expired"
    // — which meant UserInfo did not work for any OIDC client.
    //
    // Falling back to `jti` is what keeps every token issued before `sid`
    // existed working exactly as it did, so this needs no migration and no
    // flag day.
    //
    // The rule itself lives in `AccessTokenClaims::session_reference`, shared
    // with REST and gRPC introspection. A token of a grant that names no
    // session has no reference; it falls back to its own `jti` here so the
    // session check refuses it, as it always has.
    let raw = validated.0.session_reference().unwrap_or(&validated.0.jti);
    Uuid::parse_str(raw).map_err(|_| "invalid session identifier")
}

/// Whether [`AuthenticatedUser`] can admit this verified token, as far as that
/// is decidable without an `await` — the rule a rate-limit bucket keyed on the
/// principal uses before charging it (#754, R111-04).
///
/// A principal-keyed bucket is the principal's own allowance, so only a token
/// the session extractor would admit may spend it; any other token is keyed on
/// its address. Mirrored here, synchronously, are the extractor's refusals that
/// read only the token and the request:
///
/// - the **audience** and the **session identifier** ([`user_session_of`],
///   the extractor's own function) — a resource-audience token held by a
///   relying party, a machine token, a token with no usable session id;
/// - the **tenant path binding** (`enforce_tenant_path_binding`);
/// - a token **minted by a grant that names no session** — a client's token
///   without `sid` (the device grant; a code grant with no session), an RPT,
///   an exchanged token (`axiam_exchanged`, and before #819 `act` or
///   `ext_exchange`). Its session id falls
///   back to a `jti` minted fresh for that token, which names no session row,
///   so the session check refuses it whenever a [`SessionValidator`] is
///   registered, which the server always does.
///
/// Returns the session the token names when all of these pass, `None`
/// otherwise. That session's **liveness** (a revoked or expired session) needs
/// the datastore, so it is not decided here: the principal-keyed rate limiter
/// asks the same [`SessionValidator`] before either of its layers charges
/// (`extractors::rate_limit::confirm_principal_session`, #786). Not mirrored at
/// all: the DPoP proof's single use and the active tenant, each a datastore
/// read or write. A token refused on the proof is keyed on its address and
/// principal together and the shared counter refunds that charge
/// ([`SessionCredentialRefused`]). The sender constraint is not mirrored
/// either: the key already pairs a bound token with its address.
pub fn admissible_session(
    identity: &CachedUserIdentity,
    config: &AuthConfig,
    path_tenant: Option<Uuid>,
) -> Option<Uuid> {
    let claims = &identity.claims.0;
    if claims.is_grant_without_session()
        || path_tenant.is_some_and(|tenant| tenant != identity.tenant_id)
    {
        return None;
    }
    user_session_of(&identity.claims, config.allow_missing_aud_as_user).ok()
}

// ---------------------------------------------------------------------------
// AuthenticatedServiceAccount extractor
// ---------------------------------------------------------------------------

fn extract_service_account(
    req: &HttpRequest,
) -> Result<AuthenticatedServiceAccount, AxiamApiError> {
    let validated = parse_validated_claims(req)?;

    match validated.0.aud.as_deref() {
        Some(AUD_M2M) => {
            // Expected audience — accept.
        }
        Some(AUD_USER) => {
            return Err(AxiamError::AuthenticationFailed {
                reason: "audience mismatch — this route requires axiam:m2m audience".into(),
            }
            .into());
        }
        Some(_) | None => {
            return Err(AxiamError::AuthenticationFailed {
                reason: "audience mismatch — this route requires axiam:m2m audience".into(),
            }
            .into());
        }
    }

    let tenant_id =
        Uuid::parse_str(&validated.0.tenant_id).map_err(|_| AxiamError::AuthenticationFailed {
            reason: "invalid tenant_id claim".into(),
        })?;

    Ok(AuthenticatedServiceAccount {
        subject: validated.0.sub.clone(),
        tenant_id,
        claims: validated,
    })
}

// ---------------------------------------------------------------------------
// AuthenticatedPrincipal extractor — accepts either audience
// ---------------------------------------------------------------------------

/// An authenticated caller that may be **either** a human user
/// (`aud = axiam:user`) or a service account (`aud = axiam:m2m`).
///
/// It exists so the mTLS device path could carry the machine audience
/// (§17.2 residual 1) without losing the endpoints a device legitimately
/// needs, and since S-9 (DF-013) it is the extractor of the §27 management
/// families — resources, scopes, permissions, roles, groups, service
/// accounts, certificates and webhooks — as well as of the
/// authorization-check endpoints. Every other guarded route keeps
/// [`AuthenticatedUser`] and so keeps refusing machine tokens outright;
/// [`crate::permissions::M2M_MANAGEMENT_FAMILIES`] is the list, and
/// widening it is a security decision, not a convenience one.
///
/// # The user branch is `AuthenticatedUser`, not a copy of it
///
/// A token that is not a machine token is authenticated by exactly the code
/// [`AuthenticatedUser`] runs — `user_from_validated`, the tenant-path
/// binding, then `RequestScopeHandles::apply` — and converted afterwards.
/// That is what makes "a user token behaves exactly as today on every
/// converted route" a property of the code rather than of a test. It was not
/// always so: this extractor used to carry its own copy, and the copy read the
/// session id from `jti` where the original reads `sid` first, so an
/// OAuth2-issued user token was accepted by one extractor and refused by the
/// other.
///
/// # The machine branch admits service accounts only
///
/// `aud = axiam:m2m` is necessary and not sufficient. The token's `sub_kind`
/// must be `service_account`:
///
/// * an **OAuth2 client**'s `sub` is its `oa_…` client id, which has no row in
///   the role graph — it could authenticate and then fail every check;
/// * an **RFC 8693 exchange** may narrow a *user* token to the machine
///   audience (`sub_kind = user`, `sub` = the user's id). Admitting it here
///   would evaluate that user's roles with no session behind them, since the
///   machine branch skips the revocation check — that exemption is sound only
///   because a service account has no session row to revoke — and would audit
///   a person as a machine.
///
/// # Tenant and organization scope for a service account
///
/// Exactly a user's, with one exception:
///
/// * **`X-Axiam-Tenant`** is honoured on the same terms — through the same
///   function — as for a user: only when the account lives in the
///   organization's reserved tenant, names a tenant of the same organization,
///   and its roles reach that tenant. A service account in an ordinary tenant
///   therefore acts in that tenant and nowhere else (403 otherwise). An
///   organization-level service account is the deployment-wide automation the
///   organization scope was built for, and [`Self::organization_level`] means
///   for it what it means for a person: its *global* grants apply in the
///   tenant it names.
/// * **The exception: the organization CA.** A service account is never an
///   organization principal for issuance
///   ([`crate::handlers::org_scope::is_organization_principal`]), so it issues
///   under a tenant's signing CA or not at all. Issuing directly under the
///   organization root is a trust-posture act, and D-5 keeps those human.
///
/// Two properties worth stating because they are easy to lose:
///
/// * **User tokens are not weakened.** See above: same code, same order.
/// * **`aud` must be present.** The `allow_missing_aud_as_user` back-compat
///   window is honoured for the user branch only, exactly as on the narrow
///   extractor — an absent `aud` is never silently treated as a machine.
#[derive(Debug, Clone)]
pub struct AuthenticatedPrincipal {
    /// The subject the authorization engine should evaluate: the user id for a
    /// user token, the service-account id for a machine token. Both are the
    /// token's `sub`, and both are what role assignments are keyed on.
    pub subject_id: Uuid,
    /// The tenant being **acted upon** — same meaning as
    /// [`AuthenticatedUser::tenant_id`], and resolved the same way.
    ///
    /// This used to be the raw `tenant_id` claim, i.e. the caller's *own*
    /// tenant, while the field of the same name on `AuthenticatedUser` meant
    /// the tenant being acted upon. Two extractors, one field name, two
    /// meanings — and the authorization-check endpoints read this one. For an
    /// organization-level administrator with a tenant selected in the admin UI,
    /// every effective-access preview was therefore evaluated against the
    /// organization's own tenant: the subject has no role assignments there, so
    /// the answer was always `no roles assigned`, for rule sets that were
    /// correct.
    pub tenant_id: Uuid,
    /// The tenant the caller's own record and grants live in.
    ///
    /// The organization tenant for an organization-level principal, the same as
    /// [`Self::tenant_id`] for everyone else. This is the one the session row
    /// is in, which is why the revocation check reads it and not `tenant_id`.
    pub principal_tenant_id: Uuid,
    /// Whether [`Self::principal_tenant_id`] was **verified** to be the
    /// organization's reserved scope — set only by [`act_on_requested_tenant`],
    /// exactly as on [`AuthenticatedUser`], for either kind of principal.
    pub organization_level: bool,
    pub org_id: Uuid,
    /// `true` when the caller authenticated as a service account
    /// (`aud = axiam:m2m`, `sub_kind = service_account`). Handlers use this
    /// for attribution, not for authorization — RBAC is applied identically
    /// to both kinds.
    pub is_machine: bool,
    pub claims: ValidatedClaims,
}

impl AuthenticatedPrincipal {
    /// Audit actor type matching how this principal authenticated.
    pub fn actor_type(&self) -> axiam_core::models::audit::ActorType {
        if self.is_machine {
            axiam_core::models::audit::ActorType::ServiceAccount
        } else {
            axiam_core::models::audit::ActorType::User
        }
    }

    /// The same distinction as [`Self::actor_type`], as the string the audit
    /// log and reactor payloads carry (`"user"` / `"service_account"`).
    pub fn actor_kind(&self) -> &'static str {
        if self.is_machine {
            "service_account"
        } else {
            "user"
        }
    }

    /// How the authorization engine should read **this caller's own** grants.
    ///
    /// Same rule and same justification as
    /// [`AuthenticatedUser::subject_scope`]: the claim can never be made on the
    /// strength of request input, only on the tenant lookup that verified it.
    pub fn subject_scope(&self) -> SubjectScope {
        if self.organization_level {
            SubjectScope::Organization {
                tenant_id: self.principal_tenant_id,
            }
        } else {
            SubjectScope::Tenant
        }
    }
}

impl From<AuthenticatedUser> for AuthenticatedPrincipal {
    fn from(user: AuthenticatedUser) -> Self {
        Self {
            subject_id: user.user_id,
            tenant_id: user.tenant_id,
            principal_tenant_id: user.principal_tenant_id,
            organization_level: user.organization_level,
            org_id: user.org_id,
            is_machine: false,
            claims: user.claims,
        }
    }
}

/// The synchronous half of [`AuthenticatedPrincipal`]'s extraction: which kind
/// of caller this is, authenticated as far as a borrowed request allows.
enum PrincipalStart {
    /// A user token, authenticated by [`AuthenticatedUser`]'s own code.
    User(AuthenticatedUser),
    /// A service-account token.
    Machine(AuthenticatedPrincipal),
}

fn extract_principal(req: &HttpRequest) -> Result<PrincipalStart, AxiamApiError> {
    let config = req
        .app_data::<web::Data<AuthConfig>>()
        .ok_or(AxiamError::Internal("missing auth config".into()))?;

    // The audit middleware's cache is consulted exactly as `extract_user`
    // consults it — through `cached_identity`, which enforces the `cnf`
    // sender constraint every time — and otherwise the token is validated
    // here, through `validate_presented_token`, which enforces it too.
    let validated = match cached_identity(req)? {
        Some(cached) => cached.claims.clone(),
        None => parse_validated_claims(req)?,
    };

    if validated.0.aud.as_deref() != Some(AUD_M2M) {
        // Everything that is not a machine token — the absent-`aud`
        // back-compat window included — is decided by the narrow extractor's
        // own function, so the two cannot drift apart.
        let user = user_from_validated(validated, config)?;
        enforce_tenant_path_binding(req, user.principal_tenant_id)?;
        return Ok(PrincipalStart::User(user));
    }

    // See the type's documentation for why a machine audience is not enough.
    if validated.0.sub_kind != SubjectKind::ServiceAccount {
        return Err(AxiamError::AuthenticationFailed {
            reason: "a machine-audience token is accepted here only for a service account".into(),
        }
        .into());
    }

    let subject_id =
        Uuid::parse_str(&validated.0.sub).map_err(|_| AxiamError::AuthenticationFailed {
            reason: "invalid sub claim".into(),
        })?;
    let tenant_id =
        Uuid::parse_str(&validated.0.tenant_id).map_err(|_| AxiamError::AuthenticationFailed {
            reason: "invalid tenant_id claim".into(),
        })?;
    let org_id =
        Uuid::parse_str(&validated.0.org_id).map_err(|_| AxiamError::AuthenticationFailed {
            reason: "invalid org_id claim".into(),
        })?;
    // T21.6 — the same binding the user branch gets: a route mounted under
    // `/t/{tenant_id}` must not accept a token of another tenant, whichever
    // kind of principal holds it.
    enforce_tenant_path_binding(req, tenant_id)?;

    Ok(PrincipalStart::Machine(AuthenticatedPrincipal {
        subject_id,
        tenant_id,
        principal_tenant_id: tenant_id,
        organization_level: false,
        org_id,
        is_machine: true,
        claims: validated,
    }))
}

impl actix_web::FromRequest for AuthenticatedPrincipal {
    type Error = AxiamApiError;
    type Future = Pin<Box<dyn Future<Output = Result<Self, Self::Error>>>>;

    fn from_request(req: &HttpRequest, _payload: &mut Payload) -> Self::Future {
        let start = extract_principal(req).map_err(|e| mark_refused(req, e));
        let request = req.clone();
        // Read after `extract_principal` has run, which is the order the user
        // extractor establishes: the DPoP stash does not exist before it.
        let handles = RequestScopeHandles::read(req);

        Box::pin(async move {
            match start? {
                // Session revocation, then active-tenant resolution — the
                // user extractor's own asynchronous half, not a second copy.
                PrincipalStart::User(user) => handles
                    .apply(user, Admit::AnyUserToken)
                    .await
                    .map(Self::from),
                PrincipalStart::Machine(mut principal) => {
                    // RFC 9449 §11.1: a machine token can carry `cnf` exactly
                    // as a user token can, and a proof single-use on one route
                    // and replayable on another is not single-use.
                    record_verified_proof(handles.dpop, handles.replay_guard)
                        .await
                        .map_err(|e| mark_refused(&request, e))?;
                    // No session check: a service-account token has no session
                    // row. Revoking a machine is suspending its tenant (SA-13,
                    // N16, D-3) or disabling the account (H-026), and both are
                    // checked here, on every request.
                    admit_principal_tenant(handles.tenants.as_ref(), principal.principal_tenant_id)
                        .await
                        .map_err(|e| mark_refused(&request, e))?;
                    admit_machine_principal(
                        handles.machines.as_ref(),
                        principal.principal_tenant_id,
                        &principal.claims.0,
                    )
                    .await
                    .map_err(|e| mark_refused(&request, e))?;
                    request
                        .extensions_mut()
                        .insert(axiam_auth::carrier::AuthVerdict::Admitted);
                    if let Some(target) = act_on_requested_tenant(
                        &request,
                        principal.principal_tenant_id,
                        principal.subject_id,
                        handles.requested_tenant,
                        handles.request_kind,
                        handles.tenants.as_ref(),
                        handles.reach.as_ref(),
                    )
                    .await?
                    {
                        principal.tenant_id = target;
                        principal.organization_level = true;
                    }
                    Ok(principal)
                }
            }
        })
    }
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use actix_web::test::TestRequest;
    use axiam_auth::token::{issue_access_token, issue_client_credentials_token};
    use uuid::Uuid;

    fn test_auth_config() -> AuthConfig {
        let private_key = "\
-----BEGIN PRIVATE KEY-----\n\
MC4CAQAwBQYDK2VwBCIEINvQFIZqeI5OX7TDEFKcYhLxO5R75FOv/nC4+o+HHPfM\n\
-----END PRIVATE KEY-----";
        let public_key = "\
-----BEGIN PUBLIC KEY-----\n\
MCowBQYDK2VwAyEAcweT2rPwpUxadO56wIhW1XBoMF63aWOE2UMAVsRudhs=\n\
-----END PUBLIC KEY-----";
        AuthConfig {
            trust_forwarded_client_cert: false,
            jwt_private_key_pem: private_key.into(),
            jwt_public_key_pem: public_key.into(),
            access_token_lifetime_secs: 900,
            refresh_token_lifetime_secs: 2_592_000,
            jwt_issuer: "axiam-test".into(),
            pepper: None,
            pepper_previous: None,
            password_hash_1_7_compat: false,
            min_password_length: 12,
            mfa_encryption_key: None,
            opaque_session_key: None,
            opaque_setup_key: None,
            federation_encryption_key: None,
            mfa_encryption_key_previous: None,
            federation_encryption_key_previous: None,
            opaque_session_key_previous: None,
            opaque_setup_key_previous: None,
            at_rest_format: Default::default(),
            allow_missing_aud_as_user: true,
            cookie_secure: true,
            mfa_challenge_lifetime_secs: 300,
            totp_issuer: "AXIAM-Test".into(),
            max_failed_login_attempts: 5,
            lockout_duration_secs: 300,
            lockout_backoff_multiplier: 2.0,
            max_lockout_duration_secs: 3600,
            auth_code_lifetime_secs: 600,
            oauth2_issuer_url: String::new(),
            oauth2_mtls_base_url: String::new(),
            oauth2_default_tenant_id: String::new(),
            tenant_issuer_paths: false,
            request_issuer: None,
            revocation_feed_enabled: false,
            sso_spa_origins: Vec::new(),
            email_verification_grace_period_hours: 24,
            password_reset_token_expiry_hours: 1,
            webauthn_rp_id: "localhost".into(),
            webauthn_rp_origin: "http://localhost:8090".into(),
            webauthn_rp_name: "AXIAM-Test".into(),
            jwt_keyring: None,
            jwt_second_private_key_pem: String::new(),
            jwt_second_public_key_pem: String::new(),
            jwt_next_public_keys_pem: String::new(),
            jwt_previous_public_keys_pem: String::new(),
            jwt_previous_keys_until: String::new(),
            hibp_breaker_threshold: 5,
            hibp_breaker_cooldown_secs: 30,
            max_concurrent_hashes: 0,
            hash_acquire_timeout_secs: 5,
            session_validation_cache_ttl_secs: 0,
            require_access_token_typ: true,
            private_key_jwt_issuer_audience_only: false,
            require_native_link_state: false,
        }
    }

    fn make_user_token(config: &AuthConfig, jti: Option<String>) -> String {
        let jti = jti.unwrap_or_else(|| Uuid::new_v4().to_string());
        issue_access_token(
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
            &[],
            config,
            jti,
            AUD_USER,
        )
        .unwrap()
    }

    fn make_m2m_token(config: &AuthConfig) -> String {
        issue_client_credentials_token("my-service", Uuid::new_v4(), Uuid::new_v4(), &[], config)
            .unwrap()
    }

    fn make_no_aud_token(config: &AuthConfig) -> String {
        // Manually craft via issue_access_token then patch — actually simpler to
        // issue a user token and strip aud. We don't have that API, so instead
        // we use the fact that decode_access_token does not require aud.
        // The simplest approach: issue with AUD_USER but override aud to None
        // by constructing claims manually.
        use axiam_auth::token::{AccessTokenClaims, SubjectKind};
        use chrono::Utc;
        use jsonwebtoken::{Algorithm, EncodingKey, Header};

        let now = Utc::now().timestamp();
        let claims = AccessTokenClaims {
            axiam_requested_claims: None,
            roles: None,
            sub: Uuid::new_v4().to_string(),
            tenant_id: Uuid::new_v4().to_string(),
            org_id: Uuid::new_v4().to_string(),
            iss: "axiam-test".into(),
            iat: now,
            exp: now + 900,
            jti: Uuid::new_v4().to_string(),
            sid: None,
            aud: None, // no audience
            scope: None,
            sub_kind: SubjectKind::User,
            act: None,
            permissions: None,
            ext_exchange: None,
            axiam_exchanged: None,
            cnf: None,
            client_id: None,
            ext: None,
        };
        let key = EncodingKey::from_ed_pem(config.jwt_private_key_pem.as_bytes()).unwrap();
        // Typed as an access token (SA-03), so what these tests exercise is
        // the absent `aud` and nothing else.
        let mut header = Header::new(Algorithm::EdDSA);
        header.typ = Some(axiam_auth::token::TYP_ACCESS_TOKEN.into());
        jsonwebtoken::encode(&header, &claims, &key).unwrap()
    }

    fn req_with_config_and_bearer(config: AuthConfig, token: &str) -> actix_web::HttpRequest {
        TestRequest::default()
            .app_data(web::Data::new(config))
            .insert_header(("Authorization", format!("Bearer {token}")))
            .to_http_request()
    }

    // -----------------------------------------------------------------------
    // AuthenticatedUser tests
    // -----------------------------------------------------------------------

    #[test]
    fn accepts_axiam_user_audience() {
        let config = test_auth_config();
        let token = make_user_token(&config, None);
        let req = req_with_config_and_bearer(config, &token);
        let result = extract_user(&req);
        assert!(result.is_ok(), "expected Ok, got: {result:?}");
    }

    #[test]
    fn accepts_missing_aud_when_flag_true() {
        let mut config = test_auth_config();
        config.allow_missing_aud_as_user = true;
        let token = make_no_aud_token(&config);
        let req = req_with_config_and_bearer(config, &token);
        let result = extract_user(&req);
        assert!(
            result.is_ok(),
            "expected Ok with flag=true, got: {result:?}"
        );
    }

    #[test]
    fn rejects_missing_aud_when_flag_false() {
        let mut config = test_auth_config();
        config.allow_missing_aud_as_user = false;
        let token = make_no_aud_token(&config);
        let req = req_with_config_and_bearer(config, &token);
        let result = extract_user(&req);
        assert!(result.is_err(), "expected 401, got Ok when flag=false");
    }

    #[test]
    fn rejects_axiam_m2m_audience_on_user_route() {
        let config = test_auth_config();
        let token = make_m2m_token(&config);
        let req = req_with_config_and_bearer(config, &token);
        let result = extract_user(&req);
        assert!(
            result.is_err(),
            "expected rejection of m2m token on user route"
        );
    }

    #[test]
    fn session_id_matches_jti() {
        let config = test_auth_config();
        let jti = "11111111-1111-1111-1111-111111111111".to_string();
        let token = make_user_token(&config, Some(jti.clone()));
        let req = req_with_config_and_bearer(config, &token);
        let user = extract_user(&req).expect("should succeed");
        assert_eq!(user.session_id.to_string(), jti);
    }

    // -----------------------------------------------------------------------
    // AuthenticatedServiceAccount tests
    // -----------------------------------------------------------------------

    #[test]
    fn service_account_extractor_accepts_m2m() {
        let config = test_auth_config();
        let token = make_m2m_token(&config);
        let req = req_with_config_and_bearer(config, &token);
        let result = extract_service_account(&req);
        assert!(result.is_ok(), "expected Ok for m2m token, got: {result:?}");
    }

    #[test]
    fn service_account_extractor_rejects_user_token() {
        let config = test_auth_config();
        let token = make_user_token(&config, None);
        let req = req_with_config_and_bearer(config, &token);
        let result = extract_service_account(&req);
        assert!(
            result.is_err(),
            "expected rejection of user token on m2m route"
        );
    }

    // -----------------------------------------------------------------------
    // Audience-narrowing regression guard
    // (security-analysis-2026-08-02 §4 item 3 / backend residual §4.3)
    // -----------------------------------------------------------------------

    /// `axiam_auth::token::decode_access_token` deliberately accepts BOTH
    /// `axiam:user` and `axiam:m2m` (`token.rs`: `validation.set_audience(&[
    /// AUD_USER, AUD_M2M])`), deferring per-route audience separation to
    /// these extractors. That is only safe while the extractors really do
    /// narrow, so this test asserts the whole contract end to end in one
    /// place: **permissive at the token layer, strict at the route layer, in
    /// both directions.**
    ///
    /// If someone ever "simplifies" `check_user_aud_and_parse_jti` or
    /// `AuthenticatedServiceAccount`'s audience check away, the token layer's
    /// permissiveness silently becomes a cross-audience token-confusion bug
    /// (an M2M client-credentials token would be accepted as a user session,
    /// and vice-versa). This test is what stops that.
    #[test]
    fn token_layer_accepts_both_audiences_but_routes_narrow_in_both_directions() {
        let config = test_auth_config();
        let user_token = make_user_token(&config, None);
        let m2m_token = make_m2m_token(&config);

        // 1. The token layer is deliberately permissive: both audiences
        //    decode successfully, with the audience preserved in the claims.
        let decoded_user = axiam_auth::token::decode_access_token(&user_token, &config)
            .expect("a user token must decode at the token layer");
        let decoded_m2m = axiam_auth::token::decode_access_token(&m2m_token, &config)
            .expect("an m2m token must ALSO decode at the token layer (D-20/SEC-006)");
        assert_eq!(decoded_user.aud.as_deref(), Some(AUD_USER));
        assert_eq!(decoded_m2m.aud.as_deref(), Some(AUD_M2M));

        // 2. A user route accepts ONLY axiam:user.
        assert!(
            extract_user(&req_with_config_and_bearer(config.clone(), &user_token)).is_ok(),
            "axiam:user must be accepted on a user route"
        );
        assert!(
            extract_user(&req_with_config_and_bearer(config.clone(), &m2m_token)).is_err(),
            "axiam:m2m must be REJECTED on a user route — the token layer accepts it, so \
             this extractor is the only thing enforcing the separation"
        );

        // 3. An m2m route accepts ONLY axiam:m2m.
        assert!(
            extract_service_account(&req_with_config_and_bearer(config.clone(), &m2m_token))
                .is_ok(),
            "axiam:m2m must be accepted on an m2m route"
        );
        assert!(
            extract_service_account(&req_with_config_and_bearer(config, &user_token)).is_err(),
            "axiam:user must be REJECTED on an m2m route"
        );
    }

    /// The `allow_missing_aud_as_user` back-compat window must NOT leak into
    /// the m2m route: an `aud`-less legacy token is a *user* token by
    /// definition, never a service account, whatever the flag says.
    #[test]
    fn missing_aud_is_never_accepted_on_an_m2m_route() {
        for allow_missing in [true, false] {
            let mut config = test_auth_config();
            config.allow_missing_aud_as_user = allow_missing;
            let token = make_no_aud_token(&config);
            let req = req_with_config_and_bearer(config, &token);
            assert!(
                extract_service_account(&req).is_err(),
                "a token with no aud must be rejected on an m2m route \
                 (allow_missing_aud_as_user={allow_missing})"
            );
        }
    }

    // -----------------------------------------------------------------------
    // Active-tenant resolution (organization scope)
    // -----------------------------------------------------------------------

    /// A resolver backed by a fixed table, so these tests exercise
    /// [`resolve_active_tenant`]'s decision rather than a database.
    struct FakeTenants(Vec<(Uuid, TenantScope)>);

    impl TenantScopeResolver for FakeTenants {
        fn resolve<'a>(
            &'a self,
            tenant_id: Uuid,
        ) -> Pin<Box<dyn Future<Output = Option<TenantScope>> + Send + 'a>> {
            let found = self
                .0
                .iter()
                .find(|(id, _)| *id == tenant_id)
                .map(|(_, scope)| *scope);
            Box::pin(async move { found })
        }
    }

    /// Real claims for a caller. The resolver reads none of them — it decides
    /// from the home tenant id and the resolver alone — but both principal
    /// types carry the claims they were built from, so they have to be real.
    fn claims_for(user_id: Uuid, tenant_id: Uuid, org_id: Uuid) -> ValidatedClaims {
        use axiam_auth::token::{AccessTokenClaims, SubjectKind};
        use chrono::Utc;

        let now = Utc::now().timestamp();
        ValidatedClaims(AccessTokenClaims {
            axiam_requested_claims: None,
            roles: None,
            sub: user_id.to_string(),
            tenant_id: tenant_id.to_string(),
            org_id: org_id.to_string(),
            iss: "axiam-test".into(),
            iat: now,
            exp: now + 900,
            jti: Uuid::new_v4().to_string(),
            sid: None,
            aud: Some("axiam:user".into()),
            scope: None,
            sub_kind: SubjectKind::User,
            act: None,
            permissions: None,
            ext_exchange: None,
            axiam_exchanged: None,
            cnf: None,
            client_id: None,
            ext: None,
        })
    }

    fn caller_in(tenant_id: Uuid, org_id: Uuid) -> AuthenticatedUser {
        let user_id = Uuid::new_v4();
        let claims = claims_for(user_id, tenant_id, org_id);
        AuthenticatedUser {
            user_id,
            tenant_id,
            principal_tenant_id: tenant_id,
            organization_level: false,
            org_id,
            session_id: Uuid::new_v4(),
            claims,
        }
    }

    /// Wave-5 review F1: an RPT names its session as `sid` (N3), so without a
    /// guard the principal rate limiter keyed it as its user — the same rule
    /// the extractor applies, through the shared `user_session_of`. The same
    /// claims without `permissions` stay admissible, so the refusal is the
    /// RPT's, not the session's.
    #[test]
    fn an_rpt_is_not_an_admissible_user_session() {
        let (user, tenant, org) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let session = Uuid::new_v4();
        let mut claims = claims_for(user, tenant, org);
        claims.0.sid = Some(session.to_string());
        let identity = |claims: ValidatedClaims| CachedUserIdentity {
            user_id: user,
            tenant_id: tenant,
            org_id: org,
            claims,
            token: String::new(),
        };
        let config = test_auth_config();

        assert_eq!(
            admissible_session(&identity(claims.clone()), &config, None),
            Some(session),
            "a session-bearing user token is admissible"
        );

        claims.0.permissions = Some(vec![axiam_core::models::uma::RptPermission {
            resource_id: Uuid::new_v4(),
            resource_scopes: vec!["view".into()],
            exp: claims.0.exp,
        }]);
        assert_eq!(
            admissible_session(&identity(claims), &config, None),
            None,
            "an RPT is never a user session"
        );
    }

    /// The whole point of the header: an organization-level principal names a
    /// tenant in its own organization and gets it.
    #[actix_rt::test]
    async fn an_organization_principal_may_act_on_a_tenant_of_its_organization() {
        let org = Uuid::new_v4();
        let org_scope = Uuid::new_v4();
        let tenant = Uuid::new_v4();
        let tenants = Arc::new(FakeTenants(vec![
            (
                org_scope,
                TenantScope {
                    organization_id: org,
                    is_organization: true,
                    accepts_principals: true,
                },
            ),
            (
                tenant,
                TenantScope {
                    organization_id: org,
                    is_organization: false,
                    accepts_principals: true,
                },
            ),
        ])) as Arc<dyn TenantScopeResolver>;

        let user = caller_in(org_scope, org);
        let resolved = resolve_active_tenant(&user, tenant, Some(&tenants))
            .await
            .expect("an organization principal may act on its own organization's tenant");
        assert_eq!(resolved, tenant);
    }

    /// The two extractors must decide organization scope by the same rule.
    ///
    /// `AuthenticatedPrincipal` used to make no such decision at all: it read
    /// the raw `tenant_id` claim and stopped, so the authorization-check
    /// endpoints — the only ones that use it — could not see which tenant the
    /// admin UI was pointed at. Every effective-access preview run by an
    /// organization-level administrator was therefore evaluated against the
    /// organization's own tenant, where the subject being asked about has no
    /// role assignments, and came back `no roles assigned` however correct the
    /// rule set was.
    ///
    /// Both extractors now call `resolve_active_tenant_for`. This asserts the
    /// shared entry point accepts the same case `resolve_active_tenant` does,
    /// so a future change cannot fix one caller and leave the other behind.
    #[actix_rt::test]
    async fn both_extractors_resolve_the_active_tenant_by_the_same_rule() {
        let org = Uuid::new_v4();
        let org_scope = Uuid::new_v4();
        let tenant = Uuid::new_v4();
        let tenants = Arc::new(FakeTenants(vec![
            (
                org_scope,
                TenantScope {
                    organization_id: org,
                    is_organization: true,
                    accepts_principals: true,
                },
            ),
            (
                tenant,
                TenantScope {
                    organization_id: org,
                    is_organization: false,
                    accepts_principals: true,
                },
            ),
        ])) as Arc<dyn TenantScopeResolver>;

        let via_user = resolve_active_tenant(&caller_in(org_scope, org), tenant, Some(&tenants))
            .await
            .expect("the user extractor's path");
        let via_principal = resolve_active_tenant_for(org_scope, tenant, Some(&tenants))
            .await
            .expect("the principal extractor's path");
        assert_eq!(via_user, via_principal);
        assert_eq!(via_principal, tenant);
    }

    /// ...and refuses the same case, too. A shared helper that only agreed on
    /// the allow would be worse than two.
    #[actix_rt::test]
    async fn the_shared_resolver_refuses_a_tenant_principal_the_same_way() {
        let org = Uuid::new_v4();
        let home = Uuid::new_v4();
        let other = Uuid::new_v4();
        let tenants = Arc::new(FakeTenants(vec![
            (
                home,
                TenantScope {
                    organization_id: org,
                    is_organization: false,
                    accepts_principals: true,
                },
            ),
            (
                other,
                TenantScope {
                    organization_id: org,
                    is_organization: false,
                    accepts_principals: true,
                },
            ),
        ])) as Arc<dyn TenantScopeResolver>;

        assert!(
            resolve_active_tenant_for(home, other, Some(&tenants))
                .await
                .is_err(),
            "only an organization-level principal may act on another tenant",
        );
    }

    /// A principal's own grants are read from the tenant it lives in, not the
    /// one it is acting on — and the claim is only made once the tenant lookup
    /// has verified it.
    #[test]
    fn a_principals_subject_scope_names_the_tenant_its_grants_live_in() {
        let org_scope = Uuid::new_v4();
        let acting_on = Uuid::new_v4();
        let mut principal = AuthenticatedPrincipal {
            subject_id: Uuid::new_v4(),
            tenant_id: acting_on,
            principal_tenant_id: org_scope,
            organization_level: false,
            org_id: Uuid::new_v4(),
            is_machine: false,
            claims: claims_for(Uuid::new_v4(), org_scope, Uuid::new_v4()),
        };

        // Not yet verified as organization-level: an ordinary tenant principal,
        // whatever the other fields say.
        assert_eq!(principal.subject_scope(), SubjectScope::Tenant);

        principal.organization_level = true;
        assert_eq!(
            principal.subject_scope(),
            SubjectScope::Organization {
                tenant_id: org_scope
            },
            "an organization principal's roles live in its own tenant, not the \
             one it selected",
        );
    }

    /// A tenant principal has exactly one tenant. Asking for another is asking
    /// to be somebody else, and is refused rather than silently ignored.
    #[actix_rt::test]
    async fn a_tenant_principal_may_not_act_on_another_tenant() {
        let org = Uuid::new_v4();
        let home = Uuid::new_v4();
        let other = Uuid::new_v4();
        let tenants = Arc::new(FakeTenants(vec![
            (
                home,
                TenantScope {
                    organization_id: org,
                    is_organization: false,
                    accepts_principals: true,
                },
            ),
            (
                other,
                TenantScope {
                    organization_id: org,
                    is_organization: false,
                    accepts_principals: true,
                },
            ),
        ])) as Arc<dyn TenantScopeResolver>;

        let user = caller_in(home, org);
        assert!(
            resolve_active_tenant(&user, other, Some(&tenants))
                .await
                .is_err(),
            "a tenant principal must not reach another tenant through the header"
        );
    }

    /// Organization scope stays inside an organization. This is the check that
    /// keeps global grants — which deliberately cross tenant boundaries — from
    /// crossing organization boundaries too.
    #[actix_rt::test]
    async fn organization_scope_does_not_cross_organizations() {
        let mine = Uuid::new_v4();
        let theirs = Uuid::new_v4();
        let org_scope = Uuid::new_v4();
        let foreign_tenant = Uuid::new_v4();
        let tenants = Arc::new(FakeTenants(vec![
            (
                org_scope,
                TenantScope {
                    organization_id: mine,
                    is_organization: true,
                    accepts_principals: true,
                },
            ),
            (
                foreign_tenant,
                TenantScope {
                    organization_id: theirs,
                    is_organization: false,
                    accepts_principals: true,
                },
            ),
        ])) as Arc<dyn TenantScopeResolver>;

        let user = caller_in(org_scope, mine);
        assert!(
            resolve_active_tenant(&user, foreign_tenant, Some(&tenants))
                .await
                .is_err(),
            "an organization principal must not reach another organization's tenant"
        );
    }

    /// Failing closed with no resolver registered is what makes the header
    /// safe to add to the extractor at all: a deployment that forgot to wire
    /// one refuses every switch rather than trusting the request.
    #[actix_rt::test]
    async fn without_a_resolver_the_header_is_refused() {
        let user = caller_in(Uuid::new_v4(), Uuid::new_v4());
        assert!(
            resolve_active_tenant(&user, Uuid::new_v4(), None)
                .await
                .is_err(),
            "with no resolver the header must be refused, never trusted"
        );
    }

    /// A header naming a tenant that does not exist is refused too — not
    /// quietly downgraded to the caller's own tenant, which would serve one
    /// tenant's data under a header the caller believes was honoured.
    #[actix_rt::test]
    async fn an_unknown_tenant_is_refused() {
        let org = Uuid::new_v4();
        let org_scope = Uuid::new_v4();
        let tenants = Arc::new(FakeTenants(vec![(
            org_scope,
            TenantScope {
                organization_id: org,
                is_organization: true,
                accepts_principals: true,
            },
        )])) as Arc<dyn TenantScopeResolver>;

        let user = caller_in(org_scope, org);
        assert!(
            resolve_active_tenant(&user, Uuid::new_v4(), Some(&tenants))
                .await
                .is_err(),
            "a tenant that does not exist must be refused"
        );
    }

    // -----------------------------------------------------------------------
    // #787 — every extractor leaves the D-12 verdict on a refusal
    // -----------------------------------------------------------------------

    /// A replay guard that has seen every proof before.
    struct AlwaysReplayed;

    impl DpopReplayGuard for AlwaysReplayed {
        fn record_proof<'a>(
            &'a self,
            _tenant_id: Uuid,
            _jkt: &'a str,
            _jti: &'a str,
            _expires_at: chrono::DateTime<chrono::Utc>,
        ) -> Pin<Box<dyn Future<Output = Result<(), AxiamError>> + Send + 'a>> {
            Box::pin(async { Err(AxiamError::ReplayDetected) })
        }
    }

    fn verdict_of(req: &HttpRequest) -> Option<axiam_auth::carrier::AuthVerdict> {
        req.extensions()
            .get::<axiam_auth::carrier::AuthVerdict>()
            .copied()
    }

    fn bearer_request(config: &AuthConfig, token: &str) -> TestRequest {
        TestRequest::default()
            .app_data(web::Data::new(config.clone()))
            .insert_header(("Authorization", format!("Bearer {token}")))
    }

    fn service_account_token(config: &AuthConfig) -> String {
        axiam_auth::token::issue_service_account_client_credentials_token(
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
            &[],
            config,
        )
        .unwrap()
    }

    /// Runs `E`'s extraction of a validly signed token it must refuse and
    /// asserts the refusal left [`AuthVerdict::Refused`](axiam_auth::carrier::AuthVerdict).
    async fn assert_refusal_leaves_the_verdict<E>(family: &str, config: &AuthConfig, token: &str)
    where
        E: actix_web::FromRequest,
        E::Error: std::fmt::Debug,
    {
        let req = bearer_request(config, token).to_http_request();
        let refused = E::extract(&req).await;
        assert!(refused.is_err(), "{family}: the token must be refused");
        assert_eq!(
            verdict_of(&req),
            Some(axiam_auth::carrier::AuthVerdict::Refused),
            "{family}: a refused credential must leave the verdict"
        );
    }

    #[actix_rt::test]
    async fn every_extractor_family_leaves_the_verdict_on_a_validly_signed_refusal() {
        let config = test_auth_config();
        // A user token whose session id is not a UUID (probe A), a user token
        // on machine routes, and a client token without the routes' scopes.
        let bad_session = make_user_token(&config, Some("not-a-uuid".into()));
        let user = make_user_token(&config, None);
        let client = make_m2m_token(&config);

        assert_refusal_leaves_the_verdict::<AuthenticatedUser>("user", &config, &bad_session).await;
        assert_refusal_leaves_the_verdict::<AuthenticatedPrincipal>(
            "principal, user branch",
            &config,
            &bad_session,
        )
        .await;
        // A machine-audience token that is not a service account's.
        assert_refusal_leaves_the_verdict::<AuthenticatedPrincipal>(
            "principal, machine branch",
            &config,
            &client,
        )
        .await;
        assert_refusal_leaves_the_verdict::<AuthenticatedServiceAccount>(
            "service account",
            &config,
            &user,
        )
        .await;
        assert_refusal_leaves_the_verdict::<crate::handlers::uma::ProtectionApiToken>(
            "UMA PAT", &config, &user,
        )
        .await;
        assert_refusal_leaves_the_verdict::<crate::handlers::ssf::SsfReceiverToken>(
            "SSF receiver",
            &config,
            &client,
        )
        .await;
        // The account extractor admits a machine token; the certificate
        // binding then refuses it (no `cnf`).
        assert_refusal_leaves_the_verdict::<
            crate::handlers::network_decide::CertificateBoundServiceAccount,
        >(
            "certificate-bound service account",
            &config,
            &service_account_token(&config),
        )
        .await;
    }

    /// The machine branch's DPoP replay check (RFC 9449 §11.1) is a refusal of
    /// the credential too, on both machine extractors.
    #[actix_rt::test]
    async fn a_replayed_dpop_proof_on_a_machine_token_leaves_the_verdict() {
        let config = test_auth_config();
        let token = service_account_token(&config);
        let guard: Arc<dyn DpopReplayGuard> = Arc::new(AlwaysReplayed);
        for family in ["principal", "service account"] {
            let req = bearer_request(&config, &token)
                .app_data(web::Data::new(guard.clone()))
                .to_http_request();
            req.extensions_mut().insert(PendingDpopProof {
                tenant_id: Uuid::new_v4(),
                proof: axiam_oauth2::dpop::VerifiedDpopProof {
                    jkt: "jkt".into(),
                    jti: "jti".into(),
                    iat: chrono::Utc::now().timestamp(),
                },
            });
            let refused = if family == "principal" {
                <AuthenticatedPrincipal as actix_web::FromRequest>::extract(&req)
                    .await
                    .err()
            } else {
                <AuthenticatedServiceAccount as actix_web::FromRequest>::extract(&req)
                    .await
                    .err()
            };
            assert!(refused.is_some(), "{family}: the replay must be refused");
            assert_eq!(
                verdict_of(&req),
                Some(axiam_auth::carrier::AuthVerdict::Refused),
                "{family}"
            );
        }
    }

    /// F-05 (M-11): a route renamed in `server.rs` without the lists here would
    /// put its rows into the acting tenant's log without notice.
    #[test]
    fn the_home_tenant_routes_are_served() {
        let server = include_str!("../server.rs");
        for route in HOME_TENANT_ROUTES.iter().chain(OWN_USER_ROUTES) {
            let served = match *route {
                "/auth" => "web::scope(\"/api/v1/auth\")".to_string(),
                "/users/me" => "web::resource(\"/users/me/federation-links\")".into(),
                "/account" => "web::resource(\"/account/consents\")".into(),
                "/oauth2/userinfo" => "web::resource(\"/userinfo\")".into(),
                other => format!("web::resource(\"{other}\")"),
            };
            assert!(server.contains(&served), "{route} is not served");
        }
    }

    /// A guard with real memory: the first sight of a `(jkt, jti)` is recorded,
    /// every later one is a replay.
    #[derive(Default)]
    struct MemoryGuard(std::sync::Mutex<std::collections::HashSet<(String, String)>>);

    impl DpopReplayGuard for MemoryGuard {
        fn record_proof<'a>(
            &'a self,
            _tenant_id: Uuid,
            jkt: &'a str,
            jti: &'a str,
            _expires_at: chrono::DateTime<chrono::Utc>,
        ) -> Pin<Box<dyn Future<Output = Result<(), AxiamError>> + Send + 'a>> {
            let fresh = self
                .0
                .lock()
                .unwrap()
                .insert((jkt.to_owned(), jti.to_owned()));
            Box::pin(async move {
                if fresh {
                    Ok(())
                } else {
                    Err(AxiamError::ReplayDetected)
                }
            })
        }
    }

    fn client_token_with_scope(config: &AuthConfig, scope: &str) -> String {
        issue_client_credentials_token(
            "resource-server",
            Uuid::new_v4(),
            Uuid::new_v4(),
            &[scope.to_owned()],
            config,
        )
        .unwrap()
    }

    fn pending_proof(jti: &str) -> PendingDpopProof {
        PendingDpopProof {
            tenant_id: Uuid::new_v4(),
            proof: axiam_oauth2::dpop::VerifiedDpopProof {
                jkt: "jkt".into(),
                jti: jti.into(),
                iat: chrono::Utc::now().timestamp(),
            },
        }
    }

    /// N16 / SB-17: the UMA Protection API and SSF receiver extractors verify a
    /// DPoP proof through `parse_validated_claims`, so they owe the same
    /// RFC 9449 §11.1 single-use write as every other resource extractor. A
    /// proof presented twice (DPoP binds no body) is refused the second time,
    /// and a missing guard fails closed.
    #[actix_rt::test]
    async fn a_dpop_proof_is_single_use_on_the_uma_pat_and_ssf_receiver_extractors() {
        use crate::handlers::{ssf::SsfReceiverToken, uma::ProtectionApiToken};

        let config = test_auth_config();
        let pat = client_token_with_scope(&config, "uma_protection");
        let receiver = client_token_with_scope(&config, "ssf.manage");

        let request = |token: &str, guard: Option<Arc<dyn DpopReplayGuard>>, jti: &str| {
            let mut req = bearer_request(&config, token);
            if let Some(guard) = guard {
                req = req.app_data(web::Data::new(guard));
            }
            let req = req.to_http_request();
            req.extensions_mut().insert(pending_proof(jti));
            req
        };

        // A guard that has seen everything refuses the first use, so the
        // extractor must consult it at all.
        let seen: Arc<dyn DpopReplayGuard> = Arc::new(AlwaysReplayed);
        let req = request(&pat, Some(seen.clone()), "j");
        assert!(
            ProtectionApiToken::extract(&req).await.is_err(),
            "UMA PAT: a replayed proof must be refused"
        );
        assert_eq!(
            verdict_of(&req),
            Some(axiam_auth::carrier::AuthVerdict::Refused)
        );
        let req = request(&receiver, Some(seen), "j");
        assert!(
            SsfReceiverToken::extract(&req).await.is_err(),
            "SSF receiver: a replayed proof must be refused"
        );
        assert_eq!(
            verdict_of(&req),
            Some(axiam_auth::carrier::AuthVerdict::Refused)
        );

        // First use admitted, second use of the same proof refused.
        let memory: Arc<dyn DpopReplayGuard> = Arc::new(MemoryGuard::default());
        assert!(
            ProtectionApiToken::extract(&request(&pat, Some(memory.clone()), "p1"))
                .await
                .is_ok(),
            "UMA PAT: the first use is admitted"
        );
        assert!(
            ProtectionApiToken::extract(&request(&pat, Some(memory.clone()), "p1"))
                .await
                .is_err(),
            "UMA PAT: the second use of the same proof is refused"
        );
        assert!(
            SsfReceiverToken::extract(&request(&receiver, Some(memory.clone()), "s1"))
                .await
                .is_ok(),
            "SSF receiver: the first use is admitted"
        );
        assert!(
            SsfReceiverToken::extract(&request(&receiver, Some(memory), "s1"))
                .await
                .is_err(),
            "SSF receiver: the second use of the same proof is refused"
        );

        // No guard registered: a verified proof cannot be made single-use, so
        // it is refused rather than served.
        assert!(
            ProtectionApiToken::extract(&request(&pat, None, "p2"))
                .await
                .is_err(),
            "UMA PAT: no guard must fail closed"
        );
        assert!(
            SsfReceiverToken::extract(&request(&receiver, None, "s2"))
                .await
                .is_err(),
            "SSF receiver: no guard must fail closed"
        );

        // An unbound token presents no proof, so it is untouched.
        let req = bearer_request(&config, &pat).to_http_request();
        assert!(ProtectionApiToken::extract(&req).await.is_ok());
    }

    /// An admitted machine token leaves no refusal, and the verdict-only mark
    /// does not touch the rate-limit refund the session family claims.
    #[actix_rt::test]
    async fn a_machine_refusal_is_not_a_session_credential_refusal() {
        let config = test_auth_config();
        let req = bearer_request(&config, &make_user_token(&config, None)).to_http_request();
        assert!(
            <AuthenticatedServiceAccount as actix_web::FromRequest>::extract(&req)
                .await
                .is_err()
        );
        assert!(req.extensions().get::<SessionCredentialRefused>().is_none());
        let ok = bearer_request(&config, &service_account_token(&config)).to_http_request();
        assert!(
            <AuthenticatedServiceAccount as actix_web::FromRequest>::extract(&ok)
                .await
                .is_ok()
        );
        assert_eq!(verdict_of(&ok), None);
    }

    // -----------------------------------------------------------------------
    // PrefetchAccount: the session check reads the account in its round trip
    // -----------------------------------------------------------------------

    use actix_web::FromRequest as _;

    /// Counts which of the two session checks it was asked, and answers both
    /// with `active`; the combined one hands back an account.
    #[derive(Default)]
    struct CountingValidator {
        active: bool,
        plain: std::sync::atomic::AtomicUsize,
        with_account: std::sync::atomic::AtomicUsize,
    }

    impl SessionValidator for CountingValidator {
        fn is_session_active<'a>(
            &'a self,
            _tenant_id: Uuid,
            _session_id: Uuid,
            _user_id: Uuid,
        ) -> Pin<Box<dyn Future<Output = bool> + Send + 'a>> {
            self.plain.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(async move { self.active })
        }

        fn is_session_active_with_account<'a>(
            &'a self,
            _tenant_id: Uuid,
            _session_id: Uuid,
            _user_id: Uuid,
        ) -> SessionAndAccount<'a> {
            self.with_account
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            // The account itself does not matter here, only that one is handed
            // on; a NotFound stands in for it.
            let account = self.active.then(|| {
                Err(AxiamError::NotFound {
                    entity: "user".into(),
                    id: "stand-in".into(),
                })
            });
            Box::pin(async move { (self.active, account) })
        }
    }

    fn counting(active: bool) -> Arc<CountingValidator> {
        Arc::new(CountingValidator {
            active,
            ..Default::default()
        })
    }

    fn counts(v: &CountingValidator) -> (usize, usize) {
        (
            v.plain.load(std::sync::atomic::Ordering::SeqCst),
            v.with_account.load(std::sync::atomic::Ordering::SeqCst),
        )
    }

    /// On a `PrefetchAccount` route the session is checked once, by the
    /// combined call, and the account is left for the handler — for this
    /// principal only.
    #[actix_web::test]
    async fn a_prefetch_route_checks_the_session_once_and_hands_on_the_account() {
        let config = test_auth_config();
        let token = make_user_token(&config, None);
        let validator = counting(true);
        let as_dyn: Arc<dyn SessionValidator> = validator.clone();
        let req = bearer_request(&config, &token)
            .app_data(web::Data::new(as_dyn))
            .app_data(PrefetchAccount)
            .to_http_request();

        let user = AuthenticatedUser::extract(&req).await.unwrap();
        assert_eq!(counts(&validator), (0, 1), "one combined check, no other");

        // Not for another principal…
        assert!(take_prefetched_account(&req, user.principal_tenant_id, Uuid::new_v4()).is_none());
        // …which also consumed it: it is handed on at most once.
        assert!(take_prefetched_account(&req, user.principal_tenant_id, user.user_id).is_none());

        let req = bearer_request(&config, &token)
            .app_data(web::Data::new(
                validator.clone() as Arc<dyn SessionValidator>
            ))
            .app_data(PrefetchAccount)
            .to_http_request();
        let user = AuthenticatedUser::extract(&req).await.unwrap();
        assert!(
            take_prefetched_account(&req, user.principal_tenant_id, user.user_id).is_some(),
            "this principal's account is waiting"
        );
    }

    /// A revoked session is refused on a prefetch route exactly as anywhere
    /// else, and nothing is handed on.
    #[actix_web::test]
    async fn a_prefetch_route_refuses_a_revoked_session_and_hands_on_nothing() {
        let config = test_auth_config();
        let token = make_user_token(&config, None);
        let validator = counting(false);
        let req = bearer_request(&config, &token)
            .app_data(web::Data::new(
                validator.clone() as Arc<dyn SessionValidator>
            ))
            .app_data(PrefetchAccount)
            .to_http_request();

        assert!(AuthenticatedUser::extract(&req).await.is_err());
        assert_eq!(counts(&validator), (0, 1));
        assert!(req.extensions().get::<PrefetchedAccount>().is_none());
    }

    /// Every other route makes the plain session check and reads no account.
    #[actix_web::test]
    async fn other_routes_make_the_plain_session_check() {
        let config = test_auth_config();
        let token = make_user_token(&config, None);
        let validator = counting(true);
        let req = bearer_request(&config, &token)
            .app_data(web::Data::new(
                validator.clone() as Arc<dyn SessionValidator>
            ))
            .to_http_request();

        let user = AuthenticatedUser::extract(&req).await.unwrap();
        assert_eq!(counts(&validator), (1, 0));
        assert!(take_prefetched_account(&req, user.principal_tenant_id, user.user_id).is_none());
    }
}
