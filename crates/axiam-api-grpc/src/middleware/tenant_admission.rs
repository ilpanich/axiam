//! Per-request tenant and machine-principal lifecycle enforcement for the gRPC
//! listener (SA-13, N16, D-3; H-026).
//!
//! A suspended tenant's principals are refused at every authentication door,
//! and this listener is one: a token a suspended tenant's user or service
//! account obtained before the suspension stays cryptographically valid until
//! it expires, and the verifying interceptor (`middleware::auth`) checks
//! nothing else. Unlike the session check (`middleware::strict_revocation`,
//! opt-in for latency), this one is **always on** — D-3 makes suspension
//! refuse API requests, with no transport excepted.
//!
//! # Machine principals (H-026)
//!
//! A machine token names no session, so not even strict revocation can end it
//! early. The same layer therefore also asks whether the service account behind
//! the token is still active, or its OAuth2 client still registered
//! (`axiam_auth::machine`), and answers `UNAUTHENTICATED`, in the same words as
//! below, when it is not. One layer rather than two, so the token is decoded
//! once. A user token costs nothing here.
//!
//! # Why a `tower::Layer` and not the interceptor
//!
//! For the reason `strict_revocation` gives: `Interceptor::call` is
//! synchronous, and the tenant's status is a datastore read.
//!
//! # Why deciding on unverified claims is sound
//!
//! Also `strict_revocation`'s argument: this layer can only **deny**. A request
//! it lets through still meets the verifying interceptor, so a forged token can
//! at most be passed on here and refused there. It denies when the claims name
//! a tenant whose stored status does not admit principals
//! (`axiam_core::models::tenant::tenant_accepts_principals`).
//!
//! An undecodable token falls through: the interceptor refuses it. A token
//! naming a tenant that is not stored — tombstoned or never created — is
//! refused here `UNAUTHENTICATED` (SB-03, C3): nothing behind this listener
//! reads the tenant row, and the session check is opt-in, so a deleted
//! tenant's tokens would otherwise keep working until they expire. The answer
//! is the interceptor's own for a token it cannot accept, word for word, so the
//! refusal does not tell a deleted tenant from one that never existed.
//!
//! # A datastore error refuses
//!
//! This layer **fails closed**, as `strict_revocation` does: when the tenant
//! or the machine principal cannot be read the call is answered `UNAVAILABLE` with a generic message
//! (the error itself is logged). No service behind the listener re-checks the
//! tenant's status, so passing the call on would admit a possibly suspended
//! tenant's token whenever the read failed. This matches the REST extractor
//! and the AMQP consumer, which also refuse on "could not tell".
//!
//! # Cost
//!
//! One tenant read per authenticated call. There is no tenant-status cache to
//! reuse (`tenant_org_cache` caches the organization mapping, which never
//! changes; status does), and none is added: a suspension takes effect at the
//! next call, on every replica. A machine token adds one lookup in the process's
//! record caches, and one read per principal per TTL (5 s by default); a
//! disable made on another replica is seen within that TTL.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use axiam_auth::config::AuthConfig;
use axiam_auth::machine::MachineAdmission;
use axiam_auth::token::{AccessTokenClaims, decode_access_token};
use axiam_core::error::AxiamError;
use axiam_core::models::tenant::TenantAdmission;
use http::{Request, Response};
use tower::{Layer, Service};
use uuid::Uuid;

/// The status a suspended tenant's call is answered with.
///
/// `PERMISSION_DENIED`, not `UNAUTHENTICATED`: the credential is genuine, and a
/// client told to re-authenticate would only be refused again. The message is
/// the stable code first, so a client can match on it.
fn suspended_response() -> Response<tonic::body::Body> {
    tonic::Status::permission_denied(format!("tenant_suspended: {}", AxiamError::TenantSuspended))
        .into_http()
}

/// The status a call is answered with when its token names a tenant that is
/// not stored (SB-03, C3), or a machine principal that may not act (H-026).
///
/// The interceptor's answer to a token it cannot verify, word for word
/// (`middleware::auth`). The claims this layer reads have had their signature,
/// expiry and audience verified (`decode_access_token`), but are not yet
/// checked for revocation or a live session; the answer does not tell a tenant
/// that never existed from one that was deleted.
fn refused_token_response() -> Response<tonic::body::Body> {
    tonic::Status::unauthenticated("invalid or expired token").into_http()
}

/// The status a call is answered with when its tenant or its machine principal
/// cannot be read.
///
/// `UNAVAILABLE` — transient server state, which a client retries — with a
/// generic message: the datastore's own words belong in the log.
fn unavailable_response() -> Response<tonic::body::Body> {
    tonic::Status::unavailable("the caller could not be checked; retry this call").into_http()
}

/// `tower::Layer` refusing calls whose token names a suspended tenant, or a
/// machine principal that may no longer act.
#[derive(Clone)]
pub struct GrpcTenantAdmissionLayer {
    tenants: Arc<dyn TenantAdmission>,
    machines: Arc<dyn MachineAdmission>,
    auth_config: AuthConfig,
}

impl GrpcTenantAdmissionLayer {
    /// Build the layer over the tenant lookup (the tenant repository in
    /// production) and the machine-principal lookup, which refuses the token of
    /// a disabled or deleted service account, or of a deleted OAuth2 client
    /// (H-026). Both are required: neither check has an "off".
    pub fn new(
        tenants: Arc<dyn TenantAdmission>,
        machines: Arc<dyn MachineAdmission>,
        auth_config: AuthConfig,
    ) -> Self {
        Self {
            tenants,
            machines,
            auth_config,
        }
    }
}

impl<S> Layer<S> for GrpcTenantAdmissionLayer {
    type Service = GrpcTenantAdmissionService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        GrpcTenantAdmissionService {
            inner,
            tenants: Arc::clone(&self.tenants),
            machines: Arc::clone(&self.machines),
            auth_config: self.auth_config.clone(),
        }
    }
}

/// Inner service produced by [`GrpcTenantAdmissionLayer`].
#[derive(Clone)]
pub struct GrpcTenantAdmissionService<S> {
    inner: S,
    tenants: Arc<dyn TenantAdmission>,
    machines: Arc<dyn MachineAdmission>,
    auth_config: AuthConfig,
}

/// The tenant a request's bearer token names and the token's claims, or `None`
/// when there is nothing to check (no header, no `Bearer ` prefix, undecodable
/// token or claim).
fn caller_of_request<T>(
    req: &Request<T>,
    auth_config: &AuthConfig,
) -> Option<(Uuid, AccessTokenClaims)> {
    let token = req
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))?;
    let claims = decode_access_token(token, auth_config).ok()?;
    Some((Uuid::parse_str(&claims.tenant_id).ok()?, claims))
}

impl<S> Service<Request<tonic::body::Body>> for GrpcTenantAdmissionService<S>
where
    S: Service<Request<tonic::body::Body>, Response = Response<tonic::body::Body>>
        + Clone
        + Send
        + 'static,
    S::Future: Send + 'static,
    S::Error: Send + 'static,
{
    type Response = Response<tonic::body::Body>;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<tonic::body::Body>) -> Self::Future {
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);

        let caller = caller_of_request(&req, &self.auth_config);
        let tenants = Arc::clone(&self.tenants);
        let machines = Arc::clone(&self.machines);

        Box::pin(async move {
            // Admitted: passed on. Suspended or not stored: refused. Not
            // readable: refused too (see the module docs).
            if let Some((tenant_id, claims)) = caller {
                match tenants.admit(tenant_id).await {
                    Ok(()) => {}
                    Err(AxiamError::AuthenticationFailed { .. }) => {
                        tracing::debug!(
                            %tenant_id,
                            "grpc: denying a call naming a tenant that no longer exists (SB-03)"
                        );
                        return Ok(refused_token_response());
                    }
                    Err(AxiamError::TenantSuspended) => {
                        tracing::debug!(
                            %tenant_id,
                            "grpc: denying a call from a suspended tenant (SA-13)"
                        );
                        return Ok(suspended_response());
                    }
                    Err(error) => {
                        tracing::error!(
                            %tenant_id,
                            %error,
                            "grpc: the tenant of a call could not be read; refusing it (SA-13)"
                        );
                        return Ok(unavailable_response());
                    }
                }
                match machines
                    .admit(tenant_id, claims.sub_kind, &claims.sub)
                    .await
                {
                    Ok(()) => {}
                    Err(AxiamError::AuthenticationFailed { .. }) => {
                        tracing::debug!(
                            %tenant_id,
                            "grpc: denying a machine principal that may no longer act (H-026)"
                        );
                        return Ok(refused_token_response());
                    }
                    Err(error) => {
                        tracing::error!(
                            %tenant_id,
                            %error,
                            "grpc: a call's machine principal could not be read; refusing it (H-026)"
                        );
                        return Ok(unavailable_response());
                    }
                }
            }
            inner.call(req).await
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axiam_auth::token::{AUD_M2M, AUD_USER, issue_access_token};
    use axiam_core::models::organization::CreateOrganization;
    use axiam_core::models::tenant::{CreateTenant, TenantKind, TenantStatus, UpdateTenant};
    use axiam_core::repository::{OrganizationRepository, TenantRepository};
    use axiam_db::{SurrealOrganizationRepository, SurrealTenantRepository};
    use surrealdb::Surreal;
    use surrealdb::engine::local::{Db, Mem};

    fn test_config() -> AuthConfig {
        AuthConfig {
            jwt_private_key_pem: "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEINvQFIZqeI5OX7TDEFKcYhLxO5R75FOv/nC4+o+HHPfM\n-----END PRIVATE KEY-----".into(), // nosemgrep: generic.secrets.security.detected-private-key
            jwt_public_key_pem: "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAcweT2rPwpUxadO56wIhW1XBoMF63aWOE2UMAVsRudhs=\n-----END PUBLIC KEY-----".into(),
            ..AuthConfig::default()
        }
    }

    /// Counts the calls that reached the service behind the layer.
    #[derive(Clone)]
    struct Downstream(Arc<AtomicUsize>);

    impl Service<Request<tonic::body::Body>> for Downstream {
        type Response = Response<tonic::body::Body>;
        type Error = std::convert::Infallible;
        type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

        fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }

        fn call(&mut self, _req: Request<tonic::body::Body>) -> Self::Future {
            self.0.fetch_add(1, Ordering::SeqCst);
            Box::pin(async {
                Ok(Response::builder()
                    .status(200)
                    .body(tonic::body::Body::empty())
                    .expect("a 200 with an empty body always builds"))
            })
        }
    }

    fn bearer_request(
        config: &AuthConfig,
        tenant_id: Uuid,
        aud: &str,
    ) -> Request<tonic::body::Body> {
        let token = issue_access_token(
            Uuid::new_v4(),
            tenant_id,
            Uuid::new_v4(),
            &[],
            config,
            Uuid::new_v4().to_string(),
            aud,
        )
        .expect("issue token");
        Request::builder()
            .header("authorization", format!("Bearer {token}"))
            .body(tonic::body::Body::empty())
            .expect("request builds")
    }

    /// The `grpc-status` a response carries in its headers (tonic puts a
    /// refusal's status there, with no body).
    fn grpc_status(response: &Response<tonic::body::Body>) -> Option<String> {
        response
            .headers()
            .get("grpc-status")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    }

    /// Admits every machine principal: these tests are about the tenant.
    struct EveryMachine;

    impl MachineAdmission for EveryMachine {
        fn admit<'a>(
            &'a self,
            _tenant_id: Uuid,
            _kind: axiam_auth::token::SubjectKind,
            _subject: &'a str,
        ) -> Pin<Box<dyn Future<Output = axiam_core::error::AxiamResult<()>> + Send + 'a>> {
            Box::pin(std::future::ready(Ok(())))
        }
    }

    async fn through_the_layer(
        tenants: Arc<dyn TenantAdmission>,
        req: Request<tonic::body::Body>,
        config: AuthConfig,
    ) -> (Option<String>, Option<String>, usize) {
        let reached = Arc::new(AtomicUsize::new(0));
        let layer = GrpcTenantAdmissionLayer::new(tenants, Arc::new(EveryMachine), config);
        let mut service = layer.layer(Downstream(Arc::clone(&reached)));
        let response = service.call(req).await.expect("infallible downstream");
        let message = response
            .headers()
            .get("grpc-message")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        (
            grpc_status(&response),
            message,
            reached.load(Ordering::SeqCst),
        )
    }

    /// A real tenant repository over an in-memory datastore, and one Standard
    /// tenant in it.
    async fn tenant_store() -> (SurrealTenantRepository<Db>, Uuid) {
        let db = Surreal::new::<Mem>(()).await.unwrap();
        db.use_ns("test").use_db("test").await.unwrap();
        axiam_db::run_migrations(&db).await.unwrap();
        let org = SurrealOrganizationRepository::new(db.clone())
            .create(CreateOrganization {
                name: "gRPC Org".into(),
                slug: "grpc-org".into(),
                metadata: None,
            })
            .await
            .unwrap();
        let tenants = SurrealTenantRepository::new(db.clone());
        let tenant = tenants
            .create(CreateTenant {
                organization_id: org.id,
                kind: TenantKind::Standard,
                name: "gRPC Tenant".into(),
                slug: "grpc-tenant".into(),
                metadata: None,
            })
            .await
            .unwrap();
        (tenants, tenant.id)
    }

    /// SA-13 (N16): a call whose token — user or machine — names a suspended
    /// tenant is refused `PERMISSION_DENIED` `tenant_suspended`, and the
    /// service behind the layer never runs; un-suspending lets it through.
    #[tokio::test]
    async fn a_suspended_tenants_call_is_refused_and_never_reaches_the_service() {
        let config = test_config();
        let (repo, tenant_id) = tenant_store().await;
        let tenants: Arc<dyn TenantAdmission> = Arc::new(repo.clone());

        for aud in [AUD_USER, AUD_M2M] {
            let (status, _, reached) = through_the_layer(
                Arc::clone(&tenants),
                bearer_request(&config, tenant_id, aud),
                config.clone(),
            )
            .await;
            assert_eq!(status, None, "{aud}: an active tenant's call passes");
            assert_eq!(reached, 1, "{aud}");
        }

        repo.update(
            tenant_id,
            UpdateTenant {
                status: Some(TenantStatus::Suspended),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        for aud in [AUD_USER, AUD_M2M] {
            let (status, message, reached) = through_the_layer(
                Arc::clone(&tenants),
                bearer_request(&config, tenant_id, aud),
                config.clone(),
            )
            .await;
            assert_eq!(
                status.as_deref(),
                Some((tonic::Code::PermissionDenied as i32).to_string().as_str()),
                "{aud}: a suspended tenant's call is PERMISSION_DENIED"
            );
            assert!(
                message.is_some_and(|m| m.starts_with("tenant_suspended")),
                "{aud}: the message leads with the stable code"
            );
            assert_eq!(reached, 0, "{aud}: the service must not run");
        }

        repo.update(
            tenant_id,
            UpdateTenant {
                status: Some(TenantStatus::Active),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let (status, _, reached) = through_the_layer(
            tenants,
            bearer_request(&config, tenant_id, AUD_USER),
            config,
        )
        .await;
        assert_eq!(status, None, "un-suspending restores the tenant's calls");
        assert_eq!(reached, 1);
    }

    /// A tenant lookup that cannot be answered.
    struct Unreadable;

    impl TenantAdmission for Unreadable {
        fn admit(
            &self,
            _tenant_id: Uuid,
        ) -> Pin<Box<dyn Future<Output = axiam_core::error::AxiamResult<()>> + Send + '_>> {
            Box::pin(async { Err(AxiamError::Database("connection reset".into())) })
        }
    }

    /// SA-13 review: no service re-checks the tenant's status, so a call whose
    /// tenant cannot be read is refused `UNAVAILABLE` (generic message, never
    /// the datastore's words) rather than admitted — "could not tell" must not
    /// read as an admission of a possibly suspended tenant.
    #[tokio::test]
    async fn a_call_whose_tenant_cannot_be_read_is_refused_unavailable() {
        let config = test_config();
        let (status, message, reached) = through_the_layer(
            Arc::new(Unreadable),
            bearer_request(&config, Uuid::new_v4(), AUD_USER),
            config,
        )
        .await;
        assert_eq!(
            status.as_deref(),
            Some((tonic::Code::Unavailable as i32).to_string().as_str()),
            "an unreadable tenant is UNAVAILABLE"
        );
        assert!(
            message.is_some_and(|m| !m.contains("connection reset")),
            "the datastore's words stay in the log"
        );
        assert_eq!(reached, 0, "the service must not run");
    }

    /// Nothing to check is not this layer's to refuse: a call with no
    /// credential (health, reflection) falls through to the interceptor and
    /// the services.
    #[tokio::test]
    async fn a_call_with_no_credential_falls_through() {
        let config = test_config();
        let (repo, _) = tenant_store().await;
        let tenants: Arc<dyn TenantAdmission> = Arc::new(repo);

        let (status, _, reached) = through_the_layer(
            tenants,
            Request::builder()
                .body(tonic::body::Body::empty())
                .expect("request builds"),
            config,
        )
        .await;
        assert_eq!((status, reached), (None, 1), "no credential");
    }

    /// SB-03 (C3): a token naming a tenant that is not stored — deleted, or
    /// never created — is refused `UNAUTHENTICATED` with the interceptor's own
    /// words for a token it cannot accept, the same for both, and the service
    /// never runs. Both fell through before the fix, so a deleted tenant's
    /// tokens kept working on this listener until they expired.
    #[tokio::test]
    async fn a_call_naming_no_stored_tenant_is_refused_alike() {
        let config = test_config();
        let (repo, tenant_id) = tenant_store().await;
        let tenants: Arc<dyn TenantAdmission> = Arc::new(repo.clone());
        repo.delete(tenant_id).await.unwrap();

        let mut answers = Vec::new();
        for (case, tenant) in [("deleted", tenant_id), ("never created", Uuid::new_v4())] {
            for aud in [AUD_USER, AUD_M2M] {
                let (status, message, reached) = through_the_layer(
                    Arc::clone(&tenants),
                    bearer_request(&config, tenant, aud),
                    config.clone(),
                )
                .await;
                assert_eq!(
                    status.as_deref(),
                    Some((tonic::Code::Unauthenticated as i32).to_string().as_str()),
                    "{case} tenant, {aud}: UNAUTHENTICATED"
                );
                assert_eq!(reached, 0, "{case} tenant, {aud}: the service must not run");
                answers.push(message);
            }
        }
        assert!(
            answers.windows(2).all(|w| w[0] == w[1]),
            "one answer for a deleted and a never-created tenant: {answers:?}"
        );
    }
}
