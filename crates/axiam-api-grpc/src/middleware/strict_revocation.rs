//! Opt-in per-request session-revocation enforcement for the gRPC data plane
//! (A4/J10).
//!
//! # The posture this makes explicit
//!
//! REST and gRPC have never agreed about revocation, and until now that
//! disagreement was implicit — visible only by reading
//! `middleware::auth::AuthInterceptor` and noticing what it does *not* do:
//!
//! | | REST | gRPC (default) | gRPC (`strict`) |
//! |---|---|---|---|
//! | token signature/expiry | ✅ | ✅ | ✅ |
//! | session revoked since issue? | ✅ per request | ❌ **not checked** | ✅ per request |
//! | revocation takes effect after | immediately (or cache TTL) | **token expiry — up to 15 min** | immediately (or cache TTL) |
//!
//! The default is a deliberate trade, not an oversight: gRPC is the
//! low-latency service-mesh check surface, and skipping a datastore read per
//! request is a meaningful part of why it measures where it does. But a trade
//! nobody wrote down is indistinguishable from a bug, and "logged-out user
//! keeps passing mesh authorization for 15 minutes" is not a property an
//! operator should discover from a benchmark analysis. So: the default keeps
//! its speed, the posture is documented, and an operator who needs REST's
//! revocation semantics on gRPC can now have them with one flag.
//!
//! # Why a `tower::Layer` and not the interceptor
//!
//! `tonic::service::Interceptor::call` is **synchronous**. A revocation check
//! that can miss its cache needs a datastore read, which needs an `await`, so
//! it cannot live there — the only way to fit it into the interceptor would be
//! `block_on`, which would park a runtime worker on every cache miss. This is
//! the same reason the shared rate-limit pre-check is a layer rather than a
//! `governor::StateStore` (see `middleware::rate_limit`'s Pitfall 1 note).
//!
//! # Why deciding on *unverified* claims is sound here
//!
//! This layer runs before tonic routes, so it runs before the interceptor that
//! verifies the token. Rather than verify the signature a second time — an
//! extra Ed25519 verify on a path that sustains ~12 700 reads/s — it decodes
//! the claims without verifying and uses them only to look up a session.
//!
//! That is safe because of a strict asymmetry: **this layer can only ever
//! deny.** It never admits anything; a request it lets pass still faces the
//! full verifying interceptor immediately afterwards. So the worst a forged
//! token can achieve here is to be allowed through this layer and then
//! rejected by the next one. There is no path by which unverified claims grant
//! access.
//!
//! # What is denied
//!
//! The rule is REST's, read from the token by the same function
//! (`AccessTokenClaims::session_reference`: `sid`, else `jti` for a first-party
//! sign-in token):
//!
//! - a **user's** token whose session is gone, is somebody else's, or cannot be
//!   read: a datastore error **fails closed** here, as on REST;
//! - a **user's** token that names no session (the device grant): nothing could
//!   end it before its `exp`, and REST refuses it at every session-validated
//!   route;
//! - never a **machine** token (client credentials, service account): it names
//!   no session by design, and `middleware::tenant_admission` checks its
//!   principal on every call, strict mode or not.
//!
//! A request with no token, or one that does not decode, falls through to the
//! interceptor, which is stricter than this layer, not weaker.
//!
//! # Cost
//!
//! One session-validity check per request. With the session-validation cache
//! enabled (`AXIAM__AUTH__SESSION_VALIDATION_CACHE_TTL_SECS`) that is a hash
//! lookup on the hot path and a datastore read only on a miss; the cache
//! instance is the SAME one the REST path uses, so every REST-side
//! invalidation hook — logout, password change, MFA reset, refresh rotation —
//! already serves gRPC, and event-path revocation is immediate in strict mode
//! too. Without the cache it is one datastore read per request, which is
//! REST's un-cached profile and should be expected to measure like it.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use axiam_auth::config::AuthConfig;
use axiam_auth::token::{SubjectKind, decode_access_token};
use http::{Request, Response};
use tower::{Layer, Service};
use uuid::Uuid;

/// Async session-revocation check, implemented by the session repository.
///
/// Defined here (rather than reusing `axiam_api_rest::SessionValidator`) so
/// the gRPC crate does not depend on the REST crate for one trait. The
/// *implementation* handed in at the composition root is the same repository
/// instance, holding the same validation cache, so both transports observe the
/// same invalidations.
pub trait SessionRevocationCheck: Send + Sync + 'static {
    /// `true` when the session is still usable, and `user_id`'s: the session of
    /// anybody but the token's subject answers `false`, like a revoked one
    /// (H-041).
    ///
    /// Implementations MUST fail **closed**: a session that could not be read
    /// answers `false`. The caller cannot tell the two apart, and a "could not
    /// tell" that admitted would let a revoked session through whenever the
    /// datastore is unwell. The REST session check does the same.
    fn is_session_active(
        &self,
        tenant_id: Uuid,
        session_id: Uuid,
        user_id: Uuid,
    ) -> Pin<Box<dyn Future<Output = bool> + Send + '_>>;
}

impl<C: surrealdb::Connection> SessionRevocationCheck for axiam_db::SurrealSessionRepository<C> {
    fn is_session_active(
        &self,
        tenant_id: Uuid,
        session_id: Uuid,
        user_id: Uuid,
    ) -> Pin<Box<dyn Future<Output = bool> + Send + '_>> {
        Box::pin(async move {
            self.is_session_active_checked(tenant_id, session_id, user_id)
                .await
        })
    }
}

/// Builds the `UNAUTHENTICATED` response for a revoked session.
///
/// `UNAUTHENTICATED` and not `PERMISSION_DENIED`: the caller's *credential* is
/// no longer valid, which is exactly the case a client should respond to by
/// re-authenticating. `PERMISSION_DENIED` would tell a well-behaved client to
/// give up instead of refreshing.
fn revoked_response() -> Response<tonic::body::Body> {
    tonic::Status::unauthenticated("session revoked").into_http()
}

/// `tower::Layer` enforcing per-request session revocation on gRPC.
///
/// Only constructed when `AXIAM__GRPC__STRICT_REVOCATION=true`; when the flag
/// is off the layer is never built, so the default path carries no cost at
/// all — not even a branch.
#[derive(Clone)]
pub struct GrpcStrictRevocationLayer {
    checker: Arc<dyn SessionRevocationCheck>,
    auth_config: AuthConfig,
}

impl GrpcStrictRevocationLayer {
    /// Build the layer over the session repository that owns the validation
    /// cache. Pass the SAME instance the REST path uses — a second instance
    /// would have a second cache, and a cache the REST invalidation hooks do
    /// not reach is exactly the stale-allow this layer exists to prevent.
    pub fn new(checker: Arc<dyn SessionRevocationCheck>, auth_config: AuthConfig) -> Self {
        Self {
            checker,
            auth_config,
        }
    }
}

impl<S> Layer<S> for GrpcStrictRevocationLayer {
    type Service = GrpcStrictRevocationService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        GrpcStrictRevocationService {
            inner,
            checker: Arc::clone(&self.checker),
            auth_config: self.auth_config.clone(),
        }
    }
}

/// Inner service produced by [`GrpcStrictRevocationLayer`].
#[derive(Clone)]
pub struct GrpcStrictRevocationService<S> {
    inner: S,
    checker: Arc<dyn SessionRevocationCheck>,
    auth_config: AuthConfig,
}

/// What a request's bearer token says about its session.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum SessionRef {
    /// Nothing for this layer to decide: no readable token (the interceptor
    /// refuses that), or a machine token, which names no session and whose
    /// principal [`super::tenant_admission`] checks.
    NotApplicable,
    /// A user's token that names no usable session, so nothing could revoke it.
    Missing,
    /// The session a user's token names.
    Named {
        tenant_id: Uuid,
        session_id: Uuid,
        user_id: Uuid,
    },
}

/// Read [`SessionRef`] from a request, by the rule the REST extractor and
/// introspection share (`AccessTokenClaims::session_reference`): `sid`, else
/// `jti` for a first-party sign-in token.
pub(crate) fn session_ref_from_request<T>(
    req: &Request<T>,
    auth_config: &AuthConfig,
) -> SessionRef {
    let Some(claims) = req
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .and_then(|token| decode_access_token(token, auth_config).ok())
    else {
        return SessionRef::NotApplicable;
    };
    if claims.sub_kind != SubjectKind::User {
        return SessionRef::NotApplicable;
    }
    match (
        Uuid::parse_str(&claims.tenant_id),
        claims.session_reference().map(Uuid::parse_str),
        Uuid::parse_str(&claims.sub),
    ) {
        (Ok(tenant_id), Some(Ok(session_id)), Ok(user_id)) => SessionRef::Named {
            tenant_id,
            session_id,
            user_id,
        },
        _ => SessionRef::Missing,
    }
}

impl<S> Service<Request<tonic::body::Body>> for GrpcStrictRevocationService<S>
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
        // Standard clone-and-swap so the returned future owns a ready copy.
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);

        let session_ref = session_ref_from_request(&req, &self.auth_config);
        let checker = Arc::clone(&self.checker);

        Box::pin(async move {
            let live = match session_ref {
                SessionRef::NotApplicable => true,
                SessionRef::Missing => false,
                SessionRef::Named {
                    tenant_id,
                    session_id,
                    user_id,
                } => {
                    checker
                        .is_session_active(tenant_id, session_id, user_id)
                        .await
                }
            };
            if !live {
                tracing::debug!(
                    "grpc strict revocation: denying a user token whose session is gone, \
                     or that names none"
                );
                return Ok(revoked_response());
            }
            inner.call(req).await
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axiam_auth::token::{AUD_M2M, AUD_USER, AccessTokenSpec, issue_access_token};

    fn test_config() -> AuthConfig {
        AuthConfig {
            jwt_private_key_pem: "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEINvQFIZqeI5OX7TDEFKcYhLxO5R75FOv/nC4+o+HHPfM\n-----END PRIVATE KEY-----".into(), // nosemgrep: generic.secrets.security.detected-private-key
            jwt_public_key_pem: "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAcweT2rPwpUxadO56wIhW1XBoMF63aWOE2UMAVsRudhs=\n-----END PUBLIC KEY-----".into(),
            ..AuthConfig::default()
        }
    }

    fn req_with_auth(value: Option<&str>) -> Request<()> {
        let mut builder = Request::builder();
        if let Some(value) = value {
            builder = builder.header("authorization", value);
        }
        builder.body(()).unwrap()
    }

    #[test]
    fn extracts_the_tenant_and_session_from_a_valid_token() {
        let config = test_config();
        let user_id = Uuid::new_v4();
        let tenant_id = Uuid::new_v4();
        let session_id = Uuid::new_v4();

        let token = issue_access_token(
            user_id,
            tenant_id,
            Uuid::new_v4(),
            &[],
            &config,
            session_id.to_string(),
            AUD_USER,
        )
        .expect("issue token");

        let extracted =
            session_ref_from_request(&req_with_auth(Some(&format!("Bearer {token}"))), &config);

        assert_eq!(
            extracted,
            SessionRef::Named {
                tenant_id,
                session_id,
                user_id
            },
            "jti is the session id (D-15) and must be read as such"
        );
    }

    /// Every "cannot tell" case must be `NotApplicable` — i.e. fall through to the
    /// verifying interceptor rather than deny: only a token this layer can read
    /// is its to refuse.
    #[test]
    fn unreadable_credentials_fall_through_rather_than_denying() {
        let config = test_config();

        for (label, header) in [
            ("no authorization header", None),
            ("no Bearer prefix", Some("Basic abc")),
            ("garbage token", Some("Bearer not-a-jwt")),
            (
                "well-formed but unsigned-by-us",
                Some("Bearer eyJhbGciOiJub25lIn0.eyJzdWIiOiJ4In0."),
            ),
        ] {
            assert_eq!(
                session_ref_from_request(&req_with_auth(header), &config),
                SessionRef::NotApplicable,
                "{label}: must fall through to the interceptor, not be denied here"
            );
        }
    }

    /// A token whose `jti` is not a UUID names no session, so there is nothing
    /// to check — REST refuses it, and so does this layer.
    #[test]
    fn non_uuid_jti_names_no_session() {
        let config = test_config();
        let token = issue_access_token(
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
            &[],
            &config,
            "not-a-uuid".to_string(),
            AUD_USER,
        )
        .expect("issue token");

        assert_eq!(
            session_ref_from_request(&req_with_auth(Some(&format!("Bearer {token}"))), &config),
            SessionRef::Missing
        );
    }

    // -----------------------------------------------------------------
    // The layer itself
    //
    // The tests above cover `session_ref_from_request` — deciding WHICH
    // session a request names. They stop short of what the middleware then
    // DOES with that answer, which is the part that either denies a request or
    // does not. Both outcomes matter and neither was exercised: a layer that
    // never denied would leave revoked sessions working on this transport,
    // and one that denied too eagerly would break health and reflection,
    // which carry no credentials at all.
    // -----------------------------------------------------------------

    use std::sync::atomic::{AtomicUsize, Ordering};
    use tower::{Layer, Service};

    /// Answers one fixed verdict and records nothing else.
    struct Sessions(bool);

    impl SessionRevocationCheck for Sessions {
        fn is_session_active(
            &self,
            _tenant_id: Uuid,
            _session_id: Uuid,
            _user_id: Uuid,
        ) -> Pin<Box<dyn Future<Output = bool> + Send + '_>> {
            let active = self.0;
            Box::pin(async move { active })
        }
    }

    /// Counts the calls that actually reached the service behind the layer.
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
        session_id: Uuid,
    ) -> Request<tonic::body::Body> {
        let token = issue_access_token(
            Uuid::new_v4(),
            tenant_id,
            Uuid::new_v4(),
            &[],
            config,
            session_id.to_string(),
            AUD_USER,
        )
        .expect("issue token");
        Request::builder()
            .header("authorization", format!("Bearer {token}"))
            .body(tonic::body::Body::empty())
            .expect("request builds")
    }

    /// Drive one request through the layer, returning the response status and
    /// how many times the service behind it was reached.
    async fn through_the_layer(
        session_is_active: bool,
        req: Request<tonic::body::Body>,
        config: AuthConfig,
    ) -> (http::StatusCode, usize) {
        let reached = Arc::new(AtomicUsize::new(0));
        let layer = GrpcStrictRevocationLayer::new(Arc::new(Sessions(session_is_active)), config);
        let mut service = layer.layer(Downstream(Arc::clone(&reached)));
        let response = service
            .call(req)
            .await
            .expect("the downstream is infallible");
        (response.status(), reached.load(Ordering::SeqCst))
    }

    #[tokio::test]
    async fn a_request_whose_session_is_gone_is_denied_and_never_reaches_the_service() {
        // The point of the layer. Returning the refusal is not enough on its
        // own — the handler behind it must not run, or a revoked session still
        // has its side effects.
        let config = test_config();

        let (status, reached) = through_the_layer(
            false,
            bearer_request(&config, Uuid::new_v4(), Uuid::new_v4()),
            config.clone(),
        )
        .await;

        assert_eq!(
            status,
            tonic::Status::unauthenticated("session revoked")
                .into_http::<tonic::body::Body>()
                .status(),
            "a revoked session is refused as unauthenticated"
        );
        assert_eq!(reached, 0, "the handler behind the layer must not run");
    }

    #[tokio::test]
    async fn a_request_whose_session_is_live_passes_straight_through() {
        let config = test_config();

        let (status, reached) = through_the_layer(
            true,
            bearer_request(&config, Uuid::new_v4(), Uuid::new_v4()),
            config.clone(),
        )
        .await;

        assert_eq!(status, http::StatusCode::OK);
        assert_eq!(reached, 1);
    }

    #[tokio::test]
    async fn a_request_naming_no_session_is_passed_on_rather_than_denied() {
        // Health and reflection carry no credentials, and the verifying
        // interceptor — not this layer — is what refuses a call that needs
        // them. Denying here would take those endpoints down, which is the
        // failure mode the "fall through" rule exists to prevent.
        let config = test_config();

        let (status, reached) = through_the_layer(
            false, // even with every session revoked
            Request::builder()
                .body(tonic::body::Body::empty())
                .expect("request builds"),
            config,
        )
        .await;

        assert_eq!(status, http::StatusCode::OK);
        assert_eq!(
            reached, 1,
            "an unauthenticated call is not this layer's to refuse"
        );
    }

    // -----------------------------------------------------------------
    // Every kind of token (S1 gate F)
    // -----------------------------------------------------------------

    /// Exactly one live session, as the session repository answers it.
    struct OneSession(Uuid);

    impl SessionRevocationCheck for OneSession {
        fn is_session_active(
            &self,
            _tenant_id: Uuid,
            session_id: Uuid,
            _user_id: Uuid,
        ) -> Pin<Box<dyn Future<Output = bool> + Send + '_>> {
            let active = session_id == self.0;
            Box::pin(async move { active })
        }
    }

    /// Whether a call carrying `token` reaches the service while `live` is the
    /// only live session.
    async fn admitted(token: &str, live: Uuid) -> bool {
        let reached = Arc::new(AtomicUsize::new(0));
        let layer = GrpcStrictRevocationLayer::new(Arc::new(OneSession(live)), test_config());
        let request = Request::builder()
            .header("authorization", format!("Bearer {token}"))
            .body(tonic::body::Body::empty())
            .expect("request builds");
        layer
            .layer(Downstream(Arc::clone(&reached)))
            .call(request)
            .await
            .expect("the downstream is infallible");
        reached.load(Ordering::SeqCst) == 1
    }

    /// A user's token whose `jti` is minted for it alone, as every OAuth2 grant
    /// mints it; `session` is the session the grant ran in.
    fn grant_token(session: Option<Uuid>, client: Option<&str>) -> AccessTokenSpec {
        AccessTokenSpec::user(
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4().to_string(),
        )
        .client_id(client)
        .session(session)
    }

    #[tokio::test]
    async fn a_client_credentials_token_is_not_asked_for_a_session() {
        let token = axiam_auth::token::issue_client_credentials_token(
            "client-1",
            Uuid::new_v4(),
            Uuid::new_v4(),
            &[],
            &test_config(),
        )
        .unwrap();
        assert!(admitted(&token, Uuid::new_v4()).await);
    }

    #[tokio::test]
    async fn a_service_account_token_is_not_asked_for_a_session() {
        let spec = AccessTokenSpec::service_account(
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4().to_string(),
        );
        let token = spec.issue(&test_config()).unwrap();
        assert!(admitted(&token, Uuid::new_v4()).await);
    }

    /// The code grant (and its refresh) and the CIBA grant mint the same shape:
    /// the client in `client_id`, the session in `sid`.
    #[tokio::test]
    async fn a_code_grant_or_ciba_token_is_admitted_while_its_session_lives() {
        let session = Uuid::new_v4();
        let token = grant_token(Some(session), Some("client-1"))
            .issue(&test_config())
            .unwrap();
        assert!(admitted(&token, session).await);
        assert!(!admitted(&token, Uuid::new_v4()).await, "revoked session");
    }

    #[tokio::test]
    async fn an_exchanged_token_is_admitted_while_its_subjects_session_lives() {
        let session = Uuid::new_v4();
        let user = AccessTokenSpec::exchanged(
            &Uuid::new_v4().to_string(),
            SubjectKind::User,
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4().to_string(),
            AUD_USER,
        )
        .client_id(Some("client-1"))
        .session(Some(session))
        .issue(&test_config())
        .unwrap();
        assert!(admitted(&user, session).await);
        assert!(!admitted(&user, Uuid::new_v4()).await, "revoked session");

        let machine = AccessTokenSpec::exchanged(
            &Uuid::new_v4().to_string(),
            SubjectKind::ServiceAccount,
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4().to_string(),
            AUD_M2M,
        )
        .client_id(Some("client-1"))
        .issue(&test_config())
        .unwrap();
        assert!(admitted(&machine, Uuid::new_v4()).await);
    }

    /// A device-grant token is a user's and names no session. REST refuses it
    /// at every session-validated route, so strict mode does too: nothing could
    /// end it before its `exp`.
    #[tokio::test]
    async fn a_user_token_that_names_no_session_is_refused_as_on_rest() {
        let device = grant_token(None, Some("client-1"))
            .issue(&test_config())
            .unwrap();
        assert!(!admitted(&device, Uuid::new_v4()).await);

        // Nor one whose session identifier is not a session id.
        let unusable =
            AccessTokenSpec::user(Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4(), "not-a-uuid")
                .issue(&test_config())
                .unwrap();
        assert!(!admitted(&unusable, Uuid::new_v4()).await);
    }

    #[tokio::test]
    async fn a_sign_in_token_is_admitted_while_the_session_in_its_jti_lives() {
        let session = Uuid::new_v4();
        let token = AccessTokenSpec::user(
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
            session.to_string(),
        )
        .issue(&test_config())
        .unwrap();
        assert!(admitted(&token, session).await);
        assert!(!admitted(&token, Uuid::new_v4()).await, "revoked session");
    }
}
