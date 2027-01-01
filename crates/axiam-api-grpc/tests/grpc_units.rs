//! Unit tests for gRPC config, the auth interceptor, and the token service —
//! all driven in-process without binding a real server.

use axiam_api_grpc::GrpcConfig;
use axiam_api_grpc::middleware::auth::AuthInterceptor;
use axiam_api_grpc::proto::token_service_server::TokenService;
use axiam_api_grpc::proto::user_service_server::UserService;
use axiam_api_grpc::proto::{
    GetUserRequest, IntrospectTokenRequest, ValidateCredentialsRequest, ValidateTokenRequest,
};
use axiam_api_grpc::services::user::{BoxFuture, CredentialAuditSink, UserServiceAuthorizer};
use axiam_api_grpc::services::{TokenServiceImpl, UserServiceImpl};
use axiam_auth::config::AuthConfig;
use axiam_auth::token::{AUD_USER, ValidatedClaims, issue_access_token};
use axiam_core::error::{AxiamError, AxiamResult};
use axiam_core::models::audit::{ActorType, AuditOutcome, CreateAuditLogEntry};
use axiam_core::models::user::{CreateUser, UpdateUser, User, UserStatus};
use axiam_core::repository::{PaginatedResult, Pagination, UserRepository};
use chrono::Utc;
use std::sync::Arc;
use tonic::Request;
use tonic::service::Interceptor;
use uuid::Uuid;

const PRIV_PEM: &str = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEINvQFIZqeI5OX7TDEFKcYhLxO5R75FOv/nC4+o+HHPfM\n-----END PRIVATE KEY-----";
const PUB_PEM: &str = "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAcweT2rPwpUxadO56wIhW1XBoMF63aWOE2UMAVsRudhs=\n-----END PUBLIC KEY-----";

fn auth_config() -> AuthConfig {
    AuthConfig {
        jwt_private_key_pem: PRIV_PEM.into(),
        jwt_public_key_pem: PUB_PEM.into(),
        jwt_issuer: "axiam-test".into(),
        ..Default::default()
    }
}

/// B1 — the Argon2id gate `UserServiceImpl` acquires before verifying a
/// password. Sized from the same config knob production resolves
/// (`0` = auto → `min(available_parallelism, 4)`), so these tests exercise the
/// real acquire path rather than an always-available stub. A test that wants to
/// observe backpressure passes `Semaphore::new(0)` instead.
fn test_crypto_gate() -> std::sync::Arc<tokio::sync::Semaphore> {
    std::sync::Arc::new(tokio::sync::Semaphore::new(
        auth_config().resolved_max_concurrent_hashes(),
    ))
}

fn token_for(tenant_id: Uuid) -> String {
    issue_access_token(
        Uuid::new_v4(),
        tenant_id,
        Uuid::new_v4(),
        &["profile".to_string()],
        &auth_config(),
        Uuid::new_v4().to_string(),
        AUD_USER,
    )
    .unwrap()
}

fn claims_for(tenant_id: Uuid) -> ValidatedClaims {
    let token = token_for(tenant_id);
    axiam_auth::token::validate_access_token(&token, &auth_config()).unwrap()
}

/// A `TokenServiceImpl` whose account read finds an active user, so the
/// introspection tests below are about the token and not the account (#520).
fn token_service() -> TokenServiceImpl<MockUserRepo> {
    token_service_over(Arc::new(Answering(|| Ok(()))))
}

fn token_service_over(
    machines: Arc<dyn axiam_auth::machine::MachineAdmission>,
) -> TokenServiceImpl<MockUserRepo> {
    TokenServiceImpl::new(
        auth_config(),
        MockUserRepo {
            user: Some(active_user(Uuid::new_v4(), String::new())),
            ..Default::default()
        },
        machines,
    )
}

/// A machine-principal lookup that always gives the same answer.
struct Answering(fn() -> AxiamResult<()>);

impl axiam_auth::machine::MachineAdmission for Answering {
    fn admit<'a>(
        &'a self,
        _tenant_id: Uuid,
        _principal: axiam_auth::machine::TokenPrincipal<'a>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = AxiamResult<()>> + Send + 'a>> {
        Box::pin(std::future::ready((self.0)()))
    }
}

/// A **sender-constrained** token for `tenant_id` (X5.1).
///
/// `cnf` is whatever the caller passes, so one helper covers the certificate
/// half, the DPoP half and the both-at-once case.
fn bound_token_for(tenant_id: Uuid, cnf: axiam_auth::token::CnfClaim) -> String {
    axiam_auth::token::issue_access_token_bound(
        Uuid::new_v4(),
        tenant_id,
        Uuid::new_v4(),
        &[],
        &auth_config(),
        Uuid::new_v4().to_string(),
        AUD_USER,
        Some(cnf),
    )
    .unwrap()
}

/// A thumbprint of the right shape (43 base64url chars).
const TP: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const JKT: &str = "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I";

// ---------------------------------------------------------------------------
// GrpcConfig
// ---------------------------------------------------------------------------

#[test]
fn grpc_config_default() {
    let c = GrpcConfig::default();
    assert_eq!(c.host, "127.0.0.1");
    assert_eq!(c.port, 50051);
    assert_eq!(c.grpc_authz_per_sec, 100);
}

#[test]
fn grpc_config_bind_address_parses() {
    let c = GrpcConfig::default();
    let addr = c.bind_address();
    assert_eq!(addr.port(), 50051);
    assert!(addr.ip().is_loopback());
}

#[test]
#[should_panic(expected = "invalid gRPC bind address")]
fn grpc_config_bind_address_panics_on_bad_host() {
    let c = GrpcConfig {
        host: "not a host".into(),
        port: 1,
        grpc_authz_per_sec: 1,
        ..GrpcConfig::default()
    };
    let _ = c.bind_address();
}

// ---------------------------------------------------------------------------
// AuthInterceptor
// ---------------------------------------------------------------------------

#[test]
fn interceptor_accepts_valid_bearer_token() {
    let tenant = Uuid::new_v4();
    let token = token_for(tenant);
    let mut interceptor = AuthInterceptor::new(auth_config());
    let mut req = Request::new(());
    req.metadata_mut()
        .insert("authorization", format!("Bearer {token}").parse().unwrap());
    let out = interceptor.call(req).expect("valid token accepted");
    assert!(out.extensions().get::<ValidatedClaims>().is_some());
}

#[test]
fn interceptor_rejects_missing_header() {
    let mut interceptor = AuthInterceptor::new(auth_config());
    let err = interceptor.call(Request::new(())).unwrap_err();
    assert_eq!(err.code(), tonic::Code::Unauthenticated);
}

#[test]
fn interceptor_rejects_invalid_token() {
    let mut interceptor = AuthInterceptor::new(auth_config());
    let mut req = Request::new(());
    req.metadata_mut()
        .insert("authorization", "Bearer not-a-jwt".parse().unwrap());
    let err = interceptor.call(req).unwrap_err();
    assert_eq!(err.code(), tonic::Code::Unauthenticated);
}

// ---------------------------------------------------------------------------
// AuthInterceptor — X5.1 sender-constrained tokens
// ---------------------------------------------------------------------------

/// **The positive regression test.** A token with no `cnf` — every token AXIAM
/// issued before X5.1 — must pass the interceptor with no certificate and no
/// proof, exactly as it always did.
///
/// This is the one the whole design turns on: the likeliest way to break gRPC
/// binding enforcement is to start demanding evidence from every caller, which
/// would break every existing mesh deployment at once.
#[test]
fn an_unbound_token_is_accepted_with_no_evidence() {
    let tenant = Uuid::new_v4();
    let mut interceptor = AuthInterceptor::new(auth_config());
    let mut req = Request::new(());
    req.metadata_mut().insert(
        "authorization",
        format!("Bearer {}", token_for(tenant)).parse().unwrap(),
    );
    let out = interceptor
        .call(req)
        .expect("an unbound token must still pass");
    assert!(out.extensions().get::<ValidatedClaims>().is_some());
}

/// A certificate-bound token presented over a connection with no peer
/// certificate — which is what an in-process `Request::new(())` has — must be
/// **refused**, not accepted as a bearer token. Before X5.1's gRPC half it was
/// accepted, which made the binding decorative for the whole mesh.
#[test]
fn a_certificate_bound_token_without_a_peer_certificate_is_refused() {
    let tenant = Uuid::new_v4();
    let mut interceptor = AuthInterceptor::new(auth_config());
    let mut req = Request::new(());
    let token = bound_token_for(
        tenant,
        axiam_auth::token::CnfClaim::from_certificate_thumbprint(TP),
    );
    req.metadata_mut()
        .insert("authorization", format!("Bearer {token}").parse().unwrap());
    let err = interceptor.call(req).unwrap_err();
    assert_eq!(err.code(), tonic::Code::Unauthenticated);
}

/// A DPoP-bound token is refused on this transport **by design**, and the
/// reason is worth pinning: a tonic interceptor runs on `Request<()>` and sees
/// neither the HTTP method nor the URI, so it cannot check a proof's
/// `htm`/`htu`. Verifying a proof without them would accept one captured from
/// any other endpoint — worse than not verifying at all.
///
/// Rule 9's rule is "reject when you cannot verify", and this is what that
/// looks like on a transport that genuinely cannot.
#[test]
fn a_dpop_bound_token_is_refused_because_this_transport_cannot_check_a_proof() {
    let tenant = Uuid::new_v4();
    let mut interceptor = AuthInterceptor::new(auth_config());
    let mut req = Request::new(());
    let token = bound_token_for(
        tenant,
        axiam_auth::token::CnfClaim::from_dpop_thumbprint(JKT),
    );
    req.metadata_mut()
        .insert("authorization", format!("Bearer {token}").parse().unwrap());
    let err = interceptor.call(req).unwrap_err();
    assert_eq!(err.code(), tonic::Code::Unauthenticated);
}

/// Every refusal reports the same message as an ordinary bad token, so a caller
/// cannot learn from the wire whether the token they hold is bound — which is
/// a fact about a credential they have not proved they may use.
#[test]
fn a_binding_refusal_is_indistinguishable_from_an_invalid_token() {
    let tenant = Uuid::new_v4();
    let mut interceptor = AuthInterceptor::new(auth_config());

    let mut bound = Request::new(());
    let token = bound_token_for(
        tenant,
        axiam_auth::token::CnfClaim::from_certificate_thumbprint(TP),
    );
    bound
        .metadata_mut()
        .insert("authorization", format!("Bearer {token}").parse().unwrap());

    let mut garbage = Request::new(());
    garbage
        .metadata_mut()
        .insert("authorization", "Bearer not-a-token".parse().unwrap());

    assert_eq!(
        interceptor.call(bound).unwrap_err().message(),
        interceptor.call(garbage).unwrap_err().message()
    );
}

#[test]
fn interceptor_rejects_header_without_bearer_prefix() {
    let mut interceptor = AuthInterceptor::new(auth_config());
    let mut req = Request::new(());
    req.metadata_mut()
        .insert("authorization", "Basic abc".parse().unwrap());
    let err = interceptor.call(req).unwrap_err();
    assert_eq!(err.code(), tonic::Code::Unauthenticated);
}

// ---------------------------------------------------------------------------
// TokenServiceImpl::validate_token
// ---------------------------------------------------------------------------

use axiam_test_support::test_password;

#[tokio::test]
async fn validate_token_valid_same_tenant() {
    let tenant = Uuid::new_v4();
    let svc = token_service();
    let token = token_for(tenant);
    let mut req = Request::new(ValidateTokenRequest {
        access_token: token,
    });
    req.extensions_mut().insert(claims_for(tenant));
    let resp = svc.validate_token(req).await.unwrap().into_inner();
    assert!(resp.valid);
    assert_eq!(resp.tenant_id, tenant.to_string());
}

#[tokio::test]
async fn validate_token_missing_claims_is_unauthenticated() {
    let svc = token_service();
    let req = Request::new(ValidateTokenRequest {
        access_token: token_for(Uuid::new_v4()),
    });
    let err = svc.validate_token(req).await.unwrap_err();
    assert_eq!(err.code(), tonic::Code::Unauthenticated);
}

// ---------------------------------------------------------------------------
// TokenService — X5.1 / X2 / X4 response parity with REST introspection
// ---------------------------------------------------------------------------

/// The defect this whole gRPC pass exists to close: introspecting a bound token
/// over gRPC used to answer `active: true` with **no way to tell it was bound**.
/// A mesh resource server had no choice but to treat it as a bearer token —
/// which is exactly what contract §10.1 rule 9 forbids, and rule 9 detail 4
/// says local-verifying and introspecting SDKs must not disagree.
#[tokio::test]
async fn introspection_surfaces_the_confirmation_claim() {
    let tenant = Uuid::new_v4();
    let svc = token_service();
    let token = bound_token_for(
        tenant,
        axiam_auth::token::CnfClaim::from_certificate_thumbprint(TP),
    );
    let mut req = Request::new(IntrospectTokenRequest {
        access_token: token,
    });
    req.extensions_mut().insert(claims_for(tenant));

    let resp = svc.introspect_token(req).await.unwrap().into_inner();
    assert!(resp.active);
    let cnf = resp
        .cnf
        .expect("a bound token must report its confirmation");
    assert_eq!(cnf.x5t_s256, TP);
    assert!(cnf.jkt.is_empty());
    // RFC 8705 leaves a certificate-bound token a bearer token at the HTTP
    // layer; only DPoP changes the scheme.
    assert_eq!(resp.token_type, "Bearer");
}

/// A DPoP-bound token additionally changes `token_type`, which is the signal a
/// consumer that never looks at `cnf` will still trip over.
#[tokio::test]
async fn a_dpop_bound_token_reports_its_key_and_token_type() {
    let tenant = Uuid::new_v4();
    let svc = token_service();
    let token = bound_token_for(
        tenant,
        axiam_auth::token::CnfClaim::from_dpop_thumbprint(JKT),
    );
    let mut req = Request::new(IntrospectTokenRequest {
        access_token: token,
    });
    req.extensions_mut().insert(claims_for(tenant));

    let resp = svc.introspect_token(req).await.unwrap().into_inner();
    assert!(resp.active);
    assert_eq!(resp.cnf.unwrap().jkt, JKT);
    assert_eq!(resp.token_type, "DPoP");
}

/// `ValidateToken` carries it too. It is the coarser call, so it is the one a
/// caller is most likely to use and least likely to inspect — which is why the
/// confirmation is on it rather than only on introspection.
#[tokio::test]
async fn validate_token_reports_the_confirmation_too() {
    let tenant = Uuid::new_v4();
    let svc = token_service();
    let token = bound_token_for(
        tenant,
        axiam_auth::token::CnfClaim::from_dpop_thumbprint(JKT),
    );
    let mut req = Request::new(ValidateTokenRequest {
        access_token: token,
    });
    req.extensions_mut().insert(claims_for(tenant));

    let resp = svc.validate_token(req).await.unwrap().into_inner();
    assert!(resp.valid, "the signature and expiry are genuinely fine");
    assert_eq!(resp.cnf.unwrap().jkt, JKT);
    assert_eq!(resp.token_type, "DPoP");
}

/// An **unbound** token must carry no confirmation at all, and must report
/// `Bearer` — byte-compatible with what a pre-X5.1 consumer expects.
#[tokio::test]
async fn an_unbound_token_reports_no_confirmation() {
    let tenant = Uuid::new_v4();
    let svc = token_service();
    let mut req = Request::new(IntrospectTokenRequest {
        access_token: token_for(tenant),
    });
    req.extensions_mut().insert(claims_for(tenant));

    let resp = svc.introspect_token(req).await.unwrap().into_inner();
    assert!(resp.active);
    assert!(resp.cnf.is_none(), "an unbound token names no confirmation");
    assert_eq!(resp.token_type, "Bearer");
    assert!(resp.permissions.is_empty());
    assert!(resp.ext_exchange_iss.is_empty());
}

/// G-D (#819): an exchanged token names the exchanging client in RFC 9068's
/// `client_id`, and gRPC introspection reports it, as REST does. Before #819
/// a user-subject token reported an empty `client_id` here whatever it carried.
#[tokio::test]
async fn introspection_reports_an_exchanged_tokens_client_id() {
    let tenant = Uuid::new_v4();
    let svc = token_service();
    let token = axiam_auth::token::issue_exchanged_token(
        &Uuid::new_v4().to_string(),
        axiam_auth::token::SubjectKind::User,
        tenant,
        Uuid::new_v4(),
        &["profile".to_string()],
        &auth_config(),
        Uuid::new_v4().to_string(),
        AUD_USER,
        Utc::now().timestamp() + 60,
        None,
        None,
        None,
        "oa_exchanger",
    )
    .unwrap();
    let mut req = Request::new(IntrospectTokenRequest {
        access_token: token,
    });
    req.extensions_mut().insert(claims_for(tenant));

    let resp = svc.introspect_token(req).await.unwrap().into_inner();
    assert!(resp.active);
    assert_eq!(resp.client_id, "oa_exchanger");
}

/// An inactive response discloses nothing — including whether the token that
/// failed was bound. Otherwise the SEC-068 cross-tenant guard would leak
/// through the new fields it does not know about.
#[tokio::test]
async fn an_inactive_response_discloses_no_new_fields() {
    let caller_tenant = Uuid::new_v4();
    let other_tenant = Uuid::new_v4();
    let svc = token_service();
    let token = bound_token_for(
        other_tenant,
        axiam_auth::token::CnfClaim::from_certificate_thumbprint(TP),
    );
    let mut req = Request::new(IntrospectTokenRequest {
        access_token: token,
    });
    req.extensions_mut().insert(claims_for(caller_tenant));

    let resp = svc.introspect_token(req).await.unwrap().into_inner();
    assert!(!resp.active);
    assert!(resp.cnf.is_none());
    assert!(resp.token_type.is_empty());
    assert!(resp.scope.is_empty());
    assert!(resp.client_id.is_empty());
    assert!(resp.permissions.is_empty());
    assert!(resp.ext_exchange_iss.is_empty());
}

#[tokio::test]
async fn validate_token_cross_tenant_reports_invalid() {
    let caller_tenant = Uuid::new_v4();
    let other_tenant = Uuid::new_v4();
    let svc = token_service();
    // Token belongs to other_tenant, but caller is caller_tenant.
    let mut req = Request::new(ValidateTokenRequest {
        access_token: token_for(other_tenant),
    });
    req.extensions_mut().insert(claims_for(caller_tenant));
    let resp = svc.validate_token(req).await.unwrap().into_inner();
    assert!(!resp.valid);
    assert!(resp.tenant_id.is_empty());
}

#[tokio::test]
async fn validate_token_garbage_reports_invalid() {
    let tenant = Uuid::new_v4();
    let svc = token_service();
    let mut req = Request::new(ValidateTokenRequest {
        access_token: "garbage".into(),
    });
    req.extensions_mut().insert(claims_for(tenant));
    let resp = svc.validate_token(req).await.unwrap().into_inner();
    assert!(!resp.valid);
}

// ---------------------------------------------------------------------------
// TokenServiceImpl::introspect_token
// ---------------------------------------------------------------------------

#[tokio::test]
async fn introspect_token_active_same_tenant() {
    let tenant = Uuid::new_v4();
    let svc = token_service();
    let mut req = Request::new(IntrospectTokenRequest {
        access_token: token_for(tenant),
    });
    req.extensions_mut().insert(claims_for(tenant));
    let resp = svc.introspect_token(req).await.unwrap().into_inner();
    assert!(resp.active);
    assert_eq!(resp.tenant_id, tenant.to_string());
    assert!(!resp.jti.is_empty());
}

#[tokio::test]
async fn introspect_token_missing_claims_is_unauthenticated() {
    let svc = token_service();
    let req = Request::new(IntrospectTokenRequest {
        access_token: token_for(Uuid::new_v4()),
    });
    let err = svc.introspect_token(req).await.unwrap_err();
    assert_eq!(err.code(), tonic::Code::Unauthenticated);
}

#[tokio::test]
async fn introspect_token_cross_tenant_reports_inactive() {
    let svc = token_service();
    let mut req = Request::new(IntrospectTokenRequest {
        access_token: token_for(Uuid::new_v4()),
    });
    req.extensions_mut().insert(claims_for(Uuid::new_v4()));
    let resp = svc.introspect_token(req).await.unwrap().into_inner();
    assert!(!resp.active);
}

#[tokio::test]
async fn introspect_token_garbage_reports_inactive() {
    let tenant = Uuid::new_v4();
    let svc = token_service();
    let mut req = Request::new(IntrospectTokenRequest {
        access_token: "garbage".into(),
    });
    req.extensions_mut().insert(claims_for(tenant));
    let resp = svc.introspect_token(req).await.unwrap().into_inner();
    assert!(!resp.active);
}

/// #520, P23W1-12 — `IntrospectToken` re-reads the account a user token
/// names: a locked, inactive, anonymized or deleted account, or a subject that
/// no longer exists, makes the token inactive at once (and discloses none of
/// its claims). A pending account is not suspended, and `ValidateToken` stays
/// the read-free local check.
#[tokio::test]
async fn p23w1_12_introspection_reports_a_suspended_accounts_token_inactive() {
    let tenant = Uuid::new_v4();
    let with_status = |status: Option<UserStatus>| {
        TokenServiceImpl::new(
            auth_config(),
            MockUserRepo {
                user: status.map(|status| User {
                    status,
                    ..active_user(tenant, String::new())
                }),
                ..Default::default()
            },
            Arc::new(Answering(|| Ok(()))),
        )
    };
    for (status, active) in [
        (Some(UserStatus::Active), true),
        (Some(UserStatus::PendingVerification), true),
        (Some(UserStatus::Locked), false),
        (Some(UserStatus::Inactive), false),
        (Some(UserStatus::Anonymized), false),
        (Some(UserStatus::Deleted), false),
        (None, false),
    ] {
        let svc = with_status(status.clone());
        let mut req = Request::new(IntrospectTokenRequest {
            access_token: token_for(tenant),
        });
        req.extensions_mut().insert(claims_for(tenant));
        let resp = svc.introspect_token(req).await.unwrap().into_inner();
        assert_eq!(resp.active, active, "{status:?}");
        if !active {
            assert!(resp.sub.is_empty() && resp.jti.is_empty(), "{status:?}");
        }

        let mut req = Request::new(ValidateTokenRequest {
            access_token: token_for(tenant),
        });
        req.extensions_mut().insert(claims_for(tenant));
        let resp = svc.validate_token(req).await.unwrap().into_inner();
        assert!(resp.valid, "ValidateToken reads no account: {status:?}");
    }
}

// ---------------------------------------------------------------------------
// UserServiceImpl
// ---------------------------------------------------------------------------

#[derive(Clone, Default)]
struct MockUserRepo {
    user: Option<User>,
    /// The verified and the upgraded hash of each upgrade (CA-02).
    upgrades: Arc<std::sync::Mutex<Vec<(String, String)>>>,
}

fn active_user(tenant: Uuid, password_hash: String) -> User {
    User {
        id: Uuid::new_v4(),
        tenant_id: tenant,
        username: "alice".into(),
        email: "alice@example.com".into(),
        password_hash,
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
    }
}

impl UserRepository for MockUserRepo {
    async fn upgrade_password_hash(
        &self,
        _t: Uuid,
        _u: Uuid,
        verified: &str,
        upgraded: &str,
    ) -> AxiamResult<bool> {
        self.upgrades
            .lock()
            .unwrap()
            .push((verified.into(), upgraded.into()));
        Ok(true)
    }
    async fn create(&self, _i: CreateUser) -> AxiamResult<User> {
        unimplemented!()
    }
    async fn get_by_id(&self, _t: Uuid, _i: Uuid) -> AxiamResult<User> {
        self.user.clone().ok_or(AxiamError::NotFound {
            entity: "user".into(),
            id: "x".into(),
        })
    }
    async fn get_by_username(&self, _t: Uuid, _u: &str) -> AxiamResult<User> {
        self.user.clone().ok_or(AxiamError::NotFound {
            entity: "user".into(),
            id: "x".into(),
        })
    }
    async fn get_by_email(&self, _t: Uuid, _e: &str) -> AxiamResult<User> {
        Err(AxiamError::NotFound {
            entity: "user".into(),
            id: "x".into(),
        })
    }
    async fn update(&self, _t: Uuid, _i: Uuid, _u: UpdateUser) -> AxiamResult<User> {
        unimplemented!()
    }
    async fn delete(&self, _t: Uuid, _i: Uuid) -> AxiamResult<()> {
        unimplemented!()
    }
    async fn update_totp_step(&self, _t: Uuid, _i: Uuid, _s: u64) -> AxiamResult<bool> {
        unimplemented!()
    }
    async fn list(&self, _t: Uuid, _p: Pagination) -> AxiamResult<PaginatedResult<User>> {
        unimplemented!()
    }
    async fn increment_failed_logins(
        &self,
        _t: Uuid,
        _u: Uuid,
        _lt: u32,
        _b: i64,
        _bm: f64,
        _m: i64,
    ) -> AxiamResult<()> {
        Ok(())
    }
    async fn anonymize_user(&self, _t: Uuid, _u: Uuid, _e: &str, _p: &str) -> AxiamResult<()> {
        unimplemented!()
    }
}

#[tokio::test]
async fn get_user_missing_claims_unauthenticated() {
    let svc = user_service(MockUserRepo::default(), auth_config(), test_crypto_gate());
    let req = Request::new(GetUserRequest {
        tenant_id: Uuid::new_v4().to_string(),
        user_id: Uuid::new_v4().to_string(),
    });
    let err = svc.get_user(req).await.unwrap_err();
    assert_eq!(err.code(), tonic::Code::Unauthenticated);
}

#[tokio::test]
async fn get_user_tenant_mismatch_permission_denied() {
    let svc = user_service(MockUserRepo::default(), auth_config(), test_crypto_gate());
    let mut req = Request::new(GetUserRequest {
        tenant_id: Uuid::new_v4().to_string(),
        user_id: Uuid::new_v4().to_string(),
    });
    req.extensions_mut().insert(claims_for(Uuid::new_v4()));
    let err = svc.get_user(req).await.unwrap_err();
    assert_eq!(err.code(), tonic::Code::PermissionDenied);
}

/// SA-12 (N4): this test used to pin the defect — a token for a random
/// subject holding no grant read alice's record. Reading another user's
/// record now needs `users:get`, exactly as REST's `GET /users/{id}` does.
#[tokio::test]
async fn get_user_of_another_user_without_users_get_is_denied() {
    let tenant = Uuid::new_v4();
    let user = active_user(tenant, "hash".into());
    let authz = Arc::new(ScriptedAuthorizer::denying());
    let svc = UserServiceImpl::with_static_lockout_policy(
        MockUserRepo {
            user: Some(user.clone()),
            ..Default::default()
        },
        auth_config(),
        test_crypto_gate(),
        authz.clone(),
        Arc::new(RecordingAudit::default()),
    );
    let mut req = Request::new(GetUserRequest {
        tenant_id: tenant.to_string(),
        user_id: user.id.to_string(),
    });
    // `claims_for` mints a token for a fresh random subject, never alice.
    req.extensions_mut().insert(claims_for(tenant));
    let err = svc.get_user(req).await.unwrap_err();
    assert_eq!(err.code(), tonic::Code::PermissionDenied);
    assert_eq!(authz.asked(), ["users:get"]);
}

/// The self-read exemption (REST's `is_own_resource`): a subject reads its
/// own record without the authorizer being asked at all.
#[tokio::test]
async fn get_user_success() {
    let tenant = Uuid::new_v4();
    let user = active_user(tenant, "hash".into());
    let authz = Arc::new(ScriptedAuthorizer::denying());
    let svc = UserServiceImpl::with_static_lockout_policy(
        MockUserRepo {
            user: Some(user.clone()),
            ..Default::default()
        },
        auth_config(),
        test_crypto_gate(),
        authz.clone(),
        Arc::new(RecordingAudit::default()),
    );
    let mut req = Request::new(GetUserRequest {
        tenant_id: tenant.to_string(),
        user_id: user.id.to_string(),
    });
    req.extensions_mut()
        .insert(user_claims_for(tenant, user.id));
    let resp = svc.get_user(req).await.unwrap().into_inner();
    assert_eq!(resp.username, "alice");
    assert_eq!(resp.status, "active");
    assert!(authz.asked().is_empty(), "a self-read needs no grant");
}

/// With `users:get`, another user's record is answered.
#[tokio::test]
async fn get_user_of_another_user_with_users_get_is_allowed() {
    let tenant = Uuid::new_v4();
    let user = active_user(tenant, "hash".into());
    let authz = Arc::new(ScriptedAuthorizer::allowing());
    let svc = UserServiceImpl::with_static_lockout_policy(
        MockUserRepo {
            user: Some(user.clone()),
            ..Default::default()
        },
        auth_config(),
        test_crypto_gate(),
        authz.clone(),
        Arc::new(RecordingAudit::default()),
    );
    let mut req = Request::new(GetUserRequest {
        tenant_id: tenant.to_string(),
        user_id: user.id.to_string(),
    });
    req.extensions_mut().insert(claims_for(tenant));
    let resp = svc.get_user(req).await.unwrap().into_inner();
    assert_eq!(resp.username, "alice");
    assert_eq!(authz.asked(), ["users:get"]);
}

#[tokio::test]
async fn get_user_not_found() {
    let tenant = Uuid::new_v4();
    let svc = user_service(MockUserRepo::default(), auth_config(), test_crypto_gate());
    let mut req = Request::new(GetUserRequest {
        tenant_id: tenant.to_string(),
        user_id: Uuid::new_v4().to_string(),
    });
    req.extensions_mut().insert(claims_for(tenant));
    let err = svc.get_user(req).await.unwrap_err();
    assert_eq!(err.code(), tonic::Code::NotFound);
}

#[tokio::test]
async fn get_user_invalid_uuid_argument() {
    let tenant = Uuid::new_v4();
    let svc = user_service(MockUserRepo::default(), auth_config(), test_crypto_gate());
    let mut req = Request::new(GetUserRequest {
        tenant_id: "not-a-uuid".into(),
        user_id: Uuid::new_v4().to_string(),
    });
    req.extensions_mut().insert(claims_for(tenant));
    let err = svc.get_user(req).await.unwrap_err();
    assert_eq!(err.code(), tonic::Code::InvalidArgument);
}

#[tokio::test]
async fn validate_credentials_success() {
    let tenant = Uuid::new_v4();
    let hash = axiam_auth::password::hash_password(&test_password(), None).unwrap();
    let user = active_user(tenant, hash);
    let svc = user_service(
        MockUserRepo {
            user: Some(user.clone()),
            ..Default::default()
        },
        auth_config(),
        test_crypto_gate(),
    );
    let mut req = Request::new(ValidateCredentialsRequest {
        tenant_id: tenant.to_string(),
        username_or_email: "alice".into(),
        password: test_password(),
    });
    req.extensions_mut().insert(m2m_claims_for(tenant));
    let resp = svc.validate_credentials(req).await.unwrap().into_inner();
    assert!(resp.valid);
    assert_eq!(resp.user_id, user.id.to_string());
}

#[tokio::test]
async fn validate_credentials_wrong_password_records_failure() {
    let tenant = Uuid::new_v4();
    let hash = axiam_auth::password::hash_password(&test_password(), None).unwrap();
    let user = active_user(tenant, hash);
    let svc = user_service(
        MockUserRepo {
            user: Some(user),
            ..Default::default()
        },
        auth_config(),
        test_crypto_gate(),
    );
    let mut req = Request::new(ValidateCredentialsRequest {
        tenant_id: tenant.to_string(),
        username_or_email: "alice".into(),
        password: "wrong".into(),
    });
    req.extensions_mut().insert(m2m_claims_for(tenant));
    let resp = svc.validate_credentials(req).await.unwrap().into_inner();
    assert!(!resp.valid);
}

/// G-3 (T23.3.2): a directory account's password is its directory's to
/// check. Even with a usable local hash and the matching password, the RPC
/// answers `valid: false` — never a fallback to the local hash.
#[tokio::test]
async fn validate_credentials_refuses_a_directory_account() {
    let tenant = Uuid::new_v4();
    let hash = axiam_auth::password::hash_password(&test_password(), None).unwrap();
    let mut user = active_user(tenant, hash);
    user.directory_external_id = Some("6f9619ff-8b86-d011-b42d-00c04fc964ff".into());
    let svc = user_service(
        MockUserRepo {
            user: Some(user),
            ..Default::default()
        },
        auth_config(),
        test_crypto_gate(),
    );
    let mut req = Request::new(ValidateCredentialsRequest {
        tenant_id: tenant.to_string(),
        username_or_email: "alice".into(),
        password: test_password(),
    });
    req.extensions_mut().insert(m2m_claims_for(tenant));
    let resp = svc.validate_credentials(req).await.unwrap().into_inner();
    assert!(
        !resp.valid,
        "a directory account must not validate against a local hash"
    );
    assert!(resp.user_id.is_empty());
}

#[tokio::test]
async fn validate_credentials_unknown_user_is_invalid() {
    let tenant = Uuid::new_v4();
    let svc = user_service(MockUserRepo::default(), auth_config(), test_crypto_gate());
    let mut req = Request::new(ValidateCredentialsRequest {
        tenant_id: tenant.to_string(),
        username_or_email: "ghost".into(),
        password: "x".into(),
    });
    req.extensions_mut().insert(m2m_claims_for(tenant));
    let resp = svc.validate_credentials(req).await.unwrap().into_inner();
    assert!(!resp.valid);
}

#[tokio::test]
async fn validate_credentials_tenant_mismatch_denied() {
    let svc = user_service(MockUserRepo::default(), auth_config(), test_crypto_gate());
    let mut req = Request::new(ValidateCredentialsRequest {
        tenant_id: Uuid::new_v4().to_string(),
        username_or_email: "alice".into(),
        password: "x".into(),
    });
    req.extensions_mut().insert(m2m_claims_for(Uuid::new_v4()));
    let err = svc.validate_credentials(req).await.unwrap_err();
    assert_eq!(err.code(), tonic::Code::PermissionDenied);
}

#[tokio::test]
async fn validate_credentials_inactive_user_is_invalid() {
    let tenant = Uuid::new_v4();
    let hash = axiam_auth::password::hash_password(&test_password(), None).unwrap();
    let mut user = active_user(tenant, hash);
    user.status = UserStatus::Inactive;
    let svc = user_service(
        MockUserRepo {
            user: Some(user),
            ..Default::default()
        },
        auth_config(),
        test_crypto_gate(),
    );
    let mut req = Request::new(ValidateCredentialsRequest {
        tenant_id: tenant.to_string(),
        username_or_email: "alice".into(),
        password: test_password(),
    });
    req.extensions_mut().insert(m2m_claims_for(tenant));
    let resp = svc.validate_credentials(req).await.unwrap().into_inner();
    assert!(!resp.valid);
}

/// User repository whose behaviour is scripted per-test to exercise the
/// service's error branches (internal DB errors, failed-login accounting).
#[derive(Clone, Default)]
struct ScriptedUserRepo {
    user: Option<User>,
    fail_get_by_id: bool,
    fail_increment: bool,
}

impl UserRepository for ScriptedUserRepo {
    async fn create(&self, _i: CreateUser) -> AxiamResult<User> {
        unimplemented!()
    }
    async fn get_by_id(&self, _t: Uuid, _i: Uuid) -> AxiamResult<User> {
        if self.fail_get_by_id {
            return Err(AxiamError::Internal("db unavailable".into()));
        }
        self.user.clone().ok_or(AxiamError::NotFound {
            entity: "user".into(),
            id: "x".into(),
        })
    }
    async fn get_by_username(&self, _t: Uuid, _u: &str) -> AxiamResult<User> {
        self.user.clone().ok_or(AxiamError::NotFound {
            entity: "user".into(),
            id: "x".into(),
        })
    }
    async fn get_by_email(&self, _t: Uuid, _e: &str) -> AxiamResult<User> {
        Err(AxiamError::NotFound {
            entity: "user".into(),
            id: "x".into(),
        })
    }
    async fn update(&self, _t: Uuid, _i: Uuid, _u: UpdateUser) -> AxiamResult<User> {
        unimplemented!()
    }
    async fn delete(&self, _t: Uuid, _i: Uuid) -> AxiamResult<()> {
        unimplemented!()
    }
    async fn update_totp_step(&self, _t: Uuid, _i: Uuid, _s: u64) -> AxiamResult<bool> {
        unimplemented!()
    }
    async fn list(&self, _t: Uuid, _p: Pagination) -> AxiamResult<PaginatedResult<User>> {
        unimplemented!()
    }
    async fn increment_failed_logins(
        &self,
        _t: Uuid,
        _u: Uuid,
        _lt: u32,
        _b: i64,
        _bm: f64,
        _m: i64,
    ) -> AxiamResult<()> {
        if self.fail_increment {
            return Err(AxiamError::Internal("increment failed".into()));
        }
        Ok(())
    }
    async fn anonymize_user(&self, _t: Uuid, _u: Uuid, _e: &str, _p: &str) -> AxiamResult<()> {
        unimplemented!()
    }
}

/// `get_user` maps a non-Active status to its wire string for every variant
/// (covers each arm of `status_to_string`).
#[tokio::test]
async fn get_user_renders_all_status_variants() {
    let tenant = Uuid::new_v4();
    for (status, expected) in [
        (UserStatus::Inactive, "inactive"),
        (UserStatus::Locked, "locked"),
        (UserStatus::PendingVerification, "pending_verification"),
        (UserStatus::Anonymized, "anonymized"),
    ] {
        let mut user = active_user(tenant, "hash".into());
        user.status = status;
        let svc = user_service(
            MockUserRepo {
                user: Some(user.clone()),
                ..Default::default()
            },
            auth_config(),
            test_crypto_gate(),
        );
        let mut req = Request::new(GetUserRequest {
            tenant_id: tenant.to_string(),
            user_id: user.id.to_string(),
        });
        req.extensions_mut().insert(claims_for(tenant));
        let resp = svc.get_user(req).await.unwrap().into_inner();
        assert_eq!(resp.status, expected);
    }
}

/// A non-`NotFound` repository error from `get_by_id` maps to `INTERNAL`.
#[tokio::test]
async fn get_user_internal_error_maps_to_internal() {
    let tenant = Uuid::new_v4();
    let svc = user_service(
        ScriptedUserRepo {
            fail_get_by_id: true,
            ..Default::default()
        },
        auth_config(),
        test_crypto_gate(),
    );
    let mut req = Request::new(GetUserRequest {
        tenant_id: tenant.to_string(),
        user_id: Uuid::new_v4().to_string(),
    });
    req.extensions_mut().insert(claims_for(tenant));
    let err = svc.get_user(req).await.unwrap_err();
    assert_eq!(err.code(), tonic::Code::Internal);
}

#[tokio::test]
async fn validate_credentials_missing_claims_is_unauthenticated() {
    let svc = user_service(MockUserRepo::default(), auth_config(), test_crypto_gate());
    let req = Request::new(ValidateCredentialsRequest {
        tenant_id: Uuid::new_v4().to_string(),
        username_or_email: "alice".into(),
        password: "x".into(),
    });
    let err = svc.validate_credentials(req).await.unwrap_err();
    assert_eq!(err.code(), tonic::Code::Unauthenticated);
}

/// A configured pepper is threaded into password verification (exercises the
/// `pepper.as_ref().map(...)` branch).
#[tokio::test]
async fn validate_credentials_with_pepper_succeeds() {
    let tenant = Uuid::new_v4();
    let mut cfg = auth_config();
    cfg.pepper = Some(secrecy::SecretString::from("test-pepper-value".to_string()));
    let hash =
        axiam_auth::password::hash_password(&test_password(), Some("test-pepper-value")).unwrap();
    let user = active_user(tenant, hash);
    let svc = user_service(
        MockUserRepo {
            user: Some(user.clone()),
            ..Default::default()
        },
        cfg,
        test_crypto_gate(),
    );
    let mut req = Request::new(ValidateCredentialsRequest {
        tenant_id: tenant.to_string(),
        username_or_email: "alice".into(),
        password: test_password(),
    });
    req.extensions_mut().insert(m2m_claims_for(tenant));
    let resp = svc.validate_credentials(req).await.unwrap().into_inner();
    assert!(resp.valid);
}

/// CA-02: during a pepper rotation this RPC accepts a password stored under
/// the previous pepper, as sign-in does, and hands the row back for the
/// current one. A wrong password upgrades nothing.
#[tokio::test]
async fn validate_credentials_knows_the_previous_pepper() {
    let tenant = Uuid::new_v4();
    let mut cfg = auth_config();
    let pepper = Uuid::new_v4().to_string();
    let previous = Uuid::new_v4().to_string();
    cfg.pepper = Some(pepper.clone().into());
    cfg.pepper_previous = Some(previous.clone().into());
    let stored = axiam_auth::password::hash_password(&test_password(), Some(&previous)).unwrap();
    let user = active_user(tenant, stored.clone());
    let repo = MockUserRepo {
        user: Some(user.clone()),
        ..Default::default()
    };
    let svc = user_service(repo.clone(), cfg, test_crypto_gate());
    let ask = |password: String| {
        let mut req = Request::new(ValidateCredentialsRequest {
            tenant_id: tenant.to_string(),
            username_or_email: "alice".into(),
            password,
        });
        req.extensions_mut().insert(m2m_claims_for(tenant));
        svc.validate_credentials(req)
    };

    let answer = ask(axiam_test_support::other_password())
        .await
        .unwrap()
        .into_inner();
    assert!(!answer.valid);
    assert!(repo.upgrades.lock().unwrap().is_empty());

    let answer = ask(test_password()).await.unwrap().into_inner();
    assert!(answer.valid);
    let upgrades = repo.upgrades.lock().unwrap();
    let [(verified, upgraded)] = upgrades.as_slice() else {
        panic!("{upgrades:?}");
    };
    assert_eq!(*verified, stored);
    assert!(
        axiam_auth::password::verify_password(&test_password(), upgraded, Some(&pepper)).unwrap()
    );
}

/// B1 — `ValidateCredentials` MUST acquire an Argon2id permit before verifying.
///
/// Regression test for the defect the `grpc_admin_validate` benchmark cell
/// found: this handler called `verify_password` directly, so
/// `AXIAM__AUTH__MAX_CONCURRENT_HASHES` bounded the REST login path only and
/// this RPC — an online-password-guessing surface — could run unbounded
/// concurrent ~19 MiB hash arenas. At 50 VUs the cell returned ~44% INTERNAL.
///
/// A zero-permit semaphore stands in for "every permit is held". The assertion
/// is on the STATUS, not just on failure: UNAVAILABLE (mirroring the REST
/// path's 503) says "server at capacity, retry"; INTERNAL — what an ungated
/// handler surfaces when it falls over instead — says "server bug, don't
/// retry", and RESOURCE_EXHAUSTED is already this listener's rate-limit
/// rejection. Conflating any two of those misdirects every caller that reads
/// the code to decide whether to back off.
#[tokio::test]
async fn validate_credentials_saturated_hash_gate_is_unavailable_not_internal() {
    let tenant = Uuid::new_v4();
    let mut cfg = auth_config();
    // Fail the acquire on its first poll — keeps the test instant rather than
    // sleeping out a real backpressure timeout.
    cfg.hash_acquire_timeout_secs = 0;
    let hash = axiam_auth::password::hash_password(&test_password(), None).unwrap();
    let user = active_user(tenant, hash);
    let svc = user_service(
        MockUserRepo {
            user: Some(user),
            ..Default::default()
        },
        cfg,
        // Zero permits: the gate is saturated, nothing can be acquired.
        std::sync::Arc::new(tokio::sync::Semaphore::new(0)),
    );
    let mut req = Request::new(ValidateCredentialsRequest {
        tenant_id: tenant.to_string(),
        username_or_email: "alice".into(),
        password: test_password(),
    });
    req.extensions_mut().insert(m2m_claims_for(tenant));
    let err = svc.validate_credentials(req).await.unwrap_err();
    assert_eq!(
        err.code(),
        tonic::Code::Unavailable,
        "a saturated hash gate must be transient-capacity backpressure, not INTERNAL"
    );
}

/// **#564 (T-469)** — the gRPC twin of
/// `a_locked_account_needs_the_hash_permit_an_unknown_name_needs`: every
/// refusal runs the equalising dummy verify under the same gate, so with the
/// gate saturated an unknown name, a locked account, a non-active account and
/// a directory account all answer what a wrong password answers — the gate's
/// UNAVAILABLE — instead of an instant `valid: false` that told an existing
/// account, and its state, apart.
#[tokio::test]
async fn every_refusal_needs_the_hash_permit_a_wrong_password_needs() {
    let tenant = Uuid::new_v4();
    let hash = axiam_auth::password::hash_password(&test_password(), None).unwrap();
    let active = active_user(tenant, hash);
    let mut locked = active.clone();
    locked.locked_until = Some(Utc::now() + chrono::Duration::minutes(15));
    let mut inactive = active.clone();
    inactive.status = UserStatus::Inactive;
    let mut directory = active.clone();
    directory.directory_external_id = Some("6f9619ff-8b86-d011-b42d-00c04fc964ff".into());

    let cases = [
        ("wrong password", Some(active)),
        ("unknown name", None),
        ("locked account", Some(locked)),
        ("non-active account", Some(inactive)),
        ("directory account", Some(directory)),
    ];
    for (case, user) in cases {
        let mut cfg = auth_config();
        cfg.hash_acquire_timeout_secs = 0;
        let svc = user_service(
            MockUserRepo {
                user,
                ..Default::default()
            },
            cfg,
            // Zero permits: the gate is saturated, nothing can be acquired.
            std::sync::Arc::new(tokio::sync::Semaphore::new(0)),
        );
        let mut req = Request::new(ValidateCredentialsRequest {
            tenant_id: tenant.to_string(),
            username_or_email: "alice".into(),
            password: "definitely-not-the-password".into(),
        });
        req.extensions_mut().insert(m2m_claims_for(tenant));
        let err = svc.validate_credentials(req).await.unwrap_err();
        assert_eq!(
            err.code(),
            tonic::Code::Unavailable,
            "{case}: a refusal must cost the verify a wrong password costs (SEC-026)"
        );
    }
}

/// The companion to the test above: with permits available the handler still
/// completes normally, so the gate cannot be "passing" by rejecting everything.
#[tokio::test]
async fn validate_credentials_succeeds_when_hash_gate_has_capacity() {
    let tenant = Uuid::new_v4();
    let mut cfg = auth_config();
    cfg.hash_acquire_timeout_secs = 0;
    let hash = axiam_auth::password::hash_password(&test_password(), None).unwrap();
    let user = active_user(tenant, hash);
    let svc = user_service(
        MockUserRepo {
            user: Some(user),
            ..Default::default()
        },
        cfg,
        std::sync::Arc::new(tokio::sync::Semaphore::new(1)),
    );
    let mut req = Request::new(ValidateCredentialsRequest {
        tenant_id: tenant.to_string(),
        username_or_email: "alice".into(),
        password: test_password(),
    });
    req.extensions_mut().insert(m2m_claims_for(tenant));
    let resp = svc.validate_credentials(req).await.unwrap().into_inner();
    assert!(resp.valid);
}

/// The permit is RELEASED before the handler's lockout write, not held across
/// it — otherwise a datastore round-trip would occupy a scarce hash permit and
/// shrink effective verify concurrency to the datastore's latency.
///
/// A single-permit gate makes this observable: the failed-credential path takes
/// the permit, and the second call can only succeed if the first gave it back.
#[tokio::test]
async fn validate_credentials_releases_hash_permit_after_verify() {
    let tenant = Uuid::new_v4();
    let mut cfg = auth_config();
    cfg.hash_acquire_timeout_secs = 0;
    let hash = axiam_auth::password::hash_password(&test_password(), None).unwrap();
    let user = active_user(tenant, hash);
    let svc = user_service(
        MockUserRepo {
            user: Some(user.clone()),
            ..Default::default()
        },
        cfg,
        std::sync::Arc::new(tokio::sync::Semaphore::new(1)),
    );
    let mut wrong = Request::new(ValidateCredentialsRequest {
        tenant_id: tenant.to_string(),
        username_or_email: "alice".into(),
        password: "definitely-not-the-password".into(),
    });
    wrong.extensions_mut().insert(m2m_claims_for(tenant));
    assert!(
        !svc.validate_credentials(wrong)
            .await
            .unwrap()
            .into_inner()
            .valid
    );

    let mut right = Request::new(ValidateCredentialsRequest {
        tenant_id: tenant.to_string(),
        username_or_email: "alice".into(),
        password: test_password(),
    });
    right.extensions_mut().insert(m2m_claims_for(tenant));
    assert!(
        svc.validate_credentials(right)
            .await
            .unwrap()
            .into_inner()
            .valid,
        "the permit taken by the first call was never released"
    );
}

/// A malformed stored password hash surfaces as an INTERNAL error from the
/// verifier rather than a silent `valid: false`.
#[tokio::test]
async fn validate_credentials_bad_hash_maps_to_internal() {
    let tenant = Uuid::new_v4();
    let user = active_user(tenant, "not-a-valid-phc-hash".into());
    let svc = user_service(
        MockUserRepo {
            user: Some(user),
            ..Default::default()
        },
        auth_config(),
        test_crypto_gate(),
    );
    let mut req = Request::new(ValidateCredentialsRequest {
        tenant_id: tenant.to_string(),
        username_or_email: "alice".into(),
        password: test_password(),
    });
    req.extensions_mut().insert(m2m_claims_for(tenant));
    let err = svc.validate_credentials(req).await.unwrap_err();
    assert_eq!(err.code(), tonic::Code::Internal);
}

/// If recording a failed login itself errors, the call surfaces INTERNAL
/// (the lockout-accounting error branch).
#[tokio::test]
async fn validate_credentials_failed_login_record_error_maps_to_internal() {
    let tenant = Uuid::new_v4();
    let hash = axiam_auth::password::hash_password(&test_password(), None).unwrap();
    let user = active_user(tenant, hash);
    let svc = user_service(
        ScriptedUserRepo {
            user: Some(user),
            fail_increment: true,
            ..Default::default()
        },
        auth_config(),
        test_crypto_gate(),
    );
    let mut req = Request::new(ValidateCredentialsRequest {
        tenant_id: tenant.to_string(),
        username_or_email: "alice".into(),
        password: "wrong-password".into(),
    });
    req.extensions_mut().insert(m2m_claims_for(tenant));
    let err = svc.validate_credentials(req).await.unwrap_err();
    assert_eq!(err.code(), tonic::Code::Internal);
}

#[tokio::test]
async fn validate_credentials_locked_user_is_invalid() {
    let tenant = Uuid::new_v4();
    let hash = axiam_auth::password::hash_password(&test_password(), None).unwrap();
    let mut user = active_user(tenant, hash);
    user.locked_until = Some(Utc::now() + chrono::Duration::hours(1));
    let svc = user_service(
        MockUserRepo {
            user: Some(user),
            ..Default::default()
        },
        auth_config(),
        test_crypto_gate(),
    );
    let mut req = Request::new(ValidateCredentialsRequest {
        tenant_id: tenant.to_string(),
        username_or_email: "alice".into(),
        password: test_password(),
    });
    req.extensions_mut().insert(m2m_claims_for(tenant));
    let resp = svc.validate_credentials(req).await.unwrap().into_inner();
    assert!(!resp.valid);
}

// ---------------------------------------------------------------------------
// SA-12 (N4, D-2): UserService authorization doubles
// ---------------------------------------------------------------------------

/// An authorizer that answers one fixed way and records what it was asked.
struct ScriptedAuthorizer {
    allow: bool,
    asked: std::sync::Mutex<Vec<String>>,
}

impl ScriptedAuthorizer {
    fn allowing() -> Self {
        Self {
            allow: true,
            asked: Default::default(),
        }
    }
    fn denying() -> Self {
        Self {
            allow: false,
            asked: Default::default(),
        }
    }
    fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }
}

impl UserServiceAuthorizer for ScriptedAuthorizer {
    fn require<'a>(
        &'a self,
        _tenant_id: Uuid,
        _subject_id: Uuid,
        action: &'a str,
    ) -> BoxFuture<'a, Result<(), tonic::Status>> {
        self.asked.lock().unwrap().push(action.to_string());
        let allow = self.allow;
        Box::pin(async move {
            if allow {
                Ok(())
            } else {
                Err(tonic::Status::permission_denied("no grant"))
            }
        })
    }
}

/// An audit sink that keeps what it is given.
#[derive(Default)]
struct RecordingAudit(std::sync::Mutex<Vec<CreateAuditLogEntry>>);

impl RecordingAudit {
    fn rows(&self) -> Vec<CreateAuditLogEntry> {
        self.0.lock().unwrap().clone()
    }
}

impl CredentialAuditSink for RecordingAudit {
    fn record(&self, entry: CreateAuditLogEntry) -> BoxFuture<'_, ()> {
        self.0.lock().unwrap().push(entry);
        Box::pin(async {})
    }
}

/// A `UserServiceImpl` whose authorizer allows everything — for the tests
/// below that are about what happens *after* the permission check.
fn user_service<U: UserRepository>(
    repo: U,
    cfg: AuthConfig,
    gate: Arc<tokio::sync::Semaphore>,
) -> UserServiceImpl<U> {
    UserServiceImpl::with_static_lockout_policy(
        repo,
        cfg,
        gate,
        Arc::new(ScriptedAuthorizer::allowing()),
        Arc::new(RecordingAudit::default()),
    )
}

/// Claims of a user token whose subject is `user_id`.
fn user_claims_for(tenant_id: Uuid, user_id: Uuid) -> ValidatedClaims {
    let token = issue_access_token(
        user_id,
        tenant_id,
        Uuid::new_v4(),
        &[],
        &auth_config(),
        Uuid::new_v4().to_string(),
        AUD_USER,
    )
    .unwrap();
    axiam_auth::token::validate_access_token(&token, &auth_config()).unwrap()
}

/// Claims of a service-account token (`aud = axiam:m2m`,
/// `sub_kind = service_account`) for a fresh service account.
fn m2m_claims_for(tenant_id: Uuid) -> ValidatedClaims {
    let token = axiam_auth::token::issue_service_account_token(
        Uuid::new_v4(),
        tenant_id,
        Uuid::new_v4(),
        Uuid::new_v4().to_string(),
        None,
        &auth_config(),
    )
    .unwrap();
    axiam_auth::token::validate_access_token(&token, &auth_config()).unwrap()
}

/// A user token narrowed to the machine audience (what an RFC 8693 exchange
/// can produce): `aud = axiam:m2m`, but `sub_kind = user`.
fn m2m_audience_user_claims_for(tenant_id: Uuid) -> ValidatedClaims {
    let token = axiam_auth::token::AccessTokenSpec::user(
        Uuid::new_v4(),
        tenant_id,
        Uuid::new_v4(),
        Uuid::new_v4().to_string(),
    )
    .aud(axiam_auth::token::AUD_M2M)
    .issue(&auth_config())
    .unwrap();
    axiam_auth::token::validate_access_token(&token, &auth_config()).unwrap()
}

fn validate_request(tenant: Uuid, password: String) -> ValidateCredentialsRequest {
    ValidateCredentialsRequest {
        tenant_id: tenant.to_string(),
        username_or_email: "alice".into(),
        password,
    }
}

/// D-2: a user token never reaches the credential check, even when the
/// authorizer would allow — the principal kind is decided first.
#[tokio::test]
async fn validate_credentials_refuses_a_user_token() {
    let tenant = Uuid::new_v4();
    let hash = axiam_auth::password::hash_password(&test_password(), None).unwrap();
    let authz = Arc::new(ScriptedAuthorizer::allowing());
    let audit = Arc::new(RecordingAudit::default());
    let svc = UserServiceImpl::with_static_lockout_policy(
        MockUserRepo {
            user: Some(active_user(tenant, hash)),
            ..Default::default()
        },
        auth_config(),
        test_crypto_gate(),
        authz.clone(),
        audit.clone(),
    );
    for claims in [claims_for(tenant), m2m_audience_user_claims_for(tenant)] {
        let mut req = Request::new(validate_request(tenant, test_password()));
        req.extensions_mut().insert(claims);
        let err = svc.validate_credentials(req).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);
    }
    assert!(authz.asked().is_empty());
    // QR1-13: a refusal is an answer too, and is audited — `Denied`, naming
    // the caller and no account. (This asserted no row before the fix.)
    let rows = audit.rows();
    assert_eq!(rows.len(), 2, "one row per refused call");
    for row in &rows {
        assert_eq!(row.action, "auth.credentials_validated");
        assert_eq!(row.tenant_id, tenant);
        assert_eq!(row.outcome, AuditOutcome::Denied);
        assert_eq!(row.actor_type, ActorType::User);
        assert_eq!(row.resource_id, None);
    }
}

/// D-2: a service account the authorizer denies is refused.
#[tokio::test]
async fn validate_credentials_refuses_a_service_account_without_the_permission() {
    let tenant = Uuid::new_v4();
    let hash = axiam_auth::password::hash_password(&test_password(), None).unwrap();
    let authz = Arc::new(ScriptedAuthorizer::denying());
    let audit = Arc::new(RecordingAudit::default());
    let svc = UserServiceImpl::with_static_lockout_policy(
        MockUserRepo {
            user: Some(active_user(tenant, hash)),
            ..Default::default()
        },
        auth_config(),
        test_crypto_gate(),
        authz.clone(),
        audit.clone(),
    );
    let claims = m2m_claims_for(tenant);
    let caller: Uuid = claims.0.sub.parse().unwrap();
    let mut req = Request::new(validate_request(tenant, test_password()));
    req.extensions_mut().insert(claims);
    let err = svc.validate_credentials(req).await.unwrap_err();
    assert_eq!(err.code(), tonic::Code::PermissionDenied);
    assert_eq!(authz.asked(), ["users:validate_credentials"]);
    // QR1-13: the refusal is audited.
    let rows = audit.rows();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].action, "auth.credentials_validated");
    assert_eq!(rows[0].outcome, AuditOutcome::Denied);
    assert_eq!(rows[0].actor_id, caller);
    assert_eq!(rows[0].actor_type, ActorType::ServiceAccount);
    assert_eq!(rows[0].resource_id, None);
}

/// QR3-4: the body-`tenant_id` mismatch is a `PERMISSION_DENIED` refusal like
/// the others, and is audited like them — `Denied`, in the caller's own tenant
/// (the one its token names), naming the caller and no account.
#[tokio::test]
async fn validate_credentials_audits_a_tenant_mismatch() {
    let tenant = Uuid::new_v4();
    let other = Uuid::new_v4();
    let hash = axiam_auth::password::hash_password(&test_password(), None).unwrap();
    let authz = Arc::new(ScriptedAuthorizer::allowing());
    let audit = Arc::new(RecordingAudit::default());
    let svc = UserServiceImpl::with_static_lockout_policy(
        MockUserRepo {
            user: Some(active_user(tenant, hash)),
            ..Default::default()
        },
        auth_config(),
        test_crypto_gate(),
        authz.clone(),
        audit.clone(),
    );
    let claims = m2m_claims_for(tenant);
    let caller: Uuid = claims.0.sub.parse().unwrap();
    let mut req = Request::new(validate_request(other, test_password()));
    req.extensions_mut().insert(claims);
    let err = svc.validate_credentials(req).await.unwrap_err();
    assert_eq!(err.code(), tonic::Code::PermissionDenied);
    assert!(authz.asked().is_empty());
    let rows = audit.rows();
    assert_eq!(rows.len(), 1, "the mismatch refusal writes one row");
    assert_eq!(rows[0].action, "auth.credentials_validated");
    assert_eq!(rows[0].tenant_id, tenant);
    assert_eq!(rows[0].outcome, AuditOutcome::Denied);
    assert_eq!(rows[0].actor_id, caller);
    assert_eq!(rows[0].actor_type, ActorType::ServiceAccount);
    assert_eq!(rows[0].resource_id, None);
}

/// QR3-4: a service account whose token carries the wrong audience is refused
/// as "not a service-account principal", but the row records it as what its
/// token says it is — `ServiceAccount`, from `sub_kind` — not `User`.
#[tokio::test]
async fn validate_credentials_records_a_wrong_audience_service_account_as_one() {
    let tenant = Uuid::new_v4();
    let hash = axiam_auth::password::hash_password(&test_password(), None).unwrap();
    let authz = Arc::new(ScriptedAuthorizer::allowing());
    let audit = Arc::new(RecordingAudit::default());
    let svc = UserServiceImpl::with_static_lockout_policy(
        MockUserRepo {
            user: Some(active_user(tenant, hash)),
            ..Default::default()
        },
        auth_config(),
        test_crypto_gate(),
        authz.clone(),
        audit.clone(),
    );
    let token = axiam_auth::token::AccessTokenSpec::service_account(
        Uuid::new_v4(),
        tenant,
        Uuid::new_v4(),
        Uuid::new_v4().to_string(),
    )
    .aud(AUD_USER)
    .issue(&auth_config())
    .unwrap();
    let claims = axiam_auth::token::validate_access_token(&token, &auth_config()).unwrap();
    let caller: Uuid = claims.0.sub.parse().unwrap();
    let mut req = Request::new(validate_request(tenant, test_password()));
    req.extensions_mut().insert(claims);
    let err = svc.validate_credentials(req).await.unwrap_err();
    assert_eq!(err.code(), tonic::Code::PermissionDenied);
    assert!(authz.asked().is_empty());
    let rows = audit.rows();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].outcome, AuditOutcome::Denied);
    assert_eq!(rows[0].actor_id, caller);
    assert_eq!(rows[0].actor_type, ActorType::ServiceAccount);
}

/// Every answer — valid, wrong password, unknown name — writes one
/// `auth.credentials_validated` row naming the service account.
#[tokio::test]
async fn validate_credentials_audits_every_answer() {
    let tenant = Uuid::new_v4();
    let hash = axiam_auth::password::hash_password(&test_password(), None).unwrap();
    let user = active_user(tenant, hash);
    let claims = m2m_claims_for(tenant);
    let caller: Uuid = claims.0.sub.parse().unwrap();
    let audit = Arc::new(RecordingAudit::default());
    let known = UserServiceImpl::with_static_lockout_policy(
        MockUserRepo {
            user: Some(user.clone()),
            ..Default::default()
        },
        auth_config(),
        test_crypto_gate(),
        Arc::new(ScriptedAuthorizer::allowing()),
        audit.clone(),
    );
    let unknown = UserServiceImpl::with_static_lockout_policy(
        MockUserRepo::default(),
        auth_config(),
        test_crypto_gate(),
        Arc::new(ScriptedAuthorizer::allowing()),
        audit.clone(),
    );
    for (svc, password, valid) in [
        (&known, test_password(), true),
        (&known, "wrong".to_string(), false),
        (&unknown, test_password(), false),
    ] {
        let mut req = Request::new(validate_request(tenant, password));
        req.extensions_mut().insert(claims.clone());
        assert_eq!(
            svc.validate_credentials(req)
                .await
                .unwrap()
                .into_inner()
                .valid,
            valid
        );
    }
    let rows = audit.rows();
    assert_eq!(rows.len(), 3);
    for row in &rows {
        assert_eq!(row.action, "auth.credentials_validated");
        assert_eq!(row.tenant_id, tenant);
        assert_eq!(row.actor_id, caller);
        assert_eq!(row.actor_type, ActorType::ServiceAccount);
    }
    assert_eq!(rows[0].outcome, AuditOutcome::Success);
    assert_eq!(rows[0].resource_id, Some(user.id));
    assert_eq!(rows[1].outcome, AuditOutcome::Failure);
    assert_eq!(rows[1].resource_id, Some(user.id));
    assert_eq!(rows[2].outcome, AuditOutcome::Failure);
    assert_eq!(rows[2].resource_id, None);
}

// ---------------------------------------------------------------------------
// SA-03 (N10): a WebAuthn ceremony state token is not an access token on gRPC
// ---------------------------------------------------------------------------

/// A credential store the discoverable ceremony start never reads.
#[derive(Clone)]
struct NoWebauthnStore;

#[rustfmt::skip]
impl axiam_core::repository::WebauthnCredentialRepository for NoWebauthnStore {
    async fn create(&self, _i: axiam_core::models::webauthn_credential::CreateWebauthnCredential) -> AxiamResult<axiam_core::models::webauthn_credential::WebauthnCredential> { unreachable!() }
    async fn get_by_id(&self, _t: Uuid, _i: Uuid) -> AxiamResult<axiam_core::models::webauthn_credential::WebauthnCredential> { unreachable!() }
    async fn list_by_user(&self, _t: Uuid, _u: Uuid) -> AxiamResult<Vec<axiam_core::models::webauthn_credential::WebauthnCredential>> { unreachable!() }
    async fn update_last_used(&self, _t: Uuid, _i: Uuid) -> AxiamResult<()> { unreachable!() }
    async fn delete(&self, _t: Uuid, _i: Uuid) -> AxiamResult<()> { unreachable!() }
    async fn count_by_user(&self, _t: Uuid, _u: Uuid) -> AxiamResult<u64> { unreachable!() }
    async fn delete_by_user(&self, _t: Uuid, _u: Uuid) -> AxiamResult<u64> { unreachable!() }
}

/// The configuration under which N10 reproduced: the access-token key signs
/// the state token, `jwt_issuer` is the root issuer (no `OAUTH2_ISSUER_URL`),
/// and the pre-SA-03 default of admitting an absent `aud` is set explicitly,
/// so what refuses the token below is its type and not that flag.
fn n10_config() -> AuthConfig {
    AuthConfig {
        mfa_encryption_key: Some([9u8; 32]),
        allow_missing_aud_as_user: true,
        ..auth_config()
    }
}

/// What the public `POST /api/v1/auth/webauthn/authenticate/discoverable/start`
/// hands an anonymous caller who names a tenant.
async fn discoverable_state_token(tenant_id: Uuid) -> String {
    let webauthn = axiam_auth::webauthn::WebauthnService::new(NoWebauthnStore, n10_config())
        .expect("service builds");
    webauthn
        .start_discoverable_authentication(tenant_id, Uuid::new_v4())
        .await
        .expect("the ceremony starts")
        .1
}

#[tokio::test]
async fn n10_the_interceptor_refuses_a_webauthn_state_token() {
    let token = discoverable_state_token(Uuid::new_v4()).await;
    let mut interceptor = AuthInterceptor::new(n10_config());
    let mut req = Request::new(());
    req.metadata_mut()
        .insert("authorization", format!("Bearer {token}").parse().unwrap());
    let err = interceptor
        .call(req)
        .map(|r| {
            r.extensions()
                .get::<ValidatedClaims>()
                .map(|c| c.0.sub.clone())
        })
        .expect_err("a ceremony state token must not authenticate a gRPC caller");
    assert_eq!(err.code(), tonic::Code::Unauthenticated);

    // Positive control: an ordinary access token still passes.
    let mut req = Request::new(());
    req.metadata_mut().insert(
        "authorization",
        format!("Bearer {}", token_for(Uuid::new_v4()))
            .parse()
            .unwrap(),
    );
    assert!(interceptor.call(req).is_ok());
}

#[tokio::test]
async fn n10_validate_token_reports_a_webauthn_state_token_invalid() {
    let tenant = Uuid::new_v4();
    let token = discoverable_state_token(tenant).await;
    let svc = TokenServiceImpl::new(
        n10_config(),
        MockUserRepo {
            user: Some(active_user(Uuid::new_v4(), String::new())),
            ..Default::default()
        },
        Arc::new(Answering(|| Ok(()))),
    );
    let mut req = Request::new(ValidateTokenRequest {
        access_token: token,
    });
    req.extensions_mut().insert(claims_for(tenant));
    let resp = svc.validate_token(req).await.unwrap().into_inner();
    assert!(
        !resp.valid,
        "ValidateToken called a ceremony state token valid (subject {:?})",
        resp.subject_id
    );
}

// ---------------------------------------------------------------------------
// SA-41 — introspection of a token whose `sid` session is no longer live
// ---------------------------------------------------------------------------

struct FixedSessions(bool);

impl axiam_api_grpc::middleware::strict_revocation::SessionRevocationCheck for FixedSessions {
    fn is_session_active(
        &self,
        _tenant_id: Uuid,
        _session_id: Uuid,
        _user_id: Uuid,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send + '_>> {
        let live = self.0;
        Box::pin(async move { live })
    }
}

#[tokio::test]
async fn sa41_introspection_reports_a_token_of_a_dead_session_inactive() {
    let tenant = Uuid::new_v4();
    let token = axiam_auth::token::AccessTokenSpec::user(
        Uuid::new_v4(),
        tenant,
        Uuid::new_v4(),
        Uuid::new_v4().to_string(),
    )
    .session(Some(Uuid::new_v4()))
    .issue(&auth_config())
    .unwrap();

    for (live, what) in [(true, "live"), (false, "ended")] {
        let svc = token_service().with_session_check(Arc::new(FixedSessions(live)));
        let mut req = Request::new(IntrospectTokenRequest {
            access_token: token.clone(),
        });
        req.extensions_mut().insert(claims_for(tenant));
        let resp = svc.introspect_token(req).await.unwrap().into_inner();
        assert_eq!(resp.active, live, "session {what}");
        if !live {
            assert!(resp.sub.is_empty() && resp.jti.is_empty() && resp.scope.is_empty());
        }
    }
}

/// Live for exactly one session id, so a test proves WHICH id the service
/// asked about rather than that it asked.
struct OnlySession(Uuid);

impl axiam_api_grpc::middleware::strict_revocation::SessionRevocationCheck for OnlySession {
    fn is_session_active(
        &self,
        _tenant_id: Uuid,
        session_id: Uuid,
        _user_id: Uuid,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send + '_>> {
        let live = session_id == self.0;
        Box::pin(async move { live })
    }
}

/// H-026: `IntrospectToken` reports a machine token inactive once its principal
/// may no longer act, and answers INTERNAL, not a guess, when it cannot tell.
#[tokio::test]
async fn introspection_reports_a_refused_machine_principals_token_inactive() {
    let tenant = Uuid::new_v4();
    let token = axiam_auth::token::AccessTokenSpec::service_account(
        Uuid::new_v4(),
        tenant,
        Uuid::new_v4(),
        Uuid::new_v4().to_string(),
    )
    .issue(&auth_config())
    .unwrap();
    let ask = |answer: fn() -> AxiamResult<()>| {
        let mut req = Request::new(IntrospectTokenRequest {
            access_token: token.clone(),
        });
        req.extensions_mut().insert(claims_for(tenant));
        async move {
            token_service_over(Arc::new(Answering(answer)))
                .introspect_token(req)
                .await
        }
    };
    let live = ask(|| Ok(())).await.unwrap().into_inner();
    assert!(live.active);
    let refused = ask(|| {
        Err(AxiamError::AuthenticationFailed {
            reason: "disabled".into(),
        })
    })
    .await
    .unwrap()
    .into_inner();
    assert!(!refused.active, "a refused principal's token is inactive");
    let unknown = ask(|| Err(AxiamError::Database("down".into()))).await;
    assert_eq!(unknown.unwrap_err().code(), tonic::Code::Internal);
}

/// QR1-1: gRPC introspection reads the session by the REST extractor's rule
/// (`sid`, else `jti`, unless the token comes from a session-less grant).
///
/// A first-party sign-in token stores its session id in `jti` and has no
/// `sid`: it is inactive once that session is gone and active while it is
/// live. Client-credentials, service-account and device-grant tokens name no
/// session and stay active whatever the session store holds.
#[tokio::test]
async fn qr1_1_introspection_reads_a_sign_in_tokens_session_from_jti() {
    let tenant = Uuid::new_v4();
    let org = Uuid::new_v4();
    let session_id = Uuid::new_v4();
    let cfg = auth_config();

    let sign_in = axiam_auth::token::AccessTokenSpec::user(
        Uuid::new_v4(),
        tenant,
        org,
        session_id.to_string(),
    )
    .issue(&cfg)
    .unwrap();
    let client_credentials = axiam_auth::token::AccessTokenSpec::oauth2_client("c-1", tenant, org)
        .issue(&cfg)
        .unwrap();
    let service_account = axiam_auth::token::AccessTokenSpec::service_account(
        Uuid::new_v4(),
        tenant,
        org,
        Uuid::new_v4().to_string(),
    )
    .issue(&cfg)
    .unwrap();
    let device_grant = axiam_auth::token::AccessTokenSpec::user(
        Uuid::new_v4(),
        tenant,
        org,
        Uuid::new_v4().to_string(),
    )
    .client_id(Some("c-1"))
    .issue(&cfg)
    .unwrap();

    // (the one live session id, token, expected `active`, what)
    let cases: Vec<(Uuid, &String, bool, &str)> = vec![
        (session_id, &sign_in, true, "sign-in token, live session"),
        (
            Uuid::new_v4(),
            &sign_in,
            false,
            "sign-in token, session deleted",
        ),
        (
            Uuid::new_v4(),
            &client_credentials,
            true,
            "client credentials",
        ),
        (Uuid::new_v4(), &service_account, true, "service account"),
        (
            Uuid::new_v4(),
            &device_grant,
            true,
            "grant that names no session",
        ),
    ];
    for (live_session, token, active, what) in cases {
        let svc = token_service().with_session_check(Arc::new(OnlySession(live_session)));
        let mut req = Request::new(IntrospectTokenRequest {
            access_token: token.clone(),
        });
        req.extensions_mut().insert(claims_for(tenant));
        let resp = svc.introspect_token(req).await.unwrap().into_inner();
        assert_eq!(resp.active, active, "{what}");
    }
}

// ---------------------------------------------------------------------------
// #880 (contract 1.69) — a logout token is not a bearer access token
// ---------------------------------------------------------------------------

/// A back-channel logout token exactly as the server signs it from contract
/// 1.69 (`axiam_auth::token::sign_logout_token`: `typ: logout+jwt` and the
/// JWKS `kid`), with the claim set `axiam_oauth2::logout` mints, issued by the
/// root issuer and addressed to `aud`.
fn logout_token(aud: &str, config: &AuthConfig) -> String {
    let now = Utc::now().timestamp();
    let claims = serde_json::json!({
        "iss": config.root_issuer(),
        "aud": aud,
        "iat": now,
        "exp": now + 120,
        "jti": Uuid::new_v4().to_string(),
        "sid": Uuid::new_v4().to_string(),
        "sub": Uuid::new_v4().to_string(),
        "events": { "http://schemas.openid.net/event/backchannel-logout": {} },
    });
    axiam_auth::token::sign_logout_token(&claims, None, config).unwrap()
}

/// Pin: the interceptor refuses a logout token as a bearer (`UNAUTHENTICATED`),
/// and `ValidateToken` / `IntrospectToken` report it invalid and inactive —
/// strict and relaxed, addressed to a client or to `axiam:user`.
#[tokio::test]
async fn a_logout_token_is_not_a_bearer_access_token() {
    let strict = auth_config();
    let mut relaxed = strict.clone();
    relaxed.require_access_token_typ = false;
    let tenant = Uuid::new_v4();

    for config in [strict, relaxed] {
        let svc = TokenServiceImpl::new(
            config.clone(),
            MockUserRepo {
                user: Some(active_user(Uuid::new_v4(), String::new())),
                ..Default::default()
            },
            Arc::new(Answering(|| Ok(()))),
        );
        for aud in ["oa_0123456789abcdef0123456789abcdef", AUD_USER] {
            let token = logout_token(aud, &config);
            assert_eq!(
                header_kid(&token),
                axiam_auth::token::ed25519_jwk_kid(&config.jwt_public_key_pem),
                "the pin must exercise the server's 1.69 shape, kid included"
            );

            let mut interceptor = AuthInterceptor::new(config.clone());
            let mut req = Request::new(());
            req.metadata_mut()
                .insert("authorization", format!("Bearer {token}").parse().unwrap());
            let err = interceptor.call(req).unwrap_err();
            assert_eq!(err.code(), tonic::Code::Unauthenticated, "aud {aud}");

            let mut req = Request::new(ValidateTokenRequest {
                access_token: token.clone(),
            });
            req.extensions_mut().insert(claims_for(tenant));
            assert!(!svc.validate_token(req).await.unwrap().into_inner().valid);

            let mut req = Request::new(IntrospectTokenRequest {
                access_token: token,
            });
            req.extensions_mut().insert(claims_for(tenant));
            assert!(!svc.introspect_token(req).await.unwrap().into_inner().active);
        }
    }
}

/// The `kid` member of a compact JWS header, read without verifying.
fn header_kid(token: &str) -> Option<String> {
    use base64::Engine;
    let header = token.split('.').next()?;
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(header)
        .ok()?;
    let v: serde_json::Value = serde_json::from_slice(&raw).ok()?;
    v.get("kid")?.as_str().map(str::to_owned)
}

// ---------------------------------------------------------------------------
// #1109 — ES384 beside EdDSA
// ---------------------------------------------------------------------------

#[path = "../../axiam-auth/tests/support/jwt_forgeries.rs"]
mod jwt_forgeries;

/// The interceptor, ValidateToken and IntrospectToken take a genuine token of
/// either algorithm and none that chooses its own.
#[tokio::test]
async fn no_grpc_verifier_lets_a_token_choose_its_algorithm() {
    let tenant = Uuid::new_v4();
    let (ed, ec) = (jwt_forgeries::ed25519(), jwt_forgeries::p384());
    for (active, second) in [(&ed, &ec), (&ec, &ed)] {
        let config = AuthConfig {
            jwt_private_key_pem: active.0.clone(),
            jwt_public_key_pem: active.1.clone(),
            jwt_second_private_key_pem: second.0.clone(),
            jwt_second_public_key_pem: second.1.clone(),
            ..auth_config()
        };
        let genuine = issue_access_token(
            Uuid::new_v4(),
            tenant,
            Uuid::new_v4(),
            &["profile".to_string()],
            &config,
            Uuid::new_v4().to_string(),
            axiam_auth::token::AUD_USER,
        )
        .unwrap();
        let ring = config.keyring().unwrap();
        let second_kid = ring.published(Utc::now()).nth(1).unwrap().kid().to_owned();
        let svc = TokenServiceImpl::new(
            config.clone(),
            MockUserRepo {
                user: Some(active_user(Uuid::new_v4(), String::new())),
                ..Default::default()
            },
            Arc::new(Answering(|| Ok(()))),
        );
        let verdicts = async |token: &str| {
            let mut call = Request::new(());
            call.metadata_mut()
                .insert("authorization", format!("Bearer {token}").parse().unwrap());
            let admitted = AuthInterceptor::new(config.clone()).call(call).is_ok();
            let mut validate = Request::new(ValidateTokenRequest {
                access_token: token.to_owned(),
            });
            validate.extensions_mut().insert(claims_for(tenant));
            let mut introspect = Request::new(IntrospectTokenRequest {
                access_token: token.to_owned(),
            });
            introspect.extensions_mut().insert(claims_for(tenant));
            [
                admitted,
                svc.validate_token(validate)
                    .await
                    .unwrap()
                    .into_inner()
                    .valid,
                svc.introspect_token(introspect)
                    .await
                    .unwrap()
                    .into_inner()
                    .active,
            ]
        };
        assert_eq!(verdicts(&genuine).await, [true; 3]);
        for (what, forged) in jwt_forgeries::forgeries(&genuine, active, second, &second_kid) {
            assert_eq!(verdicts(&forged).await, [false; 3], "{what}");
        }
    }
}
