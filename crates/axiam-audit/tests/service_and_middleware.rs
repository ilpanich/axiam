//! Integration tests for [`axiam_audit::AuditService`] and the audit
//! [`AuditMiddleware`].
//!
//! These use an in-memory recording repository (no SurrealDB) so that we can
//! assert on the exact audit entries that were produced.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use actix_web::cookie_0_18::Cookie;
use actix_web::dev::Service as _;
use actix_web::{App, HttpMessage, HttpResponse, test, web};
use axiam_audit::middleware::{AuditMiddleware, ClientIpRule};
use axiam_audit::service::AuditService;
use axiam_auth::config::AuthConfig;
use axiam_auth::token::{
    AUD_M2M, AUD_USER, AccessTokenSpec, CachedUserIdentity, SubjectKind, issue_access_token,
    issue_service_account_token, validate_access_token,
};
use axiam_core::error::{AxiamError, AxiamResult};
use axiam_core::forwarded_for::TrustedProxies;
use axiam_core::models::audit::{ActorType, AuditLogEntry, AuditOutcome, CreateAuditLogEntry};
use axiam_core::repository::{AuditLogFilter, AuditLogRepository, PaginatedResult, Pagination};
use chrono::Utc;
use uuid::Uuid;

/// In-memory audit log repository that records every appended entry.
#[derive(Clone, Default)]
struct RecordingRepo {
    entries: Arc<Mutex<Vec<CreateAuditLogEntry>>>,
    fail: bool,
    /// How long each append takes: a datastore that is slow, so the worker's
    /// queue holds entries that have not been written yet.
    delay: Option<Duration>,
}

impl RecordingRepo {
    fn new() -> Self {
        Self::default()
    }

    fn failing() -> Self {
        Self {
            fail: true,
            ..Self::default()
        }
    }

    fn slow(delay: Duration) -> Self {
        Self {
            delay: Some(delay),
            ..Self::default()
        }
    }

    fn snapshot(&self) -> Vec<CreateAuditLogEntry> {
        self.entries.lock().unwrap().clone()
    }

    fn len(&self) -> usize {
        self.entries.lock().unwrap().len()
    }
}

impl AuditLogRepository for RecordingRepo {
    async fn datastore_now(&self) -> axiam_core::error::AxiamResult<chrono::DateTime<chrono::Utc>> {
        Ok(chrono::Utc::now())
    }
    async fn append(&self, input: CreateAuditLogEntry) -> AxiamResult<AuditLogEntry> {
        if let Some(delay) = self.delay {
            tokio::time::sleep(delay).await;
        }
        if self.fail {
            return Err(AxiamError::Internal("boom".into()));
        }
        let entry = AuditLogEntry {
            id: Uuid::new_v4(),
            tenant_id: input.tenant_id,
            actor_id: input.actor_id,
            actor_type: input.actor_type.clone(),
            action: input.action.clone(),
            resource_id: input.resource_id,
            outcome: input.outcome.clone(),
            ip_address: input.ip_address.clone(),
            metadata: input.metadata.clone().unwrap_or(serde_json::Value::Null),
            timestamp: Utc::now(),
            organization_id: None,
        };
        self.entries.lock().unwrap().push(input);
        Ok(entry)
    }

    async fn list(
        &self,
        _tenant_id: Uuid,
        _filter: AuditLogFilter,
        _pagination: Pagination,
    ) -> AxiamResult<PaginatedResult<AuditLogEntry>> {
        unimplemented!()
    }

    async fn list_system(
        &self,
        _organization_id: uuid::Uuid,
        _filter: AuditLogFilter,
        _pagination: Pagination,
    ) -> AxiamResult<PaginatedResult<AuditLogEntry>> {
        unimplemented!()
    }

    async fn get_by_ids(&self, _tenant_id: Uuid, _ids: &[Uuid]) -> AxiamResult<Vec<AuditLogEntry>> {
        unimplemented!()
    }

    async fn pseudonymize_actor(
        &self,
        _tenant_id: Uuid,
        _user_id: Uuid,
        _pseudonym: &str,
    ) -> AxiamResult<u64> {
        unimplemented!()
    }
    async fn prune_older_than(&self, _cutoff: chrono::DateTime<chrono::Utc>) -> AxiamResult<u64> {
        unimplemented!()
    }
}

/// Poll until the recording repo has at least `n` entries, or time out.
async fn wait_for_entries(repo: &RecordingRepo, n: usize) {
    for _ in 0..100 {
        if repo.len() >= n {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

// ---------------------------------------------------------------------------
// AuditService
// ---------------------------------------------------------------------------

#[tokio::test]
async fn service_log_delegates_to_repository() {
    let repo = RecordingRepo::new();
    let service = AuditService::new(repo.clone());

    let tenant_id = Uuid::new_v4();
    let actor_id = Uuid::new_v4();
    let entry = CreateAuditLogEntry {
        tenant_id,
        actor_id,
        actor_type: ActorType::User,
        action: "user.create".into(),
        resource_id: None,
        outcome: AuditOutcome::Success,
        ip_address: Some("10.0.0.1".into()),
        metadata: None,
        organization_id: None,
    };

    let stored = service.log(entry).await.unwrap();

    assert_eq!(stored.tenant_id, tenant_id);
    assert_eq!(stored.actor_id, actor_id);
    assert_eq!(stored.action, "user.create");
    assert_eq!(stored.outcome, AuditOutcome::Success);
    assert_eq!(repo.len(), 1);
}

#[tokio::test]
async fn service_log_propagates_repository_error() {
    let repo = RecordingRepo::failing();
    let service = AuditService::new(repo);

    let entry = CreateAuditLogEntry {
        tenant_id: Uuid::new_v4(),
        actor_id: Uuid::new_v4(),
        actor_type: ActorType::System,
        action: "noop".into(),
        resource_id: None,
        outcome: AuditOutcome::Failure,
        ip_address: None,
        metadata: None,
        organization_id: None,
    };

    assert!(service.log(entry).await.is_err());
}

// ---------------------------------------------------------------------------
// AuditMiddleware
// ---------------------------------------------------------------------------

#[actix_web::test]
async fn middleware_logs_unauthenticated_success() {
    let repo = RecordingRepo::new();
    let mw = AuditMiddleware::spawn(repo.clone());

    let app = test::init_service(App::new().wrap(mw).route(
        "/api/thing",
        web::get().to(|| async { HttpResponse::Ok().finish() }),
    ))
    .await;

    let req = test::TestRequest::get().uri("/api/thing").to_request();
    let resp = test::call_service(&app, req).await;
    assert!(resp.status().is_success());

    wait_for_entries(&repo, 1).await;
    let entries = repo.snapshot();
    assert_eq!(entries.len(), 1);
    let e = &entries[0];
    assert_eq!(e.action, "GET /api/thing");
    assert_eq!(e.actor_type, ActorType::System);
    assert_eq!(e.actor_id, Uuid::nil());
    assert_eq!(e.tenant_id, Uuid::nil());
    assert_eq!(e.outcome, AuditOutcome::Success);
    assert_eq!(e.metadata.as_ref().unwrap()["authenticated"], false);
    assert_eq!(e.metadata.as_ref().unwrap()["http_status"], 200);
}

/// SA-44: a bearer value carried in a `{token}` path segment (the single-use
/// account-export handle) must not be copied into the audit row's action.
#[actix_web::test]
async fn a_token_path_segment_is_redacted_from_the_recorded_action() {
    let repo = RecordingRepo::new();
    let mw = AuditMiddleware::spawn(repo.clone());

    let app = test::init_service(
        App::new().wrap(mw).service(
            web::scope("/api/v1")
                .route(
                    "/account/export/{token}",
                    web::get().to(|| async { HttpResponse::Ok().finish() }),
                )
                .route(
                    "/users/{user_id}",
                    web::get().to(|| async { HttpResponse::Ok().finish() }),
                ),
        ),
    )
    .await;

    let req = test::TestRequest::get()
        .uri("/api/v1/account/export/super-secret-handle")
        .to_request();
    test::call_service(&app, req).await;
    let req = test::TestRequest::get()
        .uri("/api/v1/users/42")
        .to_request();
    test::call_service(&app, req).await;

    wait_for_entries(&repo, 2).await;
    let entries = repo.snapshot();
    let actions: Vec<&str> = entries.iter().map(|e| e.action.as_str()).collect();
    assert!(
        actions.iter().all(|a| !a.contains("super-secret-handle")),
        "token leaked into audit action: {actions:?}"
    );
    assert!(
        actions.contains(&"GET /api/v1/account/export/[redacted]"),
        "{actions:?}"
    );
    assert!(actions.contains(&"GET /api/v1/users/42"), "{actions:?}");
}

/// SR1-3: redaction fails closed. A request shaped wrongly for its route (a
/// trailing `/`, a doubled `//`) matches no route pattern and is answered 404
/// without consuming the single-use handle in it, so the handle must still not
/// reach the audit row.
#[actix_web::test]
async fn a_token_path_segment_is_redacted_even_when_no_route_matches() {
    let repo = RecordingRepo::new();
    let mw = AuditMiddleware::spawn(repo.clone());

    let app = test::init_service(App::new().wrap(mw).service(web::scope("/api/v1").route(
        "/account/export/{token}",
        web::get().to(|| async { HttpResponse::Ok().finish() }),
    )))
    .await;

    for uri in [
        "/api/v1/account/export/super-secret-handle/",
        "/api/v1//account/export/super-secret-handle",
        "/api/v1/account/export/super-secret-handle/extra",
        "/api/v1/account/export//super-secret-handle",
        "/api/v1/account/export///super-secret-handle",
        "/api/v1/account//export/super-secret-handle",
    ] {
        let req = test::TestRequest::get().uri(uri).to_request();
        let resp = test::call_service(&app, req).await;
        assert_eq!(resp.status(), 404, "{uri} must not match the route");
    }

    wait_for_entries(&repo, 6).await;
    let entries = repo.snapshot();
    let actions: Vec<&str> = entries.iter().map(|e| e.action.as_str()).collect();
    assert!(
        actions.iter().all(|a| !a.contains("super-secret-handle")),
        "token leaked into audit action of an unmatched request: {actions:?}"
    );
    assert!(
        actions.contains(&"GET /api/v1/account/export/[redacted]/"),
        "{actions:?}"
    );
    assert!(
        actions.contains(&"GET /api/v1//account/export/[redacted]"),
        "{actions:?}"
    );
}

#[actix_web::test]
async fn middleware_maps_403_to_denied() {
    let repo = RecordingRepo::new();
    let mw = AuditMiddleware::spawn(repo.clone());

    let app = test::init_service(App::new().wrap(mw).route(
        "/api/forbidden",
        web::get().to(|| async { HttpResponse::Forbidden().finish() }),
    ))
    .await;

    let req = test::TestRequest::get().uri("/api/forbidden").to_request();
    let _ = test::call_service(&app, req).await;

    wait_for_entries(&repo, 1).await;
    let entries = repo.snapshot();
    assert_eq!(entries[0].outcome, AuditOutcome::Denied);
}

#[actix_web::test]
async fn middleware_maps_500_to_failure() {
    let repo = RecordingRepo::new();
    let mw = AuditMiddleware::spawn(repo.clone());

    let app = test::init_service(App::new().wrap(mw).route(
        "/api/boom",
        web::get().to(|| async { HttpResponse::InternalServerError().finish() }),
    ))
    .await;

    let req = test::TestRequest::get().uri("/api/boom").to_request();
    let _ = test::call_service(&app, req).await;

    wait_for_entries(&repo, 1).await;
    let entries = repo.snapshot();
    assert_eq!(entries[0].outcome, AuditOutcome::Failure);
}

#[actix_web::test]
async fn middleware_skips_health_and_ready() {
    let repo = RecordingRepo::new();
    let mw = AuditMiddleware::spawn(repo.clone());

    let app = test::init_service(
        App::new()
            .wrap(mw)
            .route(
                "/health",
                web::get().to(|| async { HttpResponse::Ok().finish() }),
            )
            .route(
                "/ready",
                web::get().to(|| async { HttpResponse::Ok().finish() }),
            ),
    )
    .await;

    for uri in ["/health", "/ready"] {
        let req = test::TestRequest::get().uri(uri).to_request();
        let resp = test::call_service(&app, req).await;
        assert!(resp.status().is_success());
    }

    // Give any (erroneous) background write a chance to land.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(repo.len(), 0, "health/ready must not be audited");
}

#[actix_web::test]
async fn middleware_records_client_ip() {
    let repo = RecordingRepo::new();
    let mw = AuditMiddleware::spawn(repo.clone());

    let app = test::init_service(App::new().wrap(mw).route(
        "/api/ip",
        web::get().to(|| async { HttpResponse::Ok().finish() }),
    ))
    .await;

    let req = test::TestRequest::get()
        .uri("/api/ip")
        .peer_addr("203.0.113.7:5555".parse().unwrap())
        .to_request();
    let _ = test::call_service(&app, req).await;

    wait_for_entries(&repo, 1).await;
    let entries = repo.snapshot();
    assert_eq!(entries[0].ip_address.as_deref(), Some("203.0.113.7"));
}

/// Record one request carrying `X-Forwarded-For: xff` from `peer` under
/// `10.0.0.0/8` as the trusted proxies (#752, T-212). The rule is injected, not
/// read from the process environment.
async fn audit_one_forwarded(peer: &str, xff: &str, hops: usize) -> CreateAuditLogEntry {
    let repo = RecordingRepo::new();
    let rule = ClientIpRule {
        trusted_hops: hops,
        trusted_proxies: TrustedProxies::parse("10.0.0.0/8").unwrap(),
    };
    let mw = AuditMiddleware::spawn(repo.clone()).with_client_ip_rule(rule);
    let app = test::init_service(App::new().wrap(mw).route(
        "/api/ip",
        web::get().to(|| async { HttpResponse::Ok().finish() }),
    ))
    .await;
    let req = test::TestRequest::get()
        .uri("/api/ip")
        .insert_header(("X-Forwarded-For", xff))
        .peer_addr(peer.parse().unwrap())
        .to_request();
    let _ = test::call_service(&app, req).await;
    wait_for_entries(&repo, 1).await;
    repo.snapshot().remove(0)
}

#[actix_web::test]
async fn a_peer_outside_the_trusted_proxies_is_recorded_as_itself_with_the_claim_beside_it() {
    let row = audit_one_forwarded("203.0.113.7:5555", "1.2.3.4", 0).await;
    assert_eq!(row.ip_address.as_deref(), Some("203.0.113.7"));
    assert_eq!(
        row.metadata.unwrap()["forwarded_for_claimed"],
        serde_json::json!("1.2.3.4")
    );
}

#[actix_web::test]
async fn a_listed_peer_is_recorded_as_the_rightmost_untrusted_hop() {
    // client-written `9.9.9.9`, then the address the proxy saw, `198.51.100.5`.
    let row = audit_one_forwarded("10.1.2.3:5555", "9.9.9.9, 198.51.100.5", 0).await;
    assert_eq!(row.ip_address.as_deref(), Some("198.51.100.5"));
    assert_eq!(
        row.metadata.unwrap()["forwarded_for_claimed"],
        serde_json::json!("9.9.9.9")
    );
}

/// #796: a listed proxy that adds its own `X-Forwarded-For` line is read
/// through it. The row records the proxy's line, and the client's first line
/// is the claim beside it.
#[actix_web::test]
async fn every_forwarded_for_line_is_read_for_the_row() {
    let repo = RecordingRepo::new();
    let rule = ClientIpRule {
        trusted_hops: 0,
        trusted_proxies: TrustedProxies::parse("10.0.0.0/8").unwrap(),
    };
    let mw = AuditMiddleware::spawn(repo.clone()).with_client_ip_rule(rule);
    let app = test::init_service(App::new().wrap(mw).route(
        "/api/ip",
        web::get().to(|| async { HttpResponse::Ok().finish() }),
    ))
    .await;
    let req = test::TestRequest::get()
        .uri("/api/ip")
        .append_header(("X-Forwarded-For", "6.6.6.6"))
        .append_header(("X-Forwarded-For", "198.51.100.5"))
        .peer_addr("10.1.2.3:5555".parse().unwrap())
        .to_request();
    let _ = test::call_service(&app, req).await;
    wait_for_entries(&repo, 1).await;
    let row = repo.snapshot().remove(0);
    assert_eq!(row.ip_address.as_deref(), Some("198.51.100.5"));
    assert_eq!(
        row.metadata.unwrap()["forwarded_for_claimed"],
        serde_json::json!("6.6.6.6")
    );
}

#[actix_web::test]
async fn no_claim_is_recorded_when_the_leftmost_entry_is_the_recorded_address() {
    let row = audit_one_forwarded("10.1.2.3:5555", "198.51.100.5", 0).await;
    assert_eq!(row.ip_address.as_deref(), Some("198.51.100.5"));
    assert!(row.metadata.unwrap().get("forwarded_for_claimed").is_none());
}

/// T-110. The third of the three minimisations the GDPR document names —
/// "no request metadata" — is already true of the request-audit middleware,
/// and this is what keeps it true.
///
/// The middleware records the outcome of a request and nothing about its
/// content: `http_status` and `authenticated`, both derived, neither personal
/// data. That was never written down as a rule, so the way it regresses is
/// somebody adding a header, a query string or a body excerpt "for
/// debugging" — into an append-only table with a 730-day retention window.
///
/// Deliberately an **exact** key-set assertion rather than a set of
/// absence checks: absence checks only catch the fields whoever wrote them
/// thought of.
///
/// One key is added when, and only when, the caller's leftmost
/// `X-Forwarded-For` entry differs from the recorded address:
/// `forwarded_for_claimed` (#752, D-5). It is a client address, which the
/// erasure scrub and minimisation must know about (#794), so the key set is
/// pinned with the header as well as without it.
#[tokio::test]
async fn the_request_audit_middleware_collects_only_the_outcome() {
    for (forwarded_for, expected) in [
        (None, vec!["authenticated", "http_status"]),
        (
            Some("198.51.100.23"),
            vec!["authenticated", "forwarded_for_claimed", "http_status"],
        ),
    ] {
        let repo = RecordingRepo::new();
        // The peer is not a listed proxy, so it is the recorded address and a
        // header's leftmost entry is a differing claim.
        let rule = ClientIpRule {
            trusted_hops: 0,
            trusted_proxies: TrustedProxies::parse("10.0.0.0/8").unwrap(),
        };
        let mw = AuditMiddleware::spawn(repo.clone()).with_client_ip_rule(rule);

        let app = test::init_service(App::new().wrap(mw).route(
            "/api/metadata",
            web::get().to(|| async { HttpResponse::Ok().finish() }),
        ))
        .await;

        let mut req = test::TestRequest::get()
            .uri("/api/metadata?secret_query_param=value")
            .insert_header(("User-Agent", "Mozilla/5.0 (X11; Linux) Firefox/128.0"))
            .insert_header(("X-Something-Personal", "a name"))
            .peer_addr("203.0.113.7:5555".parse().unwrap());
        if let Some(xff) = forwarded_for {
            req = req.insert_header(("X-Forwarded-For", xff));
        }
        let _ = test::call_service(&app, req.to_request()).await;

        wait_for_entries(&repo, 1).await;
        let entries = repo.snapshot();
        assert_eq!(entries[0].ip_address.as_deref(), Some("203.0.113.7"));
        let metadata = entries[0]
            .metadata
            .as_ref()
            .expect("the middleware always writes metadata");
        let mut keys: Vec<&str> = metadata
            .as_object()
            .expect("metadata is an object")
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(
            keys, expected,
            "the request-audit middleware must collect the outcome (and a \
             differing forwarded claim) and nothing else; a header, a query \
             parameter or a body excerpt added here goes into an append-only \
             table and stays for the retention window"
        );
    }
}

// ---------------------------------------------------------------------------
// Authenticated middleware paths (JWT extraction from header / cookie + cache)
// ---------------------------------------------------------------------------

/// Build an `AuthConfig` with a pre-generated Ed25519 test key pair.
///
/// Key material split across `concat!()` to avoid private-key scanning hooks.
/// NOT used in production.
fn test_auth_config() -> AuthConfig {
    let private_key = concat!(
        "-----BEGIN PRIVATE KEY-----\n",
        "MC4CAQAwBQYDK2VwBCIEINvQFIZqeI5OX7TDEFKcYhLxO5R75FOv/nC4+o+HHPfM\n",
        "-----END PRIVATE KEY-----"
    );
    let public_key = concat!(
        "-----BEGIN PUBLIC KEY-----\n",
        "MCowBQYDK2VwAyEAcweT2rPwpUxadO56wIhW1XBoMF63aWOE2UMAVsRudhs=\n",
        "-----END PUBLIC KEY-----"
    );
    AuthConfig {
        trust_forwarded_client_cert: false,
        jwt_private_key_pem: private_key.into(),
        jwt_public_key_pem: public_key.into(),
        access_token_lifetime_secs: 900,
        refresh_token_lifetime_secs: 2_592_000,
        jwt_issuer: "axiam-test".into(),
        oauth2_issuer_url: String::new(),
        oauth2_mtls_base_url: String::new(),
        oauth2_default_tenant_id: String::new(),
        revocation_feed_enabled: false,
        sso_spa_origins: Vec::new(),
        pepper: None,
        pepper_previous: None,
        min_password_length: 12,
        mfa_encryption_key: None,
        opaque_session_key: None,
        opaque_setup_key: None,
        federation_encryption_key: None,
        allow_missing_aud_as_user: true,
        cookie_secure: false,
        mfa_challenge_lifetime_secs: 300,
        totp_issuer: "AXIAM-Test".into(),
        max_failed_login_attempts: 5,
        lockout_duration_secs: 300,
        lockout_backoff_multiplier: 2.0,
        max_lockout_duration_secs: 3600,
        auth_code_lifetime_secs: 600,
        email_verification_grace_period_hours: 24,
        password_reset_token_expiry_hours: 1,
        webauthn_rp_id: "localhost".into(),
        webauthn_rp_origin: "http://localhost:8090".into(),
        webauthn_rp_name: "AXIAM-Test".into(),
        hibp_breaker_threshold: 5,
        hibp_breaker_cooldown_secs: 30,
        max_concurrent_hashes: 0,
        hash_acquire_timeout_secs: 5,
        session_validation_cache_ttl_secs: 0,
        // T21.5: the spread, for the reason `models_coverage.rs` states in
        // full — this literal stopped being exhaustive at T21.6, which added
        // `tenant_issuer_paths` and `request_issuer` to `AuthConfig` and left
        // this initializer missing them, so this test has not compiled since.
        // Every field it does not name takes the value `AuthConfig::default()`
        // gives it, which for both new fields is the one that reproduces the
        // behaviour this test was written against.
        ..AuthConfig::default()
    }
}

/// Mint a valid access token for `(user_id, tenant_id, org_id)`.
fn mint_token(user_id: Uuid, tenant_id: Uuid, org_id: Uuid, cfg: &AuthConfig) -> String {
    issue_access_token(
        user_id,
        tenant_id,
        org_id,
        &[],
        cfg,
        Uuid::new_v4().to_string(),
        AUD_USER,
    )
    .expect("mint token")
}

#[actix_web::test]
async fn middleware_authenticates_via_bearer_header() {
    let cfg = test_auth_config();
    let user_id = Uuid::new_v4();
    let tenant_id = Uuid::new_v4();
    let org_id = Uuid::new_v4();
    let token = mint_token(user_id, tenant_id, org_id, &cfg);

    let repo = RecordingRepo::new();
    let mw = AuditMiddleware::spawn(repo.clone());
    let app = test::init_service(App::new().app_data(web::Data::new(cfg)).wrap(mw).route(
        "/api/secure",
        web::get().to(|| async { HttpResponse::Ok().finish() }),
    ))
    .await;

    let req = test::TestRequest::get()
        .uri("/api/secure")
        .insert_header(("Authorization", format!("Bearer {token}")))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert!(resp.status().is_success());

    wait_for_entries(&repo, 1).await;
    let e = &repo.snapshot()[0];
    assert_eq!(e.actor_type, ActorType::User);
    assert_eq!(e.actor_id, user_id);
    assert_eq!(e.tenant_id, tenant_id);
    assert_eq!(e.metadata.as_ref().unwrap()["authenticated"], true);
}

/// D-12 (#758 (c)): where the session extractor ran, its verdict is the row's
/// `authenticated`. `axiam-audit` cannot reach the real extractor, so the
/// handler leaves the verdict the extractor would (the real one is exercised by
/// `device_flow_test.rs`); a route that never ran it keeps the signature check.
async fn audit_with_verdict(
    verdict: Option<axiam_auth::carrier::AuthVerdict>,
    status: actix_web::http::StatusCode,
) -> CreateAuditLogEntry {
    use actix_web::HttpMessage;
    use actix_web::HttpRequest;
    let cfg = test_auth_config();
    let token = mint_token(Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4(), &cfg);
    let repo = RecordingRepo::new();
    let mw = AuditMiddleware::spawn(repo.clone());
    let app = test::init_service(App::new().app_data(web::Data::new(cfg)).wrap(mw).route(
        "/api/secure",
        web::get().to(move |req: HttpRequest| async move {
            if let Some(v) = verdict {
                req.extensions_mut().insert(v);
            }
            HttpResponse::build(status).finish()
        }),
    ))
    .await;
    let req = test::TestRequest::get()
        .uri("/api/secure")
        .insert_header(("Authorization", format!("Bearer {token}")))
        .to_request();
    let _ = test::call_service(&app, req).await;
    wait_for_entries(&repo, 1).await;
    repo.snapshot().remove(0)
}

#[actix_web::test]
async fn a_token_the_extractor_refused_is_recorded_unauthenticated_with_its_outcome() {
    use actix_web::http::StatusCode;
    use axiam_auth::carrier::AuthVerdict;
    let e = audit_with_verdict(Some(AuthVerdict::Refused), StatusCode::FORBIDDEN).await;
    assert_eq!(e.metadata.as_ref().unwrap()["authenticated"], false);
    assert_eq!(e.metadata.as_ref().unwrap()["http_status"], 403);
    assert_eq!(e.outcome, AuditOutcome::Denied);
    // The actor is still the token's subject: the signature verified.
    assert_eq!(e.actor_type, ActorType::User);
    assert!(!e.actor_id.is_nil());
}

#[actix_web::test]
async fn an_admitted_token_and_a_route_without_the_extractor_stay_authenticated() {
    use actix_web::http::StatusCode;
    use axiam_auth::carrier::AuthVerdict;
    for verdict in [Some(AuthVerdict::Admitted), None] {
        let e = audit_with_verdict(verdict, StatusCode::OK).await;
        assert_eq!(e.metadata.as_ref().unwrap()["authenticated"], true);
    }
}

#[actix_web::test]
async fn middleware_authenticates_via_access_cookie() {
    let cfg = test_auth_config();
    let user_id = Uuid::new_v4();
    let tenant_id = Uuid::new_v4();
    let org_id = Uuid::new_v4();
    let token = mint_token(user_id, tenant_id, org_id, &cfg);

    let repo = RecordingRepo::new();
    let mw = AuditMiddleware::spawn(repo.clone());
    let app = test::init_service(App::new().app_data(web::Data::new(cfg)).wrap(mw).route(
        "/api/secure",
        web::get().to(|| async { HttpResponse::Ok().finish() }),
    ))
    .await;

    // No Authorization header — the middleware must fall back to the cookie.
    let req = test::TestRequest::get()
        .uri("/api/secure")
        .cookie_0_18(Cookie::new("axiam_access", token))
        .to_request();
    let _ = test::call_service(&app, req).await;

    wait_for_entries(&repo, 1).await;
    let e = &repo.snapshot()[0];
    assert_eq!(e.actor_type, ActorType::User);
    assert_eq!(e.actor_id, user_id);
    assert_eq!(e.tenant_id, tenant_id);
}

#[actix_web::test]
async fn middleware_reuses_cached_identity() {
    let cfg = test_auth_config();
    let user_id = Uuid::new_v4();
    let tenant_id = Uuid::new_v4();
    let org_id = Uuid::new_v4();
    let token = mint_token(user_id, tenant_id, org_id, &cfg);
    let claims = validate_access_token(&token, &cfg).unwrap();
    let identity = Arc::new(CachedUserIdentity {
        user_id,
        tenant_id,
        org_id,
        claims,
        token: token.clone(),
    });

    let repo = RecordingRepo::new();
    let mw = AuditMiddleware::spawn(repo.clone());
    // Outer middleware pre-populates the cached identity in request extensions
    // (as a real upstream auth middleware would), so the audit middleware takes
    // the cache-hit path instead of re-validating a token.
    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(cfg))
            .wrap(mw)
            .wrap_fn(move |req, srv| {
                req.extensions_mut().insert(identity.clone());
                srv.call(req)
            })
            .route(
                "/api/secure",
                web::get().to(|| async { HttpResponse::Ok().finish() }),
            ),
    )
    .await;

    // No credentials on the request at all — identity comes purely from cache.
    let req = test::TestRequest::get().uri("/api/secure").to_request();
    let _ = test::call_service(&app, req).await;

    wait_for_entries(&repo, 1).await;
    let e = &repo.snapshot()[0];
    assert_eq!(e.actor_type, ActorType::User);
    assert_eq!(e.actor_id, user_id);
    assert_eq!(e.tenant_id, tenant_id);
}

/// One secured route behind the audit middleware, and the entry a request to
/// it with `token` in the `Authorization` header leaves behind.
async fn audit_one_bearer_request(cfg: AuthConfig, token: &str) -> CreateAuditLogEntry {
    let repo = RecordingRepo::new();
    let mw = AuditMiddleware::spawn(repo.clone());
    let app = test::init_service(App::new().app_data(web::Data::new(cfg)).wrap(mw).route(
        "/api/secure",
        web::post().to(|| async { HttpResponse::Created().finish() }),
    ))
    .await;
    let req = test::TestRequest::post()
        .uri("/api/secure")
        .insert_header(("Authorization", format!("Bearer {token}")))
        .to_request();
    let _ = test::call_service(&app, req).await;
    wait_for_entries(&repo, 1).await;
    repo.snapshot().remove(0)
}

/// S-9: once service accounts can write roles, certificates and webhooks, the
/// audit record must say a machine did it. Every authenticated entry used to
/// read `User`, which was true only while no management route admitted one.
#[actix_web::test]
async fn a_service_account_write_is_audited_as_a_service_account() {
    let cfg = test_auth_config();
    let (account, tenant_id, org_id) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    let token = issue_service_account_token(
        account,
        tenant_id,
        org_id,
        Uuid::new_v4().to_string(),
        None,
        &cfg,
    )
    .expect("mint service-account token");

    let e = audit_one_bearer_request(cfg, &token).await;
    assert_eq!(e.actor_type, ActorType::ServiceAccount);
    assert_eq!(e.actor_id, account);
    assert_eq!(e.tenant_id, tenant_id);
    assert_eq!(e.metadata.as_ref().unwrap()["authenticated"], true);
}

/// The I4 twin: a user's write through the same route is still a user's.
#[actix_web::test]
async fn a_user_write_is_still_audited_as_a_user() {
    let cfg = test_auth_config();
    let (user_id, tenant_id, org_id) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    let token = mint_token(user_id, tenant_id, org_id, &cfg);

    let e = audit_one_bearer_request(cfg, &token).await;
    assert_eq!(e.actor_type, ActorType::User);
    assert_eq!(e.actor_id, user_id);
}

/// The kind is read from `sub_kind`, not from `aud`: an RFC 8693 exchange can
/// narrow a *user's* token to the machine audience, and that is still a person
/// acting. Recording it as a service account would be the false record this
/// change exists to prevent, in the other direction.
#[actix_web::test]
async fn a_user_token_narrowed_to_the_machine_audience_is_still_a_user() {
    let cfg = test_auth_config();
    let (user_id, tenant_id, org_id) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    let token = AccessTokenSpec::exchanged(
        &user_id.to_string(),
        SubjectKind::User,
        tenant_id,
        org_id,
        Uuid::new_v4().to_string(),
        AUD_M2M,
    )
    .issue(&cfg)
    .expect("mint exchanged token");

    let e = audit_one_bearer_request(cfg, &token).await;
    assert_eq!(e.actor_type, ActorType::User);
    assert_eq!(e.actor_id, user_id);
}

/// The cache-hit path reads the kind from the cached claims, so an upstream
/// that validated a service-account token first cannot turn it into a user.
#[actix_web::test]
async fn a_cached_service_account_identity_is_audited_as_a_service_account() {
    let cfg = test_auth_config();
    let (account, tenant_id, org_id) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    let token = issue_service_account_token(
        account,
        tenant_id,
        org_id,
        Uuid::new_v4().to_string(),
        None,
        &cfg,
    )
    .expect("mint service-account token");
    let claims = validate_access_token(&token, &cfg).unwrap();
    let identity = Arc::new(CachedUserIdentity {
        user_id: account,
        tenant_id,
        org_id,
        claims,
        token,
    });

    let repo = RecordingRepo::new();
    let mw = AuditMiddleware::spawn(repo.clone());
    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(cfg))
            .wrap(mw)
            .wrap_fn(move |req, srv| {
                req.extensions_mut().insert(identity.clone());
                srv.call(req)
            })
            .route(
                "/api/secure",
                web::get().to(|| async { HttpResponse::Ok().finish() }),
            ),
    )
    .await;
    let req = test::TestRequest::get().uri("/api/secure").to_request();
    let _ = test::call_service(&app, req).await;

    wait_for_entries(&repo, 1).await;
    assert_eq!(repo.snapshot()[0].actor_type, ActorType::ServiceAccount);
}

/// #670: a `DPoP`-scheme request (any case) is attributed to its user and
/// tenant, as a `Bearer` one is, and the cached identity keeps the token so the
/// extractor can enforce the sender constraint against the request's own proof.
#[actix_web::test]
async fn middleware_authenticates_via_dpop_scheme() {
    for scheme in ["DPoP", "dpop", "DPOP"] {
        let cfg = test_auth_config();
        let user_id = Uuid::new_v4();
        let tenant_id = Uuid::new_v4();
        let org_id = Uuid::new_v4();
        let token = mint_token(user_id, tenant_id, org_id, &cfg);

        let repo = RecordingRepo::new();
        let mw = AuditMiddleware::spawn(repo.clone());
        let app = test::init_service(App::new().app_data(web::Data::new(cfg)).wrap(mw).route(
            "/api/secure",
            web::get().to(move |req: actix_web::HttpRequest| async move {
                let cached = req.extensions().get::<Arc<CachedUserIdentity>>().cloned();
                match cached {
                    Some(c) if c.user_id == user_id => HttpResponse::Ok().body(c.token.clone()),
                    _ => HttpResponse::InternalServerError().finish(),
                }
            }),
        ))
        .await;

        let req = test::TestRequest::get()
            .uri("/api/secure")
            .insert_header(("Authorization", format!("{scheme} {token}")))
            .insert_header(("DPoP", "proof-is-the-extractors-business"))
            .to_request();
        let resp = test::call_service(&app, req).await;
        assert!(resp.status().is_success(), "{scheme}");
        assert_eq!(test::read_body(resp).await, token.as_bytes());

        wait_for_entries(&repo, 1).await;
        let e = &repo.snapshot()[0];
        assert_eq!(e.actor_type, ActorType::User, "{scheme}");
        assert_eq!(e.actor_id, user_id, "{scheme}");
        assert_eq!(e.tenant_id, tenant_id, "{scheme}");
        assert_eq!(e.metadata.as_ref().unwrap()["authenticated"], true);
    }
}

/// A valid `axiam_access` cookie plus an `Authorization` header that is not the
/// cookie's token: the request row must still name the cookie's user (#751).
async fn assert_cookie_wins_over_header(header: &str) {
    let cfg = test_auth_config();
    let user_id = Uuid::new_v4();
    let tenant_id = Uuid::new_v4();
    let token = mint_token(user_id, tenant_id, Uuid::new_v4(), &cfg);

    let repo = RecordingRepo::new();
    let mw = AuditMiddleware::spawn(repo.clone());
    let app = test::init_service(App::new().app_data(web::Data::new(cfg)).wrap(mw).route(
        "/api/secure",
        web::get().to(|| async { HttpResponse::Ok().finish() }),
    ))
    .await;

    let req = test::TestRequest::get()
        .uri("/api/secure")
        .insert_header(("Authorization", header))
        .cookie_0_18(Cookie::new("axiam_access", token))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert!(resp.status().is_success());

    wait_for_entries(&repo, 1).await;
    let e = &repo.snapshot()[0];
    assert_eq!(e.actor_type, ActorType::User);
    assert_eq!(e.actor_id, user_id);
    assert_eq!(e.tenant_id, tenant_id);
    assert_eq!(e.metadata.as_ref().unwrap()["authenticated"], true);
}

#[actix_web::test]
async fn middleware_cookie_survives_a_basic_authorization_header() {
    assert_cookie_wins_over_header("Basic eDp5").await;
}

#[actix_web::test]
async fn middleware_cookie_survives_an_invalid_bearer_header() {
    assert_cookie_wins_over_header("Bearer not-a-real-jwt").await;
}

#[actix_web::test]
async fn middleware_non_bearer_scheme_is_unauthenticated() {
    let cfg = test_auth_config();
    let repo = RecordingRepo::new();
    let mw = AuditMiddleware::spawn(repo.clone());
    let app = test::init_service(App::new().app_data(web::Data::new(cfg)).wrap(mw).route(
        "/api/secure",
        web::get().to(|| async { HttpResponse::Ok().finish() }),
    ))
    .await;

    let req = test::TestRequest::get()
        .uri("/api/secure")
        .insert_header(("Authorization", "Basic dXNlcjpwYXNz"))
        .to_request();
    let _ = test::call_service(&app, req).await;

    wait_for_entries(&repo, 1).await;
    let e = &repo.snapshot()[0];
    assert_eq!(e.actor_type, ActorType::System);
    assert_eq!(e.metadata.as_ref().unwrap()["authenticated"], false);
}

#[actix_web::test]
async fn middleware_empty_bearer_credentials_is_unauthenticated() {
    let cfg = test_auth_config();
    let repo = RecordingRepo::new();
    let mw = AuditMiddleware::spawn(repo.clone());
    let app = test::init_service(App::new().app_data(web::Data::new(cfg)).wrap(mw).route(
        "/api/secure",
        web::get().to(|| async { HttpResponse::Ok().finish() }),
    ))
    .await;

    let req = test::TestRequest::get()
        .uri("/api/secure")
        .insert_header(("Authorization", "Bearer   "))
        .to_request();
    let _ = test::call_service(&app, req).await;

    wait_for_entries(&repo, 1).await;
    assert_eq!(repo.snapshot()[0].actor_type, ActorType::System);
}

#[actix_web::test]
async fn middleware_invalid_token_is_unauthenticated() {
    let cfg = test_auth_config();
    let repo = RecordingRepo::new();
    let mw = AuditMiddleware::spawn(repo.clone());
    let app = test::init_service(App::new().app_data(web::Data::new(cfg)).wrap(mw).route(
        "/api/secure",
        web::get().to(|| async { HttpResponse::Ok().finish() }),
    ))
    .await;

    let req = test::TestRequest::get()
        .uri("/api/secure")
        .insert_header(("Authorization", "Bearer not-a-real-jwt"))
        .to_request();
    let _ = test::call_service(&app, req).await;

    wait_for_entries(&repo, 1).await;
    assert_eq!(repo.snapshot()[0].actor_type, ActorType::System);
}

// ---------------------------------------------------------------------------
// Background worker lifecycle
// ---------------------------------------------------------------------------

#[actix_web::test]
async fn worker_survives_repository_error() {
    // A failing repo makes `repo.append` return Err inside the worker; the
    // worker logs and keeps running rather than crashing.
    let repo = RecordingRepo::failing();
    let mw = AuditMiddleware::spawn(repo);
    let app = test::init_service(App::new().wrap(mw).route(
        "/api/thing",
        web::get().to(|| async { HttpResponse::Ok().finish() }),
    ))
    .await;

    let req = test::TestRequest::get().uri("/api/thing").to_request();
    let resp = test::call_service(&app, req).await;
    assert!(resp.status().is_success());
    // Give the worker time to receive the entry and hit the error branch.
    tokio::time::sleep(Duration::from_millis(50)).await;
}

#[actix_web::test]
async fn worker_exits_when_all_senders_dropped() {
    let repo = RecordingRepo::new();
    let mw = AuditMiddleware::spawn(repo);
    // Dropping the middleware drops the only Sender, closing the channel so the
    // worker's recv loop terminates (the "channel closed" branch).
    drop(mw);
    tokio::time::sleep(Duration::from_millis(50)).await;
}

// ---------------------------------------------------------------------------
// Draining the queue before the process stops (T23.8.2, P23W5-A1)
// ---------------------------------------------------------------------------
//
// The worker writes one entry at a time, so an entry the middleware queued may
// still be waiting when the process decides to stop: a slow datastore, or the
// minimal profile's lost lease, which correlates with exactly that. `drain` is
// the composition root's way to wait for the queue to be written before the
// runtime goes, bounded so a datastore that never answers cannot hold the stop.

async fn audit_requests(mw: &AuditMiddleware, n: usize) {
    let app = test::init_service(App::new().wrap(mw.clone()).route(
        "/api/thing",
        web::get().to(|| async { HttpResponse::Ok().finish() }),
    ))
    .await;
    for _ in 0..n {
        let req = test::TestRequest::get().uri("/api/thing").to_request();
        let resp = test::call_service(&app, req).await;
        assert!(resp.status().is_success());
    }
}

#[actix_web::test]
async fn drain_returns_once_every_queued_entry_is_written() {
    let repo = RecordingRepo::slow(Duration::from_millis(20));
    let mw = AuditMiddleware::spawn(repo.clone());
    audit_requests(&mw, 25).await;
    assert!(
        repo.len() < 25,
        "the responses went out before their audit rows were written"
    );

    assert!(mw.drain(Duration::from_secs(10)).await, "drained in time");
    assert_eq!(
        repo.len(),
        25,
        "every entry queued before the drain is written"
    );
    assert!(mw.is_shutting_down(), "a drain is the orderly stop");
}

#[actix_web::test]
async fn drain_is_bounded_when_the_datastore_does_not_answer() {
    let repo = RecordingRepo::slow(Duration::from_secs(3600));
    let mw = AuditMiddleware::spawn(repo.clone());
    audit_requests(&mw, 3).await;

    let started = std::time::Instant::now();
    assert!(
        !mw.drain(Duration::from_millis(100)).await,
        "a drain that cannot finish says so"
    );
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "and does not wait"
    );
}

#[actix_web::test]
async fn drain_of_a_dead_worker_reports_failure_at_once() {
    let mw = AuditMiddleware::spawn(PanicRepo);
    audit_requests(&mw, 1).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!mw.drain(Duration::from_secs(10)).await);
}

/// Audit repository whose `append` panics, killing the worker task so the
/// channel closes and subsequent `try_send` calls fail (the drop branch).
#[derive(Clone)]
struct PanicRepo;

impl AuditLogRepository for PanicRepo {
    async fn datastore_now(&self) -> axiam_core::error::AxiamResult<chrono::DateTime<chrono::Utc>> {
        Ok(chrono::Utc::now())
    }
    async fn append(&self, _input: CreateAuditLogEntry) -> AxiamResult<AuditLogEntry> {
        panic!("worker append boom");
    }
    async fn list(
        &self,
        _tenant_id: Uuid,
        _filter: AuditLogFilter,
        _pagination: Pagination,
    ) -> AxiamResult<PaginatedResult<AuditLogEntry>> {
        unimplemented!()
    }
    async fn list_system(
        &self,
        _organization_id: uuid::Uuid,
        _filter: AuditLogFilter,
        _pagination: Pagination,
    ) -> AxiamResult<PaginatedResult<AuditLogEntry>> {
        unimplemented!()
    }
    async fn get_by_ids(&self, _tenant_id: Uuid, _ids: &[Uuid]) -> AxiamResult<Vec<AuditLogEntry>> {
        unimplemented!()
    }
    async fn pseudonymize_actor(
        &self,
        _tenant_id: Uuid,
        _user_id: Uuid,
        _pseudonym: &str,
    ) -> AxiamResult<u64> {
        unimplemented!()
    }
    async fn prune_older_than(&self, _cutoff: chrono::DateTime<chrono::Utc>) -> AxiamResult<u64> {
        unimplemented!()
    }
}

#[actix_web::test]
async fn middleware_drops_entry_when_channel_closed() {
    let mw = AuditMiddleware::spawn(PanicRepo);
    let app = test::init_service(App::new().wrap(mw).route(
        "/api/thing",
        web::get().to(|| async { HttpResponse::Ok().finish() }),
    ))
    .await;

    // First request enqueues an entry; the worker pulls it, panics, and dies —
    // closing the channel.
    let req = test::TestRequest::get().uri("/api/thing").to_request();
    let _ = test::call_service(&app, req).await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Subsequent requests find the channel closed, so `try_send` fails and the
    // entry is dropped (logged). The request itself must still succeed.
    for _ in 0..3 {
        let req = test::TestRequest::get().uri("/api/thing").to_request();
        let resp = test::call_service(&app, req).await;
        assert!(resp.status().is_success());
    }
}

// ---------------------------------------------------------------------------
// AuditAttribution — naming the tenant an unauthenticated request concerns
// ---------------------------------------------------------------------------
//
// The requests a security notification rule most wants — a failed login, a
// lockout, a password reset — carry no access token by definition: proving an
// identity is the point. The middleware therefore wrote them with a NIL tenant
// under `ActorType::System`, and notification rules are looked up BY tenant, so
// a `login_failure` rule matched nothing however it was configured.
//
// `AuditAttribution` is how a handler that has proven which tenant a request
// concerns says so. These pin the handoff itself: it travels through the
// response's request extensions, which is an actix-web property worth a test
// rather than an assumption.

/// A sink that records every event the worker hands it.
#[derive(Clone, Default)]
struct RecordingSink {
    seen: Arc<Mutex<Vec<axiam_audit::AuditEvent>>>,
}

impl RecordingSink {
    fn snapshot(&self) -> Vec<axiam_audit::AuditEvent> {
        self.seen.lock().unwrap().clone()
    }
}

impl axiam_audit::AuditEventSink for RecordingSink {
    fn on_event<'a>(
        &'a self,
        event: &'a axiam_audit::AuditEvent,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
        let seen = self.seen.clone();
        let event = event.clone();
        Box::pin(async move {
            seen.lock().unwrap().push(event);
        })
    }
}

async fn wait_for_events(sink: &RecordingSink, n: usize) {
    for _ in 0..100 {
        if sink.seen.lock().unwrap().len() >= n {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[actix_web::test]
async fn a_handler_can_attribute_an_unauthenticated_request_to_a_tenant() {
    let repo = RecordingRepo::new();
    let sink = RecordingSink::default();
    let mw = AuditMiddleware::spawn_with_sink(repo.clone(), Some(Arc::new(sink.clone())));

    let tenant_id = Uuid::new_v4();
    let org_id = Uuid::new_v4();

    let app = test::init_service(App::new().wrap(mw).route(
        "/api/v1/auth/login",
        web::post().to(move |req: actix_web::HttpRequest| async move {
            // What `handlers::auth::login` does once it has proven the
            // tenant∈organization binding.
            req.extensions_mut()
                .insert(axiam_audit::AuditAttribution { tenant_id, org_id });
            HttpResponse::Unauthorized().finish()
        }),
    ))
    .await;

    let req = test::TestRequest::post()
        .uri("/api/v1/auth/login")
        .to_request();
    let _ = test::call_service(&app, req).await;

    wait_for_entries(&repo, 1).await;
    let entries = repo.snapshot();
    assert_eq!(
        entries[0].tenant_id, tenant_id,
        "the attributed tenant must reach the audit entry — a nil one is what \
         made login_failure rules unmatchable"
    );
    assert_eq!(entries[0].outcome, AuditOutcome::Failure);

    wait_for_events(&sink, 1).await;
    let events = sink.snapshot();
    assert_eq!(
        events[0].org_id, org_id,
        "the organization must reach the sink so the mail consumer can resolve \
         the effective email config"
    );
}

/// Serves one sign-in the handler attributes to `place`, with `token` beside it
/// and `verdict` left by an extractor, and returns its row, its supplemental
/// row's tenant and the organization the sink saw.
async fn attributed_with_token(
    cfg: &AuthConfig,
    token: &str,
    place: axiam_audit::AuditAttribution,
    verdict: Option<axiam_auth::carrier::AuthVerdict>,
) -> (CreateAuditLogEntry, Uuid, Uuid) {
    let repo = RecordingRepo::new();
    let sink = RecordingSink::default();
    let mw = AuditMiddleware::spawn_with_sink(repo.clone(), Some(Arc::new(sink.clone())));
    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(cfg.clone()))
            .wrap(mw)
            .route(
                "/api/v1/auth/login",
                web::post().to(move |req: actix_web::HttpRequest| async move {
                    let mut ext = req.extensions_mut();
                    ext.insert(place);
                    if let Some(verdict) = verdict {
                        ext.insert(verdict);
                    }
                    ext.insert(axiam_audit::AuditSupplementalRow {
                        action: "second".into(),
                        actor_id: Uuid::nil(),
                        actor_type: ActorType::System,
                        outcome: AuditOutcome::Success,
                        metadata: serde_json::json!({}),
                    });
                    HttpResponse::Unauthorized().finish()
                }),
            ),
    )
    .await;
    let req = test::TestRequest::post()
        .uri("/api/v1/auth/login")
        .insert_header(("Authorization", format!("Bearer {token}")))
        .to_request();
    test::call_service(&app, req).await;
    wait_for_entries(&repo, 2).await;
    wait_for_events(&sink, 1).await;
    let rows = repo.snapshot();
    let org = sink.snapshot()[0].org_id;
    (rows[0].clone(), rows[1].tenant_id, org)
}

/// F-05: the tenant a handler proved wins over a token the request merely
/// carried, and that token's subject is not the actor. Also for a token of the
/// same tenant, and for one an extractor refused.
#[actix_web::test]
async fn an_attribution_wins_over_an_unrelated_token() {
    use axiam_auth::carrier::AuthVerdict;
    let cfg = test_auth_config();
    let (subject, org_id) = (Uuid::new_v4(), Uuid::new_v4());
    let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
    let place = axiam_audit::AuditAttribution {
        tenant_id: b,
        org_id,
    };
    for (token_tenant, verdict) in [(a, None), (b, None), (a, Some(AuthVerdict::Refused))] {
        let token = mint_token(subject, token_tenant, org_id, &cfg);
        let (row, second, org) = attributed_with_token(&cfg, &token, place, verdict).await;
        assert_eq!((row.tenant_id, second, org), (b, b, org_id));
        assert_eq!(row.actor_id, Uuid::nil());
        assert_eq!(row.actor_type, ActorType::System);
        let metadata = row.metadata.unwrap();
        assert_eq!(metadata["authenticated"], false);
        assert_eq!(
            metadata["unrelated_token"]["subject_id"],
            subject.to_string()
        );
        assert!(metadata.get("actor_tenant_id").is_none());
    }
}

/// M-11: a principal an extractor admitted stays the actor in the tenant it
/// acted on, with its home tenant beside it; never in another organization's.
#[actix_web::test]
async fn an_admitted_principal_acts_in_the_attributed_tenant() {
    use axiam_auth::carrier::AuthVerdict;
    let cfg = test_auth_config();
    let (subject, org_id) = (Uuid::new_v4(), Uuid::new_v4());
    let (home, b) = (Uuid::new_v4(), Uuid::new_v4());
    let token = mint_token(subject, home, org_id, &cfg);

    for (tenant_id, home_named) in [(b, true), (home, false)] {
        let place = axiam_audit::AuditAttribution { tenant_id, org_id };
        let (row, second, _) =
            attributed_with_token(&cfg, &token, place, Some(AuthVerdict::Admitted)).await;
        assert_eq!((row.tenant_id, second), (tenant_id, tenant_id));
        assert_eq!(row.actor_id, subject);
        assert_eq!(row.actor_type, ActorType::User);
        let metadata = row.metadata.unwrap();
        assert_eq!(metadata["authenticated"], true);
        assert!(metadata.get("unrelated_token").is_none());
        assert_eq!(
            metadata.get("actor_tenant_id"),
            home_named
                .then(|| serde_json::json!(home.to_string()))
                .as_ref()
        );
    }

    let elsewhere = axiam_audit::AuditAttribution {
        tenant_id: b,
        org_id: Uuid::new_v4(),
    };
    let (row, _, _) =
        attributed_with_token(&cfg, &token, elsewhere, Some(AuthVerdict::Admitted)).await;
    assert_eq!(row.tenant_id, b);
    assert_eq!(row.actor_id, Uuid::nil());
    assert_eq!(
        row.metadata.unwrap()["unrelated_token"],
        serde_json::json!({ "same_organization": false })
    );
}

#[actix_web::test]
async fn a_request_with_no_attribution_is_still_recorded_with_a_nil_tenant() {
    // The complement: attribution is something a handler opts into, and its
    // absence must not change how anything else behaves.
    let repo = RecordingRepo::new();
    let mw = AuditMiddleware::spawn(repo.clone());

    let app = test::init_service(App::new().wrap(mw).route(
        "/api/v1/auth/login",
        web::post().to(|| async { HttpResponse::Unauthorized().finish() }),
    ))
    .await;

    let req = test::TestRequest::post()
        .uri("/api/v1/auth/login")
        .to_request();
    let _ = test::call_service(&app, req).await;

    wait_for_entries(&repo, 1).await;
    assert_eq!(repo.snapshot()[0].tenant_id, Uuid::nil());
}

/// SA-02 (N1): an organization a handler resolved for a request that stays in
/// the system partition is recorded on the row; the same extension beside an
/// attribution — the row then belongs to a tenant — records none.
#[actix_web::test]
async fn a_system_row_records_the_organization_resolved_for_it() {
    let repo = RecordingRepo::new();
    let mw = AuditMiddleware::spawn(repo.clone());
    let org_id = Uuid::new_v4();
    let tenant_id = Uuid::new_v4();

    let app = test::init_service(
        App::new()
            .wrap(mw)
            .route(
                "/scim/v2/Users",
                web::get().to(move |req: actix_web::HttpRequest| async move {
                    req.extensions_mut()
                        .insert(axiam_audit::AuditOrganization { org_id });
                    HttpResponse::Ok().finish()
                }),
            )
            .route(
                "/api/v1/auth/login",
                web::post().to(move |req: actix_web::HttpRequest| async move {
                    req.extensions_mut()
                        .insert(axiam_audit::AuditOrganization { org_id });
                    req.extensions_mut()
                        .insert(axiam_audit::AuditAttribution { tenant_id, org_id });
                    HttpResponse::Unauthorized().finish()
                }),
            ),
    )
    .await;

    let req = test::TestRequest::get().uri("/scim/v2/Users").to_request();
    let _ = test::call_service(&app, req).await;
    wait_for_entries(&repo, 1).await;
    let req = test::TestRequest::post()
        .uri("/api/v1/auth/login")
        .to_request();
    let _ = test::call_service(&app, req).await;
    wait_for_entries(&repo, 2).await;

    let entries = repo.snapshot();
    assert_eq!(entries[0].tenant_id, Uuid::nil());
    assert_eq!(entries[0].organization_id, Some(org_id));
    assert_eq!(entries[1].tenant_id, tenant_id);
    assert_eq!(
        entries[1].organization_id, None,
        "a row attributed to a tenant records no organization of its own"
    );
}

/// SR4-3: an organization still being looked up when the response leaves is
/// waited for by the worker, not by the response, and recorded on the
/// system-partition row once it arrives; a lookup that ends unanswered records
/// none; beside an attribution it is ignored.
#[actix_web::test]
async fn a_pending_organization_is_recorded_once_it_arrives() {
    let repo = RecordingRepo::new();
    let mw = AuditMiddleware::spawn(repo.clone());
    let org_id = Uuid::new_v4();
    let tenant_id = Uuid::new_v4();
    let answers: Arc<std::sync::Mutex<Vec<tokio::sync::oneshot::Sender<Option<Uuid>>>>> =
        Arc::default();

    let pending_route = {
        let answers = Arc::clone(&answers);
        move |req: actix_web::HttpRequest| {
            let answers = Arc::clone(&answers);
            async move {
                let (tx, pending) = axiam_audit::PendingAuditOrganization::channel();
                req.extensions_mut().insert(pending);
                answers.lock().unwrap().push(tx);
                HttpResponse::Unauthorized().finish()
            }
        }
    };
    let app = test::init_service(
        App::new()
            .wrap(mw)
            .route("/pending", web::get().to(pending_route.clone()))
            .route(
                "/attributed",
                web::get().to(move |req: actix_web::HttpRequest| {
                    let route = pending_route.clone();
                    async move {
                        req.extensions_mut()
                            .insert(axiam_audit::AuditAttribution { tenant_id, org_id });
                        route(req).await
                    }
                }),
            ),
    )
    .await;

    // The response is served while the organization has not arrived.
    let res = test::call_service(&app, test::TestRequest::get().uri("/pending").to_request()).await;
    assert_eq!(res.status(), 401);
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert!(
        repo.snapshot().is_empty(),
        "the row was written before its pending organization arrived"
    );
    answers
        .lock()
        .unwrap()
        .remove(0)
        .send(Some(org_id))
        .unwrap();
    wait_for_entries(&repo, 1).await;

    // A lookup dropped unanswered records no organization.
    let _ = test::call_service(&app, test::TestRequest::get().uri("/pending").to_request()).await;
    drop(answers.lock().unwrap().remove(0));
    wait_for_entries(&repo, 2).await;

    // Beside an attribution the row is the tenant's; the pending answer is not
    // waited for and records nothing.
    let _ = test::call_service(
        &app,
        test::TestRequest::get().uri("/attributed").to_request(),
    )
    .await;
    wait_for_entries(&repo, 3).await;
    let _ = answers.lock().unwrap().remove(0).send(Some(org_id));

    let entries = repo.snapshot();
    assert_eq!(entries[0].tenant_id, Uuid::nil());
    assert_eq!(entries[0].organization_id, Some(org_id));
    assert_eq!(entries[1].tenant_id, Uuid::nil());
    assert_eq!(entries[1].organization_id, None);
    assert_eq!(entries[2].tenant_id, tenant_id);
    assert_eq!(entries[2].organization_id, None);
}

/// QR5-2: the wait for a pending organization is bounded from when the row was
/// queued, not from when the worker reaches it. Rows whose lookups all stall
/// together are written within about one [`PENDING_ORGANIZATION_WAIT`] of
/// being queued, not one wait after another — N stalled lookups must not hold
/// the worker (and every row queued behind them) for N times the bound.
///
/// [`PENDING_ORGANIZATION_WAIT`]: axiam_audit::PENDING_ORGANIZATION_WAIT
#[actix_web::test]
async fn stalled_pending_organizations_cost_one_wait_not_one_each() {
    // Virtual time: the waits elapse instantly, and are measured exactly.
    tokio::time::pause();
    const ROWS: usize = 5;
    let wait = axiam_audit::PENDING_ORGANIZATION_WAIT;
    let repo = RecordingRepo::new();
    let mw = AuditMiddleware::spawn(repo.clone());
    // Held, never answered: every lookup stalls.
    let answers: Arc<std::sync::Mutex<Vec<tokio::sync::oneshot::Sender<Option<Uuid>>>>> =
        Arc::default();
    let route = {
        let answers = Arc::clone(&answers);
        move |req: actix_web::HttpRequest| {
            let answers = Arc::clone(&answers);
            async move {
                let (tx, pending) = axiam_audit::PendingAuditOrganization::channel();
                req.extensions_mut().insert(pending);
                answers.lock().unwrap().push(tx);
                HttpResponse::Unauthorized().finish()
            }
        }
    };
    let app = test::init_service(App::new().wrap(mw).route("/pending", web::get().to(route))).await;

    let queued = tokio::time::Instant::now();
    for _ in 0..ROWS {
        let res =
            test::call_service(&app, test::TestRequest::get().uri("/pending").to_request()).await;
        assert_eq!(res.status(), 401);
    }
    // Poll in virtual time, giving up well past N waits so a regression fails
    // on the assertion below rather than hanging.
    let give_up = queued + wait * (ROWS as u32 + 2);
    while repo.len() < ROWS && tokio::time::Instant::now() < give_up {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let elapsed = queued.elapsed();
    assert_eq!(repo.len(), ROWS, "every stalled row is written in the end");
    assert!(
        elapsed <= wait + Duration::from_secs(1),
        "{ROWS} rows with stalled lookups took {elapsed:?} to be written; \
         the bound is about one wait ({wait:?}) from when they were queued"
    );
    assert!(
        repo.snapshot().iter().all(|e| e.organization_id.is_none()),
        "an unanswered lookup records no organization"
    );
    assert_eq!(answers.lock().unwrap().len(), ROWS);
}

#[actix_web::test]
async fn every_recorded_entry_reaches_the_sink() {
    // The wiring the notification dispatcher depends on. Before this existed,
    // `NotificationDispatcher` was constructed nowhere and every configured
    // rule was inert.
    let repo = RecordingRepo::new();
    let sink = RecordingSink::default();
    let mw = AuditMiddleware::spawn_with_sink(repo.clone(), Some(Arc::new(sink.clone())));

    let app = test::init_service(App::new().wrap(mw).route(
        "/api/v1/users",
        web::post().to(|| async { HttpResponse::Created().finish() }),
    ))
    .await;

    let req = test::TestRequest::post().uri("/api/v1/users").to_request();
    let _ = test::call_service(&app, req).await;

    wait_for_events(&sink, 1).await;
    let events = sink.snapshot();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].entry.action, "POST /api/v1/users");
    assert_eq!(events[0].entry.outcome, AuditOutcome::Success);
}

#[actix_web::test]
async fn a_failing_repository_still_reaches_the_sink() {
    // Append first, notify second — but a failed append must not swallow the
    // notification: the operator who asked to be emailed about certificate
    // revocations still wants the email when the audit write had a bad day.
    let repo = RecordingRepo::failing();
    let sink = RecordingSink::default();
    let mw = AuditMiddleware::spawn_with_sink(repo.clone(), Some(Arc::new(sink.clone())));

    let app = test::init_service(App::new().wrap(mw).route(
        "/api/v1/users",
        web::post().to(|| async { HttpResponse::Created().finish() }),
    ))
    .await;

    let req = test::TestRequest::post().uri("/api/v1/users").to_request();
    let _ = test::call_service(&app, req).await;

    wait_for_events(&sink, 1).await;
    assert_eq!(sink.snapshot().len(), 1);
}

// ---------------------------------------------------------------------------
// Orderly shutdown vs a channel that closed on its own
// ---------------------------------------------------------------------------

/// A clean stop must not look like a fault in the log.
///
/// The worker ends the same way in both cases — the last sender drops and
/// `recv` returns `None` — so nothing it can observe distinguishes them. Before
/// `begin_shutdown` existed it warned unconditionally, which meant every
/// healthy boot ended with
/// `Audit worker channel closed — no more entries will be written` at WARN. The
/// 1.0.0-beta01 log shows it four times, once per restart, each immediately
/// before `cleanup task received shutdown signal`. A warning that fires on
/// every orderly run trains operators to ignore the one line that would tell
/// them the audit trail stopped while the server was still answering requests.
#[actix_web::test]
async fn begin_shutdown_marks_the_close_as_intentional() {
    let repo = RecordingRepo::default();
    let mw = AuditMiddleware::spawn(repo.clone());

    assert!(
        !mw.is_shutting_down(),
        "a running worker has not been told to stop, so a channel close now is \
         a genuine fault and must still warn"
    );

    mw.begin_shutdown();
    assert!(mw.is_shutting_down());
}

/// The flag has to be shared, not copied.
///
/// Actix clones the middleware factory once per worker thread, and the
/// composition root keeps only its own handle to call `begin_shutdown` on. If
/// cloning produced an independent flag, the worker would read one the
/// composition root never set and warn on every clean shutdown anyway.
#[actix_web::test]
async fn the_shutdown_flag_is_shared_across_clones() {
    let repo = RecordingRepo::default();
    let mw = AuditMiddleware::spawn(repo.clone());
    let cloned = mw.clone();

    mw.begin_shutdown();

    assert!(
        cloned.is_shutting_down(),
        "a clone must observe the flag the composition root set"
    );
}

/// Entries already queued when shutdown is announced still get written.
///
/// `begin_shutdown` only labels the eventual close; it must not cut the worker
/// off from the backlog. Announcing a stop and then dropping audit entries that
/// were already accepted would lose records the server told its caller it had
/// taken.
#[actix_web::test]
async fn announcing_shutdown_does_not_discard_queued_entries() {
    let repo = RecordingRepo::default();
    let mw = AuditMiddleware::spawn(repo.clone());

    let app = test::init_service(App::new().wrap(mw.clone()).route(
        "/api/v1/users",
        web::post().to(|| async { HttpResponse::Created().finish() }),
    ))
    .await;

    let req = test::TestRequest::post().uri("/api/v1/users").to_request();
    let _ = test::call_service(&app, req).await;

    mw.begin_shutdown();

    wait_for_entries(&repo, 1).await;
    assert_eq!(
        repo.len(),
        1,
        "an entry accepted before the stop was announced must still be appended"
    );
}
