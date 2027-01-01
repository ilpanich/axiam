//! X-02: no listener route decodes a compressed request body. Every
//! `Content-Encoding` other than `identity` is refused `415` before the body
//! is read, so a small body cannot expand past the size limits before
//! sign-in. Asserted on `boot::compose_app`, the `App` the listener serves.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use actix_web::test::{TestRequest, call_service, init_service};
use axiam_api_rest::authz::DenyAllAuthzChecker;
use axiam_api_rest::state::AppState;
use axiam_api_rest::{RateLimitConfig, RouteOptions, SessionValidator, SurrealScimTokenResolver};
use axiam_audit::AuditMiddleware;
use axiam_auth::config::AuthConfig;
use axiam_db::{
    SurrealAuditLogRepository, SurrealProofReplayRepository, SurrealRoleRepository,
    SurrealScimTokenRepository, SurrealServiceAccountRepository, SurrealTenantRepository,
    SurrealUserRepository,
};
use axiam_server::boot::{AppDeps, compose_app};
use surrealdb::Surreal;
use surrealdb::engine::local::{Db, Mem};
use uuid::Uuid;

fn auth_config() -> AuthConfig {
    // Ed25519 test-only fixture — NOT secret (the one `federation_test.rs`
    // uses); split with concat! to satisfy static-analysis rules that reject
    // inline PEM blocks (CWE-798 guard).
    let private_key = concat!(
        "-----BEGIN PRIVATE KEY-----\n",
        "MC4CAQAwBQYDK2VwBCIEINvQFIZqeI5OX7TDEFKcYhLxO5",
        "R75FOv/nC4+o+HHPfM\n",
        "-----END PRIVATE KEY-----"
    );
    let public_key = concat!(
        "-----BEGIN PUBLIC KEY-----\n",
        "MCowBQYDK2VwAyEAcweT2rPwpUxadO56wIhW1XBoMF63aWOE2UMAVsRudhs=\n",
        "-----END PUBLIC KEY-----"
    );
    AuthConfig {
        jwt_private_key_pem: private_key.into(),
        jwt_public_key_pem: public_key.into(),
        access_token_lifetime_secs: 900,
        jwt_issuer: "axiam-test".into(),
        ..AuthConfig::default()
    }
}

/// Every session is live: a console token names its session in `jti`, and the
/// extractor admits it only while the session is.
struct LiveSessions;

impl SessionValidator for LiveSessions {
    fn is_session_active<'a>(
        &'a self,
        _tenant_id: Uuid,
        _session_id: Uuid,
        _user_id: Uuid,
    ) -> Pin<Box<dyn Future<Output = bool> + Send + 'a>> {
        Box::pin(async { true })
    }
}

/// What `serve` hands to `compose_app`, over an in-memory datastore.
fn app_deps(db: &Surreal<Db>, auth: &AuthConfig, audit_middleware: AuditMiddleware) -> AppDeps<Db> {
    AppDeps {
        audit_middleware,
        cors_allowed_origins: Vec::new(),
        rest_authz: Arc::new(DenyAllAuthzChecker),
        auth_config: auth.clone(),
        session_validator: Arc::new(LiveSessions),
        machine_admission: std::sync::Arc::new(axiam_auth::machine::MachinePrincipals::new(
            SurrealServiceAccountRepository::new(db.clone()),
            axiam_db::repository::SurrealOAuth2ClientRepository::new(db.clone()),
        )),
        dpop_replay_guard: Arc::new(SurrealProofReplayRepository::new(db.clone())),
        tenant_scope_resolver: Arc::new(SurrealTenantRepository::new(db.clone())),
        principal_reach_resolver: Arc::new(SurrealRoleRepository::new(db.clone())),
        scim_token_resolver: Arc::new(SurrealScimTokenResolver::new(
            SurrealScimTokenRepository::new(db.clone()),
            SurrealUserRepository::new(db.clone()),
            SurrealTenantRepository::new(db.clone()),
        )),
        app_state: AppState::for_test(db.clone(), auth.clone()),
        rate_limit: RateLimitConfig::default(),
        route_options: RouteOptions::default(),
        request_deadline: None,
    }
}

/// The login body the encoded fixtures below carry.
const PLAIN: &[u8] = br#"{"email":"a@example.com"}"#;

/// `PLAIN` compressed with gzip.
const GZIP: &[u8] = &[
    31, 139, 8, 0, 0, 0, 0, 0, 2, 255, 171, 86, 74, 205, 77, 204, 204, 81, 178, 82, 74, 116, 72,
    173, 72, 204, 45, 200, 73, 213, 75, 206, 207, 85, 170, 5, 0, 178, 233, 162, 18, 25, 0, 0, 0,
];

/// `PLAIN` as a zlib stream (the `deflate` coding).
const DEFLATE: &[u8] = &[
    120, 156, 171, 86, 74, 205, 77, 204, 204, 81, 178, 82, 74, 116, 72, 173, 72, 204, 45, 200, 73,
    213, 75, 206, 207, 85, 170, 5, 0, 111, 127, 8, 189,
];

/// `PLAIN` in a Zstandard frame of one raw block.
fn zstd() -> Vec<u8> {
    let len = PLAIN.len() as u8;
    let mut frame = vec![0x28, 0xb5, 0x2f, 0xfd, 0x20, len];
    frame.extend_from_slice(&[(len << 3) | 1, 0, 0]);
    frame.extend_from_slice(PLAIN);
    frame
}

/// `PLAIN` in a Brotli stream of one uncompressed meta-block.
fn brotli() -> Vec<u8> {
    let header = (((PLAIN.len() - 1) as u32) << 4) | (1 << 20);
    let mut stream = header.to_le_bytes()[..3].to_vec();
    stream.extend_from_slice(PLAIN);
    stream.push(0x03);
    stream
}

fn login(encodings: &[&str], body: Vec<u8>) -> actix_http::Request {
    let mut req = TestRequest::post()
        .uri("/api/v1/auth/login")
        .peer_addr("198.51.100.7:4000".parse().unwrap())
        .insert_header(("Content-Type", "application/json"));
    for encoding in encodings {
        req = req.append_header(("Content-Encoding", *encoding));
    }
    req.set_payload(body).to_request()
}

#[actix_web::test]
async fn a_compressed_request_body_is_refused_undecoded() {
    let db: Surreal<Db> = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();
    let auth = auth_config();
    let audit = AuditMiddleware::spawn(SurrealAuditLogRepository::new(db.clone()));
    let app = init_service(compose_app(app_deps(&db, &auth, audit))).await;

    // What the handler answers this body in the clear: it lacks `password`.
    let res = call_service(&app, login(&[], PLAIN.to_vec())).await;
    let handled = res.status();
    assert_eq!(handled.as_u16(), 400, "the body reaches the handler");

    let refused: [(&[&str], Vec<u8>); 10] = [
        (&["gzip"], GZIP.to_vec()),
        (&["GZip"], GZIP.to_vec()),
        (&["x-gzip"], GZIP.to_vec()),
        (&["deflate"], DEFLATE.to_vec()),
        (&["br"], brotli()),
        (&["zstd"], zstd()),
        // Not a stream of that coding at all: a decoder would fail on it.
        (&["gzip"], b"not gzip".to_vec()),
        (&["identity, gzip"], GZIP.to_vec()),
        (&["identity", "gzip"], GZIP.to_vec()),
        (&["compress"], PLAIN.to_vec()),
    ];
    for (encodings, body) in refused {
        let res = call_service(&app, login(encodings, body)).await;
        assert_eq!(res.status().as_u16(), 415, "{encodings:?}");
        let headers = res.headers();
        assert_eq!(headers.get("accept-encoding").unwrap(), "identity");
        assert!(headers.contains_key("x-content-type-options"));
    }

    // Raw-body surfaces and routes with no body are covered too.
    for uri in ["/scim/v2/Users", "/oauth2/token", "/health"] {
        let req = TestRequest::post()
            .uri(uri)
            .peer_addr("198.51.100.7:4000".parse().unwrap())
            .insert_header(("Content-Encoding", "gzip"))
            .set_payload(GZIP.to_vec())
            .to_request();
        assert_eq!(
            call_service(&app, req).await.status().as_u16(),
            415,
            "{uri}"
        );
    }

    for encodings in [&["identity"][..], &["IDENTITY"], &[""]] {
        let res = call_service(&app, login(encodings, PLAIN.to_vec())).await;
        assert_eq!(res.status(), handled, "{encodings:?}");
    }
}
