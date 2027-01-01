//! TA-32 (N-009, N-108): a flood of anonymous `401` / `404` requests costs no
//! other audit row, and a dead-letter line holds no full address when
//! minimisation is on. The datastore is a test double, no SurrealDB.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use actix_web::{App, HttpMessage, HttpRequest, HttpResponse, test, web};
use axiam_audit::middleware::AuditMiddleware;
use axiam_audit::{AuditAttribution, AuditSignInAttempt, DeadLetterWriter};
use axiam_auth::carrier::AuthVerdict;
use axiam_core::audit_minimisation::AuditMinimisation;
use axiam_core::error::{AxiamError, AxiamResult};
use axiam_core::models::audit::{AuditLogEntry, CreateAuditLogEntry};
use axiam_core::repository::{AuditLogFilter, AuditLogRepository, PaginatedResult, Pagination};
use chrono::Utc;
use tokio::sync::Semaphore;
use uuid::Uuid;

/// A datastore that takes no append until the gate is opened, then records the
/// rows in the order they arrive (or refuses them all).
#[derive(Clone)]
struct Datastore {
    gate: Arc<Semaphore>,
    fail: bool,
    rows: Arc<Mutex<Vec<String>>>,
}

impl Datastore {
    fn gated() -> Self {
        Self {
            gate: Arc::new(Semaphore::new(0)),
            fail: false,
            rows: Arc::default(),
        }
    }

    fn failing() -> Self {
        Self {
            gate: Arc::new(Semaphore::new(Semaphore::MAX_PERMITS)),
            fail: true,
            rows: Arc::default(),
        }
    }

    fn open(&self) {
        self.gate.add_permits(100_000);
    }

    fn rows(&self) -> Vec<String> {
        self.rows.lock().unwrap().clone()
    }
}

impl AuditLogRepository for Datastore {
    async fn datastore_now(&self) -> AxiamResult<chrono::DateTime<Utc>> {
        Ok(Utc::now())
    }
    async fn append(&self, input: CreateAuditLogEntry) -> AxiamResult<AuditLogEntry> {
        self.gate.acquire().await.unwrap().forget();
        if self.fail {
            return Err(AxiamError::Internal("datastore down".into()));
        }
        self.rows.lock().unwrap().push(input.action.clone());
        Ok(AuditLogEntry {
            id: Uuid::new_v4(),
            tenant_id: input.tenant_id,
            actor_id: input.actor_id,
            actor_type: input.actor_type,
            action: input.action,
            resource_id: input.resource_id,
            outcome: input.outcome,
            ip_address: input.ip_address,
            metadata: input.metadata.unwrap_or(serde_json::Value::Null),
            timestamp: Utc::now(),
            organization_id: None,
        })
    }
    async fn list(
        &self,
        _: Uuid,
        _: AuditLogFilter,
        _: Pagination,
    ) -> AxiamResult<PaginatedResult<AuditLogEntry>> {
        unimplemented!()
    }
    async fn list_system(
        &self,
        _: Uuid,
        _: AuditLogFilter,
        _: Pagination,
    ) -> AxiamResult<PaginatedResult<AuditLogEntry>> {
        unimplemented!()
    }
    async fn get_by_ids(&self, _: Uuid, _: &[Uuid]) -> AxiamResult<Vec<AuditLogEntry>> {
        unimplemented!()
    }
    async fn pseudonymize_actor(&self, _: Uuid, _: Uuid, _: &str) -> AxiamResult<u64> {
        unimplemented!()
    }
    async fn prune_older_than(&self, _: chrono::DateTime<Utc>) -> AxiamResult<u64> {
        unimplemented!()
    }
}

fn dlq_path() -> PathBuf {
    std::env::temp_dir().join(format!("axiam-audit-flood-dlq-{}.jsonl", Uuid::new_v4()))
}

/// What the session extractor leaves when it refuses a request.
async fn protected(req: HttpRequest) -> HttpResponse {
    req.extensions_mut().insert(AuthVerdict::Refused);
    HttpResponse::Unauthorized().finish()
}

macro_rules! app {
    ($mw:expr) => {
        test::init_service(
            App::new()
                .wrap($mw.clone())
                // Nested scopes, as the server mounts its routes.
                .service(web::scope("/t/{tenant}").service(
                    web::scope("/api/v1").route("/users", web::get().to(protected)),
                ))
                .route("/api/v1/users", web::get().to(protected))
                .route("/oauth2/userinfo", web::post().to(protected))
                .route(
                    "/api/v1/auth/login",
                    web::post().to(|| async { HttpResponse::Unauthorized().finish() }),
                )
                .route(
                    "/oauth2/token",
                    web::post().to(|req: HttpRequest| async move {
                        req.extensions_mut().insert(AuditSignInAttempt);
                        HttpResponse::Unauthorized().finish()
                    }),
                )
                // A handler's own refusal, with no extractor in front.
                .route(
                    "/oauth2/revoke",
                    web::post().to(|| async { HttpResponse::Unauthorized().finish() }),
                )
                .route(
                    "/api/v1/auth/refresh",
                    web::post().to(|req: HttpRequest| async move {
                        req.extensions_mut().insert(AuditAttribution {
                            tenant_id: Uuid::new_v4(),
                            org_id: Uuid::new_v4(),
                        });
                        HttpResponse::Unauthorized().finish()
                    }),
                )
                .route(
                    "/api/thing",
                    web::get().to(|| async { HttpResponse::Ok().finish() }),
                ),
        )
        .await
    };
}

/// Rows that carry a security decision, or somebody's credential.
fn kept_requests() -> Vec<(test::TestRequest, &'static str)> {
    vec![
        (test::TestRequest::get().uri("/api/thing"), "GET /api/thing"),
        (
            test::TestRequest::post().uri("/api/v1/auth/login"),
            "POST /api/v1/auth/login",
        ),
        (
            test::TestRequest::post().uri("/oauth2/token"),
            "POST /oauth2/token",
        ),
        (
            test::TestRequest::post().uri("/oauth2/revoke"),
            "POST /oauth2/revoke",
        ),
        (
            test::TestRequest::post().uri("/oauth2/userinfo"),
            "POST /oauth2/userinfo",
        ),
        (
            test::TestRequest::post().uri("/api/v1/auth/refresh"),
            "POST /api/v1/auth/refresh",
        ),
        (
            test::TestRequest::get()
                .uri("/api/v1/users")
                .insert_header(("Authorization", "Bearer refused")),
            "GET /api/v1/users",
        ),
    ]
}

const FLOOD: usize = 400;

#[actix_web::test]
async fn a_flood_of_anonymous_requests_loses_no_other_row() {
    let path = dlq_path();
    let store = Datastore::gated();
    let mw =
        AuditMiddleware::spawn_configured(store.clone(), None, DeadLetterWriter::spawn(&path), 64);
    let app = app!(mw);

    for i in 0..FLOOD {
        let uri = match i % 4 {
            0 => format!("/nothing/{i}"),
            1 => format!("/t/x/api/v1/nothing/{i}"),
            2 => "/t/x/api/v1/users".to_owned(),
            _ => "/api/v1/users".to_owned(),
        };
        let req = test::TestRequest::get().uri(&uri).to_request();
        test::call_service(&app, req).await;
    }
    for (req, _) in kept_requests() {
        test::call_service(&app, req.to_request()).await;
    }
    store.open();
    assert!(mw.drain(Duration::from_secs(20)).await);

    let rows = store.rows();
    for (_, action) in kept_requests() {
        assert!(rows.iter().any(|r| r == action), "lost: {action}");
    }
    let s = mw.loss().snapshot();
    assert_eq!(s.dropped, 0);
    assert!(!s.recent_loss);
    // Every flood row is either written or counted.
    let flood_written = rows.len() - kept_requests().len();
    assert_eq!(s.anonymous_dropped as usize + flood_written, FLOOD);
    assert!(s.anonymous_dropped > 0);
    // Dropped flood rows are not written to the file one by one.
    assert_eq!(std::fs::read_to_string(&path).unwrap_or_default(), "");
    let _ = std::fs::remove_file(path);
}

#[actix_web::test]
async fn the_drain_writes_the_anonymous_rows_after_the_others() {
    let store = Datastore::gated();
    let mw =
        AuditMiddleware::spawn_configured(store.clone(), None, DeadLetterWriter::disabled(), 64);
    let app = app!(mw);

    for uri in ["/nothing/a", "/nothing/b", "/api/thing"] {
        let req = test::TestRequest::get().uri(uri).to_request();
        test::call_service(&app, req).await;
    }
    store.open();
    assert!(mw.drain(Duration::from_secs(20)).await);

    assert_eq!(
        store.rows(),
        ["GET /api/thing", "GET /nothing/a", "GET /nothing/b"]
    );
}

#[actix_web::test]
async fn a_dead_letter_line_holds_no_full_address_when_minimisation_is_on() {
    let path = dlq_path();
    let mw = AuditMiddleware::spawn_configured(
        Datastore::failing(),
        None,
        DeadLetterWriter::spawn(&path),
        64,
    )
    .with_minimisation(AuditMinimisation::new(true));
    let app = app!(mw);

    let req = test::TestRequest::get()
        .uri("/api/thing")
        .peer_addr("203.0.113.77:4000".parse().unwrap())
        .insert_header(("X-Forwarded-For", "192.0.2.9, 198.51.100.23"))
        .to_request();
    test::call_service(&app, req).await;
    assert!(mw.drain(Duration::from_secs(20)).await);

    let line = std::fs::read_to_string(&path).expect("a line");
    // The recorded address, and the one the client claimed.
    assert!(line.contains("198.51.100.0/24"), "{line}");
    assert!(line.contains("192.0.2.0/24"), "{line}");
    assert!(!line.contains("198.51.100.23"), "{line}");
    assert!(!line.contains("192.0.2.9"), "{line}");
    let _ = std::fs::remove_file(path);
}
