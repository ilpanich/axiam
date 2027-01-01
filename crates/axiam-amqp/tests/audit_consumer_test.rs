//! Broker-free tests for `process_audit_event` — the pure
//! decode/verify/replay/parse/persist logic factored out of the audit AMQP
//! consumer loop (R1). Each test calls `process_audit_event` directly with a
//! real kv-mem `SurrealAuditLogRepository` (or a failing mock), a real
//! `SurrealAmqpNonceRepository`, and the HMAC signing helpers from
//! `axiam_amqp::messages` — no live RabbitMQ broker.
//!
//! Covered branches: valid Ack (event persisted), malformed JSON,
//! unsigned/invalid HMAC, key_version below minimum, stale `issued_at`, an
//! action reserved for the server's control records (R101W3-03), nonce
//! replay, nonce-store error, a suspended, deleted or unreadable tenant, unknown
//! actor_type, unknown outcome, and a persistence failure.

use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;

use axiam_amqp::audit_consumer::{AuditIngestOutcome, process_audit_delivery, process_audit_event};
use axiam_amqp::messages::{
    AuditEventMessage, CURRENT_KEY_VERSION, derive_tenant_key, sign_payload,
};
use axiam_core::error::{AxiamError, AxiamResult};
use axiam_core::models::audit::{AuditLogEntry, CreateAuditLogEntry};
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::tenant::{
    CreateTenant, TenantAdmission, TenantKind, TenantStatus, UpdateTenant,
};
use axiam_core::repository::{
    AmqpNonceRepository, AuditLogFilter, AuditLogRepository, OrganizationRepository,
    PaginatedResult, Pagination, TenantRepository,
};
use axiam_db::SurrealAmqpNonceRepository;
use axiam_db::repository::{
    SurrealAuditLogRepository, SurrealOrganizationRepository, SurrealTenantRepository,
};
use chrono::{DateTime, Duration, Utc};
use surrealdb::Surreal;
use surrealdb::engine::local::{Db, Mem};
use uuid::Uuid;

const MASTER: &[u8] = b"test-amqp-master-signing-key-for-audit";

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

async fn setup_db() -> Surreal<Db> {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();
    db
}

fn skew() -> Duration {
    Duration::seconds(300)
}

/// Build and sign an `AuditEventMessage`, returning the wire bytes.
#[allow(clippy::too_many_arguments)]
fn signed_event(
    tenant_id: Uuid,
    actor_id: Uuid,
    actor_type: &str,
    outcome: &str,
    action: &str,
    key_version: u8,
    issued_at: DateTime<Utc>,
    nonce: Uuid,
) -> Vec<u8> {
    let mut msg = AuditEventMessage {
        tenant_id,
        actor_id,
        actor_type: actor_type.into(),
        action: action.into(),
        resource_id: None,
        outcome: outcome.into(),
        ip_address: None,
        metadata: None,
        key_version,
        nonce,
        issued_at,
        hmac_signature: None,
    };
    let canonical = serde_json::to_vec(&msg).unwrap();
    let subkey = derive_tenant_key(MASTER, tenant_id, key_version);
    msg.hmac_signature = Some(sign_payload(&subkey, &canonical));
    serde_json::to_vec(&msg).unwrap()
}

// Admits every tenant, for the cases that are not about the tenant check.
struct AnyTenant;
impl TenantAdmission for AnyTenant {
    fn admit(&self, _tenant_id: Uuid) -> Admission<'_> {
        Box::pin(async { Ok(()) })
    }
}

// A tenant store that cannot be read.
struct UnreadableTenants;
impl TenantAdmission for UnreadableTenants {
    fn admit(&self, _tenant_id: Uuid) -> Admission<'_> {
        Box::pin(async { Err(AxiamError::Database("tenant store unavailable".into())) })
    }
}

type Admission<'a> = Pin<Box<dyn Future<Output = AxiamResult<()>> + Send + 'a>>;

/// An organization with one active tenant, stored.
async fn seed_tenant(db: &Surreal<Db>) -> Uuid {
    let org = SurrealOrganizationRepository::new(db.clone())
        .create(CreateOrganization {
            name: "Acme".into(),
            slug: "acme".into(),
            metadata: None,
        })
        .await
        .unwrap();
    SurrealTenantRepository::new(db.clone())
        .create(CreateTenant {
            organization_id: org.id,
            name: "Prod".into(),
            slug: "prod".into(),
            kind: TenantKind::Standard,
            metadata: None,
        })
        .await
        .unwrap()
        .id
}

/// Ingest one validly signed event for `tenant_id` against `tenants`, and
/// report the outcome and how many rows were appended.
async fn ingest_for<T: TenantAdmission>(
    db: &Surreal<Db>,
    tenants: &T,
    tenant_id: Uuid,
) -> (AuditIngestOutcome, u32) {
    let audit_repo = CountingAuditRepo {
        count: Mutex::new(0),
    };
    let now = Utc::now();
    let raw = signed_event(
        tenant_id,
        Uuid::new_v4(),
        "User",
        "Success",
        "user.login",
        CURRENT_KEY_VERSION,
        now,
        Uuid::new_v4(),
    );
    let nonce_repo = SurrealAmqpNonceRepository::new(db.clone());
    let outcome =
        process_audit_event(&raw, &audit_repo, MASTER, &nonce_repo, tenants, skew(), now).await;
    let appended = *audit_repo.count.lock().unwrap();
    (outcome, appended)
}

// Mock nonce repo that always fails with a non-replay DB error.
struct FailingNonceRepo;
impl AmqpNonceRepository for FailingNonceRepo {
    async fn insert_nonce(
        &self,
        _tenant_id: Uuid,
        _nonce: Uuid,
        _expires_at: DateTime<Utc>,
    ) -> AxiamResult<()> {
        Err(AxiamError::Database("nonce store unavailable".into()))
    }
    async fn cleanup_expired(&self) -> AxiamResult<u64> {
        Ok(0)
    }
}

// Mock audit repo whose `append` always fails, to exercise the persistence
// failure → NackDrop branch.
struct FailingAuditRepo;
impl AuditLogRepository for FailingAuditRepo {
    async fn datastore_now(&self) -> axiam_core::error::AxiamResult<chrono::DateTime<chrono::Utc>> {
        Ok(chrono::Utc::now())
    }
    async fn append(&self, _input: CreateAuditLogEntry) -> AxiamResult<AuditLogEntry> {
        Err(AxiamError::Database("audit store unavailable".into()))
    }
    async fn list(
        &self,
        _t: Uuid,
        _f: AuditLogFilter,
        _p: Pagination,
    ) -> AxiamResult<PaginatedResult<AuditLogEntry>> {
        unimplemented!()
    }
    async fn list_system(
        &self,
        _organization_id: uuid::Uuid,
        _f: AuditLogFilter,
        _p: Pagination,
    ) -> AxiamResult<PaginatedResult<AuditLogEntry>> {
        unimplemented!()
    }
    async fn get_by_ids(&self, _t: Uuid, _ids: &[Uuid]) -> AxiamResult<Vec<AuditLogEntry>> {
        unimplemented!()
    }
    async fn pseudonymize_actor(&self, _t: Uuid, _u: Uuid, _p: &str) -> AxiamResult<u64> {
        unimplemented!()
    }
    async fn prune_older_than(&self, _cutoff: chrono::DateTime<chrono::Utc>) -> AxiamResult<u64> {
        unimplemented!()
    }
}

// Records how many appends happened without a DB, for the counting-only cases.
struct CountingAuditRepo {
    count: Mutex<u32>,
}
impl AuditLogRepository for CountingAuditRepo {
    async fn datastore_now(&self) -> axiam_core::error::AxiamResult<chrono::DateTime<chrono::Utc>> {
        Ok(chrono::Utc::now())
    }
    async fn append(&self, input: CreateAuditLogEntry) -> AxiamResult<AuditLogEntry> {
        *self.count.lock().unwrap() += 1;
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
        _t: Uuid,
        _f: AuditLogFilter,
        _p: Pagination,
    ) -> AxiamResult<PaginatedResult<AuditLogEntry>> {
        unimplemented!()
    }
    async fn list_system(
        &self,
        _organization_id: uuid::Uuid,
        _f: AuditLogFilter,
        _p: Pagination,
    ) -> AxiamResult<PaginatedResult<AuditLogEntry>> {
        unimplemented!()
    }
    async fn get_by_ids(&self, _t: Uuid, _ids: &[Uuid]) -> AxiamResult<Vec<AuditLogEntry>> {
        unimplemented!()
    }
    async fn pseudonymize_actor(&self, _t: Uuid, _u: Uuid, _p: &str) -> AxiamResult<u64> {
        unimplemented!()
    }
    async fn prune_older_than(&self, _cutoff: chrono::DateTime<chrono::Utc>) -> AxiamResult<u64> {
        unimplemented!()
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn valid_event_is_acked_and_persisted() {
    let db = setup_db().await;
    let audit_repo = SurrealAuditLogRepository::new(db.clone());
    let nonce_repo = SurrealAmqpNonceRepository::new(db.clone());
    let tenant_id = Uuid::new_v4();
    let actor_id = Uuid::new_v4();
    let now = Utc::now();

    let raw = signed_event(
        tenant_id,
        actor_id,
        "User",
        "Success",
        "user.login",
        CURRENT_KEY_VERSION,
        now,
        Uuid::new_v4(),
    );

    let outcome = process_audit_event(
        &raw,
        &audit_repo,
        MASTER,
        &nonce_repo,
        &AnyTenant,
        skew(),
        now,
    )
    .await;
    assert!(matches!(outcome, AuditIngestOutcome::Ack));

    // The event must be durably persisted.
    let listed = audit_repo
        .list(
            tenant_id,
            AuditLogFilter::default(),
            Pagination {
                offset: 0,
                limit: 100,
                search: None,
            },
        )
        .await
        .unwrap();
    assert!(
        listed.items.iter().any(|e| e.action == "user.login"),
        "the ingested audit event must be persisted"
    );
}

#[tokio::test]
async fn lowercase_actor_and_outcome_are_accepted() {
    // parse_actor_type / parse_outcome accept snake/lower spellings too.
    let db = setup_db().await;
    let nonce_repo = SurrealAmqpNonceRepository::new(db.clone());
    let audit_repo = CountingAuditRepo {
        count: Mutex::new(0),
    };
    let now = Utc::now();
    let raw = signed_event(
        Uuid::new_v4(),
        Uuid::new_v4(),
        "service_account",
        "denied",
        "authz.check",
        CURRENT_KEY_VERSION,
        now,
        Uuid::new_v4(),
    );
    let outcome = process_audit_event(
        &raw,
        &audit_repo,
        MASTER,
        &nonce_repo,
        &AnyTenant,
        skew(),
        now,
    )
    .await;
    assert!(matches!(outcome, AuditIngestOutcome::Ack));
    assert_eq!(*audit_repo.count.lock().unwrap(), 1);
}

#[tokio::test]
async fn malformed_json_is_nackdropped() {
    let db = setup_db().await;
    let audit_repo = SurrealAuditLogRepository::new(db.clone());
    let nonce_repo = SurrealAmqpNonceRepository::new(db.clone());
    let outcome = process_audit_event(
        b"{not-valid",
        &audit_repo,
        MASTER,
        &nonce_repo,
        &AnyTenant,
        skew(),
        Utc::now(),
    )
    .await;
    assert!(matches!(outcome, AuditIngestOutcome::NackDrop));
}

#[tokio::test]
async fn unsigned_event_is_nackdropped() {
    let db = setup_db().await;
    let audit_repo = SurrealAuditLogRepository::new(db.clone());
    let nonce_repo = SurrealAmqpNonceRepository::new(db.clone());
    let mut val: serde_json::Value = serde_json::from_slice(&signed_event(
        Uuid::new_v4(),
        Uuid::new_v4(),
        "User",
        "Success",
        "x",
        CURRENT_KEY_VERSION,
        Utc::now(),
        Uuid::new_v4(),
    ))
    .unwrap();
    val.as_object_mut().unwrap().remove("hmac_signature");
    let raw = serde_json::to_vec(&val).unwrap();
    let outcome = process_audit_event(
        &raw,
        &audit_repo,
        MASTER,
        &nonce_repo,
        &AnyTenant,
        skew(),
        Utc::now(),
    )
    .await;
    assert!(matches!(outcome, AuditIngestOutcome::NackDrop));
}

#[tokio::test]
async fn wrong_signature_is_nackdropped() {
    let db = setup_db().await;
    let audit_repo = SurrealAuditLogRepository::new(db.clone());
    let nonce_repo = SurrealAmqpNonceRepository::new(db.clone());
    let mut val: serde_json::Value = serde_json::from_slice(&signed_event(
        Uuid::new_v4(),
        Uuid::new_v4(),
        "User",
        "Success",
        "x",
        CURRENT_KEY_VERSION,
        Utc::now(),
        Uuid::new_v4(),
    ))
    .unwrap();
    val["hmac_signature"] = serde_json::Value::String("deadbeef".into());
    let raw = serde_json::to_vec(&val).unwrap();
    let outcome = process_audit_event(
        &raw,
        &audit_repo,
        MASTER,
        &nonce_repo,
        &AnyTenant,
        skew(),
        Utc::now(),
    )
    .await;
    assert!(matches!(outcome, AuditIngestOutcome::NackDrop));
}

#[tokio::test]
async fn key_version_below_minimum_is_nackdropped() {
    let db = setup_db().await;
    let audit_repo = SurrealAuditLogRepository::new(db.clone());
    let nonce_repo = SurrealAmqpNonceRepository::new(db.clone());
    let now = Utc::now();
    // Signed validly under kv1 to isolate the key_version gate.
    let raw = signed_event(
        Uuid::new_v4(),
        Uuid::new_v4(),
        "User",
        "Success",
        "x",
        1,
        now,
        Uuid::new_v4(),
    );
    let outcome = process_audit_event(
        &raw,
        &audit_repo,
        MASTER,
        &nonce_repo,
        &AnyTenant,
        skew(),
        now,
    )
    .await;
    assert!(matches!(outcome, AuditIngestOutcome::NackDrop));
}

#[tokio::test]
async fn stale_issued_at_is_nackdropped() {
    let db = setup_db().await;
    let audit_repo = SurrealAuditLogRepository::new(db.clone());
    let nonce_repo = SurrealAmqpNonceRepository::new(db.clone());
    let issued = Utc::now();
    let raw = signed_event(
        Uuid::new_v4(),
        Uuid::new_v4(),
        "User",
        "Success",
        "x",
        CURRENT_KEY_VERSION,
        issued,
        Uuid::new_v4(),
    );
    let now = issued + Duration::hours(1);
    let outcome = process_audit_event(
        &raw,
        &audit_repo,
        MASTER,
        &nonce_repo,
        &AnyTenant,
        skew(),
        now,
    )
    .await;
    assert!(matches!(outcome, AuditIngestOutcome::NackDrop));
}

#[tokio::test]
async fn duplicate_nonce_replay_is_nackdropped() {
    let db = setup_db().await;
    let audit_repo = SurrealAuditLogRepository::new(db.clone());
    let nonce_repo = SurrealAmqpNonceRepository::new(db.clone());
    let now = Utc::now();
    let raw = signed_event(
        Uuid::new_v4(),
        Uuid::new_v4(),
        "User",
        "Success",
        "x",
        CURRENT_KEY_VERSION,
        now,
        Uuid::new_v4(),
    );
    let first = process_audit_event(
        &raw,
        &audit_repo,
        MASTER,
        &nonce_repo,
        &AnyTenant,
        skew(),
        now,
    )
    .await;
    assert!(matches!(first, AuditIngestOutcome::Ack));
    let second = process_audit_event(
        &raw,
        &audit_repo,
        MASTER,
        &nonce_repo,
        &AnyTenant,
        skew(),
        now,
    )
    .await;
    assert!(matches!(second, AuditIngestOutcome::NackDrop));

    // The broker's own redelivery of it is no replay, but must be fresh.
    for (later, recorded) in [(Duration::zero(), true), (skew() * 2, false)] {
        let redelivery = process_audit_delivery(
            &raw,
            &audit_repo,
            MASTER,
            &nonce_repo,
            &AnyTenant,
            skew(),
            now + later,
            true,
        )
        .await;
        assert_eq!(matches!(redelivery, AuditIngestOutcome::Ack), recorded);
    }
}

#[tokio::test]
async fn nonce_store_error_is_nackdropped() {
    let db = setup_db().await;
    let audit_repo = SurrealAuditLogRepository::new(db.clone());
    let now = Utc::now();
    let raw = signed_event(
        Uuid::new_v4(),
        Uuid::new_v4(),
        "User",
        "Success",
        "x",
        CURRENT_KEY_VERSION,
        now,
        Uuid::new_v4(),
    );
    let outcome = process_audit_event(
        &raw,
        &audit_repo,
        MASTER,
        &FailingNonceRepo,
        &AnyTenant,
        skew(),
        now,
    )
    .await;
    assert!(matches!(outcome, AuditIngestOutcome::NackDrop));
}

#[tokio::test]
async fn unknown_actor_type_is_nackdropped() {
    let db = setup_db().await;
    let audit_repo = SurrealAuditLogRepository::new(db.clone());
    let nonce_repo = SurrealAmqpNonceRepository::new(db.clone());
    let now = Utc::now();
    let raw = signed_event(
        Uuid::new_v4(),
        Uuid::new_v4(),
        "Martian",
        "Success",
        "x",
        CURRENT_KEY_VERSION,
        now,
        Uuid::new_v4(),
    );
    let outcome = process_audit_event(
        &raw,
        &audit_repo,
        MASTER,
        &nonce_repo,
        &AnyTenant,
        skew(),
        now,
    )
    .await;
    assert!(matches!(outcome, AuditIngestOutcome::NackDrop));
}

#[tokio::test]
async fn unknown_outcome_is_nackdropped() {
    let db = setup_db().await;
    let audit_repo = SurrealAuditLogRepository::new(db.clone());
    let nonce_repo = SurrealAmqpNonceRepository::new(db.clone());
    let now = Utc::now();
    let raw = signed_event(
        Uuid::new_v4(),
        Uuid::new_v4(),
        "User",
        "Perhaps",
        "x",
        CURRENT_KEY_VERSION,
        now,
        Uuid::new_v4(),
    );
    let outcome = process_audit_event(
        &raw,
        &audit_repo,
        MASTER,
        &nonce_repo,
        &AnyTenant,
        skew(),
        now,
    )
    .await;
    assert!(matches!(outcome, AuditIngestOutcome::NackDrop));
}

#[tokio::test]
async fn persistence_failure_is_nackdropped() {
    // A well-formed, verified, fresh, non-replayed event whose append fails
    // must be nacked (dead-letter), never acked.
    let db = setup_db().await;
    let nonce_repo = SurrealAmqpNonceRepository::new(db.clone());
    let now = Utc::now();
    let raw = signed_event(
        Uuid::new_v4(),
        Uuid::new_v4(),
        "User",
        "Success",
        "x",
        CURRENT_KEY_VERSION,
        now,
        Uuid::new_v4(),
    );
    let outcome = process_audit_event(
        &raw,
        &FailingAuditRepo,
        MASTER,
        &nonce_repo,
        &AnyTenant,
        skew(),
        now,
    )
    .await;
    assert!(matches!(outcome, AuditIngestOutcome::NackDrop));
}

/// R101W3-03 (#637): an action in a namespace the server reserves for its
/// control records — every `tenants.*` record the tenant deletion and purge
/// read back (the export receipt, `tenants.deleted`, `tenants.purged`), the
/// `gdpr.*` records, in any case — is refused even when the message is validly
/// signed with the tenant's subkey, fresh and new, and nothing is persisted.
/// The review's probe: a forged `tenants.audit_exported` receipt with
/// `exported_through` 2100-01-01 was acknowledged and became the newest
/// receipt the deletion accepted. An ordinary action from the same producer is
/// still persisted.
#[tokio::test]
async fn a_reserved_control_action_is_refused_and_not_persisted() {
    use axiam_db::repository::tenant_purge::TENANT_CONTROL_ACTIONS;

    let db = setup_db().await;
    let audit_repo = SurrealAuditLogRepository::new(db.clone());
    let nonce_repo = SurrealAmqpNonceRepository::new(db.clone());
    let tenant_id = Uuid::new_v4();
    let now = Utc::now();

    let mut reserved: Vec<&str> = TENANT_CONTROL_ACTIONS.to_vec();
    reserved.extend([
        "gdpr.user_pseudonymized",
        "gdpr.erasure_requested",
        "Tenants.Audit_Exported",
    ]);
    for action in reserved {
        // As the probe sent it: the receipt's metadata, signed by the tenant.
        let mut msg = AuditEventMessage {
            tenant_id,
            actor_id: Uuid::new_v4(),
            actor_type: "User".into(),
            action: action.into(),
            resource_id: Some(tenant_id),
            outcome: "Success".into(),
            ip_address: None,
            metadata: Some(serde_json::json!({
                "record_count": 0,
                "exported_through": "2100-01-01T00:00:00Z",
            })),
            key_version: CURRENT_KEY_VERSION,
            nonce: Uuid::new_v4(),
            issued_at: now,
            hmac_signature: None,
        };
        let canonical = serde_json::to_vec(&msg).unwrap();
        let subkey = derive_tenant_key(MASTER, tenant_id, CURRENT_KEY_VERSION);
        msg.hmac_signature = Some(sign_payload(&subkey, &canonical));
        let raw = serde_json::to_vec(&msg).unwrap();

        let outcome = process_audit_event(
            &raw,
            &audit_repo,
            MASTER,
            &nonce_repo,
            &AnyTenant,
            skew(),
            now,
        )
        .await;
        assert!(
            matches!(outcome, AuditIngestOutcome::NackDrop),
            "{action} must be refused"
        );
    }
    let page = Pagination {
        offset: 0,
        limit: 100,
        search: None,
    };
    let listed = audit_repo
        .list(tenant_id, AuditLogFilter::default(), page.clone())
        .await
        .unwrap();
    assert!(listed.items.is_empty(), "no reserved action was persisted");

    let raw = signed_event(
        tenant_id,
        Uuid::new_v4(),
        "User",
        "Success",
        "tenant.audit_exported_lookalike",
        CURRENT_KEY_VERSION,
        now,
        Uuid::new_v4(),
    );
    let outcome = process_audit_event(
        &raw,
        &audit_repo,
        MASTER,
        &nonce_repo,
        &AnyTenant,
        skew(),
        now,
    )
    .await;
    assert!(matches!(outcome, AuditIngestOutcome::Ack));
    let listed = audit_repo
        .list(tenant_id, AuditLogFilter::default(), page)
        .await
        .unwrap();
    assert_eq!(
        listed.items.len(),
        1,
        "an ordinary action is still persisted"
    );
}

/// R110W3-09 (#682): a lookalike of a reserved action — a leading space, a
/// Cyrillic `е`, a full-width dot, a zero-width joiner, a control character —
/// is refused though validly signed, and nothing is persisted; the four
/// reserved actions are still refused by namespace and `METHOD /path` passes.
#[tokio::test]
async fn an_action_outside_printable_ascii_is_refused_and_not_persisted() {
    let db = setup_db().await;
    let audit_repo = SurrealAuditLogRepository::new(db.clone());
    let nonce_repo = SurrealAmqpNonceRepository::new(db.clone());
    let tenant_id = Uuid::new_v4();
    let now = Utc::now();
    let page = Pagination {
        offset: 0,
        limit: 100,
        search: None,
    };

    for action in [
        " tenants.audit_exported",
        "tenants.audit_exported ",
        "t\u{435}nants.audit_exported",
        "tenants\u{ff0e}audit_exported",
        "tenants.\u{200d}audit_exported",
        "tenants.audit_exported\u{0}",
        "gdpr.user\u{200b}_pseudonymized",
        "",
    ] {
        let raw = signed_event(
            tenant_id,
            Uuid::new_v4(),
            "User",
            "Success",
            action,
            CURRENT_KEY_VERSION,
            now,
            Uuid::new_v4(),
        );
        let outcome = process_audit_event(
            &raw,
            &audit_repo,
            MASTER,
            &nonce_repo,
            &AnyTenant,
            skew(),
            now,
        )
        .await;
        assert!(
            matches!(outcome, AuditIngestOutcome::NackDrop),
            "{action:?} must be refused"
        );
    }
    let listed = audit_repo
        .list(tenant_id, AuditLogFilter::default(), page.clone())
        .await
        .unwrap();
    assert!(listed.items.is_empty(), "no lookalike was persisted");

    for action in ["POST /api/v1/users", "user.login"] {
        let raw = signed_event(
            tenant_id,
            Uuid::new_v4(),
            "User",
            "Success",
            action,
            CURRENT_KEY_VERSION,
            now,
            Uuid::new_v4(),
        );
        let outcome = process_audit_event(
            &raw,
            &audit_repo,
            MASTER,
            &nonce_repo,
            &AnyTenant,
            skew(),
            now,
        )
        .await;
        assert!(matches!(outcome, AuditIngestOutcome::Ack), "{action}");
    }
    let listed = audit_repo
        .list(tenant_id, AuditLogFilter::default(), page)
        .await
        .unwrap();
    assert_eq!(listed.items.len(), 2);
}

/// R110W3-09 (#682): the refusal's log line names the action's length and never
/// the action, which is the producer's text. Needs a subscriber installed: the
/// field is evaluated only when the event is enabled.
#[tokio::test]
async fn the_refusal_of_a_lookalike_action_logs_its_length_and_never_the_action() {
    #[derive(Clone, Default)]
    struct Captured(std::sync::Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Captured {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Captured {
        type Writer = Captured;

        fn make_writer(&'a self) -> Captured {
            self.clone()
        }
    }

    let captured = Captured::default();
    let _guard = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_writer(captured.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::WARN)
            .finish(),
    );

    let db = setup_db().await;
    let audit_repo = SurrealAuditLogRepository::new(db.clone());
    let nonce_repo = SurrealAmqpNonceRepository::new(db.clone());
    let now = Utc::now();
    let action = "t\u{435}nants.audit_exported";
    let raw = signed_event(
        Uuid::new_v4(),
        Uuid::new_v4(),
        "User",
        "Success",
        action,
        CURRENT_KEY_VERSION,
        now,
        Uuid::new_v4(),
    );
    let outcome = process_audit_event(
        &raw,
        &audit_repo,
        MASTER,
        &nonce_repo,
        &AnyTenant,
        skew(),
        now,
    )
    .await;
    assert!(matches!(outcome, AuditIngestOutcome::NackDrop));

    let log = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();
    assert!(
        log.contains(&format!("action_len={}", action.len())),
        "the length is logged: {log}"
    );
    assert!(
        !log.contains("audit_exported") && !log.contains('\u{435}'),
        "the action is not: {log}"
    );
}

// ---------------------------------------------------------------------------
// #741 — the provenance stamp
// ---------------------------------------------------------------------------

fn signed_with_metadata(
    tenant_id: Uuid,
    action: &str,
    metadata: Option<serde_json::Value>,
    now: DateTime<Utc>,
) -> Vec<u8> {
    let mut msg = AuditEventMessage {
        tenant_id,
        actor_id: Uuid::new_v4(),
        actor_type: "User".into(),
        action: action.into(),
        resource_id: None,
        outcome: "Success".into(),
        ip_address: None,
        metadata,
        key_version: CURRENT_KEY_VERSION,
        nonce: Uuid::new_v4(),
        issued_at: now,
        hmac_signature: None,
    };
    let canonical = serde_json::to_vec(&msg).unwrap();
    let subkey = derive_tenant_key(MASTER, tenant_id, CURRENT_KEY_VERSION);
    msg.hmac_signature = Some(sign_payload(&subkey, &canonical));
    serde_json::to_vec(&msg).unwrap()
}

async fn rows_for(
    audit_repo: &SurrealAuditLogRepository<Db>,
    tenant_id: Uuid,
) -> Vec<AuditLogEntry> {
    audit_repo
        .list(
            tenant_id,
            AuditLogFilter::default(),
            Pagination {
                offset: 0,
                limit: 100,
                search: None,
            },
        )
        .await
        .unwrap()
        .items
}

#[tokio::test]
async fn ingested_network_events_carry_ingested_via_amqp() {
    let db = setup_db().await;
    let audit_repo = SurrealAuditLogRepository::new(db.clone());
    let nonce_repo = SurrealAmqpNonceRepository::new(db.clone());
    let tenant_id = Uuid::new_v4();
    let now = Utc::now();

    for action in ["network_segment.created", "network_role.assigned"] {
        let raw = signed_with_metadata(tenant_id, action, Some(serde_json::json!({"k": "v"})), now);
        let outcome = process_audit_event(
            &raw,
            &audit_repo,
            MASTER,
            &nonce_repo,
            &AnyTenant,
            skew(),
            now,
        )
        .await;
        assert!(matches!(outcome, AuditIngestOutcome::Ack), "{action}");
    }
    let rows = rows_for(&audit_repo, tenant_id).await;
    assert_eq!(rows.len(), 2);
    for row in rows {
        assert_eq!(row.metadata["ingested_via"], "amqp", "{}", row.action);
        assert_eq!(row.metadata["k"], "v", "the producer's keys are kept");
    }
}

#[tokio::test]
async fn a_producer_supplied_ingested_via_is_overwritten() {
    let db = setup_db().await;
    let audit_repo = SurrealAuditLogRepository::new(db.clone());
    let nonce_repo = SurrealAmqpNonceRepository::new(db.clone());
    let tenant_id = Uuid::new_v4();
    let now = Utc::now();

    let raw = signed_with_metadata(
        tenant_id,
        "network_segment.created",
        Some(serde_json::json!({"ingested_via": "server", "source": "directory"})),
        now,
    );
    let outcome = process_audit_event(
        &raw,
        &audit_repo,
        MASTER,
        &nonce_repo,
        &AnyTenant,
        skew(),
        now,
    )
    .await;
    assert!(matches!(outcome, AuditIngestOutcome::Ack));
    let rows = rows_for(&audit_repo, tenant_id).await;
    assert_eq!(rows[0].metadata["ingested_via"], "amqp");
}

#[tokio::test]
async fn non_object_producer_metadata_is_kept_beside_the_stamp() {
    let db = setup_db().await;
    let audit_repo = SurrealAuditLogRepository::new(db.clone());
    let nonce_repo = SurrealAmqpNonceRepository::new(db.clone());
    let tenant_id = Uuid::new_v4();
    let now = Utc::now();

    let raw = signed_with_metadata(
        tenant_id,
        "user.login",
        Some(serde_json::json!(["a", 1])),
        now,
    );
    let outcome = process_audit_event(
        &raw,
        &audit_repo,
        MASTER,
        &nonce_repo,
        &AnyTenant,
        skew(),
        now,
    )
    .await;
    assert!(matches!(outcome, AuditIngestOutcome::Ack));
    let rows = rows_for(&audit_repo, tenant_id).await;
    assert_eq!(rows[0].metadata["ingested_via"], "amqp");
    assert_eq!(
        rows[0].metadata["producer_metadata"],
        serde_json::json!(["a", 1])
    );
}

#[tokio::test]
async fn a_server_written_row_has_no_ingested_via() {
    let db = setup_db().await;
    let audit_repo = SurrealAuditLogRepository::new(db.clone());
    let tenant_id = Uuid::new_v4();
    audit_repo
        .append(CreateAuditLogEntry {
            tenant_id,
            actor_id: Uuid::new_v4(),
            actor_type: axiam_core::models::audit::ActorType::System,
            action: "network_segment.created".into(),
            resource_id: None,
            outcome: axiam_core::models::audit::AuditOutcome::Success,
            ip_address: None,
            metadata: Some(serde_json::json!({"source": "sync"})),
            organization_id: None,
        })
        .await
        .unwrap();
    let rows = rows_for(&audit_repo, tenant_id).await;
    assert!(rows[0].metadata.get("ingested_via").is_none());
}

/// H-036: a tenant that is not stored (deleted, or never created) appends
/// nothing to the audit log, however well the event is signed.
#[tokio::test]
async fn event_for_a_tenant_that_does_not_exist_is_nackdropped() {
    let db = setup_db().await;
    let tenants = SurrealTenantRepository::new(db.clone());

    let (outcome, appended) = ingest_for(&db, &tenants, Uuid::new_v4()).await;
    assert!(
        matches!(outcome, AuditIngestOutcome::NackDrop),
        "{outcome:?}"
    );
    assert_eq!(appended, 0);
}

/// H-036: an active tenant appends; suspended, then deleted, it does not.
#[tokio::test]
async fn a_suspended_or_deleted_tenant_appends_nothing() {
    let db = setup_db().await;
    let tenants = SurrealTenantRepository::new(db.clone());
    let tenant_id = seed_tenant(&db).await;

    let (outcome, appended) = ingest_for(&db, &tenants, tenant_id).await;
    assert!(matches!(outcome, AuditIngestOutcome::Ack), "{outcome:?}");
    assert_eq!(appended, 1);

    tenants
        .update(
            tenant_id,
            UpdateTenant {
                status: Some(TenantStatus::Suspended),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let (outcome, appended) = ingest_for(&db, &tenants, tenant_id).await;
    assert!(
        matches!(outcome, AuditIngestOutcome::NackDrop),
        "{outcome:?}"
    );
    assert_eq!(appended, 0);

    tenants.delete(tenant_id).await.unwrap();
    let (outcome, appended) = ingest_for(&db, &tenants, tenant_id).await;
    assert!(
        matches!(outcome, AuditIngestOutcome::NackDrop),
        "{outcome:?}"
    );
    assert_eq!(appended, 0);
}

/// H-036: "I could not tell" never admits.
#[tokio::test]
async fn an_unreadable_tenant_appends_nothing() {
    let db = setup_db().await;

    let (outcome, appended) = ingest_for(&db, &UnreadableTenants, Uuid::new_v4()).await;
    assert!(
        matches!(outcome, AuditIngestOutcome::NackDrop),
        "{outcome:?}"
    );
    assert_eq!(appended, 0);
}

/// S1 gate J: a tenant that could not be read must not cost the event its
/// nonce, or the dead-lettered event could never be ingested.
#[tokio::test]
async fn an_event_refused_on_an_unreadable_tenant_can_be_replayed() {
    let db = setup_db().await;
    let tenant_id = seed_tenant(&db).await;
    let nonce_repo = SurrealAmqpNonceRepository::new(db.clone());
    let audit_repo = CountingAuditRepo {
        count: Mutex::new(0),
    };
    let now = Utc::now();
    let raw = signed_event(
        tenant_id,
        Uuid::new_v4(),
        "User",
        "Success",
        "user.login",
        CURRENT_KEY_VERSION,
        now,
        Uuid::new_v4(),
    );
    let tenants = SurrealTenantRepository::new(db.clone());

    let refused = process_audit_event(
        &raw,
        &audit_repo,
        MASTER,
        &nonce_repo,
        &UnreadableTenants,
        skew(),
        now,
    )
    .await;
    assert!(matches!(refused, AuditIngestOutcome::NackDrop));
    // The same message again, from the dead-letter queue; then a replay of it.
    for ingested in [true, false] {
        let outcome = process_audit_event(
            &raw,
            &audit_repo,
            MASTER,
            &nonce_repo,
            &tenants,
            skew(),
            now,
        )
        .await;
        assert_eq!(matches!(outcome, AuditIngestOutcome::Ack), ingested);
    }
    assert_eq!(*audit_repo.count.lock().unwrap(), 1);
}

/// H-113: a validly signed event above the byte cap is dead-lettered unread.
#[tokio::test]
async fn an_over_long_event_is_nackdropped() {
    let db = setup_db().await;
    let audit_repo = CountingAuditRepo {
        count: Mutex::new(0),
    };
    let now = Utc::now();
    let mut raw = signed_event(
        Uuid::new_v4(),
        Uuid::new_v4(),
        "User",
        "Success",
        "user.login",
        CURRENT_KEY_VERSION,
        now,
        Uuid::new_v4(),
    );
    // Trailing blanks keep it valid JSON under the same signature.
    raw.resize(64 * 1024 + 1, b' ');
    let nonce_repo = SurrealAmqpNonceRepository::new(db.clone());
    let outcome = process_audit_event(
        &raw,
        &audit_repo,
        MASTER,
        &nonce_repo,
        &AnyTenant,
        skew(),
        now,
    )
    .await;
    assert!(matches!(outcome, AuditIngestOutcome::NackDrop));
    assert_eq!(*audit_repo.count.lock().unwrap(), 0);
}
