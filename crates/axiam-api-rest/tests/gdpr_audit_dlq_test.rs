//! Integration test for the GDPR erasure audit dead-letter queue
//! (SECHRD-12 / T19.27, decision D-02).
//!
//! When the erasure audit DB-write fails, the record must be dead-lettered
//! to BOTH an append-only local file AND a structured `tracing` audit event
//! (T-24-61). The dead-letter file must be opened in append mode and must
//! never truncate an existing file (T-24-62).
//!
//! Drives the failure via the injectable `AuditWriteSink` seam
//! (`axiam_api_rest::handlers::gdpr::AuditWriteSink`) — no live/broken
//! database required.
//!
//! The two request records, `gdpr.data_export_requested` and
//! `gdpr.erasure_requested`, take the same route (P23W5-A8): a test per action
//! drives the real handler against a datastore that refuses every audit append
//! and reads the record back from the dead-letter file. The tests share one
//! process-wide environment variable, so they hold `ENV_LOCK`.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use actix_web::test as actix_test;
use actix_web::{App, web};
use axiam_api_rest::RateLimitConfig;
use axiam_api_rest::authz::{AllowAllAuthzChecker, AuthzChecker};
use axiam_api_rest::handlers::gdpr::{
    AuditWriteSink, GDPR_AUDIT_DLQ_FILE_ENV, write_audit_with_dead_letter,
};
use axiam_api_rest::register_api_v1_routes;
use axiam_api_rest::state::AppState;
use axiam_auth::config::AuthConfig;
use axiam_auth::token::{AUD_USER, issue_access_token};
use axiam_core::error::{AxiamError, AxiamResult};
use axiam_core::models::audit::{ActorType, AuditLogEntry, AuditOutcome, CreateAuditLogEntry};
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::tenant::{CreateTenant, TenantKind};
use axiam_core::models::user::{CreateUser, UpdateUser, UserStatus};
use axiam_core::repository::{
    AuditLogFilter, AuditLogRepository, OrganizationRepository, Pagination, TenantRepository,
    UserRepository,
};
use axiam_db::SurrealAuditLogRepository;
use axiam_db::repository::{
    SurrealOrganizationRepository, SurrealTenantRepository, SurrealUserRepository,
};
use serde_json::{Value, json};
use surrealdb::Surreal;
use surrealdb::engine::local::Mem;
use uuid::Uuid;

type TestDb = surrealdb::engine::local::Db;

/// Serialises the tests below: each points `AXIAM__GDPR_AUDIT_DLQ_FILE` at its
/// own file, and the environment is process-wide.
static ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

const TEST_PEER: &str = "127.0.0.1:12345";
const CSRF_TOKEN: &str = "test-csrf-token";

/// Test double that always fails, simulating a transient SurrealDB outage on
/// the erasure audit-write path.
struct FailingAuditSink;

impl AuditWriteSink for FailingAuditSink {
    async fn write(&self, _entry: CreateAuditLogEntry) -> AxiamResult<AuditLogEntry> {
        Err(AxiamError::Database(
            "simulated erasure audit DB outage".into(),
        ))
    }
}

/// In-memory `tracing_subscriber::fmt::MakeWriter` so the test can assert on
/// the structured audit DLQ event without a real log sink.
#[derive(Clone)]
struct BufWriter(Arc<Mutex<Vec<u8>>>);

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

#[test]
fn gdpr_audit_dlq_on_db_failure() {
    let _env = ENV_LOCK.blocking_lock();
    let dlq_path = std::env::temp_dir().join(format!(
        "axiam-gdpr-audit-dlq-test-{}-{}.jsonl",
        std::process::id(),
        Uuid::new_v4()
    ));

    // Pre-populate the dead-letter file with a sentinel line to prove the
    // append-only sink never truncates an existing file (T-24-62).
    std::fs::write(&dlq_path, "SENTINEL-EXISTING-LINE\n").expect("seed dead-letter file");

    // SAFETY: this test binary has a single test function that touches this
    // env var, and it runs single-threaded within this process (no other
    // test in this file reads/writes it concurrently). Rust 2024 requires
    // `unsafe` for env mutation because another thread could otherwise be
    // reading env simultaneously (mirrors bootstrap_test.rs's convention).
    unsafe {
        std::env::set_var(GDPR_AUDIT_DLQ_FILE_ENV, &dlq_path);
    }

    let tenant_id = Uuid::new_v4();
    let entry = CreateAuditLogEntry {
        tenant_id,
        actor_id: Uuid::nil(),
        actor_type: ActorType::System,
        action: "gdpr.user_pseudonymized".into(),
        resource_id: None,
        outcome: AuditOutcome::Success,
        ip_address: None,
        metadata: Some(serde_json::json!({ "pseudonym": "DELETED_USER_test0123456789" })),
        organization_id: None,
    };

    let log_buf = Arc::new(Mutex::new(Vec::new()));
    let subscriber = tracing_subscriber::fmt()
        .with_writer(BufWriter(log_buf.clone()))
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .finish();

    tracing::subscriber::with_default(subscriber, || {
        tokio_test::block_on(write_audit_with_dead_letter(&FailingAuditSink, entry));
    });

    // SAFETY: see above — sole test in this binary touching this env var.
    unsafe {
        std::env::remove_var(GDPR_AUDIT_DLQ_FILE_ENV);
    }

    // --- Sink 1: append-only dead-letter file --------------------------
    // The seed file was created under the process umask; opening it for the
    // record restricts it to its owner (#594).
    #[cfg(unix)]
    assert_eq!(
        mode_of(&dlq_path),
        0o600,
        "an existing dead-letter file is tightened to owner-only"
    );
    let contents = std::fs::read_to_string(&dlq_path).expect("read dead-letter file");
    let lines: Vec<&str> = contents.lines().collect();
    let _ = std::fs::remove_file(&dlq_path);

    assert_eq!(
        lines.len(),
        2,
        "expected the pre-existing sentinel line plus exactly one dead-lettered \
         record (proves append-only, no truncate), got: {contents:?}"
    );
    assert_eq!(
        lines[0], "SENTINEL-EXISTING-LINE",
        "existing dead-letter file content must survive — file must be opened append-only, \
         never truncated (T-24-62)"
    );
    assert!(
        lines[1].contains(&tenant_id.to_string()) && lines[1].contains("gdpr.user_pseudonymized"),
        "dead-lettered line missing expected erasure-audit fields: {}",
        lines[1]
    );

    // --- Sink 2: structured tracing audit DLQ event ---------------------
    let log_output = String::from_utf8(log_buf.lock().unwrap().clone()).expect("utf8 log output");
    assert!(
        log_output.contains("axiam.audit.dlq"),
        "expected a structured tracing audit event on target axiam.audit.dlq, got: {log_output}"
    );
    assert!(
        log_output.contains(&tenant_id.to_string()),
        "structured audit DLQ event missing tenant_id, got: {log_output}"
    );
    assert!(
        log_output.contains("gdpr_audit_dlq"),
        "structured audit DLQ event missing expected message, got: {log_output}"
    );
}

// ---------------------------------------------------------------------------
// The event does not wait for the file (R101W4-04, #625)
// ---------------------------------------------------------------------------

/// A subscriber that captures into the returned buffer for as long as the guard
/// lives. The tests below run on a current-thread runtime, so the events the
/// future under test emits are this thread's.
fn capture_events() -> (Arc<Mutex<Vec<u8>>>, tracing::subscriber::DefaultGuard) {
    let log_buf = Arc::new(Mutex::new(Vec::new()));
    let subscriber = tracing_subscriber::fmt()
        .with_writer(BufWriter(log_buf.clone()))
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .finish();
    (log_buf, tracing::subscriber::set_default(subscriber))
}

fn captured(log_buf: &Arc<Mutex<Vec<u8>>>) -> String {
    String::from_utf8(log_buf.lock().unwrap().clone()).expect("utf8 log output")
}

fn failed_pseudonymization(tenant_id: Uuid) -> CreateAuditLogEntry {
    CreateAuditLogEntry {
        tenant_id,
        actor_id: Uuid::new_v4(),
        actor_type: ActorType::System,
        action: "gdpr.user_pseudonymized".into(),
        resource_id: None,
        outcome: AuditOutcome::Success,
        ip_address: None,
        metadata: Some(json!({ "pseudonym": "DELETED_USER_cancel0123456789" })),
        organization_id: None,
    }
}

/// A future dropped while the file is being written still logs the event.
///
/// The seam is a named pipe: opening it for writing blocks in the kernel until a
/// reader opens it, so the dead-letter write sits inside the blocking task for as
/// long as the test likes, and the future awaiting it is cut there by a timeout —
/// what the cleanup task's bounded join, the lease-loss cut or a dropped handler
/// does. Before #625 the event followed the file write and was skipped.
#[cfg(unix)]
#[actix_web::test]
async fn a_dead_letter_cut_during_the_file_write_still_logs_the_event() {
    let _env = ENV_LOCK.lock().await;
    let fifo = dead_letter_file("fifo");
    let made = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .expect("run mkfifo");
    assert!(made.success(), "mkfifo {}", fifo.display());
    // SAFETY: every test in this binary that reads or writes the variable holds
    // `ENV_LOCK` for the whole of its use.
    unsafe {
        std::env::set_var(GDPR_AUDIT_DLQ_FILE_ENV, &fifo);
    }

    let tenant_id = Uuid::new_v4();
    let entry = failed_pseudonymization(tenant_id);
    let actor_id = entry.actor_id;
    let (log_buf, _subscriber) = capture_events();

    let cut = tokio::time::timeout(
        std::time::Duration::from_millis(300),
        write_audit_with_dead_letter(&FailingAuditSink, entry),
    )
    .await;
    // SAFETY: see above.
    unsafe {
        std::env::remove_var(GDPR_AUDIT_DLQ_FILE_ENV);
    }
    assert!(
        cut.is_err(),
        "the future was still awaiting the file when it was dropped (the open \
         of a pipe with no reader blocks)"
    );

    // The blocking task is stuck in `open`; a reader releases it so the runtime
    // can shut down, and the writer's end of the pipe closes when it is done.
    let mut drained = Vec::new();
    std::io::Read::read_to_end(&mut std::fs::File::open(&fifo).unwrap(), &mut drained).unwrap();
    let _ = std::fs::remove_file(&fifo);

    let log_output = captured(&log_buf);
    let dlq_line = log_output
        .lines()
        .find(|l| l.contains("axiam.audit.dlq"))
        .unwrap_or_else(|| {
            panic!("the structured event is logged although the future was dropped: {log_output}")
        });
    // The fields operators' queries match on.
    for field in [
        format!("tenant_id={tenant_id}"),
        format!("actor_id={actor_id}"),
        "action=gdpr.user_pseudonymized".to_string(),
        "resource_id=None".to_string(),
        "db_error=".to_string(),
        "gdpr_audit_dlq".to_string(),
    ] {
        assert!(
            dlq_line.contains(&field),
            "event missing `{field}`: {dlq_line}"
        );
    }
}

/// A file the write cannot open logs its own failure, beside the event, which
/// comes first; the failure's line carries the path and the I/O error and
/// nothing of the record.
#[actix_web::test]
async fn a_failed_file_write_logs_both_events_and_the_event_comes_first() {
    let _env = ENV_LOCK.lock().await;
    let missing_dir = dead_letter_file("no-such-dir");
    let path = missing_dir.join("dlq.jsonl");
    // SAFETY: see above.
    unsafe {
        std::env::set_var(GDPR_AUDIT_DLQ_FILE_ENV, &path);
    }

    let tenant_id = Uuid::new_v4();
    let (log_buf, _subscriber) = capture_events();
    write_audit_with_dead_letter(&FailingAuditSink, failed_pseudonymization(tenant_id)).await;
    // SAFETY: see above.
    unsafe {
        std::env::remove_var(GDPR_AUDIT_DLQ_FILE_ENV);
    }

    let log_output = captured(&log_buf);
    let event = log_output
        .find("axiam.audit.dlq")
        .unwrap_or_else(|| panic!("the structured event is logged: {log_output}"));
    let failure_at = log_output
        .find("gdpr: failed to append audit dead-letter file")
        .unwrap_or_else(|| panic!("the file's failure is logged on its own: {log_output}"));
    assert!(
        event < failure_at,
        "the event precedes the file write and so its failure: {log_output}"
    );
    let failure_line = log_output
        .lines()
        .find(|l| l.contains("failed to append audit dead-letter file"))
        .unwrap();
    assert!(
        !failure_line.contains("axiam.audit.dlq")
            && !failure_line.contains(&tenant_id.to_string())
            && !failure_line.contains("DELETED_USER_cancel"),
        "the failure's own event carries the path and the error, none of the record: {failure_line}"
    );
    assert!(
        failure_line.contains(&path.display().to_string()),
        "the failure names the path: {failure_line}"
    );
}

// ---------------------------------------------------------------------------
// The request records (P23W5-A8)
// ---------------------------------------------------------------------------

struct Fixture {
    db: Surreal<TestDb>,
    org_id: Uuid,
    tenant_id: Uuid,
    user_id: Uuid,
}

async fn setup() -> Fixture {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();

    let org = SurrealOrganizationRepository::new(db.clone())
        .create(CreateOrganization {
            name: "GDPR Org".into(),
            slug: "gdpr-org".into(),
            metadata: None,
        })
        .await
        .unwrap();
    let tenant = SurrealTenantRepository::new(db.clone())
        .create(CreateTenant {
            organization_id: org.id,
            kind: TenantKind::Standard,
            name: "GDPR Tenant".into(),
            slug: "gdpr-tenant".into(),
            metadata: None,
        })
        .await
        .unwrap();
    let user_repo = SurrealUserRepository::new(db.clone());
    let user = user_repo
        .create(CreateUser {
            tenant_id: tenant.id,
            username: "gdpr-user".into(),
            email: "gdpr-user@example.com".into(),
            password: axiam_test_support::test_password(),
            metadata: None,
        })
        .await
        .unwrap();
    user_repo
        .update(
            tenant.id,
            user.id,
            UpdateUser {
                status: Some(UserStatus::Active),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    Fixture {
        db,
        org_id: org.id,
        tenant_id: tenant.id,
        user_id: user.id,
    }
}

fn test_auth_config() -> AuthConfig {
    let kp =
        rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).expect("ed25519 keypair generation");
    AuthConfig {
        jwt_private_key_pem: kp.serialize_pem(),
        jwt_public_key_pem: kp.public_key_pem(),
        access_token_lifetime_secs: 900,
        jwt_issuer: "axiam-test".into(),
        ..AuthConfig::default()
    }
}

/// A datastore that takes every write except the audit log's: the table
/// refuses a row the way an unreachable or full store would.
async fn refuse_audit_appends(db: &Surreal<TestDb>) {
    db.query(
        "DEFINE EVENT refuse_audit ON TABLE audit_log WHEN true THEN { THROW 'audit store down' };",
    )
    .await
    .unwrap()
    .check()
    .unwrap();
}

#[cfg(unix)]
fn mode_of(path: &std::path::Path) -> u32 {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

fn dead_letter_file(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "axiam-gdpr-request-dlq-{tag}-{}-{}.jsonl",
        std::process::id(),
        Uuid::new_v4()
    ))
}

/// POST `uri` as the fixture's user, with the audit log refusing every append,
/// and return the dead-letter file's lines.
async fn post_with_failing_audit(uri: &str, tag: &str) -> (Fixture, Vec<Value>) {
    let _env = ENV_LOCK.lock().await;
    let f = setup().await;
    let auth = test_auth_config();
    let token = issue_access_token(
        f.user_id,
        f.tenant_id,
        f.org_id,
        &[],
        &auth,
        Uuid::new_v4().to_string(),
        AUD_USER,
    )
    .unwrap();
    let app = actix_test::init_service(
        App::new()
            .app_data(web::Data::new(auth.clone()))
            .app_data(web::Data::new(AppState::for_test(
                f.db.clone(),
                auth.clone(),
            )))
            .app_data(web::Data::new(
                Arc::new(AllowAllAuthzChecker) as Arc<dyn AuthzChecker>
            ))
            .configure(|cfg| register_api_v1_routes::<TestDb>(cfg, &RateLimitConfig::default())),
    )
    .await;
    refuse_audit_appends(&f.db).await;

    let path = dead_letter_file(tag);
    // SAFETY: every test in this binary that reads or writes the variable holds
    // `ENV_LOCK` for the whole of its use.
    unsafe {
        std::env::set_var(GDPR_AUDIT_DLQ_FILE_ENV, &path);
    }
    let req = actix_test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(uri)
        .insert_header(("Authorization", format!("Bearer {token}")))
        .cookie_0_18(actix_web::cookie_0_18::Cookie::new(
            "axiam_csrf",
            CSRF_TOKEN,
        ))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(json!({}))
        .to_request();
    let resp = actix_test::call_service(&app, req).await;
    // SAFETY: see above.
    unsafe {
        std::env::remove_var(GDPR_AUDIT_DLQ_FILE_ENV);
    }
    // The user's request succeeded: only the record of it was refused.
    assert_eq!(
        resp.status().as_u16(),
        200,
        "the request itself must succeed"
    );

    // The handler created the file: owner-only, not the process umask's mode.
    #[cfg(unix)]
    assert_eq!(
        mode_of(&path),
        0o600,
        "a dead-letter file the handler created is owner-only"
    );
    let contents = std::fs::read_to_string(&path).unwrap_or_default();
    let _ = std::fs::remove_file(&path);
    let lines = contents
        .lines()
        .map(|l| serde_json::from_str(l).expect("a dead-letter line is JSON"))
        .collect();
    (f, lines)
}

/// A GDPR request record's line carries when the event happened and why the row
/// is in the file (#595): the time is the request's — between the fixture's
/// set-up and now — and the reason a fixed name, not the datastore's error.
fn assert_when_and_why(line: &Value) {
    let at: chrono::DateTime<chrono::Utc> = line["occurred_at"]
        .as_str()
        .expect("occurred_at")
        .parse()
        .expect("RFC 3339");
    let now = chrono::Utc::now();
    assert!(
        at <= now && now - at < chrono::Duration::minutes(5),
        "occurred_at {at} is the request's, now is {now}"
    );
    assert_eq!(line["reason"], json!("datastore_error"));
    assert!(
        !line.to_string().contains("audit store down"),
        "the line carries no error text: {line}"
    );
}

#[actix_web::test]
async fn export_request_audit_failure_is_dead_lettered() {
    let (f, lines) = post_with_failing_audit("/api/v1/account/export", "export").await;

    assert_eq!(lines.len(), 1, "exactly one record, got: {lines:?}");
    let entry = &lines[0]["entry"];
    assert_eq!(entry["action"], json!("gdpr.data_export_requested"));
    assert_eq!(entry["tenant_id"], json!(f.tenant_id.to_string()));
    assert_eq!(entry["actor_id"], json!(f.user_id.to_string()));
    assert_eq!(entry["resource_id"], json!(f.user_id.to_string()));
    assert_when_and_why(&lines[0]);
    // The line is the replayable form: it parses back into the entry.
    serde_json::from_value::<CreateAuditLogEntry>(entry.clone())
        .expect("replayable as a CreateAuditLogEntry");
}

#[actix_web::test]
async fn erasure_request_audit_failure_is_dead_lettered() {
    let (f, lines) = post_with_failing_audit("/api/v1/account/delete", "erasure").await;

    assert_eq!(lines.len(), 1, "exactly one record, got: {lines:?}");
    let entry = &lines[0]["entry"];
    assert_eq!(entry["action"], json!("gdpr.erasure_requested"));
    assert_eq!(entry["tenant_id"], json!(f.tenant_id.to_string()));
    assert_eq!(entry["actor_id"], json!(f.user_id.to_string()));
    assert_eq!(entry["resource_id"], json!(f.user_id.to_string()));
    assert!(
        entry["metadata"]["scheduled_purge_at"].is_string(),
        "the purge date is in the record: {:?}",
        lines[0]
    );
    assert_when_and_why(&lines[0]);
    serde_json::from_value::<CreateAuditLogEntry>(entry.clone())
        .expect("replayable as a CreateAuditLogEntry");
}

// ---------------------------------------------------------------------------
// The replay recipe (docs/deployment/README.md, "The audit dead-letter file")
// ---------------------------------------------------------------------------

/// The `jq` filter of the replay recipe, as the README prints it.
fn replay_filter_from_docs() -> String {
    let readme = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/deployment/README.md"
    ))
    .expect("read docs/deployment/README.md");
    let start = readme.find("jq -r '").expect("the recipe's jq command") + "jq -r '".len();
    let end = start
        + readme[start..]
            .find("' \\\n")
            .expect("the end of the jq filter");
    readme[start..end].to_string()
}

/// The recipe turns each line of the file into a `CREATE audit_log` statement.
/// This runs the recipe's own filter, taken from the README, over lines written
/// by the dead-letter writer and applies the statements to a migrated datastore:
/// the rows that come back must be the rows that were dead-lettered, including
/// the ones with a `null` `resource_id`/`ip_address`, which SurrealDB takes as
/// `NONE` and not as `NULL`, and a system-partition row's `organization_id`
/// (QR4-2): without it the replayed row is returned by
/// `GET /api/v1/audit-logs/system` to nobody.
#[actix_web::test]
async fn the_replay_recipe_in_the_docs_restores_dead_lettered_rows() {
    let jq_present = std::process::Command::new("jq")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    if !jq_present {
        // CI has jq; a developer machine without it skips rather than fails.
        assert!(
            std::env::var_os("CI").is_none(),
            "jq is required to check the replay recipe in CI"
        );
        eprintln!("jq not installed: replay recipe not checked");
        return;
    }

    let f = setup().await;
    let with_resource = CreateAuditLogEntry {
        tenant_id: f.tenant_id,
        actor_id: f.user_id,
        actor_type: ActorType::User,
        action: "gdpr.erasure_requested".into(),
        resource_id: Some(f.user_id),
        outcome: AuditOutcome::Success,
        ip_address: None,
        metadata: Some(json!({
            "subject_id": f.user_id.to_string(),
            "note": "quote \" backslash \\ unicode \u{e9}"
        })),
        organization_id: None,
    };
    let without_resource = CreateAuditLogEntry {
        tenant_id: f.tenant_id,
        actor_id: Uuid::nil(),
        actor_type: ActorType::System,
        action: "request.audit".into(),
        resource_id: None,
        outcome: AuditOutcome::Denied,
        ip_address: Some("203.0.113.9".into()),
        metadata: None,
        organization_id: None,
    };

    // A system-partition row recording its organization (SA-02, N1): the
    // kind `tenants.deleted` and `tenants.purged` write, and the request rows
    // the resolver attributes to an organization.
    let system_row = CreateAuditLogEntry {
        tenant_id: Uuid::nil(),
        actor_id: f.user_id,
        actor_type: ActorType::User,
        action: "tenants.deleted".into(),
        resource_id: Some(f.tenant_id),
        outcome: AuditOutcome::Success,
        ip_address: None,
        metadata: None,
        organization_id: Some(f.org_id),
    };

    // The file as the writer leaves it: `encode_line` per record, each with its
    // own time and reason; and a line as 1.0.0 left it, the bare entry, which
    // the recipe must still replay (without a time or a reason to carry).
    let happened = [
        chrono::Utc::now() - chrono::Duration::hours(3),
        chrono::Utc::now() - chrono::Duration::minutes(7),
        chrono::Utc::now() - chrono::Duration::minutes(2),
    ];
    let reasons = [
        axiam_audit::dead_letter::DeadLetterReason::DatastoreError,
        axiam_audit::dead_letter::DeadLetterReason::ChannelFull,
        axiam_audit::dead_letter::DeadLetterReason::DatastoreError,
    ];
    let bare_form = CreateAuditLogEntry {
        action: "request.audit.bare".into(),
        ..without_resource.clone()
    };
    let file = dead_letter_file("recipe");
    let mut contents = String::new();
    for (i, entry) in [&with_resource, &without_resource, &system_row]
        .into_iter()
        .enumerate()
    {
        let record =
            axiam_audit::dead_letter::DeadLetterRecord::new(entry.clone(), happened[i], reasons[i]);
        contents.push_str(&axiam_audit::dead_letter::encode_line(&record).unwrap());
        contents.push('\n');
    }
    contents.push_str(&serde_json::to_string(&bare_form).unwrap());
    contents.push('\n');
    std::fs::write(&file, contents).unwrap();

    let out = std::process::Command::new("jq")
        .arg("-r")
        .arg(replay_filter_from_docs())
        .arg(&file)
        .output()
        .expect("run jq");
    let _ = std::fs::remove_file(&file);
    assert!(
        out.status.success(),
        "the recipe's jq filter failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let statements = String::from_utf8(out.stdout).unwrap();
    assert_eq!(statements.lines().count(), 4, "one statement per line");

    f.db.query(statements)
        .await
        .expect("the recipe's statements run")
        .check()
        .expect("the recipe's statements are accepted by the audit_log schema");

    let repo = SurrealAuditLogRepository::new(f.db.clone());
    let rows = repo
        .list(
            f.tenant_id,
            AuditLogFilter::default(),
            Pagination::default(),
        )
        .await
        .unwrap()
        .items;
    let want_meta = |entry: &CreateAuditLogEntry, i: Option<usize>| {
        let mut m = entry.metadata.clone().unwrap_or_else(|| json!({}));
        if let Some(i) = i {
            m["occurred_at"] = json!(happened[i]);
            m["dead_lettered_reason"] = json!(reasons[i].as_str());
        }
        m
    };
    for (want, i) in [
        (&with_resource, Some(0)),
        (&without_resource, Some(1)),
        (&bare_form, None),
    ] {
        let got = rows
            .iter()
            .find(|r| r.action == want.action)
            .unwrap_or_else(|| panic!("{} was not replayed", want.action));
        assert_eq!(got.tenant_id, want.tenant_id);
        assert_eq!(got.actor_id, want.actor_id);
        assert_eq!(got.actor_type, want.actor_type);
        assert_eq!(got.resource_id, want.resource_id);
        assert_eq!(got.outcome, want.outcome);
        assert_eq!(got.ip_address, want.ip_address);
        // The row carries when the event happened and why it was dead-lettered;
        // a bare line has neither to carry.
        assert_eq!(got.metadata, want_meta(want, i), "{}", want.action);
    }

    // QR4-2: the system-partition row comes back with its organization, and
    // the organization's system audit view returns it.
    let system_rows = repo
        .list_system(f.org_id, AuditLogFilter::default(), Pagination::default())
        .await
        .unwrap()
        .items;
    let got = system_rows
        .iter()
        .find(|r| r.action == system_row.action)
        .expect("the replayed system row is returned to its organization (QR4-2)");
    assert_eq!(got.tenant_id, Uuid::nil());
    assert_eq!(got.organization_id, Some(f.org_id));
    assert_eq!(got.actor_id, system_row.actor_id);
    assert_eq!(got.resource_id, system_row.resource_id);
    assert_eq!(got.metadata, want_meta(&system_row, Some(2)));
}

/// H-073: a line written before the person was erased still names them and
/// carries their address. Replayed after the erasure, the recipe writes it as
/// the erasure's scrub would have left it, and leaves every other line, the
/// erasure's own record included, as it was.
#[actix_web::test]
async fn the_replay_recipe_does_not_bring_an_erased_person_back() {
    use axiam_core::repository::ErasureProofRepository as _;

    if !std::process::Command::new("jq")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
    {
        assert!(
            std::env::var_os("CI").is_none(),
            "jq is required to check the replay recipe in CI"
        );
        eprintln!("jq not installed: replay recipe not checked");
        return;
    }

    let f = setup().await;
    let erased = Uuid::new_v4();
    let admin = Uuid::new_v4();
    axiam_db::SurrealErasureProofRepository::new(f.db.clone())
        .create(axiam_core::models::gdpr::CreateErasureProof {
            pseudonym: "pseudonym-1".into(),
            tenant_id: f.tenant_id,
            user_id: erased,
            erased_at: chrono::Utc::now(),
        })
        .await
        .unwrap();

    let entry = |action: &str, actor_id, resource_id, metadata| CreateAuditLogEntry {
        tenant_id: f.tenant_id,
        actor_id,
        actor_type: ActorType::User,
        action: action.into(),
        resource_id,
        outcome: AuditOutcome::Success,
        ip_address: Some("203.0.113.9".into()),
        metadata: Some(metadata),
        organization_id: None,
    };
    let lines = [
        entry(
            "own",
            erased,
            Some(erased),
            json!({ "email": "a@example.com", "forwarded_for_claimed": "198.51.100.7", "note": "kept" }),
        ),
        entry("on-them", admin, Some(erased), json!({ "note": "kept" })),
        entry("other", admin, None, json!({ "email": "b@example.com" })),
        entry(
            "gdpr.user_pseudonymized",
            erased,
            None,
            json!({ "pseudonym": "pseudonym-1" }),
        ),
        entry(
            "network_role.unassigned",
            admin,
            None,
            json!({ "grantee": { "kind": "user", "id": erased.to_string() }, "note": "kept" }),
        ),
    ];
    let file = dead_letter_file("recipe-erased");
    let contents: String = lines
        .iter()
        .map(|line| {
            let record = axiam_audit::dead_letter::DeadLetterRecord::new(
                line.clone(),
                chrono::Utc::now(),
                axiam_audit::dead_letter::DeadLetterReason::DatastoreError,
            );
            axiam_audit::dead_letter::encode_line(&record).unwrap() + "\n"
        })
        .collect();
    std::fs::write(&file, contents).unwrap();
    let out = std::process::Command::new("jq")
        .arg("-r")
        .arg(replay_filter_from_docs())
        .arg(&file)
        .output()
        .expect("run jq");
    let _ = std::fs::remove_file(&file);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let statements = String::from_utf8(out.stdout).unwrap();
    assert_eq!(statements.lines().count(), 5, "one statement per line");
    f.db.query(statements)
        .await
        .expect("the recipe's statements run")
        .check()
        .expect("accepted by the audit_log schema");

    let mut response =
        f.db.query(
            "SELECT action, actor_id, resource_id, ip_address ?? '' AS ip, metadata \
             FROM audit_log WHERE tenant_id = $tenant AND action IN $actions",
        )
        .bind(("tenant", f.tenant_id.to_string()))
        .bind((
            "actions",
            vec![
                "own",
                "on-them",
                "other",
                "gdpr.user_pseudonymized",
                "network_role.unassigned",
            ],
        ))
        .await
        .unwrap();
    let rows: Vec<serde_json::Value> = response.take(0).unwrap();
    assert_eq!(rows.len(), 5, "{rows:?}");
    let row = |action: &str| rows.iter().find(|r| r["action"] == action).unwrap();
    let nil = Uuid::nil().to_string();

    let own = row("own");
    assert_eq!(own["actor_id"], json!(nil));
    assert_eq!(own["resource_id"], json!(nil));
    assert_eq!(own["ip"], json!(""));
    assert_eq!(own["metadata"]["actor_pseudonym"], json!("pseudonym-1"));
    assert_eq!(own["metadata"]["email"], json!("[redacted]"));
    assert!(own["metadata"]["forwarded_for_claimed"].is_null(), "{own}");
    assert_eq!(own["metadata"]["note"], json!("kept"));

    let on_them = row("on-them");
    assert_eq!(on_them["actor_id"], json!(admin.to_string()));
    assert_eq!(on_them["resource_id"], json!(nil));
    assert_eq!(on_them["ip"], json!("203.0.113.9"));

    let other = row("other");
    assert_eq!(other["actor_id"], json!(admin.to_string()));
    assert_eq!(other["metadata"]["email"], json!("b@example.com"));
    assert!(other["metadata"]["actor_pseudonym"].is_null(), "{other}");

    let role = row("network_role.unassigned");
    assert_eq!(role["metadata"]["grantee"]["id"], json!(nil));
    assert_eq!(role["metadata"]["grantee"]["kind"], json!("user"));
    assert_eq!(role["metadata"]["note"], json!("kept"));

    let record = row("gdpr.user_pseudonymized");
    assert_eq!(record["actor_id"], json!(erased.to_string()));
}

/// A replayed line of an erased person is what the erasure's scrub leaves of the
/// same row, for every member the scrub knows: each row is written to the trail
/// and scrubbed, dead-lettered and replayed, and the two must be equal.
#[actix_web::test]
async fn a_replayed_line_equals_the_row_the_erasure_scrubbed() {
    use axiam_core::repository::ErasureProofRepository as _;

    if !std::process::Command::new("jq")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
    {
        assert!(
            std::env::var_os("CI").is_none(),
            "jq is required to check the replay recipe in CI"
        );
        eprintln!("jq not installed: replay recipe not checked");
        return;
    }

    let f = setup().await;
    let (erased, admin) = (Uuid::new_v4(), Uuid::new_v4());
    let id = erased.to_string();
    let refused = |side: &str, other: &str| {
        json!({
            "rule": "H6",
            side: { "role": "net-admin", "user": id },
            other: { "assignments": "none" },
        })
    };
    let grantee = json!({ "grantee": { "kind": "user", "id": id }, "note": "kept" });
    let rows = [
        (
            "own",
            erased,
            Some(erased),
            json!({
                "email": "a@example.com", "username": "a", "name": "A", "display_name": "A",
                "phone": "1", "forwarded_for_claimed": "198.51.100.7", "note": "kept",
            }),
        ),
        ("on-them", admin, Some(erased), json!({ "email": "kept" })),
        ("network_role.assigned", admin, None, grantee.clone()),
        ("network_role.unassigned", erased, None, grantee),
        (
            "network_role.assign_refused",
            admin,
            None,
            refused("after", "before"),
        ),
        (
            "network_role.unassign_refused",
            erased,
            None,
            refused("before", "after"),
        ),
        // Both sides at once; and the same members under another action, which
        // the scrub leaves alone.
        (
            "network_role.assign_refused",
            admin,
            Some(admin),
            json!({ "before": { "user": id }, "after": { "user": id } }),
        ),
        (
            "network_role.grant_refused",
            admin,
            None,
            refused("after", "before"),
        ),
        // A reactor's question about them, and the member under another action.
        (
            "reactor.denied",
            admin,
            None,
            json!({ "event": "login.post_auth", "account_id": id }),
        ),
        ("other", admin, None, json!({ "account_id": id })),
        // Not the erased person.
        (
            "network_role.unassign_refused",
            admin,
            Some(admin),
            json!({ "before": { "user": admin.to_string() }, "after": "none" }),
        ),
    ]
    .map(
        |(action, actor_id, resource_id, metadata)| CreateAuditLogEntry {
            tenant_id: f.tenant_id,
            actor_id,
            actor_type: ActorType::User,
            action: action.into(),
            resource_id,
            outcome: AuditOutcome::Denied,
            ip_address: Some("203.0.113.9".into()),
            metadata: Some(metadata),
            organization_id: None,
        },
    );

    let audit = SurrealAuditLogRepository::new(f.db.clone());
    for row in &rows {
        audit.append(row.clone()).await.unwrap();
    }
    audit
        .pseudonymize_actor(f.tenant_id, erased, "pseudonym-1")
        .await
        .unwrap();
    let trail = || async {
        let mut response =
            f.db.query(
                "SELECT meta::id(id) AS id, action, actor_id, resource_id, ip_address, outcome, \
                 metadata FROM audit_log WHERE tenant_id = $tenant ORDER BY id",
            )
            .bind(("tenant", f.tenant_id.to_string()))
            .await
            .unwrap();
        let rows: Vec<serde_json::Value> = response.take(0).unwrap();
        rows
    };
    let scrubbed = trail().await;
    assert_eq!(scrubbed.len(), rows.len());

    axiam_db::SurrealErasureProofRepository::new(f.db.clone())
        .create(axiam_core::models::gdpr::CreateErasureProof {
            pseudonym: "pseudonym-1".into(),
            tenant_id: f.tenant_id,
            user_id: erased,
            erased_at: chrono::Utc::now(),
        })
        .await
        .unwrap();
    let file = dead_letter_file("recipe-equal");
    // The bare form, so that the replayed row has nothing the first lacks.
    let lines: String = rows
        .iter()
        .map(|row| serde_json::to_string(row).unwrap() + "\n")
        .collect();
    std::fs::write(&file, lines).unwrap();
    let out = std::process::Command::new("jq")
        .arg("-r")
        .arg(replay_filter_from_docs())
        .arg(&file)
        .output()
        .expect("run jq");
    let _ = std::fs::remove_file(&file);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    for statement in String::from_utf8(out.stdout).unwrap().lines() {
        f.db.query(statement)
            .await
            .expect("the recipe's statement runs")
            .check()
            .expect("accepted by the audit_log schema");
    }

    let known: Vec<_> = scrubbed.iter().map(|r| r["id"].clone()).collect();
    let mut replayed = trail().await;
    replayed.retain(|r| !known.contains(&r["id"]));
    assert_eq!(replayed.len(), scrubbed.len());
    let content = |mut row: serde_json::Value| {
        row.as_object_mut().unwrap().remove("id");
        row
    };
    for (scrubbed, replayed) in scrubbed.into_iter().zip(replayed) {
        assert_eq!(content(replayed), content(scrubbed));
    }
}
