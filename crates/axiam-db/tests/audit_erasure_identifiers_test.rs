//! TA-14 (F-17): an Art. 17 erasure leaves no identifier of the erased person
//! in the audit log, whoever is recorded as the actor, and takes nobody
//! else's with it. The rows are shaped as their producers write them.

use axiam_core::audit_evidence::row_digest;
use axiam_core::models::audit::{ActorType, AuditLogEntry, AuditOutcome, CreateAuditLogEntry};
use axiam_core::models::gdpr::CreateErasureProof;
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::tenant::{CreateTenant, TenantKind};
use axiam_core::repository::{
    AuditLogFilter, AuditLogRepository, ErasureProofRepository, OrganizationRepository, Pagination,
    TenantRepository,
};
use axiam_db::repository::{
    SurrealAuditLogRepository, SurrealErasureProofRepository, SurrealOrganizationRepository,
    SurrealTenantRepository,
};
use chrono::Utc;
use serde_json::{Value, json};
use surrealdb::Surreal;
use surrealdb::engine::local::Mem;
use uuid::Uuid;

type Db = Surreal<surrealdb::engine::local::Db>;

const PSEUDONYM: &str = "DELETED_USER_0123";
const IP: &str = "203.0.113.7";

async fn setup_db() -> Db {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();
    db
}

async fn organization(db: &Db, slug: &str) -> Uuid {
    SurrealOrganizationRepository::new(db.clone())
        .create(CreateOrganization {
            name: slug.into(),
            slug: slug.into(),
            metadata: None,
        })
        .await
        .unwrap()
        .id
}

async fn tenant(db: &Db, organization_id: Uuid, slug: &str) -> Uuid {
    SurrealTenantRepository::new(db.clone())
        .create(CreateTenant {
            organization_id,
            kind: TenantKind::Standard,
            name: slug.into(),
            slug: slug.into(),
            metadata: None,
        })
        .await
        .unwrap()
        .id
}

/// A row as written, and what the erasure must leave of it.
struct Case {
    name: &'static str,
    tenant: Uuid,
    actor: Uuid,
    action: &'static str,
    resource: Option<Uuid>,
    metadata: Value,
    /// `None`: the row must stay exactly as written.
    erased: Option<(Value, Option<&'static str>)>,
}

struct World {
    db: Db,
    home: Uuid,
    sibling: Uuid,
    foreign: Uuid,
    subject: Uuid,
    other: Uuid,
    admin: Uuid,
}

async fn world() -> World {
    let db = setup_db().await;
    let org = organization(&db, "org-a").await;
    let home = tenant(&db, org, "home").await;
    let sibling = tenant(&db, org, "sibling").await;
    let foreign_org = organization(&db, "org-b").await;
    let foreign = tenant(&db, foreign_org, "foreign").await;
    World {
        db,
        home,
        sibling,
        foreign,
        subject: Uuid::new_v4(),
        other: Uuid::new_v4(),
        admin: Uuid::new_v4(),
    }
}

/// The rows, as the producers write them. `actor_pseudonym` and the nil actor
/// of the subject's own rows are the older scrub's work and are added by
/// [`check`].
fn cases(w: &World) -> Vec<Case> {
    let (s, o, adm) = (w.subject, w.other, w.admin);
    let nil = Uuid::nil();
    let provider = Uuid::new_v4();
    let case = |name, tenant, actor, action, resource, metadata, erased| Case {
        name,
        tenant,
        actor,
        action,
        resource,
        metadata,
        erased,
    };
    vec![
        case(
            "native sign-in, accepted",
            w.home,
            s,
            "federation.native_login",
            Some(provider),
            json!({"user_id": s, "external_subject": "google-1", "client_id": "app"}),
            Some((json!({"user_id": nil, "client_id": "app"}), None)),
        ),
        case(
            "native sign-in, refused",
            w.home,
            nil,
            "federation.native_login",
            Some(provider),
            json!({"user_id": s, "external_subject": "google-1", "reason_code": "disabled"}),
            Some((json!({"user_id": nil, "reason_code": "disabled"}), None)),
        ),
        case(
            "identity linked",
            w.home,
            s,
            "federation.identity_linked",
            Some(s),
            json!({"user_id": s, "external_account": "a@example.com", "flow": "native"}),
            Some((json!({"user_id": nil, "flow": "native"}), None)),
        ),
        case(
            "link offered",
            w.home,
            nil,
            "federation.link_offered",
            Some(s),
            json!({"external_account": "google-1", "link_offer_id": "o1"}),
            Some((json!({"link_offer_id": "o1"}), None)),
        ),
        case(
            "link offer refused to another account",
            w.home,
            o,
            "federation.link_offer_refused",
            Some(s),
            json!({"external_account": "google-1", "reason": "not_the_target"}),
            Some((json!({"reason": "not_the_target"}), Some(IP))),
        ),
        case(
            "unlinked by an administrator",
            w.home,
            adm,
            "federation.identity_unlinked",
            Some(s),
            json!({"user_id": s, "by_administrator": true}),
            Some((json!({"user_id": nil, "by_administrator": true}), Some(IP))),
        ),
        case(
            "account lock report",
            w.home,
            adm,
            "account.email_change_notice_sent",
            Some(s),
            json!({"user_id": s, "change_id": "c1"}),
            Some((json!({"user_id": nil, "change_id": "c1"}), Some(IP))),
        ),
        case(
            "certificates revoked, sibling tenant",
            w.sibling,
            adm,
            "user.certificates_revoked",
            Some(s),
            json!({"user_id": s, "certificates_revoked": 2}),
            Some((json!({"user_id": nil, "certificates_revoked": 2}), Some(IP))),
        ),
        case(
            "authorization check as the subject",
            w.home,
            adm,
            "authz.check_as",
            None,
            json!({"queried_subject": s}),
            Some((json!({"queried_subject": nil}), Some(IP))),
        ),
        case(
            "erasure requested by an administrator",
            w.home,
            adm,
            "gdpr.erasure_requested",
            None,
            json!({"subject_id": s}),
            Some((json!({"subject_id": nil}), Some(IP))),
        ),
        case(
            "the subject named as the asker",
            w.home,
            adm,
            "network.policy",
            None,
            json!({"actor_id": s, "created_by": s, "exported_by": s}),
            Some((
                json!({"actor_id": nil, "created_by": nil, "exported_by": nil}),
                Some(IP),
            )),
        ),
        case(
            "directory account provisioned",
            w.home,
            s,
            "directory.jit_provisioned",
            Some(s),
            json!({"source": "directory", "directory_external_id": "entry-s"}),
            Some((json!({"source": "directory"}), None)),
        ),
        case(
            "directory sign-in refused before the account existed",
            w.home,
            nil,
            "directory.jit_refused",
            None,
            json!({"reason": "reactor", "directory_external_id": "entry-s"}),
            Some((json!({"reason": "reactor"}), None)),
        ),
        case(
            "another account's skipped attribute, colliding with the subject",
            w.home,
            nil,
            "directory.sync_attribute_skipped",
            Some(o),
            json!({"existing_user_id": s, "directory_external_id": "entry-o"}),
            Some((
                json!({"existing_user_id": nil, "directory_external_id": "entry-o"}),
                Some(IP),
            )),
        ),
        // Nobody else's rows change.
        case(
            "another person's native sign-in",
            w.home,
            nil,
            "federation.native_login",
            Some(provider),
            json!({"user_id": o, "external_subject": "google-2"}),
            None,
        ),
        case(
            "another person's offer",
            w.home,
            nil,
            "federation.link_offered",
            Some(o),
            json!({"external_account": "google-2"}),
            None,
        ),
        case(
            "another directory entry",
            w.home,
            nil,
            "directory.jit_refused",
            None,
            json!({"directory_external_id": "entry-o"}),
            None,
        ),
        case(
            "another organization",
            w.foreign,
            adm,
            "federation.identity_unlinked",
            None,
            json!({"user_id": s, "external_account": "a@example.com"}),
            None,
        ),
    ]
}

async fn append(
    db: &Db,
    case: &Case,
    actor: Uuid,
    resource: Option<Uuid>,
    ip: Option<&str>,
) -> Uuid {
    SurrealAuditLogRepository::new(db.clone())
        .append(CreateAuditLogEntry {
            tenant_id: case.tenant,
            actor_id: actor,
            actor_type: ActorType::User,
            action: case.action.into(),
            resource_id: resource,
            outcome: AuditOutcome::Success,
            ip_address: ip.map(Into::into),
            metadata: Some(case.metadata.clone()),
            organization_id: None,
        })
        .await
        .unwrap()
        .id
}

async fn row(db: &Db, tenant: Uuid, id: Uuid) -> AuditLogEntry {
    SurrealAuditLogRepository::new(db.clone())
        .list(
            tenant,
            AuditLogFilter::default(),
            Pagination {
                offset: 0,
                limit: 200,
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .items
        .into_iter()
        .find(|e| e.id == id)
        .expect("an erasure deletes no row")
}

/// Compare every row with what the erasure must leave of it.
async fn check(w: &World, cases: &[Case], ids: &[Uuid]) {
    let mut wrong = Vec::new();
    for (case, id) in cases.iter().zip(ids) {
        let got = row(&w.db, case.tenant, *id).await;
        let (metadata, ip) = match &case.erased {
            None => (case.metadata.clone(), Some(IP)),
            Some((metadata, ip)) => {
                let mut metadata = metadata.clone();
                if case.actor == w.subject {
                    metadata["actor_pseudonym"] = PSEUDONYM.into();
                }
                (metadata, *ip)
            }
        };
        if got.metadata != metadata || got.ip_address.as_deref() != ip {
            wrong.push(format!(
                "{}: {} ip={:?}, expected {metadata} ip={ip:?}",
                case.name, got.metadata, got.ip_address
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// What the signed batches hold of the rows (TA-25). An erasure must not change
/// it: a signed row would then read as tampered with.
async fn digests(w: &World, cases: &[Case], ids: &[Uuid]) -> Vec<(&'static str, [u8; 32])> {
    let mut out = Vec::new();
    for (case, id) in cases.iter().zip(ids) {
        out.push((case.name, row_digest(&row(&w.db, case.tenant, *id).await)));
    }
    out
}

#[tokio::test]
async fn an_erasure_leaves_no_identifier_of_the_person_in_the_audit_log() {
    let w = world().await;
    let cases = cases(&w);
    let mut ids = Vec::new();
    for case in &cases {
        ids.push(append(&w.db, case, case.actor, case.resource, Some(IP)).await);
    }
    let signed = digests(&w, &cases, &ids).await;
    let repo = SurrealAuditLogRepository::new(w.db.clone());
    repo.pseudonymize_actor(w.home, w.subject, PSEUDONYM)
        .await
        .unwrap();
    // A retried unit runs the scrub again.
    repo.pseudonymize_actor(w.home, w.subject, PSEUDONYM)
        .await
        .unwrap();
    check(&w, &cases, &ids).await;
    assert_eq!(digests(&w, &cases, &ids).await, signed);
}

/// An account erased before 1.10.0: its own rows already have the nil actor,
/// the pseudonym and no address, and the rows that named it as their resource
/// have the nil resource id. The upgrade cleans up the rest, once.
#[tokio::test]
async fn the_upgrade_cleans_up_after_accounts_erased_before_it() {
    let w = world().await;
    let cases = cases(&w);
    let mut ids = Vec::new();
    for case in &cases {
        let mine = case.actor == w.subject;
        let resource = match case.resource {
            Some(r) if r == w.subject && case.tenant != w.foreign => Some(Uuid::nil()),
            other => other,
        };
        let mut case_before = Case {
            metadata: case.metadata.clone(),
            erased: None,
            ..*case
        };
        if mine {
            case_before.metadata["actor_pseudonym"] = PSEUDONYM.into();
        }
        let actor = if mine { Uuid::nil() } else { case.actor };
        let ip = (!mine).then_some(IP);
        ids.push(append(&w.db, &case_before, actor, resource, ip).await);
    }
    let signed = digests(&w, &cases, &ids).await;
    SurrealErasureProofRepository::new(w.db.clone())
        .create(CreateErasureProof {
            pseudonym: PSEUDONYM.into(),
            tenant_id: w.home,
            user_id: w.subject,
            erased_at: Utc::now(),
        })
        .await
        .unwrap();
    // A datastore of the previous release has not recorded the step.
    w.db.query("DELETE _migration WHERE version >= 159")
        .await
        .unwrap()
        .check()
        .unwrap();

    // Two replicas starting together.
    let (first, second) = tokio::join!(
        axiam_db::run_migrations(&w.db),
        axiam_db::run_migrations(&w.db)
    );
    first.unwrap();
    second.unwrap();

    check(&w, &cases, &ids).await;
    assert_eq!(digests(&w, &cases, &ids).await, signed);
}

// TA-65 (R-10): the path in a request row's action names accounts by id.

/// A request row: where it is, what was requested and, where the erasure must
/// change it, what is left of the action.
struct PathRow {
    tenant: Uuid,
    organization: Option<Uuid>,
    action: String,
    erased: Option<String>,
}

fn path_rows(w: &World, org: Uuid, foreign_org: Uuid) -> Vec<PathRow> {
    let (s, o, nil) = (w.subject, w.other, Uuid::nil());
    let row = |tenant, organization, action: String, erased: Option<String>| PathRow {
        tenant,
        organization,
        action,
        erased,
    };
    let path = |id: &str| format!("GET /api/v1/users/{id}/roles");
    let mut rows: Vec<_> = [
        s.to_string(),
        s.simple().to_string(),
        s.urn().to_string(),
        s.braced().to_string(),
        s.to_string().to_uppercase(),
        s.to_string().replace('-', "%2D"),
        format!(
            "%{:02x}{}",
            s.to_string().as_bytes()[0],
            &s.to_string()[1..]
        ),
    ]
    .iter()
    .map(|spelling| row(w.home, None, path(spelling), Some(path(&nil.to_string()))))
    .collect();
    rows.extend([
        row(
            w.sibling,
            None,
            format!("DELETE /api/v1/groups/{o}/members/{s}"),
            Some(format!("DELETE /api/v1/groups/{o}/members/{nil}")),
        ),
        row(
            nil,
            Some(org),
            path(&s.to_string()),
            Some(path(&nil.to_string())),
        ),
        // Nobody else's id, no id of another organization's log, and nothing
        // but whole path segments.
        row(w.home, None, path(&o.to_string()), None),
        row(
            w.home,
            None,
            format!("GET /api/v1/resources/{}", Uuid::new_v4()),
            None,
        ),
        row(w.home, None, format!("GET /api/v1/users/x{s}"), None),
        row(w.foreign, None, path(&s.to_string()), None),
        row(nil, Some(foreign_org), path(&s.to_string()), None),
    ]);
    rows
}

async fn append_paths(w: &World, rows: &[PathRow]) -> Vec<Uuid> {
    let repo = SurrealAuditLogRepository::new(w.db.clone());
    let mut ids = Vec::new();
    for row in rows {
        let written = repo
            .append(CreateAuditLogEntry {
                tenant_id: row.tenant,
                actor_id: w.admin,
                actor_type: ActorType::User,
                action: row.action.clone(),
                resource_id: None,
                outcome: AuditOutcome::Success,
                ip_address: None,
                metadata: None,
                organization_id: row.organization,
            })
            .await
            .unwrap();
        ids.push(written.id);
    }
    ids
}

#[derive(surrealdb_types::SurrealValue)]
struct ActionRow {
    action: String,
}

async fn action(db: &Db, id: Uuid) -> String {
    let mut result = db
        .query("SELECT action FROM type::record('audit_log', $id)")
        .bind(("id", id.to_string()))
        .await
        .unwrap();
    let rows: Vec<ActionRow> = result.take(0).unwrap();
    rows.into_iter().next().unwrap().action
}

async fn check_paths(w: &World, rows: &[PathRow], ids: &[Uuid]) {
    let mut wrong = Vec::new();
    for (row, id) in rows.iter().zip(ids) {
        let got = action(&w.db, *id).await;
        if got != *row.erased.as_ref().unwrap_or(&row.action) {
            wrong.push(format!("{} became {got}", row.action));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

async fn organizations(w: &World) -> (Uuid, Uuid) {
    let repo = SurrealTenantRepository::new(w.db.clone());
    (
        repo.get_by_id(w.home).await.unwrap().organization_id,
        repo.get_by_id(w.foreign).await.unwrap().organization_id,
    )
}

#[tokio::test]
async fn an_erasure_takes_the_persons_id_out_of_the_actions() {
    let w = world().await;
    let (org, foreign_org) = organizations(&w).await;
    let rows = path_rows(&w, org, foreign_org);
    let ids = append_paths(&w, &rows).await;
    let repo = SurrealAuditLogRepository::new(w.db.clone());
    repo.pseudonymize_actor(w.home, w.subject, PSEUDONYM)
        .await
        .unwrap();
    repo.pseudonymize_actor(w.home, w.subject, PSEUDONYM)
        .await
        .unwrap();
    check_paths(&w, &rows, &ids).await;
}

/// More rows than one page of the pass.
#[tokio::test]
async fn an_erasure_reaches_every_page_of_the_log() {
    let w = world().await;
    let repo = SurrealAuditLogRepository::new(w.db.clone());
    let entry = CreateAuditLogEntry {
        tenant_id: w.home,
        actor_id: w.admin,
        actor_type: ActorType::User,
        action: format!("GET /api/v1/users/{}", w.subject),
        resource_id: None,
        outcome: AuditOutcome::Success,
        ip_address: None,
        metadata: None,
        organization_id: None,
    };
    for written in repo.append_many(vec![entry; 2500]).await {
        written.unwrap();
    }
    repo.pseudonymize_actor(w.home, w.subject, PSEUDONYM)
        .await
        .unwrap();
    let mut result =
        w.db.query("SELECT VALUE action FROM audit_log WHERE string::contains(action, $id)")
            .bind(("id", w.subject.to_string()))
            .await
            .unwrap();
    let left: Vec<String> = result.take(0).unwrap();
    assert_eq!(left.len(), 0);
}

/// The one-time step for accounts erased earlier, with the proof written or
/// still owed, and run again.
#[tokio::test]
async fn the_upgrade_takes_erased_ids_out_of_the_actions() {
    let w = world().await;
    let (org, foreign_org) = organizations(&w).await;
    let rows = path_rows(&w, org, foreign_org);
    let ids = append_paths(&w, &rows).await;
    SurrealErasureProofRepository::new(w.db.clone())
        .create(CreateErasureProof {
            pseudonym: PSEUDONYM.into(),
            tenant_id: w.home,
            user_id: w.subject,
            erased_at: Utc::now(),
        })
        .await
        .unwrap();
    for _ in 0..2 {
        w.db.query("DELETE _migration WHERE version >= 167")
            .await
            .unwrap()
            .check()
            .unwrap();
        axiam_db::run_migrations(&w.db).await.unwrap();
        check_paths(&w, &rows, &ids).await;
    }
}

/// A start that was cut goes on after the last page it finished, and forgets
/// the mark once the step is recorded.
#[tokio::test]
async fn the_upgrade_goes_on_where_a_cut_start_stopped() {
    let w = world().await;
    let row = PathRow {
        tenant: w.home,
        organization: None,
        action: format!("GET /api/v1/users/{}", w.subject),
        erased: Some(format!("GET /api/v1/users/{}", Uuid::nil())),
    };
    let rows = [row];
    let done = append_paths(&w, &rows).await[0];
    let open = append_paths(&w, &rows).await;
    SurrealErasureProofRepository::new(w.db.clone())
        .create(CreateErasureProof {
            pseudonym: PSEUDONYM.into(),
            tenant_id: w.home,
            user_id: w.subject,
            erased_at: Utc::now(),
        })
        .await
        .unwrap();
    w.db.query(
        "DELETE _migration WHERE version >= 167; \
         CREATE _migration_lock:erased_action_ids SET resume_after = $id",
    )
    .bind(("id", done.to_string()))
    .await
    .unwrap()
    .check()
    .unwrap();

    axiam_db::run_migrations(&w.db).await.unwrap();

    check_paths(&w, &rows, &open).await;
    assert_eq!(action(&w.db, done).await, rows[0].action);
    let mut result =
        w.db.query("SELECT VALUE resume_after FROM _migration_lock:erased_action_ids")
            .await
            .unwrap();
    let mark: Vec<String> = result.take(0).unwrap();
    assert_eq!(mark, Vec::<String>::new());
}
