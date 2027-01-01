//! CRUD + filter + GDPR pseudonymization coverage for
//! `SurrealAuditLogRepository` — this repository carried NO direct tests
//! before this file. Uses the in-memory SurrealDB engine — no external
//! services required.

use axiam_core::models::audit::{ActorType, AuditOutcome, CreateAuditLogEntry};
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::tenant::{CreateTenant, TenantKind};
use axiam_core::repository::{
    AuditLogFilter, AuditLogRepository, OrganizationRepository, Pagination, TenantRepository,
};
use axiam_db::repository::{
    SurrealAccountDeletionRepository, SurrealAuditLogRepository, SurrealOrganizationRepository,
    SurrealTenantRepository,
};
use chrono::{Duration, Utc};
use surrealdb::Surreal;
use surrealdb::engine::local::Mem;
use uuid::Uuid;

type Db = Surreal<surrealdb::engine::local::Db>;

async fn setup() -> (Db, Uuid) {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();

    let org = SurrealOrganizationRepository::new(db.clone())
        .create(CreateOrganization {
            name: "Org".into(),
            slug: "org".into(),
            metadata: None,
        })
        .await
        .unwrap();
    let tenant = SurrealTenantRepository::new(db.clone())
        .create(CreateTenant {
            organization_id: org.id,
            kind: TenantKind::Standard,
            name: "Tenant".into(),
            slug: "tenant".into(),
            metadata: None,
        })
        .await
        .unwrap();
    (db, tenant.id)
}

fn entry(
    tenant_id: Uuid,
    actor_id: Uuid,
    action: &str,
    outcome: AuditOutcome,
    resource_id: Option<Uuid>,
) -> CreateAuditLogEntry {
    CreateAuditLogEntry {
        tenant_id,
        actor_id,
        actor_type: ActorType::User,
        action: action.into(),
        resource_id,
        outcome,
        ip_address: Some("203.0.113.5".into()),
        metadata: Some(serde_json::json!({"email": "actor@example.com"})),
        organization_id: None,
    }
}

#[tokio::test]
async fn append_and_get_by_ids_preserves_order() {
    let (db, tenant_id) = setup().await;
    let repo = SurrealAuditLogRepository::new(db);
    let actor_id = Uuid::new_v4();

    let e1 = repo
        .append(entry(
            tenant_id,
            actor_id,
            "user.login",
            AuditOutcome::Success,
            None,
        ))
        .await
        .unwrap();
    let e2 = repo
        .append(entry(
            tenant_id,
            actor_id,
            "user.logout",
            AuditOutcome::Success,
            None,
        ))
        .await
        .unwrap();
    let e3 = repo
        .append(entry(
            tenant_id,
            actor_id,
            "user.delete",
            AuditOutcome::Denied,
            None,
        ))
        .await
        .unwrap();

    // Query in a deliberately shuffled order — result must mirror caller order.
    let found = repo
        .get_by_ids(tenant_id, &[e3.id, e1.id, e2.id])
        .await
        .unwrap();
    assert_eq!(found.len(), 3);
    assert_eq!(found[0].id, e3.id);
    assert_eq!(found[1].id, e1.id);
    assert_eq!(found[2].id, e2.id);
    assert_eq!(found[0].outcome, AuditOutcome::Denied);
}

#[tokio::test]
async fn get_by_ids_silently_skips_unknown_and_cross_tenant_ids() {
    let (db, tenant_id) = setup().await;
    let repo = SurrealAuditLogRepository::new(db);
    let actor_id = Uuid::new_v4();

    let e1 = repo
        .append(entry(
            tenant_id,
            actor_id,
            "user.login",
            AuditOutcome::Success,
            None,
        ))
        .await
        .unwrap();

    let unknown = Uuid::new_v4();
    let found = repo.get_by_ids(tenant_id, &[e1.id, unknown]).await.unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].id, e1.id);

    // Entry exists but under a different tenant — must not be returned.
    let other_tenant = Uuid::new_v4();
    let none_found = repo.get_by_ids(other_tenant, &[e1.id]).await.unwrap();
    assert!(none_found.is_empty());
}

#[tokio::test]
async fn get_by_ids_empty_input_returns_empty() {
    let (db, tenant_id) = setup().await;
    let repo = SurrealAuditLogRepository::new(db);
    let found = repo.get_by_ids(tenant_id, &[]).await.unwrap();
    assert!(found.is_empty());
}

#[tokio::test]
async fn list_filters_by_actor_action_outcome_resource_and_time_range() {
    let (db, tenant_id) = setup().await;
    let repo = SurrealAuditLogRepository::new(db);
    let actor_a = Uuid::new_v4();
    let actor_b = Uuid::new_v4();
    let resource_x = Uuid::new_v4();

    repo.append(entry(
        tenant_id,
        actor_a,
        "role.create",
        AuditOutcome::Success,
        Some(resource_x),
    ))
    .await
    .unwrap();
    repo.append(entry(
        tenant_id,
        actor_b,
        "role.create",
        AuditOutcome::Failure,
        None,
    ))
    .await
    .unwrap();
    repo.append(entry(
        tenant_id,
        actor_a,
        "role.delete",
        AuditOutcome::Denied,
        Some(resource_x),
    ))
    .await
    .unwrap();

    // actor_id filter
    let by_actor = repo
        .list(
            tenant_id,
            AuditLogFilter {
                actor_id: Some(actor_a),
                ..Default::default()
            },
            Pagination::default(),
        )
        .await
        .unwrap();
    assert_eq!(by_actor.total, 2);

    // action filter
    let by_action = repo
        .list(
            tenant_id,
            AuditLogFilter {
                action: Some("role.delete".into()),
                ..Default::default()
            },
            Pagination::default(),
        )
        .await
        .unwrap();
    assert_eq!(by_action.total, 1);
    assert_eq!(by_action.items[0].action, "role.delete");

    // outcome filter
    let by_outcome = repo
        .list(
            tenant_id,
            AuditLogFilter {
                outcome: Some(AuditOutcome::Denied),
                ..Default::default()
            },
            Pagination::default(),
        )
        .await
        .unwrap();
    assert_eq!(by_outcome.total, 1);
    assert_eq!(by_outcome.items[0].outcome, AuditOutcome::Denied);

    // resource_id filter
    let by_resource = repo
        .list(
            tenant_id,
            AuditLogFilter {
                resource_id: Some(resource_x),
                ..Default::default()
            },
            Pagination::default(),
        )
        .await
        .unwrap();
    assert_eq!(by_resource.total, 2);

    // time-range filter (from/to) — bracket around "now" catches everything.
    let from = Utc::now() - Duration::hours(1);
    let to = Utc::now() + Duration::hours(1);
    let by_range = repo
        .list(
            tenant_id,
            AuditLogFilter {
                from: Some(from),
                to: Some(to),
                ..Default::default()
            },
            Pagination::default(),
        )
        .await
        .unwrap();
    assert_eq!(by_range.total, 3);

    // A `to` in the past excludes everything.
    let excluded = repo
        .list(
            tenant_id,
            AuditLogFilter {
                to: Some(Utc::now() - Duration::days(1)),
                ..Default::default()
            },
            Pagination::default(),
        )
        .await
        .unwrap();
    assert_eq!(excluded.total, 0);
}

/// SA-02 (N1): the system partition (nil `tenant_id`) is read per
/// organization. `list_system(org)` returns the system rows recording `org`,
/// a system row recording none is returned for no organization, and a tenant
/// row never records one (its organization is its tenant's).
#[tokio::test]
async fn list_system_returns_only_the_organizations_own_system_rows() {
    let (db, tenant_id) = setup().await;
    let repo = SurrealAuditLogRepository::new(db);
    let (org_x, org_y) = (Uuid::new_v4(), Uuid::new_v4());
    let row = |tenant: Uuid, action: &str, org: Option<Uuid>| CreateAuditLogEntry {
        organization_id: org,
        ..entry(tenant, Uuid::new_v4(), action, AuditOutcome::Failure, None)
    };

    repo.append(row(Uuid::nil(), "x.system", Some(org_x)))
        .await
        .unwrap();
    repo.append(row(Uuid::nil(), "y.system", Some(org_y)))
        .await
        .unwrap();
    repo.append(row(Uuid::nil(), "auth.failed_login", None))
        .await
        .unwrap();
    let tenant_row = repo
        .append(row(tenant_id, "x.tenant", Some(org_x)))
        .await
        .unwrap();
    assert_eq!(
        tenant_row.organization_id, None,
        "a tenant row records no organization of its own"
    );

    for (org, action) in [(org_x, "x.system"), (org_y, "y.system")] {
        let page = repo
            .list_system(org, AuditLogFilter::default(), Pagination::default())
            .await
            .unwrap();
        assert_eq!(page.total, 1, "{action}: {:?}", page.items);
        assert_eq!(page.items[0].action, action);
        assert_eq!(page.items[0].organization_id, Some(org));
        assert_eq!(page.items[0].tenant_id, Uuid::nil());
    }
    let none = repo
        .list_system(
            Uuid::new_v4(),
            AuditLogFilter::default(),
            Pagination::default(),
        )
        .await
        .unwrap();
    assert_eq!(none.total, 0, "{:?}", none.items);

    // The whole partition is still there, unchanged: nothing is filtered out
    // of the datastore, only out of the per-organization read.
    let partition = repo
        .list(
            Uuid::nil(),
            AuditLogFilter::default(),
            Pagination::default(),
        )
        .await
        .unwrap();
    assert_eq!(partition.total, 3);
}

#[tokio::test]
async fn append_supports_service_account_and_system_actor_types() {
    let (db, tenant_id) = setup().await;
    let repo = SurrealAuditLogRepository::new(db);

    let svc = repo
        .append(CreateAuditLogEntry {
            tenant_id,
            actor_id: Uuid::new_v4(),
            actor_type: ActorType::ServiceAccount,
            action: "webhook.deliver".into(),
            resource_id: None,
            outcome: AuditOutcome::Success,
            ip_address: None,
            metadata: None,
            organization_id: None,
        })
        .await
        .unwrap();
    assert_eq!(svc.actor_type, ActorType::ServiceAccount);

    let sys = repo
        .append(CreateAuditLogEntry {
            tenant_id,
            actor_id: Uuid::new_v4(),
            actor_type: ActorType::System,
            action: "cleanup.sweep".into(),
            resource_id: None,
            outcome: AuditOutcome::Success,
            ip_address: None,
            metadata: None,
            organization_id: None,
        })
        .await
        .unwrap();
    assert_eq!(sys.actor_type, ActorType::System);
    // metadata defaults to an empty object when omitted.
    assert_eq!(sys.metadata, serde_json::json!({}));
}

#[tokio::test]
async fn pseudonymize_actor_scrubs_pii_and_relinks_resource() {
    let (db, tenant_id) = setup().await;
    let repo = SurrealAuditLogRepository::new(db);
    let user_id = Uuid::new_v4();
    let other_actor = Uuid::new_v4();

    // Entry authored BY the user (actor_id = user_id).
    let authored = repo
        .append(entry(
            tenant_id,
            user_id,
            "profile.update",
            AuditOutcome::Success,
            None,
        ))
        .await
        .unwrap();

    // Entry authored by someone else ABOUT the user (resource_id = user_id).
    let about = repo
        .append(entry(
            tenant_id,
            other_actor,
            "user.suspend",
            AuditOutcome::Success,
            Some(user_id),
        ))
        .await
        .unwrap();

    let pseudonym = "DELETED_USER_deadbeef";
    let count = repo
        .pseudonymize_actor(tenant_id, user_id, pseudonym)
        .await
        .unwrap();
    assert_eq!(count, 1, "one entry now carries the nil actor_id");

    let refreshed = repo
        .get_by_ids(tenant_id, &[authored.id, about.id])
        .await
        .unwrap();
    let authored_after = refreshed.iter().find(|e| e.id == authored.id).unwrap();
    let about_after = refreshed.iter().find(|e| e.id == about.id).unwrap();

    assert_eq!(authored_after.actor_id, Uuid::nil());
    assert!(authored_after.ip_address.is_none());
    assert_eq!(
        authored_after.metadata["actor_pseudonym"],
        serde_json::json!(pseudonym)
    );
    assert_eq!(
        authored_after.metadata["email"],
        serde_json::json!("[redacted]")
    );

    // The "about" entry's actor is untouched, but its resource_id is nulled.
    assert_eq!(about_after.actor_id, other_actor);
    assert_eq!(about_after.resource_id, Some(Uuid::nil()));
}

/// #794: the request row's claimed client address (`forwarded_for_claimed`,
/// #752) is personal data like `ip_address`, so the scrub removes it from the
/// erased user's rows, and only from theirs.
#[tokio::test]
async fn pseudonymize_actor_removes_the_claimed_forwarded_address() {
    let (db, tenant_id) = setup().await;
    let repo = SurrealAuditLogRepository::new(db);
    let (user_id, other) = (Uuid::new_v4(), Uuid::new_v4());
    let row = |actor: Uuid| {
        let mut e = entry(
            tenant_id,
            actor,
            "GET /api/v1/users",
            AuditOutcome::Success,
            None,
        );
        e.metadata = Some(serde_json::json!({
            "http_status": 200,
            "authenticated": true,
            "forwarded_for_claimed": "198.51.100.23",
            "client_ip_unverified": "198.51.100.24",
        }));
        e
    };
    let mine = repo.append(row(user_id)).await.unwrap().id;
    let theirs = repo.append(row(other)).await.unwrap().id;

    repo.pseudonymize_actor(tenant_id, user_id, "DELETED_USER_deadbeef")
        .await
        .unwrap();

    let rows = repo.get_by_ids(tenant_id, &[mine, theirs]).await.unwrap();
    let mine = rows.iter().find(|r| r.id == mine).unwrap();
    let theirs = rows.iter().find(|r| r.id == theirs).unwrap();
    assert!(mine.ip_address.is_none());
    assert!(
        mine.metadata.get("forwarded_for_claimed").is_none(),
        "the erased user's claimed address must not survive the scrub"
    );
    assert!(
        mine.metadata.get("client_ip_unverified").is_none(),
        "nor may the one a backend named for them (H-149)"
    );
    assert_eq!(theirs.metadata["client_ip_unverified"], "198.51.100.24");
    assert_eq!(mine.metadata["http_status"], 200);
    assert_eq!(theirs.metadata["forwarded_for_claimed"], "198.51.100.23");
    assert_eq!(theirs.ip_address.as_deref(), Some("203.0.113.5"));
}

/// S5g-L3: the rows about a reactor's question name the account in
/// `metadata.account_id` and have the system as their actor. The scrub clears
/// it, whatever became of the question, and nobody else's.
#[tokio::test]
async fn pseudonymize_actor_clears_the_account_of_reactor_rows() {
    let (db, tenant_id) = setup().await;
    let repo = SurrealAuditLogRepository::new(db);
    let (user_id, other) = (Uuid::new_v4(), Uuid::new_v4());
    let mut ids = Vec::new();
    for action in [
        "reactor.mutated",
        "reactor.denied",
        "reactor.dispatch_failed",
    ] {
        for account in [user_id, other] {
            let mut e = entry(tenant_id, Uuid::nil(), action, AuditOutcome::Success, None);
            e.metadata = Some(serde_json::json!({
                "event": "token.pre_issue", "account_id": account,
            }));
            ids.push((account, repo.append(e).await.unwrap().id));
        }
    }

    for _ in 0..2 {
        repo.pseudonymize_actor(tenant_id, user_id, "DELETED_USER_deadbeef")
            .await
            .unwrap();
        for (account, id) in &ids {
            let row = &repo.get_by_ids(tenant_id, &[*id]).await.unwrap()[0];
            let left = if *account == user_id {
                Uuid::nil()
            } else {
                other
            };
            assert_eq!(
                row.metadata["account_id"],
                left.to_string(),
                "{}",
                row.action
            );
            assert_eq!(row.metadata["event"], "token.pre_issue");
            assert!(row.metadata.get("grantee").is_none(), "{}", row.metadata);
        }
    }
}

/// F-05: a request row may name, in `metadata.unrelated_token`, the subject of
/// a token that had no part in the request. An erasure clears that id, in every
/// tenant of the organization, and nobody else's.
#[tokio::test]
async fn pseudonymize_actor_clears_the_subject_of_an_unrelated_token() {
    let (db, tenant_id) = setup().await;
    let org_id = SurrealTenantRepository::new(db.clone())
        .get_by_id(tenant_id)
        .await
        .unwrap()
        .organization_id;
    let sibling = SurrealTenantRepository::new(db.clone())
        .create(CreateTenant {
            organization_id: org_id,
            kind: TenantKind::Standard,
            name: "Sibling".into(),
            slug: "sibling".into(),
            metadata: None,
        })
        .await
        .unwrap()
        .id;
    let repo = SurrealAuditLogRepository::new(db);
    let (user_id, other) = (Uuid::new_v4(), Uuid::new_v4());
    let action = "POST /api/v1/auth/login";
    let mut ids = Vec::new();
    for tenant in [tenant_id, sibling] {
        for subject in [user_id, other] {
            let mut e = entry(tenant, Uuid::nil(), action, AuditOutcome::Failure, None);
            e.metadata = Some(serde_json::json!({
                "http_status": 401,
                "unrelated_token": { "same_organization": true, "subject_id": subject },
            }));
            ids.push((tenant, subject, repo.append(e).await.unwrap().id));
        }
    }

    repo.pseudonymize_actor(tenant_id, user_id, "DELETED_USER_deadbeef")
        .await
        .unwrap();
    for (tenant, subject, id) in ids {
        let row = &repo.get_by_ids(tenant, &[id]).await.unwrap()[0];
        let left = if subject == user_id {
            Uuid::nil()
        } else {
            other
        };
        assert_eq!(
            row.metadata,
            serde_json::json!({
                "http_status": 401,
                "unrelated_token": { "same_organization": true, "subject_id": left },
            })
        );
    }
}

/// #758 (e): the grantee of a `network_role.assigned` / `.unassigned` row is
/// the erased subject whoever wrote the row; its id is cleared, a stranger's
/// is not, and a second run changes nothing.
#[tokio::test]
async fn pseudonymize_actor_clears_the_grantee_id_of_network_role_rows() {
    let (db, tenant_id) = setup().await;
    let repo = SurrealAuditLogRepository::new(db);
    let (user_id, stranger, admin) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    let row = |action: &str, grantee: Uuid, kind: &str| {
        let mut e = entry(tenant_id, admin, action, AuditOutcome::Success, None);
        e.metadata = Some(serde_json::json!({
            "role": "net-admin",
            "grantee": { "kind": kind, "id": grantee },
            "node": "none",
        }));
        e
    };
    let mut ids = Vec::new();
    for e in [
        row("network_role.assigned", user_id, "user"),
        row("network_role.unassigned", user_id, "user"),
        row("network_role.assigned", stranger, "user"),
        // A service account that happens to share the id is not the subject.
        row("network_role.assigned", user_id, "service_account"),
    ] {
        ids.push(repo.append(e).await.unwrap().id);
    }

    for _ in 0..2 {
        repo.pseudonymize_actor(tenant_id, user_id, "DELETED_USER_deadbeef")
            .await
            .unwrap();
        let rows = repo.get_by_ids(tenant_id, &ids).await.unwrap();
        let grantee = |i: usize| {
            let r = rows.iter().find(|r| r.id == ids[i]).unwrap();
            r.metadata["grantee"]["id"].clone()
        };
        let nil = serde_json::json!(Uuid::nil());
        assert_eq!(grantee(0), nil);
        assert_eq!(grantee(1), nil);
        assert_eq!(grantee(2), serde_json::json!(stranger));
        assert_eq!(grantee(3), serde_json::json!(user_id));
        // The rest of the row is left as it was.
        let kept = rows.iter().find(|r| r.id == ids[0]).unwrap();
        assert_eq!(kept.metadata["role"], "net-admin");
        assert_eq!(kept.metadata["grantee"]["kind"], "user");
        assert_eq!(kept.actor_id, admin);
    }
}

/// #802 (R112-09 (a)): the gate's refusal rows name a user grantee by the
/// refused write's `(kind, id)` pair, in `metadata.after` for an assignment
/// and in `metadata.before` for an unassignment; the erasure clears that id as
/// it clears a success row's `grantee.id`. A stranger's, a service account's
/// and another action's value are left, and a second run changes nothing.
#[tokio::test]
async fn pseudonymize_actor_clears_the_user_of_network_role_refusal_rows() {
    let (db, tenant_id) = setup().await;
    let repo = SurrealAuditLogRepository::new(db);
    let (user_id, stranger, admin) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    // `side` is where the gate puts the grantee: "after" for an assignment,
    // "before" for an unassignment.
    let row = |action: &str, side: &str, kind: &str, who: Uuid| {
        let mut e = entry(tenant_id, admin, action, AuditOutcome::Denied, None);
        let mut named = serde_json::Map::new();
        named.insert("role_id".into(), serde_json::json!(Uuid::new_v4()));
        named.insert("role".into(), serde_json::json!("net-admin"));
        named.insert(kind.into(), serde_json::json!(who.to_string()));
        named.insert("node".into(), serde_json::json!("none"));
        let other = if side == "after" { "before" } else { "after" };
        let mut metadata = serde_json::Map::new();
        metadata.insert("rule".into(), serde_json::json!("H6"));
        metadata.insert(side.into(), serde_json::Value::Object(named));
        metadata.insert(other.into(), serde_json::json!({ "assignments": "none" }));
        e.metadata = Some(serde_json::Value::Object(metadata));
        e
    };
    let rows_written = [
        ("network_role.assign_refused", "after", "user", user_id),
        ("network_role.unassign_refused", "before", "user", user_id),
        ("network_role.assign_refused", "after", "user", stranger),
        (
            "network_role.unassign_refused",
            "before",
            "service_account",
            user_id,
        ),
        ("network_role.grant_refused", "after", "user", user_id),
    ];
    let mut ids = Vec::new();
    for (action, side, kind, who) in rows_written {
        ids.push(repo.append(row(action, side, kind, who)).await.unwrap().id);
    }

    let nil = serde_json::json!(Uuid::nil().to_string());
    let mine = serde_json::json!(user_id.to_string());
    for _ in 0..2 {
        repo.pseudonymize_actor(tenant_id, user_id, "DELETED_USER_deadbeef")
            .await
            .unwrap();
        let rows = repo.get_by_ids(tenant_id, &ids).await.unwrap();
        let named = |i: usize| {
            let (_, side, kind, _) = rows_written[i];
            let r = rows.iter().find(|r| r.id == ids[i]).unwrap();
            r.metadata[side][kind].clone()
        };
        assert_eq!(named(0), nil);
        assert_eq!(named(1), nil);
        assert_eq!(named(2), serde_json::json!(stranger.to_string()));
        assert_eq!(named(3), mine);
        assert_eq!(named(4), mine);
        // The rest of the row is left as it was.
        let kept = rows.iter().find(|r| r.id == ids[1]).unwrap();
        assert_eq!(kept.metadata["before"]["role"], "net-admin");
        assert_eq!(kept.metadata["after"]["assignments"], "none");
    }
}

/// R112W1-03: `erasure_recorded` reads the record by its actor (the account)
/// and, failing that, by the nil actor a scrub leaves with the pseudonym
/// still in the metadata; another account's record, the same account's other
/// actions and another tenant's trail are not it.
#[tokio::test]
async fn erasure_recorded_finds_the_record_by_actor_or_by_pseudonym_only() {
    const ACTION: &str = "gdpr.user_pseudonymized";
    let (db, tenant_id) = setup().await;
    let audit = SurrealAuditLogRepository::new(db.clone());
    let deletions = SurrealAccountDeletionRepository::new(db);
    let (by_actor, by_pseudonym, never) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    let record = |actor: Uuid, action: &str, pseudonym: &str| {
        let mut e = entry(tenant_id, actor, action, AuditOutcome::Success, None);
        e.metadata = Some(serde_json::json!({ "pseudonym": pseudonym }));
        e
    };
    // Written for the account, and the one a stalled unit's scrub left with
    // the nil actor.
    audit
        .append(record(by_actor, ACTION, "DELETED_USER_aaaa"))
        .await
        .unwrap();
    audit
        .append(record(Uuid::nil(), ACTION, "DELETED_USER_bbbb"))
        .await
        .unwrap();
    // The account's row of another action is not its record.
    audit
        .append(record(never, "auth.login", "DELETED_USER_cccc"))
        .await
        .unwrap();

    let found = |user: Uuid, pseudonym: &'static str, action: &'static str| {
        let deletions = &deletions;
        async move {
            deletions
                .erasure_recorded(tenant_id, user, pseudonym, action)
                .await
                .unwrap()
        }
    };
    assert!(found(by_actor, "DELETED_USER_aaaa", ACTION).await);
    assert!(
        found(by_actor, "a pseudonym nobody carries", ACTION).await,
        "the actor alone names it"
    );
    assert!(found(by_pseudonym, "DELETED_USER_bbbb", ACTION).await);
    assert!(!found(by_pseudonym, "DELETED_USER_other", ACTION).await);
    assert!(!found(never, "DELETED_USER_cccc", ACTION).await);
    assert!(!found(never, "DELETED_USER_zzzz", ACTION).await);
    // Another tenant's trail holds none of them.
    assert!(
        !deletions
            .erasure_recorded(Uuid::new_v4(), by_actor, "DELETED_USER_aaaa", ACTION)
            .await
            .unwrap()
    );
}

/// #784: the scrub leaves the erasure's own record alone. A unit stalled past
/// its claim's lease that scrubs after its successor erased and recorded the
/// account used to nil that record's actor for good. The record is matched by
/// its action and its pseudonym: a `gdpr.user_pseudonymized` row naming another
/// pseudonym — no erasure's record of this account — is scrubbed as any other.
#[tokio::test]
async fn pseudonymize_actor_leaves_the_erasures_own_record() {
    let (db, tenant_id) = setup().await;
    let repo = SurrealAuditLogRepository::new(db);
    let user_id = Uuid::new_v4();
    let pseudonym = "DELETED_USER_record000001";
    let record = |pseudonym: &str| CreateAuditLogEntry {
        tenant_id,
        actor_id: user_id,
        actor_type: ActorType::System,
        action: "gdpr.user_pseudonymized".into(),
        resource_id: None,
        outcome: AuditOutcome::Success,
        ip_address: None,
        metadata: Some(serde_json::json!({
            "pseudonym": pseudonym,
            "certificates_revoked": 0,
        })),
        organization_id: None,
    };
    let login = repo
        .append(entry(
            tenant_id,
            user_id,
            "user.login",
            AuditOutcome::Success,
            None,
        ))
        .await
        .unwrap()
        .id;
    let own = repo.append(record(pseudonym)).await.unwrap().id;
    let other = repo
        .append(record("DELETED_USER_other0000001"))
        .await
        .unwrap()
        .id;

    repo.pseudonymize_actor(tenant_id, user_id, pseudonym)
        .await
        .unwrap();
    let rows = repo
        .get_by_ids(tenant_id, &[login, own, other])
        .await
        .unwrap();
    let row = |id: Uuid| rows.iter().find(|r| r.id == id).unwrap();
    assert_eq!(
        row(login).actor_id,
        Uuid::nil(),
        "the account's own row is scrubbed"
    );
    assert_eq!(
        row(own).actor_id,
        user_id,
        "the erasure's record keeps its actor"
    );
    assert_eq!(row(own).metadata["pseudonym"], pseudonym);
    assert!(row(own).metadata.get("actor_pseudonym").is_none());
    assert_eq!(
        row(other).actor_id,
        Uuid::nil(),
        "another pseudonym's row is not the record"
    );
}

/// #808 (R112-15): the single `UPDATE` names all three fields for every row it
/// touches, so it must not invent a key a row never had: a success row keeps
/// no `after`/`before`, a refusal row only the side it carried.
#[tokio::test]
async fn pseudonymize_actor_adds_no_key_to_the_network_role_rows_it_clears() {
    let (db, tenant_id) = setup().await;
    let repo = SurrealAuditLogRepository::new(db);
    let (user_id, admin) = (Uuid::new_v4(), Uuid::new_v4());
    let mut ids = Vec::new();
    for (action, metadata) in [
        (
            "network_role.assigned",
            serde_json::json!({ "grantee": { "kind": "user", "id": user_id } }),
        ),
        (
            "network_role.assign_refused",
            serde_json::json!({ "after": { "user": user_id } }),
        ),
        (
            "network_role.unassign_refused",
            serde_json::json!({ "before": { "user": user_id } }),
        ),
    ] {
        let mut e = entry(tenant_id, admin, action, AuditOutcome::Failure, None);
        e.metadata = Some(metadata);
        ids.push(repo.append(e).await.unwrap().id);
    }
    repo.pseudonymize_actor(tenant_id, user_id, "DELETED_USER_deadbeef")
        .await
        .unwrap();
    let rows = repo.get_by_ids(tenant_id, &ids).await.unwrap();
    let meta = |i: usize| {
        rows.iter()
            .find(|r| r.id == ids[i])
            .unwrap()
            .metadata
            .clone()
    };
    let nil = serde_json::json!(Uuid::nil());
    let (assigned, assign_refused, unassign_refused) = (meta(0), meta(1), meta(2));
    assert_eq!(assigned["grantee"]["id"], nil);
    assert!(assigned.get("after").is_none() && assigned.get("before").is_none());
    assert_eq!(assign_refused["after"]["user"], nil);
    assert!(assign_refused.get("before").is_none() && assign_refused.get("grantee").is_none());
    assert_eq!(unassign_refused["before"]["user"], nil);
    assert!(unassign_refused.get("after").is_none() && unassign_refused.get("grantee").is_none());
}

// ---------------------------------------------------------------------------
// append_many — the request-audit worker's batched write
// ---------------------------------------------------------------------------

/// Every row is written, with the fields a single `append` writes, and the
/// datastore's stamps follow the order the rows were handed over.
#[tokio::test]
async fn append_many_writes_every_row_in_order() {
    let (db, tenant_id) = setup().await;
    let repo = SurrealAuditLogRepository::new(db.clone());
    let actor = Uuid::new_v4();
    let resource = Uuid::new_v4();

    let inputs: Vec<CreateAuditLogEntry> = (0..50)
        .map(|i| {
            let mut e = entry(
                tenant_id,
                actor,
                &format!("batch.{i:02}"),
                AuditOutcome::Success,
                (i % 2 == 0).then_some(resource),
            );
            e.ip_address = (i % 3 == 0).then(|| "203.0.113.7".to_string());
            e
        })
        .collect();
    let results = repo.append_many(inputs.clone()).await;
    assert_eq!(results.len(), 50);
    assert!(results.iter().all(Result::is_ok), "{results:?}");

    let page = repo
        .list(
            tenant_id,
            AuditLogFilter::default(),
            Pagination {
                offset: 0,
                limit: 100,
                ..Pagination::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(page.total, 50);
    // `list` is newest first; the oldest row must be the first one handed over.
    let mut rows = page.items;
    rows.reverse();
    let actions: Vec<&str> = rows.iter().map(|r| r.action.as_str()).collect();
    let expected: Vec<String> = (0..50).map(|i| format!("batch.{i:02}")).collect();
    assert_eq!(actions, expected, "stamped in the order handed over");
    for (row, input) in rows.iter().zip(&inputs) {
        assert_eq!(row.tenant_id, input.tenant_id);
        assert_eq!(row.actor_id, input.actor_id);
        assert_eq!(row.resource_id, input.resource_id);
        assert_eq!(row.ip_address, input.ip_address);
        assert_eq!(row.metadata, input.metadata.clone().unwrap_or_default());
    }
}

/// A row the schema refuses costs that row alone: the batch falls back to one
/// write per row, the others are written once each, and the refused row reports
/// its own error.
#[tokio::test]
async fn append_many_isolates_a_refused_row() {
    let (db, tenant_id) = setup().await;
    // Stand-in for any row the store refuses: an event that throws on one
    // action. A statement that throws writes nothing, so the batch is refused
    // whole and retried row by row.
    db.query(
        "DEFINE EVENT refuse_poison ON TABLE audit_log \
         WHEN $event = 'CREATE' AND $after.action = 'poison' THEN { THROW 'refused' };",
    )
    .await
    .unwrap()
    .check()
    .unwrap();
    let repo = SurrealAuditLogRepository::new(db.clone());
    let actor = Uuid::new_v4();
    let actions = ["a", "b", "poison", "c", "d"];
    let inputs: Vec<CreateAuditLogEntry> = actions
        .iter()
        .map(|a| entry(tenant_id, actor, a, AuditOutcome::Success, None))
        .collect();

    let results = repo.append_many(inputs).await;
    let failed: Vec<usize> = results
        .iter()
        .enumerate()
        .filter_map(|(i, r)| r.is_err().then_some(i))
        .collect();
    assert_eq!(failed, vec![2], "only the refused row fails: {results:?}");

    let page = repo
        .list(
            tenant_id,
            AuditLogFilter::default(),
            Pagination {
                offset: 0,
                limit: 100,
                ..Pagination::default()
            },
        )
        .await
        .unwrap();
    let mut written: Vec<String> = page.items.into_iter().map(|r| r.action).collect();
    written.sort();
    assert_eq!(
        written,
        vec!["a", "b", "c", "d"],
        "each other row exactly once"
    );
}

/// One row, or none, behaves as `append` does.
#[tokio::test]
async fn append_many_of_one_or_none() {
    let (db, tenant_id) = setup().await;
    let repo = SurrealAuditLogRepository::new(db.clone());
    assert!(repo.append_many(Vec::new()).await.is_empty());
    let one = repo
        .append_many(vec![entry(
            tenant_id,
            Uuid::new_v4(),
            "single",
            AuditOutcome::Failure,
            None,
        )])
        .await;
    assert_eq!(one.len(), 1);
    assert!(one[0].is_ok());
}

/// The listing's `ORDER BY timestamp DESC, id DESC` is still served by
/// `idx_audit_tenant_time`, backwards, with the page pushed into the scan: the
/// `id` tiebreak costs no sort and no table scan.
#[tokio::test]
async fn the_listing_order_is_index_served() {
    let (db, tenant_id) = setup().await;
    let mut r = db
        .query(
            "SELECT meta::id(id) AS record_id, * FROM audit_log \
             WHERE tenant_id = $tenant_id \
             ORDER BY timestamp DESC, id DESC LIMIT 50 START 0 EXPLAIN",
        )
        .bind(("tenant_id", tenant_id.to_string()))
        .await
        .unwrap();
    let plan: surrealdb::types::Value = r.take(0).unwrap();
    let plan = plan.into_json_value().to_string();
    assert!(plan.contains("\"IndexScan\""), "{plan}");
    assert!(plan.contains("idx_audit_tenant_time"), "{plan}");
    assert!(plan.contains("Backward"), "{plan}");
    assert!(!plan.contains("TableScan"), "{plan}");
    assert!(!plan.contains("Sort"), "no sort over the rows: {plan}");
}

/// N15 (SB-15): an organization principal acting in a sibling tenant writes
/// audit rows to THAT tenant with its own user id as actor. The erasure runs
/// with the principal's home tenant, so the scrub must reach every tenant of
/// the same organization -- and none of another organization's.
#[tokio::test]
async fn pseudonymize_actor_reaches_every_tenant_of_the_organization_only() {
    let (db, tenant_a) = setup().await;
    let orgs = SurrealOrganizationRepository::new(db.clone());
    let tenants = SurrealTenantRepository::new(db.clone());
    let home = tenants.get_by_id(tenant_a).await.unwrap();
    let tenant_b = tenants
        .create(CreateTenant {
            organization_id: home.organization_id,
            kind: TenantKind::Standard,
            name: "Sibling".into(),
            slug: "sibling".into(),
            metadata: None,
        })
        .await
        .unwrap()
        .id;
    let other_org = orgs
        .create(CreateOrganization {
            name: "Other".into(),
            slug: "other".into(),
            metadata: None,
        })
        .await
        .unwrap();
    let tenant_c = tenants
        .create(CreateTenant {
            organization_id: other_org.id,
            kind: TenantKind::Standard,
            name: "Foreign".into(),
            slug: "foreign".into(),
            metadata: None,
        })
        .await
        .unwrap()
        .id;

    let repo = SurrealAuditLogRepository::new(db);
    let user_id = Uuid::new_v4();
    let mut ids = Vec::new();
    for t in [tenant_a, tenant_b, tenant_c] {
        let mut e = entry(t, user_id, "users.delete", AuditOutcome::Success, None);
        e.ip_address = Some("192.0.2.1".into());
        ids.push((t, repo.append(e).await.unwrap().id));
    }

    repo.pseudonymize_actor(tenant_a, user_id, "DELETED_USER_deadbeef")
        .await
        .unwrap();

    for (t, id) in ids {
        let row = repo.get_by_ids(t, &[id]).await.unwrap().remove(0);
        if t == tenant_c {
            assert_eq!(row.actor_id, user_id, "another organization is untouched");
            assert!(row.ip_address.is_some());
        } else {
            assert_eq!(row.actor_id, Uuid::nil(), "tenant {t} actor scrubbed");
            assert!(row.ip_address.is_none(), "tenant {t} ip scrubbed");
        }
    }
}

/// Wave-4 review of SB-15 (M3): the scrub also reaches the organization's own
/// rows in the system partition (`tenant_id` nil, `organization_id` the
/// subject's organization) and the rows a purged tenant of the organization
/// left for the retention sweep (its tenant row is gone; the system log's
/// `tenants.deleted` record still names its organization). Another
/// organization's system rows, and a purged tenant of another organization,
/// are untouched.
#[tokio::test]
async fn m3_pseudonymize_actor_reaches_system_rows_and_purged_tenants_of_the_organization() {
    let (db, home_tenant) = setup().await;
    let orgs = SurrealOrganizationRepository::new(db.clone());
    let tenants = SurrealTenantRepository::new(db.clone());
    let org_id = tenants
        .get_by_id(home_tenant)
        .await
        .unwrap()
        .organization_id;
    let other_org = orgs
        .create(CreateOrganization {
            name: "Elsewhere".into(),
            slug: "elsewhere".into(),
            metadata: None,
        })
        .await
        .unwrap()
        .id;
    let mut purged = Vec::new();
    for (org, slug) in [(org_id, "purged-own"), (other_org, "purged-foreign")] {
        purged.push(
            tenants
                .create(CreateTenant {
                    organization_id: org,
                    kind: TenantKind::Standard,
                    name: slug.into(),
                    slug: slug.into(),
                    metadata: None,
                })
                .await
                .unwrap()
                .id,
        );
    }

    let repo = SurrealAuditLogRepository::new(db.clone());
    let user_id = Uuid::new_v4();
    let operator = Uuid::new_v4();
    // The organization admin's own rows in the system log, and another
    // organization's system row naming the same id.
    let mut system = Vec::new();
    for org in [org_id, other_org] {
        let mut e = entry(
            Uuid::nil(),
            user_id,
            "auth.login",
            AuditOutcome::Success,
            None,
        );
        e.organization_id = Some(org);
        system.push((org, repo.append(e).await.unwrap().id));
    }
    // Rows the purged tenants keep for the retention sweep, then the tenants'
    // deletion records in the system log, then the purge's removal of the
    // tenant rows.
    let mut retained = Vec::new();
    for (t, org) in [(purged[0], org_id), (purged[1], other_org)] {
        let row = repo
            .append(entry(
                t,
                user_id,
                "users.update",
                AuditOutcome::Success,
                None,
            ))
            .await
            .unwrap();
        retained.push((t, org, row.id));
        let mut deleted = entry(
            Uuid::nil(),
            operator,
            "tenants.deleted",
            AuditOutcome::Success,
            Some(t),
        );
        deleted.organization_id = Some(org);
        repo.append(deleted).await.unwrap();
        db.query("DELETE type::record('tenant', $id)")
            .bind(("id", t.to_string()))
            .await
            .unwrap()
            .check()
            .unwrap();
    }

    repo.pseudonymize_actor(home_tenant, user_id, "DELETED_USER_m3")
        .await
        .unwrap();

    let mut observed = Vec::new();
    for (org, id) in &system {
        let row = repo
            .get_by_ids(Uuid::nil(), &[*id])
            .await
            .unwrap()
            .remove(0);
        observed.push(("system", *org == org_id, row.actor_id == Uuid::nil()));
    }
    for (t, org, id) in &retained {
        let row = repo.get_by_ids(*t, &[*id]).await.unwrap().remove(0);
        observed.push(("purged", *org == org_id, row.actor_id == Uuid::nil()));
    }
    eprintln!("m3 observed (partition, own organization, scrubbed): {observed:?}");
    for (partition, own, scrubbed) in observed {
        assert_eq!(
            scrubbed,
            own,
            "{partition} row of {} organization",
            if own { "the subject's" } else { "another" }
        );
    }
}
