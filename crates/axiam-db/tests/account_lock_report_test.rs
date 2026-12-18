//! O-7 (schema v124): the email-change notice's link is single-use, bound to
//! its change, its tenant and its hash, and expires; redeeming it files exactly
//! one report, which a reviewer resolves once.

use axiam_core::models::account_lock_report::{
    AccountLockReportStatus, CreateEmailChangeNotice, NoticeRedemption,
};
use axiam_core::repository::{AccountLockReportRepository, Pagination};
use axiam_db::SurrealAccountLockReportRepository;
use chrono::{Duration, Utc};
use surrealdb::Surreal;
use surrealdb::engine::local::{Db, Mem};
use uuid::Uuid;

async fn repo() -> SurrealAccountLockReportRepository<Db> {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();
    SurrealAccountLockReportRepository::new(db)
}

const HASH: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const OTHER: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn notice(tenant_id: Uuid, expires_in: Duration) -> CreateEmailChangeNotice {
    CreateEmailChangeNotice {
        tenant_id,
        user_id: Uuid::new_v4(),
        old_email: "old@example.test".into(),
        new_email: "new@example.test".into(),
        token_hash: HASH.into(),
        expires_at: Utc::now() + expires_in,
    }
}

fn page() -> Pagination {
    Pagination {
        offset: 0,
        limit: 50,
        search: None,
    }
}

#[tokio::test]
async fn a_live_link_files_one_report_and_is_spent() {
    let repo = repo().await;
    let tenant = Uuid::new_v4();
    let n = repo
        .create_notice(notice(tenant, Duration::days(7)))
        .await
        .unwrap();
    assert!(n.used_at.is_none());

    let NoticeRedemption::Filed { notice, report } =
        repo.redeem_notice(tenant, n.id, HASH).await.unwrap()
    else {
        panic!("a live link must be redeemed");
    };
    assert_eq!(notice.id, n.id);
    assert!(notice.used_at.is_some(), "the notice is spent");
    assert_eq!(report.change_id, n.id);
    assert_eq!(report.user_id, n.user_id);
    assert_eq!(report.old_email, "old@example.test");
    assert_eq!(report.new_email, "new@example.test");
    assert_eq!(report.status, AccountLockReportStatus::Open);

    assert!(
        matches!(
            repo.redeem_notice(tenant, n.id, HASH).await.unwrap(),
            NoticeRedemption::NotRedeemed
        ),
        "a second use is a no-op"
    );
    let listed = repo.list_reports(tenant, None, page()).await.unwrap();
    assert_eq!(listed.total, 1, "one link files one report");
}

#[tokio::test]
async fn a_wrong_hash_another_tenant_or_an_expired_link_redeems_nothing() {
    let repo = repo().await;
    let tenant = Uuid::new_v4();
    let n = repo
        .create_notice(notice(tenant, Duration::days(7)))
        .await
        .unwrap();

    assert!(matches!(
        repo.redeem_notice(tenant, n.id, OTHER).await.unwrap(),
        NoticeRedemption::NotRedeemed
    ));
    assert!(matches!(
        repo.redeem_notice(Uuid::new_v4(), n.id, HASH)
            .await
            .unwrap(),
        NoticeRedemption::NotRedeemed
    ));
    assert!(
        repo.get_notice(Uuid::new_v4(), n.id)
            .await
            .unwrap()
            .is_none(),
        "another tenant cannot read the notice"
    );

    let expired = repo
        .create_notice(notice(tenant, Duration::seconds(-1)))
        .await
        .unwrap();
    assert!(matches!(
        repo.redeem_notice(tenant, expired.id, HASH).await.unwrap(),
        NoticeRedemption::NotRedeemed
    ));

    assert_eq!(
        repo.list_reports(tenant, None, page()).await.unwrap().total,
        0
    );
    // The failed attempts did not spend the live link.
    assert!(matches!(
        repo.redeem_notice(tenant, n.id, HASH).await.unwrap(),
        NoticeRedemption::Filed { .. }
    ));
}

#[tokio::test]
async fn a_report_is_resolved_once_and_only_in_its_tenant() {
    let repo = repo().await;
    let tenant = Uuid::new_v4();
    let n = repo
        .create_notice(notice(tenant, Duration::days(7)))
        .await
        .unwrap();
    let NoticeRedemption::Filed { report, .. } =
        repo.redeem_notice(tenant, n.id, HASH).await.unwrap()
    else {
        panic!("redeemed");
    };
    let reviewer = Uuid::new_v4();

    assert!(
        repo.resolve_report(Uuid::new_v4(), report.id, reviewer, None)
            .await
            .is_err(),
        "another tenant's report is not found"
    );
    let resolved = repo
        .resolve_report(tenant, report.id, reviewer, Some("checked by phone".into()))
        .await
        .unwrap()
        .expect("an open report is resolved");
    assert_eq!(resolved.status, AccountLockReportStatus::Resolved);
    assert_eq!(resolved.resolved_by, Some(reviewer));
    assert_eq!(
        resolved.resolution_note.as_deref(),
        Some("checked by phone")
    );
    assert!(resolved.resolved_at.is_some());
    assert!(
        repo.resolve_report(tenant, report.id, reviewer, None)
            .await
            .unwrap()
            .is_none(),
        "a resolved report is not resolved again"
    );

    let open = repo
        .list_reports(tenant, Some(AccountLockReportStatus::Open), page())
        .await
        .unwrap();
    assert_eq!(open.total, 0);
    let done = repo
        .list_reports(tenant, Some(AccountLockReportStatus::Resolved), page())
        .await
        .unwrap();
    assert_eq!(done.total, 1);
    assert_eq!(done.items[0].id, report.id);
}
