//! O-7 (schema v124): the email-change notice's link is single-use, bound to
//! its change, its tenant and its hash, and expires; redeeming it files exactly
//! one report, which a reviewer resolves once.

use axiam_core::models::account_lock_report::{
    AccountLockReportStatus, CreateEmailChangeNotice, NoticeRedemption, UnlockOutcome,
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
        repo.resolve_report(
            Uuid::new_v4(),
            report.id,
            reviewer,
            None,
            UnlockOutcome::RestorePrevious,
        )
        .await
        .is_err(),
        "another tenant's report is not found"
    );
    let resolved = repo
        .resolve_report(
            tenant,
            report.id,
            reviewer,
            Some("checked by phone".into()),
            UnlockOutcome::RejectReport,
        )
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
        repo.resolve_report(
            tenant,
            report.id,
            reviewer,
            None,
            UnlockOutcome::RestorePrevious,
        )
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

/// O-7b L5: the sweep deletes notices dead (used or expired) for longer than
/// the retention, and never a live one, however old.
#[tokio::test]
async fn l5_the_sweep_removes_only_long_dead_notices() {
    let repo = repo().await;
    let tenant = Uuid::new_v4();
    let live = repo
        .create_notice(notice(tenant, Duration::days(7)))
        .await
        .unwrap();
    let long_expired = repo
        .create_notice(notice(tenant, Duration::days(-40)))
        .await
        .unwrap();
    let just_expired = repo
        .create_notice(notice(tenant, Duration::days(-1)))
        .await
        .unwrap();
    let long_used = repo
        .create_notice(notice(tenant, Duration::days(7)))
        .await
        .unwrap();
    repo.redeem_notice(tenant, long_used.id, HASH)
        .await
        .unwrap();

    // Thirty days later for the used one: move its use into the past.
    let cutoff = Utc::now() - Duration::days(30);
    let removed = repo.sweep_notices(cutoff).await.unwrap();
    assert_eq!(removed, 1, "only the notice expired 40 days ago");
    assert!(
        repo.get_notice(tenant, long_expired.id)
            .await
            .unwrap()
            .is_none()
    );
    for kept in [live.id, just_expired.id, long_used.id] {
        assert!(repo.get_notice(tenant, kept).await.unwrap().is_some());
    }

    // Once the use itself is older than the retention, the used one goes too;
    // the report it filed stays.
    let removed = repo
        .sweep_notices(Utc::now() + Duration::seconds(1))
        .await
        .unwrap();
    assert_eq!(removed, 2, "the used and the just-expired notice");
    assert!(repo.get_notice(tenant, live.id).await.unwrap().is_some());
    assert_eq!(
        repo.list_reports(tenant, None, page()).await.unwrap().total,
        1,
        "the report outlives its notice"
    );
}

/// O-7b H2a/D-a: a redemption voids the account's other notices, no notice
/// is redeemed while the account has an open report, and the open report is
/// visible to the reactivation guards.
#[tokio::test]
async fn h2a_one_redemption_per_open_report_and_siblings_are_voided() {
    let repo = repo().await;
    let tenant = Uuid::new_v4();
    let user = Uuid::new_v4();
    let mut first = notice(tenant, Duration::days(7));
    first.user_id = user;
    let mut second = notice(tenant, Duration::days(7));
    second.user_id = user;
    second.token_hash = OTHER.into();
    let first = repo.create_notice(first).await.unwrap();
    let second = repo.create_notice(second).await.unwrap();
    assert!(!repo.has_open_report(tenant, user).await.unwrap());

    let NoticeRedemption::Filed { report, .. } =
        repo.redeem_notice(tenant, first.id, HASH).await.unwrap()
    else {
        panic!("filed");
    };
    assert!(
        report.lock_incomplete,
        "filed as incomplete until the caller finishes"
    );
    assert!(repo.has_open_report(tenant, user).await.unwrap());
    assert!(
        repo.get_notice(tenant, second.id)
            .await
            .unwrap()
            .unwrap()
            .used_at
            .is_some(),
        "the sibling notice is voided"
    );
    assert!(matches!(
        repo.redeem_notice(tenant, second.id, OTHER).await.unwrap(),
        NoticeRedemption::NotRedeemed
    ));

    repo.set_lock_incomplete(tenant, report.id, false)
        .await
        .unwrap();
    assert!(
        !repo
            .get_report(tenant, report.id)
            .await
            .unwrap()
            .lock_incomplete
    );
    repo.resolve_report(
        tenant,
        report.id,
        Uuid::new_v4(),
        None,
        UnlockOutcome::RestorePrevious,
    )
    .await
    .unwrap()
    .expect("resolved");
    assert!(!repo.has_open_report(tenant, user).await.unwrap());
    let stored = repo.get_report(tenant, report.id).await.unwrap();
    assert_eq!(stored.outcome, Some(UnlockOutcome::RestorePrevious));
}

/// #1111: the `account-enabled` a report owes is handed to one caller. A report
/// of an account that was not `Locked` before owes none.
#[tokio::test]
async fn the_enabled_signal_of_a_report_is_claimed_once() {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();
    let repo = SurrealAccountLockReportRepository::new(db.clone());
    let tenant = Uuid::new_v4();
    let n = repo
        .create_notice(notice(tenant, Duration::days(7)))
        .await
        .unwrap();
    repo.redeem_notice(tenant, n.id, HASH).await.unwrap();
    assert!(!repo.claim_enabled_signal(tenant, n.user_id).await.unwrap());

    db.query("UPDATE account_lock_report SET previous_status = 'Locked'")
        .await
        .unwrap()
        .check()
        .unwrap();
    assert!(
        !repo
            .claim_enabled_signal(Uuid::new_v4(), n.user_id)
            .await
            .unwrap()
    );
    let (a, b) = tokio::join!(
        repo.claim_enabled_signal(tenant, n.user_id),
        repo.claim_enabled_signal(tenant, n.user_id)
    );
    assert!(a.unwrap() ^ b.unwrap(), "exactly one caller");
    assert!(!repo.claim_enabled_signal(tenant, n.user_id).await.unwrap());
}
