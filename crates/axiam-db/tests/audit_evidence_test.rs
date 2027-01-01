//! TA-25 (#1142) — the signed batches of the audit log: what a verification
//! names, and what it must not take for tampering.

use std::collections::BTreeSet;
use std::sync::Arc;

use axiam_auth::audit_keys::AuditKeys;
use axiam_core::audit_evidence::{AuditChain, LOOKBACK, UNSIGNED_COLUMNS, UNSIGNED_METADATA};
use axiam_core::models::audit::{
    AuditFindingKind as Kind, AuditVerification, AuditVerificationQuery,
};
use axiam_core::repository::AuditLogRepository;
use axiam_db::repository::{
    SignOutcome, SurrealAuditEvidenceRepository, SurrealAuditLogRepository, erased_metadata_keys,
};
use chrono::{DateTime, Duration, Utc};
use surrealdb::Surreal;
use surrealdb::engine::local::{Db, Mem};
use uuid::Uuid;

struct World {
    db: Surreal<Db>,
    keys: Arc<AuditKeys>,
}

fn pair() -> rcgen::KeyPair {
    rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap()
}

fn keys(signing: &rcgen::KeyPair, previous: &str) -> Arc<AuditKeys> {
    Arc::new(AuditKeys::from_pem(&signing.serialize_pem(), previous).unwrap())
}

async fn world() -> World {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();
    World {
        keys: keys(&pair(), ""),
        db,
    }
}

fn v7(at: DateTime<Utc>) -> Uuid {
    Uuid::new_v7(uuid::Timestamp::from_unix(
        uuid::NoContext,
        at.timestamp() as u64,
        at.timestamp_subsec_nanos(),
    ))
}

impl World {
    /// The repository, with rows kept for `retention`.
    fn kept(&self, retention: Option<Duration>) -> SurrealAuditEvidenceRepository<Db> {
        SurrealAuditEvidenceRepository::new(self.db.clone(), self.keys.clone(), retention)
    }

    async fn run(&self, sql: &str) {
        self.db.query(sql).await.unwrap().check().unwrap();
    }

    /// A row with the id and the time of `at`, as the server writes one.
    async fn row(&self, chain: AuditChain, at: DateTime<Utc>) -> Uuid {
        self.row_with(chain, v7(at), at).await
    }

    async fn row_with(&self, chain: AuditChain, id: Uuid, at: DateTime<Utc>) -> Uuid {
        self.db
            .query(
                "CREATE type::record('audit_log', $id) SET tenant_id = $tenant, \
                 organization_id = $org, actor_id = 'a0000000-0000-4000-8000-000000000000', \
                 actor_type = 'User', action = 'GET /api/v1/users', outcome = 'Success', \
                 metadata = { status: 200 }, timestamp = $at",
            )
            .bind(("id", id.to_string()))
            .bind(("tenant", chain.tenant_id.to_string()))
            .bind(("org", chain.organization_id.map(|o| o.to_string())))
            .bind(("at", at))
            .await
            .unwrap()
            .check()
            .unwrap();
        id
    }

    async fn sign_at(&self, now: DateTime<Utc>) -> usize {
        match self.kept(None).sign_pending("me", now).await.unwrap() {
            SignOutcome::Done { rows, more: false } => rows,
            other => panic!("{other:?}"),
        }
    }

    async fn verify(&self, chain: AuditChain) -> AuditVerification {
        self.verify_kept(chain, None).await
    }

    /// The whole chain in one call.
    async fn verify_kept(
        &self,
        chain: AuditChain,
        retention: Option<Duration>,
    ) -> AuditVerification {
        let out = self
            .kept(retention)
            .verify(chain, &Default::default())
            .await
            .unwrap();
        assert_eq!(out.next_cursor, None);
        out
    }

    /// Every finding, over as many calls as it takes, and the rows verified.
    async fn verify_all(&self, chain: AuditChain) -> (BTreeSet<String>, u64, usize) {
        let mut query = AuditVerificationQuery::default();
        let (mut found, mut verified, mut calls) = (BTreeSet::new(), 0, 0);
        loop {
            let out = self.kept(None).verify(chain, &query).await.unwrap();
            calls += 1;
            verified += out.rows_verified;
            found.extend(out.findings.iter().map(|f| format!("{f:?}")));
            let Some(next) = out.next_cursor else {
                return (found, verified, calls);
            };
            query.cursor = Some(next);
        }
    }
}

fn named(out: &AuditVerification) -> Vec<(Kind, Option<Uuid>, Option<u64>)> {
    out.findings
        .iter()
        .map(|f| (f.kind, f.row_id, f.sequence))
        .collect()
}

fn tenant() -> AuditChain {
    AuditChain::tenant(Uuid::new_v4())
}

#[tokio::test]
async fn a_changed_deleted_or_inserted_row_is_named() {
    let w = world().await;
    let (ours, theirs) = (tenant(), tenant());
    let start = Utc::now() - Duration::hours(2);
    let mut ids = Vec::new();
    for i in 0..6 {
        ids.push(w.row(ours, start + Duration::seconds(i)).await);
        w.row(theirs, start + Duration::seconds(i)).await;
    }
    assert_eq!(w.sign_at(Utc::now()).await, 12);
    let clean = w.verify(ours).await;
    assert_eq!(named(&clean), []);
    assert_eq!((clean.rows_verified, clean.batches_verified), (6, 1));

    w.run(&format!(
        "UPDATE audit_log:⟨{}⟩ SET outcome = 'Denied'",
        ids[0]
    ))
    .await;
    w.run(&format!(
        "UPDATE audit_log:⟨{}⟩ SET metadata.status = 500",
        ids[1]
    ))
    .await;
    w.run(&format!(
        "UPDATE audit_log:⟨{}⟩ SET timestamp -= 1h",
        ids[2]
    ))
    .await;
    w.run(&format!("DELETE audit_log:⟨{}⟩", ids[3])).await;
    // To the other tenant, where it was never signed.
    w.run(&format!(
        "UPDATE audit_log:⟨{}⟩ SET tenant_id = '{}'",
        ids[4], theirs.tenant_id
    ))
    .await;
    let inserted = w.row(ours, start + Duration::milliseconds(2500)).await;

    let out = w.verify(ours).await;
    let mut found = named(&out);
    found.sort_by_key(|(_, id, _)| *id);
    let mut expected = vec![
        (Kind::RowChanged, Some(ids[0]), Some(0)),
        (Kind::RowChanged, Some(ids[1]), Some(0)),
        (Kind::RowChanged, Some(ids[2]), Some(0)),
        (Kind::RowDeleted, Some(ids[3]), Some(0)),
        (Kind::RowDeleted, Some(ids[4]), Some(0)),
        (Kind::RowInserted, Some(inserted), None),
    ];
    expected.sort_by_key(|(_, id, _)| *id);
    assert_eq!(found, expected);
    assert_eq!(out.rows_verified, 1);
    // The other tenant sees the row it was given and nothing of the first.
    let out = w.verify(theirs).await;
    assert_eq!(named(&out), [(Kind::RowInserted, Some(ids[4]), None)]);

    // A range around the change alone names it too, and one without it nothing.
    let at = |seconds| start + Duration::seconds(seconds);
    for (from, to, kind, id) in [
        (at(2), at(2), Some(Kind::RowChanged), ids[2]),
        (at(3), at(3), Some(Kind::RowDeleted), ids[3]),
        (at(5), at(5), None, ids[5]),
    ] {
        let query = AuditVerificationQuery {
            from: Some(from),
            to: Some(to),
            cursor: None,
        };
        let out = w.kept(None).verify(ours, &query).await.unwrap();
        let expected: Vec<_> = kind.iter().map(|k| (*k, Some(id), Some(0))).collect();
        assert_eq!(named(&out), expected);
    }
}

/// The whole of an erasure, on rows that hold every key it clears.
#[tokio::test]
async fn an_erasure_is_not_reported() {
    let w = world().await;
    let (chain, user) = (tenant(), Uuid::new_v4());
    let id = w.row(chain, Utc::now() - Duration::hours(1)).await;
    for key in erased_metadata_keys() {
        assert!(UNSIGNED_METADATA.iter().any(|k| k.contains(&key)), "{key}");
        w.db.query(format!("UPDATE audit_log SET metadata.{key} = $user"))
            .bind(("user", user.to_string()))
            .await
            .unwrap()
            .check()
            .unwrap();
    }
    w.db.query("UPDATE audit_log SET actor_id = $user, resource_id = $user, ip_address = 'x'")
        .bind(("user", user.to_string()))
        .await
        .unwrap()
        .check()
        .unwrap();
    w.sign_at(Utc::now()).await;
    let audit = SurrealAuditLogRepository::new(w.db.clone());
    let before = audit.get_by_ids(chain.tenant_id, &[id]).await.unwrap();

    audit
        .pseudonymize_actor(chain.tenant_id, user, "p")
        .await
        .unwrap();

    let after = audit.get_by_ids(chain.tenant_id, &[id]).await.unwrap();
    let (before, after) = (
        serde_json::to_value(&before[0]).unwrap(),
        serde_json::to_value(&after[0]).unwrap(),
    );
    // The erasure did something, to the listed columns only.
    for (column, value) in before.as_object().unwrap() {
        let listed = column == "metadata" || UNSIGNED_COLUMNS.contains(&column.as_str());
        assert_eq!(after.get(column) != Some(value), listed, "{column}");
    }
    let out = w.verify(chain).await;
    assert_eq!((named(&out), out.rows_verified), (vec![], 1));
}

#[tokio::test]
async fn a_retention_run_is_told_apart_from_a_deletion() {
    let w = world().await;
    let (chain, quiet) = (tenant(), tenant());
    let (now, keep) = (Utc::now(), Some(Duration::days(365)));
    let old = now - Duration::days(400);
    w.row(quiet, old).await;
    w.row(chain, old).await;
    w.sign_at(old + Duration::hours(1)).await;
    // One batch across the edge: one row aged out, one not.
    let edge = now - Duration::days(365);
    w.row(chain, edge - Duration::minutes(1)).await;
    let young = w.row(chain, edge + Duration::minutes(8)).await;
    w.sign_at(edge + Duration::hours(1)).await;
    let younger = w.row(chain, now - Duration::days(1)).await;
    w.sign_at(now).await;

    let audit = SurrealAuditLogRepository::new(w.db.clone());
    assert_eq!(audit.prune_older_than(edge).await.unwrap(), 3);
    let out = w.verify_kept(chain, keep).await;
    assert_eq!(named(&out), []);
    assert_eq!((out.rows_verified, out.rows_aged_out), (2, 1));
    // The first batch is gone, and its successor does not miss it.
    assert_eq!(out.batches_verified, 2);
    // A quiet chain keeps its last batch and goes on from it.
    assert_eq!(w.verify_kept(quiet, keep).await.head.unwrap().sequence, 0);
    w.row(quiet, now).await;
    w.sign_at(now + Duration::minutes(10)).await;
    let out = w.verify_kept(quiet, keep).await;
    assert_eq!((named(&out), out.head.unwrap().sequence), (vec![], 1));

    w.run(&format!(
        "DELETE audit_log:⟨{young}⟩, audit_log:⟨{younger}⟩"
    ))
    .await;
    let out = w.verify_kept(chain, keep).await;
    assert_eq!(
        named(&out),
        [
            (Kind::RowDeleted, Some(young), Some(1)),
            (Kind::RowDeleted, Some(younger), Some(2)),
        ]
    );
}

/// What a shorter retention deleted stays explained when it is made longer.
#[tokio::test]
async fn the_signed_retention_horizon_outlives_the_setting() {
    let w = world().await;
    let (chain, now) = (tenant(), Utc::now());
    w.row(chain, now - Duration::days(20)).await;
    w.sign_at(now - Duration::days(19)).await;
    w.row(chain, now - Duration::hours(1)).await;
    w.kept(Some(Duration::days(10)))
        .sign_pending("me", now)
        .await
        .unwrap();
    SurrealAuditLogRepository::new(w.db.clone())
        .prune_older_than(now - Duration::days(10))
        .await
        .unwrap();
    let out = w.verify_kept(chain, Some(Duration::days(365))).await;
    assert_eq!(named(&out), []);
    assert_eq!(out.rows_verified, 1);
}

/// A row that committed late is signed by the next pass; one dated back past
/// the look-back is not, and is named.
#[tokio::test]
async fn a_late_row_is_signed_and_a_back_dated_one_is_named() {
    let w = world().await;
    let chain = tenant();
    let now = Utc::now();
    w.row(chain, now - Duration::hours(1)).await;
    w.sign_at(now).await;
    let late = now - Duration::minutes(8);
    w.row(chain, late).await;
    assert_eq!(w.verify(chain).await.rows_pending, 1);
    assert_eq!(w.sign_at(now).await, 1);
    assert_eq!(w.sign_at(now).await, 0, "and only once");

    let hidden = w.row(chain, now - Duration::minutes(50)).await;
    // A fresh id with an old time, as an INSERT that sets only the time has.
    let dated = w
        .row_with(chain, v7(late), late - LOOKBACK - Duration::minutes(1))
        .await;
    assert_eq!(w.sign_at(now).await, 0);
    let out = w.verify(chain).await;
    assert_eq!(
        named(&out),
        [
            (Kind::RowInserted, Some(hidden), None),
            (Kind::RowInserted, Some(dated), None),
        ]
    );
    assert_eq!((out.rows_verified, out.rows_pending), (2, 0));
}

#[tokio::test]
async fn one_signer_at_a_time_and_no_row_twice() {
    let w = world().await;
    let (a, b) = (tenant(), tenant());
    let now = Utc::now();
    for i in 0..30 {
        w.row([a, b][i % 2], now - Duration::minutes(10 + i as i64))
            .await;
    }
    let evidence = w.kept(None);
    let pass = |who: &'static str| evidence.sign_pending(who, now);
    let (one, two, three) = tokio::join!(pass("one"), pass("two"), pass("three"));
    let signed: usize = [one, two, three]
        .into_iter()
        .filter_map(Result::ok)
        .map(|outcome| match outcome {
            SignOutcome::Held => 0,
            SignOutcome::Done { rows, .. } => rows,
        })
        .sum();
    assert_eq!(signed, 30);
    for chain in [a, b] {
        let out = w.verify(chain).await;
        assert_eq!((named(&out), out.rows_verified), (vec![], 15));
    }
    // While another holds the lease nothing is signed.
    w.row(a, now - Duration::minutes(9)).await;
    w.run(
        "UPSERT minimal_profile_lease:audit_signing SET holder = 'other', \
         acquired_at = time::now(), renewed_at = time::now(), expires_at = time::now() + 1m",
    )
    .await;
    assert_eq!(pass("one").await.unwrap(), SignOutcome::Held);
}

#[tokio::test]
async fn a_changed_or_missing_batch_is_named() {
    let w = world().await;
    let chain = tenant();
    let now = Utc::now();
    let mut ids = Vec::new();
    for hour in [5, 4, 3, 2] {
        let at = now - Duration::hours(hour);
        ids.push(w.row(chain, at).await);
        w.sign_at(at + Duration::minutes(6)).await;
    }
    assert_eq!(named(&w.verify(chain).await), []);

    // Removed together with its row.
    let (row, batch) = (ids[1], format!("audit_signature:⟨{chain}/1⟩"));
    w.run(&format!("DELETE audit_log:⟨{row}⟩")).await;
    w.run(&format!("DELETE {batch}")).await;
    let out = w.verify(chain).await;
    assert_eq!(named(&out), [(Kind::BatchMissing, None, Some(1))]);
    // Also when only the time of the removed batch is looked at.
    let query = AuditVerificationQuery {
        from: Some(now - Duration::minutes(245)),
        to: Some(now - Duration::minutes(235)),
        cursor: None,
    };
    let out = w.kept(None).verify(chain, &query).await.unwrap();
    assert_eq!(named(&out), [(Kind::BatchMissing, None, Some(1))]);

    // Changed: its rows are not judged by it.
    w.run(&format!(
        "UPDATE audit_signature:⟨{chain}/2⟩ SET entry_digests = entry_digests.map(|$d| \
         string::replace($d, 'a', 'b')), signed_at += 1s"
    ))
    .await;
    let out = w.verify(chain).await;
    assert_eq!(named(&out), [(Kind::BatchInvalid, None, Some(2))]);

    // The newest one: signing does not go on from it.
    w.run(&format!(
        "UPDATE audit_signature:⟨{chain}/3⟩ SET scanned_through += 100y"
    ))
    .await;
    let refused = w.kept(None).sign_pending("me", now).await;
    assert!(
        refused.unwrap_err().to_string().contains("does not verify"),
        "signing continued from a changed batch"
    );
}

#[tokio::test]
async fn another_key_is_unknown_until_it_is_listed() {
    let mut w = world().await;
    let chain = tenant();
    let now = Utc::now();
    let (old, new) = (pair(), pair());
    w.keys = keys(&old, "");
    w.row(chain, now - Duration::hours(3)).await;
    w.sign_at(now - Duration::hours(2)).await;

    w.keys = keys(&new, "");
    assert_eq!(
        named(&w.verify(chain).await),
        [(Kind::BatchUnknownKey, None, Some(0))]
    );
    assert!(w.kept(None).sign_pending("me", now).await.is_err());
    w.keys = keys(&new, &old.public_key_pem());
    w.row(chain, now - Duration::hours(1)).await;
    w.sign_at(now).await;
    let out = w.verify(chain).await;
    assert_eq!((named(&out), out.batches_verified), (vec![], 2));
}

/// The documented limit: with the newest batches removed the rest is intact.
/// The head is what shows it, against a copy kept elsewhere.
#[tokio::test]
async fn removing_the_newest_batch_shows_in_the_head_only() {
    let w = world().await;
    let chain = tenant();
    let now = Utc::now();
    for hour in [3, 2] {
        let at = now - Duration::hours(hour);
        w.row(chain, at).await;
        w.sign_at(at + Duration::minutes(6)).await;
    }
    let before = w.verify(chain).await;
    w.run(&format!("DELETE audit_signature:⟨{chain}/1⟩")).await;
    let after = w.verify(chain).await;
    assert_eq!(named(&after), []);
    assert_eq!((before.rows_pending, after.rows_pending), (0, 1));
    let (before, after) = (before.head.unwrap(), after.head.unwrap());
    assert_eq!((before.sequence, after.sequence), (1, 0));
    assert_ne!(before.digest, after.digest);
}

#[tokio::test]
async fn system_rows_have_chains_of_their_own() {
    let w = world().await;
    let nobody = AuditChain {
        tenant_id: Uuid::nil(),
        organization_id: None,
    };
    let chains = [
        AuditChain::system(Uuid::new_v4()),
        AuditChain::system(Uuid::new_v4()),
        nobody,
    ];
    let at = Utc::now() - Duration::hours(1);
    let mut ids = Vec::new();
    for chain in chains {
        ids.push(w.row(chain, at).await);
    }
    w.sign_at(Utc::now()).await;
    w.run("UPDATE audit_log SET action = 'x'").await;
    for (chain, id) in chains.into_iter().zip(ids) {
        let out = w.verify(chain).await;
        assert_eq!(named(&out), [(Kind::RowChanged, Some(id), Some(0))]);
    }
}

/// A long range takes several calls, each of bounded work, and misses nothing
/// at the seams: many rows, many rows of one time, many batches.
#[tokio::test]
async fn a_long_range_is_verified_in_pages() {
    let w = world().await;
    let (busy, sparse) = (tenant(), tenant());
    let start = Utc::now() - Duration::days(3);
    w.db.query(
        "FOR $i IN 0..4500 { CREATE type::record('audit_log', \
           string::concat($prefix, <string>(100000000000 + $i))) SET \
           tenant_id = $tenant, actor_id = $tenant, actor_type = 'User', action = 'a', \
           outcome = 'Success', timestamp = $at + duration::from_millis(math::floor($i / 2500)) }",
    )
    .bind(("prefix", format!("{}-", &v7(start).to_string()[..23])))
    .bind(("tenant", busy.tenant_id.to_string()))
    .bind(("at", start))
    .await
    .unwrap()
    .check()
    .unwrap();
    let mut ids = Vec::new();
    for i in 0..450 {
        ids.push(w.row(sparse, start + Duration::minutes(i * 9)).await);
    }
    w.sign_at(Utc::now()).await;
    let (found, verified, calls) = w.verify_all(busy).await;
    assert_eq!((found.len(), verified), (0, 4500));
    assert!((3..8).contains(&calls), "{calls}");
    let (found, verified, calls) = w.verify_all(sparse).await;
    assert_eq!((found.len(), verified), (0, 450));
    assert!((2..8).contains(&calls), "{calls}");

    for id in [ids[0], ids[150], ids[449]] {
        w.run(&format!("DELETE audit_log:⟨{id}⟩")).await;
    }
    w.run(&format!(
        "DELETE audit_log WHERE tenant_id = '{}'",
        busy.tenant_id
    ))
    .await;
    assert_eq!(w.verify_all(sparse).await.0.len(), 3);
    assert_eq!(w.verify_all(busy).await.0.len(), 4500);

    let query = AuditVerificationQuery {
        cursor: Some("x".into()),
        ..Default::default()
    };
    assert!(w.kept(None).verify(busy, &query).await.is_err());
}

/// Nothing in the shipped code updates a signature, and only retention and the
/// tenant purge delete one.
#[test]
fn signatures_are_append_only_for_the_application() {
    fn walk(dir: &std::path::Path, found: &mut Vec<String>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(&path, found);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let text = std::fs::read_to_string(&path).unwrap();
                for statement in ["UPDATE", "UPSERT", "DELETE", "REMOVE TABLE"] {
                    if text.contains(&format!("{statement} audit_signature")) {
                        found.push(format!("{statement} in {}", path.display()));
                    }
                }
            }
        }
    }
    let mut found = Vec::new();
    let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    for krate in std::fs::read_dir(crates).unwrap() {
        let src = krate.unwrap().path().join("src");
        if src.is_dir() {
            walk(&src, &mut found);
        }
    }
    assert!(found.is_empty(), "{found:?}");
}

/// TA-65: the erasure takes the person's id out of a signed row's action, and
/// the signature holds.
#[tokio::test]
async fn an_id_taken_out_of_a_signed_action_is_not_reported() {
    let w = world().await;
    let (chain, user) = (tenant(), Uuid::new_v4());
    let id = w.row(chain, Utc::now() - Duration::hours(1)).await;
    w.db.query("UPDATE audit_log SET action = $action")
        .bind(("action", format!("GET /api/v1/users/{user}/roles")))
        .await
        .unwrap()
        .check()
        .unwrap();
    assert_eq!(w.sign_at(Utc::now()).await, 1);

    let audit = SurrealAuditLogRepository::new(w.db.clone());
    audit
        .pseudonymize_actor(chain.tenant_id, user, "p")
        .await
        .unwrap();

    let after = audit.get_by_ids(chain.tenant_id, &[id]).await.unwrap();
    assert_eq!(
        after[0].action,
        format!("GET /api/v1/users/{}/roles", Uuid::nil())
    );
    let out = w.verify(chain).await;
    assert_eq!((named(&out), out.rows_verified), (vec![], 1));
}
