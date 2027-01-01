//! CRUD + edge-case coverage for `SurrealCaCertificateRepository` — this
//! repository carried NO tests at all (0% coverage) before this file.
//! Uses the in-memory SurrealDB engine — no external services required.

use axiam_core::error::AxiamError;
use axiam_core::models::certificate::{
    CertificateStatus, KeyAlgorithm, MAX_MTLS_TRUST_ANCHORS_PER_ORGANIZATION, StoreCaCertificate,
};
use axiam_core::models::organization::CreateOrganization;
use axiam_core::repository::{CaCertificateRepository, OrganizationRepository, Pagination};
use axiam_db::repository::{SurrealCaCertificateRepository, SurrealOrganizationRepository};
use chrono::{Duration, Utc};
use surrealdb::Surreal;
use surrealdb::engine::local::Mem;
use uuid::Uuid;

mod common;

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
    (db, org.id)
}

fn sample_ca(organization_id: Uuid) -> StoreCaCertificate {
    StoreCaCertificate {
        id: Uuid::new_v4(),
        organization_id,
        tenant_id: None,
        parent_ca_id: None,
        subject: "CN=ACME Root CA".into(),
        public_cert_pem: "-----BEGIN CERTIFICATE-----\nMIIB...\n-----END CERTIFICATE-----".into(),
        chain_pem: None,
        fingerprint: "sha256:deadbeef".into(),
        key_algorithm: KeyAlgorithm::Rsa4096,
        not_before: Utc::now() - Duration::minutes(1),
        not_after: Utc::now() + Duration::days(3650),
        encrypted_private_key: Some(vec![1, 2, 3, 4, 5]),
        key_custody: axiam_core::ca_keys::CaKeyCustody::Database,
        key_locator: None,
    }
}

#[tokio::test]
async fn create_and_get_by_id() {
    let (db, org_id) = setup().await;
    let repo = SurrealCaCertificateRepository::new(db);

    let ca = repo.create(sample_ca(org_id)).await.unwrap();
    assert_eq!(ca.organization_id, org_id);
    assert_eq!(ca.subject, "CN=ACME Root CA");
    assert_eq!(ca.key_algorithm, KeyAlgorithm::Rsa4096);
    assert_eq!(ca.status, CertificateStatus::Active);
    assert_eq!(ca.encrypted_private_key, Some(vec![1, 2, 3, 4, 5]));

    let fetched = repo.get_by_id(org_id, ca.id).await.unwrap();
    assert_eq!(fetched.id, ca.id);
    assert_eq!(fetched.fingerprint, "sha256:deadbeef");
}

#[tokio::test]
async fn create_with_ed25519_and_no_private_key() {
    let (db, org_id) = setup().await;
    let repo = SurrealCaCertificateRepository::new(db);

    let mut input = sample_ca(org_id);
    input.key_algorithm = KeyAlgorithm::Ed25519;
    input.encrypted_private_key = None;

    let ca = repo.create(input).await.unwrap();
    assert_eq!(ca.key_algorithm, KeyAlgorithm::Ed25519);
    assert!(ca.encrypted_private_key.is_none());
}

#[tokio::test]
async fn get_by_id_wrong_org_not_found() {
    let (db, org_id) = setup().await;
    let repo = SurrealCaCertificateRepository::new(db);

    let ca = repo.create(sample_ca(org_id)).await.unwrap();
    let other_org = Uuid::new_v4();

    let result = repo.get_by_id(other_org, ca.id).await;
    assert!(result.is_err(), "cross-org lookup must not find the CA");
}

#[tokio::test]
async fn get_by_id_missing_returns_not_found() {
    let (db, org_id) = setup().await;
    let repo = SurrealCaCertificateRepository::new(db);
    let missing = Uuid::new_v4();

    assert!(repo.get_by_id(org_id, missing).await.is_err());
}

#[tokio::test]
async fn revoke_transitions_status() {
    let (db, org_id) = setup().await;
    let repo = SurrealCaCertificateRepository::new(db);

    let ca = repo.create(sample_ca(org_id)).await.unwrap();
    repo.revoke(org_id, ca.id).await.unwrap();

    let fetched = repo.get_by_id(org_id, ca.id).await.unwrap();
    assert_eq!(fetched.status, CertificateStatus::Revoked);
}

#[tokio::test]
async fn revoke_missing_returns_not_found() {
    let (db, org_id) = setup().await;
    let repo = SurrealCaCertificateRepository::new(db);
    let missing = Uuid::new_v4();

    assert!(repo.revoke(org_id, missing).await.is_err());
}

#[tokio::test]
async fn revoke_wrong_org_returns_not_found() {
    let (db, org_id) = setup().await;
    let repo = SurrealCaCertificateRepository::new(db);

    let ca = repo.create(sample_ca(org_id)).await.unwrap();
    let other_org = Uuid::new_v4();

    assert!(repo.revoke(other_org, ca.id).await.is_err());
    // Original remains Active — the revoke never applied cross-org.
    let fetched = repo.get_by_id(org_id, ca.id).await.unwrap();
    assert_eq!(fetched.status, CertificateStatus::Active);
}

#[tokio::test]
async fn list_by_organization_paginates_and_isolates() {
    let (db, org_id) = setup().await;
    let repo = SurrealCaCertificateRepository::new(db.clone());
    let other_org = SurrealOrganizationRepository::new(db)
        .create(CreateOrganization {
            name: "Other Org".into(),
            slug: "other-org".into(),
            metadata: None,
        })
        .await
        .unwrap()
        .id;

    for i in 0..5 {
        let mut input = sample_ca(org_id);
        input.fingerprint = format!("sha256:fp-{i}");
        repo.create(input).await.unwrap();
    }
    // A CA belonging to a different organization must not leak into org_id's list.
    let mut foreign = sample_ca(other_org);
    foreign.fingerprint = "sha256:foreign".into();
    repo.create(foreign).await.unwrap();

    let page1 = repo
        .list_by_organization(
            org_id,
            Pagination {
                offset: 0,
                limit: 3,
                search: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(page1.items.len(), 3);
    assert_eq!(page1.total, 5);

    let page2 = repo
        .list_by_organization(
            org_id,
            Pagination {
                offset: 3,
                limit: 3,
                search: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(page2.items.len(), 2);

    let other_list = repo
        .list_by_organization(other_org, Pagination::default())
        .await
        .unwrap();
    assert_eq!(other_list.total, 1);
}

#[tokio::test]
async fn get_by_issuer_id_finds_regardless_of_organization() {
    let (db, org_id) = setup().await;
    let repo = SurrealCaCertificateRepository::new(db);

    let ca = repo.create(sample_ca(org_id)).await.unwrap();

    let found = repo.get_by_issuer_id(ca.id).await.unwrap();
    assert_eq!(found.id, ca.id);
    assert_eq!(found.organization_id, org_id);
}

#[tokio::test]
async fn get_by_issuer_id_missing_returns_not_found() {
    let (db, _org_id) = setup().await;
    let repo = SurrealCaCertificateRepository::new(db);
    let missing = Uuid::new_v4();

    assert!(repo.get_by_issuer_id(missing).await.is_err());
}

// ---------------------------------------------------------------------------
// mTLS trust anchors (schema v49)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_new_ca_is_not_an_mtls_trust_anchor() {
    // The compatibility property the whole feature rests on: flagging is opt-in,
    // so every CA a deployment already has leaves its TLS posture unchanged.
    let (db, org_id) = setup().await;
    let repo = SurrealCaCertificateRepository::new(db);
    let created = repo.create(sample_ca(org_id)).await.unwrap();
    assert!(!created.mtls_trust_anchor);
    assert!(repo.list_mtls_trust_anchors().await.unwrap().is_empty());
}

#[tokio::test]
async fn flagging_a_ca_makes_it_an_anchor_and_unflagging_removes_it() {
    let (db, org_id) = setup().await;
    let repo = SurrealCaCertificateRepository::new(db);
    let ca = repo.create(sample_ca(org_id)).await.unwrap();

    let on = repo
        .set_mtls_trust_anchor(org_id, ca.id, true)
        .await
        .unwrap();
    assert!(on.mtls_trust_anchor);
    let anchors = repo.list_mtls_trust_anchors().await.unwrap();
    assert_eq!(anchors.len(), 1);
    assert_eq!(anchors[0].id, ca.id);
    // The certificate travels with it — it is what gets written to the bundle.
    assert!(anchors[0].public_cert_pem.contains("BEGIN CERTIFICATE"));

    let off = repo
        .set_mtls_trust_anchor(org_id, ca.id, false)
        .await
        .unwrap();
    assert!(!off.mtls_trust_anchor);
    assert!(repo.list_mtls_trust_anchors().await.unwrap().is_empty());
}

#[tokio::test]
async fn a_revoked_ca_is_dropped_from_the_trust_store() {
    // Security-relevant: a revoked CA left in the client trust store would let a
    // certificate the operator has already disowned authenticate a client —
    // the one outcome revocation exists to prevent.
    let (db, org_id) = setup().await;
    let repo = SurrealCaCertificateRepository::new(db);
    let ca = repo.create(sample_ca(org_id)).await.unwrap();
    repo.set_mtls_trust_anchor(org_id, ca.id, true)
        .await
        .unwrap();
    assert_eq!(repo.list_mtls_trust_anchors().await.unwrap().len(), 1);

    repo.revoke(org_id, ca.id).await.unwrap();
    assert!(
        repo.list_mtls_trust_anchors().await.unwrap().is_empty(),
        "a revoked CA must not remain in the client trust store"
    );
}

#[tokio::test]
async fn an_expired_ca_is_dropped_from_the_trust_store() {
    // An expired root's own chain no longer validates, so trusting it buys
    // nothing and hides the fact that it needs replacing.
    let (db, org_id) = setup().await;
    let repo = SurrealCaCertificateRepository::new(db);
    let mut expired = sample_ca(org_id);
    expired.not_before = Utc::now() - Duration::days(400);
    expired.not_after = Utc::now() - Duration::days(1);
    let ca = repo.create(expired).await.unwrap();
    repo.set_mtls_trust_anchor(org_id, ca.id, true)
        .await
        .unwrap();

    assert!(repo.list_mtls_trust_anchors().await.unwrap().is_empty());
}

#[tokio::test]
async fn anchors_span_every_organization() {
    // There is one TLS listener per process presenting one trust store, so the
    // question this answers is "what does this server trust", not "what does
    // this organization trust". Scoping it per organization would silently drop
    // every anchor but one deployment's.
    let (db, org_a) = setup().await;
    let org_b = SurrealOrganizationRepository::new(db.clone())
        .create(CreateOrganization {
            name: "Other".into(),
            slug: "other".into(),
            metadata: None,
        })
        .await
        .unwrap()
        .id;

    let repo = SurrealCaCertificateRepository::new(db);
    let a = repo.create(sample_ca(org_a)).await.unwrap();
    let b = repo.create(sample_ca(org_b)).await.unwrap();
    repo.set_mtls_trust_anchor(org_a, a.id, true).await.unwrap();
    repo.set_mtls_trust_anchor(org_b, b.id, true).await.unwrap();

    let anchors = repo.list_mtls_trust_anchors().await.unwrap();
    assert_eq!(anchors.len(), 2);
}

#[tokio::test]
async fn flagging_a_foreign_organizations_ca_is_not_found() {
    // The guard is on the UPDATE, not a read-then-write: a caller naming
    // another organization's CA must match zero rows rather than flip a flag on
    // a CA they cannot see.
    let (db, org_a) = setup().await;
    let org_b = SurrealOrganizationRepository::new(db.clone())
        .create(CreateOrganization {
            name: "Other".into(),
            slug: "other".into(),
            metadata: None,
        })
        .await
        .unwrap()
        .id;

    let repo = SurrealCaCertificateRepository::new(db);
    let ca = repo.create(sample_ca(org_a)).await.unwrap();

    assert!(
        repo.set_mtls_trust_anchor(org_b, ca.id, true)
            .await
            .is_err(),
        "another organization must not be able to flag this CA"
    );
    assert!(repo.list_mtls_trust_anchors().await.unwrap().is_empty());
}

#[tokio::test]
async fn flagging_a_missing_ca_is_not_found() {
    let (db, org_id) = setup().await;
    let repo = SurrealCaCertificateRepository::new(db);
    assert!(
        repo.set_mtls_trust_anchor(org_id, Uuid::new_v4(), true)
            .await
            .is_err()
    );
}

// ---------------------------------------------------------------------------
// N-056 — one organization's share of the trust store every one shares
// ---------------------------------------------------------------------------

const MAX_FLAGGED: usize = MAX_MTLS_TRUST_ANCHORS_PER_ORGANIZATION;

/// A CA of its own: an organization records each certificate once.
async fn another_ca(
    repo: &SurrealCaCertificateRepository<surrealdb::engine::local::Db>,
    org_id: Uuid,
) -> Uuid {
    let mut ca = sample_ca(org_id);
    ca.fingerprint = ca.id.to_string();
    repo.create(ca).await.unwrap().id
}

/// The organization's CAs, `count` of them flagged past the repository, as an
/// earlier release let an administrator do.
async fn flagged_earlier(
    db: &Db,
    repo: &SurrealCaCertificateRepository<surrealdb::engine::local::Db>,
    org_id: Uuid,
    count: usize,
) -> Vec<Uuid> {
    let mut ids = Vec::new();
    for _ in 0..count {
        ids.push(another_ca(repo, org_id).await);
    }
    db.query("UPDATE ca_certificate SET mtls_trust_anchor = true WHERE organization_id = $org")
        .bind(("org", org_id.to_string()))
        .await
        .unwrap()
        .check()
        .unwrap();
    ids
}

#[tokio::test]
async fn an_organization_flags_a_bounded_number_of_cas() {
    let (db, org_id) = setup().await;
    let repo = SurrealCaCertificateRepository::new(db.clone());
    let ids = flagged_earlier(&db, &repo, org_id, MAX_FLAGGED).await;
    let one_more = another_ca(&repo, org_id).await;
    let flag = async |id, enabled| repo.set_mtls_trust_anchor(org_id, id, enabled).await;

    match flag(one_more, true).await {
        Err(AxiamError::Conflict { reason }) => {
            assert!(reason.contains(&MAX_FLAGGED.to_string()), "{reason}")
        }
        other => panic!("one above the bound: {other:?}"),
    }
    assert!(
        !repo
            .get_by_id(org_id, one_more)
            .await
            .unwrap()
            .mtls_trust_anchor
    );
    flag(ids[0], true).await.expect("flagged already");

    // Another organization has its own share, and a CA that is not its own
    // stays one it cannot see.
    let other = Uuid::new_v4();
    let theirs = another_ca(&repo, other).await;
    repo.set_mtls_trust_anchor(other, theirs, true)
        .await
        .unwrap();
    assert!(matches!(
        flag(theirs, true).await,
        Err(AxiamError::NotFound { .. })
    ));

    // One that is revoked or un-flagged makes room.
    repo.revoke(org_id, ids[0]).await.unwrap();
    flag(one_more, true).await.expect("one was revoked");
    flag(ids[1], false).await.expect("un-flag");
    flag(ids[1], true).await.expect("one was un-flagged");
}

/// An installation that is above the bound keeps what it has, and can only go
/// down.
#[tokio::test]
async fn an_organization_above_the_bound_keeps_its_flagged_cas() {
    let (db, org_id) = setup().await;
    let repo = SurrealCaCertificateRepository::new(db.clone());
    let ids = flagged_earlier(&db, &repo, org_id, MAX_FLAGGED + 2).await;
    assert_eq!(
        repo.list_mtls_trust_anchors().await.unwrap().len(),
        MAX_FLAGGED + 2
    );
    repo.set_mtls_trust_anchor(org_id, ids[0], true)
        .await
        .unwrap();
    repo.set_mtls_trust_anchor(org_id, ids[0], false)
        .await
        .unwrap();
    assert!(
        repo.set_mtls_trust_anchor(org_id, ids[0], true)
            .await
            .is_err(),
        "still one above"
    );
}

/// Requests made at the same time do not pass the bound together.
#[tokio::test(flavor = "multi_thread")]
async fn concurrent_flags_do_not_pass_the_bound() {
    let (db, org_id) = setup().await;
    let repo = SurrealCaCertificateRepository::new(db.clone());
    flagged_earlier(&db, &repo, org_id, MAX_FLAGGED - 1).await;
    let mut flags = tokio::task::JoinSet::new();
    for _ in 0..8 {
        let id = another_ca(&repo, org_id).await;
        let repo = repo.clone();
        flags.spawn(async move { repo.set_mtls_trust_anchor(org_id, id, true).await });
    }
    let done = flags.join_all().await;
    assert_eq!(done.iter().filter(|flag| flag.is_ok()).count(), 1);
    assert_eq!(
        repo.list_mtls_trust_anchors().await.unwrap().len(),
        MAX_FLAGGED
    );
}

// ---------------------------------------------------------------------------
// #612 — a revoked subordinate CA forwarded to its parent's list in Vault
// ---------------------------------------------------------------------------

/// A CA row of `custody` under `parent`, with a fingerprint of its own.
fn child_ca(
    organization_id: Uuid,
    parent: Option<Uuid>,
    custody: axiam_core::ca_keys::CaKeyCustody,
) -> StoreCaCertificate {
    let id = Uuid::new_v4();
    StoreCaCertificate {
        id,
        tenant_id: Some(Uuid::new_v4()),
        parent_ca_id: parent,
        fingerprint: format!("sha256:{id}"),
        encrypted_private_key: None,
        key_custody: custody,
        ..sample_ca(organization_id)
    }
}

/// The CA rows due at `now`, by id.
async fn due_ids(
    repo: &SurrealCaCertificateRepository<surrealdb::engine::local::Db>,
    now: chrono::DateTime<Utc>,
) -> Vec<Uuid> {
    let mut ids: Vec<Uuid> = repo
        .list_due_vault_forwards(now, 100)
        .await
        .unwrap()
        .into_iter()
        .map(|c| c.ca.id)
        .collect();
    ids.sort();
    ids
}

#[tokio::test]
async fn a_revoked_ca_vault_signed_is_due_until_it_is_forwarded() {
    use axiam_core::ca_keys::CaKeyCustody;
    let (db, org_id) = setup().await;
    let repo = SurrealCaCertificateRepository::new(db);

    let parent = repo
        .create(child_ca(org_id, None, CaKeyCustody::VaultPki))
        .await
        .unwrap();
    let vault_child = repo
        .create(child_ca(org_id, Some(parent.id), CaKeyCustody::VaultPki))
        .await
        .unwrap();
    let csr_child = repo
        .create(child_ca(org_id, Some(parent.id), CaKeyCustody::External))
        .await
        .unwrap();
    // Signed in AXIAM before the parent's key moved into Vault: Vault never
    // recorded it, so there is nothing to forward.
    let local_child = repo
        .create(child_ca(org_id, Some(parent.id), CaKeyCustody::Database))
        .await
        .unwrap();
    let active_child = repo
        .create(child_ca(org_id, Some(parent.id), CaKeyCustody::VaultPki))
        .await
        .unwrap();
    let mut expired = child_ca(org_id, Some(parent.id), CaKeyCustody::VaultPki);
    expired.not_before = Utc::now() - Duration::days(30);
    expired.not_after = Utc::now() - Duration::days(1);
    let expired_child = repo.create(expired).await.unwrap();
    // A revoked organization CA has no parent whose list could name it.
    let root = repo
        .create(child_ca(org_id, None, CaKeyCustody::VaultPki))
        .await
        .unwrap();
    for ca in [
        &vault_child,
        &csr_child,
        &local_child,
        &expired_child,
        &root,
    ] {
        repo.revoke(org_id, ca.id).await.unwrap();
    }

    let mut expected = vec![vault_child.id, csr_child.id];
    expected.sort();
    assert_eq!(due_ids(&repo, Utc::now()).await, expected);
    let _ = active_child;

    // Forwarded: out of the list, and the first time stands on a repeat.
    repo.mark_revocation_forwarded(org_id, vault_child.id)
        .await
        .unwrap();
    repo.mark_revocation_forwarded(org_id, vault_child.id)
        .await
        .unwrap();
    assert_eq!(due_ids(&repo, Utc::now()).await, [csr_child.id]);
    // Only a revoked CA of the organization can be marked.
    assert!(
        repo.mark_revocation_forwarded(org_id, active_child.id)
            .await
            .is_err()
    );
    assert!(
        repo.mark_revocation_forwarded(Uuid::new_v4(), csr_child.id)
            .await
            .is_err()
    );

    // A revoked parent's issuers are gone from Vault: nothing left to tell.
    repo.revoke(org_id, parent.id).await.unwrap();
    assert!(due_ids(&repo, Utc::now()).await.is_empty());
}

#[tokio::test]
async fn of_concurrent_ca_claims_exactly_one_wins_and_a_refusal_backs_the_row_off() {
    use axiam_core::ca_keys::CaKeyCustody;
    // The engine production runs: `kv-mem` may admit two winners (common/).
    let db = common::serialising_db().await;
    let org_id = Uuid::new_v4();
    let repo = SurrealCaCertificateRepository::new(db.handle());
    let parent = repo
        .create(child_ca(org_id, None, CaKeyCustody::VaultPki))
        .await
        .unwrap();
    let child = repo
        .create(child_ca(org_id, Some(parent.id), CaKeyCustody::VaultPki))
        .await
        .unwrap();
    repo.revoke(org_id, child.id).await.unwrap();

    let due = repo.list_due_vault_forwards(Utc::now(), 10).await.unwrap();
    assert_eq!(due.len(), 1);
    assert_eq!((due[0].attempts, due[0].next_attempt_at), (0, None));

    // Another organization's claim matches nothing.
    let lease = Utc::now() + Duration::minutes(2);
    assert!(
        !repo
            .claim_vault_forward(Uuid::new_v4(), child.id, None, lease)
            .await
            .unwrap()
    );
    // Eight replicas that read the same row: one claim wins.
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let repo = repo.clone();
        let id = child.id;
        tasks.push(tokio::spawn(async move {
            repo.claim_vault_forward(org_id, id, None, lease)
                .await
                .unwrap()
        }));
    }
    let mut won = 0;
    for task in tasks {
        won += usize::from(task.await.unwrap());
    }
    assert_eq!(won, 1, "exactly one of eight concurrent claims wins");
    // A stale read wins nothing, and the claimed row is not due during the lease.
    assert!(
        !repo
            .claim_vault_forward(org_id, child.id, None, lease)
            .await
            .unwrap()
    );
    assert!(due_ids(&repo, Utc::now()).await.is_empty());

    // Another organization's write on the claim's lease changes nothing.
    assert!(
        !repo
            .record_vault_forward_failure(Uuid::new_v4(), child.id, lease, 99, Utc::now(), "no")
            .await
            .unwrap()
    );
    // A refusal: one attempt, a bounded reason, due again after its backoff.
    let next = Utc::now() + Duration::minutes(1);
    assert!(
        repo.record_vault_forward_failure(org_id, child.id, lease, 1, next, &"x".repeat(1_000))
            .await
            .unwrap()
    );
    assert!(due_ids(&repo, Utc::now()).await.is_empty());
    let later = repo
        .list_due_vault_forwards(Utc::now() + Duration::minutes(5), 10)
        .await
        .unwrap();
    assert_eq!(later.len(), 1);
    assert_eq!(later[0].attempts, 1);
    assert_eq!(later[0].last_error.as_deref().map(str::len), Some(256));
    assert_eq!(repo.count_vault_forwards_failing(1).await.unwrap(), 1);
    assert_eq!(repo.count_vault_forwards_failing(2).await.unwrap(), 0);

    // A forwarded row is neither claimable nor counted.
    repo.mark_revocation_forwarded(org_id, child.id)
        .await
        .unwrap();
    assert!(
        !repo
            .claim_vault_forward(org_id, child.id, later[0].next_attempt_at, lease)
            .await
            .unwrap()
    );
    assert_eq!(repo.count_vault_forwards_failing(1).await.unwrap(), 0);
}

/// R101W1-09 (d): a refusal is recorded only on the lease its claim wrote. A
/// replica whose attempt outlived its lease, the CA row since claimed by
/// another, writes nothing — neither the count nor the date that holds the new
/// claimant's lease.
#[tokio::test]
async fn a_ca_failure_recorded_on_a_lapsed_claim_writes_nothing() {
    use axiam_core::ca_keys::CaKeyCustody;
    let db = common::serialising_db().await;
    let org_id = Uuid::new_v4();
    let repo = SurrealCaCertificateRepository::new(db.handle());
    let parent = repo
        .create(child_ca(org_id, None, CaKeyCustody::VaultPki))
        .await
        .unwrap();
    let child = repo
        .create(child_ca(org_id, Some(parent.id), CaKeyCustody::VaultPki))
        .await
        .unwrap();
    repo.revoke(org_id, child.id).await.unwrap();

    // Replica A claims with a lease that has already run out.
    let lapsed = Utc::now() - Duration::seconds(1);
    assert!(
        repo.claim_vault_forward(org_id, child.id, None, lapsed)
            .await
            .unwrap()
    );
    // Replica B reads the row due again and claims it over A's lease.
    let due = repo.list_due_vault_forwards(Utc::now(), 10).await.unwrap();
    assert_eq!(due[0].next_attempt_at, Some(lapsed));
    let current = Utc::now() + Duration::minutes(2);
    assert!(
        repo.claim_vault_forward(org_id, child.id, Some(lapsed), current)
            .await
            .unwrap()
    );

    // A's late refusal writes nothing: B's lease and the count stand.
    assert!(
        !repo
            .record_vault_forward_failure(org_id, child.id, lapsed, 7, Utc::now(), "late")
            .await
            .unwrap()
    );
    let row = repo
        .list_due_vault_forwards(Utc::now() + Duration::hours(1), 10)
        .await
        .unwrap();
    assert_eq!(
        (
            row[0].attempts,
            row[0].next_attempt_at,
            row[0].last_error.as_deref()
        ),
        (0, Some(current), None)
    );
    // B's refusal, on its own lease, is recorded.
    assert!(
        repo.record_vault_forward_failure(org_id, child.id, current, 1, Utc::now(), "refused")
            .await
            .unwrap()
    );
    let row = repo.list_due_vault_forwards(Utc::now(), 10).await.unwrap();
    assert_eq!(row[0].attempts, 1);
}

/// #669 — two intermediates under one parent that share a serial: the second
/// is a typed conflict (`409`), not `Migration`.
#[tokio::test]
async fn a_repeated_serial_under_one_parent_is_a_conflict_not_a_migration_error() {
    fn pem(cn: &str) -> String {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, cn);
        params.serial_number = Some(rcgen::SerialNumber::from_slice(&[0x44u8; 20]));
        params.self_signed(&key).unwrap().pem()
    }
    let (db, org) = setup().await;
    let repo = SurrealCaCertificateRepository::new(db);
    let root = repo.create(sample_ca(org)).await.unwrap();
    let child = |cn: &str, fp: &str| StoreCaCertificate {
        parent_ca_id: Some(root.id),
        public_cert_pem: pem(cn),
        fingerprint: fp.into(),
        ..sample_ca(org)
    };
    repo.create(child("a", "fp-a")).await.unwrap();
    match repo.create(child("b", "fp-b")).await {
        Err(AxiamError::AlreadyExists { entity }) => assert_eq!(entity, "ca_certificate"),
        Err(_) => panic!("expected AlreadyExists, got another error"),
        Ok(_) => panic!("expected AlreadyExists, got a created row"),
    }
}

#[tokio::test]
async fn list_visible_to_returns_org_cas_and_the_named_tenants_only() {
    let (db, org_id) = setup().await;
    let repo = SurrealCaCertificateRepository::new(db);
    let (tenant_a, tenant_b) = (Uuid::new_v4(), Uuid::new_v4());

    let org_ca = repo.create(sample_ca(org_id)).await.unwrap();
    let mut a = sample_ca(org_id);
    a.tenant_id = Some(tenant_a);
    a.fingerprint = "sha256:a".into();
    let a = repo.create(a).await.unwrap();
    let mut b = sample_ca(org_id);
    b.tenant_id = Some(tenant_b);
    b.fingerprint = "sha256:b".into();
    repo.create(b).await.unwrap();

    let page = repo
        .list_visible_to(org_id, &[tenant_a], Pagination::default())
        .await
        .unwrap();
    let mut ids: Vec<Uuid> = page.items.iter().map(|c| c.id).collect();
    ids.sort();
    let mut want = vec![org_ca.id, a.id];
    want.sort();
    assert_eq!(ids, want);
    assert_eq!(page.total, 2, "total must not count the hidden tenant's CA");

    let none = repo
        .list_visible_to(org_id, &[], Pagination::default())
        .await
        .unwrap();
    assert_eq!(none.total, 1);
    assert_eq!(none.items[0].id, org_ca.id);

    let other_org = repo
        .list_visible_to(Uuid::new_v4(), &[tenant_a], Pagination::default())
        .await
        .unwrap();
    assert_eq!(other_org.total, 0);
}

// ---------------------------------------------------------------------------
// Row by row (S4-AB1)
// ---------------------------------------------------------------------------

/// A flagged row that does not decode is named, and the others are read.
#[tokio::test]
async fn an_undecodable_anchor_row_hides_no_other() {
    let (db, org_id) = setup().await;
    let repo = SurrealCaCertificateRepository::new(db.clone());
    let mut ids = Vec::new();
    for fingerprint in ["one", "two"] {
        let mut ca = sample_ca(org_id);
        ca.fingerprint = fingerprint.into();
        let id = repo.create(ca).await.unwrap().id;
        repo.set_mtls_trust_anchor(org_id, id, true).await.unwrap();
        ids.push(id);
    }
    db.query(
        "DEFINE FIELD OVERWRITE key_algorithm ON ca_certificate TYPE string; \
         UPDATE type::record('ca_certificate', $id) SET key_algorithm = 'Unreadable'",
    )
    .bind(("id", ids[0].to_string()))
    .await
    .unwrap()
    .check()
    .unwrap();

    let read = repo.read_mtls_trust_anchors().await.unwrap();
    assert_eq!(read.anchors.len(), 1);
    assert_eq!(read.anchors[0].id, ids[1]);
    assert_eq!(read.unreadable.len(), 1);
    assert_eq!(read.unreadable[0].0, ids[0].to_string());
    assert_eq!(repo.list_mtls_trust_anchors().await.unwrap().len(), 1);
}

/// The CAs stored before an import took exactly one certificate.
#[tokio::test]
async fn a_ca_stored_with_a_second_block_is_listed() {
    let (db, org_id) = setup().await;
    let repo = SurrealCaCertificateRepository::new(db);
    let block = "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n";
    let mut one = sample_ca(org_id);
    one.fingerprint = "one".into();
    one.public_cert_pem = block.into();
    repo.create(one).await.unwrap();
    let mut two = sample_ca(org_id);
    two.fingerprint = "two".into();
    two.public_cert_pem = format!("{block}{block}");
    let two = repo.create(two).await.unwrap();

    let listed = repo.list_with_several_certificates().await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].record_id, two.id.to_string());
    assert_eq!(listed[0].organization_id, org_id.to_string());
    assert_eq!(listed[0].mtls_trust_anchor, Some(false));
}
