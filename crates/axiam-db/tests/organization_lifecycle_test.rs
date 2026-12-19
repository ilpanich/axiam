//! Wave-4 review of SB-13 (N2) at the repository.
//!
//! * M1: the organization's own scope tenant is not deletable as a tenant;
//!   only the organization delete ends it.
//! * L1: a tenant is created only under an organization that exists and is
//!   not being deleted; the organization delete marks the organization before
//!   it revokes anything, and a failed delete clears the mark.

use axiam_core::error::AxiamError;
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::tenant::{CreateTenant, TenantKind};
use axiam_core::repository::{OrganizationRepository, TenantRepository};
use axiam_db::repository::{SurrealOrganizationRepository, SurrealTenantRepository};
use surrealdb::Surreal;
use surrealdb::engine::local::Mem;
use uuid::Uuid;

type TestDb = surrealdb::engine::local::Db;

async fn setup() -> Surreal<TestDb> {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();
    db
}

fn standard(organization_id: Uuid, slug: &str) -> CreateTenant {
    CreateTenant {
        organization_id,
        kind: TenantKind::Standard,
        name: slug.into(),
        slug: slug.into(),
        metadata: None,
    }
}

/// An organization with its scope; (organization, scope).
async fn organization(db: &Surreal<TestDb>, slug: &str) -> (Uuid, Uuid) {
    let org = SurrealOrganizationRepository::new(db.clone())
        .create(CreateOrganization {
            name: slug.into(),
            slug: slug.into(),
            metadata: None,
        })
        .await
        .unwrap();
    let scope = SurrealTenantRepository::new(db.clone())
        .create(CreateTenant::organization_scope(org.id))
        .await
        .unwrap();
    (org.id, scope.id)
}

/// M1: `SurrealTenantRepository::delete` refuses the organization's scope in
/// its own transaction (`409`), and the scope stays live; an ordinary tenant
/// is still deleted, and the organization delete still ends the scope.
#[tokio::test]
async fn m1_the_scope_tenant_is_not_deletable_as_a_tenant() {
    let db = setup().await;
    let tenants = SurrealTenantRepository::new(db.clone());
    let (org_id, scope) = organization(&db, "m1-org").await;
    let ordinary = tenants.create(standard(org_id, "m1-t")).await.unwrap();

    let refused = tenants.delete(scope).await;
    let scope_live = tenants.get_by_id(scope).await.is_ok();
    eprintln!("m1 observed: scope delete {refused:?}, scope still live {scope_live}");
    assert!(
        matches!(refused, Err(AxiamError::Conflict { .. })),
        "{refused:?}"
    );
    assert!(scope_live, "a refused delete leaves the scope live");

    tenants.delete(ordinary.id).await.unwrap();
    SurrealOrganizationRepository::new(db.clone())
        .delete(org_id)
        .await
        .unwrap();
    assert!(
        tenants.get_by_id(scope).await.is_err(),
        "the organization delete ends its scope"
    );
}

/// L1: a tenant needs an organization that exists.
#[tokio::test]
async fn l1_a_tenant_is_not_created_under_a_missing_organization() {
    let db = setup().await;
    let tenants = SurrealTenantRepository::new(db.clone());
    let orphan = tenants.create(standard(Uuid::new_v4(), "orphan")).await;
    eprintln!(
        "l1 observed: orphan tenant {:?}",
        orphan.as_ref().map(|t| t.id)
    );
    assert!(
        matches!(orphan, Err(AxiamError::NotFound { .. })),
        "{orphan:?}"
    );
}

/// L1: while an organization is being deleted no tenant is created in it; a
/// failed delete clears the mark, and the mark is refused while a live tenant
/// exists (the same refusal as the delete).
#[tokio::test]
async fn l1_no_tenant_is_created_while_the_organization_is_being_deleted() {
    let db = setup().await;
    let orgs = SurrealOrganizationRepository::new(db.clone());
    let tenants = SurrealTenantRepository::new(db.clone());
    let (org_id, _scope) = organization(&db, "l1-org").await;

    orgs.begin_delete(org_id).await.unwrap();
    let during = tenants.create(standard(org_id, "l1-during")).await;
    assert!(
        matches!(during, Err(AxiamError::Conflict { .. })),
        "{during:?}"
    );
    // Idempotent: a retried delete marks again.
    orgs.begin_delete(org_id).await.unwrap();

    orgs.abort_delete(org_id).await.unwrap();
    let live = tenants.create(standard(org_id, "l1-after")).await.unwrap();

    let marked = orgs.begin_delete(org_id).await;
    assert!(
        matches!(marked, Err(AxiamError::Conflict { .. })),
        "{marked:?}"
    );
    tenants.delete(live.id).await.unwrap();
    orgs.begin_delete(org_id).await.unwrap();
    orgs.delete(org_id).await.unwrap();
    assert!(matches!(
        orgs.begin_delete(org_id).await,
        Err(AxiamError::NotFound { .. })
    ));
}
