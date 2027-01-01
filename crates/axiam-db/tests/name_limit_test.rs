//! F-02 (P-1): a permission action or scope name above 256 bytes is not stored,
//! so no grant can name what no check may ask for.

use axiam_core::error::AxiamError;
use axiam_core::models::permission::{CreatePermission, UpdatePermission};
use axiam_core::models::scope::{CreateScope, UpdateScope};
use axiam_core::repository::{PermissionRepository, ScopeRepository};
use axiam_db::repository::{SurrealPermissionRepository, SurrealScopeRepository};
use surrealdb::Surreal;
use surrealdb::engine::local::Mem;
use uuid::Uuid;

#[tokio::test]
async fn an_over_long_action_or_scope_name_is_refused_on_create_and_update() {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();
    let permissions = SurrealPermissionRepository::new(db.clone());
    let scopes = SurrealScopeRepository::new(db.clone());
    let (tenant_id, resource_id) = (Uuid::new_v4(), Uuid::new_v4());
    let new_permission = |action: String| CreatePermission {
        tenant_id,
        action,
        description: String::new(),
    };
    let new_scope = |name: String| CreateScope {
        tenant_id,
        resource_id,
        name,
        description: String::new(),
    };
    let long = "é".repeat(129); // 258 bytes, 129 characters
    fn refused<T>(r: Result<T, AxiamError>) -> bool {
        matches!(r, Err(AxiamError::Validation { .. }))
    }

    assert!(refused(
        permissions.create(new_permission(long.clone())).await
    ));
    assert!(refused(scopes.create(new_scope(long.clone())).await));

    let permission = permissions
        .create(new_permission("a".repeat(256)))
        .await
        .unwrap();
    let scope = scopes.create(new_scope("s".repeat(256))).await.unwrap();
    let rename = UpdatePermission {
        action: Some(long.clone()),
        description: None,
    };
    assert!(refused(
        permissions.update(tenant_id, permission.id, rename).await
    ));
    let rename = UpdateScope {
        name: Some(long),
        description: None,
    };
    assert!(refused(scopes.update(tenant_id, scope.id, rename).await));

    // A name stored before the limit existed is reported, and its row can
    // still be edited. A long name within the limit is not reported.
    db.query("UPDATE type::record('permission', $id) SET action = $action")
        .bind(("id", permission.id.to_string()))
        .bind(("action", "é".repeat(129)))
        .await
        .unwrap()
        .check()
        .unwrap();
    assert_eq!(
        permissions.over_long_actions().await.unwrap(),
        [(tenant_id.to_string(), permission.id.to_string())]
    );
    assert!(scopes.over_long_names().await.unwrap().is_empty());
    let describe = UpdatePermission {
        action: None,
        description: Some("kept".into()),
    };
    permissions
        .update(tenant_id, permission.id, describe)
        .await
        .unwrap();
}
