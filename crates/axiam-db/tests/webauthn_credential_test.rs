//! Integration tests for the WebAuthn credential repository
//! implementation using in-memory SurrealDB.

use axiam_core::models::webauthn_credential::{CreateWebauthnCredential, WebauthnCredentialType};
use axiam_core::repository::WebauthnCredentialRepository;
use axiam_db::repository::SurrealWebauthnCredentialRepository;
use surrealdb::Surreal;
use surrealdb::engine::local::Mem;
use uuid::Uuid;

/// Helper: spin up in-memory DB and run migrations.
async fn setup() -> Surreal<surrealdb::engine::local::Db> {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();
    db
}

/// Build a [`CreateWebauthnCredential`] with sensible defaults.
fn make_input(
    tenant_id: Uuid,
    user_id: Uuid,
    name: &str,
    cred_type: WebauthnCredentialType,
) -> CreateWebauthnCredential {
    CreateWebauthnCredential {
        tenant_id,
        user_id,
        credential_id: format!("cred-{}", Uuid::new_v4()),
        name: name.to_owned(),
        credential_type: cred_type,
        passkey_json: r#"{"encrypted":"placeholder"}"#.to_owned(),
        aaguid: None,
        attestation_format: None,
        attested: false,
        authenticator_name: None,
        algorithm: None,
    }
}

// -------------------------------------------------------------------
// Tests
// -------------------------------------------------------------------

#[tokio::test]
async fn create_and_get_credential() {
    let db = setup().await;
    let repo = SurrealWebauthnCredentialRepository::new(db);

    let tenant_id = Uuid::new_v4();
    let user_id = Uuid::new_v4();

    let cred = repo
        .create(make_input(
            tenant_id,
            user_id,
            "My YubiKey",
            WebauthnCredentialType::SecurityKey,
        ))
        .await
        .unwrap();

    assert_eq!(cred.tenant_id, tenant_id);
    assert_eq!(cred.user_id, user_id);
    assert_eq!(cred.name, "My YubiKey");
    assert_eq!(cred.credential_type, WebauthnCredentialType::SecurityKey);
    assert!(cred.last_used_at.is_none());

    // Round-trip through get_by_id.
    let fetched = repo.get_by_id(tenant_id, cred.id).await.unwrap();
    assert_eq!(fetched.id, cred.id);
    assert_eq!(fetched.tenant_id, tenant_id);
    assert_eq!(fetched.name, "My YubiKey");
    assert_eq!(fetched.credential_type, WebauthnCredentialType::SecurityKey);
}

#[tokio::test]
async fn list_by_user_returns_only_matching() {
    let db = setup().await;
    let repo = SurrealWebauthnCredentialRepository::new(db);

    let tenant_id = Uuid::new_v4();
    let user_a = Uuid::new_v4();
    let user_b = Uuid::new_v4();

    // Two credentials for user_a, one for user_b.
    repo.create(make_input(
        tenant_id,
        user_a,
        "Passkey A1",
        WebauthnCredentialType::Passkey,
    ))
    .await
    .unwrap();

    repo.create(make_input(
        tenant_id,
        user_a,
        "Passkey A2",
        WebauthnCredentialType::Passkey,
    ))
    .await
    .unwrap();

    repo.create(make_input(
        tenant_id,
        user_b,
        "Key B1",
        WebauthnCredentialType::SecurityKey,
    ))
    .await
    .unwrap();

    let list_a = repo.list_by_user(tenant_id, user_a).await.unwrap();
    assert_eq!(list_a.len(), 2);
    assert!(list_a.iter().all(|c| c.user_id == user_a));

    let list_b = repo.list_by_user(tenant_id, user_b).await.unwrap();
    assert_eq!(list_b.len(), 1);
    assert_eq!(list_b[0].user_id, user_b);
}

/// X3 wave 3 (D9): `list_by_tenant` returns every credential across every
/// user in the tenant, and none from a different tenant — the source list
/// the compliance-report handler evaluates.
#[tokio::test]
async fn list_by_tenant_returns_every_user_but_not_other_tenants() {
    let db = setup().await;
    let repo = SurrealWebauthnCredentialRepository::new(db);

    let tenant_a = Uuid::new_v4();
    let tenant_b = Uuid::new_v4();
    let user_1 = Uuid::new_v4();
    let user_2 = Uuid::new_v4();

    repo.create(make_input(
        tenant_a,
        user_1,
        "A / user 1 / key",
        WebauthnCredentialType::SecurityKey,
    ))
    .await
    .unwrap();
    repo.create(make_input(
        tenant_a,
        user_2,
        "A / user 2 / passkey",
        WebauthnCredentialType::Passkey,
    ))
    .await
    .unwrap();
    repo.create(make_input(
        tenant_b,
        user_1,
        "B / user 1 / key",
        WebauthnCredentialType::SecurityKey,
    ))
    .await
    .unwrap();

    let tenant_a_creds = repo.list_by_tenant(tenant_a).await.unwrap();
    assert_eq!(tenant_a_creds.len(), 2);
    assert!(tenant_a_creds.iter().all(|c| c.tenant_id == tenant_a));

    let tenant_b_creds = repo.list_by_tenant(tenant_b).await.unwrap();
    assert_eq!(tenant_b_creds.len(), 1);
    assert_eq!(tenant_b_creds[0].tenant_id, tenant_b);
}

#[tokio::test]
async fn count_by_user() {
    let db = setup().await;
    let repo = SurrealWebauthnCredentialRepository::new(db);

    let tenant_id = Uuid::new_v4();
    let user_id = Uuid::new_v4();

    // Zero before any creation.
    let count = repo.count_by_user(tenant_id, user_id).await.unwrap();
    assert_eq!(count, 0);

    repo.create(make_input(
        tenant_id,
        user_id,
        "Key 1",
        WebauthnCredentialType::Passkey,
    ))
    .await
    .unwrap();

    repo.create(make_input(
        tenant_id,
        user_id,
        "Key 2",
        WebauthnCredentialType::SecurityKey,
    ))
    .await
    .unwrap();

    let count = repo.count_by_user(tenant_id, user_id).await.unwrap();
    assert_eq!(count, 2);
}

#[tokio::test]
async fn update_last_used_sets_timestamp() {
    let db = setup().await;
    let repo = SurrealWebauthnCredentialRepository::new(db);

    let tenant_id = Uuid::new_v4();
    let user_id = Uuid::new_v4();

    let cred = repo
        .create(make_input(
            tenant_id,
            user_id,
            "Passkey",
            WebauthnCredentialType::Passkey,
        ))
        .await
        .unwrap();

    assert!(cred.last_used_at.is_none());

    repo.update_last_used(tenant_id, cred.id).await.unwrap();

    let updated = repo.get_by_id(tenant_id, cred.id).await.unwrap();
    assert!(
        updated.last_used_at.is_some(),
        "last_used_at should be set after update_last_used"
    );
}

#[tokio::test]
async fn delete_removes_credential() {
    let db = setup().await;
    let repo = SurrealWebauthnCredentialRepository::new(db);

    let tenant_id = Uuid::new_v4();
    let user_id = Uuid::new_v4();

    let cred = repo
        .create(make_input(
            tenant_id,
            user_id,
            "Disposable",
            WebauthnCredentialType::SecurityKey,
        ))
        .await
        .unwrap();

    // Confirm it exists.
    repo.get_by_id(tenant_id, cred.id).await.unwrap();

    // Delete it.
    repo.delete(tenant_id, cred.id).await.unwrap();

    // Should no longer be retrievable.
    let result = repo.get_by_id(tenant_id, cred.id).await;
    assert!(result.is_err(), "deleted credential should not be found");

    // Count should be zero.
    let count = repo.count_by_user(tenant_id, user_id).await.unwrap();
    assert_eq!(count, 0);
}

#[tokio::test]
async fn get_by_id_wrong_tenant_returns_not_found() {
    let db = setup().await;
    let repo = SurrealWebauthnCredentialRepository::new(db);

    let tenant_a = Uuid::new_v4();
    let tenant_b = Uuid::new_v4();
    let user_id = Uuid::new_v4();

    let cred = repo
        .create(make_input(
            tenant_a,
            user_id,
            "Tenant A key",
            WebauthnCredentialType::Passkey,
        ))
        .await
        .unwrap();

    // Fetching with the correct tenant succeeds.
    repo.get_by_id(tenant_a, cred.id).await.unwrap();

    // Fetching with a different tenant must fail — tenant isolation.
    let result = repo.get_by_id(tenant_b, cred.id).await;
    assert!(
        result.is_err(),
        "credential from tenant_a must not be visible to tenant_b"
    );
}

// -------------------------------------------------------------------
// `delete_by_user` — the eviction half of an administrative MFA reset
// (T-34, M-1)
// -------------------------------------------------------------------

#[tokio::test]
async fn delete_by_user_removes_every_credential_and_reports_how_many() {
    let db = setup().await;
    let repo = SurrealWebauthnCredentialRepository::new(db);

    let tenant_id = Uuid::new_v4();
    let user_id = Uuid::new_v4();

    for (name, kind) in [
        ("Phone passkey", WebauthnCredentialType::Passkey),
        ("YubiKey 5", WebauthnCredentialType::SecurityKey),
        ("Laptop passkey", WebauthnCredentialType::Passkey),
    ] {
        repo.create(make_input(tenant_id, user_id, name, kind))
            .await
            .unwrap();
    }
    assert_eq!(repo.count_by_user(tenant_id, user_id).await.unwrap(), 3);

    let evicted = repo.delete_by_user(tenant_id, user_id).await.unwrap();

    // The count is of rows that existed and went, not of a `SELECT` taken
    // before the `DELETE` — that is what `RETURN BEFORE` is for.
    assert_eq!(evicted, 3, "every credential should be reported as evicted");
    assert_eq!(repo.count_by_user(tenant_id, user_id).await.unwrap(), 0);
    assert!(
        repo.list_by_user(tenant_id, user_id)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn delete_by_user_leaves_other_users_and_other_tenants_alone() {
    let db = setup().await;
    let repo = SurrealWebauthnCredentialRepository::new(db);

    let tenant_a = Uuid::new_v4();
    let tenant_b = Uuid::new_v4();
    let alice = Uuid::new_v4();
    let bob = Uuid::new_v4();

    repo.create(make_input(
        tenant_a,
        alice,
        "alice key",
        WebauthnCredentialType::Passkey,
    ))
    .await
    .unwrap();
    repo.create(make_input(
        tenant_a,
        bob,
        "bob key",
        WebauthnCredentialType::Passkey,
    ))
    .await
    .unwrap();
    // Same user id in a different tenant: the cross-tenant case, which a
    // filter on `user_id` alone would wrongly sweep up (T-98).
    repo.create(make_input(
        tenant_b,
        alice,
        "alice key in tenant B",
        WebauthnCredentialType::Passkey,
    ))
    .await
    .unwrap();

    let evicted = repo.delete_by_user(tenant_a, alice).await.unwrap();

    assert_eq!(evicted, 1);
    assert_eq!(repo.count_by_user(tenant_a, alice).await.unwrap(), 0);
    assert_eq!(repo.count_by_user(tenant_a, bob).await.unwrap(), 1);
    assert_eq!(repo.count_by_user(tenant_b, alice).await.unwrap(), 1);
}

#[tokio::test]
async fn delete_by_user_on_a_user_with_no_credentials_reports_zero() {
    let db = setup().await;
    let repo = SurrealWebauthnCredentialRepository::new(db);

    // The TOTP-only reset: nothing to evict, and that is not an error.
    let evicted = repo
        .delete_by_user(Uuid::new_v4(), Uuid::new_v4())
        .await
        .unwrap();
    assert_eq!(evicted, 0);
}

/// #1106: the backfill's listing pages over every tenant, and the column is
/// written once, without touching the rest of the row.
#[tokio::test]
async fn credentials_without_an_algorithm_are_paged_and_written_once() {
    let db = setup().await;
    let repo = SurrealWebauthnCredentialRepository::new(db);
    let mut ids = Vec::new();
    for name in ["a", "b", "c"] {
        let input = make_input(
            Uuid::new_v4(),
            Uuid::new_v4(),
            name,
            WebauthnCredentialType::Passkey,
        );
        ids.push(repo.create(input).await.unwrap());
    }
    let mut recorded = make_input(
        Uuid::new_v4(),
        Uuid::new_v4(),
        "new",
        WebauthnCredentialType::Passkey,
    );
    recorded.algorithm = Some("EdDSA".into());
    let recorded = repo.create(recorded).await.unwrap();
    assert_eq!(recorded.algorithm.as_deref(), Some("EdDSA"));

    let first = repo.list_without_algorithm(None, 2).await.unwrap();
    assert_eq!((first.credentials.len(), first.undecodable), (2, 0));
    let rest = repo
        .list_without_algorithm(first.next.clone(), 2)
        .await
        .unwrap();
    assert_eq!(rest.credentials.len(), 1);
    let end = repo
        .list_without_algorithm(rest.next.clone(), 2)
        .await
        .unwrap();
    assert!(end.credentials.is_empty() && end.next.is_none());
    let mut seen: Vec<Uuid> = first
        .credentials
        .iter()
        .chain(&rest.credentials)
        .map(|c| c.id)
        .collect();
    seen.sort();
    let mut expected: Vec<Uuid> = ids.iter().map(|c| c.id).collect();
    expected.sort();
    assert_eq!(seen, expected);

    let one = &ids[0];
    assert!(
        !repo
            .set_algorithm(Uuid::new_v4(), one.id, "ES256")
            .await
            .unwrap(),
        "another tenant"
    );
    assert!(
        repo.set_algorithm(one.tenant_id, one.id, "ES256")
            .await
            .unwrap()
    );
    assert!(
        !repo
            .set_algorithm(one.tenant_id, one.id, "RS256")
            .await
            .unwrap()
    );
    // A sign-in rewrites the passkey and leaves the algorithm.
    assert!(
        repo.advance_sign_count(one.tenant_id, one.id, 1, "resealed".into())
            .await
            .unwrap()
    );
    let after = repo.get_by_id(one.tenant_id, one.id).await.unwrap();
    assert_eq!(after.algorithm.as_deref(), Some("ES256"));
    assert_eq!(after.passkey_json, "resealed");
}
