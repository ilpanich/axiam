//! Integration tests for the MFA method listing and deletion service.

use axiam_auth::MfaMethodService;
use axiam_core::error::{AxiamError, AxiamResult};
use axiam_core::models::mfa_method::MfaMethodType;
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::tenant::{CreateTenant, TenantKind};
use axiam_core::models::user::{CreateUser, UpdateUser, UserStatus};
use axiam_core::models::webauthn_credential::{
    CreateWebauthnCredential, WebauthnCredential, WebauthnCredentialType,
};
use axiam_core::repository::{
    OrganizationRepository, TenantRepository, UserRepository, WebauthnCredentialRepository,
};
use axiam_db::repository::{
    SurrealOrganizationRepository, SurrealRefreshTokenRepository, SurrealSessionRepository,
    SurrealTenantRepository, SurrealUserRepository, SurrealWebauthnCredentialRepository,
};
use std::sync::Arc;
use surrealdb::Surreal;
use surrealdb::engine::local::{Mem, SurrealKv};
use uuid::Uuid;

type Db = surrealdb::engine::local::Db;

use axiam_test_support::test_password;

/// What [`setup`] hands to a test.
type Fixture = (
    SurrealUserRepository<Db>,
    SurrealWebauthnCredentialRepository<Db>,
    Uuid, // tenant_id
    Uuid, // user_id
    // Held by the service for `reset_mfa` alone (M-1): the reset revokes the
    // user's sessions in the same call that evicts their factors.
    SurrealSessionRepository<Db>,
    // D-N40 (#841): and the user's OAuth2 refresh tokens.
    SurrealRefreshTokenRepository<Db>,
);

/// Shared setup: in-memory SurrealDB, migrations, org, tenant, active user.
async fn setup() -> Fixture {
    setup_on(Surreal::new::<Mem>(()).await.unwrap()).await
}

/// [`setup`] on `surrealkv`, the engine production runs: `kv-mem` lets two
/// contended writes through now and then (`axiam-db/tests/common`). The directory lives as long as the database.
async fn setup_serialising() -> (Fixture, tempfile::TempDir) {
    let dir = tempfile::TempDir::new().unwrap();
    let path = dir.path().join("ta27.db").to_string_lossy().into_owned();
    let db = Surreal::new::<SurrealKv>(path).await.unwrap();
    (setup_on(db).await, dir)
}

async fn setup_on(db: Surreal<Db>) -> Fixture {
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();

    let org_repo = SurrealOrganizationRepository::new(db.clone());
    let org = org_repo
        .create(CreateOrganization {
            name: "Test Org".into(),
            slug: "test-org".into(),
            metadata: None,
        })
        .await
        .unwrap();

    let tenant_repo = SurrealTenantRepository::new(db.clone());
    let tenant = tenant_repo
        .create(CreateTenant {
            organization_id: org.id,
            kind: TenantKind::Standard,
            name: "Test Tenant".into(),
            slug: "test-tenant".into(),
            metadata: None,
        })
        .await
        .unwrap();

    let user_repo = SurrealUserRepository::new(db.clone());
    let user = user_repo
        .create(CreateUser {
            tenant_id: tenant.id,
            username: "alice".into(),
            email: "alice@example.com".into(),
            password: test_password(),
            metadata: None,
        })
        .await
        .unwrap();

    // Activate user so subsequent operations succeed.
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

    let cred_repo = SurrealWebauthnCredentialRepository::new(db.clone());
    let session_repo = SurrealSessionRepository::new(db.clone());
    let refresh_repo = SurrealRefreshTokenRepository::new(db.clone());

    (
        user_repo,
        cred_repo,
        tenant.id,
        user.id,
        session_repo,
        refresh_repo,
    )
}

/// Helper: build the service from the repos returned by `setup`.
fn build_service(
    user_repo: SurrealUserRepository<Db>,
    cred_repo: SurrealWebauthnCredentialRepository<Db>,
    session_repo: SurrealSessionRepository<Db>,
    refresh_repo: SurrealRefreshTokenRepository<Db>,
) -> MfaMethodService<
    SurrealUserRepository<Db>,
    SurrealWebauthnCredentialRepository<Db>,
    SurrealSessionRepository<Db>,
    SurrealRefreshTokenRepository<Db>,
> {
    MfaMethodService::new(user_repo, cred_repo, session_repo, refresh_repo)
}

/// Helper: enable MFA (TOTP) on the given user.
async fn enable_totp(user_repo: &SurrealUserRepository<Db>, tenant_id: Uuid, user_id: Uuid) {
    user_repo
        .update(
            tenant_id,
            user_id,
            UpdateUser {
                mfa_enabled: Some(true),
                mfa_secret: Some(Some("encrypted-secret-placeholder".into())),
                ..Default::default()
            },
        )
        .await
        .unwrap();
}

/// Helper: register a dummy WebAuthn credential.
async fn create_webauthn(
    cred_repo: &SurrealWebauthnCredentialRepository<Db>,
    tenant_id: Uuid,
    user_id: Uuid,
    name: &str,
    cred_type: WebauthnCredentialType,
) -> Uuid {
    let cred = cred_repo
        .create(CreateWebauthnCredential {
            tenant_id,
            user_id,
            credential_id: format!("cred-id-{name}"),
            name: name.into(),
            credential_type: cred_type,
            passkey_json: r#"{"dummy":"passkey"}"#.into(),
            aaguid: None,
            attestation_format: None,
            attested: false,
            authenticator_name: None,
            algorithm: None,
        })
        .await
        .unwrap();
    cred.id
}

// ── Tests ───────────────────────────────────────────────────────────

#[tokio::test]
async fn list_methods_empty_when_no_mfa() {
    let (user_repo, cred_repo, tenant_id, user_id, session_repo, refresh_repo) = setup().await;
    let svc = build_service(user_repo, cred_repo, session_repo.clone(), refresh_repo);

    let methods = svc.list_methods(tenant_id, user_id).await.unwrap();
    assert!(methods.is_empty(), "fresh user should have no MFA methods");
}

#[tokio::test]
async fn list_methods_returns_totp_when_enabled() {
    let (user_repo, cred_repo, tenant_id, user_id, session_repo, refresh_repo) = setup().await;
    enable_totp(&user_repo, tenant_id, user_id).await;
    let svc = build_service(user_repo, cred_repo, session_repo.clone(), refresh_repo);

    let methods = svc.list_methods(tenant_id, user_id).await.unwrap();
    assert_eq!(methods.len(), 1);
    assert_eq!(methods[0].method_id, "totp");
    assert_eq!(methods[0].method_type, MfaMethodType::Totp);
    assert_eq!(methods[0].name, "TOTP Authenticator");
}

#[tokio::test]
async fn list_methods_returns_webauthn_credentials() {
    let (user_repo, cred_repo, tenant_id, user_id, session_repo, refresh_repo) = setup().await;
    let cred_id = create_webauthn(
        &cred_repo,
        tenant_id,
        user_id,
        "My YubiKey",
        WebauthnCredentialType::SecurityKey,
    )
    .await;
    let svc = build_service(user_repo, cred_repo, session_repo.clone(), refresh_repo);

    let methods = svc.list_methods(tenant_id, user_id).await.unwrap();
    assert_eq!(methods.len(), 1);
    assert_eq!(methods[0].method_id, cred_id.to_string());
    assert_eq!(methods[0].method_type, MfaMethodType::SecurityKey);
    assert_eq!(methods[0].name, "My YubiKey");
}

#[tokio::test]
async fn list_methods_returns_both_totp_and_webauthn() {
    let (user_repo, cred_repo, tenant_id, user_id, session_repo, refresh_repo) = setup().await;
    enable_totp(&user_repo, tenant_id, user_id).await;
    let cred_id = create_webauthn(
        &cred_repo,
        tenant_id,
        user_id,
        "iCloud Passkey",
        WebauthnCredentialType::Passkey,
    )
    .await;
    let svc = build_service(user_repo, cred_repo, session_repo.clone(), refresh_repo);

    let methods = svc.list_methods(tenant_id, user_id).await.unwrap();
    assert_eq!(methods.len(), 2);

    let totp = methods.iter().find(|m| m.method_id == "totp").unwrap();
    assert_eq!(totp.method_type, MfaMethodType::Totp);

    let webauthn = methods
        .iter()
        .find(|m| m.method_id == cred_id.to_string())
        .unwrap();
    assert_eq!(webauthn.method_type, MfaMethodType::Passkey);
    assert_eq!(webauthn.name, "iCloud Passkey");
}

#[tokio::test]
async fn available_method_types_returns_correct_types() {
    let (user_repo, cred_repo, tenant_id, user_id, session_repo, refresh_repo) = setup().await;
    enable_totp(&user_repo, tenant_id, user_id).await;
    // Two webauthn creds — should still yield a single "webauthn" entry.
    create_webauthn(
        &cred_repo,
        tenant_id,
        user_id,
        "Key A",
        WebauthnCredentialType::Passkey,
    )
    .await;
    create_webauthn(
        &cred_repo,
        tenant_id,
        user_id,
        "Key B",
        WebauthnCredentialType::SecurityKey,
    )
    .await;
    let svc = build_service(user_repo, cred_repo, session_repo.clone(), refresh_repo);

    let types = svc
        .available_method_types(tenant_id, user_id)
        .await
        .unwrap();
    assert_eq!(types.len(), 2);
    assert!(types.contains(&"totp".to_string()));
    assert!(types.contains(&"webauthn".to_string()));
}

#[tokio::test]
async fn delete_method_removes_totp() {
    let (user_repo, cred_repo, tenant_id, user_id, session_repo, refresh_repo) = setup().await;
    enable_totp(&user_repo, tenant_id, user_id).await;
    // Add a webauthn credential so TOTP is not the last method.
    create_webauthn(
        &cred_repo,
        tenant_id,
        user_id,
        "Backup Key",
        WebauthnCredentialType::SecurityKey,
    )
    .await;
    let svc = build_service(
        user_repo.clone(),
        cred_repo,
        session_repo.clone(),
        refresh_repo,
    );

    svc.delete_method(tenant_id, user_id, "totp").await.unwrap();

    // TOTP secret should be cleared.
    let user = user_repo.get_by_id(tenant_id, user_id).await.unwrap();
    assert!(
        user.mfa_secret.is_none(),
        "TOTP secret should be removed after deletion"
    );
}

#[tokio::test]
async fn delete_method_removes_webauthn() {
    let (user_repo, cred_repo, tenant_id, user_id, session_repo, refresh_repo) = setup().await;
    enable_totp(&user_repo, tenant_id, user_id).await;
    let cred_id = create_webauthn(
        &cred_repo,
        tenant_id,
        user_id,
        "Disposable Key",
        WebauthnCredentialType::Passkey,
    )
    .await;
    let svc = build_service(
        user_repo,
        cred_repo.clone(),
        session_repo.clone(),
        refresh_repo,
    );

    svc.delete_method(tenant_id, user_id, &cred_id.to_string())
        .await
        .unwrap();

    // Credential should no longer exist.
    let result = cred_repo.get_by_id(tenant_id, cred_id).await;
    assert!(result.is_err(), "deleted credential should not be found");
}

#[tokio::test]
async fn delete_method_refuses_last_method() {
    let (user_repo, cred_repo, tenant_id, user_id, session_repo, refresh_repo) = setup().await;
    // Enable TOTP as the only method.
    enable_totp(&user_repo, tenant_id, user_id).await;
    let svc = build_service(user_repo, cred_repo, session_repo.clone(), refresh_repo);

    let result = svc.delete_method(tenant_id, user_id, "totp").await;
    assert!(result.is_err(), "should refuse to remove the last method");

    match result.unwrap_err() {
        AxiamError::Validation { message } => {
            assert!(
                message.to_lowercase().contains("last"),
                "error should mention 'last method', got: {message}"
            );
        }
        other => panic!("expected Validation error, got: {other:?}"),
    }
}

#[tokio::test]
async fn delete_method_refuses_last_method_when_mfa_enabled() {
    let (user_repo, cred_repo, tenant_id, user_id, session_repo, refresh_repo) = setup().await;
    enable_totp(&user_repo, tenant_id, user_id).await;
    // Add webauthn so total = 2; removing TOTP is allowed.
    let cred_id = create_webauthn(
        &cred_repo,
        tenant_id,
        user_id,
        "Only Key",
        WebauthnCredentialType::Passkey,
    )
    .await;
    let svc = build_service(
        user_repo.clone(),
        cred_repo,
        session_repo.clone(),
        refresh_repo,
    );

    // Remove TOTP — leaves 1 webauthn, should succeed.
    svc.delete_method(tenant_id, user_id, "totp").await.unwrap();

    // User should still have mfa_enabled because one method remains.
    let user = user_repo.get_by_id(tenant_id, user_id).await.unwrap();
    assert!(
        user.mfa_enabled,
        "MFA should stay enabled while a method remains"
    );

    // Now remove the last webauthn credential.
    // After TOTP removal the user has mfa_secret=None and mfa_enabled=true,
    // but has_totp is false (mfa_secret is None), so total = 1 (webauthn
    // only). The guard checks `total <= 1 && mfa_enabled` — which would
    // refuse. But the TOTP-delete branch set mfa_enabled=true still (since
    // remaining_after > 0), and now we have total=1, mfa_enabled=true.
    // So removing the last one should be refused.
    let result = svc
        .delete_method(tenant_id, user_id, &cred_id.to_string())
        .await;
    assert!(
        result.is_err(),
        "should refuse to remove the last method while MFA is enabled"
    );
}

// ── Additional residual-branch coverage (T4) ───────────────────────────

#[tokio::test]
async fn delete_method_malformed_id_returns_not_found() {
    let (user_repo, cred_repo, tenant_id, user_id, session_repo, refresh_repo) = setup().await;
    // mfa_enabled stays false (default from `setup`), so the "cannot
    // remove last method" guard never triggers and we reach the
    // UUID-parse branch.
    let svc = build_service(user_repo, cred_repo, session_repo.clone(), refresh_repo);

    let result = svc.delete_method(tenant_id, user_id, "not-a-uuid").await;
    assert!(
        matches!(result, Err(AxiamError::NotFound { .. })),
        "malformed method_id should map to NotFound, got: {result:?}"
    );
}

#[tokio::test]
async fn delete_method_wrong_user_credential_returns_not_found() {
    let (user_repo, cred_repo, tenant_id, user_id, session_repo, refresh_repo) = setup().await;

    // A second user in the same tenant owns the credential we'll try to
    // delete via the first user's session.
    let other_user = user_repo
        .create(CreateUser {
            tenant_id,
            username: "bob".into(),
            email: "bob@example.com".into(),
            password: test_password(),
            metadata: None,
        })
        .await
        .unwrap();
    let other_cred_id = create_webauthn(
        &cred_repo,
        tenant_id,
        other_user.id,
        "Bob's Key",
        WebauthnCredentialType::Passkey,
    )
    .await;

    let svc = build_service(user_repo, cred_repo, session_repo.clone(), refresh_repo);

    // `user_id` (alice) has zero MFA methods of her own and mfa_enabled is
    // false, so the guard is skipped and we reach the ownership check.
    let result = svc
        .delete_method(tenant_id, user_id, &other_cred_id.to_string())
        .await;
    assert!(
        matches!(result, Err(AxiamError::NotFound { .. })),
        "deleting another user's credential should map to NotFound, got: {result:?}"
    );
}

/// The real repository, except that two callers of `count_by_user` wait for each
/// other, so that both hold their answer before either goes on.
#[derive(Clone)]
struct PairedCountRepo {
    inner: SurrealWebauthnCredentialRepository<Db>,
    pair: Arc<tokio::sync::Barrier>,
}

impl WebauthnCredentialRepository for PairedCountRepo {
    async fn create(&self, input: CreateWebauthnCredential) -> AxiamResult<WebauthnCredential> {
        self.inner.create(input).await
    }
    async fn get_by_id(&self, tenant_id: Uuid, id: Uuid) -> AxiamResult<WebauthnCredential> {
        self.inner.get_by_id(tenant_id, id).await
    }
    async fn list_by_user(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
    ) -> AxiamResult<Vec<WebauthnCredential>> {
        self.inner.list_by_user(tenant_id, user_id).await
    }
    async fn update_last_used(&self, tenant_id: Uuid, id: Uuid) -> AxiamResult<()> {
        self.inner.update_last_used(tenant_id, id).await
    }
    async fn delete(&self, tenant_id: Uuid, id: Uuid) -> AxiamResult<()> {
        self.inner.delete(tenant_id, id).await
    }
    async fn count_by_user(&self, tenant_id: Uuid, user_id: Uuid) -> AxiamResult<u64> {
        let count = self.inner.count_by_user(tenant_id, user_id).await;
        let patience = std::time::Duration::from_secs(2);
        let _ = tokio::time::timeout(patience, self.pair.wait()).await;
        count
    }
    async fn delete_by_user(&self, tenant_id: Uuid, user_id: Uuid) -> AxiamResult<u64> {
        self.inner.delete_by_user(tenant_id, user_id).await
    }
}

/// TA-27 (H-021): two deletions that each saw the other's factor still there.
/// One goes through, the other is refused, and MFA stays on. (Until 1.10.0
/// both went through and MFA was switched off.)
#[tokio::test]
async fn ta27_two_deletions_that_overlap_leave_one_factor() {
    let ((user_repo, cred_repo, tenant_id, user_id, session_repo, refresh_repo), _dir) =
        setup_serialising().await;
    enable_totp(&user_repo, tenant_id, user_id).await;
    let key = create_webauthn(
        &cred_repo,
        tenant_id,
        user_id,
        "Key",
        WebauthnCredentialType::Passkey,
    )
    .await
    .to_string();
    let svc = MfaMethodService::new(
        user_repo.clone(),
        PairedCountRepo {
            inner: cred_repo.clone(),
            pair: Arc::new(tokio::sync::Barrier::new(2)),
        },
        session_repo,
        refresh_repo,
    );

    let (totp, passkey) = tokio::join!(
        svc.delete_method(tenant_id, user_id, "totp"),
        svc.delete_method(tenant_id, user_id, &key),
    );

    let user = user_repo.get_by_id(tenant_id, user_id).await.unwrap();
    assert!(user.mfa_enabled, "MFA was switched off");
    assert_eq!(svc.list_methods(tenant_id, user_id).await.unwrap().len(), 1);
    assert_ne!(totp.is_ok(), passkey.is_ok(), "{totp:?} {passkey:?}");
}

// ── Enabling MFA because a factor was enrolled ───────────────────────

#[tokio::test]
async fn enrolling_a_passkey_makes_mfa_required() {
    // The reported defect, stated as a test: adding a passkey left
    // `mfa_enabled` false, and `AuthService::login` gates its MFA challenge on
    // exactly that flag — so the account's only second factor was never asked
    // for.
    let (user_repo, cred_repo, tenant_id, user_id, session_repo, refresh_repo) = setup().await;
    create_webauthn(
        &cred_repo,
        tenant_id,
        user_id,
        "iCloud Passkey",
        WebauthnCredentialType::Passkey,
    )
    .await;
    let svc = build_service(
        user_repo.clone(),
        cred_repo,
        session_repo.clone(),
        refresh_repo,
    );

    assert!(
        !user_repo
            .get_by_id(tenant_id, user_id)
            .await
            .unwrap()
            .mfa_enabled,
        "precondition: creating the credential alone must not have enabled MFA"
    );

    let changed = svc
        .enable_after_enrollment(tenant_id, user_id)
        .await
        .unwrap();

    assert!(changed, "the first factor flips the flag");
    assert!(
        user_repo
            .get_by_id(tenant_id, user_id)
            .await
            .unwrap()
            .mfa_enabled,
        "a user holding a passkey must be challenged for it at sign-in"
    );
}

#[tokio::test]
async fn enrolling_a_security_key_makes_mfa_required() {
    // Same rule for the other credential type. The user reported the passkey
    // case; both are enrolled through the same ceremony and both are factors.
    let (user_repo, cred_repo, tenant_id, user_id, session_repo, refresh_repo) = setup().await;
    create_webauthn(
        &cred_repo,
        tenant_id,
        user_id,
        "YubiKey 5",
        WebauthnCredentialType::SecurityKey,
    )
    .await;
    let svc = build_service(
        user_repo.clone(),
        cred_repo,
        session_repo.clone(),
        refresh_repo,
    );

    svc.enable_after_enrollment(tenant_id, user_id)
        .await
        .unwrap();

    assert!(
        user_repo
            .get_by_id(tenant_id, user_id)
            .await
            .unwrap()
            .mfa_enabled
    );
}

#[tokio::test]
async fn enrolling_a_second_factor_changes_nothing() {
    // Idempotence, and specifically that a second enrollment does not disturb
    // an existing TOTP secret — the clearing below is for *unconfirmed* ones.
    let (user_repo, cred_repo, tenant_id, user_id, session_repo, refresh_repo) = setup().await;
    enable_totp(&user_repo, tenant_id, user_id).await;
    let svc = build_service(
        user_repo.clone(),
        cred_repo,
        session_repo.clone(),
        refresh_repo,
    );

    let changed = svc
        .enable_after_enrollment(tenant_id, user_id)
        .await
        .unwrap();

    assert!(!changed, "MFA was already on; there was nothing to do");
    let user = user_repo.get_by_id(tenant_id, user_id).await.unwrap();
    assert!(user.mfa_enabled);
    assert_eq!(
        user.mfa_secret.as_deref(),
        Some("encrypted-secret-placeholder"),
        "a CONFIRMED TOTP secret must survive — the user is still enrolled in it"
    );
}

#[tokio::test]
async fn an_unconfirmed_totp_enrollment_is_dropped_rather_than_promoted() {
    // `enroll_mfa` writes the secret and leaves the flag off; `confirm_mfa`
    // turns it on. A secret under a false flag is therefore an enrollment
    // nobody finished. Turning the flag on for a *passkey* would make that
    // secret a live second factor in the same write, because every reader
    // downstream tests the pair and not a separate "confirmed" bit — so the
    // account would start accepting codes from an authenticator the user never
    // proved they hold.
    let (user_repo, cred_repo, tenant_id, user_id, session_repo, refresh_repo) = setup().await;
    user_repo
        .update(
            tenant_id,
            user_id,
            UpdateUser {
                mfa_secret: Some(Some("half-finished-enrollment".into())),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    create_webauthn(
        &cred_repo,
        tenant_id,
        user_id,
        "iCloud Passkey",
        WebauthnCredentialType::Passkey,
    )
    .await;
    let svc = build_service(
        user_repo.clone(),
        cred_repo,
        session_repo.clone(),
        refresh_repo,
    );

    svc.enable_after_enrollment(tenant_id, user_id)
        .await
        .unwrap();

    let user = user_repo.get_by_id(tenant_id, user_id).await.unwrap();
    assert!(
        user.mfa_enabled,
        "the passkey is still a factor and still counts"
    );
    assert!(
        user.mfa_secret.is_none(),
        "the unconfirmed TOTP secret must be gone, not silently activated"
    );

    // And the account offers only the factor it actually has.
    let types = svc
        .available_method_types(tenant_id, user_id)
        .await
        .unwrap();
    assert_eq!(types, vec!["webauthn".to_string()]);
}

#[tokio::test]
async fn an_unconfirmed_totp_secret_is_never_offered_at_sign_in() {
    // The same rule read from the other side, and independent of the enable
    // path above: `available_method_types` is what the login response lists as
    // the factors the user may present. A secret whose enrollment was never
    // confirmed is not one of them.
    let (user_repo, cred_repo, tenant_id, user_id, session_repo, refresh_repo) = setup().await;
    user_repo
        .update(
            tenant_id,
            user_id,
            UpdateUser {
                mfa_secret: Some(Some("half-finished-enrollment".into())),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let svc = build_service(user_repo, cred_repo, session_repo.clone(), refresh_repo);

    let types = svc
        .available_method_types(tenant_id, user_id)
        .await
        .unwrap();

    assert!(
        types.is_empty(),
        "an unconfirmed enrollment is not an available method, got {types:?}"
    );
}

#[tokio::test]
async fn removing_the_last_passkey_turns_mfa_back_off() {
    // The round trip. `delete_method` already disabled MFA when the last method
    // went, but nothing ever turned it on for a WebAuthn-only account, so that
    // branch was unreachable for one. It is reachable now, and this asserts the
    // pair composes: enroll -> required, remove the last one -> not required,
    // rather than an account locked out of its own sign-in.
    let (user_repo, cred_repo, tenant_id, user_id, session_repo, refresh_repo) = setup().await;
    let cred_id = create_webauthn(
        &cred_repo,
        tenant_id,
        user_id,
        "Only Passkey",
        WebauthnCredentialType::Passkey,
    )
    .await;
    let svc = build_service(
        user_repo.clone(),
        cred_repo,
        session_repo.clone(),
        refresh_repo,
    );
    svc.enable_after_enrollment(tenant_id, user_id)
        .await
        .unwrap();

    // The last method cannot be removed while MFA is on...
    let err = svc
        .delete_method(tenant_id, user_id, &cred_id.to_string())
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            AxiamError::Validation { .. } | AxiamError::Conflict { .. }
        ) || err.to_string().to_lowercase().contains("last"),
        "expected the last-method refusal, got {err:?}"
    );

    // ...so the user turns MFA off first, which is the documented way out.
    user_repo
        .update(
            tenant_id,
            user_id,
            UpdateUser {
                mfa_enabled: Some(false),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    svc.delete_method(tenant_id, user_id, &cred_id.to_string())
        .await
        .unwrap();

    let user = user_repo.get_by_id(tenant_id, user_id).await.unwrap();
    assert!(!user.mfa_enabled);
    assert!(
        svc.list_methods(tenant_id, user_id)
            .await
            .unwrap()
            .is_empty()
    );
}

// ---------------------------------------------------------------------------
// `reset_mfa` — the administrative unlock (M-1, T-34)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn reset_mfa_removes_passkeys_as_well_as_totp() {
    let (user_repo, cred_repo, tenant_id, user_id, session_repo, refresh_repo) = setup().await;
    enable_totp(&user_repo, tenant_id, user_id).await;
    create_webauthn(
        &cred_repo,
        tenant_id,
        user_id,
        "phone",
        WebauthnCredentialType::Passkey,
    )
    .await;
    create_webauthn(
        &cred_repo,
        tenant_id,
        user_id,
        "yubikey",
        WebauthnCredentialType::SecurityKey,
    )
    .await;

    let svc = build_service(
        user_repo.clone(),
        cred_repo.clone(),
        session_repo.clone(),
        refresh_repo,
    );
    assert_eq!(svc.list_methods(tenant_id, user_id).await.unwrap().len(), 3);

    let evicted = svc.reset_mfa(tenant_id, user_id).await.unwrap();

    assert_eq!(evicted, 2, "both WebAuthn credentials should be reported");
    assert!(
        svc.list_methods(tenant_id, user_id)
            .await
            .unwrap()
            .is_empty(),
        "the admin UI promises the reset removes ALL MFA methods; it must"
    );

    let user = user_repo.get_by_id(tenant_id, user_id).await.unwrap();
    assert!(!user.mfa_enabled);
    assert!(user.mfa_secret.is_none());
}

#[tokio::test]
async fn reset_mfa_then_totp_setup_does_not_resurrect_the_old_passkey() {
    // R-A end to end. Before M-1 this sequence handed the suspected-compromised
    // authenticator back as a live second factor without anyone re-registering
    // it: the reset cleared the flag, the forced setup flipped it on again, and
    // `available_method_types` read a credential count that had never been zero.
    let (user_repo, cred_repo, tenant_id, user_id, session_repo, refresh_repo) = setup().await;
    enable_totp(&user_repo, tenant_id, user_id).await;
    create_webauthn(
        &cred_repo,
        tenant_id,
        user_id,
        "suspect",
        WebauthnCredentialType::Passkey,
    )
    .await;

    let svc = build_service(
        user_repo.clone(),
        cred_repo.clone(),
        session_repo.clone(),
        refresh_repo,
    );
    svc.reset_mfa(tenant_id, user_id).await.unwrap();

    // The next login is the forced-setup branch — the gate is `mfa_enabled`,
    // which the reset cleared — and enrolling a factor turns the flag back on.
    enable_totp(&user_repo, tenant_id, user_id).await;

    let types = svc
        .available_method_types(tenant_id, user_id)
        .await
        .unwrap();
    assert_eq!(
        types,
        vec!["totp".to_string()],
        "`webauthn` must not reappear: the credential the administrator reset \
         the account over is gone, not merely un-challenged"
    );
    assert_eq!(
        cred_repo.count_by_user(tenant_id, user_id).await.unwrap(),
        0
    );
}

#[tokio::test]
async fn reset_mfa_on_an_account_with_no_factors_is_a_no_op_that_succeeds() {
    // The admin UI offers the reset unconditionally; a user who never enrolled
    // must not produce an error the operator has to interpret.
    let (user_repo, cred_repo, tenant_id, user_id, session_repo, refresh_repo) = setup().await;
    let svc = build_service(user_repo.clone(), cred_repo, session_repo, refresh_repo);

    assert_eq!(svc.reset_mfa(tenant_id, user_id).await.unwrap(), 0);

    let user = user_repo.get_by_id(tenant_id, user_id).await.unwrap();
    assert!(!user.mfa_enabled);
}

#[tokio::test]
async fn reset_mfa_leaves_another_users_credentials_alone() {
    let (user_repo, cred_repo, tenant_id, user_id, session_repo, refresh_repo) = setup().await;
    let bob = Uuid::new_v4();
    create_webauthn(
        &cred_repo,
        tenant_id,
        user_id,
        "alice key",
        WebauthnCredentialType::Passkey,
    )
    .await;
    create_webauthn(
        &cred_repo,
        tenant_id,
        bob,
        "bob key",
        WebauthnCredentialType::Passkey,
    )
    .await;

    let svc = build_service(user_repo, cred_repo.clone(), session_repo, refresh_repo);
    assert_eq!(svc.reset_mfa(tenant_id, user_id).await.unwrap(), 1);
    assert_eq!(cred_repo.count_by_user(tenant_id, bob).await.unwrap(), 1);
}

/// D-N40 (#841): the reset revokes the user's OAuth2 refresh tokens as a
/// password reset does. Ending the sessions stops every access token at its
/// next request, but the refresh grant does not ask whether a session is still
/// live, so a refresh token minted before the reset would otherwise keep
/// minting access tokens. Another user's grant is untouched.
#[tokio::test]
async fn reset_mfa_revokes_the_users_oauth2_refresh_tokens() {
    use axiam_core::models::oauth2_client::CreateRefreshToken;
    use axiam_core::repository::RefreshTokenRepository;

    let (user_repo, cred_repo, tenant_id, user_id, session_repo, refresh_repo) = setup().await;
    let bob = Uuid::new_v4();
    let mut hashes = Vec::new();
    for owner in [user_id, bob] {
        let token_hash = Uuid::new_v4().to_string();
        refresh_repo
            .create(CreateRefreshToken {
                tenant_id,
                token_hash: token_hash.clone(),
                client_id: "native-app".into(),
                user_id: Some(owner),
                scopes: vec!["openid".into()],
                session_id: Some(Uuid::new_v4()),
                requested_userinfo_claims: Vec::new(),
                resource: None,
                auth_time: None,
                acr: None,
                amr: Vec::new(),
                dpop_jkt: None,
                expires_at: chrono::Utc::now() + chrono::Duration::days(30),
                lineage_id: None,
                family_id: None,
                approved_singly: false,
            })
            .await
            .unwrap();
        hashes.push(token_hash);
    }
    assert!(
        refresh_repo
            .get_by_token_hash(tenant_id, &hashes[0])
            .await
            .is_ok(),
        "precondition: the grant is live before the reset"
    );

    let svc = build_service(user_repo, cred_repo, session_repo, refresh_repo.clone());
    svc.reset_mfa(tenant_id, user_id).await.unwrap();

    assert!(
        refresh_repo
            .get_by_token_hash(tenant_id, &hashes[0])
            .await
            .is_err(),
        "a refresh token issued before the reset is refused after it"
    );
    assert!(
        refresh_repo
            .get_by_token_hash(tenant_id, &hashes[1])
            .await
            .is_ok(),
        "another user's grant is left alone"
    );
}

/// TA-27 (H-021): two deletions that start together, each seeing the other's
/// factor still there. One goes through, the other is refused, and MFA stays on.
#[tokio::test]
async fn ta27_concurrent_deletions_leave_one_factor() {
    let ((user_repo, cred_repo, tenant_id, user_id, session_repo, refresh_repo), _dir) =
        setup_serialising().await;
    let svc = build_service(
        user_repo.clone(),
        cred_repo.clone(),
        session_repo,
        refresh_repo,
    );
    for round in 0..10 {
        enable_totp(&user_repo, tenant_id, user_id).await;
        cred_repo.delete_by_user(tenant_id, user_id).await.unwrap();
        let key = create_webauthn(
            &cred_repo,
            tenant_id,
            user_id,
            &format!("key-{round}"),
            WebauthnCredentialType::Passkey,
        )
        .await
        .to_string();

        let (totp, passkey) = tokio::join!(
            svc.delete_method(tenant_id, user_id, "totp"),
            svc.delete_method(tenant_id, user_id, &key),
        );

        let user = user_repo.get_by_id(tenant_id, user_id).await.unwrap();
        assert!(user.mfa_enabled, "round {round}: MFA was switched off");
        assert_eq!(svc.list_methods(tenant_id, user_id).await.unwrap().len(), 1);
        let refused = match (totp, passkey) {
            (Ok(()), Err(e)) | (Err(e), Ok(())) => e,
            other => panic!("round {round}: {other:?}"),
        };
        assert!(
            matches!(&refused, AxiamError::Validation { message } if message.contains("last")),
            "{refused:?}"
        );
    }
}

/// TA-74: the key is gone by the time its enrolment asks for MFA. An account
/// without a factor is never told that it needs one.
#[tokio::test]
async fn ta74_mfa_stays_off_when_the_enrolled_factor_is_gone() {
    let (user_repo, cred_repo, tenant_id, user_id, session_repo, refresh_repo) = setup().await;
    let svc = build_service(
        user_repo.clone(),
        cred_repo.clone(),
        session_repo,
        refresh_repo,
    );
    let key = create_webauthn(
        &cred_repo,
        tenant_id,
        user_id,
        "Key",
        WebauthnCredentialType::Passkey,
    )
    .await
    .to_string();
    svc.delete_method(tenant_id, user_id, &key).await.unwrap();

    let enabled = svc.enable_after_enrollment(tenant_id, user_id).await;

    let user = user_repo.get_by_id(tenant_id, user_id).await.unwrap();
    assert!(!user.mfa_enabled, "MFA is on and there is no factor");
    assert!(
        matches!(enabled, Err(AxiamError::AuthenticationFailed { .. })),
        "{enabled:?}"
    );
}

/// TA-74: an enrolment and the deletion of its key at the same moment.
#[tokio::test]
async fn ta74_an_enrolment_and_a_deletion_never_leave_mfa_without_a_factor() {
    let ((user_repo, cred_repo, tenant_id, user_id, session_repo, refresh_repo), _dir) =
        setup_serialising().await;
    let svc = build_service(
        user_repo.clone(),
        cred_repo.clone(),
        session_repo,
        refresh_repo,
    );
    for round in 0..20 {
        let off = UpdateUser {
            mfa_enabled: Some(false),
            ..Default::default()
        };
        user_repo.update(tenant_id, user_id, off).await.unwrap();
        cred_repo.delete_by_user(tenant_id, user_id).await.unwrap();
        let key = create_webauthn(
            &cred_repo,
            tenant_id,
            user_id,
            &format!("key-{round}"),
            WebauthnCredentialType::Passkey,
        )
        .await
        .to_string();

        let (enabled, deleted) = tokio::join!(
            svc.enable_after_enrollment(tenant_id, user_id),
            svc.delete_method(tenant_id, user_id, &key),
        );

        let user = user_repo.get_by_id(tenant_id, user_id).await.unwrap();
        let keys = cred_repo.count_by_user(tenant_id, user_id).await.unwrap();
        assert_eq!(
            u64::from(user.mfa_enabled),
            keys,
            "round {round}: {enabled:?} {deleted:?}"
        );
    }
}
