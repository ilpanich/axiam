//! SB-14 (audit leads N12, N13) at the repository: a tombstone holds no
//! credential and cannot be written back to life.
//!
//! The REST and purge paths end every credential before they tombstone
//! (`axiam_core::subject_credentials`); these tests pin the repository's own
//! half, which holds whatever a caller does: the tombstone and the
//! anonymization delete the OPAQUE record and the SCIM tokens in their own
//! transaction, and no status write moves a `Deleted` or `Anonymized` row.

use axiam_core::error::AxiamError;
use axiam_core::models::opaque::{CreateOpaqueCredential, OpaqueKsf, OpaqueKsfParams, OpaqueSuite};
use axiam_core::models::scim_token::CreateScimToken;
use axiam_core::models::user::{CreateUser, UpdateUser, UserStatus};
use axiam_core::repository::{OpaqueCredentialRepository, ScimTokenRepository, UserRepository};
use axiam_db::repository::{
    SurrealOpaqueCredentialRepository, SurrealScimTokenRepository, SurrealUserRepository,
};
use surrealdb::Surreal;
use surrealdb::engine::local::Mem;
use uuid::Uuid;

type TestDb = surrealdb::engine::local::Db;

/// A password minted at runtime (see `opaque_coverage_test`).
fn a_password() -> String {
    format!("Pw1-{}", Uuid::new_v4().simple())
}

async fn setup() -> Surreal<TestDb> {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();
    db
}

/// An active account with an OPAQUE record and a SCIM token.
async fn account(db: &Surreal<TestDb>, tenant_id: Uuid, name: &str) -> Uuid {
    let users = SurrealUserRepository::new(db.clone());
    let user = users
        .create(CreateUser {
            tenant_id,
            username: name.into(),
            email: format!("{name}@example.com"),
            password: a_password(),
            metadata: None,
        })
        .await
        .unwrap();
    users
        .update(
            tenant_id,
            user.id,
            UpdateUser {
                status: Some(UserStatus::Active),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    SurrealOpaqueCredentialRepository::new(db.clone())
        .upsert(CreateOpaqueCredential {
            tenant_id,
            user_id: user.id,
            credential_identifier: "ab".repeat(32),
            suite: OpaqueSuite::default(),
            ksf_params: OpaqueKsfParams::defaults_for(OpaqueKsf::Argon2id),
            record: "cd".repeat(192),
        })
        .await
        .unwrap();
    SurrealScimTokenRepository::new(db.clone())
        .create(CreateScimToken {
            tenant_id,
            user_id: user.id,
            name: name.into(),
            token_hash: format!("{:064x}", Uuid::new_v4().as_u128()),
            created_by: user.id,
            expires_at: chrono::Utc::now() + chrono::Duration::days(30),
        })
        .await
        .unwrap();
    user.id
}

async fn credentials_left(db: &Surreal<TestDb>, tenant_id: Uuid, user_id: Uuid) -> (bool, usize) {
    let record = SurrealOpaqueCredentialRepository::new(db.clone())
        .get_by_user(tenant_id, user_id)
        .await
        .is_ok();
    let tokens = SurrealScimTokenRepository::new(db.clone())
        .list_for_tenant(tenant_id)
        .await
        .unwrap()
        .into_iter()
        .filter(|t| t.user_id == user_id)
        .count();
    (record, tokens)
}

fn status(s: UserStatus) -> UpdateUser {
    UpdateUser {
        status: Some(s),
        ..Default::default()
    }
}

#[tokio::test]
async fn the_tombstone_deletes_the_opaque_record_and_scim_tokens_and_stays_deleted() {
    let db = setup().await;
    let tenant_id = Uuid::new_v4();
    let users = SurrealUserRepository::new(db.clone());
    let id = account(&db, tenant_id, "tomb").await;
    let bystander = account(&db, tenant_id, "bystander").await;

    users.delete(tenant_id, id).await.unwrap();

    assert_eq!(credentials_left(&db, tenant_id, id).await, (false, 0));
    assert_eq!(
        credentials_left(&db, tenant_id, bystander).await,
        (true, 1),
        "another account's credentials are untouched"
    );
    for to in [
        UserStatus::Active,
        UserStatus::Inactive,
        UserStatus::Locked,
        UserStatus::PendingVerification,
    ] {
        let refused = users.update(tenant_id, id, status(to.clone())).await;
        assert!(
            matches!(refused, Err(AxiamError::Conflict { .. })),
            "{to:?} over a tombstone: {refused:?}"
        );
    }
    // Wave-4 review (M2 a): no write reaches a tombstone, not even one that
    // restates its status or leaves the status alone (rewritten from the pin
    // that allowed them, ground rule 2).
    for write in [
        status(UserStatus::Deleted),
        UpdateUser {
            failed_login_attempts: Some(0),
            ..Default::default()
        },
    ] {
        let refused = users.update(tenant_id, id, write).await;
        assert!(
            matches!(refused, Err(AxiamError::Conflict { .. })),
            "a write onto a tombstone: {refused:?}"
        );
    }
    // A cancelled erasure request does not reactivate it either.
    users.clear_deletion_pending(tenant_id, id).await.unwrap();
    assert_eq!(
        users.get_by_id(tenant_id, id).await.unwrap().status,
        UserStatus::Deleted
    );
    // A live account still moves freely.
    users
        .update(tenant_id, bystander, status(UserStatus::Inactive))
        .await
        .unwrap();
    users
        .update(tenant_id, bystander, status(UserStatus::Active))
        .await
        .unwrap();
}

#[tokio::test]
async fn the_anonymization_deletes_the_opaque_record_and_scim_tokens_and_stays_anonymized() {
    let db = setup().await;
    let tenant_id = Uuid::new_v4();
    let users = SurrealUserRepository::new(db.clone());
    let id = account(&db, tenant_id, "erased").await;

    users
        .anonymize_user(tenant_id, id, &"00".repeat(32), "pseudonym-n13")
        .await
        .unwrap();

    assert_eq!(credentials_left(&db, tenant_id, id).await, (false, 0));
    let refused = users
        .update(tenant_id, id, status(UserStatus::Active))
        .await;
    assert!(
        matches!(refused, Err(AxiamError::Conflict { .. })),
        "{refused:?}"
    );
    assert_eq!(
        users.get_by_id(tenant_id, id).await.unwrap().status,
        UserStatus::Anonymized
    );
}

// ---------------------------------------------------------------------------
// Wave-4 review follow-ups (M2, L3, L4)
// ---------------------------------------------------------------------------

/// Rows of `table` naming `user_id` in `tenant_id` (`extra` narrows them).
async fn rows_of(
    db: &Surreal<TestDb>,
    table: &str,
    tenant_id: Uuid,
    user_id: Uuid,
    extra: &str,
) -> u64 {
    let mut result = db
        .query(format!(
            "SELECT count() AS total FROM {table} \
             WHERE tenant_id = $t AND user_id = $u {extra} GROUP ALL"
        ))
        .bind(("t", tenant_id.to_string()))
        .bind(("u", user_id.to_string()))
        .await
        .unwrap()
        .check()
        .unwrap();
    let rows: Vec<axiam_db::CountRow> = result.take(0).unwrap();
    rows.first().map_or(0, |r| r.total)
}

/// Every per-user row the wave-4 review asked the tombstone and the
/// anonymization to remove in their own transaction: mailed reset and
/// verification links (M2 c), and a sign-in that raced the credential routine
/// (L3): a session, an unrevoked refresh token, an SSO handoff code, a passkey
/// and a federation link.
async fn plant_late_credentials(db: &Surreal<TestDb>, tenant_id: Uuid, user_id: Uuid) {
    use axiam_core::models::email_verification::CreateEmailVerificationToken;
    use axiam_core::models::federation::CreateFederationLink;
    use axiam_core::models::oauth2_client::CreateRefreshToken;
    use axiam_core::models::password_reset::CreatePasswordResetToken;
    use axiam_core::models::session::CreateSession;
    use axiam_core::models::webauthn_credential::{
        CreateWebauthnCredential, WebauthnCredentialType,
    };
    use axiam_core::repository::{
        CreateFederationLinkStepUp, EmailVerificationTokenRepository, FederationLinkOffer,
        FederationLinkOfferRepository, FederationLinkRepository, FederationLinkStepUpRepository,
        PasswordResetTokenRepository, RefreshTokenRepository, SessionRepository, SsoHandoffCode,
        SsoHandoffCodeRepository, WebauthnCredentialRepository,
    };
    use chrono::{Duration, Utc};
    let hex = || format!("{:064x}", Uuid::new_v4().as_u128());
    axiam_db::SurrealPasswordResetTokenRepository::new(db.clone())
        .create(CreatePasswordResetToken {
            tenant_id,
            user_id,
            token_hash: hex(),
            expires_at: Utc::now() + Duration::hours(1),
        })
        .await
        .unwrap();
    axiam_db::SurrealEmailVerificationTokenRepository::new(db.clone())
        .create(CreateEmailVerificationToken {
            tenant_id,
            user_id,
            token_hash: hex(),
            email: "late@example.com".into(),
            expires_at: Utc::now() + Duration::hours(1),
        })
        .await
        .unwrap();
    axiam_db::SurrealSessionRepository::new(db.clone())
        .create(CreateSession {
            tenant_id,
            user_id,
            token_hash: hex(),
            ip_address: None,
            user_agent: None,
            expires_at: Utc::now() + Duration::hours(1),
            authenticated_at: Utc::now(),
            amr: vec![],
            browser_token_hash: None,
            lineage_id: None,
        })
        .await
        .unwrap();
    axiam_db::SurrealRefreshTokenRepository::new(db.clone())
        .create(CreateRefreshToken {
            tenant_id,
            user_id: Some(user_id),
            token_hash: hex(),
            client_id: "late-client".into(),
            scopes: vec![],
            session_id: None,
            requested_userinfo_claims: Vec::new(),
            dpop_jkt: None,
            expires_at: Utc::now() + Duration::days(30),
            resource: None,
            auth_time: None,
            acr: None,
            amr: Vec::new(),
            lineage_id: None,
        })
        .await
        .unwrap();
    axiam_db::SurrealSsoHandoffCodeRepository::new(db.clone())
        .insert(&SsoHandoffCode {
            code_hash: hex(),
            tenant_id,
            user_id,
            redirect_uri: "https://app.example.com/cb".into(),
            expires_at: Utc::now() + Duration::seconds(60),
            authenticated_at: None,
            browser_binding_hash: None,
        })
        .await
        .unwrap();
    axiam_db::SurrealWebauthnCredentialRepository::new(db.clone())
        .create(CreateWebauthnCredential {
            tenant_id,
            user_id,
            credential_id: format!("cred-{}", Uuid::new_v4()),
            name: "late key".into(),
            credential_type: WebauthnCredentialType::SecurityKey,
            passkey_json: r#"{"encrypted":"placeholder"}"#.into(),
            aaguid: None,
            attestation_format: None,
            attested: false,
            authenticator_name: None,
            algorithm: None,
        })
        .await
        .unwrap();
    axiam_db::SurrealFederationLinkRepository::new(db.clone())
        .create(CreateFederationLink {
            tenant_id,
            user_id,
            federation_config_id: Uuid::new_v4(),
            external_subject: format!("sub-{}", Uuid::new_v4()),
            external_email: None,
        })
        .await
        .unwrap();
    // H-134: and a proof of a new sign-in at a linked provider.
    axiam_db::SurrealFederationLinkStepUpRepository::new(db.clone())
        .create(CreateFederationLinkStepUp {
            tenant_id,
            user_id,
            lineage_id: Uuid::new_v4(),
            federation_link_id: Uuid::new_v4(),
            token_hash: hex(),
            expires_at: Utc::now() + Duration::minutes(5),
        })
        .await
        .unwrap();
    // LINK-AT-SIGN-IN: and an offer to link a provider to the account.
    axiam_db::SurrealFederationLinkOfferRepository::new(db.clone())
        .replace(FederationLinkOffer {
            id: Uuid::new_v4(),
            token_hash: hex(),
            tenant_id,
            target_user_id: user_id,
            federation_config_id: Uuid::new_v4(),
            external_subject: format!("sub-{}", Uuid::new_v4()),
            external_email: "late@example.com".into(),
            external_name: Some("Late".into()),
            browser_binding_hash: hex(),
            created_at: Utc::now(),
            expires_at: Utc::now() + Duration::minutes(15),
        })
        .await
        .unwrap();
}

/// The link offers that name the account, whose column has a name of its own.
async fn offers_of(db: &Surreal<TestDb>, tenant_id: Uuid, user_id: Uuid) -> u64 {
    let rows: Vec<String> = db
        .query(
            "SELECT VALUE token_hash FROM federation_link_offer \
             WHERE tenant_id = $t AND target_user_id = $u",
        )
        .bind(("t", tenant_id.to_string()))
        .bind(("u", user_id.to_string()))
        .await
        .unwrap()
        .take(0)
        .unwrap();
    rows.len() as u64
}

/// What is left of [`plant_late_credentials`]: (reset links, verification
/// links, sessions, live refresh tokens, handoff codes, passkeys, links,
/// link step-ups, link offers).
async fn late_credentials_left(db: &Surreal<TestDb>, tenant_id: Uuid, user_id: Uuid) -> [u64; 9] {
    [
        rows_of(db, "password_reset_token", tenant_id, user_id, "").await,
        rows_of(db, "email_verification_token", tenant_id, user_id, "").await,
        rows_of(db, "session", tenant_id, user_id, "").await,
        rows_of(
            db,
            "oauth2_refresh_token",
            tenant_id,
            user_id,
            "AND revoked = false",
        )
        .await,
        rows_of(db, "sso_handoff_code", tenant_id, user_id, "").await,
        rows_of(db, "webauthn_credential", tenant_id, user_id, "").await,
        rows_of(db, "federation_link", tenant_id, user_id, "").await,
        rows_of(db, "federation_link_step_up", tenant_id, user_id, "").await,
        offers_of(db, tenant_id, user_id).await,
    ]
}

/// M2 (c) and L3: the tombstone and the anonymization each remove, in their
/// own transaction, the mailed links and whatever a sign-in that raced the
/// credential routine left behind; another account's rows stay.
#[tokio::test]
async fn m2c_l3_the_tombstone_and_the_anonymization_remove_late_credentials() {
    let db = setup().await;
    let tenant_id = Uuid::new_v4();
    let users = SurrealUserRepository::new(db.clone());
    let deleted = account(&db, tenant_id, "late-deleted").await;
    let erased = account(&db, tenant_id, "late-erased").await;
    let bystander = account(&db, tenant_id, "late-bystander").await;
    for id in [deleted, erased, bystander] {
        plant_late_credentials(&db, tenant_id, id).await;
    }

    users.delete(tenant_id, deleted).await.unwrap();
    users
        .anonymize_user(tenant_id, erased, &"00".repeat(32), "pseudonym-l3")
        .await
        .unwrap();

    let after_delete = late_credentials_left(&db, tenant_id, deleted).await;
    let after_erasure = late_credentials_left(&db, tenant_id, erased).await;
    eprintln!(
        "m2c/l3 observed (reset, verify, session, refresh, handoff, passkey, link, step-up): \
         delete {after_delete:?}, anonymize {after_erasure:?}"
    );
    assert_eq!(after_delete, [0; 9], "left by the tombstone");
    assert_eq!(after_erasure, [0; 9], "left by the anonymization");
    assert_eq!(
        late_credentials_left(&db, tenant_id, bystander).await,
        [1; 9],
        "another account's rows are untouched"
    );
}

/// M2 (a): a write that names no status is refused on an anonymized row too.
#[tokio::test]
async fn m2a_an_anonymized_row_takes_no_write_at_all() {
    let db = setup().await;
    let tenant_id = Uuid::new_v4();
    let users = SurrealUserRepository::new(db.clone());
    let id = account(&db, tenant_id, "anon-write").await;
    users
        .anonymize_user(tenant_id, id, &"11".repeat(32), "pseudonym-m2a")
        .await
        .unwrap();
    let before = users.get_by_id(tenant_id, id).await.unwrap();

    let writes = [
        UpdateUser {
            username: Some("revived".into()),
            ..Default::default()
        },
        UpdateUser {
            email: Some("revived@example.com".into()),
            ..Default::default()
        },
        UpdateUser {
            password_hash: Some("$argon2id$revived".into()),
            ..Default::default()
        },
        UpdateUser {
            metadata: Some(serde_json::json!({ "revived": true })),
            ..Default::default()
        },
    ];
    let outcomes: Vec<_> = {
        let mut out = Vec::new();
        for write in writes {
            out.push(users.update(tenant_id, id, write).await);
        }
        out
    };
    let after = users.get_by_id(tenant_id, id).await.unwrap();
    eprintln!(
        "m2a observed: {:?}; username {} -> {}",
        outcomes.iter().map(|o| o.is_ok()).collect::<Vec<_>>(),
        before.username,
        after.username
    );
    for outcome in &outcomes {
        assert!(
            matches!(outcome, Err(AxiamError::Conflict { .. })),
            "a write onto an anonymized row: {outcome:?}"
        );
    }
    assert_eq!(after.username, before.username);
    assert_eq!(after.email, before.email);
    assert_eq!(after.password_hash, before.password_hash);
    assert_eq!(after.status, UserStatus::Anonymized);
    // A write to an account that does not exist still reads as not found.
    let missing = users
        .update(
            tenant_id,
            Uuid::new_v4(),
            UpdateUser {
                username: Some("ghost".into()),
                ..Default::default()
            },
        )
        .await;
    assert!(
        matches!(missing, Err(AxiamError::NotFound { .. })),
        "{missing:?}"
    );
}

/// M2 (b): an erasure request filed for a tombstone does not hop it to
/// `Inactive` (from where a status write would make it `Active`); refused
/// `409`, and nothing is written. `mark_deletion_pending` leaves it alone too.
#[tokio::test]
async fn m2b_an_erasure_request_does_not_hop_a_tombstone_to_inactive() {
    let db = setup().await;
    let tenant_id = Uuid::new_v4();
    let users = SurrealUserRepository::new(db.clone());
    let deletions = axiam_db::SurrealAccountDeletionRepository::new(db.clone());
    let purge_at = chrono::Utc::now() + chrono::Duration::days(30);

    let deleted = account(&db, tenant_id, "hop-deleted").await;
    users.delete(tenant_id, deleted).await.unwrap();
    let erased = account(&db, tenant_id, "hop-erased").await;
    users
        .anonymize_user(tenant_id, erased, &"22".repeat(32), "pseudonym-m2b")
        .await
        .unwrap();

    for (id, was) in [
        (deleted, UserStatus::Deleted),
        (erased, UserStatus::Anonymized),
    ] {
        let filed = deletions
            .create_with_pending_flag(tenant_id, id, purge_at, format!("hash-{id}"))
            .await;
        let reactivated = users
            .update(tenant_id, id, status(UserStatus::Active))
            .await;
        let marked = users.mark_deletion_pending(tenant_id, id, purge_at).await;
        let now = users.get_by_id(tenant_id, id).await.unwrap();
        eprintln!(
            "m2b observed ({was:?}): filed ok {}, reactivated ok {}, status {:?}, pending {}",
            filed.is_ok(),
            reactivated.is_ok(),
            now.status,
            now.deletion_pending
        );
        assert!(
            matches!(filed, Err(AxiamError::Conflict { .. })),
            "{was:?}: {filed:?}"
        );
        assert!(reactivated.is_err(), "{was:?}: {reactivated:?}");
        assert!(
            matches!(marked, Err(AxiamError::Conflict { .. })),
            "{was:?}: {marked:?}"
        );
        assert_eq!(now.status, was, "the tombstone keeps its status");
        assert!(!now.deletion_pending, "{was:?}: no pending flag");
        assert_eq!(
            rows_of(&db, "account_deletion", tenant_id, id, "").await,
            0,
            "{was:?}: no erasure request row"
        );
    }
}

/// L4: the open-report refusal lives in `update()`'s transaction, so a status
/// write of `Active` read against a stale `Active` row still meets it; only
/// the reviewed unlock passes.
#[tokio::test]
async fn l4_update_refuses_active_while_an_account_lock_report_is_open() {
    let db = setup().await;
    let tenant_id = Uuid::new_v4();
    let users = SurrealUserRepository::new(db.clone());
    let id = account(&db, tenant_id, "reported").await;
    db.query(
        "CREATE account_lock_report SET tenant_id = $t, user_id = $u, \
         change_id = $c, old_email = 'old@example.com', new_email = 'new@example.com', \
         changed_at = time::now(), reported_at = time::now(), status = 'open'",
    )
    .bind(("t", tenant_id.to_string()))
    .bind(("u", id.to_string()))
    .bind(("c", Uuid::new_v4().to_string()))
    .await
    .unwrap()
    .check()
    .unwrap();

    // The account is still `Active` here (the lock raced this caller's read):
    // the write is refused all the same, and from `Locked` as well.
    let from_active = users
        .update(tenant_id, id, status(UserStatus::Active))
        .await;
    users
        .update(tenant_id, id, status(UserStatus::Locked))
        .await
        .unwrap();
    let from_locked = users
        .update(tenant_id, id, status(UserStatus::Active))
        .await;
    eprintln!("l4 observed: from Active {from_active:?}, from Locked {from_locked:?}");
    for outcome in [&from_active, &from_locked] {
        assert!(
            matches!(outcome, Err(AxiamError::Conflict { .. })),
            "{outcome:?}"
        );
    }
    assert_eq!(
        users.get_by_id(tenant_id, id).await.unwrap().status,
        UserStatus::Locked
    );
    // Other writes are unaffected.
    users
        .update(tenant_id, id, status(UserStatus::Inactive))
        .await
        .unwrap();
    // The reviewed unlock is the one write that may.
    users
        .update(
            tenant_id,
            id,
            UpdateUser {
                status: Some(UserStatus::Active),
                resolves_lock_report: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
}
