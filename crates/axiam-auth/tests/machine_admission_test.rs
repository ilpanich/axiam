//! `axiam_auth::machine` (H-026): which principals a machine token may still
//! act for, over the real repositories.

use axiam_auth::machine::machine_may_act;
use axiam_auth::token::SubjectKind;
use axiam_core::error::AxiamError;
use axiam_core::models::service_account::{CreateServiceAccount, UpdateServiceAccount};
use axiam_core::models::user::UserStatus;
use axiam_core::repository::{OAuth2ClientRepository, ServiceAccountRepository};
use axiam_db::repository::{SurrealOAuth2ClientRepository, SurrealServiceAccountRepository};
use surrealdb::Surreal;
use surrealdb::engine::local::Mem;
use uuid::Uuid;

#[tokio::test]
async fn only_a_live_principal_of_the_tokens_tenant_may_act() {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();
    let accounts = SurrealServiceAccountRepository::new(db.clone());
    let clients = SurrealOAuth2ClientRepository::new(db.clone());
    let (tenant, other) = (Uuid::new_v4(), Uuid::new_v4());
    let (account, _secret) = accounts
        .create(CreateServiceAccount {
            tenant_id: tenant,
            name: "worker".into(),
            description: None,
        })
        .await
        .unwrap();
    let (client, _secret) = clients
        .create(
            serde_json::from_value(serde_json::json!({
                "tenant_id": tenant,
                "name": "machine",
                "redirect_uris": [],
                "grant_types": ["client_credentials"],
                "scopes": [],
            }))
            .unwrap(),
        )
        .await
        .unwrap();
    let sa = account.id.to_string();
    let ask = |tenant, kind, subject: String| {
        let (accounts, clients) = (accounts.clone(), clients.clone());
        async move { machine_may_act(&accounts, &clients, tenant, kind, &subject).await }
    };
    let refused = |r| matches!(r, Err(AxiamError::AuthenticationFailed { .. }));

    use SubjectKind::{OAuth2Client, ServiceAccount, User};
    assert!(ask(tenant, ServiceAccount, sa.clone()).await.is_ok());
    assert!(
        ask(tenant, OAuth2Client, client.client_id.clone())
            .await
            .is_ok()
    );
    // A user's token is not this check's business.
    assert!(ask(tenant, User, Uuid::new_v4().to_string()).await.is_ok());

    for (tenant, kind, subject, what) in [
        (
            other,
            ServiceAccount,
            sa.clone(),
            "another tenant's account",
        ),
        (
            other,
            OAuth2Client,
            client.client_id.clone(),
            "another tenant's client",
        ),
        (tenant, ServiceAccount, "not-a-uuid".into(), "no account id"),
        (tenant, OAuth2Client, sa.clone(), "an account as a client"),
    ] {
        assert!(refused(ask(tenant, kind, subject).await), "{what}");
    }

    // Every status but `Active` is refused, not only `Inactive`.
    for status in [
        UserStatus::Inactive,
        UserStatus::Locked,
        UserStatus::PendingVerification,
    ] {
        accounts
            .update(
                tenant,
                account.id,
                UpdateServiceAccount {
                    status: Some(status.clone()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert!(
            refused(ask(tenant, ServiceAccount, sa.clone()).await),
            "{status:?}"
        );
    }
}
