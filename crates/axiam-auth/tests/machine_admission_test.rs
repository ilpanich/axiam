//! `axiam_auth::machine` (H-026): which principals a machine token may still
//! act for, over the real repositories.

use axiam_auth::machine::{TokenPrincipal, await_token_validity, machine_may_act};
use axiam_auth::token::SubjectKind;
use axiam_core::error::AxiamError;
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::service_account::{CreateServiceAccount, UpdateServiceAccount};
use axiam_core::models::tenant::{CreateTenant, TenantKind};
use axiam_core::models::user::UserStatus;
use axiam_core::repository::{
    OAuth2ClientRepository, OrganizationRepository, ServiceAccountRepository, TenantRepository,
};
use axiam_db::repository::{
    SurrealOAuth2ClientRepository, SurrealOrganizationRepository, SurrealServiceAccountRepository,
    SurrealTenantRepository,
};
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
    let org = SurrealOrganizationRepository::new(db.clone())
        .create(CreateOrganization {
            name: "Org".into(),
            slug: "org".into(),
            metadata: None,
        })
        .await
        .unwrap();
    let tenant = SurrealTenantRepository::new(db.clone())
        .create(CreateTenant {
            organization_id: org.id,
            kind: TenantKind::Standard,
            name: "Tenant".into(),
            slug: "tenant".into(),
            metadata: None,
        })
        .await
        .unwrap()
        .id;
    let other = Uuid::new_v4();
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
    let ask_as = |tenant, kind, subject: String, client_id: Option<String>, issued_at| {
        let (accounts, clients) = (accounts.clone(), clients.clone());
        async move {
            let principal = TokenPrincipal {
                kind,
                subject: &subject,
                client_id: client_id.as_deref(),
                issued_at,
            };
            machine_may_act(&accounts, &clients, tenant, principal).await
        }
    };
    let now = chrono::Utc::now().timestamp();
    let ask = |tenant, kind, subject| ask_as(tenant, kind, subject, None, now);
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

    // #1112: the client a token was issued through, whoever its subject is.
    let someone = Uuid::new_v4().to_string();
    for (kind, subject) in [(User, someone), (ServiceAccount, sa.clone())] {
        let through = |tenant, client: &str| {
            ask_as(tenant, kind, subject.clone(), Some(client.to_owned()), now)
        };
        assert!(through(tenant, &client.client_id).await.is_ok(), "{kind:?}");
        assert!(refused(through(tenant, "oa_gone").await), "{kind:?}");
        assert!(refused(through(other, &client.client_id).await), "{kind:?}");
    }

    // #1112: a metadata-document client keeps its URL as its id. Deleted and
    // registered again, it does not bring back what the old row was granted.
    let url = "https://app.example.test/client.json";
    let register = async || {
        let input = serde_json::from_value(serde_json::json!({
            "tenant_id": tenant,
            "name": "app",
            "redirect_uris": ["https://app.example.test/cb"],
            "grant_types": ["authorization_code"],
            "scopes": [],
            "managed_by": "cimd",
        }))
        .unwrap();
        let client = clients.upsert_cimd_client(url, input, 10).await.unwrap();
        client.expect("below the limit").id
    };
    let through_document = |at| ask_as(tenant, User, "u".into(), Some(url.into()), at);
    let row = register().await;
    assert!(through_document(now).await.is_ok());
    clients.delete(tenant, row).await.unwrap();
    assert!(refused(through_document(now).await), "deleted");
    register().await;
    assert!(refused(through_document(now - 60).await), "the old row's");
    let fresh = chrono::Utc::now().timestamp();
    assert!(through_document(fresh).await.is_ok(), "the new row's");

    // #1112: a rotation ends the tokens up to and including its second, and a
    // sign-in that waits for the validity gets one that is admitted.
    accounts.rotate_secret(tenant, account.id).await.unwrap();
    let rotated = accounts.get_by_id(tenant, account.id).await.unwrap();
    let second = rotated.tokens_valid_after.expect("set").timestamp();
    let issued_at = |at| ask_as(tenant, ServiceAccount, sa.clone(), None, at);
    for at in [now, second] {
        assert!(refused(issued_at(at).await), "{}", at - second);
    }
    assert!(issued_at(second + 1).await.is_ok());
    await_token_validity(&rotated).await.unwrap();
    let now = chrono::Utc::now().timestamp();
    assert!(issued_at(now).await.is_ok(), "{}", now - second);
    // A replica whose clock is far ahead: refused, not waited for.
    let ahead = axiam_core::models::service_account::ServiceAccount {
        tokens_valid_after: Some(chrono::Utc::now() + chrono::Duration::minutes(5)),
        ..rotated
    };
    assert!(matches!(
        await_token_validity(&ahead).await,
        Err(AxiamError::ServiceUnavailable(_))
    ));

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
