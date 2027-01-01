//! CRUD coverage for repositories that carry no axiam-db-local tests:
//! webhooks, federation config/link, OAuth2 clients, and the email
//! verification / password reset token repos. Uses the in-memory SurrealDB
//! engine — no external services required.

use axiam_core::models::email_verification::CreateEmailVerificationToken;
use axiam_core::models::federation::{
    CreateFederationConfig, CreateFederationLink, FederationProtocol, NativeLoginTrust,
    SubjectMapping, TokenExchangeTrust, UpdateFederationConfig,
};
use axiam_core::models::oauth2_client::AuthnRequestParamsMode;
use axiam_core::models::oauth2_client::{CreateOAuth2Client, UpdateOAuth2Client};
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::password_reset::CreatePasswordResetToken;
use axiam_core::models::service_account::CreateServiceAccount;
use axiam_core::models::tenant::{CreateTenant, TenantKind};
use axiam_core::models::user::CreateUser;
use axiam_core::models::webhook::{CreateWebhook, RetryPolicy, UpdateWebhook};
use axiam_core::repository::{
    EmailVerificationTokenRepository, FederationConfigRepository, FederationLinkRepository,
    OAuth2ClientRepository, OrganizationRepository, Pagination, PasswordResetTokenRepository,
    ServiceAccountRepository, TenantRepository, UserRepository, WebhookRepository,
};
use axiam_db::repository::{
    SurrealEmailVerificationTokenRepository, SurrealFederationConfigRepository,
    SurrealFederationLinkRepository, SurrealOAuth2ClientRepository, SurrealOrganizationRepository,
    SurrealPasswordResetTokenRepository, SurrealServiceAccountRepository, SurrealTenantRepository,
    SurrealUserRepository, SurrealWebhookRepository,
};
use chrono::{Duration, Utc};
use surrealdb::Surreal;
use surrealdb::engine::local::Mem;
use uuid::Uuid;

use axiam_test_support::test_password;

type Db = Surreal<surrealdb::engine::local::Db>;

async fn setup() -> (Db, Uuid, Uuid) {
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
    let tenant = SurrealTenantRepository::new(db.clone())
        .create(CreateTenant {
            organization_id: org.id,
            kind: TenantKind::Standard,
            name: "Tenant".into(),
            slug: "tenant".into(),
            metadata: None,
        })
        .await
        .unwrap();
    (db, org.id, tenant.id)
}

async fn make_user(db: &Db, tenant_id: Uuid) -> Uuid {
    SurrealUserRepository::new(db.clone())
        .create(CreateUser {
            tenant_id,
            username: format!("u{}", Uuid::new_v4().simple()),
            email: format!("{}@example.com", Uuid::new_v4().simple()),
            password: test_password(),
            metadata: None,
        })
        .await
        .unwrap()
        .id
}

// ---------------------------------------------------------------------------
// Webhook
// ---------------------------------------------------------------------------

#[tokio::test]
async fn webhook_crud() {
    let (db, _org, tenant_id) = setup().await;
    let repo = SurrealWebhookRepository::new(db);

    let wh = repo
        .create(CreateWebhook {
            id: None,
            tenant_id,
            url: "https://hooks.example.com/a".into(),
            events: vec!["user.created".into()],
            secret: "enc-secret".into(),
            retry_policy: Some(RetryPolicy::default()),
        })
        .await
        .unwrap();

    let got = repo.get_by_id(tenant_id, wh.id).await.unwrap();
    assert_eq!(got.url, "https://hooks.example.com/a");

    let updated = repo
        .update(
            tenant_id,
            wh.id,
            UpdateWebhook {
                enabled: Some(false),
                events: Some(vec!["user.deleted".into()]),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(!updated.enabled);
    assert_eq!(updated.events, vec!["user.deleted".to_string()]);

    let page = repo.list(tenant_id, Pagination::default()).await.unwrap();
    assert!(page.items.iter().any(|w| w.id == wh.id));

    repo.delete(tenant_id, wh.id).await.unwrap();
    assert!(repo.get_by_id(tenant_id, wh.id).await.is_err());
}

#[tokio::test]
async fn webhook_not_found_branches() {
    let (db, _org, tenant_id) = setup().await;
    let repo = SurrealWebhookRepository::new(db);
    let missing = Uuid::new_v4();

    assert!(repo.get_by_id(tenant_id, missing).await.is_err());
    assert!(
        repo.update(
            tenant_id,
            missing,
            UpdateWebhook {
                enabled: Some(false),
                ..Default::default()
            },
        )
        .await
        .is_err()
    );
    assert!(repo.delete(tenant_id, missing).await.is_err());
}

#[tokio::test]
async fn webhook_get_by_event_filters_enabled_and_event_type() {
    let (db, _org, tenant_id) = setup().await;
    let repo = SurrealWebhookRepository::new(db);

    let matching = repo
        .create(CreateWebhook {
            id: None,
            tenant_id,
            url: "https://hooks.example.com/matching".into(),
            events: vec!["user.created".into(), "user.deleted".into()],
            secret: "s1".into(),
            retry_policy: None,
        })
        .await
        .unwrap();

    let wrong_event = repo
        .create(CreateWebhook {
            id: None,
            tenant_id,
            url: "https://hooks.example.com/wrong-event".into(),
            events: vec!["user.deleted".into()],
            secret: "s2".into(),
            retry_policy: None,
        })
        .await
        .unwrap();
    let _ = wrong_event;

    let disabled = repo
        .create(CreateWebhook {
            id: None,
            tenant_id,
            url: "https://hooks.example.com/disabled".into(),
            events: vec!["user.created".into()],
            secret: "s3".into(),
            retry_policy: None,
        })
        .await
        .unwrap();
    repo.update(
        tenant_id,
        disabled.id,
        UpdateWebhook {
            enabled: Some(false),
            ..Default::default()
        },
    )
    .await
    .unwrap();

    let results = repo.get_by_event(tenant_id, "user.created").await.unwrap();
    assert_eq!(
        results.len(),
        1,
        "only the enabled, matching webhook: {results:?}"
    );
    assert_eq!(results[0].id, matching.id);
}

#[tokio::test]
async fn webhook_update_rotates_secret() {
    let (db, _org, tenant_id) = setup().await;
    let repo = SurrealWebhookRepository::new(db);

    let wh = repo
        .create(CreateWebhook {
            id: None,
            tenant_id,
            url: "https://hooks.example.com/rotate".into(),
            events: vec!["user.created".into()],
            secret: "old-secret".into(),
            retry_policy: None,
        })
        .await
        .unwrap();

    let updated = repo
        .update(
            tenant_id,
            wh.id,
            UpdateWebhook {
                secret: Some("new-secret".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(updated.secret, "new-secret");
}

// ---------------------------------------------------------------------------
// FederationConfig
// ---------------------------------------------------------------------------

/// U-4: an update whose token-exchange block has no `max_lifetime_secs` must
/// store the absent value (`NONE`), not a bound JSON `null`, which the
/// `option<int>` column refuses.
#[tokio::test]
async fn federation_config_update_with_none_options_succeeds() {
    use axiam_core::models::federation::TokenExchangeTrust;

    let (db, _org, tenant_id) = setup().await;
    let repo = SurrealFederationConfigRepository::new(db);

    let cfg = repo
        .create(CreateFederationConfig {
            id: None,
            encrypted_client_secret: None,
            tenant_id,
            provider: "okta".into(),
            protocol: FederationProtocol::OidcConnect,
            metadata_url: Some("https://idp.example.com/.well-known".into()),
            client_id: "cid".into(),
            client_secret: "s".into(),
            attribute_map: None,
            idp_signing_cert_pem: None,
            allowed_algorithms: None,
            native_login: None,
            token_exchange: None,
            provider_kind: None,
            provider_slug: None,
            allow_tenant_inheritance: None,
            scopes: None,
            authorization_endpoint: None,
            token_endpoint: None,
            userinfo_endpoint: None,
            allowed_issuer_tenants: None,
            apple_team_id: None,
            apple_key_id: None,
            require_pkce: None,
            button_icon: None,
            allow_sha1_signatures: None,
            manages_accounts: None,
            idp_metadata_signing_cert_pem: None,
            idp_entity_id: None,
            extra_acs_urls: None,
        })
        .await
        .unwrap();

    // None, then a value, then None again: the clear must work too.
    for lifetime in [None, Some(900), None] {
        let updated = repo
            .update(
                tenant_id,
                cfg.id,
                UpdateFederationConfig {
                    token_exchange: Some(TokenExchangeTrust {
                        max_lifetime_secs: lifetime,
                        ..TokenExchangeTrust::default()
                    }),
                    ..Default::default()
                },
            )
            .await
            .unwrap_or_else(|e| panic!("update with max_lifetime_secs={lifetime:?} failed: {e}"));
        assert_eq!(updated.token_exchange.max_lifetime_secs, lifetime);
    }
}

#[tokio::test]
async fn federation_config_crud_and_backfill() {
    let (db, _org, tenant_id) = setup().await;
    let repo = SurrealFederationConfigRepository::new(db);

    let cfg = repo
        .create(CreateFederationConfig {
            id: None,
            encrypted_client_secret: None,
            tenant_id,
            provider: "okta".into(),
            protocol: FederationProtocol::OidcConnect,
            metadata_url: Some("https://idp.example.com/.well-known".into()),
            client_id: "cid".into(),
            client_secret: "legacy-plain".into(),
            attribute_map: None,
            idp_signing_cert_pem: None,
            allowed_algorithms: Some(vec!["RS256".into()]),
            native_login: None,
            token_exchange: None,
            provider_kind: None,
            provider_slug: None,
            allow_tenant_inheritance: None,
            scopes: None,
            authorization_endpoint: None,
            token_endpoint: None,
            userinfo_endpoint: None,
            allowed_issuer_tenants: None,
            apple_team_id: None,
            apple_key_id: None,
            require_pkce: None,
            button_icon: None,
            allow_sha1_signatures: None,
            manages_accounts: None,
            idp_metadata_signing_cert_pem: None,
            idp_entity_id: None,
            extra_acs_urls: None,
        })
        .await
        .unwrap();

    let got = repo.get_by_id(tenant_id, cfg.id).await.unwrap();
    assert_eq!(got.provider, "okta");

    let updated = repo
        .update(
            tenant_id,
            cfg.id,
            UpdateFederationConfig {
                enabled: Some(false),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(!updated.enabled);

    // legacy-plaintext backfill query surfaces this row.
    let legacy = repo.list_with_legacy_plaintext_secret().await.unwrap();
    assert!(legacy.iter().any(|c| c.id == cfg.id));

    // Persist encrypted secret + clear legacy.
    repo.set_encrypted_secret(tenant_id, cfg.id, Some("nonce".into()), "cipher".into(), 1)
        .await
        .unwrap();
    let after = repo.get_by_id(tenant_id, cfg.id).await.unwrap();
    assert_eq!(after.client_secret_ciphertext.as_deref(), Some("cipher"));

    let page = repo.list(tenant_id, Pagination::default()).await.unwrap();
    assert!(page.items.iter().any(|c| c.id == cfg.id));

    repo.delete(tenant_id, cfg.id).await.unwrap();
    assert!(repo.get_by_id(tenant_id, cfg.id).await.is_err());
}

// ---------------------------------------------------------------------------
// X4 — external token-exchange trust
// ---------------------------------------------------------------------------

/// A provider created without a trust block reads back as
/// `TokenExchangeTrust::default()` — disabled, trusting nothing.
///
/// This is the "no backfill" claim of schema v36 stated as a test: the
/// migration adds columns and nothing rewrites existing rows, so a pre-X4 row
/// must hydrate to today's behaviour rather than to a partially-populated
/// struct. `list_token_exchange_enabled` must also not see it.
#[tokio::test]
async fn a_provider_without_a_trust_block_reads_back_disabled() {
    let (db, _org, tenant_id) = setup().await;
    let repo = SurrealFederationConfigRepository::new(db);

    let cfg = repo
        .create(CreateFederationConfig {
            id: None,
            encrypted_client_secret: None,
            tenant_id,
            provider: "legacy-idp".into(),
            protocol: FederationProtocol::OidcConnect,
            metadata_url: Some("https://idp.example.com/.well-known".into()),
            client_id: "cid".into(),
            client_secret: String::new(),
            attribute_map: None,
            idp_signing_cert_pem: None,
            allowed_algorithms: None,
            native_login: None,
            token_exchange: None,
            provider_kind: None,
            provider_slug: None,
            allow_tenant_inheritance: None,
            scopes: None,
            authorization_endpoint: None,
            token_endpoint: None,
            userinfo_endpoint: None,
            allowed_issuer_tenants: None,
            apple_team_id: None,
            apple_key_id: None,
            require_pkce: None,
            button_icon: None,
            allow_sha1_signatures: None,
            manages_accounts: None,
            idp_metadata_signing_cert_pem: None,
            idp_entity_id: None,
            extra_acs_urls: None,
        })
        .await
        .unwrap();

    let got = repo.get_by_id(tenant_id, cfg.id).await.unwrap();
    assert_eq!(got.token_exchange, TokenExchangeTrust::default());
    assert!(!got.token_exchange.enabled);

    assert!(
        repo.list_token_exchange_enabled(tenant_id)
            .await
            .unwrap()
            .is_empty(),
        "a provider with no trust block must not be a candidate issuer"
    );
}

/// Every field survives a write/read round trip, including the nested scope
/// map — which is stored as a JSON string, so it is the one field a naive
/// column mapping would quietly lose.
#[tokio::test]
async fn a_trust_block_round_trips_through_the_datastore() {
    let (db, _org, tenant_id) = setup().await;
    let repo = SurrealFederationConfigRepository::new(db);

    let mut scope_map = std::collections::BTreeMap::new();
    scope_map.insert(
        "partner.orders.read".to_string(),
        vec!["read:orders".to_string(), "list:orders".to_string()],
    );
    let trust = TokenExchangeTrust {
        enabled: true,
        accepted_audiences: vec!["https://api.example.com".into()],
        subject_mapping: SubjectMapping::JitProvision,
        scope_map,
        max_token_age_secs: 120,
        max_lifetime_secs: Some(600),
        allowed_client_ids: vec!["oa_gateway".into(), "oa_batch".into()],
        single_use: true,
    };

    let cfg = repo
        .create(CreateFederationConfig {
            id: None,
            encrypted_client_secret: None,
            tenant_id,
            provider: "partner".into(),
            protocol: FederationProtocol::OidcConnect,
            metadata_url: Some("https://partner.example/.well-known".into()),
            client_id: "cid".into(),
            client_secret: String::new(),
            attribute_map: None,
            idp_signing_cert_pem: None,
            allowed_algorithms: Some(vec!["RS256".into()]),
            native_login: None,
            token_exchange: Some(trust.clone()),
            provider_kind: None,
            provider_slug: None,
            allow_tenant_inheritance: None,
            scopes: None,
            authorization_endpoint: None,
            token_endpoint: None,
            userinfo_endpoint: None,
            allowed_issuer_tenants: None,
            apple_team_id: None,
            apple_key_id: None,
            require_pkce: None,
            button_icon: None,
            allow_sha1_signatures: None,
            manages_accounts: None,
            idp_metadata_signing_cert_pem: None,
            idp_entity_id: None,
            extra_acs_urls: None,
        })
        .await
        .unwrap();

    assert_eq!(
        repo.get_by_id(tenant_id, cfg.id)
            .await
            .unwrap()
            .token_exchange,
        trust
    );

    // The exchange path's own query must find it, and hydrate it fully —
    // that query uses the narrowed list projection, which is a second place
    // the columns have to be named.
    let candidates = repo.list_token_exchange_enabled(tenant_id).await.unwrap();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].token_exchange, trust);

    // Disabling removes it from the candidate set. Wholesale replacement, so
    // the rest of the block travels with the flag.
    repo.update(
        tenant_id,
        cfg.id,
        UpdateFederationConfig {
            token_exchange: Some(TokenExchangeTrust {
                enabled: false,
                ..trust.clone()
            }),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(
        repo.list_token_exchange_enabled(tenant_id)
            .await
            .unwrap()
            .is_empty()
    );
    let after = repo.get_by_id(tenant_id, cfg.id).await.unwrap();
    assert_eq!(
        after.token_exchange.accepted_audiences,
        trust.accepted_audiences
    );
    assert_eq!(after.token_exchange.scope_map, trust.scope_map);
}

/// A SAML row is never a candidate, whatever its columns say. It has no issuer
/// to match and no JWKS to verify against, so the predicate lives in the query
/// rather than in every caller.
#[tokio::test]
async fn a_saml_provider_is_never_a_token_exchange_candidate() {
    let (db, _org, tenant_id) = setup().await;
    let repo = SurrealFederationConfigRepository::new(db);

    repo.create(CreateFederationConfig {
        id: None,
        encrypted_client_secret: None,
        tenant_id,
        provider: "saml-idp".into(),
        protocol: FederationProtocol::Saml,
        metadata_url: Some("https://saml.example/metadata".into()),
        client_id: "cid".into(),
        client_secret: String::new(),
        attribute_map: None,
        idp_signing_cert_pem: None,
        allowed_algorithms: None,
        native_login: None,
        token_exchange: Some(TokenExchangeTrust {
            enabled: true,
            accepted_audiences: vec!["https://api.example.com".into()],
            ..TokenExchangeTrust::default()
        }),
        provider_kind: None,
        provider_slug: None,
        allow_tenant_inheritance: None,
        scopes: None,
        authorization_endpoint: None,
        token_endpoint: None,
        userinfo_endpoint: None,
        allowed_issuer_tenants: None,
        apple_team_id: None,
        apple_key_id: None,
        require_pkce: None,
        button_icon: None,
        allow_sha1_signatures: None,
        manages_accounts: None,
        idp_metadata_signing_cert_pem: None,
        idp_entity_id: None,
        extra_acs_urls: None,
    })
    .await
    .unwrap();

    assert!(
        repo.list_token_exchange_enabled(tenant_id)
            .await
            .unwrap()
            .is_empty()
    );
}

/// A provider that is globally disabled is not a candidate either. `enabled`
/// and `token_exchange.enabled` are different statements — "this provider is
/// live at all" and "…and its tokens may be exchanged" — and both must hold.
#[tokio::test]
async fn a_globally_disabled_provider_is_not_a_candidate() {
    let (db, _org, tenant_id) = setup().await;
    let repo = SurrealFederationConfigRepository::new(db);

    let cfg = repo
        .create(CreateFederationConfig {
            id: None,
            encrypted_client_secret: None,
            tenant_id,
            provider: "paused".into(),
            protocol: FederationProtocol::OidcConnect,
            metadata_url: Some("https://paused.example/.well-known".into()),
            client_id: "cid".into(),
            client_secret: String::new(),
            attribute_map: None,
            idp_signing_cert_pem: None,
            allowed_algorithms: None,
            native_login: None,
            token_exchange: Some(TokenExchangeTrust {
                enabled: true,
                accepted_audiences: vec!["https://api.example.com".into()],
                ..TokenExchangeTrust::default()
            }),
            provider_kind: None,
            provider_slug: None,
            allow_tenant_inheritance: None,
            scopes: None,
            authorization_endpoint: None,
            token_endpoint: None,
            userinfo_endpoint: None,
            allowed_issuer_tenants: None,
            apple_team_id: None,
            apple_key_id: None,
            require_pkce: None,
            button_icon: None,
            allow_sha1_signatures: None,
            manages_accounts: None,
            idp_metadata_signing_cert_pem: None,
            idp_entity_id: None,
            extra_acs_urls: None,
        })
        .await
        .unwrap();
    assert_eq!(
        repo.list_token_exchange_enabled(tenant_id)
            .await
            .unwrap()
            .len(),
        1
    );

    repo.update(
        tenant_id,
        cfg.id,
        UpdateFederationConfig {
            enabled: Some(false),
            ..Default::default()
        },
    )
    .await
    .unwrap();

    assert!(
        repo.list_token_exchange_enabled(tenant_id)
            .await
            .unwrap()
            .is_empty()
    );
}

/// An OIDC provider config with an optional native sign-in block; every other
/// field at its omitted value.
fn oidc_config_with_native_login(
    tenant_id: Uuid,
    provider: &str,
    native_login: Option<NativeLoginTrust>,
) -> CreateFederationConfig {
    CreateFederationConfig {
        id: None,
        encrypted_client_secret: None,
        tenant_id,
        provider: provider.into(),
        protocol: FederationProtocol::OidcConnect,
        metadata_url: Some("https://idp.example/.well-known/openid-configuration".into()),
        client_id: "web-client".into(),
        client_secret: String::new(),
        attribute_map: None,
        idp_signing_cert_pem: None,
        allowed_algorithms: None,
        native_login,
        token_exchange: None,
        provider_kind: None,
        provider_slug: None,
        allow_tenant_inheritance: None,
        scopes: None,
        authorization_endpoint: None,
        token_endpoint: None,
        userinfo_endpoint: None,
        allowed_issuer_tenants: None,
        apple_team_id: None,
        apple_key_id: None,
        require_pkce: None,
        button_icon: None,
        allow_sha1_signatures: None,
        manages_accounts: None,
        idp_metadata_signing_cert_pem: None,
        idp_entity_id: None,
        extra_acs_urls: None,
    }
}

/// G-A (#816): every field of the native sign-in block survives a write and
/// a read, through the full projection (`get_by_id`) and both narrowed ones
/// (`list`, `list_all`) — each names the columns separately, so each is a
/// place one could be forgotten.
#[tokio::test]
async fn a_native_login_block_round_trips_through_the_datastore() {
    let (db, _org, tenant_id) = setup().await;
    let repo = SurrealFederationConfigRepository::new(db);

    let block = NativeLoginTrust {
        enabled: true,
        client_ids: vec![
            "com.example.app".to_string(),
            "123-abc.apps.googleusercontent.com".to_string(),
        ],
        max_token_age_secs: 120,
    };
    let cfg = repo
        .create(oidc_config_with_native_login(
            tenant_id,
            "google",
            Some(block.clone()),
        ))
        .await
        .unwrap();
    assert_eq!(cfg.native_login, block, "create returns what it stored");
    assert_eq!(
        repo.get_by_id(tenant_id, cfg.id)
            .await
            .unwrap()
            .native_login,
        block
    );
    let page = repo.list(tenant_id, Pagination::default()).await.unwrap();
    assert_eq!(page.items[0].native_login, block);
    let all = repo.list_all(tenant_id).await.unwrap();
    assert_eq!(all[0].native_login, block);
    // Independent of the X4 block: setting one leaves the other at its default.
    assert_eq!(all[0].token_exchange, TokenExchangeTrust::default());
}

/// An omitted block is stored as the disabled default, and an update that
/// does not name the block leaves it as it was.
#[tokio::test]
async fn an_omitted_native_login_block_is_disabled_and_an_unrelated_update_keeps_it() {
    let (db, _org, tenant_id) = setup().await;
    let repo = SurrealFederationConfigRepository::new(db);

    let plain = repo
        .create(oidc_config_with_native_login(tenant_id, "plain", None))
        .await
        .unwrap();
    assert_eq!(plain.native_login, NativeLoginTrust::default());

    let block = NativeLoginTrust {
        enabled: true,
        client_ids: vec!["com.example.app".to_string()],
        max_token_age_secs: 300,
    };
    let cfg = repo
        .create(oidc_config_with_native_login(
            tenant_id,
            "with-block",
            Some(block.clone()),
        ))
        .await
        .unwrap();
    let after = repo
        .update(
            tenant_id,
            cfg.id,
            UpdateFederationConfig {
                provider: Some("renamed".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(after.provider, "renamed");
    assert_eq!(after.native_login, block);
}

/// The update replaces the block wholesale: a client ID absent from the new
/// block is gone, not merged back in.
#[tokio::test]
async fn a_native_login_update_replaces_the_block_wholesale() {
    let (db, _org, tenant_id) = setup().await;
    let repo = SurrealFederationConfigRepository::new(db);

    let cfg = repo
        .create(oidc_config_with_native_login(
            tenant_id,
            "google",
            Some(NativeLoginTrust {
                enabled: true,
                client_ids: vec![
                    "com.example.old".to_string(),
                    "com.example.keep".to_string(),
                ],
                max_token_age_secs: 600,
            }),
        ))
        .await
        .unwrap();

    let replacement = NativeLoginTrust {
        enabled: false,
        client_ids: vec!["com.example.keep".to_string()],
        max_token_age_secs: 300,
    };
    let after = repo
        .update(
            tenant_id,
            cfg.id,
            UpdateFederationConfig {
                native_login: Some(replacement.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(after.native_login, replacement);
    assert_eq!(
        repo.get_by_id(tenant_id, cfg.id)
            .await
            .unwrap()
            .native_login,
        replacement
    );
}

/// A row written before schema v111 carries none of the three columns. It
/// must read back as the disabled default — through every projection — and
/// never as a block that accepts anything.
#[tokio::test]
async fn a_pre_v111_row_reads_native_login_as_disabled() {
    let (db, _org, tenant_id) = setup().await;
    let repo = SurrealFederationConfigRepository::new(db.clone());

    let cfg = repo
        .create(oidc_config_with_native_login(
            tenant_id,
            "legacy",
            Some(NativeLoginTrust {
                enabled: true,
                client_ids: vec!["com.example.app".to_string()],
                max_token_age_secs: 60,
            }),
        ))
        .await
        .unwrap();
    // Strip the columns back to the state a pre-v111 writer left them in.
    db.query(
        "UPDATE type::record('federation_config', $id) SET \
         native_login_enabled = NONE, \
         native_login_client_ids = NONE, \
         native_login_max_token_age_secs = NONE",
    )
    .bind(("id", cfg.id.to_string()))
    .await
    .unwrap()
    .check()
    .unwrap();

    let read = repo.get_by_id(tenant_id, cfg.id).await.unwrap();
    assert_eq!(read.native_login, NativeLoginTrust::default());
    assert!(!read.native_login.enabled);
    let page = repo.list(tenant_id, Pagination::default()).await.unwrap();
    assert_eq!(page.items[0].native_login, NativeLoginTrust::default());
    let all = repo.list_all(tenant_id).await.unwrap();
    assert_eq!(all[0].native_login, NativeLoginTrust::default());
}

/// T-65: a new provider has a callback URL of its own, in every projection. A
/// row without the column, which an older release wrote, uses the shared one.
#[tokio::test]
async fn a_new_provider_has_its_own_callback_url_and_an_old_row_the_shared_one() {
    use axiam_core::models::federation::CallbackUrlMode;
    let (db, _org, tenant_id) = setup().await;
    let repo = SurrealFederationConfigRepository::new(db.clone());
    let input = oidc_config_with_native_login(tenant_id, "okta", None);
    let id = repo.create(input).await.unwrap().id;
    let modes = async || {
        let one = repo.get_by_id(tenant_id, id).await.unwrap();
        let page = repo.list(tenant_id, Pagination::default()).await.unwrap();
        let all = repo.list_all(tenant_id).await.unwrap();
        [&one, &page.items[0], &all[0]].map(|c| c.callback_url_mode)
    };
    assert_eq!(modes().await, [CallbackUrlMode::Own; 3]);
    for (stored, read) in [
        ("NONE", CallbackUrlMode::Shared),
        ("'unheard-of'", CallbackUrlMode::Own),
    ] {
        db.query(format!(
            "UPDATE federation_config SET callback_url_mode = {stored}"
        ))
        .await
        .unwrap()
        .check()
        .unwrap();
        assert_eq!(modes().await, [read; 3], "{stored}");
    }
    for mode in [CallbackUrlMode::Shared, CallbackUrlMode::Moved] {
        let change = UpdateFederationConfig {
            callback_url_mode: Some(mode),
            ..Default::default()
        };
        repo.update(tenant_id, id, change).await.unwrap();
        assert_eq!(modes().await, [mode; 3]);
    }
}

/// Tenant isolation: another tenant can neither read nor overwrite the block.
#[tokio::test]
async fn a_native_login_block_is_invisible_and_immutable_from_another_tenant() {
    let (db, org_id, tenant_id) = setup().await;
    let other = SurrealTenantRepository::new(db.clone())
        .create(CreateTenant {
            organization_id: org_id,
            kind: TenantKind::Standard,
            name: "Other".into(),
            slug: "other".into(),
            metadata: None,
        })
        .await
        .unwrap();
    let repo = SurrealFederationConfigRepository::new(db);
    let block = NativeLoginTrust {
        enabled: true,
        client_ids: vec!["com.example.app".to_string()],
        max_token_age_secs: 300,
    };
    let cfg = repo
        .create(oidc_config_with_native_login(
            tenant_id,
            "google",
            Some(block.clone()),
        ))
        .await
        .unwrap();

    assert!(repo.get_by_id(other.id, cfg.id).await.is_err());
    assert!(
        repo.update(
            other.id,
            cfg.id,
            UpdateFederationConfig {
                native_login: Some(NativeLoginTrust::default()),
                ..Default::default()
            },
        )
        .await
        .is_err()
    );
    assert!(repo.list_all(other.id).await.unwrap().is_empty());
    assert_eq!(
        repo.get_by_id(tenant_id, cfg.id)
            .await
            .unwrap()
            .native_login,
        block,
        "the owning tenant's block is untouched"
    );
}

#[tokio::test]
async fn federation_config_not_found_branches() {
    let (db, _org, tenant_id) = setup().await;
    let repo = SurrealFederationConfigRepository::new(db);
    let missing = Uuid::new_v4();

    assert!(repo.get_by_id(tenant_id, missing).await.is_err());
    assert!(
        repo.update(
            tenant_id,
            missing,
            UpdateFederationConfig {
                enabled: Some(false),
                ..Default::default()
            },
        )
        .await
        .is_err()
    );
    assert!(repo.delete(tenant_id, missing).await.is_err());
}

#[tokio::test]
async fn federation_config_list_excludes_secret_columns() {
    let (db, _org, tenant_id) = setup().await;
    let repo = SurrealFederationConfigRepository::new(db);

    repo.create(CreateFederationConfig {
        id: None,
        encrypted_client_secret: None,
        tenant_id,
        provider: "generic".into(),
        protocol: FederationProtocol::OidcConnect,
        metadata_url: None,
        client_id: "cid".into(),
        client_secret: "super-secret-plaintext".into(),
        attribute_map: None,
        idp_signing_cert_pem: None,
        allowed_algorithms: None,
        native_login: None,
        token_exchange: None,
        provider_kind: None,
        provider_slug: None,
        allow_tenant_inheritance: None,
        scopes: None,
        authorization_endpoint: None,
        token_endpoint: None,
        userinfo_endpoint: None,
        allowed_issuer_tenants: None,
        apple_team_id: None,
        apple_key_id: None,
        require_pkce: None,
        button_icon: None,
        allow_sha1_signatures: None,
        manages_accounts: None,
        idp_metadata_signing_cert_pem: None,
        idp_entity_id: None,
        extra_acs_urls: None,
    })
    .await
    .unwrap();

    let page = repo.list(tenant_id, Pagination::default()).await.unwrap();
    assert_eq!(page.items.len(), 1);
    assert_eq!(
        page.items[0].client_secret, "",
        "list() must never hydrate the plaintext secret (SECHRD-09/D-06)"
    );
    assert!(page.items[0].client_secret_ciphertext.is_none());
}

#[tokio::test]
async fn federation_config_legacy_plaintext_excludes_encrypted_rows() {
    let (db, _org, tenant_id) = setup().await;
    let repo = SurrealFederationConfigRepository::new(db);

    let legacy = repo
        .create(CreateFederationConfig {
            id: None,
            encrypted_client_secret: None,
            tenant_id,
            provider: "legacy".into(),
            protocol: FederationProtocol::OidcConnect,
            metadata_url: None,
            client_id: "cid-legacy".into(),
            client_secret: "plain".into(),
            attribute_map: None,
            idp_signing_cert_pem: None,
            allowed_algorithms: None,
            native_login: None,
            token_exchange: None,
            provider_kind: None,
            provider_slug: None,
            allow_tenant_inheritance: None,
            scopes: None,
            authorization_endpoint: None,
            token_endpoint: None,
            userinfo_endpoint: None,
            allowed_issuer_tenants: None,
            apple_team_id: None,
            apple_key_id: None,
            require_pkce: None,
            button_icon: None,
            allow_sha1_signatures: None,
            manages_accounts: None,
            idp_metadata_signing_cert_pem: None,
            idp_entity_id: None,
            extra_acs_urls: None,
        })
        .await
        .unwrap();

    let encrypted = repo
        .create(CreateFederationConfig {
            id: None,
            encrypted_client_secret: None,
            tenant_id,
            provider: "encrypted".into(),
            protocol: FederationProtocol::OidcConnect,
            metadata_url: None,
            client_id: "cid-encrypted".into(),
            client_secret: "plain2".into(),
            attribute_map: None,
            idp_signing_cert_pem: None,
            allowed_algorithms: None,
            native_login: None,
            token_exchange: None,
            provider_kind: None,
            provider_slug: None,
            allow_tenant_inheritance: None,
            scopes: None,
            authorization_endpoint: None,
            token_endpoint: None,
            userinfo_endpoint: None,
            allowed_issuer_tenants: None,
            apple_team_id: None,
            apple_key_id: None,
            require_pkce: None,
            button_icon: None,
            allow_sha1_signatures: None,
            manages_accounts: None,
            idp_metadata_signing_cert_pem: None,
            idp_entity_id: None,
            extra_acs_urls: None,
        })
        .await
        .unwrap();
    repo.set_encrypted_secret(
        tenant_id,
        encrypted.id,
        Some("nonce".into()),
        "cipher".into(),
        1,
    )
    .await
    .unwrap();

    let pending = repo.list_with_legacy_plaintext_secret().await.unwrap();
    assert!(pending.iter().any(|c| c.id == legacy.id));
    assert!(
        !pending.iter().any(|c| c.id == encrypted.id),
        "an already-encrypted row must not be reported as legacy plaintext"
    );
}

// ---------------------------------------------------------------------------
// FederationLink
// ---------------------------------------------------------------------------

#[tokio::test]
async fn federation_link_create_and_lookup() {
    let (db, _org, tenant_id) = setup().await;
    let user_id = make_user(&db, tenant_id).await;
    let cfg_id = Uuid::new_v4();
    let repo = SurrealFederationLinkRepository::new(db);

    let link = repo
        .create(CreateFederationLink {
            tenant_id,
            user_id,
            federation_config_id: cfg_id,
            external_subject: "ext-sub-123".into(),
            external_email: Some("ext@example.com".into()),
        })
        .await
        .unwrap();
    assert_eq!(link.user_id, user_id);

    let by_subject = repo
        .get_by_external_subject(tenant_id, cfg_id, "ext-sub-123")
        .await
        .unwrap();
    assert_eq!(by_subject.id, link.id);

    let by_user = repo.get_by_user_id(tenant_id, user_id).await.unwrap();
    assert!(by_user.iter().any(|l| l.id == link.id));

    // Unknown subject → not found.
    assert!(
        repo.get_by_external_subject(tenant_id, cfg_id, "nope")
            .await
            .is_err()
    );
}

// ---------------------------------------------------------------------------
// OAuth2Client
// ---------------------------------------------------------------------------

#[tokio::test]
async fn oauth2_client_crud() {
    let (db, _org, tenant_id) = setup().await;
    let repo = SurrealOAuth2ClientRepository::new(db);

    let (client, secret) = repo
        .create(CreateOAuth2Client {
            tenant_id,
            name: "My App".into(),
            redirect_uris: vec!["https://app.example.com/cb".into()],
            grant_types: vec!["authorization_code".into()],
            scopes: vec!["openid".into()],
            post_logout_redirect_uris: Vec::new(),
            backchannel_logout_uri: None,
            require_par: false,
            profile: axiam_core::models::oauth2_client::ClientProfile::Standard,
            token_endpoint_auth_method:
                axiam_core::models::oauth2_client::ClientAuthMethod::ClientSecretPost,
            tls_client_auth_subject_dn: None,
            tls_client_auth_san_dns: None,
            tls_client_auth_san_uri: None,
            self_signed_tls_client_auth_thumbprints: vec![],
            tls_client_certificate_bound_access_tokens: false,
            jwks: None,
            jwks_uri: None,
            dpop_bound_access_tokens: false,
            dpop_require_nonce: false,
            authn_request_params: AuthnRequestParamsMode::Ignore,
            browser_sso: false,
            allowed_resources: Vec::new(),
            managed_by: axiam_core::models::oauth2_client::ManagedBy::Admin,
            registered_with_initial_access_token: false,
            ciba: Default::default(),
            default_idp: None,
            id_token_signed_response_alg: None,
        })
        .await
        .unwrap();
    assert!(!secret.is_empty());

    let by_id = repo.get_by_id(tenant_id, client.id).await.unwrap();
    assert_eq!(by_id.name, "My App");

    let by_client_id = repo
        .get_by_client_id(tenant_id, &client.client_id)
        .await
        .unwrap();
    assert_eq!(by_client_id.id, client.id);

    let updated = repo
        .update(
            tenant_id,
            client.id,
            UpdateOAuth2Client {
                name: Some("Renamed".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(updated.name, "Renamed");

    let page = repo.list(tenant_id, Pagination::default()).await.unwrap();
    assert!(page.items.iter().any(|c| c.id == client.id));

    repo.delete(tenant_id, client.id).await.unwrap();
    assert!(repo.get_by_id(tenant_id, client.id).await.is_err());
}

/// OBS-1 — the lazy migration of a legacy `client_secret_hash`, exercised
/// against a real SurrealDB instance rather than a mock.
///
/// A pre-OBS-1 row is planted by writing the unsalted SHA-256 digest directly,
/// because the repository can no longer produce one.
#[tokio::test]
async fn oauth2_client_secret_hash_is_upgraded_with_a_compare_and_swap() {
    use axiam_db::client_secret::{self, ClientSecretVerdict, V2_PREFIX};

    let (db, _org, tenant_id) = setup().await;
    let repo = SurrealOAuth2ClientRepository::new(db.clone());
    let hasher = client_secret::global().unwrap();

    let (client, secret) = repo
        .create(CreateOAuth2Client {
            tenant_id,
            name: "Legacy App".into(),
            redirect_uris: vec!["https://app.example.com/cb".into()],
            grant_types: vec!["client_credentials".into()],
            scopes: vec!["openid".into()],
            post_logout_redirect_uris: Vec::new(),
            backchannel_logout_uri: None,
            require_par: false,
            profile: axiam_core::models::oauth2_client::ClientProfile::Standard,
            token_endpoint_auth_method:
                axiam_core::models::oauth2_client::ClientAuthMethod::ClientSecretPost,
            tls_client_auth_subject_dn: None,
            tls_client_auth_san_dns: None,
            tls_client_auth_san_uri: None,
            self_signed_tls_client_auth_thumbprints: vec![],
            tls_client_certificate_bound_access_tokens: false,
            jwks: None,
            jwks_uri: None,
            dpop_bound_access_tokens: false,
            dpop_require_nonce: false,
            authn_request_params: AuthnRequestParamsMode::Ignore,
            browser_sso: false,
            allowed_resources: Vec::new(),
            managed_by: axiam_core::models::oauth2_client::ManagedBy::Admin,
            registered_with_initial_access_token: false,
            ciba: Default::default(),
            default_idp: None,
            id_token_signed_response_alg: None,
        })
        .await
        .unwrap();

    // A newly created client is already in the current scheme.
    assert!(client.client_secret_hash.starts_with(V2_PREFIX));

    // Plant the pre-OBS-1 representation of the same secret.
    let legacy = {
        use sha2::{Digest, Sha256};
        hex::encode(Sha256::digest(secret.as_bytes()))
    };
    db.query("UPDATE oauth2_client SET client_secret_hash = $h WHERE client_id = $c")
        .bind(("h", legacy.clone()))
        .bind(("c", client.client_id.clone()))
        .await
        .unwrap();

    let stored = repo
        .get_by_client_id(tenant_id, &client.client_id)
        .await
        .unwrap();
    assert_eq!(stored.client_secret_hash, legacy);

    // The legacy row still verifies, and asks to be upgraded.
    let upgraded_hash = match hasher.verify(&secret, &stored.client_secret_hash) {
        ClientSecretVerdict::MatchNeedsUpgrade { upgraded_hash } => upgraded_hash,
        other => panic!("expected MatchNeedsUpgrade, got {other:?}"),
    };

    assert!(
        repo.upgrade_client_secret_hash(tenant_id, &client.client_id, &legacy, &upgraded_hash,)
            .await
            .unwrap(),
        "the compare-and-swap must match the row it read"
    );

    let migrated = repo
        .get_by_client_id(tenant_id, &client.client_id)
        .await
        .unwrap();
    assert_eq!(migrated.client_secret_hash, upgraded_hash);
    assert!(migrated.client_secret_hash.starts_with(V2_PREFIX));
    assert_eq!(
        hasher.verify(&secret, &migrated.client_secret_hash),
        ClientSecretVerdict::Match,
        "the migrated row verifies with no further upgrade"
    );

    // Replaying the same upgrade (as a racing request would) is a no-op: the
    // CAS no longer matches, so nothing is written and `false` is returned.
    assert!(
        !repo
            .upgrade_client_secret_hash(tenant_id, &client.client_id, &legacy, &upgraded_hash)
            .await
            .unwrap(),
        "a stale compare-and-swap must not clobber the row"
    );

    // A rotation racing the upgrade must win: with a different current hash,
    // the CAS fails and the rotated secret survives.
    let rotated = hasher.hash("some-rotated-secret");
    db.query("UPDATE oauth2_client SET client_secret_hash = $h WHERE client_id = $c")
        .bind(("h", rotated.clone()))
        .bind(("c", client.client_id.clone()))
        .await
        .unwrap();
    assert!(
        !repo
            .upgrade_client_secret_hash(tenant_id, &client.client_id, &legacy, &upgraded_hash)
            .await
            .unwrap()
    );
    let after = repo
        .get_by_client_id(tenant_id, &client.client_id)
        .await
        .unwrap();
    assert_eq!(
        after.client_secret_hash, rotated,
        "a concurrent rotation must never be clobbered by a late migration"
    );

    // Tenant scoping: another tenant cannot drive the migration.
    assert!(
        !repo
            .upgrade_client_secret_hash(
                Uuid::new_v4(),
                &client.client_id,
                &rotated,
                &hasher.hash("attacker"),
            )
            .await
            .unwrap()
    );
}

// ---------------------------------------------------------------------------
// Email verification tokens
// ---------------------------------------------------------------------------

#[tokio::test]
async fn email_verification_token_lifecycle() {
    let (db, _org, tenant_id) = setup().await;
    let user_id = make_user(&db, tenant_id).await;
    let repo = SurrealEmailVerificationTokenRepository::new(db);

    let hash = "verify-hash-abc";
    repo.create(CreateEmailVerificationToken {
        tenant_id,
        user_id,
        token_hash: hash.into(),
        email: "bound@example.com".into(),
        expires_at: Utc::now() + Duration::hours(24),
    })
    .await
    .unwrap();

    let got = repo.get_by_token_hash(tenant_id, hash).await.unwrap();
    assert_eq!(got.user_id, user_id);
    assert_eq!(got.email.as_deref(), Some("bound@example.com"));

    let consumed = repo.consume(tenant_id, hash).await.unwrap();
    assert_eq!(consumed.user_id, user_id);

    // Second consume → error (already consumed).
    assert!(repo.consume(tenant_id, hash).await.is_err());
}

#[tokio::test]
async fn email_verification_token_expired_is_not_returned() {
    let (db, _org, tenant_id) = setup().await;
    let user_id = make_user(&db, tenant_id).await;
    let repo = SurrealEmailVerificationTokenRepository::new(db);

    repo.create(CreateEmailVerificationToken {
        tenant_id,
        user_id,
        token_hash: "expired".into(),
        email: "bound@example.com".into(),
        expires_at: Utc::now() - Duration::hours(1),
    })
    .await
    .unwrap();
    assert!(repo.get_by_token_hash(tenant_id, "expired").await.is_err());
}

// ---------------------------------------------------------------------------
// Password reset tokens
// ---------------------------------------------------------------------------

#[tokio::test]
async fn password_reset_token_lifecycle() {
    let (db, _org, tenant_id) = setup().await;
    let user_id = make_user(&db, tenant_id).await;
    let repo = SurrealPasswordResetTokenRepository::new(db);

    let hash = "reset-hash-xyz";
    repo.create(CreatePasswordResetToken {
        tenant_id,
        user_id,
        token_hash: hash.into(),
        expires_at: Utc::now() + Duration::hours(1),
    })
    .await
    .unwrap();

    let got = repo.get_by_token_hash(tenant_id, hash).await.unwrap();
    assert_eq!(got.user_id, user_id);

    repo.consume(tenant_id, hash).await.unwrap();
    assert!(repo.consume(tenant_id, hash).await.is_err());
}

// ---------------------------------------------------------------------------
// Service-account client-secret migration (§13.4 observation 4)
// ---------------------------------------------------------------------------

/// Service accounts write the current hash scheme on create/rotate, but had no
/// `upgrade_client_secret_hash`, so an existing row never migrated no matter how
/// often it authenticated. The consequence was structural: the v1 arm of the
/// verifier could not be retired on the strength of "no v1 `oauth2_client` rows
/// remain", because the `service_account` table was silently accumulating rows
/// the migration never reached.
#[tokio::test]
async fn service_account_client_secret_hash_migrates_with_a_compare_and_swap() {
    use axiam_db::client_secret::{self, ClientSecretVerdict, V2_PREFIX};

    let (db, _org, tenant_id) = setup().await;
    let repo = SurrealServiceAccountRepository::new(db.clone());
    let hasher = client_secret::global().unwrap();

    let (sa, secret) = repo
        .create(CreateServiceAccount {
            tenant_id,
            name: "svc-migrating".into(),
            description: None,
        })
        .await
        .unwrap();

    // Force the row back to a legacy (v1) hash, as a pre-OBS-1 deployment holds.
    let legacy = {
        use sha2::{Digest, Sha256};
        hex::encode(Sha256::digest(secret.as_bytes()))
    };
    db.query("UPDATE service_account SET client_secret_hash = $h WHERE client_id = $c")
        .bind(("h", legacy.clone()))
        .bind(("c", sa.client_id.clone()))
        .await
        .unwrap();

    let stored = repo
        .get_by_client_id(tenant_id, &sa.client_id)
        .await
        .unwrap();
    assert_eq!(stored.client_secret_hash, legacy);

    let upgraded_hash = match hasher.verify(&secret, &stored.client_secret_hash) {
        ClientSecretVerdict::MatchNeedsUpgrade { upgraded_hash } => upgraded_hash,
        other => panic!("expected MatchNeedsUpgrade, got {other:?}"),
    };

    assert!(
        repo.upgrade_client_secret_hash(tenant_id, &sa.client_id, &legacy, &upgraded_hash)
            .await
            .unwrap(),
        "the compare-and-swap must match the row it read"
    );

    let migrated = repo
        .get_by_client_id(tenant_id, &sa.client_id)
        .await
        .unwrap();
    assert!(migrated.client_secret_hash.starts_with(V2_PREFIX));
    assert_eq!(
        hasher.verify(&secret, &migrated.client_secret_hash),
        ClientSecretVerdict::Match,
        "the migrated row verifies with no further upgrade"
    );

    // A replayed upgrade (as a racing request would issue) is a no-op.
    assert!(
        !repo
            .upgrade_client_secret_hash(tenant_id, &sa.client_id, &legacy, &upgraded_hash)
            .await
            .unwrap(),
        "a stale compare-and-swap must not clobber the row"
    );

    // A rotation racing the upgrade must win — otherwise a late migration would
    // silently resurrect the previous secret.
    let rotated_secret = repo.rotate_secret(tenant_id, sa.id).await.unwrap();
    assert!(
        !repo
            .upgrade_client_secret_hash(tenant_id, &sa.client_id, &legacy, &upgraded_hash)
            .await
            .unwrap()
    );
    let after = repo
        .get_by_client_id(tenant_id, &sa.client_id)
        .await
        .unwrap();
    assert_eq!(
        hasher.verify(&rotated_secret, &after.client_secret_hash),
        ClientSecretVerdict::Match,
        "a concurrent rotation must never be clobbered by a late migration"
    );

    // Tenant scoping: `client_id` alone must not be enough. Another tenant
    // cannot drive a rewrite of this row's stored hash.
    assert!(
        !repo
            .upgrade_client_secret_hash(
                Uuid::new_v4(),
                &sa.client_id,
                &after.client_secret_hash,
                &hasher.hash("attacker"),
            )
            .await
            .unwrap()
    );
}

/// §15.2 — service-account legacy hashes must be *countable*.
///
/// They cannot migrate on their own: `upgrade_client_secret_hash` only fires on
/// a successful verification, and nothing in the running server verifies a
/// service-account secret. So the only honest answers are (a) make the backlog
/// visible, and (b) name rotation as the migration route. This pins both.
#[tokio::test]
async fn legacy_service_account_hashes_are_countable_and_clear_on_rotation() {
    use axiam_db::client_secret::V2_PREFIX;

    let (db, _org, tenant_id) = setup().await;
    let repo = SurrealServiceAccountRepository::new(db.clone());

    let (a, _) = repo
        .create(CreateServiceAccount {
            tenant_id,
            name: "legacy-a".into(),
            description: None,
        })
        .await
        .unwrap();
    let (b, secret_b) = repo
        .create(CreateServiceAccount {
            tenant_id,
            name: "current-b".into(),
            description: None,
        })
        .await
        .unwrap();

    // Freshly created rows are already current.
    assert_eq!(repo.count_legacy_secret_hashes(None).await.unwrap(), 0);
    assert!(b.client_secret_hash.starts_with(V2_PREFIX));

    // Plant a pre-OBS-1 row, as a deployment upgraded from an older release has.
    let legacy = {
        use sha2::{Digest, Sha256};
        hex::encode(Sha256::digest(b"whatever"))
    };
    db.query("UPDATE service_account SET client_secret_hash = $h WHERE client_id = $c")
        .bind(("h", legacy))
        .bind(("c", a.client_id.clone()))
        .await
        .unwrap();

    assert_eq!(
        repo.count_legacy_secret_hashes(None).await.unwrap(),
        1,
        "the backlog must be visible — otherwise 'can the v1 arm be retired?' is unanswerable"
    );
    assert_eq!(
        repo.count_legacy_secret_hashes(Some(tenant_id))
            .await
            .unwrap(),
        1,
        "tenant scoping must narrow, not miss"
    );
    assert_eq!(
        repo.count_legacy_secret_hashes(Some(Uuid::new_v4()))
            .await
            .unwrap(),
        0,
        "another tenant's backlog must not be reported as this tenant's"
    );

    // Rotation is the migration route, since lazy upgrade can never fire here.
    let rotated = repo.rotate_secret(tenant_id, a.id).await.unwrap();
    assert_ne!(rotated, secret_b);
    assert_eq!(
        repo.count_legacy_secret_hashes(None).await.unwrap(),
        0,
        "rotating a legacy service account must clear it from the backlog"
    );
}

/// LINK-MANAGED — the person's writes are conditional on the account not being
/// managed at the moment of the write; provisioning's and the administrator's
/// are not.
#[tokio::test]
async fn a_managed_accounts_links_are_not_written_by_the_person() {
    let (db, _, tenant) = setup().await;
    let repo = SurrealFederationLinkRepository::new(db.clone());
    let user = Uuid::new_v4();
    let (corp, other) = (Uuid::new_v4(), Uuid::new_v4());
    let link = |config: Uuid, subject: &str| CreateFederationLink {
        tenant_id: tenant,
        user_id: user,
        federation_config_id: config,
        external_subject: subject.into(),
        external_email: None,
    };
    for (id, manages) in [(corp, "true"), (other, "NONE")] {
        db.query(format!(
            "CREATE type::record('federation_config', $id) SET tenant_id = 'elsewhere', \
             provider = 'p', protocol = 'OidcConnect', client_id = 'c', client_secret = '', \
             enabled = false, manages_accounts = {manages}"
        ))
        .bind(("id", id.to_string()))
        .await
        .unwrap()
        .check()
        .unwrap();
    }

    let first = repo.create_unless_managed(link(other, "1")).await.unwrap();
    let first = first.expect("not managed yet");
    assert!(!repo.is_managed(tenant, user).await.unwrap());
    let taken = repo.create_unless_managed(link(other, "1")).await;
    assert!(
        matches!(
            taken,
            Err(axiam_core::error::AxiamError::AlreadyExists { .. })
        ),
        "{taken:?}"
    );
    // The link that makes the account managed is written like any other.
    let work = repo.create_unless_managed(link(corp, "1")).await.unwrap();
    let work = work.expect("not managed before this one");
    assert!(repo.is_managed(tenant, user).await.unwrap());

    assert!(
        repo.create_unless_managed(link(other, "2"))
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        !repo
            .delete_unless_managed(tenant, user, first.id)
            .await
            .unwrap()
    );
    assert_eq!(repo.get_by_user_id(tenant, user).await.unwrap().len(), 2);

    repo.create(link(other, "3")).await.unwrap();
    repo.delete(tenant, work.id).await.unwrap();
    assert!(!repo.is_managed(tenant, user).await.unwrap());
    // Another account's link is not removed in the caller's name.
    let stranger = repo
        .delete_unless_managed(tenant, Uuid::new_v4(), first.id)
        .await;
    assert!(matches!(
        stranger,
        Err(axiam_core::error::AxiamError::NotFound { .. })
    ));
    assert!(
        repo.delete_unless_managed(tenant, user, first.id)
            .await
            .unwrap()
    );
}
