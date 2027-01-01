//! The stores that seal their own values (#1105), in both forms: what they write
//! with a key change under way, what 1.8.0 reads of it, and that a value of the
//! new form opens in its own row only.

mod stores;

#[path = "../../axiam-core/tests/at_rest/release_1_8.rs"]
mod release_1_8;

use axiam_core::at_rest::{AtRestFormat, AtRestKeyring};
use axiam_core::error::AxiamError;
use axiam_core::models::federation::{
    CreateFederationConfig, EncryptedClientSecret, FederationProtocol, UpdateFederationConfig,
};
use axiam_core::models::scim_target::ScimTargetUpdate;
use axiam_core::models::ssf::{SecretChange, SsfStreamUpdate};
use axiam_core::repository::{
    DirectoryConfigRepository, FederationConfigRepository, ScimTargetRepository,
    SsfStreamRepository,
};
use axiam_db::SurrealFederationConfigRepository;
use axiam_db::repository::{
    SurrealDirectoryConfigRepository, SurrealScimTargetRepository, SurrealSsfStreamRepository,
};
use release_1_8::random_key;
use stores::Store;
use surrealdb::Surreal;
use surrealdb::engine::local::{Db, Mem};
use surrealdb_types::SurrealValue;
use uuid::Uuid;
use zeroize::Zeroizing;

async fn setup() -> Surreal<Db> {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();
    db
}

fn secret() -> String {
    format!("s-{}", Uuid::new_v4().simple())
}

#[derive(SurrealValue)]
struct Columns {
    nonce: Option<String>,
    ciphertext: Option<String>,
}

/// The two columns as they are stored, for the owner's only row.
async fn stored(db: &Surreal<Db>, store: Store, owner: Uuid) -> Columns {
    let (table, nonce, ciphertext) = store.columns();
    let owner_column = store.owner_column();
    db.query(format!(
        "SELECT {nonce} AS nonce, {ciphertext} AS ciphertext FROM {table} \
         WHERE {owner_column} = $owner"
    ))
    .bind(("owner", owner.to_string()))
    .await
    .unwrap()
    .take::<Option<Columns>>(0)
    .unwrap()
    .expect("a row")
}

fn is_envelope(columns: &Columns) -> bool {
    columns.nonce.as_deref().unwrap_or_default().is_empty()
        && columns
            .ciphertext
            .as_deref()
            .is_some_and(|c| c.starts_with("axe1:"))
}

#[tokio::test]
async fn every_store_writes_the_configured_form_and_reads_with_both_keys() {
    let db = setup().await;
    let (old, new) = (random_key(), random_key());
    for store in Store::ALL {
        for format in [AtRestFormat::Compat18, AtRestFormat::Envelope] {
            let (owner, value) = (Uuid::new_v4(), secret());
            let before = AtRestKeyring::new(&old, None, format);
            let id = store.create(&db, &before, owner, &value).await.unwrap();

            let columns = stored(&db, store, owner).await;
            if format == AtRestFormat::Compat18 {
                let opened = release_1_8::decrypt_split(
                    &old,
                    columns.nonce.as_deref().unwrap_or_default(),
                    columns.ciphertext.as_deref().unwrap_or_default(),
                );
                let opened = opened.expect("1.8 reads it");
                assert!(
                    String::from_utf8(opened).unwrap().contains(&value),
                    "{store:?}"
                );
            } else {
                assert!(is_envelope(&columns), "{store:?}");
            }

            // After the change of the key, with the old one and then without it.
            let during = AtRestKeyring::new(&new, Some(&old), format);
            let read = store.read(&db, &during, owner, id).await.unwrap();
            assert!(read == value, "{store:?}, {format:?}");
            let after = AtRestKeyring::new(&new, None, format);
            assert!(
                matches!(
                    store.read(&db, &after, owner, id).await,
                    Err(AxiamError::Crypto(_))
                ),
                "{store:?}, {format:?}"
            );
        }
    }
}

#[tokio::test]
async fn an_envelope_copied_to_another_row_does_not_open() {
    let db = setup().await;
    let ring = AtRestKeyring::new(&random_key(), None, AtRestFormat::Envelope);
    for store in Store::ALL {
        let (from, to) = (Uuid::new_v4(), Uuid::new_v4());
        store.create(&db, &ring, from, &secret()).await.unwrap();
        let id = store.create(&db, &ring, to, &secret()).await.unwrap();

        let (table, _, ciphertext) = store.columns();
        let owner_column = store.owner_column();
        db.query(format!(
            "UPDATE {table} SET {ciphertext} = $value WHERE {owner_column} = $to"
        ))
        .bind(("value", stored(&db, store, from).await.ciphertext))
        .bind(("to", to.to_string()))
        .await
        .unwrap()
        .check()
        .unwrap();

        assert!(
            matches!(
                store.read(&db, &ring, to, id).await,
                Err(AxiamError::Crypto(_))
            ),
            "{store:?}"
        );
    }
}

/// A new secret for a row written by 1.8: the old nonce must not stay beside
/// the envelope, and `envelope_only` reads the result.
#[tokio::test]
async fn an_update_replaces_both_columns() {
    let db = setup().await;
    let key = random_key();
    let legacy = AtRestKeyring::new(&key, None, AtRestFormat::Compat18);
    let ring = AtRestKeyring::new(&key, None, AtRestFormat::EnvelopeOnly);

    for store in [
        Store::EmailSmtp,
        Store::EmailApi,
        Store::Directory,
        Store::Scim,
        Store::Ssf,
    ] {
        let (owner, value) = (Uuid::new_v4(), secret());
        let id = store.create(&db, &legacy, owner, &secret()).await.unwrap();
        match store {
            Store::EmailSmtp | Store::EmailApi => {
                store.create(&db, &ring, owner, &value).await.unwrap();
            }
            Store::Directory => {
                let repo = SurrealDirectoryConfigRepository::new(db.clone(), Some(ring.clone()));
                let updated = repo.update(stores::directory(owner, Some(&value))).await;
                assert_eq!(updated.unwrap().id, id);
            }
            Store::Scim => {
                let repo = SurrealScimTargetRepository::new(db.clone(), Some(ring.clone()));
                let target = repo.get(owner, id).await.unwrap();
                let mut update = ScimTargetUpdate::from_target(&target);
                update.credential = Some(Zeroizing::new(value.clone()));
                repo.update(owner, id, update).await.unwrap();
            }
            Store::Ssf => {
                let repo = SurrealSsfStreamRepository::new(db.clone(), Some(ring.clone()));
                let stream = repo.get(owner, id).await.unwrap();
                let mut update = SsfStreamUpdate::from_stream(&stream);
                update.authorization_header = SecretChange::Set(Zeroizing::new(value.clone()));
                repo.update(owner, id, update).await.unwrap();
            }
            Store::Ciba => unreachable!("a request is never updated"),
        }
        assert!(is_envelope(&stored(&db, store, owner).await), "{store:?}");
        let read = store.read(&db, &ring, owner, id).await.unwrap();
        assert!(read == value, "{store:?}");
    }
}

/// Omitting the secret keeps it, whatever its form.
#[tokio::test]
async fn an_omitted_email_secret_is_kept_in_both_forms() {
    let db = setup().await;
    for format in [AtRestFormat::Compat18, AtRestFormat::Envelope] {
        let ring = AtRestKeyring::new(&random_key(), None, format);
        for store in [Store::EmailSmtp, Store::EmailApi] {
            let (owner, value) = (Uuid::new_v4(), secret());
            store.create(&db, &ring, owner, &value).await.unwrap();
            store.create(&db, &ring, owner, "").await.unwrap();
            let read = store.read(&db, &ring, owner, owner).await.unwrap();
            assert!(read == value, "{store:?}, {format:?}");
        }
    }
}

/// `axiam-federation` seals this one; the repository stores the two columns and
/// the id the value is bound to.
#[tokio::test]
async fn a_federation_secret_loses_its_old_nonce_with_an_envelope() {
    let db = setup().await;
    let repo = SurrealFederationConfigRepository::new(db.clone());
    let (tenant, id) = (Uuid::new_v4(), Uuid::new_v4());
    let sealed = |nonce: Option<&str>| EncryptedClientSecret {
        nonce: nonce.map(Into::into),
        ciphertext: secret(),
        key_version: 1,
    };
    let created = repo
        .create(CreateFederationConfig {
            id: Some(id),
            encrypted_client_secret: Some(sealed(Some("nonce"))),
            tenant_id: tenant,
            provider: "idp".into(),
            protocol: FederationProtocol::OidcConnect,
            metadata_url: None,
            client_id: "client".into(),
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
    assert_eq!(created.id, id, "the id the secret was sealed for");
    assert!(created.client_secret_nonce.is_some());

    let update = UpdateFederationConfig {
        encrypted_client_secret: Some(sealed(None)),
        ..Default::default()
    };
    let updated = repo.update(tenant, id, update).await.unwrap();
    assert!(updated.client_secret_nonce.is_none());
    assert!(updated.client_secret_ciphertext.is_some());
}

/// The id is for the code that seals a secret. A client cannot choose it.
#[test]
fn a_request_cannot_choose_the_id_of_a_webhook_or_a_federation_configuration() {
    let webhook = serde_json::json!({
        "id": Uuid::new_v4(), "tenant_id": Uuid::new_v4(), "url": "https://example.com",
        "events": ["user.created"], "secret": "", "retry_policy": null,
    });
    let webhook: axiam_core::models::webhook::CreateWebhook =
        serde_json::from_value(webhook).unwrap();
    assert!(webhook.id.is_none());

    let config = serde_json::json!({
        "id": Uuid::new_v4(), "tenant_id": Uuid::new_v4(), "provider": "idp",
        "protocol": "OidcConnect", "client_id": "c", "client_secret": "",
    });
    let config: CreateFederationConfig = serde_json::from_value(config).unwrap();
    assert!(config.id.is_none());
}
