//! `axiam-server rekey` (#1105) over a database that holds a value of every
//! encrypted field.
//!
//! With `AXIAM_TEST_SURREALDB_URL` (`http://localhost:8000`, user and password
//! `root`) the database is that server, each test in a namespace of its own; CI
//! sets it. Without it the tests run on an embedded `surrealkv`, the storage
//! engine production uses, and the one that needs a server says that it did not
//! run.
//!
//! Keys and secrets are made at run time, and no assertion prints one.

#[path = "../../axiam-db/tests/stores/mod.rs"]
mod stores;

#[path = "../../axiam-core/tests/at_rest/release_1_8.rs"]
mod release_1_8;

use std::collections::BTreeMap;
use std::pin::Pin;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Wake, Waker};

use axiam_auth::service::AuthService;
use axiam_core::at_rest::{AT_REST_FORMAT_VAR, AtRestFormat, AtRestKeyring, Location, Stored};
use axiam_core::ca_keys::CaKeyCustody;
use axiam_core::error::AxiamError;
use axiam_core::models::certificate::{CaKeyMove, KeyAlgorithm, StoreCaCertificate};
use axiam_core::models::gdpr::CreateExportJob;
use axiam_core::models::opaque::{OpaqueServerSetup, OpaqueSuite};
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::pgp_key::{PgpKeyAlgorithm, PgpKeyPurpose, StorePgpKey};
use axiam_core::models::saml_idp_credential::{
    SamlIdpCredentialStatus, SealedSamlIdpKey, StoreSamlIdpCredential,
};
use axiam_core::models::tenant::{CreateTenant, TenantKind};
use axiam_core::models::user::CreateUser;
use axiam_core::models::webauthn_credential::{CreateWebauthnCredential, WebauthnCredentialType};
use axiam_core::models::webhook::{CreateWebhook, UpdateWebhook};
use axiam_core::repository::{
    CaCertificateRepository, ExportJobRepository, OpaqueServerSetupRepository,
    OrganizationRepository, PgpKeyRepository, SamlIdpCredentialRepository, TenantRepository,
    UserRepository, WebauthnCredentialRepository, WebhookRepository,
};
use axiam_db::repository::{RekeyMode, RekeyReport, SurrealRekey, rekey_tables};
use axiam_db::{
    SurrealCaCertificateRepository, SurrealExportJobRepository, SurrealFederationLinkRepository,
    SurrealOpaqueServerSetupRepository, SurrealOrganizationRepository, SurrealPgpKeyRepository,
    SurrealRefreshTokenRepository, SurrealSamlIdpCredentialRepository, SurrealSessionRepository,
    SurrealTenantRepository, SurrealUserRepository, SurrealWebauthnCredentialRepository,
    SurrealWebhookRepository,
};
use axiam_server::boot::AppConfig;
use axiam_server::cli::{Rekey, RekeyAction};
use axiam_server::rekey::execute;
use chrono::{Duration, Utc};
use release_1_8::random_key;
use stores::Store;
use surrealdb::Surreal;
use surrealdb::engine::any::{Any, connect};
use surrealdb::opt::auth::Root;
use surrealdb_types::{Bytes, Object, Value};
use uuid::Uuid;

const LIVE_URL: &str = "AXIAM_TEST_SURREALDB_URL";
const EXPIRING: [&str; 2] = ["ciba_request", "export_job"];

struct TestDb {
    db: Surreal<Any>,
    namespace: String,
    _dir: tempfile::TempDir,
}

async fn database() -> TestDb {
    let dir = tempfile::TempDir::new().unwrap();
    let namespace = format!("rekey_{}", Uuid::new_v4().simple());
    let db = match std::env::var(LIVE_URL) {
        Ok(url) => {
            let db = connect(url).await.expect("the test database");
            db.signin(Root {
                username: "root".to_owned(),
                password: "root".to_owned(),
            })
            .await
            .unwrap();
            db
        }
        Err(_) => connect(format!("surrealkv://{}", dir.path().display()))
            .await
            .unwrap(),
    };
    db.query(format!("DEFINE NAMESPACE IF NOT EXISTS {namespace}"))
        .await
        .unwrap()
        .check()
        .unwrap();
    db.use_ns(&namespace).use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();
    TestDb {
        db,
        namespace,
        _dir: dir,
    }
}

/// The six keys, each different, so that a value under the wrong purpose shows.
#[derive(Clone, Copy)]
struct Keys([[u8; 32]; 6]);

impl Keys {
    fn random() -> Self {
        Self(std::array::from_fn(|_| random_key()))
    }
}

/// The configuration of a server with these keys, as `main` fills it in.
fn config(format: AtRestFormat, current: &Keys, previous: Option<&Keys>) -> AppConfig {
    let mut config = AppConfig::default();
    config.auth.at_rest_format = format;
    let [mfa, opaque, pki, federation, email, directory] = current.0.map(Some);
    config.auth.mfa_encryption_key = mfa;
    config.auth.opaque_setup_key = opaque;
    config.pki_encryption_key = pki;
    config.auth.federation_encryption_key = federation;
    config.email_encryption_key = email;
    config.directory_encryption_key = directory;
    if let Some(previous) = previous {
        let [mfa, opaque, pki, federation, email, directory] = previous.0.map(Some);
        config.auth.mfa_encryption_key_previous = mfa;
        config.auth.opaque_setup_key_previous = opaque;
        config.pki_encryption_key_previous = pki;
        config.auth.federation_encryption_key_previous = federation;
        config.email_encryption_key_previous = email;
        config.directory_encryption_key_previous = directory;
    }
    config
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Shape {
    Text,
    Bytes,
    Split(&'static str),
}

/// One encrypted value of the database.
struct Sealed {
    table: &'static str,
    id: String,
    column: &'static str,
    shape: Shape,
    /// Which of [`Keys`].
    key: usize,
    at: Location,
    secret: String,
}

fn secret() -> String {
    format!("s-{}", Uuid::new_v4().simple())
}

fn ring(config: &AppConfig, key: usize) -> AtRestKeyring {
    let keys = config.rekey_keys();
    [
        keys.mfa,
        keys.opaque_setup,
        keys.pki,
        keys.federation,
        keys.email,
        keys.directory,
    ][key]
        .clone()
        .expect("a key")
}

impl Sealed {
    /// The stored columns: the value, and its nonce.
    async fn stored(&self, db: &Surreal<Any>) -> (Value, Option<String>) {
        let nonce = match self.shape {
            Shape::Split(nonce) => nonce,
            _ => "NONE",
        };
        let row: Option<Object> = db
            .query(format!(
                "SELECT {} AS value, {nonce} AS nonce FROM type::record('{}', $id)",
                self.column, self.table
            ))
            .bind(("id", self.id.clone()))
            .await
            .unwrap()
            .take(0)
            .unwrap();
        let mut row = row.expect("the row");
        let nonce = match row.remove("nonce") {
            Some(Value::String(nonce)) => Some(nonce),
            _ => None,
        };
        (row.remove("value").expect("the value"), nonce)
    }

    /// Write `value` as it is.
    async fn put(&self, db: &Surreal<Any>, value: Value, nonce: Option<String>) {
        let nonce_column = match self.shape {
            Shape::Split(column) => format!(", {column} = $nonce"),
            _ => String::new(),
        };
        // `bind_secret_nonce` is not optional.
        let nonce = match nonce {
            None if self.table == "directory_config" => Some(String::new()),
            nonce => nonce,
        };
        let written: Vec<bool> = db
            .query(format!(
                "UPDATE type::record('{}', $id) SET {} = $value{nonce_column} RETURN VALUE true",
                self.table, self.column
            ))
            .bind(("id", self.id.clone()))
            .bind(("value", value))
            .bind(("nonce", nonce))
            .await
            .unwrap()
            .check()
            .unwrap()
            .take(0)
            .unwrap();
        assert_eq!(written.len(), 1, "{}", self.table);
    }

    async fn seal(&self, db: &Surreal<Any>, ring: &AtRestKeyring) {
        let secret = self.secret.as_bytes();
        let (value, nonce) = match self.shape {
            Shape::Text => (
                Value::String(ring.seal_text(&self.at, secret).unwrap()),
                None,
            ),
            Shape::Bytes => {
                let sealed = ring.seal_bytes(&self.at, secret).unwrap();
                (Value::Bytes(Bytes::from(sealed)), None)
            }
            Shape::Split(_) => {
                let sealed = ring.seal_split(&self.at, secret).unwrap();
                (Value::String(sealed.ciphertext), sealed.nonce)
            }
        };
        self.put(db, value, nonce).await;
    }

    /// Whether the value opens to its secret, by the code the server uses.
    async fn opens(&self, db: &Surreal<Any>, ring: &AtRestKeyring) -> bool {
        let (value, nonce) = self.stored(db).await;
        let opened = match (&value, self.shape) {
            (Value::String(text), Shape::Text) => ring.open(&self.at, text.as_str()),
            (Value::Bytes(bytes), Shape::Bytes) => ring.open(&self.at, Stored::Bytes(bytes)),
            (Value::String(ciphertext), Shape::Split(_)) => {
                let nonce = nonce.as_deref();
                ring.open(&self.at, Stored::Split { nonce, ciphertext })
            }
            _ => panic!("{}.{} has another type", self.table, self.column),
        };
        opened.is_ok_and(|opened| *opened == *self.secret.as_bytes())
    }

    /// Whether the functions of 1.8.0 open the value to its secret.
    async fn opens_in_1_8(&self, db: &Surreal<Any>, key: &[u8; 32]) -> bool {
        let (value, nonce) = self.stored(db).await;
        let opened = match (&value, self.shape) {
            (Value::String(text), Shape::Text) => release_1_8::decrypt_text(key, text),
            (Value::Bytes(bytes), Shape::Bytes) => release_1_8::decrypt_bytes(key, bytes),
            (Value::String(ciphertext), Shape::Split(_)) => {
                release_1_8::decrypt_split(key, &nonce.unwrap_or_default(), ciphertext)
            }
            _ => panic!("{}.{} has another type", self.table, self.column),
        };
        opened.is_ok_and(|opened| opened == self.secret.as_bytes())
    }

    /// [`Self::opens`], and not only while the old form is accepted.
    async fn opens_as_new(&self, db: &Surreal<Any>, ring: &AtRestKeyring) -> bool {
        self.opens(db, &ring.with_format(AtRestFormat::EnvelopeOnly))
            .await
    }

    fn expires(&self) -> bool {
        EXPIRING.contains(&self.table)
    }
}

/// A database with a value of every field, and the tenant of all of them.
struct Population {
    organization: Uuid,
    tenant: Uuid,
    /// The values other crates seal.
    sealed: Vec<Sealed>,
    /// The values the repositories seal: store, owner, id, secret.
    stored: Vec<(Store, Uuid, Uuid, String)>,
}

impl Population {
    async fn of(db: &Surreal<Any>, config: &AppConfig) -> Self {
        let organization = SurrealOrganizationRepository::new(db.clone())
            .create(CreateOrganization {
                name: "Org".into(),
                slug: format!("org-{}", Uuid::new_v4().simple()),
                metadata: None,
            })
            .await
            .unwrap()
            .id;
        let tenant = SurrealTenantRepository::new(db.clone())
            .create(CreateTenant {
                organization_id: organization,
                kind: TenantKind::Standard,
                name: "Tenant".into(),
                slug: "tenant".into(),
                metadata: None,
            })
            .await
            .unwrap()
            .id;
        let sealed = values_of_other_crates(db, organization, tenant).await;
        for value in &sealed {
            value.seal(db, &ring(config, value.key)).await;
        }
        let mut stored = Vec::new();
        for store in Store::ALL {
            let owner = match store {
                Store::EmailSmtp => organization,
                _ => tenant,
            };
            let secret = secret();
            let ring = ring(config, key_of(store));
            let id = store.create(db, &ring, owner, &secret).await.unwrap();
            stored.push((store, owner, id, secret));
        }
        Self {
            organization,
            tenant,
            sealed,
            stored,
        }
    }

    /// The first value in a column of this name.
    fn take(&mut self, column: &str) -> Sealed {
        let at = self.sealed.iter().position(|value| value.column == column);
        self.sealed.remove(at.expect("a value"))
    }

    /// Every value opens as the server opens it, but for the ones that expire
    /// when `expiring` is false.
    async fn assert_opens(&self, db: &Surreal<Any>, config: &AppConfig, expiring: bool) {
        for value in &self.sealed {
            if expiring || !value.expires() {
                assert!(
                    value.opens(db, &ring(config, value.key)).await,
                    "{}.{}",
                    value.table,
                    value.column
                );
            }
        }
        for (store, owner, id, secret) in &self.stored {
            if expiring || *store != Store::Ciba {
                let ring = ring(config, key_of(*store));
                let read = store.read(db, &ring, *owner, *id).await;
                assert!(read.is_ok_and(|read| read == *secret), "{store:?}");
            }
        }
    }

    fn secrets(&self) -> impl Iterator<Item = &str> {
        let sealed = self.sealed.iter().map(|value| value.secret.as_str());
        sealed.chain(self.stored.iter().map(|(.., secret)| secret.as_str()))
    }
}

fn key_of(store: Store) -> usize {
    match store {
        Store::EmailSmtp | Store::EmailApi => 4,
        Store::Directory => 5,
        Store::Scim | Store::Ssf | Store::Ciba => 2,
    }
}

/// Rows for the values that the repositories do not seal themselves, created by
/// the repositories with a placeholder.
async fn values_of_other_crates(
    db: &Surreal<Any>,
    organization: Uuid,
    tenant: Uuid,
) -> Vec<Sealed> {
    let mut out = Vec::new();
    let mut add = |table, id: String, column, shape, key, at: Location| {
        out.push(Sealed {
            table,
            id,
            column,
            shape,
            key,
            at,
            secret: secret(),
        });
    };

    let user = SurrealUserRepository::new(db.clone())
        .create(CreateUser {
            tenant_id: tenant,
            username: "ada".into(),
            email: "ada@example.com".into(),
            password: axiam_test_support::test_password(),
            metadata: None,
        })
        .await
        .unwrap()
        .id;
    for column in ["mfa_secret", "mfa_pending_secret"] {
        let at = Location::mfa_secret(tenant, user);
        add("user", user.to_string(), column, Shape::Text, 0, at);
    }

    let credential_id = Uuid::new_v4().to_string();
    let passkey = SurrealWebauthnCredentialRepository::new(db.clone())
        .create(CreateWebauthnCredential {
            tenant_id: tenant,
            user_id: user,
            credential_id: credential_id.clone(),
            name: "Key".into(),
            credential_type: WebauthnCredentialType::Passkey,
            passkey_json: "-".into(),
            aaguid: None,
            attestation_format: None,
            attested: false,
            authenticator_name: None,
            algorithm: None,
        })
        .await
        .unwrap();
    let at = Location::passkey(tenant, user, &credential_id);
    let id = passkey.id.to_string();
    add(
        "webauthn_credential",
        id,
        "passkey_json",
        Shape::Text,
        0,
        at,
    );

    let suite = OpaqueSuite::Ristretto255Sha512;
    SurrealOpaqueServerSetupRepository::new(db.clone())
        .get_or_create(OpaqueServerSetup {
            tenant_id: tenant,
            suite,
            sealed_setup: "-".into(),
            sealed_decoy_key: "-".into(),
            created_at: Utc::now(),
        })
        .await
        .unwrap();
    let id = format!("{tenant}:{suite}");
    let at = Location::opaque_setup(tenant, suite);
    add(
        "opaque_server_setup",
        id.clone(),
        "sealed_setup",
        Shape::Text,
        1,
        at,
    );
    let at = Location::opaque_decoy_key(tenant, suite);
    add(
        "opaque_server_setup",
        id,
        "sealed_decoy_key",
        Shape::Text,
        1,
        at,
    );

    let (now, later) = (Utc::now(), Utc::now() + Duration::days(30));
    let ca = Uuid::new_v4();
    SurrealCaCertificateRepository::new(db.clone())
        .create(StoreCaCertificate {
            id: ca,
            organization_id: organization,
            tenant_id: None,
            parent_ca_id: None,
            subject: "CN=CA".into(),
            public_cert_pem: "-".into(),
            chain_pem: None,
            fingerprint: Uuid::new_v4().to_string(),
            key_algorithm: KeyAlgorithm::Ed25519,
            not_before: now,
            not_after: later,
            encrypted_private_key: Some(vec![0; 32]),
            key_custody: CaKeyCustody::Database,
            key_locator: None,
        })
        .await
        .unwrap();
    let at = Location::ca_private_key(organization, ca);
    let column = "encrypted_private_key";
    add(
        "ca_certificate",
        ca.to_string(),
        column,
        Shape::Bytes,
        2,
        at,
    );

    let saml = Uuid::new_v4();
    SurrealSamlIdpCredentialRepository::new(db.clone())
        .create(StoreSamlIdpCredential {
            id: saml,
            tenant_id: tenant,
            issuer_ca_id: ca,
            certificate_pem: "-".into(),
            serial: "01".into(),
            fingerprint: Uuid::new_v4().to_string(),
            not_before: now,
            not_after: later,
            status: SamlIdpCredentialStatus::Active,
            key: SealedSamlIdpKey {
                custody: CaKeyCustody::Database,
                locator: None,
                ciphertext: Some(vec![0; 32]),
            },
        })
        .await
        .unwrap();
    let at = Location::saml_idp_private_key(organization, saml);
    add(
        "saml_idp_credential",
        saml.to_string(),
        column,
        Shape::Bytes,
        2,
        at,
    );

    let fingerprint = Uuid::new_v4().simple().to_string();
    let pgp = SurrealPgpKeyRepository::new(db.clone())
        .create(StorePgpKey {
            tenant_id: tenant,
            name: "Audit".into(),
            purpose: PgpKeyPurpose::AuditSigning,
            public_key_armored: "-".into(),
            fingerprint: fingerprint.clone(),
            algorithm: PgpKeyAlgorithm::Ed25519,
            encrypted_private_key: Some(vec![0; 32]),
        })
        .await
        .unwrap();
    let at = Location::pgp_private_key(tenant, &fingerprint);
    add("pgp_key", pgp.id.to_string(), column, Shape::Bytes, 2, at);

    let webhook = webhook(db, tenant).await;
    for column in ["secret", "previous_secret"] {
        let at = Location::webhook_secret(tenant, webhook);
        add("webhook", webhook.to_string(), column, Shape::Text, 2, at);
    }

    let federation = Uuid::new_v4();
    db.query(
        "CREATE type::record('federation_config', $id) SET tenant_id = $tenant, \
         provider = 'idp', protocol = 'OidcConnect', client_id = 'client', \
         client_secret = '', attribute_map = {}, enabled = true",
    )
    .bind(("id", federation.to_string()))
    .bind(("tenant", tenant.to_string()))
    .await
    .unwrap()
    .check()
    .unwrap();
    add(
        "federation_config",
        federation.to_string(),
        "client_secret_ciphertext",
        Shape::Split("client_secret_nonce"),
        3,
        Location::federation_client_secret(tenant, federation),
    );

    let export = SurrealExportJobRepository::new(db.clone())
        .create(CreateExportJob {
            tenant_id: tenant,
            user_id: user,
        })
        .await
        .unwrap()
        .id;
    add(
        "export_job",
        export.to_string(),
        "encrypted_blob",
        Shape::Split("blob_nonce"),
        4,
        Location::export_blob(tenant, export),
    );
    out
}

async fn webhook(db: &Surreal<Any>, tenant: Uuid) -> Uuid {
    SurrealWebhookRepository::new(db.clone())
        .create(CreateWebhook {
            id: None,
            tenant_id: tenant,
            url: "https://example.com/hook".into(),
            events: vec!["user.created".into()],
            secret: "-".into(),
            retry_policy: None,
        })
        .await
        .unwrap()
        .id
}

async fn rekey(db: &Surreal<Any>, config: &AppConfig, action: RekeyAction) -> i32 {
    let command = Rekey {
        action,
        table: None,
    };
    execute(db.clone().into(), config, command).await
}

async fn status(db: &Surreal<Any>, config: &AppConfig) -> BTreeMap<&'static str, RekeyReport> {
    let rekey = SurrealRekey::new(db.clone(), config.rekey_keys());
    let mut out = BTreeMap::new();
    for table in rekey_tables() {
        let report = rekey.table(table, RekeyMode::Status).await.unwrap();
        out.insert(table, report);
    }
    out
}

/// Every row of every table with an encrypted value, whole: `updated_at` must
/// not move either.
async fn snapshot(db: &Surreal<Any>) -> Vec<Value> {
    let mut out = Vec::new();
    for table in rekey_tables() {
        let mut rows = db.query(format!("SELECT * FROM {table}")).await.unwrap();
        out.push(rows.take(0).unwrap());
    }
    out
}

/// How many values each table of a [`Population`] holds.
fn values_in(table: &str) -> u64 {
    match table {
        "user" | "opaque_server_setup" | "webhook" | "email_config" => 2,
        _ => 1,
    }
}

#[tokio::test]
async fn every_table_goes_to_the_new_form_and_back() {
    let test = database().await;
    let db = &test.db;
    let keys = Keys::random();
    let legacy = config(AtRestFormat::Compat18, &keys, None);
    let new = config(AtRestFormat::Envelope, &keys, None);
    let only_new = config(AtRestFormat::EnvelopeOnly, &keys, None);
    let population = Population::of(db, &legacy).await;
    for (table, report) in status(db, &legacy).await {
        let counts = (report.current, report.other, report.legacy);
        assert_eq!(counts, (0, 0, values_in(table)), "{table}");
    }

    // What the format does not allow, and what only looks, changes nothing.
    let before = snapshot(db).await;
    assert_eq!(rekey(db, &legacy, RekeyAction::Run).await, 2);
    assert_eq!(rekey(db, &legacy, RekeyAction::Status).await, 0);
    assert_eq!(rekey(db, &legacy, RekeyAction::DryRun).await, 0);
    assert_eq!(rekey(db, &new, RekeyAction::DryRun).await, 0);
    assert_eq!(rekey(db, &new, RekeyAction::ToLegacy).await, 2);
    assert_eq!(rekey(db, &only_new, RekeyAction::ToLegacy).await, 2);
    assert!(snapshot(db).await == before);

    // `envelope_only` accepts no old value, so neither does rekey under it.
    for action in [RekeyAction::DryRun, RekeyAction::Run] {
        assert_eq!(rekey(db, &only_new, action).await, 1, "{action:?}");
    }
    assert_eq!(rekey(db, &only_new, RekeyAction::Status).await, 0);
    assert!(snapshot(db).await == before);

    assert_eq!(rekey(db, &new, RekeyAction::Run).await, 0);
    assert_eq!(rekey(db, &only_new, RekeyAction::Run).await, 0);
    for (table, report) in status(db, &only_new).await {
        let counts = (report.current, report.other, report.legacy);
        let expected = match EXPIRING.contains(&table) {
            true => (0, 0, 1),
            false => (values_in(table), 0, 0),
        };
        assert_eq!(counts, expected, "{table}");
    }
    population.assert_opens(db, &only_new, false).await;
    population.assert_opens(db, &new, true).await;
    let after = snapshot(db).await;
    assert_eq!(rekey(db, &new, RekeyAction::Run).await, 0);
    assert!(
        snapshot(db).await == after,
        "a second run has nothing to do"
    );

    assert_eq!(rekey(db, &legacy, RekeyAction::ToLegacy).await, 0);
    for (table, report) in status(db, &legacy).await {
        let counts = (report.current, report.other, report.legacy);
        assert_eq!(counts, (0, 0, values_in(table)), "{table}");
    }
    population.assert_opens(db, &legacy, true).await;
    for value in &population.sealed {
        let key = &keys.0[value.key];
        assert!(value.opens_in_1_8(db, key).await, "{}", value.table);
    }
    let after = snapshot(db).await;
    assert_eq!(rekey(db, &legacy, RekeyAction::ToLegacy).await, 0);
    assert!(
        snapshot(db).await == after,
        "a second run has nothing to do"
    );
}

/// A database that 1.8.0 wrote: its own values, not ones of this version in its
/// form.
#[tokio::test]
async fn values_of_1_8_0_survive_the_way_there_and_back() {
    let test = database().await;
    let db = &test.db;
    let fixtures = release_1_8::fixtures();
    let keys = Keys([fixtures.key; 6]);
    let legacy = config(AtRestFormat::Compat18, &keys, None);
    let new = config(AtRestFormat::Envelope, &keys, None);
    let mut population = Population::of(db, &legacy).await;
    for value in &mut population.sealed {
        let (secret, stored, nonce) = match value.shape {
            Shape::Text => {
                let (secret, text) = fixtures.text.clone();
                (secret, Value::String(text), None)
            }
            Shape::Bytes => {
                let (secret, bytes) = fixtures.bytes.clone();
                (secret, Value::Bytes(Bytes::from(bytes)), None)
            }
            Shape::Split(_) => {
                let (secret, nonce, ciphertext) = fixtures.split.clone();
                (secret, Value::String(ciphertext), Some(nonce))
            }
        };
        value.secret = secret;
        value.put(db, stored, nonce).await;
    }
    population.assert_opens(db, &legacy, true).await;

    assert_eq!(rekey(db, &new, RekeyAction::Run).await, 0);
    population.assert_opens(db, &new, true).await;
    for value in population.sealed.iter().filter(|value| !value.expires()) {
        assert!(!value.opens_in_1_8(db, &fixtures.key).await);
    }

    assert_eq!(rekey(db, &legacy, RekeyAction::ToLegacy).await, 0);
    population.assert_opens(db, &legacy, true).await;
    for value in &population.sealed {
        assert!(
            value.opens_in_1_8(db, &fixtures.key).await,
            "{}",
            value.table
        );
    }
}

/// The runbook's key change: with the old key as the previous one, then without.
#[tokio::test]
async fn a_key_change_moves_every_value_to_the_new_key() {
    for format in [AtRestFormat::Envelope, AtRestFormat::Compat18] {
        let test = database().await;
        let db = &test.db;
        let (old, new) = (Keys::random(), Keys::random());
        let population = Population::of(db, &config(format, &old, None)).await;
        let during = config(format, &new, Some(&old));
        for (table, report) in status(db, &during).await {
            let counts = (report.current, report.other, report.legacy);
            assert_eq!(counts, (0, values_in(table), 0), "{table}, {format:?}");
            assert!(report.failures.is_empty(), "{table}, {format:?}");
        }
        let action = match format {
            AtRestFormat::Compat18 => RekeyAction::ToLegacy,
            _ => RekeyAction::Run,
        };
        assert_eq!(rekey(db, &during, action).await, 0);
        population.assert_opens(db, &during, true).await;

        // Without the old key only what expires is lost, and is reported.
        let after = config(format, &new, None);
        population.assert_opens(db, &after, false).await;
        for (table, report) in status(db, &after).await {
            assert_eq!(!report.failures.is_empty(), EXPIRING.contains(&table));
        }
        assert_eq!(rekey(db, &after, RekeyAction::Status).await, 1);
        assert_eq!(rekey(db, &after, action).await, 0);
        if format == AtRestFormat::Compat18 {
            for value in population.sealed.iter().filter(|value| !value.expires()) {
                assert!(value.opens_in_1_8(db, &new.0[value.key]).await);
            }
        }
    }
}

#[tokio::test]
async fn values_that_no_key_opens_are_named_and_left_alone() {
    let test = database().await;
    let db = &test.db;
    let (right, wrong) = (Keys::random(), Keys::random());
    let population = Population::of(db, &config(AtRestFormat::Compat18, &right, None)).await;
    let before = snapshot(db).await;

    let wrong_keys = config(AtRestFormat::Envelope, &wrong, None);
    let no_keys = AppConfig {
        auth: axiam_auth::config::AuthConfig {
            at_rest_format: AtRestFormat::Envelope,
            ..Default::default()
        },
        ..Default::default()
    };
    for config in [&wrong_keys, &no_keys] {
        for action in [RekeyAction::Status, RekeyAction::DryRun, RekeyAction::Run] {
            assert_eq!(rekey(db, config, action).await, 1, "{action:?}");
        }
        for (table, report) in status(db, config).await {
            let counts = (report.current, report.other, report.legacy);
            assert_eq!(counts, (0, values_in(table), 0), "{table}");
            let failure = &report.failures[0];
            for secret in population.secrets() {
                assert!(!failure.reason.contains(secret), "{table}");
            }
        }
    }
    let report = &status(db, &wrong_keys).await["user"];
    assert_eq!(report.failures[0].id, population.sealed[0].id);
    assert!(snapshot(db).await == before);

    // With the right keys: a value this version cannot read, and a row whose
    // tenant is gone. The values beside them in their tables still move.
    let config = config(AtRestFormat::Envelope, &right, None);
    let other = webhook(db, population.tenant).await;
    for (id, value) in [(&other, "axe9:anything"), (&other, "axe1:truncated")] {
        db.query("UPDATE type::record('webhook', $id) SET secret = $value")
            .bind(("id", id.to_string()))
            .bind(("value", value))
            .await
            .unwrap()
            .check()
            .unwrap();
        let report = &status(db, &config).await["webhook"];
        assert_eq!((report.other, report.failures.len()), (1, 1));
        assert_eq!(report.failures[0].id, other.to_string());
    }
    db.query("DELETE tenant").await.unwrap().check().unwrap();
    assert_eq!(rekey(db, &config, RekeyAction::Run).await, 1);
    let after = status(db, &config).await;
    let webhooks = &after["webhook"];
    assert_eq!((webhooks.current, webhooks.other), (2, 1));
    let orphan = &after["saml_idp_credential"];
    assert_eq!((orphan.current, orphan.other), (0, 1));
    assert!(orphan.failures[0].reason.contains("tenant"));
    assert_eq!(after["ca_certificate"].current, 1);
}

/// 450 webhooks: more than two batches, so a run can be stopped between them.
async fn many_webhooks(db: &Surreal<Any>, ring: &AtRestKeyring) -> Vec<Sealed> {
    let tenant = Uuid::new_v4();
    let mut out = Vec::new();
    for _ in 0..450 {
        let id = webhook(db, tenant).await;
        let value = Sealed {
            table: "webhook",
            id: id.to_string(),
            column: "secret",
            shape: Shape::Text,
            key: 2,
            at: Location::webhook_secret(tenant, id),
            secret: secret(),
        };
        value.seal(db, ring).await;
        out.push(value);
    }
    out
}

#[tokio::test(flavor = "multi_thread")]
async fn an_interrupted_run_is_simply_run_again() {
    let test = database().await;
    let db = &test.db;
    let keys = Keys::random();
    let legacy = config(AtRestFormat::Compat18, &keys, None);
    let new = config(AtRestFormat::Envelope, &keys, None);
    let ring = ring(&new, 2);
    let webhooks = many_webhooks(db, &ring.with_format(AtRestFormat::Compat18)).await;

    let run = |config: &AppConfig, to| {
        let rekey = SurrealRekey::new(db.clone(), config.rekey_keys());
        let mode = RekeyMode::Rewrite { to, dry_run: false };
        tokio::spawn(async move { rekey.table("webhook", mode).await.unwrap() })
    };
    for (config, to) in [
        (&new, AtRestFormat::Envelope),
        (&legacy, AtRestFormat::Compat18),
    ] {
        let done = |report: &RekeyReport| match to {
            AtRestFormat::Envelope => report.current,
            _ => report.legacy,
        };
        let running = run(config, to);
        while done(&status(db, config).await["webhook"]) == 0 {}
        running.abort();
        let _ = running.await;
        let part = done(&status(db, config).await["webhook"]);
        assert!((1..450).contains(&part), "stopped in the middle: {part}");
        for webhook in &webhooks {
            assert!(webhook.opens(db, &ring).await);
        }

        // Rows are written one by one. The one whose update was already sent when
        // the run was stopped can still land after `part` was read.
        let rest = run(config, to).await.unwrap();
        let left = 450 - part;
        assert!(
            (left - 1..=left).contains(&rest.rewritten),
            "{left} rows were left, {} were rewritten",
            rest.rewritten
        );
        assert_eq!(done(&status(db, config).await["webhook"]), 450);
        for webhook in &webhooks {
            assert!(webhook.opens(db, &ring).await);
        }
    }
}

/// A future that runs from one wait to the next, so that a test can put
/// something between any two of its steps. Against a server the steps are the
/// statements. The embedded database runs inside the future: it can stop in the
/// middle of a statement, and need not stop between two.
struct Stepped<T> {
    future: Pin<Box<dyn Future<Output = T>>>,
    woken: Arc<Woken>,
}

#[derive(Default)]
struct Woken(tokio::sync::Notify);

impl Wake for Woken {
    fn wake(self: Arc<Self>) {
        self.0.notify_one();
    }
}

impl<T> Stepped<T> {
    fn new(future: impl Future<Output = T> + 'static) -> Self {
        Self {
            future: Box::pin(future),
            woken: Arc::default(),
        }
    }

    /// `None` once what the future waits for has happened. It has not seen that
    /// yet: the server has answered, and the next statement is not sent.
    async fn step(&mut self) -> Option<T> {
        let waker = Waker::from(self.woken.clone());
        match self.future.as_mut().poll(&mut Context::from_waker(&waker)) {
            Poll::Ready(out) => Some(out),
            Poll::Pending => {
                self.woken.0.notified().await;
                None
            }
        }
    }
}

/// Runs `rekey` whole at every point at which the server waits, and the server
/// whole at every point at which `rekey` waits, and `check` after each round.
/// `start` sets the rows back and gives the two.
async fn at_every_step(
    mut start: impl AsyncFnMut() -> (Stepped<()>, Stepped<()>),
    check: impl AsyncFn(),
) {
    for server_is_split in [false, true] {
        for after in 0.. {
            let (rekey, server) = start().await;
            let (mut split, whole) = match server_is_split {
                false => (rekey, server),
                true => (server, rekey),
            };
            let mut done = false;
            for _ in 0..after {
                done = split.step().await.is_some();
                if done {
                    break;
                }
            }
            whole.future.await;
            if !done {
                split.future.await;
            }
            check().await;
            if done {
                assert!(after > 1 || !live(), "it never waited");
                break;
            }
        }
    }
}

/// `rekey` on one table, whose every value must open.
fn rekey_of(db: &Surreal<Any>, config: &AppConfig, table: &'static str) -> Stepped<()> {
    let rekey = SurrealRekey::new(db.clone(), config.rekey_keys());
    let mode = RekeyMode::Rewrite {
        to: AtRestFormat::Envelope,
        dry_run: false,
    };
    Stepped::new(async move {
        let report = rekey.table(table, mode).await.unwrap();
        assert!(report.failures.is_empty());
        assert_eq!(report.overtaken, 0);
    })
}

/// How many values the table has, all of the new form under the current key.
async fn all_current(db: &Surreal<Any>, config: &AppConfig, table: &'static str) -> u64 {
    let report = status(db, config).await.remove(table).unwrap();
    assert_eq!((report.other, report.legacy), (0, 0), "{table}");
    report.current
}

fn one_webhook(tenant: Uuid, id: Uuid, column: &'static str, secret: &str) -> Sealed {
    Sealed {
        table: "webhook",
        id: id.to_string(),
        column,
        shape: Shape::Text,
        key: 2,
        at: Location::webhook_secret(tenant, id),
        secret: secret.to_owned(),
    }
}

/// Whatever a server writes while `rekey` runs is what stays, and the same run
/// goes back to the row.
#[tokio::test(flavor = "multi_thread")]
async fn a_concurrent_change_always_wins() {
    let test = database().await;
    let db = &test.db;
    let new = config(AtRestFormat::Envelope, &Keys::random(), None);
    let ring = ring(&new, 2);
    let legacy = ring.with_format(AtRestFormat::Compat18);
    let tenant = Uuid::new_v4();
    let id = webhook(db, tenant).await;
    let changed = one_webhook(tenant, id, "secret", &secret());

    at_every_step(
        async || {
            one_webhook(tenant, id, "secret", &secret())
                .seal(db, &legacy)
                .await;
            let sealed = legacy
                .seal_text(&changed.at, changed.secret.as_bytes())
                .unwrap();
            let db_of_the_server = db.clone();
            let server = Stepped::new(async move {
                write_secret(&db_of_the_server, id, &sealed).await;
            });
            (rekey_of(db, &new, "webhook"), server)
        },
        async || {
            assert!(changed.opens(db, &ring).await, "the change was lost");
        },
    )
    .await;
    rekey_of(db, &new, "webhook").future.await;
    assert_eq!(all_current(db, &new, "webhook").await, 1);
}

/// An unconditional write, retried as the engine asks.
async fn write_secret(db: &Surreal<Any>, webhook: Uuid, sealed: &str) {
    axiam_db::helpers::retry_on_write_conflict(|| async {
        db.query("UPDATE type::record('webhook', $id) SET secret = $sealed")
            .bind(("id", webhook.to_string()))
            .bind(("sealed", sealed.to_owned()))
            .await?
            .check()
            .map(drop)
    })
    .await
    .unwrap();
}

/// A row that is written again before every statement of `rekey`: it gives up
/// after a few tries, changes nothing, and does not call that success.
#[tokio::test(flavor = "multi_thread")]
async fn a_row_that_never_rests_is_left_and_the_exit_code_says_so() {
    if !live() {
        eprintln!("{LIVE_URL} is not set: rekey does not stop between its statements");
        return;
    }
    let test = database().await;
    let db = &test.db;
    let keys = Keys::random();
    let new = config(AtRestFormat::Envelope, &keys, None);
    let legacy = ring(&new, 2).with_format(AtRestFormat::Compat18);
    let tenant = Uuid::new_v4();
    let id = webhook(db, tenant).await;
    let value = one_webhook(tenant, id, "secret", &secret());
    value.seal(db, &legacy).await;

    let command = Rekey {
        action: RekeyAction::Run,
        table: Some("webhook"),
    };
    let handle = db.clone().into();
    let config = config(AtRestFormat::Envelope, &keys, None);
    let mut run = Stepped::new(async move { execute(handle, &config, command).await });
    let mut last = String::new();
    let code = loop {
        if let Some(code) = run.step().await {
            break code;
        }
        last = legacy
            .seal_text(&value.at, value.secret.as_bytes())
            .unwrap();
        write_secret(db, id, &last).await;
    };
    assert_eq!(code, 3);
    let (stored, _) = value.stored(db).await;
    assert!(stored == Value::String(last), "the last change was lost");
    let report = &status(db, &new).await["webhook"];
    assert_eq!((report.current, report.legacy), (0, 1));

    // Counting is not judging: scripts read the counts.
    assert_eq!(rekey(db, &new, RekeyAction::Status).await, 0);
    assert_eq!(rekey(db, &new, RekeyAction::Run).await, 0);
    assert_eq!(all_current(db, &new, "webhook").await, 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_passkey_sign_in_beside_rekey_keeps_its_counter_and_its_state() {
    let test = database().await;
    let db = &test.db;
    let keys = Keys::random();
    let old = config(AtRestFormat::Compat18, &keys, None);
    let new = config(AtRestFormat::Envelope, &keys, None);
    let ring = ring(&new, 0);
    let mut population = Population::of(db, &old).await;
    let mut value = population.take("passkey_json");
    let before = value.secret.clone();
    let after = secret();
    let (tenant, id) = (population.tenant, value.id.parse().unwrap());

    value.secret = after.clone();
    let value = &value;
    at_every_step(
        async || {
            let sealed = ring.with_format(AtRestFormat::Compat18);
            let sealed = sealed.seal_text(&value.at, before.as_bytes()).unwrap();
            value.put(db, Value::String(sealed), None).await;
            set(db, value, "sign_count = NONE").await;
            let credentials = SurrealWebauthnCredentialRepository::new(db.clone());
            let sealed = ring.seal_text(&value.at, after.as_bytes()).unwrap();
            let server = Stepped::new(async move {
                let advanced = credentials.advance_sign_count(tenant, id, 1, sealed);
                assert!(advanced.await.unwrap());
            });
            (rekey_of(db, &new, "webauthn_credential"), server)
        },
        async || {
            assert!(value.opens(db, &ring).await, "the new state was lost");
            assert_eq!(all_current(db, &new, "webauthn_credential").await, 1);
        },
    )
    .await;
}

type Auth = AuthService<
    SurrealUserRepository<Any>,
    SurrealSessionRepository<Any>,
    SurrealFederationLinkRepository<Any>,
    SurrealRefreshTokenRepository<Any>,
>;

fn auth_service(db: &Surreal<Any>, config: &AppConfig) -> Auth {
    AuthService::new(
        SurrealUserRepository::new(db.clone()),
        SurrealSessionRepository::new(db.clone()),
        SurrealFederationLinkRepository::new(db.clone()),
        SurrealRefreshTokenRepository::new(db.clone()),
        config.auth.clone(),
        Arc::new(tokio::sync::Semaphore::new(1)),
    )
}

const WITHOUT_MFA: &str = "mfa_secret = NONE, mfa_enabled = false, totp_last_used_step = NONE";

fn current_code(secret_base32: &str) -> String {
    let secret = totp_rs::Secret::try_from_base32(secret_base32).unwrap();
    let totp = totp_rs::Builder::new().with_secret(secret.as_bytes().to_vec());
    totp.build().unwrap().generate_current().to_string()
}

/// The code is spent by the first of its two writes, so a confirmation that
/// meets `rekey` must still succeed: its user has no second try with it.
#[tokio::test(flavor = "multi_thread")]
async fn an_mfa_enrolment_is_confirmed_beside_rekey() {
    let test = database().await;
    let db = &test.db;
    let keys = Keys::random();
    let old = config(AtRestFormat::Compat18, &keys, None);
    let new = config(AtRestFormat::Envelope, &keys, None);
    let mut population = Population::of(db, &old).await;
    let user = population.take("mfa_secret");
    let (tenant, id): (_, Uuid) = (population.tenant, user.id.parse().unwrap());
    let auth = |config: &AppConfig| auth_service(db, config);
    let last_code = std::cell::RefCell::new(String::new());

    at_every_step(
        async || {
            set(db, &user, WITHOUT_MFA).await;
            let enrolment = auth(&old).enroll_mfa(tenant, id).await.unwrap();
            let code = current_code(&enrolment.secret_base32);
            last_code.replace(code.clone());
            let auth = auth(&new);
            let server = Stepped::new(async move {
                let confirmed = auth.confirm_mfa(tenant, id, &code).await;
                assert!(confirmed.is_ok(), "the code was spent for nothing");
            });
            (rekey_of(db, &new, "user"), server)
        },
        async || {
            assert_eq!(all_current(db, &new, "user").await, 1);
            let users = SurrealUserRepository::new(db.clone());
            assert!(users.get_by_id(tenant, id).await.unwrap().mfa_enabled);
            // The code does not work twice, not even for the same secret.
            let (stored, _) = user.stored(db).await;
            let Value::String(stored) = stored else {
                panic!("no confirmed secret");
            };
            users
                .stage_pending_mfa_secret(tenant, id, stored)
                .await
                .unwrap();
            let code = last_code.borrow().clone();
            assert!(auth(&new).confirm_mfa(tenant, id, &code).await.is_err());
            users.clear_pending_mfa_secret(tenant, id).await.unwrap();
        },
    )
    .await;
}

/// Only the same secret in another ciphertext is confirmed, never one that an
/// enrolment put there meanwhile and nobody has proved.
#[tokio::test(flavor = "multi_thread")]
async fn an_enrolment_that_restarts_meanwhile_is_not_confirmed() {
    let test = database().await;
    let db = &test.db;
    let new = config(AtRestFormat::Envelope, &Keys::random(), None);
    let mut population = Population::of(db, &new).await;
    let user = population.take("mfa_secret");
    let (tenant, id): (_, Uuid) = (population.tenant, user.id.parse().unwrap());
    let proved = std::cell::RefCell::new(String::new());

    at_every_step(
        async || {
            set(db, &user, WITHOUT_MFA).await;
            let auth = || auth_service(db, &new);
            let first = auth().enroll_mfa(tenant, id).await.unwrap();
            let code = current_code(&first.secret_base32);
            proved.replace(first.secret_base32);
            let (confirming, restarting) = (auth(), auth());
            let confirm = Stepped::new(async move {
                // Refused when the restart came first.
                let _ = confirming.confirm_mfa(tenant, id, &code).await;
            });
            let restart = Stepped::new(async move {
                assert!(restarting.enroll_mfa(tenant, id).await.is_ok());
            });
            (confirm, restart)
        },
        async || {
            let users = SurrealUserRepository::new(db.clone());
            let row = users.get_by_id(tenant, id).await.unwrap();
            assert_eq!(row.mfa_enabled, row.mfa_secret.is_some());
            if let Some(stored) = row.mfa_secret {
                let opened = ring(&new, user.key).open(&user.at, stored.as_str());
                let secret = totp_rs::Secret::try_from_base32(proved.borrow().as_str()).unwrap();
                assert!(
                    opened.is_ok_and(|opened| *opened == secret.as_bytes()),
                    "an unproved secret was confirmed"
                );
            }
        },
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_webhook_secret_is_changed_beside_rekey() {
    let test = database().await;
    let db = &test.db;
    let new = config(AtRestFormat::Envelope, &Keys::random(), None);
    let ring = ring(&new, 2);
    let tenant = Uuid::new_v4();
    let id = webhook(db, tenant).await;
    let replaced = one_webhook(tenant, id, "secret", &secret());
    let previous = one_webhook(tenant, id, "previous_secret", &replaced.secret);
    let current = one_webhook(tenant, id, "secret", &secret());
    let refusals = Arc::new(AtomicUsize::new(0));

    at_every_step(
        async || {
            set(db, &replaced, "previous_secret = NONE").await;
            let legacy = ring.with_format(AtRestFormat::Compat18);
            replaced.seal(db, &legacy).await;
            let sealed = ring
                .seal_text(&current.at, current.secret.as_bytes())
                .unwrap();
            let webhooks = SurrealWebhookRepository::new(db.clone());
            let refusals = refusals.clone();
            // As `PUT /webhooks/{id}` does it.
            let server = Stepped::new(async move {
                for attempt in 1.. {
                    let stored = webhooks.get_by_id(tenant, id).await.unwrap();
                    let change = UpdateWebhook {
                        secret: Some(sealed.clone()),
                        secret_grace_secs: 60,
                        expected_secret: Some(stored.secret),
                        ..Default::default()
                    };
                    match webhooks.update(tenant, id, change).await {
                        Ok(_) => break,
                        Err(AxiamError::Conflict { .. }) if attempt == 1 => {
                            refusals.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(_) => panic!("a second change in a row was refused"),
                    }
                }
            });
            (rekey_of(db, &new, "webhook"), server)
        },
        async || {
            assert!(current.opens(db, &ring).await, "the new secret was lost");
            assert!(previous.opens(db, &ring).await, "the old secret was lost");
            assert_eq!(all_current(db, &new, "webhook").await, 2);
        },
    )
    .await;
    assert!(
        refusals.load(Ordering::Relaxed) > 0 || !live(),
        "they never met"
    );
}

/// A key that moved to Vault does not come back into the row.
#[tokio::test(flavor = "multi_thread")]
async fn a_ca_key_is_moved_beside_rekey() {
    let test = database().await;
    let db = &test.db;
    let keys = Keys::random();
    let old = config(AtRestFormat::Compat18, &keys, None);
    let new = config(AtRestFormat::Envelope, &keys, None);
    let mut population = Population::of(db, &old).await;
    let organization = population.organization;
    let value = population.take("encrypted_private_key");
    assert_eq!(value.table, "ca_certificate");
    let id: Uuid = value.id.parse().unwrap();
    let lease = Uuid::new_v4();

    at_every_step(
        async || {
            set(db, &value, "key_custody = 'database', key_locator = NONE").await;
            value.seal(db, &ring(&old, value.key)).await;
            let cas = SurrealCaCertificateRepository::new(db.clone());
            let hour = std::time::Duration::from_secs(3600);
            let claimed = cas
                .claim_custody_lease(organization, id, CaKeyCustody::Database, lease, hour)
                .await;
            assert!(claimed.unwrap().is_some());
            let server = Stepped::new(async move {
                let key_move = CaKeyMove {
                    from: CaKeyCustody::Database,
                    to: CaKeyCustody::Vault,
                    lease,
                    key_locator: Some("ca".into()),
                    encrypted_private_key: None,
                };
                let moved = cas.update_key_custody(organization, id, key_move).await;
                assert!(moved.is_ok());
            });
            (rekey_of(db, &new, "ca_certificate"), server)
        },
        async || {
            assert_eq!(all_current(db, &new, "ca_certificate").await, 0);
            let cas = SurrealCaCertificateRepository::new(db.clone());
            let ca = cas.get_by_id(organization, id).await.unwrap();
            assert_eq!(ca.key_custody, CaKeyCustody::Vault);
        },
    )
    .await;
}

/// Mail settings saved without typing the secret again keep it, as `rekey` left
/// it: the old ciphertext would need the key that is about to go. A secret that
/// is typed in stays.
#[tokio::test(flavor = "multi_thread")]
async fn mail_settings_are_saved_beside_rekey() {
    let test = database().await;
    let db = &test.db;
    let (old_keys, new_keys) = (Keys::random(), Keys::random());
    let old = config(AtRestFormat::Envelope, &old_keys, None);
    let during = config(AtRestFormat::Envelope, &new_keys, Some(&old_keys));
    let after = config(AtRestFormat::EnvelopeOnly, &new_keys, None);

    let cases = [Store::EmailSmtp, Store::EmailApi].map(|store| [(store, false), (store, true)]);
    for (store, typed) in cases.into_iter().flatten() {
        let owner = Uuid::new_v4();
        let (stored, typed) = (secret(), if typed { secret() } else { String::new() });
        let secret = if typed.is_empty() { &stored } else { &typed };
        at_every_step(
            async || {
                let sealed = store.create(db, &ring(&old, 4), owner, &stored).await;
                assert!(sealed.is_ok());
                let (db_of_the_server, ring) = (db.clone(), ring(&during, 4));
                let typed = typed.clone();
                let server = Stepped::new(async move {
                    let saved = store.create(&db_of_the_server, &ring, owner, &typed).await;
                    assert!(saved.is_ok(), "{store:?}: the save was refused");
                });
                (rekey_of(db, &during, "email_config"), server)
            },
            async || {
                let read = store.read(db, &ring(&after, 4), owner, owner).await;
                assert!(
                    read.is_ok_and(|read| read == *secret),
                    "{store:?}: the secret is lost or needs the old key"
                );
            },
        )
        .await;
    }
}

/// Columns that a later release added to a table with rows, as required ones and
/// without filling them in, and what their readers take for a missing one.
const ADDED_LATER: [(&str, &str, &str, &str); 12] = [
    ("user", "deletion_pending", "bool", "false"),
    ("webauthn_credential", "attested", "bool", "false"),
    ("email_config", "reply_to_overridden", "bool", "false"),
    ("ca_certificate", "mtls_trust_anchor", "bool", "false"),
    (
        "federation_config",
        "allow_sha1_signatures",
        "bool",
        "false",
    ),
    (
        "federation_config",
        "token_exchange_enabled",
        "bool",
        "false",
    ),
    (
        "federation_config",
        "token_exchange_accepted_audiences",
        "array<string>",
        "[]",
    ),
    (
        "federation_config",
        "token_exchange_scope_map_json",
        "string",
        "'{}'",
    ),
    (
        "federation_config",
        "allow_tenant_inheritance",
        "bool",
        "false",
    ),
    ("federation_config", "scopes", "array<string>", "[]"),
    (
        "federation_config",
        "allowed_issuer_tenants",
        "array<string>",
        "[]",
    ),
    ("federation_config", "require_pkce", "bool", "false"),
];

/// Make the rows of `db` as old as they are in a database of an early release.
async fn forget_the_later_columns(db: &Surreal<Any>) {
    // From level 4 on the engine refuses to add such a column to a table that
    // has rows, so there are none like these.
    exec(db, "ALTER DATABASE COMPATIBILITY 3").await;
    for (table, column, ..) in ADDED_LATER {
        for column in [&format!("{column}.*"), column] {
            exec(
                db,
                &format!("REMOVE FIELD IF EXISTS {column} ON TABLE {table}"),
            )
            .await;
        }
    }
    let mut columns: BTreeMap<_, Vec<_>> = BTreeMap::new();
    for (table, column, ..) in ADDED_LATER {
        columns.entry(table).or_default().push(column);
    }
    for (table, columns) in columns {
        exec(db, &format!("UPDATE {table} UNSET {}", columns.join(", "))).await;
    }
    for (table, column, kind, default) in ADDED_LATER {
        exec(
            db,
            &format!("DEFINE FIELD {column} ON TABLE {table} TYPE {kind} DEFAULT {default}"),
        )
        .await;
    }
}

async fn exec(db: &Surreal<Any>, statement: &str) {
    let done = db.query(statement).await.unwrap().check();
    assert!(done.is_ok(), "{statement}");
}

/// `assignments` on the row of `value`.
async fn set(db: &Surreal<Any>, value: &Sealed, assignments: &str) {
    let (table, id) = (value.table, &value.id);
    exec(db, &format!("UPDATE {table}:`{id}` SET {assignments}")).await;
}

/// One row the database does not let anybody update is one failure: the others
/// of its table and the later tables are done.
#[tokio::test]
async fn a_row_the_database_refuses_does_not_stop_the_rest() {
    let test = database().await;
    let db = &test.db;
    let keys = Keys::random();
    let old = config(AtRestFormat::Compat18, &keys, None);
    let new = config(AtRestFormat::Envelope, &keys, None);
    let population = Population::of(db, &old).await;
    forget_the_later_columns(db).await;
    let users = SurrealUserRepository::new(db.clone());
    let younger = users
        .create(CreateUser {
            tenant_id: population.tenant,
            username: "grace".into(),
            email: "grace@example.com".into(),
            password: axiam_test_support::test_password(),
            metadata: None,
        })
        .await
        .unwrap();
    let younger = Sealed {
        table: "user",
        id: younger.id.to_string(),
        column: "mfa_secret",
        shape: Shape::Text,
        key: 0,
        at: Location::mfa_secret(population.tenant, younger.id),
        secret: secret(),
    };
    younger.seal(db, &ring(&old, 0)).await;

    assert_eq!(rekey(db, &new, RekeyAction::Run).await, 1);
    let refused = |table| ADDED_LATER.iter().any(|(later, ..)| *later == table);
    for (table, report) in status(db, &new).await {
        let left = match refused(table) {
            _ if EXPIRING.contains(&table) => 1,
            true => values_in(table),
            false => 0,
        };
        assert_eq!(report.legacy, left, "{table}");
    }
    assert!(younger.opens_as_new(db, &ring(&new, 0)).await);

    let report = SurrealRekey::new(db.clone(), new.rekey_keys())
        .table(
            "user",
            RekeyMode::Rewrite {
                to: AtRestFormat::Envelope,
                dry_run: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(report.failures.len(), 1);
    assert_eq!(report.failures[0].id, population.sealed[0].id);
    let reason = &report.failures[0].reason;
    assert!(reason.contains("deletion_pending"), "{reason}");

    // The migration fills them in with what their readers have assumed.
    exec(db, "DELETE _migration WHERE version >= 147").await;
    axiam_db::run_migrations(db).await.unwrap();
    for (table, column, _, default) in ADDED_LATER {
        let missing: Vec<bool> = db
            .query(format!("SELECT VALUE {column} != {default} FROM {table}"))
            .await
            .unwrap()
            .take(0)
            .unwrap();
        assert!(!missing.is_empty(), "{table}");
        assert!(!missing.contains(&true), "{table}.{column}");
    }
    assert_eq!(rekey(db, &new, RekeyAction::Run).await, 0);
    population
        .assert_opens(db, &config(AtRestFormat::EnvelopeOnly, &keys, None), false)
        .await;
}

/// The engine quotes the value it refuses. That can be a secret.
#[tokio::test]
async fn a_refused_row_is_reported_without_its_content() {
    let test = database().await;
    let db = &test.db;
    let keys = Keys::random();
    let new = config(AtRestFormat::Envelope, &keys, None);
    let population = Population::of(db, &config(AtRestFormat::Compat18, &keys, None)).await;
    let hash: Option<String> = db
        .query("SELECT VALUE password_hash FROM ONLY user LIMIT 1")
        .await
        .unwrap()
        .take(0)
        .unwrap();
    let hash = hash.unwrap();
    // Later levels do not let a definition contradict the rows.
    exec(db, "ALTER DATABASE COMPATIBILITY 3").await;
    for definition in ["TYPE string ASSERT $value = 'other'", "TYPE int"] {
        exec(
            db,
            &format!("DEFINE FIELD OVERWRITE password_hash ON TABLE user {definition}"),
        )
        .await;
        let report = SurrealRekey::new(db.clone(), new.rekey_keys())
            .table(
                "user",
                RekeyMode::Rewrite {
                    to: AtRestFormat::Envelope,
                    dry_run: false,
                },
            )
            .await;
        let text = format!("{report:?}");
        assert!(!text.contains(&hash), "the report quotes the hash");
        for secret in population.secrets() {
            assert!(!text.contains(secret), "the report quotes a secret");
        }
        let report = report.expect("one row is not the whole table");
        let reason = &report.failures[0].reason;
        assert!(reason.contains("password_hash"), "{reason}");
    }
}

/// Under `envelope_only` the servers refuse an old-form value, also one that
/// somebody put there from a backup or from another row. `rekey` must not turn
/// it into one they accept.
#[tokio::test]
async fn rekey_does_not_launder_an_old_value_under_envelope_only() {
    let test = database().await;
    let db = &test.db;
    let (old_keys, new_keys) = (Keys::random(), Keys::random());
    let population = Population::of(db, &config(AtRestFormat::Envelope, &old_keys, None)).await;
    let only_new = config(AtRestFormat::EnvelopeOnly, &new_keys, Some(&old_keys));
    let victim = &population.sealed[0];
    assert_eq!((victim.table, victim.column), ("user", "mfa_secret"));
    let planted = ring(&config(AtRestFormat::Compat18, &old_keys, None), victim.key)
        .seal_text(&victim.at, secret().as_bytes())
        .unwrap();
    victim.put(db, Value::String(planted), None).await;
    let before = victim.stored(db).await;

    assert_eq!(rekey(db, &only_new, RekeyAction::DryRun).await, 1);
    assert_eq!(rekey(db, &only_new, RekeyAction::Status).await, 0);
    assert_eq!(rekey(db, &only_new, RekeyAction::Run).await, 1);
    assert!(victim.stored(db).await == before, "it was rewritten");
    // The other values, the pending one in the same row too, are done.
    let after = status(db, &only_new).await;
    for (table, report) in &after {
        let left = u64::from(*table == "user" || EXPIRING.contains(table));
        assert_eq!(report.other + report.legacy, left, "{table}");
    }

    // The way out for genuine leftovers.
    let accepting = config(AtRestFormat::Envelope, &new_keys, Some(&old_keys));
    assert_eq!(rekey(db, &accepting, RekeyAction::Run).await, 0);
    assert_eq!(rekey(db, &only_new, RekeyAction::Run).await, 0);
}

/// What is lost must not take what is not with it when the old key goes.
#[tokio::test]
async fn a_lost_value_does_not_hold_the_other_one_of_its_row() {
    let test = database().await;
    let db = &test.db;
    let (lost, old_keys, new_keys) = (Keys::random(), Keys::random(), Keys::random());
    let tenant = Uuid::new_v4();
    let id = webhook(db, tenant).await;
    let live = one_webhook(tenant, id, "secret", &secret());
    let previous = one_webhook(tenant, id, "previous_secret", &secret());
    let ring_of = |keys| ring(&config(AtRestFormat::Compat18, keys, None), 2);
    live.seal(db, &ring_of(&old_keys)).await;
    previous.seal(db, &ring_of(&lost)).await;
    let before = previous.stored(db).await;

    let during = config(AtRestFormat::Envelope, &new_keys, Some(&old_keys));
    assert_eq!(rekey(db, &during, RekeyAction::Run).await, 1);
    let after = config(AtRestFormat::EnvelopeOnly, &new_keys, None);
    assert!(
        live.opens(db, &ring(&after, 2)).await,
        "it needs the old key"
    );
    assert!(previous.stored(db).await == before);
    let report = &status(db, &during).await["webhook"];
    assert_eq!((report.current, report.other), (1, 1));
    let reason = &report.failures[0].reason;
    assert!(reason.contains("previous_secret:"), "{reason}");
}

/// More export files than are read at once.
#[tokio::test]
async fn every_export_file_is_counted() {
    let test = database().await;
    let db = &test.db;
    let new = config(AtRestFormat::Envelope, &Keys::random(), None);
    let tenant = Uuid::new_v4();
    let exports = SurrealExportJobRepository::new(db.clone());
    for _ in 0..12 {
        let input = CreateExportJob {
            tenant_id: tenant,
            user_id: Uuid::new_v4(),
        };
        let id = exports.create(input).await.unwrap().id;
        let value = Sealed {
            table: "export_job",
            id: id.to_string(),
            column: "encrypted_blob",
            shape: Shape::Split("blob_nonce"),
            key: 4,
            at: Location::export_blob(tenant, id),
            secret: secret(),
        };
        value.seal(db, &ring(&new, 4)).await;
    }
    assert_eq!(all_current(db, &new, "export_job").await, 12);
}

fn live() -> bool {
    std::env::var_os(LIVE_URL).is_some()
}

fn binary(args: &[&str], env: &[(&str, &str)]) -> std::process::Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_axiam-server"));
    command.args(args).current_dir(std::env::temp_dir());
    for (name, _) in std::env::vars().filter(|(name, _)| name.starts_with("AXIAM__")) {
        command.env_remove(name);
    }
    command.envs(env.iter().copied()).output().unwrap()
}

/// The command does not start the server's log, and a warning about the keys is
/// what explains why values do not open.
#[test]
fn warnings_go_to_stderr() {
    let key = hex::encode(random_key());
    let env = [
        ("AXIAM__DB__URL", "http://127.0.0.1:1"),
        ("AXIAM__AUTH__MFA_ENCRYPTION_KEY", key.as_str()),
        ("AXIAM__AUTH__MFA_ENCRYPTION_KEY_PREVIOUS", key.as_str()),
    ];
    let out = binary(&["rekey", "--status"], &env);
    assert_eq!(out.status.code(), Some(1), "there is no database here");
    assert!(out.stdout.is_empty(), "stdout is for the counts");
    let log = String::from_utf8(out.stderr).unwrap();
    assert!(!log.contains(&key), "it printed the key");
    assert!(log.contains("mfa_encryption_key_previous"), "{log}");
}

/// A token that lives shorter than a run is renewed before it ends.
#[tokio::test(flavor = "multi_thread")]
async fn the_connection_outlives_its_token() {
    let Ok(url) = std::env::var(LIVE_URL) else {
        eprintln!("{LIVE_URL} is not set: an embedded database has no tokens");
        return;
    };
    let test = database().await;
    let user = format!("rekey_{}", Uuid::new_v4().simple());
    exec(
        &test.db,
        &format!(
            "DEFINE USER {user} ON ROOT PASSWORD '{user}' ROLES OWNER \
             DURATION FOR TOKEN 3s, FOR SESSION NONE"
        ),
    )
    .await;
    let config = axiam_db::DbConfig {
        url,
        namespace: test.namespace.clone(),
        database: "test".into(),
        username: user.clone(),
        password: user.clone(),
        ..Default::default()
    };
    let pool = axiam_db::DbPool::connect_beside_servers(&config)
        .await
        .unwrap();
    let db = pool.handle_for_repo();
    for round in 0..40 {
        let answer = db.current().query("RETURN 1").await;
        assert!(answer.is_ok(), "signed out after {round} rounds");
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    exec(&test.db, &format!("REMOVE USER {user} ON ROOT")).await;
}

/// Refused before anything is connected to, where the configuration settles it:
/// there is no database here.
#[test]
fn the_binary_refuses_with_2_and_never_serves() {
    let url = ("AXIAM__DB__URL", "http://127.0.0.1:1");
    for (args, format) in [
        (vec!["rekey"], "compat_1_8"),
        (vec!["rekey", "--table", "user"], "compat_1_8"),
        (vec!["rekey", "--to-legacy"], "envelope"),
        (vec!["rekey", "--to-legacy"], "envelope_only"),
        (vec!["rekey", "--now"], "envelope"),
        (vec!["rekey", "--status", "--to-legacy"], "compat_1_8"),
        (vec!["--status", "rekey"], "compat_1_8"),
    ] {
        let out = binary(&args, &[url, (AT_REST_FORMAT_VAR, format)]);
        assert_eq!(out.status.code(), Some(2), "{args:?} in {format:?}");
        assert!(out.stdout.is_empty(), "{args:?}");
    }
    // With the variable unset the database says which format the installation
    // has, so there is nothing to refuse before it is read.
    let out = binary(&["rekey"], &[url, (AT_REST_FORMAT_VAR, "")]);
    assert_eq!(out.status.code(), Some(1), "there is no database here");
    assert!(out.stdout.is_empty());
    let out = binary(&["rekey", "--status"], &[(AT_REST_FORMAT_VAR, "envelop")]);
    assert_eq!(out.status.code(), Some(1), "a typo in the configuration");
}

/// The command as an operator runs it, against a server.
#[tokio::test(flavor = "multi_thread")]
async fn the_binary_rewrites_a_live_database() {
    let Ok(url) = std::env::var(LIVE_URL) else {
        eprintln!("{LIVE_URL} is not set: the binary was not run against a server");
        return;
    };
    let test = database().await;
    let db = &test.db;
    let (old, new) = (Keys::random(), Keys::random());
    let population = Population::of(db, &config(AtRestFormat::Compat18, &old, None)).await;

    // A user of its own, as SurrealDB makes one: to redefine it, as a server
    // does at start, would sign out every server that uses it.
    let user = format!("rekey_{}", Uuid::new_v4().simple());
    db.query(format!(
        "DEFINE USER {user} ON ROOT PASSWORD '{user}' ROLES OWNER"
    ))
    .await
    .unwrap()
    .check()
    .unwrap();
    let definition = async || {
        let info: Option<Object> = db.query("INFO FOR ROOT").await.unwrap().take(0).unwrap();
        match info.unwrap().get("users") {
            Some(Value::Object(users)) => users.get(user.as_str()).cloned().expect("the user"),
            _ => panic!("INFO FOR ROOT lists the users"),
        }
    };
    let defined = definition().await;

    let mut env = vec![
        ("AXIAM__DB__URL".to_owned(), url),
        ("AXIAM__DB__NAMESPACE".to_owned(), test.namespace.clone()),
        ("AXIAM__DB__DATABASE".to_owned(), "test".to_owned()),
        ("AXIAM__DB__USERNAME".to_owned(), user.clone()),
        ("AXIAM__DB__PASSWORD".to_owned(), user.clone()),
    ];
    let names = ["MFA", "OPAQUE", "PKI", "FEDERATION", "EMAIL", "DIRECTORY"];
    for (index, name) in names.into_iter().enumerate() {
        let name = match name {
            "OPAQUE" => "AXIAM__AUTH__OPAQUE_SETUP_KEY".to_owned(),
            name => format!("AXIAM__AUTH__{name}_ENCRYPTION_KEY"),
        };
        env.push((format!("{name}_PREVIOUS"), hex::encode(old.0[index])));
        env.push((name, hex::encode(new.0[index])));
    }
    let run = |args: &[&str], format| {
        let mut env: Vec<_> = env.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        env.push((AT_REST_FORMAT_VAR, format));
        let out = binary(args, &env);
        let text = String::from_utf8([out.stdout, out.stderr].concat()).unwrap();
        for secret in population.secrets() {
            assert!(!text.contains(secret), "{args:?} printed a secret");
        }
        (out.status.code(), text)
    };

    let (code, text) = run(&["rekey", "--status"], "compat_1_8");
    assert_eq!(code, Some(0), "{text}");
    let first = text.lines().next().unwrap();
    let header: Vec<_> = first.split_whitespace().collect();
    assert_eq!(header, ["table", "current", "other", "legacy"]);

    assert!(definition().await == defined, "the user was redefined");

    let (code, text) = run(&["rekey", "--table", "webhook"], "envelope");
    assert_eq!(code, Some(0), "{text}");
    let now = config(AtRestFormat::Envelope, &new, Some(&old));
    assert_eq!(status(db, &now).await["webhook"].current, 2);
    assert_eq!(status(db, &now).await["user"].current, 0);

    let (code, text) = run(&["rekey"], "envelope");
    assert_eq!(code, Some(0), "{text}");
    population.assert_opens(db, &now, true).await;
    let after = config(AtRestFormat::EnvelopeOnly, &new, None);
    population.assert_opens(db, &after, false).await;

    let (code, text) = run(&["rekey", "--to-legacy"], "compat_1_8");
    assert_eq!(code, Some(0), "{text}");
    assert!(definition().await == defined, "the user was redefined");
    db.query(format!("REMOVE USER {user} ON ROOT"))
        .await
        .unwrap()
        .check()
        .unwrap();
    for value in population.sealed.iter().filter(|value| !value.expires()) {
        assert!(value.opens_in_1_8(db, &new.0[value.key]).await);
    }
}
