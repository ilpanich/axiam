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
use std::process::Command;

use axiam_core::at_rest::{AT_REST_FORMAT_VAR, AtRestFormat, AtRestKeyring, Location, Stored};
use axiam_core::ca_keys::CaKeyCustody;
use axiam_core::models::certificate::{KeyAlgorithm, StoreCaCertificate};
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
use axiam_core::models::webhook::CreateWebhook;
use axiam_core::repository::{
    CaCertificateRepository, ExportJobRepository, OpaqueServerSetupRepository,
    OrganizationRepository, PgpKeyRepository, SamlIdpCredentialRepository, TenantRepository,
    UserRepository, WebauthnCredentialRepository, WebhookRepository,
};
use axiam_db::repository::{RekeyMode, RekeyReport, SurrealRekey, rekey_tables};
use axiam_db::{
    SurrealCaCertificateRepository, SurrealExportJobRepository, SurrealOpaqueServerSetupRepository,
    SurrealOrganizationRepository, SurrealPgpKeyRepository, SurrealSamlIdpCredentialRepository,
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

    fn expires(&self) -> bool {
        EXPIRING.contains(&self.table)
    }
}

/// A database with a value of every field, and the tenant of all of them.
struct Population {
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
            tenant,
            sealed,
            stored,
        }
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

    // `envelope_only` still has to read what it is there to replace.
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

        let rest = run(config, to).await.unwrap();
        assert_eq!(rest.rewritten, 450 - part);
        assert_eq!(done(&status(db, config).await["webhook"]), 450);
        for webhook in &webhooks {
            assert!(webhook.opens(db, &ring).await);
        }
    }
}

/// Whatever a server writes while `rekey` runs is what stays.
#[tokio::test(flavor = "multi_thread")]
async fn a_concurrent_change_always_wins() {
    let test = database().await;
    let db = &test.db;
    let keys = Keys::random();
    let new = config(AtRestFormat::Envelope, &keys, None);
    let ring = ring(&new, 2);
    let legacy = ring.with_format(AtRestFormat::Compat18);
    let tenant = Uuid::new_v4();
    let id = webhook(db, tenant).await;
    let mut value = Sealed {
        table: "webhook",
        id: id.to_string(),
        column: "secret",
        shape: Shape::Text,
        key: 2,
        at: Location::webhook_secret(tenant, id),
        secret: secret(),
    };
    let rekey = SurrealRekey::new(db.clone(), new.rekey_keys());
    let mode = RekeyMode::Rewrite {
        to: AtRestFormat::Envelope,
        dry_run: false,
    };
    let webhooks = SurrealWebhookRepository::new(db.clone());
    for round in 0..60 {
        value.seal(db, &legacy).await;
        value.secret = secret();
        let sealed = legacy
            .seal_text(&value.at, value.secret.as_bytes())
            .unwrap();
        let change = async {
            tokio::time::sleep(std::time::Duration::from_micros(round * 100)).await;
            // An unconditional write, retried as the engine asks.
            axiam_db::helpers::retry_on_write_conflict(|| async {
                db.query("UPDATE type::record('webhook', $id) SET secret = $sealed")
                    .bind(("id", id.to_string()))
                    .bind(("sealed", sealed.clone()))
                    .await?
                    .check()
                    .map(drop)
            })
            .await
            .unwrap();
        };
        let (report, ()) = tokio::join!(rekey.table("webhook", mode), change);
        let report = report.unwrap();
        assert_eq!(report.rewritten + report.overtaken, 1, "round {round}");
        assert!(value.opens(db, &ring).await, "round {round}");
    }
    // The next run takes what the last one had to leave.
    rekey.table("webhook", mode).await.unwrap();
    assert_eq!(status(db, &new).await["webhook"].current, 1);
    let stored = webhooks.get_by_id(tenant, id).await.unwrap();
    assert!(ring.is_current(stored.secret.as_str()));
}

fn binary(args: &[&str], env: &[(&str, &str)]) -> std::process::Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_axiam-server"));
    command.args(args).current_dir(std::env::temp_dir());
    for (name, _) in std::env::vars().filter(|(name, _)| name.starts_with("AXIAM__")) {
        command.env_remove(name);
    }
    command.envs(env.iter().copied()).output().unwrap()
}

/// Refused before anything is connected to: there is no database here.
#[test]
fn the_binary_refuses_with_2_and_never_serves() {
    let url = ("AXIAM__DB__URL", "http://127.0.0.1:1");
    for (args, format) in [
        (vec!["rekey"], ""),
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
