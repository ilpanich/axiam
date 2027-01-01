//! Whether AXIAM still stands behind a certificate it issued, read from real
//! repositories: every CA above the leaf counts, not only the one that signed
//! it (TA-33).

use axiam_core::ca_keys::CaKeyCustody;
use axiam_core::models::certificate::{
    CertificateType, KeyAlgorithm, StoreCaCertificate, StoreCertificate,
};
use axiam_core::repository::{CaCertificateRepository, CertificateRepository};
use axiam_db::{SurrealCaCertificateRepository, SurrealCertificateRepository};
use axiam_oauth2::mtls::{
    InventoryCertificateLookup, IssuedCertificateLookup, IssuedCertificateStanding,
};
use chrono::{DateTime, Duration, Utc};
use sha2::{Digest, Sha256};
use surrealdb::Surreal;
use surrealdb::engine::local::{Db, Mem};
use uuid::Uuid;

struct Inventory {
    cas: SurrealCaCertificateRepository<Db>,
    certificates: SurrealCertificateRepository<Db>,
    organization: Uuid,
    tenant: Uuid,
}

impl Inventory {
    async fn new() -> Self {
        let db = Surreal::new::<Mem>(()).await.unwrap();
        db.use_ns("test").use_db("test").await.unwrap();
        axiam_db::run_migrations(&db).await.unwrap();
        Self {
            cas: SurrealCaCertificateRepository::new(db.clone()),
            certificates: SurrealCertificateRepository::new(db),
            organization: Uuid::new_v4(),
            tenant: Uuid::new_v4(),
        }
    }

    async fn ca(&self, parent_ca_id: Option<Uuid>, not_after: DateTime<Utc>) -> Uuid {
        let id = Uuid::new_v4();
        self.cas
            .create(StoreCaCertificate {
                id,
                organization_id: self.organization,
                tenant_id: parent_ca_id.map(|_| self.tenant),
                parent_ca_id,
                subject: "CA".into(),
                public_cert_pem: "-".into(),
                chain_pem: None,
                fingerprint: id.to_string(),
                key_algorithm: KeyAlgorithm::Ed25519,
                not_before: Utc::now() - Duration::days(30),
                not_after,
                encrypted_private_key: None,
                key_custody: CaKeyCustody::External,
                key_locator: None,
            })
            .await
            .unwrap();
        id
    }

    /// The standing of a good leaf that `issuer_ca_id` signed.
    async fn standing(&self, issuer_ca_id: Uuid) -> IssuedCertificateStanding {
        let der = issuer_ca_id.as_bytes();
        self.certificates
            .create(StoreCertificate {
                tenant_id: self.tenant,
                issuer_ca_id,
                subject: "client".into(),
                public_cert_pem: "-".into(),
                fingerprint: hex::encode(Sha256::digest(der)),
                cert_type: CertificateType::Service,
                key_algorithm: KeyAlgorithm::Ed25519,
                not_before: Utc::now() - Duration::days(1),
                not_after: Utc::now() + Duration::days(30),
                metadata: serde_json::json!({}),
                user_id: None,
            })
            .await
            .unwrap();
        InventoryCertificateLookup::new(self.certificates.clone(), self.cas.clone())
            .standing(der)
            .await
            .unwrap()
    }
}

#[tokio::test]
async fn a_leaf_stands_only_while_every_ca_above_it_does() {
    let inventory = Inventory::new().await;
    let later = Utc::now() + Duration::days(365);
    let stands = IssuedCertificateStanding::Active {
        tenant_id: inventory.tenant,
    };
    let root = inventory.ca(None, later).await;
    let signing = inventory.ca(Some(root), later).await;
    assert_eq!(inventory.standing(root).await, stands);
    assert_eq!(inventory.standing(signing).await, stands);

    let expired = inventory.ca(None, Utc::now() - Duration::days(1)).await;
    let revoked = inventory.ca(None, later).await;
    inventory
        .cas
        .revoke(inventory.organization, revoked)
        .await
        .unwrap();
    let mut wrong = Vec::new();
    for (parent, what) in [
        (expired, "expired"),
        (revoked, "revoked"),
        (Uuid::new_v4(), "gone"),
    ] {
        let signing = inventory.ca(Some(parent), later).await;
        if inventory.standing(signing).await != IssuedCertificateStanding::NotActive {
            wrong.push(what);
        }
    }
    assert!(wrong.is_empty(), "stands under a parent that is {wrong:?}");
}
