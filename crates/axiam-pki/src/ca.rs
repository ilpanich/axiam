//! CA certificate generation and management service.

use axiam_core::ca_keys::{
    CaGenerationRequest, CaKeyCustody, CaKeyRef, CaKeyStore, IntermediateCaRequest,
    IntermediateSigningRequest, IntermediateSpec, KeyPurpose, StoredCaKey,
};
use axiam_core::error::{AxiamError, AxiamResult};
use axiam_core::models::certificate::{
    CaCertificate, CaKeyMove, CertificateStatus, CreateCaCertificate, CreateIntermediateCa,
    GeneratedCaCertificate, ImportCaCertificate, KeyAlgorithm, SignIntermediateCsr,
    StoreCaCertificate,
};
use axiam_core::repository::{CaCertificateRepository, PaginatedResult, Pagination};
use chrono::{DateTime, Duration, Utc};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use std::sync::Arc;
use tokio::sync::Semaphore;
use uuid::Uuid;
// Named imports rather than the prelude: the prelude re-exports a `time`
// module that shadows the `time` *crate` rcgen's validity fields are typed
// against, and the resulting error names a private struct rather than the
// shadowing.
use x509_parser::certificate::X509Certificate;
use x509_parser::prelude::FromDer;
use x509_parser::time::ASN1Time;
use zeroize::Zeroize;

use crate::ca_key_store::CaKeyCustodians;
use crate::ca_text::{certificate_pem, check_trust_anchor, only_certificate, recorded_certificate};
use crate::cert::{
    CUSTODIAN_REVOKE_ATTEMPTS, CUSTODIAN_REVOKE_BUDGET, CustodianRevocation, attempt_custodian,
    serial_hex,
};
use crate::crl::CrlDistribution;
use crate::crypto::{compute_fingerprint, generate_keypair, private_key_pem};
use crate::subject::{CsrSubject, SubjectNames};
use crate::subject::{check_common_name_reserved, subject_common_name};

pub use crate::config::PkiConfig;

/// Maximum validity for CA certificates: 20 years (7300 days).
///
/// Aligns with NIST SP 800-57 Part 1 Rev 5 recommendations for root CA
/// certificate lifetimes. Values above this are rejected to prevent
/// chrono/time overflow and to enforce security best practice.
pub const MAX_CA_VALIDITY_DAYS: u32 = 7300;

/// How long one custody migration keeps every other one off the same CA.
///
/// Longer than the custodians' own timeouts allow a migration to take (at most
/// five calls of 60 seconds each into Vault's PKI engine). It ends earlier when
/// the migration ends; only a migration that was cut off leaves it to expire.
const CUSTODY_LEASE: std::time::Duration = std::time::Duration::from_secs(600);

/// Service for CA certificate operations.
#[derive(Clone)]
pub struct CaService<R> {
    repo: R,
    #[allow(dead_code)]
    config: PkiConfig,
    /// Shared bounding semaphore for CPU-bound crypto (CQ-B02).
    crypto_semaphore: Arc<Semaphore>,
    /// How long an acquire of that semaphore waits before `503` (#671).
    permit_wait: std::time::Duration,
    /// Who holds the signing keys. See [`crate::ca_key_store`].
    custodians: Arc<CaKeyCustodians>,
    /// Where a parent CA's revocation list is published (#565). See
    /// [`Self::with_crl_distribution`].
    crl_distribution: Option<CrlDistribution>,
}

impl<R: CaCertificateRepository> CaService<R> {
    pub fn new(
        repo: R,
        config: PkiConfig,
        crypto_semaphore: Arc<Semaphore>,
        custodians: Arc<CaKeyCustodians>,
    ) -> Self {
        Self {
            repo,
            config,
            crypto_semaphore,
            permit_wait: crate::permit::DEFAULT_PERMIT_WAIT,
            custodians,
            crl_distribution: None,
        }
    }

    /// Write a CRL distribution point naming the parent's revocation list into
    /// every subordinate CA this service signs in-process (#565, T-102).
    ///
    /// The parent's list names a revoked tenant signing CA, and a relying party
    /// that walks the chain finds that list through this extension. The same
    /// rules as `CertService::with_crl_distribution`: `None` writes nothing,
    /// and an intermediate Vault's PKI engine creates carries Vault's profile.
    #[must_use]
    pub fn with_crl_distribution(mut self, distribution: Option<CrlDistribution>) -> Self {
        self.crl_distribution = distribution;
        self
    }

    /// Replace the default wait for a crypto permit with the deployment's
    /// `hash_acquire_timeout_secs` (#671).
    #[must_use]
    pub fn with_permit_wait(mut self, wait: std::time::Duration) -> Self {
        self.permit_wait = wait;
        self
    }

    /// Generate a new CA certificate.
    ///
    /// Two shapes, chosen by the configured custodian rather than by the
    /// caller, because the difference is a property of where keys live and not
    /// of what was asked for:
    ///
    /// * **AXIAM generates it.** A self-signed root, whose private key is
    ///   handed to the custodian and returned to the caller once. What every
    ///   custodian but one does.
    /// * **The custodian generates it.** Under `vault_pki`, Vault creates a
    ///   root and a signing intermediate beneath it, and there is no private
    ///   key to return because none ever existed here. [`GeneratedCaCertificate`]
    ///   omits the field rather than sending an empty one.
    pub async fn generate(
        &self,
        mut input: CreateCaCertificate,
    ) -> AxiamResult<GeneratedCaCertificate> {
        // DF-023. `subject` is a common name, not a distinguished name.
        // Normalised here, at the top, rather than where the DN is built:
        // this one value reaches the certificate, the `subject` column, and —
        // through the default below — the intermediate's subject too, and the
        // three have to agree. See [`crate::subject_common_name`].
        input.subject = subject_common_name(&input.subject)?;
        if let Some(intermediate) = input.intermediate_subject.take() {
            input.intermediate_subject = Some(subject_common_name(&intermediate)?);
        }
        for (name, what) in [
            (Some(&input.subject), "subject"),
            (input.intermediate_subject.as_ref(), "intermediate_subject"),
        ] {
            if let Some(name) = name {
                check_common_name_reserved(name, what, self.config.allow_system_common_names)?;
            }
        }

        if input.validity_days == 0 || input.validity_days > MAX_CA_VALIDITY_DAYS {
            return Err(AxiamError::Validation {
                message: format!(
                    "validity_days must be between 1 and {MAX_CA_VALIDITY_DAYS} \
                     (NIST SP 800-57 max for CA certificates)"
                ),
            });
        }
        if let Some(days) = input.intermediate_validity_days
            && (days == 0 || days > MAX_CA_VALIDITY_DAYS)
        {
            return Err(AxiamError::Validation {
                message: format!(
                    "intermediate_validity_days must be between 1 and {MAX_CA_VALIDITY_DAYS} \
                     (NIST SP 800-57 max for CA certificates)"
                ),
            });
        }

        // The id is minted here rather than by the repository because a
        // custodian outside the database addresses the key *by CA id*: the id
        // has to exist before the key is stored, and the key has to be stored
        // before the row. A custodian that refuses therefore stops the CA
        // existing at all, rather than leaving a certificate whose key is
        // nowhere and whose failure surfaces at the first issuance.
        let ca_id = Uuid::new_v4();
        let store = self.custodians.default_store()?;

        if store.generates_cas() {
            return self.generate_in_custodian(ca_id, input).await;
        }

        // CPU-bound: key generation and self-signing run on the blocking pool
        // under a permit (CQ-B02).
        let now = Utc::now();
        let not_before = now;
        let not_after = now
            .checked_add_signed(Duration::days(i64::from(input.validity_days)))
            .ok_or_else(|| AxiamError::Validation {
                message: "validity_days produces a date out of range".into(),
            })?;

        let key_algorithm = input.key_algorithm.clone();
        let subject = input.subject.clone();
        let not_before_ts = not_before.timestamp();
        let not_after_ts = not_after.timestamp();

        let (private_key_pem, public_cert_pem, fingerprint) = crate::permit::run_under_permit(
            &self.crypto_semaphore,
            self.permit_wait,
            move || -> AxiamResult<(String, String, String)> {
                let key_pair = generate_keypair(&key_algorithm)?;
                let private_key_pem = private_key_pem(&key_pair)?;

                let mut params = CertificateParams::new(Vec::<String>::new())
                    .map_err(|e| AxiamError::Certificate(e.to_string()))?;
                params.distinguished_name.push(DnType::CommonName, &subject);
                // One CA below it: a tenant signing CA, whose own path length
                // is zero ([`intermediate_params`]).
                params.is_ca = IsCa::Ca(BasicConstraints::Constrained(1));
                params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
                // #653: rcgen's default is a hash of the public key.
                params.serial_number = Some(crate::serial::random_serial());
                params.not_before = time::OffsetDateTime::from_unix_timestamp(not_before_ts)
                    .expect("valid timestamp");
                params.not_after = time::OffsetDateTime::from_unix_timestamp(not_after_ts)
                    .expect("valid timestamp");
                let cert = params
                    .self_signed(&key_pair)
                    .map_err(|e| AxiamError::Certificate(e.to_string()))?;

                let public_cert_pem = cert.pem();
                let fingerprint = compute_fingerprint(cert.der());
                Ok((private_key_pem, public_cert_pem, fingerprint))
            },
        )
        .await?;

        let stored = store
            .store(
                KeyPurpose::Ca,
                input.organization_id,
                ca_id,
                &private_key_pem,
            )
            .await?;
        let (encrypted_private_key, key_locator) = split_stored(stored);

        let record = StoreCaCertificate {
            id: ca_id,
            organization_id: input.organization_id,
            // An organization-level CA: the anchor, not something under a
            // tenant, and with no parent inside AXIAM.
            tenant_id: None,
            parent_ca_id: None,
            subject: input.subject,
            public_cert_pem,
            // A self-signed root is its own chain.
            chain_pem: None,
            fingerprint,
            key_algorithm: input.key_algorithm,
            not_before,
            not_after,
            encrypted_private_key,
            key_custody: store.custody(),
            key_locator,
        };

        let certificate = self.create_row(record).await?;

        Ok(GeneratedCaCertificate {
            certificate,
            private_key_pem: Some(private_key_pem),
        })
    }

    /// Write a CA's row. Every custodian has the key before this, so when the
    /// write fails, a key kept outside the row is released again if no row can
    /// ever name it (#1125). The error returned is the write's own.
    async fn create_row(&self, record: StoreCaCertificate) -> AxiamResult<CaCertificate> {
        let key_ref = record.key_locator.clone().map(|locator| CaKeyRef {
            organization_id: record.organization_id,
            ca_id: record.id,
            purpose: KeyPurpose::Ca,
            custody: record.key_custody,
            locator,
        });
        // The one trace of the key if the server stops before the row is
        // written. A locator is a path or an issuer id, not key material.
        if let Some(key_ref) = &key_ref {
            tracing::info!(
                organization_id = %key_ref.organization_id,
                ca_id = %key_ref.ca_id,
                custody = ?key_ref.custody,
                locator = %key_ref.locator,
                "CA private key stored; recording the CA"
            );
        }
        let error = match self.repo.create(record).await {
            Ok(certificate) => return Ok(certificate),
            Err(error) => error,
        };
        if let Some(key_ref) = key_ref {
            self.release_unrecorded_key(&key_ref, &error).await;
        }
        Err(error)
    }

    /// Delete the key of a CA whose row was not written.
    ///
    /// Only when the database rejected the write and a read then finds no row.
    /// After any other failure (a timeout, a lost connection) the statement may
    /// still commit after the read, and deleting the key of a CA that exists
    /// destroys the CA: the key is kept and named in the log instead.
    async fn release_unrecorded_key(&self, key_ref: &CaKeyRef, error: &AxiamError) {
        let deadline = tokio::time::Instant::now() + CUSTODIAN_REVOKE_BUDGET;
        let rejected = matches!(
            error,
            AxiamError::AlreadyExists { .. } | AxiamError::WriteContention
        );
        let absent = rejected
            && matches!(
                tokio::time::timeout_at(
                    deadline,
                    self.repo.get_by_id(key_ref.organization_id, key_ref.ca_id),
                )
                .await,
                Ok(Err(AxiamError::NotFound { .. }))
            );
        let released = if !absent {
            Err("the CA's row may exist".to_owned())
        } else {
            match self.custodians.store_for(key_ref.custody) {
                Ok(store) => match tokio::time::timeout_at(deadline, store.delete(key_ref)).await {
                    Ok(deleted) => deleted.map_err(|e| e.to_string()),
                    Err(_) => Err("the custodian did not answer in time".to_owned()),
                },
                Err(e) => Err(e.to_string()),
            }
        };
        if let Err(reason) = released {
            tracing::warn!(
                ca_id = %key_ref.ca_id,
                organization_id = %key_ref.organization_id,
                custody = %key_ref.custody,
                locator = %key_ref.locator,
                %reason,
                "a CA's row could not be written and its key was not deleted at the custodian; \
                 if the CA does not exist, delete the key there"
            );
        }
    }

    /// The `vault_pki` path: Vault makes the key, the root and the intermediate.
    ///
    /// Nothing here is CPU-bound — no key is generated in this process — so it
    /// deliberately does not take the crypto semaphore. Holding it across a
    /// network round trip to Vault would let one slow CA generation block every
    /// certificate issuance in the deployment, which is the opposite of what
    /// the semaphore is for.
    ///
    /// Everything the row records is parsed back out of the certificate Vault
    /// returned rather than taken from the request, for the same reason
    /// [`Self::import`] does it: Vault caps a TTL to the mount's
    /// `max_lease_ttl` and to the signing root's own expiry without failing the
    /// call, so a row built from the request would claim a validity window the
    /// certificate does not have.
    async fn generate_in_custodian(
        &self,
        ca_id: Uuid,
        input: CreateCaCertificate,
    ) -> AxiamResult<GeneratedCaCertificate> {
        let store = self.custodians.default_store()?;
        let intermediate = if input.issue_from_root {
            None
        } else {
            let subject = match &input.intermediate_subject {
                // Already through `subject_common_name` in `generate`.
                Some(given) => given.clone(),
                None => {
                    // #649 — the one name AXIAM composes itself. The root's
                    // subject passed the 64-character bound; the root's subject
                    // plus this suffix might not, and would otherwise reach the
                    // custodian (and the row) as an over-long common name.
                    let derived = format!("{} Intermediate Authority", input.subject);
                    if derived.chars().count() > crate::subject::MAX_COMMON_NAME_CHARS {
                        return Err(AxiamError::Validation {
                            message: format!(
                                "the default intermediate subject (the subject plus \" \
                                 Intermediate Authority\") would exceed {} characters; give \
                                 intermediate_subject",
                                crate::subject::MAX_COMMON_NAME_CHARS
                            ),
                        });
                    }
                    derived
                }
            };
            Some(IntermediateSpec {
                subject,
                validity_days: input
                    .intermediate_validity_days
                    .unwrap_or(input.validity_days),
            })
        };

        let generated = store
            .generate_ca(&CaGenerationRequest {
                organization_id: input.organization_id,
                ca_id,
                subject: input.subject,
                key_algorithm: input.key_algorithm,
                validity_days: input.validity_days,
                intermediate,
            })
            .await?;

        let parsed = parse_ca_certificate(&generated.certificate_pem)?;
        let record = StoreCaCertificate {
            id: ca_id,
            organization_id: input.organization_id,
            tenant_id: None,
            parent_ca_id: None,
            subject: parsed.subject,
            public_cert_pem: generated.certificate_pem,
            chain_pem: (!generated.chain_pem.is_empty()).then(|| join_pem(&generated.chain_pem)),
            fingerprint: parsed.fingerprint,
            key_algorithm: parsed.key_algorithm,
            not_before: parsed.not_before,
            not_after: parsed.not_after,
            encrypted_private_key: None,
            key_custody: store.custody(),
            key_locator: Some(generated.locator),
        };

        let certificate = self.create_row(record).await?;
        Ok(GeneratedCaCertificate {
            certificate,
            // There is nothing to return, and that is the point of this
            // custodian rather than an omission.
            private_key_pem: None,
        })
    }

    /// Import a CA an organization already has (BYOK).
    ///
    /// The other way a CA comes to exist. Generation makes a key AXIAM chose;
    /// this takes one from an offline root, an existing internal PKI or an HSM
    /// ceremony, and puts AXIAM in the chain rather than at the top of it.
    ///
    /// Everything the row records — subject, validity window, key algorithm,
    /// fingerprint — is parsed out of the supplied certificate rather than
    /// taken from the request. A caller could otherwise claim a subject or a
    /// validity window the certificate does not have, and AXIAM would enforce
    /// the claim while every relying party read the certificate.
    ///
    /// A supplied private key is verified to belong to the certificate before
    /// anything is written. Storing a mismatched pair would produce a CA that
    /// looks issuable and fails at the first signature, with a message about
    /// key parsing that names nothing an operator did.
    ///
    /// The text must hold exactly one certificate, and one the TLS stack takes
    /// as a trust anchor. It is stored as encoded here, not as supplied
    /// (S4-AB1).
    pub async fn import(&self, mut input: ImportCaCertificate) -> AxiamResult<CaCertificate> {
        let der = only_certificate(&input.public_cert_pem)?;
        input.public_cert_pem = certificate_pem(&der);
        let parsed = parse_ca_certificate(&input.public_cert_pem)?;
        check_trust_anchor(&der).map_err(|e| AxiamError::Validation {
            message: format!("the supplied CA certificate cannot be used as a trust anchor: {e}"),
        })?;

        if let Some(ref key_pem) = input.private_key_pem {
            verify_key_matches_certificate(key_pem, &input.public_cert_pem)?;
        }

        let ca_id = Uuid::new_v4();
        let (encrypted_private_key, key_locator, custody) = match input.private_key_pem {
            Some(ref key_pem) => {
                let store = self.custodians.default_store()?;
                // `import_ca` rather than `store`: a custodian that is itself a
                // PKI — Vault's engine — takes the key and the certificate it
                // belongs to as one bundle and has nowhere to put a key alone.
                // Every other custodian ignores the certificate.
                let stored = store
                    .import_ca(
                        input.organization_id,
                        ca_id,
                        &input.public_cert_pem,
                        key_pem,
                    )
                    .await?;
                let (inline, locator) = split_stored(stored);
                (inline, locator, store.custody())
            }
            // No key: a trust anchor and nothing more. Recorded as `External`
            // so the signing path can say why it cannot issue instead of
            // failing on an absent ciphertext.
            None => (None, None, CaKeyCustody::External),
        };

        let record = StoreCaCertificate {
            id: ca_id,
            organization_id: input.organization_id,
            tenant_id: None,
            parent_ca_id: None,
            subject: parsed.subject,
            public_cert_pem: input.public_cert_pem,
            // Whatever chain an imported CA has is held by whoever imported it;
            // AXIAM records what it was given and does not invent the rest.
            chain_pem: None,
            fingerprint: parsed.fingerprint,
            key_algorithm: parsed.key_algorithm,
            not_before: parsed.not_before,
            not_after: parsed.not_after,
            encrypted_private_key,
            key_custody: custody,
            key_locator,
        };

        self.create_row(record).await
    }

    /// Create a tenant signing CA beneath one of the organization's CAs.
    ///
    /// The intermediate that stands between the organization's trust anchor and
    /// a tenant's user, service and device certificates. AXIAM generates its
    /// key — or the custodian does, under `vault_pki` — and the parent signs
    /// it. The private key is returned exactly once, on the same terms as any
    /// other generated key, and under `vault_pki` there is none to return.
    ///
    /// It is constrained to a path length of zero: it signs leaves and cannot
    /// mint further CAs. Nothing in AXIAM issues a third tier, and an
    /// unconstrained intermediate would be a capability every relying party
    /// downstream had to trust for no gain.
    pub async fn generate_intermediate(
        &self,
        mut input: CreateIntermediateCa,
    ) -> AxiamResult<GeneratedCaCertificate> {
        // DF-023, as in [`Self::generate`]: one common name, agreed between
        // the certificate's DN and the row that describes it.
        input.subject = subject_common_name(&input.subject)?;
        check_common_name_reserved(
            &input.subject,
            "subject",
            self.config.allow_system_common_names,
        )?;

        if input.validity_days == 0 || input.validity_days > MAX_CA_VALIDITY_DAYS {
            return Err(AxiamError::Validation {
                message: format!(
                    "validity_days must be between 1 and {MAX_CA_VALIDITY_DAYS} \
                     (NIST SP 800-57 max for CA certificates)"
                ),
            });
        }

        let parent = self
            .load_signing_parent(input.organization_id, input.parent_ca_id)
            .await?;
        let (not_before, not_after) = intermediate_window(&parent, input.validity_days)?;

        let ca_id = Uuid::new_v4();
        // Two custodians, and they are not always the same one. The parent's is
        // where its key *is* — recorded per CA, so a deployment that adopted
        // Vault after generating a root still finds that root's key sealed into
        // its row. The default is where the deployment keeps keys *now*, and
        // that is where this new key belongs: an intermediate generated today
        // under a Vault-configured server goes to Vault, whatever the parent
        // predates.
        let parent_store = self.custodians.store_for(parent.key_custody)?;
        let child_store = self.custodians.default_store()?;

        // A custodian that signs on AXIAM's behalf also *creates* on AXIAM's
        // behalf: asking it to sign a key generated here would defeat the
        // property that makes it worth using.
        if parent_store.signs_remotely() {
            let parent_ref = Self::key_ref(&parent);
            let created = parent_store
                .generate_intermediate_ca(
                    &parent_ref,
                    &IntermediateCaRequest {
                        organization_id: input.organization_id,
                        ca_id,
                        subject: input.subject.clone(),
                        key_algorithm: input.key_algorithm,
                        validity_days: window_days(not_before, not_after),
                    },
                )
                .await?;

            // What the custodian produced, not what was asked for — Vault caps
            // a TTL to the mount's maximum and to the signer's own expiry
            // without failing the call.
            let parsed = parse_ca_certificate(&created.certificate_pem)?;
            let certificate = self
                .create_row(StoreCaCertificate {
                    id: ca_id,
                    organization_id: input.organization_id,
                    tenant_id: Some(input.tenant_id),
                    parent_ca_id: Some(parent.id),
                    subject: parsed.subject,
                    public_cert_pem: created.certificate_pem,
                    chain_pem: (!created.chain_pem.is_empty())
                        .then(|| join_pem(&created.chain_pem)),
                    fingerprint: parsed.fingerprint,
                    key_algorithm: parsed.key_algorithm,
                    not_before: parsed.not_before,
                    not_after: parsed.not_after,
                    encrypted_private_key: None,
                    key_custody: parent_store.custody(),
                    key_locator: Some(created.locator),
                })
                .await?;
            return Ok(GeneratedCaCertificate {
                certificate,
                private_key_pem: None,
            });
        }

        let parent_ref = Self::key_ref(&parent);
        let mut parent_key_pem = parent_store
            .load(&parent_ref, parent.encrypted_private_key.as_deref())
            .await?
            .to_string();

        let parent_cert_pem = parent.public_cert_pem.clone();
        let subject = input.subject.clone();
        let key_algorithm = input.key_algorithm.clone();
        let not_before_ts = not_before.timestamp();
        let not_after_ts = not_after.timestamp();
        let crl_points = self.crl_points_under(&parent);

        let (private_key_pem, public_cert_pem, fingerprint) = crate::permit::run_under_permit(
            &self.crypto_semaphore,
            self.permit_wait,
            move || -> AxiamResult<(String, String, String)> {
                let parent_key = KeyPair::from_pem(&parent_key_pem).map_err(|e| {
                    AxiamError::Certificate(format!("invalid parent CA private key: {e}"))
                })?;
                // Scrubbed as soon as it is parsed, the same as the leaf path.
                parent_key_pem.zeroize();

                // The issuer DN comes from the parent's stored certificate, not
                // its mutable `subject` column, so what the child names as its
                // issuer can never drift from what the parent actually is.
                let issuer =
                    Issuer::from_ca_cert_pem(&parent_cert_pem, parent_key).map_err(|e| {
                        AxiamError::Certificate(format!("invalid parent CA certificate PEM: {e}"))
                    })?;

                let key_pair = generate_keypair(&key_algorithm)?;
                let private_key_pem = private_key_pem(&key_pair)?;

                let mut params = intermediate_params(&subject, not_before_ts, not_after_ts)?;
                params.use_authority_key_identifier_extension = true;
                params.crl_distribution_points = crl_points;

                let cert = params.signed_by(&key_pair, &issuer).map_err(|e| {
                    AxiamError::Certificate(format!("intermediate CA signing failed: {e}"))
                })?;
                let public_cert_pem = cert.pem();
                let fingerprint = compute_fingerprint(cert.der());
                Ok((private_key_pem, public_cert_pem, fingerprint))
            },
        )
        .await?;

        // `import_ca` rather than `store`, because the certificate and the key
        // are both in hand and a custodian that is itself a PKI takes them
        // together: under `vault_pki` this imports the intermediate into Vault
        // as an issuer Vault can then sign leaves with, and under `vault` it
        // falls through to `store` and the key goes to Vault's KV engine. The
        // one custodian that keeps it here is `database`, and only because that
        // is what the deployment asked for.
        let stored = child_store
            .import_ca(
                input.organization_id,
                ca_id,
                &public_cert_pem,
                &private_key_pem,
            )
            .await?;
        let (encrypted_private_key, key_locator) = split_stored(stored);

        let certificate = self
            .create_row(StoreCaCertificate {
                id: ca_id,
                organization_id: input.organization_id,
                tenant_id: Some(input.tenant_id),
                parent_ca_id: Some(parent.id),
                subject: input.subject,
                public_cert_pem,
                chain_pem: Some(chain_below(&parent)?),
                fingerprint,
                key_algorithm: input.key_algorithm,
                not_before,
                not_after,
                encrypted_private_key,
                key_custody: child_store.custody(),
                key_locator,
            })
            .await?;

        Ok(GeneratedCaCertificate {
            certificate,
            private_key_pem: Some(private_key_pem),
        })
    }

    /// Sign a tenant's own certificate signing request as a signing CA.
    ///
    /// The BYOK counterpart to [`Self::generate_intermediate`]. The key behind
    /// the CSR was generated by whoever produced it and never reaches AXIAM, so
    /// there is nothing to return once and nothing to take custody of: the row
    /// records custody `External`, and issuance against this CA happens
    /// wherever the key actually lives.
    ///
    /// The CSR's common name and country are honoured, its `O` and `OU` only
    /// as far as they match `names` (H-056; under `vault_pki` a mismatch is
    /// refused), and nothing else of its subject. Its requested extensions are
    /// not honoured. A
    /// request that asked to be an unconstrained CA, or a TLS server, would
    /// otherwise decide its own powers — AXIAM decides them, and they are
    /// exactly "sign leaves".
    pub async fn sign_intermediate_csr(
        &self,
        input: SignIntermediateCsr,
        names: &SubjectNames,
    ) -> AxiamResult<CaCertificate> {
        if input.validity_days == 0 || input.validity_days > MAX_CA_VALIDITY_DAYS {
            return Err(AxiamError::Validation {
                message: format!(
                    "validity_days must be between 1 and {MAX_CA_VALIDITY_DAYS} \
                     (NIST SP 800-57 max for CA certificates)"
                ),
            });
        }

        let parent = self
            .load_signing_parent(input.organization_id, input.parent_ca_id)
            .await?;
        let (not_before, not_after) = intermediate_window(&parent, input.validity_days)?;

        // Parsed here rather than inside the signing task so that a malformed
        // CSR — by far the likeliest failure on this endpoint — is a 400 naming
        // the request, not a 500 out of a custodian. The key meets the same
        // rules as on the leaf path, ahead of either custody path.
        let facts = inspect_csr(&input.csr_pem)?;
        check_csr_modulus(&facts)?;
        check_common_name_reserved(
            &facts.common_name,
            CSR_COMMON_NAME,
            self.config.allow_system_common_names,
        )?;
        let csr_subject = facts.common_name;
        let csr_names = facts.subject;

        let ca_id = Uuid::new_v4();
        let parent_store = self.custodians.store_for(parent.key_custody)?;

        if parent_store.signs_remotely() {
            csr_names.refuse_foreign(names)?;
            let parent_ref = Self::key_ref(&parent);
            let signed = parent_store
                .sign_intermediate_csr(
                    &parent_ref,
                    &IntermediateSigningRequest {
                        csr_pem: input.csr_pem,
                        subject: csr_subject,
                        // `sign-intermediate` reads nothing off the CSR's
                        // subject, so what is kept has to be stated.
                        country: csr_names
                            .kept_country()
                            .map(str::to_owned)
                            .into_iter()
                            .collect(),
                        organization: csr_names.kept_organization(names).map(str::to_owned),
                        organizational_unit: csr_names.kept_unit(names).map(str::to_owned),
                        ttl_seconds: (not_after - not_before).num_seconds(),
                    },
                )
                .await?;

            let parsed = parse_ca_certificate(&signed.certificate_pem)?;
            return self
                .create_row(StoreCaCertificate {
                    id: ca_id,
                    organization_id: input.organization_id,
                    tenant_id: Some(input.tenant_id),
                    parent_ca_id: Some(parent.id),
                    subject: parsed.subject,
                    public_cert_pem: signed.certificate_pem,
                    chain_pem: (!signed.chain_pem.is_empty()).then(|| join_pem(&signed.chain_pem)),
                    fingerprint: parsed.fingerprint,
                    key_algorithm: parsed.key_algorithm,
                    not_before: parsed.not_before,
                    not_after: parsed.not_after,
                    encrypted_private_key: None,
                    // AXIAM never held this key and never will. `External` is
                    // what stops the issuance path offering to sign with a key
                    // that is not here.
                    key_custody: CaKeyCustody::External,
                    key_locator: None,
                })
                .await;
        }

        let parent_ref = Self::key_ref(&parent);
        let mut parent_key_pem = parent_store
            .load(&parent_ref, parent.encrypted_private_key.as_deref())
            .await?
            .to_string();

        let parent_cert_pem = parent.public_cert_pem.clone();
        let csr_pem = input.csr_pem.clone();
        let subject = csr_subject.clone();
        let distinguished_name = csr_names.distinguished_name(names, &csr_subject);
        let not_before_ts = not_before.timestamp();
        let not_after_ts = not_after.timestamp();
        let crl_points = self.crl_points_under(&parent);

        let (public_cert_pem, fingerprint) = crate::permit::run_under_permit(
            &self.crypto_semaphore,
            self.permit_wait,
            move || -> AxiamResult<(String, String)> {
                let parent_key = KeyPair::from_pem(&parent_key_pem).map_err(|e| {
                    AxiamError::Certificate(format!("invalid parent CA private key: {e}"))
                })?;
                parent_key_pem.zeroize();

                let issuer =
                    Issuer::from_ca_cert_pem(&parent_cert_pem, parent_key).map_err(|e| {
                        AxiamError::Certificate(format!("invalid parent CA certificate PEM: {e}"))
                    })?;

                // The request's own signature — the only proof that whoever
                // sent it holds the matching private key — was verified by
                // `inspect_csr` on these bytes.
                // Only the public key is taken from it.
                let public_key = csr_public_key(&csr_pem)?;
                // Everything the request asked to be, overwritten by what AXIAM
                // has decided it is — the DN included, so the row and the
                // certificate cannot disagree.
                let mut params = intermediate_params(&subject, not_before_ts, not_after_ts)?;
                params.distinguished_name = distinguished_name;
                params.use_authority_key_identifier_extension = true;
                params.crl_distribution_points = crl_points;

                let cert = params.signed_by(&public_key, &issuer).map_err(|e| {
                    AxiamError::Certificate(format!("intermediate CA signing failed: {e}"))
                })?;
                let public_cert_pem = cert.pem();
                let fingerprint = compute_fingerprint(cert.der());
                Ok((public_cert_pem, fingerprint))
            },
        )
        .await?;

        // Read back out of the certificate that was produced: the key algorithm
        // is the CSR's, not anything the caller stated, and the row must say
        // what the certificate says.
        let parsed = parse_ca_certificate(&public_cert_pem)?;

        self.create_row(StoreCaCertificate {
            id: ca_id,
            organization_id: input.organization_id,
            tenant_id: Some(input.tenant_id),
            parent_ca_id: Some(parent.id),
            subject: parsed.subject,
            public_cert_pem,
            chain_pem: Some(chain_below(&parent)?),
            fingerprint,
            key_algorithm: parsed.key_algorithm,
            not_before: parsed.not_before,
            not_after: parsed.not_after,
            encrypted_private_key: None,
            key_custody: CaKeyCustody::External,
            key_locator: None,
        })
        .await
    }

    /// Load the CA that is about to sign, refusing every state it cannot sign in.
    ///
    /// Each refusal exists because the alternative is a certificate that looks
    /// issued and is not trusted: an expired parent produces a chain no
    /// validator accepts, a revoked one produces a chain every validator
    /// rejects on purpose, and a parent AXIAM holds no key for produces a
    /// failure several layers down that names a decryption error rather than
    /// the missing key.
    async fn load_signing_parent(
        &self,
        organization_id: Uuid,
        parent_ca_id: Uuid,
    ) -> AxiamResult<CaCertificate> {
        let parent = self.repo.get_by_id(organization_id, parent_ca_id).await?;

        if parent.tenant_id.is_some() {
            return Err(AxiamError::Validation {
                message: "that CA is itself a tenant signing CA, which is constrained to a \
                          path length of zero and cannot sign another CA: choose an \
                          organization CA as the parent"
                    .into(),
            });
        }
        if parent.status != CertificateStatus::Active {
            return Err(AxiamError::Validation {
                message: "the parent CA is not active".into(),
            });
        }
        let now = Utc::now();
        if now < parent.not_before || now > parent.not_after {
            return Err(AxiamError::Validation {
                message: "the parent CA is expired or not yet valid".into(),
            });
        }
        if parent.key_custody == CaKeyCustody::External {
            return Err(AxiamError::Validation {
                message: "AXIAM holds no private key for that CA — it was imported as a trust \
                          anchor only, so it can be trusted but cannot sign"
                    .into(),
            });
        }
        Ok(parent)
    }

    /// The organization's own CAs and the signing CAs of `visible_tenants` —
    /// the list for a caller that may not read every tenant's (C2, #930).
    pub async fn list_visible_to(
        &self,
        organization_id: Uuid,
        visible_tenants: &[Uuid],
        pagination: Pagination,
    ) -> AxiamResult<PaginatedResult<CaCertificate>> {
        self.repo
            .list_visible_to(organization_id, visible_tenants, pagination)
            .await
    }

    /// The signing CAs belonging to one tenant.
    pub async fn list_by_tenant(
        &self,
        organization_id: Uuid,
        tenant_id: Uuid,
        pagination: Pagination,
    ) -> AxiamResult<PaginatedResult<CaCertificate>> {
        self.repo
            .list_by_tenant(organization_id, tenant_id, pagination)
            .await
    }

    /// A [`CaKeyRef`] for one CA, for the signing path to load its key with.
    /// The distribution point a certificate `parent` signs carries — its
    /// list's URL — or none when the deployment publishes no base URL.
    fn crl_points_under(&self, parent: &CaCertificate) -> Vec<rcgen::CrlDistributionPoint> {
        self.crl_distribution
            .as_ref()
            .map(|d| d.point_for(parent))
            .into_iter()
            .collect()
    }

    pub fn key_ref(certificate: &CaCertificate) -> CaKeyRef {
        CaKeyRef {
            organization_id: certificate.organization_id,
            ca_id: certificate.id,
            purpose: KeyPurpose::Ca,
            custody: certificate.key_custody,
            locator: certificate.key_locator.clone().unwrap_or_default(),
        }
    }

    pub async fn get(&self, organization_id: Uuid, id: Uuid) -> AxiamResult<CaCertificate> {
        self.repo.get_by_id(organization_id, id).await
    }

    /// Move a CA's signing key to the deployment's currently configured
    /// custodian.
    ///
    /// # Why this exists
    ///
    /// Custody is recorded per CA, not read from configuration, and that is
    /// deliberate: a deployment that adopts Vault keeps issuing from the CAs it
    /// already has, whose keys are still sealed into their rows. The cost of
    /// that design is that adopting Vault changes nothing about the keys you
    /// already have — they stay in the database, forever, unless something
    /// moves them. This is that something.
    ///
    /// Without it the only route from database custody to Vault is to generate
    /// a new CA and re-issue every leaf certificate beneath it, which for a
    /// trust anchor means touching every relying party. That is a real
    /// migration for a real reason; it is not a reasonable price for changing
    /// where a key is filed.
    ///
    /// # Order of operations
    ///
    /// Copy first, record second, delete last:
    ///
    /// 1. Load the key from the custodian the **row** names.
    /// 2. Hand it to the configured custodian.
    /// 3. Update the row — new custody, new locator, and the row's own
    ///    ciphertext cleared in the same statement.
    /// 4. Best-effort release from the old custodian.
    ///
    /// All of it under a lease on the CA ([`CUSTODY_LEASE`]), so that two
    /// migrations never work on the same copy: a key is deleted at a custodian
    /// only by the migration that holds the lease at that moment.
    ///
    /// A failure at step 1 or 2 leaves the CA exactly as it was: the row still
    /// names the old custodian, which still holds the key, and issuance is
    /// unaffected. A failure at step 3 releases the copy made at step 2, unless
    /// the row names it after all. A failure at step 4 leaves the key at the
    /// old custodian, which is a CA signing key that still has to be deleted
    /// there. What must never happen is the reverse order, which would delete a
    /// key the new custodian had not accepted.
    ///
    /// # When AXIAM stops between step 2 and step 3
    ///
    /// The copy stays at the target and no row names it. In Vault's KV engine it
    /// is a secret at this CA's own path, which running the migration again
    /// overwrites. In Vault's PKI engine it is a **live issuer**: whoever may
    /// call the mount can sign with it, until the migration is run again, which
    /// finds and records it ([`crate::VaultPkiCaKeyStore`]), or an operator
    /// deletes it. The lease of the migration that stopped runs out first.
    ///
    /// # Errors
    ///
    /// - The CA is revoked, expired or not yet valid (`Conflict`), including a
    ///   revocation that arrives while the key is being copied.
    /// - Another migration of this CA is under way (`Conflict`).
    /// - No custodian configured, or the CA is already under the configured one.
    /// - The CA is under `external` custody: AXIAM holds no key to move.
    /// - The CA is under a custodian that will not hand its key over
    ///   (`vault_pki`). That is the stronger property, not a limitation to work
    ///   around, and moving *out* of it would weaken the CA.
    pub async fn migrate_key_custody(
        &self,
        organization_id: Uuid,
        id: Uuid,
    ) -> AxiamResult<CaCertificate> {
        let certificate = self.repo.get_by_id(organization_id, id).await?;
        // H-055: a revoked or expired CA still holds a sealed key. Moving it —
        // into Vault's PKI engine above all — would make it a live issuer.
        // The row update below repeats the status test, so a revocation that
        // lands after this line still wins.
        let now = Utc::now();
        if certificate.status != CertificateStatus::Active
            || now < certificate.not_before
            || now > certificate.not_after
        {
            return Err(AxiamError::Conflict {
                reason: "only an active, currently valid CA can have its key moved".into(),
            });
        }
        let target = self.custodians.default_store()?;

        if certificate.key_custody == target.custody() {
            return Err(AxiamError::Validation {
                message: format!(
                    "this CA's key is already held by the `{}` custodian",
                    target.custody()
                ),
            });
        }
        if certificate.key_custody == CaKeyCustody::External {
            return Err(AxiamError::Validation {
                message: "AXIAM holds no private key for this CA, so there is nothing to \
                          move. It was imported as a trust anchor only."
                    .into(),
            });
        }

        let source = self.custodians.store_for(certificate.key_custody)?;
        if source.signs_remotely() {
            return Err(AxiamError::Validation {
                message: format!(
                    "this CA's key is held by the `{}` custodian, which never hands it \
                     over — that is a stronger property than the target offers, and \
                     moving out of it would weaken the CA",
                    certificate.key_custody
                ),
            });
        }

        let lease = Uuid::new_v4();
        let Some(certificate) = self
            .repo
            .claim_custody_lease(
                organization_id,
                id,
                certificate.key_custody,
                lease,
                CUSTODY_LEASE,
            )
            .await?
        else {
            let row = self.repo.get_by_id(organization_id, id).await?;
            let reason = if row.status != CertificateStatus::Active {
                "only an active, currently valid CA can have its key moved".into()
            } else if row.key_custody != certificate.key_custody {
                format!(
                    "this CA's key was moved to the `{}` custodian meanwhile",
                    row.key_custody
                )
            } else {
                "another migration of this CA's key is under way, or was cut off less than ten \
                 minutes ago"
                    .into()
            };
            return Err(AxiamError::Conflict { reason });
        };

        let moved = self.move_key(&certificate, source, target, lease).await;
        if let Err(error) = self
            .repo
            .release_custody_lease(organization_id, id, lease)
            .await
        {
            tracing::warn!(
                %error,
                %organization_id,
                ca_id = %id,
                "the lease of a custody migration could not be given back; the next migration \
                 of this CA is refused until it expires"
            );
        }
        moved
    }

    /// Whether the copy of this CA's key that its row (which names `custody`)
    /// does not name may be deleted: `lease` is extended, so that no other
    /// migration can be using it, or the CA is gone or no longer active, so
    /// that none can start or be recorded. `false` when that cannot be told.
    async fn may_delete_copy(
        &self,
        organization_id: Uuid,
        id: Uuid,
        custody: CaKeyCustody,
        lease: Uuid,
    ) -> bool {
        match self
            .repo
            .claim_custody_lease(organization_id, id, custody, lease, CUSTODY_LEASE)
            .await
        {
            Ok(Some(_)) => true,
            Ok(None) => match self.repo.get_by_id(organization_id, id).await {
                Ok(row) => row.status != CertificateStatus::Active,
                Err(e) => matches!(e, AxiamError::NotFound { .. }),
            },
            Err(_) => false,
        }
    }

    /// The four steps of [`Self::migrate_key_custody`], under `lease`.
    async fn move_key(
        &self,
        certificate: &CaCertificate,
        source: &dyn CaKeyStore,
        target: &dyn CaKeyStore,
        lease: Uuid,
    ) -> AxiamResult<CaCertificate> {
        let (organization_id, id) = (certificate.organization_id, certificate.id);
        let key_ref = Self::key_ref(certificate);
        let recorded = recorded_certificate(certificate)?;
        let private_key_pem = source
            .load(&key_ref, certificate.encrypted_private_key.as_deref())
            .await?;

        // `import_ca` rather than `store`: a custodian that is a PKI rather
        // than a safe needs the certificate alongside the key, and every other
        // custodian's default body ignores it and calls `store`.
        let stored = target
            .import_ca(organization_id, id, &recorded.pem, &private_key_pem)
            .await?;
        // Both halves, not just the locator: an inlining custodian (database)
        // hands back ciphertext and no locator, and the row's column is the
        // only place it has to live. Discarding it here wrote `custody =
        // database` beside an empty key column and then released the source
        // copy, which destroyed the signing key.
        let (ciphertext, locator) = split_stored(stored);

        let updated = match self
            .repo
            .update_key_custody(
                organization_id,
                id,
                CaKeyMove {
                    from: certificate.key_custody,
                    to: target.custody(),
                    lease,
                    key_locator: locator.clone(),
                    encrypted_private_key: ciphertext,
                },
            )
            .await
        {
            Ok(updated) => updated,
            Err(e) => {
                // The copy at the target is a live issuer under Vault's PKI
                // engine, so it goes unless the row names it. `Conflict` and
                // `NotFound` mean nothing was written. Any other error may have
                // come after the write, so the row is asked, or before it: the
                // statement can still arrive while this migration holds the
                // lease, so a row that has not moved does not free the copy.
                match self.repo.get_by_id(organization_id, id).await {
                    Ok(row)
                        if row.key_custody == target.custody() && row.key_locator == locator =>
                    {
                        if row.status != CertificateStatus::Active {
                            // Moved and then revoked, which releases the key.
                            return Err(e);
                        }
                        row
                    }
                    Ok(_) | Err(AxiamError::NotFound { .. })
                        if !matches!(
                            e,
                            AxiamError::Conflict { .. } | AxiamError::NotFound { .. }
                        ) =>
                    {
                        tracing::warn!(
                            error = %e,
                            %organization_id,
                            ca_id = %id,
                            custody = %target.custody(),
                            locator = locator.as_deref().unwrap_or_default(),
                            "custody migration failed while the CA's row was written; the copy \
                             at the new custodian was kept, because the row may still come to \
                             name it. Run the migration again, or delete the copy once the CA \
                             still names the old custodian"
                        );
                        return Err(e);
                    }
                    Ok(_) | Err(AxiamError::NotFound { .. })
                        if !self
                            .may_delete_copy(organization_id, id, certificate.key_custody, lease)
                            .await =>
                    {
                        tracing::warn!(
                            %organization_id,
                            ca_id = %id,
                            custody = %target.custody(),
                            locator = locator.as_deref().unwrap_or_default(),
                            "custody migration failed after another one took over; the copy at \
                             the new custodian was kept, because that one may be using it"
                        );
                        return Err(e);
                    }
                    Ok(_) | Err(AxiamError::NotFound { .. }) => {
                        let target_ref = CaKeyRef {
                            organization_id,
                            ca_id: id,
                            purpose: KeyPurpose::Ca,
                            custody: target.custody(),
                            locator: locator.unwrap_or_default(),
                        };
                        if let Err(error) = target.delete(&target_ref).await {
                            tracing::warn!(
                                %error,
                                %organization_id,
                                ca_id = %id,
                                custody = %target.custody(),
                                locator = %target_ref.locator,
                                "custody migration failed; the copy made at the new custodian \
                                 could not be released: it can still sign and must be deleted \
                                 there, or the migration run again"
                            );
                        }
                        return Err(e);
                    }
                    Err(error) => {
                        tracing::warn!(
                            %error,
                            %organization_id,
                            ca_id = %id,
                            custody = %target.custody(),
                            locator = locator.as_deref().unwrap_or_default(),
                            "custody migration failed and the CA could not be read again; the \
                             copy at the new custodian was kept, because the CA may already \
                             name it. Run the migration again"
                        );
                        return Err(e);
                    }
                }
            }
        };

        let released = if self
            .may_delete_copy(organization_id, id, updated.key_custody, lease)
            .await
        {
            source.delete(&key_ref).await
        } else {
            Err(AxiamError::Conflict {
                reason: "the migration's lease could not be kept".into(),
            })
        };
        if let Err(e) = released {
            tracing::warn!(
                error = %e,
                %organization_id,
                ca_id = %id,
                from = %certificate.key_custody,
                "could not release the CA key from its previous custodian after \
                 migration; the key has moved and this leaves an orphaned copy to \
                 clean up"
            );
        }

        tracing::info!(
            %organization_id,
            ca_id = %id,
            from = %certificate.key_custody,
            to = %updated.key_custody,
            "CA signing key custody migrated"
        );
        Ok(updated)
    }

    /// Revoke a CA: the row first, then its key at its custodian, then — for a
    /// subordinate CA its parent signed through Vault's PKI engine — the CA's
    /// serial on the parent's list in Vault (#612).
    ///
    /// AXIAM's revocation stands whatever the custodians answer: the row is
    /// what AXIAM signs with and what its own list for the parent reads (#565).
    /// The forward is the leaf path's (T-470): within
    /// [`CUSTODIAN_REVOKE_ATTEMPTS`] attempts and [`CUSTODIAN_REVOKE_BUDGET`],
    /// and a refusal or an unreachable Vault is answered as
    /// [`CustodianRevocation::Pending`], for the caller to record, and retried by
    /// the cleanup job's `vault_revocation` sweep from the row — which keeps the
    /// certificate and `parent_ca_id`, everything the retry needs, after the
    /// key is gone.
    ///
    /// The forward comes **after** the key is released, not before. Vault
    /// refuses `revoke` for a serial that is still an issuer in the same mount
    /// ("adding issuer to its own CRL is not allowed"), and a parent whose
    /// locator records no root (imported, or created with `issue_from_root`
    /// and imported into the issuing mount) signs its subordinates from the
    /// very mount that holds their issuers. Once the subordinate's issuer is
    /// deleted, its serial is a stored certificate like a leaf's, and the
    /// parent's mount accepts it; where the mounts differ (the usual two-tier
    /// organization CA) the order changes nothing.
    ///
    /// A release that failed here (logged and swallowed) or never ran (the
    /// process died after the revocation) leaves that issuer in the parent's
    /// mount, and Vault then refuses every forward. The sweep recognises the
    /// refusal and runs the release again before it forwards
    /// ([`forward_ca_revocation_releasing`], R101W1-04).
    pub async fn revoke(
        &self,
        organization_id: Uuid,
        id: Uuid,
    ) -> AxiamResult<CustodianRevocation> {
        self.revoke_within(organization_id, id, CUSTODIAN_REVOKE_ATTEMPTS, None)
            .await
    }

    /// [`Self::revoke`], forwarding within `attempts` and before `deadline` —
    /// `None` for [`CUSTODIAN_REVOKE_BUDGET`] from the moment the key is
    /// released, so a slow release does not eat the forward's budget.
    async fn revoke_within(
        &self,
        organization_id: Uuid,
        id: Uuid,
        attempts: u32,
        deadline: Option<tokio::time::Instant>,
    ) -> AxiamResult<CustodianRevocation> {
        self.repo.revoke(organization_id, id).await?;
        // Read after the revocation: from here a custody migration can no longer
        // move the key (H-055), so this names the custodian that holds it.
        let certificate = self.repo.get_by_id(organization_id, id).await?;

        // Release custody after the revocation, and never before: the row is
        // the record of what exists, and a custodian that could not be reached
        // must not leave a CA marked active whose key is gone. What a failure
        // here leaves behind is an orphaned secret — a cleanup task, not a
        // security failure, because AXIAM will not sign with a revoked CA
        // whatever the custodian still holds.
        if let Ok(store) = self.custodians.store_for(certificate.key_custody) {
            let key_ref = Self::key_ref(&certificate);
            if let Err(e) = store.delete(&key_ref).await {
                tracing::warn!(
                    ca_id = %id,
                    custody = %certificate.key_custody,
                    error = %e,
                    "CA revoked, but its key could not be removed from the custodian"
                );
            }
        }

        // Neither the revocation nor the release changes what the forward reads
        // (the certificate, the custody, the parent).
        let deadline =
            deadline.unwrap_or_else(|| tokio::time::Instant::now() + CUSTODIAN_REVOKE_BUDGET);
        Ok(forward_ca_revocation(
            &self.repo,
            &self.custodians,
            &certificate,
            attempts,
            deadline,
        )
        .await)
    }

    /// Revoke every active signing CA of a tenant that is being deleted, each
    /// through [`Self::revoke`] — so its custodian releases the key — and
    /// return how many (R1W1-01).
    ///
    /// A deleted tenant's CA is disowned with it: it goes on its parent's
    /// revocation list, so every leaf it signed stops chaining for relying
    /// parties outside AXIAM, instead of staying valid until it expires. Its row
    /// outlives the tenant until it expires (`tenant_purge` keeps a revoked,
    /// unexpired CA, without its key), so the parent's list keeps naming it.
    ///
    /// Each subordinate CA's forward to its parent's list in Vault (#612) takes
    /// one attempt, inside one [`CUSTODIAN_REVOKE_BUDGET`] for all of them, as
    /// the tenant's leaves do (`CertService::revoke_tenant`); one Vault did not
    /// take is counted in [`TenantCasRevoked::vault_pending`] and retried by
    /// the cleanup job's sweep.
    pub async fn revoke_tenant_cas(
        &self,
        organization_id: Uuid,
        tenant_id: Uuid,
    ) -> AxiamResult<TenantCasRevoked> {
        const PAGE: u64 = 100;
        let mut active = Vec::new();
        let mut offset = 0;
        loop {
            let page = self
                .repo
                .list_by_tenant(
                    organization_id,
                    tenant_id,
                    Pagination {
                        offset,
                        limit: PAGE,
                        search: None,
                    },
                )
                .await?;
            let read = page.items.len() as u64;
            active.extend(
                page.items
                    .into_iter()
                    .filter(|ca| ca.status == CertificateStatus::Active)
                    .map(|ca| ca.id),
            );
            offset += read;
            if read < PAGE || offset >= page.total {
                break;
            }
        }
        let deadline = tokio::time::Instant::now() + CUSTODIAN_REVOKE_BUDGET;
        let mut vault_pending = 0usize;
        for id in &active {
            if let CustodianRevocation::Pending { .. } = self
                .revoke_within(organization_id, *id, 1, Some(deadline))
                .await?
            {
                vault_pending += 1;
            }
        }
        Ok(TenantCasRevoked {
            revoked: active.len(),
            vault_pending,
        })
    }

    pub async fn list(
        &self,
        organization_id: Uuid,
        pagination: Pagination,
    ) -> AxiamResult<PaginatedResult<CaCertificate>> {
        self.repo
            .list_by_organization(organization_id, pagination)
            .await
    }
}

/// What [`CaService::revoke_tenant_cas`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TenantCasRevoked {
    /// Signing CAs this revoked.
    pub revoked: usize,
    /// Of those, CAs whose revocation the parent's list in Vault does not have
    /// yet (#612); the cleanup job's sweep forwards them.
    pub vault_pending: usize,
}

/// Tell Vault that `revoked`, a revoked subordinate CA, is revoked — on the
/// list of the parent that signed it, when that parent's key Vault's PKI engine
/// holds (#612). Never fails: the outcome is the answer.
///
/// [`CustodianRevocation::NotNeeded`] for a CA with no parent, a parent that is
/// gone, not `vault_pki` (its list is AXIAM's, which reads the row) or itself
/// revoked (revoking it deleted its issuers from Vault, so there is no list
/// there left to name the child), and for a CA Vault never signed: one in
/// `database` or `vault` custody under a `vault_pki` parent was signed in
/// AXIAM before the parent's key moved into Vault. On success the row records
/// `vault_revoked_at` (schema v96).
///
/// Shared by [`CaService::revoke`] and the cleanup job's sweep
/// (`CertService::forward_pending_revocations`), which reads only the row: the
/// certificate (its serial) and `parent_ca_id`, both kept by a revoked CA's row
/// after its key is released and until eight days after it expires
/// (`tenant_purge`), past the sweep's own window (`not_after`).
pub(crate) async fn forward_ca_revocation<R: CaCertificateRepository>(
    repo: &R,
    custodians: &CaKeyCustodians,
    revoked: &CaCertificate,
    attempts: u32,
    deadline: tokio::time::Instant,
) -> CustodianRevocation {
    let pending = |reason: String| {
        tracing::error!(
            ca_id = %revoked.id,
            organization_id = %revoked.organization_id,
            parent_ca_id = ?revoked.parent_ca_id,
            reason = %crate::vault_forward::sanitise_reason(&reason),
            "CA revoked in AXIAM but not yet on its parent's revocation list in Vault, which \
             therefore does not name it; the cleanup job retries"
        );
        CustodianRevocation::Pending { reason }
    };

    let Some(parent_id) = revoked.parent_ca_id else {
        return CustodianRevocation::NotNeeded;
    };
    if !matches!(
        revoked.key_custody,
        CaKeyCustody::VaultPki | CaKeyCustody::External
    ) {
        return CustodianRevocation::NotNeeded;
    }
    let parent = match repo.get_by_issuer_id(parent_id).await {
        Ok(parent) => parent,
        Err(AxiamError::NotFound { .. }) => return CustodianRevocation::NotNeeded,
        Err(e) => return pending(format!("the parent CA could not be read: {e}")),
    };
    if parent.key_custody != CaKeyCustody::VaultPki || parent.status != CertificateStatus::Active {
        return CustodianRevocation::NotNeeded;
    }
    let store = match custodians.store_for(parent.key_custody) {
        Ok(store) if store.signs_remotely() => store,
        Ok(_) => return CustodianRevocation::NotNeeded,
        Err(e) => return pending(e.to_string()),
    };
    let serial = match serial_hex(&revoked.public_cert_pem) {
        Ok(serial) => serial,
        Err(e) => return pending(e.to_string()),
    };

    let parent_ref = CaService::<R>::key_ref(&parent);
    if let Err(reason) = attempt_custodian(attempts, deadline, || {
        store.revoke_signed_ca(&parent_ref, &serial)
    })
    .await
    {
        return pending(reason);
    }
    if let Err(e) = repo
        .mark_revocation_forwarded(revoked.organization_id, revoked.id)
        .await
    {
        // Vault has it; the next sweep forwards it again, which Vault answers
        // with success.
        tracing::warn!(
            ca_id = %revoked.id,
            error = %e,
            "Vault accepted the CA's revocation, but recording that failed"
        );
    }
    CustodianRevocation::Forwarded
}

/// The refusal Vault's PKI engine answers `revoke` with for a serial that is
/// still an issuer of the mount it is revoked in: "adding issuer (id: …) to its
/// own CRL is not allowed" (issuers are revoked through `issuer/<ref>/revoke`).
/// Matched case-insensitively and without the issuer's id, which is the part
/// that varies.
const ISSUER_ON_ITS_OWN_CRL: &str = "to its own crl is not allowed";

/// Whether `reason`, the text of a failed forward, is Vault saying the revoked
/// CA is still an issuer in the mount it is being revoked in (R101W1-04).
///
/// That is the single-mount layout — a parent that signs from the mount that
/// also holds its subordinates' issuers — and it means the release
/// [`CaService::revoke`] makes after the revocation did not happen: the delete
/// failed (logged and swallowed there) or the process died between the two.
pub(crate) fn is_issuer_on_its_own_crl_refusal(reason: &str) -> bool {
    reason.to_ascii_lowercase().contains(ISSUER_ON_ITS_OWN_CRL)
}

/// Run the custodian's release of a revoked subordinate CA again — the
/// issuer(s) and key its own locator names, and nothing else — and say whether
/// the custodian accepted it (R101W1-04).
///
/// For the sweep, when Vault refused a forward because the CA is still an issuer
/// in the parent's mount ([`is_issuer_on_its_own_crl_refusal`]). Idempotent: the
/// Vault store treats an issuer or key that is already gone as released, so a
/// release that had in fact succeeded costs two `404`s and no error. Never
/// releases a CA that is not revoked, nor one whose key is not in Vault's PKI
/// engine (an `external` CA's key is not Vault's to delete), and gives up at
/// `deadline`. A failure is logged and answered `false`; the forward then
/// stays pending as it was.
pub(crate) async fn release_revoked_ca<R: CaCertificateRepository>(
    custodians: &CaKeyCustodians,
    revoked: &CaCertificate,
    deadline: tokio::time::Instant,
) -> bool {
    if revoked.status != CertificateStatus::Revoked || revoked.key_custody != CaKeyCustody::VaultPki
    {
        return false;
    }
    let store = match custodians.store_for(revoked.key_custody) {
        Ok(store) => store,
        Err(e) => {
            tracing::warn!(ca_id = %revoked.id, error = %e, "the revoked CA's key custodian is not available");
            return false;
        }
    };
    let key_ref = CaService::<R>::key_ref(revoked);
    match tokio::time::timeout_at(deadline, store.delete(&key_ref)).await {
        Ok(Ok(())) => true,
        Ok(Err(e)) => {
            tracing::warn!(
                ca_id = %revoked.id,
                error = %e,
                "a revoked CA's issuer could not be removed from Vault again"
            );
            false
        }
        Err(_) => {
            tracing::warn!(ca_id = %revoked.id, "Vault did not answer the removal of a revoked CA's issuer in time");
            false
        }
    }
}

/// [`forward_ca_revocation`] for the cleanup job's sweep, which also finishes
/// the release a revocation left undone (R101W1-04).
///
/// Where the parent signs from the mount that holds its subordinates' issuers,
/// Vault refuses to revoke a serial that is still an issuer there, so a CA whose
/// release failed is refused at every forward. `last_error` is the sanitised
/// reason the row recorded at its previous failed attempt. When it names that
/// refusal the release is run again before the forward; when it does not (the
/// request that revoked the CA records nothing on the row, and the reason is cut
/// to 256 characters), a forward that is refused that way is followed by the
/// release and one more forward, inside the same claim and `deadline`. Once
/// per attempt either way: the row's claim, backoff and failure count are the
/// caller's and unchanged.
pub(crate) async fn forward_ca_revocation_releasing<R: CaCertificateRepository>(
    repo: &R,
    custodians: &CaKeyCustodians,
    revoked: &CaCertificate,
    last_error: Option<&str>,
    attempts: u32,
    deadline: tokio::time::Instant,
) -> CustodianRevocation {
    let refused_before = last_error.is_some_and(is_issuer_on_its_own_crl_refusal);
    if refused_before {
        release_revoked_ca::<R>(custodians, revoked, deadline).await;
    }
    let outcome = forward_ca_revocation(repo, custodians, revoked, attempts, deadline).await;
    if !refused_before
        && matches!(&outcome, CustodianRevocation::Pending { reason } if is_issuer_on_its_own_crl_refusal(reason))
        && release_revoked_ca::<R>(custodians, revoked, deadline).await
    {
        return forward_ca_revocation(repo, custodians, revoked, attempts, deadline).await;
    }
    outcome
}

// ---------------------------------------------------------------------------
// Import helpers
// ---------------------------------------------------------------------------

/// Split a [`StoredCaKey`] into the two columns the CA row has for it.
///
/// The database custodian hands back material to persist; every other one hands
/// back a path and keeps the material. Exactly one of the pair is ever `Some`.
fn split_stored(stored: StoredCaKey) -> (Option<Vec<u8>>, Option<String>) {
    match stored {
        StoredCaKey::Inline(ciphertext) => (Some(ciphertext), None),
        StoredCaKey::Referenced(locator) => (None, Some(locator)),
    }
}

/// Concatenate PEM blocks into the single string a record holds.
///
/// Each block already ends in a newline from every producer AXIAM sees, but
/// trimming and rejoining is what makes that true rather than assumed: two
/// certificates run together on one line parse as neither.
pub(crate) fn join_pem(blocks: &[String]) -> String {
    blocks
        .iter()
        .map(|b| b.trim_end())
        .collect::<Vec<_>>()
        .join("\n")
        + "\n"
}

/// The certificate a tenant signing CA gets, whoever generated its key.
///
/// One place, so the generate path and the sign-a-CSR path cannot produce two
/// differently-powered CAs from the same endpoint pair. Path length zero and
/// `keyCertSign`/`cRLSign` and nothing else: it signs leaves and revokes them,
/// and cannot mint a further tier. RFC 5280 §4.2.1.3 wants Key Usage marked
/// critical on a CA, which rcgen does whenever the list is non-empty — leaving
/// it empty omits the extension entirely and produces a CA whose powers are
/// unstated.
fn intermediate_params(
    subject: &str,
    not_before_ts: i64,
    not_after_ts: i64,
) -> AxiamResult<CertificateParams> {
    let mut params = CertificateParams::new(Vec::<String>::new())
        .map_err(|e| AxiamError::Certificate(e.to_string()))?;
    params.distinguished_name.push(DnType::CommonName, subject);
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    // #653: rcgen's default is a hash of the public key, so two intermediates on
    // one key would share a serial.
    params.serial_number = Some(crate::serial::random_serial());
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.not_before = time::OffsetDateTime::from_unix_timestamp(not_before_ts)
        .map_err(|e| AxiamError::Certificate(format!("invalid notBefore: {e}")))?;
    params.not_after = time::OffsetDateTime::from_unix_timestamp(not_after_ts)
        .map_err(|e| AxiamError::Certificate(format!("invalid notAfter: {e}")))?;
    Ok(params)
}

/// The chain a certificate signed by `parent` needs: the parent, then whatever
/// the parent itself chains to.
fn chain_below(parent: &CaCertificate) -> AxiamResult<String> {
    let mut blocks = vec![recorded_certificate(parent)?.pem];
    if let Some(ref above) = parent.chain_pem {
        blocks.push(above.clone());
    }
    Ok(join_pem(&blocks))
}

/// The validity window for a certificate signed by `parent`.
///
/// Capped to the parent's own expiry, because a certificate that outlives its
/// issuer is one every validator rejects for the whole of its extra life —
/// silently, and long after anybody remembers asking for it.
fn intermediate_window(
    parent: &CaCertificate,
    validity_days: u32,
) -> AxiamResult<(DateTime<Utc>, DateTime<Utc>)> {
    let not_before = Utc::now();
    let requested = not_before
        .checked_add_signed(Duration::days(i64::from(validity_days)))
        .ok_or_else(|| AxiamError::Validation {
            message: "validity_days produces a date out of range".into(),
        })?;
    // Same rule, and the same reasoning, as the leaf path in `cert.rs`: an
    // intermediate that outlives its parent stops validating the day the parent
    // expires, so the surplus is time the operator thinks they have and does
    // not. This used to silently truncate to the parent's notAfter; refusing and
    // naming the achievable number is what lets them pick a real one.
    if requested > parent.not_after {
        let available = crate::cert::issuer_bounded_validity_days(not_before, parent.not_after);
        return Err(AxiamError::Validation {
            message: format!(
                "validity_days is {validity_days} but the parent CA expires on {} — an \
                 intermediate cannot outlive the CA that signs it. The most this parent can \
                 grant today is {available} day{}.",
                parent.not_after.format("%Y-%m-%d"),
                if available == 1 { "" } else { "s" },
            ),
        });
    }
    Ok((not_before, requested))
}

/// A window expressed back in whole days, for a custodian whose API takes a TTL.
///
/// Rounded up, and floored at one: a window shorter than a day would otherwise
/// become a TTL of zero, which Vault reads as "the mount's default" rather than
/// "no time at all".
fn window_days(not_before: DateTime<Utc>, not_after: DateTime<Utc>) -> u32 {
    let hours = (not_after - not_before).num_hours().max(1);
    u32::try_from((hours + 23) / 24).unwrap_or(u32::MAX).max(1)
}

/// What a certificate signing request says about itself, once its signature has
/// been checked.
///
/// Everything here comes from a **single** parse and a **single** signature
/// verification. Reading the common name in one function, the key in another
/// and the requested extensions in a third would verify possession up to three
/// times on the way to three different answers, and would let a future caller
/// reach one of the facts without having verified anything at all.
#[derive(Debug)]
pub(crate) struct CsrFacts {
    /// Every attribute the request's subject states besides the common name
    /// (H-056).
    pub(crate) subject: CsrSubject,
    /// The common name the request asks for. Non-empty: a subject is what
    /// distinguishes one certificate from another in every list that shows
    /// them.
    pub(crate) common_name: String,
    /// The key algorithm, read from the request's own public key rather than
    /// taken from the caller.
    pub(crate) key_algorithm: KeyAlgorithm,
    /// The RSA modulus size in bits, or `None` for a key that is not RSA.
    ///
    /// Separate from `key_algorithm` because [`KeyAlgorithm`] has no way to say
    /// "RSA, 2048" — the variant is named `Rsa4096` — and a caller enforcing a
    /// modulus floor must see the real number rather than the label.
    pub(crate) rsa_modulus_bits: Option<usize>,
    /// The names of the requested extensions AXIAM refuses to sign over, in
    /// the order they appear. Empty when the request asks for none of them.
    ///
    /// Every requested extension except `basicConstraints` and a
    /// `subjectKeyIdentifier` naming the CSR's own key (an allow-list, SB-21):
    /// `subjectAltName`, `keyUsage` and `extendedKeyUsage` are named, as are
    /// the CRL distribution point, AIA and certificate policies extensions;
    /// anything else is reported by OID. All are refused rather than dropped.
    ///
    /// Refused, and not silently stripped, for two reasons. A caller who put
    /// SANs in a leaf CSR meant them, and a certificate issued without them
    /// and with nothing said is a credential that fails where it is deployed.
    /// And a caller who put a key usage in one **would get it** under
    /// `vault_pki` custody: Vault's `sign-verbatim` discards the `key_usage`
    /// and `ext_key_usage` request parameters when the CSR carries those
    /// extensions and issues what the CSR asked for. Dropping them would
    /// therefore be a promise AXIAM can keep on one custodian and not the
    /// other, which is worse than a rule that holds everywhere.
    ///
    /// `basicConstraints` is deliberately **not** here: the DB path overwrites
    /// the whole parameter set before signing, and Vault ignores a CSR's basic
    /// constraints outright (warning that it did). A CSR asking to be a CA is
    /// signed as a leaf on both, which is the test
    /// `a_csr_that_asked_to_be_a_ca_does_not_get_to_be_one` asserts.
    pub(crate) refused_extensions: Vec<String>,
    /// The whole subject, the common name included: `(OID, value)`.
    pub(crate) subject_values: Vec<(String, String)>,
    /// The public key, as the DER of its SubjectPublicKeyInfo.
    pub(crate) spki_der: Vec<u8>,
}

/// What a refusal calls the common name of a CSR.
pub(crate) const CSR_COMMON_NAME: &str = "the certificate signing request's common name";

/// Read a CSR, refusing anything that does not prove possession of its own key.
///
/// Called outside the signing task so a malformed request — by far the likeliest
/// failure on an endpoint whose input is pasted by hand — is a `400` naming the
/// CSR rather than a `500` out of a custodian.
pub(crate) fn inspect_csr(pem: &str) -> AxiamResult<CsrFacts> {
    let block = pem::parse(pem).map_err(|e| AxiamError::Validation {
        message: format!("the certificate signing request is not PEM-encoded: {e}"),
    })?;
    let (_, csr) =
        x509_parser::certification_request::X509CertificationRequest::from_der(block.contents())
            .map_err(|e| AxiamError::Validation {
                message: format!("the certificate signing request could not be parsed: {e}"),
            })?;
    // The whole point of the endpoint: this is the only evidence that whoever
    // sent the request holds the matching private key. Without it a caller
    // could have a certificate minted for somebody else's public key.
    //
    // An ECDSA request is verified here rather than by x509-parser, which
    // knows neither P-521 nor SHA-512 over P-384 (0.18) and would refuse
    // every `EcdsaP521` request as a bad signature.
    let ec_key = match ec_key_algorithm(&csr.certification_request_info.subject_pki) {
        Some(Ok(alg)) => Some(alg),
        Some(Err(refusal)) => {
            return Err(AxiamError::Validation {
                message: format!("the certificate signing request carries {refusal}"),
            });
        }
        None => None,
    };
    if is_rsa_with_sha1(&csr.signature_algorithm) {
        return Err(AxiamError::Validation {
            message: "the certificate signing request is signed with SHA-1, which proves nothing; \
                      sign it with SHA-256 or better"
                .into(),
        });
    }
    let possession = match &ec_key {
        Some(alg) => verify_ec_signature(
            &csr.certification_request_info.subject_pki,
            alg,
            &csr.signature_algorithm,
            csr.certification_request_info.raw,
            &csr.signature_value.data,
        ),
        None => verify_signature(
            &csr.certification_request_info.subject_pki,
            &csr.signature_algorithm,
            &csr.signature_value,
            csr.certification_request_info.raw,
        )
        .is_ok(),
    };
    if !possession {
        return Err(AxiamError::Validation {
            message: "the certificate signing request's signature does not verify against the \
                      public key it carries, so nothing proves the sender holds the matching \
                      private key"
                .into(),
        });
    }

    let subject = &csr.certification_request_info.subject;
    // R110W1-02 — the name is single-valued. A `vault_pki` CA sends this very
    // CSR to `sign-verbatim`, which copies the whole subject, and a relying
    // party that reads the *last* common name (Go's `crypto/x509` overwrites
    // `Subject.CommonName` with each in turn) would authenticate the holder
    // under a name the row, which records the first, does not show.
    if subject.iter_common_name().nth(1).is_some() {
        return Err(AxiamError::Validation {
            message: "the certificate signing request's subject has more than one common name"
                .into(),
        });
    }
    let common_name = subject
        .iter_common_name()
        .next()
        .and_then(|cn| cn.as_str().ok())
        .map(str::to_string)
        .filter(|cn| !cn.trim().is_empty())
        .ok_or_else(|| AxiamError::Validation {
            message: "the certificate signing request has no common name in its subject".into(),
        })?;
    // #649 — the other way a name reaches a certificate. The name is the CSR's
    // and is not rewritten (a remote signer signs these very bytes), so it is
    // refused, not repaired, by the rules a request's `subject` meets.
    crate::subject::check_common_name_value(&common_name, CSR_COMMON_NAME)?;
    crate::subject::check_no_dn_metacharacter(&common_name, CSR_COMMON_NAME)?;
    // R110W1-02 — and so is every other attribute of the subject. The local
    // signing paths rebuild the DN ([`CsrSubject::distinguished_name`]), but
    // `sign-verbatim` writes the subject into the certificate as given, so a
    // newline or a bidi
    // override in an `OU` would reach an issued subject exactly as #649 closed
    // for the CN. Refused on every custodian, so the same CSR is not accepted
    // on one and refused on another, by the same value rules and not by a
    // narrower list: an ordinary `openssl req -subj /C=…/O=…/CN=…` request,
    // which is signed today, keeps being signed. A value that is not a string
    // type cannot be checked and is refused (fail closed).
    let mut csr_subject = CsrSubject::default();
    let mut subject_values = vec![(
        crate::subject::OID_COMMON_NAME.to_owned(),
        common_name.clone(),
    )];
    for attr in subject.iter().flat_map(|rdn| rdn.iter()) {
        if attr.attr_type() == &x509_parser::oid_registry::OID_X509_COMMON_NAME {
            continue;
        }
        let what = format!(
            "the certificate signing request's subject attribute {}",
            attr.attr_type().to_id_string()
        );
        let value = attr.as_str().map_err(|_| AxiamError::Validation {
            message: format!("{what} is not a text string"),
        })?;
        crate::subject::check_common_name_value(value, &what)?;
        let oid = attr.attr_type().to_id_string();
        csr_subject.push(&oid, value);
        subject_values.push((oid, value.to_owned()));
    }

    let spki = &csr.certification_request_info.subject_pki;
    let (key_algorithm, rsa_modulus_bits) = match spki.algorithm.algorithm.to_id_string().as_str() {
        // RFC 5480 — id-ecPublicKey, on a curve `ec_key_algorithm` admitted
        // above (and whose signature was verified there).
        OID_EC_PUBLIC_KEY => (
            ec_key.expect("an id-ecPublicKey SPKI was classified above"),
            None,
        ),
        // RFC 8410 §3 — id-Ed25519.
        "1.3.101.112" => (KeyAlgorithm::Ed25519, None),
        // RFC 8017 — rsaEncryption. The modulus is read here and checked by the
        // caller: `KeyAlgorithm::Rsa4096` is a label and not a measurement, and
        // `parse_ca_certificate` above maps *any* RSA OID onto it deliberately
        // (an imported root of another size is still a usable root). A path
        // that enforces a floor cannot reuse that mapping.
        "1.2.840.113549.1.1.1" => {
            let bits = match spki.parsed() {
                Ok(x509_parser::public_key::PublicKey::RSA(rsa)) => rsa.key_size(),
                // A key whose OID says RSA but whose bytes will not parse as an
                // RSA key reports zero, which fails every floor. Fail closed:
                // the alternative is treating "unreadable" as "large enough".
                _ => 0,
            };
            (KeyAlgorithm::Rsa4096, Some(bits))
        }
        other => {
            return Err(AxiamError::Validation {
                message: format!(
                    "the certificate signing request carries a {other} public key; AXIAM signs \
                     Ed25519, RSA and ECDSA P-384/P-521 keys only"
                ),
            });
        }
    };

    // An allow-list, not a deny-list. Under `vault_pki` custody `sign-verbatim`
    // copies the CSR's extensions into the leaf, so anything let through here
    // (CRL distribution points, AIA/OCSP, certificate policies, a private
    // identity-bearing OID, a Microsoft certificate template) is asserted by
    // the caller under the tenant signing CA. A CSR may carry two extensions:
    //
    // - basicConstraints, which both custodians already neutralise (the
    //   in-process signer overwrites it and Vault ignores it, so a
    //   CA-requesting CSR comes back a leaf);
    // - subjectKeyIdentifier (wave-5 review F3, maintainer decision), which
    //   OpenSSL, Windows `certreq` and most BYOK tools add by default — but
    //   only when its value is the key's own identifier
    //   ([`is_key_identifier_of`]). The in-process signer discards the CSR's
    //   extensions and computes its own; `sign-verbatim` copies the CSR's
    //   into the leaf (measured,
    //   `claude_dev/vault-sign-verbatim-measurement-2026-12-28.md`), and binding
    //   the value to the key means a copied one is still the key's identifier
    //   rather than one the caller chose.
    //
    // Every extensionRequest attribute is read, not only the first: PKCS#9
    // allows several and the Go X.509 parser Vault uses collects them all.
    let mut refused_extensions: Vec<String> = Vec::new();
    for attribute in csr.certification_request_info.iter_attributes() {
        if let x509_parser::cri_attributes::ParsedCriAttribute::ExtensionRequest(requested) =
            attribute.parsed_attribute()
        {
            for ext in &requested.extensions {
                let oid = ext.oid.to_id_string();
                let name = match oid.as_str() {
                    OID_BASIC_CONSTRAINTS => continue,
                    OID_SUBJECT_KEY_IDENTIFIER
                        if is_key_identifier_of(ext.value, &spki.subject_public_key.data) =>
                    {
                        continue;
                    }
                    OID_SUBJECT_KEY_IDENTIFIER => {
                        "subjectKeyIdentifier (its value is not this key's identifier)".to_owned()
                    }
                    "2.5.29.17" => "subjectAltName".to_owned(),
                    "2.5.29.15" => "keyUsage".to_owned(),
                    "2.5.29.37" => "extendedKeyUsage".to_owned(),
                    "2.5.29.31" => "cRLDistributionPoints".to_owned(),
                    "1.3.6.1.5.5.7.1.1" => "authorityInfoAccess".to_owned(),
                    "2.5.29.32" => "certificatePolicies".to_owned(),
                    _ => format!("the extension {oid}"),
                };
                if !refused_extensions.contains(&name) {
                    refused_extensions.push(name);
                }
            }
        }
    }

    Ok(CsrFacts {
        subject: csr_subject,
        common_name,
        key_algorithm,
        rsa_modulus_bits,
        refused_extensions,
        subject_values,
        spki_der: spki.raw.to_vec(),
    })
}

/// The minimum RSA modulus AXIAM will sign a certificate over, in bits.
///
/// Stated here rather than inferred from [`KeyAlgorithm::Rsa4096`]'s name,
/// because that variant is a label and not a measurement:
/// [`parse_ca_certificate`] maps *any* RSA OID onto it, deliberately, so that an
/// imported root of some other size is still a usable root. A path that enforces
/// a floor cannot reuse that mapping, and an RSA-2048 CSR signed and then
/// recorded as `Rsa4096` is the exact shape of T-96.
pub(crate) const MIN_CSR_RSA_MODULUS_BITS: usize = 4096;

/// Refuse an RSA key below [`MIN_CSR_RSA_MODULUS_BITS`], on every CSR path.
pub(crate) fn check_csr_modulus(facts: &CsrFacts) -> AxiamResult<()> {
    match facts.rsa_modulus_bits {
        Some(bits) if bits < MIN_CSR_RSA_MODULUS_BITS => Err(AxiamError::Validation {
            message: format!(
                "the certificate signing request carries an RSA key with a {bits}-bit \
                 modulus; AXIAM signs Ed25519 keys and RSA keys of at least \
                 {MIN_CSR_RSA_MODULUS_BITS} bits"
            ),
        }),
        _ => Ok(()),
    }
}

/// A CSR's public key, as rcgen signs over it: its SubjectPublicKeyInfo,
/// byte for byte.
///
/// Not `rcgen::CertificateSigningRequestParams::from_pem`, for two reasons.
/// It names the key's algorithm after the request's **signature** OID, so a
/// P-384 key whose request was signed with SHA-256 would be issued under a
/// P-256 SubjectPublicKeyInfo (the first algorithm with that OID), and a P-521
/// key would be issued as P-256 or P-384 — a certificate for a key nobody
/// holds. And it re-verifies the signature with x509-parser, which cannot
/// verify P-521 at all. [`inspect_csr`] has already verified possession on the
/// same bytes; every caller reaches this only after it.
pub(crate) fn csr_public_key(pem: &str) -> AxiamResult<rcgen::SubjectPublicKeyInfo> {
    let refused = |what: String| AxiamError::Validation {
        message: format!("the certificate signing request was rejected: {what}"),
    };
    let block = pem::parse(pem).map_err(|e| refused(e.to_string()))?;
    let (_, csr) =
        x509_parser::certification_request::X509CertificationRequest::from_der(block.contents())
            .map_err(|e| refused(e.to_string()))?;
    rcgen::SubjectPublicKeyInfo::from_der(csr.certification_request_info.subject_pki.raw)
        .map_err(|e| refused(e.to_string()))
}

/// RFC 5480 `id-ecPublicKey`.
const OID_EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
const OID_BASIC_CONSTRAINTS: &str = "2.5.29.19";
/// RFC 5280 §4.2.1.2 `id-ce-subjectKeyIdentifier`.
const OID_SUBJECT_KEY_IDENTIFIER: &str = "2.5.29.14";

/// Whether `extension_value` (a subjectKeyIdentifier extension's DER value, an
/// `OCTET STRING`) is the key identifier of `subject_public_key` (the
/// SubjectPublicKeyInfo's `subjectPublicKey` bits) by a method the common
/// tools and both signers use: RFC 5280 §4.2.1.2 method 1 (SHA-1 — OpenSSL's
/// `hash`, Windows, Vault) or RFC 7093 method 1 (SHA-256 truncated to 160 bits
/// — Go since 1.25, rcgen). Any other value is the caller choosing an
/// identifier for a certificate AXIAM signs.
pub(crate) fn is_key_identifier_of(extension_value: &[u8], subject_public_key: &[u8]) -> bool {
    use aws_lc_rs::digest::{SHA1_FOR_LEGACY_USE_ONLY, SHA256, digest};
    use x509_parser::der_parser::der::parse_der_octetstring;

    let Ok((rest, octets)) = parse_der_octetstring(extension_value) else {
        return false;
    };
    if !rest.is_empty() {
        return false;
    }
    let Ok(identifier) = octets.as_slice() else {
        return false;
    };
    let sha1 = digest(&SHA1_FOR_LEGACY_USE_ONLY, subject_public_key);
    let sha256 = digest(&SHA256, subject_public_key);
    identifier == sha1.as_ref() || identifier == &sha256.as_ref()[..20]
}
/// RFC 5480 `secp384r1`.
const OID_SECP384R1: &str = "1.3.132.0.34";
/// RFC 5480 `secp521r1`.
const OID_SECP521R1: &str = "1.3.132.0.35";
/// RFC 5480 `secp256r1` (`prime256v1`).
const OID_SECP256R1: &str = "1.2.840.10045.3.1.7";

/// The [`KeyAlgorithm`] of an elliptic-curve public key.
///
/// `None` when the key is not `id-ecPublicKey` at all. `Some(Err(..))` names,
/// as a phrase that completes "carries …" or "has …", why an EC key on another
/// curve is refused. P-256 is refused on purpose: [`KeyAlgorithm`] has no
/// variant for it, and the Chrome Root Program stops accepting P-256 CA keys
/// in Chrome 164 (2027-03-15), so AXIAM does not start issuing under them.
pub(crate) fn ec_key_algorithm(
    spki: &x509_parser::x509::SubjectPublicKeyInfo<'_>,
) -> Option<Result<KeyAlgorithm, String>> {
    if spki.algorithm.algorithm.to_id_string() != OID_EC_PUBLIC_KEY {
        return None;
    }
    let curve = spki
        .algorithm
        .parameters
        .as_ref()
        .and_then(|p| p.as_oid().ok())
        .map(|oid| oid.to_id_string());
    // Every refusal names the algorithm and curve OIDs it found and what
    // would have been accepted: "unsupported" alone leaves an operator
    // guessing at a root they cannot open.
    const ACCEPTED: &str = "AXIAM issues Ed25519, RSA and ECDSA on P-384 and P-521 only";
    Some(match curve.as_deref() {
        Some(OID_SECP384R1) => Ok(KeyAlgorithm::EcdsaP384),
        Some(OID_SECP521R1) => Ok(KeyAlgorithm::EcdsaP521),
        Some(OID_SECP256R1) => Err(format!(
            "an ECDSA P-256 key ({OID_EC_PUBLIC_KEY}, curve {OID_SECP256R1}); {ACCEPTED} \
             (use EcdsaP384)"
        )),
        Some(other) => Err(format!(
            "an EC key ({OID_EC_PUBLIC_KEY}) on curve {other}; {ACCEPTED}"
        )),
        None => Err(format!(
            "an EC key ({OID_EC_PUBLIC_KEY}) whose curve is not a named curve; {ACCEPTED}"
        )),
    })
}

/// Whether `algorithm` is RSA (PKCS#1 v1.5) with SHA-1, under either of its
/// OIDs. Whoever can find a collision can move such a signature onto another
/// certificate or request.
fn is_rsa_with_sha1(algorithm: &x509_parser::x509::AlgorithmIdentifier<'_>) -> bool {
    use x509_parser::oid_registry::{OID_PKCS1_SHA1WITHRSA, OID_SHA1_WITH_RSA};
    algorithm.algorithm == OID_PKCS1_SHA1WITHRSA || algorithm.algorithm == OID_SHA1_WITH_RSA
}

/// x509-parser's verdict on a signature, without RSA over SHA-1, which it
/// accepts and has no switch for (TA-33).
fn verify_signature(
    signer: &x509_parser::x509::SubjectPublicKeyInfo<'_>,
    algorithm: &x509_parser::x509::AlgorithmIdentifier<'_>,
    signature: &x509_parser::der_parser::asn1_rs::BitString<'_>,
    signed: &[u8],
) -> Result<(), x509_parser::error::X509Error> {
    if is_rsa_with_sha1(algorithm) {
        return Err(x509_parser::error::X509Error::SignatureUnsupportedAlgorithm);
    }
    x509_parser::verify::verify_signature(signer, algorithm, signature, signed)
}

/// Whether `cert` carries a signature by the holder of `issuer`, the
/// **issuing CA's** public key. Never asked of a trust anchor's signature over
/// itself, which is no evidence: a root signed with SHA-1 stays usable.
///
/// x509-parser decides first. It knows no P-521 at all and no SHA-512 over
/// P-384 (0.18), so what it calls unsupported is verified with aws-lc when the
/// issuer's key is on a curve AXIAM issues under. Every other answer stands.
pub(crate) fn verify_certificate_signature(
    cert: &X509Certificate<'_>,
    issuer: &x509_parser::x509::SubjectPublicKeyInfo<'_>,
) -> bool {
    use x509_parser::error::X509Error;

    match verify_signature(
        issuer,
        &cert.signature_algorithm,
        &cert.signature_value,
        cert.tbs_certificate.as_ref(),
    ) {
        Ok(()) => true,
        Err(X509Error::SignatureUnsupportedAlgorithm) => match ec_key_algorithm(issuer) {
            Some(Ok(key_algorithm)) => verify_ec_signature(
                issuer,
                &key_algorithm,
                &cert.signature_algorithm,
                cert.tbs_certificate.as_ref(),
                &cert.signature_value.data,
            ),
            _ => false,
        },
        Err(_) => false,
    }
}

/// Verify an ECDSA signature over `signed` with aws-lc.
///
/// Any of SHA-256, SHA-384 and SHA-512 (OpenSSL signs with SHA-256 unless told
/// otherwise, whatever the curve), DER-encoded `ECDSA-Sig-Value` as RFC 5480
/// specifies. Another signature algorithm on an EC key is `false`.
fn verify_ec_signature(
    spki: &x509_parser::x509::SubjectPublicKeyInfo<'_>,
    key_algorithm: &KeyAlgorithm,
    signature_algorithm: &x509_parser::x509::AlgorithmIdentifier<'_>,
    signed: &[u8],
    signature: &[u8],
) -> bool {
    use aws_lc_rs::signature::UnparsedPublicKey;

    let hash = signature_algorithm.algorithm.to_id_string();
    let Some(verifier) = ec_verifier(key_algorithm, &hash) else {
        return false;
    };
    UnparsedPublicKey::new(verifier, &spki.subject_public_key.data)
        .verify(signed, signature)
        .is_ok()
}

/// The verifier for an EC key and the OID of a signature algorithm.
fn ec_verifier(
    key_algorithm: &KeyAlgorithm,
    signature_oid: &str,
) -> Option<&'static aws_lc_rs::signature::EcdsaVerificationAlgorithm> {
    use aws_lc_rs::signature;

    Some(match (key_algorithm, signature_oid) {
        // RFC 5758 §3.2 — ecdsa-with-SHA256 / SHA384 / SHA512.
        (KeyAlgorithm::EcdsaP384, "1.2.840.10045.4.3.2") => &signature::ECDSA_P384_SHA256_ASN1,
        (KeyAlgorithm::EcdsaP384, "1.2.840.10045.4.3.3") => &signature::ECDSA_P384_SHA384_ASN1,
        (KeyAlgorithm::EcdsaP384, "1.2.840.10045.4.3.4") => &signature::ECDSA_P384_SHA512_ASN1,
        (KeyAlgorithm::EcdsaP521, "1.2.840.10045.4.3.2") => &signature::ECDSA_P521_SHA256_ASN1,
        (KeyAlgorithm::EcdsaP521, "1.2.840.10045.4.3.3") => &signature::ECDSA_P521_SHA384_ASN1,
        (KeyAlgorithm::EcdsaP521, "1.2.840.10045.4.3.4") => &signature::ECDSA_P521_SHA512_ASN1,
        _ => return None,
    })
}

/// What an imported certificate actually says about itself.
#[derive(Debug)]
struct ParsedCa {
    subject: String,
    fingerprint: String,
    key_algorithm: KeyAlgorithm,
    not_before: DateTime<Utc>,
    not_after: DateTime<Utc>,
}

/// Read an imported CA certificate, refusing anything AXIAM cannot use as one.
///
/// Three checks, and each exists because skipping it produces a CA that fails
/// later in a way that names nothing:
///
/// 1. It parses as X.509 at all.
/// 2. Its Basic Constraints say `CA:TRUE`. A leaf certificate imported as a CA
///    would be offered in the issuing-CA dropdown and rejected by every relying
///    party that checked the chain.
/// 3. Its public key is one AXIAM can issue against: a [`KeyAlgorithm`]
///    variant. A P-256 CA is refused rather than stored under a label that
///    does not describe it (and the Chrome Root Program refuses P-256 CA keys
///    from Chrome 164, 2027-03-15).
fn parse_ca_certificate(pem: &str) -> AxiamResult<ParsedCa> {
    let (_, der) =
        x509_parser::pem::parse_x509_pem(pem.as_bytes()).map_err(|e| AxiamError::Validation {
            message: format!(
                "the supplied CA certificate is not a PEM-encoded X.509 certificate: {e}"
            ),
        })?;
    let (_, cert) =
        X509Certificate::from_der(&der.contents).map_err(|e| AxiamError::Validation {
            message: format!("the supplied CA certificate could not be parsed: {e}"),
        })?;

    let is_ca = cert
        .basic_constraints()
        .ok()
        .flatten()
        .map(|bc| bc.value.ca)
        .unwrap_or(false);
    if !is_ca {
        return Err(AxiamError::Validation {
            message: "the supplied certificate is not a CA: its Basic Constraints extension does \
             not say CA:TRUE, so nothing that validates a chain would accept a \
             certificate it signed"
                .into(),
        });
    }

    let key_algorithm = match cert
        .public_key()
        .algorithm
        .algorithm
        .to_id_string()
        .as_str()
    {
        // RFC 8410 §3 — id-Ed25519.
        "1.3.101.112" => KeyAlgorithm::Ed25519,
        // RFC 8017 — rsaEncryption. Import is the only way an RSA CA reaches
        // AXIAM: rcgen's `ring` backend cannot *generate* RSA keys (see
        // `crypto::generate_keypair`), so `POST .../ca-certificates` with
        // `Rsa4096` fails, while an RSA root from an existing PKI is exactly
        // the thing this endpoint is for.
        //
        // The variant is named for the size AXIAM would generate; an imported
        // RSA CA of another size is still RSA and still usable, and refusing it
        // would reject a perfectly good existing root over a label.
        "1.2.840.113549.1.1.1" => KeyAlgorithm::Rsa4096,
        // RFC 5480 — id-ecPublicKey, on P-384 or P-521 only.
        OID_EC_PUBLIC_KEY => match ec_key_algorithm(cert.public_key()) {
            Some(Ok(alg)) => alg,
            Some(Err(refusal)) => {
                return Err(AxiamError::Validation {
                    message: format!("the supplied CA has {refusal}"),
                });
            }
            None => unreachable!("an id-ecPublicKey SPKI is always classified"),
        },
        other => {
            return Err(AxiamError::Validation {
                message: format!(
                    "the supplied CA uses public key algorithm {other}, which AXIAM cannot \
                 issue against — only Ed25519, RSA and ECDSA P-384/P-521 are supported"
                ),
            });
        }
    };

    let subject = cert
        .subject()
        .iter_common_name()
        .next()
        .and_then(|cn| cn.as_str().ok())
        .map(str::to_string)
        // A CA with no CN is unusual but legal; the full DN is a truthful
        // stand-in and better than refusing the import over a display string.
        .unwrap_or_else(|| cert.subject().to_string());

    let to_utc = |t: ASN1Time, what: &str| -> AxiamResult<DateTime<Utc>> {
        DateTime::from_timestamp(t.timestamp(), 0).ok_or_else(|| AxiamError::Validation {
            message: format!("the supplied CA's {what} is out of range"),
        })
    };
    let not_before = to_utc(cert.validity().not_before, "notBefore")?;
    let not_after = to_utc(cert.validity().not_after, "notAfter")?;
    if not_after <= not_before {
        return Err(AxiamError::Validation {
            message: "the supplied CA's validity window ends before it starts".into(),
        });
    }
    if not_after <= Utc::now() {
        return Err(AxiamError::Validation {
            message: "the supplied CA has already expired: it could be imported but could never \
             issue a certificate, since leaf validity is capped to the CA's"
                .into(),
        });
    }

    Ok(ParsedCa {
        subject,
        fingerprint: compute_fingerprint(&der.contents),
        key_algorithm,
        not_before,
        not_after,
    })
}

/// Prove the supplied private key is the one this certificate was issued with.
///
/// By comparing SubjectPublicKeyInfo: the DER rcgen derives from the private
/// key against the DER the certificate carries. A private key determines its
/// public key, so equal SPKI is exactly the question being asked.
///
/// Note what this deliberately does *not* rely on:
/// `rcgen::Issuer::from_ca_cert_pem` accepts a key and a certificate that have
/// nothing to do with each other — it parses the certificate and pairs it with
/// whatever key it was handed, deferring the mismatch to a signature that no
/// relying party will verify. Using it as the check here would have looked
/// right and passed everything.
///
/// Without this, a mismatched pair produces a CA that lists as issuable and
/// dies at the first signature, with an error about key parsing that names
/// nothing the operator did.
fn verify_key_matches_certificate(key_pem: &str, cert_pem: &str) -> AxiamResult<()> {
    let key_pair = rcgen::KeyPair::from_pem(key_pem).map_err(|e| AxiamError::Validation {
        message: format!("the supplied private key is not a PEM-encoded key AXIAM can read: {e}"),
    })?;

    let (_, pem) = x509_parser::pem::parse_x509_pem(cert_pem.as_bytes()).map_err(|e| {
        AxiamError::Validation {
            message: format!(
                "the supplied CA certificate is not a PEM-encoded X.509 certificate: {e}"
            ),
        }
    })?;
    let (_, cert) =
        X509Certificate::from_der(&pem.contents).map_err(|e| AxiamError::Validation {
            message: format!("the supplied CA certificate could not be parsed: {e}"),
        })?;

    // rcgen exposes the SPKI as PEM; `x509_parser` gives the certificate's as
    // DER. Decode the former rather than re-encoding the latter, so the
    // comparison is over the bytes a parser produced on both sides.
    let key_spki = pem::parse(key_pair.public_key_pem()).map_err(|e| {
        AxiamError::Internal(format!(
            "could not re-encode the supplied key's public half: {e}"
        ))
    })?;

    if key_spki.contents() != cert.public_key().raw {
        return Err(AxiamError::Validation {
            message: "the supplied private key does not match the supplied CA certificate".into(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod import_tests {
    use super::*;
    use rcgen::{CertificateParams, DnType, IsCa, KeyPair};

    /// Build a self-signed CA the way an external PKI would hand one over.
    fn self_signed_ca(cn: &str, days: i64) -> (String, String) {
        let key_pair = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.distinguished_name.push(DnType::CommonName, cn);
        params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.not_before = time::OffsetDateTime::now_utc() - time::Duration::days(1);
        params.not_after = time::OffsetDateTime::now_utc() + time::Duration::days(days);
        let cert = params.self_signed(&key_pair).unwrap();
        (key_pair.serialize_pem(), cert.pem())
    }

    /// A leaf, for the "this is not a CA" case.
    fn leaf() -> (String, String) {
        let ca_key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "Issuer");
        ca_params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let issuer = rcgen::Issuer::from_ca_cert_pem(&ca.pem(), ca_key).unwrap();

        let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let mut leaf_params = CertificateParams::new(vec!["leaf.example".into()]).unwrap();
        leaf_params
            .distinguished_name
            .push(DnType::CommonName, "leaf.example");
        let leaf = leaf_params.signed_by(&leaf_key, &issuer).unwrap();
        (leaf_key.serialize_pem(), leaf.pem())
    }

    /// S4-AB1: a chain is handed to every client of the CA below, so of a
    /// parent stored with more than one certificate it carries the recorded
    /// one alone.
    #[test]
    fn a_chain_holds_only_the_certificate_the_parent_is_recorded_as() {
        let ((_, recorded), (_, other)) = (self_signed_ca("Parent", 10), self_signed_ca("X", 10));
        let parsed = parse_ca_certificate(&recorded).unwrap();
        let parent = CaCertificate {
            id: Uuid::new_v4(),
            organization_id: Uuid::new_v4(),
            tenant_id: None,
            parent_ca_id: None,
            subject: parsed.subject,
            public_cert_pem: format!("{recorded}{other}"),
            chain_pem: None,
            fingerprint: parsed.fingerprint,
            key_algorithm: parsed.key_algorithm,
            not_before: parsed.not_before,
            not_after: parsed.not_after,
            status: CertificateStatus::Active,
            encrypted_private_key: None,
            key_custody: CaKeyCustody::External,
            key_locator: None,
            mtls_trust_anchor: false,
            created_at: Utc::now(),
        };
        assert_eq!(chain_below(&parent).unwrap(), recorded);
    }

    #[test]
    fn an_imported_ca_is_described_by_itself_not_by_the_request() {
        let (_, cert_pem) = self_signed_ca("Acme Offline Root", 3650);
        let parsed = parse_ca_certificate(&cert_pem).unwrap();

        assert_eq!(parsed.subject, "Acme Offline Root");
        assert_eq!(parsed.key_algorithm, KeyAlgorithm::Ed25519);
        assert!(parsed.not_after > Utc::now());
        assert!(parsed.not_before < parsed.not_after);
        assert_eq!(parsed.fingerprint.len(), 64, "SHA-256 hex");
    }

    #[test]
    fn a_leaf_certificate_is_refused_as_a_ca() {
        // Otherwise it appears in the issuing-CA dropdown and everything it
        // signs is rejected by every relying party that checks the chain.
        let (_, leaf_pem) = leaf();
        let err = parse_ca_certificate(&leaf_pem).unwrap_err();
        assert!(err.to_string().contains("CA:TRUE"), "{err}");
    }

    #[test]
    fn something_that_is_not_a_certificate_is_refused_with_a_readable_message() {
        let err = parse_ca_certificate("not a certificate").unwrap_err();
        assert!(err.to_string().contains("PEM-encoded X.509"), "{err}");
    }

    #[test]
    fn an_expired_ca_is_refused_at_import_rather_than_at_first_issuance() {
        // Leaf validity is capped to the CA's, so an expired CA could never
        // issue anything. Refusing here says why; refusing later says
        // "certificate is expired" about a CA the operator just added.
        let key_pair = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params
            .distinguished_name
            .push(DnType::CommonName, "Expired Root");
        params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.not_before = time::OffsetDateTime::now_utc() - time::Duration::days(30);
        params.not_after = time::OffsetDateTime::now_utc() - time::Duration::days(1);
        let cert = params.self_signed(&key_pair).unwrap();

        let err = parse_ca_certificate(&cert.pem()).unwrap_err();
        assert!(err.to_string().contains("already expired"), "{err}");
    }

    #[test]
    fn a_matching_key_and_certificate_are_accepted() {
        let (key_pem, cert_pem) = self_signed_ca("Acme Offline Root", 3650);
        assert!(verify_key_matches_certificate(&key_pem, &cert_pem).is_ok());
    }

    #[test]
    fn a_key_from_a_different_ca_is_refused() {
        // The failure this prevents: a CA that lists as issuable and dies at
        // the first signature with a message about key parsing.
        let (_, cert_pem) = self_signed_ca("Acme Offline Root", 3650);
        let (other_key_pem, _) = self_signed_ca("Somebody Else", 3650);
        let err = verify_key_matches_certificate(&other_key_pem, &cert_pem).unwrap_err();
        assert!(err.to_string().contains("does not match"), "{err}");
    }

    #[test]
    fn something_that_is_not_a_key_is_refused_with_a_readable_message() {
        let (_, cert_pem) = self_signed_ca("Acme Offline Root", 3650);
        let err = verify_key_matches_certificate(
            "-----BEGIN PRIVATE KEY-----\nx\n-----END PRIVATE KEY-----",
            &cert_pem,
        )
        .unwrap_err();
        assert!(err.to_string().contains("private key"), "{err}");
    }

    #[test]
    fn split_stored_puts_each_custodians_answer_in_its_own_column() {
        let (inline, locator) = split_stored(StoredCaKey::Inline(vec![1, 2, 3]));
        assert_eq!(inline, Some(vec![1, 2, 3]));
        assert_eq!(locator, None);

        let (inline, locator) = split_stored(StoredCaKey::Referenced("axiam/ca/x".into()));
        assert_eq!(inline, None);
        assert_eq!(locator.as_deref(), Some("axiam/ca/x"));
    }
}

/// This file and the registry agree (CA-05).
#[cfg(test)]
mod crypto_policy_tests {
    use super::*;
    use axiam_core::crypto_policy::{Alg, find};

    #[test]
    fn the_registry_lists_the_ec_signatures() {
        const SHA: [(&str, &str); 5] = [
            ("1.2.840.10045.4.1", "SHA1"),
            ("1.2.840.10045.4.3.1", "SHA224"),
            ("1.2.840.10045.4.3.2", "SHA256"),
            ("1.2.840.10045.4.3.3", "SHA384"),
            ("1.2.840.10045.4.3.4", "SHA512"),
        ];
        let mut ours = Vec::new();
        for (key, curve) in [
            (KeyAlgorithm::EcdsaP384, "P384"),
            (KeyAlgorithm::EcdsaP521, "P521"),
            (KeyAlgorithm::Ed25519, "Ed25519"),
            (KeyAlgorithm::Rsa4096, "RSA"),
        ] {
            for (oid, sha) in SHA {
                if ec_verifier(&key, oid).is_some() {
                    ours.push(match (curve, sha) {
                        ("P384", "SHA256") => Alg::EcdsaP384Sha256,
                        ("P384", "SHA384") => Alg::EcdsaP384Sha384,
                        ("P384", "SHA512") => Alg::EcdsaP384Sha512,
                        ("P521", "SHA256") => Alg::EcdsaP521Sha256,
                        ("P521", "SHA384") => Alg::EcdsaP521Sha384,
                        ("P521", "SHA512") => Alg::EcdsaP521Sha512,
                        other => panic!("{other:?} is not in the registry"),
                    });
                }
            }
        }
        assert_eq!(ours, find("x509-ec-signature").unwrap().allowed);
    }

    /// An EC CA's signature over a certificate is accepted with every SHA-2
    /// hash `x509-ec-signature` or `x509-chain-signature` lists, and never
    /// from another key.
    #[test]
    fn a_certificate_of_an_ec_ca_verifies_whatever_sha2_hash_signed_it() {
        use x509_parser::prelude::parse_x509_certificate;

        let generate = |alg| rcgen::KeyPair::generate_for(alg).unwrap();
        let leaf_key = generate(&rcgen::PKCS_ED25519);
        let params = || rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        let accepted = |der: &[u8], ca_key: &rcgen::KeyPair| {
            use rcgen::PublicKeyData;
            use x509_parser::x509::SubjectPublicKeyInfo;
            let spki = ca_key.subject_public_key_info();
            let (_, spki) = SubjectPublicKeyInfo::from_der(&spki).unwrap();
            let (_, cert) = parse_x509_certificate(der).unwrap();
            verify_certificate_signature(&cert, &spki)
        };

        for alg in [
            &rcgen::PKCS_ECDSA_P256_SHA256,
            &rcgen::PKCS_ECDSA_P384_SHA384,
            &rcgen::PKCS_ECDSA_P521_SHA256,
            &rcgen::PKCS_ECDSA_P521_SHA384,
            &rcgen::PKCS_ECDSA_P521_SHA512,
        ] {
            let issuer = rcgen::Issuer::new(params(), generate(alg));
            let cert = params().signed_by(&leaf_key, &issuer).unwrap();
            assert!(accepted(cert.der(), issuer.key()), "{alg:?}");
            assert!(
                !accepted(cert.der(), &generate(alg)),
                "{alg:?}: another key"
            );
        }
    }

    /// Neither rcgen nor aws-lc signs SHA-512 with a P-384 key, so these two
    /// certificates were made with `openssl x509 -sha512`; the keys were not
    /// kept.
    #[test]
    fn a_p384_ca_signature_with_sha512_verifies() {
        use x509_parser::pem::parse_x509_pem;

        const CA: &str = "\
-----BEGIN CERTIFICATE-----
MIIBxzCCAUygAwIBAgIULT9CW96ezRGxdSxfDo27WeBAXJcwCgYIKoZIzj0EAwQw
GTEXMBUGA1UEAwwOcDM4NC1zaGE1MTItY2EwIBcNMjYxMjMwMDg0NTE1WhgPMjEy
NjEyMDYwODQ1MTVaMBkxFzAVBgNVBAMMDnAzODQtc2hhNTEyLWNhMHYwEAYHKoZI
zj0CAQYFK4EEACIDYgAElP68CL0a20h+xb8trJ1tMI4r86pSwBU9qC+NmT+qCGFg
hEXFHIwQNDXIgfc/yvOmTo2msk4h9MyNzssTfqaD90tvPZ/dVl8m5p8FtPD2/Bjz
QEUhe5vm2o6UezfderfSo1MwUTAdBgNVHQ4EFgQU4okiMTeNIeEG02q+Lbz8OgKc
u1IwHwYDVR0jBBgwFoAU4okiMTeNIeEG02q+Lbz8OgKcu1IwDwYDVR0TAQH/BAUw
AwEB/zAKBggqhkjOPQQDBANpADBmAjEA6chLLdsXCKaQES1qVDuLYlbP+DJBCsec
/UD2/GE2VCe/oOVxvRepp9Egu0sJj7MVAjEApJW49WZlm2U6Dpcqum7By0j5AE3F
Gct9CNYUdKy9jOUCuMvtVUuqTEJOYim5KnlS
-----END CERTIFICATE-----
";
        const LEAF: &str = "\
-----BEGIN CERTIFICATE-----
MIIBDzCBlQIBATAKBggqhkjOPQQDBDAZMRcwFQYDVQQDDA5wMzg0LXNoYTUxMi1j
YTAgFw0yNjEyMzAwODQ1MTVaGA8yMTI2MTIwNjA4NDUxNVowGzEZMBcGA1UEAwwQ
cDM4NC1zaGE1MTItbGVhZjAqMAUGAytlcAMhANeZ0qb5GGV9aLhCoYRTD20ENNNL
DQcoNyuLuBSbcIlFMAoGCCqGSM49BAMEA2kAMGYCMQCsjb05WUGzsjYr9xMKZFGn
PDHGfHUir2L1d0rC1jXM4lsKhAdg1yzJ8KOCWlC7tRICMQDb2nnDwzKZO7L//67r
ObgV38L2/dpS5vlbq+CRETXRrYRP+bHCMN2QJYXCIQ0+6FQ=
-----END CERTIFICATE-----
";
        let (_, ca) = parse_x509_pem(CA.as_bytes()).unwrap();
        let ca = ca.parse_x509().unwrap();
        let (_, leaf) = parse_x509_pem(LEAF.as_bytes()).unwrap();
        let leaf = leaf.parse_x509().unwrap();

        assert!(leaf.verify_signature(Some(ca.public_key())).is_err());
        assert!(verify_certificate_signature(&leaf, ca.public_key()));
        assert!(!verify_certificate_signature(&leaf, leaf.public_key()));
    }

    /// `verify_signature` says `SignatureUnsupportedAlgorithm` before it looks at a
    /// signature, so a signature of zeros is enough to ask what it supports.
    #[test]
    fn the_registry_lists_what_x509_parser_verifies() {
        use x509_parser::der_parser::asn1_rs::BitString;
        use x509_parser::error::X509Error;
        use x509_parser::prelude::FromDer;
        use x509_parser::x509::{AlgorithmIdentifier, SubjectPublicKeyInfo};

        fn der(tag: u8, content: &[u8]) -> Vec<u8> {
            let mut out = vec![tag, u8::try_from(content.len()).unwrap()];
            out.extend_from_slice(content);
            out
        }
        let algorithm = |oid: &[u8], parameters: &[u8]| {
            der(0x30, &[der(0x06, oid), parameters.to_vec()].concat())
        };
        // RFC 8017: sha*WithRSAEncryption is pkcs-1 and one more byte.
        let rsa = |last: u8| {
            let oid = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, last];
            algorithm(&oid, &[0x05, 0x00])
        };
        // RSASSA-PSS names the hash in its parameters.
        let pss = |hash: &[u8]| {
            let oid = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a];
            algorithm(&oid, &der(0x30, &der(0xa0, &algorithm(hash, &[]))))
        };
        let sha2 = |last: u8| [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, last];
        // RFC 5758: ecdsa-with-SHA2 is one arc and one more byte.
        let ecdsa = |last: u8| algorithm(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, last], &[]);

        let key = |alg| {
            use rcgen::PublicKeyData;
            rcgen::KeyPair::generate_for(alg)
                .unwrap()
                .subject_public_key_info()
        };
        let ed25519 = key(&rcgen::PKCS_ED25519);
        let p256 = key(&rcgen::PKCS_ECDSA_P256_SHA256);
        let p384 = key(&rcgen::PKCS_ECDSA_P384_SHA384);
        let p521 = key(&rcgen::PKCS_ECDSA_P521_SHA512);

        // Only the EC rows depend on the key.
        let candidates = [
            (Some(Alg::RsaPkcs1Sha256), rsa(0x0b), &ed25519),
            (Some(Alg::RsaPkcs1Sha384), rsa(0x0c), &ed25519),
            (Some(Alg::RsaPkcs1Sha512), rsa(0x0d), &ed25519),
            (Some(Alg::RsaPssSha256), pss(&sha2(1)), &ed25519),
            (Some(Alg::RsaPssSha384), pss(&sha2(2)), &ed25519),
            (Some(Alg::RsaPssSha512), pss(&sha2(3)), &ed25519),
            (Some(Alg::EcdsaP256Sha256), ecdsa(2), &p256),
            (Some(Alg::EcdsaP256Sha384), ecdsa(3), &p256),
            (Some(Alg::EcdsaP256Sha512), ecdsa(4), &p256),
            (Some(Alg::EcdsaP384Sha256), ecdsa(2), &p384),
            (Some(Alg::EcdsaP384Sha384), ecdsa(3), &p384),
            (Some(Alg::EcdsaP384Sha512), ecdsa(4), &p384),
            (Some(Alg::EcdsaP521Sha256), ecdsa(2), &p521),
            (Some(Alg::EcdsaP521Sha384), ecdsa(3), &p521),
            (Some(Alg::EcdsaP521Sha512), ecdsa(4), &p521),
            (
                Some(Alg::Ed25519),
                algorithm(&[0x2b, 0x65, 0x70], &[]),
                &ed25519,
            ),
            (Some(Alg::RsaPkcs1Sha1), rsa(0x05), &ed25519),
            // MD5 and SHA-224 with RSA, and SHA-1 in RSASSA-PSS: no name here.
            (None, rsa(0x04), &ed25519),
            (None, rsa(0x0e), &ed25519),
            (None, pss(&[0x2b, 0x0e, 0x03, 0x02, 0x1a]), &ed25519),
        ];
        let mut ours = Vec::new();
        for (name, algorithm, key) in &candidates {
            let (_, algorithm) = AlgorithmIdentifier::from_der(algorithm).unwrap();
            let (_, key) = SubjectPublicKeyInfo::from_der(key).unwrap();
            let refused = verify_signature(&key, &algorithm, &BitString::new(0, &[0; 64]), b"data")
                .unwrap_err();
            match refused {
                X509Error::SignatureUnsupportedAlgorithm => {}
                X509Error::SignatureVerificationError => {
                    ours.push(name.expect("the registry has no name for it"));
                }
                other => panic!("{name:?}: {other}"),
            }
        }
        assert_eq!(ours, find("x509-chain-signature").unwrap().allowed);
    }

    #[test]
    fn the_registry_lists_the_forms_of_a_key_identifier() {
        use aws_lc_rs::digest;
        let entry = find("x509-key-identifier").unwrap();
        let len = entry.parameter("output_bytes").unwrap() as usize;
        let accepted = |alg| {
            let digest = digest::digest(alg, b"key");
            let header = [0x04, u8::try_from(len).unwrap()];
            let octets = [&header, &digest.as_ref()[..len]].concat();
            is_key_identifier_of(&octets, b"key")
        };
        let ours: Vec<_> = [
            (&digest::SHA256, Some(Alg::Sha256)),
            (&digest::SHA1_FOR_LEGACY_USE_ONLY, Some(Alg::Sha1)),
            // No names in the registry: neither is an identifier.
            (&digest::SHA384, None),
            (&digest::SHA512, None),
        ]
        .into_iter()
        .filter(|(digest, _)| accepted(digest))
        .map(|(_, alg)| alg.expect("the registry has no name for it"))
        .collect();
        assert_eq!(ours, entry.allowed);
    }
}

/// RSA with SHA-1 proves nothing, in a chain or in a request (TA-33).
#[cfg(test)]
mod sha1_tests {
    use super::*;
    use aws_lc_rs::digest;
    use rcgen::{CertificateParams, IsCa, Issuer, KeyPair, PublicKeyData};
    use rsa::pkcs8::EncodePrivateKey;
    use x509_parser::prelude::parse_x509_certificate;
    use x509_parser::x509::SubjectPublicKeyInfo;

    /// `shaNNNWithRSAEncryption`, whose last byte names the hash.
    const SHA256_WITH_RSA: [u8; 11] = [
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b,
    ];

    fn rsa_key() -> (rsa::PrivateKey, KeyPair) {
        let key = rsa::PrivateKey::new(&mut rand::rng(), 2048).unwrap();
        let pem = key.to_pkcs8_pem(rsa::pkcs8::LineEnding::LF).unwrap();
        let pair = KeyPair::from_pkcs8_pem_and_sign_algo(&pem, &rcgen::PKCS_RSA_SHA256).unwrap();
        (key, pair)
    }

    /// `der`, signed by rcgen with RSA and SHA-256, signed anew with SHA-1:
    /// rcgen and aws-lc do not do that. `signed` returns the signed part.
    fn with_sha1(der: &[u8], key: &rsa::PrivateKey, signed: impl Fn(&[u8]) -> Vec<u8>) -> Vec<u8> {
        let mut der = der.to_vec();
        for at in 0..der.len() - SHA256_WITH_RSA.len() {
            if der[at..].starts_with(&SHA256_WITH_RSA) {
                der[at + SHA256_WITH_RSA.len() - 1] = 0x05;
            }
        }
        // DigestInfo for SHA-1, RFC 8017 §9.2.
        let mut info = vec![
            0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04,
            0x14,
        ];
        info.extend_from_slice(
            digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, &signed(&der)).as_ref(),
        );
        let signature = key
            .sign(rsa::Pkcs1v15Sign::new_unprefixed(), &info)
            .unwrap();
        let start = der.len() - signature.len();
        der[start..].copy_from_slice(&signature);
        der
    }

    #[test]
    fn a_certificate_signed_with_sha1_does_not_verify_under_its_ca() {
        let (ca_key, ca_pair) = rsa_key();
        let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let issuer = Issuer::new(ca, ca_pair);
        let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let leaf = CertificateParams::new(Vec::<String>::new())
            .unwrap()
            .signed_by(&leaf_key, &issuer)
            .unwrap();
        let spki = issuer.key().subject_public_key_info();
        let (_, spki) = SubjectPublicKeyInfo::from_der(&spki).unwrap();
        let verifies = |der: &[u8]| {
            let (_, cert) = parse_x509_certificate(der).unwrap();
            verify_certificate_signature(&cert, &spki)
        };

        assert!(verifies(leaf.der()), "with SHA-256");
        let sha1 = with_sha1(leaf.der(), &ca_key, |der| {
            let (_, cert) = parse_x509_certificate(der).unwrap();
            cert.tbs_certificate.as_ref().to_vec()
        });
        // The signature itself is good.
        let (_, cert) = parse_x509_certificate(&sha1).unwrap();
        cert.verify_signature(Some(&spki)).unwrap();
        assert!(!verifies(&sha1), "with SHA-1");
    }

    #[test]
    fn a_request_signed_with_sha1_proves_no_possession() {
        use x509_parser::certification_request::X509CertificationRequest as Csr;

        let (key, pair) = rsa_key();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "device-001");
        let csr = params.serialize_request(&pair).unwrap();
        let pem = |der: Vec<u8>| pem::encode(&pem::Pem::new("CERTIFICATE REQUEST", der));

        inspect_csr(&pem(csr.der().to_vec())).expect("with SHA-256");
        let sha1 = with_sha1(csr.der(), &key, |der| {
            let (_, csr) = Csr::from_der(der).unwrap();
            csr.certification_request_info.raw.to_vec()
        });
        Csr::from_der(&sha1).unwrap().1.verify_signature().unwrap();
        match inspect_csr(&pem(sha1)) {
            Err(AxiamError::Validation { message }) => {
                assert!(message.contains("SHA-1"), "{message}")
            }
            other => panic!("with SHA-1: {other:?}"),
        }
    }
}
