//! Tenant certificate generation service — signs certificates with a CA key.

use axiam_core::ca_chain::{self, CaChainStanding};
use axiam_core::ca_keys::{CaKeyCustody, LeafSigningRequest};
use axiam_core::error::{AxiamError, AxiamResult};
use axiam_core::models::certificate::{
    Certificate, CertificateStatus, CertificateType, CreateCertificate, GeneratedCertificate,
    LeafExtendedKeyUsage, LeafKeyUsage, LeafProfile, SignCertificateCsr, StoreCertificate,
};
use axiam_core::models::server_names::{RequestedName, check_leaf_names};
use axiam_core::repository::{
    CaCertificateRepository, CertificateRepository, PaginatedResult, Pagination,
};
use chrono::{DateTime, Duration, SubsecRound, Utc};
use rcgen::{
    CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose,
    PublicKeyData as _, SanType,
};
use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::Arc;
use tokio::sync::Semaphore;
use uuid::Uuid;
use x509_parser::certificate::X509Certificate;
use x509_parser::der_parser::Oid;
use x509_parser::error::X509Error;
use x509_parser::extensions::{DistributionPointName, GeneralName, ParsedExtension};
use x509_parser::oid_registry::{
    OID_X509_EXT_EXTENDED_KEY_USAGE, OID_X509_EXT_SUBJECT_KEY_IDENTIFIER,
};
use x509_parser::prelude::FromDer;
use x509_parser::x509::SubjectPublicKeyInfo;
use zeroize::Zeroize;

use crate::PkiConfig;
use crate::ca::{self, CaService, join_pem};
use crate::ca_key_store::CaKeyCustodians;
use crate::crl::CrlDistribution;
use crate::crypto::{compute_fingerprint, generate_keypair, private_key_pem};
use crate::subject::{
    OID_COMMON_NAME, SubjectNames, check_common_name_reserved, subject_common_name,
};
use crate::vault_forward;

/// Who is asking for a leaf, as far as the issuing CA is concerned.
///
/// A signing CA row carries the tenant it signs for
/// ([`axiam_core::models::certificate::CaCertificate::tenant_id`]), and before
/// this type nothing read it: a CA id plus `certificates:generate` was enough
/// to mint a leaf under **any** CA of the organization, including another
/// tenant's. The scope is resolved from the caller's own record — the tenant it
/// lives in — and never from request input, which is why it is a separate
/// argument and not a field on the request body types.
///
/// It says what the caller *is*, not what it may do: the permission check is
/// still the REST layer's, and an organization principal without
/// `certificates:generate` mints nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IssuingScope {
    /// An ordinary tenant principal.
    ///
    /// May issue under the signing CA of the tenant it is acting on, and under
    /// nothing else — not another tenant's CA, and not the organization CA
    /// above them, which is the anchor the tenant tier exists to keep leaves
    /// away from.
    Tenant,
    /// A principal whose own record lives in the organization's reserved scope.
    ///
    /// May additionally issue directly under an organization-level CA. Acting
    /// on a particular tenant's CA still means naming that tenant — through
    /// `X-Axiam-Tenant` on the REST path — because the acting tenant is what
    /// the CA is matched against for everyone.
    Organization,
}

/// The refusal text for an issuing CA that is revoked or otherwise not active.
///
/// A constant because [`crate::saml_signing`] recognises it: the SAML signing
/// credential's route turns it into a `400`, where the certificate routes have
/// always answered it as a `Certificate` error.
///
/// The CA is the issuing one or one above it, as for the next two.
pub(crate) const CA_NOT_ACTIVE: &str = "CA certificate is not active";
/// The refusal text for an issuing CA outside its validity window. See
/// [`CA_NOT_ACTIVE`].
pub(crate) const CA_NOT_VALID: &str = "CA certificate is expired or not yet valid";
/// The refusal text for an issuing CA whose parent is not on record. See
/// [`CA_NOT_ACTIVE`].
pub(crate) const CA_PARENT_MISSING: &str =
    "the CA that signed this CA certificate is not on record";

/// Hard cap for leaf certificate validity: 825 days (~27 months).
///
/// Aligns with CA/Browser Forum Baseline Requirements and Apple/Mozilla
/// root program policies. Internal PKI may allow up to this limit;
/// tenants can configure a lower per-tenant maximum via the
/// `max_certificate_validity_days` key in their metadata.
pub const MAX_LEAF_CERT_VALIDITY_DAYS: u32 = 825;

/// Default leaf certificate validity when no tenant override is set: 365 days.
pub const DEFAULT_LEAF_CERT_VALIDITY_DAYS: u32 = 365;

/// The service-layer half of a leaf's user binding (#533): what can be decided
/// without reading the tenant's users.
///
/// - A `user_id` is accepted on a `User` certificate only. A service, device or
///   server certificate is not issued *for* a person, and a binding on one
///   would make deleting that person revoke a host's or a device's credential.
/// - When the request also carries `metadata.user_id`, the two must agree: the
///   revocation of a user's certificates still reads `metadata.user_id` for a
///   row without a binding, so a row whose two fields named different accounts
///   would say two things about whose certificate it is. A `metadata.user_id`
///   without a `user_id` is left as it was before the binding existed.
///
/// That the account exists, in this tenant, is checked by the caller that can
/// read users — the REST handler — before it calls [`CertService::generate`]
/// or [`CertService::sign_csr`].
pub fn check_user_binding(
    cert_type: &CertificateType,
    user_id: Option<Uuid>,
    metadata: Option<&serde_json::Value>,
) -> AxiamResult<()> {
    let Some(user_id) = user_id else {
        return Ok(());
    };
    if *cert_type != CertificateType::User {
        return Err(AxiamError::Validation {
            message: format!(
                "user_id is accepted only on a User certificate, not on a {cert_type:?} \
                 certificate"
            ),
        });
    }
    if let Some(stated) = metadata.and_then(|m| m.get("user_id")) {
        let agrees = stated
            .as_str()
            .and_then(|s| Uuid::parse_str(s.trim()).ok())
            .is_some_and(|stated| stated == user_id);
        if !agrees {
            return Err(AxiamError::Validation {
                message: "metadata.user_id names a different account than user_id; omit \
                          metadata.user_id or make it agree"
                    .into(),
            });
        }
    }
    Ok(())
}

/// The longest validity, in whole days, an issuer expiring at `issuer_not_after`
/// can still grant to something issued at `now`.
///
/// A certificate must not outlive the CA that signed it — past the issuer's
/// notAfter the chain stops validating, so the extra days are not merely
/// useless, they are days the holder believes they have and does not. Both the
/// leaf path ([`CertService::generate`]) and the intermediate path
/// (`ca::generate_intermediate`) refuse a request above this number and quote it
/// back, and the certificates API returns it per CA so the admin UI can cap its
/// own input rather than discovering the limit on submit.
///
/// Rounded **down** to whole days, and floored at zero: an issuer with 36 hours
/// left can grant one day, not two, and an expired issuer can grant nothing.
/// (Callers reject an expired or not-yet-valid issuer before reaching here; the
/// zero is a total function's answer, not a code path anyone rides.)
///
/// # Examples
///
/// ```
/// use axiam_pki::cert::issuer_bounded_validity_days;
/// use chrono::{Duration, Utc};
///
/// let now = Utc::now();
/// // A CA with 90 days and 12 hours left grants 90 days, never 91.
/// let ca_expiry = now + Duration::days(90) + Duration::hours(12);
/// assert_eq!(issuer_bounded_validity_days(now, ca_expiry), 90);
///
/// // An issuer already past its notAfter grants nothing.
/// assert_eq!(issuer_bounded_validity_days(now, now - Duration::days(1)), 0);
/// ```
pub fn issuer_bounded_validity_days(now: DateTime<Utc>, issuer_not_after: DateTime<Utc>) -> u32 {
    let remaining = (issuer_not_after - now).num_days();
    u32::try_from(remaining.max(0)).unwrap_or(u32::MAX)
}

/// What [`CertService::prepare_leaf_issuance`] establishes for both leaf paths.
///
/// Borrowed rather than owned for `store`: [`CaKeyCustodians::store_for`] hands
/// back a reference into the service's own custodian table, and cloning a
/// custodian to avoid one lifetime would duplicate a Vault client per issuance.
struct LeafIssuance<'a> {
    ca_cert: axiam_core::models::certificate::CaCertificate,
    store: &'a dyn axiam_core::ca_keys::CaKeyStore,
    not_before: DateTime<Utc>,
    not_after: DateTime<Utc>,
}

/// A freshly issued leaf, before anything is recorded: the certificate, the
/// private key it was issued for, and the window it really carries (read from
/// the certificate when a remote signer may have shortened it).
///
/// Deliberately not `Debug`: `private_key_pem` is a key.
pub(crate) struct LeafMaterial {
    pub(crate) private_key_pem: String,
    pub(crate) public_cert_pem: String,
    pub(crate) chain_pem: Option<String>,
    pub(crate) fingerprint: String,
    pub(crate) not_before: DateTime<Utc>,
    pub(crate) not_after: DateTime<Utc>,
}

/// Service for tenant-level certificate operations.
#[derive(Clone)]
pub struct CertService<CA, CR> {
    ca_repo: CA,
    cert_repo: CR,
    #[allow(dead_code)]
    config: PkiConfig,
    /// Shared bounding semaphore for CPU-bound crypto (CQ-B02).
    crypto_semaphore: Arc<Semaphore>,
    /// How long an acquire of that semaphore waits before `503` (#671).
    permit_wait: std::time::Duration,
    /// Who holds the CA signing keys. See [`crate::ca_key_store`].
    custodians: Arc<CaKeyCustodians>,
    /// Where the issuing CA's revocation list is published (#565). `None`
    /// writes no distribution point: see [`Self::with_crl_distribution`].
    crl_distribution: Option<CrlDistribution>,
}

impl<CA: CaCertificateRepository, CR: CertificateRepository> CertService<CA, CR> {
    pub fn new(
        ca_repo: CA,
        cert_repo: CR,
        config: PkiConfig,
        crypto_semaphore: Arc<Semaphore>,
        custodians: Arc<CaKeyCustodians>,
    ) -> Self {
        Self {
            ca_repo,
            cert_repo,
            config,
            crypto_semaphore,
            permit_wait: crate::permit::DEFAULT_PERMIT_WAIT,
            custodians,
            crl_distribution: None,
        }
    }

    /// Write a CRL distribution point naming the issuing CA's list into every
    /// leaf this service signs in-process (#565, T-102).
    ///
    /// Builder-style so every existing construction keeps issuing exactly what
    /// it did. `None` — no public base URL configured — writes none: a
    /// distribution point must be an absolute URL a relying party can fetch,
    /// and a guessed one is worse than none. A leaf signed by a custodian that
    /// signs remotely (`vault_pki`) never carries one: that signer applies its
    /// own profile, and AXIAM publishes no list for such a CA
    /// ([`crate::crl`]).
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

    /// Everything both leaf paths must establish before a certificate can be
    /// signed: the validity bounds, the issuing CA, and which custodian holds
    /// its key.
    ///
    /// Factored out of [`Self::generate`] when [`Self::sign_csr`] arrived,
    /// rather than copied into it. Every check here is a refusal that must read
    /// the same on both paths — a CSR-signed certificate that could be issued
    /// under a revoked CA, or outlive its issuer, while a generated one could
    /// not, would be a hole with the shape of a second implementation.
    /// `generate`'s own tests are the regression net for the move.
    async fn prepare_leaf_issuance(
        &self,
        org_id: Uuid,
        acting_tenant_id: Uuid,
        scope: IssuingScope,
        issuer_ca_id: Uuid,
        validity_days: u32,
        max_validity_days: Option<u32>,
    ) -> AxiamResult<LeafIssuance<'_>> {
        // Enforce validity_days bounds: > 0 and <= tenant/hard cap
        let effective_max = max_validity_days
            .unwrap_or(DEFAULT_LEAF_CERT_VALIDITY_DAYS)
            .min(MAX_LEAF_CERT_VALIDITY_DAYS);
        if validity_days == 0 || validity_days > effective_max {
            return Err(AxiamError::Validation {
                message: format!(
                    "validity_days must be between 1 and {effective_max} \
                     (CA/Browser Forum BR hard cap: {MAX_LEAF_CERT_VALIDITY_DAYS} days)"
                ),
            });
        }

        // Scoped to the organization, so a CA id from another organization is
        // not found rather than usable (T-98).
        let ca_cert = self.ca_repo.get_by_id(org_id, issuer_ca_id).await?;

        // ...and scoped to the *tenant* as well, which the organization scope
        // alone never was (DF-017 / DF-025): `get_by_id` asks only
        // `WHERE organization_id = $org_id`, so every CA of the organization —
        // every other tenant's signing CA, and the organization anchor above
        // them — was usable by any tenant administrator holding
        // `certificates:generate`. The leaf was then recorded under the
        // caller's tenant with another tenant's issuer, and chained to the same
        // root every relying party in the organization trusts.
        //
        // Refused as `NotFound`, following the cross-organization precedent
        // (`a_ca_in_another_organization_is_not_found`): a CA the caller may
        // not use is a CA the caller cannot see, and the refusal must not tell
        // an outsider whether it exists, is revoked, or has expired. Which is
        // why it sits here, ahead of the status and window checks below.
        let usable = match ca_cert.tenant_id {
            // A tenant signing CA: usable by whoever is acting on that tenant,
            // organization principal or not.
            Some(ca_tenant) => ca_tenant == acting_tenant_id,
            // An organization-level CA: the trust anchor. Issuing leaves
            // directly under it is the thing the tenant tier exists to prevent,
            // so only a principal that lives in the organization scope may.
            None => scope == IssuingScope::Organization,
        };
        if !usable {
            return Err(AxiamError::NotFound {
                entity: "CA certificate".into(),
                id: issuer_ca_id.to_string(),
            });
        }

        // The CA's own status and window, and those of the CAs above it: a
        // relying party builds the whole chain (TA-33).
        let now = Utc::now();
        match ca_chain::standing(&self.ca_repo, &ca_cert, now).await? {
            CaChainStanding::InForce => {}
            CaChainStanding::NotActive => {
                return Err(AxiamError::Certificate(CA_NOT_ACTIVE.into()));
            }
            CaChainStanding::OutsideWindow => {
                return Err(AxiamError::Certificate(CA_NOT_VALID.into()));
            }
            CaChainStanding::Incomplete => {
                return Err(AxiamError::Certificate(CA_PARENT_MISSING.into()));
            }
        }

        // Fetch the signing key from whichever custodian this CA's row names —
        // not from whichever is currently configured. A deployment that adopted
        // Vault still has CAs whose keys are sealed into their rows, and asking
        // the current setting about them would fail to find a key that is
        // perfectly present.
        //
        // An imported CA with no key at all resolves to the `External`
        // custodian, whose error says it has no private key and therefore
        // cannot issue — rather than the bare "no stored private key" this used
        // to produce for both that case and a genuine decryption failure.
        let store = self.custodians.store_for(ca_cert.key_custody)?;

        // Whole seconds: an X.509 validity time has no fraction, so the window
        // the row records must be the one the certificate carries. A row
        // keeping `now`'s fraction began up to a second after its certificate
        // and refused a signer that checks at whole seconds (the SAML IdP
        // does) for the rest of the second it was issued in.
        let not_before = now.trunc_subsecs(0);
        let requested_not_after = not_before
            .checked_add_signed(Duration::days(i64::from(validity_days)))
            .ok_or_else(|| AxiamError::Validation {
                message: "validity_days produces a date out of range".into(),
            })?;
        // A leaf must not outlive the CA that signed it: a relying party stops
        // trusting the chain the moment the issuer expires, so the extra days
        // buy nothing and the certificate would fail every handshake made after
        // the issuer's notAfter.
        //
        // This used to be a silent `min(requested, ca_cert.not_after)`. Silent
        // was the wrong call: an operator asking for two years against a CA with
        // three months left got a three-month certificate, no warning, and a
        // renewal calendar built on a date the certificate does not carry. Say
        // no and name the number they can actually have — see
        // `issuer_bounded_validity_days`, which the API also exposes so the
        // form can cap its own input before anyone submits it.
        if requested_not_after > ca_cert.not_after {
            let available = issuer_bounded_validity_days(now, ca_cert.not_after);
            return Err(AxiamError::Validation {
                message: format!(
                    "validity_days is {} but the issuing CA expires on {} — a certificate \
                     cannot outlive its issuer. The most this CA can grant today is {} day{}.",
                    validity_days,
                    ca_cert.not_after.format("%Y-%m-%d"),
                    available,
                    if available == 1 { "" } else { "s" },
                ),
            });
        }

        Ok(LeafIssuance {
            ca_cert,
            store,
            not_before,
            not_after: requested_not_after,
        })
    }

    /// Generate a new certificate signed by a CA of this organization.
    ///
    /// `org_id` is required to look up the CA certificate and its encrypted
    /// private key for signing.
    ///
    /// `scope` says what the caller is — see [`IssuingScope`]. Together with
    /// `input.tenant_id`, which is the tenant being acted on and comes from the
    /// authenticated context rather than the body, it decides which CAs of the
    /// organization this call can reach at all.
    ///
    /// `max_validity_days` is the tenant-level cap (from tenant metadata).
    /// Pass `None` to use the default ([`DEFAULT_LEAF_CERT_VALIDITY_DAYS`]).
    /// The hard cap ([`MAX_LEAF_CERT_VALIDITY_DAYS`], 825 days) is always
    /// enforced per CA/Browser Forum Baseline Requirements.
    ///
    /// `server_names` is the acting tenant's **effective**
    /// `server_cert_allowed_names` (S-7), resolved by the caller from the
    /// settings hierarchy. It is a required argument rather than something
    /// this service looks up so that no caller can issue without having
    /// answered the question; an empty slice is the shipped answer, and it
    /// refuses every `Server` request. See
    /// [`axiam_core::models::server_names::check_leaf_names`].
    pub async fn generate(
        &self,
        org_id: Uuid,
        scope: IssuingScope,
        mut input: CreateCertificate,
        max_validity_days: Option<u32>,
        server_names: &[String],
    ) -> AxiamResult<GeneratedCertificate> {
        // D-21. The SAML signing leaf is not an inventory certificate: it is
        // issued by `crate::saml_signing` and kept in the tenant's `saml_idp_credential` row. Refused here by
        // name rather than left to the schema's `cert_type` assertion, which
        // would refuse it only after the key was generated and the leaf signed.
        if input.cert_type == CertificateType::SamlSigning {
            return Err(AxiamError::Validation {
                message: "a SamlSigning certificate is not issued through the certificate \
                          inventory"
                    .into(),
            });
        }

        // #533 — before any key is made, as the type refusal above is.
        check_user_binding(&input.cert_type, input.user_id, input.metadata.as_ref())?;

        // DF-023. Normalised before anything reads it, so the locally signed
        // path, the remote-custodian path and the stored row all carry the
        // same common name. See [`crate::subject_common_name`].
        input.subject = subject_common_name(&input.subject)?;
        check_common_name_reserved(
            &input.subject,
            "subject",
            self.config.allow_system_common_names,
        )?;

        let material = self
            .issue_leaf_material(org_id, scope, &input, max_validity_days, server_names)
            .await?;

        let store = StoreCertificate {
            tenant_id: input.tenant_id,
            issuer_ca_id: input.issuer_ca_id,
            subject: input.subject,
            public_cert_pem: material.public_cert_pem,
            fingerprint: material.fingerprint,
            cert_type: input.cert_type,
            key_algorithm: input.key_algorithm,
            not_before: material.not_before,
            not_after: material.not_after,
            metadata: input.metadata.unwrap_or(serde_json::json!({})),
            user_id: input.user_id,
        };

        let certificate = self.cert_repo.create(store).await?;

        Ok(GeneratedCertificate {
            certificate,
            private_key_pem: material.private_key_pem,
            chain_pem: material.chain_pem,
        })
    }

    /// Everything [`Self::generate`] does up to, and not including, writing the
    /// inventory row: the name fence, the issuing-CA checks, the key pair and
    /// the signature, under whichever custodian holds the CA's key.
    ///
    /// `input.subject` must already be normalised.
    pub(crate) async fn issue_leaf_material(
        &self,
        org_id: Uuid,
        scope: IssuingScope,
        input: &CreateCertificate,
        max_validity_days: Option<u32>,
        server_names: &[String],
    ) -> AxiamResult<LeafMaterial> {
        // S-7 — the name fence, before the CA is even looked up: a name the
        // tenant may not use is refused the same way whichever CA it named
        // and whichever custodian holds that CA's key.
        let sans = check_leaf_names(
            &input.cert_type,
            &input.subject,
            &input.subject_alt_names,
            server_names,
        )?;
        let profile = LeafProfile::for_leaf(&input.cert_type, &input.key_algorithm);

        let LeafIssuance {
            ca_cert,
            store,
            not_before,
            not_after,
        } = self
            .prepare_leaf_issuance(
                org_id,
                input.tenant_id,
                scope,
                input.issuer_ca_id,
                input.validity_days,
                max_validity_days,
            )
            .await?;

        // A custodian that signs on AXIAM's behalf never hands the key over, so
        // there is nothing to load and nothing to sign with here: the leaf key
        // is generated locally, its public half goes out in a CSR, and a
        // certificate comes back. See [`axiam_core::ca_keys`].
        if store.signs_remotely() {
            return self
                .generate_remotely(&ca_cert, input, not_before, not_after, sans, profile)
                .await;
        }

        // Fetch the signing key from whichever custodian this CA's row named.
        let key_ref = CaService::<CA>::key_ref(&ca_cert);
        let mut ca_private_key_pem = store
            .load(&key_ref, ca_cert.encrypted_private_key.as_deref())
            .await?
            .to_string();

        // CPU-bound: key generation and signing run on the blocking pool under a
        // permit (CQ-B02).
        let ca_cert_pem = ca_cert.public_cert_pem.clone();
        let ee_subject = input.subject.clone();
        let key_algorithm = input.key_algorithm.clone();
        let not_before_ts = not_before.timestamp();
        let not_after_ts = not_after.timestamp();
        let crl_point = self
            .crl_distribution
            .as_ref()
            .map(|d| d.point_for(&ca_cert));
        let crl_uris = crl_point.as_ref().map_or(vec![], |p| p.uris.clone());

        let (private_key_pem, public_cert_pem, fingerprint) = crate::permit::run_under_permit(
            &self.crypto_semaphore,
            self.permit_wait,
            move || -> AxiamResult<(String, String, String)> {
                let ca_key_pair = KeyPair::from_pem(&ca_private_key_pem)
                    .map_err(|e| AxiamError::Certificate(format!("invalid CA private key: {e}")))?;
                // Scrub the decrypted CA private-key PEM from memory as soon as
                // the KeyPair is parsed — it is not needed past this point and
                // must not linger in the heap buffer (defense-in-depth).
                ca_private_key_pem.zeroize();

                // Reconstruct the signing CA issuer from its real, stored certificate
                // PEM — NOT from the (mutable) `subject` field — so the issuer DN
                // embedded in every leaf cert can never drift from the CA's actual
                // Subject DN (QUAL-05/D-08, T-29-11). rcgen 0.14 moved
                // `from_ca_cert_pem` onto `Issuer`, which now owns the signing key and
                // is passed directly to `signed_by`.
                let ca_issuer =
                    Issuer::from_ca_cert_pem(&ca_cert_pem, ca_key_pair).map_err(|e| {
                        AxiamError::Certificate(format!("invalid CA certificate PEM: {e}"))
                    })?;

                // Generate end-entity key pair.
                let ee_key_pair = generate_keypair(&key_algorithm)?;
                let private_key_pem = private_key_pem(&ee_key_pair)?;

                // Build end-entity certificate request — from the same
                // function `sign_csr` overwrites a caller's parameters with, so
                // the two paths cannot issue different shapes.
                let ee_params = leaf_params(
                    &ee_subject,
                    not_before_ts,
                    not_after_ts,
                    &sans,
                    &profile,
                    crl_point,
                )?;

                let cert = ee_params.signed_by(&ee_key_pair, &ca_issuer).map_err(|e| {
                    AxiamError::Certificate(format!("certificate signing failed: {e}"))
                })?;
                let issued = check_issued_leaf(
                    cert.der(),
                    &LeafAsked {
                        issuer_pem: &ca_cert_pem,
                        subject: vec![(OID_COMMON_NAME.to_owned(), ee_subject)],
                        spki_der: &ee_key_pair.subject_public_key_info(),
                        not_before: not_before_ts,
                        not_after: not_after_ts,
                        sans: &sans,
                        profile: &profile,
                        signer: Signer::Axiam {
                            crl_uris: &crl_uris,
                        },
                    },
                )?;
                Ok((private_key_pem, cert.pem(), issued.fingerprint))
            },
        )
        .await?;

        Ok(LeafMaterial {
            private_key_pem,
            public_cert_pem,
            // Signed in-process by a CA whose certificate the caller can fetch;
            // there is no chain here they cannot already assemble.
            chain_pem: None,
            fingerprint,
            not_before,
            not_after,
        })
    }

    /// Issue against a CA whose key lives in — and stays in — its custodian.
    ///
    /// The end-entity key is still generated here and still returned once: what
    /// moves to the custodian is the *signature*, not the subscriber's key. The
    /// CSR carries the public half and nothing else.
    async fn generate_remotely(
        &self,
        ca_cert: &axiam_core::models::certificate::CaCertificate,
        input: &CreateCertificate,
        not_before: DateTime<Utc>,
        not_after: DateTime<Utc>,
        sans: Vec<RequestedName>,
        profile: LeafProfile,
    ) -> AxiamResult<LeafMaterial> {
        // Only the keygen and CSR are CPU-bound. The permit ends before
        // the call to the custodian: holding it across a network round trip
        // would let one slow signer block every other issuance in the
        // deployment, which is the opposite of what the semaphore is for.
        let (private_key_pem, csr_pem, spki_der) = {
            let ee_subject = input.subject.clone();
            let key_algorithm = input.key_algorithm.clone();
            let sans = sans.clone();
            crate::permit::run_under_permit(
                &self.crypto_semaphore,
                self.permit_wait,
                move || -> AxiamResult<(String, String, Vec<u8>)> {
                    let ee_key_pair = generate_keypair(&key_algorithm)?;
                    let private_key_pem = private_key_pem(&ee_key_pair)?;

                    let mut params = CertificateParams::new(Vec::<String>::new())
                        .map_err(|e| AxiamError::Certificate(e.to_string()))?;
                    params
                        .distinguished_name
                        .push(DnType::CommonName, &ee_subject);
                    params.is_ca = IsCa::NoCa;
                    // S-7. The SANs go *in the CSR*, because that is the only place
                    // a verbatim signer reads them from: Vault's `sign-verbatim`
                    // ignores `alt_names` and `ip_sans` (measured on 1.18.3). This
                    // CSR is AXIAM's own, built from names the fence just admitted,
                    // so nothing a caller wrote reaches the list. The usages are
                    // not put here — they travel as `profile`, which the signer
                    // applies because this CSR requests none.
                    params.subject_alt_names = san_types(&sans)?;
                    // No validity window: a PKCS#10 request cannot carry one. The
                    // signer is told the lifetime out of band, as a TTL.
                    let csr = params.serialize_request(&ee_key_pair).map_err(|e| {
                        AxiamError::Certificate(format!("certificate request failed: {e}"))
                    })?;
                    let csr_pem = csr.pem().map_err(|e| {
                        AxiamError::Certificate(format!("CSR encoding failed: {e}"))
                    })?;
                    Ok((
                        private_key_pem,
                        csr_pem,
                        ee_key_pair.subject_public_key_info(),
                    ))
                },
            )
            .await?
        };

        let key_ref = CaService::<CA>::key_ref(ca_cert);
        let store = self.custodians.store_for(ca_cert.key_custody)?;
        let signed = store
            .sign_csr(
                &key_ref,
                &LeafSigningRequest {
                    csr_pem,
                    // AXIAM built this request, three lines up, from a key it
                    // just generated: there is nothing in it a caller chose.
                    csr_is_caller_supplied: false,
                    ttl_seconds: (not_after - not_before).num_seconds(),
                    profile: profile.clone(),
                },
            )
            .await?;

        // What the signer produced, not what was asked for. A remote signer
        // caps a TTL to its mount's own maximum without failing the call, so a
        // row built from the request would claim a window the certificate does
        // not have — and the fingerprint has to be of the real bytes or every
        // lookup by fingerprint misses.
        let asked = LeafAsked {
            issuer_pem: &ca_cert.public_cert_pem,
            subject: vec![(OID_COMMON_NAME.to_owned(), input.subject.clone())],
            spki_der: &spki_der,
            not_before: not_before.timestamp(),
            not_after: not_after.timestamp(),
            sans: &sans,
            profile: &profile,
            signer: Signer::Remote,
        };
        let issued = accept_remote_leaf(store, &key_ref, &signed.certificate_pem, &asked).await?;

        Ok(LeafMaterial {
            private_key_pem,
            public_cert_pem: signed.certificate_pem,
            chain_pem: (!signed.chain_pem.is_empty()).then(|| join_pem(&signed.chain_pem)),
            fingerprint: issued.fingerprint,
            not_before: issued.not_before,
            not_after: issued.not_after,
        })
    }

    /// Sign a caller's certificate signing request, issuing an end-entity
    /// certificate for a key AXIAM never sees.
    ///
    /// The BYOK counterpart to [`Self::generate`]. The subscriber's private key
    /// is generated by whoever made the CSR and never crosses the wire in
    /// either direction — which is why the answer is a [`Certificate`] and not
    /// a `GeneratedCertificate`: there is no key to return.
    ///
    /// # What the caller decides, and what AXIAM decides
    ///
    /// The caller decides the key and the common name and country; an `O` or
    /// `OU` is certified only when it matches `names` (H-056), and under
    /// `vault_pki` any other is refused. AXIAM decides everything
    /// else, and the difference is enforced rather than documented:
    ///
    /// - **Possession** is proved by the request's own self-signature, checked
    ///   by [`ca::inspect_csr`] before anything else happens. Without it a
    ///   caller could have a certificate minted over somebody else's public key.
    /// - **The key** must be Ed25519, ECDSA P-384 or P-521, or RSA with a
    ///   modulus of at least `MIN_CSR_RSA_MODULUS_BITS` bits. The modulus is measured, not
    ///   taken from a label.
    /// - **The extensions** are AXIAM's. A CSR requesting any extension other
    ///   than `basicConstraints` and a `subjectKeyIdentifier` naming its own
    ///   key (`subjectAltName`, `keyUsage`, `extendedKeyUsage`, CRL
    ///   distribution points, AIA, policies, a Microsoft template, a private
    ///   OID) is refused by name rather than silently stripped. A CSR asking to
    ///   be an unconstrained CA comes back a leaf, and the issued certificate
    ///   is checked against the leaf profile before it is stored, on both
    ///   custodians; a remote signer's leaf that fails it is revoked there.
    /// - **The validity, the issuer and the tenant** come from
    ///   [`Self::prepare_leaf_issuance`], the same function `generate` uses, so
    ///   the two paths cannot drift on a revoked CA, an expired one, a CA
    ///   belonging to another organization, or a certificate that would outlive
    ///   its issuer.
    ///
    /// # Why `keyUsage` is refused rather than dropped
    ///
    /// On the in-process path it could be dropped: `request.params` is replaced
    /// wholesale before signing and nothing the caller asked for survives. Under
    /// [`CaKeyCustody::VaultPki`] it could not. Vault's `sign-verbatim`
    /// discards the `key_usage` and `ext_key_usage` request parameters when the
    /// CSR carries those extensions, and issues what the CSR asked for — so a
    /// silent strip would be a promise AXIAM keeps on one custodian and breaks
    /// on the other, for the same CSR. One rule that holds everywhere is worth
    /// more than a convenience that holds in one deployment.
    ///
    /// `basicConstraints` needs no such rule: the in-process path overwrites it
    /// and Vault ignores a CSR's basic constraints outright.
    ///
    /// # Names (S-7)
    ///
    /// `subjectAltName` stays refused *in the CSR*. A `Server` certificate's
    /// names come from [`SignCertificateCsr::subject_alt_names`], through the
    /// same fence [`Self::generate`] runs, with `server_names` as the acting
    /// tenant's effective allow-list. Under a custodian that signs remotely a
    /// `Server` request is refused: such a signer signs the caller's CSR
    /// verbatim, takes SANs only from it, and the CSR may not carry any — so
    /// there is no channel left through which the explicit names could reach
    /// the certificate. Use [`Self::generate`] under such a CA.
    pub async fn sign_csr(
        &self,
        org_id: Uuid,
        scope: IssuingScope,
        input: SignCertificateCsr,
        max_validity_days: Option<u32>,
        server_names: &[String],
        names: &SubjectNames,
    ) -> AxiamResult<Certificate> {
        // D-21: see `generate`. A caller's CSR is the opposite of what the SAML
        // credential is — a key AXIAM never sees — so it can never be one.
        if input.cert_type == CertificateType::SamlSigning {
            return Err(AxiamError::Validation {
                message: "a SamlSigning certificate is not issued through the certificate \
                          inventory"
                    .into(),
            });
        }

        // #533: see `generate`.
        check_user_binding(&input.cert_type, input.user_id, input.metadata.as_ref())?;

        // Parsed before the CA is even looked up, and outside the blocking
        // task: a malformed or unsigned request is by far the likeliest failure
        // on an endpoint whose input is pasted by hand, and it must be a 400
        // naming the CSR rather than a 500 out of a custodian.
        let facts = ca::inspect_csr(&input.csr_pem)?;

        ca::check_csr_modulus(&facts)?;
        check_common_name_reserved(
            &facts.common_name,
            ca::CSR_COMMON_NAME,
            self.config.allow_system_common_names,
        )?;

        if !facts.refused_extensions.is_empty() {
            return Err(AxiamError::Validation {
                message: format!(
                    "the certificate signing request asks for {}, which AXIAM does not sign \
                     over on an end-entity certificate. It is refused rather than dropped \
                     because a certificate issued without what you asked for, and with \
                     nothing said, would fail where you deploy it. Remove the extension \
                     request and submit the CSR again.",
                    facts.refused_extensions.join(" and ")
                ),
            });
        }

        // S-7 — the same fence `generate` runs, over the CSR's own common name
        // and the request's explicit SANs.
        let sans = check_leaf_names(
            &input.cert_type,
            &facts.common_name,
            &input.subject_alt_names,
            server_names,
        )?;
        let profile = LeafProfile::for_leaf(&input.cert_type, &facts.key_algorithm);

        let LeafIssuance {
            ca_cert,
            store,
            not_before,
            not_after,
        } = self
            .prepare_leaf_issuance(
                org_id,
                input.tenant_id,
                scope,
                input.issuer_ca_id,
                input.validity_days,
                max_validity_days,
            )
            .await?;

        if store.signs_remotely() && !sans.is_empty() {
            return Err(AxiamError::Validation {
                message: "a Server certificate cannot be issued from a caller's CSR under a CA \
                          whose key is held by a remote signer: the signer copies the CSR's \
                          subjectAltName verbatim and ignores any other, and AXIAM refuses a CSR \
                          that carries one. Issue it with POST /api/v1/certificates under this \
                          CA, or sign the CSR under a CA whose key AXIAM holds"
                    .into(),
            });
        }

        let (public_cert_pem, fingerprint, chain_pem, issued_window) = if store.signs_remotely() {
            facts.subject.refuse_uncertifiable(names)?;
            let key_ref = CaService::<CA>::key_ref(&ca_cert);
            let signed = store
                .sign_csr(
                    &key_ref,
                    &LeafSigningRequest {
                        csr_pem: input.csr_pem.clone(),
                        ttl_seconds: (not_after - not_before).num_seconds(),
                        // These bytes are the caller's. See the custodian's own
                        // doc comment for what it does about that.
                        csr_is_caller_supplied: true,
                        profile: profile.clone(),
                    },
                )
                .await?;
            // What the signer produced, not what was asked for: a remote signer
            // caps a TTL to its mount's own maximum without failing the call.
            let asked = LeafAsked {
                issuer_pem: &ca_cert.public_cert_pem,
                subject: facts.subject_values,
                spki_der: &facts.spki_der,
                not_before: not_before.timestamp(),
                not_after: not_after.timestamp(),
                sans: &sans,
                profile: &profile,
                signer: Signer::Remote,
            };
            let issued =
                accept_remote_leaf(store, &key_ref, &signed.certificate_pem, &asked).await?;
            let chain = (!signed.chain_pem.is_empty()).then(|| join_pem(&signed.chain_pem));
            (
                signed.certificate_pem,
                issued.fingerprint,
                chain,
                Some((issued.not_before, issued.not_after)),
            )
        } else {
            let key_ref = CaService::<CA>::key_ref(&ca_cert);
            let mut ca_private_key_pem = store
                .load(&key_ref, ca_cert.encrypted_private_key.as_deref())
                .await?
                .to_string();

            let ca_cert_pem = ca_cert.public_cert_pem.clone();
            let csr_pem = input.csr_pem.clone();
            let subject = facts.common_name.clone();
            let distinguished_name = facts.subject.distinguished_name(names, &subject);
            let not_before_ts = not_before.timestamp();
            let not_after_ts = not_after.timestamp();
            let crl_point = self
                .crl_distribution
                .as_ref()
                .map(|d| d.point_for(&ca_cert));
            let crl_uris = crl_point.as_ref().map_or(vec![], |p| p.uris.clone());
            let certified = facts.subject.certified_values(names, &subject);
            let spki_der = facts.spki_der;

            let (pem, fingerprint) = crate::permit::run_under_permit(
                &self.crypto_semaphore,
                self.permit_wait,
                move || -> AxiamResult<(String, String)> {
                    let ca_key_pair = KeyPair::from_pem(&ca_private_key_pem).map_err(|e| {
                        AxiamError::Certificate(format!("invalid CA private key: {e}"))
                    })?;
                    ca_private_key_pem.zeroize();

                    let ca_issuer =
                        Issuer::from_ca_cert_pem(&ca_cert_pem, ca_key_pair).map_err(|e| {
                            AxiamError::Certificate(format!("invalid CA certificate PEM: {e}"))
                        })?;

                    // Only the public key is taken from the request, read off
                    // its SubjectPublicKeyInfo (see `csr_public_key` for why
                    // not rcgen's CSR parser). Whether the signature verifies
                    // was already established above, on the same bytes.
                    let public_key = crate::ca::csr_public_key(&csr_pem)?;
                    // Everything the request asked to be, overwritten by what
                    // AXIAM has decided it is — the same leaf parameters
                    // `generate` builds, so the two paths issue the same shape
                    // of certificate for the same request.
                    let mut params = leaf_params(
                        &subject,
                        not_before_ts,
                        not_after_ts,
                        &sans,
                        &profile,
                        crl_point,
                    )?;
                    params.distinguished_name = distinguished_name;
                    // Deliberately **not** `use_authority_key_identifier_extension`,
                    // which the intermediate CSR path sets. Setting it here put
                    // an authorityKeyIdentifier on a CSR-signed leaf that a
                    // generated leaf does not carry, which is exactly the
                    // divergence D-5 forbids: two ways of asking for the same
                    // certificate producing two different certificates. An AKI
                    // on leaves is worth having and is a change to make on both
                    // paths at once — the KU/EKU profile (S-7) was made that
                    // way — not a side effect of how the key was made.

                    let cert = params.signed_by(&public_key, &ca_issuer).map_err(|e| {
                        AxiamError::Certificate(format!("certificate signing failed: {e}"))
                    })?;
                    // The check a remote signer's output faces (wave-5 review
                    // F3(d), #957).
                    let issued = check_issued_leaf(
                        cert.der(),
                        &LeafAsked {
                            issuer_pem: &ca_cert_pem,
                            subject: certified,
                            spki_der: &spki_der,
                            not_before: not_before_ts,
                            not_after: not_after_ts,
                            sans: &sans,
                            profile: &profile,
                            signer: Signer::Axiam {
                                crl_uris: &crl_uris,
                            },
                        },
                    )?;
                    Ok((cert.pem(), issued.fingerprint))
                },
            )
            .await?;

            // Signed in-process by a CA whose certificate the caller can fetch;
            // there is no chain here they cannot already assemble.
            (pem, fingerprint, None, None)
        };

        let (row_not_before, row_not_after) = issued_window.unwrap_or((not_before, not_after));

        let certificate = self
            .cert_repo
            .create(StoreCertificate {
                tenant_id: input.tenant_id,
                issuer_ca_id: input.issuer_ca_id,
                // What the certificate says, never what the caller said
                // separately — there is no separate field for them to say it in
                // (T-194: the row and the certificate cannot disagree).
                subject: facts.common_name,
                public_cert_pem,
                fingerprint,
                cert_type: input.cert_type,
                // Read off the CSR's own public key, not asserted by the caller.
                key_algorithm: facts.key_algorithm,
                not_before: row_not_before,
                not_after: row_not_after,
                metadata: input.metadata.unwrap_or(serde_json::json!({})),
                user_id: input.user_id,
            })
            .await?;

        // `chain_pem` has nowhere to go on a `Certificate` and is not dropped
        // silently: under the custodians that return one, the chain is the
        // issuing CA's own certificate, which `GET /certificates/{id}` already
        // resolves through `issuer_ca_id`. A caller holding the certificate can
        // assemble the chain from data the API already gives them.
        let _ = chain_pem;

        Ok(certificate)
    }

    pub async fn get(&self, tenant_id: Uuid, id: Uuid) -> AxiamResult<Certificate> {
        self.cert_repo.get_by_id(tenant_id, id).await
    }

    pub async fn get_by_fingerprint(
        &self,
        tenant_id: Uuid,
        fingerprint: &str,
    ) -> AxiamResult<Certificate> {
        self.cert_repo
            .get_by_fingerprint(tenant_id, fingerprint)
            .await
    }

    /// Revoke a certificate, and — when its issuing CA's key is held by a
    /// custodian that signs remotely (`vault_pki`) — revoke it there too
    /// (T-470).
    ///
    /// AXIAM's revocation is written first and stands whatever the custodian
    /// answers: every AXIAM decision reads the row, so the certificate
    /// authenticates nothing from this moment. Vault, which signs such a CA's
    /// list, is then told, within [`CUSTODIAN_REVOKE_ATTEMPTS`] attempts and
    /// [`CUSTODIAN_REVOKE_BUDGET`]; a refusal or an unreachable Vault is logged
    /// and answered as [`CustodianRevocation::Pending`], for the caller to
    /// record, and the cleanup job's sweep ([`Self::forward_pending_revocations`])
    /// tries again.
    pub async fn revoke(&self, tenant_id: Uuid, id: Uuid) -> AxiamResult<CustodianRevocation> {
        self.cert_repo.revoke(tenant_id, id).await?;
        let certificate = self.cert_repo.get_by_id(tenant_id, id).await?;
        Ok(self
            .forward_revocation(
                &certificate,
                CUSTODIAN_REVOKE_ATTEMPTS,
                tokio::time::Instant::now() + CUSTODIAN_REVOKE_BUDGET,
            )
            .await)
    }

    /// Revoke every certificate of a tenant that is being deleted, forwarding
    /// the `vault_pki` ones to Vault (R1W1-01).
    ///
    /// The tenant's leaves are disowned with it: each goes on its issuer's
    /// revocation list (AXIAM's, or Vault's for a `vault_pki` CA) instead of
    /// staying valid to every relying party outside AXIAM until it expires.
    /// The rows themselves outlive the tenant until they expire — the purge
    /// keeps a revoked, unexpired certificate (`tenant_purge`) — so the lists
    /// keep naming them and the cleanup job's sweep can still forward a
    /// revocation Vault did not take here.
    ///
    /// One attempt per `vault_pki` leaf inside one [`CUSTODIAN_REVOKE_BUDGET`]
    /// for all of them, as the sweep does, so a tenant with many leaves and an
    /// unreachable Vault costs the deletion one timeout, not one per leaf. The
    /// issuing CA is read once per issuer, not once per leaf.
    pub async fn revoke_tenant(&self, tenant_id: Uuid) -> AxiamResult<TenantCertificatesRevoked> {
        let revoked = self.cert_repo.revoke_all_for_tenant(tenant_id).await?;
        let mut forwards_to_vault: HashMap<Uuid, bool> = HashMap::new();
        let deadline = tokio::time::Instant::now() + CUSTODIAN_REVOKE_BUDGET;
        let mut vault_pending = 0usize;
        for certificate in &revoked {
            let forwards = match forwards_to_vault.get(&certificate.issuer_ca_id) {
                Some(forwards) => *forwards,
                None => {
                    // An issuer that is gone keeps no list to tell. One that
                    // could not be read is left to `forward_revocation`, which
                    // reports it pending for the sweep.
                    let forwards = match self
                        .ca_repo
                        .get_by_issuer_id(certificate.issuer_ca_id)
                        .await
                    {
                        Ok(ca) => {
                            ca.key_custody == CaKeyCustody::VaultPki
                                && ca.status == CertificateStatus::Active
                        }
                        Err(AxiamError::NotFound { .. }) => false,
                        Err(_) => true,
                    };
                    forwards_to_vault.insert(certificate.issuer_ca_id, forwards);
                    forwards
                }
            };
            if !forwards {
                continue;
            }
            if let CustodianRevocation::Pending { .. } =
                self.forward_revocation(certificate, 1, deadline).await
            {
                vault_pending += 1;
            }
        }
        Ok(TenantCertificatesRevoked {
            revoked: revoked.len(),
            vault_pending,
        })
    }

    /// One pass of the cleanup job's `vault_revocation` sweep (T-470): forward
    /// to Vault each revocation it does not have yet — one a revoke request
    /// could not forward, and one made without a request (a directory
    /// deprovisioning revokes in bulk) — returning how many it accepted.
    ///
    /// Reads the rows whose turn has come (never attempted, or past their
    /// backoff), soonest due first, and **claims** each before attempting it: a
    /// conditional write of the row's next-attempt date, so of the replicas
    /// that read one row only the one whose write matched talks to Vault
    /// (#603). A refusal records the attempt count, a sanitised reason and the
    /// next date ([`vault_forward::backoff`]); a permanently refused row thus
    /// leaves the front of the queue instead of starving the rows behind it.
    ///
    /// One attempt per row, inside one [`SWEEP_BUDGET`] for the pass, so an
    /// unreachable Vault costs one timeout per tick rather than one per row.
    /// A row left pending makes the pass an error, which `/health/jobs` shows
    /// — except a row that has failed [`vault_forward::FAILING_AFTER_ATTEMPTS`]
    /// times, which [`Self::failing_revocations`] reports instead; the next tick
    /// resumes.
    ///
    /// Revoked subordinate CAs come first (#612), from a second read over
    /// `ca_certificate` with the same backoff, claim and threshold: each goes on
    /// its parent's list in Vault ([`ca::forward_ca_revocation`]), and one
    /// revoked CA disowns every leaf beneath it, so it does not wait behind a
    /// hundred leaves for the pass's budget.
    pub async fn forward_pending_revocations(&self) -> AxiamResult<u64> {
        let deadline = tokio::time::Instant::now() + SWEEP_BUDGET;
        let mut forwarded = 0u64;
        let mut failed = 0usize;
        self.forward_pending_ca_revocations(deadline, &mut forwarded, &mut failed)
            .await;
        let pending = self
            .cert_repo
            .list_due_vault_forwards(Utc::now(), SWEEP_BATCH)
            .await?;
        for candidate in &pending {
            let certificate = &candidate.certificate;
            if tokio::time::Instant::now() >= deadline {
                failed += 1;
                continue;
            }
            let lease_until = Utc::now() + vault_forward::CLAIM_LEASE;
            match self
                .cert_repo
                .claim_vault_forward(
                    certificate.tenant_id,
                    certificate.id,
                    candidate.next_attempt_at,
                    lease_until,
                )
                .await
            {
                // Another replica has it, or it was forwarded since the read.
                Ok(false) => continue,
                Ok(true) => {}
                Err(e) => {
                    tracing::warn!(
                        certificate_id = %certificate.id,
                        error = %e,
                        "a Vault revocation could not be claimed"
                    );
                    failed += 1;
                    continue;
                }
            }
            match self.forward_revocation(certificate, 1, deadline).await {
                CustodianRevocation::Forwarded => forwarded += 1,
                CustodianRevocation::NotNeeded => {}
                CustodianRevocation::Pending { reason } => {
                    let attempts = candidate.attempts.saturating_add(1);
                    let wait = chrono::Duration::from_std(vault_forward::backoff(attempts))
                        .unwrap_or_else(|_| chrono::Duration::hours(6));
                    match self
                        .cert_repo
                        .record_vault_forward_failure(
                            certificate.tenant_id,
                            certificate.id,
                            lease_until,
                            attempts,
                            Utc::now() + wait,
                            &vault_forward::sanitise_reason(&reason),
                        )
                        .await
                    {
                        Ok(true) => {}
                        // R101W1-09 (d): the attempt outlived its lease and
                        // the row is another replica's now (or forwarded);
                        // that replica records its own outcome.
                        Ok(false) => tracing::debug!(
                            certificate_id = %certificate.id,
                            "the claim on a refused Vault forward lapsed; its failure is not recorded"
                        ),
                        // The claim's lease still holds the row back; it is
                        // attempted again when that runs out.
                        Err(e) => tracing::warn!(
                            certificate_id = %certificate.id,
                            error = %e,
                            "the failed Vault forward could not be recorded"
                        ),
                    }
                    // A row past the threshold is `failing_revocations`' to
                    // report; failing the pass for it too would keep this job
                    // red for as long as Vault refuses it.
                    if attempts < vault_forward::FAILING_AFTER_ATTEMPTS {
                        failed += 1;
                    }
                }
            }
        }
        if failed > 0 {
            return Err(AxiamError::Internal(format!(
                "{failed} certificate revocation(s) could not be forwarded to Vault and stay \
                 pending ({forwarded} forwarded)"
            )));
        }
        Ok(forwarded)
    }

    /// The CA half of [`Self::forward_pending_revocations`] (#612): the
    /// revoked subordinate CAs whose parent's list in Vault does not name them
    /// yet, claimed, attempted once each and backed off on a refusal exactly
    /// as the leaves are.
    ///
    /// A CA Vault refuses because it is still an issuer in its parent's mount
    /// ("adding issuer … to its own CRL is not allowed") has its issuer removed
    /// again before the forward (R101W1-04, [`ca::forward_ca_revocation_releasing`]).
    async fn forward_pending_ca_revocations(
        &self,
        deadline: tokio::time::Instant,
        forwarded: &mut u64,
        failed: &mut usize,
    ) {
        // A read that fails fails the pass, and the leaves are still swept.
        let pending = match self
            .ca_repo
            .list_due_vault_forwards(Utc::now(), SWEEP_BATCH)
            .await
        {
            Ok(pending) => pending,
            Err(e) => {
                tracing::warn!(error = %e, "the pending Vault revocations of CAs could not be read");
                *failed += 1;
                return;
            }
        };
        for candidate in &pending {
            let revoked = &candidate.ca;
            if tokio::time::Instant::now() >= deadline {
                *failed += 1;
                continue;
            }
            let lease_until = Utc::now() + vault_forward::CLAIM_LEASE;
            match self
                .ca_repo
                .claim_vault_forward(
                    revoked.organization_id,
                    revoked.id,
                    candidate.next_attempt_at,
                    lease_until,
                )
                .await
            {
                Ok(false) => continue,
                Ok(true) => {}
                Err(e) => {
                    tracing::warn!(
                        ca_id = %revoked.id,
                        error = %e,
                        "a Vault revocation of a CA could not be claimed"
                    );
                    *failed += 1;
                    continue;
                }
            }
            match ca::forward_ca_revocation_releasing(
                &self.ca_repo,
                &self.custodians,
                revoked,
                candidate.last_error.as_deref(),
                1,
                deadline,
            )
            .await
            {
                CustodianRevocation::Forwarded => *forwarded += 1,
                CustodianRevocation::NotNeeded => {}
                CustodianRevocation::Pending { reason } => {
                    let attempts = candidate.attempts.saturating_add(1);
                    let wait = chrono::Duration::from_std(vault_forward::backoff(attempts))
                        .unwrap_or_else(|_| chrono::Duration::hours(6));
                    match self
                        .ca_repo
                        .record_vault_forward_failure(
                            revoked.organization_id,
                            revoked.id,
                            lease_until,
                            attempts,
                            Utc::now() + wait,
                            &vault_forward::sanitise_reason(&reason),
                        )
                        .await
                    {
                        Ok(true) => {}
                        Ok(false) => tracing::debug!(
                            ca_id = %revoked.id,
                            "the claim on a refused Vault forward of a CA lapsed; its failure is not recorded"
                        ),
                        Err(e) => tracing::warn!(
                            ca_id = %revoked.id,
                            error = %e,
                            "the failed Vault forward of a CA could not be recorded"
                        ),
                    }
                    if attempts < vault_forward::FAILING_AFTER_ATTEMPTS {
                        *failed += 1;
                    }
                }
            }
        }
    }

    /// How many revocations Vault has refused
    /// [`vault_forward::FAILING_AFTER_ATTEMPTS`] times or more (#603): the rows
    /// the sweep keeps retrying every [`vault_forward::BACKOFF_CAP`] and has
    /// little hope of forwarding without an operator (a serial a `no_store`
    /// role never recorded, a mount since reconfigured). The cleanup job
    /// records a non-zero count as the distinct `vault_revocation_failing` job
    /// error.
    ///
    /// Revoked subordinate CAs are counted with the leaves (#612).
    pub async fn failing_revocations(&self) -> AxiamResult<u64> {
        let leaves = self
            .cert_repo
            .count_vault_forwards_failing(vault_forward::FAILING_AFTER_ATTEMPTS)
            .await?;
        let cas = self
            .ca_repo
            .count_vault_forwards_failing(vault_forward::FAILING_AFTER_ATTEMPTS)
            .await?;
        Ok(leaves.saturating_add(cas))
    }

    /// Tell the custodian that signed `certificate` it is revoked, if that
    /// custodian keeps its own list. Never fails: the outcome is the answer.
    async fn forward_revocation(
        &self,
        certificate: &Certificate,
        attempts: u32,
        deadline: tokio::time::Instant,
    ) -> CustodianRevocation {
        let pending = |reason: String| {
            tracing::error!(
                certificate_id = %certificate.id,
                tenant_id = %certificate.tenant_id,
                issuer_ca_id = %certificate.issuer_ca_id,
                reason = %vault_forward::sanitise_reason(&reason),
                "certificate revoked in AXIAM but not yet in Vault, whose revocation list \
                 therefore does not name it; the cleanup job retries"
            );
            CustodianRevocation::Pending { reason }
        };

        let ca = match self
            .ca_repo
            .get_by_issuer_id(certificate.issuer_ca_id)
            .await
        {
            Ok(ca) => ca,
            Err(e) => return pending(format!("the issuing CA could not be read: {e}")),
        };
        // Revoking a `vault_pki` CA removes its issuer from Vault, so there is
        // nothing left there to revoke a leaf of; the CA's own revocation
        // covers it, on its parent's list in Vault (#612).
        if ca.key_custody != CaKeyCustody::VaultPki || ca.status != CertificateStatus::Active {
            return CustodianRevocation::NotNeeded;
        }
        let store = match self.custodians.store_for(ca.key_custody) {
            Ok(store) if store.signs_remotely() => store,
            Ok(_) => return CustodianRevocation::NotNeeded,
            Err(e) => return pending(e.to_string()),
        };
        let serial = match serial_hex(&certificate.public_cert_pem) {
            Ok(serial) => serial,
            Err(e) => return pending(e.to_string()),
        };

        let key_ref = CaService::<CA>::key_ref(&ca);
        if let Err(reason) = attempt_custodian(attempts, deadline, || {
            store.revoke_signed(&key_ref, &serial)
        })
        .await
        {
            return pending(reason);
        }
        if let Err(e) = self
            .cert_repo
            .mark_revocation_forwarded(certificate.tenant_id, certificate.id)
            .await
        {
            // Vault has it; the next sweep forwards it again, which Vault
            // answers with success.
            tracing::warn!(
                certificate_id = %certificate.id,
                error = %e,
                "Vault accepted the revocation, but recording that failed"
            );
        }
        CustodianRevocation::Forwarded
    }

    pub async fn list(
        &self,
        tenant_id: Uuid,
        pagination: Pagination,
    ) -> AxiamResult<PaginatedResult<Certificate>> {
        self.cert_repo.list(tenant_id, pagination).await
    }
}

/// Ask a custodian to revoke, up to `attempts` times (at least once) with a
/// pause between, and never past `deadline`: `Ok` on the first success, else
/// the last reason. A call that runs into the deadline is not repeated. Shared
/// by a leaf's forward and a subordinate CA's (#612).
pub(crate) async fn attempt_custodian<'a, F>(
    attempts: u32,
    deadline: tokio::time::Instant,
    mut call: F,
) -> Result<(), String>
where
    F: FnMut() -> std::pin::Pin<Box<dyn std::future::Future<Output = AxiamResult<()>> + Send + 'a>>,
{
    let mut last_error = String::new();
    for attempt in 1..=attempts.max(1) {
        if attempt > 1 {
            tokio::time::sleep(CUSTODIAN_REVOKE_PAUSE).await;
        }
        match tokio::time::timeout_at(deadline, call()).await {
            Ok(Ok(())) => return Ok(()),
            Ok(Err(e)) => last_error = e.to_string(),
            Err(_) => return Err("Vault did not answer in time".into()),
        }
    }
    Err(last_error)
}

/// Attempts a revoke request makes at forwarding the revocation to Vault
/// (T-470) before it leaves the rest to the cleanup sweep.
pub const CUSTODIAN_REVOKE_ATTEMPTS: u32 = 2;

/// How long a revoke request may spend forwarding to Vault, all attempts
/// together. The revocation in AXIAM is already written; this bounds only how
/// long the caller waits to be told whether Vault has it too.
pub const CUSTODIAN_REVOKE_BUDGET: std::time::Duration = std::time::Duration::from_secs(10);

/// The pause between two in-request attempts.
const CUSTODIAN_REVOKE_PAUSE: std::time::Duration = std::time::Duration::from_millis(250);

/// Revocations one sweep pass forwards at most.
const SWEEP_BATCH: u32 = 100;

/// How long one sweep pass may spend talking to Vault.
const SWEEP_BUDGET: std::time::Duration = std::time::Duration::from_secs(30);

/// What [`CertService::revoke_tenant`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TenantCertificatesRevoked {
    /// Certificates this revoked (an already revoked or expired one is not
    /// counted).
    pub revoked: usize,
    /// Of those, `vault_pki` leaves Vault has not taken yet; the cleanup job's
    /// sweep forwards them.
    pub vault_pending: usize,
}

/// Whether the custodian that signed a revoked certificate has the revocation
/// too (T-470).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CustodianRevocation {
    /// The issuing CA's list is AXIAM's own, which reads the revocation from
    /// the row: there was nothing to forward.
    NotNeeded,
    /// Vault accepted the revocation; its list names the certificate from its
    /// next rebuild.
    Forwarded,
    /// Vault refused or could not be reached. AXIAM's revocation stands; the
    /// cleanup job's sweep tries again.
    Pending {
        /// Why, for the caller's audit record and the operator.
        reason: String,
    },
}

/// A certificate's serial as Vault spells one: colon-separated lowercase hex
/// bytes, without the sign byte DER may prepend.
pub(crate) fn serial_hex(public_cert_pem: &str) -> AxiamResult<String> {
    let (_, block) = x509_parser::pem::parse_x509_pem(public_cert_pem.as_bytes())
        .map_err(|e| AxiamError::Certificate(format!("the certificate is not PEM: {e}")))?;
    let (_, cert) = X509Certificate::from_der(&block.contents)
        .map_err(|e| AxiamError::Certificate(format!("the certificate does not parse: {e}")))?;
    Ok(cert
        .serial
        .to_bytes_be()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":"))
}

/// What a certificate a remote signer returned actually says about itself.
struct IssuedLeaf {
    fingerprint: String,
    not_before: DateTime<Utc>,
    not_after: DateTime<Utc>,
}

/// The parameters every AXIAM leaf certificate is built from: the common name,
/// the validity window, `CA:FALSE`, the SANs the name fence admitted, the
/// per-type usage profile (S-7), and — where the deployment publishes one — the
/// distribution point of the issuing CA's revocation list (#565).
///
/// The SANs are empty for every type but `Server`, and are only ever the names
/// [`check_leaf_names`] returned — never anything from a CSR. The profile is
/// [`LeafProfile::for_leaf`]; before S-7 a leaf carried no keyUsage and no
/// extendedKeyUsage, which RFC 5280 reads as "any usage", so adding them only
/// narrows. Leaves issued earlier keep carrying neither.
///
/// Shared by [`CertService::generate`], which builds a key to go with it, and
/// by [`CertService::sign_csr`], which overwrites a caller's requested
/// parameters with it. That sharing is the enforcement: "a CSR-signed leaf is
/// the same shape as a generated one" is true because there is one function
/// that says what the shape is.
fn leaf_params(
    subject: &str,
    not_before_ts: i64,
    not_after_ts: i64,
    sans: &[RequestedName],
    profile: &LeafProfile,
    crl_point: Option<rcgen::CrlDistributionPoint>,
) -> AxiamResult<CertificateParams> {
    let mut params = CertificateParams::new(Vec::<String>::new())
        .map_err(|e| AxiamError::Certificate(e.to_string()))?;
    params.distinguished_name.push(DnType::CommonName, subject);
    params.is_ca = IsCa::NoCa;
    // #653: 20 CSPRNG octets. Unset, rcgen hashes the public key, and two leaves
    // on one key (a CSR signed twice) would share a serial — and a CRL entry.
    params.serial_number = Some(crate::serial::random_serial());
    params.subject_alt_names = san_types(sans)?;
    params.crl_distribution_points = crl_point.into_iter().collect();
    params.key_usages = profile
        .key_usage
        .iter()
        .map(|u| match u {
            LeafKeyUsage::DigitalSignature => KeyUsagePurpose::DigitalSignature,
            LeafKeyUsage::KeyEncipherment => KeyUsagePurpose::KeyEncipherment,
        })
        .collect();
    params.extended_key_usages = profile
        .extended_key_usage
        .iter()
        .map(|u| match u {
            LeafExtendedKeyUsage::ClientAuth => ExtendedKeyUsagePurpose::ClientAuth,
            LeafExtendedKeyUsage::ServerAuth => ExtendedKeyUsagePurpose::ServerAuth,
            LeafExtendedKeyUsage::DocumentSigning => ExtendedKeyUsagePurpose::Other(
                LeafExtendedKeyUsage::DocumentSigning.oid_arcs().to_vec(),
            ),
        })
        .collect();
    params.not_before = time::OffsetDateTime::from_unix_timestamp(not_before_ts)
        .map_err(|e| AxiamError::Certificate(format!("invalid notBefore: {e}")))?;
    params.not_after = time::OffsetDateTime::from_unix_timestamp(not_after_ts)
        .map_err(|e| AxiamError::Certificate(format!("invalid notAfter: {e}")))?;
    Ok(params)
}

/// The fence's names in rcgen's form.
fn san_types(sans: &[RequestedName]) -> AxiamResult<Vec<SanType>> {
    sans.iter()
        .map(|n| match n {
            RequestedName::Dns(d) => rcgen::string::Ia5String::try_from(d.as_str())
                .map(SanType::DnsName)
                .map_err(|e| AxiamError::Certificate(format!("invalid DNS name: {e}"))),
            RequestedName::Ip(ip) => Ok(SanType::IpAddress(*ip)),
        })
        .collect()
}

/// Extension OIDs an issued leaf may carry, whichever custodian signed it:
/// basicConstraints, keyUsage, extendedKeyUsage, subjectAltName, subject and
/// authority key identifiers, CRL distribution points, Freshest CRL (the
/// delta-CRL pointer, wave-5 review F3(b)), authority information access and
/// certificate policies.
///
/// Strict on purpose (maintainer decision): an extension outside it stops
/// issuance under that CA rather than reaching a relying party. Vault's own
/// leaves were measured to fit it
/// (`claude_dev/vault-sign-verbatim-measurement-2026-12-28.md`). It does not
/// notice an extension on the list that was copied from the CSR; the CSR check
/// in [`crate::ca`] is what refuses those.
const LEAF_EXTENSION_ALLOW_LIST: &[&str] = &[
    "2.5.29.19",
    "2.5.29.15",
    "2.5.29.37",
    "2.5.29.17",
    "2.5.29.14",
    "2.5.29.35",
    "2.5.29.31",
    "2.5.29.46",
    "1.3.6.1.5.5.7.1.1",
    "2.5.29.32",
];

/// Read back a leaf a remote signer (`vault_pki`) issued, and when AXIAM
/// refuses it — not what was asked for ([`check_issued_leaf`]), or unreadable —
/// revoke it at the signer before answering the refusal (wave-5 review F3(c)).
///
/// `sign-verbatim` keeps what it issues, so a refused leaf would otherwise
/// stay valid on the signer's side: AXIAM stores no row for it and its CRL
/// would never name it. The revocation uses the same custodian call and the
/// same bounded attempts as revoking a stored leaf; a failure is logged with
/// the serial, for an operator to revoke by hand, and does not change the
/// answer — the leaf is refused either way.
async fn accept_remote_leaf(
    store: &dyn axiam_core::ca_keys::CaKeyStore,
    key_ref: &axiam_core::ca_keys::CaKeyRef,
    certificate_pem: &str,
    asked: &LeafAsked<'_>,
) -> AxiamResult<IssuedLeaf> {
    let checked = x509_parser::pem::parse_x509_pem(certificate_pem.as_bytes())
        .map_err(|e| {
            AxiamError::Certificate(format!(
                "the signer returned something that is not a PEM certificate: {e}"
            ))
        })
        .and_then(|(_, block)| check_issued_leaf(&block.contents, asked));
    let refusal = match checked {
        Ok(issued) => return Ok(issued),
        Err(refusal) => refusal,
    };
    let serial = match serial_hex(certificate_pem) {
        Ok(serial) => serial,
        Err(e) => {
            tracing::error!(
                error = %e,
                refusal = %refusal,
                "the signer returned a certificate AXIAM refused and whose serial cannot be \
                 read, so it could not be revoked at the signer"
            );
            return Err(refusal);
        }
    };
    let deadline = tokio::time::Instant::now() + CUSTODIAN_REVOKE_BUDGET;
    match attempt_custodian(CUSTODIAN_REVOKE_ATTEMPTS, deadline, || {
        store.revoke_signed(key_ref, &serial)
    })
    .await
    {
        Ok(()) => tracing::warn!(
            serial = %serial,
            refusal = %refusal,
            "the signer returned a certificate other than the one asked for; it was not \
             stored and was revoked at the signer"
        ),
        Err(reason) => tracing::error!(
            serial = %serial,
            refusal = %refusal,
            reason = %crate::vault_forward::sanitise_reason(&reason),
            "the signer returned a certificate other than the one asked for; it was not \
             stored, and revoking it at the signer FAILED — revoke this serial by hand"
        ),
    }
    Err(refusal)
}

/// Refuse an issued certificate that is not an end-entity leaf of the shape
/// AXIAM asks for (SB-21, N7). The CSR inspection is the first line; this is
/// the second, because a custodian that copies a CSR's extensions (Vault's
/// `sign-verbatim`) is outside AXIAM's code and its behaviour is not
/// something AXIAM can assume. A CA certificate, or one carrying an
/// extension outside [`LEAF_EXTENSION_ALLOW_LIST`] (an identity-bearing
/// private OID, say), is never stored.
fn assert_leaf_profile(cert: &X509Certificate<'_>) -> AxiamResult<()> {
    if let Ok(Some(bc)) = cert.basic_constraints()
        && bc.value.ca
    {
        return Err(AxiamError::Certificate(
            "the signer returned a CA certificate where an end-entity leaf was requested"
                .to_string(),
        ));
    }
    for ext in cert.extensions() {
        let oid = ext.oid.to_id_string();
        if !LEAF_EXTENSION_ALLOW_LIST.contains(&oid.as_str()) {
            return Err(AxiamError::Certificate(format!(
                "the signer returned a certificate carrying the extension {oid}, which is \
                 outside AXIAM's leaf profile; it was not stored"
            )));
        }
    }
    Ok(())
}

/// How far a remote signer's clock, and the backdating it applies, may move a
/// leaf's validity from what AXIAM asked for.
const SIGNER_CLOCK_TOLERANCE_SECS: i64 = 3600;

/// Who signed a leaf, and so what AXIAM knows of it beforehand.
enum Signer<'a> {
    /// AXIAM: the validity is exact, and the only pointer is its own revocation
    /// list's.
    Axiam { crl_uris: &'a [String] },
    /// A custodian. It may shorten the validity, and adds the revocation list,
    /// issuer and policy pointers its operator configured there.
    Remote,
}

/// The leaf AXIAM asked a signer for.
struct LeafAsked<'a> {
    issuer_pem: &'a str,
    /// `(OID, value)` of every attribute, in any order.
    subject: Vec<(String, String)>,
    spki_der: &'a [u8],
    not_before: i64,
    not_after: i64,
    sans: &'a [RequestedName],
    profile: &'a LeafProfile,
    signer: Signer<'a>,
}

/// Check a signed leaf against what was asked for, before it is stored or
/// handed out (#957), and read back what the row records of it.
///
/// [`assert_leaf_profile`] asks which extensions it has; this also asks what
/// they say, whose key and name it certifies, for how long, and that it
/// verifies under the CA it is recorded under.
fn check_issued_leaf(der: &[u8], asked: &LeafAsked<'_>) -> AxiamResult<IssuedLeaf> {
    let refused = |what: &str| {
        AxiamError::Certificate(format!("the signed certificate {what}; it was not stored"))
    };
    let (_, cert) = X509Certificate::from_der(der).map_err(|e| {
        AxiamError::Certificate(format!("the signed certificate could not be parsed: {e}"))
    })?;
    assert_leaf_profile(&cert)?;

    let (_, issuer) = x509_parser::pem::parse_x509_pem(asked.issuer_pem.as_bytes())
        .map_err(|e| AxiamError::Certificate(format!("invalid CA certificate PEM: {e}")))?;
    let (_, issuer) = X509Certificate::from_der(&issuer.contents)
        .map_err(|e| AxiamError::Certificate(format!("invalid CA certificate: {e}")))?;
    if cert.issuer().as_raw() != issuer.subject().as_raw()
        || !ca::verify_certificate_signature(&cert, issuer.public_key())
    {
        return Err(refused(
            "does not verify under the CA it was requested from",
        ));
    }

    let key = cert.public_key();
    let (_, wanted) = SubjectPublicKeyInfo::from_der(asked.spki_der)
        .map_err(|e| AxiamError::Certificate(format!("invalid subject public key: {e}")))?;
    // The OIDs and the key, as a signer may encode absent parameters anew.
    let curve = |key: &SubjectPublicKeyInfo<'_>| {
        let parameters = key.algorithm.parameters.as_ref();
        parameters
            .and_then(|p| p.as_oid().ok())
            .map(|o| o.to_id_string())
    };
    if key.algorithm.algorithm != wanted.algorithm.algorithm
        || curve(key) != curve(&wanted)
        || key.subject_public_key != wanted.subject_public_key
    {
        return Err(refused("is for another key than the one requested"));
    }

    let mut subject = BTreeSet::new();
    for attribute in cert.subject().iter().flat_map(|rdn| rdn.iter()) {
        let value = attribute
            .as_str()
            .map_err(|_| refused("has a subject attribute that is not text"))?;
        subject.insert((attribute.attr_type().to_id_string(), value.to_owned()));
    }
    if subject != asked.subject.iter().cloned().collect() {
        return Err(refused("names another subject than the one requested"));
    }

    let not_before = cert.validity().not_before.timestamp();
    let not_after = cert.validity().not_after.timestamp();
    let as_asked = match asked.signer {
        Signer::Axiam { .. } => (not_before, not_after) == (asked.not_before, asked.not_after),
        Signer::Remote => {
            (not_before - asked.not_before).abs() <= SIGNER_CLOCK_TOLERANCE_SECS
                && not_after <= asked.not_after + SIGNER_CLOCK_TOLERANCE_SECS
                && not_after > asked.not_before.max(not_before)
        }
    };
    if !as_asked {
        return Err(refused(
            "is valid for another period than the one requested",
        ));
    }

    check_issued_extensions(&cert, &issuer, asked).map_err(|what| refused(&what))?;

    let to_utc = |t: i64, what: &str| -> AxiamResult<DateTime<Utc>> {
        DateTime::from_timestamp(t, 0).ok_or_else(|| refused(&format!("has a {what} out of range")))
    };
    Ok(IssuedLeaf {
        fingerprint: compute_fingerprint(der),
        not_before: to_utc(not_before, "notBefore")?,
        not_after: to_utc(not_after, "notAfter")?,
    })
}

/// What the extensions of an issued leaf say. `Err` completes "the signed
/// certificate …".
fn check_issued_extensions(
    cert: &X509Certificate<'_>,
    issuer: &X509Certificate<'_>,
    asked: &LeafAsked<'_>,
) -> Result<(), String> {
    let unreadable = |e: X509Error| format!("has extensions that do not read: {e}");
    // Also refuses one that is there twice.
    let extensions = cert.extensions_map().map_err(unreadable)?;

    let usage = cert
        .key_usage()
        .map_err(unreadable)?
        .map_or(0, |u| u.value.flags);
    let wanted = asked.profile.key_usage.iter().fold(0, |flags, usage| {
        flags
            | match usage {
                LeafKeyUsage::DigitalSignature => 1,
                LeafKeyUsage::KeyEncipherment => 1 << 2,
            }
    });
    let purposes = match extensions.get(&OID_X509_EXT_EXTENDED_KEY_USAGE) {
        Some(ext) => Vec::<Oid<'_>>::from_der(ext.value)
            .map_err(|e| format!("has an extendedKeyUsage that does not read: {e}"))?
            .1
            .iter()
            .map(Oid::to_id_string)
            .collect(),
        None => BTreeSet::new(),
    };
    let wanted_purposes = asked.profile.extended_key_usage.iter().map(|purpose| {
        let arcs = purpose.oid_arcs();
        arcs.iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join(".")
    });
    if usage != wanted || purposes != wanted_purposes.collect() {
        return Err("is for other usages than the ones requested".into());
    }

    let names = cert.subject_alternative_name().map_err(unreadable)?;
    let names = names.map_or(&[][..], |ext| &ext.value.general_names);
    let names: Option<Vec<_>> = names
        .iter()
        .map(|name| match name {
            GeneralName::DNSName(name) => Some(RequestedName::Dns((*name).to_owned())),
            GeneralName::IPAddress(ip) => <[u8; 4]>::try_from(*ip)
                .map(IpAddr::from)
                .or_else(|_| <[u8; 16]>::try_from(*ip).map(IpAddr::from))
                .ok()
                .map(RequestedName::Ip),
            _ => None,
        })
        .collect();
    let same = names.is_some_and(|names| {
        names.iter().all(|name| asked.sans.contains(name))
            && asked.sans.iter().all(|name| names.contains(name))
    });
    if !same {
        return Err("has other names than the ones requested".into());
    }

    if let Some(identifier) = extensions.get(&OID_X509_EXT_SUBJECT_KEY_IDENTIFIER)
        && !ca::is_key_identifier_of(identifier.value, &cert.public_key().subject_public_key.data)
    {
        return Err("has an identifier that is not its key's".into());
    }
    let ids = |cert: &X509Certificate<'_>| {
        cert.extensions()
            .iter()
            .find_map(|ext| match ext.parsed_extension() {
                ParsedExtension::SubjectKeyIdentifier(id) => Some(id.0.to_vec()),
                _ => None,
            })
    };
    let authority = cert
        .extensions()
        .iter()
        .find_map(|ext| match ext.parsed_extension() {
            ParsedExtension::AuthorityKeyIdentifier(id) => id.key_identifier.as_ref(),
            _ => None,
        });
    if let (Some(authority), Some(issuer)) = (authority, ids(issuer))
        && authority.0 != issuer
    {
        return Err("names another CA's key as its issuer's".into());
    }

    if let Signer::Axiam { crl_uris } = asked.signer {
        let mut pointers = Vec::new();
        for ext in cert.extensions() {
            match ext.parsed_extension() {
                ParsedExtension::CRLDistributionPoints(points) => {
                    for point in points.iter() {
                        if let Some(DistributionPointName::FullName(names)) =
                            &point.distribution_point
                        {
                            pointers.extend(names.iter().map(|name| match name {
                                GeneralName::URI(uri) => (*uri).to_owned(),
                                other => other.to_string(),
                            }));
                        }
                    }
                }
                _ if POINTER_EXTENSIONS.contains(&ext.oid.to_id_string().as_str()) => {
                    return Err(format!("carries the extension {}", ext.oid));
                }
                _ => {}
            }
        }
        if pointers != crl_uris {
            return Err("points to another revocation list than AXIAM's".into());
        }
    }
    Ok(())
}

/// Extensions of [`LEAF_EXTENSION_ALLOW_LIST`] that only a remote signer adds:
/// Freshest CRL, authority information access and certificate policies.
const POINTER_EXTENSIONS: &[&str] = &["2.5.29.46", "1.3.6.1.5.5.7.1.1", "2.5.29.32"];

#[cfg(test)]
mod tests {
    use super::*;

    fn leaf_pem(configure: impl FnOnce(&mut rcgen::CertificateParams)) -> String {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).expect("key");
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("params");
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "leaf");
        configure(&mut params);
        params.self_signed(&key).expect("cert").pem()
    }

    fn profile_of(pem: &str) -> AxiamResult<()> {
        let (_, block) = x509_parser::pem::parse_x509_pem(pem.as_bytes()).unwrap();
        let (_, cert) = X509Certificate::from_der(&block.contents).unwrap();
        assert_leaf_profile(&cert)
    }

    #[test]
    fn an_issued_leaf_with_a_private_extension_or_ca_flag_is_not_accepted() {
        assert!(profile_of(&leaf_pem(|_| {})).is_ok());
        assert!(
            profile_of(&leaf_pem(|p| {
                p.crl_distribution_points = vec![rcgen::CrlDistributionPoint {
                    uris: vec!["http://crl.example.test/a.crl".to_string()],
                }];
            }))
            .is_ok(),
            "a CRL distribution point is part of the profile"
        );
        let sid = profile_of(&leaf_pem(|p| {
            p.custom_extensions
                .push(rcgen::CustomExtension::from_oid_content(
                    &[1, 3, 6, 1, 4, 1, 311, 25, 2],
                    vec![0x04, 0x01, 0x00],
                ));
        }));
        assert!(sid.is_err(), "a private identity extension is refused");
        let ca = profile_of(&leaf_pem(|p| {
            p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        }));
        assert!(ca.is_err(), "a CA certificate is refused as a leaf");
    }

    /// Wave-5 review F3(b): the profile stays strict, but a Freshest CRL
    /// (delta-CRL distribution point, 2.5.29.46) is part of it — Vault and
    /// common CAs may publish one beside the CRL distribution point.
    #[test]
    fn a_freshest_crl_pointer_is_part_of_the_leaf_profile() {
        // `FreshestCRL ::= CRLDistributionPoints`:
        // SEQUENCE { SEQUENCE { [0] { [0] { [6] uri } } } }
        let uri = b"http://crl.example.test/delta.crl";
        let wrap = |tag: u8, body: Vec<u8>| -> Vec<u8> {
            let mut out = vec![tag, body.len() as u8];
            out.extend(body);
            out
        };
        let mut general_name = vec![0x86, uri.len() as u8];
        general_name.extend_from_slice(uri);
        let freshest = wrap(0x30, wrap(0x30, wrap(0xa0, wrap(0xa0, general_name))));
        let leaf = profile_of(&leaf_pem(|p| {
            p.custom_extensions
                .push(rcgen::CustomExtension::from_oid_content(
                    &[2, 5, 29, 46],
                    freshest,
                ));
        }));
        assert!(
            leaf.is_ok(),
            "a Freshest CRL pointer is part of the leaf profile"
        );
    }

    #[test]
    fn leaf_cert_validity_constants_are_sane() {
        const { assert!(DEFAULT_LEAF_CERT_VALIDITY_DAYS <= MAX_LEAF_CERT_VALIDITY_DAYS) };
        assert_eq!(MAX_LEAF_CERT_VALIDITY_DAYS, 825);
        assert_eq!(DEFAULT_LEAF_CERT_VALIDITY_DAYS, 365);
    }
}
