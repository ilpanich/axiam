//! X3 wave 2 — attestation CA-list building/caching (spec D7, addendum
//! W2-D3) and the pure per-credential compliance-evaluation helper (spec D9,
//! the endpoint itself is later-wave REST work).
//!
//! ## Why this depends on `AttestationMetadataSource`, not `axiam-pki` (W2-D4)
//!
//! `axiam-auth` needs three things to enforce the attestation policy: the
//! effective [`WebauthnAttestationPolicy`] (resolved by the caller from
//! `WebauthnAttestationPolicyRepository` — an absent row means the default,
//! D5 — before calling into [`crate::webauthn::WebauthnService`]), an AAGUID
//! → [`MdsEntry`] lookup, and the DER attestation roots needed to build a
//! `webauthn-rs` `AttestationCaList`. The last two are exactly
//! [`AttestationMetadataSource`] (`axiam-core`, implemented over
//! `MdsRepository` in `axiam-db`). Depending on that small, data-only trait
//! rather than on `axiam-pki` directly turned out to be cheap — nothing in
//! this module or `crate::webauthn` needs `axiam-pki`'s certificate/JWT
//! verification types, only plain `MdsEntry`/DER-bytes data — so the W2-D4
//! preferred option is what shipped; `axiam-auth`'s `Cargo.toml` gained no
//! new dependency for X3.
//!
//! ## The CA-list cache (W2-D3)
//!
//! Building an `AttestationCaList` means parsing the DER of every
//! attestation root (up to ~255 unique certs on the live MDS BLOB,
//! addendum W2-D2) — cheap once, wasteful to repeat on every registration
//! start. [`AttestationCaCache`] follows the same shape as the other
//! process-wide caches in this codebase (`axiam_authz::decision_cache`,
//! `axiam_api_rest::tenant_org_cache`): a plain `Mutex`-guarded map, built
//! lazily, invalidated wholesale rather than per-key. Unlike those, it has no
//! TTL: every lookup reads the serial number of the stored BLOB, one record
//! read, and serves only lists built from that BLOB. So a BLOB ingested by any
//! replica takes effect on all of them, without a message that could be lost
//! (N-019). A changed `allowed_aaguids` is another key. Calling
//! [`AttestationCaCache::invalidate`] after either event only frees the lists
//! nobody will ask for again.
//!
//! ## RSA with SHA-1
//!
//! `webauthn-rs` 0.6.3 refuses it in an attestation chain and does not check a
//! root's signature over itself, which is no evidence. Roots in the BLOB that
//! signed themselves with SHA-1 are therefore kept, and must be
//! (`tests/webauthn_attestation_sha1_test.rs`).

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, MutexGuard};

use axiam_core::error::AxiamResult;
use axiam_core::models::webauthn_policy::{
    AttestationCandidate, AttestationDecision, AttestationDenyReason, AttestationMode,
    WebauthnAttestationPolicy, evaluate,
};
use axiam_core::repository::AttestationMetadataSource;
use uuid::Uuid;
use webauthn_rs::prelude::{AttestationCaList, AttestationCaListBuilder};

/// The fixed, non-specific reason text for a credential with no recorded
/// AAGUID (D9): "report them as `unknown` ... never as a violation". A
/// legacy credential predating X3, not a policy failure.
pub const UNKNOWN_CREDENTIAL_REASON: &str = "registered before attestation policy was enabled";

// ---------------------------------------------------------------------------
// CA-list cache (W2-D3)
// ---------------------------------------------------------------------------

/// Cache key: `None` = every MDS-known root (no `allowed_aaguids`
/// restriction); `Some(sorted, deduped aaguids)` = the filtered subset.
/// Sorting/deduping in [`cache_key`] makes two policies with the same
/// allowlist in different orders share one cache entry.
type CacheKey = Option<Vec<Uuid>>;

fn cache_key(allowed_aaguids: Option<&[Uuid]>) -> CacheKey {
    allowed_aaguids.map(|ids| {
        let mut v = ids.to_vec();
        v.sort_unstable();
        v.dedup();
        v
    })
}

/// Process-wide cache of built `AttestationCaList`s, keyed by the
/// `allowed_aaguids` restriction that produced them. See the module docs for
/// what keeps it current.
#[derive(Default)]
pub struct AttestationCaCache {
    built: Mutex<Built>,
}

#[derive(Default)]
struct Built {
    /// The BLOB all of `lists` were built from.
    blob_no: Option<i64>,
    lists: HashMap<CacheKey, Arc<AttestationCaList>>,
}

impl AttestationCaCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Drop every cached list of this process. Call after an MDS refresh or an
    /// attestation-policy update (W2-D3): the lists are not served any more,
    /// and this frees them.
    pub fn invalidate(&self) {
        self.built().lists.clear();
    }

    fn built(&self) -> MutexGuard<'_, Built> {
        self.built.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Number of distinct filters currently cached (test/observability
    /// helper).
    pub fn len(&self) -> usize {
        self.built().lists.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Return the cached `AttestationCaList` for `allowed_aaguids`, building
    /// and caching it on a miss.
    ///
    /// `allowed_aaguids: Some(list)` restricts the built list to those
    /// AAGUIDs (W2-D3: "the cryptographic layer and the policy layer
    /// agree"); `None` builds a list that accepts every AAGUID MDS has
    /// metadata for.
    pub async fn get_or_build<M: AttestationMetadataSource>(
        &self,
        metadata: &M,
        allowed_aaguids: Option<&[Uuid]>,
    ) -> AxiamResult<Arc<AttestationCaList>> {
        let key = cache_key(allowed_aaguids);
        // Before the roots: a BLOB that comes in between then leaves a list
        // under the old number, which no later lookup serves.
        let blob_no = metadata.blob_no().await?;
        {
            let mut built = self.built();
            if built.blob_no != blob_no {
                built.lists.clear();
                built.blob_no = blob_no;
            }
            if let Some(hit) = built.lists.get(&key) {
                return Ok(Arc::clone(hit));
            }
        }

        let list = Arc::new(build_ca_list(metadata, key.as_deref()).await?);
        let mut built = self.built();
        if built.blob_no == blob_no {
            built.lists.insert(key, Arc::clone(&list));
        }
        Ok(list)
    }
}

async fn build_ca_list<M: AttestationMetadataSource>(
    metadata: &M,
    allowed_aaguids: Option<&[Uuid]>,
) -> AxiamResult<AttestationCaList> {
    let roots = metadata.attestation_roots(allowed_aaguids).await?;
    let mut builder = AttestationCaListBuilder::new();
    for root in roots {
        // A single malformed root (a corrupt DER blob, however it got that
        // way) must not take down the whole list — skip and log it rather
        // than failing every registration for every OTHER authenticator.
        if let Err(e) = builder.insert_device_der(
            &root.der,
            root.aaguid,
            root.description.clone(),
            BTreeMap::new(),
        ) {
            tracing::warn!(
                aaguid = %root.aaguid,
                error = %e,
                "skipping MDS attestation root that failed to parse as X.509 DER"
            );
        }
    }
    Ok(builder.build())
}

// ---------------------------------------------------------------------------
// Compliance evaluation (D9's pure half)
// ---------------------------------------------------------------------------

/// The outcome of evaluating one stored credential against the *current*
/// policy (D9). Never causes a mutation — revocation stays the existing
/// admin credential-delete path (D7/D9: "never auto-revokes").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComplianceStatus {
    Compliant,
    NonCompliant(AttestationDenyReason),
    /// No recorded AAGUID — a credential registered before X3 shipped (D6:
    /// `aaguid` is `None` for every pre-X3 row). Always reported this way,
    /// **never** as a violation, regardless of what the current policy says.
    Unknown,
}

impl ComplianceStatus {
    /// `true` only for [`ComplianceStatus::NonCompliant`] — an `Unknown`
    /// credential is explicitly not a violation (D9).
    pub fn is_violation(self) -> bool {
        matches!(self, ComplianceStatus::NonCompliant(_))
    }
}

/// Evaluate one credential's stored `aaguid`/`attestation_format` (D6)
/// against the tenant's *current* [`WebauthnAttestationPolicy`] (D9).
///
/// Pure with respect to the policy engine — this only adds the two lookups
/// `axiam_core::models::webauthn_policy::evaluate` needs (the MDS entry) on
/// top of it; it does not itself decide anything `evaluate` doesn't already
/// decide, and it never mutates or deletes anything.
///
/// A credential with `aaguid: None` (every pre-X3 row, and any authenticator
/// that legitimately reports no AAGUID) is always [`ComplianceStatus::Unknown`],
/// checked **before** the `mode == None` short-circuit below so the ordering
/// matches D9 literally regardless of the tenant's current mode. For a
/// present AAGUID, `mode == None` still skips the MDS lookup entirely
/// (mirroring `evaluate`'s own D8-step-1 guarantee: a `mode: none` tenant
/// makes no MDS lookups on the registration path either, so the compliance
/// report should not either).
pub async fn evaluate_credential_compliance<M: AttestationMetadataSource>(
    policy: &WebauthnAttestationPolicy,
    aaguid: Option<Uuid>,
    attestation_format: Option<&str>,
    metadata: &M,
) -> AxiamResult<ComplianceStatus> {
    let Some(aaguid) = aaguid else {
        return Ok(ComplianceStatus::Unknown);
    };

    if policy.mode == AttestationMode::None {
        return Ok(ComplianceStatus::Compliant);
    }

    let entry = metadata.get_entry(aaguid).await?;
    let candidate = AttestationCandidate {
        aaguid: Some(aaguid),
        attestation_format,
        mds_entry: entry.as_ref(),
    };

    Ok(match evaluate(policy, &candidate) {
        AttestationDecision::Allow => ComplianceStatus::Compliant,
        AttestationDecision::Deny(reason) => ComplianceStatus::NonCompliant(reason),
    })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use axiam_core::error::AxiamResult;
    use axiam_core::models::mds::{
        CertificationLevel, MdsAuthenticatorStatus, MdsEntry, MdsStatusReport,
    };
    use axiam_core::models::webauthn_policy::UnknownAaguidAction;
    use axiam_core::repository::AttestationRootMaterial;
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A real, self-signed Ed25519 X.509 certificate (`CN=axiam-test-root`,
    /// generated once with `openssl req -x509 -newkey ed25519 ...` and
    /// vendored here as DER/base64 — no new dependency needed to produce a
    /// certificate `insert_device_der` will actually parse; the cache never
    /// verifies a chain, it only needs *some* valid X.509 DER).
    const TEST_ROOT_DER_B64: &str = "MIIBSDCB+6ADAgECAhQDiCypHmzEedN6JiRFDyTXDBUgRTAFBgMrZXAwGjEYMBYGA1UEAwwPYXhpYW0tdGVzdC1yb290MB4XDTI2MDgxMzA4MjcwOFoXDTM2MDgxMDA4MjcwOFowGjEYMBYGA1UEAwwPYXhpYW0tdGVzdC1yb290MCowBQYDK2VwAyEAyypYyUSxb2Q2w4Oz0JcGvoSJNHAsOCvC4s1wElt2yv6jUzBRMB0GA1UdDgQWBBQ5bN+q4O+R/Q4nq5Sq7Mc7GFMcuTAfBgNVHSMEGDAWgBQ5bN+q4O+R/Q4nq5Sq7Mc7GFMcuTAPBgNVHRMBAf8EBTADAQH/MAUGAytlcANBAL3cY5942daBVLRMfhDxBVL02x8Ps7eO5Sokw1mRyX+OcrdRXhRbjl9+8FBtbXiAp4F0JSLg6JWzYC+gQ8AVcQQ=";

    fn self_signed_der(_cn: &str) -> Vec<u8> {
        STANDARD
            .decode(TEST_ROOT_DER_B64)
            .expect("vendored test DER must decode")
    }

    fn uuid(n: u8) -> Uuid {
        Uuid::from_bytes([n; 16])
    }

    #[derive(Default)]
    struct MockMetadata {
        entries: HashMap<Uuid, MdsEntry>,
        roots: Vec<AttestationRootMaterial>,
        attestation_roots_calls: AtomicUsize,
    }

    impl AttestationMetadataSource for MockMetadata {
        async fn blob_no(&self) -> AxiamResult<Option<i64>> {
            Ok(None)
        }

        async fn get_entry(&self, aaguid: Uuid) -> AxiamResult<Option<MdsEntry>> {
            Ok(self.entries.get(&aaguid).cloned())
        }

        async fn attestation_roots(
            &self,
            allowed_aaguids: Option<&[Uuid]>,
        ) -> AxiamResult<Vec<AttestationRootMaterial>> {
            self.attestation_roots_calls.fetch_add(1, Ordering::SeqCst);
            let roots = match allowed_aaguids {
                Some(allowed) => self
                    .roots
                    .iter()
                    .filter(|r| allowed.contains(&r.aaguid))
                    .cloned()
                    .collect(),
                None => self.roots.clone(),
            };
            Ok(roots)
        }
    }

    // --- AttestationCaCache ---

    #[tokio::test]
    async fn empty_metadata_builds_an_empty_list() {
        let cache = AttestationCaCache::new();
        let metadata = MockMetadata::default();
        let list = cache.get_or_build(&metadata, None).await.unwrap();
        assert!(list.is_empty());
    }

    #[tokio::test]
    async fn builds_a_nonempty_list_from_one_root() {
        let cache = AttestationCaCache::new();
        let id = uuid(1);
        let metadata = MockMetadata {
            roots: vec![AttestationRootMaterial {
                aaguid: id,
                der: self_signed_der("test-root"),
                description: "Test Authenticator".into(),
            }],
            ..Default::default()
        };
        let list = cache.get_or_build(&metadata, None).await.unwrap();
        assert_eq!(list.len(), 1);
    }

    #[tokio::test]
    async fn malformed_der_is_skipped_not_fatal() {
        let cache = AttestationCaCache::new();
        let good = uuid(1);
        let bad = uuid(2);
        let metadata = MockMetadata {
            roots: vec![
                AttestationRootMaterial {
                    aaguid: bad,
                    der: b"not a certificate".to_vec(),
                    description: "Bad".into(),
                },
                AttestationRootMaterial {
                    aaguid: good,
                    der: self_signed_der("good-root"),
                    description: "Good".into(),
                },
            ],
            ..Default::default()
        };
        let list = cache.get_or_build(&metadata, None).await.unwrap();
        assert_eq!(list.len(), 1, "only the parseable root survives");
    }

    #[tokio::test]
    async fn second_call_with_same_filter_is_served_from_cache() {
        let cache = AttestationCaCache::new();
        let metadata = MockMetadata::default();
        cache.get_or_build(&metadata, None).await.unwrap();
        cache.get_or_build(&metadata, None).await.unwrap();
        assert_eq!(
            metadata.attestation_roots_calls.load(Ordering::SeqCst),
            1,
            "the second call must hit the cache, not the metadata source again"
        );
        assert_eq!(cache.len(), 1);
    }

    #[tokio::test]
    async fn distinct_allowed_aaguid_filters_are_cached_separately() {
        let cache = AttestationCaCache::new();
        let a = uuid(1);
        let b = uuid(2);
        let metadata = MockMetadata::default();
        cache.get_or_build(&metadata, Some(&[a])).await.unwrap();
        cache.get_or_build(&metadata, Some(&[b])).await.unwrap();
        cache.get_or_build(&metadata, None).await.unwrap();
        assert_eq!(cache.len(), 3);
    }

    #[tokio::test]
    async fn reordered_allowlist_shares_one_cache_entry() {
        let cache = AttestationCaCache::new();
        let a = uuid(1);
        let b = uuid(2);
        let metadata = MockMetadata::default();
        cache.get_or_build(&metadata, Some(&[a, b])).await.unwrap();
        cache.get_or_build(&metadata, Some(&[b, a])).await.unwrap();
        assert_eq!(
            cache.len(),
            1,
            "the same set in a different order must hit the same cache entry"
        );
        assert_eq!(metadata.attestation_roots_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn invalidate_clears_every_entry() {
        let cache = AttestationCaCache::new();
        let metadata = MockMetadata::default();
        cache.get_or_build(&metadata, None).await.unwrap();
        cache
            .get_or_build(&metadata, Some(&[uuid(1)]))
            .await
            .unwrap();
        assert!(!cache.is_empty());
        cache.invalidate();
        assert!(cache.is_empty());
    }

    /// The one `mds_entry` table that every replica reads.
    #[derive(Default)]
    struct SharedMds {
        no: AtomicUsize,
        roots: Mutex<Vec<AttestationRootMaterial>>,
        reads: AtomicUsize,
        /// A read of the roots waits for this before it answers.
        held: Option<tokio::sync::Notify>,
    }

    impl SharedMds {
        /// What ingesting BLOB `no` writes, in one transaction.
        fn ingest(&self, no: usize, aaguids: &[Uuid]) {
            *self.roots.lock().unwrap() = aaguids
                .iter()
                .map(|&aaguid| AttestationRootMaterial {
                    aaguid,
                    der: self_signed_der("root"),
                    description: "root".into(),
                })
                .collect();
            self.no.store(no, Ordering::SeqCst);
        }
    }

    impl AttestationMetadataSource for SharedMds {
        async fn get_entry(&self, _aaguid: Uuid) -> AxiamResult<Option<MdsEntry>> {
            Ok(None)
        }

        async fn attestation_roots(
            &self,
            _allowed_aaguids: Option<&[Uuid]>,
        ) -> AxiamResult<Vec<AttestationRootMaterial>> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            let roots = self.roots.lock().unwrap().clone();
            if let Some(held) = &self.held {
                held.notified().await;
            }
            Ok(roots)
        }

        async fn blob_no(&self) -> AxiamResult<Option<i64>> {
            Ok(Some(self.no.load(Ordering::SeqCst) as i64))
        }
    }

    /// N-019: only the replica that ingested a BLOB emptied its cache; the
    /// others went on accepting a root FIDO had withdrawn.
    #[tokio::test]
    async fn a_blob_ingested_on_one_replica_takes_effect_on_the_others() {
        let mds = SharedMds::default();
        mds.ingest(1, &[uuid(1), uuid(2)]);
        let (here, there) = (AttestationCaCache::new(), AttestationCaCache::new());
        for cache in [&here, &there] {
            assert_eq!(cache.get_or_build(&mds, None).await.unwrap().len(), 1);
            cache.get_or_build(&mds, Some(&[uuid(1)])).await.unwrap();
            assert_eq!(cache.len(), 2);
        }

        // Ingested `here`. Nobody tells `there`.
        mds.ingest(2, &[]);
        here.invalidate();

        assert!(here.get_or_build(&mds, None).await.unwrap().is_empty());
        assert!(
            there.get_or_build(&mds, None).await.unwrap().is_empty(),
            "the other replica still accepts the withdrawn root"
        );
        assert_eq!(there.len(), 1, "no list of the old BLOB is left");

        let reads = mds.reads.load(Ordering::SeqCst);
        there.get_or_build(&mds, None).await.unwrap();
        assert_eq!(mds.reads.load(Ordering::SeqCst), reads, "cached again");
    }

    /// A list whose roots were read before the new BLOB came is not served
    /// after it.
    #[tokio::test]
    async fn a_build_overtaken_by_an_ingestion_does_not_refill_the_cache() {
        let mds = SharedMds {
            held: Some(tokio::sync::Notify::new()),
            ..SharedMds::default()
        };
        mds.ingest(1, &[uuid(1)]);
        let cache = AttestationCaCache::new();
        let release = || mds.held.as_ref().unwrap().notify_one();

        let mut build = tokio_test::task::spawn(cache.get_or_build(&mds, None));
        assert!(build.poll().is_pending());
        mds.ingest(2, &[]);
        cache.invalidate();
        release();
        assert!(!build.await.unwrap().is_empty(), "what this build read");

        release();
        assert!(cache.get_or_build(&mds, None).await.unwrap().is_empty());
    }

    // --- evaluate_credential_compliance ---

    fn entry_with_status(aaguid: Uuid, status: MdsAuthenticatorStatus) -> MdsEntry {
        MdsEntry {
            aaguid,
            description: Some("Test".into()),
            attestation_root_certificates: Vec::new(),
            status_reports: vec![MdsStatusReport {
                status,
                effective_date: None,
                certification_descriptor: None,
            }],
            time_of_last_status_change: None,
        }
    }

    #[tokio::test]
    async fn no_aaguid_is_always_unknown_even_under_direct_required() {
        let policy = WebauthnAttestationPolicy {
            mode: AttestationMode::DirectRequired,
            ..WebauthnAttestationPolicy::default()
        };
        let metadata = MockMetadata::default();
        let status = evaluate_credential_compliance(&policy, None, Some("packed"), &metadata)
            .await
            .unwrap();
        assert_eq!(status, ComplianceStatus::Unknown);
        assert!(!status.is_violation(), "unknown must never be a violation");
    }

    #[tokio::test]
    async fn mode_none_is_compliant_without_an_mds_lookup() {
        let policy = WebauthnAttestationPolicy::default(); // mode: None
        let id = uuid(3);
        let metadata = MockMetadata {
            entries: HashMap::from([(id, entry_with_status(id, MdsAuthenticatorStatus::Revoked))]),
            ..Default::default()
        };
        let status = evaluate_credential_compliance(&policy, Some(id), Some("packed"), &metadata)
            .await
            .unwrap();
        // Even a REVOKED entry is Compliant under mode: none — D8 step 1's
        // "no attestation requested, nothing to police" guarantee.
        assert_eq!(status, ComplianceStatus::Compliant);
    }

    #[tokio::test]
    async fn revoked_entry_is_noncompliant_under_direct_required() {
        let id = uuid(4);
        let policy = WebauthnAttestationPolicy {
            mode: AttestationMode::DirectRequired,
            unknown_aaguid: Some(UnknownAaguidAction::Allow),
            ..WebauthnAttestationPolicy::default()
        };
        let metadata = MockMetadata {
            entries: HashMap::from([(id, entry_with_status(id, MdsAuthenticatorStatus::Revoked))]),
            ..Default::default()
        };
        let status = evaluate_credential_compliance(&policy, Some(id), Some("packed"), &metadata)
            .await
            .unwrap();
        assert_eq!(
            status,
            ComplianceStatus::NonCompliant(AttestationDenyReason::AuthenticatorRevoked)
        );
        assert!(status.is_violation());
    }

    #[tokio::test]
    async fn compliant_entry_reports_compliant() {
        let id = uuid(5);
        let policy = WebauthnAttestationPolicy {
            mode: AttestationMode::Indirect,
            min_certification: Some(CertificationLevel::L1),
            unknown_aaguid: Some(UnknownAaguidAction::Allow),
            ..WebauthnAttestationPolicy::default()
        };
        let metadata = MockMetadata {
            entries: HashMap::from([(
                id,
                entry_with_status(id, MdsAuthenticatorStatus::FidoCertifiedL2),
            )]),
            ..Default::default()
        };
        let status = evaluate_credential_compliance(&policy, Some(id), Some("packed"), &metadata)
            .await
            .unwrap();
        assert_eq!(status, ComplianceStatus::Compliant);
        assert!(!status.is_violation());
    }
}
