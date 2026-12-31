//! In-process JWKS cache with RFC 7232 conditional-GET (ETag) support (B3).
//!
//! ## Baseline finding this module addresses
//!
//! Before this module existed, `GET /oauth2/jwks` called
//! [`crate::oidc::build_jwks`] fresh on every single request: PEM strip →
//! base64 decode → SHA-256(kid) → JSON-serialize, with zero HTTP caching
//! headers. The benchmark's low 0.062 cpu·ms/req for that endpoint is
//! simply because that computation is cheap (a 44-byte Ed25519 SPKI, no
//! I/O) — it was never evidence of caching. This module adds a real
//! in-process cache plus `ETag`/`If-None-Match`/304 support so repeat
//! requests (the overwhelming majority in practice — relying parties are
//! expected to poll `jwks_uri` on an interval, not per-request) skip the
//! recompute and the response body entirely.
//!
//! ## Not the same thing as `axiam_federation::jwks_cache::JwksCache`
//!
//! That cache stores REMOTE identity providers' JWKS documents fetched
//! during OIDC federation login (keyed by `(tenant_id, federation_config_id)`,
//! TTL-based, with stale-while-revalidate). This module caches AXIAM's OWN
//! signing-key JWKS — the document AXIAM *serves* at `GET /oauth2/jwks` —
//! and invalidates itself based on the input key material rather than a
//! wall-clock TTL. The two are unrelated and live in different crates.
//!
//! ## What it is keyed by
//!
//! The `kid`s published at the moment of the request. The keys themselves are
//! read once at start, but the published set can still shrink while the server
//! runs: a previous signing key has an optional end date (#1104). A request
//! after that moment finds another set and rebuilds, so the cache never serves
//! a key past its end, and `max-age` never reaches past it either.
//!
//! ## Known limitation
//!
//! - **The endpoint is not actually per-tenant.** `GET /oauth2/jwks` serves
//!   ONE global key set sourced from the server-wide `AuthConfig`, despite
//!   living under the tenant-aware API surface. Every tenant is served the
//!   same signing key today; this cache mirrors that reality (it is a
//!   single-slot cache, not a per-tenant map).

use std::sync::RwLock;

use serde::Deserialize;
use sha2::{Digest, Sha256};

use axiam_auth::keyring::JwtKeyring;
use chrono::{DateTime, Utc};

use crate::oidc::build_jwks;

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

fn default_max_age_secs() -> u64 {
    300
}

/// Configuration for the `GET /oauth2/jwks` HTTP caching headers (B3).
///
/// Mirrors the `#[serde(default)]` style used by `axiam_auth::config::AuthConfig`
/// so it composes into the same `config`-crate-driven env var plumbing.
///
/// The field is named `max_age_secs` in Rust for readability at call sites
/// (`config.max_age_secs`), but is deserialized under the key
/// `jwks_cache_max_age_secs` so that, nested one level under the server's
/// `oauth2` config section, it is reachable via the env var
/// `AXIAM__OAUTH2__JWKS_CACHE_MAX_AGE_SECS`.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct JwksCacheConfig {
    /// `max-age` value (seconds) advertised in the `Cache-Control` header on
    /// `GET /oauth2/jwks` responses. Default: 300 (5 minutes). Override via
    /// `AXIAM__OAUTH2__JWKS_CACHE_MAX_AGE_SECS`.
    #[serde(rename = "jwks_cache_max_age_secs")]
    pub max_age_secs: u64,
    /// `AXIAM__OAUTH2__CIMD_ALLOW_HTTP`, default `false`. Without it client ID
    /// metadata documents are fetched over `https` only, whatever a tenant's
    /// stored `cimd.allow_http` says (H-099). It lives here because this struct
    /// is the server's `oauth2` configuration section.
    pub cimd_allow_http: bool,
}

impl Default for JwksCacheConfig {
    fn default() -> Self {
        Self {
            max_age_secs: default_max_age_secs(),
            cimd_allow_http: false,
        }
    }
}

impl JwksCacheConfig {
    /// Render the `Cache-Control` header value for this config, e.g.
    /// `"public, max-age=300"`.
    pub fn cache_control_header(&self) -> String {
        format!("public, max-age={}", self.max_age_secs)
    }

    /// [`Self::cache_control_header`] for the key set of `ring` at `now`: while a
    /// previous key is about to end, `max-age` is at most the time it has left.
    pub fn cache_control_header_at(&self, ring: &JwtKeyring, now: DateTime<Utc>) -> String {
        let left = ring.publication_ends_at(now).map_or(u64::MAX, |end| {
            u64::try_from((end - now).num_seconds()).unwrap_or(0)
        });
        Self {
            max_age_secs: self.max_age_secs.min(left),
            ..self.clone()
        }
        .cache_control_header()
    }
}

// ---------------------------------------------------------------------------
// Cache
// ---------------------------------------------------------------------------

/// A cached, pre-serialized JWKS response plus the names of the keys in it (the
/// self-invalidation key).
struct CacheEntry {
    /// The `kid`s this entry publishes, in order. When a `get()` call would
    /// publish others, the entry is stale and gets rebuilt.
    kids: Vec<String>,
    /// Pre-serialized JSON body of the `JwksDocument`, cached verbatim so
    /// repeat requests skip `serde_json` re-serialization too.
    body: String,
    /// Strong, quoted ETag: `"` + hex(SHA-256(body))[..16 bytes as hex] + `"`.
    etag: String,
}

/// Outcome of a [`JwksCache::get`] call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JwksCacheResponse {
    /// No conditional match (or no `If-None-Match` sent): the caller should
    /// respond `200 OK` with this body and this `ETag`.
    Fresh { body: String, etag: String },
    /// The client's `If-None-Match` matched the current ETag: the caller
    /// should respond `304 Not Modified` with this `ETag` and an empty body.
    NotModified { etag: String },
}

/// Thread-safe, single-slot, in-process cache for AXIAM's own JWKS
/// response (see module docs for the distinction from
/// `axiam_federation::jwks_cache::JwksCache`).
///
/// Self-invalidates when the published keys change. [`JwksCache::invalidate`]
/// forces a rebuild on the next `get()` regardless of whether they did.
pub struct JwksCache {
    inner: RwLock<Option<CacheEntry>>,
}

impl Default for JwksCache {
    fn default() -> Self {
        Self::new()
    }
}

impl JwksCache {
    pub fn new() -> Self {
        Self {
            inner: RwLock::new(None),
        }
    }

    /// Drop the cached entry unconditionally. The next [`JwksCache::get`]
    /// call will rebuild from scratch (still hitting the fast path again on
    /// every subsequent call, as long as the published keys do not change).
    pub fn invalidate(&self) {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        *guard = None;
    }

    /// Get the (possibly cached) JWKS response for the keys `ring` publishes at
    /// `now`, honoring an optional `If-None-Match` request header value.
    ///
    /// - Cache hit (same keys): served from the cached, already serialized body.
    /// - Cache miss (first call, another set of keys, or after
    ///   [`JwksCache::invalidate`]): rebuilds via [`build_jwks`], serializes
    ///   once, computes the ETag, and stores the new entry.
    ///
    /// `if_none_match` is compared per RFC 7232 §3.2: a `*` always matches;
    /// a comma-separated list of (optionally `W/`-prefixed) entity-tags
    /// matches if any entry equals the current strong ETag once its `W/`
    /// prefix (if any) is stripped.
    pub fn get(
        &self,
        ring: &JwtKeyring,
        if_none_match: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<JwksCacheResponse, String> {
        // Fast path: an existing entry of the same keys.
        {
            let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = guard.as_ref()
                && ring.published(now).map(|key| key.kid()).eq(&entry.kids)
            {
                return Ok(respond(entry, if_none_match));
            }
        }

        // Slow path: (re)build.
        let doc = build_jwks(ring, now);
        let body = serde_json::to_string(&doc).map_err(|e| format!("JWKS serialize: {e}"))?;
        let etag = format!("\"{}\"", hex::encode(&sha256(body.as_bytes())[..16]));

        let entry = CacheEntry {
            kids: doc.keys.into_iter().map(|key| key.kid).collect(),
            body,
            etag,
        };
        let response = respond(&entry, if_none_match);

        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        *guard = Some(entry);

        Ok(response)
    }
}

fn respond(entry: &CacheEntry, if_none_match: Option<&str>) -> JwksCacheResponse {
    if let Some(header) = if_none_match
        && if_none_match_matches(header, &entry.etag)
    {
        return JwksCacheResponse::NotModified {
            etag: entry.etag.clone(),
        };
    }
    JwksCacheResponse::Fresh {
        body: entry.body.clone(),
        etag: entry.etag.clone(),
    }
}

/// RFC 7232 §3.2 `If-None-Match` comparison (weak comparison, as required
/// for use with `GET`): `*` matches unconditionally; otherwise the header
/// is a comma-separated list of entity-tags, each optionally prefixed with
/// `W/` for a weak validator. A match is found if any listed tag — with its
/// `W/` prefix stripped, if present — equals `current_etag` exactly.
fn if_none_match_matches(header: &str, current_etag: &str) -> bool {
    let header = header.trim();
    if header == "*" {
        return true;
    }
    header.split(',').any(|raw| {
        let candidate = raw.trim();
        let stripped = candidate.strip_prefix("W/").unwrap_or(candidate);
        stripped == current_etag
    })
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher.finalize().into()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    const PEM_A: &str = "\
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAcweT2rPwpUxadO56wIhW1XBoMF63aWOE2UMAVsRudhs=
-----END PUBLIC KEY-----";

    // A second, distinct Ed25519 SubjectPublicKeyInfo (different 32-byte raw
    // key), used to simulate key rotation.
    const PEM_B: &str = "\
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAAGCxCNpcTHjOYiJ3r54SLgtpqvhkRvAcFNq0MrqpoMU=
-----END PUBLIC KEY-----";

    fn ring(pem: &str, previous: &str, until: &str) -> std::sync::Arc<JwtKeyring> {
        axiam_auth::AuthConfig {
            jwt_public_key_pem: pem.into(),
            jwt_previous_public_keys_pem: previous.into(),
            jwt_previous_keys_until: until.into(),
            ..Default::default()
        }
        .keyring()
        .expect("good keys")
    }

    fn get(cache: &JwksCache, pem: &str, if_none_match: Option<&str>) -> JwksCacheResponse {
        cache
            .get(&ring(pem, "", ""), if_none_match, Utc::now())
            .unwrap()
    }

    /// One cache around the end of a previous key: served before it, gone at
    /// it, with an ETag of its own; and no copy may be kept beyond it.
    #[test]
    fn a_previous_key_is_not_served_past_its_end() {
        let until = DateTime::parse_from_rfc3339("2030-01-31T12:00:00Z")
            .unwrap()
            .to_utc();
        let ring = ring(PEM_B, PEM_A, &until.to_rfc3339());
        let old_x = "cweT2rPwpUxadO56wIhW1XBoMF63aWOE2UMAVsRudhs";
        let cache = JwksCache::new();
        let at = |secs| until - chrono::Duration::seconds(secs);
        let mut etags = Vec::new();
        for (secs, keys) in [(3600, 2), (1, 2), (0, 1), (-60, 1)] {
            let JwksCacheResponse::Fresh { body, etag } = cache.get(&ring, None, at(secs)).unwrap()
            else {
                panic!("no condition was sent");
            };
            assert_eq!(body.matches("\"kid\"").count(), keys);
            assert_eq!(body.contains(old_x), keys == 2);
            etags.push(etag);
        }
        assert_eq!(etags[0], etags[1]);
        assert_ne!(etags[1], etags[2]);
        assert!(matches!(
            cache.get(&ring, Some(&etags[0]), at(-60)).unwrap(),
            JwksCacheResponse::Fresh { .. }
        ));

        let cfg = JwksCacheConfig::default();
        for (secs, max_age) in [(3600, 300), (300, 300), (299, 299), (1, 1), (0, 300)] {
            assert_eq!(
                cfg.cache_control_header_at(&ring, at(secs)),
                format!("public, max-age={max_age}")
            );
        }
    }

    #[test]
    fn default_max_age_is_300() {
        let cfg = JwksCacheConfig::default();
        assert_eq!(cfg.max_age_secs, 300);
        assert_eq!(cfg.cache_control_header(), "public, max-age=300");
    }

    #[test]
    fn custom_max_age_renders_header() {
        let cfg = JwksCacheConfig {
            max_age_secs: 60,
            ..Default::default()
        };
        assert_eq!(cfg.cache_control_header(), "public, max-age=60");
    }

    #[test]
    fn fresh_response_has_body_and_etag_with_no_if_none_match() {
        let cache = JwksCache::new();
        let resp = get(&cache, PEM_A, None);
        match resp {
            JwksCacheResponse::Fresh { body, etag } => {
                assert!(body.contains("\"kty\":\"OKP\""));
                assert!(etag.starts_with('"') && etag.ends_with('"'));
                // 16 bytes of SHA-256 hex-encoded = 32 hex chars, plus 2 quotes.
                assert_eq!(etag.len(), 34);
            }
            other => panic!("expected Fresh, got {other:?}"),
        }
    }

    #[test]
    fn fresh_response_on_non_matching_if_none_match() {
        let cache = JwksCache::new();
        let resp = get(&cache, PEM_A, Some("\"not-the-etag\""));
        assert!(matches!(resp, JwksCacheResponse::Fresh { .. }));
    }

    #[test]
    fn not_modified_on_matching_etag() {
        let cache = JwksCache::new();
        let etag = match get(&cache, PEM_A, None) {
            JwksCacheResponse::Fresh { etag, .. } => etag,
            _ => unreachable!(),
        };
        let resp = get(&cache, PEM_A, Some(&etag));
        assert_eq!(resp, JwksCacheResponse::NotModified { etag });
    }

    #[test]
    fn not_modified_on_weak_prefixed_matching_etag() {
        let cache = JwksCache::new();
        let etag = match get(&cache, PEM_A, None) {
            JwksCacheResponse::Fresh { etag, .. } => etag,
            _ => unreachable!(),
        };
        let weak = format!("W/{etag}");
        let resp = get(&cache, PEM_A, Some(&weak));
        assert_eq!(resp, JwksCacheResponse::NotModified { etag });
    }

    #[test]
    fn not_modified_on_wildcard() {
        let cache = JwksCache::new();
        get(&cache, PEM_A, None);
        let resp = get(&cache, PEM_A, Some("*"));
        assert!(matches!(resp, JwksCacheResponse::NotModified { .. }));
    }

    #[test]
    fn not_modified_on_comma_separated_list_containing_the_etag() {
        let cache = JwksCache::new();
        let etag = match get(&cache, PEM_A, None) {
            JwksCacheResponse::Fresh { etag, .. } => etag,
            _ => unreachable!(),
        };
        let header = format!("\"deadbeef\", {etag}, \"other\"");
        let resp = get(&cache, PEM_A, Some(&header));
        assert_eq!(resp, JwksCacheResponse::NotModified { etag });
    }

    #[test]
    fn etag_changes_on_key_rotation_and_stale_etag_no_longer_304s() {
        let cache = JwksCache::new();
        let etag_a = match get(&cache, PEM_A, None) {
            JwksCacheResponse::Fresh { etag, .. } => etag,
            _ => unreachable!(),
        };

        // Simulate rotation: caller now passes a different PEM.
        let etag_b = match get(&cache, PEM_B, None) {
            JwksCacheResponse::Fresh { etag, .. } => etag,
            _ => unreachable!(),
        };

        assert_ne!(
            etag_a, etag_b,
            "ETag must change when the key material changes"
        );

        // The pre-rotation ETag must no longer produce a 304 against the
        // now-current (post-rotation) cache state.
        let resp = get(&cache, PEM_B, Some(&etag_a));
        assert!(matches!(resp, JwksCacheResponse::Fresh { .. }));

        // But the fresh, post-rotation ETag still 304s.
        let resp = get(&cache, PEM_B, Some(&etag_b));
        assert_eq!(resp, JwksCacheResponse::NotModified { etag: etag_b });
    }

    #[test]
    fn invalidate_forces_rebuild_and_still_serves_correctly() {
        let cache = JwksCache::new();
        let etag_before = match get(&cache, PEM_A, None) {
            JwksCacheResponse::Fresh { etag, .. } => etag,
            _ => unreachable!(),
        };

        cache.invalidate();

        // Same PEM, same deterministic kid/etag — invalidation just forces
        // a rebuild, it does not change the computed result.
        let etag_after = match get(&cache, PEM_A, None) {
            JwksCacheResponse::Fresh { etag, .. } => etag,
            _ => unreachable!(),
        };
        assert_eq!(etag_before, etag_after);

        // And conditional requests against the rebuilt entry still work.
        let resp = get(&cache, PEM_A, Some(&etag_after));
        assert_eq!(resp, JwksCacheResponse::NotModified { etag: etag_after });
    }
}
