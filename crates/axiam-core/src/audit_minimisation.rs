//! Deployment-wide minimisation of what reaches the append-only audit log
//! (T-110).
//!
//! # The problem this answers
//!
//! The audit log is append-only by design, which is in direct tension with the
//! Art. 17 erasure path AXIAM also offers: personal data written into it cannot
//! later be removed, only aged out. T-119 bounded the *retention* side — a
//! default 730-day sweep, the table's only deletion path. The collection side
//! was never configurable at all, so a deployment whose lawful basis does not
//! support holding a full client IP address for two years had nothing to turn
//! off.
//!
//! # What it does, and what it deliberately does not
//!
//! With minimisation on, two fields are reduced **before** the write, because
//! after it there is no second chance by construction:
//!
//! - `ip_address` is truncated to its `/24` (IPv4) or `/48` (IPv6) prefix. That
//!   keeps the network an action came from — enough to see a pattern, to
//!   correlate a burst, to answer "was this the office" — and drops the part
//!   that identifies a subscriber line or a device.
//! - a `user_agent` member of `metadata`, where a producer sets one, is reduced
//!   to a coarse family. A full user-agent string is a fingerprint; the family
//!   is the part an investigation actually reads.
//! - the request row's `metadata.forwarded_for_claimed` (the leftmost
//!   `X-Forwarded-For` entry, kept when it differs from `ip_address`; #752) is
//!   an address too, and is truncated like `ip_address` (#794). So is the
//!   `metadata.client_ip_unverified` of a refused token exchange (H-149).
//!
//! **It does not strip the structured metadata domain producers write**, and
//! that limit is the design rather than an omission.
//! `oauth2.refresh_token_replayed` names the presenting client and the
//! token's own client, the profile, the disposition (T-254), the response
//! (G-C: `revoked_session`, `revoked_family`, `refused`, `refused_unverified_presenter`,
//! `revocation_failed`) and any revocation write that failed — never the token
//! or its digest; a sensitive-scope release names the claim by name
//! (T-241); a JIT provision names the provider and the external subject
//! (T-161). Those are accountability evidence that other threats' mitigations
//! depend on. Dropping them would weaken three controls to narrow one, and
//! none of them is request metadata: the request-audit middleware collects
//! `http_status` and `authenticated`, plus `forwarded_for_claimed` when the
//! caller's leftmost `X-Forwarded-For` entry differs from the recorded
//! address, and nothing else, which is pinned by its own test rather than left
//! to habit.
//!
//! # Why deployment-wide and not per tenant
//!
//! Audit is an accountability control the deployment relies on, **including
//! against a tenant administrator**. A per-tenant switch would let a tenant
//! weaken the evidence that would be used to investigate that tenant. It is
//! the same argument that makes `sensitive_scopes_enabled` disable-only for a
//! tenant under T-241, applied to a control where the tenant is a possible
//! subject rather than a possible victim.
//!
//! Off by default, because turning it on reduces forensic precision and that
//! is a lawful-basis judgement a deployment must make deliberately rather than
//! inherit.

use std::net::IpAddr;

use crate::models::audit::CreateAuditLogEntry;

/// Whether a deployment minimises what it collects into the audit log.
///
/// Built once at the composition root from `AXIAM__AUDIT__MINIMISE` and held
/// by the repository, so every producer passes through it — there are eighteen
/// of them, and only the repository is common to all.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AuditMinimisation {
    enabled: bool,
}

impl AuditMinimisation {
    /// `enabled = false` is today's behaviour and the default.
    #[must_use]
    pub const fn new(enabled: bool) -> Self {
        Self { enabled }
    }

    /// Whether minimisation is in force. Logged at startup either way.
    #[must_use]
    pub const fn is_enabled(self) -> bool {
        self.enabled
    }

    /// An address as the log lines beside an audit row write it: reduced as in
    /// the row, whole when minimisation is off.
    #[must_use]
    pub fn address(self, raw: &str) -> Option<String> {
        if self.enabled {
            truncate_ip(raw)
        } else {
            Some(raw.to_owned())
        }
    }

    /// Reduce an entry in place. A no-op when minimisation is off, which is
    /// what makes an unconfigured deployment byte-identical.
    pub fn apply(self, entry: &mut CreateAuditLogEntry) {
        if !self.enabled {
            return;
        }
        entry.ip_address = entry.ip_address.as_deref().and_then(truncate_ip);
        let Some(serde_json::Value::Object(map)) = entry.metadata.as_mut() else {
            return;
        };
        if let Some(agent) = map.get("user_agent").and_then(serde_json::Value::as_str) {
            let family = user_agent_family(agent).to_owned();
            map.insert("user_agent".into(), serde_json::Value::String(family));
        }
        // The request row's claimed client address (#752) and the one a
        // backend names on a token exchange (H-149) are addresses like
        // `ip_address` and are reduced the same way; one that does not parse,
        // or is not a string, is dropped rather than written through (#794).
        for key in ["forwarded_for_claimed", "client_ip_unverified"] {
            if let Some(claimed) = map.remove(key)
                && let Some(prefix) = claimed.as_str().and_then(truncate_ip)
            {
                map.insert(key.into(), serde_json::Value::String(prefix));
            }
        }
    }
}

/// Truncate an address to its `/24` (IPv4) or `/48` (IPv6) prefix.
///
/// Returns `None` for anything that does not parse as an address, and that is
/// the load-bearing case: a value which cannot be parsed cannot be shown to
/// have been minimised, and passing it through would be a silent hole in the
/// control. Dropping it costs one field on a row whose `action`, `actor_id`
/// and `outcome` are unaffected.
///
/// `realip_remote_addr` can hand back a `host:port` string, so a single
/// trailing `:port` on an IPv4 address is stripped first. An IPv6 address is
/// only accepted in its bracketed form when a port is present, because
/// `::1:8080` is a valid address in its own right and guessing would corrupt
/// it.
///
/// A prefix this function wrote is returned as it is: a row is minimised before
/// it is queued and again before it is written (N-108).
#[must_use]
pub fn truncate_ip(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if let Some((address, _)) = trimmed.split_once('/') {
        // Taken only if truncating its address gives exactly this string, so
        // nothing finer than a prefix passes.
        return truncate_ip(address).filter(|prefix| prefix == trimmed);
    }
    let candidate = if let Some(rest) = trimmed.strip_prefix('[') {
        // `[2001:db8::1]:8080` or `[2001:db8::1]`
        rest.split(']').next()?
    } else if trimmed.matches(':').count() == 1 {
        // Exactly one colon can only be `v4:port` — an IPv6 address always has
        // at least two.
        trimmed.split(':').next()?
    } else {
        trimmed
    };

    match candidate.parse::<IpAddr>().ok()? {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            Some(format!("{a}.{b}.{c}.0/24"))
        }
        IpAddr::V6(v6) => {
            // A v4-mapped address is a v4 address wearing a hat; minimise it
            // as what it is, or the same client reaches the log at two
            // different granularities depending on the socket family.
            if let Some(v4) = v6.to_ipv4_mapped() {
                let [a, b, c, _] = v4.octets();
                return Some(format!("{a}.{b}.{c}.0/24"));
            }
            let s = v6.segments();
            Some(format!("{:x}:{:x}:{:x}::/48", s[0], s[1], s[2]))
        }
    }
}

/// A coarse family for a user-agent string.
///
/// Total, dependency-free, and deliberately crude. A user-agent parsing
/// library exists to recover precision, which is the precise thing being
/// removed here — using one would be working against the control.
///
/// Order matters: every mainstream browser claims to be several others, so the
/// most specific claim is checked first.
#[must_use]
pub fn user_agent_family(raw: &str) -> &'static str {
    let ua = raw.to_ascii_lowercase();
    for (needle, family) in [
        // A family this function already returned stays itself.
        ("=edge", "Edge"),
        ("=opera", "Opera"),
        ("=firefox", "Firefox"),
        ("=chrome", "Chrome"),
        ("=safari", "Safari"),
        ("=curl", "curl"),
        ("=wget", "Wget"),
        ("=python-requests", "python-requests"),
        ("=okhttp", "OkHttp"),
        ("=go", "Go"),
        ("=postman", "Postman"),
        ("=axiam sdk", "AXIAM SDK"),
        ("edg/", "Edge"),
        ("opr/", "Opera"),
        ("firefox/", "Firefox"),
        ("chrome/", "Chrome"),
        ("safari/", "Safari"),
        ("curl/", "curl"),
        ("wget/", "Wget"),
        ("python-requests", "python-requests"),
        ("okhttp", "OkHttp"),
        ("go-http-client", "Go"),
        ("postmanruntime", "Postman"),
        ("axiam", "AXIAM SDK"),
    ] {
        let matched = match needle.strip_prefix('=') {
            Some(whole) => ua == whole,
            None => ua.contains(needle),
        };
        if matched {
            return family;
        }
    }
    "other"
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::audit::{ActorType, AuditOutcome};
    use uuid::Uuid;

    fn entry(ip: Option<&str>, metadata: Option<serde_json::Value>) -> CreateAuditLogEntry {
        CreateAuditLogEntry {
            tenant_id: Uuid::new_v4(),
            actor_id: Uuid::new_v4(),
            actor_type: ActorType::User,
            action: "POST /api/v1/users".into(),
            resource_id: None,
            outcome: AuditOutcome::Success,
            ip_address: ip.map(str::to_owned),
            metadata,
            organization_id: None,
        }
    }

    /// N-108: the middleware minimises before it queues, the repository again
    /// before it writes, and a dead-letter line may be appended later.
    #[test]
    fn applying_it_twice_changes_nothing_more() {
        for ip in ["203.0.113.42", "2001:db8:1:2::3", "::ffff:203.0.113.42"] {
            let mut once = entry(
                Some(ip),
                Some(serde_json::json!({
                    "user_agent": "Mozilla/5.0 Firefox/128.0",
                    "forwarded_for_claimed": ip,
                })),
            );
            AuditMinimisation::new(true).apply(&mut once);
            let mut twice = once.clone();
            AuditMinimisation::new(true).apply(&mut twice);
            assert_eq!(twice.ip_address, once.ip_address);
            assert_eq!(twice.metadata, once.metadata);
        }
        // Only the form this module writes is taken as it is.
        for raw in ["203.0.113.42/24", "2001:db8:1:2::3/48", "203.0.113.0/16"] {
            assert_eq!(truncate_ip(raw), None, "{raw}");
        }
    }

    #[test]
    fn ipv4_keeps_the_network_and_drops_the_host() {
        assert_eq!(
            truncate_ip("203.0.113.42").as_deref(),
            Some("203.0.113.0/24")
        );
        assert_eq!(truncate_ip("  10.1.2.3  ").as_deref(), Some("10.1.2.0/24"));
    }

    /// `realip_remote_addr` hands back a `host:port` string on some
    /// configurations, and a value that failed to parse would be dropped
    /// rather than minimised — which is correct but loses a field nobody
    /// needed to lose.
    #[test]
    fn a_port_suffix_does_not_defeat_it() {
        assert_eq!(
            truncate_ip("203.0.113.42:54321").as_deref(),
            Some("203.0.113.0/24")
        );
        assert_eq!(
            truncate_ip("[2001:db8:1234:5678::1]:443").as_deref(),
            Some("2001:db8:1234::/48")
        );
        assert_eq!(
            truncate_ip("[2001:db8:1234:5678::1]").as_deref(),
            Some("2001:db8:1234::/48")
        );
    }

    #[test]
    fn ipv6_keeps_the_first_three_groups() {
        assert_eq!(
            truncate_ip("2001:db8:abcd:0012::1").as_deref(),
            Some("2001:db8:abcd::/48")
        );
        // An unbracketed v6 with two or more colons is taken whole — `::1` has
        // no port and guessing one would corrupt it.
        assert_eq!(truncate_ip("::1").as_deref(), Some("0:0:0::/48"));
    }

    /// A v4-mapped v6 address is a v4 address. Minimising it as a v6 one would
    /// give the same client two different granularities depending on the
    /// socket family the listener happened to accept it on.
    #[test]
    fn a_v4_mapped_address_is_minimised_as_v4() {
        assert_eq!(
            truncate_ip("::ffff:203.0.113.42").as_deref(),
            Some("203.0.113.0/24")
        );
    }

    /// B10: a log line gets the address as the row does.
    #[test]
    fn a_logged_address_is_reduced_as_the_row_is() {
        let ip = "203.0.113.42";
        assert_eq!(
            AuditMinimisation::default().address(ip).as_deref(),
            Some(ip)
        );
        let on = AuditMinimisation::new(true);
        assert_eq!(on.address(ip), truncate_ip(ip));
        assert_eq!(on.address("elsewhere"), None);
    }

    /// The one that must fail closed: a value that cannot be parsed cannot be
    /// shown to have been minimised, so it is dropped rather than written
    /// through.
    #[test]
    fn an_unparseable_address_is_dropped_rather_than_passed_through() {
        for bad in ["not-an-ip", "", "   ", "203.0.113", "gibberish:1:2:3"] {
            assert_eq!(truncate_ip(bad), None, "{bad:?} must not pass through");
        }
    }

    #[test]
    fn user_agent_families_prefer_the_most_specific_claim() {
        // Edge and Opera both claim Chrome and Safari; Chrome claims Safari.
        assert_eq!(
            user_agent_family(
                "Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/120 Safari/537.36 Edg/120"
            ),
            "Edge"
        );
        assert_eq!(
            user_agent_family("Mozilla/5.0 AppleWebKit/537.36 Chrome/120 Safari/537.36"),
            "Chrome"
        );
        assert_eq!(user_agent_family("curl/8.5.0"), "curl");
        assert_eq!(user_agent_family("something nobody has seen"), "other");
    }

    #[test]
    fn minimisation_on_truncates_both_fields() {
        let mut e = entry(
            Some("203.0.113.42"),
            Some(serde_json::json!({
                "http_status": 200,
                "user_agent": "Mozilla/5.0 (X11; Linux) Firefox/128.0",
            })),
        );
        AuditMinimisation::new(true).apply(&mut e);
        assert_eq!(e.ip_address.as_deref(), Some("203.0.113.0/24"));
        assert_eq!(e.metadata.as_ref().unwrap()["user_agent"], "Firefox");
        // And leaves the structured accountability metadata exactly alone.
        assert_eq!(e.metadata.as_ref().unwrap()["http_status"], 200);
    }

    /// The request row's claimed address is personal data like `ip_address`
    /// (#794): truncated to the same prefix, and dropped when it cannot be
    /// shown to have been minimised.
    #[test]
    fn minimisation_on_truncates_the_claimed_forwarded_address() {
        let mut e = entry(
            Some("203.0.113.42"),
            Some(serde_json::json!({
                "http_status": 200,
                "authenticated": true,
                "forwarded_for_claimed": "198.51.100.23",
            })),
        );
        AuditMinimisation::new(true).apply(&mut e);
        let meta = e.metadata.as_ref().unwrap();
        assert_eq!(meta["forwarded_for_claimed"], "198.51.100.0/24");
        assert_eq!(meta["http_status"], 200);
        assert_eq!(meta["authenticated"], true);

        for bad in [
            serde_json::json!("unknown"),
            serde_json::json!(""),
            serde_json::json!(42),
        ] {
            let mut e = entry(
                None,
                Some(serde_json::json!({ "forwarded_for_claimed": bad.clone() })),
            );
            AuditMinimisation::new(true).apply(&mut e);
            assert!(
                e.metadata
                    .as_ref()
                    .unwrap()
                    .get("forwarded_for_claimed")
                    .is_none(),
                "an unparseable claim ({bad}) must be dropped, not passed through"
            );
        }

        let mut off = entry(
            None,
            Some(serde_json::json!({ "forwarded_for_claimed": "198.51.100.23" })),
        );
        AuditMinimisation::default().apply(&mut off);
        assert_eq!(
            off.metadata.unwrap()["forwarded_for_claimed"],
            "198.51.100.23"
        );
    }

    /// H-149: so is the address a backend named on a token exchange.
    #[test]
    fn minimisation_on_truncates_the_address_a_backend_named() {
        for (named, kept) in [
            ("198.51.100.23", Some("198.51.100.0/24")),
            ("2001:db8:1:2::7", Some("2001:db8:1::/48")),
            ("unknown", None),
        ] {
            let mut e = entry(
                None,
                Some(serde_json::json!({ "client_ip_unverified": named })),
            );
            AuditMinimisation::new(true).apply(&mut e);
            let meta = e.metadata.unwrap();
            assert_eq!(
                meta.get("client_ip_unverified").and_then(|v| v.as_str()),
                kept
            );
        }
    }

    /// **I4 twin.** Off is the default, and off must be indistinguishable from
    /// the code that existed before this module.
    #[test]
    fn minimisation_off_changes_nothing() {
        let original = entry(
            Some("203.0.113.42"),
            Some(serde_json::json!({ "user_agent": "curl/8.5.0" })),
        );
        let mut e = original.clone();
        AuditMinimisation::default().apply(&mut e);
        assert_eq!(e.ip_address, original.ip_address);
        assert_eq!(e.metadata, original.metadata);
        assert!(!AuditMinimisation::default().is_enabled());
    }

    /// Accountability metadata other threats' mitigations depend on is not
    /// request metadata and is never touched — T-254's replay record, T-241's
    /// released claim names, T-161's federated subject.
    #[test]
    fn structured_accountability_metadata_survives_minimisation() {
        let mut e = entry(
            Some("203.0.113.42"),
            Some(serde_json::json!({
                "client_id": "oa_reporting",
                "profile": "fapi2",
                "disposition": "grace_accepted",
                "claims": ["email", "name"],
            })),
        );
        let before = e.metadata.clone();
        AuditMinimisation::new(true).apply(&mut e);
        assert_eq!(
            e.metadata, before,
            "minimisation must not strip a producer's structured metadata"
        );
    }

    #[test]
    fn minimisation_truncates_the_address_even_when_there_is_no_metadata_object() {
        for metadata in [None, Some(serde_json::json!(["not", "an", "object"]))] {
            let mut e = entry(Some("203.0.113.42"), metadata.clone());
            AuditMinimisation::new(true).apply(&mut e);
            assert_eq!(e.ip_address.as_deref(), Some("203.0.113.0/24"));
            assert_eq!(e.metadata, metadata, "a non-object is left as it was");
        }
    }
}
