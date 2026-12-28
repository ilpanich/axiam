//! Coverage for `AuthConfig` — defaults, effective issuer resolution, and
//! Ed25519 key parsing (`resolve_keys`).

use axiam_auth::config::AuthConfig;

const PRIV_PEM: &str = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEINvQFIZqeI5OX7TDEFKcYhLxO5R75FOv/nC4+o+HHPfM\n-----END PRIVATE KEY-----";
const PUB_PEM: &str = "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAcweT2rPwpUxadO56wIhW1XBoMF63aWOE2UMAVsRudhs=\n-----END PUBLIC KEY-----";

#[test]
fn default_has_sane_values() {
    let c = AuthConfig::default();
    assert_eq!(c.access_token_lifetime_secs, 900);
    assert_eq!(c.refresh_token_lifetime_secs, 2_592_000);
    assert_eq!(c.min_password_length, 12);
    // SA-03 (N10): an `aud`-less token is not admitted by default, and an
    // access token must carry `typ: at+jwt` from the first release (D-7).
    assert!(!c.allow_missing_aud_as_user);
    assert!(c.require_access_token_typ);
    assert!(c.cookie_secure);
    assert_eq!(c.max_failed_login_attempts, 5);
    assert_eq!(c.hibp_breaker_threshold, 5);
    assert!(c.mfa_encryption_key.is_none());
    // OPAQUE defaults to unconfigured, which makes the OPAQUE endpoints answer 503
    // rather than silently leaving clients on password login.
    assert!(c.opaque_session_key.is_none());
    assert!(c.opaque_setup_key.is_none());
}

/// RFC 8705 §5. Empty means "one listener", which must answer `None` so the
/// discovery document omits the member rather than carrying an instruction to
/// switch to a host that does not exist.
#[test]
fn mtls_base_url_is_none_unless_a_real_host_is_configured() {
    let mut c = AuthConfig::default();
    assert_eq!(c.mtls_base_url(), None, "the default is one listener");

    for blank in ["", "   ", "\t\n", "///"] {
        c.oauth2_mtls_base_url = blank.into();
        assert_eq!(c.mtls_base_url(), None, "{blank:?} names no host");
    }

    // Trailing slashes are stripped for the same reason `effective_issuer`
    // strips them: the value is concatenated with an endpoint path.
    c.oauth2_mtls_base_url = "  https://mtls.example.com///  ".into();
    assert_eq!(c.mtls_base_url(), Some("https://mtls.example.com"));
}

#[test]
fn effective_issuer_falls_back_to_jwt_issuer() {
    let mut c = AuthConfig {
        jwt_issuer: "https://issuer.example.com/".into(),
        oauth2_issuer_url: String::new(),
        ..Default::default()
    };
    // Empty oauth2 url → use jwt_issuer, trailing slash trimmed.
    assert_eq!(c.effective_issuer(), "https://issuer.example.com");

    c.oauth2_issuer_url = "https://auth.example.com///".into();
    assert_eq!(c.effective_issuer(), "https://auth.example.com");
}

#[test]
fn resolve_keys_populates_cached_keys() {
    let mut c = AuthConfig {
        jwt_private_key_pem: PRIV_PEM.into(),
        jwt_public_key_pem: PUB_PEM.into(),
        ..Default::default()
    };
    assert!(c.jwt_encoding_key.is_none());
    c.resolve_keys().expect("valid PEM must resolve");
    assert!(c.jwt_encoding_key.is_some());
    assert!(c.jwt_decoding_key.is_some());
}

#[test]
fn resolve_keys_rejects_invalid_private_pem() {
    let mut c = AuthConfig {
        jwt_private_key_pem: "not-a-pem".into(),
        jwt_public_key_pem: PUB_PEM.into(),
        ..Default::default()
    };
    let err = c.resolve_keys().unwrap_err();
    assert!(err.contains("private key"));
}

#[test]
fn resolve_keys_rejects_invalid_public_pem() {
    let mut c = AuthConfig {
        jwt_private_key_pem: PRIV_PEM.into(),
        jwt_public_key_pem: "not-a-pem".into(),
        ..Default::default()
    };
    let err = c.resolve_keys().unwrap_err();
    assert!(err.contains("public key"));
}

#[test]
fn deserializes_from_empty_object_using_defaults() {
    // `#[serde(default)]` on the struct means an empty object yields defaults.
    let c: AuthConfig = serde_json::from_str("{}").unwrap();
    assert_eq!(c.jwt_issuer, "axiam");
    assert!(c.cookie_secure);
}

/// A fresh Ed25519 pair: `(private PEM, public PEM)`.
fn key_pair() -> (String, String) {
    let pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).expect("an Ed25519 key");
    (pair.serialize_pem(), pair.public_key_pem())
}

/// Two good halves of two pairs: such a server signed tokens that it then
/// refused itself, so it must not start (#1104).
#[test]
fn resolve_keys_refuses_halves_of_two_key_pairs() {
    let mut c = AuthConfig {
        jwt_private_key_pem: key_pair().0,
        jwt_public_key_pem: key_pair().1,
        ..Default::default()
    };
    let err = c.resolve_keys().expect_err("the halves do not match");
    assert!(err.contains("AXIAM__AUTH__JWT_PRIVATE_KEY_PEM"));
    assert!(err.contains("AXIAM__AUTH__JWT_PUBLIC_KEY_PEM"));
}
