//! Both signing algorithms with every verifier of this crate (#1109): the key
//! decides the algorithm, never the token.

use chrono::Utc;
use jsonwebtoken::{Algorithm, Validation};
use serde_json::{Value, json};
use uuid::Uuid;

use axiam_core::models::oauth2_client::TokenSigningAlg;

use crate::config::AuthConfig;
use crate::keyring::JwtKeyState;
use crate::token::{
    AccessTokenSpec, IdTokenEvidence, TYP_MFA_CHALLENGE, TYP_MFA_SETUP, TYP_WEBAUTHN_STATE,
    decode_access_token, decode_access_token_any_audience, decode_id_token_hint_claims,
    issue_id_token, sign_logout_token, sign_purpose_token, sign_security_event_token,
    validate_access_token, verify_purpose_token,
};

#[path = "../tests/support/jwt_forgeries.rs"]
mod jwt_forgeries;
use jwt_forgeries::{Pair, ed25519, forgeries, p384};

fn config(active: &Pair, second: Option<&Pair>, next: &str, previous: &str) -> AuthConfig {
    let (second_private, second_public) = second.cloned().unwrap_or_default();
    let mut config = AuthConfig {
        jwt_private_key_pem: active.0.clone(),
        jwt_public_key_pem: active.1.clone(),
        jwt_second_private_key_pem: second_private,
        jwt_second_public_key_pem: second_public,
        jwt_next_public_keys_pem: next.into(),
        jwt_previous_public_keys_pem: previous.into(),
        jwt_issuer: "https://id.test.example".into(),
        ..Default::default()
    };
    config.resolve_keys().expect("good keys");
    config
}

fn access(config: &AuthConfig) -> String {
    AccessTokenSpec::user(Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4(), "j")
        .issue(config)
        .expect("issues")
}

fn id_token(config: &AuthConfig, alg: Option<TokenSigningAlg>) -> Option<String> {
    issue_id_token(
        Uuid::new_v4(),
        "rp",
        None,
        None,
        &["openid".into()],
        config,
        None,
        &IdTokenEvidence::NONE,
        alg,
    )
    .ok()
}

fn hint(token: &str, config: &AuthConfig) -> bool {
    let mut validation = Validation::new(Algorithm::EdDSA);
    validation.validate_aud = false;
    decode_id_token_hint_claims(token, config, &validation).is_some()
}

fn purpose_claims(config: &AuthConfig) -> Value {
    let now = Utc::now().timestamp();
    json!({
        "sub": Uuid::new_v4().to_string(),
        "purpose": "p",
        "iss": config.jwt_issuer,
        "iat": now,
        "exp": now + 300,
    })
}

fn purpose(token: &str, typ: &str, config: &AuthConfig) -> bool {
    verify_purpose_token::<Value>(token, typ, "another kind", config).is_ok()
}

fn alg(token: &str) -> Algorithm {
    jsonwebtoken::decode_header(token).unwrap().alg
}

type Verifier = Box<dyn Fn(&str, &AuthConfig) -> bool>;

/// A genuine token of each kind this crate verifies, with its verifiers.
fn kinds(config: &AuthConfig) -> Vec<(&'static str, String, Vec<Verifier>)> {
    let mut kinds: Vec<(&'static str, String, Vec<Verifier>)> = vec![
        (
            "access",
            access(config),
            vec![
                Box::new(|t, c| decode_access_token(t, c).is_ok()),
                Box::new(|t, c| validate_access_token(t, c).is_ok()),
                Box::new(|t, c| decode_access_token_any_audience(t, c).is_ok()),
            ],
        ),
        (
            "id_token_hint",
            id_token(config, None).unwrap(),
            vec![Box::new(hint)],
        ),
    ];
    for typ in [TYP_WEBAUTHN_STATE, TYP_MFA_CHALLENGE, TYP_MFA_SETUP] {
        let token = sign_purpose_token(&purpose_claims(config), typ, config).unwrap();
        kinds.push((typ, token, vec![Box::new(move |t, c| purpose(t, typ, c))]));
    }
    kinds
}

/// Every verifier, with either key as the active one, takes the genuine token
/// and none of the forgeries.
#[test]
fn no_verifier_lets_the_token_choose_its_algorithm() {
    let (ed, ec) = (ed25519(), p384());
    for (active, second, expected) in [(&ed, &ec, Algorithm::EdDSA), (&ec, &ed, Algorithm::ES384)] {
        let config = config(active, Some(second), "", "");
        let ring = config.keyring().unwrap();
        let second_kid = ring
            .published(Utc::now())
            .find(|key| key.state() == JwtKeyState::Second)
            .unwrap()
            .kid()
            .to_owned();
        for (kind, genuine, verifiers) in kinds(&config) {
            assert_eq!(alg(&genuine), expected, "{kind}");
            let forged = forgeries(&genuine, active, second, &second_kid);
            for accepts in &verifiers {
                assert!(accepts(&genuine, &config), "{kind}");
                for (what, token) in &forged {
                    assert!(!accepts(token, &config), "{kind}: {what}");
                }
            }
        }
    }
}

/// EdDSA to ES384 and back, with replicas updated one by one: in each step a
/// replica of the step before and one of the step after take each other's
/// tokens, of every kind and of both algorithms.
#[test]
fn a_change_of_algorithm_and_back_refuses_no_token() {
    let (ed, ec) = (ed25519(), p384());
    let steps = [
        config(&ed, None, "", ""),
        // There: announce, sign for clients that ask, change, retire.
        config(&ed, None, &ec.1, ""),
        config(&ed, Some(&ec), "", ""),
        config(&ec, Some(&ed), "", ""),
        config(&ec, None, "", &ed.1),
        // And back. The same order with the roles changed.
        config(&ec, None, &ed.1, &ed.1),
        config(&ec, Some(&ed), "", ""),
        config(&ed, Some(&ec), "", ""),
        config(&ed, None, "", &ec.1),
        config(&ed, None, "", ""),
    ];
    // The last step removes the old key, once its tokens have run out.
    for pair in steps[..steps.len() - 1].windows(2) {
        // Step 1 announces the key to replicas that do not use it yet, so the
        // replica before it only has to cope with the old key's tokens.
        for issuer in pair {
            for (kind, token, verifiers) in kinds(issuer) {
                for verifier in pair {
                    for accepts in &verifiers {
                        assert!(accepts(&token, verifier), "{kind}");
                    }
                }
            }
            for asked in TokenSigningAlg::ALL {
                if let Some(token) = id_token(issuer, Some(asked)) {
                    assert!(pair.iter().all(|verifier| hint(&token, verifier)));
                }
            }
        }
    }
}

/// A client's algorithm is signed by the key of that algorithm, or by none.
#[test]
fn a_client_gets_its_algorithm_or_no_token() {
    let (ed, ec) = (ed25519(), p384());
    let both = config(&ed, Some(&ec), "", "");
    for (asked, expected) in [
        (None, Algorithm::EdDSA),
        (Some(TokenSigningAlg::EdDsa), Algorithm::EdDSA),
        (Some(TokenSigningAlg::Es384), Algorithm::ES384),
    ] {
        assert_eq!(alg(&id_token(&both, asked).unwrap()), expected);
        let logout = sign_logout_token(&json!({"sub": "s"}), asked, &both).unwrap();
        assert_eq!(alg(&logout), expected);
    }
    // The second key signs nothing else.
    assert_eq!(alg(&access(&both)), Algorithm::EdDSA);
    let set = sign_security_event_token(&json!({"sub": "s"}), &both).unwrap();
    assert_eq!(alg(&set), Algorithm::EdDSA);

    // A key that is only announced or retired signs for nobody.
    for without in [
        config(&ed, None, "", ""),
        config(&ed, None, &ec.1, ""),
        config(&ed, None, "", &ec.1),
    ] {
        assert!(id_token(&without, Some(TokenSigningAlg::Es384)).is_none());
        assert!(sign_logout_token(&json!({}), Some(TokenSigningAlg::Es384), &without).is_err());
    }
}
