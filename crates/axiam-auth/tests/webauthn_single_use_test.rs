//! Item B of the 1.1.0 atomicity audit: a WebAuthn assertion signs in once.
//!
//! The authentication ceremony's challenge travels in a stateless state token,
//! and nothing recorded it as used: a captured (state token, assertion) pair
//! verified again for the token's whole lifetime, and two copies sent together
//! each opened a session. The signature counter was never stored either, so a
//! cloned authenticator went unnoticed.
//!
//! These tests drive the real ceremony — `WebauthnService` over the SurrealDB
//! credential repository, on `surrealkv` — with a software authenticator: a
//! P-256 key whose credential is stored as `webauthn-rs` stores one, and
//! assertions signed exactly as W3C WebAuthn §6.3.3 lays them out. After a
//! successful finish each test does what the REST handler does next
//! (`create_session_and_tokens`), so "one session" is counted, not assumed.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

#[path = "read_then_bump_support/mod.rs"]
mod read_then_bump_support;

#[path = "../../axiam-core/tests/at_rest/release_1_8.rs"]
mod release_1_8;

use axiam_auth::config::AuthConfig;
use axiam_auth::service::AuthService;
use axiam_auth::webauthn::WebauthnService;
use axiam_core::at_rest::{AtRestFormat, Location};
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::session::{Amr, AuthenticationEvidence};
use axiam_core::models::tenant::{CreateTenant, TenantKind};
use axiam_core::models::user::CreateUser;
use axiam_core::models::webauthn_credential::{CreateWebauthnCredential, WebauthnCredentialType};
use axiam_core::models::webauthn_policy::WebauthnUserVerification;
use axiam_core::repository::{
    OrganizationRepository, TenantRepository, UserRepository, WebauthnCredentialRepository,
};
use axiam_db::repository::{
    SurrealFederationLinkRepository, SurrealOrganizationRepository, SurrealRefreshTokenRepository,
    SurrealSessionRepository, SurrealTenantRepository, SurrealUserRepository,
    SurrealWebauthnCredentialRepository,
};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use sha2::{Digest, Sha256};
use surrealdb::Surreal;
use surrealdb::engine::local::{Db, SurrealKv};
use uuid::Uuid;
use webauthn_rs::prelude::{Passkey, PublicKeyCredential, RegisterPublicKeyCredential};

const TEST_PRIVATE_KEY: &str = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEINvQFIZqeI5OX7TDEFKcYhLxO5R75FOv/nC4+o+HHPfM\n-----END PRIVATE KEY-----"; // nosemgrep: generic.secrets.security.detected-private-key

const TEST_PUBLIC_KEY: &str = "\
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAcweT2rPwpUxadO56wIhW1XBoMF63aWOE2UMAVsRudhs=
-----END PUBLIC KEY-----";

/// The AES-256-GCM key the test deployment encrypts MFA material with: random
/// per process, stable within one, so every step of a test sees the same key
/// and no key-shaped literal appears in the source.
fn mfa_key() -> [u8; 32] {
    static KEY: std::sync::OnceLock<[u8; 32]> = std::sync::OnceLock::new();
    *KEY.get_or_init(|| {
        let mut key = [0u8; 32];
        key[..16].copy_from_slice(Uuid::new_v4().as_bytes());
        key[16..].copy_from_slice(Uuid::new_v4().as_bytes());
        key
    })
}
const RP_ID: &str = "localhost";
const ORIGIN: &str = "http://localhost:8090";
/// Rounds of the parallel double-submit per run; the test was also run 20
/// times in a row.
const ROUNDS: usize = 8;

fn config() -> AuthConfig {
    AuthConfig {
        jwt_private_key_pem: TEST_PRIVATE_KEY.into(),
        jwt_public_key_pem: TEST_PUBLIC_KEY.into(),
        jwt_issuer: "axiam-test".into(),
        mfa_encryption_key: Some(mfa_key()),
        webauthn_rp_id: RP_ID.into(),
        webauthn_rp_origin: ORIGIN.into(),
        webauthn_rp_name: "AXIAM-Test".into(),
        ..AuthConfig::default()
    }
}

/// A P-256 authenticator holding one credential.
struct SoftAuthenticator {
    key: EcdsaKeyPair,
    rng: SystemRandom,
    cred_id: Vec<u8>,
    /// A synced passkey: the credential is backup eligible and backed up.
    synced: bool,
}

impl SoftAuthenticator {
    fn new() -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        Self {
            key,
            rng,
            cred_id: Uuid::new_v4().as_bytes().to_vec(),
            synced: false,
        }
    }

    /// UP | UV, with BE | BS for a synced passkey.
    fn flags(&self) -> u8 {
        if self.synced { 0x1d } else { 0x05 }
    }

    /// The answer to a registration `challenge`, with no attestation.
    fn register(&self, challenge: &str) -> RegisterPublicKeyCredential {
        // CBOR, by hand: a byte string or text of up to 255 bytes.
        fn head(major: u8, len: usize) -> Vec<u8> {
            match u8::try_from(len).unwrap() {
                n @ 0..24 => vec![major | n],
                n => vec![major | 24, n],
            }
        }
        let text = |t: &str| [head(0x60, t.len()), t.as_bytes().to_vec()].concat();
        let bytes = |b: &[u8]| [head(0x40, b.len()), b.to_vec()].concat();

        let point = self.key.public_key().as_ref();
        let mut auth_data = Sha256::digest(RP_ID.as_bytes()).to_vec();
        auth_data.push(self.flags() | 0x40); // attested credential data
        auth_data.extend_from_slice(&0u32.to_be_bytes());
        auth_data.extend_from_slice(&[0; 16]); // AAGUID
        auth_data.extend_from_slice(&u16::try_from(self.cred_id.len()).unwrap().to_be_bytes());
        auth_data.extend_from_slice(&self.cred_id);
        // COSE_Key {1: EC2, 3: ES256, -1: P-256, -2: x, -3: y}
        auth_data.extend_from_slice(&[0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21]);
        auth_data.extend(bytes(&point[1..33]));
        auth_data.push(0x22);
        auth_data.extend(bytes(&point[33..65]));

        let attestation = [
            vec![0xa3],
            text("fmt"),
            text("none"),
            text("attStmt"),
            vec![0xa0],
            text("authData"),
            bytes(&auth_data),
        ]
        .concat();
        let client_data = serde_json::to_vec(&serde_json::json!({
            "type": "webauthn.create",
            "challenge": challenge,
            "origin": ORIGIN,
            "crossOrigin": false,
        }))
        .unwrap();
        serde_json::from_value(serde_json::json!({
            "id": URL_SAFE_NO_PAD.encode(&self.cred_id),
            "rawId": URL_SAFE_NO_PAD.encode(&self.cred_id),
            "response": {
                "attestationObject": URL_SAFE_NO_PAD.encode(&attestation),
                "clientDataJSON": URL_SAFE_NO_PAD.encode(&client_data),
            },
            "extensions": {},
            "type": "public-key",
        }))
        .expect("a RegisterPublicKeyCredential")
    }

    /// The credential as `webauthn-rs` serialises a registered passkey: an
    /// ES256 key, counter 0, registered with user verification, no attestation.
    fn passkey_json(&self) -> String {
        let point = self.key.public_key().as_ref();
        assert_eq!(point.len(), 65, "an uncompressed P-256 point");
        let json = serde_json::json!({
            "cred": {
                "cred_id": URL_SAFE_NO_PAD.encode(&self.cred_id),
                "cred": {
                    "type_": "ES256",
                    "key": { "EC_EC2": {
                        "curve": "SECP256R1",
                        "x": point[1..33].to_vec(),
                        "y": point[33..65].to_vec(),
                    } }
                },
                "counter": 0,
                "transports": null,
                "user_verified": true,
                "backup_eligible": self.synced,
                "backup_state": self.synced,
                "registration_policy": "required",
                "extensions": {},
                "attestation": { "data": "None", "metadata": "None" },
                "attestation_format": "None"
            }
        });
        let passkey: Passkey = serde_json::from_value(json).expect("a webauthn-rs passkey");
        serde_json::to_string(&passkey).unwrap()
    }

    /// An assertion over `challenge` (base64url, as the challenge JSON carries
    /// it) reporting signature counter `counter`.
    fn assert(&self, challenge: &str, counter: u32, user: Uuid) -> PublicKeyCredential {
        let client_data = serde_json::to_vec(&serde_json::json!({
            "type": "webauthn.get",
            "challenge": challenge,
            "origin": ORIGIN,
            "crossOrigin": false,
        }))
        .unwrap();
        let mut auth_data = Sha256::digest(RP_ID.as_bytes()).to_vec();
        auth_data.push(self.flags());
        auth_data.extend_from_slice(&counter.to_be_bytes());
        let mut signed = auth_data.clone();
        signed.extend_from_slice(&Sha256::digest(&client_data));
        let signature = self.key.sign(&self.rng, &signed).unwrap();
        serde_json::from_value(serde_json::json!({
            "id": URL_SAFE_NO_PAD.encode(&self.cred_id),
            "rawId": URL_SAFE_NO_PAD.encode(&self.cred_id),
            "response": {
                "authenticatorData": URL_SAFE_NO_PAD.encode(&auth_data),
                "clientDataJSON": URL_SAFE_NO_PAD.encode(&client_data),
                "signature": URL_SAFE_NO_PAD.encode(signature.as_ref()),
                "userHandle": URL_SAFE_NO_PAD.encode(user.as_bytes()),
            },
            "extensions": {},
            "type": "public-key",
        }))
        .expect("a PublicKeyCredential")
    }
}

type Auth = AuthService<
    SurrealUserRepository<Db>,
    SurrealSessionRepository<Db>,
    SurrealFederationLinkRepository<Db>,
    SurrealRefreshTokenRepository<Db>,
>;

struct World {
    db: Surreal<Db>,
    _dir: tempfile::TempDir,
    org_id: Uuid,
    tenant_id: Uuid,
    user_id: Uuid,
    authenticator: SoftAuthenticator,
    webauthn: WebauthnService<SurrealWebauthnCredentialRepository<Db>>,
    auth: Auth,
}

async fn world() -> World {
    world_with(config()).await
}

/// A [`world`] whose passkey is stored in the form `config` writes.
async fn world_with(config: AuthConfig) -> World {
    world_of(config, false).await
}

async fn world_of(config: AuthConfig, synced: bool) -> World {
    let dir = tempfile::TempDir::new().unwrap();
    let db = Surreal::new::<SurrealKv>(dir.path().join("race.db").to_string_lossy().into_owned())
        .await
        .unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();
    let org = SurrealOrganizationRepository::new(db.clone())
        .create(CreateOrganization {
            name: "Org".into(),
            slug: "org".into(),
            metadata: None,
        })
        .await
        .unwrap();
    let tenant = SurrealTenantRepository::new(db.clone())
        .create(CreateTenant {
            organization_id: org.id,
            kind: TenantKind::Standard,
            name: "Tenant".into(),
            slug: "tenant".into(),
            metadata: None,
        })
        .await
        .unwrap();
    let user = SurrealUserRepository::new(db.clone())
        .create(CreateUser {
            tenant_id: tenant.id,
            username: "holder".into(),
            email: "holder@example.com".into(),
            password: axiam_test_support::test_password(),
            metadata: None,
        })
        .await
        .unwrap();

    let mut authenticator = SoftAuthenticator::new();
    authenticator.synced = synced;
    let credential_id = URL_SAFE_NO_PAD.encode(&authenticator.cred_id);
    let passkey_json = config
        .mfa_keyring()
        .unwrap()
        .seal_text(
            &Location::passkey(tenant.id, user.id, &credential_id),
            authenticator.passkey_json().as_bytes(),
        )
        .unwrap();
    SurrealWebauthnCredentialRepository::new(db.clone())
        .create(CreateWebauthnCredential {
            tenant_id: tenant.id,
            user_id: user.id,
            credential_id,
            name: "soft key".into(),
            credential_type: WebauthnCredentialType::Passkey,
            passkey_json,
            aaguid: None,
            attestation_format: None,
            attested: false,
            authenticator_name: None,
            algorithm: None,
        })
        .await
        .unwrap();

    let (webauthn, auth) = services(&db, config);
    World {
        db,
        _dir: dir,
        org_id: org.id,
        tenant_id: tenant.id,
        user_id: user.id,
        authenticator,
        webauthn,
        auth,
    }
}

/// The two services over `db`, as a server started with `config` has them.
fn services(
    db: &Surreal<Db>,
    config: AuthConfig,
) -> (
    WebauthnService<SurrealWebauthnCredentialRepository<Db>>,
    Auth,
) {
    let credentials = SurrealWebauthnCredentialRepository::new(db.clone());
    let auth = AuthService::new(
        SurrealUserRepository::new(db.clone()),
        SurrealSessionRepository::new(db.clone()),
        SurrealFederationLinkRepository::new(db.clone()),
        SurrealRefreshTokenRepository::new(db.clone()),
        config.clone(),
        Arc::new(tokio::sync::Semaphore::new(4)),
    );
    (WebauthnService::new(credentials, config).unwrap(), auth)
}

/// `start_authentication` (the second-factor ceremony): the challenge and the
/// state token.
async fn start(w: &World) -> (String, String) {
    let (rcr, state_token) = w
        .webauthn
        .start_authentication(
            w.tenant_id,
            w.org_id,
            w.user_id,
            WebauthnUserVerification::Required,
        )
        .await
        .unwrap();
    let challenge = serde_json::to_value(&rcr).unwrap()["publicKey"]["challenge"]
        .as_str()
        .unwrap()
        .to_owned();
    (challenge, state_token)
}

/// What `POST /auth/webauthn/authenticate/finish` does: the ceremony's finish
/// and, only if it succeeded, the session, as one `AuthService` call.
async fn finish(w: &World, state_token: &str, assertion: &PublicKeyCredential) -> bool {
    w.auth
        .complete_webauthn_second_factor(
            &w.webauthn,
            w.tenant_id,
            state_token,
            assertion,
            AuthenticationEvidence::now(vec![Amr::Pwd, Amr::Hwk, Amr::Mfa]),
            None,
            None,
        )
        .await
        .is_ok()
}

async fn sessions(w: &World) -> usize {
    let ids: Vec<String> =
        w.db.query("SELECT VALUE meta::id(id) FROM session WHERE user_id = $user_id")
            .bind(("user_id", w.user_id.to_string()))
            .await
            .unwrap()
            .take(0)
            .unwrap();
    ids.len()
}

async fn stored_sign_count(w: &World) -> Option<i64> {
    let counts: Vec<Option<i64>> =
        w.db.query("SELECT VALUE sign_count FROM webauthn_credential WHERE user_id = $user_id")
            .bind(("user_id", w.user_id.to_string()))
            .await
            .unwrap()
            .take(0)
            .unwrap();
    counts.into_iter().next().flatten()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replayed_assertion_is_refused() {
    let w = world().await;
    let (challenge, token) = start(&w).await;
    let assertion = w.authenticator.assert(&challenge, 1, w.user_id);

    assert!(
        finish(&w, &token, &assertion).await,
        "the first finish signs in"
    );
    assert_eq!(
        stored_sign_count(&w).await,
        Some(1),
        "the counter is stored"
    );
    assert!(
        !finish(&w, &token, &assertion).await,
        "the same token and assertion again are refused"
    );
    assert_eq!(sessions(&w).await, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_parallel_double_submit_opens_exactly_one_session() {
    let w = Arc::new(world().await);
    for round in 0..ROUNDS {
        let (challenge, token) = start(&w).await;
        let counter = u32::try_from(round).unwrap() + 1;
        let assertion = w.authenticator.assert(&challenge, counter, w.user_id);
        let before = sessions(&w).await;

        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let submit = || {
            let (w, token, assertion, barrier) =
                (w.clone(), token.clone(), assertion.clone(), barrier.clone());
            tokio::spawn(async move {
                barrier.wait().await;
                finish(&w, &token, &assertion).await
            })
        };
        let (a, b) = (submit(), submit());
        let (a, b) = (a.await.unwrap(), b.await.unwrap());
        assert!(
            a ^ b,
            "round {round}: exactly one finish succeeds ({a}, {b})"
        );
        assert_eq!(
            sessions(&w).await,
            before + 1,
            "round {round}: exactly one session"
        );
    }
}

/// Two ceremonies started together each freeze the stored counter into their
/// state; the assertion that reaches the store second with the same counter
/// is refused — the comparison `webauthn-rs` makes against the frozen value
/// could not see it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_counter_that_does_not_increase_is_refused() {
    let w = world().await;
    let (c1, t1) = start(&w).await;
    let (c2, t2) = start(&w).await;
    assert!(finish(&w, &t1, &w.authenticator.assert(&c1, 5, w.user_id)).await);
    assert!(
        !finish(&w, &t2, &w.authenticator.assert(&c2, 5, w.user_id)).await,
        "a second assertion at counter 5 is a cloned key's"
    );
    assert_eq!(stored_sign_count(&w).await, Some(5));

    // Forward again is accepted.
    let (c3, t3) = start(&w).await;
    assert!(finish(&w, &t3, &w.authenticator.assert(&c3, 6, w.user_id)).await);
    assert_eq!(stored_sign_count(&w).await, Some(6));
    assert_eq!(sessions(&w).await, 2);
}

/// An authenticator that keeps no counter reports 0 every time, and is
/// accepted every time — WebAuthn §7.2 step 21 compares only when either
/// counter is non-zero. Each ceremony is still single-use.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_authenticator_without_a_counter_signs_in_once_per_ceremony() {
    let w = world().await;
    for _ in 0..3 {
        let (challenge, token) = start(&w).await;
        let assertion = w.authenticator.assert(&challenge, 0, w.user_id);
        assert!(finish(&w, &token, &assertion).await);
        assert!(!finish(&w, &token, &assertion).await);
    }
    assert_eq!(sessions(&w).await, 3);
    assert_eq!(stored_sign_count(&w).await, Some(0));
}

/// The usernameless ceremony spends its token the same way.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replayed_discoverable_assertion_is_refused() {
    let w = world().await;
    let (rcr, token) = w
        .webauthn
        .start_discoverable_authentication(w.tenant_id, w.org_id)
        .await
        .unwrap();
    let challenge = serde_json::to_value(&rcr).unwrap()["publicKey"]["challenge"]
        .as_str()
        .unwrap()
        .to_owned();
    let assertion = w.authenticator.assert(&challenge, 1, w.user_id);

    let first = w
        .webauthn
        .finish_discoverable_authentication(w.tenant_id, &token, &assertion)
        .await;
    assert_eq!(
        first.unwrap(),
        (w.user_id, w.org_id, WebauthnCredentialType::SecurityKey)
    );
    assert!(
        w.webauthn
            .finish_discoverable_authentication(w.tenant_id, &token, &assertion)
            .await
            .is_err()
    );
}

// ---------------------------------------------------------------------------
// H-006: a synced passkey is not a hardware key
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_session_says_swk_for_a_synced_passkey_and_hwk_for_a_bound_one() {
    for (synced, method) in [(true, Amr::Swk), (false, Amr::Hwk)] {
        let w = world_of(config(), synced).await;
        let (challenge, token) = start(&w).await;
        assert!(
            finish(
                &w,
                &token,
                &w.authenticator.assert(&challenge, 1, w.user_id)
            )
            .await,
            "the assertion signs in"
        );
        let amr: Vec<Vec<String>> =
            w.db.query("SELECT VALUE amr FROM session WHERE user_id = $user_id")
                .bind(("user_id", w.user_id.to_string()))
                .await
                .unwrap()
                .take(0)
                .unwrap();
        assert_eq!(
            amr,
            vec![Amr::encode_list(&[Amr::Pwd, method, Amr::Mfa])],
            "synced {synced}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_registration_records_whether_the_passkey_is_synced() {
    for (synced, kind) in [
        (true, WebauthnCredentialType::Passkey),
        (false, WebauthnCredentialType::SecurityKey),
    ] {
        let w = world().await;
        let (ccr, token) = w
            .webauthn
            .start_registration(
                w.tenant_id,
                w.org_id,
                w.user_id,
                "holder",
                WebauthnUserVerification::Required,
            )
            .await
            .unwrap();
        let challenge = serde_json::to_value(&ccr).unwrap()["publicKey"]["challenge"]
            .as_str()
            .unwrap()
            .to_owned();
        let mut authenticator = SoftAuthenticator::new();
        authenticator.synced = synced;
        let stored = w
            .webauthn
            .finish_registration(
                w.tenant_id,
                w.user_id,
                &token,
                "new key",
                &authenticator.register(&challenge),
            )
            .await
            .unwrap();
        assert_eq!(stored.credential_type, kind, "synced {synced}");
    }
}

// ---------------------------------------------------------------------------
// SA-03 (N10): a ceremony state token is not an access token
// ---------------------------------------------------------------------------
//
// Both ceremonies' state tokens are signed with the access-token key and,
// before SA-03, carried every claim `AccessTokenClaims` requires (`sub`,
// `tenant_id`, `org_id`, `iss`, `iat`, `exp`, `jti`) and no `aud` — so
// `validate_access_token` admitted them, and every verifier with no session
// check (the gRPC interceptor and `ValidateToken`, RFC 8693 `subject_token`,
// UMA `claim_token`) took the discoverable token's nil `sub` or the
// second-factor token's real `sub` as an authenticated principal.

/// The `typ` every ceremony state token carries.
const STATE_TYP: &str = "axiam-webauthn-state+jwt";

fn assert_not_an_access_token(token: &str, ceremony: &str) {
    let decoded = axiam_auth::token::validate_access_token(token, &config());
    assert!(
        decoded.is_err(),
        "the {ceremony} state token was accepted as an access token: {:?}",
        decoded.map(|c| (c.0.sub, c.0.tenant_id, c.0.aud))
    );
    assert!(
        axiam_auth::token::decode_access_token_any_audience(token, &config()).is_err(),
        "introspection must not describe the {ceremony} state token as an access token"
    );
    let header = jsonwebtoken::decode_header(token).unwrap();
    assert_eq!(header.typ.as_deref(), Some(STATE_TYP));
    // S-8: a state token names no JWKS key.
    assert_eq!(
        header.kid, None,
        "the {ceremony} state token must carry no kid"
    );
}

/// N10 variant (b): `start_authentication` (`sub` = the user, obtainable with
/// the password factor alone).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n10_a_second_factor_state_token_is_not_an_access_token() {
    let w = world().await;
    let (_, token) = start(&w).await;
    assert_not_an_access_token(&token, "second-factor");
}

/// N10 variant (a): `start_discoverable_authentication` (public route,
/// `sub` = the nil UUID).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n10_a_discoverable_state_token_is_not_an_access_token() {
    let w = world().await;
    let (_, token) = w
        .webauthn
        .start_discoverable_authentication(w.tenant_id, w.org_id)
        .await
        .unwrap();
    assert_not_an_access_token(&token, "discoverable");
}

/// The claims of a genuine ceremony state token — `purpose`, encrypted
/// `state` and all — re-signed with the deployment key under the header an
/// access token carries (`typ: at+jwt` and the JWKS `kid`). Only the header
/// differs from the token the ceremony issued, so only a `typ` check can tell
/// them apart.
fn resigned_as_access_token(state_token: &str) -> String {
    let payload = state_token.split('.').nth(1).expect("a compact JWS");
    let claims: serde_json::Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap();
    assert!(claims.get("purpose").is_some() && claims.get("state").is_some());
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::EdDSA);
    header.typ = Some(axiam_auth::token::TYP_ACCESS_TOKEN.into());
    header.kid = axiam_auth::token::ed25519_jwk_kid(TEST_PUBLIC_KEY);
    jsonwebtoken::encode(
        &header,
        &claims,
        &jsonwebtoken::EncodingKey::from_ed_pem(TEST_PRIVATE_KEY.as_bytes()).unwrap(),
    )
    .unwrap()
}

/// The other direction: a token typed `at+jwt` is refused where a ceremony
/// state token is expected, by both finish entry points, even when its claims
/// are a genuine state token's. The untouched token then still finishes, so
/// the refusal was the header's doing and spent nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_access_token_is_not_a_ceremony_state_token() {
    let w = world().await;

    // Second factor.
    let (challenge, state_token) = start(&w).await;
    let assertion = w.authenticator.assert(&challenge, 1, w.user_id);
    let forged = resigned_as_access_token(&state_token);
    let refused = w
        .webauthn
        .finish_authentication(w.tenant_id, &forged, &assertion)
        .await;
    assert!(
        refused.is_err(),
        "an at+jwt token with state claims finished the second-factor ceremony: {refused:?}"
    );
    assert!(finish(&w, &state_token, &assertion).await);

    // Usernameless.
    let (rcr, state_token) = w
        .webauthn
        .start_discoverable_authentication(w.tenant_id, w.org_id)
        .await
        .unwrap();
    let challenge = serde_json::to_value(&rcr).unwrap()["publicKey"]["challenge"]
        .as_str()
        .unwrap()
        .to_owned();
    let assertion = w.authenticator.assert(&challenge, 2, w.user_id);
    let forged = resigned_as_access_token(&state_token);
    let refused = w
        .webauthn
        .finish_discoverable_authentication(w.tenant_id, &forged, &assertion)
        .await;
    assert!(
        refused.is_err(),
        "an at+jwt token with state claims finished the usernameless ceremony: {refused:?}"
    );
    assert_eq!(
        w.webauthn
            .finish_discoverable_authentication(w.tenant_id, &state_token, &assertion)
            .await
            .unwrap(),
        (w.user_id, w.org_id, WebauthnCredentialType::SecurityKey)
    );
    assert_eq!(
        sessions(&w).await,
        1,
        "only the genuine second-factor finish"
    );
}

// ---------------------------------------------------------------------
// SR2-1 — the second-factor finish honours the credential epoch.
// ---------------------------------------------------------------------

/// The finish exactly as `POST /auth/webauthn/authenticate/finish` runs it,
/// keeping the error.
async fn finish_like_the_handler(
    w: &World,
    state_token: &str,
    assertion: &PublicKeyCredential,
) -> axiam_core::error::AxiamResult<(Uuid, Uuid)> {
    w.auth
        .finish_webauthn_authentication(&w.webauthn, w.tenant_id, state_token, assertion)
        .await
        .map(|(user_id, org_id, _version, _kind)| (user_id, org_id))
}

/// A password reset, as the reset handler writes it: a new hash.
async fn reset_the_password(w: &World) {
    SurrealUserRepository::new(w.db.clone())
        .update(
            w.tenant_id,
            w.user_id,
            axiam_core::models::user::UpdateUser {
                password_hash: Some(
                    axiam_auth::password::hash_password(
                        &axiam_test_support::other_password(),
                        None,
                    )
                    .unwrap(),
                ),
                ..Default::default()
            },
        )
        .await
        .unwrap();
}

/// SR2-1: a ceremony started before a password reset cannot finish after it.
/// The refusal is the answer an invalid state token gets.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sr2_1_a_ceremony_started_before_a_reset_cannot_finish_after_it() {
    let w = world().await;
    let (challenge, state_token) = start(&w).await;
    reset_the_password(&w).await;

    let assertion = w.authenticator.assert(&challenge, 1, w.user_id);
    let err = finish_like_the_handler(&w, &state_token, &assertion)
        .await
        .expect_err("a ceremony that predates the reset must not finish");
    assert!(
        matches!(
            &err,
            axiam_core::error::AxiamError::AuthenticationFailed { reason }
                if *reason == axiam_auth::error::AuthError::WebauthnStateInvalid.to_string()
        ),
        "expected the invalid-state-token answer, got {err:?}"
    );
    assert_eq!(sessions(&w).await, 0, "no session was opened");
    assert_eq!(
        stored_sign_count(&w).await.unwrap_or(0),
        0,
        "the refusal happened before the assertion was accepted"
    );
}

/// SR3-1: a ceremony descending from an MFA challenge built from the
/// credential a reset replaced cannot finish, even though the challenge's issue
/// time is after the epoch: the state token carries the challenge's credential
/// version, and the user's has moved on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sr3_1_a_ceremony_from_a_challenge_of_the_replaced_credential_cannot_finish() {
    let w = world().await;
    // The credential version the challenge was built under (a user nobody has
    // changed: 0), then the reset moves it, and the epoch is put before the
    // challenge's issue time, as the race leaves it.
    reset_the_password(&w).await;
    w.db.query("UPDATE type::record('user', $id) SET credential_changed_at = time::now() - 1h")
        .bind(("id", w.user_id.to_string()))
        .await
        .unwrap()
        .check()
        .unwrap();
    let (rcr, state_token) = w
        .webauthn
        .start_authentication_for_challenge(
            w.tenant_id,
            w.org_id,
            w.user_id,
            WebauthnUserVerification::Required,
            Some(chrono::Utc::now()),
            Some(0),
        )
        .await
        .unwrap();
    let challenge = serde_json::to_value(&rcr).unwrap()["publicKey"]["challenge"]
        .as_str()
        .unwrap()
        .to_owned();
    let assertion = w.authenticator.assert(&challenge, 1, w.user_id);
    let err = finish_like_the_handler(&w, &state_token, &assertion)
        .await
        .expect_err("a ceremony of the replaced credential must not finish");
    assert!(
        matches!(
            &err,
            axiam_core::error::AxiamError::AuthenticationFailed { reason }
                if *reason == axiam_auth::error::AuthError::WebauthnStateInvalid.to_string()
        ),
        "expected the invalid-state-token answer, got {err:?}"
    );
    assert_eq!(sessions(&w).await, 0, "no session was opened");

    // Control: the same ceremony under the user's current version finishes.
    let (rcr, state_token) = w
        .webauthn
        .start_authentication_for_challenge(
            w.tenant_id,
            w.org_id,
            w.user_id,
            WebauthnUserVerification::Required,
            Some(chrono::Utc::now()),
            Some(1),
        )
        .await
        .unwrap();
    let challenge = serde_json::to_value(&rcr).unwrap()["publicKey"]["challenge"]
        .as_str()
        .unwrap()
        .to_owned();
    let assertion = w.authenticator.assert(&challenge, 1, w.user_id);
    finish_like_the_handler(&w, &state_token, &assertion)
        .await
        .expect("a ceremony under the current credential version finishes");
}

/// SR2-1 control: with no reset in between, the same ceremony finishes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sr2_1_control_a_ceremony_with_no_reset_still_finishes() {
    let w = world().await;
    let (challenge, state_token) = start(&w).await;
    let assertion = w.authenticator.assert(&challenge, 1, w.user_id);
    finish_like_the_handler(&w, &state_token, &assertion)
        .await
        .expect("no credential change: the ceremony finishes");
}

/// SR2-1 control: a ceremony started *after* the reset finishes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sr2_1_control_a_ceremony_started_after_a_reset_finishes() {
    let w = world().await;
    reset_the_password(&w).await;
    let (challenge, state_token) = start(&w).await;
    let assertion = w.authenticator.assert(&challenge, 1, w.user_id);
    finish_like_the_handler(&w, &state_token, &assertion)
        .await
        .expect("started after the reset: the ceremony finishes");
}

/// SA-06 (N7, QR11-2 / QR12-1): `complete_webauthn_second_factor` — the call
/// `POST /auth/webauthn/authenticate/finish` makes — carries the version the
/// ceremony was checked under into the session write. The password is replaced
/// right after the finish's own read of the user (in the user repository), so a
/// path that re-read the user before the session write would see the new
/// version, pass it, and open a session; this must not. A ceremony started
/// after the reset finishes and opens one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn qr11_2_webauthn_second_factor_refuses_a_credential_change_after_the_finish() {
    let w = world().await;
    let (challenge, state_token) = start(&w).await;
    let assertion = w.authenticator.assert(&challenge, 1, w.user_id);

    let armed = Arc::new(AtomicBool::new(false));
    let raced: AuthService<_, _, _, _> = AuthService::new(
        read_then_bump_support::ReadThenBumpUserRepo {
            inner: SurrealUserRepository::new(w.db.clone()),
            armed: armed.clone(),
            fail_pending_clear: false,
        },
        SurrealSessionRepository::new(w.db.clone()),
        SurrealFederationLinkRepository::new(w.db.clone()),
        SurrealRefreshTokenRepository::new(w.db.clone()),
        config(),
        Arc::new(tokio::sync::Semaphore::new(4)),
    );
    armed.store(true, Ordering::SeqCst);

    let err = raced
        .complete_webauthn_second_factor(
            &w.webauthn,
            w.tenant_id,
            &state_token,
            &assertion,
            AuthenticationEvidence::now(vec![Amr::Pwd, Amr::Hwk, Amr::Mfa]),
            None,
            None,
        )
        .await
        .expect_err("a sign-in checked under the replaced credential must not mint a session");
    assert!(
        matches!(
            &err,
            axiam_core::error::AxiamError::AuthenticationFailed { reason }
                if reason == "invalid credentials"
        ),
        "answered exactly like a wrong password, got {err:?}"
    );
    assert!(
        !armed.load(Ordering::SeqCst),
        "the race must have been exercised"
    );
    assert_eq!(sessions(&w).await, 0, "no session was opened");

    // Control: a ceremony started after the reset finishes and opens one.
    let (challenge, state_token) = start(&w).await;
    assert!(
        finish(
            &w,
            &state_token,
            &w.authenticator.assert(&challenge, 2, w.user_id)
        )
        .await
    );
    assert_eq!(sessions(&w).await, 1);
}

// ---------------------------------------------------------------------------
// SA-13 (N16, D-3): the WebAuthn door refuses a suspended tenant
// ---------------------------------------------------------------------------

/// Suspend or reactivate the world's tenant.
async fn set_tenant_status(w: &World, status: axiam_core::models::tenant::TenantStatus) {
    use axiam_core::models::tenant::UpdateTenant;
    SurrealTenantRepository::new(w.db.clone())
        .update(
            w.tenant_id,
            UpdateTenant {
                status: Some(status),
                ..Default::default()
            },
        )
        .await
        .unwrap();
}

/// The service as the composition root builds it: with the tenant check.
fn gated(w: &World) -> Auth {
    w.auth
        .clone()
        .with_tenant_admission(Arc::new(SurrealTenantRepository::new(w.db.clone())))
}

/// Both WebAuthn sign-ins — the second factor (`/auth/webauthn/authenticate/
/// finish`, `complete_webauthn_second_factor`) and the passkey-first
/// discoverable one (`finish_discoverable_authentication`, then the session the
/// handler mints) — are refused `TenantSuspended` with a valid assertion, and
/// write no session; un-suspending restores them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_webauthn_sign_in_to_a_suspended_tenant_is_refused() {
    use axiam_core::error::AxiamError;
    use axiam_core::models::tenant::TenantStatus;

    let w = world().await;
    let auth = gated(&w);
    set_tenant_status(&w, TenantStatus::Suspended).await;

    // Second factor.
    let (challenge, token) = start(&w).await;
    let assertion = w.authenticator.assert(&challenge, 1, w.user_id);
    let refused = auth
        .complete_webauthn_second_factor(
            &w.webauthn,
            w.tenant_id,
            &token,
            &assertion,
            AuthenticationEvidence::now(vec![Amr::Pwd, Amr::Hwk, Amr::Mfa]),
            None,
            None,
        )
        .await
        .expect_err("second factor for a suspended tenant");
    assert!(
        matches!(refused, AxiamError::TenantSuspended),
        "{refused:?}"
    );

    // Discoverable (passkey-first): the ceremony verifies, the session does not.
    let (rcr, token) = w
        .webauthn
        .start_discoverable_authentication(w.tenant_id, w.org_id)
        .await
        .unwrap();
    let challenge = serde_json::to_value(&rcr).unwrap()["publicKey"]["challenge"]
        .as_str()
        .unwrap()
        .to_owned();
    let assertion = w.authenticator.assert(&challenge, 2, w.user_id);
    let (user_id, org_id, _kind) = w
        .webauthn
        .finish_discoverable_authentication(w.tenant_id, &token, &assertion)
        .await
        .unwrap();
    let refused = auth
        .create_session_and_tokens(
            user_id,
            w.tenant_id,
            org_id,
            None,
            None,
            AuthenticationEvidence::now(vec![Amr::Hwk]),
            None,
        )
        .await
        .expect_err("discoverable sign-in for a suspended tenant");
    assert!(
        matches!(refused, AxiamError::TenantSuspended),
        "{refused:?}"
    );
    assert_eq!(sessions(&w).await, 0, "no session was written");

    set_tenant_status(&w, TenantStatus::Active).await;
    let (challenge, token) = start(&w).await;
    let assertion = w.authenticator.assert(&challenge, 3, w.user_id);
    assert!(
        auth.complete_webauthn_second_factor(
            &w.webauthn,
            w.tenant_id,
            &token,
            &assertion,
            AuthenticationEvidence::now(vec![Amr::Pwd, Amr::Hwk, Amr::Mfa]),
            None,
            None,
        )
        .await
        .is_ok(),
        "un-suspending restores WebAuthn sign-in"
    );
    assert_eq!(sessions(&w).await, 1);
}

// ---------------------------------------------------------------------------
// SA-43 (h08-authn-recovery): the username-bound second factor asks whether the
// account may still sign in, as the discoverable path and `verify_mfa` do
// ---------------------------------------------------------------------------

/// Set the world's user's status or lockout, as an administrator (or the
/// lockout path) would between the password step and the assertion.
async fn sa43_update_user(w: &World, input: axiam_core::models::user::UpdateUser) {
    SurrealUserRepository::new(w.db.clone())
        .update(w.tenant_id, w.user_id, input)
        .await
        .unwrap();
}

/// An account deactivated after the password step (between the MFA challenge
/// and the WebAuthn assertion) gets no session from a valid assertion.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sa43_a_deactivated_account_gets_no_session_from_the_second_factor() {
    use axiam_core::models::user::{UpdateUser, UserStatus};

    let w = world().await;
    let (challenge, token) = start(&w).await;
    sa43_update_user(
        &w,
        UpdateUser {
            status: Some(UserStatus::Inactive),
            ..Default::default()
        },
    )
    .await;
    let assertion = w.authenticator.assert(&challenge, 1, w.user_id);
    assert!(
        !finish(&w, &token, &assertion).await,
        "a deactivated account is refused at the second factor"
    );
    assert_eq!(sessions(&w).await, 0, "no session was written");
}

/// The same for an account serving a lockout.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sa43_a_locked_account_gets_no_session_from_the_second_factor() {
    use axiam_core::models::user::UpdateUser;

    let w = world().await;
    let (challenge, token) = start(&w).await;
    sa43_update_user(
        &w,
        UpdateUser {
            locked_until: Some(Some(chrono::Utc::now() + chrono::Duration::minutes(10))),
            ..Default::default()
        },
    )
    .await;
    let assertion = w.authenticator.assert(&challenge, 1, w.user_id);
    assert!(
        !finish(&w, &token, &assertion).await,
        "a locked account is refused at the second factor"
    );
    assert_eq!(sessions(&w).await, 0, "no session was written");
}

/// SA-43 (owner decision 2026-11-24): a completed WebAuthn second factor
/// resets the failed-attempt counter, as the password step no longer does for
/// an account with MFA on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sa43_a_webauthn_second_factor_resets_the_counter() {
    use axiam_core::models::user::UpdateUser;

    let w = world().await;
    sa43_update_user(
        &w,
        UpdateUser {
            failed_login_attempts: Some(3),
            ..Default::default()
        },
    )
    .await;
    let (challenge, token) = start(&w).await;
    let assertion = w.authenticator.assert(&challenge, 1, w.user_id);
    assert!(
        finish(&w, &token, &assertion).await,
        "the second factor signs in"
    );
    let user = SurrealUserRepository::new(w.db.clone())
        .get_by_id(w.tenant_id, w.user_id)
        .await
        .unwrap();
    assert_eq!(user.failed_login_attempts, 0);
}

// ---------------------------------------------------------------------------
// #1105: the stored form of passkeys and TOTP secrets
// ---------------------------------------------------------------------------
//
// Here because this file has a real passkey to sign in with, and a passkey is
// rewritten at every sign-in.

fn formatted(at_rest_format: AtRestFormat) -> AuthConfig {
    AuthConfig {
        at_rest_format,
        ..config()
    }
}

/// `config` after the MFA key was changed, with the replaced one as previous.
fn with_new_key(config: AuthConfig) -> AuthConfig {
    AuthConfig {
        mfa_encryption_key: Some(release_1_8::random_key()),
        mfa_encryption_key_previous: config.mfa_encryption_key,
        ..config
    }
}

impl World {
    /// The same deployment, restarted with another configuration.
    fn restart(&mut self, config: AuthConfig) {
        (self.webauthn, self.auth) = services(&self.db, config);
    }

    async fn sign_in(&self, counter: u32) -> bool {
        let started = self
            .webauthn
            .start_authentication(
                self.tenant_id,
                self.org_id,
                self.user_id,
                WebauthnUserVerification::Required,
            )
            .await;
        let Ok((rcr, token)) = started else {
            return false;
        };
        let challenge = serde_json::to_value(&rcr).unwrap()["publicKey"]["challenge"]
            .as_str()
            .unwrap()
            .to_owned();
        let assertion = self.authenticator.assert(&challenge, counter, self.user_id);
        finish(self, &token, &assertion).await
    }

    async fn stored_passkey(&self) -> String {
        self.column("webauthn_credential", "passkey_json", self.user_id)
            .await
            .unwrap()
    }

    /// `field` of the row of `table` that belongs to `user`.
    async fn column(&self, table: &str, field: &str, user: Uuid) -> Option<String> {
        let key = if table == "user" {
            "meta::id(id)"
        } else {
            "user_id"
        };
        let values: Vec<Option<String>> = self
            .db
            .query(format!(
                "SELECT VALUE {field} FROM type::table($table) WHERE {key} = $user"
            ))
            .bind(("table", table.to_owned()))
            .bind(("user", user.to_string()))
            .await
            .unwrap()
            .take(0)
            .unwrap();
        values.into_iter().next().flatten()
    }
}

/// The upgrade, the switch to the envelope and a key change, one after the other,
/// with one passkey. By default 1.8 can read what a sign-in stores: until every
/// replica is upgraded, one of 1.8 must still accept the passkey.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_passkey_works_through_the_upgrade_the_envelope_and_a_key_change() {
    let mut w = world().await;
    let read_by_1_8 = |stored: &str| release_1_8::decrypt_text(&mfa_key(), stored).is_ok();
    let before = w.stored_passkey().await;
    assert!(read_by_1_8(&before));

    assert!(w.sign_in(1).await);
    let stored = w.stored_passkey().await;
    assert_ne!(stored, before, "a sign-in stores the passkey again");
    assert!(read_by_1_8(&stored));

    w.restart(formatted(AtRestFormat::EnvelopeOnly));
    assert!(!w.sign_in(2).await, "a legacy value is refused");

    w.restart(formatted(AtRestFormat::Envelope));
    assert!(w.sign_in(2).await);
    let stored = w.stored_passkey().await;
    assert!(stored.starts_with("axe1:"));

    w.restart(formatted(AtRestFormat::EnvelopeOnly));
    assert!(w.sign_in(3).await);

    let changed = with_new_key(formatted(AtRestFormat::Envelope));
    let kid = changed.mfa_keyring().unwrap().current_kid().to_owned();
    w.restart(changed.clone());
    assert!(w.sign_in(4).await, "the previous key opens the passkey");
    let stored = w.stored_passkey().await;
    assert!(
        stored.starts_with(&format!("axe1:{kid}:")),
        "and the new one seals it"
    );

    // Back to the form of 1.8, under the new key.
    w.restart(AuthConfig {
        at_rest_format: AtRestFormat::Compat18,
        ..changed.clone()
    });
    assert!(w.sign_in(5).await);
    let stored = w.stored_passkey().await;
    let new_key = changed.mfa_encryption_key.unwrap();
    assert!(release_1_8::decrypt_text(&new_key, &stored).is_ok());
}

/// A key change without the envelope: the previous key opens legacy values too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_passkey_of_1_8_survives_a_key_change() {
    let mut w = world().await;
    let changed = with_new_key(config());
    w.restart(AuthConfig {
        mfa_encryption_key_previous: None,
        ..changed.clone()
    });
    assert!(!w.sign_in(1).await);
    w.restart(changed);
    assert!(w.sign_in(1).await);
}

/// Both forms of a passkey that does not open: the envelope of another user, put
/// into this one's row, and a value of another key. The owner is refused, and
/// the log says which row and why, without a value.
#[tokio::test]
async fn a_passkey_that_does_not_open_is_refused_and_logged() {
    // Global, not `set_default`: tracing caches for the whole process whether a
    // callsite is enabled. A test on a thread without a subscriber that got to
    // this warning first would switch it off here too.
    let log = Log::default();
    tracing::subscriber::set_global_default(log.clone())
        .expect("no other test of this binary installs a subscriber");
    let w = world_with(formatted(AtRestFormat::Envelope)).await;
    let credential_id = URL_SAFE_NO_PAD.encode(&w.authenticator.cred_id);
    let ring = formatted(AtRestFormat::Envelope).mfa_keyring().unwrap();
    let plaintext = w.authenticator.passkey_json();
    let moved = ring
        .seal_text(
            &Location::passkey(w.tenant_id, Uuid::new_v4(), &credential_id),
            plaintext.as_bytes(),
        )
        .unwrap();
    let other_key = with_new_key(config())
        .mfa_keyring()
        .unwrap()
        .seal_text(
            &Location::passkey(w.tenant_id, w.user_id, &credential_id),
            plaintext.as_bytes(),
        )
        .unwrap();

    for value in [moved, other_key] {
        w.db.query("UPDATE webauthn_credential SET passkey_json = $value")
            .bind(("value", value.clone()))
            .await
            .unwrap()
            .check()
            .unwrap();
        let before = log.lines().len();
        assert!(!w.sign_in(1).await);

        // The other tests of this binary log here too: only this user's lines.
        let lines = log.lines().split_off(before);
        let line = lines
            .iter()
            .filter(|line| line.contains(&w.user_id.to_string()))
            .find(|line| line.contains("a stored passkey cannot be decrypted"))
            .expect("the passkey is not left out silently");
        assert!(line.starts_with("WARN"));
        assert!(line.contains(ring.current_kid()));
        let content = value.rsplit(':').next().unwrap();
        assert!(!line.contains(content), "the log shows the stored value");
    }
}

/// Every event as one line: level, then fields.
#[derive(Clone, Default)]
struct Log(Arc<std::sync::Mutex<Vec<String>>>);

impl Log {
    fn lines(&self) -> Vec<String> {
        self.0.lock().unwrap().clone()
    }
}

impl tracing::Subscriber for Log {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        metadata.target().starts_with("axiam_auth")
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        struct Fields<'a>(&'a mut String);
        impl tracing::field::Visit for Fields<'_> {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                use std::fmt::Write;
                write!(self.0, " {field}={value:?}").unwrap();
            }
        }
        let mut line = event.metadata().level().to_string();
        event.record(&mut Fields(&mut line));
        self.0.lock().unwrap().push(line);
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

fn totp_code(secret_base32: &str) -> String {
    let secret = totp_rs::Secret::try_from_base32(secret_base32).unwrap();
    totp_rs::Builder::new()
        .with_algorithm(totp_rs::Algorithm::SHA1)
        .with_digits(6)
        .with_skew(1)
        .with_step_duration(30)
        .with_secret(secret.as_bytes().to_vec())
        .with_issuer(Some("AXIAM"))
        .with_account_name("holder@example.com")
        .build()
        .unwrap()
        .generate_current()
        .to_string()
}

/// Confirming copies the ciphertext from the pending column to the confirmed one
/// inside the database, so what was sealed for the first must open from the
/// second; and what belongs to one user must not open for another.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_totp_secret_opens_after_its_confirmation_and_for_its_user_only() {
    let ring = |config: &AuthConfig| config.mfa_keyring().unwrap();
    for format in [AtRestFormat::Compat18, AtRestFormat::Envelope] {
        let config = formatted(format);
        let mut w = world_with(config.clone()).await;
        let at = Location::mfa_secret(w.tenant_id, w.user_id);
        let enrolment = w.auth.enroll_mfa(w.tenant_id, w.user_id).await.unwrap();
        let pending = w
            .column("user", "mfa_pending_secret", w.user_id)
            .await
            .unwrap();

        // The key is changed between the two steps of the enrolment.
        let changed = with_new_key(config.clone());
        w.restart(changed.clone());
        w.auth
            .confirm_mfa(w.tenant_id, w.user_id, &totp_code(&enrolment.secret_base32))
            .await
            .unwrap();
        let confirmed = w.column("user", "mfa_secret", w.user_id).await.unwrap();
        assert!(confirmed == pending);
        let opened = ring(&changed).open(&at, confirmed.as_str()).unwrap();
        let shown = totp_rs::Secret::try_from_base32(&enrolment.secret_base32).unwrap();
        assert!(opened.as_slice() == shown.as_bytes());

        let theirs = Location::mfa_secret(w.tenant_id, Uuid::new_v4());
        let elsewhere = ring(&changed).open(&theirs, confirmed.as_str());
        match format {
            // What 1.8 stores is bound to nothing: the reason for the envelope.
            AtRestFormat::Compat18 => {
                assert!(release_1_8::decrypt_text(&mfa_key(), &confirmed).is_ok());
                assert!(elsewhere.is_ok());
            }
            _ => {
                assert!(confirmed.starts_with("axe1:"));
                assert!(elsewhere.is_err());
            }
        }
    }
}

// #1106: the algorithm column

/// Forget the recorded algorithm, as a row written by 1.8 has none.
async fn forget_algorithm(w: &World) {
    w.db.query("UPDATE webauthn_credential SET algorithm = NONE")
        .await
        .unwrap()
        .check()
        .unwrap();
}

async fn algorithm(w: &World) -> Option<String> {
    w.column("webauthn_credential", "algorithm", w.user_id)
        .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_backfill_reads_both_forms_and_the_previous_key_once() {
    for format in [AtRestFormat::Compat18, AtRestFormat::Envelope] {
        let mut w = world_with(formatted(format)).await;
        assert_eq!(algorithm(&w).await, None);
        let sealed = w.stored_passkey().await;

        w.restart(with_new_key(formatted(format)));
        let done = w.webauthn.backfill_algorithms(1, || false).await.unwrap();
        assert_eq!((done.filled, done.skipped), (1, 0));
        assert_eq!(algorithm(&w).await.as_deref(), Some("ES256"));
        assert_eq!(
            w.stored_passkey().await,
            sealed,
            "the passkey is not rewritten"
        );

        let again = w.webauthn.backfill_algorithms(1, || false).await.unwrap();
        assert_eq!((again.filled, again.skipped), (0, 0), "nothing is left");
        // A sign-in stores the passkey again and leaves the column.
        assert!(w.sign_in(1).await);
        assert_eq!(algorithm(&w).await.as_deref(), Some("ES256"));
    }
}

/// A passkey that does not open is passed over once per run, and the run ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_backfill_passes_over_a_passkey_that_does_not_open() {
    let mut w = world().await;
    let repo = SurrealWebauthnCredentialRepository::new(w.db.clone());
    for _ in 0..3 {
        repo.create(CreateWebauthnCredential {
            tenant_id: w.tenant_id,
            user_id: Uuid::new_v4(),
            credential_id: Uuid::new_v4().to_string(),
            name: "broken".into(),
            credential_type: WebauthnCredentialType::Passkey,
            passkey_json: "not-a-sealed-value".into(),
            aaguid: None,
            attestation_format: None,
            attested: false,
            authenticator_name: None,
            algorithm: None,
        })
        .await
        .unwrap();
    }

    let stopped = w.webauthn.backfill_algorithms(2, || true).await.unwrap();
    assert_eq!((stopped.filled, stopped.skipped), (0, 0), "told to stop");

    for _ in 0..2 {
        let done = w.webauthn.backfill_algorithms(2, || false).await.unwrap();
        assert_eq!(done.skipped, 3);
    }
    assert_eq!(algorithm(&w).await.as_deref(), Some("ES256"));

    // Without the key there is nothing it can read.
    forget_algorithm(&w).await;
    w.restart(AuthConfig {
        mfa_encryption_key: None,
        ..config()
    });
    let done = w.webauthn.backfill_algorithms(2, || false).await.unwrap();
    assert_eq!((done.filled, done.skipped), (0, 0));
}

/// Rows that cannot be decoded are passed over and counted, wherever they sort
/// and even when they fill a page: the passkeys after them are still reached.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_backfill_passes_over_rows_it_cannot_decode() {
    let w = world().await;
    forget_algorithm(&w).await;
    let columns = "tenant_id = $tenant, credential_id = rand::uuid::v4().to_string(), \
                   credential_type = 'Passkey', passkey_json = 'x', name = 'a'";
    w.db.query(format!(
        "DEFINE FIELD OVERWRITE name ON TABLE webauthn_credential TYPE option<string>; \
         CREATE webauthn_credential:7 SET user_id = $user, {columns}; \
         CREATE type::record('webauthn_credential', '0') SET user_id = $user, {columns}; \
         CREATE type::record('webauthn_credential', 'zzz') SET user_id = $user, {columns}; \
         CREATE type::record('webauthn_credential', $first) SET user_id = 'nobody', {columns}; \
         CREATE type::record('webauthn_credential', $last) SET user_id = $user, {columns}, \
             name = NONE;",
    ))
    .bind(("tenant", w.tenant_id.to_string()))
    .bind(("user", Uuid::new_v4().to_string()))
    .bind(("first", Uuid::nil().to_string()))
    .bind(("last", Uuid::max().to_string()))
    .await
    .unwrap()
    .check()
    .unwrap();

    let done = w.webauthn.backfill_algorithms(1, || false).await.unwrap();
    assert_eq!((done.filled, done.skipped), (1, 5));
    assert_eq!(algorithm(&w).await.as_deref(), Some("ES256"));

    // The next start: nothing left but those.
    let done = w.webauthn.backfill_algorithms(2, || false).await.unwrap();
    assert_eq!((done.filled, done.skipped), (0, 5));
}
