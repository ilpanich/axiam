//! TA-34: formatting a request model shows none of the secrets it holds.

use std::fmt::Debug;

use serde::de::DeserializeOwned;
use serde_json::{Value, json};

/// What every secret below contains.
const SECRET: &str = "S3CR3T";
const ID: &str = "00000000-0000-0000-0000-000000000000";

fn shows_none<T: DeserializeOwned + Debug>(body: Value) {
    assert!(body.to_string().contains(SECRET), "the case holds a secret");
    let parsed: T = serde_json::from_value(body)
        .unwrap_or_else(|e| panic!("{}: {e}", std::any::type_name::<T>()));
    let text = format!("{parsed:?}");
    assert!(
        !text.contains(SECRET),
        "{} prints a secret",
        std::any::type_name::<T>()
    );
}

#[test]
fn sign_in_and_account_requests() {
    use super::{auth, bootstrap, email_verification, gdpr, password_reset, users, webauthn};

    shows_none::<bootstrap::BootstrapRequest>(json!({"organization_name": "o", "email": "e",
        "username": "u", "password": SECRET, "setup_token": SECRET}));
    shows_none::<auth::LoginRequest>(json!({"username": "u", "password": SECRET}));
    shows_none::<auth::MfaVerifyRequest>(json!({"challenge_token": SECRET, "totp_code": SECRET}));
    shows_none::<auth::MfaSetupEnrollRequest>(json!({"setup_token": SECRET}));
    shows_none::<auth::MfaSetupConfirmRequest>(json!({"setup_token": SECRET, "totp_code": SECRET}));
    shows_none::<auth::ChangePasswordRequest>(
        json!({"current_password": SECRET, "new_password": SECRET}),
    );
    shows_none::<password_reset::ConfirmResetBody>(
        json!({"tenant_id": ID, "token": SECRET, "new_password": SECRET}),
    );
    shows_none::<password_reset::ResetContextQuery>(json!({"tenant_id": ID, "token": SECRET}));
    shows_none::<email_verification::VerifyEmailRequest>(json!({"tenant_id": ID, "token": SECRET}));
    shows_none::<gdpr::CancelQuery>(json!({"token": SECRET}));
    shows_none::<gdpr::DownloadPath>(json!({"token": SECRET}));
    shows_none::<users::CreateUserRequest>(
        json!({"username": "u", "email": "e", "password": SECRET}),
    );
    shows_none::<webauthn::SetupRegisterStartRequest>(json!({"setup_token": SECRET}));
    shows_none::<webauthn::SetupRegisterFinishRequest>(json!({"setup_token": SECRET,
        "state_token": SECRET, "credential_name": "n",
        "response": {"id": "AA", "rawId": "AA", "type": "public-key",
            "response": {"attestationObject": "AA", "clientDataJSON": "AA"}}}));
    shows_none::<webauthn::StartAuthenticationRequest>(json!({"challenge_token": SECRET}));
    shows_none::<webauthn::FinishAuthenticationRequest>(json!({"state_token": SECRET,
        "response": {"id": "AA", "rawId": "AA", "type": "public-key",
            "response": {"authenticatorData": "AA", "clientDataJSON": "AA", "signature": "AA"}}}));
}

#[test]
fn oauth2_and_federation_requests() {
    use super::{device, federation, federation_login, oauth2};

    shows_none::<oauth2::AuthorizeQuery>(json!({"client_id": "c", "id_token_hint": SECRET}));
    shows_none::<oauth2::PushedAuthorizationRequest>(json!({"client_id": "c",
        "response_type": "code", "redirect_uri": "r", "client_secret": SECRET,
        "client_assertion": SECRET, "id_token_hint": SECRET}));
    shows_none::<oauth2::EndSessionQuery>(json!({"tenant_id": ID, "id_token_hint": SECRET}));
    shows_none::<device::VerifyQuery>(json!({"user_code": SECRET}));
    shows_none::<device::DecideRequest>(json!({"user_code": SECRET, "approved": true}));
    shows_none::<federation::CreateFederationConfigRequest>(json!({"provider": "p",
        "protocol": "OidcConnect", "client_id": "c", "client_secret": SECRET}));
    shows_none::<federation::UpdateFederationConfigRequest>(json!({"client_secret": SECRET}));
    shows_none::<federation::OidcCallbackRequest>(json!({"config_id": ID, "code": SECRET,
        "redirect_uri": "r", "state": "s", "nonce": "n"}));
    shows_none::<federation::OidcPublicCallbackRequest>(json!({"state": "s", "code": SECRET}));
    shows_none::<federation_login::SsoHandoffRequest>(json!({"code": SECRET}));
    shows_none::<federation_login::OAuth2CallbackRequest>(json!({"state": "s", "code": SECRET}));
    shows_none::<federation_login::OidcFormCallbackForm>(json!({"state": "s", "code": SECRET}));
    #[cfg(feature = "saml")]
    {
        shows_none::<federation::SamlAcsRequest>(
            json!({"config_id": ID, "saml_response": SECRET, "acs_url": "u"}),
        );
        shows_none::<federation::SamlAcsPublicRequest>(
            json!({"saml_response_b64": SECRET, "relay_state": "s"}),
        );
        shows_none::<federation_login::SamlAcsForm>(json!({"SAMLResponse": SECRET}));
    }
}

#[test]
fn configuration_requests() {
    use super::{directory, webhooks};

    shows_none::<webhooks::CreateWebhookRequest>(
        json!({"url": "u", "events": [], "secret": SECRET}),
    );
    shows_none::<webhooks::UpdateWebhookRequest>(json!({"secret": SECRET}));
    // The bind secret is a `SecretString`, which redacts itself; held here so
    // that it stays one.
    shows_none::<directory::UpdateDirectoryConfig>(json!({"bind_secret": SECRET}));
}
