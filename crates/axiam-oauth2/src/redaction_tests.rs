//! TA-34: formatting a request or a token response shows none of the secrets
//! it holds.

use std::fmt::Debug;

use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::authn_params::AuthnRequestParams;
use crate::ciba::BackchannelAuthenticationRequest;
use crate::par::PushedRequest;
use crate::token::{
    IntrospectRequest, RevokeRequest, TokenRequest, TokenRequestContext, TokenResponse,
};
use crate::token_exchange::{TokenExchangeRequest, TokenExchangeResponse};

const SECRET: &str = "S3CR3T";

fn silent<T: Debug>(value: &T) {
    let text = format!("{value:?}");
    assert!(
        !text.contains(SECRET),
        "{} prints a secret",
        std::any::type_name::<T>()
    );
}

fn parsed<T: DeserializeOwned + Debug>(body: Value) {
    let value: T = serde_json::from_value(body)
        .unwrap_or_else(|e| panic!("{}: {e}", std::any::type_name::<T>()));
    silent(&value);
}

#[test]
fn requests_and_token_responses() {
    parsed::<TokenRequest>(
        json!({"grant_type": "g", "code": SECRET, "client_secret": SECRET,
        "code_verifier": SECRET, "refresh_token": SECRET, "device_code": SECRET,
        "subject_token": SECRET, "actor_token": SECRET, "ticket": SECRET,
        "claim_token": SECRET, "client_assertion": SECRET, "id_token": SECRET}),
    );
    parsed::<RevokeRequest>(
        json!({"token": SECRET, "client_secret": SECRET, "client_assertion": SECRET}),
    );
    parsed::<IntrospectRequest>(
        json!({"token": SECRET, "client_secret": SECRET, "client_assertion": SECRET}),
    );
    parsed::<TokenExchangeRequest>(
        json!({"subject_token": SECRET, "subject_token_type": "t", "actor_token": SECRET}),
    );
    parsed::<BackchannelAuthenticationRequest>(json!({"client_secret": SECRET,
        "client_assertion": SECRET, "client_notification_token": SECRET,
        "login_hint_token": SECRET, "id_token_hint": SECRET, "user_code": SECRET,
        "request": SECRET}));

    silent(&TokenRequestContext {
        client_assertion: Some(SECRET.into()),
        ..Default::default()
    });
    silent(&PushedRequest {
        id_token_hint: Some(SECRET.into()),
        ..Default::default()
    });
    let mut params = AuthnRequestParams::default();
    params.id_token_hint = Some(SECRET.into());
    silent(&params);
    silent(&TokenResponse {
        access_token: SECRET.into(),
        token_type: "Bearer".into(),
        expires_in: 1,
        refresh_token: Some(SECRET.into()),
        scope: None,
        id_token: Some(SECRET.into()),
    });
    silent(&TokenExchangeResponse {
        access_token: SECRET.into(),
        issued_token_type: "t".into(),
        token_type: "Bearer".into(),
        expires_in: 1,
        scope: None,
    });
}
