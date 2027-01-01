//! TA-34: formatting a model that carries a secret shows none of it.

use std::fmt::Debug;

use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::models::federation::{CreateFederationConfig, UpdateFederationConfig};
use crate::models::oauth2_client::PushedAuthParams;
use crate::models::user::{CreateUser, UpdateUser};

const SECRET: &str = "S3CR3T";
const ID: &str = "00000000-0000-0000-0000-000000000000";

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
fn input_models() {
    parsed::<CreateUser>(
        json!({"tenant_id": ID, "username": "u", "email": "e", "password": SECRET}),
    );
    silent(&UpdateUser {
        password_hash: Some(SECRET.into()),
        mfa_secret: Some(Some(SECRET.into())),
        ..Default::default()
    });
    parsed::<CreateFederationConfig>(json!({"tenant_id": ID, "provider": "p",
        "protocol": "OidcConnect", "client_id": "c", "client_secret": SECRET}));
    parsed::<UpdateFederationConfig>(json!({"client_secret": SECRET}));
    silent(&PushedAuthParams {
        id_token_hint: Some(SECRET.into()),
        ..Default::default()
    });
}
