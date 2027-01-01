//! TA-34: formatting a request message shows none of the secrets it holds.

use std::fmt::Debug;

use crate::proto::{IntrospectTokenRequest, ValidateCredentialsRequest, ValidateTokenRequest};

const SECRET: &str = "S3CR3T";

fn silent<T: Debug>(value: &T) {
    let text = format!("{value:?}");
    assert!(
        !text.contains(SECRET),
        "{} prints a secret",
        std::any::type_name::<T>()
    );
}

#[test]
fn request_messages() {
    silent(&ValidateCredentialsRequest {
        password: SECRET.into(),
        ..Default::default()
    });
    silent(&ValidateTokenRequest {
        access_token: SECRET.into(),
    });
    silent(&IntrospectTokenRequest {
        access_token: SECRET.into(),
    });
}
