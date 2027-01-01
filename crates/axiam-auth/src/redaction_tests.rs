//! TA-34: formatting a sign-in input or output shows none of its secrets.

use std::fmt::Debug;

use uuid::Uuid;

use crate::service::{EnrollMfaOutput, LoginInput, RefreshInput, RefreshOutput, VerifyMfaInput};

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
fn sign_in_inputs_and_outputs() {
    silent(&LoginInput {
        tenant_id: Uuid::nil(),
        org_id: Uuid::nil(),
        username_or_email: "u".into(),
        password: SECRET.into(),
        ip_address: None,
        user_agent: None,
        mfa_policy: None,
        lockout_policy: None,
    });
    silent(&RefreshInput {
        tenant_id: Uuid::nil(),
        org_id: Uuid::nil(),
        raw_refresh_token: SECRET.into(),
        ip_address: None,
        user_agent: None,
    });
    silent(&RefreshOutput {
        access_token: SECRET.into(),
        refresh_token: SECRET.into(),
        session_id: Uuid::nil(),
        expires_in: 1,
        refresh_expires_in: 1,
    });
    silent(&EnrollMfaOutput {
        secret_base32: SECRET.into(),
        totp_uri: SECRET.into(),
    });
    silent(&VerifyMfaInput {
        challenge_token: SECRET.into(),
        totp_code: SECRET.into(),
        ip_address: None,
        user_agent: None,
        lockout_policy: None,
    });
}
