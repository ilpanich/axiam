//! TA-30: a change to how an account is signed into needs, on an account that
//! has a second factor, a proof of that factor; it is mailed to the account
//! and ends its other sessions.

#[macro_use]
#[path = "support/link_world.rs"]
mod link_world;
use link_world::*;

#[path = "support/live_session.rs"]
mod live_session;
use live_session::live_session;

#[path = "support/soft_passkey.rs"]
mod soft_passkey;
use soft_passkey::{RP_ID, RP_ORIGIN, SoftPasskey};

use axiam_core::models::settings::system_defaults;
use axiam_core::models::user::UserStatus;
use axiam_core::repository::{SettingsRepository, WebauthnCredentialRepository};
use axiam_db::{SurrealSettingsRepository, SurrealWebauthnCredentialRepository};

trait TestApp:
    actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse,
        Error = actix_web::Error,
    >
{
}
impl<T> TestApp for T where
    T: actix_web::dev::Service<
            actix_http::Request,
            Response = actix_web::dev::ServiceResponse,
            Error = actix_web::Error,
        >
{
}

const LINKS: &str = "/api/v1/users/me/federation-links";
const NOTICE: &str = "sign_in_factor_changed";

async fn factor_world() -> World {
    let mut w = world().await;
    w.auth.mfa_encryption_key = Some([42u8; 32]);
    w.auth.totp_issuer = "AXIAM-Test".into();
    w.auth.webauthn_rp_id = RP_ID.into();
    w.auth.webauthn_rp_origin = RP_ORIGIN.into();
    w.auth.webauthn_rp_name = "AXIAM-Test".into();
    SurrealSettingsRepository::new(w.db.clone())
        .set_org_settings(w.org_id, system_defaults())
        .await
        .unwrap();
    w
}

/// One signed-in account: its id and the token of its current session.
struct Person {
    id: Uuid,
    session: Uuid,
    token: String,
}

async fn signed_in(w: &World, id: Uuid) -> Person {
    let session = live_session(&w.db, w.tenant_id, id).await;
    let token = issue_access_token(
        id,
        w.tenant_id,
        w.org_id,
        &[],
        &w.auth,
        session.to_string(),
        axiam_auth::token::AUD_USER,
    )
    .unwrap();
    Person { id, session, token }
}

/// An `Active` account with a verified address.
async fn person(w: &World, name: &str) -> Person {
    let id = w.user(w.tenant_id, name, None).await;
    activate(w, id).await;
    signed_in(w, id).await
}

async fn activate(w: &World, id: Uuid) {
    SurrealUserRepository::new(w.db.clone())
        .update(
            w.tenant_id,
            id,
            UpdateUser {
                status: Some(UserStatus::Active),
                email_verified_at: Some(Some(chrono::Utc::now())),
                ..Default::default()
            },
        )
        .await
        .unwrap();
}

/// The code of `secret` at `offset` steps from now. Codes of one test take
/// increasing steps: the account takes each step once.
fn totp(secret: &str, offset: i64) -> String {
    let secret = totp_rs::Secret::try_from_base32(secret)
        .unwrap()
        .as_bytes()
        .to_vec();
    let totp = totp_rs::Builder::new()
        .with_algorithm(totp_rs::Algorithm::SHA1)
        .with_digits(6)
        .with_skew(1)
        .with_step_duration(30)
        .with_secret(secret)
        .with_issuer(Some("AXIAM-Test"))
        .with_account_name("x")
        .build()
        .unwrap();
    totp.generate(now_secs().saturating_add_signed(offset * 30))
        .to_string()
}

fn password_proof() -> Value {
    json!({ "current_password": fixture_password() })
}

fn with(mut body: Value, more: Value) -> Value {
    for (k, v) in more.as_object().unwrap() {
        body[k] = v.clone();
    }
    body
}

fn totp_proof(secret: &str, offset: i64) -> Value {
    json!({ "factor_proof": { "totp_code": totp(secret, offset) } })
}

async fn send(
    app: &impl TestApp,
    method: &str,
    uri: &str,
    who: &Person,
    body: Option<Value>,
) -> (u16, Value) {
    let (status, body, _) = call(app, req(method, uri, &who.token, "", body)).await;
    (status, body)
}

/// Stage a TOTP secret; nothing about the account changes yet.
async fn stage_totp(app: &impl TestApp, who: &Person) -> String {
    let (status, body) = send(app, "POST", "/api/v1/auth/mfa/enroll", who, None).await;
    assert_eq!(status, 200, "{body}");
    body["secret_base32"].as_str().unwrap().to_owned()
}

async fn confirm_totp(
    app: &impl TestApp,
    who: &Person,
    secret: &str,
    offset: i64,
    proof: Value,
) -> (u16, Value) {
    let body = with(json!({ "totp_code": totp(secret, offset) }), proof);
    send(app, "POST", "/api/v1/auth/mfa/confirm", who, Some(body)).await
}

/// Enrol the account's first factor, a TOTP authenticator, on the previous
/// step, so that the next two codes are free.
async fn with_totp(app: &impl TestApp, who: &Person) -> String {
    let secret = stage_totp(app, who).await;
    let (status, body) = confirm_totp(app, who, &secret, -1, password_proof()).await;
    assert_eq!(
        status, 200,
        "a first factor needs the password only: {body}"
    );
    secret
}

async fn register_passkey(
    app: &impl TestApp,
    who: &Person,
    key: &SoftPasskey,
    proof: Value,
) -> (u16, Value) {
    let uri = "/api/v1/auth/webauthn/register/start";
    let (status, started) = send(app, "POST", uri, who, None).await;
    assert_eq!(status, 200, "{started}");
    let body = with(
        json!({
            "state_token": started["state_token"],
            "credential_name": "key",
            "response": key.register(&started),
        }),
        proof,
    );
    let uri = "/api/v1/auth/webauthn/register/finish";
    send(app, "POST", uri, who, Some(body)).await
}

/// Run the step-up ceremony: the `factor_proof` of a passkey.
async fn passkey_proof(app: &impl TestApp, who: &Person, key: &SoftPasskey) -> Value {
    let uri = "/api/v1/auth/webauthn/step-up/start";
    let (status, started) = send(app, "POST", uri, who, None).await;
    assert_eq!(status, 200, "{started}");
    json!({ "factor_proof": {
        "state_token": started["state_token"],
        "response": key.assert(&started, who.id),
    } })
}

async fn user(w: &World, id: Uuid) -> axiam_core::models::user::User {
    SurrealUserRepository::new(w.db.clone())
        .get_by_id(w.tenant_id, id)
        .await
        .unwrap()
}

async fn passkeys(w: &World, id: Uuid) -> usize {
    SurrealWebauthnCredentialRepository::new(w.db.clone())
        .list_by_user(w.tenant_id, id)
        .await
        .unwrap()
        .len()
}

/// The ids of the account's sessions.
async fn sessions(w: &World, id: Uuid) -> Vec<String> {
    let mut res =
        w.db.query("SELECT VALUE meta::id(id) FROM session WHERE user_id = $user")
            .bind(("user", id.to_string()))
            .await
            .unwrap();
    res.take(0).unwrap()
}

/// What the mails about this account's factors say, oldest first.
fn notices(w: &World, id: Uuid) -> Vec<(String, String)> {
    w.mail
        .of_type(NOTICE)
        .into_iter()
        .filter(|m| m.user_id == id)
        .map(|m| {
            let of = |key: &str| m.template_context[key].as_str().unwrap().to_owned();
            (of("change"), of("changed_by"))
        })
        .collect()
}

#[track_caller]
fn assert_factor_asked(answer: &(u16, Value), case: &str) {
    assert_eq!(answer.0, 403, "{case}: {}", answer.1);
    assert_eq!(answer.1["error"], "step_up_required", "{case}");
    assert_eq!(answer.1["reason_code"], "second_factor", "{case}");
    assert!(
        answer.1["message"].as_str().is_some_and(|m| !m.is_empty()),
        "{case}: a sentence for the person"
    );
}

// ---------------------------------------------------------------------------
// N-017: the factor the account already has
// ---------------------------------------------------------------------------

#[actix_rt::test]
async fn a_session_and_the_password_do_not_replace_totp() {
    let w = factor_world().await;
    let app = app!(w);
    let alice = person(&w, "alice").await;
    let old = with_totp(&app, &alice).await;
    let before = user(&w, alice.id).await.mfa_secret;

    let new = stage_totp(&app, &alice).await;
    let answer = confirm_totp(&app, &alice, &new, 0, password_proof()).await;
    assert_factor_asked(&answer, "no factor proof");
    assert_eq!(user(&w, alice.id).await.mfa_secret, before, "kept");

    // A code of the new secret is no proof of the old one.
    let proof = with(password_proof(), totp_proof(&new, 0));
    let (status, body) = confirm_totp(&app, &alice, &new, 0, proof).await;
    assert_eq!(status, 401, "{body}");
    assert_eq!(user(&w, alice.id).await.mfa_secret, before, "kept");

    // Both codes of one step, as two apps on one desk show them.
    let proof = with(password_proof(), totp_proof(&old, 0));
    let (status, body) = confirm_totp(&app, &alice, &new, 0, proof).await;
    assert_eq!(status, 200, "{body}");
    assert_ne!(user(&w, alice.id).await.mfa_secret, before, "replaced");
}

#[actix_rt::test]
async fn a_mistyped_new_code_does_not_use_up_the_old_one() {
    let w = factor_world().await;
    let app = app!(w);
    let alice = person(&w, "alice").await;
    let old = with_totp(&app, &alice).await;
    let new = stage_totp(&app, &alice).await;

    let proof = with(password_proof(), totp_proof(&old, 0));
    let mistyped = with(json!({ "totp_code": totp(&old, 0) }), proof.clone());
    let uri = "/api/v1/auth/mfa/confirm";
    let (status, body) = send(&app, "POST", uri, &alice, Some(mistyped)).await;
    assert_eq!(status, 401, "{body}");
    let (status, body) = confirm_totp(&app, &alice, &new, 0, proof).await;
    assert_eq!(status, 200, "{body}");
}

#[actix_rt::test]
async fn a_passkey_is_added_and_a_factor_removed_only_with_the_factor() {
    let w = factor_world().await;
    let app = app!(w);
    let alice = person(&w, "alice").await;
    let secret = with_totp(&app, &alice).await;

    let key = SoftPasskey::new();
    let answer = register_passkey(&app, &alice, &key, password_proof()).await;
    assert_factor_asked(&answer, "adding a passkey");
    assert_eq!(passkeys(&w, alice.id).await, 0);
    let proof = with(password_proof(), totp_proof(&secret, 0));
    let (status, body) = register_passkey(&app, &alice, &key, proof.clone()).await;
    assert_eq!(status, 201, "{body}");
    // The code is spent.
    let (status, body) = register_passkey(&app, &alice, &SoftPasskey::new(), proof).await;
    assert_eq!(status, 401, "{body}");
    assert_eq!(passkeys(&w, alice.id).await, 1);

    let method = format!("/api/v1/users/{}/mfa-methods/totp", alice.id);
    let reset = format!("/api/v1/users/{}/reset-mfa", alice.id);
    for (verb, uri) in [("DELETE", &method), ("POST", &reset)] {
        let answer = send(&app, verb, uri, &alice, Some(password_proof())).await;
        assert_factor_asked(&answer, uri);
    }
    assert!(user(&w, alice.id).await.mfa_enabled);

    let proof = with(password_proof(), passkey_proof(&app, &alice, &key).await);
    let (status, body) = send(&app, "DELETE", &method, &alice, Some(proof)).await;
    assert_eq!(status, 204, "{body}");
    assert!(user(&w, alice.id).await.mfa_secret.is_none());
}

#[actix_rt::test]
async fn the_proof_of_a_passkey_is_the_accounts_own_and_works_once() {
    let w = factor_world().await;
    let app = app!(w);
    let alice = person(&w, "alice").await;
    let key = SoftPasskey::new();
    let (status, body) = register_passkey(&app, &alice, &key, password_proof()).await;
    assert_eq!(
        status, 201,
        "a first factor needs the password only: {body}"
    );
    let bob = person(&w, "bob").await;
    let bobs_key = SoftPasskey::new();
    register_passkey(&app, &bob, &bobs_key, password_proof()).await;

    let secret = stage_totp(&app, &alice).await;
    let foreign = passkey_proof(&app, &bob, &bobs_key).await;
    let (status, body) =
        confirm_totp(&app, &alice, &secret, 0, with(password_proof(), foreign)).await;
    assert_eq!(status, 401, "another account's: {body}");

    // The state of a sign-in is no state of a step-up.
    let login = json!({
        "org_id": w.org_id, "tenant_id": w.tenant_id,
        "username_or_email": "alice", "password": fixture_password(),
    });
    let (status, challenge, _) =
        call(&app, req("POST", "/api/v1/auth/login", "", "", Some(login))).await;
    assert_eq!(status, 202, "{challenge}");
    let body = json!({ "challenge_token": challenge["challenge_token"] });
    let uri = "/api/v1/auth/webauthn/authenticate/start";
    let (status, started, _) = call(&app, req("POST", uri, "", "", Some(body))).await;
    assert_eq!(status, 200, "{started}");
    let sign_in = json!({ "factor_proof": {
        "state_token": started["state_token"],
        "response": key.assert(&started, alice.id),
    } });
    let (status, body) =
        confirm_totp(&app, &alice, &secret, 0, with(password_proof(), sign_in)).await;
    assert_eq!(status, 401, "a sign-in's: {body}");

    // And the other way round.
    let proof = passkey_proof(&app, &alice, &key).await;
    let uri = "/api/v1/auth/webauthn/authenticate/finish";
    let body = proof["factor_proof"].clone();
    let (status, body, _) = call(&app, req("POST", uri, "", "", Some(body))).await;
    assert_eq!(status, 401, "a step-up signs nobody in: {body}");

    let proof = with(password_proof(), proof);
    let (status, body) = confirm_totp(&app, &alice, &secret, 0, proof.clone()).await;
    assert_eq!(status, 200, "{body}");
    let another = register_passkey(&app, &alice, &SoftPasskey::new(), proof).await;
    assert_eq!(another.0, 401, "spent: {}", another.1);
}

#[actix_rt::test]
async fn wrong_factor_codes_lock_the_account_as_at_sign_in() {
    let w = factor_world().await;
    let app = app!(w);
    let alice = person(&w, "alice").await;
    let secret = with_totp(&app, &alice).await;
    let uri = format!("/api/v1/users/{}/mfa-methods/totp", alice.id);
    // Of another secret, so that it cannot be right by chance.
    let wrong = with(
        password_proof(),
        json!({ "factor_proof": { "totp_code": "12345" } }),
    );
    for _ in 0..system_defaults().max_failed_login_attempts {
        let (status, body) = send(&app, "DELETE", &uri, &alice, Some(wrong.clone())).await;
        assert_eq!(status, 401, "{body}");
    }
    assert!(user(&w, alice.id).await.locked_until.is_some(), "locked");
    let right = with(password_proof(), totp_proof(&secret, 0));
    let (status, body) = send(&app, "DELETE", &uri, &alice, Some(right)).await;
    assert_eq!(status, 401, "locked: {body}");
}

// ---------------------------------------------------------------------------
// Accounts without a password of their own
// ---------------------------------------------------------------------------

#[actix_rt::test]
async fn a_directory_account_removes_a_factor_with_the_directory_password() {
    let w = factor_world().await;
    let app = directory_app!(w);
    let id = w.directory_user("dora").await;
    activate(&w, id).await;
    let dora = signed_in(&w, id).await;
    let password = json!({ "current_password": directory_password() });
    let secret = stage_totp(&app, &dora).await;
    let (status, body) = confirm_totp(&app, &dora, &secret, -1, password.clone()).await;
    assert_eq!(status, 200, "{body}");
    let (key, proof) = (SoftPasskey::new(), totp_proof(&secret, 0));
    let (status, body) = register_passkey(&app, &dora, &key, with(password.clone(), proof)).await;
    assert_eq!(status, 201, "{body}");

    let uri = format!("/api/v1/users/{id}/mfa-methods/totp");
    let answer = send(&app, "DELETE", &uri, &dora, Some(password.clone())).await;
    assert_factor_asked(&answer, "the directory password alone");
    let proof = with(password, passkey_proof(&app, &dora, &key).await);
    let (status, body) = send(&app, "DELETE", &uri, &dora, Some(proof)).await;
    assert_eq!(status, 204, "{body}");
}

#[actix_rt::test]
async fn a_federated_account_manages_factors_with_a_new_sign_in_at_its_provider() {
    let w = factor_world().await;
    let admin = w.user(w.tenant_id, "admin", None).await;
    let idp = Idp::start().await;
    let app = app!(w);
    let okta = create_provider(&app, &w, &w.token(admin, w.tenant_id), &idp, false).await;
    let id = w.federated_user("fred").await;
    let link = w.add_link(id, &okta, "fred-sub").await;
    activate(&w, id).await;
    let fred = signed_in(&w, id).await;

    let secret = stage_totp(&app, &fred).await;
    let (status, body) = confirm_totp(&app, &fred, &secret, -1, json!({})).await;
    assert_eq!((status, &body["error"]), (403, &json!("step_up_required")));
    assert!(body.get("reason_code").is_none(), "at the provider: {body}");

    let proof = json!({ "step_up_token": step_up(&app, &idp, &fred, link).await });
    let (status, body) = confirm_totp(&app, &fred, &secret, -1, proof.clone()).await;
    assert_eq!(status, 200, "{body}");

    // A refusal for the factor spends no confirmation of the provider.
    let proof = json!({ "step_up_token": step_up(&app, &idp, &fred, link).await });
    let key = SoftPasskey::new();
    let answer = register_passkey(&app, &fred, &key, proof.clone()).await;
    assert_factor_asked(&answer, "the provider alone");
    let proof = with(proof, totp_proof(&secret, 0));
    let (status, body) = register_passkey(&app, &fred, &key, proof).await;
    assert_eq!(status, 201, "{body}");
}

/// A new sign-in at the linked provider: its `step_up_token`.
async fn step_up(app: &impl TestApp, idp: &Idp, who: &Person, link: Uuid) -> String {
    let body = json!({ "link_id": link, "redirect_uri": SPA_CALLBACK });
    let uri = format!("{LINKS}/step-up/start");
    let (status, started, cookies) = call(app, req("POST", &uri, &who.token, "", Some(body))).await;
    assert_eq!(status, 200, "{started}");
    let code = format!("su-{}", Uuid::new_v4().simple());
    let nonce = query_param(started["authorize_url"].as_str().unwrap(), "nonce");
    idp.answer_code_with(
        &code,
        "fred-sub",
        &nonce,
        json!({ "auth_time": now_secs() }),
    )
    .await;
    let body = json!({
        "state": started["state"], "code": code, "callback_config_id": callback_id(&started),
    });
    let uri = format!("{LINKS}/step-up/complete");
    let (status, body, _) = call(app, req("POST", &uri, &who.token, &cookies, Some(body))).await;
    assert_eq!(status, 200, "{body}");
    body["step_up_token"].as_str().unwrap().to_owned()
}

// ---------------------------------------------------------------------------
// N-024: provider links
// ---------------------------------------------------------------------------

#[actix_rt::test]
async fn a_provider_is_linked_and_unlinked_only_with_the_factor() {
    let w = factor_world().await;
    let admin = w.user(w.tenant_id, "admin", None).await;
    let idp = Idp::start().await;
    let app = app!(w);
    let okta = create_provider(&app, &w, &w.token(admin, w.tenant_id), &idp, true).await;
    let alice = person(&w, "alice").await;
    let secret = with_totp(&app, &alice).await;

    let (status, body, _) = start(&app, &alice.token, &okta, json!({})).await;
    assert_factor_asked(&(status, body), "start");
    let native = with(
        json!({ "provider": okta, "id_token": "x", "nonce": "y" }),
        password_proof(),
    );
    let answer = send(
        &app,
        "POST",
        &format!("{LINKS}/native"),
        &alice,
        Some(native),
    )
    .await;
    assert_factor_asked(&answer, "native");
    let legacy = with(
        json!({ "config_id": okta, "redirect_uri": SPA_CALLBACK, "nonce": "n" }),
        password_proof(),
    );
    let uri = "/api/v1/federation/oidc/authorize";
    let answer = send(&app, "POST", uri, &alice, Some(legacy)).await;
    assert_factor_asked(&answer, "the older pair");

    let (status, body, _) = start(&app, &alice.token, &okta, totp_proof(&secret, 0)).await;
    assert_eq!(status, 200, "{body}");

    let link = w.add_link(alice.id, &okta, "alice-sub").await;
    let uri = format!("{LINKS}/{link}");
    let answer = send(&app, "DELETE", &uri, &alice, Some(password_proof())).await;
    assert_factor_asked(&answer, "unlink");
    let proof = with(password_proof(), totp_proof(&secret, 1));
    let (status, body) = send(&app, "DELETE", &uri, &alice, Some(proof)).await;
    assert_eq!(status, 204, "{body}");
}

// ---------------------------------------------------------------------------
// N-018, N-023: the other sessions
// ---------------------------------------------------------------------------

#[actix_rt::test]
async fn a_factor_change_ends_the_other_sessions_and_keeps_this_one() {
    let w = factor_world().await;
    let app = app!(w);
    let alice = person(&w, "alice").await;
    let only_this = vec![alice.session.to_string()];

    live_session(&w.db, w.tenant_id, alice.id).await;
    let secret = with_totp(&app, &alice).await;
    assert_eq!(sessions(&w, alice.id).await, only_this, "TOTP enrolled");

    live_session(&w.db, w.tenant_id, alice.id).await;
    let key = SoftPasskey::new();
    let proof = with(password_proof(), totp_proof(&secret, 0));
    register_passkey(&app, &alice, &key, proof).await;
    assert_eq!(sessions(&w, alice.id).await, only_this, "passkey added");

    live_session(&w.db, w.tenant_id, alice.id).await;
    let uri = format!("/api/v1/users/{}/mfa-methods/totp", alice.id);
    let proof = with(password_proof(), totp_proof(&secret, 1));
    send(&app, "DELETE", &uri, &alice, Some(proof)).await;
    assert_eq!(sessions(&w, alice.id).await, only_this, "TOTP removed");
}

#[actix_rt::test]
async fn removing_a_provider_link_ends_the_sessions() {
    let w = factor_world().await;
    let admin = person(&w, "admin").await;
    let idp = Idp::start().await;
    let app = app!(w);
    let okta = create_provider(&app, &w, &admin.token, &idp, false).await;
    let alice = person(&w, "alice").await;

    let link = w.add_link(alice.id, &okta, "alice-sub").await;
    live_session(&w.db, w.tenant_id, alice.id).await;
    let uri = format!("{LINKS}/{link}");
    let (status, body) = send(&app, "DELETE", &uri, &alice, Some(password_proof())).await;
    assert_eq!(status, 204, "{body}");
    assert_eq!(
        sessions(&w, alice.id).await,
        vec![alice.session.to_string()],
        "the owner keeps the session they are in"
    );

    let link = w.add_link(alice.id, &okta, "alice-sub").await;
    let uri = format!("/api/v1/federation-links/{link}");
    let (status, body) = send(&app, "DELETE", &uri, &admin, None).await;
    assert_eq!(status, 204, "{body}");
    assert!(
        sessions(&w, alice.id).await.is_empty(),
        "an administrator's"
    );
    assert_eq!(sessions(&w, admin.id).await.len(), 1);
}

// ---------------------------------------------------------------------------
// N-016: the mail, and the way back
// ---------------------------------------------------------------------------

#[actix_rt::test]
async fn each_factor_change_is_mailed_and_an_administrator_is_the_way_back() {
    let w = factor_world().await;
    let app = app!(w);
    let alice = person(&w, "alice").await;
    let owner = "by the account's owner, while signed in".to_owned();
    let secret = with_totp(&app, &alice).await;
    let proof = with(password_proof(), totp_proof(&secret, 0));
    register_passkey(&app, &alice, &SoftPasskey::new(), proof).await;
    let uri = format!("/api/v1/users/{}/mfa-methods/totp", alice.id);
    let proof = with(password_proof(), totp_proof(&secret, 1));
    send(&app, "DELETE", &uri, &alice, Some(proof)).await;
    assert_eq!(
        notices(&w, alice.id),
        [
            ("an authenticator app was added".to_owned(), owner.clone()),
            (
                "a passkey or security key was added".to_owned(),
                owner.clone()
            ),
            ("the authenticator app was removed".to_owned(), owner),
        ]
    );

    // The passkey is lost. Nobody but an administrator removes it.
    let admin = person(&w, "admin").await;
    let uri = format!("/api/v1/users/{}/reset-mfa", alice.id);
    let answer = send(&app, "POST", &uri, &alice, Some(password_proof())).await;
    assert_factor_asked(&answer, "the owner's own reset");
    let (status, body) = send(&app, "POST", &uri, &admin, None).await;
    assert_eq!(status, 204, "{body}");
    assert_eq!(
        notices(&w, alice.id).last().unwrap(),
        &(
            "every second factor was removed".to_owned(),
            "by an administrator".to_owned()
        )
    );
    assert!(sessions(&w, alice.id).await.is_empty());
    assert!(notices(&w, admin.id).is_empty());

    // The password is enough again for a first factor.
    let alice = signed_in(&w, alice.id).await;
    let (status, body) =
        register_passkey(&app, &alice, &SoftPasskey::new(), password_proof()).await;
    assert_eq!(status, 201, "{body}");
}

#[actix_rt::test]
async fn no_mail_goes_to_an_address_nobody_confirmed() {
    let w = factor_world().await;
    let app = app!(w);
    let id = w.user(w.tenant_id, "nora", None).await;
    let nora = signed_in(&w, id).await;
    with_totp(&app, &nora).await;
    assert!(user(&w, id).await.mfa_enabled);
    assert!(w.mail.of_type(NOTICE).is_empty());
}
