//! H-134 — an account without a password of its own confirms a change to its
//! provider links by a new sign-in at a provider it is already linked to, or
//! is told why it cannot and how it gets a password.

#[macro_use]
#[path = "support/link_world.rs"]
mod link_world;
use link_world::*;

use axiam_core::repository::{CreateFederationLinkStepUp, FederationLinkStepUpRepository};
use axiam_db::SurrealFederationLinkStepUpRepository;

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
const FIRST_PASSWORD: &str = "FirstStr0ngPassword77"; // gitleaks:allow

/// An access token of one session: the same `session` gives tokens of the same
/// session.
fn session_token(w: &World, user_id: Uuid, session: Uuid) -> String {
    issue_access_token(
        user_id,
        w.tenant_id,
        w.org_id,
        &[],
        &w.auth,
        session.to_string(),
        axiam_auth::token::AUD_USER,
    )
    .unwrap()
}

async fn step_up_start(app: &impl TestApp, token: &str, link: Uuid) -> (u16, Value, String) {
    let body = json!({ "link_id": link, "redirect_uri": SPA_CALLBACK });
    let uri = format!("{LINKS}/step-up/start");
    call(app, req("POST", &uri, token, "", Some(body))).await
}

async fn complete_at(
    app: &impl TestApp,
    uri: &str,
    token: &str,
    cookies: &str,
    state: &Value,
    code: &str,
) -> (u16, Value) {
    let body = json!({ "state": state, "code": code });
    let (status, body, _) = call(app, req("POST", uri, token, cookies, Some(body))).await;
    (status, body)
}

async fn step_up_complete(
    app: &impl TestApp,
    token: &str,
    cookies: &str,
    state: &Value,
    code: &str,
) -> (u16, Value) {
    let uri = format!("{LINKS}/step-up/complete");
    complete_at(app, &uri, token, cookies, state, code).await
}

/// A whole step-up at `link`, whose subject is `sub`, at a provider that says
/// the person signed in just now. Returns the token.
async fn step_up(app: &impl TestApp, idp: &Idp, token: &str, link: Uuid, sub: &str) -> String {
    let (status, started, cookies) = step_up_start(app, token, link).await;
    assert_eq!(status, 200, "{started}");
    let code = format!("su-{}", Uuid::new_v4().simple());
    let nonce = query_param(started["authorize_url"].as_str().unwrap(), "nonce");
    idp.answer_code_with(&code, sub, &nonce, json!({ "auth_time": now_secs() }))
        .await;
    let (status, body) = step_up_complete(app, token, &cookies, &started["state"], &code).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["expires_in_secs"], 300);
    body["step_up_token"].as_str().unwrap().to_owned()
}

async fn unlink(app: &impl TestApp, token: &str, link: Uuid, proof: Value) -> (u16, Value) {
    let uri = format!("{LINKS}/{link}");
    let (status, body, _) = call(app, req("DELETE", &uri, token, "", Some(proof))).await;
    (status, body)
}

/// Start linking with a step-up token and nothing else.
async fn start_with(
    app: &impl TestApp,
    token: &str,
    config_id: &str,
    proof: &str,
) -> (u16, Value, String) {
    let extra = json!({ "current_password": null, "step_up_token": proof });
    start(app, token, config_id, extra).await
}

async fn my_links(app: &impl TestApp, token: &str) -> Value {
    let (status, body, _) = call(app, req("GET", LINKS, token, "", None)).await;
    assert_eq!(status, 200, "{body}");
    body
}

async fn rows(w: &World, table: &str) -> usize {
    let mut res =
        w.db.query(format!("SELECT id.id() AS id FROM {table}"))
            .await
            .unwrap();
    res.take::<Vec<Value>>(0).unwrap().len()
}

fn refused(answer: &Value) -> (Option<&str>, Option<&str>) {
    (answer["error"].as_str(), answer["reason_code"].as_str())
}

/// World, provider and app of most tests here.
macro_rules! set_up {
    ($w:ident, $idp:ident, $app:ident, $okta:ident) => {
        let $w = world().await;
        let admin = $w.user($w.tenant_id, "admin", None).await;
        let $idp = Idp::start().await;
        let $app = app!($w);
        let $okta = create_provider(&$app, &$w, &$w.token(admin, $w.tenant_id), &$idp, false).await;
    };
}

// ---------------------------------------------------------------------------
// The way through
// ---------------------------------------------------------------------------

/// Sign in again at the linked provider, link a second one with the proof,
/// then again to remove the first. The step-ups themselves create nothing.
#[actix_rt::test]
async fn a_new_sign_in_at_the_linked_provider_confirms_a_link_and_an_unlink() {
    set_up!(w, idp, app, okta);
    let admin = w.user_id_by_email("admin@example.com").await;
    let github = create_oauth2_provider(&app, &w.token(admin, w.tenant_id), &idp, "GitHub").await;
    let user = jit_sign_in(&app, &w, &idp, &okta, "ada").await;
    let token = w.token(user, w.tenant_id);

    let list = my_links(&app, &token).await;
    assert_eq!(list["step_up"], "provider");
    assert!(list.get("first_password").is_none(), "{list}");
    assert_eq!(list["links"][0]["can_step_up"], true);
    let first: Uuid = list["links"][0]["id"].as_str().unwrap().parse().unwrap();

    let before = (rows(&w, "user").await, rows(&w, "session").await);
    let (status, started, _) = step_up_start(&app, &token, first).await;
    assert_eq!(status, 200, "{started}");
    let url = started["authorize_url"].as_str().unwrap();
    assert_eq!(query_param(url, "max_age"), "0");
    let proof = step_up(&app, &idp, &token, first, "ada").await;
    assert_eq!(w.links_of(user).await, 1, "a step-up links nothing");
    assert_eq!(
        (rows(&w, "user").await, rows(&w, "session").await),
        before,
        "nor does it create an account or a session"
    );

    let (status, started, cookies) = start_with(&app, &token, &github, &proof).await;
    assert_eq!(status, 200, "{started}");
    idp.answer_oauth2_code("gh-1", "ada-at-github").await;
    let uri = format!("{LINKS}/complete");
    let (status, body) = complete_at(&app, &uri, &token, &cookies, &started["state"], "gh-1").await;
    // A provider that states no sign-in time can still be *linked*.
    assert_eq!(status, 200, "{body}");
    assert_eq!(w.links_of(user).await, 2);

    let second = step_up(&app, &idp, &token, first, "ada").await;
    let (status, body) = unlink(&app, &token, first, json!({ "step_up_token": second })).await;
    assert_eq!(status, 204, "{body}");
    assert_eq!(w.links_of(user).await, 1);

    assert_eq!(
        w.audit_rows("federation.link_step_up_started").await.len(),
        3
    );
    let completed = w.audit_rows("federation.link_step_up_completed").await;
    assert_eq!(completed.len(), 2);
    assert_eq!(
        completed[0]["metadata"]["federation_link_id"],
        json!(first.to_string())
    );
    let mut res = w.db.query("SELECT metadata FROM audit_log").await.unwrap();
    let audited = format!("{:?}", res.take::<Vec<Value>>(0).unwrap());
    let mut res =
        w.db.query(
            "SELECT VALUE [token_hash, state_hash, return_code_hash] FROM federation_link_step_up",
        )
        .await
        .unwrap();
    let stored = format!("{:?}", res.take::<Vec<Value>>(0).unwrap());
    for secret in [&proof, &second] {
        assert!(
            !audited.contains(secret.as_str()),
            "no token in the audit trail"
        );
        assert!(!stored.contains(secret.as_str()), "only a hash is stored");
    }
}

// ---------------------------------------------------------------------------
// Every operation, every kind of account, every kind of proof
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Debug)]
enum Kind {
    Password,
    Directory,
    OnlyOAuth2,
    OnlyOidc,
    Mixed,
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Op {
    Start,
    Native,
    Unlink,
    LegacyOidc,
    #[cfg(feature = "saml")]
    LegacySaml,
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Proof {
    Nothing,
    Password,
    Token,
    Both,
}

#[actix_rt::test]
async fn each_operation_takes_exactly_the_proof_of_the_account() {
    let w = world().await;
    let admin = w.user(w.tenant_id, "admin", None).await;
    let admin_token = w.token(admin, w.tenant_id);
    let idp = Idp::start().await;
    let app = directory_app!(w);
    let okta = create_provider(&app, &w, &admin_token, &idp, true).await;
    let github = create_oauth2_provider(&app, &admin_token, &idp, "GitHub").await;
    let proofs = SurrealFederationLinkStepUpRepository::new(w.db.clone());

    for kind in [
        Kind::Password,
        Kind::Directory,
        Kind::OnlyOAuth2,
        Kind::OnlyOidc,
        Kind::Mixed,
    ] {
        let name = format!("{kind:?}").to_lowercase();
        let user = match kind {
            Kind::Password => w.user(w.tenant_id, &name, None).await,
            Kind::Directory => w.directory_user(&name).await,
            _ => w.federated_user(&name).await,
        };
        let kept = w
            .add_link(
                user,
                if kind == Kind::OnlyOidc {
                    &okta
                } else {
                    &github
                },
                &format!("{name}-kept"),
            )
            .await;
        if kind == Kind::Mixed {
            w.add_link(user, &okta, &format!("{name}-too")).await;
        }
        let session = Uuid::new_v4();
        let token = session_token(&w, user, session);
        let password = if kind == Kind::Directory {
            DIRECTORY_PASSWORD
        } else {
            PASSWORD
        };

        for op in [
            Op::Start,
            Op::Native,
            Op::Unlink,
            Op::LegacyOidc,
            #[cfg(feature = "saml")]
            Op::LegacySaml,
        ] {
            for proof in [Proof::Nothing, Proof::Password, Proof::Token, Proof::Both] {
                let case = format!("{kind:?} {op:?} {proof:?}");
                let raw = format!("tok-{}", Uuid::new_v4());
                proofs
                    .create(CreateFederationLinkStepUp {
                        tenant_id: w.tenant_id,
                        user_id: user,
                        lineage_id: session,
                        federation_link_id: kept,
                        token_hash: hex::encode(Sha256::digest(raw.as_bytes())),
                        expires_at: chrono::Utc::now() + chrono::Duration::minutes(5),
                    })
                    .await
                    .unwrap();
                let nonce = Uuid::new_v4().to_string();
                let sub = format!("s{}", Uuid::new_v4().simple());
                let (method_, uri, mut body, passed) = match op {
                    Op::Start => (
                        "POST",
                        format!("{LINKS}/start"),
                        json!({ "federation_config_id": okta, "redirect_uri": SPA_CALLBACK }),
                        200,
                    ),
                    Op::Native => (
                        "POST",
                        format!("{LINKS}/native"),
                        json!({
                            "provider": okta,
                            "id_token": idp.native_token(&sub, &nonce, json!({})),
                            "nonce": nonce,
                        }),
                        200,
                    ),
                    Op::Unlink => {
                        let extra = w.add_link(user, &github, &sub).await;
                        ("DELETE", format!("{LINKS}/{extra}"), json!({}), 204)
                    }
                    Op::LegacyOidc => (
                        "POST",
                        "/api/v1/federation/oidc/authorize".into(),
                        json!({
                            "config_id": okta, "redirect_uri": SPA_CALLBACK,
                            "state": "ignored", "nonce": "ignored",
                        }),
                        200,
                    ),
                    // Past the step-up, there is no such provider.
                    #[cfg(feature = "saml")]
                    Op::LegacySaml => (
                        "POST",
                        "/api/v1/federation/saml/authn-request".into(),
                        json!({ "config_id": Uuid::new_v4(), "acs_url": SPA_CALLBACK }),
                        404,
                    ),
                };
                if matches!(proof, Proof::Password | Proof::Both) {
                    body["current_password"] = json!(password);
                }
                if matches!(proof, Proof::Token | Proof::Both) {
                    body["step_up_token"] = json!(raw);
                }
                let (status, answer, _) =
                    call(&app, req(method_, &uri, &token, "", Some(body))).await;

                w.db.query("DELETE federation_link WHERE external_subject = $sub")
                    .bind(("sub", sub))
                    .await
                    .unwrap()
                    .check()
                    .unwrap();

                // The legacy pairs know no token: they see the password alone.
                let legacy = !matches!(op, Op::Start | Op::Native | Op::Unlink);
                let own_password = matches!(kind, Kind::Password | Kind::Directory);
                let expected = match (own_password, proof) {
                    (_, Proof::Both) if !legacy => (400, Some("validation_error"), None),
                    (true, Proof::Password | Proof::Both) => (passed, None, None),
                    (true, _) => (400, Some("validation_error"), None),
                    (false, Proof::Token) if !legacy => (passed, None, None),
                    (false, _) if kind == Kind::OnlyOAuth2 => (
                        403,
                        Some("step_up_unavailable"),
                        Some("provider_cannot_prove_sign_in"),
                    ),
                    (false, _) => (403, Some("step_up_required"), None),
                };
                assert_eq!(status, expected.0, "{case}: {answer}");
                if status != passed {
                    assert_eq!(refused(&answer), (expected.1, expected.2), "{case}");
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// What is not possible, and what the person is told
// ---------------------------------------------------------------------------

/// A provider that cannot prove a sign-in is refused before anything is
/// written or asked of it, with the way to a password that fits the account.
#[actix_rt::test]
async fn a_provider_that_states_no_sign_in_time_is_refused_at_once() {
    set_up!(w, idp, app, okta);
    let admin = w.user_id_by_email("admin@example.com").await;
    let github = create_oauth2_provider(&app, &w.token(admin, w.tenant_id), &idp, "GitHub").await;
    let user = w.federated_user("gil").await;
    let link = w.add_link(user, &github, "gil-1").await;
    let token = w.token(user, w.tenant_id);
    let asked = idp.server.received_requests().await.unwrap().len();

    const NONE_CAN: &str = "None of the providers linked to this account can confirm that you \
                            signed in just now, so this change needs a password, and this \
                            account has none. ";
    let unverified = "First verify your email address in your profile. Then sign out and use \
                      'Forgot password' on the sign-in page.";
    let reset = "To set one, sign out and use 'Forgot password' on the sign-in page. We will \
                 send a mail to your address.";
    let administrator = "You cannot set one yourself while these providers are linked. Please \
                         ask your administrator.";
    for (first_password, sentence) in [
        ("verify_email_first", unverified),
        ("reset_mail", reset),
        ("administrator", administrator),
    ] {
        match first_password {
            "reset_mail" => w.verify_email(user).await,
            // A company provider that was disabled still excludes the account.
            "administrator" => {
                w.add_link(user, &okta, "gil-2").await;
                w.db.query(
                    "UPDATE federation_config SET enabled = false WHERE protocol = 'OidcConnect'",
                )
                .await
                .unwrap()
                .check()
                .unwrap();
            }
            _ => {}
        }
        let list = my_links(&app, &token).await;
        assert_eq!(list["step_up"], "unavailable", "{list}");
        assert_eq!(list["first_password"], first_password);
        assert_eq!(list["links"][0]["can_step_up"], false);

        let (status, body, _) = step_up_start(&app, &token, link).await;
        assert_eq!(status, 403);
        assert_eq!(
            refused(&body),
            (
                Some("step_up_unavailable"),
                Some("provider_cannot_prove_sign_in")
            )
        );
        assert_eq!(body["message"], format!("{NONE_CAN}{sentence}"));
        let (_, body, _) = start(&app, &token, &github, json!({ "current_password": null })).await;
        assert_eq!(body["message"], format!("{NONE_CAN}{sentence}"));

        if first_password == "administrator" {
            continue;
        }
        let (status, body) = unlink(&app, &token, link, json!({})).await;
        assert_eq!(status, 409, "{body}");
        assert_eq!(
            body["message"],
            format!(
                "This is your only way to sign in, and this account has no password. {sentence}"
            )
        );
    }
    assert_eq!(rows(&w, "federation_login_state").await, 0);
    assert_eq!(
        idp.server.received_requests().await.unwrap().len(),
        asked,
        "the provider was not contacted"
    );
    let refusals = w.audit_rows("federation.link_step_up_refused").await;
    assert_eq!(refusals.len(), 3);
    assert_eq!(
        refusals[0]["metadata"]["reason_code"],
        "provider_cannot_prove_sign_in"
    );
}

/// With another link that can, the refusal points there.
#[actix_rt::test]
async fn a_refusal_points_to_another_linked_provider_that_can() {
    set_up!(w, idp, app, okta);
    let admin = w.user_id_by_email("admin@example.com").await;
    let github = create_oauth2_provider(&app, &w.token(admin, w.tenant_id), &idp, "GitHub").await;
    let user = w.federated_user("gil").await;
    let link = w.add_link(user, &github, "gil-1").await;
    w.add_link(user, &okta, "gil-2").await;
    let (status, body, _) = step_up_start(&app, &w.token(user, w.tenant_id), link).await;
    assert_eq!(status, 403);
    assert_eq!(
        body["message"],
        "GitHub cannot confirm that you signed in just now. Use another provider that is \
         linked to this account."
    );
}

/// An account with a password has nothing to do here.
#[actix_rt::test]
async fn an_account_with_a_password_does_not_step_up_at_a_provider() {
    set_up!(w, _idp, app, okta);
    let user = w.user(w.tenant_id, "alice", None).await;
    let link = w.add_link(user, &okta, "alice-1").await;
    let token = w.token(user, w.tenant_id);
    let list = my_links(&app, &token).await;
    assert_eq!(list["step_up"], "password");
    assert!(list.get("first_password").is_none());
    let (status, body, _) = step_up_start(&app, &token, link).await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(rows(&w, "federation_login_state").await, 0);
}

// ---------------------------------------------------------------------------
// The provider's answer
// ---------------------------------------------------------------------------

/// The provider must state a time, and one after the start: sixty seconds of
/// clock difference are forgiven in either direction, no more.
#[actix_rt::test]
async fn the_provider_must_say_that_the_person_signed_in_just_now() {
    set_up!(w, idp, app, okta);
    let user = w.federated_user("tim").await;
    let link = w.add_link(user, &okta, "tim").await;
    let token = w.token(user, w.tenant_id);
    // Seconds before the start, and what comes of it.
    for (offset, expected) in [
        (None, Some("sign_in_time_missing")),
        (Some(-3600), Some("sign_in_too_old")),
        (Some(-61), Some("sign_in_too_old")),
        (Some(-59), None),
        (Some(0), None),
        (Some(120), Some("sign_in_time_missing")),
    ] {
        let before = i64::try_from(now_secs()).unwrap();
        let (status, started, cookies) = step_up_start(&app, &token, link).await;
        assert_eq!(status, 200, "{started}");
        let after = i64::try_from(now_secs()).unwrap() + 1;
        // Rounded so that the offset holds whatever the start's fraction.
        let base = if offset == Some(-59) { after } else { before };
        let extra = offset.map_or(json!({}), |o: i64| json!({ "auth_time": base + o }));
        let code = format!("tim{}", Uuid::new_v4().simple());
        let nonce = query_param(started["authorize_url"].as_str().unwrap(), "nonce");
        idp.answer_code_with(&code, "tim", &nonce, extra).await;
        let (status, body) =
            step_up_complete(&app, &token, &cookies, &started["state"], &code).await;
        match expected {
            None => assert_eq!(status, 200, "{offset:?}: {body}"),
            Some(reason) => {
                assert_eq!(status, 403, "{offset:?}: {body}");
                assert_eq!(refused(&body), (Some("step_up_unavailable"), Some(reason)));
                assert_eq!(
                    body["message"],
                    if reason == "sign_in_too_old" {
                        "MockIdP used an earlier sign-in. Sign out there and try again."
                    } else {
                        "MockIdP did not say when you signed in, so this change cannot be \
                         confirmed with it. Use another linked provider, or ask your \
                         administrator to help you set a password."
                    }
                );
                assert!(body.get("step_up_token").is_none());
            }
        }
    }
    assert_eq!(
        w.audit_rows("federation.link_step_up_refused").await.len(),
        4
    );
}

/// Another account at the same provider is no proof, and is not linked.
#[actix_rt::test]
async fn another_identity_of_the_provider_is_no_proof() {
    set_up!(w, idp, app, okta);
    let user = w.federated_user("ida").await;
    let link = w.add_link(user, &okta, "ida").await;
    let other = w.add_link(user, &okta, "ida-other").await;
    let token = w.token(user, w.tenant_id);
    // A stranger's, and the caller's own other link than the one named.
    for (named, sub) in [(link, "thief"), (other, "ida")] {
        let (_, started, cookies) = step_up_start(&app, &token, named).await;
        let nonce = query_param(started["authorize_url"].as_str().unwrap(), "nonce");
        let code = format!("c-{sub}");
        idp.answer_code_with(&code, sub, &nonce, json!({ "auth_time": now_secs() }))
            .await;
        let (status, body) =
            step_up_complete(&app, &token, &cookies, &started["state"], &code).await;
        assert_eq!(status, 401, "{sub}: {body}");
        assert_eq!(rows(&w, "federation_link_step_up").await, 0);
    }
    assert_eq!(w.links_of(user).await, 2);
}

// ---------------------------------------------------------------------------
// Whose attempt it is
// ---------------------------------------------------------------------------

#[actix_rt::test]
async fn an_attempt_belongs_to_its_account_session_and_browser() {
    set_up!(w, idp, app, okta);
    let user = w.federated_user("own").await;
    let link = w.add_link(user, &okta, "own").await;
    let other = w.federated_user("other").await;
    w.add_link(other, &okta, "other").await;
    let session = Uuid::new_v4();
    let token = session_token(&w, user, session);

    // Another account's link is not there.
    let (status, body, _) = step_up_start(&app, &w.token(other, w.tenant_id), link).await;
    assert_eq!(status, 404, "{body}");

    let foreign_browser = format!("; axiam_fed_bind={}", URL_SAFE_NO_PAD.encode([7u8; 32]));
    for (who, completing, cookies) in [
        ("another account", w.token(other, w.tenant_id), None),
        ("another session", w.token(user, w.tenant_id), None),
        ("another browser", token.clone(), Some(foreign_browser)),
        ("no cookie", token.clone(), Some(String::new())),
    ] {
        let (_, started, own_cookies) = step_up_start(&app, &token, link).await;
        let nonce = query_param(started["authorize_url"].as_str().unwrap(), "nonce");
        let code = format!("o{}", Uuid::new_v4().simple());
        idp.answer_code_with(&code, "own", &nonce, json!({ "auth_time": now_secs() }))
            .await;
        let cookies = cookies.unwrap_or(own_cookies.clone());
        let (status, body) =
            step_up_complete(&app, &completing, &cookies, &started["state"], &code).await;
        assert_eq!(status, 401, "{who}: {body}");
        // Spent by the attempt: the right one cannot follow.
        let (status, _) =
            step_up_complete(&app, &token, &own_cookies, &started["state"], &code).await;
        assert_eq!(status, 401, "{who}, retried");
    }
    assert_eq!(rows(&w, "federation_link_step_up").await, 0);
}

/// A `state` works only in the flow it was made for.
#[actix_rt::test]
async fn states_are_not_exchanged_between_link_step_up_and_sign_in() {
    set_up!(w, idp, app, okta);
    let user = w.federated_user("sam").await;
    let link = w.add_link(user, &okta, "sam").await;
    let token = w.token(user, w.tenant_id);
    let sessions = rows(&w, "session").await;
    let complete = format!("{LINKS}/complete");
    let sign_in = "/api/v1/auth/federation/oidc/callback";

    // A step-up's, at the link completions and at the sign-in.
    for uri in [
        complete.as_str(),
        "/api/v1/federation/oidc/callback",
        sign_in,
    ] {
        let (_, started, cookies) = step_up_start(&app, &token, link).await;
        let nonce = query_param(started["authorize_url"].as_str().unwrap(), "nonce");
        let code = format!("x{}", Uuid::new_v4().simple());
        idp.answer_code_with(&code, "sam", &nonce, json!({ "auth_time": now_secs() }))
            .await;
        let body = json!({
            "state": started["state"], "code": code, "config_id": okta,
            "redirect_uri": SPA_CALLBACK, "nonce": "ignored",
        });
        let (status, body, _) = call(&app, req("POST", uri, &token, &cookies, Some(body))).await;
        assert_eq!(status, 401, "{uri}: {body}");
    }

    // A link's and a sign-in's, at the step-up.
    let proof = step_up(&app, &idp, &token, link, "sam").await;
    let (status, linking, link_cookies) = start_with(&app, &token, &okta, &proof).await;
    assert_eq!(status, 200, "{linking}");
    let body = json!({
        "org_id": w.org_id, "tenant_id": w.tenant_id,
        "federation_config_id": okta, "redirect_uri": SPA_CALLBACK,
    });
    let uri = "/api/v1/auth/federation/oidc/start";
    let (status, signing_in, sign_in_cookies) =
        call(&app, req("POST", uri, &token, "", Some(body))).await;
    assert_eq!(status, 200, "{signing_in}");
    let proofs = rows(&w, "federation_link_step_up").await;
    for (started, cookies) in [(linking, link_cookies), (signing_in, sign_in_cookies)] {
        let (status, body) = step_up_complete(&app, &token, &cookies, &started["state"], "x").await;
        assert_eq!(status, 401, "{body}");
    }
    assert_eq!(rows(&w, "federation_link_step_up").await, proofs);
    assert_eq!(rows(&w, "session").await, sessions);
    assert_eq!(w.links_of(user).await, 1);
}

/// A refresh in between keeps the session; signing in again does not.
#[actix_rt::test]
async fn a_token_survives_a_refresh_and_not_another_sign_in() {
    set_up!(w, idp, app, okta);
    let user = jit_sign_in(&app, &w, &idp, &okta, "ref").await;
    w.add_link(user, &okta, "ref-2").await;
    let link: Uuid = my_links(&app, &w.token(user, w.tenant_id)).await["links"][0]["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let removable = w.add_link(user, &okta, "ref-3").await;

    // A real session, by its cookies.
    let sign_in = async |code: &str| {
        let body = json!({
            "org_id": w.org_id, "tenant_id": w.tenant_id,
            "federation_config_id": okta, "redirect_uri": SPA_CALLBACK,
        });
        let uri = "/api/v1/auth/federation/oidc/start";
        let (_, started, cookies) = call(&app, req("POST", uri, "", "", Some(body))).await;
        let nonce = query_param(started["authorize_url"].as_str().unwrap(), "nonce");
        idp.answer_code(code, "ref", &nonce).await;
        let body = json!({ "state": started["state"], "code": code });
        let uri = "/api/v1/auth/federation/oidc/callback";
        let (status, body, cookies) = call(&app, req("POST", uri, "", &cookies, Some(body))).await;
        assert_eq!(status, 200, "{body}");
        cookies
    };
    let access = |cookies: &str| {
        cookies
            .split("; ")
            .find_map(|c| c.strip_prefix("axiam_access="))
            .expect("an access cookie")
            .to_owned()
    };
    let cookies = sign_in("ref-code-1").await;
    // The provider's first link is the one the sign-in used.
    let first = access(&cookies);
    let proof = step_up(&app, &idp, &first, link, "ref").await;

    let elsewhere = access(&sign_in("ref-code-2").await);
    let (status, body) = unlink(
        &app,
        &elsewhere,
        removable,
        json!({ "step_up_token": proof }),
    )
    .await;
    assert_eq!(status, 401, "another session: {body}");

    let body = json!({ "tenant_id": w.tenant_id, "org_id": w.org_id });
    let (status, body, refreshed) = call(
        &app,
        req("POST", "/api/v1/auth/refresh", &first, &cookies, Some(body)),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let refreshed = access(&refreshed);
    assert_ne!(refreshed, first);
    let (status, body) = unlink(
        &app,
        &refreshed,
        removable,
        json!({ "step_up_token": proof }),
    )
    .await;
    assert_eq!(status, 204, "after a refresh: {body}");
}

// ---------------------------------------------------------------------------
// The token
// ---------------------------------------------------------------------------

#[actix_rt::test]
async fn a_token_works_once_for_five_minutes_while_its_link_is_there() {
    set_up!(w, idp, app, okta);
    let user = w.federated_user("tok").await;
    let link = w.add_link(user, &okta, "tok").await;
    let token = w.token(user, w.tenant_id);
    let expect_refused = async |proof: &str, why: &str| {
        let extra = w
            .add_link(user, &okta, &format!("e{}", Uuid::new_v4().simple()))
            .await;
        let (status, body) = unlink(&app, &token, extra, json!({ "step_up_token": proof })).await;
        assert_eq!(status, 401, "{why}: {body}");
        assert_eq!(
            body["message"],
            "Authentication failed: this confirmation has expired or was already used; start \
             it again"
        );
    };

    // Used.
    let proof = step_up(&app, &idp, &token, link, "tok").await;
    let (status, ..) = start_with(&app, &token, &okta, &proof).await;
    assert_eq!(status, 200);
    expect_refused(&proof, "used").await;
    expect_refused("made-up", "unknown").await;

    // Two at once: one passes.
    let proof = step_up(&app, &idp, &token, link, "tok").await;
    let a = w.add_link(user, &okta, "race-a").await;
    let b = w.add_link(user, &okta, "race-b").await;
    let body = || json!({ "step_up_token": proof });
    let (one, two) = futures::join!(
        unlink(&app, &token, a, body()),
        unlink(&app, &token, b, body())
    );
    let mut statuses = [one.0, two.0];
    statuses.sort_unstable();
    assert_eq!(statuses, [204, 401], "{one:?} {two:?}");

    // Expired.
    let proof = step_up(&app, &idp, &token, link, "tok").await;
    w.db.query("UPDATE federation_link_step_up SET expires_at = time::now() - 1s")
        .await
        .unwrap()
        .check()
        .unwrap();
    expect_refused(&proof, "expired").await;

    // The link it was proven with is gone.
    let proof = step_up(&app, &idp, &token, link, "tok").await;
    SurrealFederationLinkRepository::new(w.db.clone())
        .delete(w.tenant_id, link)
        .await
        .unwrap();
    expect_refused(&proof, "its link was removed").await;
}

/// Once the account has a password, that is its proof; a token obtained before
/// is refused.
#[actix_rt::test]
async fn a_token_from_before_the_first_password_is_refused() {
    set_up!(w, _idp, app, _okta);
    let admin = w.user_id_by_email("admin@example.com").await;
    let github = create_oauth2_provider(&app, &w.token(admin, w.tenant_id), &_idp, "GitHub").await;
    let user = w.federated_user("new").await;
    let link = w.add_link(user, &github, "new-1").await;
    w.add_link(user, &github, "new-2").await;
    let session = Uuid::new_v4();
    SurrealFederationLinkStepUpRepository::new(w.db.clone())
        .create(CreateFederationLinkStepUp {
            tenant_id: w.tenant_id,
            user_id: user,
            lineage_id: session,
            federation_link_id: link,
            token_hash: hex::encode(Sha256::digest(b"old-token")),
            expires_at: chrono::Utc::now() + chrono::Duration::minutes(5),
        })
        .await
        .unwrap();
    w.verify_email(user).await;
    w.reset_password(&app, "new@example.com", FIRST_PASSWORD)
        .await;
    let token = session_token(&w, user, session);
    let (status, body) = unlink(&app, &token, link, json!({ "step_up_token": "old-token" })).await;
    assert_eq!(status, 400, "{body}");
    let password = json!({ "current_password": FIRST_PASSWORD });
    let (status, body) = unlink(&app, &token, link, password).await;
    assert_eq!(status, 204, "{body}");
}

// ---------------------------------------------------------------------------
// Providers that post their answer to this server
// ---------------------------------------------------------------------------

/// A step-up whose provider answers with a form POST from its own site: the
/// browser takes `state` and a sixty-second code back to the page, and the
/// client completes it as every other.
mod form_return {
    use super::*;

    const ISSUER: &str = "https://iam.example.com";

    async fn https_world() -> World {
        let mut w = world().await;
        w.auth.oauth2_issuer_url = ISSUER.into();
        w
    }

    /// The provider's cross-site form POST: no cookie, no token. Answers the
    /// query parameters the browser takes back to the page.
    async fn post_form(
        app: &impl TestApp,
        uri: &str,
        fields: &[(&str, &str)],
    ) -> std::collections::HashMap<String, String> {
        let request = test::TestRequest::post()
            .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
            .uri(uri)
            .set_form(fields)
            .to_request();
        let response = test::call_service(app, request).await;
        assert_eq!(response.status(), 303);
        assert_eq!(
            response.response().cookies_0_18().count(),
            0,
            "a cross-site return sets no cookie"
        );
        let header = |name: &str| response.headers().get(name).unwrap().to_str().unwrap();
        assert_eq!(header("referrer-policy"), "no-referrer");
        let target = url::Url::parse(header("location")).unwrap();
        assert!(target.as_str().starts_with(SPA_CALLBACK), "{target}");
        target.query_pairs().into_owned().collect()
    }

    async fn waiting(w: &World) -> usize {
        rows(w, "federation_link_step_up").await
    }

    // -- Sign in with Apple --------------------------------------------------

    async fn create_apple(app: &impl TestApp, admin: &str, idp: &Idp) -> String {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let body = json!({
            "provider": "Apple",
            "provider_kind": "apple",
            "protocol": "OidcConnect",
            "metadata_url": format!("{}/.well-known/openid-configuration", idp.issuer()),
            "client_id": WEB_CLIENT_ID,
            "client_secret": key.serialize_pem(),
            "apple_team_id": "TEAM123456",
            "apple_key_id": "KEY1234567",
        });
        let r = req("POST", "/api/v1/federation-configs", admin, "", Some(body));
        let (status, created, _) = call(app, r).await;
        assert_eq!(status, 201, "{created}");
        created["id"].as_str().unwrap().to_owned()
    }

    const APPLE_FORM: &str = "/api/v1/auth/federation/oidc/callback/form";

    #[actix_rt::test]
    async fn apple_proves_or_refuses_and_the_code_works_once_for_its_browser() {
        let w = https_world().await;
        let admin = w.user(w.tenant_id, "admin", None).await;
        let idp = Idp::start().await;
        let app = app!(w);
        let apple = create_apple(&app, &w.token(admin, w.tenant_id), &idp).await;
        let user = w.federated_user("amy").await;
        let link = w.add_link(user, &apple, "amy").await;
        let session = Uuid::new_v4();
        let token = session_token(&w, user, session);
        let before = (rows(&w, "user").await, rows(&w, "session").await);
        let list = my_links(&app, &token).await;
        assert_eq!(list["step_up"], "provider", "{list}");

        let back = async |sub: &str, extra: Value| {
            let (status, started, cookies) = step_up_start(&app, &token, link).await;
            assert_eq!(status, 200, "{started}");
            let url = started["authorize_url"].as_str().unwrap();
            assert_eq!(
                query_param(url, "redirect_uri"),
                format!("{ISSUER}{APPLE_FORM}")
            );
            let state = started["state"].as_str().unwrap().to_owned();
            let code = format!("ap{}", Uuid::new_v4().simple());
            idp.answer_code_with(&code, sub, &query_param(url, "nonce"), extra)
                .await;
            let returned = post_form(&app, APPLE_FORM, &[("state", &state), ("code", &code)]).await;
            assert_eq!(returned["state"], state);
            (returned, started["state"].clone(), cookies)
        };
        let signed_in = || json!({ "auth_time": now_secs() });

        // Every refusal comes back to the page, and leaves nothing to redeem.
        for (sub, extra, error) in [
            ("amy", json!({}), "sign_in_time_missing"),
            (
                "amy",
                json!({ "auth_time": now_secs() - 3600 }),
                "sign_in_too_old",
            ),
            ("thief", signed_in(), "another_identity"),
            // An answer that does not verify.
            ("amy", json!({ "nonce": "other" }), "provider_error"),
        ] {
            let (returned, ..) = back(sub, extra).await;
            assert_eq!(returned["error"], error);
            assert!(!returned.contains_key("code"));
        }
        assert_eq!(waiting(&w).await, 0);
        let refused = w.audit_rows("federation.link_step_up_refused").await;
        assert_eq!(refused.len(), 4);

        // Cancelled at the provider.
        let (_, started, _) = step_up_start(&app, &token, link).await;
        let fields = [
            ("state", started["state"].as_str().unwrap()),
            ("error", "user_cancelled_authorize"),
        ];
        let returned = post_form(&app, APPLE_FORM, &fields).await;
        assert_eq!(returned["error"], "user_cancelled_authorize");

        // Another account, session or browser spends the code for nothing.
        let other = w.federated_user("other").await;
        for (who, completing, no_cookie) in [
            ("another account", w.token(other, w.tenant_id), false),
            ("another session", w.token(user, w.tenant_id), false),
            ("another browser", token.clone(), true),
        ] {
            let (returned, state, cookies) = back("amy", signed_in()).await;
            let sent = if no_cookie { "" } else { cookies.as_str() };
            let code = &returned["code"];
            let (status, body) = step_up_complete(&app, &completing, sent, &state, code).await;
            assert_eq!(status, 401, "{who}: {body}");
            let (status, _) = step_up_complete(&app, &token, &cookies, &state, code).await;
            assert_eq!(status, 401, "{who}, retried");
        }

        // Another state, and a code past its minute.
        let (returned, state, cookies) = back("amy", signed_in()).await;
        let code = &returned["code"];
        let (status, _) = step_up_complete(&app, &token, &cookies, &json!("other"), code).await;
        assert_eq!(status, 401);
        w.db.query("UPDATE federation_link_step_up SET return_code_expires_at = time::now() - 1s")
            .await
            .unwrap()
            .check()
            .unwrap();
        let (status, _) = step_up_complete(&app, &token, &cookies, &state, code).await;
        assert_eq!(status, 401, "expired");

        // The one that may, once.
        let extra = w.add_link(user, &apple, "amy-2").await;
        let (returned, state, cookies) = back("amy", signed_in()).await;
        let code = &returned["code"];
        let mut res =
            w.db.query("SELECT VALUE [return_code_hash, state_hash] FROM federation_link_step_up")
                .await
                .unwrap();
        let stored = format!("{:?}", res.take::<Vec<Value>>(0).unwrap());
        assert!(!stored.contains(code.as_str()), "only a hash is stored");
        let (status, body) = step_up_complete(&app, &token, &cookies, &state, code).await;
        assert_eq!(status, 200, "{body}");
        let (status, _) = step_up_complete(&app, &token, &cookies, &state, code).await;
        assert_eq!(status, 401, "the code is spent");
        let proof = json!({ "step_up_token": body["step_up_token"] });
        let (status, body) = unlink(&app, &token, extra, proof).await;
        assert_eq!(status, 204, "{body}");
        assert_eq!(
            (rows(&w, "user").await - 1, rows(&w, "session").await),
            before,
            "no account (but the test's own) and no session was made"
        );
    }

    /// The state of a link is still no sign-in at the form endpoint, and a
    /// code of the form return is none at the link completion.
    #[actix_rt::test]
    async fn the_form_return_takes_a_step_up_or_a_sign_in_and_no_link() {
        let w = https_world().await;
        let admin = w.user(w.tenant_id, "admin", None).await;
        let idp = Idp::start().await;
        let app = app!(w);
        let admin_token = w.token(admin, w.tenant_id);
        let okta = create_provider(&app, &w, &admin_token, &idp, false).await;
        let alice = w.user(w.tenant_id, "alice", None).await;
        let token = w.token(alice, w.tenant_id);
        let (status, started, _) = start(&app, &token, &okta, json!({})).await;
        assert_eq!(status, 200, "{started}");
        let request = test::TestRequest::post()
            .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
            .uri(APPLE_FORM)
            .set_form([("state", started["state"].as_str().unwrap()), ("code", "x")])
            .to_request();
        assert_eq!(test::call_service(&app, request).await.status(), 401);

        let apple = create_apple(&app, &admin_token, &idp).await;
        let user = w.federated_user("amy").await;
        let link = w.add_link(user, &apple, "amy").await;
        let token = w.token(user, w.tenant_id);
        let (_, started, cookies) = step_up_start(&app, &token, link).await;
        let nonce = query_param(started["authorize_url"].as_str().unwrap(), "nonce");
        idp.answer_code_with("fc", "amy", &nonce, json!({ "auth_time": now_secs() }))
            .await;
        let fields = [
            ("state", started["state"].as_str().unwrap()),
            ("code", "fc"),
        ];
        let returned = post_form(&app, APPLE_FORM, &fields).await;
        let uri = format!("{LINKS}/complete");
        let state = &started["state"];
        let (status, _) = complete_at(&app, &uri, &token, &cookies, state, &returned["code"]).await;
        assert_eq!(status, 401);
        assert_eq!(w.links_of(user).await, 1);
    }

    // -- SAML ----------------------------------------------------------------

    #[cfg(feature = "saml")]
    mod saml {
        use super::*;
        use axiam_federation::saml_idp::test_support::{
            Material, rsa_material, sign_document, signature_template,
        };
        use base64::engine::general_purpose::STANDARD;

        const ACS: &str = "/api/v1/auth/federation/saml/acs/form";
        const SP: &str = "https://sp.example.com";
        const POST: &str = "HTTP-POST";
        const REDIRECT: &str = "HTTP-Redirect";

        fn material() -> &'static Material {
            static M: std::sync::OnceLock<Material> = std::sync::OnceLock::new();
            M.get_or_init(|| rsa_material(2048, "SAML step-up test", 30))
        }

        async fn create_saml(w: &World) -> String {
            let id = Uuid::new_v4();
            w.db.query(
                "CREATE type::record('federation_config', $id) SET \
                 tenant_id = $tenant_id, provider = 'Corp', protocol = 'Saml', \
                 metadata_url = 'https://idp.example.com/metadata', client_id = $sp, \
                 client_secret = '', attribute_map = {}, enabled = true, \
                 allowed_algorithms = ['RS256'], idp_signing_cert_pem = $cert, \
                 created_at = time::now(), updated_at = time::now()",
            )
            .bind(("id", id.to_string()))
            .bind(("tenant_id", w.tenant_id.to_string()))
            .bind(("sp", SP))
            .bind(("cert", material().cert_pem.clone()))
            .await
            .unwrap()
            .check()
            .unwrap();
            id.to_string()
        }

        /// IdP metadata naming an SSO endpoint per binding.
        fn metadata(bindings: &[&str]) -> axiam_federation::saml_metadata::MetadataFetcher {
            let endpoints: String = bindings
                .iter()
                .map(|b| {
                    format!(
                        r#"<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:{b}" Location="https://sso.idp.example.com/{b}"/>"#
                    )
                })
                .collect();
            let text = format!(
                r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example.com/metadata"><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">{endpoints}</md:IDPSSODescriptor></md:EntityDescriptor>"#
            );
            Arc::new(move |_url: String| {
                let text = text.clone();
                Box::pin(async move { Ok(text) })
            })
        }

        /// A signed response for `name_id`, answering the request of the row
        /// `state`; `authn` is its `AuthnInstant`, seconds from now.
        async fn answer(w: &World, state: &str, name_id: &str, authn: Option<i64>) -> String {
            let mut res = w
                .db
                .query("SELECT VALUE request_id FROM federation_login_state WHERE state = $state")
                .bind(("state", state.to_owned()))
                .await
                .unwrap();
            let request = res.take::<Vec<String>>(0).unwrap().remove(0);
            let at = |seconds: i64| {
                (chrono::Utc::now() + chrono::Duration::seconds(seconds))
                    .format("%Y-%m-%dT%H:%M:%SZ")
                    .to_string()
            };
            let (now, before, after) = (at(0), at(-60), at(300));
            let acs = format!("{ISSUER}{ACS}");
            let id = format!("_a{}", Uuid::new_v4().simple());
            let signature = signature_template(&id, &material().cert_der);
            // SAML requires the attribute; an absent statement is how a
            // provider says nothing about the sign-in.
            let statement = authn.map_or(String::new(), |seconds| {
                format!(
                    r#"<saml:AuthnStatement AuthnInstant="{}"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:Password</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>"#,
                    at(seconds)
                )
            });
            let document = format!(
                r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_r{id}" Version="2.0" InResponseTo="{request}" Destination="{acs}" IssueInstant="{now}"><saml:Issuer>https://idp.example.com</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion ID="{id}" Version="2.0" IssueInstant="{now}"><saml:Issuer>https://idp.example.com</saml:Issuer>{signature}<saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent">{name_id}</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData NotOnOrAfter="{after}" Recipient="{acs}" InResponseTo="{request}"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="{before}" NotOnOrAfter="{after}"><saml:AudienceRestriction><saml:Audience>{SP}</saml:Audience></saml:AudienceRestriction></saml:Conditions>{statement}</saml:Assertion></samlp:Response>"#
            );
            STANDARD.encode(sign_document(&document, &material().pkcs8_der))
        }

        macro_rules! saml_app {
            ($w:expr, $bindings:expr) => {{
                let fetcher = metadata($bindings);
                app!(
                    $w,
                    Arc::new(AllowAllAuthzChecker) as Arc<dyn AuthzChecker>,
                    move |state: &mut AppState<TestDb>| {
                        state.federation.saml_federation_service = state
                            .federation
                            .saml_federation_service
                            .clone()
                            .with_metadata_fetcher(fetcher.clone());
                    }
                )
            }};
        }

        #[actix_rt::test]
        async fn a_saml_provider_proves_or_refuses() {
            let w = https_world().await;
            // Most providers offer both, form POST first.
            let app = saml_app!(w, &[POST, REDIRECT]);
            let corp = create_saml(&w).await;
            let user = w.federated_user("sue").await;
            let link = w.add_link(user, &corp, "sue").await;
            let extra = w.add_link(user, &corp, "sue-2").await;
            let token = w.token(user, w.tenant_id);
            let list = my_links(&app, &token).await;
            assert_eq!(list["step_up"], "provider", "{list}");
            let before = (rows(&w, "user").await, rows(&w, "session").await);

            let mut proof = Value::Null;
            for (name_id, authn, expected) in [
                ("sue", None, Err("sign_in_time_missing")),
                ("sue", Some(-3600), Err("sign_in_too_old")),
                ("sue", Some(3600), Err("sign_in_time_missing")),
                ("thief", Some(0), Err("another_identity")),
                // The caller's own, but not the one named.
                ("sue-2", Some(0), Err("another_identity")),
                ("sue", Some(0), Ok(())),
            ] {
                let (status, started, cookies) = step_up_start(&app, &token, link).await;
                assert_eq!(status, 200, "{started}");
                let url = started["authorize_url"].as_str().unwrap();
                assert!(
                    url.starts_with("https://sso.idp.example.com/HTTP-Redirect?"),
                    "{url}"
                );
                let state = started["state"].as_str().unwrap();
                assert_eq!(query_param(url, "RelayState"), state);
                let xml = axiam_federation::saml_idp::request::decode_redirect(&query_param(
                    url,
                    "SAMLRequest",
                ))
                .unwrap();
                assert!(xml.contains("ForceAuthn=\"true\""), "{xml}");

                let response = answer(&w, state, name_id, authn).await;
                let fields = [("SAMLResponse", response.as_str()), ("RelayState", state)];
                let returned = post_form(&app, ACS, &fields).await;
                assert_eq!(returned["state"], state);
                match expected {
                    Err(error) => {
                        assert_eq!(returned["error"], error, "{name_id} {authn:?}");
                        assert_eq!(waiting(&w).await, 0);
                    }
                    Ok(()) => {
                        let (status, body) = step_up_complete(
                            &app,
                            &token,
                            &cookies,
                            &started["state"],
                            &returned["code"],
                        )
                        .await;
                        assert_eq!(status, 200, "{body}");
                        proof = json!({ "step_up_token": body["step_up_token"] });
                    }
                }
            }
            assert_eq!(
                (rows(&w, "user").await, rows(&w, "session").await),
                before,
                "nobody provisioned, nobody signed in"
            );
            assert_eq!(w.links_of(user).await, 2);
            let (status, body) = unlink(&app, &token, extra, proof).await;
            assert_eq!(status, 204, "{body}");
        }

        /// The answer to one step-up is not the answer to the next.
        #[actix_rt::test]
        async fn a_response_to_another_request_is_refused() {
            let w = https_world().await;
            let app = saml_app!(w, &[REDIRECT]);
            let corp = create_saml(&w).await;
            let user = w.federated_user("sue").await;
            let link = w.add_link(user, &corp, "sue").await;
            let token = w.token(user, w.tenant_id);
            let (_, first, _) = step_up_start(&app, &token, link).await;
            let (_, second, _) = step_up_start(&app, &token, link).await;
            let earlier = answer(&w, first["state"].as_str().unwrap(), "sue", Some(0)).await;
            let state = second["state"].as_str().unwrap();
            let fields = [("SAMLResponse", earlier.as_str()), ("RelayState", state)];
            let returned = post_form(&app, ACS, &fields).await;
            assert_eq!(returned["error"], "provider_error");
            assert_eq!(waiting(&w).await, 0);
        }

        /// The start answers with a URL, so a provider that takes requests by
        /// form POST only cannot be used.
        #[actix_rt::test]
        async fn a_provider_without_a_redirect_endpoint_is_refused_at_the_start() {
            let w = https_world().await;
            let app = saml_app!(w, &[POST]);
            let corp = create_saml(&w).await;
            let user = w.federated_user("sue").await;
            let link = w.add_link(user, &corp, "sue").await;
            let (status, body, _) = step_up_start(&app, &w.token(user, w.tenant_id), link).await;
            assert_eq!(status, 403, "{body}");
            assert_eq!(
                refused(&body),
                (
                    Some("step_up_unavailable"),
                    Some("provider_cannot_prove_sign_in")
                )
            );
            assert!(
                body["message"]
                    .as_str()
                    .unwrap()
                    .ends_with("Please ask your administrator."),
                "{body}"
            );
            assert_eq!(rows(&w, "federation_login_state").await, 0);
        }
    }
}
