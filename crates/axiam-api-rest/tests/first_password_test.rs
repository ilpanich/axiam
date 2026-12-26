//! H-134 — the first password by reset mail: an account whose provider links
//! are all plain OAuth2 sets a password with "Forgot password", once AXIAM's
//! own mail has verified its address, and confirms changes to its links with
//! that password from then on.
//!
//! Which links leave the reset available is decided in
//! `axiam_auth::password_reset::may_reset`, whose tests walk every case; these
//! drive the routes.

#[macro_use]
#[path = "support/link_world.rs"]
mod link_world;
use link_world::*;

#[path = "support/after_answer.rs"]
mod after_answer;
use after_answer::{settle, wait_until};

const FIRST_PASSWORD: &str = "FirstStr0ngPassword77"; // gitleaks:allow

fn public(uri: &str, cookies: &str, body: Value) -> actix_http::Request {
    test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(uri)
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}{cookies}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(body)
        .to_request()
}

/// A sign-in at the plain OAuth2 provider; returns the status, the body and
/// the session's cookies.
async fn oauth2_sign_in<S>(
    app: &S,
    w: &World,
    idp: &Idp,
    config_id: &str,
    code: &str,
    sub: &str,
) -> (u16, Value, String)
where
    S: actix_web::dev::Service<
            actix_http::Request,
            Response = actix_web::dev::ServiceResponse,
            Error = actix_web::Error,
        >,
{
    let (status, started, cookies) = call(
        app,
        public(
            "/api/v1/auth/federation/oauth2/start",
            "",
            json!({
                "org_id": w.org_id,
                "tenant_id": w.tenant_id,
                "federation_config_id": config_id,
                "redirect_uri": SPA_CALLBACK,
            }),
        ),
    )
    .await;
    assert_eq!(status, 200, "sign-in start: {started}");
    idp.answer_oauth2_code(code, sub).await;
    call(
        app,
        public(
            "/api/v1/auth/federation/oauth2/callback",
            &cookies,
            json!({ "state": started["state"], "code": code }),
        ),
    )
    .await
}

fn token_of(mails: &[OutboundMailMessage]) -> String {
    mails.last().expect("a mail").template_context["token"]
        .as_str()
        .expect("a token")
        .to_owned()
}

/// From a first sign-in at a GitHub-like provider to a linked second one.
#[actix_rt::test]
async fn an_account_of_an_oauth2_provider_sets_a_password_and_links_a_second_provider() {
    let w = world().await;
    let admin = w.user(w.tenant_id, "admin", None).await;
    let admin_token = w.token(admin, w.tenant_id);
    let idp = Idp::start().await;
    let app = app!(w);
    let github = create_oauth2_provider(&app, &admin_token, &idp, "GitHub").await;
    let okta = create_provider(&app, &w, &admin_token, &idp, false).await;

    let (status, body, session) = oauth2_sign_in(&app, &w, &idp, &github, "gh-1", "octo").await;
    assert_eq!(status, 200, "{body}");
    let user_id = w.user_id_by_email("octo@idp.example").await;
    let token = w.token(user_id, w.tenant_id);

    // The provider says the address is verified; AXIAM has not verified it.
    let forgot = || {
        public(
            "/api/v1/auth/reset",
            "",
            json!({ "tenant_id": w.tenant_id, "email": "octo@idp.example" }),
        )
    };
    let (status, body, _) = call(&app, forgot()).await;
    assert_eq!((status, &body), (200, &json!({ "sent": true })));
    settle().await;
    assert!(w.mail.of_type("password_reset").is_empty(), "not verified");

    // Profile, "Resend verification email", and the link in it.
    let (status, body, _) = call(
        &app,
        req(
            "POST",
            "/api/v1/users/me/resend-verification",
            &token,
            "",
            None,
        ),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let verification = token_of(&w.mail.of_type("email_verification"));
    let (status, body, _) = call(
        &app,
        public(
            "/api/v1/auth/verify-email",
            "",
            json!({ "tenant_id": w.tenant_id, "token": verification }),
        ),
    )
    .await;
    assert_eq!(status, 200, "{body}");

    // "Forgot password".
    let (status, body, _) = call(&app, forgot()).await;
    assert_eq!((status, &body), (200, &json!({ "sent": true })));
    wait_until(|| !w.mail.of_type("password_reset").is_empty()).await;
    let mails = w.mail.of_type("password_reset");
    assert_eq!(mails.len(), 1);
    assert_eq!(mails[0].user_id, user_id);
    let (status, body, _) = call(
        &app,
        public(
            "/api/v1/auth/reset/confirm",
            "",
            json!({
                "tenant_id": w.tenant_id,
                "token": token_of(&mails),
                "new_password": FIRST_PASSWORD,
            }),
        ),
    )
    .await;
    assert_eq!(status, 200, "{body}");

    // The earlier sessions are over; both ways in work, and the link is kept.
    let sessions = w
        .count("SELECT id FROM session WHERE user_id = $user_id", user_id)
        .await;
    assert_eq!(sessions, 0, "every session ended");
    let (status, ..) = call(
        &app,
        public(
            "/api/v1/auth/refresh",
            &session,
            json!({ "tenant_id": w.tenant_id, "org_id": w.org_id }),
        ),
    )
    .await;
    assert_eq!(status, 401, "the old refresh token is refused");
    assert_eq!(w.links_of(user_id).await, 1, "the link is kept");
    let login = |password: &'static str| {
        public(
            "/api/v1/auth/login",
            "",
            json!({
                "tenant_id": w.tenant_id,
                "org_id": w.org_id,
                "username_or_email": "octo@idp.example",
                "password": password,
            }),
        )
    };
    let (status, body, _) = call(&app, login(FIRST_PASSWORD)).await;
    assert_eq!(status, 200, "sign-in with the password: {body}");
    let (status, body, _) = oauth2_sign_in(&app, &w, &idp, &github, "gh-2", "octo").await;
    assert_eq!(status, 200, "sign-in with the provider: {body}");

    // A wrong password counts now.
    let (status, ..) = call(&app, login("wrong")).await;
    assert_eq!(status, 401);
    let account = SurrealUserRepository::new(w.db.clone())
        .get_by_id(w.tenant_id, user_id)
        .await
        .unwrap();
    assert_eq!(account.failed_login_attempts, 1);

    // And the password confirms linking a second provider.
    let (status, started, cookies) = start(
        &app,
        &token,
        &okta,
        json!({ "current_password": FIRST_PASSWORD }),
    )
    .await;
    assert_eq!(status, 200, "{started}");
    idp.answer_code(
        "okta-1",
        "octo-at-okta",
        &query_param(started["authorize_url"].as_str().unwrap(), "nonce"),
    )
    .await;
    let (status, body, _) = call(
        &app,
        req(
            "POST",
            "/api/v1/users/me/federation-links/complete",
            &token,
            &cookies,
            Some(json!({ "state": started["state"], "code": "okta-1" })),
        ),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(w.links_of(user_id).await, 2);
}

/// The routes answer an excluded account as an unknown address, and an
/// excluded account's planted link as an invalid one.
#[actix_rt::test]
async fn an_account_with_an_openid_connect_link_gets_no_reset() {
    let w = world().await;
    let admin = w.user(w.tenant_id, "admin", None).await;
    let admin_token = w.token(admin, w.tenant_id);
    let idp = Idp::start().await;
    let app = app!(w);
    let okta = create_provider(&app, &w, &admin_token, &idp, false).await;
    let user_id = jit_sign_in(&app, &w, &idp, &okta, "worker").await;
    SurrealUserRepository::new(w.db.clone())
        .update(
            w.tenant_id,
            user_id,
            UpdateUser {
                email_verified_at: Some(Some(chrono::Utc::now())),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let mut answers = Vec::new();
    for email in ["worker@idp.example", "nobody@idp.example"] {
        let r = public(
            "/api/v1/auth/reset",
            "",
            json!({ "tenant_id": w.tenant_id, "email": email }),
        );
        answers.push(call(&app, r).await);
    }
    assert_eq!(answers[0], answers[1]);
    assert_eq!(answers[0].0, 200);
    settle().await;
    assert!(w.mail.of_type("password_reset").is_empty());
}

/// The administrator's way, for the accounts the reset mail excludes: the
/// links are removed, the address verified, the password reset.
#[actix_rt::test]
async fn an_administrator_can_open_the_reset_by_removing_the_links() {
    let w = world().await;
    let admin = w.user(w.tenant_id, "admin", None).await;
    let admin_token = w.token(admin, w.tenant_id);
    let idp = Idp::start().await;
    let app = app!(w);
    let okta = create_provider(&app, &w, &admin_token, &idp, false).await;
    let user_id = jit_sign_in(&app, &w, &idp, &okta, "worker").await;
    let link = SurrealFederationLinkRepository::new(w.db.clone())
        .get_by_user_id(w.tenant_id, user_id)
        .await
        .unwrap()[0]
        .id;

    let uri = format!("/api/v1/federation-links/{link}");
    let (status, body, _) = call(&app, req("DELETE", &uri, &admin_token, "", None)).await;
    assert_eq!(status, 204, "{body}");

    let address = json!({ "tenant_id": w.tenant_id, "email": "worker@idp.example" });
    let r = public("/api/v1/auth/resend-verification", "", address.clone());
    assert_eq!(call(&app, r).await.0, 200);
    wait_until(|| !w.mail.of_type("email_verification").is_empty()).await;
    let r = public(
        "/api/v1/auth/verify-email",
        "",
        json!({
            "tenant_id": w.tenant_id,
            "token": token_of(&w.mail.of_type("email_verification")),
        }),
    );
    assert_eq!(call(&app, r).await.0, 200);

    let r = public("/api/v1/auth/reset", "", address);
    assert_eq!(call(&app, r).await.0, 200);
    wait_until(|| !w.mail.of_type("password_reset").is_empty()).await;
    let r = public(
        "/api/v1/auth/reset/confirm",
        "",
        json!({
            "tenant_id": w.tenant_id,
            "token": token_of(&w.mail.of_type("password_reset")),
            "new_password": FIRST_PASSWORD,
        }),
    );
    let (status, body, _) = call(&app, r).await;
    assert_eq!(status, 200, "{body}");

    let token = w.token(user_id, w.tenant_id);
    let (status, body, _) = start(
        &app,
        &token,
        &okta,
        json!({ "current_password": FIRST_PASSWORD }),
    )
    .await;
    assert_eq!(status, 200, "links again with the password: {body}");
}
