//! H-136 — a native link attempt that the server started: the provider ID
//! token must carry the server's nonce and must have been issued, for a sign-in
//! made, after the start. Without a `state` the link is as it was.

#[macro_use]
#[path = "support/link_world.rs"]
mod link_world;
use link_world::*;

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

const NATIVE: &str = "/api/v1/users/me/federation-links/native";

async fn native(
    app: &impl TestApp,
    token: &str,
    provider: &str,
    (id_token, nonce): (&str, &str),
    state: Value,
) -> (u16, Value) {
    let mut body = json!({
        "provider": provider, "id_token": id_token, "nonce": nonce,
        "current_password": fixture_password(),
    });
    if !state.is_null() {
        body["state"] = state;
    }
    let (status, body, _) = call(app, req("POST", NATIVE, token, "", Some(body))).await;
    (status, body)
}

/// A nonce of its own for each sign-in, never a literal.
fn fresh_nonce() -> String {
    Uuid::new_v4().simple().to_string()
}

/// An ID token from an earlier sign-in, obtained by some other part of the app.
fn earlier(idp: &Idp, sub: &str, nonce: &str) -> String {
    let now = now_secs();
    idp.native_token(
        sub,
        nonce,
        json!({ "iat": now - 200, "auth_time": now - 3600 }),
    )
}

/// A `state` that names no attempt of the caller is refused, not ignored.
#[actix_rt::test]
async fn a_state_that_was_never_started_is_refused() {
    let w = world().await;
    let admin = w.user(w.tenant_id, "admin", None).await;
    let idp = Idp::start().await;
    let app = app!(w);
    let okta = create_provider(&app, &w, &w.token(admin, w.tenant_id), &idp, true).await;
    let alice = w.user(w.tenant_id, "alice", None).await;
    let token = w.token(alice, w.tenant_id);
    let nonce = fresh_nonce();
    let id_token = earlier(&idp, "alice-1", &nonce);
    let (status, body) = native(
        &app,
        &token,
        &okta,
        (&id_token, &nonce),
        json!(Uuid::new_v4().simple().to_string()),
    )
    .await;
    assert_eq!(status, 401, "{body}");
    assert_eq!(w.links_of(alice).await, 0);
}

/// Without a `state`: exactly the operation of 1.7.1, an earlier sign-in and
/// token included.
#[actix_rt::test]
async fn without_a_state_the_native_link_is_as_before() {
    let w = world().await;
    let admin = w.user(w.tenant_id, "admin", None).await;
    let idp = Idp::start().await;
    let app = app!(w);
    let okta = create_provider(&app, &w, &w.token(admin, w.tenant_id), &idp, true).await;
    let alice = w.user(w.tenant_id, "alice", None).await;
    let token = w.token(alice, w.tenant_id);
    let nonce = fresh_nonce();
    let id_token = earlier(&idp, "alice-1", &nonce);
    let (status, body) = native(&app, &token, &okta, (&id_token, &nonce), Value::Null).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(w.links_of(alice).await, 1);
}

/// N-025 — a deployment may end the state-less form: the age of the sign-in
/// and the attempt are then always checked.
#[actix_rt::test]
async fn a_deployment_may_require_the_state() {
    let mut w = world().await;
    w.auth.require_native_link_state = true;
    let admin = w.user(w.tenant_id, "admin", None).await;
    let idp = Idp::start().await;
    let app = app!(w);
    let okta = create_provider(&app, &w, &w.token(admin, w.tenant_id), &idp, true).await;
    let alice = w.user(w.tenant_id, "alice", None).await;
    let token = w.token(alice, w.tenant_id);
    let nonce = fresh_nonce();
    let id_token = earlier(&idp, "alice-1", &nonce);
    let (status, body) = native(&app, &token, &okta, (&id_token, &nonce), Value::Null).await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(w.links_of(alice).await, 0);
}

async fn begin(app: &impl TestApp, token: &str, provider: &str) -> (u16, Value) {
    let uri = format!("{NATIVE}/start");
    let body = json!({ "provider": provider });
    let (status, body, _) = call(app, req("POST", &uri, token, "", Some(body))).await;
    (status, body)
}

/// An access token of the session `session`.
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

#[actix_rt::test]
async fn a_started_attempt_links_the_sign_in_it_asked_for_once() {
    let w = world().await;
    let admin = w.user(w.tenant_id, "admin", None).await;
    let idp = Idp::start().await;
    let app = app!(w);
    let okta = create_provider(&app, &w, &w.token(admin, w.tenant_id), &idp, true).await;
    let alice = w.user(w.tenant_id, "alice", None).await;
    let token = session_token(&w, alice, Uuid::new_v4());

    let (status, started) = begin(&app, &token, &okta).await;
    assert_eq!(status, 200, "{started}");
    assert_eq!(started["expires_in_secs"], 600);
    let nonce = started["nonce"].as_str().unwrap();
    assert_eq!(
        started["nonce_sha256"],
        hex::encode(Sha256::digest(nonce.as_bytes()))
    );
    // The provider that is linked need not state when the person signed in.
    let id_token = idp.native_token("alice-1", nonce, json!({}));
    let state = started["state"].clone();
    let (status, body) = native(&app, &token, &okta, (&id_token, nonce), state.clone()).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["already_linked"], false);
    assert_eq!(w.links_of(alice).await, 1);

    let again = idp.native_token("alice-1", nonce, json!({ "jti": "2" }));
    let (status, body) = native(&app, &token, &okta, (&again, nonce), state).await;
    assert_eq!(status, 401, "the attempt is spent: {body}");

    let mut res = w.db.query("SELECT metadata FROM audit_log").await.unwrap();
    let audited = format!("{:?}", res.take::<Vec<Value>>(0).unwrap());
    assert!(!audited.contains(nonce), "no nonce in the audit trail");
}

/// Each check of a started attempt; a refused one is spent.
#[actix_rt::test]
async fn a_started_attempt_refuses_every_other_answer() {
    let w = world().await;
    let admin = w.user(w.tenant_id, "admin", None).await;
    let idp = Idp::start().await;
    let other_idp = Idp::start().await;
    let app = app!(w);
    let admin_token = w.token(admin, w.tenant_id);
    let okta = create_provider(&app, &w, &admin_token, &idp, true).await;
    let entra = create_provider(&app, &w, &admin_token, &other_idp, true).await;
    let alice = w.user(w.tenant_id, "alice", None).await;
    let mallory = w.user(w.tenant_id, "mallory", None).await;
    let token = session_token(&w, alice, Uuid::new_v4());

    let now = now_secs();
    #[derive(Clone, Copy, PartialEq, Debug)]
    enum Twist {
        Claims(i64, Option<i64>),
        OwnNonce,
        OtherProvider,
        OtherSession,
        OtherAccount,
        WrongPassword,
    }
    use Twist::*;
    for (twist, expected) in [
        // Issued before the start, by more than the clock difference.
        (Claims(-90, None), 401),
        // Issued now, for a sign-in made before.
        (Claims(0, Some(-3600)), 401),
        (OwnNonce, 401),
        (OtherProvider, 401),
        (OtherSession, 401),
        (OtherAccount, 401),
        (WrongPassword, 401),
        (Claims(-50, Some(-50)), 200),
    ] {
        let (status, started) = begin(&app, &token, &okta).await;
        assert_eq!(status, 200, "{started}");
        let state = &started["state"];
        let nonce = started["nonce"].as_str().unwrap();
        let sub = format!("s{}", Uuid::new_v4().simple());
        let mut claims = json!({});
        if let Claims(iat, auth_time) = twist {
            claims["iat"] = json!(now as i64 + iat);
            if let Some(at) = auth_time {
                claims["auth_time"] = json!(now as i64 + at);
            }
        }
        let used_nonce = if twist == OwnNonce {
            "app-nonce"
        } else {
            nonce
        };
        let (signer, provider) = if twist == OtherProvider {
            (&other_idp, &entra)
        } else {
            (&idp, &okta)
        };
        let id_token = signer.native_token(&sub, used_nonce, claims);
        let caller = match twist {
            OtherSession => w.token(alice, w.tenant_id),
            OtherAccount => w.token(mallory, w.tenant_id),
            _ => token.clone(),
        };
        let presented = (id_token.as_str(), used_nonce);
        if twist == WrongPassword {
            let body = json!({
                "provider": provider, "id_token": id_token, "nonce": nonce,
                "state": state, "current_password": axiam_test_support::other_password(),
            });
            let (status, ..) = call(&app, req("POST", NATIVE, &token, "", Some(body))).await;
            assert_eq!(status, 401);
            // Not reached, so not spent.
            let (status, body) = native(&app, &token, &okta, presented, state.clone()).await;
            assert_eq!(status, 200, "{body}");
            continue;
        }
        let (status, body) = native(&app, &caller, provider, presented, state.clone()).await;
        assert_eq!(status, expected, "{twist:?}: {body}");
        if expected == 401 {
            let fresh = idp.native_token(&sub, nonce, json!({}));
            let (status, _) = native(&app, &token, &okta, (&fresh, nonce), state.clone()).await;
            assert_eq!(status, 401, "{twist:?}: the attempt is spent");
        }
    }
    assert_eq!(w.links_of(alice).await, 2, "the two accepted ones");
    assert_eq!(w.links_of(mallory).await, 0);
}

/// A native attempt's `state` is no browser link, step-up or sign-in, and
/// theirs is no native attempt.
#[actix_rt::test]
async fn a_native_attempt_is_not_exchanged_with_another_flow() {
    let w = world().await;
    let admin = w.user(w.tenant_id, "admin", None).await;
    let idp = Idp::start().await;
    let app = app!(w);
    let okta = create_provider(&app, &w, &w.token(admin, w.tenant_id), &idp, true).await;
    let alice = w.user(w.tenant_id, "alice", None).await;
    let token = session_token(&w, alice, Uuid::new_v4());
    for uri in [
        "/api/v1/users/me/federation-links/complete",
        "/api/v1/users/me/federation-links/step-up/complete",
        "/api/v1/auth/federation/oidc/callback",
    ] {
        let (_, started) = begin(&app, &token, &okta).await;
        let body = json!({ "state": started["state"], "code": "x", "callback_config_id": okta });
        let (status, body, _) = call(&app, req("POST", uri, &token, "", Some(body))).await;
        assert_eq!(status, 401, "{uri}: {body}");
    }
    let (status, linking, _) = start(&app, &token, &okta, json!({})).await;
    assert_eq!(status, 200, "{linking}");
    let nonce = query_param(linking["authorize_url"].as_str().unwrap(), "nonce");
    let id_token = idp.native_token("alice-1", &nonce, json!({}));
    let presented = (id_token.as_str(), nonce.as_str());
    let (status, body) = native(&app, &token, &okta, presented, linking["state"].clone()).await;
    assert_eq!(status, 401, "{body}");
    let (status, body) = native(&app, &token, &okta, presented, json!("")).await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(w.links_of(alice).await, 0);
}

/// A provider that takes no native ID token is refused at the start, as at the
/// link, and nothing is recorded.
#[actix_rt::test]
async fn a_provider_without_native_trust_starts_no_attempt() {
    let w = world().await;
    let admin = w.user(w.tenant_id, "admin", None).await;
    let idp = Idp::start().await;
    let app = app!(w);
    let okta = create_provider(&app, &w, &w.token(admin, w.tenant_id), &idp, false).await;
    let token = w.token(admin, w.tenant_id);
    for provider in [okta.as_str(), "nobody", ""] {
        let (status, body) = begin(&app, &token, provider).await;
        assert_eq!(status, 400, "{provider}: {body}");
    }
    let rows = w
        .count(
            "SELECT state FROM federation_login_state WHERE $user_id != NONE",
            admin,
        )
        .await;
    assert_eq!(rows, 0);
}
