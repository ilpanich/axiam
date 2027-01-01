//! LINK-AT-SIGN-IN — a first sign-in through a provider whose address already
//! has an account is answered with an offer, and the provider is linked once
//! the person has signed in to that account: never by the address alone, and
//! never before a complete sign-in made after the offer.

#[macro_use]
#[path = "support/link_world.rs"]
mod link_world;
use link_world::*;

#[cfg(feature = "saml")]
#[macro_use]
#[path = "support/saml_world.rs"]
mod saml_world;

#[path = "support/event_gate.rs"]
mod event_gate;

use axiam_core::models::session::{Amr, CreateSession};
use axiam_core::models::settings::system_defaults;
use axiam_core::models::user::UserStatus;
use axiam_core::repository::{SessionRepository, SettingsRepository};
use axiam_db::{SurrealSessionRepository, SurrealSettingsRepository};
use std::sync::atomic::{AtomicU32, Ordering};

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

const OFFER: &str = "/api/v1/auth/federation/link-offer";
const DECLINE: &str = "/api/v1/auth/federation/link-offer/decline";
const COMPLETE: &str = "/api/v1/users/me/federation-links/offer/complete";
const LINKS: &str = "/api/v1/users/me/federation-links";

// ---------------------------------------------------------------------------
// A browser
// ---------------------------------------------------------------------------

/// Every request comes from another address, so that no per-address budget
/// ends a test that is about something else.
fn next_peer() -> SocketAddr {
    static N: AtomicU32 = AtomicU32::new(1);
    let n = N.fetch_add(1, Ordering::Relaxed);
    SocketAddr::from(([10, (n >> 16) as u8, (n >> 8) as u8, n as u8], 40000))
}

struct Answer {
    status: u16,
    body: Value,
    /// Every header but the cookies, sorted.
    headers: Vec<(String, String)>,
    /// `; name=value` for every cookie set.
    cookies: String,
}

/// The value of `name` in a `; name=value` jar, the newest one.
fn cookie(jar: &str, name: &str) -> Option<String> {
    jar.split("; ")
        .filter_map(|kv| kv.split_once('='))
        .filter(|(k, _)| *k == name)
        .last()
        .map(|(_, v)| v.to_owned())
}

/// `POST uri` with the cookies of `jar`, and the CSRF header a page would send.
async fn post_from(
    app: &impl TestApp,
    peer: SocketAddr,
    uri: &str,
    jar: &str,
    body: Value,
) -> Answer {
    let mut r = test::TestRequest::post().peer_addr(peer).uri(uri);
    if !jar.is_empty() {
        r = r.insert_header(("Cookie", jar.trim_start_matches("; ").to_owned()));
    }
    if let Some(csrf) = cookie(jar, "axiam_csrf") {
        r = r.insert_header(("X-CSRF-Token", csrf));
    }
    let resp = test::call_service(app, r.set_json(body).to_request()).await;
    let mut headers: Vec<(String, String)> = resp
        .headers()
        .iter()
        .filter(|(k, _)| k.as_str() != "set-cookie")
        .map(|(k, v)| (k.to_string(), v.to_str().unwrap().to_owned()))
        .collect();
    headers.sort();
    let cookies = resp
        .headers()
        .get_all("set-cookie")
        .filter_map(|v| v.to_str().ok()?.split(';').next())
        .map(|kv| format!("; {kv}"))
        .collect();
    let status = resp.status().as_u16();
    let bytes = test::read_body(resp).await;
    Answer {
        status,
        body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        headers,
        cookies,
    }
}

async fn post(app: &impl TestApp, uri: &str, jar: &str, body: Value) -> Answer {
    post_from(app, next_peer(), uri, jar, body).await
}

/// Who signs in at the provider.
struct Person<'a> {
    sub: &'a str,
    email: &'a str,
    name: Option<&'a str>,
}

const ALICE_AT_IDP: Person<'static> = Person {
    sub: "idp-subject-4711",
    email: "alice@example.com",
    name: Some("Alice Example"),
};

/// Start a provider sign-in; answers the start's body and the browser's jar.
async fn begin(
    app: &impl TestApp,
    w: &World,
    tenant_id: Uuid,
    config: &str,
    door: &str,
) -> (Value, String) {
    let started = post(
        app,
        &format!("/api/v1/auth/federation/{door}/start"),
        "",
        json!({
            "org_id": w.org_id,
            "tenant_id": tenant_id,
            "federation_config_id": config,
            "redirect_uri": SPA_CALLBACK,
        }),
    )
    .await;
    assert_eq!(started.status, 200);
    (started.body, started.cookies)
}

/// Sign in as `person` through the OpenID Connect provider. Answers the
/// callback's answer and the browser's jar.
async fn oidc_sign_in_at(
    app: &impl TestApp,
    w: &World,
    tenant_id: Uuid,
    idp: &Idp,
    config: &str,
    person: &Person<'_>,
) -> (Answer, String) {
    let (started, jar) = begin(app, w, tenant_id, config, "oidc").await;
    let code = format!("c{}", Uuid::new_v4().simple());
    let nonce = query_param(started["authorize_url"].as_str().unwrap(), "nonce");
    let mut claims = json!({ "email": person.email, "auth_time": now_secs() });
    if let Some(name) = person.name {
        claims["name"] = name.into();
    }
    idp.answer_code_with(&code, person.sub, &nonce, claims)
        .await;
    let body = json!({ "state": started["state"], "code": code, "callback_config_id": callback_id(&started) });
    let answer = post(app, "/api/v1/auth/federation/oidc/callback", &jar, body).await;
    (answer, jar)
}

async fn oidc_sign_in(
    app: &impl TestApp,
    w: &World,
    idp: &Idp,
    config: &str,
    person: &Person<'_>,
) -> (Answer, String) {
    oidc_sign_in_at(app, w, w.tenant_id, idp, config, person).await
}

/// The offer of a refused sign-in.
fn offer_of(answer: &Answer) -> String {
    assert_eq!(answer.status, 409);
    answer.body["link_offer"]
        .as_str()
        .expect("a refused sign-in carries an offer")
        .to_owned()
}

/// A refused sign-in of [`ALICE_AT_IDP`]: the offer and the browser's jar.
async fn offered(app: &impl TestApp, w: &World, idp: &Idp, config: &str) -> (String, String) {
    let (answer, jar) = oidc_sign_in(app, w, idp, config, &ALICE_AT_IDP).await;
    (offer_of(&answer), jar)
}

fn login_body(w: &World, tenant_id: Uuid, name: &str, password: &str) -> Value {
    json!({
        "org_id": w.org_id,
        "tenant_id": tenant_id,
        "username_or_email": name,
        "password": password,
    })
}

/// Sign in with a password. Answers the browser's jar with the session in it.
async fn sign_in(app: &impl TestApp, w: &World, jar: &str, name: &str, password: &str) -> String {
    let body = login_body(w, w.tenant_id, name, password);
    let answer = post(app, "/api/v1/auth/login", jar, body).await;
    assert_eq!(answer.status, 200);
    format!("{jar}{}", answer.cookies)
}

async fn complete(app: &impl TestApp, jar: &str, offer: &str, proof: Value) -> Answer {
    let mut body = json!({ "offer": offer });
    for (k, v) in proof.as_object().unwrap() {
        body[k] = v.clone();
    }
    post(app, COMPLETE, jar, body).await
}

/// `; cookies` of a session the test makes itself: signed in `secs_ago`
/// seconds ago, with `amr`.
async fn session(w: &World, user_id: Uuid, amr: Vec<Amr>, secs_ago: i64) -> String {
    let created = SurrealSessionRepository::new(w.db.clone())
        .create(CreateSession {
            tenant_id: w.tenant_id,
            user_id,
            token_hash: Uuid::new_v4().to_string(),
            ip_address: None,
            user_agent: None,
            expires_at: chrono::Utc::now() + chrono::Duration::hours(1),
            authenticated_at: chrono::Utc::now() - chrono::Duration::seconds(secs_ago),
            amr,
            browser_token_hash: None,
            lineage_id: None,
        })
        .await
        .unwrap();
    let token = issue_access_token(
        user_id,
        w.tenant_id,
        w.org_id,
        &[],
        &w.auth,
        created.id.to_string(),
        axiam_auth::token::AUD_USER,
    )
    .unwrap();
    format!("; axiam_access={token}; axiam_csrf={CSRF_TOKEN}")
}

// ---------------------------------------------------------------------------
// What the tests assert again and again
// ---------------------------------------------------------------------------

async fn rows(w: &World, table: &str) -> usize {
    let mut res =
        w.db.query(format!("SELECT id.id() AS id FROM {table}"))
            .await
            .unwrap();
    res.take::<Vec<Value>>(0).unwrap().len()
}

async fn run(w: &World, statement: &str) {
    w.db.query(statement.to_owned())
        .await
        .unwrap()
        .check()
        .unwrap();
}

async fn set_user(w: &World, user_id: Uuid, change: UpdateUser) {
    SurrealUserRepository::new(w.db.clone())
        .update(w.tenant_id, user_id, change)
        .await
        .unwrap();
}

/// The one answer about an offer that cannot be used.
fn assert_offer_invalid(answer: &Answer, case: &str) {
    assert_eq!(answer.status, 401, "{case}");
    assert_eq!(
        answer.body,
        json!({
            "error": "authentication_failed",
            "message": answer.body["message"],
            "reason_code": "link_offer_invalid",
        }),
        "{case}"
    );
    assert!(
        answer.body["message"]
            .as_str()
            .unwrap()
            .ends_with("this offer has expired; sign in with the provider again"),
        "{case}"
    );
}

async fn refusal_reasons(w: &World) -> Vec<String> {
    let mut reasons: Vec<String> = w
        .audit_rows("federation.link_offer_refused")
        .await
        .iter()
        .map(|r| r["metadata"]["reason"].as_str().unwrap().to_owned())
        .collect();
    reasons.sort();
    reasons
}

macro_rules! set_up {
    ($w:ident, $idp:ident, $app:ident, $okta:ident, $alice:ident) => {
        let $w = world().await;
        set_up!(@rest $w, $idp, $app, $okta, $alice, app!($w));
    };
    (@rest $w:ident, $idp:ident, $app:ident, $okta:ident, $alice:ident, $make:expr) => {
        let admin = $w.user($w.tenant_id, "admin", None).await;
        let $idp = Idp::start().await;
        let $app = $make;
        let $okta = create_provider(&$app, &$w, &$w.token(admin, $w.tenant_id), &$idp, false).await;
        let $alice = $w.user($w.tenant_id, "alice", None).await;
    };
}

// ---------------------------------------------------------------------------
// The offer
// ---------------------------------------------------------------------------

/// The refusal says as much as it always did, and the same for every kind of
/// account, whatever its state; only the token differs.
#[actix_rt::test]
async fn the_offer_is_the_same_for_every_kind_of_account() {
    set_up!(w, idp, app, okta, alice);
    let admin = w.user_id_by_email("admin@example.com").await;
    let github = create_oauth2_provider(&app, &w.token(admin, w.tenant_id), &idp, "GitHub").await;
    let users = SurrealUserRepository::new(w.db.clone());
    let status = |status| UpdateUser {
        status: Some(status),
        ..Default::default()
    };
    let mut answers: Vec<(&str, Answer, Answer, Answer)> = Vec::new();
    for case in [
        "password",
        "unverified",
        "locked",
        "inactive",
        "lockout",
        "provider only",
        "directory",
    ] {
        match case {
            "password" => w.verify_email(alice).await,
            "unverified" => run(&w, "UPDATE user SET email_verified_at = NONE").await,
            "locked" => set_user(&w, alice, status(UserStatus::Locked)).await,
            "inactive" => set_user(&w, alice, status(UserStatus::Inactive)).await,
            "lockout" => {
                let until = chrono::Utc::now() + chrono::Duration::hours(1);
                let change = UpdateUser {
                    locked_until: Some(Some(until)),
                    ..status(UserStatus::Active)
                };
                set_user(&w, alice, change).await;
            }
            "provider only" => {
                users
                    .mark_federation_provisioned(w.tenant_id, alice)
                    .await
                    .unwrap();
            }
            _ => {
                users
                    .mark_directory_account(w.tenant_id, alice, ENTRY)
                    .await
                    .unwrap();
            }
        }
        let (oidc, jar) = oidc_sign_in(&app, &w, &idp, &okta, &ALICE_AT_IDP).await;
        let mut described = post(&app, OFFER, &jar, json!({ "offer": offer_of(&oidc) })).await;
        assert_eq!(described.status, 200, "{case}");
        assert_eq!(cookie(&described.cookies, "axiam_access"), None);
        described.body["expires_in_secs"] = json!(0);

        let (started, jar) = begin(&app, &w, w.tenant_id, &github, "oauth2").await;
        let code = format!("g{}", Uuid::new_v4().simple());
        answer_github(&idp, &code, "alice@example.com").await;
        let body = json!({ "state": started["state"], "code": code, "callback_config_id": callback_id(&started) });
        let oauth2 = post(&app, "/api/v1/auth/federation/oauth2/callback", &jar, body).await;
        answers.push((case, oidc, oauth2, described));
    }
    let mut tokens = std::collections::HashSet::new();
    for (case, oidc, oauth2, _) in &mut answers {
        for answer in [oidc, oauth2] {
            let token = offer_of(answer);
            assert!(tokens.insert(token.clone()), "a token is never repeated");
            assert_eq!(URL_SAFE_NO_PAD.decode(token).unwrap().len(), 32, "{case}");
            answer.body["link_offer"] = json!("…");
            assert_eq!(answer.cookies, "", "{case}");
        }
    }
    let (_, first_oidc, first_oauth2, first_described) = &answers[0];
    assert_eq!(first_oidc.body["error"], "conflict");
    let message = first_oidc.body["message"].as_str().unwrap();
    assert!(message.contains("This account is not linked"), "{message}");
    assert_eq!(first_oidc.body.as_object().unwrap().len(), 3);
    assert!(
        first_oidc
            .headers
            .contains(&("cache-control".into(), "no-store".into()))
    );
    for (case, oidc, oauth2, described) in &answers[1..] {
        for (one, other) in [
            (first_oidc, oidc),
            (first_oauth2, oauth2),
            (first_described, described),
        ] {
            assert_eq!(
                (one.status, &one.body, &one.headers),
                (other.status, &other.body, &other.headers),
                "{case}"
            );
        }
    }
    assert_eq!(rows(&w, "session").await, 0);
    assert_eq!(rows(&w, "federation_link").await, 0);
    assert_eq!(rows(&w, "user").await, 2);
}

/// The plain OAuth2 side answers `code` with one GitHub account.
async fn answer_github(idp: &Idp, code: &str, email: &str) {
    let access_token = format!("at-{code}");
    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .and(body_string_contains(format!("code={code}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": access_token, "token_type": "Bearer",
        })))
        .mount(&idp.server)
        .await;
    Mock::given(method("GET"))
        .and(path("/userinfo"))
        .and(header("Authorization", format!("Bearer {access_token}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "sub": "gh-583231", "email": email, "email_verified": true,
        })))
        .mount(&idp.server)
        .await;
}

/// A made-up address belongs to nobody the person could sign in as: the
/// refusal is then what it was before there were offers.
#[actix_rt::test]
async fn no_offer_for_a_made_up_address() {
    set_up!(w, idp, app, okta, alice);
    let person = Person {
        email: "u-1@federated.local",
        ..ALICE_AT_IDP
    };
    let change = UpdateUser {
        email: Some(person.email.into()),
        ..Default::default()
    };
    set_user(&w, alice, change).await;
    let (answer, _) = oidc_sign_in(&app, &w, &idp, &okta, &person).await;
    assert_eq!(answer.status, 409);
    assert_eq!(answer.body["error"], "conflict");
    assert_eq!(answer.body.as_object().unwrap().len(), 2);
    assert_eq!(rows(&w, "federation_link_offer").await, 0);
    assert!(w.audit_rows("federation.link_offered").await.is_empty());
}

/// The description repeats the provider's words and says where to sign in; it
/// can be read again, and only by the browser it was made in.
#[actix_rt::test]
async fn the_description_repeats_what_the_provider_said() {
    set_up!(w, idp, app, okta, _alice);
    let (offer, jar) = offered(&app, &w, &idp, &okta).await;
    for _ in 0..2 {
        let answer = post(&app, OFFER, &jar, json!({ "offer": offer })).await;
        assert_eq!(answer.status, 200);
        let left = answer.body["expires_in_secs"].as_i64().unwrap();
        assert!((840..=900).contains(&left), "{left}");
        assert_eq!(
            answer.body,
            json!({
                "provider_name": "MockIdP",
                "provider_kind": answer.body["provider_kind"],
                "federation_config_id": okta,
                "external_account": "alice@example.com",
                "external_name": "Alice Example",
                "email": "alice@example.com",
                "org_slug": "link-org",
                "tenant_slug": "link-tenant",
                "expires_in_secs": left,
            })
        );
        assert!(
            answer
                .headers
                .contains(&("cache-control".into(), "no-store".into()))
        );
        let name = jar.trim_start_matches("; ").split('=').next().unwrap();
        assert_eq!(
            cookie(&answer.cookies, name),
            cookie(&jar, name),
            "the binding is renewed, not replaced"
        );
    }

    // Without a name the address alone would not tell whose account it is.
    let nameless = Person {
        name: None,
        ..ALICE_AT_IDP
    };
    let (answer, jar) = oidc_sign_in(&app, &w, &idp, &okta, &nameless).await;
    let body = json!({ "offer": offer_of(&answer) });
    let answer = post(&app, OFFER, &jar, body).await;
    assert!(
        answer.body.get("external_name").is_none(),
        "the request is answered as expected"
    );
    let account = answer.body["external_account"].as_str().unwrap();
    assert!(account.ends_with("4711"), "the end of the id is shown");
    assert!(!account.contains("subject"), "the start of the id is not");
}

/// Every reason an offer cannot be used gives the same answer, on all three
/// routes; the audit trail holds the reason.
#[actix_rt::test]
async fn an_offer_that_cannot_be_used_has_one_answer() {
    set_up!(w, idp, app, okta, alice);
    let mut seen: Vec<(String, Answer)> = Vec::new();
    let mut note = |case: String, answer: Answer| {
        assert_offer_invalid(&answer, &case);
        seen.push((case, answer));
    };

    let other_browser = begin(&app, &w, w.tenant_id, &okta, "oidc").await.1;
    let fresh = session(&w, alice, vec![Amr::Pwd], -5).await;
    for case in [
        "unknown",
        "no cookie",
        "another browser",
        "expired",
        "disabled",
    ] {
        let (offer, jar) = offered(&app, &w, &idp, &okta).await;
        let (offer, jar) = match case {
            "unknown" => ("A".repeat(43), jar),
            "no cookie" => (offer, String::new()),
            "another browser" => (offer, other_browser.clone()),
            _ => (offer, jar),
        };
        match case {
            "expired" => {
                run(
                    &w,
                    "UPDATE federation_link_offer SET expires_at = time::now() - 1s",
                )
                .await;
            }
            "disabled" => run(&w, "UPDATE federation_config SET enabled = false").await,
            _ => {}
        }
        let body = json!({ "offer": offer });
        note(
            format!("describe, {case}"),
            post(&app, OFFER, &jar, body.clone()).await,
        );
        let signed_in = format!("{jar}{fresh}");
        note(
            format!("complete, {case}"),
            complete(&app, &signed_in, &offer, json!({})).await,
        );
        if ["no cookie", "another browser", "expired"].contains(&case) {
            let before = rows(&w, "federation_link_offer").await;
            note(
                format!("decline, {case}"),
                post(&app, DECLINE, &jar, body).await,
            );
            assert_eq!(rows(&w, "federation_link_offer").await, before, "{case}");
        }
    }
    let first = &seen[0].1;
    for (case, other) in &seen {
        assert_eq!(
            (&first.body, &first.headers),
            (&other.body, &other.headers),
            "{case}"
        );
    }
    assert_eq!(w.links_of(alice).await, 0);
    assert_eq!(
        refusal_reasons(&w).await,
        [
            "another_browser",
            "another_browser",
            "another_browser",
            "another_browser",
            "another_browser",
            "another_browser",
            "expired",
            "expired",
            "expired",
            "provider_unavailable",
            "provider_unavailable",
        ]
    );
}

/// The page reads the offer more than once. That spends nothing of the budget
/// sign-ins have, and has an end of its own.
#[actix_rt::test]
async fn reading_an_offer_does_not_count_against_sign_ins() {
    set_up!(w, idp, app, okta, _alice);
    let (offer, jar) = offered(&app, &w, &idp, &okta).await;
    let peer = next_peer();
    let limit = RateLimitConfig::default().login_per_min;
    let mut last = 0;
    for _ in 0..=limit * 2 {
        last = post_from(&app, peer, OFFER, &jar, json!({ "offer": offer }))
            .await
            .status;
    }
    assert_eq!(last, 429, "it is limited");
    let answer = post_from(&app, peer, DECLINE, &jar, json!({ "offer": "x" })).await;
    assert_eq!(answer.status, 204);
    let body = login_body(&w, w.tenant_id, "alice", fixture_password());
    let answer = post_from(&app, peer, "/api/v1/auth/login", &jar, body).await;
    assert_eq!(answer.status, 200);
}

// ---------------------------------------------------------------------------
// The way through
// ---------------------------------------------------------------------------

/// Refused, signed in with the password, linked; the next sign-in through the
/// provider is one. The owner is mailed and the steps are audited.
#[actix_rt::test]
async fn a_password_sign_in_after_the_offer_links_the_provider() {
    set_up!(w, idp, app, okta, alice);
    let (offer, jar) = offered(&app, &w, &idp, &okta).await;
    assert_eq!(w.links_of(alice).await, 0, "the offer links nothing");
    let jar = sign_in(&app, &w, &jar, "alice", fixture_password()).await;
    assert_eq!(w.links_of(alice).await, 0, "nor does the sign-in");

    let answer = complete(&app, &jar, &offer, json!({})).await;
    assert_eq!(answer.status, 200);
    assert_eq!(answer.body["already_linked"], false);
    let link = &answer.body["link"];
    assert_eq!(link["federation_config_id"], okta.as_str());
    assert_eq!(link["external_account"], "alice@example.com");
    assert_eq!(w.links_of(alice).await, 1);
    assert_eq!(rows(&w, "federation_link_offer").await, 0);
    let again = complete(&app, &jar, &offer, json!({})).await;
    assert_offer_invalid(&again, "used");

    let (answer, _) = oidc_sign_in(&app, &w, &idp, &okta, &ALICE_AT_IDP).await;
    assert_eq!(answer.status, 200);
    assert_eq!(answer.body["user_id"], alice.to_string());
    assert_eq!(rows(&w, "user").await, 2);

    let mails = w.mail.of_type("federation_linked");
    assert_eq!(mails.len(), 1);
    assert_eq!(mails[0].to_address, "alice@example.com");

    let offered = w.audit_rows("federation.link_offered").await;
    let completed = w.audit_rows("federation.link_offer_completed").await;
    let linked = w.audit_rows("federation.identity_linked").await;
    assert_eq!((offered.len(), completed.len(), linked.len()), (1, 1, 1));
    assert_eq!(linked[0]["metadata"]["flow"], "sign_in_offer");
    assert_eq!(
        offered[0]["metadata"], completed[0]["metadata"],
        "the same offer"
    );
    assert_eq!(
        offered[0]["metadata"]["federation_config_id"],
        okta.as_str()
    );
}

fn totp_code(secret: &str, step: u64) -> String {
    let secret = totp_rs::Secret::try_from_base32(secret).unwrap();
    totp_rs::Builder::new()
        .with_algorithm(totp_rs::Algorithm::SHA1)
        .with_digits(6)
        .with_skew(1)
        .with_step_duration(30)
        .with_secret(secret.as_bytes().to_vec())
        .with_issuer(Some("AXIAM-Test"))
        .with_account_name("alice@example.com")
        .build()
        .unwrap()
        .generate((now_secs() / 30 + step) * 30)
        .to_string()
}

/// With a second factor, set up on the way or already there, there is no
/// session, and so no link, until it was given.
#[actix_rt::test]
async fn nothing_is_linked_before_the_second_factor() {
    let mut w = world().await;
    w.auth.mfa_encryption_key = Some(rand::random::<[u8; 32]>());
    w.auth.totp_issuer = "AXIAM-Test".into();
    set_up!(@rest w, idp, app, okta, alice, app!(w));
    let mut settings = system_defaults();
    settings.mfa_enforced = true;
    SurrealSettingsRepository::new(w.db.clone())
        .set_org_settings(w.org_id, settings)
        .await
        .unwrap();

    // The policy wants a factor the account does not have yet.
    let (offer, jar) = offered(&app, &w, &idp, &okta).await;
    let login = login_body(&w, w.tenant_id, "alice", fixture_password());
    let answer = post(&app, "/api/v1/auth/login", &jar, login.clone()).await;
    assert_eq!(answer.status, 403);
    assert_eq!(answer.body["mfa_setup_required"], true);
    let early = complete(
        &app,
        &format!("{jar}{}; axiam_csrf={CSRF_TOKEN}", answer.cookies),
        &offer,
        json!({}),
    )
    .await;
    assert_eq!(early.status, 401);
    let setup_token = &answer.body["setup_token"];
    let as_bearer = format!(
        "{jar}; axiam_access={}; axiam_csrf={CSRF_TOKEN}",
        setup_token.as_str().unwrap()
    );
    let early = complete(&app, &as_bearer, &offer, json!({})).await;
    assert_eq!(early.status, 401, "a set-up token is no session");
    assert_eq!(w.links_of(alice).await, 0);

    let body = json!({ "setup_token": setup_token });
    let enrolled = post(&app, "/api/v1/auth/mfa/setup/enroll", &jar, body).await;
    let secret = enrolled.body["secret_base32"].as_str().unwrap().to_owned();
    assert_eq!(w.links_of(alice).await, 0);
    let body = json!({ "setup_token": setup_token, "totp_code": totp_code(&secret, 0) });
    let confirmed = post(&app, "/api/v1/auth/mfa/setup/confirm", &jar, body).await;
    assert_eq!(confirmed.status, 200);
    let signed_in = format!("{jar}{}", confirmed.cookies);
    let answer = complete(&app, &signed_in, &offer, json!({})).await;
    assert_eq!(answer.status, 200);
    assert_eq!(w.links_of(alice).await, 1);

    // The factor is there: the password alone is half a sign-in.
    run(&w, "DELETE federation_link").await;
    let (offer, jar) = offered(&app, &w, &idp, &okta).await;
    let answer = post(&app, "/api/v1/auth/login", &jar, login).await;
    assert_eq!(answer.status, 202);
    let early = complete(
        &app,
        &format!("{jar}{}; axiam_csrf={CSRF_TOKEN}", answer.cookies),
        &offer,
        json!({}),
    )
    .await;
    assert_eq!(early.status, 401);
    let challenge = &answer.body["challenge_token"];
    let as_bearer = format!(
        "{jar}; axiam_access={}; axiam_csrf={CSRF_TOKEN}",
        challenge.as_str().unwrap()
    );
    let early = complete(&app, &as_bearer, &offer, json!({})).await;
    assert_eq!(early.status, 401, "a challenge is no session");
    assert_eq!(w.links_of(alice).await, 0);
    let body = json!({ "challenge_token": challenge, "totp_code": totp_code(&secret, 1) });
    let verified = post(&app, "/api/v1/auth/mfa/verify", &jar, body).await;
    assert_eq!(verified.status, 200);
    let signed_in = format!("{jar}{}", verified.cookies);
    let answer = complete(&app, &signed_in, &offer, json!({})).await;
    assert_eq!(answer.status, 200);
    assert_eq!(w.links_of(alice).await, 1);
}

/// A directory account signs in with its directory password.
#[actix_rt::test]
async fn a_directory_sign_in_after_the_offer_links_the_provider() {
    let w = world().await;
    set_up!(@rest w, idp, app, okta, _alice, directory_app!(w));
    let dora = w.directory_user("dora").await;
    let person = Person {
        email: "dora@example.com",
        ..ALICE_AT_IDP
    };
    let (answer, jar) = oidc_sign_in(&app, &w, &idp, &okta, &person).await;
    let offer = offer_of(&answer);
    let jar = sign_in(&app, &w, &jar, "dora", directory_password()).await;
    let answer = complete(&app, &jar, &offer, json!({})).await;
    assert_eq!(answer.status, 200);
    assert_eq!(w.links_of(dora).await, 1);
}

/// A provider the organization shares: in one of its tenants, and in the
/// organization's own scope, whose offer names no tenant.
#[actix_rt::test]
async fn an_inherited_provider_and_an_organization_account_link_too() {
    let w = world().await;
    let org_tenant = SurrealTenantRepository::new(w.db.clone())
        .create(CreateTenant {
            organization_id: w.org_id,
            kind: TenantKind::Organization,
            name: "Organization".into(),
            slug: "organization".into(),
            metadata: None,
        })
        .await
        .unwrap()
        .id;
    let admin = w.user(org_tenant, "org-admin", None).await;
    let idp = Idp::start().await;
    let app = app!(w);
    let shared = create_provider(&app, &w, &w.token(admin, org_tenant), &idp, false).await;
    run(
        &w,
        "UPDATE federation_config SET allow_tenant_inheritance = true",
    )
    .await;
    for (tenant_id, slug) in [(w.tenant_id, Some("link-tenant")), (org_tenant, None)] {
        let alice = w.user(tenant_id, "alice", None).await;
        let (answer, jar) =
            oidc_sign_in_at(&app, &w, tenant_id, &idp, &shared, &ALICE_AT_IDP).await;
        let offer = offer_of(&answer);
        let described = post(&app, OFFER, &jar, json!({ "offer": offer })).await;
        assert_eq!(described.status, 200);
        assert_eq!(
            described.body.get("tenant_slug").and_then(Value::as_str),
            slug
        );
        let mut login = login_body(&w, tenant_id, "alice", fixture_password());
        if slug.is_none() {
            login.as_object_mut().unwrap().remove("tenant_id");
        }
        let signed_in = post(&app, "/api/v1/auth/login", &jar, login).await;
        assert_eq!(signed_in.status, 200);
        let jar = format!("{jar}{}", signed_in.cookies);
        let answer = complete(&app, &jar, &offer, json!({})).await;
        assert_eq!(answer.status, 200, "{slug:?}");
        assert_eq!(w.links_of(alice).await, 1);
        let (answer, _) = oidc_sign_in_at(&app, &w, tenant_id, &idp, &shared, &ALICE_AT_IDP).await;
        assert_eq!(answer.status, 200);
        assert_eq!(answer.body["user_id"], alice.to_string());
    }

    // The organization stops sharing it while an offer waits.
    let bob = w.user(w.tenant_id, "bob", None).await;
    let person = Person {
        sub: "idp-subject-bob",
        email: "bob@example.com",
        name: None,
    };
    let (answer, jar) = oidc_sign_in(&app, &w, &idp, &shared, &person).await;
    let offer = offer_of(&answer);
    run(
        &w,
        "UPDATE federation_config SET allow_tenant_inheritance = false",
    )
    .await;
    let jar = format!("{jar}{}", session(&w, bob, vec![Amr::Pwd], -1).await);
    let answer = complete(&app, &jar, &offer, json!({})).await;
    assert_offer_invalid(&answer, "no longer shared");
    assert_eq!(w.links_of(bob).await, 0);
}

// ---------------------------------------------------------------------------
// Whose session, and from when
// ---------------------------------------------------------------------------

/// Somebody else's session links nothing and spends nothing: the owner can
/// still sign in and complete.
#[actix_rt::test]
async fn only_the_accounts_own_session_completes_the_offer() {
    set_up!(w, idp, app, okta, alice);
    let bob = w.user(w.tenant_id, "bob", None).await;
    let (offer, jar) = offered(&app, &w, &idp, &okta).await;

    let as_bob = sign_in(&app, &w, &jar, "bob", fixture_password()).await;
    let proof = json!({ "current_password": fixture_password() });
    let answer = complete(&app, &as_bob, &offer, proof.clone()).await;
    assert_eq!(answer.status, 409);
    assert_eq!(answer.body["error"], "conflict");
    assert_eq!(answer.body["reason_code"], "signed_in_to_another_account");
    assert!(!answer.body.to_string().contains("alice"));

    // The same person in another browser, who even has the token.
    let elsewhere = begin(&app, &w, w.tenant_id, &okta, "oidc").await.1;
    let elsewhere = sign_in(&app, &w, &elsewhere, "alice", fixture_password()).await;
    let answer = complete(&app, &elsewhere, &offer, proof).await;
    assert_offer_invalid(&answer, "another browser");
    assert_eq!((w.links_of(alice).await, w.links_of(bob).await), (0, 0));
    assert_eq!(
        refusal_reasons(&w).await,
        ["another_account", "another_browser"]
    );

    let as_alice = sign_in(&app, &w, &jar, "alice", fixture_password()).await;
    let answer = complete(&app, &as_alice, &offer, json!({})).await;
    assert_eq!(answer.status, 200);
    assert_eq!((w.links_of(alice).await, w.links_of(bob).await), (1, 0));
}

/// An account of the same name in another tenant is another account.
#[actix_rt::test]
async fn an_account_of_another_tenant_is_another_account() {
    set_up!(w, idp, app, okta, alice);
    let other_tenant = w.second_tenant().await;
    let namesake = w.user(other_tenant, "alice", None).await;
    let (offer, jar) = offered(&app, &w, &idp, &okta).await;
    let login = login_body(&w, other_tenant, "alice", fixture_password());
    let signed_in = post(&app, "/api/v1/auth/login", &jar, login).await;
    assert_eq!(signed_in.status, 200);
    let jar = format!("{jar}{}", signed_in.cookies);
    let answer = complete(&app, &jar, &offer, json!({})).await;
    assert_eq!(answer.status, 409);
    assert_eq!(answer.body["reason_code"], "signed_in_to_another_account");
    assert_eq!(rows(&w, "federation_link").await, 0);
    let _ = (alice, namesake);
}

/// Two requests at once: one link, one row in the trail, one mail.
#[actix_rt::test]
async fn of_two_requests_at_once_one_links() {
    set_up!(w, idp, app, okta, alice);
    for round in 1..=5 {
        let (offer, jar) = offered(&app, &w, &idp, &okta).await;
        let jar = sign_in(&app, &w, &jar, "alice", fixture_password()).await;
        let (one, two) = futures::join!(
            complete(&app, &jar, &offer, json!({})),
            complete(&app, &jar, &offer, json!({}))
        );
        let mut statuses = [one.status, two.status];
        statuses.sort_unstable();
        assert_eq!(statuses, [200, 401], "one request completes the offer");
        assert_eq!(w.links_of(alice).await, 1);
        let completed = w.audit_rows("federation.link_offer_completed").await;
        assert_eq!(completed.len(), round);
        assert_eq!(w.mail.of_type("federation_linked").len(), round);
        run(&w, "DELETE federation_link").await;
    }
}

/// TA-30: a session from before the account had its second factor proves one
/// factor. It does not link a provider, with the password either.
#[actix_rt::test]
async fn a_session_of_one_factor_links_only_with_the_second() {
    let mut w = world().await;
    w.auth.mfa_encryption_key = Some(rand::random::<[u8; 32]>());
    w.auth.totp_issuer = "AXIAM-Test".into();
    set_up!(@rest w, idp, app, okta, alice, app!(w));
    let (offer, jar) = offered(&app, &w, &idp, &okta).await;
    let jar = format!("{jar}{}", session(&w, alice, vec![Amr::Pwd], -1).await);
    let enrolled = post(&app, "/api/v1/auth/mfa/enroll", &jar, json!({})).await;
    let secret = enrolled.body["secret_base32"].as_str().unwrap().to_owned();
    let body = json!({
        "totp_code": totp_code(&secret, 0),
        "current_password": fixture_password(),
    });
    let confirmed = post(&app, "/api/v1/auth/mfa/confirm", &jar, body).await;
    assert_eq!(confirmed.status, 200);

    let answer = complete(&app, &jar, &offer, json!({})).await;
    assert_eq!(answer.status, 403);
    assert_eq!(answer.body["reason_code"], "current_password");
    let mut proof = json!({ "current_password": fixture_password() });
    let answer = complete(&app, &jar, &offer, proof.clone()).await;
    assert_eq!(answer.status, 403);
    assert_eq!(answer.body["error"], "step_up_required");
    assert_eq!(answer.body["reason_code"], "second_factor");
    assert_eq!(w.links_of(alice).await, 0);

    proof["factor_proof"] = json!({ "totp_code": totp_code(&secret, 1) });
    let answer = complete(&app, &jar, &offer, proof).await;
    assert_eq!(answer.status, 200);
    assert_eq!(w.links_of(alice).await, 1);
}

/// What a session proves: any complete sign-in to the account made after the
/// offer, and nothing older and nothing a provider vouched for.
#[actix_rt::test]
async fn a_session_proves_only_a_sign_in_made_after_the_offer() {
    set_up!(w, idp, app, okta, alice);
    for (amr, age, proves) in [
        (vec![Amr::Pwd], -1, true),
        (vec![Amr::Pwd, Amr::Otp, Amr::Mfa], -1, true),
        (vec![Amr::Pwd, Amr::Swk, Amr::Mfa], -1, true),
        // A passkey alone.
        (vec![Amr::Hwk, Amr::User], -1, true),
        (vec![Amr::Pwd], 60, false),
        (vec![Amr::Hwk, Amr::User], 60, false),
        (vec![Amr::Fed], -1, false),
        (vec![], -1, false),
    ] {
        let case = format!("{amr:?} {age} s ago");
        let (offer, jar) = offered(&app, &w, &idp, &okta).await;
        let jar = format!("{jar}{}", session(&w, alice, amr, age).await);
        let answer = complete(&app, &jar, &offer, json!({})).await;
        if proves {
            assert_eq!(answer.status, 200, "{case}");
            run(&w, "DELETE federation_link").await;
            continue;
        }
        assert_eq!(answer.status, 403, "{case}");
        assert_eq!(answer.body["error"], "step_up_required", "{case}");
        assert_eq!(answer.body["reason_code"], "current_password", "{case}");
        assert_eq!(w.links_of(alice).await, 0, "{case}");

        // A wrong password is the answer it always is, not the offer's.
        let wrong = json!({ "current_password": axiam_test_support::other_password() });
        let answer = complete(&app, &jar, &offer, wrong).await;
        assert_eq!(answer.status, 401, "{case}");
        assert!(
            answer.body.get("reason_code").is_none(),
            "the request is answered as expected"
        );
        assert_eq!(w.links_of(alice).await, 0, "{case}");

        let right = json!({ "current_password": fixture_password() });
        let answer = complete(&app, &jar, &offer, right).await;
        assert_eq!(answer.status, 200, "{case}");
        run(&w, "DELETE federation_link").await;
    }
}

/// A refresh renews the tokens, not the sign-in.
#[actix_rt::test]
async fn a_refresh_after_the_offer_is_no_sign_in() {
    set_up!(w, idp, app, okta, alice);
    let before = sign_in(&app, &w, "", "alice", fixture_password()).await;
    let (offer, jar) = offered(&app, &w, &idp, &okta).await;
    let refreshed = post(
        &app,
        "/api/v1/auth/refresh",
        &before,
        json!({ "org_id": w.org_id, "tenant_id": w.tenant_id }),
    )
    .await;
    assert_eq!(refreshed.status, 200);
    for signed_in in [before, refreshed.cookies] {
        let jar = format!("{jar}{signed_in}");
        let answer = complete(&app, &jar, &offer, json!({})).await;
        assert_eq!(answer.status, 403);
        assert_eq!(answer.body["reason_code"], "current_password");
    }
    assert_eq!(w.links_of(alice).await, 0);
}

/// An account a provider created proves itself at that provider, once, or is
/// told that it cannot.
#[actix_rt::test]
async fn an_account_without_a_password_confirms_at_its_provider() {
    set_up!(w, idp, app, okta, _alice);
    let admin = w.user_id_by_email("admin@example.com").await;
    let token = w.token(admin, w.tenant_id);
    let github = create_oauth2_provider(&app, &token, &idp, "GitHub").await;
    let user = jit_sign_in(&app, &w, &idp, &okta, "fay").await;

    // A first sign-in with GitHub, whose address is the account's.
    let github_offer = async |code: &str| {
        let (started, jar) = begin(&app, &w, w.tenant_id, &github, "oauth2").await;
        answer_github(&idp, code, "fay@idp.example").await;
        let body = json!({ "state": started["state"], "code": code, "callback_config_id": callback_id(&started) });
        let answer = post(&app, "/api/v1/auth/federation/oauth2/callback", &jar, body).await;
        (offer_of(&answer), jar)
    };
    let (offer, jar) = github_offer("gh-one").await;
    let person = Person {
        sub: "fay",
        email: "fay@idp.example",
        name: None,
    };
    let (answer, _) = oidc_sign_in(&app, &w, &idp, &okta, &person).await;
    assert_eq!(answer.status, 200);
    let signed_in = answer.cookies;
    let jar = format!("{jar}{signed_in}");

    // Through a provider: no proof, although after the offer.
    let answer = complete(&app, &jar, &offer, json!({})).await;
    assert_eq!(answer.status, 403);
    assert_eq!(answer.body["error"], "step_up_required");
    assert!(
        answer.body.get("reason_code").is_none(),
        "the request is answered as expected"
    );
    let made_up = json!({ "step_up_token": Uuid::new_v4().to_string() });
    let answer = complete(&app, &jar, &offer, made_up).await;
    assert_eq!(answer.status, 401);
    assert!(
        answer.body.get("reason_code").is_none(),
        "the request is answered as expected"
    );

    // The step-up of S5c, and its token.
    let r = test::TestRequest::get()
        .peer_addr(next_peer())
        .uri(LINKS)
        .insert_header(("Cookie", signed_in.trim_start_matches("; ").to_owned()))
        .to_request();
    let (_, list, _) = call(&app, r).await;
    let link = &list["links"][0]["id"];
    let body = json!({ "link_id": link, "redirect_uri": SPA_CALLBACK });
    let started = post(&app, &format!("{LINKS}/step-up/start"), &jar, body).await;
    assert_eq!(started.status, 200);
    let nonce = query_param(started.body["authorize_url"].as_str().unwrap(), "nonce");
    idp.answer_code_with("su-1", "fay", &nonce, json!({ "auth_time": now_secs() }))
        .await;
    let body = json!({ "state": started.body["state"], "code": "su-1", "callback_config_id": callback_id(&started.body) });
    let proven = post(&app, &format!("{LINKS}/step-up/complete"), &jar, body).await;
    assert_eq!(proven.status, 200);
    let proof = json!({ "step_up_token": proven.body["step_up_token"] });
    let answer = complete(&app, &jar, &offer, proof.clone()).await;
    assert_eq!(answer.status, 200);
    assert_eq!(w.links_of(user).await, 2);

    run(
        &w,
        "DELETE federation_link WHERE external_subject = 'gh-583231'",
    )
    .await;
    let (offer, bound) = github_offer("gh-two").await;
    let jar = format!("{bound}{signed_in}");
    let answer = complete(&app, &jar, &offer, proof).await;
    assert_eq!(answer.status, 401, "spent");
    assert!(
        answer.body.get("reason_code").is_none(),
        "the request is answered as expected"
    );

    // Only plain OAuth2 is linked: nothing can prove it.
    let gus = w.federated_user("gus").await;
    w.add_link(gus, &github, "gh-gus").await;
    let person = Person {
        sub: "gus-at-okta",
        email: "gus@example.com",
        name: None,
    };
    let (answer, jar) = oidc_sign_in(&app, &w, &idp, &okta, &person).await;
    let offer = offer_of(&answer);
    let jar = format!("{jar}{}", session(&w, gus, vec![Amr::Fed], -1).await);
    let answer = complete(&app, &jar, &offer, json!({})).await;
    assert_eq!(answer.status, 403);
    assert_eq!(answer.body["error"], "step_up_unavailable");
    assert_eq!(w.links_of(gus).await, 1);
}

// ---------------------------------------------------------------------------
// What changed since the offer
// ---------------------------------------------------------------------------

#[actix_rt::test]
async fn what_changed_since_the_offer_ends_it() {
    set_up!(w, idp, app, okta, alice);
    let fresh = session(&w, alice, vec![Amr::Pwd], -30).await;
    let user = format!("UPDATE type::record('user', '{alice}') SET ");
    for (reason, change, undo) in [
        (
            "account_unavailable",
            format!("{user} status = 'Locked'"),
            format!("{user} status = 'Active'"),
        ),
        (
            "account_unavailable",
            format!("{user} status = 'Inactive'"),
            format!("{user} status = 'Active'"),
        ),
        (
            "account_unavailable",
            format!("{user} status = 'Deleted'"),
            format!("{user} status = 'Active'"),
        ),
        (
            "account_unavailable",
            format!("{user} locked_until = time::now() + 1h"),
            format!("{user} locked_until = NONE"),
        ),
        (
            "address_changed",
            format!("{user} email = 'other@example.com'"),
            format!("{user} email = 'alice@example.com'"),
        ),
        (
            "provider_unavailable",
            "UPDATE federation_config SET enabled = false".into(),
            "UPDATE federation_config SET enabled = true".into(),
        ),
        (
            "expired",
            "UPDATE federation_link_offer SET expires_at = time::now() - 1s".into(),
            "DELETE federation_link_offer".into(),
        ),
        (
            "provider_unavailable",
            "DELETE federation_config".into(),
            String::new(),
        ),
    ] {
        let (offer, jar) = offered(&app, &w, &idp, &okta).await;
        run(&w, "DELETE audit_log").await;
        run(&w, &change).await;
        let answer = complete(&app, &format!("{jar}{fresh}"), &offer, json!({})).await;
        assert_offer_invalid(&answer, &change);
        assert_eq!(refusal_reasons(&w).await, [reason], "{change}");
        assert_eq!(w.links_of(alice).await, 0, "{change}");
        assert!(w.mail.of_type("federation_linked").is_empty(), "{change}");
        if !undo.is_empty() {
            run(&w, &undo).await;
        }
    }
}

/// LINK-MANAGED — an account that a provider manages links no other one, and
/// the refusal costs the person nothing: the offer is there when an
/// administrator releases the account.
#[actix_rt::test]
async fn an_offer_refused_to_a_managed_account_stays() {
    set_up!(w, idp, app, okta, alice);
    let admin = w.user_id_by_email("admin@example.com").await;
    let token = w.token(admin, w.tenant_id);
    let corp = create_oauth2_provider(&app, &token, &idp, "Corp").await;
    w.add_link(alice, &corp, "alice-work").await;
    let manages = async |on: bool| {
        let uri = format!("/api/v1/federation-configs/{corp}");
        let body = json!({ "manages_accounts": on });
        let (status, _, _) = call(&app, req("PUT", &uri, &token, "", Some(body))).await;
        assert_eq!(status, 200);
    };
    let (offer, jar) = offered(&app, &w, &idp, &okta).await;
    let jar = sign_in(&app, &w, &jar, "alice", fixture_password()).await;

    manages(true).await;
    let answer = complete(&app, &jar, &offer, json!({})).await;
    assert_eq!(answer.status, 403);
    assert_eq!(answer.body["error"], "step_up_unavailable");
    assert_eq!(answer.body["reason_code"], "managed_by_provider");
    assert_eq!(w.links_of(alice).await, 1);
    assert_eq!(rows(&w, "federation_link_offer").await, 1);
    assert_eq!(refusal_reasons(&w).await, ["managed_by_provider"]);

    manages(false).await;
    let answer = complete(&app, &jar, &offer, json!({})).await;
    assert_eq!(answer.status, 200);
    assert_eq!(w.links_of(alice).await, 2);
}

/// The account becomes managed between the check of the offer and the write of
/// the link: refused in the write, and the spent offer is put back.
#[actix_rt::test]
async fn an_account_managed_during_the_completion_links_nothing() {
    set_up!(w, idp, app, okta, alice);
    let admin = w.user_id_by_email("admin@example.com").await;
    let token = w.token(admin, w.tenant_id);
    let corp = create_oauth2_provider(&app, &token, &idp, "Corp").await;
    w.add_link(alice, &corp, "alice-work").await;
    let (offer, jar) = offered(&app, &w, &idp, &okta).await;
    let jar = sign_in(&app, &w, &jar, "alice", fixture_password()).await;

    run(
        &w,
        "DEFINE EVENT managed_now ON TABLE federation_link_offer WHEN $event != 'CREATE' \
         THEN (UPDATE federation_config SET manages_accounts = true)",
    )
    .await;
    let answer = complete(&app, &jar, &offer, json!({})).await;
    assert_eq!(answer.status, 403);
    assert_eq!(answer.body["reason_code"], "managed_by_provider");
    assert_eq!(w.links_of(alice).await, 1);

    run(
        &w,
        "REMOVE EVENT managed_now ON TABLE federation_link_offer; \
         UPDATE federation_config SET manages_accounts = false",
    )
    .await;
    let answer = complete(&app, &jar, &offer, json!({})).await;
    assert_eq!(answer.status, 200);
}

/// The same identity was linked in the meantime: to another account it stays
/// there, to this one it is what the person wanted.
#[actix_rt::test]
async fn an_identity_linked_meanwhile_is_not_moved() {
    set_up!(w, idp, app, okta, alice);
    let bob = w.user(w.tenant_id, "bob", None).await;
    let fresh = session(&w, alice, vec![Amr::Pwd], -30).await;
    let (offer, jar) = offered(&app, &w, &idp, &okta).await;
    w.add_link(bob, &okta, ALICE_AT_IDP.sub).await;
    let answer = complete(&app, &format!("{jar}{fresh}"), &offer, json!({})).await;
    assert_eq!(answer.status, 409);
    assert_ne!(answer.body["reason_code"], "signed_in_to_another_account");
    assert_eq!((w.links_of(alice).await, w.links_of(bob).await), (0, 1));

    run(&w, "DELETE federation_link").await;
    let (offer, jar) = offered(&app, &w, &idp, &okta).await;
    w.add_link(alice, &okta, ALICE_AT_IDP.sub).await;
    let answer = complete(&app, &format!("{jar}{fresh}"), &offer, json!({})).await;
    assert_eq!(answer.status, 200);
    assert_eq!(answer.body["already_linked"], true);
    assert_eq!(w.links_of(alice).await, 1);
}

/// An offer opens no second way to try passwords: wrong ones count as at the
/// sign-in, and a locked account does not link.
#[actix_rt::test]
async fn wrong_passwords_lock_the_account_as_without_an_offer() {
    set_up!(w, idp, app, okta, alice);
    let (offer, jar) = offered(&app, &w, &idp, &okta).await;
    let jar = format!("{jar}{}", session(&w, alice, vec![Amr::Pwd], 60).await);
    let failures = async || {
        SurrealUserRepository::new(w.db.clone())
            .get_by_id(w.tenant_id, alice)
            .await
            .unwrap()
            .failed_login_attempts
    };
    for n in 1..=3 {
        let wrong = json!({ "current_password": axiam_test_support::other_password() });
        let answer = complete(&app, &jar, &offer, wrong).await;
        assert_eq!(answer.status, 401);
        assert_eq!(failures().await, n);
    }
    let until = UpdateUser {
        locked_until: Some(Some(chrono::Utc::now() + chrono::Duration::hours(1))),
        ..Default::default()
    };
    set_user(&w, alice, until).await;
    let right = json!({ "current_password": fixture_password() });
    let answer = complete(&app, &jar, &offer, right).await;
    assert!(
        [401, 403, 423].contains(&answer.status),
        "the request is answered as expected"
    );
    assert_eq!(w.links_of(alice).await, 0);
}

/// A reactor that refuses the sign-in refuses the link with it.
#[actix_rt::test]
async fn a_sign_in_a_reactor_denies_links_nothing() {
    let w = world().await;
    let gate = event_gate::denying(&["login.post_auth"]).0;
    set_up!(
        @rest w, idp, app, okta, alice,
        app!(
            w,
            Arc::new(AllowAllAuthzChecker) as Arc<dyn AuthzChecker>,
            move |state: &mut AppState<TestDb>| {
                state.auth_service = state.auth_service.clone().with_reactor_gate(gate.clone());
            }
        )
    );
    let (offer, jar) = offered(&app, &w, &idp, &okta).await;
    let login = login_body(&w, w.tenant_id, "alice", fixture_password());
    let answer = post(&app, "/api/v1/auth/login", &jar, login).await;
    assert!(
        [401, 403].contains(&answer.status),
        "the request is answered as expected"
    );
    let jar = format!("{jar}{}", answer.cookies);
    let answer = complete(&app, &jar, &offer, json!({})).await;
    assert!(
        [401, 403].contains(&answer.status),
        "the request is answered as expected"
    );
    assert_eq!(w.links_of(alice).await, 0);
}

// ---------------------------------------------------------------------------
// No, thanks; and traces
// ---------------------------------------------------------------------------

#[actix_rt::test]
async fn a_declined_offer_is_gone() {
    set_up!(w, idp, app, okta, alice);
    let (offer, jar) = offered(&app, &w, &idp, &okta).await;
    let body = json!({ "offer": offer });
    for _ in 0..2 {
        let answer = post(&app, DECLINE, &jar, body.clone()).await;
        assert_eq!(answer.status, 204);
    }
    assert_eq!(rows(&w, "federation_link_offer").await, 0);
    assert_eq!(
        w.audit_rows("federation.link_offer_declined").await.len(),
        1
    );
    assert_offer_invalid(&post(&app, OFFER, &jar, body).await, "declined");
    let jar = sign_in(&app, &w, &jar, "alice", fixture_password()).await;
    assert_offer_invalid(&complete(&app, &jar, &offer, json!({})).await, "declined");
    assert_eq!(w.links_of(alice).await, 0);
}

#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Log {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Neither the token nor the provider's full subject is written anywhere but
/// to the person's browser (and the subject, to the link).
#[actix_rt::test]
async fn the_token_is_in_no_log_audit_or_offer_row() {
    set_up!(w, idp, app, okta, _alice);
    let log = Log::default();
    let writer = log.clone();
    let guard = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .finish(),
    );
    let (offer, jar) = offered(&app, &w, &idp, &okta).await;
    let body = json!({ "offer": offer });
    assert_eq!(post(&app, OFFER, &jar, body.clone()).await.status, 200);
    assert_eq!(post(&app, OFFER, "", body).await.status, 401);
    let mut res =
        w.db.query("SELECT * OMIT id FROM federation_link_offer")
            .await
            .unwrap();
    let stored = format!("{:?}", res.take::<Vec<Value>>(0).unwrap());
    assert!(stored.contains(&hex::encode(Sha256::digest(offer.as_bytes()))));
    let jar = sign_in(&app, &w, &jar, "alice", fixture_password()).await;
    assert_eq!(complete(&app, &jar, &offer, json!({})).await.status, 200);
    let other = "B".repeat(43);
    assert_eq!(complete(&app, &jar, &other, json!({})).await.status, 401);
    drop(guard);

    let logged = String::from_utf8_lossy(&log.0.lock().unwrap()).into_owned();
    assert!(!logged.is_empty(), "the capture works");
    let mut res = w.db.query("SELECT metadata FROM audit_log").await.unwrap();
    let audited = format!("{:?}", res.take::<Vec<Value>>(0).unwrap());
    assert!(audited.contains("link_offer_id"));
    for (place, text) in [("log", &logged), ("audit", &audited), ("row", &stored)] {
        assert!(!text.contains(&offer), "the token is in the {place}");
    }
    assert!(!audited.contains(ALICE_AT_IDP.sub));
}

// ---------------------------------------------------------------------------
// Providers that post their answer to this server
// ---------------------------------------------------------------------------

const ISSUER: &str = "https://iam.example.com";

/// A deployment a provider can post to.
async fn https_world() -> World {
    let mut w = world().await;
    w.auth.oauth2_issuer_url = ISSUER.into();
    w
}

/// The provider's cross-site form POST: no cookie. Answers the status and the
/// query parameters the browser takes to the page.
async fn post_form(
    app: &impl TestApp,
    uri: &str,
    fields: &[(&str, &str)],
) -> (u16, std::collections::HashMap<String, String>) {
    let request = test::TestRequest::post()
        .peer_addr(next_peer())
        .uri(uri)
        .set_form(fields)
        .to_request();
    let response = test::call_service(app, request).await;
    let status = response.status().as_u16();
    assert_eq!(response.response().cookies_0_18().count(), 0);
    if status != 303 {
        return (status, Default::default());
    }
    let header = |name: &str| response.headers().get(name).unwrap().to_str().unwrap();
    assert_eq!(header("cache-control"), "no-store");
    assert_eq!(header("referrer-policy"), "no-referrer");
    let target = url::Url::parse(header("location")).unwrap();
    assert!(target.as_str().starts_with(SPA_CALLBACK), "{target}");
    (status, target.query_pairs().into_owned().collect())
}

/// Sign in with Apple comes back to the page with the offer in the address,
/// and is completed as every other. An address without an offer comes back
/// too, and nothing is stored for a page that is not this deployment's.
#[actix_rt::test]
async fn sign_in_with_apple_returns_to_the_page_with_the_offer() {
    const FORM: &str = "/api/v1/auth/federation/oidc/callback/form";
    let w = https_world().await;
    let admin = w.user(w.tenant_id, "admin", None).await;
    let idp = Idp::start().await;
    let app = app!(w);
    let apple = create_apple(&app, &w.token(admin, w.tenant_id), &idp).await;
    let alice = w.user(w.tenant_id, "alice", None).await;
    let made_up = UpdateUser {
        email: Some("u-1@federated.local".into()),
        ..Default::default()
    };
    let bob = w.user(w.tenant_id, "bob", None).await;
    set_user(&w, bob, made_up).await;

    let back = async |sub: &str, email: &str, before: &str| {
        let (started, jar) = begin(&app, &w, w.tenant_id, &apple, "oidc").await;
        let nonce = query_param(started["authorize_url"].as_str().unwrap(), "nonce");
        let code = format!("ap{}", Uuid::new_v4().simple());
        idp.answer_code_with(&code, sub, &nonce, json!({ "email": email }))
            .await;
        if !before.is_empty() {
            run(&w, before).await;
        }
        let state = started["state"].as_str().unwrap().to_owned();
        let user = r#"{"name":{"firstName":"Alice","lastName":"Example"}}"#;
        let fields = [("state", state.as_str()), ("code", &code), ("user", user)];
        let (status, returned) = post_form(&app, &format!("{FORM}/{apple}"), &fields).await;
        (status, returned, state, jar)
    };

    let (status, returned, state, jar) = back("apple-1", "alice@example.com", "").await;
    assert_eq!(status, 303);
    assert_eq!(returned["error"], "account_exists");
    assert_eq!(returned["state"], state);
    assert_eq!(returned.len(), 3, "the parameters of the return");
    let offer = &returned["axiam_link_offer"];
    let described = post(&app, OFFER, &jar, json!({ "offer": offer })).await;
    assert_eq!(described.status, 200);
    assert_eq!(described.body["provider_kind"], "apple");
    assert_eq!(described.body["external_name"], "Alice Example");
    let jar = sign_in(&app, &w, &jar, "alice", fixture_password()).await;
    let answer = complete(&app, &jar, offer, json!({})).await;
    assert_eq!(answer.status, 200);
    assert_eq!(w.links_of(alice).await, 1);
    let (status, returned, ..) = back("apple-1", "alice@example.com", "").await;
    assert_eq!(status, 303);
    assert!(
        returned.contains_key("axiam_handoff"),
        "the parameters of the return"
    );

    let (status, returned, state, _) = back("apple-2", "u-1@federated.local", "").await;
    assert_eq!(status, 303);
    assert_eq!(returned["error"], "account_exists");
    assert_eq!(returned["state"], state);
    assert_eq!(returned.len(), 2, "the parameters of the return");

    // A row that names a page elsewhere sends nobody and nothing there.
    let elsewhere = "UPDATE federation_login_state \
                     SET redirect_uri = 'https://elsewhere.example.net/callback'";
    let (status, ..) = back("apple-3", "alice@example.com", elsewhere).await;
    assert_ne!(status, 303);
    assert_eq!(rows(&w, "federation_link_offer").await, 0);
}

#[cfg(feature = "saml")]
mod saml {
    use super::saml_world::*;
    use super::*;

    const FORM: &str = "/api/v1/auth/federation/saml/acs/form";

    /// A SAML sign-in of alice, up to the provider's signed answer: the state,
    /// the response and the browser's jar.
    async fn answered(
        app: &impl TestApp,
        w: &World,
        config: &str,
        format: &str,
    ) -> (String, String, String) {
        let body = json!({
            "org_id": w.org_id,
            "tenant_id": w.tenant_id,
            "federation_config_id": config,
            "redirect_uri": SPA_CALLBACK,
        });
        let started = post(app, "/api/v1/auth/federation/saml/login", "", body).await;
        assert_eq!(started.status, 200);
        let state = started.body["relay_state"].as_str().unwrap().to_owned();
        let acs = format!("{ISSUER}{FORM}");
        let response = saml_answer(w, &acs, &state, "alice@example.com", format, Some(0)).await;
        (state, response, started.cookies)
    }

    /// The provider's answer posted by the page.
    #[actix_rt::test]
    async fn a_saml_sign_in_is_offered_the_link_and_linked() {
        let w = https_world().await;
        let app = saml_app!(w, &[POST]);
        let corp = create_saml(&w).await;
        let alice = w.user(w.tenant_id, "alice", None).await;
        let sign_in_with_corp = async |format: &str| {
            let (state, response, jar) = answered(&app, &w, &corp, format).await;
            let body = json!({ "saml_response_b64": response, "relay_state": state });
            let answer = post(&app, "/api/v1/auth/federation/saml/acs", &jar, body).await;
            (answer, jar)
        };
        let (answer, jar) = sign_in_with_corp(PERSISTENT).await;
        let offer = offer_of(&answer);
        let jar = sign_in(&app, &w, &jar, "alice", fixture_password()).await;
        let answer = complete(&app, &jar, &offer, json!({})).await;
        assert_eq!(answer.status, 200);
        assert_eq!(w.links_of(alice).await, 1);
        let (answer, _) = sign_in_with_corp(PERSISTENT).await;
        assert_eq!(answer.status, 200);
        assert_eq!(answer.body["user_id"], alice.to_string());

        // A subject that is another one the next time cannot be linked.
        run(&w, "DELETE federation_link").await;
        let (answer, _) = sign_in_with_corp(TRANSIENT).await;
        assert_eq!(answer.status, 409);
        assert!(
            answer.body.get("link_offer").is_none(),
            "the request is answered as expected"
        );
        assert_eq!(rows(&w, "federation_link_offer").await, 0);
    }

    /// The answer as a real provider posts it, from its own site.
    #[actix_rt::test]
    async fn a_saml_form_return_goes_back_to_the_page_with_the_offer() {
        let w = https_world().await;
        let app = saml_app!(w, &[POST]);
        let corp = create_saml(&w).await;
        let alice = w.user(w.tenant_id, "alice", None).await;
        let back = async |format: &str| {
            let (state, response, jar) = answered(&app, &w, &corp, format).await;
            let fields = [("SAMLResponse", response.as_str()), ("RelayState", &state)];
            let (status, returned) = post_form(&app, FORM, &fields).await;
            assert_eq!(status, 303);
            assert_eq!(returned["state"], state);
            (returned, jar)
        };
        let (returned, jar) = back(PERSISTENT).await;
        assert_eq!(returned["error"], "account_exists");
        let jar = sign_in(&app, &w, &jar, "alice", fixture_password()).await;
        let answer = complete(&app, &jar, &returned["axiam_link_offer"], json!({})).await;
        assert_eq!(answer.status, 200);
        assert_eq!(w.links_of(alice).await, 1);
        let (returned, _) = back(PERSISTENT).await;
        assert!(
            returned.contains_key("axiam_handoff"),
            "the parameters of the return"
        );

        run(&w, "DELETE federation_link").await;
        let (returned, _) = back(TRANSIENT).await;
        assert_eq!(returned["error"], "account_exists");
        assert_eq!(returned.len(), 2, "the parameters of the return");
        assert_eq!(rows(&w, "federation_link_offer").await, 0);
    }
}
