//! F-09 (T-65): an authorization code is redeemed only at the provider that
//! sent the browser back. Each provider has a callback URL of its own, a
//! provider from before 1.10.0 may still use the shared one, and the `iss` of
//! the answer (RFC 9207) is compared wherever it is present.
//!
//! In every refusal here the provider named by `state` stands for the hostile
//! one: what it must never see is a request at its token endpoint.

#[macro_use]
#[path = "support/link_world.rs"]
mod link_world;

use std::sync::atomic::{AtomicU8, Ordering};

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

const ISSUER: &str = "https://iam.example.com";
const CONFIGS: &str = "/api/v1/federation-configs";
const AUTH: &str = "/api/v1/auth/federation";
const LINKS: &str = "/api/v1/users/me/federation-links";
const FORM: &str = "/api/v1/auth/federation/oidc/callback/form";
const OTHER_ISSUER: &str = "https://accounts.honest.example";

/// World, administrator's token, provider and app.
macro_rules! set_up {
    ($w:ident, $admin:ident, $idp:ident, $app:ident) => {
        let mut $w = world().await;
        $w.auth.oauth2_issuer_url = ISSUER.into();
        let admin_id = $w.user($w.tenant_id, "admin", None).await;
        let $idp = Idp::start().await;
        let $app = app!($w);
        let $admin = $w.token(admin_id, $w.tenant_id);
    };
}

/// Make a provider one that a release before 1.10.0 wrote.
async fn from_an_earlier_release(w: &World, config: &str) {
    w.db.query("UPDATE type::record('federation_config', $id) UNSET callback_url_mode")
        .bind(("id", config.to_owned()))
        .await
        .unwrap()
        .check()
        .unwrap();
}

/// How many codes the provider was asked to redeem.
async fn redeemed(idp: &Idp) -> usize {
    let requests = idp.server.received_requests().await.unwrap();
    requests
        .iter()
        .filter(|r| r.method.as_str() == "POST")
        .count()
}

async fn sign_in_start(
    app: &impl TestApp,
    w: &World,
    protocol: &str,
    config: &str,
) -> (Value, String) {
    let body = json!({
        "org_id": w.org_id, "tenant_id": w.tenant_id,
        "federation_config_id": config, "redirect_uri": SPA_CALLBACK,
    });
    let r = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!("{AUTH}/{protocol}/start"))
        .set_json(body)
        .to_request();
    let (status, started, cookies) = call(app, r).await;
    assert_eq!(status, 200, "{started}");
    (started, cookies.trim_start_matches("; ").to_owned())
}

/// An address per answer, as the callback has a rate limit per address.
fn next_peer() -> SocketAddr {
    static NEXT: AtomicU8 = AtomicU8::new(1);
    ([203, 0, 113, NEXT.fetch_add(1, Ordering::Relaxed)], 40000).into()
}

/// Post a provider's answer as the callback page does.
async fn sign_in_answer(
    app: &impl TestApp,
    protocol: &str,
    cookies: &str,
    started: &Value,
    code: &str,
    answer: Value,
) -> (u16, Value) {
    let mut body = json!({ "state": started["state"], "code": code });
    for (k, v) in answer.as_object().unwrap() {
        body[k] = v.clone();
    }
    let r = test::TestRequest::post()
        .peer_addr(next_peer())
        .uri(&format!("{AUTH}/{protocol}/callback"))
        .insert_header(("Cookie", cookies.to_owned()))
        .set_json(body)
        .to_request();
    let (status, body, _) = call(app, r).await;
    (status, body)
}

fn sent_to(started: &Value) -> String {
    let url = started["authorize_url"]
        .as_str()
        .or(started["url"].as_str())
        .unwrap();
    query_param(url, "redirect_uri")
}

fn nonce_of(started: &Value) -> String {
    query_param(started["authorize_url"].as_str().unwrap(), "nonce")
}

/// The `redirect_uri` of the last code redemption.
async fn redeemed_with(idp: &Idp) -> String {
    let requests = idp.server.received_requests().await.unwrap();
    let post = requests
        .iter()
        .rfind(|r| r.method.as_str() == "POST")
        .unwrap();
    url::form_urlencoded::parse(&post.body)
        .find(|(k, _)| k == "redirect_uri")
        .unwrap()
        .1
        .into_owned()
}

// ---------------------------------------------------------------------------
// Sign-in
// ---------------------------------------------------------------------------

/// The finding itself: a sign-in started at A comes back with a code of
/// another provider. Refused by the issuer on the shared URL and by the path
/// on A's own one; A sees no request, and the sign-in can still be finished.
#[actix_rt::test]
async fn a_code_of_another_provider_never_reaches_the_token_endpoint() {
    set_up!(w, admin, idp, app);
    for (protocol, shared) in [
        ("oidc", true),
        ("oidc", false),
        ("oauth2", true),
        ("oauth2", false),
    ] {
        let case = format!("{protocol}, shared URL: {shared}");
        let config = if protocol == "oidc" {
            create_provider(&app, &w, &admin, &idp, false).await
        } else {
            create_oauth2_provider(&app, &admin, &idp, &format!("Oa{shared}")).await
        };
        if shared {
            from_an_earlier_release(&w, &config).await;
        }
        let before = redeemed(&idp).await;
        let (started, cookies) = sign_in_start(&app, &w, protocol, &config).await;
        let code = format!("c-{}", Uuid::new_v4().simple());
        let sub = format!("s{}", Uuid::new_v4().simple());

        let mut foreign = vec![
            json!({ "callback_config_id": Uuid::new_v4() }),
            json!({ "callback_config_id": Uuid::new_v4(), "iss": idp.issuer() }),
        ];
        if shared {
            foreign.push(json!({ "iss": OTHER_ISSUER }));
            foreign.push(json!({ "iss": "" }));
        } else {
            // On the shared URL, where this provider never sends anybody.
            foreign.push(json!({}));
            foreign.push(json!({ "iss": idp.issuer() }));
        }
        // A plain OAuth2 provider has no issuer on record; its own URL binds it.
        if protocol == "oidc" || shared {
            foreign.push(json!({ "callback_config_id": config, "iss": OTHER_ISSUER }));
        }
        if protocol == "oidc" {
            // Compared as it is, not normalised.
            foreign
                .push(json!({ "callback_config_id": config, "iss": format!("{}/", idp.issuer()) }));
        }
        for answer in foreign {
            let (status, body) =
                sign_in_answer(&app, protocol, &cookies, &started, &code, answer.clone()).await;
            assert_eq!(redeemed(&idp).await, before, "{case}, {answer}: redeemed");
            assert_eq!(status, 401, "{case}, {answer}: {body}");
        }

        // The person's own sign-in is still there.
        if protocol == "oidc" {
            idp.answer_code(&code, &sub, &nonce_of(&started)).await;
        } else {
            idp.answer_oauth2_code(&code, &sub).await;
        }
        let answer = if shared {
            json!({ "iss": idp.issuer() })
        } else {
            json!({ "callback_config_id": config })
        };
        let (status, body) =
            sign_in_answer(&app, protocol, &cookies, &started, &code, answer.clone()).await;
        assert_eq!(status, 200, "{case}: {body}");
        assert_eq!(redeemed_with(&idp).await, sent_to(&started), "{case}");
        // And once only.
        let (status, _) = sign_in_answer(&app, protocol, &cookies, &started, &code, answer).await;
        assert_eq!(status, 401, "{case}: spent");
    }
}

/// The refusal leaves a row that names the providers and no credential.
#[actix_rt::test]
async fn a_refused_answer_is_audited_without_secrets() {
    set_up!(w, admin, idp, app);
    let config = create_provider(&app, &w, &admin, &idp, false).await;
    let (started, cookies) = sign_in_start(&app, &w, "oidc", &config).await;
    let other = Uuid::new_v4();
    for answer in [
        json!({ "callback_config_id": other }),
        json!({}),
        json!({ "callback_config_id": config, "iss": format!("{OTHER_ISSUER}/p?k=SECRET-VALUE") }),
    ] {
        sign_in_answer(&app, "oidc", &cookies, &started, "SECRET-CODE", answer).await;
    }
    let rows = w.audit_rows("federation.callback_refused").await;
    let mut reasons: Vec<&str> = rows
        .iter()
        .map(|r| {
            assert_eq!(r["outcome"], "Failure");
            assert_eq!(r["metadata"]["federation_config_id"], config.as_str());
            r["metadata"]["reason"].as_str().unwrap()
        })
        .collect();
    reasons.sort_unstable();
    assert_eq!(
        reasons,
        [
            "another_callback_url",
            "another_issuer",
            "shared_callback_url"
        ]
    );
    let text = json!(rows).to_string();
    assert!(text.contains(&other.to_string()) && text.contains(OTHER_ISSUER));
    for secret in ["SECRET", started["state"].as_str().unwrap()] {
        assert!(!text.contains(secret), "{secret} in {text}");
    }
}

/// RFC 9207 §2.4: a provider that says it sends `iss` is held to it.
#[actix_rt::test]
async fn an_announced_issuer_is_required() {
    set_up!(w, admin, idp, app);
    let issuer = idp.issuer();
    Mock::given(method("GET"))
        .and(path("/rfc9207"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "issuer": issuer,
            "authorization_endpoint": format!("{issuer}/authorize"),
            "token_endpoint": format!("{issuer}/token"),
            "jwks_uri": format!("{issuer}/jwks"),
            "authorization_response_iss_parameter_supported": true,
        })))
        .mount(&idp.server)
        .await;
    for shared in [true, false] {
        let config = create_provider(&app, &w, &admin, &idp, false).await;
        let change = json!({
            "metadata_url": format!("{issuer}/rfc9207"),
            "client_secret": Uuid::new_v4().to_string(),
        });
        let uri = format!("{CONFIGS}/{config}");
        let (status, body, _) = call(&app, req("PUT", &uri, &admin, "", Some(change))).await;
        assert_eq!(status, 200, "{body}");
        let mut answer = json!({ "callback_config_id": config });
        if shared {
            from_an_earlier_release(&w, &config).await;
            answer = json!({});
        }
        let before = redeemed(&idp).await;
        let (started, cookies) = sign_in_start(&app, &w, "oidc", &config).await;
        let (status, _) =
            sign_in_answer(&app, "oidc", &cookies, &started, "nc", answer.clone()).await;
        assert_eq!(redeemed(&idp).await, before);
        assert_eq!(status, 401);
        let code = format!("i-{shared}");
        idp.answer_code(&code, &format!("iss-{shared}"), &nonce_of(&started))
            .await;
        answer["iss"] = json!(issuer);
        let (status, body) = sign_in_answer(&app, "oidc", &cookies, &started, &code, answer).await;
        assert_eq!(status, 200, "{body}");
    }
}

// ---------------------------------------------------------------------------
// Sign in with Apple: the form return
// ---------------------------------------------------------------------------

async fn post_form(app: &impl TestApp, uri: &str, fields: &[(&str, &str)]) -> (u16, String) {
    let request = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(uri)
        .set_form(fields)
        .to_request();
    let response = test::call_service(app, request).await;
    let location = response
        .headers()
        .get("location")
        .map(|l| l.to_str().unwrap().to_owned())
        .unwrap_or_default();
    (response.status().as_u16(), location)
}

#[actix_rt::test]
async fn the_form_return_is_bound_to_its_provider_too() {
    set_up!(w, admin, idp, app);
    for shared in [true, false] {
        let apple = create_apple(&app, &admin, &idp).await;
        let own = format!("{FORM}/{apple}");
        let (right, wrong) = if shared {
            from_an_earlier_release(&w, &apple).await;
            (FORM.to_owned(), format!("{FORM}/{}", Uuid::new_v4()))
        } else {
            (own, FORM.to_owned())
        };
        let before = redeemed(&idp).await;
        let (started, _) = sign_in_start(&app, &w, "oidc", &apple).await;
        assert_eq!(sent_to(&started), format!("{ISSUER}{right}"));
        let state = started["state"].as_str().unwrap();
        for (uri, extra) in [
            (wrong.as_str(), ("iss", "")),
            (right.as_str(), ("iss", OTHER_ISSUER)),
            // A refusal of another provider does not end the sign-in either.
            (right.as_str(), ("error", "access_denied")),
        ] {
            let mut fields = vec![("state", state), ("code", "a-code"), extra];
            if extra.0 == "error" {
                fields.push(("iss", OTHER_ISSUER));
            } else if extra.1.is_empty() {
                fields.pop();
            }
            let (status, location) = post_form(&app, uri, &fields).await;
            assert_eq!(redeemed(&idp).await, before, "{uri} {extra:?}");
            assert_eq!(status, 303, "{uri} {extra:?}");
            assert!(
                location.contains("error=provider_mismatch"),
                "{uri} {extra:?}: {location}"
            );
        }
        let code = format!("ap-{shared}");
        idp.answer_code(&code, &format!("ap-{shared}"), &nonce_of(&started))
            .await;
        let (status, location) =
            post_form(&app, &right, &[("state", state), ("code", &code)]).await;
        assert_eq!(status, 303);
        assert!(location.contains("axiam_handoff="), "{location}");
        assert_eq!(redeemed_with(&idp).await, format!("{ISSUER}{right}"));
    }
}

// ---------------------------------------------------------------------------
// Account linking and step-up
// ---------------------------------------------------------------------------

/// Every authenticated door: linking from the console, linking by an
/// application, and the step-up.
#[actix_rt::test]
async fn links_and_step_ups_are_bound_to_their_provider_too() {
    set_up!(w, admin, idp, app);
    for (door, shared) in [
        ("link", true),
        ("link", false),
        ("application", true),
        ("application", false),
        ("step-up", true),
        ("step-up", false),
    ] {
        let case = format!("{door}, shared URL: {shared}");
        let config = create_provider(&app, &w, &admin, &idp, false).await;
        if shared {
            from_an_earlier_release(&w, &config).await;
        }
        let name = format!("u{}", Uuid::new_v4().simple());
        let (token, started, cookies, complete) = match door {
            "step-up" => {
                let user = w.federated_user(&name).await;
                let link = w.add_link(user, &config, &name).await;
                let token = w.token(user, w.tenant_id);
                let body = json!({ "link_id": link, "redirect_uri": SPA_CALLBACK });
                let uri = format!("{LINKS}/step-up/start");
                let (status, started, cookies) =
                    call(&app, req("POST", &uri, &token, "", Some(body))).await;
                assert_eq!(status, 200, "{started}");
                (token, started, cookies, format!("{LINKS}/step-up/complete"))
            }
            "link" => {
                let user = w.user(w.tenant_id, &name, None).await;
                let token = w.token(user, w.tenant_id);
                let (status, started, cookies) = start(&app, &token, &config, json!({})).await;
                assert_eq!(status, 200, "{started}");
                (token, started, cookies, format!("{LINKS}/complete"))
            }
            _ => {
                let user = w.user(w.tenant_id, &name, None).await;
                let token = w.token(user, w.tenant_id);
                let body = json!({
                    "config_id": config, "redirect_uri": SPA_CALLBACK, "nonce": "n",
                    "current_password": fixture_password(),
                });
                let uri = "/api/v1/federation/oidc/authorize";
                let (status, started, cookies) =
                    call(&app, req("POST", uri, &token, "", Some(body))).await;
                assert_eq!(status, 200, "{started}");
                let uri = "/api/v1/federation/oidc/callback".to_owned();
                (token, started, cookies, uri)
            }
        };
        let code = format!("l-{}", Uuid::new_v4().simple());
        let post = async |answer: Value| {
            let mut body = json!({
                "state": started["state"], "code": code,
                "config_id": config, "redirect_uri": SPA_CALLBACK, "nonce": "n",
            });
            for (k, v) in answer.as_object().unwrap() {
                body[k] = v.clone();
            }
            let r = req("POST", &complete, &token, &cookies, Some(body));
            let (status, body, _) = call(&app, r).await;
            (status, body)
        };
        let before = redeemed(&idp).await;
        let own = json!({ "callback_config_id": config });
        for answer in [
            json!({ "callback_config_id": Uuid::new_v4() }),
            if shared {
                json!({ "iss": OTHER_ISSUER })
            } else {
                json!({})
            },
        ] {
            let (status, body) = post(answer.clone()).await;
            assert_eq!(redeemed(&idp).await, before, "{case}, {answer}: redeemed");
            assert_eq!(status, 401, "{case}, {answer}: {body}");
        }
        let url = started["authorize_url"]
            .as_str()
            .or(started["url"].as_str())
            .unwrap();
        idp.answer_code_with(
            &code,
            &name,
            &query_param(url, "nonce"),
            json!({ "auth_time": now_secs() }),
        )
        .await;
        let (status, body) = post(if shared { json!({}) } else { own }).await;
        assert_eq!(status, 200, "{case}: {body}");
        assert_eq!(redeemed_with(&idp).await, sent_to(&started), "{case}");
    }
}

/// The form return of a step-up at Sign in with Apple.
#[actix_rt::test]
async fn the_form_return_of_a_step_up_is_bound_too() {
    set_up!(w, admin, idp, app);
    let apple = create_apple(&app, &admin, &idp).await;
    let user = w.federated_user("amy").await;
    let link = w.add_link(user, &apple, "amy").await;
    let token = w.token(user, w.tenant_id);
    let body = json!({ "link_id": link, "redirect_uri": SPA_CALLBACK });
    let uri = format!("{LINKS}/step-up/start");
    let (status, started, _) = call(&app, req("POST", &uri, &token, "", Some(body))).await;
    assert_eq!(status, 200, "{started}");
    let state = started["state"].as_str().unwrap();
    let (status, location) = post_form(&app, FORM, &[("state", state), ("code", "x")]).await;
    assert_eq!(redeemed(&idp).await, 0);
    assert_eq!(status, 303);
    assert!(location.contains("error=provider_mismatch"), "{location}");
    idp.answer_code_with(
        "ok",
        "amy",
        &nonce_of(&started),
        json!({ "auth_time": now_secs() }),
    )
    .await;
    let own = format!("{FORM}/{apple}");
    let (status, location) = post_form(&app, &own, &[("state", state), ("code", "ok")]).await;
    assert_eq!(status, 303);
    assert!(location.contains("code="), "{location}");
}

/// N-026: a link the console started is finished in the browser that started
/// it, also at the application's door.
#[actix_rt::test]
async fn a_console_link_is_not_finished_from_another_browser_by_the_application_door() {
    set_up!(w, admin, idp, app);
    let config = create_provider(&app, &w, &admin, &idp, false).await;
    let alice = w.user(w.tenant_id, "alice", None).await;
    let token = w.token(alice, w.tenant_id);
    for with_cookie in [false, true] {
        let (_, started, cookies) = start(&app, &token, &config, json!({})).await;
        let code = format!("n26-{with_cookie}");
        idp.answer_code(&code, "alice-26", &nonce_of(&started))
            .await;
        let body = json!({
            "state": started["state"], "code": code, "callback_config_id": config,
            "config_id": config, "redirect_uri": SPA_CALLBACK, "nonce": "n",
        });
        let cookies = if with_cookie { cookies.as_str() } else { "" };
        let uri = "/api/v1/federation/oidc/callback";
        let (status, body, _) = call(&app, req("POST", uri, &token, cookies, Some(body))).await;
        assert_eq!(status, if with_cookie { 200 } else { 401 }, "{body}");
    }
}

// ---------------------------------------------------------------------------
// The flag and the URLs
// ---------------------------------------------------------------------------

/// The console, `callback-urls` and the wire name one URL, whatever origin the
/// sign-in page is on.
#[actix_rt::test]
async fn the_url_shown_is_the_url_sent() {
    set_up!(w, admin, idp, app);
    let google = create_provider(&app, &w, &admin, &idp, false).await;
    let apple = create_apple(&app, &admin, &idp).await;
    let uri = format!("{CONFIGS}/callback-urls?config_id={google}");
    let (status, urls, _) = call(&app, req("GET", &uri, &admin, "", None)).await;
    assert_eq!(status, 200, "{urls}");
    assert_eq!(
        urls["provider_spa_callback_urls"],
        json!([
            format!("{ISSUER}/auth/sso/callback/{google}"),
            format!("{SPA_CALLBACK}/{google}"),
        ])
    );
    let (started, _) = sign_in_start(&app, &w, "oidc", &google).await;
    assert_eq!(
        json!(sent_to(&started)),
        urls["provider_spa_callback_urls"][1]
    );

    let uri = format!("{CONFIGS}/callback-urls?config_id={apple}");
    let (_, urls, _) = call(&app, req("GET", &uri, &admin, "", None)).await;
    let (started, _) = sign_in_start(&app, &w, "oidc", &apple).await;
    assert_eq!(
        json!(sent_to(&started)),
        urls["provider_oidc_form_post_url"]
    );

    // Without a provider: the shared URLs, as before.
    let uri = format!("{CONFIGS}/callback-urls");
    let (_, urls, _) = call(&app, req("GET", &uri, &admin, "", None)).await;
    assert_eq!(urls["spa_callback_urls"][1], SPA_CALLBACK);
    assert_eq!(urls["provider_spa_callback_urls"], json!([]));
    assert_eq!(urls["provider_oidc_form_post_url"], Value::Null);
}

/// A provider from before 1.10.0 keeps the shared URL until its flag is turned
/// off, and may go back. A new one never gets it.
#[actix_rt::test]
async fn only_an_existing_provider_may_use_the_shared_url() {
    set_up!(w, admin, idp, app);
    let config = create_provider(&app, &w, &admin, &idp, false).await;
    let uri = format!("{CONFIGS}/{config}");
    let put = async |on: bool| {
        let body = json!({ "shared_callback_url": on });
        let (status, body, _) = call(&app, req("PUT", &uri, &admin, "", Some(body))).await;
        (status, body)
    };
    let (status, body) = put(true).await;
    assert_eq!(status, 400, "{body}");
    let (_, body, _) = call(&app, req("GET", &uri, &admin, "", None)).await;
    assert_eq!(body["shared_callback_url"], false);
    assert_eq!(body["shared_callback_url_available"], false);
    // Re-saving the form changes nothing and writes no row.
    assert_eq!(put(false).await.0, 200);
    assert!(
        w.audit_rows("federation.shared_callback_url_changed")
            .await
            .is_empty()
    );

    from_an_earlier_release(&w, &config).await;
    let (_, body, _) = call(&app, req("GET", &uri, &admin, "", None)).await;
    assert_eq!(body["shared_callback_url"], true);
    for (on, sent) in [
        (false, format!("{SPA_CALLBACK}/{config}")),
        (true, SPA_CALLBACK.to_owned()),
        (false, format!("{SPA_CALLBACK}/{config}")),
    ] {
        let (status, body) = put(on).await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(body["shared_callback_url"], on);
        assert_eq!(body["shared_callback_url_available"], true);
        let (started, _) = sign_in_start(&app, &w, "oidc", &config).await;
        assert_eq!(sent_to(&started), sent);
    }
    let rows = w.audit_rows("federation.shared_callback_url_changed").await;
    assert_eq!(rows.len(), 3);
}

/// A sign-in under way when the flag is turned off ends at the URL it was
/// started with.
#[actix_rt::test]
async fn turning_the_flag_off_does_not_end_a_sign_in_under_way() {
    set_up!(w, admin, idp, app);
    let config = create_provider(&app, &w, &admin, &idp, false).await;
    from_an_earlier_release(&w, &config).await;
    let (started, cookies) = sign_in_start(&app, &w, "oidc", &config).await;
    let uri = format!("{CONFIGS}/{config}");
    let off = json!({ "shared_callback_url": false });
    let (status, ..) = call(&app, req("PUT", &uri, &admin, "", Some(off))).await;
    assert_eq!(status, 200);
    idp.answer_code("uw", "uw", &nonce_of(&started)).await;
    let (status, body) = sign_in_answer(&app, "oidc", &cookies, &started, "uw", json!({})).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(redeemed_with(&idp).await, SPA_CALLBACK);
}

// ---------------------------------------------------------------------------
// N-071: changes that re-point existing links
// ---------------------------------------------------------------------------

/// Links are keyed by provider configuration and subject, so a change of where
/// the subject comes from can give a link to somebody else. It is audited.
#[actix_rt::test]
async fn a_change_of_where_subjects_come_from_is_audited() {
    set_up!(w, admin, idp, app);
    const ACTION: &str = "federation.identity_source_changed";
    let oidc = create_provider(&app, &w, &admin, &idp, false).await;
    let oauth2 = create_oauth2_provider(&app, &admin, &idp, "Hub").await;
    let base = idp.issuer();
    let put = async |config: &str, change: Value| {
        let uri = format!("{CONFIGS}/{config}");
        let (status, body, _) = call(&app, req("PUT", &uri, &admin, "", Some(change))).await;
        assert_eq!(status, 200, "{body}");
    };
    // Nothing that decides a subject.
    put(
        &oidc,
        json!({ "provider": "Renamed", "scopes": ["openid"] }),
    )
    .await;
    let same = format!("{base}/.well-known/openid-configuration");
    put(
        &oidc,
        json!({ "metadata_url": same, "client_id": WEB_CLIENT_ID }),
    )
    .await;
    assert!(w.audit_rows(ACTION).await.is_empty());

    let secret = Uuid::new_v4().to_string();
    let changes = [
        (
            &oidc,
            "metadata_url",
            json!({ "metadata_url": format!("{base}/new?k=SECRET"), "client_secret": secret }),
        ),
        (
            &oidc,
            "attribute_map.external_subject",
            json!({ "attribute_map": { "external_subject": "oid" } }),
        ),
        (&oidc, "client_id", json!({ "client_id": "another-client" })),
        (
            &oidc,
            "allowed_issuer_tenants",
            json!({ "allowed_issuer_tenants": [Uuid::new_v4().to_string()] }),
        ),
        (
            &oauth2,
            "userinfo_endpoint",
            json!({ "userinfo_endpoint": format!("{base}/other"), "client_secret": secret }),
        ),
        (
            &oauth2,
            "token_endpoint",
            json!({ "token_endpoint": format!("{base}/other"), "client_secret": secret }),
        ),
    ];
    for (i, (config, field, change)) in changes.into_iter().enumerate() {
        put(config, change).await;
        let rows = w.audit_rows(ACTION).await;
        assert_eq!(rows.len(), i + 1, "{field}");
        assert!(
            rows.iter()
                .any(|r| r["metadata"]["changed"] == json!([field])
                    && r["metadata"]["federation_config_id"] == config.as_str()),
            "{field}: {rows:?}"
        );
        assert!(!json!(rows).to_string().contains("SECRET"));
    }
}

// ---------------------------------------------------------------------------
// The ID token
// ---------------------------------------------------------------------------

/// H-067: a token for several audiences names the client it was issued to.
#[actix_rt::test]
async fn several_audiences_need_this_client_as_the_authorized_party() {
    set_up!(w, admin, idp, app);
    let config = create_provider(&app, &w, &admin, &idp, false).await;
    let several = json!([WEB_CLIENT_ID, "another-client"]);
    for (i, (claims, expected)) in [
        (json!({ "aud": several }), 401),
        (json!({ "aud": several, "azp": "another-client" }), 401),
        (json!({ "aud": several, "azp": 7 }), 401),
        (json!({ "aud": several, "azp": WEB_CLIENT_ID }), 200),
        (json!({ "aud": [WEB_CLIENT_ID] }), 200),
    ]
    .into_iter()
    .enumerate()
    {
        let (started, cookies) = sign_in_start(&app, &w, "oidc", &config).await;
        let code = format!("azp-{i}-c");
        let sub = format!("azp-{i}");
        idp.answer_code_with(&code, &sub, &nonce_of(&started), claims.clone())
            .await;
        let answer = json!({ "callback_config_id": config });
        let (status, body) = sign_in_answer(&app, "oidc", &cookies, &started, &code, answer).await;
        assert_eq!(status, expected, "{claims}: {body}");
    }
}

/// N-074: once the provider is moved, a key of the old one signs nobody in.
#[actix_rt::test]
async fn keys_of_the_previous_metadata_url_are_not_trusted_after_a_move() {
    set_up!(w, admin, old, app);
    let new = Idp::start().await;
    let config = create_provider(&app, &w, &admin, &old, false).await;
    let answer = json!({ "callback_config_id": config });
    let (started, cookies) = sign_in_start(&app, &w, "oidc", &config).await;
    old.answer_code("k-old", "k-old", &nonce_of(&started)).await;
    let (status, body) =
        sign_in_answer(&app, "oidc", &cookies, &started, "k-old", answer.clone()).await;
    assert_eq!(status, 200, "{body}");

    let change = json!({
        "metadata_url": format!("{}/.well-known/openid-configuration", new.issuer()),
        "client_secret": Uuid::new_v4().to_string(),
    });
    let uri = format!("{CONFIGS}/{config}");
    let (status, body, _) = call(&app, req("PUT", &uri, &admin, "", Some(change))).await;
    assert_eq!(status, 200, "{body}");

    let (started, cookies) = sign_in_start(&app, &w, "oidc", &config).await;
    let now = now_secs();
    let forged = old.sign(&json!({
        "sub": "victim", "iss": new.issuer(), "aud": WEB_CLIENT_ID,
        "exp": now + 3600, "iat": now, "nonce": nonce_of(&started),
    }));
    Mock::given(method("POST"))
        .and(path("/token"))
        .and(body_string_contains("code=k-forged"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "at", "id_token": forged, "token_type": "Bearer",
        })))
        .mount(&new.server)
        .await;
    let (status, body) =
        sign_in_answer(&app, "oidc", &cookies, &started, "k-forged", answer.clone()).await;
    assert_eq!(status, 401, "signed with a key of the old provider: {body}");

    let (started, cookies) = sign_in_start(&app, &w, "oidc", &config).await;
    new.answer_code("k-new", "k-new", &nonce_of(&started)).await;
    let (status, body) = sign_in_answer(&app, "oidc", &cookies, &started, "k-new", answer).await;
    assert_eq!(status, 200, "{body}");
}
