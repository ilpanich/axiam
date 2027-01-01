//! LINK-MANAGED — an account linked to a provider that manages its accounts
//! (`federation_config.manages_accounts`) changes none of its own links: the
//! organization that runs the provider decides who gets in, so a person must
//! not add a private way in beside it.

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
const CONFIGS: &str = "/api/v1/federation-configs";
/// Send `change` to the provider's configuration as an administrator.
async fn change_provider(app: &impl TestApp, admin: &str, config: &str, change: Value) -> Value {
    let uri = format!("{CONFIGS}/{config}");
    let (status, body, _) = call(app, req("PUT", &uri, admin, "", Some(change))).await;
    assert_eq!(status, 200, "{body}");
    body
}

async fn manages(app: &impl TestApp, admin: &str, config: &str, on: bool) -> Value {
    change_provider(app, admin, config, json!({ "manages_accounts": on })).await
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

fn assert_managed(status: u16, body: &Value, case: &str) {
    assert_eq!(status, 403, "{case}: {body}");
    assert_eq!(body["error"], "step_up_unavailable", "{case}");
    assert_eq!(body["reason_code"], "managed_by_provider", "{case}");
    assert!(
        body["message"].as_str().unwrap().contains("administrator"),
        "{case}: {body}"
    );
}

/// World, provider, app and administrator's token of the tests here.
macro_rules! set_up {
    ($w:ident, $idp:ident, $app:ident, $corp:ident, $admin:ident) => {
        let $w = world().await;
        let admin = $w.user($w.tenant_id, "admin", None).await;
        let $admin = $w.token(admin, $w.tenant_id);
        let $idp = Idp::start().await;
        let $app = app!($w);
        let $corp = create_provider(&$app, &$w, &$admin, &$idp, true).await;
    };
}

/// Off unless it is asked for; set at the create or by an update; every change
/// of it is audited, with both values, and re-sending it is no change.
#[actix_rt::test]
async fn the_setting_is_off_by_default_readable_and_audited() {
    set_up!(w, idp, app, corp, admin);
    let read = async |id: &str| {
        let uri = format!("{CONFIGS}/{id}");
        call(&app, req("GET", &uri, &admin, "", None)).await.1
    };
    assert_eq!(read(&corp).await["manages_accounts"], false);
    assert!(
        w.audit_rows("federation.manages_accounts_changed")
            .await
            .is_empty()
    );

    assert_eq!(
        manages(&app, &admin, &corp, true).await["manages_accounts"],
        true
    );
    manages(&app, &admin, &corp, true).await;
    // An update that does not name it leaves it.
    let other = json!({ "provider": "Corp" });
    let body = change_provider(&app, &admin, &corp, other).await;
    assert_eq!(body["manages_accounts"], true);
    let (_, list, _) = call(&app, req("GET", CONFIGS, &admin, "", None)).await;
    assert_eq!(list["items"][0]["manages_accounts"], true, "{list}");
    let changed = w.audit_rows("federation.manages_accounts_changed").await;
    assert_eq!(changed.len(), 1);
    assert_eq!(
        changed[0]["metadata"]["federation_config_id"],
        corp.as_str()
    );
    assert_eq!(
        changed[0]["metadata"]["previous_manages_accounts"],
        json!(false)
    );
    assert_eq!(changed[0]["metadata"]["manages_accounts"], json!(true));

    let created = json!({
        "provider": "Second", "protocol": "OidcConnect", "client_id": "c",
        "metadata_url": format!("{}/.well-known/openid-configuration", idp.issuer()),
        "client_secret": Uuid::new_v4().to_string(), "manages_accounts": true,
    });
    let (status, created, _) = call(&app, req("POST", CONFIGS, &admin, "", Some(created))).await;
    assert_eq!(status, 201, "{created}");
    assert_eq!(created["manages_accounts"], true);
    assert_eq!(
        read(created["id"].as_str().unwrap()).await["manages_accounts"],
        true
    );
    assert_eq!(
        w.audit_rows("federation.manages_accounts_changed")
            .await
            .len(),
        2
    );
}

/// S5g-L5: deleting the configuration releases its accounts as switching the
/// setting off does, and is recorded as that. One without the setting is not.
#[actix_rt::test]
async fn deleting_a_managing_provider_is_audited_as_its_end() {
    set_up!(w, idp, app, corp, admin);
    let github = create_oauth2_provider(&app, &admin, &idp, "GitHub").await;
    manages(&app, &admin, &corp, true).await;
    for config in [&github, &corp] {
        let uri = format!("{CONFIGS}/{config}");
        let (status, body, _) = call(&app, req("DELETE", &uri, &admin, "", None)).await;
        assert_eq!(status, 204, "{body}");
    }
    let uri = format!("{CONFIGS}/{corp}");
    let (status, ..) = call(&app, req("DELETE", &uri, &admin, "", None)).await;
    assert_eq!(status, 404);

    let changed = w.audit_rows("federation.manages_accounts_changed").await;
    assert_eq!(changed.len(), 2, "on, and off by the delete");
    let end = changed
        .iter()
        .find(|row| row["metadata"]["manages_accounts"] == json!(false))
        .expect("the end of it");
    assert_eq!(end["metadata"]["federation_config_id"], corp.as_str());
    assert_eq!(end["metadata"]["previous_manages_accounts"], json!(true));
    assert_eq!(end["metadata"]["reason"], "deleted");
}

/// S5g2-R3: also when an update that switches the setting on overlaps the
/// delete: an end is recorded whenever a beginning was. The delete stops at each
/// of its waits in turn, and the update runs to its end there.
#[actix_rt::test]
async fn an_update_during_the_delete_of_a_provider_leaves_no_open_end() {
    use std::future::poll_fn;
    use std::task::Poll;

    set_up!(w, idp, app, corp, admin);
    let _ = corp;
    for stop_at in 1.. {
        let name = format!("Provider{stop_at}");
        let config = create_oauth2_provider(&app, &admin, &idp, &name).await;
        let uri = format!("{CONFIGS}/{config}");
        let mut delete = Box::pin(call(&app, req("DELETE", &uri, &admin, "", None)));
        let mut waits = 0;
        let finished = poll_fn(|cx| match delete.as_mut().poll(cx) {
            Poll::Ready(answer) => Poll::Ready(Some(answer)),
            Poll::Pending => {
                waits += 1;
                if waits == stop_at {
                    Poll::Ready(None)
                } else {
                    Poll::Pending
                }
            }
        })
        .await;
        let answered = finished.is_some();
        let on = Some(json!({ "manages_accounts": true }));
        let (updated, ..) = call(&app, req("PUT", &uri, &admin, "", on)).await;
        let (status, body, _) = match finished {
            Some(answer) => answer,
            None => delete.await,
        };
        assert_eq!(status, 204, "{body}");

        let changed = w.audit_rows("federation.manages_accounts_changed").await;
        let said = |on: bool| {
            let row = |row: &&Value| {
                row["metadata"]["federation_config_id"] == config.as_str()
                    && row["metadata"]["manages_accounts"] == json!(on)
            };
            changed.iter().filter(row).count()
        };
        assert_eq!(said(true), usize::from(updated == 200), "wait {stop_at}");
        assert_eq!(said(true), said(false), "wait {stop_at}: {changed:?}");
        if answered {
            break;
        }
    }
}

/// Every request of the person to change the links is refused, whatever proof
/// it brings, before a proof is spent, a provider asked or a row written.
#[actix_rt::test]
async fn a_managed_person_changes_none_of_the_links() {
    set_up!(w, idp, app, corp, admin);
    let github = create_oauth2_provider(&app, &admin, &idp, "GitHub").await;
    manages(&app, &admin, &corp, true).await;
    let proofs = SurrealFederationLinkStepUpRepository::new(w.db.clone());

    for own_password in [true, false] {
        let name = if own_password { "alice" } else { "fay" };
        let user = if own_password {
            w.user(w.tenant_id, name, None).await
        } else {
            w.federated_user(name).await
        };
        let work = w.add_link(user, &corp, &format!("{name}-work")).await;
        let private = w.add_link(user, &github, &format!("{name}-private")).await;
        let session = Uuid::new_v4();
        let token = issue_access_token(
            user,
            w.tenant_id,
            w.org_id,
            &[],
            &w.auth,
            session.to_string(),
            axiam_auth::token::AUD_USER,
        )
        .unwrap();
        proofs
            .create(CreateFederationLinkStepUp {
                tenant_id: w.tenant_id,
                user_id: user,
                lineage_id: session,
                federation_link_id: work,
                token_hash: hex::encode(Sha256::digest(name.as_bytes())),
                expires_at: chrono::Utc::now() + chrono::Duration::minutes(5),
            })
            .await
            .unwrap();
        let proof = if own_password {
            json!({ "current_password": fixture_password() })
        } else {
            json!({ "step_up_token": name })
        };
        assert_eq!(my_links(&app, &token).await["managed"], true);
        let asked = idp.server.received_requests().await.unwrap().len();
        let refused_before = w.audit_rows("federation.identity_link_refused").await.len();

        let nonce = Uuid::new_v4().to_string();
        let id_token = idp.native_token(&format!("{name}-2"), &nonce, json!({}));
        let cases = [
            (
                "POST",
                format!("{LINKS}/start"),
                json!({ "federation_config_id": github, "redirect_uri": SPA_CALLBACK }),
            ),
            (
                "POST",
                format!("{LINKS}/complete"),
                json!({ "state": "s", "code": "c" }),
            ),
            (
                "POST",
                format!("{LINKS}/native/start"),
                json!({ "provider": corp }),
            ),
            (
                "POST",
                format!("{LINKS}/native"),
                json!({ "provider": corp, "id_token": id_token, "nonce": nonce }),
            ),
            (
                "POST",
                format!("{LINKS}/step-up/start"),
                json!({ "link_id": work, "redirect_uri": SPA_CALLBACK }),
            ),
            (
                "POST",
                format!("{LINKS}/step-up/complete"),
                json!({ "state": "s", "code": "c" }),
            ),
            ("DELETE", format!("{LINKS}/{private}"), json!({})),
            ("DELETE", format!("{LINKS}/{work}"), json!({})),
            (
                "POST",
                "/api/v1/federation/oidc/authorize".into(),
                json!({
                    "config_id": github, "redirect_uri": SPA_CALLBACK,
                    "state": "s", "nonce": Uuid::new_v4().to_string(),
                }),
            ),
            (
                "POST",
                "/api/v1/federation/oidc/callback".into(),
                json!({
                    "config_id": github, "redirect_uri": SPA_CALLBACK,
                    "state": "s", "nonce": Uuid::new_v4().to_string(), "code": "c",
                }),
            ),
            #[cfg(feature = "saml")]
            (
                "POST",
                "/api/v1/federation/saml/authn-request".into(),
                json!({ "config_id": corp, "acs_url": SPA_CALLBACK }),
            ),
            #[cfg(feature = "saml")]
            (
                "POST",
                "/api/v1/federation/saml/acs".into(),
                json!({ "config_id": corp, "acs_url": SPA_CALLBACK, "saml_response": "r" }),
            ),
        ];
        let count = cases.len();
        for (method_, uri, mut body) in cases {
            for (k, v) in proof.as_object().unwrap() {
                body[k] = v.clone();
            }
            let case = format!("{name} {method_} {uri}");
            let (status, answer, _) = call(&app, req(method_, &uri, &token, "", Some(body))).await;
            assert_managed(status, &answer, &case);
        }

        assert_eq!(w.links_of(user).await, 2);
        assert_eq!(rows(&w, "federation_login_state").await, 0);
        assert_eq!(
            idp.server.received_requests().await.unwrap().len(),
            asked,
            "no provider was asked"
        );
        let refused = w.audit_rows("federation.identity_link_refused").await;
        assert_eq!(refused.len(), refused_before + count);
        assert_eq!(
            refused.last().unwrap()["metadata"]["reason"],
            "managed_by_provider"
        );

        // The setting off again, the same person changes the links as before,
        // with the proof that was not spent.
        manages(&app, &admin, &corp, false).await;
        assert_eq!(my_links(&app, &token).await["managed"], false);
        let uri = format!("{LINKS}/{private}");
        let (status, body, _) = call(&app, req("DELETE", &uri, &token, "", Some(proof))).await;
        assert_eq!(status, 204, "{body}");
        manages(&app, &admin, &corp, true).await;
    }
}

/// The account became managed between the start and the completion: judged
/// again where the link is written, so nothing is linked.
#[actix_rt::test]
async fn a_link_started_before_the_account_was_managed_is_not_completed() {
    set_up!(w, idp, app, corp, admin);
    let github = create_oauth2_provider(&app, &admin, &idp, "GitHub").await;
    let alice = w.user(w.tenant_id, "alice", None).await;
    let token = w.token(alice, w.tenant_id);
    let (status, started, cookies) = start(&app, &token, &github, json!({})).await;
    assert_eq!(status, 200, "{started}");
    idp.answer_oauth2_code("gh-1", "alice-private").await;

    manages(&app, &admin, &corp, true).await;
    w.add_link(alice, &corp, "alice-work").await;
    let body = json!({ "state": started["state"], "code": "gh-1", "callback_config_id": callback_id(&started) });
    let uri = format!("{LINKS}/complete");
    let (status, body, _) = call(&app, req("POST", &uri, &token, &cookies, Some(body))).await;
    assert_managed(status, &body, "complete");
    assert_eq!(w.links_of(alice).await, 1);
    assert!(w.mail.of_type("federation_linked").is_empty());
}

/// A person who is not managed yet links the managing provider themselves,
/// and is managed from then on.
#[actix_rt::test]
async fn linking_the_managing_provider_is_possible_and_makes_the_account_managed() {
    set_up!(w, idp, app, corp, admin);
    let github = create_oauth2_provider(&app, &admin, &idp, "GitHub").await;
    manages(&app, &admin, &corp, true).await;
    let alice = w.user(w.tenant_id, "alice", None).await;
    let token = w.token(alice, w.tenant_id);
    let private = w.add_link(alice, &github, "alice-private").await;
    assert_eq!(my_links(&app, &token).await["managed"], false);

    let (status, body) = link(&app, &idp, &token, &corp, "c1", "alice-work").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(my_links(&app, &token).await["managed"], true);
    let uri = format!("{LINKS}/{private}");
    let password = json!({ "current_password": fixture_password() });
    let (status, body, _) = call(&app, req("DELETE", &uri, &token, "", Some(password))).await;
    assert_managed(status, &body, "unlink");
    assert_eq!(w.links_of(alice).await, 2);
}

/// Disabling the provider does not release its people, and neither does it
/// that the provider belongs to the organization and is only inherited.
#[actix_rt::test]
async fn a_disabled_or_inherited_provider_still_manages() {
    set_up!(w, idp, app, corp, admin);
    let alice = w.user(w.tenant_id, "alice", None).await;
    let work = w.add_link(alice, &corp, "alice-work").await;
    let token = w.token(alice, w.tenant_id);
    let password = json!({ "current_password": fixture_password() });
    let uri = format!("{LINKS}/{work}");

    let off = json!({ "manages_accounts": true, "enabled": false });
    change_provider(&app, &admin, &corp, off).await;
    assert_eq!(my_links(&app, &token).await["managed"], true);
    let (status, body, _) = call(
        &app,
        req("DELETE", &uri, &token, "", Some(password.clone())),
    )
    .await;
    assert_managed(status, &body, "disabled");

    // As an inherited provider is stored: in the organization's own tenant.
    w.db.query("UPDATE federation_config SET tenant_id = $elsewhere, enabled = true")
        .bind(("elsewhere", Uuid::new_v4().to_string()))
        .await
        .unwrap()
        .check()
        .unwrap();
    assert_eq!(my_links(&app, &token).await["managed"], true);
    let (status, body, _) = call(&app, req("DELETE", &uri, &token, "", Some(password))).await;
    assert_managed(status, &body, "inherited");
}

/// What an administrator can do with a person's links stays: list them, and
/// remove any of them. Without the managing one the person decides again.
#[actix_rt::test]
async fn an_administrator_still_lists_and_removes_the_links() {
    set_up!(w, idp, app, corp, admin);
    let github = create_oauth2_provider(&app, &admin, &idp, "GitHub").await;
    manages(&app, &admin, &corp, true).await;
    let alice = w.user(w.tenant_id, "alice", None).await;
    let work = w.add_link(alice, &corp, "alice-work").await;
    let private = w.add_link(alice, &github, "alice-private").await;

    let uri = format!("/api/v1/federation-links/user/{alice}");
    let (status, list, _) = call(&app, req("GET", &uri, &admin, "", None)).await;
    assert_eq!((status, list.as_array().unwrap().len()), (200, 2), "{list}");
    let uri = format!("/api/v1/federation-links/{work}");
    let (status, body, _) = call(&app, req("DELETE", &uri, &admin, "", None)).await;
    assert_eq!(status, 204, "{body}");

    let token = w.token(alice, w.tenant_id);
    assert_eq!(my_links(&app, &token).await["managed"], false);
    let uri = format!("{LINKS}/{private}");
    let password = json!({ "current_password": fixture_password() });
    let (status, body, _) = call(&app, req("DELETE", &uri, &token, "", Some(password))).await;
    assert_eq!(status, 204, "{body}");
}

/// An account that no password was ever set for gets none by reset mail while
/// a managing provider is linked, a plain OAuth2 one too: not asked for, and
/// not with a mail from before. A password the account has stays its own.
#[actix_rt::test]
async fn no_first_password_by_reset_mail_beside_a_managing_provider() {
    set_up!(w, idp, app, _corp, admin);
    let github = create_oauth2_provider(&app, &admin, &idp, "GitHub").await;
    let fay = w.federated_user("fay").await;
    let alice = w.user(w.tenant_id, "alice", None).await;
    for (user, sub) in [(fay, "fay-1"), (alice, "alice-1")] {
        w.verify_email(user).await;
        w.add_link(user, &github, sub).await;
    }
    let ask = async |email: &str| {
        let body = json!({ "tenant_id": w.tenant_id, "email": email });
        let r = req("POST", "/api/v1/auth/reset", "", "", Some(body));
        assert_eq!(call(&app, r).await.0, 200);
    };
    let mails = async |expected: usize| {
        for _ in 0..250 {
            if w.mail.of_type("password_reset").len() >= expected {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        w.mail.of_type("password_reset")
    };

    ask("fay@example.com").await;
    let before = mails(1).await;
    assert_eq!(before.len(), 1, "the setting is off");

    manages(&app, &admin, &github, true).await;
    let body = json!({
        "tenant_id": w.tenant_id,
        "token": before[0].template_context["token"],
        "new_password": first_password(),
    });
    let r = req("POST", "/api/v1/auth/reset/confirm", "", "", Some(body));
    let (status, body, _) = call(&app, r).await;
    assert_ne!(status, 200, "a mail from before the setting: {body}");

    ask("fay@example.com").await;
    // Alice's, asked for last, is the only mail that follows.
    ask("alice@example.com").await;
    let after = mails(2).await;
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert_eq!(w.mail.of_type("password_reset").len(), 2);
    assert_eq!(after[1].to_address, "alice@example.com");

    let list = my_links(&app, &w.token(fay, w.tenant_id)).await;
    assert_eq!(list["first_password"], "administrator", "{list}");
}

/// An administrator still adds a provider, through the person: an invitation
/// lets a managed account link its provider, with a password or, without one,
/// after a new sign-in at the managing provider. It opens nothing else.
#[actix_rt::test]
async fn an_administrators_invitation_works_for_a_managed_account() {
    set_up!(w, idp, app, corp, admin);
    let github = create_oauth2_provider(&app, &admin, &idp, "GitHub").await;
    let gitlab = create_oauth2_provider(&app, &admin, &idp, "GitLab").await;
    manages(&app, &admin, &corp, true).await;

    for own_password in [true, false] {
        let name = if own_password { "alice" } else { "fay" };
        let user = if own_password {
            w.user(w.tenant_id, name, None).await
        } else {
            w.federated_user(name).await
        };
        let work = w.add_link(user, &corp, &format!("{name}-work")).await;
        let token = w.token(user, w.tenant_id);

        let uri = format!("/api/v1/users/{user}/federation-link-invitations");
        let body = json!({ "federation_config_id": github });
        let (status, body, _) = call(&app, req("POST", &uri, &admin, "", Some(body))).await;
        assert_eq!(status, 201, "{body}");
        let mails = w.mail.of_type("federation_link_invitation");
        let url = mails.last().unwrap().template_context["action_url"]
            .as_str()
            .unwrap()
            .to_owned();
        let invitation = url.split("#invitation=").nth(1).unwrap().to_owned();

        // Fay's session proves nothing yet; hers is confirmed at the provider.
        let mut extra = json!({ "invitation_token": invitation });
        if !own_password {
            let step = json!({ "link_id": work, "redirect_uri": SPA_CALLBACK });
            let uri = format!("{LINKS}/step-up/start");
            let (status, started, cookies) =
                call(&app, req("POST", &uri, &token, "", Some(step))).await;
            assert_eq!(status, 200, "{started}");
            let nonce = query_param(started["authorize_url"].as_str().unwrap(), "nonce");
            idp.answer_code_with("su", "fay-work", &nonce, json!({ "auth_time": now_secs() }))
                .await;
            let uri = format!("{LINKS}/step-up/complete");
            let body = json!({ "state": started["state"], "code": "su", "callback_config_id": callback_id(&started) });
            let (status, body, _) =
                call(&app, req("POST", &uri, &token, &cookies, Some(body))).await;
            assert_eq!(status, 200, "{body}");
            extra["current_password"] = Value::Null;
            extra["step_up_token"] = body["step_up_token"].clone();
        }

        // Without the secret, or for another provider, it is no invitation.
        let mut without = extra.clone();
        without.as_object_mut().unwrap().remove("invitation_token");
        let (status, body, _) = start(&app, &token, &gitlab, without).await;
        assert_managed(status, &body, "no secret");
        if own_password {
            let (status, body, _) = start(&app, &token, &gitlab, extra.clone()).await;
            assert_eq!(status, 400, "another provider: {body}");
            assert_eq!(rows(&w, "federation_login_state").await, 0);
        }

        let (status, started, cookies) = start(&app, &token, &github, extra.clone()).await;
        assert_eq!(status, 200, "{started}");
        let code = format!("gh-{name}");
        idp.answer_oauth2_code(&code, &format!("{name}-private"))
            .await;
        let body = json!({ "state": started["state"], "code": code, "callback_config_id": callback_id(&started) });
        let uri = format!("{LINKS}/complete");
        let (status, body, _) = call(&app, req("POST", &uri, &token, &cookies, Some(body))).await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(w.links_of(user).await, 2);
        assert_eq!(my_links(&app, &token).await["managed"], true);

        // Spent: neither another link nor another step-up follows from it.
        if own_password {
            let (status, body, _) = start(&app, &token, &github, extra).await;
            assert_eq!(status, 400, "spent: {body}");
        }
        let step = json!({ "link_id": work, "redirect_uri": SPA_CALLBACK });
        let uri = format!("{LINKS}/step-up/start");
        let (status, body, _) = call(&app, req("POST", &uri, &token, "", Some(step))).await;
        assert_managed(status, &body, "step-up after it");
    }
}
