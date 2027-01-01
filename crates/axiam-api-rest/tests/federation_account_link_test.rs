//! U-2b — linking a federated identity to an existing account.
//!
//! Before U-2b a federation link was only ever created by JIT provisioning of
//! a NEW user, and the authenticated `POST /api/v1/federation/oidc/authorize`
//! and `/callback` pair, though labelled "account linking", ignored the caller
//! and provisioned a fresh user. These tests drive the three link flows end
//! to end against a wiremock OIDC provider:
//!
//! * the browser link (`/users/me/federation-links/start` + `/complete`, and
//!   the legacy pair, which now links to the caller);
//! * an administrator's invitation (`/users/{id}/federation-link-invitations`);
//! * the native ID-token link (`/users/me/federation-links/native`);
//!
//! plus listing, unlinking and the last-way-in refusal.
//!
//! The file deliberately uses only HTTP calls, the pre-existing repository
//! API and raw queries, so it compiles against the code before U-2b and its
//! failures there are the recorded "before" observation.

#[macro_use]
#[path = "support/link_world.rs"]
mod link_world;
use link_world::*;

// ---------------------------------------------------------------------------
// The gap: the authenticated pair ignored the caller
// ---------------------------------------------------------------------------

/// Before U-2b this provisioned a NEW user and linked the identity to it
/// (`newly_provisioned: true`, a `user_id` that was not the caller's). It now
/// links the identity to the signed-in caller, after a step-up.
#[actix_rt::test]
async fn the_authenticated_oidc_pair_links_to_the_caller_not_a_new_user() {
    let w = world().await;
    let caller = w.user(w.tenant_id, "alice", None).await;
    let token = w.token(caller, w.tenant_id);
    let idp = Idp::start().await;
    let app = app!(w);
    let config_id = create_provider(&app, &w, &token, &idp, false).await;

    let (status, body, _) = call(
        &app,
        req(
            "POST",
            "/api/v1/federation/oidc/authorize",
            &token,
            "",
            Some(json!({
                "config_id": config_id,
                "redirect_uri": SPA_CALLBACK,
                "state": "legacy-client-state-0001",
                "nonce": fresh_nonce(),
                "current_password": fixture_password(),
            })),
        ),
    )
    .await;
    assert_eq!(status, 200, "authorize: {body}");
    // Review L4: the server generates the state and returns it; the caller's
    // value is ignored.
    let server_state = body["state"].as_str().unwrap().to_owned();
    assert_ne!(server_state, "legacy-client-state-0001");
    let url = body["url"].as_str().unwrap();
    idp.answer_code("legacy-code", "legacy-sub", &query_param(url, "nonce"))
        .await;
    let (status, body, _) = call(
        &app,
        req(
            "POST",
            "/api/v1/federation/oidc/callback",
            &token,
            "",
            Some(json!({
                "config_id": config_id,
                "code": "legacy-code",
                "callback_config_id": config_id,
                "redirect_uri": SPA_CALLBACK,
                "state": server_state,
                "nonce": fresh_nonce(),
            })),
        ),
    )
    .await;
    assert_eq!(status, 200, "callback: {body}");
    assert_eq!(
        body["newly_provisioned"],
        json!(false),
        "no user is provisioned"
    );
    assert_eq!(
        body["user_id"],
        json!(caller.to_string()),
        "linked to the caller"
    );
    assert_eq!(w.links_of(caller).await, 1);
    let users: u64 = w
        .count(
            "SELECT count() AS total FROM user WHERE $user_id != NONE",
            caller,
        )
        .await;
    assert_eq!(users, 1, "no second account was created");
}

/// The legacy pair needs the step-up too.
#[actix_rt::test]
async fn the_authenticated_oidc_authorize_requires_the_current_password() {
    let w = world().await;
    let caller = w.user(w.tenant_id, "alice", None).await;
    let token = w.token(caller, w.tenant_id);
    let idp = Idp::start().await;
    let app = app!(w);
    let config_id = create_provider(&app, &w, &token, &idp, false).await;
    let (status, body, _) = call(
        &app,
        req(
            "POST",
            "/api/v1/federation/oidc/authorize",
            &token,
            "",
            Some(json!({
                "config_id": config_id,
                "redirect_uri": SPA_CALLBACK,
                "state": "legacy-client-state-0002",
                "nonce": fresh_nonce(),
            })),
        ),
    )
    .await;
    assert_eq!(status, 400, "{body}");
}

// ---------------------------------------------------------------------------
// Browser link
// ---------------------------------------------------------------------------

#[actix_rt::test]
async fn a_browser_link_binds_the_identity_to_the_caller_audits_and_mails() {
    let w = world().await;
    let caller = w.user(w.tenant_id, "alice", None).await;
    let token = w.token(caller, w.tenant_id);
    let idp = Idp::start().await;
    let app = app!(w);
    let config_id = create_provider(&app, &w, &token, &idp, false).await;

    let (status, body) = link(&app, &idp, &token, &config_id, "code-1", "sub-1").await;
    assert_eq!(status, 200, "complete: {body}");
    assert_eq!(body["already_linked"], json!(false));
    assert_eq!(body["link"]["federation_config_id"], json!(config_id));
    assert_eq!(body["link"]["provider_name"], json!("MockIdP"));
    assert_eq!(w.links_of(caller).await, 1);

    assert!(
        w.audit_actions()
            .await
            .iter()
            .any(|a| a == "federation.identity_linked")
    );
    let mails = w.mail.of_type("federation_linked");
    assert_eq!(mails.len(), 1);
    assert_eq!(mails[0].user_id, caller);
    assert_eq!(mails[0].template_context["provider_name"], json!("MockIdP"));

    // Listed on the caller's own page.
    let (status, list, _) = call(
        &app,
        req("GET", "/api/v1/users/me/federation-links", &token, "", None),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(list["links"].as_array().unwrap().len(), 1);
    assert_eq!(list["providers"][0]["linkable_in_browser"], json!(true));
}

#[actix_rt::test]
async fn starting_a_link_requires_the_current_password() {
    let w = world().await;
    let caller = w.user(w.tenant_id, "alice", None).await;
    let token = w.token(caller, w.tenant_id);
    let idp = Idp::start().await;
    let app = app!(w);
    let config_id = create_provider(&app, &w, &token, &idp, false).await;

    let (missing, ..) = start(
        &app,
        &token,
        &config_id,
        json!({ "current_password": null }),
    )
    .await;
    assert_eq!(missing, 400);
    let (wrong, ..) = start(
        &app,
        &token,
        &config_id,
        json!({ "current_password": axiam_test_support::other_password() }),
    )
    .await;
    assert_eq!(wrong, 401);
}

/// The state is bound to the account that started the link: another signed-in
/// account cannot complete it, and the attempt burns it.
#[actix_rt::test]
async fn another_accounts_session_cannot_complete_the_link() {
    let w = world().await;
    let alice = w.user(w.tenant_id, "alice", None).await;
    let mallory = w.user(w.tenant_id, "mallory", None).await;
    let alice_token = w.token(alice, w.tenant_id);
    let mallory_token = w.token(mallory, w.tenant_id);
    let idp = Idp::start().await;
    let app = app!(w);
    let config_id = create_provider(&app, &w, &alice_token, &idp, false).await;

    let (_, started, cookies) = start(&app, &alice_token, &config_id, json!({})).await;
    idp.answer_code(
        "code-x",
        "sub-x",
        &query_param(started["authorize_url"].as_str().unwrap(), "nonce"),
    )
    .await;
    let complete = |token: &str| {
        req(
            "POST",
            "/api/v1/users/me/federation-links/complete",
            token,
            &cookies,
            Some(
                json!({ "state": started["state"], "code": "code-x", "callback_config_id": callback_id(&started) }),
            ),
        )
    };
    let (status, ..) = call(&app, complete(&mallory_token)).await;
    assert_eq!(status, 401, "another account's session is refused");
    assert_eq!(w.links_of(mallory).await, 0);
    let (status, ..) = call(&app, complete(&alice_token)).await;
    assert_eq!(status, 401, "the refused attempt burned the state");
    assert_eq!(w.links_of(alice).await, 0);
    assert!(
        w.audit_actions()
            .await
            .iter()
            .any(|a| a == "federation.identity_link_refused")
    );
}

#[actix_rt::test]
async fn a_replayed_link_state_is_refused() {
    let w = world().await;
    let caller = w.user(w.tenant_id, "alice", None).await;
    let token = w.token(caller, w.tenant_id);
    let idp = Idp::start().await;
    let app = app!(w);
    let config_id = create_provider(&app, &w, &token, &idp, false).await;

    let (_, started, cookies) = start(&app, &token, &config_id, json!({})).await;
    idp.answer_code(
        "code-r",
        "sub-r",
        &query_param(started["authorize_url"].as_str().unwrap(), "nonce"),
    )
    .await;
    let body = json!({ "state": started["state"], "code": "code-r", "callback_config_id": callback_id(&started) });
    let path_ = "/api/v1/users/me/federation-links/complete";
    let (first, ..) = call(
        &app,
        req("POST", path_, &token, &cookies, Some(body.clone())),
    )
    .await;
    assert_eq!(first, 200);
    let (second, ..) = call(&app, req("POST", path_, &token, &cookies, Some(body))).await;
    assert_eq!(second, 401);
}

/// A link's `state` and `code` cannot be spent as a sign-in.
#[actix_rt::test]
async fn a_link_state_cannot_complete_a_sign_in() {
    let w = world().await;
    let caller = w.user(w.tenant_id, "alice", None).await;
    let token = w.token(caller, w.tenant_id);
    let idp = Idp::start().await;
    let app = app!(w);
    let config_id = create_provider(&app, &w, &token, &idp, false).await;

    let (_, started, cookies) = start(&app, &token, &config_id, json!({})).await;
    idp.answer_code(
        "code-s",
        "sub-s",
        &query_param(started["authorize_url"].as_str().unwrap(), "nonce"),
    )
    .await;
    let r = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri("/api/v1/auth/federation/oidc/callback")
        .insert_header(("Cookie", cookies.trim_start_matches("; ").to_owned()))
        .set_json(json!({ "state": started["state"], "code": "code-s", "callback_config_id": callback_id(&started) }))
        .to_request();
    let (status, body, set) = call(&app, r).await;
    assert_eq!(status, 401, "{body}");
    assert!(!set.contains("axiam_access"), "no session was issued");
    let users = w
        .count(
            "SELECT count() AS total FROM user WHERE $user_id != NONE",
            caller,
        )
        .await;
    assert_eq!(users, 1, "nobody was provisioned");
}

#[actix_rt::test]
async fn an_identity_linked_to_another_account_is_a_409() {
    let w = world().await;
    let alice = w.user(w.tenant_id, "alice", None).await;
    let bob = w.user(w.tenant_id, "bob", None).await;
    let token = w.token(alice, w.tenant_id);
    let idp = Idp::start().await;
    let app = app!(w);
    let config_id = create_provider(&app, &w, &token, &idp, false).await;
    SurrealFederationLinkRepository::new(w.db.clone())
        .create(CreateFederationLink {
            tenant_id: w.tenant_id,
            user_id: bob,
            federation_config_id: config_id.parse().unwrap(),
            external_subject: "bobs-sub".into(),
            external_email: None,
        })
        .await
        .unwrap();

    let (status, body) = link(&app, &idp, &token, &config_id, "code-b", "bobs-sub").await;
    assert_eq!(status, 409, "{body}");
    assert_eq!(w.links_of(alice).await, 0);
    assert_eq!(w.links_of(bob).await, 1);
    assert!(w.mail.of_type("federation_linked").is_empty());
    assert!(
        w.audit_actions()
            .await
            .iter()
            .any(|a| a == "federation.identity_link_refused")
    );
}

#[actix_rt::test]
async fn linking_the_same_identity_again_is_idempotent() {
    let w = world().await;
    let caller = w.user(w.tenant_id, "alice", None).await;
    let token = w.token(caller, w.tenant_id);
    let idp = Idp::start().await;
    let app = app!(w);
    let config_id = create_provider(&app, &w, &token, &idp, false).await;

    let (s1, b1) = link(&app, &idp, &token, &config_id, "code-i1", "sub-i").await;
    let (s2, b2) = link(&app, &idp, &token, &config_id, "code-i2", "sub-i").await;
    assert_eq!((s1, s2), (200, 200));
    assert_eq!(b2["already_linked"], json!(true));
    assert_eq!(b1["link"]["id"], b2["link"]["id"]);
    assert_eq!(w.links_of(caller).await, 1);
    assert_eq!(
        w.mail.of_type("federation_linked").len(),
        1,
        "one mail, for the one link"
    );
}

// ---------------------------------------------------------------------------
// Unlink
// ---------------------------------------------------------------------------

/// The last-way-in rule, and the step-up in front of every unlink (review
/// L3). An account of plain OAuth2 providers without a password of its own
/// cannot pass the step-up: it is told to set a password first (H-134), and
/// once it has, with "Forgot password", it unlinks with that password.
#[actix_rt::test]
async fn unlinking_the_last_way_in_is_refused_and_otherwise_allowed() {
    let w = world().await;
    // A JIT-provisioned federated account that never set its own password.
    let jit = w.user(w.tenant_id, "jit", None).await;
    SurrealUserRepository::new(w.db.clone())
        .mark_federation_provisioned(w.tenant_id, jit)
        .await
        .unwrap();
    let token = w.token(jit, w.tenant_id);
    let idp = Idp::start().await;
    let app = app!(w);
    let config_id = create_oauth2_provider(&app, &token, &idp, "GitHub").await;
    let repo = SurrealFederationLinkRepository::new(w.db.clone());
    let only = repo
        .create(CreateFederationLink {
            tenant_id: w.tenant_id,
            user_id: jit,
            federation_config_id: config_id.parse().unwrap(),
            external_subject: "jit-sub-1".into(),
            external_email: None,
        })
        .await
        .unwrap();
    let uri = format!("/api/v1/users/me/federation-links/{}", only.id);
    let with_password = Some(json!({ "current_password": fixture_password() }));
    let (status, body, _) =
        call(&app, req("DELETE", &uri, &token, "", with_password.clone())).await;
    assert_eq!(status, 409, "the only way in: {body}");
    assert_eq!(w.links_of(jit).await, 1);

    repo.create(CreateFederationLink {
        tenant_id: w.tenant_id,
        user_id: jit,
        federation_config_id: config_id.parse().unwrap(),
        external_subject: "jit-sub-2".into(),
        external_email: None,
    })
    .await
    .unwrap();
    let (status, body, _) =
        call(&app, req("DELETE", &uri, &token, "", with_password.clone())).await;
    assert_eq!(
        status, 403,
        "no password of its own: the step-up cannot be passed: {body}"
    );
    assert_eq!(body["error"], "step_up_unavailable");
    assert_eq!(body["reason_code"], "provider_cannot_prove_sign_in");
    assert_eq!(w.links_of(jit).await, 2);

    // Once the account has set a password, it passes the step-up with it.
    w.verify_email(jit).await;
    w.reset_password(&app, "jit@example.com", first_password())
        .await;
    let with_password = Some(json!({ "current_password": first_password() }));
    let (status, body, _) = call(&app, req("DELETE", &uri, &token, "", with_password)).await;
    assert_eq!(status, 204, "another link remains: {body}");
    assert_eq!(w.links_of(jit).await, 1);
    assert!(
        w.audit_actions()
            .await
            .iter()
            .any(|a| a == "federation.identity_unlinked")
    );
}

/// An account with its own password may remove its only link, with that
/// password.
#[actix_rt::test]
async fn a_password_account_may_remove_its_only_link() {
    let w = world().await;
    let alice = w.user(w.tenant_id, "alice", None).await;
    let token = w.token(alice, w.tenant_id);
    let idp = Idp::start().await;
    let app = app!(w);
    let config_id = create_provider(&app, &w, &token, &idp, false).await;
    // Written directly, as in the test above: the browser flow is covered by
    // the link tests, and this one is about the unlink rule alone.
    let only = SurrealFederationLinkRepository::new(w.db.clone())
        .create(CreateFederationLink {
            tenant_id: w.tenant_id,
            user_id: alice,
            federation_config_id: config_id.parse().unwrap(),
            external_subject: "sub-u".into(),
            external_email: None,
        })
        .await
        .unwrap();
    let uri = format!("/api/v1/users/me/federation-links/{}", only.id);
    let (status, ..) = call(
        &app,
        req(
            "DELETE",
            &uri,
            &token,
            "",
            Some(json!({ "current_password": fixture_password() })),
        ),
    )
    .await;
    assert_eq!(status, 204);
    assert_eq!(w.links_of(alice).await, 0);
}

/// Tenant isolation: another tenant's user neither sees nor removes a link,
/// and cannot be invited from this tenant.
#[actix_rt::test]
async fn links_and_invitations_are_tenant_isolated() {
    let w = world().await;
    let alice = w.user(w.tenant_id, "alice", None).await;
    let other_tenant = w.second_tenant().await;
    let eve = w.user(other_tenant, "eve", None).await;
    let alice_token = w.token(alice, w.tenant_id);
    let eve_token = w.token(eve, other_tenant);
    let idp = Idp::start().await;
    let app = app!(w);
    let config_id = create_provider(&app, &w, &alice_token, &idp, false).await;
    let (_, linked) = link(&app, &idp, &alice_token, &config_id, "code-t", "sub-t").await;
    let link_id = linked["link"]["id"].as_str().unwrap();

    let (_, list, _) = call(
        &app,
        req(
            "GET",
            "/api/v1/users/me/federation-links",
            &eve_token,
            "",
            None,
        ),
    )
    .await;
    assert!(list["links"].as_array().unwrap().is_empty());
    assert!(
        list["providers"].as_array().unwrap().is_empty(),
        "a tenant-owned provider is not offered to another tenant"
    );
    let (status, ..) = call(
        &app,
        req(
            "DELETE",
            &format!("/api/v1/users/me/federation-links/{link_id}"),
            &eve_token,
            "",
            None,
        ),
    )
    .await;
    assert_eq!(status, 404);
    assert_eq!(w.links_of(alice).await, 1);

    // An administrator of the first tenant cannot invite the other tenant's user.
    let (status, ..) = call(
        &app,
        req(
            "POST",
            &format!("/api/v1/users/{eve}/federation-link-invitations"),
            &alice_token,
            "",
            Some(json!({ "federation_config_id": config_id })),
        ),
    )
    .await;
    assert_eq!(status, 404);
    // Nor start a link through a provider the caller's tenant does not have:
    // the same 404 as a provider that does not exist.
    let (status, ..) = start(&app, &eve_token, &config_id, json!({})).await;
    assert_eq!(status, 404);
    let (status, ..) = start(&app, &eve_token, &Uuid::new_v4().to_string(), json!({})).await;
    assert_eq!(status, 404);
}

// ---------------------------------------------------------------------------
// Administrator invitation
// ---------------------------------------------------------------------------

/// The invitation token carried by the mailed `action_url` (its fragment).
fn invitation_token(mail: &OutboundMailMessage) -> String {
    let url = mail.template_context["action_url"].as_str().unwrap();
    url.split("#invitation=").nth(1).unwrap().to_owned()
}

#[actix_rt::test]
async fn an_invitation_is_mailed_audited_single_use_and_leads_into_the_link_flow() {
    let w = world().await;
    let admin = w.user(w.tenant_id, "admin", None).await;
    let alice = w.user(w.tenant_id, "alice", None).await;
    let admin_token = w.token(admin, w.tenant_id);
    let alice_token = w.token(alice, w.tenant_id);
    let idp = Idp::start().await;
    let app = app!(w);
    let config_id = create_provider(&app, &w, &admin_token, &idp, false).await;

    let (status, body, _) = call(
        &app,
        req(
            "POST",
            &format!("/api/v1/users/{alice}/federation-link-invitations"),
            &admin_token,
            "",
            Some(json!({ "federation_config_id": config_id })),
        ),
    )
    .await;
    assert_eq!(status, 201, "{body}");
    assert!(body.get("token").is_none(), "the secret is never returned");
    let mails = w.mail.of_type("federation_link_invitation");
    assert_eq!(mails.len(), 1);
    assert_eq!(mails[0].user_id, alice);
    assert!(
        mails[0].template_context["action_url"]
            .as_str()
            .unwrap()
            .contains(&format!("/link-provider?provider={config_id}#invitation="))
    );
    assert!(
        w.audit_actions()
            .await
            .iter()
            .any(|a| a == "federation.link_invitation_sent")
    );
    let secret = invitation_token(&mails[0]);

    // Another account cannot use it.
    let (status, ..) = start(
        &app,
        &admin_token,
        &config_id,
        json!({ "invitation_token": secret }),
    )
    .await;
    assert_eq!(status, 400, "the invitation is the invited user's only");

    // The invited user starts the flow with it, once.
    let (status, ..) = start(
        &app,
        &alice_token,
        &config_id,
        json!({ "invitation_token": secret }),
    )
    .await;
    assert_eq!(status, 200);
    let (status, ..) = start(
        &app,
        &alice_token,
        &config_id,
        json!({ "invitation_token": secret }),
    )
    .await;
    assert_eq!(status, 400, "single use");
    assert!(
        w.audit_actions()
            .await
            .iter()
            .any(|a| a == "federation.link_invitation_accepted")
    );
}

#[actix_rt::test]
async fn an_expired_invitation_is_refused() {
    let w = world().await;
    let admin = w.user(w.tenant_id, "admin", None).await;
    let alice = w.user(w.tenant_id, "alice", None).await;
    let admin_token = w.token(admin, w.tenant_id);
    let alice_token = w.token(alice, w.tenant_id);
    let idp = Idp::start().await;
    let app = app!(w);
    let config_id = create_provider(&app, &w, &admin_token, &idp, false).await;
    let (status, ..) = call(
        &app,
        req(
            "POST",
            &format!("/api/v1/users/{alice}/federation-link-invitations"),
            &admin_token,
            "",
            Some(json!({ "federation_config_id": config_id })),
        ),
    )
    .await;
    assert_eq!(status, 201);
    let secret = invitation_token(&w.mail.of_type("federation_link_invitation")[0]);
    w.db.query("UPDATE federation_link_invitation SET expires_at = time::now() - 1s")
        .await
        .unwrap();
    let (status, ..) = start(
        &app,
        &alice_token,
        &config_id,
        json!({ "invitation_token": secret }),
    )
    .await;
    assert_eq!(status, 400);
}

#[actix_rt::test]
async fn inviting_needs_users_update() {
    let w = world().await;
    let admin = w.user(w.tenant_id, "admin", None).await;
    let alice = w.user(w.tenant_id, "alice", None).await;
    let admin_token = w.token(admin, w.tenant_id);
    let deny = app!(w, Arc::new(DenyAllAuthzChecker) as Arc<dyn AuthzChecker>);
    let (status, ..) = call(
        &deny,
        req(
            "POST",
            &format!("/api/v1/users/{alice}/federation-link-invitations"),
            &admin_token,
            "",
            Some(json!({ "federation_config_id": Uuid::new_v4() })),
        ),
    )
    .await;
    assert_eq!(status, 403);
    assert!(w.mail.of_type("federation_link_invitation").is_empty());
}

/// N-028 — a managed account takes a further link only by somebody else's
/// invitation, so a holder of `users:update` cannot invite themself.
#[actix_rt::test]
async fn nobody_invites_themself() {
    let w = world().await;
    let admin = w.user(w.tenant_id, "admin", None).await;
    let admin_token = w.token(admin, w.tenant_id);
    let idp = Idp::start().await;
    let app = app!(w);
    let config_id = create_provider(&app, &w, &admin_token, &idp, false).await;

    let (status, body) = invite(&app, &admin_token, admin, &config_id).await;

    assert_eq!(status, 400, "{body}");
    assert!(w.mail.of_type("federation_link_invitation").is_empty());
}

// ---------------------------------------------------------------------------
// Native ID-token link
// ---------------------------------------------------------------------------

/// A nonce of this run; no literal one (CodeQL).
fn fresh_nonce() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

async fn native<S>(
    app: &S,
    token: &str,
    config_id: &str,
    id_token: &str,
    nonce: &str,
    password: Option<&str>,
) -> (u16, Value)
where
    S: actix_web::dev::Service<
            actix_http::Request,
            Response = actix_web::dev::ServiceResponse,
            Error = actix_web::Error,
        >,
{
    let (status, body, _) = call(
        app,
        req(
            "POST",
            "/api/v1/users/me/federation-links/native",
            token,
            "",
            Some(json!({
                "provider": config_id,
                "id_token": id_token,
                "nonce": nonce,
                "current_password": password,
            })),
        ),
    )
    .await;
    (status, body)
}

#[actix_rt::test]
async fn a_native_id_token_links_once_and_is_then_spent() {
    let w = world().await;
    let caller = w.user(w.tenant_id, "alice", None).await;
    let token = w.token(caller, w.tenant_id);
    let idp = Idp::start().await;
    let app = app!(w);
    let config_id = create_provider(&app, &w, &token, &idp, true).await;

    // One nonce and one token throughout: the last request is a replay.
    let nonce = fresh_nonce();
    let id_token = idp.native_token("native-sub", &nonce, json!({}));
    let (status, _) = native(&app, &token, &config_id, &id_token, &nonce, None).await;
    assert_eq!(status, 400, "step-up required");
    let (status, body) = native(
        &app,
        &token,
        &config_id,
        &id_token,
        &nonce,
        Some(fixture_password()),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["already_linked"], json!(false));
    assert_eq!(w.links_of(caller).await, 1);
    assert_eq!(w.mail.of_type("federation_linked").len(), 1);

    let (status, _) = native(
        &app,
        &token,
        &config_id,
        &id_token,
        &nonce,
        Some(fixture_password()),
    )
    .await;
    assert_eq!(status, 400, "a replayed ID token is refused");
}

#[actix_rt::test]
async fn a_native_id_token_with_the_wrong_audience_expired_or_unlisted_is_refused() {
    let w = world().await;
    let caller = w.user(w.tenant_id, "alice", None).await;
    let token = w.token(caller, w.tenant_id);
    let idp = Idp::start().await;
    let app = app!(w);
    let config_id = create_provider(&app, &w, &token, &idp, true).await;
    let now = now_secs();

    for (case, overrides) in [
        ("wrong audience", json!({ "aud": "someone-elses-app" })),
        ("expired", json!({ "exp": now - 3600, "iat": now - 3700 })),
        (
            "unlisted client id",
            json!({ "aud": WEB_CLIENT_ID, "azp": "unlisted-app" }),
        ),
    ] {
        let nonce = fresh_nonce();
        let id_token = idp.native_token("native-sub", &nonce, overrides);
        let (status, body) = native(
            &app,
            &token,
            &config_id,
            &id_token,
            &nonce,
            Some(fixture_password()),
        )
        .await;
        assert_eq!(status, 400, "{case}: {body}");
    }
    // A wrong nonce, too.
    let id_token = idp.native_token("native-sub", &fresh_nonce(), json!({}));
    let (status, _) = native(
        &app,
        &token,
        &config_id,
        &id_token,
        &fresh_nonce(),
        Some(fixture_password()),
    )
    .await;
    assert_eq!(status, 400, "wrong nonce");
    assert_eq!(w.links_of(caller).await, 0);
}

/// A provider that does not list app client IDs accepts no native link.
#[actix_rt::test]
async fn a_provider_without_native_trust_accepts_no_native_link() {
    let w = world().await;
    let caller = w.user(w.tenant_id, "alice", None).await;
    let token = w.token(caller, w.tenant_id);
    let idp = Idp::start().await;
    let app = app!(w);
    let config_id = create_provider(&app, &w, &token, &idp, false).await;
    let nonce = fresh_nonce();
    let id_token = idp.native_token("native-sub", &nonce, json!({ "aud": WEB_CLIENT_ID }));
    let (status, _) = native(
        &app,
        &token,
        &config_id,
        &id_token,
        &nonce,
        Some(fixture_password()),
    )
    .await;
    assert_eq!(status, 400);
    assert_eq!(w.links_of(caller).await, 0);
}

// ===========================================================================
// U-bundle review follow-ups (2026-12-19)
// ===========================================================================

// --- H1: the legacy pair takes a console sign-in only -----------------------

/// A token AXIAM minted for an OAuth2 client names the user, and the legacy
/// pair used to accept it: a relying party holding one of its users' tokens
/// could link an identity of its choosing to that user.
#[actix_rt::test]
async fn a_token_minted_for_an_oauth2_client_cannot_use_the_legacy_pair() {
    let w = world().await;
    let caller = w.user(w.tenant_id, "alice", None).await;
    let console = w.token(caller, w.tenant_id);
    let client_token = axiam_auth::token::issue_access_token_for_client(
        caller,
        w.tenant_id,
        w.org_id,
        &[],
        &w.auth,
        Uuid::new_v4().to_string(),
        axiam_auth::token::AUD_USER,
        None,
        None,
        Some("some-relying-party"),
        None,
        &[],
    )
    .unwrap();
    let idp = Idp::start().await;
    let app = app!(w);
    let config_id = create_provider(&app, &w, &console, &idp, false).await;

    let (status, body, _) = call(
        &app,
        req(
            "POST",
            "/api/v1/federation/oidc/authorize",
            &client_token,
            "",
            Some(json!({
                "config_id": config_id,
                "redirect_uri": SPA_CALLBACK,
                "state": "s",
                "nonce": fresh_nonce(),
                "current_password": fixture_password(),
            })),
        ),
    )
    .await;
    assert_eq!(status, 403, "authorize with a client's token: {body}");
    let (status, body, _) = call(
        &app,
        req(
            "POST",
            "/api/v1/federation/oidc/callback",
            &client_token,
            "",
            Some(json!({
                "config_id": config_id,
                "code": "c",
                "redirect_uri": SPA_CALLBACK,
                "state": "s",
                "nonce": fresh_nonce(),
            })),
        ),
    )
    .await;
    assert_eq!(status, 403, "callback with a client's token: {body}");
    assert_eq!(w.links_of(caller).await, 0);
}

/// A directory account without a second factor used to be exempt from the
/// step-up on every link path. It now proves its password by a directory bind:
/// a missing or wrong one is refused, the directory's is accepted.
#[actix_rt::test]
async fn a_directory_account_links_only_after_a_directory_bind() {
    let w = world().await;
    let dora = w.directory_user("dora").await;
    let token = w.token(dora, w.tenant_id);
    let idp = Idp::start().await;
    let app = directory_app!(w);
    let config_id = create_provider(&app, &w, &token, &idp, true).await;

    // Browser start.
    let (missing, ..) = start(
        &app,
        &token,
        &config_id,
        json!({ "current_password": null }),
    )
    .await;
    assert_eq!(missing, 400, "no password");
    let (stale, ..) = start(
        &app,
        &token,
        &config_id,
        json!({ "current_password": fixture_password() }),
    )
    .await;
    assert_eq!(
        stale, 401,
        "the local hash of a directory account does not count"
    );
    let (wrong, ..) = start(
        &app,
        &token,
        &config_id,
        json!({ "current_password": axiam_test_support::other_password() }),
    )
    .await;
    assert_eq!(wrong, 401, "a password the directory refuses");
    let (right, body, _) = start(
        &app,
        &token,
        &config_id,
        json!({ "current_password": directory_password() }),
    )
    .await;
    assert_eq!(right, 200, "the directory's password: {body}");

    // Native link.
    let nonce = fresh_nonce();
    let id_token = idp.native_token("dora-native", &nonce, json!({}));
    let wrong = axiam_test_support::other_password();
    let (status, body) = native(
        &app,
        &token,
        &config_id,
        &id_token,
        &nonce,
        Some(wrong.as_str()),
    )
    .await;
    assert_eq!(status, 401, "native, wrong directory password: {body}");
    assert_eq!(w.links_of(dora).await, 0);

    // Legacy authorize.
    let legacy = |password: &str| {
        req(
            "POST",
            "/api/v1/federation/oidc/authorize",
            &token,
            "",
            Some(json!({
                "config_id": config_id,
                "redirect_uri": SPA_CALLBACK,
                "state": "s",
                "nonce": fresh_nonce(),
                "current_password": password,
            })),
        )
    };
    let (status, body, _) = call(&app, legacy(&axiam_test_support::other_password())).await;
    assert_eq!(status, 401, "legacy, wrong directory password: {body}");
    let (status, body, _) = call(&app, legacy(directory_password())).await;
    assert_eq!(status, 200, "legacy, the directory's password: {body}");
}

/// A sign-in through a provider changes no existing account's address, so it has
/// no previous address to tell (SCIM-NOTICE).
#[actix_rt::test]
async fn a_sign_in_with_another_address_leaves_the_accounts_address_alone() {
    let w = world().await;
    let admin = w.user(w.tenant_id, "admin", None).await;
    let admin_token = w.token(admin, w.tenant_id);
    let idp = Idp::start().await;
    let app = app!(w);
    let config_id = create_provider(&app, &w, &admin_token, &idp, false).await;
    let fed = jit_sign_in(&app, &w, &idp, &config_id, "moved").await;

    let post = |uri: &str, cookies: &str, body: Value| {
        test::TestRequest::post()
            .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
            .uri(uri)
            .insert_header(("Cookie", cookies.trim_start_matches("; ").to_owned()))
            .set_json(body)
            .to_request()
    };
    let body = json!({
        "org_id": w.org_id,
        "tenant_id": w.tenant_id,
        "federation_config_id": config_id,
        "redirect_uri": SPA_CALLBACK,
    });
    let uri = "/api/v1/auth/federation/oidc/start";
    let (status, started, cookies) = call(&app, post(uri, "", body)).await;
    assert_eq!(status, 200, "{started}");
    let nonce = query_param(started["authorize_url"].as_str().unwrap(), "nonce");
    let claims = json!({ "email": "moved.away@idp.example", "email_verified": true });
    idp.answer_code_with("moved-2", "moved", &nonce, claims)
        .await;
    let body = json!({ "state": started["state"], "code": "moved-2", "callback_config_id": callback_id(&started) });
    let uri = "/api/v1/auth/federation/oidc/callback";
    let (status, body, _) = call(&app, post(uri, &cookies, body)).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["user_id"], fed.to_string());

    // Panics if no account has the address any more.
    assert_eq!(w.user_id_by_email("moved@idp.example").await, fed);
}

/// An account with no password of its own (provisioned by a federated
/// sign-in, never set one) cannot pass the link step-up with a password: it is
/// refused with a `403` that says to sign in again at the linked provider
/// (H-134), never let through.
#[actix_rt::test]
async fn an_account_without_a_password_of_its_own_cannot_link() {
    let w = world().await;
    let admin = w.user(w.tenant_id, "admin", None).await;
    let admin_token = w.token(admin, w.tenant_id);
    let idp = Idp::start().await;
    let app = app!(w);
    let config_id = create_provider(&app, &w, &admin_token, &idp, false).await;
    let fed = jit_sign_in(&app, &w, &idp, &config_id, "fed-only").await;
    let token = w.token(fed, w.tenant_id);

    let (status, body, _) = start(
        &app,
        &token,
        &config_id,
        json!({ "current_password": "anything" }),
    )
    .await;
    assert_eq!(status, 403, "{body}");
    assert!(
        body["message"]
            .as_str()
            .unwrap_or_default()
            .contains("Sign in again at a provider"),
        "says what to do: {body}"
    );
    assert_eq!(body["error"], "step_up_required");
    assert!(body.get("reason_code").is_none(), "{body}");
}

// --- M2: the provider is asked to show the account; the result names it ----

#[actix_rt::test]
async fn a_link_asks_the_provider_to_authenticate_again_and_names_the_linked_account() {
    let w = world().await;
    let caller = w.user(w.tenant_id, "alice", None).await;
    let token = w.token(caller, w.tenant_id);
    let idp = Idp::start().await;
    let app = app!(w);
    let config_id = create_provider(&app, &w, &token, &idp, false).await;

    let (status, started, cookies) = start(&app, &token, &config_id, json!({})).await;
    assert_eq!(status, 200);
    let url = started["authorize_url"].as_str().unwrap();
    assert_eq!(query_param(url, "max_age"), "0", "{url}");
    assert_eq!(query_param(url, "prompt"), "login", "{url}");

    idp.answer_code("code-m", "sub-m", &query_param(url, "nonce"))
        .await;
    let (status, body, _) = call(
        &app,
        req(
            "POST",
            "/api/v1/users/me/federation-links/complete",
            &token,
            &cookies,
            Some(json!({ "state": started["state"], "code": "code-m", "callback_config_id": callback_id(&started) })),
        ),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["link"]["external_account"], json!("sub-m@idp.example"));

    let mails = w.mail.of_type("federation_linked");
    assert_eq!(mails.len(), 1);
    assert_eq!(
        mails[0].template_context["external_account"],
        json!("sub-m@idp.example")
    );
    let rows = w.audit_rows("federation.identity_linked").await;
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0]["metadata"]["external_account"],
        json!("sub-m@idp.example")
    );
}

// --- L3: unlink -----------------------------------------------------------

#[actix_rt::test]
async fn unlinking_needs_the_step_up_and_mails_the_owner() {
    let w = world().await;
    let alice = w.user(w.tenant_id, "alice", None).await;
    let token = w.token(alice, w.tenant_id);
    let idp = Idp::start().await;
    let app = app!(w);
    let config_id = create_provider(&app, &w, &token, &idp, false).await;
    let (_, linked) = link(&app, &idp, &token, &config_id, "code-u1", "sub-u1").await;
    let uri = format!(
        "/api/v1/users/me/federation-links/{}",
        linked["link"]["id"].as_str().unwrap()
    );

    let (status, body, _) = call(&app, req("DELETE", &uri, &token, "", None)).await;
    assert_eq!(status, 400, "no password: {body}");
    let (status, body, _) = call(
        &app,
        req(
            "DELETE",
            &uri,
            &token,
            "",
            Some(json!({ "current_password": axiam_test_support::other_password() })),
        ),
    )
    .await;
    assert_eq!(status, 401, "wrong password: {body}");
    assert_eq!(w.links_of(alice).await, 1);
    assert!(w.mail.of_type("federation_unlinked").is_empty());

    let (status, body, _) = call(
        &app,
        req(
            "DELETE",
            &uri,
            &token,
            "",
            Some(json!({ "current_password": fixture_password() })),
        ),
    )
    .await;
    assert_eq!(status, 204, "{body}");
    assert_eq!(w.links_of(alice).await, 0);
    let mails = w.mail.of_type("federation_unlinked");
    assert_eq!(mails.len(), 1, "the owner is told");
    assert_eq!(mails[0].user_id, alice);
    assert_eq!(mails[0].template_context["provider_name"], json!("MockIdP"));
}

/// "Federated-only" used to be read from `metadata.provisioned_by`, which the
/// account's owner can rewrite. Rewriting it no longer releases the last link.
#[actix_rt::test]
async fn editing_ones_own_metadata_does_not_release_the_last_link() {
    let w = world().await;
    let admin = w.user(w.tenant_id, "admin", None).await;
    let admin_token = w.token(admin, w.tenant_id);
    let idp = Idp::start().await;
    let app = app!(w);
    let config_id = create_provider(&app, &w, &admin_token, &idp, false).await;
    let fed = jit_sign_in(&app, &w, &idp, &config_id, "fed-meta").await;
    let token = w.token(fed, w.tenant_id);

    let (status, body, _) = call(
        &app,
        req(
            "PUT",
            &format!("/api/v1/users/{fed}"),
            &token,
            "",
            Some(json!({ "metadata": { "note": "mine" } })),
        ),
    )
    .await;
    assert_eq!(status, 200, "own metadata update: {body}");

    let (_, list, _) = call(
        &app,
        req("GET", "/api/v1/users/me/federation-links", &token, "", None),
    )
    .await;
    let link_id = list["links"][0]["id"].as_str().unwrap().to_owned();
    let (status, body, _) = call(
        &app,
        req(
            "DELETE",
            &format!("/api/v1/users/me/federation-links/{link_id}"),
            &token,
            "",
            Some(json!({ "current_password": "anything" })),
        ),
    )
    .await;
    assert_eq!(status, 409, "still the only way in: {body}");
    assert_eq!(w.links_of(fed).await, 1);
}

/// H-137 — nor does writing the old marker into one's own metadata make an
/// account federated-only: the metadata is not read at all.
#[actix_rt::test]
async fn a_marker_in_ones_own_metadata_counts_for_nothing() {
    let w = world().await;
    let local = w
        .user(
            w.tenant_id,
            "local",
            Some(json!({ "provisioned_by": "oidc_federation" })),
        )
        .await;
    let token = w.token(local, w.tenant_id);
    let idp = Idp::start().await;
    let app = app!(w);
    let config_id = create_provider(&app, &w, &token, &idp, false).await;
    let link = SurrealFederationLinkRepository::new(w.db.clone())
        .create(CreateFederationLink {
            tenant_id: w.tenant_id,
            user_id: local,
            federation_config_id: config_id.parse().unwrap(),
            external_subject: "local-sub".into(),
            external_email: None,
        })
        .await
        .unwrap();
    let (status, body, _) = call(
        &app,
        req(
            "DELETE",
            &format!("/api/v1/users/me/federation-links/{}", link.id),
            &token,
            "",
            Some(json!({ "current_password": fixture_password() })),
        ),
    )
    .await;
    assert_eq!(status, 204, "the password is a way in: {body}");
}

/// An administrator's unlink keeps no last-way-in rule, and says so in its
/// audit row.
#[actix_rt::test]
async fn an_administrators_unlink_is_audited_and_says_the_last_way_in_rule_was_not_applied() {
    let w = world().await;
    let admin = w.user(w.tenant_id, "admin", None).await;
    let alice = w.user(w.tenant_id, "alice", None).await;
    let admin_token = w.token(admin, w.tenant_id);
    let idp = Idp::start().await;
    let app = app!(w);
    let config_id = create_provider(&app, &w, &admin_token, &idp, false).await;
    let only = SurrealFederationLinkRepository::new(w.db.clone())
        .create(CreateFederationLink {
            tenant_id: w.tenant_id,
            user_id: alice,
            federation_config_id: config_id.parse().unwrap(),
            external_subject: "sub-admin-unlink".into(),
            external_email: None,
        })
        .await
        .unwrap();
    let (status, body, _) = call(
        &app,
        req(
            "DELETE",
            &format!("/api/v1/federation-links/{}", only.id),
            &admin_token,
            "",
            None,
        ),
    )
    .await;
    assert_eq!(status, 204, "{body}");
    let rows = w.audit_rows("federation.identity_unlinked").await;
    assert_eq!(rows.len(), 1, "audited");
    assert_eq!(rows[0]["metadata"]["by_administrator"], json!(true));
    assert_eq!(
        rows[0]["metadata"]["last_way_in_rule"],
        json!("not_applied")
    );
    assert_eq!(rows[0]["metadata"]["user_id"], json!(alice.to_string()));
}

// --- L4: the legacy authorize ----------------------------------------------

#[actix_rt::test]
async fn the_legacy_authorize_refuses_a_foreign_redirect_and_makes_its_own_state() {
    let w = world().await;
    let caller = w.user(w.tenant_id, "alice", None).await;
    let token = w.token(caller, w.tenant_id);
    let idp = Idp::start().await;
    let app = app!(w);
    let config_id = create_provider(&app, &w, &token, &idp, false).await;
    let authorize = |redirect: &str| {
        req(
            "POST",
            "/api/v1/federation/oidc/authorize",
            &token,
            "",
            Some(json!({
                "config_id": config_id,
                "redirect_uri": redirect,
                "state": "caller-chosen-state",
                "nonce": fresh_nonce(),
                "current_password": fixture_password(),
            })),
        )
    };
    let (status, body, _) = call(&app, authorize("https://rp.example.com/cb")).await;
    assert_eq!(status, 400, "a redirect off this deployment: {body}");

    let (status, body, _) = call(&app, authorize(SPA_CALLBACK)).await;
    assert_eq!(status, 200, "{body}");
    let server_state = body["state"].as_str().expect("state returned").to_owned();
    assert_ne!(server_state, "caller-chosen-state");
    let url = body["url"].as_str().unwrap();
    assert_eq!(query_param(url, "state"), server_state);
    idp.answer_code("code-l4", "sub-l4", &query_param(url, "nonce"))
        .await;
    let callback = |state: &str| {
        req(
            "POST",
            "/api/v1/federation/oidc/callback",
            &token,
            "",
            Some(json!({
                "config_id": config_id,
                "code": "code-l4",
                "callback_config_id": config_id,
                "redirect_uri": SPA_CALLBACK,
                "state": state,
                "nonce": fresh_nonce(),
            })),
        )
    };
    let (status, ..) = call(&app, callback("caller-chosen-state")).await;
    assert_eq!(status, 401, "the caller's own value names no attempt");
    let (status, body, _) = call(&app, callback(&server_state)).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["user_id"], json!(caller.to_string()));
    assert_eq!(body["external_account"], json!("sub-l4@idp.example"));
}

// --- L7 / L8: invitations --------------------------------------------------

async fn invite<S>(app: &S, admin_token: &str, user: Uuid, config_id: &str) -> (u16, Value)
where
    S: actix_web::dev::Service<
            actix_http::Request,
            Response = actix_web::dev::ServiceResponse,
            Error = actix_web::Error,
        >,
{
    let (status, body, _) = call(
        app,
        req(
            "POST",
            &format!("/api/v1/users/{user}/federation-link-invitations"),
            admin_token,
            "",
            Some(json!({ "federation_config_id": config_id })),
        ),
    )
    .await;
    (status, body)
}

/// A start that fails after the invitation was checked must not spend it.
#[actix_rt::test]
async fn a_start_that_fails_does_not_spend_the_invitation() {
    let w = world().await;
    let admin = w.user(w.tenant_id, "admin", None).await;
    let alice = w.user(w.tenant_id, "alice", None).await;
    let admin_token = w.token(admin, w.tenant_id);
    let alice_token = w.token(alice, w.tenant_id);
    let idp = Idp::start().await;
    let app = app!(w);
    let config_id = create_provider(&app, &w, &admin_token, &idp, false).await;
    let (status, _) = invite(&app, &admin_token, alice, &config_id).await;
    assert_eq!(status, 201);
    let secret = invitation_token(&w.mail.of_type("federation_link_invitation")[0]);

    let set_enabled = |enabled: bool| {
        req(
            "PUT",
            &format!("/api/v1/federation-configs/{config_id}"),
            &admin_token,
            "",
            Some(json!({ "enabled": enabled })),
        )
    };
    let (status, ..) = call(&app, set_enabled(false)).await;
    assert_eq!(status, 200);
    let (status, ..) = start(
        &app,
        &alice_token,
        &config_id,
        json!({ "invitation_token": secret }),
    )
    .await;
    assert_eq!(status, 400, "the provider is disabled");

    let (status, ..) = call(&app, set_enabled(true)).await;
    assert_eq!(status, 200);
    let (status, body, _) = start(
        &app,
        &alice_token,
        &config_id,
        json!({ "invitation_token": secret }),
    )
    .await;
    assert_eq!(
        status, 200,
        "the invitation survived the failed start: {body}"
    );
}

#[actix_rt::test]
async fn a_new_invitation_revokes_the_earlier_unused_one() {
    let w = world().await;
    let admin = w.user(w.tenant_id, "admin", None).await;
    let alice = w.user(w.tenant_id, "alice", None).await;
    let admin_token = w.token(admin, w.tenant_id);
    let alice_token = w.token(alice, w.tenant_id);
    let idp = Idp::start().await;
    let app = app!(w);
    let config_id = create_provider(&app, &w, &admin_token, &idp, false).await;
    for _ in 0..2 {
        let (status, body) = invite(&app, &admin_token, alice, &config_id).await;
        assert_eq!(status, 201, "{body}");
    }
    let mails = w.mail.of_type("federation_link_invitation");
    let (first, second) = (invitation_token(&mails[0]), invitation_token(&mails[1]));
    let (status, ..) = start(
        &app,
        &alice_token,
        &config_id,
        json!({ "invitation_token": first }),
    )
    .await;
    assert_eq!(status, 400, "the earlier invitation was revoked");
    let (status, ..) = start(
        &app,
        &alice_token,
        &config_id,
        json!({ "invitation_token": second }),
    )
    .await;
    assert_eq!(status, 200, "the newest one works");
}

#[actix_rt::test]
async fn invitations_to_one_user_are_capped_per_day() {
    let w = world().await;
    let admin = w.user(w.tenant_id, "admin", None).await;
    let alice = w.user(w.tenant_id, "alice", None).await;
    let bob = w.user(w.tenant_id, "bob", None).await;
    let admin_token = w.token(admin, w.tenant_id);
    let idp = Idp::start().await;
    let app = app!(w);
    let config_id = create_provider(&app, &w, &admin_token, &idp, false).await;
    for n in 0..5 {
        let (status, body) = invite(&app, &admin_token, alice, &config_id).await;
        assert_eq!(status, 201, "invitation {n}: {body}");
    }
    let (status, body) = invite(&app, &admin_token, alice, &config_id).await;
    assert_eq!(status, 429, "the sixth to one user in a day: {body}");
    assert_eq!(w.mail.of_type("federation_link_invitation").len(), 5);
    let (status, _) = invite(&app, &admin_token, bob, &config_id).await;
    assert_eq!(status, 201, "the cap is per invited user");
}

// --- L5: the signed-in SAML ACS links to the caller ------------------------

#[cfg(feature = "saml")]
mod saml_link {
    use super::*;
    use axiam_core::repository::{FederationLoginState, FederationLoginStateRepository};
    use base64::engine::general_purpose::STANDARD;

    const FIXTURES_DIR: &str = "../axiam-federation/tests/fixtures/saml";
    /// The `@InResponseTo` baked into `scd_valid_response.xml`.
    const FIXTURE_REQUEST_ID: &str = "_axiam-req-1";
    /// The `<Audience>` baked into the same fixture.
    const FIXTURE_SP_ENTITY_ID: &str = "https://sp.example.com";
    /// The ACS URL the fixture's signed `@Recipient` names.
    const FIXTURE_ACS_URL: &str = "https://sp.example.com/api/v1/federation/saml/acs";
    /// The fixture's `NameID`.
    const FIXTURE_NAME_ID: &str = "user@example.com";

    /// Re-sign `scd_valid_response.xml` with a test key: `(response_xml,
    /// signing_cert_pem)`. `edit` changes the fixture before it is signed;
    /// `after` changes the unsigned `<Response>` part.
    fn resigned(
        edit: &dyn Fn(String) -> String,
        after: &dyn Fn(String) -> String,
    ) -> (String, String) {
        use axiam_federation::saml_idp::test_support::{Material, rsa_material, sign_document};
        static M: std::sync::OnceLock<Material> = std::sync::OnceLock::new();
        let key = M.get_or_init(|| rsa_material(2048, "re-signed test IdP", 2));
        let source = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../axiam-federation/tests/fixtures/saml/scd_valid_response.xml"),
        )
        .unwrap();
        let cert =
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &key.cert_der);
        let mut template = source;
        for (tag, value) in [
            ("ds:DigestValue", ""),
            ("ds:SignatureValue", ""),
            ("ds:X509Certificate", cert.as_str()),
        ] {
            let (open, close) = (format!("<{tag}>"), format!("</{tag}>"));
            let a = template.find(&open).unwrap() + open.len();
            let b = template.find(&close).unwrap();
            template.replace_range(a..b, value);
        }
        let signed = sign_document(&edit(template), &key.pkcs8_der);
        (after(signed), key.cert_pem.clone())
    }

    fn fixture(name: &str) -> String {
        let p = std::path::Path::new(FIXTURES_DIR).join(name);
        std::fs::read_to_string(&p)
            .unwrap_or_else(|e| panic!("failed to load SAML fixture {}: {e}", p.display()))
    }

    async fn saml_config(w: &World) -> Uuid {
        saml_config_in(w, w.tenant_id, true, false).await
    }

    async fn saml_config_in(w: &World, tenant_id: Uuid, enabled: bool, inheritable: bool) -> Uuid {
        let config_id = Uuid::new_v4();
        w.db.query(
            "CREATE type::record('federation_config', $id) SET \
             tenant_id = $tenant_id, provider = 'test-saml-idp', protocol = 'Saml', \
             metadata_url = 'https://idp.example.com/metadata', client_id = $client_id, \
             client_secret = '', attribute_map = {}, enabled = $enabled, \
             allow_tenant_inheritance = $inheritable, \
             allowed_algorithms = ['RS256'], idp_signing_cert_pem = $cert, \
             extra_acs_urls = [$acs], created_at = time::now(), updated_at = time::now()",
        )
        .bind(("acs", FIXTURE_ACS_URL))
        .bind(("id", config_id.to_string()))
        .bind(("tenant_id", tenant_id.to_string()))
        .bind(("enabled", enabled))
        .bind(("inheritable", inheritable))
        .bind(("client_id", FIXTURE_SP_ENTITY_ID.to_string()))
        .bind(("cert", fixture("signing_cert.pem")))
        .await
        .unwrap()
        .check()
        .unwrap();
        config_id
    }

    fn metadata_fetcher() -> axiam_federation::saml_metadata::MetadataFetcher {
        Arc::new(|_url: String| {
            Box::pin(async {
                Ok(r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example.com/metadata"><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://sso.idp.example.com/saml"/></md:IDPSSODescriptor></md:EntityDescriptor>"#.to_owned())
            })
        })
    }

    /// The row the signed-in `authn-request` writes for `user` when it issues
    /// the request the fixture answers.
    async fn issued_for(w: &World, user: Uuid, config_id: Uuid) {
        axiam_db::repository::SurrealFederationLoginStateRepository::new(w.db.clone())
            .insert(&FederationLoginState {
                state: format!("saml-link:{FIXTURE_REQUEST_ID}"),
                nonce: String::new(),
                tenant_id: w.tenant_id,
                federation_config_id: config_id,
                redirect_uri: String::new(),
                expires_at: chrono::Utc::now() + chrono::Duration::minutes(10),
                request_id: FIXTURE_REQUEST_ID.into(),
                code_verifier: None,
                idp_redirect_uri: Some(FIXTURE_ACS_URL.into()),
                browser_binding_hash: None,
                reauthenticate_after: None,
                link_user_id: Some(user),
                purpose: None,
                step_up_link_id: None,
                lineage_id: None,
            })
            .await
            .unwrap();
    }

    fn acs(token: &str, config_id: Uuid) -> actix_http::Request {
        req(
            "POST",
            "/api/v1/federation/saml/acs",
            token,
            "",
            Some(json!({
                "config_id": config_id,
                "saml_response": STANDARD.encode(fixture("scd_valid_response.xml")),
                "acs_url": FIXTURE_ACS_URL,
            })),
        )
    }

    fn authn(token: &str, config_id: Uuid) -> actix_http::Request {
        req(
            "POST",
            "/api/v1/federation/saml/authn-request",
            token,
            "",
            Some(json!({
                "config_id": config_id,
                "acs_url": FIXTURE_ACS_URL,
                "current_password": fixture_password(),
            })),
        )
    }

    async fn users(w: &World) -> u64 {
        w.count("SELECT id FROM user WHERE $user_id != NONE", Uuid::nil())
            .await
    }

    /// Before the review this provisioned (or linked) whoever the assertion
    /// named, for any signed-in caller, with no request issued to them.
    #[actix_rt::test]
    async fn an_assertion_answering_no_request_issued_to_the_caller_links_nothing() {
        let w = world().await;
        let alice = w.user(w.tenant_id, "alice", None).await;
        let token = w.token(alice, w.tenant_id);
        let config_id = saml_config(&w).await;
        let app = app!(w);
        let before = users(&w).await;
        let (status, body, _) = call(&app, acs(&token, config_id)).await;
        assert_eq!(status, 401, "{body}");
        assert_eq!(users(&w).await, before, "nobody provisioned");
        assert_eq!(w.links_of(alice).await, 0);
    }

    #[actix_rt::test]
    async fn the_asserted_identity_is_linked_to_the_caller_once() {
        let w = world().await;
        let alice = w.user(w.tenant_id, "alice", None).await;
        let token = w.token(alice, w.tenant_id);
        let config_id = saml_config(&w).await;
        issued_for(&w, alice, config_id).await;
        let app = app!(w);
        let before = users(&w).await;
        let (status, body, _) = call(&app, acs(&token, config_id)).await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(body["user_id"], json!(alice.to_string()));
        assert_eq!(body["newly_provisioned"], json!(false));
        assert_eq!(body["external_account"], json!(FIXTURE_NAME_ID));
        assert_eq!(w.links_of(alice).await, 1);
        assert_eq!(users(&w).await, before, "nobody provisioned");
        assert_eq!(w.mail.of_type("federation_linked").len(), 1);

        let (status, ..) = call(&app, acs(&token, config_id)).await;
        assert_eq!(status, 401, "the request id is spent");
    }

    /// LINK-MANAGED: an account that became managed after the request was issued
    /// links nothing with the answer to it.
    #[actix_rt::test]
    async fn an_assertion_links_nothing_to_a_managed_account() {
        let w = world().await;
        let alice = w.user(w.tenant_id, "alice", None).await;
        let token = w.token(alice, w.tenant_id);
        let config_id = saml_config(&w).await;
        issued_for(&w, alice, config_id).await;
        let corp = saml_config(&w).await.to_string();
        w.add_link(alice, &corp, "alice-work").await;
        w.db.query("UPDATE type::record('federation_config', $id) SET manages_accounts = true")
            .bind(("id", corp))
            .await
            .unwrap()
            .check()
            .unwrap();
        let app = app!(w);
        let (status, body, _) = call(&app, acs(&token, config_id)).await;
        assert_eq!(status, 403, "{body}");
        assert_eq!(body["reason_code"], "managed_by_provider");
        assert_eq!(w.links_of(alice).await, 1);
        assert!(w.mail.of_type("federation_linked").is_empty());
    }

    #[actix_rt::test]
    async fn a_request_issued_to_another_account_is_refused_and_spent() {
        let w = world().await;
        let alice = w.user(w.tenant_id, "alice", None).await;
        let mallory = w.user(w.tenant_id, "mallory", None).await;
        let config_id = saml_config(&w).await;
        issued_for(&w, alice, config_id).await;
        let app = app!(w);
        let (status, body, _) = call(&app, acs(&w.token(mallory, w.tenant_id), config_id)).await;
        assert_eq!(status, 401, "{body}");
        let (status, ..) = call(&app, acs(&w.token(alice, w.tenant_id), config_id)).await;
        assert_eq!(status, 401, "burned by the refused attempt");
        assert_eq!(w.links_of(alice).await + w.links_of(mallory).await, 0);
    }

    #[actix_rt::test]
    async fn an_identity_linked_to_another_account_is_a_409() {
        let w = world().await;
        let alice = w.user(w.tenant_id, "alice", None).await;
        let bob = w.user(w.tenant_id, "bob", None).await;
        let config_id = saml_config(&w).await;
        SurrealFederationLinkRepository::new(w.db.clone())
            .create(CreateFederationLink {
                tenant_id: w.tenant_id,
                user_id: bob,
                federation_config_id: config_id,
                external_subject: FIXTURE_NAME_ID.into(),
                external_email: None,
            })
            .await
            .unwrap();
        issued_for(&w, alice, config_id).await;
        let app = app!(w);
        let (status, body, _) = call(&app, acs(&w.token(alice, w.tenant_id), config_id)).await;
        assert_eq!(status, 409, "{body}");
        assert_eq!(w.links_of(alice).await, 0);
    }

    #[actix_rt::test]
    async fn a_token_minted_for_an_oauth2_client_is_refused() {
        let w = world().await;
        let alice = w.user(w.tenant_id, "alice", None).await;
        let config_id = saml_config(&w).await;
        issued_for(&w, alice, config_id).await;
        let client_token = axiam_auth::token::issue_access_token_for_client(
            alice,
            w.tenant_id,
            w.org_id,
            &[],
            &w.auth,
            Uuid::new_v4().to_string(),
            axiam_auth::token::AUD_USER,
            None,
            None,
            Some("some-relying-party"),
            None,
            &[],
        )
        .unwrap();
        let app = app!(w);
        let (status, body, _) = call(&app, acs(&client_token, config_id)).await;
        assert_eq!(status, 403, "{body}");
        let (status, body, _) = call(
            &app,
            req(
                "POST",
                "/api/v1/federation/saml/authn-request",
                &client_token,
                "",
                Some(json!({
                    "config_id": config_id,
                    "acs_url": FIXTURE_ACS_URL,
                    "current_password": fixture_password(),
                })),
            ),
        )
        .await;
        assert_eq!(status, 403, "{body}");
    }

    /// The signed-in AuthnRequest needs the step-up, and records the request
    /// id for the caller (single use, consumed by the ACS above).
    #[actix_rt::test]
    async fn the_authn_request_needs_the_step_up_and_is_recorded_for_the_caller() {
        let w = world().await;
        let alice = w.user(w.tenant_id, "alice", None).await;
        let token = w.token(alice, w.tenant_id);
        let config_id = saml_config(&w).await;
        let fetcher = metadata_fetcher();
        let app = app!(
            w,
            Arc::new(AllowAllAuthzChecker) as Arc<dyn AuthzChecker>,
            move |state: &mut AppState<TestDb>| {
                state.federation.saml_federation_service = state
                    .federation
                    .saml_federation_service
                    .clone()
                    .with_metadata_fetcher(fetcher.clone());
            }
        );
        let authn = |password: Option<&str>| {
            req(
                "POST",
                "/api/v1/federation/saml/authn-request",
                &token,
                "",
                Some(json!({
                    "config_id": config_id,
                    "acs_url": FIXTURE_ACS_URL,
                    "current_password": password,
                })),
            )
        };
        let (status, body, _) = call(&app, authn(None)).await;
        assert_eq!(status, 400, "no step-up: {body}");
        let (status, body, _) = call(&app, authn(Some("nope"))).await;
        assert_eq!(status, 401, "wrong password: {body}");
        let (status, body, _) = call(&app, authn(Some(fixture_password()))).await;
        assert_eq!(status, 200, "{body}");
        let rows = w
            .count(
                "SELECT state FROM federation_login_state WHERE link_user_id = $user_id \
                 AND string::starts_with(state, 'saml-link:')",
                alice,
            )
            .await;
        assert_eq!(rows, 1, "the request is recorded for the caller");
    }

    /// N-027: a link to a transient NameID would never be found again.
    #[actix_rt::test]
    async fn a_transient_name_id_is_not_linked() {
        let w = world().await;
        let alice = w.user(w.tenant_id, "alice", None).await;
        let token = w.token(alice, w.tenant_id);
        let config_id = saml_config(&w).await;
        issued_for(&w, alice, config_id).await;
        let (xml, cert) = resigned(
            &|t| t.replace("nameid-format:persistent", "nameid-format:transient"),
            &|s| s,
        );
        set_idp_cert(&w, config_id, cert).await;
        let app = app!(w);
        let (status, body, _) = call(
            &app,
            req(
                "POST",
                "/api/v1/federation/saml/acs",
                &token,
                "",
                Some(json!({
                    "config_id": config_id,
                    "saml_response": STANDARD.encode(xml),
                    "acs_url": FIXTURE_ACS_URL,
                })),
            ),
        )
        .await;
        assert_eq!(status, 400, "{body}");
        assert_eq!(w.links_of(alice).await, 0);
    }

    async fn set_idp_cert(w: &World, config_id: Uuid, cert: String) {
        w.db.query(
            "UPDATE type::record('federation_config', $id) SET idp_signing_cert_pem = $cert",
        )
        .bind(("id", config_id.to_string()))
        .bind(("cert", cert))
        .await
        .unwrap()
        .check()
        .unwrap();
    }

    /// V-05: an ACS URL of the caller's choice would let somebody else's
    /// assertion reach the caller. Refused before the password is looked at.
    #[actix_rt::test]
    async fn a_caller_chosen_acs_url_is_refused_before_the_step_up() {
        let mut w = world().await;
        w.auth.oauth2_issuer_url = "https://iam.example.com".into();
        let alice = w.user(w.tenant_id, "alice", None).await;
        let token = w.token(alice, w.tenant_id);
        let config_id = saml_config(&w).await;
        let fetcher = metadata_fetcher();
        let app = app!(
            w,
            Arc::new(AllowAllAuthzChecker) as Arc<dyn AuthzChecker>,
            move |state: &mut AppState<TestDb>| {
                state.federation.saml_federation_service = state
                    .federation
                    .saml_federation_service
                    .clone()
                    .with_metadata_fetcher(fetcher.clone());
            }
        );
        let authn = |acs_url: &str, password: &str| {
            req(
                "POST",
                "/api/v1/federation/saml/authn-request",
                &token,
                "",
                Some(json!({
                    "config_id": config_id,
                    "acs_url": acs_url,
                    "current_password": password,
                })),
            )
        };
        for acs_url in [
            "https://attacker.example.test/acs",
            // Exact comparison: neither a prefix nor another spelling.
            "https://sp.example.com/api/v1/federation/saml/acs/",
            "https://SP.example.com/api/v1/federation/saml/acs",
        ] {
            let (status, body, _) = call(&app, authn(acs_url, "wrong")).await;
            assert_eq!(status, 400, "{acs_url}: {body}");
        }
        assert_eq!(w.count(SAML_LINK_ROWS, alice).await, 0);
        // The server's own ACS URL needs no entry.
        let own = "https://iam.example.com/api/v1/auth/federation/saml/acs/form";
        let (status, body, _) = call(&app, authn(own, fixture_password())).await;
        assert_eq!(status, 200, "{body}");
        // The entity ID was taken from the metadata that request fetched.
        let stored = w
            .count(
                "SELECT id FROM federation_config WHERE $user_id != NONE \
                 AND idp_entity_id = 'https://idp.example.com/metadata'",
                Uuid::nil(),
            )
            .await;
        assert_eq!(stored, 1);
        // A row from before the upgrade, or a URL taken off the list since.
        w.db.query("UPDATE federation_config SET extra_acs_urls = []")
            .await
            .unwrap()
            .check()
            .unwrap();
        issued_for(&w, alice, config_id).await;
        let (status, body, _) = call(&app, acs(&token, config_id)).await;
        assert_eq!(status, 400, "{body}");
        assert_eq!(w.links_of(alice).await, 0);
    }

    const SAML_LINK_ROWS: &str = "SELECT state FROM federation_login_state \
        WHERE link_user_id = $user_id AND string::starts_with(state, 'saml-link:')";

    /// P-3: a provider from before 1.10.0 still links on a wrong issuer, and
    /// one audit row says so however often it happens.
    #[actix_rt::test]
    async fn an_older_providers_wrong_issuer_is_audited_once() {
        let w = world().await;
        let alice = w.user(w.tenant_id, "alice", None).await;
        let token = w.token(alice, w.tenant_id);
        let config_id = saml_config(&w).await;
        w.db.query(
            "UPDATE type::record('federation_config', $id) SET idp_entity_id = 'https://other'",
        )
        .bind(("id", config_id.to_string()))
        .await
        .unwrap()
        .check()
        .unwrap();
        let app = app!(w);
        for n in 1..=2 {
            let (xml, cert) = resigned(
                &|t| t.replace("scd-valid-1", &format!("scd-valid-{n}")),
                &|s| s,
            );
            set_idp_cert(&w, config_id, cert).await;
            issued_for(&w, alice, config_id).await;
            let (status, body, _) = call(
                &app,
                req(
                    "POST",
                    "/api/v1/federation/saml/acs",
                    &token,
                    "",
                    Some(json!({
                        "config_id": config_id,
                        "saml_response": STANDARD.encode(xml),
                        "acs_url": FIXTURE_ACS_URL,
                    })),
                ),
            )
            .await;
            assert_eq!(status, 200, "{body}");
        }
        let rows = w
            .count(
                "SELECT action FROM audit_log \
                 WHERE action = 'federation.saml_issuer_mismatch' AND $user_id != NONE",
                Uuid::nil(),
            )
            .await;
        assert_eq!(rows, 1);
    }

    /// The tenant that holds what `org_id` shares with its tenants.
    async fn organization_tenant(w: &World, org_id: Uuid) -> Uuid {
        let tenants = SurrealTenantRepository::new(w.db.clone());
        if let Ok(tenant) = tenants.get_organization_tenant(org_id).await {
            return tenant.id;
        }
        tenants
            .create(CreateTenant {
                organization_id: org_id,
                kind: TenantKind::Organization,
                name: "Organization".into(),
                slug: "organization".into(),
                metadata: None,
            })
            .await
            .unwrap()
            .id
    }

    /// H-138: a provider the tenant inherits is linked like its own: the
    /// request is built, and the assertion that answers it binds to the
    /// account that started it, in that account's tenant.
    #[actix_rt::test]
    async fn h138_an_inherited_provider_is_linked_to_the_caller() {
        let w = world().await;
        let alice = w.user(w.tenant_id, "alice", None).await;
        let bob = w.user(w.tenant_id, "bob", None).await;
        let token = w.token(alice, w.tenant_id);
        let org_tenant = organization_tenant(&w, w.org_id).await;
        let config_id = saml_config_in(&w, org_tenant, true, true).await;
        let fetcher = metadata_fetcher();
        let app = app!(
            w,
            Arc::new(AllowAllAuthzChecker) as Arc<dyn AuthzChecker>,
            move |state: &mut AppState<TestDb>| {
                state.federation.saml_federation_service = state
                    .federation
                    .saml_federation_service
                    .clone()
                    .with_metadata_fetcher(fetcher.clone());
            }
        );
        let started = call(&app, authn(&token, config_id)).await;

        // The assertion alone, so that both halves show on the unfixed code.
        issued_for(&w, alice, config_id).await;
        let (status, body, _) = call(&app, acs(&w.token(bob, w.tenant_id), config_id)).await;
        assert_eq!(status, 401, "another account's request: {body}");
        assert_eq!((w.links_of(alice).await, w.links_of(bob).await), (0, 0));
        issued_for(&w, alice, config_id).await;
        let linked = call(&app, acs(&token, config_id)).await;
        assert_eq!(
            (started.0, linked.0),
            (200, 200),
            "start: {}; assertion: {}",
            started.1,
            linked.1
        );
        assert_eq!(linked.1["user_id"], json!(alice.to_string()));
        assert_eq!(w.links_of(alice).await, 1);
        let in_tenant = w
            .count(
                &format!(
                    "SELECT id FROM federation_link WHERE user_id = $user_id \
                     AND tenant_id = '{}'",
                    w.tenant_id
                ),
                alice,
            )
            .await;
        assert_eq!(in_tenant, 1, "the link lives in the account's tenant");
    }

    /// H-138: what the sign-in page would not offer stays a `404` that does
    /// not tell why, on both halves.
    #[actix_rt::test]
    async fn h138_a_provider_the_tenant_does_not_inherit_is_a_uniform_404() {
        let w = world().await;
        let alice = w.user(w.tenant_id, "alice", None).await;
        let token = w.token(alice, w.tenant_id);
        let org_tenant = organization_tenant(&w, w.org_id).await;
        let foreign_org = SurrealOrganizationRepository::new(w.db.clone())
            .create(CreateOrganization {
                name: "Foreign".into(),
                slug: "foreign".into(),
                metadata: None,
            })
            .await
            .unwrap()
            .id;
        let foreign_tenant = organization_tenant(&w, foreign_org).await;
        let sibling = w.second_tenant().await;
        let unavailable = [
            (
                "disabled",
                saml_config_in(&w, org_tenant, false, true).await,
            ),
            (
                "not shared",
                saml_config_in(&w, org_tenant, true, false).await,
            ),
            (
                "foreign",
                saml_config_in(&w, foreign_tenant, true, true).await,
            ),
            ("sibling's", saml_config_in(&w, sibling, true, true).await),
            ("unknown", Uuid::new_v4()),
        ];
        let app = app!(w);
        for (case, config_id) in unavailable {
            issued_for(&w, alice, config_id).await;
            for (half, request) in [
                ("start", authn(&token, config_id)),
                ("assertion", acs(&token, config_id)),
            ] {
                let (status, body, _) = call(&app, request).await;
                assert_eq!(status, 404, "{case}, {half}: {body}");
                assert_eq!(
                    body.to_string().replace(&config_id.to_string(), "ID"),
                    json!({
                        "error": "not_found",
                        "message": "Entity not found: federation_config with id ID",
                    })
                    .to_string(),
                    "{case}, {half}"
                );
            }
        }
        assert_eq!(w.links_of(alice).await, 0);
    }
}
