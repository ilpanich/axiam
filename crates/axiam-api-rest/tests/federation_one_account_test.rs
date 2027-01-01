//! TA-24 (#1163, H-088, H-090, N-073) — one person at a provider is one AXIAM
//! account, whichever federation door they come through: the browser sign-in and
//! the external token exchange read the same subject out of the provider's
//! token, and the provider's raw `sub` is never mistaken for a mapped subject.

#[macro_use]
#[path = "support/link_world.rs"]
mod link_world;
use link_world::*;

use axiam_core::models::oauth2_client::{
    AuthnRequestParamsMode, ClientAuthMethod, ClientProfile, CreateOAuth2Client, ManagedBy,
};
use axiam_core::models::permission::{CreatePermission, PermissionEffect};
use axiam_core::models::role::{AssignmentScope, CreateRole};
use axiam_core::models::user::{PLACEHOLDER_EMAIL_DOMAIN, User, UserStatus};
use axiam_core::repository::{
    OAuth2ClientRepository, Pagination, PermissionRepository, RoleRepository,
};
use axiam_db::repository::{
    SurrealOAuth2ClientRepository, SurrealPermissionRepository, SurrealRoleRepository,
};
use axiam_oauth2::token_exchange::{TOKEN_EXCHANGE_GRANT_TYPE, TOKEN_TYPE_JWT};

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

const API: &str = "https://api.axiam.test";
/// The audit action that reports an account the exchange made before 1.10.0.
const DUPLICATE: &str = "federation.duplicate_account";

/// An app with the external token exchange switched on, as the server does it.
macro_rules! exchange_app {
    ($w:expr) => {
        app!(
            $w,
            Arc::new(AllowAllAuthzChecker) as Arc<dyn AuthzChecker>,
            |state: &mut AppState<TestDb>| assert!(state.enable_external_token_exchange())
        )
    };
}

/// A provider with the given mapping, and a client that exchanges its tokens.
struct Partner {
    config_id: String,
    client_id: String,
    client_secret: String,
    role_id: Uuid,
}

async fn partner(
    app: &impl TestApp,
    w: &World,
    idp: &Idp,
    attribute_map: Value,
    subject_mapping: &str,
) -> Partner {
    let admin = w.token(w.user(w.tenant_id, "admin", None).await, w.tenant_id);
    let config_id = create_provider(app, w, &admin, idp, true).await;
    let change = json!({
        "attribute_map": attribute_map,
        "token_exchange": {
            "enabled": true,
            "accepted_audiences": [API, WEB_CLIENT_ID, APP_CLIENT_ID],
            "subject_mapping": subject_mapping,
            "scope_map": { "orders.read": ["read:orders"] },
            "max_token_age_secs": 300,
        },
    });
    let uri = format!("/api/v1/federation-configs/{config_id}");
    let (status, body, _) = call(app, req("PUT", &uri, &admin, "", Some(change))).await;
    assert_eq!(status, 200, "{body}");

    let (client, client_secret) = SurrealOAuth2ClientRepository::new(w.db.clone())
        .create(CreateOAuth2Client {
            tenant_id: w.tenant_id,
            name: "gateway".into(),
            redirect_uris: vec!["https://orders.internal".into()],
            grant_types: vec![TOKEN_EXCHANGE_GRANT_TYPE.into()],
            scopes: vec!["read:orders".into()],
            post_logout_redirect_uris: Vec::new(),
            backchannel_logout_uri: None,
            require_par: false,
            profile: ClientProfile::Standard,
            token_endpoint_auth_method: ClientAuthMethod::ClientSecretPost,
            tls_client_auth_subject_dn: None,
            tls_client_auth_san_dns: None,
            tls_client_auth_san_uri: None,
            self_signed_tls_client_auth_thumbprints: vec![],
            tls_client_certificate_bound_access_tokens: false,
            jwks: None,
            jwks_uri: None,
            dpop_bound_access_tokens: false,
            dpop_require_nonce: false,
            authn_request_params: AuthnRequestParamsMode::Ignore,
            browser_sso: false,
            allowed_resources: Vec::new(),
            managed_by: ManagedBy::Admin,
            registered_with_initial_access_token: false,
            ciba: Default::default(),
            default_idp: None,
            id_token_signed_response_alg: None,
        })
        .await
        .unwrap();

    let permissions = SurrealPermissionRepository::new(w.db.clone());
    let role_id = SurrealRoleRepository::new(w.db.clone())
        .create(CreateRole {
            tenant_id: w.tenant_id,
            name: "orders".into(),
            description: String::new(),
            is_global: true,
        })
        .await
        .unwrap()
        .id;
    let permission = permissions
        .create(CreatePermission {
            tenant_id: w.tenant_id,
            action: "read:orders".into(),
            description: String::new(),
        })
        .await
        .unwrap();
    permissions
        .grant_to_role_with_effect(
            w.tenant_id,
            role_id,
            permission.id,
            Vec::new(),
            PermissionEffect::Allow,
        )
        .await
        .unwrap();
    Partner {
        config_id,
        client_id: client.client_id,
        client_secret,
        role_id,
    }
}

impl Partner {
    /// Let `user_id` read orders, so that an exchange for it yields a token.
    async fn may_read_orders(&self, w: &World, user_id: Uuid) {
        SurrealRoleRepository::new(w.db.clone())
            .assign_to_user(
                w.tenant_id,
                user_id,
                self.role_id,
                AssignmentScope::global(),
            )
            .await
            .unwrap();
    }

    async fn exchange(&self, app: &impl TestApp, w: &World, token: &str) -> (u16, Value) {
        let form = [
            ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
            ("client_id", &self.client_id),
            ("client_secret", &self.client_secret),
            ("subject_token", token),
            ("subject_token_type", TOKEN_TYPE_JWT),
        ];
        let r = test::TestRequest::post()
            .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
            .uri(&format!("/oauth2/token?tenant_id={}", w.tenant_id))
            .set_form(form)
            .to_request();
        let (status, body, _) = call(app, r).await;
        (status, body)
    }

    /// An account as the token exchange made it up to 1.9.0: linked under the
    /// raw `sub`, whatever the mapping says.
    async fn account_made_under(&self, w: &World, raw_sub: &str) -> Uuid {
        let config = &self.config_id;
        let id = SurrealUserRepository::new(w.db.clone())
            .create(CreateUser {
                tenant_id: w.tenant_id,
                username: format!("federated-{config}-{raw_sub}"),
                email: format!("{raw_sub}.{config}@{PLACEHOLDER_EMAIL_DOMAIN}"),
                password: Uuid::new_v4().to_string(),
                metadata: Some(json!({
                    "federation_config_id": config,
                    "external_subject": raw_sub,
                    "provisioned_by": "oidc_federation",
                })),
            })
            .await
            .unwrap()
            .id;
        w.add_link(id, config, raw_sub).await;
        id
    }
}

/// An access token for `sub`, with further or other claims.
fn access_token(idp: &Idp, typ: &str, sub: &str, extra: Value) -> String {
    let now = now_secs();
    let mut claims = json!({
        "sub": sub, "iss": idp.issuer(), "aud": API, "exp": now + 600, "iat": now,
        "scope": "orders.read", "jti": Uuid::new_v4(),
    });
    for (k, v) in extra.as_object().unwrap() {
        claims[k] = v.clone();
    }
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(KID.into());
    header.typ = Some(typ.into());
    encode(&header, &claims, &idp.key).unwrap()
}

/// A browser sign-in of `sub` with further ID-token claims.
async fn sign_in(
    app: &impl TestApp,
    w: &World,
    idp: &Idp,
    p: &Partner,
    sub: &str,
    extra: Value,
) -> (u16, Value) {
    let r = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri("/api/v1/auth/federation/oidc/start")
        .set_json(json!({
            "org_id": w.org_id, "tenant_id": w.tenant_id,
            "federation_config_id": p.config_id, "redirect_uri": SPA_CALLBACK,
        }))
        .to_request();
    let (status, started, cookies) = call(app, r).await;
    assert_eq!(status, 200, "{started}");
    let code = format!("code-{}", Uuid::new_v4());
    let nonce = query_param(started["authorize_url"].as_str().unwrap(), "nonce");
    idp.answer_code_with(&code, sub, &nonce, extra).await;
    let r = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri("/api/v1/auth/federation/oidc/callback")
        .insert_header(("Cookie", cookies.trim_start_matches("; ").to_owned()))
        .set_json(json!({
            "state": started["state"], "code": code, "callback_config_id": callback_id(&started),
        }))
        .to_request();
    let (status, body, _) = call(app, r).await;
    (status, body)
}

fn user_of(body: &Value) -> Uuid {
    body["user_id"].as_str().unwrap().parse().unwrap()
}

/// Whom the issued token is about.
fn subject_of(body: &Value) -> Uuid {
    let token = body["access_token"].as_str().expect("a token was issued");
    let payload = URL_SAFE_NO_PAD.decode(token.split('.').nth(1).unwrap());
    let claims: Value = serde_json::from_slice(&payload.unwrap()).unwrap();
    claims["sub"].as_str().unwrap().parse().unwrap()
}

/// The accounts of the tenant that a provider's sign-in or exchange made.
async fn federated_accounts(w: &World) -> Vec<User> {
    SurrealUserRepository::new(w.db.clone())
        .list(w.tenant_id, Pagination::default())
        .await
        .unwrap()
        .items
        .into_iter()
        .filter(|u| u.username != "admin")
        .collect()
}

async fn set_status(w: &World, user_id: Uuid, status: UserStatus) {
    SurrealUserRepository::new(w.db.clone())
        .update(
            w.tenant_id,
            user_id,
            UpdateUser {
                status: Some(status),
                ..Default::default()
            },
        )
        .await
        .unwrap();
}

fn by_employee_id() -> Value {
    json!({ "external_subject": "employee_id" })
}

#[actix_rt::test]
async fn with_a_mapped_subject_both_doors_reach_one_account() {
    let (w, idp) = (world().await, Idp::start().await);
    let app = exchange_app!(w);
    let p = partner(&app, &w, &idp, by_employee_id(), "jit_provision").await;

    // The browser first ...
    let ada = json!({ "employee_id": "E-1" });
    let (status, body) = sign_in(&app, &w, &idp, &p, "raw-1", ada.clone()).await;
    assert_eq!(status, 200, "{body}");
    let account = user_of(&body);
    p.may_read_orders(&w, account).await;
    let token = access_token(&idp, "at+jwt", "raw-1", ada);
    let (status, body) = p.exchange(&app, &w, &token).await;
    assert_eq!(
        federated_accounts(&w).await.len(),
        1,
        "the exchange made a second account"
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(subject_of(&body), account);

    // ... and the exchange first. The browser's token carries an address too,
    // which is no reason to doubt the account the exchange made.
    let bob = json!({ "employee_id": "E-2" });
    let token = access_token(&idp, "at+jwt", "raw-2", bob.clone());
    let (status, body) = p.exchange(&app, &w, &token).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_scope"))
    );
    assert_eq!(federated_accounts(&w).await.len(), 2);
    let (status, body) = sign_in(&app, &w, &idp, &p, "raw-2", bob).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        federated_accounts(&w).await.len(),
        2,
        "the sign-in made a second account"
    );
    assert!(w.audit_rows(DUPLICATE).await.is_empty());
}

#[actix_rt::test]
async fn disabling_the_one_account_stops_both_doors() {
    let (w, idp) = (world().await, Idp::start().await);
    let app = exchange_app!(w);
    let p = partner(&app, &w, &idp, by_employee_id(), "jit_provision").await;
    let ada = json!({ "employee_id": "E-1" });
    let (_, body) = sign_in(&app, &w, &idp, &p, "raw-1", ada.clone()).await;
    set_status(&w, user_of(&body), UserStatus::Inactive).await;

    let token = access_token(&idp, "at+jwt", "raw-1", ada.clone());
    let (status, body) = p.exchange(&app, &w, &token).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_grant")),
        "the exchange: {body}"
    );
    let (status, body) = sign_in(&app, &w, &idp, &p, "raw-1", ada).await;
    assert_eq!(status, 401, "the sign-in: {body}");
    assert_eq!(federated_accounts(&w).await.len(), 1);
}

#[actix_rt::test]
async fn a_token_without_the_mapped_claim_is_refused_and_never_read_by_its_sub() {
    let (w, idp) = (world().await, Idp::start().await);
    let app = exchange_app!(w);
    let p = partner(&app, &w, &idp, by_employee_id(), "jit_provision").await;
    for (case, claim) in [
        ("absent", json!({})),
        ("null", json!({ "employee_id": null })),
        ("empty", json!({ "employee_id": "" })),
        ("blank", json!({ "employee_id": " \t" })),
        ("a list", json!({ "employee_id": ["E-1"] })),
        ("an object", json!({ "employee_id": { "id": "E-1" } })),
    ] {
        let token = access_token(&idp, "at+jwt", "raw-1", claim);
        let (status, body) = p.exchange(&app, &w, &token).await;
        assert_eq!(
            (status, body["error"].as_str()),
            (400, Some("invalid_grant")),
            "{case}: {body}"
        );
        assert!(
            federated_accounts(&w).await.is_empty(),
            "{case}: an account was made"
        );
    }
}

/// N-073: Mallory's `sub` happens to be Ada's employee number.
#[actix_rt::test]
async fn a_sub_equal_to_somebodys_mapped_subject_is_not_that_person() {
    let (w, idp) = (world().await, Idp::start().await);
    let app = exchange_app!(w);
    let p = partner(&app, &w, &idp, by_employee_id(), "linked_only").await;
    let (_, body) = sign_in(
        &app,
        &w,
        &idp,
        &p,
        "raw-1",
        json!({ "employee_id": "1001" }),
    )
    .await;
    p.may_read_orders(&w, user_of(&body)).await;

    for mallory in [
        json!({ "employee_id": "2002" }),
        json!({}),
        json!({ "employee_id": "1001 x" }),
    ] {
        let token = access_token(&idp, "at+jwt", "1001", mallory);
        let (status, body) = p.exchange(&app, &w, &token).await;
        assert_eq!(
            (status, body["error"].as_str()),
            (400, Some("invalid_grant")),
            "{body}"
        );
    }
}

/// An account that the exchange made up to 1.9.0 is reported, once, and is
/// neither used nor replaced.
#[actix_rt::test]
async fn an_account_of_an_earlier_exchange_is_reported_and_no_longer_used() {
    let (w, idp) = (world().await, Idp::start().await);
    let app = exchange_app!(w);
    let p = partner(&app, &w, &idp, by_employee_id(), "jit_provision").await;
    let old = p.account_made_under(&w, "raw-1").await;
    p.may_read_orders(&w, old).await;
    let ada = json!({ "employee_id": "E-1" });
    let token = || access_token(&idp, "at+jwt", "raw-1", json!({ "employee_id": "E-1" }));

    // Nobody signed in with a browser yet: no third account beside the old one.
    for _ in 0..2 {
        let (status, body) = p.exchange(&app, &w, &token()).await;
        assert_eq!(
            (status, body["error"].as_str()),
            (400, Some("invalid_grant")),
            "{body}"
        );
    }
    assert_eq!(federated_accounts(&w).await.len(), 1);
    let rows = w.audit_rows(DUPLICATE).await;
    assert_eq!(rows.len(), 1, "one row for two attempts: {rows:?}");
    assert_eq!(rows[0]["metadata"]["user_id"], json!(old));
    assert_eq!(
        rows[0]["metadata"]["federation_config_id"],
        json!(p.config_id)
    );

    // With the account of the browser sign-in there, that one is used.
    let (status, body) = sign_in(&app, &w, &idp, &p, "raw-1", ada).await;
    assert_eq!(status, 200, "{body}");
    let account = user_of(&body);
    assert_ne!(account, old);
    p.may_read_orders(&w, account).await;
    let (status, body) = p.exchange(&app, &w, &token()).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(subject_of(&body), account);

    // Who was stopped by disabling the old account stays stopped ...
    set_status(&w, old, UserStatus::Inactive).await;
    let (status, body) = p.exchange(&app, &w, &token()).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_grant")),
        "{body}"
    );
    // ... until an administrator deletes it.
    SurrealUserRepository::new(w.db.clone())
        .delete(w.tenant_id, old)
        .await
        .unwrap();
    let (status, body) = p.exchange(&app, &w, &token()).await;
    assert_eq!(status, 200, "{body}");
}

/// The other half of N-073: an old link under a raw `sub` is not the account of
/// whoever has that value as mapped subject.
#[actix_rt::test]
async fn a_mapped_subject_equal_to_an_old_raw_link_is_not_that_person() {
    let (w, idp) = (world().await, Idp::start().await);
    let app = exchange_app!(w);
    let p = partner(&app, &w, &idp, by_employee_id(), "jit_provision").await;
    let old = p.account_made_under(&w, "1001").await;
    p.may_read_orders(&w, old).await;
    let mallory = json!({ "employee_id": "1001" });

    let (status, body) = sign_in(&app, &w, &idp, &p, "raw-2", mallory.clone()).await;
    assert_eq!(status, 409, "the sign-in: {body}");
    let token = access_token(&idp, "at+jwt", "raw-2", mallory);
    let (status, body) = p.exchange(&app, &w, &token).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_grant")),
        "the exchange: {body}"
    );
    assert_eq!(federated_accounts(&w).await.len(), 1);

    // Where sub and mapped subject are one value, the link is the person's.
    let token = access_token(&idp, "at+jwt", "1001", json!({ "employee_id": "1001" }));
    let (status, body) = p.exchange(&app, &w, &token).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(subject_of(&body), old);
    assert!(w.audit_rows(DUPLICATE).await.is_empty());
}

/// Links of a browser sign-in from before the upgrade keep working in both
/// doors, also where the provider sends neither a name nor an address.
#[actix_rt::test]
async fn links_from_before_the_upgrade_keep_working() {
    let (w, idp) = (world().await, Idp::start().await);
    let app = exchange_app!(w);
    let p = partner(&app, &w, &idp, by_employee_id(), "jit_provision").await;
    let ada = w.user(w.tenant_id, "ada", None).await;
    w.add_link(ada, &p.config_id, "E-1").await;
    p.may_read_orders(&w, ada).await;
    let claims = json!({ "employee_id": "E-1" });
    let (status, body) = sign_in(&app, &w, &idp, &p, "raw-1", claims.clone()).await;
    assert_eq!((status, user_of(&body)), (200, ada), "{body}");
    let token = access_token(&idp, "at+jwt", "raw-1", claims);
    let (status, body) = p.exchange(&app, &w, &token).await;
    assert_eq!((status, subject_of(&body)), (200, ada), "{body}");

    let nameless = p.account_made_under(&w, "E-2").await;
    let claims = json!({ "employee_id": "E-2", "email": null });
    let (status, body) = sign_in(&app, &w, &idp, &p, "raw-2", claims).await;
    assert_eq!((status, user_of(&body)), (200, nameless), "{body}");
}

/// A provider whose tokens were never exchangeable has no links under a raw
/// `sub`, so an account without a name is not doubted when the provider sends
/// one today.
#[actix_rt::test]
async fn a_sign_in_provider_without_token_exchange_is_not_affected() {
    let (w, idp) = (world().await, Idp::start().await);
    let app = exchange_app!(w);
    let mut p = partner(&app, &w, &idp, by_employee_id(), "linked_only").await;
    let admin = w.token(w.user(w.tenant_id, "admin-2", None).await, w.tenant_id);
    p.config_id = create_provider(&app, &w, &admin, &idp, false).await;
    let uri = format!("/api/v1/federation-configs/{}", p.config_id);
    let map = json!({ "attribute_map": by_employee_id() });
    let (status, body, _) = call(&app, req("PUT", &uri, &admin, "", Some(map))).await;
    assert_eq!(status, 200, "{body}");
    let nameless = p.account_made_under(&w, "E-1").await;
    let claims = json!({ "employee_id": "E-1" });
    let (status, body) = sign_in(&app, &w, &idp, &p, "raw-1", claims).await;
    assert_eq!((status, user_of(&body)), (200, nameless), "{body}");
}

/// Without a mapping, or with one that names `sub`, nothing changes: the
/// exchange goes on with the accounts it made.
#[actix_rt::test]
async fn without_a_mapping_an_earlier_exchange_account_stays_in_use() {
    for map in [json!({}), json!({ "external_subject": "sub" })] {
        let (w, idp) = (world().await, Idp::start().await);
        let app = exchange_app!(w);
        let p = partner(&app, &w, &idp, map, "jit_provision").await;
        let old = p.account_made_under(&w, "raw-1").await;
        p.may_read_orders(&w, old).await;
        let token = access_token(&idp, "at+jwt", "raw-1", json!({ "employee_id": "E-1" }));
        let (status, body) = p.exchange(&app, &w, &token).await;
        assert_eq!((status, subject_of(&body)), (200, old), "{body}");
        let (status, body) = sign_in(&app, &w, &idp, &p, "raw-1", json!({})).await;
        assert_eq!((status, user_of(&body)), (200, old), "{body}");
        assert!(w.audit_rows(DUPLICATE).await.is_empty());
    }
}

/// H-090: a token for a login client of the provider is an ID token unless it
/// says that it is an access token, also where the audience is listed.
#[actix_rt::test]
async fn an_id_token_without_a_marker_is_no_subject_token() {
    let (w, idp) = (world().await, Idp::start().await);
    let app = exchange_app!(w);
    let p = partner(&app, &w, &idp, json!({}), "linked_only").await;
    let ada = w.user(w.tenant_id, "ada", None).await;
    w.add_link(ada, &p.config_id, "raw-1").await;
    p.may_read_orders(&w, ada).await;

    for (case, typ, claims) in [
        ("web client", "JWT", json!({ "aud": WEB_CLIENT_ID })),
        ("app client", "JWT", json!({ "aud": APP_CLIENT_ID })),
        ("in a list", "JWT", json!({ "aud": [API, WEB_CLIENT_ID] })),
        (
            "Keycloak's ID",
            "JWT",
            json!({ "aud": WEB_CLIENT_ID, "typ": "ID" }),
        ),
    ] {
        let token = access_token(&idp, typ, "raw-1", claims);
        let (status, body) = p.exchange(&app, &w, &token).await;
        assert_eq!(
            (status, body["error"].as_str()),
            (400, Some("invalid_grant")),
            "{case}: {body}"
        );
    }
    for (case, typ, claims) in [
        ("an API", "JWT", json!({})),
        ("RFC 9068", "at+jwt", json!({ "aud": WEB_CLIENT_ID })),
        (
            "Keycloak's Bearer",
            "JWT",
            json!({ "aud": [API, WEB_CLIENT_ID], "typ": "Bearer" }),
        ),
        (
            "Entra's scp",
            "JWT",
            json!({ "aud": WEB_CLIENT_ID, "scp": "orders.read" }),
        ),
    ] {
        let token = access_token(&idp, typ, "raw-1", claims);
        let (status, body) = p.exchange(&app, &w, &token).await;
        assert_eq!(status, 200, "{case}: {body}");
    }
}

/// The links a person makes, in the browser and from an app, are stored under
/// the subject the exchange looks up. The app's ID token is not a subject token
/// and stays accepted at its own door.
#[actix_rt::test]
async fn a_link_a_person_makes_is_the_account_of_the_exchange() {
    let (w, idp) = (world().await, Idp::start().await);
    let app = exchange_app!(w);
    let p = partner(&app, &w, &idp, by_employee_id(), "linked_only").await;

    let ada = w.user(w.tenant_id, "ada", None).await;
    let token = w.token(ada, w.tenant_id);
    let (_, started, cookies) = start(
        &app,
        &token,
        &p.config_id,
        json!({ "current_password": fixture_password() }),
    )
    .await;
    let nonce = query_param(started["authorize_url"].as_str().unwrap(), "nonce");
    idp.answer_code_with("c-1", "raw-1", &nonce, json!({ "employee_id": "E-1" }))
        .await;
    let uri = "/api/v1/users/me/federation-links/complete";
    let done = json!({
        "state": started["state"], "code": "c-1", "callback_config_id": callback_id(&started),
    });
    let (status, body, _) = call(&app, req("POST", uri, &token, &cookies, Some(done))).await;
    assert_eq!(status, 200, "the browser link: {body}");

    let bob = w.user(w.tenant_id, "bob", None).await;
    let token = w.token(bob, w.tenant_id);
    let id_token = idp.native_token("raw-2", "a-native-nonce", json!({ "employee_id": "E-2" }));
    let uri = "/api/v1/users/me/federation-links/native";
    let native = json!({
        "provider": p.config_id, "id_token": id_token, "nonce": "a-native-nonce",
        "current_password": fixture_password(),
    });
    let (status, body, _) = call(&app, req("POST", uri, &token, "", Some(native))).await;
    assert_eq!(status, 200, "the native link: {body}");

    for (sub, employee, account) in [("raw-1", "E-1", ada), ("raw-2", "E-2", bob)] {
        p.may_read_orders(&w, account).await;
        let token = access_token(&idp, "at+jwt", sub, json!({ "employee_id": employee }));
        let (status, body) = p.exchange(&app, &w, &token).await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(subject_of(&body), account);
    }
}
