//! The permission is decided before the request body is read.
//!
//! actix polls the extractors of a handler together, so a `web::Json` in a
//! handler's signature answers `400`, `413` or `415`, naming the schema, to a
//! caller the handler would have refused with `403` or whose session is over
//! (`401`). A handler that authenticates its caller therefore takes the body as
//! `extractors::body::Deferred` and reads it after its guards.
//!
//! Three checks hold every handler to that, new ones included:
//!
//! * every write of `ROUTE_PERMISSION_MAP` is sent unreadable bodies by signed-in
//!   callers who hold nothing, and must answer `403`;
//! * every authenticated write of the OpenAPI document is sent one with a
//!   credential that is no longer good, and must answer `401`;
//! * by source scan, for a handler neither list knows: an extractor that reads
//!   the body is used only by the public handlers named in [`READS_AT_ONCE`],
//!   and no body is read ahead of the first permission check.
//!
//! The last test drives refused requests over real connections: what the caller
//! sent and nobody read must not cost it the answer.

use std::collections::BTreeSet;
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use actix_web::dev::ServerHandle;
use actix_web::http::Method;
use actix_web::{App, HttpServer, test, web};
use axiam_api_rest::authz::{AllowAllAuthzChecker, AuthzChecker, DenyAllAuthzChecker};
use axiam_api_rest::middleware::request_deadline::RequestDeadline;
use axiam_api_rest::permissions::{CERTIFICATE_BOUND_MACHINE_ROUTES, ROUTE_PERMISSION_MAP};
use axiam_api_rest::state::AppState;
use axiam_api_rest::{
    PrincipalReachResolver, RateLimitConfig, SessionValidator, TenantScopeResolver,
    register_api_v1_routes,
};
use axiam_auth::config::AuthConfig;
use axiam_auth::machine::{MachineAdmission, TokenPrincipal};
use axiam_auth::token::issue_client_credentials_token;
use axiam_authz::types::{AccessDecision, AccessRequest};
use axiam_core::error::{AxiamError, AxiamResult};
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::tenant::{CreateTenant, TenantKind};
use axiam_core::models::user::CreateUser;
use axiam_core::repository::{OrganizationRepository, TenantRepository, UserRepository};
use axiam_db::repository::{
    SurrealOrganizationRepository, SurrealRoleRepository, SurrealTenantRepository,
    SurrealUserRepository,
};
use axiam_db::{SharedRateLimitConfig, SharedRateLimitCounter};
use surrealdb::Surreal;
use surrealdb::engine::local::{Db, Mem};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use uuid::Uuid;

mod org_scope_support;
use org_scope_support::{org_operator, user_token};

/// Routes whose permission is asked on a node that only the body names, so that
/// nothing can be decided about an unreadable one.
const NODE_IN_THE_BODY: &[(&str, &str)] = &[
    // The site and the branch of the new segment.
    ("POST", "/api/v1/network/segments"),
    // The segment the profile is written for.
    ("POST", "/api/v1/network/profiles"),
];

/// Routes without a body that ask the permission on what they find by the id,
/// so that an id nothing has is `404`.
const NO_BODY_AND_FOUND_FIRST: &[(&str, &str)] = &[
    ("DELETE", "/api/v1/network/segments/{id}"),
    ("DELETE", "/api/v1/network/profiles/{segment_id}"),
];

// ---------------------------------------------------------------------------
// The world
// ---------------------------------------------------------------------------

struct World {
    db: Surreal<Db>,
    auth: AuthConfig,
    org_id: Uuid,
    tenant_id: Uuid,
    scope_tenant_id: Uuid,
    /// A user of an ordinary tenant.
    user: String,
    /// A user of the organization's own tenant: what the guards of the
    /// organization routes admit, so that the permission is what refuses it.
    operator: String,
}

async fn world() -> World {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();

    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let auth = AuthConfig {
        jwt_private_key_pem: key.serialize_pem(),
        jwt_public_key_pem: key.public_key_pem(),
        access_token_lifetime_secs: 900,
        jwt_issuer: "axiam-test".into(),
        ..AuthConfig::default()
    };
    let org_id = SurrealOrganizationRepository::new(db.clone())
        .create(CreateOrganization {
            name: "Org".into(),
            slug: "org".into(),
            metadata: None,
        })
        .await
        .unwrap()
        .id;
    let tenant_id = SurrealTenantRepository::new(db.clone())
        .create(CreateTenant {
            organization_id: org_id,
            kind: TenantKind::Standard,
            name: "home".into(),
            slug: "home".into(),
            metadata: None,
        })
        .await
        .unwrap()
        .id;
    let user_id = SurrealUserRepository::new(db.clone())
        .create(CreateUser {
            tenant_id,
            username: "nobody".into(),
            email: "nobody@example.com".into(),
            password: axiam_test_support::test_password(),
            metadata: None,
        })
        .await
        .unwrap()
        .id;
    let user = user_token(&auth, user_id, tenant_id, org_id);
    let (scope_tenant_id, _, operator) = org_operator(&db, &auth, org_id, "operator").await;
    World {
        db,
        auth,
        org_id,
        tenant_id,
        scope_tenant_id,
        user,
        operator,
    }
}

impl World {
    fn state(&self) -> AppState<Db> {
        let mut state = AppState::for_test(self.db.clone(), self.auth.clone());
        state.shared_rate_limit =
            SharedRateLimitCounter::disabled(SharedRateLimitConfig::default());
        state
    }

    /// `pattern` with the caller's own organization and tenant, and fresh ids
    /// for the rest. The version is a required parameter of the network deletes.
    fn concrete(&self, pattern: &str, tenant_id: Uuid) -> String {
        pattern
            .split('/')
            .map(|segment| match segment {
                "{org_id}" => self.org_id.to_string(),
                "{tenant_id}" => tenant_id.to_string(),
                "{kind}" => "password_reset".to_owned(),
                s if s.starts_with('{') => Uuid::new_v4().to_string(),
                s => s.to_owned(),
            })
            .collect::<Vec<_>>()
            .join("/")
            + "?version=1"
    }
}

/// The production route table with `$authz` deciding, over `$world`.
macro_rules! app {
    ($world:expr, $authz:expr) => {
        App::new()
            .app_data(web::Data::new($world.auth.clone()))
            .app_data(web::Data::new($authz as Arc<dyn AuthzChecker>))
            .app_data(web::Data::new(
                Arc::new(SurrealTenantRepository::new($world.db.clone()))
                    as Arc<dyn TenantScopeResolver>,
            ))
            .app_data(web::Data::new(
                Arc::new(SurrealRoleRepository::new($world.db.clone()))
                    as Arc<dyn PrincipalReachResolver>,
            ))
            .app_data(web::Data::new($world.state()))
            .configure(|cfg| register_api_v1_routes::<Db>(cfg, &RateLimitConfig::default()))
    };
}

/// Bodies no handler can read: not JSON (`400`), too large (`413`, or `400`
/// where the route says so), and not declared as JSON (`415`, or `400`).
fn unreadable_bodies() -> [(&'static str, &'static str, Vec<u8>); 3] {
    [
        ("malformed", "application/json", b"{\"name\": ".to_vec()),
        ("oversized", "application/json", vec![b' '; 3 << 20]),
        ("undeclared", "text/plain", b"name".to_vec()),
    ]
}

/// Each request from an address of its own: the per-address limiters are not
/// what is tested.
fn request(n: u32, method: &Method, uri: &str, token: &str) -> test::TestRequest {
    let ip = std::net::Ipv4Addr::from(0x0a00_0000 + n);
    test::TestRequest::default()
        .method(method.clone())
        .uri(uri)
        .peer_addr((ip, 40_000).into())
        .insert_header(("Authorization", format!("Bearer {token}")))
}

fn is_write(method: &str) -> bool {
    !matches!(method, "GET" | "HEAD" | "OPTIONS")
}

// ---------------------------------------------------------------------------
// Behaviour
// ---------------------------------------------------------------------------

#[actix_web::test]
async fn a_caller_without_the_permission_is_refused_before_the_body_is_read() {
    let w = world().await;
    let app = test::init_service(app!(w, Arc::new(DenyAllAuthzChecker))).await;

    let (mut walked, mut n) = (0, 0);
    let mut late = BTreeSet::new();
    let mut routes = BTreeSet::new();
    for (method, pattern, _) in ROUTE_PERMISSION_MAP {
        // A machine bound to its certificate is the only caller of these; what
        // it is refused before is `network_decide_test`'s.
        let machine_only = CERTIFICATE_BOUND_MACHINE_ROUTES
            .iter()
            .any(|(m, p, _)| m == method && p == pattern);
        let named = [NODE_IN_THE_BODY, NO_BODY_AND_FOUND_FIRST]
            .iter()
            .any(|routes| routes.contains(&(*method, *pattern)));
        if !is_write(method) || machine_only || named {
            continue;
        }
        walked += 1;
        let verb = Method::from_bytes(method.as_bytes()).unwrap();
        for (who, token, tenant) in [
            ("tenant user", &w.user, w.tenant_id),
            ("organization user", &w.operator, w.scope_tenant_id),
        ] {
            for (what, content_type, body) in unreadable_bodies() {
                n += 1;
                let req = request(n, &verb, &w.concrete(pattern, tenant), token)
                    .insert_header(("Content-Type", content_type))
                    .set_payload(body)
                    .to_request();
                let status = test::call_service(&app, req).await.status().as_u16();
                if status != 403 {
                    routes.insert(format!("{method} {pattern}"));
                    late.insert(format!("{method} {pattern}: {status} ({who}, {what})"));
                }
            }
        }
    }
    assert!(walked > 100, "the walk covered only {walked} routes");
    assert!(
        late.is_empty(),
        "{} of {walked} routes answer an unpermitted caller about the body instead of the \
         permission. Take the body as `extractors::body::Deferred` and read it after the guards:\n\
         {late:#?}",
        routes.len()
    );
}

/// A credential that was good and is not: the session behind a user token, and
/// the client behind a machine token. Each is found out only after a round
/// trip, as in production; that is when a body extractor polled beside it gets
/// to answer first.
struct NoLongerGood;

impl SessionValidator for NoLongerGood {
    fn is_session_active<'a>(
        &'a self,
        _: Uuid,
        _: Uuid,
        _: Uuid,
    ) -> Pin<Box<dyn Future<Output = bool> + Send + 'a>> {
        Box::pin(async {
            tokio::task::yield_now().await;
            false
        })
    }
}

impl MachineAdmission for NoLongerGood {
    fn admit<'a>(
        &'a self,
        _: Uuid,
        _: TokenPrincipal<'a>,
    ) -> Pin<Box<dyn Future<Output = AxiamResult<()>> + Send + 'a>> {
        Box::pin(async {
            tokio::task::yield_now().await;
            Err(AxiamError::AuthenticationFailed {
                reason: "no longer good".into(),
            })
        })
    }
}

/// Operations that authenticate in the handler, by what the document names, and
/// not with an access token in an extractor.
const OWN_AUTHENTICATION: &[&str] = &[
    // RFC 7592: the registration access token, compared by the handler.
    "registration_access_token",
];

#[actix_web::test]
async fn a_credential_that_is_no_longer_good_is_refused_before_the_body_is_read() {
    let w = world().await;
    let session: Arc<dyn SessionValidator> = Arc::new(NoLongerGood);
    let machine: Arc<dyn MachineAdmission> = Arc::new(NoLongerGood);
    let app = test::init_service(
        app!(w, Arc::new(DenyAllAuthzChecker))
            .app_data(web::Data::new(session))
            .app_data(web::Data::new(machine)),
    )
    .await;
    let scopes = ["uma_protection".to_owned(), "ssf.manage".to_owned()];
    let client =
        issue_client_credentials_token("rs", w.tenant_id, w.org_id, &scopes, &w.auth).unwrap();

    let spec = serde_json::to_value(axiam_api_rest::openapi::api_doc()).unwrap();
    let (mut walked, mut n) = (0, 0);
    let mut late = BTreeSet::new();
    for (pattern, item) in spec["paths"].as_object().unwrap() {
        for (method, operation) in item.as_object().unwrap() {
            let method = method.to_uppercase();
            let schemes: Vec<&str> = operation["security"]
                .as_array()
                .into_iter()
                .flatten()
                .flat_map(|s| s.as_object().unwrap().keys().map(String::as_str))
                .collect();
            if !is_write(&method)
                || schemes.is_empty()
                || schemes.iter().all(|s| OWN_AUTHENTICATION.contains(s))
            {
                continue;
            }
            walked += 1;
            let verb = Method::from_bytes(method.as_bytes()).unwrap();
            let token = if pattern.starts_with("/uma2/") || pattern.starts_with("/ssf/") {
                &client
            } else {
                &w.user
            };
            for (what, content_type, body) in unreadable_bodies() {
                n += 1;
                let req = request(n, &verb, &w.concrete(pattern, w.tenant_id), token)
                    .insert_header(("Content-Type", content_type))
                    .set_payload(body)
                    .to_request();
                let status = test::call_service(&app, req).await.status().as_u16();
                if status != 401 {
                    late.insert(format!("{method} {pattern}: {status} ({what})"));
                }
            }
        }
    }
    assert!(walked > 130, "the walk covered only {walked} operations");
    assert!(
        late.is_empty(),
        "these operations answer about the body to a caller whose credential is no longer good:\n\
         {late:#?}"
    );
}

// ---------------------------------------------------------------------------
// Source
// ---------------------------------------------------------------------------

/// The handlers that read the body at once: there is no caller to refuse before
/// it, because the body carries the credential, the client or the link.
/// `(file, handlers)`.
const READS_AT_ONCE: &[(&str, &[&str])] = &[
    // Sign-in, and the first factor under a setup token.
    (
        "auth.rs",
        &[
            "login",
            "refresh",
            "setup_confirm_mfa",
            "setup_enroll_mfa",
            "verify_mfa",
        ],
    ),
    (
        "opaque.rs",
        &[
            "opaque_login_finish",
            "opaque_login_start",
            "opaque_register_start",
        ],
    ),
    (
        "webauthn.rs",
        &[
            "finish_authentication",
            "finish_discoverable_authentication",
            "setup_finish_registration",
            "setup_start_registration",
            "start_authentication",
            "start_discoverable_authentication",
        ],
    ),
    // The first administrator, by the setup token.
    ("bootstrap.rs", &["bootstrap"]),
    // Links sent by mail.
    ("account_lock_reports.rs", &["report_email_change"]),
    (
        "email_verification.rs",
        &["resend_verification", "verify_email"],
    ),
    ("password_reset.rs", &["confirm_reset", "request_reset"]),
    (
        "federation_link_offer.rs",
        &["decline_offer", "describe_offer"],
    ),
    // Sign-in with a provider.
    (
        "federation.rs",
        &[
            "oidc_callback_public",
            "oidc_start_public",
            "saml_acs_public",
            "saml_login_public",
        ],
    ),
    (
        "federation_login.rs",
        &[
            "oauth2_callback_public",
            "oauth2_start_public",
            "oidc_form_callback_public",
            "oidc_provider_form_callback_public",
            "saml_acs_form_public",
            "sso_handoff_public",
        ],
    ),
    // OAuth2 clients, who authenticate in the form. `userinfo_post` takes the
    // token of a form or of the header, and ignores a form it cannot read.
    // The answer to the sign-out question has no permission to check: the cookie
    // names the one session it ends, and the form proves the page was AXIAM's.
    ("ciba.rs", &["bc_authorize"]),
    (
        "oauth2.rs",
        &[
            "confirm_end_session_at_cookie_path",
            "device_authorization",
            "introspect",
            "pushed_authorization_request",
            "revoke",
            "token",
            "userinfo_post",
        ],
    ),
    // RFC 7591 and 7592. The handler compares the token of the header before it
    // parses these bytes; only their size is judged earlier.
    ("dcr.rs", &["register", "update_registration"]),
];

/// The extractors that read the body.
const EAGER: &[&str] = &["Json<", "Form<", "Bytes", "String", "Either<", "Multipart"];

/// The extractors that refuse a caller.
const AUTHENTICATES: &[&str] = &[
    ": AuthenticatedUser",
    ": AuthenticatedPrincipal",
    ": AuthenticatedServiceAccount",
    ": CertificateBoundServiceAccount",
    ": ConsoleSignIn",
    ": ProtectionApiToken",
    ": ScimPrincipal",
    ": SsfReceiverToken",
];

/// Handlers whose source reads the body ahead of a permission check, because the
/// check is for other callers. `(file, handler)`.
const CHECKS_OTHER_CALLERS: &[(&str, &str)] = &[
    // A check about another subject, which the body names.
    ("authz_check.rs", "check_access"),
    ("authz_check.rs", "batch_check_access"),
    // An export or erasure of another account, which the body names.
    ("gdpr.rs", "request_account_export"),
    ("gdpr.rs", "request_account_delete"),
    // Another account, which the path names: that branch reads no body. The one
    // for the caller's own account reads the current password.
    ("auth.rs", "reset_mfa"),
    ("mfa_methods.rs", "delete_mfa_method"),
];

/// `(file, function, parameters, body)` of every `pub async fn` in `dir`; those
/// of a test module are indented and do not match.
fn functions(dir: &Path) -> Vec<(String, String, String, String)> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|e| e != "rs") {
            continue;
        }
        let source = std::fs::read_to_string(&path).unwrap();
        let code: String = source
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .flat_map(|l| [l, "\n"])
            .collect();
        let file = path.file_name().unwrap().to_str().unwrap().to_owned();
        for found in code.split("\npub async fn ").skip(1) {
            let end = found.find("\n}").unwrap_or(found.len());
            let found = &found[..end];
            let name: String = found
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            let (parameters, body) = found.split_once(" {\n").unwrap_or((found, ""));
            out.push((file.clone(), name, parameters.to_owned(), body.to_owned()));
        }
    }
    out
}

#[actix_web::test]
async fn a_handler_that_can_refuse_its_caller_defers_the_body() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut functions_seen = functions(&crates.join("axiam-api-rest/src/handlers"));
    functions_seen.extend(functions(&crates.join("axiam-scim/src")));

    let mut at_once = BTreeSet::new();
    let mut deferred = 0;
    for (file, name, parameters, body) in &functions_seen {
        let handler = (file.as_str(), name.as_str());
        let reads_at_once = parameters
            .split(['\n', ',', '('])
            .filter_map(|p| p.trim().split_once(": "))
            .any(|(_, ty)| {
                let ty = ty.strip_prefix("Option<").unwrap_or(ty);
                let ty = ty.strip_prefix("web::").unwrap_or(ty);
                EAGER.iter().any(|e| ty.starts_with(e))
            });
        if reads_at_once {
            assert!(
                !AUTHENTICATES.iter().any(|e| parameters.contains(e)),
                "{file}: `{name}` authenticates its caller and reads the body at once: take the \
                 body as `extractors::body::Deferred`"
            );
            at_once.insert(handler);
        }
        if parameters.contains("Deferred") {
            deferred += 1;
            let read = body.find("read_or_return!(").or_else(|| body.find(".read"));
            let guard = body.find("RequirePermission::new");
            if let (Some(read), Some(guard)) = (read, guard) {
                assert!(
                    guard < read || CHECKS_OTHER_CALLERS.contains(&handler),
                    "{file}: `{name}` reads the body ahead of its permission check"
                );
            }
        }
    }
    assert!(
        deferred > 100,
        "the scan found only {deferred} deferred bodies"
    );
    let named: BTreeSet<_> = READS_AT_ONCE
        .iter()
        .flat_map(|(file, names)| names.iter().map(move |name| (*file, *name)))
        .collect();
    assert_eq!(
        at_once, named,
        "left: handlers with an extractor that reads the body at once; right: the public ones \
         named here. A handler that authenticates its caller takes `extractors::body::Deferred`"
    );
}

// ---------------------------------------------------------------------------
// Bodies nobody reads, over a real connection
// ---------------------------------------------------------------------------

/// Refuses everything after a wait, as the engine does: actix calls the handler
/// when it has the head, and by the time of the answer a body that was sent with
/// it has arrived.
struct DenyLater;

impl AuthzChecker for DenyLater {
    fn check_access<'a>(
        &'a self,
        request: &'a AccessRequest,
    ) -> Pin<Box<dyn Future<Output = AxiamResult<AccessDecision>> + Send + 'a>> {
        Box::pin(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            DenyAllAuthzChecker.check_access(request).await
        })
    }
}

/// Serve the application on a loopback port, HTTP/1.1 and HTTP/2 (`h2c`).
fn serve(
    w: Arc<World>,
    authz: Arc<dyn AuthzChecker>,
    deadline: Option<Duration>,
) -> (std::net::SocketAddr, ServerHandle) {
    let server =
        HttpServer::new(move || app!(w, authz.clone()).wrap(RequestDeadline::new(deadline)))
            .workers(1)
            .bind(("127.0.0.1", 0))
            .unwrap();
    let addr = server.addrs()[0];
    let server = server.run();
    let handle = server.handle();
    actix_web::rt::spawn(server);
    (addr, handle)
}

/// The head of `POST /api/v1/groups` with `framing`, to write to a socket.
fn head(token: &str, framing: &str) -> String {
    format!(
        "POST /api/v1/groups HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\n\
         Content-Type: application/json\r\n{framing}\r\n\r\n"
    )
}

/// One response off `stream`: its head in lower case, its body consumed.
async fn response(stream: &mut TcpStream) -> String {
    let read = async {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(stream.read_u8().await.expect("the answer arrives"));
        }
        let head = String::from_utf8(head).unwrap().to_ascii_lowercase();
        let length = head
            .lines()
            .find_map(|l| l.strip_prefix("content-length: "))
            .expect("a sized answer")
            .parse()
            .unwrap();
        let mut body = vec![0; length];
        stream.read_exact(&mut body).await.unwrap();
        head
    };
    tokio::time::timeout(Duration::from_secs(10), read)
        .await
        .expect("the answer does not wait for the rest of the body")
}

#[actix_web::test]
async fn a_refusal_is_delivered_whatever_the_caller_is_still_sending() {
    let w = Arc::new(world().await);
    let token = w.user.clone();
    let (addr, server) = serve(w.clone(), Arc::new(DenyLater), None);
    let ok_403 = |head: &str| assert!(head.starts_with("http/1.1 403 "), "{head}");

    // HTTP/1.1, the body arrived whole or is chunked: it is skipped, and the
    // next request on the connection is read from the right byte.
    let mut stream = TcpStream::connect(addr).await.unwrap();
    for (framing, body) in [
        ("Content-Length: 9", "{\"name\": "),
        (
            "Transfer-Encoding: chunked",
            "9\r\n{\"name\": \r\n0\r\n\r\n",
        ),
        ("Content-Length: 2", "{}"),
    ] {
        let request = format!("{}{body}", head(&token, framing));
        stream.write_all(request.as_bytes()).await.unwrap();
        let answer = response(&mut stream).await;
        ok_403(&answer);
        assert!(!answer.contains("connection: close"), "{framing}: {answer}");
    }

    // The body is still on its way: the answer does not wait for it, and says
    // that the connection ends.
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let request = format!("{}{{\"name", head(&token, "Content-Length: 3000000"));
    stream.write_all(request.as_bytes()).await.unwrap();
    let answer = response(&mut stream).await;
    ok_403(&answer);
    assert!(answer.contains("connection: close"), "{answer}");

    // A client that sends all of a large body before it reads, on both
    // protocols, and then uses its pool again.
    for http2 in [false, true] {
        let client = reqwest::Client::builder().no_proxy();
        let client = if http2 {
            client.http2_prior_knowledge()
        } else {
            client.http1_only()
        };
        let client = client.build().unwrap();
        for _ in 0..3 {
            let answer = client
                .post(format!("http://{addr}/api/v1/groups"))
                .bearer_auth(&token)
                .header("Content-Type", "application/json")
                .body(vec![b' '; 3 << 20])
                .timeout(Duration::from_secs(20))
                .send()
                .await
                .expect("the refusal is delivered");
            assert_eq!(answer.status().as_u16(), 403);
            assert_eq!(answer.version() == reqwest::Version::HTTP_2, http2);
            let answer: serde_json::Value = answer.json().await.unwrap();
            assert_eq!(answer["error"], "authorization_denied");
        }
    }
    server.stop(false).await;

    // Reading the body counts against the request deadline still.
    let deadline = Some(Duration::from_millis(500));
    let (addr, server) = serve(w, Arc::new(AllowAllAuthzChecker), deadline);
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let request = format!("{}{{\"name", head(&token, "Content-Length: 100"));
    stream.write_all(request.as_bytes()).await.unwrap();
    let answer = response(&mut stream).await;
    assert!(answer.starts_with("http/1.1 503 "), "{answer}");
    server.stop(false).await;
}
