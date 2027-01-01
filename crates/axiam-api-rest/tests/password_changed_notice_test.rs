//! PWD-NOTICE — the owner of an account is mailed when its password changes.
//!
//! The doors of this crate, the cases that send nothing, what the mail says,
//! and the list of everything that writes a password. The writes of the
//! account-lock report are in `email_change_report_test.rs`, a change that
//! carries an OPAQUE record in `opaque_login_test.rs`, and SCIM's in
//! `axiam-scim/tests/scim_email_change_test.rs`.

#[macro_use]
#[path = "support/link_world.rs"]
mod link_world;
use link_world::*;

use axiam_core::models::user::User;

const OWNER: &str = "by the account's owner, while signed in";
const MAILED_LINK: &str = "through a link sent by email, such as a password reset link";

/// A mail queue that is down.
#[derive(Clone)]
struct Down;

impl MailPublisher for Down {
    async fn publish(&self, _msg: OutboundMailMessage) -> AxiamResult<()> {
        Err(axiam_core::error::AxiamError::Internal("queue down".into()))
    }
}

/// A mail queue that never answers.
#[derive(Clone)]
struct Stuck;

impl MailPublisher for Stuck {
    async fn publish(&self, _msg: OutboundMailMessage) -> AxiamResult<()> {
        std::future::pending().await
    }
}

async fn stored(w: &World, user_id: Uuid) -> User {
    SurrealUserRepository::new(w.db.clone())
        .get_by_id(w.tenant_id, user_id)
        .await
        .unwrap()
}

/// `POST /auth/password/change` for `user_id`, from `current`.
fn change(w: &World, user_id: Uuid, current: &str) -> actix_http::Request {
    req(
        "POST",
        "/api/v1/auth/password/change",
        &w.token(user_id, w.tenant_id),
        "",
        Some(json!({ "current_password": current, "new_password": first_password() })),
    )
}

fn notices(w: &World) -> Vec<OutboundMailMessage> {
    w.mail.of_type("password_changed")
}

#[actix_rt::test]
async fn a_change_by_the_owner_is_mailed_once() {
    let w = world().await;
    let app = app!(w);
    let user_id = w.user(w.tenant_id, "alice", None).await;
    w.verify_email(user_id).await;

    let (status, body, _) = call(&app, change(&w, user_id, fixture_password())).await;
    assert_eq!(status, 204, "{body}");

    let sent = notices(&w);
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].to_address, "alice@example.com");
    assert_eq!((sent[0].tenant_id, sent[0].org_id), (w.tenant_id, w.org_id));
    assert_eq!(sent[0].user_id, user_id);
    let context = &sent[0].template_context;
    assert_eq!(context["changed_by"], OWNER);
    assert_eq!(context["linked_providers"], "none");
    let at = context["changed_at"].as_str().unwrap();
    assert!(
        chrono::NaiveDateTime::parse_from_str(at, "%Y-%m-%d %H:%M:%S UTC").is_ok(),
        "{at}"
    );
    // Nothing else: no password, token, link or address of the caller.
    assert_eq!(context.as_object().unwrap().len(), 3, "{context}");
}

#[actix_rt::test]
async fn a_reset_is_mailed_once_and_a_refused_one_not_at_all() {
    let w = world().await;
    let app = app!(w);
    let user_id = w.user(w.tenant_id, "alice", None).await;
    w.verify_email(user_id).await;

    let confirm = |token: Value| {
        req(
            "POST",
            "/api/v1/auth/reset/confirm",
            "",
            "",
            Some(json!({
                "tenant_id": w.tenant_id, "token": token, "new_password": axiam_test_support::other_password(),
            })),
        )
    };
    let (status, ..) = call(&app, confirm(json!(Uuid::new_v4().to_string()))).await;
    assert_ne!(status, 200);
    assert!(notices(&w).is_empty(), "an invalid link changes nothing");

    w.reset_password(&app, "alice@example.com", first_password())
        .await;
    let sent = notices(&w);
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].to_address, "alice@example.com");
    assert_eq!(sent[0].user_id, user_id);
    assert_eq!(sent[0].template_context["changed_by"], MAILED_LINK);

    // The spent link.
    let spent = w.mail.of_type("password_reset")[0].template_context["token"].clone();
    let (status, ..) = call(&app, confirm(spent)).await;
    assert_ne!(status, 200);
    assert_eq!(notices(&w).len(), 1);
}

/// The first password of an account a provider created: the mail names the
/// providers that remain a way in, each once, as the operator wrote them.
#[actix_rt::test]
async fn a_first_password_names_the_linked_providers() {
    let w = world().await;
    let app = app!(w);
    let idp = Idp::start().await;
    let admin = w.token(w.user(w.tenant_id, "admin", None).await, w.tenant_id);
    let hub = create_oauth2_provider(&app, &admin, &idp, "Hub").await;
    let lab = create_oauth2_provider(&app, &admin, &idp, "Lab").await;
    // Any text may be a display name; it is escaped where the mail is built.
    w.db.query("UPDATE type::record('federation_config', $id) SET provider = '<b>Lab</b>'")
        .bind(("id", lab.clone()))
        .await
        .unwrap()
        .check()
        .unwrap();
    let user_id = w.federated_user("octo").await;
    w.verify_email(user_id).await;
    w.add_link(user_id, &hub, "octo-1").await;
    w.add_link(user_id, &hub, "octo-2").await;
    w.add_link(user_id, &lab, "octo-3").await;

    w.reset_password(&app, "octo@example.com", first_password())
        .await;
    let sent = notices(&w);
    assert_eq!(sent.len(), 1);
    let names = sent[0].template_context["linked_providers"]
        .as_str()
        .unwrap();
    let mut names: Vec<&str> = names.split(", ").collect();
    names.sort_unstable();
    assert_eq!(names, ["<b>Lab</b>", "Hub"]);
}

/// A provider the organization shares belongs to another tenant than the
/// account and is named all the same.
#[actix_rt::test]
async fn a_provider_of_the_organization_is_named() {
    let w = world().await;
    let app = app!(w);
    let idp = Idp::start().await;
    let shared = SurrealTenantRepository::new(w.db.clone())
        .create(CreateTenant {
            organization_id: w.org_id,
            kind: TenantKind::Organization,
            name: "Shared".into(),
            slug: "shared-scope".into(),
            metadata: None,
        })
        .await
        .unwrap()
        .id;
    let admin = w.token(w.user(shared, "root", None).await, shared);
    let hub = create_oauth2_provider(&app, &admin, &idp, "Hub").await;
    let user_id = w.user(w.tenant_id, "alice", None).await;
    w.verify_email(user_id).await;
    w.add_link(user_id, &hub, "alice-1").await;

    let (status, body, _) = call(&app, change(&w, user_id, fixture_password())).await;
    assert_eq!(status, 204, "{body}");
    assert_eq!(notices(&w)[0].template_context["linked_providers"], "Hub");
}

#[actix_rt::test]
async fn nothing_is_mailed_for_a_refused_change_or_an_address_nobody_verified() {
    let w = world().await;
    let app = directory_app!(w);

    // Created, never verified.
    let user_id = w.user(w.tenant_id, "alice", None).await;
    let (status, ..) = call(&app, change(&w, user_id, fixture_password())).await;
    assert_eq!(status, 204);

    // The address a provider sign-in makes up.
    let made_up = w.user(w.tenant_id, "octo", None).await;
    w.db.query("UPDATE type::record('user', $id) SET email = 'octo.1@federated.local'")
        .bind(("id", made_up.to_string()))
        .await
        .unwrap()
        .check()
        .unwrap();
    w.verify_email(made_up).await;
    let (status, ..) = call(&app, change(&w, made_up, fixture_password())).await;
    assert_eq!(status, 204);

    // A wrong current password.
    let bob = w.user(w.tenant_id, "bob", None).await;
    w.verify_email(bob).await;
    let (status, ..) = call(&app, change(&w, bob, &axiam_test_support::other_password())).await;
    assert_eq!(status, 401);

    // A directory account has no password here to change.
    let dora = w.directory_user("dora").await;
    w.verify_email(dora).await;
    let (status, ..) = call(&app, change(&w, dora, fixture_password())).await;
    assert_ne!(status, 204);

    assert!(notices(&w).is_empty());
}

/// Creating an account writes a password, and signing in may store the same
/// one in the current form: neither is a change.
#[actix_rt::test]
async fn nothing_is_mailed_for_a_new_account_or_a_rewritten_hash() {
    let mut w = world().await;
    let old_pepper = Uuid::new_v4().to_string();
    w.auth.pepper = Some(Uuid::new_v4().to_string().into());
    w.auth.pepper_previous = Some(old_pepper.clone().into());
    let app = app!(w);
    let admin = w.token(w.user(w.tenant_id, "admin", None).await, w.tenant_id);

    let (status, created, _) = call(
        &app,
        req(
            "POST",
            "/api/v1/users",
            &admin,
            "",
            Some(json!({
                "username": "carol", "email": "carol@example.com", "password": first_password(),
            })),
        ),
    )
    .await;
    assert_eq!(status, 201, "{created}");

    let user_id = w.user(w.tenant_id, "alice", None).await;
    let by_old =
        axiam_auth::password::hash_password(fixture_password(), Some(&old_pepper)).unwrap();
    SurrealUserRepository::new(w.db.clone())
        .update(
            w.tenant_id,
            user_id,
            UpdateUser {
                password_hash: Some(by_old.clone()),
                email_verified_at: Some(Some(chrono::Utc::now())),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let r = req(
        "POST",
        "/api/v1/auth/login",
        "",
        "",
        Some(json!({
            "tenant_id": w.tenant_id, "org_id": w.org_id,
            "username_or_email": "alice", "password": fixture_password(),
        })),
    );
    let (status, body, _) = call(&app, r).await;
    assert_eq!(status, 200, "{body}");
    let rewritten = stored(&w, user_id).await.password_hash;
    assert!(rewritten != by_old, "the sign-in rewrote the hash");

    assert!(notices(&w).is_empty());
}

/// A mail queue that is down, or never answers, neither undoes nor refuses the
/// change.
#[actix_rt::test]
async fn the_change_stands_without_the_mail() {
    let w = world().await;
    let customize: [fn(&mut AppState<TestDb>); 2] = [
        |s| s.mail.mail_outbound_publisher = Arc::new(Down),
        |s| s.mail.mail_outbound_publisher = Arc::new(Stuck),
    ];
    for (n, customize) in customize.into_iter().enumerate() {
        let app = app!(
            w,
            Arc::new(AllowAllAuthzChecker) as Arc<dyn AuthzChecker>,
            customize
        );
        let user_id = w.user(w.tenant_id, &format!("user-{n}"), None).await;
        w.verify_email(user_id).await;
        let before = stored(&w, user_id).await.password_hash;
        let (status, body, _) = call(&app, change(&w, user_id, fixture_password())).await;
        assert_eq!(status, 204, "{body}");
        assert!(stored(&w, user_id).await.password_hash != before, "{n}");
    }
}

/// An administrator's request that sends the link verifying an address waits a
/// few seconds for a mail queue that never answers, and is answered.
#[actix_rt::test]
async fn an_administrators_request_waits_for_no_mail_queue() {
    let w = world().await;
    let app = app!(
        w,
        Arc::new(AllowAllAuthzChecker) as Arc<dyn AuthzChecker>,
        |s: &mut AppState<TestDb>| s.mail.mail_outbound_publisher = Arc::new(Stuck)
    );
    let admin = w.user(w.tenant_id, "admin", None).await;
    let token = w.token(admin, w.tenant_id);
    let mut path = "/api/v1/users".to_owned();
    for (method, body, status) in [
        (
            "POST",
            json!({ "username": "new", "email": "new@example.com", "password": first_password() }),
            201,
        ),
        ("PUT", json!({ "email": "other@example.com" }), 200),
    ] {
        let request = call(&app, req(method, &path, &token, "", Some(body)));
        let (answered, body, _) = tokio::time::timeout(std::time::Duration::from_secs(20), request)
            .await
            .expect("answered without the queue");
        assert_eq!(answered, status, "{body}");
        path = format!("/api/v1/users/{}", body["id"].as_str().unwrap());
    }
}

// ---------------------------------------------------------------------------
// Everything that writes a password
// ---------------------------------------------------------------------------

/// Every production line that writes a password hash or an OPAQUE record, per
/// file: the number of such lines, the number of notices the file sends, and
/// why. A new writer fails this test until it is decided whether it mails.
const WRITERS: &[(&str, usize, usize, &str)] = &[
    // Mails.
    (
        "axiam-api-rest/src/handlers/account_lock_reports.rs",
        2,
        2,
        "the lock and the unlock",
    ),
    (
        "axiam-scim/src/users.rs",
        3,
        1,
        "PATCH; the other lines read the same field",
    ),
    // Mails at its caller in axiam-api-rest.
    (
        "axiam-auth/src/service.rs",
        2,
        0,
        "self-service change: handlers/auth.rs mails",
    ),
    (
        "axiam-auth/src/password_reset.rs",
        2,
        0,
        "reset: handlers/password_reset.rs mails",
    ),
    // Does not mail.
    (
        "axiam-auth/src/password.rs",
        1,
        0,
        "the same password in the current form",
    ),
    (
        "axiam-api-rest/src/handlers/bootstrap.rs",
        3,
        0,
        "creates the first administrator",
    ),
    (
        "axiam-api-rest/src/handlers/opaque_enrollment.rs",
        1,
        0,
        "record of an account just created",
    ),
    (
        "axiam-core/src/redaction_tests.rs",
        1,
        0,
        "a test: what `Debug` prints of the field",
    ),
    // The repositories the writers above go through.
    (
        "axiam-db/src/repository/user.rs",
        0,
        0,
        "create, update, upgrade, directory accounts",
    ),
    (
        "axiam-db/src/repository/password_history.rs",
        0,
        0,
        "the history, not the password",
    ),
    (
        "axiam-db/src/repository/opaque_credential.rs",
        0,
        0,
        "the record of the callers above",
    ),
];

/// The callers that mail for a write in another crate.
const MAILS_FOR_A_SERVICE: &[&str] = &[
    "axiam-api-rest/src/handlers/auth.rs",
    "axiam-api-rest/src/handlers/password_reset.rs",
];

fn sources(dir: &std::path::Path, found: &mut Vec<std::path::PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            sources(&path, found);
        } else if path.extension().is_some_and(|e| e == "rs") && !path.ends_with("tests.rs") {
            found.push(path);
        }
    }
}

fn writes_a_password(line: &str) -> bool {
    let line = line.trim();
    !line.starts_with("//")
        && (line == "password_hash,"
            || [
                "password_hash: Some(",
                "password_hash = Some(",
                "password_hash = $",
                "password_hash = match",
                "password_hash = ''",
                "opaque_record: opaque",
                ".upgrade_password_hash(",
                "CREATE type::record('opaque_credential'",
                ".upsert(CreateOpaqueCredential",
            ]
            .iter()
            .any(|w| line.contains(w)))
}

#[actix_rt::test]
async fn every_writer_of_a_password_is_known() {
    let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap();
    let mut files = Vec::new();
    for entry in std::fs::read_dir(crates).unwrap() {
        let src = entry.unwrap().path().join("src");
        if src.is_dir() {
            sources(&src, &mut files);
        }
    }
    let mut seen = Vec::new();
    for file in files {
        let name = file.strip_prefix(crates).unwrap().to_str().unwrap();
        let text = std::fs::read_to_string(&file).unwrap();
        let text = text.split("\n#[cfg(test)]\nmod ").next().unwrap();
        let writes = text.lines().filter(|l| writes_a_password(l)).count();
        let mails = text.matches("mail_password_changed(").count();
        match WRITERS.iter().find(|w| w.0 == name) {
            Some((_, _, _, _)) if name.starts_with("axiam-db/") => assert!(writes > 0, "{name}"),
            Some((_, w, m, why)) => assert_eq!((writes, mails), (*w, *m), "{name}: {why}"),
            None if MAILS_FOR_A_SERVICE.contains(&name) => {
                assert_eq!((writes, mails), (0, 1), "{name}");
            }
            None if name == "axiam-api-rest/src/handlers/password_notice.rs" => {}
            None => assert_eq!(
                (writes, mails),
                (0, 0),
                "{name} writes a password: decide whether its owner is mailed, and add it here"
            ),
        }
        seen.push(name.to_owned());
    }
    for (name, ..) in WRITERS {
        assert!(seen.iter().any(|s| s == name), "{name} is gone");
    }
}
