//! An address the directory changed, from the sync run to the person who is told
//! (SCIM-NOTICE): the sync job, the sink the server binds to it, the notice, the
//! link in it and the account's sign-in, over the in-process TLS directory of
//! `axiam-directory`'s tests.

#[path = "../../axiam-directory/tests/support/mod.rs"]
mod support;

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use actix_web::{App, test, web};
use axiam_api_rest::authz::{AllowAllAuthzChecker, AuthzChecker};
use axiam_api_rest::directory_address_notice::DirectoryAddressNotices;
use axiam_api_rest::network_gate::NetworkWriteTasks;
use axiam_api_rest::state::AppState;
use axiam_api_rest::{RateLimitConfig, register_api_v1_routes};
use axiam_auth::config::AuthConfig;
use axiam_auth::service::RepositoryDirectoryAuditSink;
use axiam_auth::token::{AUD_USER, issue_access_token};
use axiam_core::error::AxiamResult;
use axiam_core::models::directory::{DirectoryKind, NewDirectoryConfig};
use axiam_core::models::mail::{MailType, OutboundMailMessage};
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::tenant::{CreateTenant, TenantKind};
use axiam_core::models::user::{CreateDirectoryAccount, UpdateUser, User, UserStatus};
use axiam_core::repository::{
    DirectoryConfigRepository, DirectorySyncStateRepository, MailPublisher, OrganizationRepository,
    TenantRepository, UserRepository,
};
use axiam_db::{
    SurrealAuditLogRepository, SurrealDirectoryConfigRepository,
    SurrealDirectorySyncStateRepository, SurrealGroupRepository, SurrealOrganizationRepository,
    SurrealRefreshTokenRepository, SurrealSessionRepository, SurrealTenantRepository,
    SurrealUserRepository, run_migrations,
};
use axiam_directory::{
    ClientLimits, DirectorySync, RepositoryDirectoryAuthenticator, RepositoryGroupMapper,
};
use axiam_server::cleanup::DirectorySyncJob;
use chrono::Utc;
use secrecy::zeroize::Zeroizing;
use serde_json::{Value, json};
use support::{BASE_DN, Entry, SERVICE_DN, Script, TestServer, alice_password, service_secret};
use surrealdb::Surreal;
use surrealdb::engine::local::{Db, Mem};
use uuid::Uuid;

const OLD: &str = "alice@example.com";
const NEW: &str = "alice.new@example.com";
const ENTRY: &str = "00000000-0000-4000-8000-00000000a11c";

/// The mail queue: records what is published, or never answers.
#[derive(Clone, Default)]
struct RecordingMail {
    sent: Arc<Mutex<Vec<OutboundMailMessage>>>,
    stuck: bool,
    /// How long a publish takes.
    delay: Duration,
}

impl MailPublisher for RecordingMail {
    async fn publish(&self, msg: OutboundMailMessage) -> AxiamResult<()> {
        if self.stuck {
            std::future::pending::<()>().await;
        }
        tokio::time::sleep(self.delay).await;
        self.sent.lock().unwrap().push(msg);
        Ok(())
    }
}

struct World {
    db: Surreal<Db>,
    org_id: Uuid,
    tenant_id: Uuid,
    alice: Uuid,
    mail: RecordingMail,
    state: AppState<Db>,
    /// The job of two replicas.
    jobs: [DirectorySyncJob<Db>; 2],
    _directory: TestServer,
}

fn random_key() -> [u8; 32] {
    let halves = [Uuid::new_v4(), Uuid::new_v4()];
    std::array::from_fn(|i| halves[i / 16].as_bytes()[i % 16])
}

fn auth_config() -> AuthConfig {
    AuthConfig {
        jwt_private_key_pem: concat!(
            "-----BEGIN PRIVATE KEY-----\n",
            "MC4CAQAwBQYDK2VwBCIEINvQFIZqeI5OX7TDEFKcYhLxO5R75FOv/nC4+o+HHPfM\n",
            "-----END PRIVATE KEY-----"
        )
        .into(),
        jwt_public_key_pem: concat!(
            "-----BEGIN PUBLIC KEY-----\n",
            "MCowBQYDK2VwAyEAcweT2rPwpUxadO56wIhW1XBoMF63aWOE2UMAVsRudhs=\n",
            "-----END PUBLIC KEY-----"
        )
        .into(),
        jwt_issuer: "axiam-test".into(),
        oauth2_issuer_url: "https://id.example.com".into(),
        ..AuthConfig::default()
    }
}

/// `alice`, verified at [`OLD`], whose directory entry says [`NEW`].
async fn world(mail: RecordingMail) -> World {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    run_migrations(&db).await.unwrap();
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
            name: "Tenant".into(),
            slug: "tenant".into(),
            metadata: None,
        })
        .await
        .unwrap()
        .id;
    let users = SurrealUserRepository::new(db.clone());
    let account = async |name: &str, email: &str, external_id: &str| {
        let id = Uuid::new_v4();
        users
            .create_directory_account(CreateDirectoryAccount {
                id,
                tenant_id,
                username: name.into(),
                email: email.into(),
                external_id: external_id.into(),
                metadata: json!({ "oidc": { "name": format!("Test {name}") } }),
            })
            .await
            .unwrap();
        let verified = UpdateUser {
            email_verified_at: Some(Some(Utc::now())),
            ..UpdateUser::default()
        };
        users.update(tenant_id, id, verified).await.unwrap();
        id
    };
    let alice = account("alice", OLD, ENTRY).await;

    let directory = TestServer::start(Script {
        entries: vec![Entry::person("alice", &alice_password(), ENTRY).with_values("mail", &[NEW])],
        enforce_sizelimit: true,
        ..Script::default()
    })
    .await;
    let kind = DirectoryKind::OpenLdap;
    let configs = SurrealDirectoryConfigRepository::new(db.clone(), Some(random_key().into()));
    configs
        .create(NewDirectoryConfig {
            tenant_id,
            enabled: true,
            kind,
            url: format!("ldaps://localhost:{}", directory.port()),
            start_tls: false,
            bind_dn: SERVICE_DN.into(),
            bind_secret: Some(Zeroizing::new(service_secret())),
            base_dn: BASE_DN.into(),
            user_filter: "(uid={username})".into(),
            user_attribute_map: kind.default_user_attribute_map(),
            group_base_dn: None,
            group_filter: None,
            group_member_attribute: kind.default_group_member_attribute().into(),
            group_nesting_depth: 5,
            group_mappings: vec![],
            sync_interval_secs: 3600,
            link_deletion_grace_days: 7,
            jit_provisioning: false,
            trust_anchors_pem: vec![directory.ca.pem.clone()],
        })
        .await
        .unwrap();
    let authenticator = Arc::new(RepositoryDirectoryAuthenticator::with_client(
        configs.clone(),
        Arc::new(support::loopback_client(ClientLimits::default())),
    ));

    let mut state = AppState::for_test(db.clone(), auth_config());
    // As `boot`: tracked on the server's runtime, so a stop can wait.
    state.network_writes = NetworkWriteTasks::on(tokio::runtime::Handle::current());
    state.mail.mail_outbound_publisher = Arc::new(mail.clone());
    state.auth_service = state
        .auth_service
        .clone()
        .with_directory_authenticator(authenticator.clone());

    // As `boot` composes it.
    let job = || {
        DirectorySync::new(
            configs.clone(),
            authenticator.clone(),
            users.clone(),
            SurrealSessionRepository::new(db.clone()),
            SurrealRefreshTokenRepository::new(db.clone()),
            SurrealDirectorySyncStateRepository::new(db.clone()),
            Arc::new(RepositoryGroupMapper::new(
                authenticator.clone(),
                SurrealGroupRepository::new(db.clone()),
            )) as _,
            Arc::new(RepositoryDirectoryAuditSink(
                SurrealAuditLogRepository::new(db.clone()),
            )) as _,
        )
        .with_address_sink(Arc::new(DirectoryAddressNotices::new(state.clone())))
    };
    let jobs = [job(), job()];
    World {
        org_id,
        tenant_id,
        alice,
        mail,
        state,
        jobs,
        _directory: directory,
        db,
    }
}

impl World {
    async fn user(&self) -> User {
        SurrealUserRepository::new(self.db.clone())
            .get_by_id(self.tenant_id, self.alice)
            .await
            .unwrap()
    }

    /// One full run, which must succeed, after which `told` address changes
    /// have been mailed in all.
    async fn sync(&self, told: usize) {
        let states = SurrealDirectorySyncStateRepository::new(self.db.clone());
        if let Some(mut state) = states.get(self.tenant_id).await.unwrap() {
            state.last_attempt_at = Some(Utc::now() - chrono::Duration::hours(2));
            state.full_required = true;
            states.save(&state).await.unwrap();
        }
        let summary = self.jobs[0].run_due().await.unwrap();
        assert!(summary.failures.is_empty());
        assert_eq!(summary.reports.len(), 1);
        self.assert_told(told).await;
    }

    /// Each of `told` changes caused one notice and one verification mail. They
    /// are sent beside the run, so wait for them, and then for one too many.
    async fn assert_told(&self, told: usize) {
        let all = || {
            [MailType::EmailChangeNotice, MailType::EmailVerification]
                .map(|mail_type| self.mails(mail_type).len())
        };
        for _ in 0..500 {
            if all().iter().all(|sent| *sent >= told) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(all(), [told, told]);
    }

    fn mails(&self, mail_type: MailType) -> Vec<OutboundMailMessage> {
        let mut sent = self.mail.sent.lock().unwrap().clone();
        sent.retain(|m| m.mail_type == mail_type);
        sent
    }

    async fn call(&self, uri: &str, bearer: Option<&str>, body: Option<Value>) -> (u16, Value) {
        let app = test::init_service(
            App::new()
                .app_data(web::Data::new(auth_config()))
                .app_data(web::Data::new(self.state.clone()))
                .app_data(web::Data::new(
                    Arc::new(AllowAllAuthzChecker) as Arc<dyn AuthzChecker>
                ))
                .configure(|cfg| {
                    register_api_v1_routes::<Db>(cfg, &RateLimitConfig::default());
                }),
        )
        .await;
        let mut req = match body {
            Some(body) => test::TestRequest::post().set_json(body),
            None => test::TestRequest::get(),
        }
        .uri(uri)
        .peer_addr("203.0.113.9:5000".parse::<SocketAddr>().unwrap());
        if let Some(token) = bearer {
            req = req.insert_header(("Authorization", format!("Bearer {token}")));
        }
        let resp = test::call_service(&app, req.to_request()).await;
        let status = resp.status().as_u16();
        let body = test::read_body(resp).await;
        (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
    }

    /// Whether alice's directory password signs her in.
    async fn signs_in(&self) -> bool {
        let body = json!({
            "org_id": self.org_id,
            "tenant_id": self.tenant_id,
            "username_or_email": "alice",
            "password": alice_password(),
        });
        self.call("/api/v1/auth/login", None, Some(body)).await.0 == 200
    }

    /// Follow the link of the newest notice, as its page does.
    async fn report(&self) {
        let notices = self.mails(MailType::EmailChangeNotice);
        let link = notices.last().expect("a notice").template_context["action_url"]
            .as_str()
            .unwrap()
            .to_owned();
        let part = |name: &str| {
            let rest = link.split(&format!("{name}=")).nth(1).unwrap();
            rest.split(['&', '#']).next().unwrap().to_owned()
        };
        let body = json!({
            "tenant_id": part("tenant_id"),
            "change_id": part("change_id"),
            "token": part("token"),
        });
        let uri = "/api/v1/auth/email-change/report";
        assert_eq!(self.call(uri, None, Some(body)).await.0, 200);
    }

    async fn unlock(&self, outcome: &str) {
        let reviewer = issue_access_token(
            Uuid::new_v4(),
            self.tenant_id,
            self.org_id,
            &[],
            &auth_config(),
            Uuid::new_v4().to_string(),
            AUD_USER,
        )
        .unwrap();
        let open = "/api/v1/account-lock-reports?status=open";
        let (status, reports) = self.call(open, Some(&reviewer), None).await;
        assert_eq!(status, 200, "{reports}");
        let id = reports["items"][0]["id"].as_str().unwrap();
        let uri = format!("/api/v1/account-lock-reports/{id}/unlock");
        let body = json!({ "outcome": outcome });
        let (status, body) = self.call(&uri, Some(&reviewer), Some(body)).await;
        assert_eq!(status, 200, "{body}");
    }
}

#[actix_rt::test]
async fn both_addresses_are_told_and_the_person_still_signs_in() {
    let w = world(RecordingMail::default()).await;
    assert!(w.signs_in().await);
    w.sync(1).await;

    let user = w.user().await;
    assert_eq!(user.email, NEW);
    assert!(user.email_verified_at.is_none());
    let notices = w.mails(MailType::EmailChangeNotice);
    assert_eq!(notices[0].to_address, OLD);
    assert_eq!(notices[0].org_id, w.org_id);
    assert_eq!(notices[0].template_context["new_email"], NEW);
    let verifications = w.mails(MailType::EmailVerification);
    assert_eq!(verifications[0].to_address, NEW);
    assert!(w.signs_in().await, "nobody is locked out by the change");

    // The audit row names the job, not a person, and no address.
    let mut rows =
        w.db.query(
            "SELECT actor_id, actor_type, metadata FROM audit_log \
             WHERE action = 'account.email_change_notice_sent'",
        )
        .await
        .unwrap();
    let rows: Vec<Value> = rows.take(0).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["actor_id"], Uuid::nil().to_string());
    assert_eq!(rows[0]["actor_type"], "System");
    assert_eq!(rows[0]["metadata"]["source"], "directory_sync");
    assert!(!rows[0].to_string().contains("example.com"));

    // Nothing changed since.
    w.sync(1).await;
}

/// Two replicas run the job at the same moment.
#[actix_rt::test]
async fn two_replicas_tell_a_change_once() {
    let w = world(RecordingMail::default()).await;
    let (one, two) = tokio::join!(w.jobs[0].run_due(), w.jobs[1].run_due());
    assert_eq!(one.unwrap().reports.len() + two.unwrap().reports.len(), 2);
    w.assert_told(1).await;
}

/// The run does not wait for the mails.
#[actix_rt::test]
async fn a_stuck_mail_queue_does_not_hold_up_the_run() {
    let w = world(RecordingMail {
        stuck: true,
        ..RecordingMail::default()
    })
    .await;
    let started = Instant::now();
    let summary = w.jobs[0].run_due().await.unwrap();
    assert!(started.elapsed() < Duration::from_secs(4));
    assert!(summary.failures.is_empty());
    assert_eq!(w.user().await.email, NEW);
}

/// A stop waits for the notices the run left behind, and no longer than its
/// bound.
#[actix_rt::test]
async fn a_stop_waits_for_the_notices_of_the_run() {
    let w = world(RecordingMail {
        delay: Duration::from_millis(200),
        ..RecordingMail::default()
    })
    .await;
    let summary = w.jobs[0].run_due().await.unwrap();
    assert!(summary.failures.is_empty());

    assert!(
        w.state
            .network_writes
            .wait_within(Duration::from_secs(10))
            .await
    );
    assert_eq!(w.mails(MailType::EmailChangeNotice).len(), 1);
    assert_eq!(w.mails(MailType::EmailVerification).len(), 1);
}

/// A mail queue that never answers does not hold the stop up.
#[actix_rt::test]
async fn a_stuck_mail_queue_does_not_hold_up_a_stop() {
    let w = world(RecordingMail {
        stuck: true,
        ..RecordingMail::default()
    })
    .await;
    w.jobs[0].run_due().await.unwrap();

    let started = Instant::now();
    assert!(
        !w.state
            .network_writes
            .wait_within(Duration::from_millis(500))
            .await
    );
    assert!(started.elapsed() < Duration::from_secs(4));
}

/// The link locks the account against its directory: the directory's password
/// is refused and the sync leaves the restored address alone. After the unlock
/// the password works again, and the next run writes the directory's address
/// once more, which is a new change with a new notice, unless the reviewer kept
/// the directory's address.
#[actix_rt::test]
async fn the_link_locks_a_directory_account_until_the_unlock() {
    for (outcome, told) in [("restore_previous", 2), ("reject_report", 1)] {
        let w = world(RecordingMail::default()).await;
        w.sync(1).await;
        assert!(w.signs_in().await);
        SurrealUserRepository::new(w.db.clone())
            .update(
                w.tenant_id,
                w.alice,
                UpdateUser {
                    mfa_enabled: Some(true),
                    mfa_secret: Some(Some("sealed".into())),
                    ..UpdateUser::default()
                },
            )
            .await
            .unwrap();

        w.report().await;
        let user = w.user().await;
        assert_eq!(
            (&user.status, user.email.as_str()),
            (&UserStatus::Locked, OLD)
        );
        assert!(!user.mfa_enabled && user.mfa_secret.is_none(), "wiped");
        assert_eq!(user.directory_external_id.as_deref(), Some(ENTRY));
        let mut live =
            w.db.query("SELECT VALUE count() FROM session GROUP ALL")
                .await
                .unwrap();
        let live: Option<i64> = live.take(0).unwrap();
        assert_eq!(live.unwrap_or(0), 0, "signed out");

        assert!(!w.signs_in().await);
        w.sync(1).await;
        let user = w.user().await;
        assert_eq!(
            (&user.status, user.email.as_str()),
            (&UserStatus::Locked, OLD)
        );

        w.unlock(outcome).await;
        assert!(
            w.signs_in().await,
            "{outcome}: the directory's password counts"
        );
        w.sync(told).await;
        let user = w.user().await;
        assert_eq!(
            (&user.status, user.email.as_str()),
            (&UserStatus::Active, NEW)
        );
    }
}
