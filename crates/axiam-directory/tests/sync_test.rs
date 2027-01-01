//! The directory sync job end to end (T23.3.5, G-3, D-31): the real engine, the
//! real repositories (in-memory SurrealDB), the real group mapper and the
//! in-process TLS directory in `tests/support`.
//!
//! What is pinned here:
//!
//! * a vanished entry, an AD-disabled account (`userAccountControl` bit `0x2`)
//!   and an OpenLDAP `pwdAccountLockedTime` each make the account `Inactive`
//!   with its sessions and refresh tokens revoked, its directory memberships
//!   removed (manual ones kept), the decision cache flushed and an audit row —
//!   and `account_may_act` refuses it afterwards, which is what closes T-303's
//!   residual for passkeys and the OP cookie;
//! * **nothing re-enables**: an entry that reappears, or is enabled again, is
//!   reported once and the account stays `Inactive`;
//! * an attribute update is applied, a colliding one is skipped and audited;
//! * the incremental run acts only on entries changed since the watermark whose
//!   identifier belongs to a marked account, never concludes "vanished", and
//!   falls back to a full run when the AD server changes or gives no watermark;
//! * the safety valve trips with no change and does not trip below its
//!   thresholds;
//! * errors change nothing, including an error part-way through the reads;
//! * a tenant with no directory, or a disabled one, is skipped without a
//!   connection; a local account is never touched; no row is ever removed and
//!   no account ever becomes `Deleted`.
//!
//! No assertion message formats a credential, a DN or an identifier.

mod support;

#[path = "../../axiam-api-rest/tests/support/event_gate.rs"]
mod event_gate;

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axiam_auth::service::{RepositoryDirectoryAuditSink, account_may_act};
use axiam_core::models::account_lock_report::CreateEmailChangeNotice;
use axiam_core::models::audit::AuditLogEntry;
use axiam_core::models::directory::{
    DirectoryAuthError, DirectoryKind, GroupMapping, NewDirectoryConfig,
};
use axiam_core::models::directory_sync::{
    AUDIT_ACCOUNT_DEACTIVATED, AUDIT_ACCOUNT_REAPPEARED, AUDIT_ACCOUNT_UPDATED,
    AUDIT_GROUPS_MAPPED, AUDIT_SYNC_ATTRIBUTE_SKIPPED, AUDIT_SYNC_RUN, AUDIT_SYNC_SAFETY_VALVE,
    AUDIT_SYNC_USER_SKIPPED, DirectorySyncResult, DirectorySyncState,
};
use axiam_core::models::federation::CreateFederationLink;
use axiam_core::models::group::CreateGroup;
use axiam_core::models::oauth2_client::CreateRefreshToken;
use axiam_core::models::session::CreateSession;
use axiam_core::models::user::{
    AddressChangeSink, CreateDirectoryAccount, CreateUser, ReplacedAddress, UpdateUser, User,
    UserStatus,
};
use axiam_core::repository::{
    AccountLockReportRepository, AuditLogFilter, AuditLogRepository, DirectoryConfigRepository,
    DirectorySyncStateRepository, FederationLinkRepository, GroupRepository, Pagination,
    RefreshTokenRepository, RoleRepository, SessionRepository, UserRepository,
};
use axiam_db::repository::{
    SurrealAccountLockReportRepository, SurrealAuditLogRepository,
    SurrealDirectoryConfigRepository, SurrealDirectorySyncStateRepository,
    SurrealFederationLinkRepository, SurrealGroupRepository, SurrealRefreshTokenRepository,
    SurrealSessionRepository, SurrealUserRepository,
};
use axiam_directory::config::validate;
use axiam_directory::sync::{DirectorySync, RunKind, SyncError, SyncLimits, SyncSummary};
use axiam_directory::{
    ClientLimits, MembershipChangeSlot, RepositoryDirectoryAuthenticator, RepositoryGroupMapper,
};
use chrono::{Duration as Age, Utc};
use ldap3_proto::proto::{LdapFilter, LdapResultCode, LdapSearchScope};
use support::{
    BASE_DN, Entry, Event, GROUP_BASE_DN, SERVICE_DN, Script, TestServer, alice_password, group_dn,
    service_secret,
};
use surrealdb::Surreal;
use surrealdb::engine::local::{Db, Mem};
use uuid::Uuid;
use zeroize::Zeroizing;

const ALICE_UUID: &str = "00000000-0000-4000-8000-00000000a11c";
const BOB_UUID: &str = "00000000-0000-4000-8000-0000000000b0";
const CAROL_UUID: &str = "00000000-0000-4000-8000-00000000ca01";
const DAVE_UUID: &str = "00000000-0000-4000-8000-0000000da7e0";
const ALICE_DN: &str = "uid=alice,ou=people,dc=example,dc=com";

type ConfigRepo = SurrealDirectoryConfigRepository<Db>;
type Sync = DirectorySync<
    ConfigRepo,
    SurrealUserRepository<Db>,
    SurrealSessionRepository<Db>,
    SurrealRefreshTokenRepository<Db>,
    SurrealDirectorySyncStateRepository<Db>,
>;

fn directory_key() -> [u8; 32] {
    use std::sync::OnceLock;
    static KEY: OnceLock<[u8; 32]> = OnceLock::new();
    *KEY.get_or_init(|| {
        let mut bytes = [0u8; 32];
        bytes[..16].copy_from_slice(Uuid::new_v4().as_bytes());
        bytes[16..].copy_from_slice(Uuid::new_v4().as_bytes());
        bytes
    })
}

fn client_limits() -> ClientLimits {
    ClientLimits {
        acquire_timeout: Duration::from_millis(500),
        connect_timeout: Duration::from_secs(2),
        operation_timeout: Duration::from_secs(2),
        authentication_deadline: Duration::from_secs(8),
        ..ClientLimits::default()
    }
}

fn person(uid: &str, uuid: &str) -> Entry {
    Entry::person(uid, &alice_password(), uuid)
}

fn alice() -> Entry {
    person("alice", ALICE_UUID)
}

fn bob() -> Entry {
    person("bob", BOB_UUID)
}

struct Harness {
    tenant_id: Uuid,
    server: TestServer,
    users: SurrealUserRepository<Db>,
    groups: SurrealGroupRepository<Db>,
    roles: axiam_db::repository::SurrealRoleRepository<Db>,
    audit: SurrealAuditLogRepository<Db>,
    sessions: SurrealSessionRepository<Db>,
    refresh: SurrealRefreshTokenRepository<Db>,
    states: SurrealDirectorySyncStateRepository<Db>,
    links: SurrealFederationLinkRepository<Db>,
    lock_reports: SurrealAccountLockReportRepository<Db>,
    config_repo: ConfigRepo,
    sync: Sync,
    /// `(tenant, user)` for every decision-cache flush the mapper made.
    flushes: Arc<Mutex<Vec<(Uuid, Uuid)>>>,
    /// When set, the next flush first lets a sign-in land: a session for the
    /// user the flush names, as a concurrent login would write it.
    sign_in_at_flush: Arc<AtomicBool>,
    /// What the job reported to the SSF port (G-5, T23.5.3).
    ssf: Arc<RecordingAccountSink>,
    /// The address changes the job reported (SCIM-NOTICE).
    changes: Arc<RecordingAddressSink>,
    staff: Uuid,
    ops: Uuid,
}

/// The SSF port, recording: `(tenant, user, the status the user had when told)`.
#[derive(Default)]
struct RecordingAccountSink {
    disabled: Mutex<Vec<(Uuid, Uuid, UserStatus)>>,
}

impl axiam_core::models::ssf::SsfSystemAccountSink for RecordingAccountSink {
    fn account_disabled<'a>(
        &'a self,
        tenant_id: Uuid,
        user: &'a axiam_core::models::user::User,
    ) -> axiam_core::models::ssf::SsfFuture<'a, ()> {
        Box::pin(async move {
            self.disabled
                .lock()
                .unwrap()
                .push((tenant_id, user.id, user.status.clone()));
        })
    }

    fn account_purged<'a>(
        &'a self,
        _tenant_id: Uuid,
        _user: &'a axiam_core::models::user::User,
    ) -> axiam_core::models::ssf::SsfFuture<'a, ()> {
        Box::pin(async {})
    }
}

/// One address change: `(user, previous address, was it verified, new address)`.
type AddressChange = (Uuid, String, bool, String);

#[derive(Default)]
struct RecordingAddressSink(Mutex<Vec<AddressChange>>);

impl AddressChangeSink for RecordingAddressSink {
    fn address_changed(&self, replaced: ReplacedAddress, after: &User) {
        self.0.lock().unwrap().push((
            after.id,
            replaced.email,
            replaced.verified,
            after.email.clone(),
        ));
    }
}

struct Setup {
    kind: DirectoryKind,
    script: Script,
    /// Map the directory group `staff` onto the AXIAM group of the same name.
    mapped: bool,
    depth: u8,
    grace_days: u16,
    limits: SyncLimits,
    /// Asked `grant.pre_assign` by the mapper (TA-03).
    gate: axiam_core::models::reactor::SharedReactorGate,
}

impl Setup {
    fn open_ldap(entries: Vec<Entry>) -> Self {
        Self {
            kind: DirectoryKind::OpenLdap,
            script: Script {
                entries,
                enforce_sizelimit: true,
                ..Script::default()
            },
            mapped: false,
            depth: 5,
            grace_days: 7,
            limits: SyncLimits::default(),
            gate: axiam_core::models::reactor::noop_reactor_gate(),
        }
    }

    fn active_directory(entries: Vec<Entry>) -> Self {
        Self {
            kind: DirectoryKind::ActiveDirectory,
            ..Self::open_ldap(entries)
        }
    }
}

async fn build(setup: Setup) -> Harness {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();
    let tenant_id = Uuid::new_v4();
    let server = TestServer::start(setup.script).await;

    let users = SurrealUserRepository::new(db.clone());
    let groups = SurrealGroupRepository::new(db.clone());
    let audit = SurrealAuditLogRepository::new(db.clone());
    let sessions = SurrealSessionRepository::new(db.clone());
    let refresh = SurrealRefreshTokenRepository::new(db.clone());
    let states = SurrealDirectorySyncStateRepository::new(db.clone());
    let config_repo =
        SurrealDirectoryConfigRepository::new(db.clone(), Some(directory_key().into()));

    let group = |name: &'static str| {
        let groups = groups.clone();
        async move {
            groups
                .create(CreateGroup {
                    tenant_id,
                    name: name.into(),
                    description: String::new(),
                    metadata: None,
                })
                .await
                .unwrap()
                .id
        }
    };
    let staff = group("ax-staff").await;
    let ops = group("ax-ops").await;

    let kind = setup.kind;
    let reverse = kind == DirectoryKind::OpenLdap;
    let input = NewDirectoryConfig {
        tenant_id,
        enabled: true,
        kind,
        url: format!("ldaps://localhost:{}", server.port()),
        start_tls: false,
        bind_dn: SERVICE_DN.into(),
        bind_secret: Some(Zeroizing::new(service_secret())),
        base_dn: BASE_DN.into(),
        user_filter: match kind {
            DirectoryKind::OpenLdap => "(uid={username})".into(),
            DirectoryKind::ActiveDirectory => "(sAMAccountName={username})".into(),
        },
        user_attribute_map: kind.default_user_attribute_map(),
        group_base_dn: reverse.then(|| GROUP_BASE_DN.to_string()),
        group_filter: reverse.then(|| "(objectClass=groupOfNames)".to_string()),
        group_member_attribute: kind.default_group_member_attribute().into(),
        group_nesting_depth: setup.depth,
        group_mappings: if setup.mapped {
            vec![GroupMapping {
                directory_group_dn: group_dn("staff"),
                group_id: staff,
            }]
        } else {
            vec![]
        },
        sync_interval_secs: 3600,
        link_deletion_grace_days: setup.grace_days,
        jit_provisioning: true,
        trust_anchors_pem: vec![server.ca.pem.clone()],
    };
    validate(&input).expect("the fixture configuration must be acceptable");
    config_repo.create(input).await.unwrap();

    let authenticator = Arc::new(RepositoryDirectoryAuthenticator::with_client(
        config_repo.clone(),
        Arc::new(support::loopback_client(client_limits())),
    ));
    let flushes = Arc::new(Mutex::new(Vec::new()));
    let sign_in_at_flush = Arc::new(AtomicBool::new(false));
    let slot = MembershipChangeSlot::new();
    {
        let flushes = Arc::clone(&flushes);
        let sign_in = Arc::clone(&sign_in_at_flush);
        let sessions = sessions.clone();
        slot.set(Arc::new(move |tenant, user| {
            let flushes = Arc::clone(&flushes);
            let sign_in = sign_in.swap(false, Ordering::SeqCst);
            let sessions = sessions.clone();
            Box::pin(async move {
                if sign_in {
                    write_session(&sessions, tenant, user).await;
                }
                flushes.lock().unwrap().push((tenant, user));
            })
        }));
    }
    let mapper = RepositoryGroupMapper::new(Arc::clone(&authenticator), groups.clone())
        .with_change_slot(slot.clone())
        .with_reactor_gate(setup.gate);
    let ssf = Arc::new(RecordingAccountSink::default());
    let changes = Arc::new(RecordingAddressSink::default());
    let sync = DirectorySync::new(
        config_repo.clone(),
        authenticator,
        users.clone(),
        sessions.clone(),
        refresh.clone(),
        states.clone(),
        Arc::new(mapper),
        Arc::new(RepositoryDirectoryAuditSink(audit.clone())),
    )
    .with_limits(setup.limits)
    .with_ssf_sink(ssf.clone())
    .with_address_sink(changes.clone())
    .with_change_slot(slot);

    Harness {
        tenant_id,
        server,
        users,
        groups,
        audit,
        sessions,
        refresh,
        states,
        links: SurrealFederationLinkRepository::new(db.clone()),
        roles: axiam_db::repository::SurrealRoleRepository::new(db.clone()),
        lock_reports: SurrealAccountLockReportRepository::new(db.clone()),
        config_repo,
        sync,
        flushes,
        sign_in_at_flush,
        ssf,
        changes,
        staff,
        ops,
    }
}

/// A live session for `user_id`, as a sign-in writes it: `(id, token_hash)`.
async fn write_session(
    sessions: &SurrealSessionRepository<Db>,
    tenant_id: Uuid,
    user_id: Uuid,
) -> (Uuid, String) {
    let token_hash = Uuid::new_v4().to_string();
    let id = sessions
        .create(CreateSession {
            tenant_id,
            user_id,
            token_hash: token_hash.clone(),
            ip_address: None,
            user_agent: None,
            expires_at: Utc::now() + Age::hours(1),
            authenticated_at: Utc::now(),
            amr: vec![],
            browser_token_hash: None,
            lineage_id: None,
        })
        .await
        .unwrap()
        .id;
    (id, token_hash)
}

impl Harness {
    /// A directory account for `name`, marked with `external_id`, whose
    /// attributes already equal what the fixture entry carries — so a run that
    /// finds nothing to change writes nothing.
    async fn account(&self, name: &str, external_id: &str) -> Uuid {
        self.users
            .create_directory_account(CreateDirectoryAccount {
                id: axiam_core::id::new_id(),
                tenant_id: self.tenant_id,
                username: name.into(),
                email: format!("{name}@example.com"),
                external_id: external_id.into(),
                metadata: serde_json::json!({ "oidc": { "name": format!("Test {name}") } }),
            })
            .await
            .unwrap()
            .id
    }

    async fn local_account(&self, name: &str) -> User {
        self.users
            .create(CreateUser {
                tenant_id: self.tenant_id,
                username: name.into(),
                email: format!("{name}@example.com"),
                password: format!("Lp1!{}", Uuid::new_v4().simple()),
                metadata: None,
            })
            .await
            .unwrap()
    }

    async fn user(&self, id: Uuid) -> User {
        self.users.get_by_id(self.tenant_id, id).await.unwrap()
    }

    async fn status(&self, id: Uuid) -> UserStatus {
        self.user(id).await.status
    }

    async fn set_status(&self, id: Uuid, status: UserStatus) {
        self.users
            .update(
                self.tenant_id,
                id,
                UpdateUser {
                    status: Some(status),
                    ..UpdateUser::default()
                },
            )
            .await
            .unwrap();
    }

    async fn set_verified(&self, id: Uuid) {
        self.users
            .update(
                self.tenant_id,
                id,
                UpdateUser {
                    email_verified_at: Some(Some(Utc::now())),
                    ..UpdateUser::default()
                },
            )
            .await
            .unwrap();
    }

    /// The address changes reported since the last call.
    fn take_changes(&self) -> Vec<AddressChange> {
        std::mem::take(&mut self.changes.0.lock().unwrap())
    }

    async fn rows(&self, action: &str) -> Vec<AuditLogEntry> {
        self.audit
            .list(
                self.tenant_id,
                AuditLogFilter {
                    action: Some(action.to_string()),
                    ..Default::default()
                },
                Pagination {
                    offset: 0,
                    limit: 200,
                    search: None,
                },
            )
            .await
            .unwrap()
            .items
    }

    async fn rows_for(&self, action: &str, user_id: Uuid) -> Vec<AuditLogEntry> {
        self.rows(action)
            .await
            .into_iter()
            .filter(|row| row.resource_id == Some(user_id))
            .collect()
    }

    async fn state(&self) -> DirectorySyncState {
        self.states
            .get(self.tenant_id)
            .await
            .unwrap()
            .expect("a state row")
    }

    /// Make the tenant due again: pretend the last attempt was two hours ago.
    async fn age(&self) {
        let mut state = self.state().await;
        state.last_attempt_at = Some(Utc::now() - Age::hours(2));
        self.states.save(&state).await.unwrap();
    }

    /// Make the tenant due for a **full** run.
    async fn age_full(&self) {
        let mut state = self.state().await;
        state.last_attempt_at = Some(Utc::now() - Age::hours(2));
        state.full_required = true;
        self.states.save(&state).await.unwrap();
    }

    /// Link a provider identity to `user_id`, as "link an identity" does.
    async fn link(&self, user_id: Uuid) {
        self.links
            .create(CreateFederationLink {
                tenant_id: self.tenant_id,
                user_id,
                federation_config_id: Uuid::new_v4(),
                external_subject: format!("sub-{user_id}"),
                external_email: None,
            })
            .await
            .unwrap();
    }

    /// The accounts with a recorded time of going missing.
    async fn missing(&self) -> Vec<Uuid> {
        self.users
            .list_missing_directory_accounts(self.tenant_id)
            .await
            .unwrap()
            .into_iter()
            .map(|(id, _)| id)
            .collect()
    }

    async fn link_count(&self, user_id: Uuid) -> usize {
        self.links
            .get_by_user_id(self.tenant_id, user_id)
            .await
            .unwrap()
            .len()
    }

    /// A state that makes the next run an incremental one from `watermark`.
    async fn resume_from(&self, watermark: &str, server_identity: Option<&str>) {
        let mut state = DirectorySyncState::new(self.tenant_id);
        state.watermark = Some(watermark.into());
        state.server_identity = server_identity.map(str::to_string);
        state.last_full_run_at = Some(Utc::now() - Age::hours(1));
        state.last_attempt_at = Some(Utc::now() - Age::hours(2));
        state.last_result = Some(DirectorySyncResult::Ok);
        self.states.save(&state).await.unwrap();
    }

    /// A full run as if `after` had passed since now.
    async fn full_run_after(&self, after: Age) -> axiam_directory::TenantReport {
        self.age_full().await;
        let config = self.config_repo.list_enabled().await.unwrap().remove(0);
        self.sync
            .sync_tenant(&config, Utc::now() + after)
            .await
            .expect("the run was expected to complete")
            .expect("the tenant was due")
    }

    async fn run(&self) -> SyncSummary {
        self.sync.run_due().await.unwrap()
    }

    /// The one completed report of a one-tenant pass.
    async fn run_one(&self) -> axiam_directory::TenantReport {
        let mut summary = self.run().await;
        assert!(
            summary.failures.is_empty(),
            "the run was expected to complete"
        );
        assert_eq!(summary.reports.len(), 1);
        summary.reports.remove(0)
    }

    fn searches_since(&self, before: usize) -> Vec<(String, LdapSearchScope, LdapFilter)> {
        self.server
            .events()
            .into_iter()
            .skip(before)
            .filter_map(|event| match event {
                Event::Search {
                    base,
                    scope,
                    filter,
                    ..
                } => Some((base, scope, filter)),
                _ => None,
            })
            .collect()
    }

    fn event_count(&self) -> usize {
        self.server.events().len()
    }

    async fn live_session(&self, user_id: Uuid) -> (Uuid, String) {
        write_session(&self.sessions, self.tenant_id, user_id).await
    }

    async fn live_refresh_token(&self, user_id: Uuid) -> String {
        let hash = Uuid::new_v4().to_string();
        self.refresh
            .create(CreateRefreshToken {
                tenant_id: self.tenant_id,
                token_hash: hash.clone(),
                client_id: "test-client".into(),
                user_id: Some(user_id),
                scopes: vec![],
                session_id: None,
                requested_userinfo_claims: Vec::new(),
                resource: None,
                auth_time: None,
                acr: None,
                amr: Vec::new(),
                dpop_jkt: None,
                expires_at: Utc::now() + Age::days(30),
                lineage_id: None,
                family_id: None,
                approved_singly: false,
            })
            .await
            .unwrap();
        hash
    }

    async fn group_ids(&self, user_id: Uuid) -> BTreeSet<Uuid> {
        self.groups
            .get_user_groups(self.tenant_id, user_id)
            .await
            .unwrap()
            .into_iter()
            .map(|g| g.id)
            .collect()
    }

    async fn marked_count(&self) -> usize {
        self.users
            .list_directory_accounts(self.tenant_id, None, 10_000)
            .await
            .unwrap()
            .len()
    }
}

fn ad_guid(byte: u8) -> [u8; 16] {
    [byte; 16]
}

fn ad_marker(guid: [u8; 16]) -> String {
    Uuid::from_bytes_le(guid).hyphenated().to_string()
}

fn eq(attr: &str, value: &str) -> LdapFilter {
    LdapFilter::Equality(attr.into(), value.into())
}

fn is_ge(filter: &LdapFilter, attribute: &str) -> bool {
    matches!(filter, LdapFilter::GreaterOrEqual(attr, _) if attr == attribute)
}

fn is_lookup(filter: &LdapFilter, attribute: &str) -> bool {
    matches!(filter, LdapFilter::Equality(attr, _) if attr.eq_ignore_ascii_case(attribute))
}

// ---------------------------------------------------------------------------
// A vanished entry
// ---------------------------------------------------------------------------

/// The whole of D-31 for a vanished entry, in one place: the account is
/// `Inactive` (not `Deleted`, the row and marker kept), the account may not act
/// on any session-to-principal path, sessions and refresh tokens are gone, the
/// directory membership is removed and the manual one is not, the decision cache
/// was flushed, and the audit row names the reason without naming a person.
#[tokio::test]
async fn a_vanished_entry_deactivates_the_account_and_takes_back_what_the_directory_gave() {
    let mut setup = Setup::open_ldap(vec![bob()]);
    setup.mapped = true;
    let h = build(setup).await;
    let alice_id = h.account("alice", ALICE_UUID).await;
    let bob_id = h.account("bob", BOB_UUID).await;

    // What alice holds: a directory-sourced membership, a manual one, a
    // session and an OAuth2 refresh token.
    h.groups
        .add_directory_member(h.tenant_id, alice_id, h.staff)
        .await
        .unwrap();
    h.groups
        .add_member(h.tenant_id, alice_id, h.ops)
        .await
        .unwrap();
    let (session_id, _) = h.live_session(alice_id).await;
    let refresh_hash = h.live_refresh_token(alice_id).await;
    let (bob_session, _) = h.live_session(bob_id).await;
    assert!(account_may_act(&h.user(alice_id).await).is_ok());

    let report = h.run_one().await;
    assert_eq!(report.run, RunKind::Full);
    assert_eq!(report.deactivated_vanished, 1);
    assert_eq!(report.deactivated_disabled, 0);

    // Inactive, never Deleted; the row and its marker stay.
    let after = h.user(alice_id).await;
    assert_eq!(after.status, UserStatus::Inactive);
    assert_eq!(after.directory_external_id.as_deref(), Some(ALICE_UUID));
    // The rule every session-to-principal path applies — passkeys and the OP
    // cookie included — now refuses her.
    assert!(account_may_act(&after).is_err());

    // Sessions and OAuth2 refresh tokens are gone.
    assert!(h.sessions.get_by_id(h.tenant_id, session_id).await.is_err());
    assert!(
        h.refresh
            .get_by_token_hash(h.tenant_id, &refresh_hash)
            .await
            .is_err()
    );

    // The directory-sourced membership is gone, the manual one stays, and the
    // decision cache was flushed for her.
    assert_eq!(h.group_ids(alice_id).await, BTreeSet::from([h.ops]));
    assert!(h.flushes.lock().unwrap().contains(&(h.tenant_id, alice_id)));

    // Bob is in the directory and is untouched, session and all.
    assert_eq!(h.status(bob_id).await, UserStatus::Active);
    assert!(h.sessions.get_by_id(h.tenant_id, bob_session).await.is_ok());

    // One row, success, with the reason and counts and no name.
    let rows = h.rows_for(AUDIT_ACCOUNT_DEACTIVATED, alice_id).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].metadata["reason"], "vanished");
    assert_eq!(rows[0].metadata["run"], "full");
    assert_eq!(rows[0].metadata["directory_memberships_removed"], 1);
    let text = rows[0].metadata.to_string();
    for forbidden in ["alice", "example.com", "uid="] {
        assert!(!text.contains(forbidden), "the row must name no person");
    }
    assert!(
        h.rows_for(AUDIT_ACCOUNT_DEACTIVATED, bob_id)
            .await
            .is_empty()
    );
}

/// S1 gate A: a sign-in that lands after the job's first revocation and before
/// the status change must not leave a session on the deactivated account.
#[tokio::test]
async fn a_sign_in_during_the_deactivation_leaves_no_session() {
    let mut setup = Setup::open_ldap(vec![bob()]);
    setup.mapped = true;
    let h = build(setup).await;
    let alice_id = h.account("alice", ALICE_UUID).await;
    h.account("bob", BOB_UUID).await;
    h.groups
        .add_directory_member(h.tenant_id, alice_id, h.staff)
        .await
        .unwrap();
    h.sign_in_at_flush.store(true, Ordering::SeqCst);

    h.run_one().await;

    assert!(
        !h.sign_in_at_flush.load(Ordering::SeqCst),
        "the interleaving must have been exercised"
    );
    assert_eq!(h.status(alice_id).await, UserStatus::Inactive);
    assert!(
        h.sessions
            .list_by_user(h.tenant_id, alice_id)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn a_second_run_changes_and_audits_nothing_more() {
    let h = build(Setup::open_ldap(vec![bob()])).await;
    let alice_id = h.account("alice", ALICE_UUID).await;
    h.account("bob", BOB_UUID).await;
    h.run_one().await;
    assert_eq!(h.status(alice_id).await, UserStatus::Inactive);

    h.age().await;
    let report = h.run_one().await;
    assert_eq!(report.changed(), 0);
    assert_eq!(h.rows(AUDIT_ACCOUNT_DEACTIVATED).await.len(), 1);
}

/// G-5 (D-52): a deactivation is reported to the SSF port, once per account, after
/// the change — and an account the run left alone is not.
#[tokio::test]
async fn a_deactivation_is_reported_to_the_ssf_port_once() {
    let h = build(Setup::open_ldap(vec![bob()])).await;
    let alice_id = h.account("alice", ALICE_UUID).await;
    let bob_id = h.account("bob", BOB_UUID).await;
    h.run_one().await;
    assert_eq!(h.status(alice_id).await, UserStatus::Inactive);

    let told = h.ssf.disabled.lock().unwrap().clone();
    assert_eq!(told.len(), 1);
    assert_eq!(told[0].0, h.tenant_id);
    assert_eq!(told[0].1, alice_id);
    // Told about the account as it was before the change, so a subject that
    // depends on its state (an address vouched for by `Active`) is still right.
    assert_eq!(told[0].2, UserStatus::Active);
    assert!(told.iter().all(|(_, user, _)| *user != bob_id));

    // A second run changes nothing, so it says nothing.
    h.age().await;
    h.run_one().await;
    assert_eq!(h.ssf.disabled.lock().unwrap().len(), 1);
}

/// #1113: an authorization decision depends on the status, so a deactivation
/// flushes what is cached about the account, also when it took no group away.
#[tokio::test]
async fn a_deactivation_flushes_the_cached_decisions_of_an_account_in_no_group() {
    let h = build(Setup::open_ldap(vec![bob()])).await;
    let alice_id = h.account("alice", ALICE_UUID).await;
    h.run_one().await;
    assert_eq!(h.status(alice_id).await, UserStatus::Inactive);
    assert_eq!(*h.flushes.lock().unwrap(), [(h.tenant_id, alice_id)]);
}

/// The directory's word is about the person, whatever AXIAM thought of the
/// account's state: a pending account is deactivated. A locked one keeps the
/// lock, which only an administrator lifts (S2 review N4), and loses its
/// sessions and what the directory gave it all the same. Once, not at each run.
#[tokio::test]
async fn a_pending_account_is_deactivated_and_a_locked_one_stays_locked() {
    let mut setup = Setup::open_ldap(vec![]);
    setup.mapped = true;
    let h = build(setup).await;
    let pending = h.account("pending", ALICE_UUID).await;
    let locked = h.account("locked", BOB_UUID).await;
    h.groups
        .add_directory_member(h.tenant_id, locked, h.staff)
        .await
        .unwrap();
    h.set_status(pending, UserStatus::PendingVerification).await;
    h.set_status(locked, UserStatus::Locked).await;
    let (session, _) = h.live_session(locked).await;
    let refresh = h.live_refresh_token(locked).await;

    let report = h.run_one().await;
    assert_eq!(report.deactivated_vanished, 2);
    assert_eq!(h.status(pending).await, UserStatus::Inactive);
    assert_eq!(h.status(locked).await, UserStatus::Locked);
    assert!(h.sessions.get_by_id(h.tenant_id, session).await.is_err());
    assert!(
        h.refresh
            .get_by_token_hash(h.tenant_id, &refresh)
            .await
            .is_err()
    );
    assert!(h.group_ids(locked).await.is_empty());
    let rows = h.rows_for(AUDIT_ACCOUNT_DEACTIVATED, locked).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].metadata["status"], "Locked");
    let told: Vec<Uuid> = h
        .ssf
        .disabled
        .lock()
        .unwrap()
        .iter()
        .map(|(_, user, _)| *user)
        .collect();
    assert_eq!(told, [pending], "the lock was there before");

    h.age_full().await;
    assert_eq!(h.run_one().await.changed(), 0);
    assert_eq!(h.rows(AUDIT_ACCOUNT_DEACTIVATED).await.len(), 2);
}

/// The unlock of an account its directory has disabled does not make it
/// usable: it becomes what the sync would have made it. Setting it `Active`
/// after that is the administrator's explicit choice, as for any other.
#[tokio::test]
async fn an_unlock_while_the_directory_disables_the_entry_leaves_the_account_inactive() {
    let disabled = || alice().with_values("pwdAccountLockedTime", &["000001010000Z"]);
    let h = build(Setup::open_ldap(vec![disabled(), bob()])).await;
    let alice_id = h.account("alice", ALICE_UUID).await;
    h.set_status(alice_id, UserStatus::Locked).await;
    assert_eq!(h.run_one().await.deactivated_disabled, 1);
    assert_eq!(h.status(alice_id).await, UserStatus::Locked);

    h.set_status(alice_id, UserStatus::Active).await;
    assert_eq!(h.status(alice_id).await, UserStatus::Inactive);
    assert!(account_may_act(&h.user(alice_id).await).is_err());

    h.set_status(alice_id, UserStatus::Active).await;
    assert_eq!(h.status(alice_id).await, UserStatus::Active);
}

/// The entry is enabled again: the account stays locked, and the unlock then
/// makes it usable.
#[tokio::test]
async fn an_unlock_after_the_entry_returned_makes_the_account_active() {
    let h = build(Setup::open_ldap(vec![bob()])).await;
    let alice_id = h.account("alice", ALICE_UUID).await;
    h.set_status(alice_id, UserStatus::Locked).await;
    h.run_one().await;

    h.server.set_entries(vec![alice(), bob()]);
    h.age_full().await;
    h.run_one().await;
    assert_eq!(h.status(alice_id).await, UserStatus::Locked);
    h.set_status(alice_id, UserStatus::Active).await;
    assert_eq!(h.status(alice_id).await, UserStatus::Active);
}

/// Locked accounts whose entries are long gone are not deactivations waiting to
/// happen: they do not trip the valve at every run.
#[tokio::test]
async fn locked_accounts_already_handled_do_not_count_for_the_valve() {
    let h = build(Setup::open_ldap(vec![bob()])).await;
    h.account("bob", BOB_UUID).await;
    for i in 0..6 {
        let marker = format!("00000000-0000-4000-8000-0000000005{i:02}");
        let id = h.account(&format!("gone{i}"), &marker).await;
        h.set_status(id, UserStatus::Locked).await;
        h.users
            .deactivate_directory_account(h.tenant_id, id)
            .await
            .unwrap()
            .expect("handled");
    }
    assert_eq!(h.run_one().await.changed(), 0);
}

// ---------------------------------------------------------------------------
// A disabled entry
// ---------------------------------------------------------------------------

#[tokio::test]
async fn an_open_ldap_locked_time_deactivates_the_account_the_same_way() {
    let mut setup = Setup::open_ldap(vec![
        alice().with_values("pwdAccountLockedTime", &["000001010000Z"]),
        bob(),
    ]);
    setup.mapped = true;
    let h = build(setup).await;
    let alice_id = h.account("alice", ALICE_UUID).await;
    let bob_id = h.account("bob", BOB_UUID).await;
    h.groups
        .add_directory_member(h.tenant_id, alice_id, h.staff)
        .await
        .unwrap();
    h.groups
        .add_member(h.tenant_id, alice_id, h.ops)
        .await
        .unwrap();
    let (session_id, _) = h.live_session(alice_id).await;
    let refresh_hash = h.live_refresh_token(alice_id).await;

    let report = h.run_one().await;
    assert_eq!(report.deactivated_disabled, 1);
    assert_eq!(report.deactivated_vanished, 0);

    let after = h.user(alice_id).await;
    assert_eq!(after.status, UserStatus::Inactive);
    assert!(account_may_act(&after).is_err());
    assert!(h.sessions.get_by_id(h.tenant_id, session_id).await.is_err());
    assert!(
        h.refresh
            .get_by_token_hash(h.tenant_id, &refresh_hash)
            .await
            .is_err()
    );
    assert_eq!(h.group_ids(alice_id).await, BTreeSet::from([h.ops]));
    let rows = h.rows_for(AUDIT_ACCOUNT_DEACTIVATED, alice_id).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].metadata["reason"], "disabled");
    assert_eq!(h.status(bob_id).await, UserStatus::Active);
}

#[tokio::test]
async fn an_active_directory_account_with_the_disabled_bit_is_deactivated() {
    let h = build(Setup::active_directory(vec![
        Entry::ad_person("alice", &alice_password(), ad_guid(0x11), 5)
            .with_values("userAccountControl", &["514"]),
        Entry::ad_person("bob", &alice_password(), ad_guid(0x22), 6)
            // Bit 0x2 clear (a normal account with "password never expires").
            .with_values("userAccountControl", &["66048"]),
    ]))
    .await;
    let alice_id = h.account("alice", &ad_marker(ad_guid(0x11))).await;
    let bob_id = h.account("bob", &ad_marker(ad_guid(0x22))).await;
    let (session_id, _) = h.live_session(alice_id).await;
    h.server.set_root_dse(&[
        ("highestCommittedUSN", "100"),
        ("dsServiceName", "CN=NTDS Settings,CN=DC1"),
    ]);

    let report = h.run_one().await;
    assert_eq!(report.deactivated_disabled, 1);
    assert_eq!(h.status(alice_id).await, UserStatus::Inactive);
    assert!(account_may_act(&h.user(alice_id).await).is_err());
    assert!(h.sessions.get_by_id(h.tenant_id, session_id).await.is_err());
    assert_eq!(h.status(bob_id).await, UserStatus::Active);
    assert_eq!(
        h.rows_for(AUDIT_ACCOUNT_DEACTIVATED, alice_id).await[0].metadata["reason"],
        "disabled"
    );
}

/// An attribute that cannot be read is not a statement that the account is
/// disabled: an AD entry with no `userAccountControl` keeps its account active.
#[tokio::test]
async fn an_unreadable_disabled_attribute_never_deactivates() {
    let h = build(Setup::active_directory(vec![
        Entry::ad_person("alice", &alice_password(), ad_guid(0x11), 5)
            .without("userAccountControl"),
    ]))
    .await;
    let alice_id = h.account("alice", &ad_marker(ad_guid(0x11))).await;
    h.run_one().await;
    assert_eq!(h.status(alice_id).await, UserStatus::Active);
}

// ---------------------------------------------------------------------------
// Nothing re-enables
// ---------------------------------------------------------------------------

/// The entry comes back; the account does not. It is reported — once.
#[tokio::test]
async fn a_reappearing_entry_leaves_the_account_inactive_and_says_so_once() {
    let h = build(Setup::open_ldap(vec![])).await;
    let alice_id = h.account("alice", ALICE_UUID).await;
    h.run_one().await;
    assert_eq!(h.status(alice_id).await, UserStatus::Inactive);

    // The directory gets her back, enabled.
    h.server.set_entries(vec![alice()]);
    h.age().await;
    let report = h.run_one().await;
    assert_eq!(report.reappeared_reported, 1);
    assert_eq!(
        h.status(alice_id).await,
        UserStatus::Inactive,
        "never re-enabled"
    );
    let rows = h.rows_for(AUDIT_ACCOUNT_REAPPEARED, alice_id).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].metadata["action"], "administrator action required");

    // Reported once, not nightly.
    h.age().await;
    let again = h.run_one().await;
    assert_eq!(again.reappeared_reported, 0);
    assert_eq!(
        h.rows_for(AUDIT_ACCOUNT_REAPPEARED, alice_id).await.len(),
        1
    );
    assert_eq!(h.status(alice_id).await, UserStatus::Inactive);
    assert!(account_may_act(&h.user(alice_id).await).is_err());
    assert!(h.state().await.reported_user_ids.contains(&alice_id));
}

/// An administrator suspended the account; the directory says it is fine. The
/// job neither re-enables it nor stays quiet about it.
#[tokio::test]
async fn an_account_an_administrator_made_inactive_is_reported_never_reactivated() {
    let h = build(Setup::open_ldap(vec![alice()])).await;
    let alice_id = h.account("alice", ALICE_UUID).await;
    h.set_status(alice_id, UserStatus::Inactive).await;

    let report = h.run_one().await;
    assert_eq!(report.reappeared_reported, 1);
    assert_eq!(report.changed(), 0);
    assert_eq!(h.status(alice_id).await, UserStatus::Inactive);
}

/// Once the directory disables the entry again the account no longer waits on
/// anyone, so the report is retired and would be written again if it came back.
#[tokio::test]
async fn a_report_is_retired_when_the_entry_goes_again() {
    let h = build(Setup::open_ldap(vec![alice()])).await;
    let alice_id = h.account("alice", ALICE_UUID).await;
    h.set_status(alice_id, UserStatus::Inactive).await;
    h.run_one().await;
    assert!(h.state().await.reported_user_ids.contains(&alice_id));

    h.server.set_entries(vec![]);
    h.age().await;
    h.run_one().await;
    assert!(!h.state().await.reported_user_ids.contains(&alice_id));

    h.server.set_entries(vec![alice()]);
    h.age().await;
    h.run_one().await;
    assert_eq!(
        h.rows_for(AUDIT_ACCOUNT_REAPPEARED, alice_id).await.len(),
        2
    );
}

// ---------------------------------------------------------------------------
// Attributes
// ---------------------------------------------------------------------------

#[tokio::test]
async fn changed_attributes_are_applied_through_the_cleaners() {
    let h = build(Setup::open_ldap(vec![
        alice()
            .with_values("uid", &["alice.renamed"])
            .with_values("mail", &["alice.renamed@example.com"])
            .with_values("displayName", &["  Alice \u{202E} Renamed  "]),
    ]))
    .await;
    let alice_id = h.account("alice", ALICE_UUID).await;

    let report = h.run_one().await;
    assert_eq!(report.attributes_updated, 1);
    let after = h.user(alice_id).await;
    assert_eq!(after.username, "alice.renamed");
    assert_eq!(after.email, "alice.renamed@example.com");
    // TA-01: unverified, but the directory vouches for it.
    assert!(after.email_verified_at.is_none() && after.email_is_vouched_for());
    assert_eq!(after.metadata["oidc"]["name"], "Alice Renamed");
    assert_eq!(after.status, UserStatus::Active);
    assert_eq!(after.directory_external_id.as_deref(), Some(ALICE_UUID));

    let rows = h.rows_for(AUDIT_ACCOUNT_UPDATED, alice_id).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0].metadata["fields"],
        serde_json::json!(["username", "email", "display_name"])
    );
    // The row names the fields, never a value.
    assert!(!rows[0].metadata.to_string().contains("renamed"));
}

#[tokio::test]
async fn a_value_that_cannot_be_cleaned_leaves_the_account_alone() {
    let h = build(Setup::open_ldap(vec![
        alice()
            .with_values("mail", &["not an address"])
            .with_values("uid", &["ali ce"]),
    ]))
    .await;
    let alice_id = h.account("alice", ALICE_UUID).await;
    let report = h.run_one().await;
    assert_eq!(report.attributes_updated, 0);
    let after = h.user(alice_id).await;
    assert_eq!(after.username, "alice");
    assert_eq!(after.email, "alice@example.com");
}

/// A rename that would take another account's name is skipped and audited; the
/// change that does not collide is still applied.
#[tokio::test]
async fn a_colliding_change_is_skipped_and_audited_and_the_rest_is_applied() {
    let h = build(Setup::open_ldap(vec![
        alice()
            .with_values("mail", &["carol@example.com"])
            .with_values("uid", &["dave"])
            .with_values("displayName", &["Alice Changed"]),
    ]))
    .await;
    let alice_id = h.account("alice", ALICE_UUID).await;
    let carol = h.local_account("carol").await;
    let dave = h.local_account("dave").await;

    let report = h.run_one().await;
    assert_eq!(report.attributes_skipped, 2);
    assert_eq!(report.attributes_updated, 1);

    let after = h.user(alice_id).await;
    assert_eq!(after.username, "alice", "dave's name was not taken");
    assert_eq!(
        after.email, "alice@example.com",
        "carol's address was not taken"
    );
    assert_eq!(after.metadata["oidc"]["name"], "Alice Changed");

    let skipped = h.rows_for(AUDIT_SYNC_ATTRIBUTE_SKIPPED, alice_id).await;
    assert_eq!(skipped.len(), 2);
    let mut by_attribute: Vec<(String, String)> = skipped
        .iter()
        .map(|row| {
            (
                row.metadata["attribute"].as_str().unwrap().to_string(),
                row.metadata["existing_user_id"]
                    .as_str()
                    .unwrap()
                    .to_string(),
            )
        })
        .collect();
    by_attribute.sort();
    assert_eq!(
        by_attribute,
        vec![
            ("email".to_string(), carol.id.to_string()),
            ("username".to_string(), dave.id.to_string()),
        ]
    );
    // The local accounts are exactly as they were.
    assert_eq!(h.user(carol.id).await.email, "carol@example.com");
    assert_eq!(h.user(dave.id).await.username, "dave");
}

/// H-144: a locked account keeps its identity whatever the directory says; the
/// skip is recorded, the display name still follows and the run is not failed.
#[tokio::test]
async fn a_locked_account_keeps_its_username_and_address_and_the_skip_is_recorded() {
    let h = build(Setup::open_ldap(vec![
        alice()
            .with_values("uid", &["alice.other"])
            .with_values("mail", &["other@example.com"])
            .with_values("displayName", &["Alice Changed"]),
        bob().with_values("mail", &["bob.new@example.com"]),
    ]))
    .await;
    let alice_id = h.account("alice", ALICE_UUID).await;
    let bob_id = h.account("bob", BOB_UUID).await;
    h.set_status(alice_id, UserStatus::Locked).await;

    let report = h.run_one().await;

    let after = h.user(alice_id).await;
    assert_eq!(after.email, "alice@example.com");
    assert_eq!(after.username, "alice");
    assert_eq!(after.status, UserStatus::Locked);
    assert_eq!(after.metadata["oidc"]["name"], "Alice Changed");
    assert_eq!(report.attributes_skipped, 2);
    assert_eq!(report.accounts_skipped, 0);
    assert_eq!(
        h.user(bob_id).await.email,
        "bob.new@example.com",
        "the run went on"
    );
    let skipped = h.rows_for(AUDIT_SYNC_ATTRIBUTE_SKIPPED, alice_id).await;
    assert_eq!(skipped.len(), 2);
    assert!(
        skipped
            .iter()
            .all(|row| row.metadata["reason"] == "account_locked")
    );

    // Unlocked, the account follows its entry again at the next full run.
    h.set_status(alice_id, UserStatus::Active).await;
    h.age_full().await;
    h.run_one().await;
    assert_eq!(h.user(alice_id).await.email, "other@example.com");
}

/// H-144: the owner of the old address reported the change; the report restored
/// it. An entry that still carries the attacker's address must not bring it
/// back.
#[tokio::test]
async fn an_open_lock_report_keeps_the_restored_address() {
    const ATTACKER: &str = "attacker@example.net";
    let h = build(Setup::open_ldap(vec![
        alice().with_values("mail", &[ATTACKER]),
    ]))
    .await;
    let alice_id = h.account("alice", ALICE_UUID).await;
    h.users
        .update(
            h.tenant_id,
            alice_id,
            UpdateUser {
                email: Some(ATTACKER.into()),
                ..UpdateUser::default()
            },
        )
        .await
        .unwrap();
    let notice = h
        .lock_reports
        .create_notice(CreateEmailChangeNotice {
            tenant_id: h.tenant_id,
            user_id: alice_id,
            old_email: "alice@example.com".into(),
            new_email: ATTACKER.into(),
            token_hash: "a".repeat(64),
            expires_at: Utc::now() + Age::days(7),
        })
        .await
        .unwrap();
    h.lock_reports
        .redeem_notice(h.tenant_id, notice.id, &"a".repeat(64))
        .await
        .unwrap();
    assert_eq!(h.user(alice_id).await.email, "alice@example.com");
    assert_eq!(h.status(alice_id).await, UserStatus::Locked);

    h.run_one().await;
    assert_eq!(h.user(alice_id).await.email, "alice@example.com");
}

/// SCIM-NOTICE: the verification belonged to the previous address. The change
/// is told once, with that address, and the account stays usable.
#[tokio::test]
async fn a_changed_address_is_unverified_and_told_once() {
    let h = build(Setup::open_ldap(vec![
        alice().with_values("mail", &["alice.new@example.com"]),
        bob().with_values("displayName", &["Bob Renamed"]),
    ]))
    .await;
    let alice_id = h.account("alice", ALICE_UUID).await;
    let bob_id = h.account("bob", BOB_UUID).await;
    h.set_verified(alice_id).await;
    h.set_verified(bob_id).await;

    assert_eq!(h.run_one().await.attributes_updated, 2);
    let after = h.user(alice_id).await;
    assert_eq!(after.email, "alice.new@example.com");
    assert!(after.email_verified_at.is_none());
    assert!(
        account_may_act(&after).is_ok(),
        "an unverified address locks out nobody"
    );
    assert_eq!(
        h.take_changes(),
        [(
            alice_id,
            "alice@example.com".to_owned(),
            true,
            "alice.new@example.com".to_owned()
        )]
    );
    // Another attribute is not the address.
    assert!(h.user(bob_id).await.email_verified_at.is_some());

    // The address is verified; the next run finds nothing to change.
    h.set_verified(alice_id).await;
    h.age_full().await;
    h.run_one().await;
    assert!(h.user(alice_id).await.email_verified_at.is_some());
    assert_eq!(h.take_changes(), []);
}

/// Nothing is told of a change that was not made.
#[tokio::test]
async fn an_address_that_is_not_applied_is_not_told() {
    let h = build(Setup::open_ldap(vec![
        alice()
            .with_values("mail", &["other@example.com"])
            .with_values("displayName", &["Alice Changed"]),
        bob().with_values("mail", &["carol@example.com"]),
    ]))
    .await;
    let alice_id = h.account("alice", ALICE_UUID).await;
    let bob_id = h.account("bob", BOB_UUID).await;
    h.local_account("carol").await;
    for id in [alice_id, bob_id] {
        h.set_verified(id).await;
    }
    h.set_status(alice_id, UserStatus::Locked).await;

    h.run_one().await;
    assert_eq!(h.take_changes(), []);
    for id in [alice_id, bob_id] {
        assert!(h.user(id).await.email_verified_at.is_some());
    }
}

/// Two replicas run the job at the same time: one of them changed the address.
#[tokio::test]
async fn two_runs_at_once_tell_a_change_once() {
    let h = build(Setup::open_ldap(vec![
        alice().with_values("mail", &["alice.new@example.com"]),
    ]))
    .await;
    let alice_id = h.account("alice", ALICE_UUID).await;
    h.set_verified(alice_id).await;
    let (one, two) = tokio::join!(h.run(), h.run());
    assert_eq!(one.reports.len() + two.reports.len(), 2, "both ran");
    assert_eq!(h.user(alice_id).await.email, "alice.new@example.com");
    assert_eq!(h.take_changes().len(), 1);
}

/// A name that differs from the account's only in case is the account's own, not
/// a collision with anyone.
#[tokio::test]
async fn a_case_only_change_to_ones_own_name_is_applied() {
    let h = build(Setup::open_ldap(vec![
        alice().with_values("uid", &["Alice"]),
    ]))
    .await;
    let alice_id = h.account("alice", ALICE_UUID).await;
    let report = h.run_one().await;
    assert_eq!(report.attributes_skipped, 0);
    assert_eq!(h.user(alice_id).await.username, "Alice");
}

// ---------------------------------------------------------------------------
// Group mapping
// ---------------------------------------------------------------------------

#[tokio::test]
async fn the_group_mapping_follows_the_directory_on_every_run() {
    let mut setup = Setup::open_ldap(vec![alice(), Entry::group("staff", &[ALICE_DN])]);
    setup.mapped = true;
    let h = build(setup).await;
    let alice_id = h.account("alice", ALICE_UUID).await;
    h.groups
        .add_member(h.tenant_id, alice_id, h.ops)
        .await
        .unwrap();

    let report = h.run_one().await;
    assert_eq!(report.memberships_changed, 1);
    assert_eq!(
        h.group_ids(alice_id).await,
        BTreeSet::from([h.staff, h.ops])
    );
    let rows = h.rows_for(AUDIT_GROUPS_MAPPED, alice_id).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].metadata["source"], "sync");
    assert!(h.flushes.lock().unwrap().contains(&(h.tenant_id, alice_id)));

    // The directory takes her out of `staff`: the next run takes the
    // directory-sourced membership away and leaves the manual one.
    h.server
        .set_entries(vec![alice(), Entry::group("staff", &[])]);
    h.age().await;
    let report = h.run_one().await;
    assert_eq!(report.memberships_changed, 1);
    assert_eq!(h.group_ids(alice_id).await, BTreeSet::from([h.ops]));
}

/// TA-03 (F-04, M-4): a refused membership is left out. The account is synced,
/// the run is complete, and the next runs neither ask nor write a row again.
#[tokio::test]
async fn a_refused_membership_is_skipped_and_the_run_goes_on() {
    const GRANT: &str = "grant.pre_assign";
    let (gate, seen) = event_gate::denying(&[GRANT]);
    let mut setup = Setup::open_ldap(vec![
        alice().with_values("displayName", &["Alice Changed"]),
        Entry::group("staff", &[ALICE_DN]),
    ]);
    setup.mapped = true;
    setup.gate = gate;
    let h = build(setup).await;
    let role = h
        .roles
        .create(axiam_core::models::role::CreateRole {
            tenant_id: h.tenant_id,
            name: "payroll".into(),
            description: String::new(),
            is_global: true,
        })
        .await
        .unwrap()
        .id;
    h.roles
        .assign_to_group(
            h.tenant_id,
            h.staff,
            role,
            axiam_core::models::role::AssignmentScope::global(),
        )
        .await
        .unwrap();
    let alice_id = h.account("alice", ALICE_UUID).await;

    for _ in 0..3 {
        let report = h.run_one().await;
        assert_eq!(report.accounts_skipped, 0);
        assert!(h.group_ids(alice_id).await.is_empty());
        h.age().await;
    }
    assert_eq!(event_gate::events(&seen), [GRANT]);
    assert_eq!(event_gate::calls(&seen, GRANT)[0]["door"], "directory");
    let rows = h
        .rows_for(
            axiam_core::models::directory_sync::AUDIT_GROUPS_REFUSED,
            alice_id,
        )
        .await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].metadata["source"], "sync");
    assert_eq!(
        rows[0].metadata["groups_refused"],
        serde_json::json!([h.staff])
    );
}

/// One user's mapping failing skips that user — and only that user: their
/// attributes are not touched either, and the run is reported as partial with a
/// full run owed.
#[tokio::test]
async fn a_failed_mapping_skips_that_user_only() {
    let mut setup = Setup::open_ldap(vec![
        alice().with_values("displayName", &["Alice Changed"]),
        bob().with_values("displayName", &["Bob Changed"]),
        Entry::group("staff", &[]),
    ]);
    setup.mapped = true;
    setup.depth = 0;
    // Alice's group lookup fails, however often it is retried; Bob's works.
    setup.script.fail_group_searches_matching = Some("uid=alice".into());
    let h = build(setup).await;
    let alice_id = h.account("alice", ALICE_UUID).await;
    let bob_id = h.account("bob", BOB_UUID).await;

    let mut summary = h.run().await;
    assert!(summary.failures.is_empty());
    let report = summary.reports.remove(0);
    assert_eq!(report.accounts_skipped, 1);
    assert_eq!(report.attributes_updated, 1);

    // Alice was skipped entirely — her attributes too; Bob was refreshed.
    assert_eq!(
        h.user(alice_id).await.metadata["oidc"]["name"],
        "Test alice"
    );
    assert_eq!(h.user(bob_id).await.metadata["oidc"]["name"], "Bob Changed");
    assert_eq!(h.status(alice_id).await, UserStatus::Active);

    let skipped = h.rows(AUDIT_SYNC_USER_SKIPPED).await;
    assert_eq!(skipped.len(), 1);
    assert_eq!(skipped[0].resource_id, Some(alice_id));
    assert_eq!(skipped[0].metadata["reason"], "group_mapping_not_applied");

    let state = h.state().await;
    assert_eq!(state.last_result, Some(DirectorySyncResult::Partial));
    assert!(
        state.full_required,
        "the skipped account is owed a full run"
    );
}

// ---------------------------------------------------------------------------
// The incremental run
// ---------------------------------------------------------------------------

/// Only an entry changed at or after the watermark **and** owned by a marked
/// account is acted on. Carol's entry is older than the watermark, so her stale
/// account is left alone; Bob's entry changed but no account is marked with it,
/// so nothing is created, linked or marked; the watermark moves to the newest
/// timestamp read.
#[tokio::test]
async fn an_incremental_run_picks_up_a_change_and_ignores_entries_nobody_owns() {
    let h = build(Setup::open_ldap(vec![
        alice()
            .with_values("mail", &["alice.new@example.com"])
            .with_values("modifyTimestamp", &["20261003130000Z"]),
        bob().with_values("modifyTimestamp", &["20261003130500Z"]),
        person("carol", CAROL_UUID)
            .with_values("mail", &["carol.new@example.com"])
            .with_values("modifyTimestamp", &["20261003100000Z"]),
    ]))
    .await;
    let alice_id = h.account("alice", ALICE_UUID).await;
    let carol_id = h.account("carol", CAROL_UUID).await;
    let marked_before = h.marked_count().await;
    h.resume_from("20261003120000Z", None).await;

    let before = h.event_count();
    let report = h.run_one().await;
    assert_eq!(report.run, RunKind::Incremental);
    assert!(!report.fell_back_to_full);
    assert_eq!(report.accounts_examined, 1, "only alice's entry is owned");

    assert_eq!(h.user(alice_id).await.email, "alice.new@example.com");
    assert_eq!(
        h.user(carol_id).await.email,
        "carol@example.com",
        "an entry older than the watermark is not looked at"
    );
    assert_eq!(
        h.marked_count().await,
        marked_before,
        "nothing is created or linked"
    );
    assert!(
        h.users
            .get_by_directory_external_id(h.tenant_id, BOB_UUID)
            .await
            .unwrap()
            .is_none()
    );
    assert!(h.users.get_by_username(h.tenant_id, "bob").await.is_err());

    // One search, the `>=` filter on the stored watermark, under the base.
    let sent = h.searches_since(before);
    assert_eq!(sent.len(), 1);
    assert!(sent[0].0.eq_ignore_ascii_case(BASE_DN));
    assert_eq!(sent[0].1, LdapSearchScope::Subtree);
    assert_eq!(
        sent[0].2,
        LdapFilter::GreaterOrEqual("modifyTimestamp".into(), "20261003120000Z".into())
    );

    // Every entry read moves the watermark, owned or not.
    let state = h.state().await;
    assert_eq!(state.watermark.as_deref(), Some("20261003130500Z"));
    assert!(!state.full_required);
    assert_eq!(state.last_result, Some(DirectorySyncResult::Ok));
}

/// Deletions are invisible to an incremental search: an account whose entry is
/// gone is **not** deactivated by it. That is the full run's conclusion alone.
#[tokio::test]
async fn an_incremental_run_never_concludes_that_an_entry_vanished() {
    let h = build(Setup::open_ldap(vec![
        bob().with_values("modifyTimestamp", &["20261003130000Z"]),
    ]))
    .await;
    let gone = h.account("alice", ALICE_UUID).await;
    h.account("bob", BOB_UUID).await;
    h.resume_from("20261003120000Z", None).await;

    let report = h.run_one().await;
    assert_eq!(report.run, RunKind::Incremental);
    assert_eq!(report.deactivated_vanished, 0);
    assert_eq!(h.status(gone).await, UserStatus::Active);
    assert!(h.rows(AUDIT_ACCOUNT_DEACTIVATED).await.is_empty());
}

/// A disabled entry is a positive statement by the directory, so an incremental
/// run acts on it.
#[tokio::test]
async fn an_incremental_run_deactivates_an_entry_the_directory_disabled() {
    let h = build(Setup::open_ldap(vec![
        alice()
            .with_values("pwdAccountLockedTime", &["000001010000Z"])
            .with_values("modifyTimestamp", &["20261003130000Z"]),
    ]))
    .await;
    let alice_id = h.account("alice", ALICE_UUID).await;
    h.resume_from("20261003120000Z", None).await;

    let report = h.run_one().await;
    assert_eq!(report.run, RunKind::Incremental);
    assert_eq!(report.deactivated_disabled, 1);
    assert_eq!(h.status(alice_id).await, UserStatus::Inactive);
    assert_eq!(
        h.rows_for(AUDIT_ACCOUNT_DEACTIVATED, alice_id).await[0].metadata["run"],
        "incremental"
    );
}

/// A timed lockout (ppolicy writes a generalized time after failed binds) is not
/// a disable, in the full run: an outsider can trigger one by guessing passwords
/// against the directory, and sync never re-enables.
#[tokio::test]
async fn a_temporary_lockout_leaves_the_account_active_in_a_full_run() {
    let recent = (Utc::now() - Age::minutes(3))
        .format("%Y%m%d%H%M%SZ")
        .to_string();
    let h = build(Setup::open_ldap(vec![
        alice().with_values("pwdAccountLockedTime", &["20200101000000Z"]),
        bob().with_values("pwdAccountLockedTime", &[&recent]),
        person("carol", CAROL_UUID).with_values("pwdAccountLockedTime", &["000001010000Z"]),
    ]))
    .await;
    let alice_id = h.account("alice", ALICE_UUID).await;
    let bob_id = h.account("bob", BOB_UUID).await;
    let carol_id = h.account("carol", CAROL_UUID).await;
    let (alice_session, _) = h.live_session(alice_id).await;
    let (bob_session, _) = h.live_session(bob_id).await;
    let alice_before = h.user(alice_id).await;
    let bob_before = h.user(bob_id).await;

    let report = h.run_one().await;
    assert_eq!(report.run, RunKind::Full);
    assert_eq!(report.deactivated_disabled, 1, "only the permanent lock");

    for (id, before, session) in [
        (alice_id, alice_before, alice_session),
        (bob_id, bob_before, bob_session),
    ] {
        let after = h.user(id).await;
        assert_eq!(after.status, UserStatus::Active);
        assert_eq!(after.updated_at, before.updated_at, "not even written");
        assert!(account_may_act(&after).is_ok());
        assert!(h.sessions.get_by_id(h.tenant_id, session).await.is_ok());
        assert!(h.rows_for(AUDIT_ACCOUNT_DEACTIVATED, id).await.is_empty());
    }
    assert_eq!(h.status(carol_id).await, UserStatus::Inactive);
}

/// The same distinction in the incremental run.
#[tokio::test]
async fn a_temporary_lockout_leaves_the_account_active_in_an_incremental_run() {
    let recent = (Utc::now() - Age::minutes(3))
        .format("%Y%m%d%H%M%SZ")
        .to_string();
    let h = build(Setup::open_ldap(vec![
        alice()
            .with_values("pwdAccountLockedTime", &["20200101000000Z"])
            .with_values("modifyTimestamp", &["20261003130000Z"]),
        bob()
            .with_values("pwdAccountLockedTime", &[&recent])
            .with_values("modifyTimestamp", &["20261003130000Z"]),
        person("carol", CAROL_UUID)
            .with_values("pwdAccountLockedTime", &["000001010000Z"])
            .with_values("modifyTimestamp", &["20261003130000Z"]),
    ]))
    .await;
    let alice_id = h.account("alice", ALICE_UUID).await;
    let bob_id = h.account("bob", BOB_UUID).await;
    let carol_id = h.account("carol", CAROL_UUID).await;
    h.resume_from("20261003120000Z", None).await;
    let alice_before = h.user(alice_id).await;
    let bob_before = h.user(bob_id).await;

    let report = h.run_one().await;
    assert_eq!(report.run, RunKind::Incremental);
    assert_eq!(report.deactivated_disabled, 1, "only the permanent lock");
    for (id, before) in [(alice_id, alice_before), (bob_id, bob_before)] {
        let after = h.user(id).await;
        assert_eq!(after.status, UserStatus::Active);
        assert_eq!(after.updated_at, before.updated_at);
        assert!(h.rows_for(AUDIT_ACCOUNT_DEACTIVATED, id).await.is_empty());
    }
    assert_eq!(h.status(carol_id).await, UserStatus::Inactive);
}

/// The bound: what was read is applied (each entry is a positive statement),
/// the watermark does not move, and the next run is a full one.
#[tokio::test]
async fn an_incremental_run_over_the_bound_applies_the_prefix_and_owes_a_full_run() {
    let entries: Vec<Entry> = [
        ("alice", ALICE_UUID),
        ("bob", BOB_UUID),
        ("carol", CAROL_UUID),
        ("dave", DAVE_UUID),
    ]
    .into_iter()
    .map(|(uid, uuid)| {
        person(uid, uuid)
            .with_values("mail", &[&format!("{uid}.new@example.com")])
            .with_values("modifyTimestamp", &["20261003130000Z"])
    })
    .collect();
    let mut setup = Setup::open_ldap(entries);
    setup.limits.max_changed_entries = 2;
    let h = build(setup).await;
    let mut ids = Vec::new();
    for (uid, uuid) in [
        ("alice", ALICE_UUID),
        ("bob", BOB_UUID),
        ("carol", CAROL_UUID),
        ("dave", DAVE_UUID),
    ] {
        ids.push(h.account(uid, uuid).await);
    }
    h.resume_from("20261003120000Z", None).await;

    let report = h.run_one().await;
    assert_eq!(report.run, RunKind::Incremental);
    assert!(report.bound_hit);
    assert_eq!(report.attributes_updated, 2, "the prefix was applied");

    let state = h.state().await;
    assert!(state.full_required);
    assert_eq!(
        state.watermark.as_deref(),
        Some("20261003120000Z"),
        "not advanced"
    );

    // The next due run is a full one, and it brings the other two up to date.
    h.age().await;
    let next = h.run_one().await;
    assert_eq!(next.run, RunKind::Full);
    assert_eq!(next.attributes_updated, 2);
    let state = h.state().await;
    assert!(!state.full_required);
    assert!(state.last_full_run_at.is_some());
}

// ---------------------------------------------------------------------------
// Active Directory: the watermark and the server
// ---------------------------------------------------------------------------

const DC1: &str = "CN=NTDS Settings,CN=DC1,CN=Servers,CN=Site,CN=Sites";
const DC2: &str = "CN=NTDS Settings,CN=DC2,CN=Servers,CN=Site,CN=Sites";

async fn ad_harness() -> (Harness, Uuid, Uuid) {
    let h = build(Setup::active_directory(vec![
        Entry::ad_person("alice", &alice_password(), ad_guid(0x11), 10),
        Entry::ad_person("bob", &alice_password(), ad_guid(0x22), 20),
    ]))
    .await;
    h.server
        .set_root_dse(&[("highestCommittedUSN", "100"), ("dsServiceName", DC1)]);
    let alice_id = h.account("alice", &ad_marker(ad_guid(0x11))).await;
    let bob_id = h.account("bob", &ad_marker(ad_guid(0x22))).await;
    (h, alice_id, bob_id)
}

/// The full run stores `highestCommittedUSN` from the rootDSE (read before the
/// lookups) and the server's identity; the next run is incremental on `uSNChanged`
/// from that number, and the filter the server parsed says so.
#[tokio::test]
async fn the_active_directory_watermark_is_the_root_dse_usn_of_the_same_server() {
    let (h, alice_id, bob_id) = ad_harness().await;

    let before = h.event_count();
    let first = h.run_one().await;
    assert_eq!(first.run, RunKind::Full);
    let sent = h.searches_since(before);
    // The rootDSE is read first, then one lookup per account by objectGUID.
    assert_eq!(sent[0].0, "");
    assert_eq!(sent[0].1, LdapSearchScope::Base);
    assert_eq!(
        sent.iter()
            .filter(|s| is_lookup(&s.2, "objectGUID"))
            .count(),
        2
    );
    let state = h.state().await;
    assert_eq!(state.watermark.as_deref(), Some("100"));
    assert_eq!(state.server_identity.as_deref(), Some(DC1));
    assert!(state.last_full_run_at.is_some());

    // The directory changes alice (USN 150) and the server's mark moves on.
    h.server.set_entries(vec![
        Entry::ad_person("alice", &alice_password(), ad_guid(0x11), 150)
            .with_values("mail", &["alice.new@example.com"]),
        Entry::ad_person("bob", &alice_password(), ad_guid(0x22), 20),
    ]);
    h.server
        .set_root_dse(&[("highestCommittedUSN", "160"), ("dsServiceName", DC1)]);
    h.age().await;
    let before = h.event_count();
    let second = h.run_one().await;
    assert_eq!(second.run, RunKind::Incremental);
    assert!(!second.fell_back_to_full);
    let sent = h.searches_since(before);
    assert_eq!(sent.len(), 2, "the rootDSE and one changed-since search");
    assert_eq!(
        sent[1].2,
        LdapFilter::GreaterOrEqual("uSNChanged".into(), "100".into())
    );
    assert_eq!(h.user(alice_id).await.email, "alice.new@example.com");
    assert_eq!(h.user(bob_id).await.email, "bob@example.com");
    assert_eq!(h.state().await.watermark.as_deref(), Some("160"));
}

#[tokio::test]
async fn a_different_directory_server_falls_back_to_a_full_run() {
    let (h, alice_id, _) = ad_harness().await;
    h.run_one().await;

    // Another domain controller answers: its USNs are not ours.
    h.server
        .set_root_dse(&[("highestCommittedUSN", "7"), ("dsServiceName", DC2)]);
    h.server.set_entries(vec![
        Entry::ad_person("alice", &alice_password(), ad_guid(0x11), 3)
            .with_values("mail", &["alice.moved@example.com"]),
        Entry::ad_person("bob", &alice_password(), ad_guid(0x22), 4),
    ]);
    h.age().await;
    let before = h.event_count();
    let report = h.run_one().await;
    assert_eq!(report.run, RunKind::Full);
    assert!(report.fell_back_to_full);
    let sent = h.searches_since(before);
    assert!(sent.iter().all(|s| !is_ge(&s.2, "uSNChanged")));
    assert_eq!(
        sent.iter()
            .filter(|s| is_lookup(&s.2, "objectGUID"))
            .count(),
        2
    );
    // The full run caught the change an incremental search on a stale watermark
    // (100 against USN 3) would have missed, and re-anchored the state.
    assert_eq!(h.user(alice_id).await.email, "alice.moved@example.com");
    let state = h.state().await;
    assert_eq!(state.server_identity.as_deref(), Some(DC2));
    assert_eq!(state.watermark.as_deref(), Some("7"));
}

#[tokio::test]
async fn a_root_dse_without_a_usn_falls_back_to_a_full_run_and_keeps_doing_so() {
    let (h, _, _) = ad_harness().await;
    h.run_one().await;

    h.server.set_root_dse(&[("dsServiceName", DC1)]);
    h.age().await;
    let report = h.run_one().await;
    assert_eq!(report.run, RunKind::Full);
    assert!(report.fell_back_to_full);
    // Nothing usable was read, so nothing is stored to resume from.
    assert!(h.state().await.watermark.is_none());

    h.age().await;
    let again = h.run_one().await;
    assert_eq!(again.run, RunKind::Full);
}

/// A server that hides its rootDSE cannot give a watermark: the incremental run
/// is replaced by a full one rather than trusted.
#[tokio::test]
async fn an_unreadable_root_dse_falls_back_to_a_full_run() {
    let h = build(Setup::active_directory(vec![Entry::ad_person(
        "alice",
        &alice_password(),
        ad_guid(0x11),
        10,
    )]))
    .await;
    // `set_root_dse` is never called: the server answers noSuchObject.
    let alice_id = h.account("alice", &ad_marker(ad_guid(0x11))).await;
    h.resume_from("100", Some(DC1)).await;

    let report = h.run_one().await;
    assert_eq!(report.run, RunKind::Full);
    assert!(report.fell_back_to_full);
    assert_eq!(h.status(alice_id).await, UserStatus::Active);
    assert!(h.state().await.watermark.is_none());
}

/// `objectGUID` is binary. The lookup the engine sends carries the little-endian
/// octets of the account's stored identifier, every one escaped; the server
/// parses back exactly those octets, whatever filter syntax they resemble.
#[tokio::test]
async fn an_object_guid_lookup_reaches_the_server_as_little_endian_octets() {
    let hostile: [u8; 16] = [
        0x2a, 0x28, 0x29, 0x5c, 0x00, 0x41, 0x42, 0x43, 0x44, 0x2a, 0x29, 0x28, 0x5c, 0x5c, 0x00,
        0x7f,
    ];
    let h = build(Setup::active_directory(vec![
        Entry::ad_person("alice", &alice_password(), hostile, 10),
        Entry::ad_person("bob", &alice_password(), ad_guid(0x22), 20),
    ]))
    .await;
    h.server
        .set_root_dse(&[("highestCommittedUSN", "100"), ("dsServiceName", DC1)]);
    let alice_id = h.account("alice", &ad_marker(hostile)).await;

    let before = h.event_count();
    let report = h.run_one().await;
    assert_eq!(report.accounts_examined, 1);
    assert_eq!(
        h.status(alice_id).await,
        UserStatus::Active,
        "found, not vanished"
    );
    let expected: String = hostile.iter().map(|b| char::from(*b)).collect();
    let lookups: Vec<_> = h
        .searches_since(before)
        .into_iter()
        .filter(|s| is_lookup(&s.2, "objectGUID"))
        .collect();
    assert_eq!(lookups.len(), 1);
    assert_eq!(lookups[0].2, eq("objectGUID", &expected));
}

// ---------------------------------------------------------------------------
// The safety valve
// ---------------------------------------------------------------------------

/// Ten accounts, six of them gone from the directory: 60 %, and more than five.
/// Nothing is applied — not the deactivations, not the refresh of the four that
/// are still there — and the failure is on the summary, the state and the audit
/// log, once.
#[tokio::test]
async fn the_valve_trips_and_applies_nothing() {
    let present: Vec<Entry> = (0..4)
        .map(|i| {
            person(
                &format!("p{i}"),
                &format!("00000000-0000-4000-8000-0000000000{i:02}"),
            )
            .with_values("displayName", &["Changed"])
        })
        .collect();
    let h = build(Setup::open_ldap(present)).await;
    let mut ids = Vec::new();
    for i in 0..4 {
        ids.push(
            h.account(
                &format!("p{i}"),
                &format!("00000000-0000-4000-8000-0000000000{i:02}"),
            )
            .await,
        );
    }
    for i in 0..6 {
        ids.push(
            h.account(
                &format!("gone{i}"),
                &format!("00000000-0000-4000-8000-0000000001{i:02}"),
            )
            .await,
        );
    }
    let (session_id, _) = h.live_session(ids[9]).await;

    let summary = h.run().await;
    assert!(summary.reports.is_empty());
    assert_eq!(summary.failures.len(), 1);
    assert!(matches!(
        summary.failures[0].1,
        SyncError::SafetyValve {
            would_deactivate: 6,
            directory_accounts: 10
        }
    ));
    assert_eq!(
        summary.failure_message().as_deref(),
        Some("directory sync failed for 1 of 1 tenants (safety_valve)")
    );

    // No change at all.
    for id in &ids {
        assert_eq!(h.status(*id).await, UserStatus::Active);
    }
    assert_eq!(h.user(ids[0]).await.metadata["oidc"]["name"], "Test p0");
    assert!(h.sessions.get_by_id(h.tenant_id, session_id).await.is_ok());
    assert!(h.rows(AUDIT_ACCOUNT_DEACTIVATED).await.is_empty());
    assert!(h.rows(AUDIT_ACCOUNT_UPDATED).await.is_empty());

    let rows = h.rows(AUDIT_SYNC_SAFETY_VALVE).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].metadata["would_deactivate"], 6);
    assert_eq!(rows[0].metadata["directory_accounts"], 10);
    assert_eq!(rows[0].metadata["applied"], "nothing");
    let state = h.state().await;
    assert_eq!(state.last_result, Some(DirectorySyncResult::SafetyValve));
    assert!(state.full_required);
    assert!(
        state.last_full_run_at.is_none(),
        "it was not a complete run"
    );

    // Still tripped on the next attempt, still no change, and the audit log
    // does not repeat itself.
    h.age().await;
    let again = h.run().await;
    assert_eq!(again.failures.len(), 1);
    assert_eq!(h.rows(AUDIT_SYNC_SAFETY_VALVE).await.len(), 1);
    for id in &ids {
        assert_eq!(h.status(*id).await, UserStatus::Active);
    }
    assert!(h.missing().await.is_empty(), "no time is recorded");
}

/// The valve is for a mass disappearance, not a small one: four of ten is 40 %
/// but under the floor of five, so the run applies.
#[tokio::test]
async fn the_valve_does_not_trip_under_its_floor() {
    let h = build(Setup::open_ldap(vec![])).await;
    let mut ids = Vec::new();
    for i in 0..10 {
        ids.push(
            h.account(
                &format!("u{i}"),
                &format!("00000000-0000-4000-8000-0000000002{i:02}"),
            )
            .await,
        );
    }
    // The directory still has the last six.
    let still_there: Vec<Entry> = (4..10)
        .map(|i| {
            person(
                &format!("u{i}"),
                &format!("00000000-0000-4000-8000-0000000002{i:02}"),
            )
        })
        .collect();
    h.server.set_entries(still_there);

    let report = h.run_one().await;
    assert_eq!(report.deactivated_vanished, 4);
    for (i, id) in ids.iter().enumerate() {
        let expected = if i < 4 {
            UserStatus::Inactive
        } else {
            UserStatus::Active
        };
        assert_eq!(h.status(*id).await, expected);
    }
    assert!(h.rows(AUDIT_SYNC_SAFETY_VALVE).await.is_empty());
}

/// And not for a share at or under the percentage: with the floor lowered to
/// three and the share to 40 %, three of twelve is 25 %.
#[tokio::test]
async fn the_valve_does_not_trip_at_or_under_its_percentage() {
    let mut setup = Setup::open_ldap(vec![]);
    setup.limits.valve_percent = 40;
    setup.limits.valve_min_accounts = 3;
    let h = build(setup).await;
    let mut ids = Vec::new();
    for i in 0..12 {
        ids.push(
            h.account(
                &format!("u{i}"),
                &format!("00000000-0000-4000-8000-0000000003{i:02}"),
            )
            .await,
        );
    }
    h.server.set_entries(
        (3..12)
            .map(|i| {
                person(
                    &format!("u{i}"),
                    &format!("00000000-0000-4000-8000-0000000003{i:02}"),
                )
            })
            .collect(),
    );
    let report = h.run_one().await;
    assert_eq!(report.deactivated_vanished, 3);
    assert!(h.rows(AUDIT_SYNC_SAFETY_VALVE).await.is_empty());
}

/// An empty directory — an outage that answered, or a base DN pointed at
/// nothing — would be "every account vanished". The valve is what stands
/// between that and a disabled company.
#[tokio::test]
async fn an_empty_directory_does_not_disable_the_tenant() {
    let h = build(Setup::open_ldap(vec![])).await;
    let mut ids = Vec::new();
    for i in 0..8 {
        ids.push(
            h.account(
                &format!("u{i}"),
                &format!("00000000-0000-4000-8000-0000000004{i:02}"),
            )
            .await,
        );
    }
    let summary = h.run().await;
    assert!(matches!(
        summary.failures[0].1,
        SyncError::SafetyValve {
            would_deactivate: 8,
            directory_accounts: 8
        }
    ));
    for id in ids {
        assert_eq!(h.status(id).await, UserStatus::Active);
    }
}

// ---------------------------------------------------------------------------
// Federation links (H-135)
// ---------------------------------------------------------------------------

/// With a grace period of zero the next full run, which finds the entry still
/// gone, deletes the links; the run that deactivates never does.
#[tokio::test]
async fn without_a_grace_period_the_next_full_run_deletes_the_links() {
    let h = build(Setup {
        grace_days: 0,
        ..Setup::open_ldap(vec![bob()])
    })
    .await;
    let alice_id = h.account("alice", ALICE_UUID).await;
    let bob_id = h.account("bob", BOB_UUID).await;
    h.link(alice_id).await;
    h.link(bob_id).await;

    h.run_one().await;
    assert_eq!(h.status(alice_id).await, UserStatus::Inactive);
    assert_eq!(h.link_count(alice_id).await, 1, "suspended, not yet gone");

    h.age_full().await;
    h.run_one().await;
    assert_eq!(h.link_count(alice_id).await, 0);
    assert_eq!(h.link_count(bob_id).await, 1);
}

/// An account an earlier release deactivated has no recorded time: its period
/// starts at the first run of this one.
#[tokio::test]
async fn an_account_deactivated_without_a_recorded_time_gets_the_whole_period() {
    let h = build(Setup::open_ldap(vec![bob()])).await;
    let alice_id = h.account("alice", ALICE_UUID).await;
    h.account("bob", BOB_UUID).await;
    h.link(alice_id).await;
    h.set_status(alice_id, UserStatus::Inactive).await;
    assert!(h.missing().await.is_empty());

    h.run_one().await;
    assert_eq!(h.missing().await, vec![alice_id]);
    h.full_run_after(Age::days(6)).await;
    assert_eq!(h.link_count(alice_id).await, 1);
    h.full_run_after(Age::days(8)).await;
    assert_eq!(h.link_count(alice_id).await, 0);
}

/// Reactivating an account needs no link, and the grace period changes nothing
/// about it: an administrator sets it active and the links are still there.
#[tokio::test]
async fn an_account_reactivated_within_the_period_still_has_its_links() {
    let h = build(Setup::open_ldap(vec![bob()])).await;
    let alice_id = h.account("alice", ALICE_UUID).await;
    h.account("bob", BOB_UUID).await;
    h.link(alice_id).await;
    h.run_one().await;
    h.full_run_after(Age::days(3)).await;

    h.server.set_entries(vec![alice(), bob()]);
    h.set_status(alice_id, UserStatus::Active).await;
    h.full_run_after(Age::days(4)).await;
    assert_eq!(h.status(alice_id).await, UserStatus::Active);
    assert_eq!(h.link_count(alice_id).await, 1);
    assert!(h.missing().await.is_empty());
}

/// An incremental run that reads the entry stops the clock too.
#[tokio::test]
async fn an_incremental_run_that_sees_the_entry_forgets_when_it_was_missing() {
    let h = build(Setup::open_ldap(vec![bob()])).await;
    let alice_id = h.account("alice", ALICE_UUID).await;
    h.account("bob", BOB_UUID).await;
    h.run_one().await;
    assert_eq!(h.missing().await, vec![alice_id]);

    h.server.set_entries(vec![
        alice().with_values("modifyTimestamp", &["20990101000000Z"]),
        bob(),
    ]);
    h.resume_from("20000101000000Z", None).await;
    let report = h.run_one().await;
    assert_eq!(report.run, RunKind::Incremental);
    assert!(h.missing().await.is_empty());
}

/// #1121: the deactivation is immediate, the links wait for the grace period.
/// An entry that returns inside it finds them; one that vanishes again gets the
/// whole period again.
#[tokio::test]
async fn the_links_of_a_vanished_entry_survive_the_grace_period() {
    let h = build(Setup::open_ldap(vec![bob()])).await;
    let alice_id = h.account("alice", ALICE_UUID).await;
    h.account("bob", BOB_UUID).await;
    h.link(alice_id).await;

    h.run_one().await;
    assert_eq!(h.status(alice_id).await, UserStatus::Inactive);
    h.full_run_after(Age::days(1)).await;
    h.full_run_after(Age::days(6)).await;
    assert_eq!(h.link_count(alice_id).await, 1, "inside the grace period");

    // Back inside the period: nothing was lost, and the clock stops.
    h.server.set_entries(vec![alice(), bob()]);
    h.full_run_after(Age::days(6)).await;
    assert_eq!(h.link_count(alice_id).await, 1);

    // Gone again, long after the first time: the period starts anew.
    h.server.set_entries(vec![bob()]);
    h.full_run_after(Age::days(30)).await;
    h.full_run_after(Age::days(36)).await;
    assert_eq!(
        h.link_count(alice_id).await,
        1,
        "a new period of seven days"
    );
    h.full_run_after(Age::days(38)).await;
    assert_eq!(h.link_count(alice_id).await, 0);
}

/// A disable, by the directory or by an administrator, keeps the links: a
/// re-enabled account has them back.
#[tokio::test]
async fn a_disabled_account_keeps_its_links() {
    let h = build(Setup::open_ldap(vec![
        alice().with_values("pwdAccountLockedTime", &["000001010000Z"]),
        bob(),
    ]))
    .await;
    let alice_id = h.account("alice", ALICE_UUID).await;
    let bob_id = h.account("bob", BOB_UUID).await;
    h.link(alice_id).await;
    h.link(bob_id).await;
    h.set_status(bob_id, UserStatus::Inactive).await;

    h.run_one().await;
    h.age_full().await;
    h.run_one().await;
    assert_eq!(h.status(alice_id).await, UserStatus::Inactive);
    assert_eq!(h.status(bob_id).await, UserStatus::Inactive);
    assert_eq!(h.link_count(alice_id).await, 1);
    assert_eq!(h.link_count(bob_id).await, 1);

    // The entry was gone for one run and is back: nothing was lost.
    h.server.set_entries(vec![bob()]);
    h.set_status(alice_id, UserStatus::Active).await;
    h.age_full().await;
    h.run_one().await;
    h.server.set_entries(vec![alice(), bob()]);
    h.set_status(alice_id, UserStatus::Active).await;
    h.age_full().await;
    h.run_one().await;
    assert_eq!(h.status(alice_id).await, UserStatus::Active);
    assert_eq!(h.link_count(alice_id).await, 1);
}

/// The deletion decides on the stored row: an account that is live again, or
/// that carries another marker by then, keeps its links.
#[tokio::test]
async fn the_deletion_itself_refuses_a_live_or_relinked_account() {
    let h = build(Setup::open_ldap(vec![bob()])).await;
    let alice_id = h.account("alice", ALICE_UUID).await;
    h.link(alice_id).await;
    let since = h
        .users
        .mark_directory_account_missing(h.tenant_id, alice_id, ALICE_UUID, Utc::now())
        .await
        .unwrap()
        .unwrap();
    let delete = |marker: &'static str| {
        h.users
            .delete_links_of_vanished_directory_account(h.tenant_id, alice_id, marker, since)
    };
    assert_eq!(delete(ALICE_UUID).await.unwrap(), 0, "active");
    h.set_status(alice_id, UserStatus::Inactive).await;
    assert_eq!(delete(BOB_UUID).await.unwrap(), 0, "another entry");
    let another_time = h
        .users
        .delete_links_of_vanished_directory_account(
            h.tenant_id,
            alice_id,
            ALICE_UUID,
            since - Age::days(1),
        )
        .await
        .unwrap();
    assert_eq!(another_time, 0, "not the recorded time");
    // Seen again meanwhile: the time the caller read is gone.
    h.users
        .clear_directory_account_missing(h.tenant_id, alice_id)
        .await
        .unwrap();
    assert_eq!(delete(ALICE_UUID).await.unwrap(), 0, "seen again");
    h.users
        .mark_directory_account_missing(h.tenant_id, alice_id, ALICE_UUID, since)
        .await
        .unwrap();
    assert_eq!(h.link_count(alice_id).await, 1);
    assert_eq!(delete(ALICE_UUID).await.unwrap(), 1);
    assert_eq!(h.link_count(alice_id).await, 0);
}

/// A wrong base DN answers "not found" for everyone. With nobody present there
/// is no evidence that anyone left, however small the tenant.
#[tokio::test]
async fn a_run_that_finds_nobody_deletes_no_link() {
    let h = build(Setup::open_ldap(vec![])).await;
    let alice_id = h.account("alice", ALICE_UUID).await;
    h.link(alice_id).await;
    for _ in 0..3 {
        h.run_one().await;
        h.age_full().await;
    }
    assert!(h.missing().await.is_empty(), "no time is recorded");
    // Nor is a recorded one used.
    h.users
        .mark_directory_account_missing(h.tenant_id, alice_id, ALICE_UUID, Utc::now())
        .await
        .unwrap();
    h.full_run_after(Age::days(30)).await;
    assert_eq!(h.status(alice_id).await, UserStatus::Inactive);
    assert_eq!(h.link_count(alice_id).await, 1);
}

/// The safety valve covers the links too, on its own thresholds: too many of
/// them at once are kept, and the rest of the run is applied.
#[tokio::test]
async fn the_valve_keeps_the_links_when_too_many_would_go() {
    let h = build(Setup::open_ldap(vec![bob()])).await;
    let bob_id = h.account("bob", BOB_UUID).await;
    let carol_id = h.account("carol", CAROL_UUID).await;
    let mut gone = Vec::new();
    for i in 0..5 {
        let id = h
            .account(
                &format!("u{i}"),
                &format!("00000000-0000-4000-8000-0000000005{i:02}"),
            )
            .await;
        h.link(id).await;
        h.set_status(id, UserStatus::Inactive).await;
        gone.push(id);
    }

    let report = h.run_one().await;
    assert_eq!(report.deactivated_vanished, 1, "carol is still handled");
    let report = h.full_run_after(Age::days(8)).await;
    assert_eq!(report.link_deletions_withheld, 5, "due, and too many");
    assert_eq!(h.status(carol_id).await, UserStatus::Inactive);
    assert_eq!(h.status(bob_id).await, UserStatus::Active);
    for id in gone {
        assert_eq!(h.link_count(id).await, 1);
    }
}

// ---------------------------------------------------------------------------
// Errors change nothing
// ---------------------------------------------------------------------------

#[tokio::test]
async fn an_unreachable_directory_changes_nothing_and_is_a_reported_failure() {
    let h = build(Setup::open_ldap(vec![])).await;
    let alice_id = h.account("alice", ALICE_UUID).await;
    let (session_id, _) = h.live_session(alice_id).await;
    // The directory goes away.
    let Harness {
        sync,
        users,
        sessions,
        states,
        tenant_id,
        server,
        ..
    } = h;
    drop(server);

    let summary = sync.run_due().await.unwrap();
    assert!(summary.reports.is_empty());
    assert_eq!(summary.failures.len(), 1);
    assert!(matches!(
        summary.failures[0].1,
        SyncError::Directory(DirectoryAuthError::Unavailable)
    ));
    assert_eq!(
        summary.failure_message().as_deref(),
        Some("directory sync failed for 1 of 1 tenants (directory_unavailable)")
    );

    // Nothing changed — an absent directory is not an empty one.
    let user = users.get_by_id(tenant_id, alice_id).await.unwrap();
    assert_eq!(user.status, UserStatus::Active);
    assert!(sessions.get_by_id(tenant_id, session_id).await.is_ok());
    let state = states.get(tenant_id).await.unwrap().unwrap();
    assert_eq!(state.last_result, Some(DirectorySyncResult::Failed));
    assert!(state.last_attempt_at.is_some());
    assert!(state.last_full_run_at.is_none());
}

/// The directory fails **part-way through the reads**. Two accounts, both gone
/// from it: the first lookup completes ("not found"), the second fails. Because
/// the run reads everything before it writes anything, the first is not
/// deactivated on its own.
#[tokio::test]
async fn a_failure_part_way_through_the_reads_applies_nothing() {
    let mut setup = Setup::open_ldap(vec![]);
    setup.script.fail_user_searches_from = Some(1);
    let h = build(setup).await;
    let a = h.account("alice", ALICE_UUID).await;
    let b = h.account("bob", BOB_UUID).await;

    let summary = h.run().await;
    assert_eq!(summary.failures.len(), 1);
    assert!(matches!(
        summary.failures[0].1,
        SyncError::Directory(DirectoryAuthError::Unavailable)
    ));
    assert_eq!(h.status(a).await, UserStatus::Active);
    assert_eq!(h.status(b).await, UserStatus::Active);
    assert!(h.rows(AUDIT_ACCOUNT_DEACTIVATED).await.is_empty());
    assert!(h.missing().await.is_empty(), "no time is recorded");
}

/// A service account that may not search is a configuration fault, not an empty
/// directory.
#[tokio::test]
async fn a_service_account_without_read_rights_is_a_failure_not_a_vanishing() {
    let mut setup = Setup::open_ldap(vec![alice()]);
    setup.script.search_done = Some((LdapResultCode::InsufficentAccessRights, vec![]));
    let h = build(setup).await;
    let alice_id = h.account("alice", ALICE_UUID).await;
    let summary = h.run().await;
    assert!(matches!(
        summary.failures[0].1,
        SyncError::Directory(DirectoryAuthError::Misconfigured)
    ));
    assert_eq!(h.status(alice_id).await, UserStatus::Active);
}

/// Two entries with one identifier is a directory fault. The account is skipped,
/// not read as vanished, and the run is partial.
#[tokio::test]
async fn an_ambiguous_identifier_skips_the_account_and_is_not_a_vanishing() {
    let twin = Entry::person("alice-twin", &alice_password(), ALICE_UUID);
    let h = build(Setup::open_ldap(vec![alice(), twin, bob()])).await;
    let alice_id = h.account("alice", ALICE_UUID).await;
    h.account("bob", BOB_UUID).await;
    let mut summary = h.run().await;
    let report = summary.reports.remove(0);
    assert_eq!(report.accounts_skipped, 1);
    assert_eq!(h.status(alice_id).await, UserStatus::Active);
    let state = h.state().await;
    assert_eq!(state.last_result, Some(DirectorySyncResult::Partial));
    assert!(state.full_required);
}

/// An identifier that cannot be put in a filter is a question that was not
/// asked: the account is skipped and nothing is sent for it.
#[tokio::test]
async fn an_identifier_that_cannot_be_asked_for_is_skipped_not_vanished() {
    let h = build(Setup::active_directory(vec![])).await;
    h.server
        .set_root_dse(&[("highestCommittedUSN", "100"), ("dsServiceName", DC1)]);
    // An AD tenant whose marker is not a GUID (a row from another kind, say).
    let odd = h.account("odd", "not-a-guid").await;
    let before = h.event_count();
    let mut summary = h.run().await;
    let report = summary.reports.remove(0);
    assert_eq!(report.accounts_skipped, 1);
    assert_eq!(h.status(odd).await, UserStatus::Active);
    assert!(
        h.searches_since(before)
            .iter()
            .all(|s| !is_lookup(&s.2, "objectGUID")),
        "nothing was asked about it"
    );
}

// ---------------------------------------------------------------------------
// Which tenants, and which accounts
// ---------------------------------------------------------------------------

/// A tenant with no directory has no row to be listed by, and one whose
/// directory is disabled is not listed: neither costs a connection, a state row
/// or an audit row.
#[tokio::test]
async fn a_tenant_without_a_directory_or_with_it_disabled_is_skipped_without_a_connection() {
    let h = build(Setup::open_ldap(vec![])).await;
    let alice_id = h.account("alice", ALICE_UUID).await;
    // Disable the directory.
    let mut config = h
        .config_repo
        .get_by_tenant(h.tenant_id)
        .await
        .unwrap()
        .unwrap();
    config.enabled = false;
    h.config_repo
        .update(NewDirectoryConfig {
            tenant_id: config.tenant_id,
            enabled: false,
            kind: config.kind,
            url: config.url,
            start_tls: config.start_tls,
            bind_dn: config.bind_dn,
            bind_secret: None,
            base_dn: config.base_dn,
            user_filter: config.user_filter,
            user_attribute_map: config.user_attribute_map,
            group_base_dn: config.group_base_dn,
            group_filter: config.group_filter,
            group_member_attribute: config.group_member_attribute,
            group_nesting_depth: config.group_nesting_depth,
            group_mappings: config.group_mappings,
            sync_interval_secs: config.sync_interval_secs,
            link_deletion_grace_days: config.link_deletion_grace_days,
            jit_provisioning: config.jit_provisioning,
            trust_anchors_pem: config.trust_anchors_pem,
        })
        .await
        .unwrap();

    let summary = h.run().await;
    assert!(summary.reports.is_empty() && summary.failures.is_empty());
    assert_eq!(summary.not_due, 0);
    assert_eq!(h.server.connections(), 0);
    assert!(h.states.get(h.tenant_id).await.unwrap().is_none());
    assert_eq!(h.status(alice_id).await, UserStatus::Active);

    // And a deployment where no tenant has a directory at all.
    let none = build(Setup::open_ldap(vec![])).await;
    none.config_repo.delete(none.tenant_id).await.unwrap();
    let summary = none.run().await;
    assert!(summary.reports.is_empty() && summary.failures.is_empty());
    assert_eq!(none.server.connections(), 0);
}

#[tokio::test]
async fn a_tenant_that_is_not_yet_due_is_left_alone() {
    let h = build(Setup::open_ldap(vec![])).await;
    h.account("alice", ALICE_UUID).await;
    h.run_one().await;
    let connections = h.server.connections();

    let summary = h.run().await;
    assert_eq!(summary.not_due, 1);
    assert!(summary.reports.is_empty() && summary.failures.is_empty());
    assert_eq!(h.server.connections(), connections);
}

/// A local account is none of the job's business, whatever the directory says —
/// including when the directory holds an entry with the same address.
#[tokio::test]
async fn a_local_account_is_never_touched() {
    let h = build(Setup::open_ldap(vec![
        person("mallory", "00000000-0000-4000-8000-0000000000aa")
            .with_values("mail", &["local-admin@example.com"])
            .with_values("pwdAccountLockedTime", &["000001010000Z"]),
    ]))
    .await;
    let local = h.local_account("local-admin").await;
    let (session_id, _) = h.live_session(local.id).await;
    h.account("alice", ALICE_UUID).await;
    h.set_status(local.id, UserStatus::Active).await;
    let before = h.user(local.id).await;

    h.run_one().await;

    let after = h.user(local.id).await;
    assert_eq!(after.status, UserStatus::Active);
    assert_eq!(after.updated_at, before.updated_at, "not even written");
    assert_eq!(after.directory_external_id, None, "never linked");
    assert_eq!(after.password_hash, before.password_hash);
    assert!(h.sessions.get_by_id(h.tenant_id, session_id).await.is_ok());
}

/// Whatever the directory says, no row goes away and no account becomes
/// `Deleted`: the only status the job writes is `Inactive`.
#[tokio::test]
async fn no_row_is_removed_and_no_account_is_deleted() {
    let h = build(Setup::open_ldap(vec![
        alice().with_values("pwdAccountLockedTime", &["000001010000Z"]),
    ]))
    .await;
    let ids = vec![
        h.account("alice", ALICE_UUID).await,
        h.account("bob", BOB_UUID).await,
        h.account("carol", CAROL_UUID).await,
    ];
    let marked_before = h.marked_count().await;
    h.run_one().await;

    assert_eq!(h.marked_count().await, marked_before);
    for id in ids {
        let user = h.user(id).await;
        assert!(matches!(
            user.status,
            UserStatus::Inactive | UserStatus::Active
        ));
        assert!(user.directory_external_id.is_some(), "the marker stays");
    }
}

/// The run's own record: a full run writes one summary row with counts only.
#[tokio::test]
async fn a_full_run_writes_one_summary_row_of_counts() {
    let h = build(Setup::open_ldap(vec![alice()])).await;
    h.account("alice", ALICE_UUID).await;
    h.run_one().await;
    let rows = h.rows(AUDIT_SYNC_RUN).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].metadata["run"], "full");
    assert_eq!(rows[0].metadata["accounts_examined"], 1);
}
