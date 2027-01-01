//! Integration tests for the OAuth2 `TokenService` — exercises the
//! authorization_code, client_credentials, and refresh_token grants plus
//! revocation (RFC 7009) and introspection (RFC 7662).
//!
//! All repository dependencies are replaced with in-memory mocks whose
//! behaviour is configured per-test, so no database is required.

use axiam_auth::client_secret::{self, V2_PREFIX};
use axiam_auth::config::AuthConfig;
use axiam_auth::token::{AUD_USER, generate_refresh_token, hash_refresh_token, issue_access_token};
use axiam_core::error::{AxiamError, AxiamResult};
use axiam_core::models::oauth2_client::AuthnRequestParamsMode;
use axiam_core::models::oauth2_client::{
    AuthorizationCode, CreateAuthorizationCode, CreateOAuth2Client, CreateRefreshToken,
    OAuth2Client, RefreshToken, ReplayedCode, UpdateOAuth2Client,
};
use axiam_core::models::service_account::{
    CreateServiceAccount, ServiceAccount, UpdateServiceAccount,
};
use axiam_core::models::tenant::{CreateTenant, Tenant, TenantStatus, UpdateTenant};
use axiam_core::models::user::{CreateUser, UpdateUser, User, UserStatus};
use axiam_core::repository::{
    AuthorizationCodeRepository, OAuth2ClientRepository, PaginatedResult, Pagination,
    RefreshTokenRepository, ServiceAccountRepository, TenantRepository, UserRepository,
};
use axiam_oauth2::error::OAuth2Error;
use axiam_oauth2::token::{
    CLIENT_AUTH_FAILED, IntrospectRequest, RevokeRequest, TokenRequest, TokenRequestContext,
    TokenService,
};
use chrono::Utc;
use std::sync::{Arc, Mutex};
use uuid::Uuid;

const SECRET: &str = "correct-client-secret";
// RFC 7636 Appendix B PKCE test vector.
const PKCE_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const PKCE_CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

/// The transport context of a request that arrived over a connection carrying
/// no client certificate — which is every request in this file except the ones
/// that say otherwise, and every request an ordinary AXIAM deployment serves.
///
/// Named rather than inlined as `TokenRequestContext::default()` so that a
/// reader of any single assertion can see that "no certificate" is a stated
/// property of the scenario, not an argument nobody thought about.
fn no_cert() -> TokenRequestContext {
    TokenRequestContext::default()
}

fn not_found() -> AxiamError {
    AxiamError::NotFound {
        entity: "x".into(),
        id: "y".into(),
    }
}

// ---------------------------------------------------------------------------
// AuthConfig
// ---------------------------------------------------------------------------

fn test_config() -> AuthConfig {
    let private_key = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEINvQFIZqeI5OX7TDEFKcYhLxO5R75FOv/nC4+o+HHPfM\n-----END PRIVATE KEY-----";
    let public_key = "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAcweT2rPwpUxadO56wIhW1XBoMF63aWOE2UMAVsRudhs=\n-----END PUBLIC KEY-----";
    AuthConfig {
        trust_forwarded_client_cert: false,
        jwt_private_key_pem: private_key.into(),
        jwt_public_key_pem: public_key.into(),
        access_token_lifetime_secs: 900,
        refresh_token_lifetime_secs: 2_592_000,
        jwt_issuer: "axiam-test".into(),
        pepper: None,
        pepper_previous: None,
        min_password_length: 12,
        mfa_encryption_key: None,
        opaque_session_key: None,
        opaque_setup_key: None,
        federation_encryption_key: None,
        allow_missing_aud_as_user: true,
        cookie_secure: true,
        mfa_challenge_lifetime_secs: 300,
        totp_issuer: "AXIAM-Test".into(),
        max_failed_login_attempts: 5,
        lockout_duration_secs: 300,
        lockout_backoff_multiplier: 2.0,
        max_lockout_duration_secs: 3600,
        auth_code_lifetime_secs: 600,
        oauth2_issuer_url: String::new(),
        oauth2_mtls_base_url: String::new(),
        oauth2_default_tenant_id: String::new(),
        revocation_feed_enabled: false,
        sso_spa_origins: Vec::new(),
        email_verification_grace_period_hours: 24,
        password_reset_token_expiry_hours: 1,
        webauthn_rp_id: "localhost".into(),
        webauthn_rp_origin: "http://localhost:8090".into(),
        webauthn_rp_name: "AXIAM-Test".into(),
        hibp_breaker_threshold: 5,
        hibp_breaker_cooldown_secs: 30,
        max_concurrent_hashes: 0,
        hash_acquire_timeout_secs: 5,
        session_validation_cache_ttl_secs: 0,
        // T21.5: the spread, for the reason `models_coverage.rs` states in
        // full — T21.6 added `tenant_issuer_paths` and `request_issuer` to
        // `AuthConfig` and left this initializer missing them, so this test
        // has not compiled since. Both take their `Default` value, which is
        // the one that reproduces the behaviour this test was written against.
        ..AuthConfig::default()
    }
}

// ---------------------------------------------------------------------------
// Mock: OAuth2ClientRepository
// ---------------------------------------------------------------------------

#[derive(Clone)]
enum ClientOutcome {
    // Boxed to keep the variants balanced: `OAuth2Client` grew past clippy's
    // `large_enum_variant` threshold when B5 added its three registration
    // fields, and `NotFound`/`Db` are unit variants. Same shape as `SaOutcome`
    // below, which boxes `ServiceAccount` for the same reason.
    Found(Box<OAuth2Client>),
    NotFound,
    Db,
}

/// One recorded call to `upgrade_client_secret_hash`:
/// `(client_id, expected_hash, new_hash)`.
type UpgradeCall = (String, String, String);
type UpgradeLog = Arc<Mutex<Vec<UpgradeCall>>>;

/// Every `(tenant_id, session_id)` a test's `SessionRepository` was asked to
/// invalidate.
type InvalidateLog = Arc<Mutex<Vec<(Uuid, Uuid)>>>;

/// T-254 — every refresh-replay marker written, as
/// `(session_id, accepted_under_grace)`.
type ReplayLog = Arc<Mutex<Vec<(Uuid, bool)>>>;

/// T-254 — how rotation retired each predecessor: `Supersede(grace_until)` on
/// the FAPI lane, `RevokeRotated` everywhere else.
type RetireLog = Arc<Mutex<Vec<Retirement>>>;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Retirement {
    Supersede(chrono::DateTime<Utc>),
    RevokeRotated,
}

// --- Service-account double (client-credentials for `sa_…` client ids) -------

#[derive(Clone)]
enum SaOutcome {
    Found(Box<ServiceAccount>),
    NotFound,
}

#[derive(Clone)]
struct MockSaRepo(SaOutcome, UpgradeLog);

impl ServiceAccountRepository for MockSaRepo {
    async fn create(&self, _i: CreateServiceAccount) -> AxiamResult<(ServiceAccount, String)> {
        unimplemented!()
    }
    async fn get_by_id(&self, _t: Uuid, _i: Uuid) -> AxiamResult<ServiceAccount> {
        match &self.0 {
            SaOutcome::Found(sa) => Ok((**sa).clone()),
            SaOutcome::NotFound => Err(not_found()),
        }
    }
    async fn get_by_client_id(&self, t: Uuid, _c: &str) -> AxiamResult<ServiceAccount> {
        self.get_by_id(t, Uuid::nil()).await
    }
    async fn update(
        &self,
        _t: Uuid,
        _i: Uuid,
        _u: UpdateServiceAccount,
    ) -> AxiamResult<ServiceAccount> {
        unimplemented!()
    }
    async fn delete(&self, _t: Uuid, _i: Uuid) -> AxiamResult<()> {
        unimplemented!()
    }
    async fn list(&self, _t: Uuid, _p: Pagination) -> AxiamResult<PaginatedResult<ServiceAccount>> {
        unimplemented!()
    }
    async fn rotate_secret(&self, _t: Uuid, _i: Uuid) -> AxiamResult<String> {
        unimplemented!()
    }
    async fn upgrade_client_secret_hash(
        &self,
        _t: Uuid,
        client_id: &str,
        expected: &str,
        new: &str,
    ) -> AxiamResult<bool> {
        self.1
            .lock()
            .unwrap()
            .push((client_id.to_string(), expected.to_string(), new.to_string()));
        Ok(true)
    }
    async fn count_legacy_secret_hashes(&self, _t: Option<Uuid>) -> AxiamResult<u64> {
        Ok(0)
    }
}

#[derive(Clone)]
struct MockClientRepo(ClientOutcome, UpgradeLog);

impl OAuth2ClientRepository for MockClientRepo {
    async fn create_with_registration_access_token(
        &self,
        _: axiam_core::models::oauth2_client::CreateOAuth2Client,
        _: &str,
        _: u32,
    ) -> axiam_core::error::AxiamResult<
        Option<(axiam_core::models::oauth2_client::OAuth2Client, String)>,
    > {
        unimplemented!("RFC 7592 is not exercised by this double")
    }
    async fn get_by_registration_access_token(
        &self,
        _: uuid::Uuid,
        _: &str,
        _: &str,
    ) -> axiam_core::error::AxiamResult<Option<axiam_core::models::oauth2_client::OAuth2Client>>
    {
        unimplemented!("RFC 7592 is not exercised by this double")
    }
    async fn replace_dcr_registration(
        &self,
        _: uuid::Uuid,
        _: &str,
        _: &str,
        _: &str,
        _: axiam_core::models::oauth2_client::DcrRegistrationReplacement,
    ) -> axiam_core::error::AxiamResult<Option<axiam_core::models::oauth2_client::OAuth2Client>>
    {
        unimplemented!("RFC 7592 is not exercised by this double")
    }
    async fn delete_by_registration_access_token(
        &self,
        _: uuid::Uuid,
        _: &str,
        _: &str,
    ) -> axiam_core::error::AxiamResult<Option<axiam_core::models::oauth2_client::OAuth2Client>>
    {
        unimplemented!("RFC 7592 is not exercised by this double")
    }
    async fn create(&self, _i: CreateOAuth2Client) -> AxiamResult<(OAuth2Client, String)> {
        unimplemented!()
    }
    async fn upsert_cimd_client(
        &self,
        _client_id: &str,
        _i: CreateOAuth2Client,
        _: u32,
    ) -> AxiamResult<Option<OAuth2Client>> {
        unimplemented!()
    }
    async fn get_by_id(&self, _t: Uuid, _i: Uuid) -> AxiamResult<OAuth2Client> {
        unimplemented!()
    }
    async fn get_by_client_id(&self, _t: Uuid, _c: &str) -> AxiamResult<OAuth2Client> {
        match &self.0 {
            ClientOutcome::Found(c) => Ok((**c).clone()),
            ClientOutcome::NotFound => Err(not_found()),
            ClientOutcome::Db => Err(AxiamError::Database("outage".into())),
        }
    }
    async fn get_by_client_id_with_context(
        &self,
        tenant_id: Uuid,
        client_id: &str,
        user_id: Option<Uuid>,
    ) -> AxiamResult<axiam_core::repository::ClientLookup> {
        let client = self.get_by_client_id(tenant_id, client_id).await?;
        // By default this double behaves like a repository that cannot read
        // anything alongside the client (the trait's default). A test that
        // sets `PREFETCH` gets a repository that can, answering from it.
        let prefetch = PREFETCH.with(|p| p.borrow().clone());
        let Some(prefetch) = prefetch else {
            return Ok(axiam_core::repository::ClientLookup {
                client,
                tenant: None,
                user: None,
            });
        };
        PREFETCH_CALLS.with(|c| c.set(c.get() + 1));
        Ok(axiam_core::repository::ClientLookup {
            client,
            tenant: Some(tenant_answer(&prefetch.tenant, tenant_id)),
            user: user_id.map(|_| match prefetch.user {
                UserPrefetch::NotFound => Err(not_found()),
                UserPrefetch::Db => Err(AxiamError::Database("outage".into())),
            }),
        })
    }
    async fn update(
        &self,
        _t: Uuid,
        _i: Uuid,
        _u: UpdateOAuth2Client,
    ) -> AxiamResult<OAuth2Client> {
        unimplemented!()
    }
    async fn delete(&self, _t: Uuid, _i: Uuid) -> AxiamResult<()> {
        unimplemented!()
    }
    async fn list(&self, _t: Uuid, _p: Pagination) -> AxiamResult<PaginatedResult<OAuth2Client>> {
        unimplemented!()
    }
    async fn upgrade_client_secret_hash(
        &self,
        _t: Uuid,
        client_id: &str,
        expected_hash: &str,
        new_hash: &str,
    ) -> AxiamResult<bool> {
        self.1.lock().unwrap().push((
            client_id.to_string(),
            expected_hash.to_string(),
            new_hash.to_string(),
        ));
        Ok(true)
    }
    async fn count_by_managed_by(
        &self,
        _tid: Uuid,
        _managed_by: axiam_core::models::oauth2_client::ManagedBy,
    ) -> AxiamResult<u64> {
        unimplemented!()
    }

    async fn count_confidential_with_grant(
        &self,
        _grant_types: &[&str],
    ) -> AxiamResult<axiam_core::models::oauth2_client::ConfidentialGrantCount> {
        unimplemented!()
    }

    async fn list_all_by_managed_by(
        &self,
        _managed_by: axiam_core::models::oauth2_client::ManagedBy,
    ) -> AxiamResult<Vec<OAuth2Client>> {
        unimplemented!()
    }

    async fn touch_last_authorized(
        &self,
        _tid: Uuid,
        _client_id: &str,
        _at: chrono::DateTime<chrono::Utc>,
    ) -> AxiamResult<()> {
        // T21.4 — a no-op rather than `unimplemented!()`: the
        // authorization path calls this for an external client, so a
        // panic here would fail a test about something else entirely.
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Mock: AuthorizationCodeRepository
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct MockCodeRepo {
    get: Option<AuthorizationCode>,
    consume_ok: bool,
}

impl MockCodeRepo {
    /// No authorization code available — the client-credentials grant never
    /// touches this repository.
    fn none() -> Self {
        Self {
            get: None,
            consume_ok: false,
        }
    }

    fn ok(code: AuthorizationCode) -> Self {
        Self {
            get: Some(code),
            consume_ok: true,
        }
    }
}

impl AuthorizationCodeRepository for MockCodeRepo {
    async fn create(&self, _i: CreateAuthorizationCode) -> AxiamResult<AuthorizationCode> {
        unimplemented!()
    }
    async fn get_by_hash(
        &self,
        _t: Uuid,
        _h: &str,
        _c: &str,
        _r: &str,
    ) -> AxiamResult<AuthorizationCode> {
        // As the SurrealDB repository: a spent code is not found by this read.
        self.get.clone().filter(|c| !c.used).ok_or_else(not_found)
    }
    async fn consume(
        &self,
        _t: Uuid,
        _h: &str,
        _c: &str,
        _r: &str,
    ) -> AxiamResult<AuthorizationCode> {
        if self.consume_ok {
            self.get.clone().ok_or_else(not_found)
        } else {
            Err(not_found())
        }
    }
    /// A code this mock refuses to consume but still knows about is exactly
    /// the replay case: `consume_ok == false` with a row present.
    async fn replayed_session(
        &self,
        _t: Uuid,
        _h: &str,
        _c: &str,
        _r: &str,
    ) -> AxiamResult<Option<ReplayedCode>> {
        if self.consume_ok {
            Ok(None)
        } else {
            Ok(self.get.as_ref().and_then(|c| {
                Some(ReplayedCode {
                    session_id: c.session_id?,
                    user_id: c.user_id,
                    lineage_id: c.lineage_id,
                    code_challenge: c.code_challenge.clone(),
                    dpop_jkt: c.dpop_jkt.clone(),
                })
            }))
        }
    }
    async fn delete_expired(&self) -> AxiamResult<u64> {
        Ok(0)
    }
    async fn delete_all_for_client(&self, _: Uuid, _: &str) -> AxiamResult<u64> {
        Ok(0)
    }
}

// ---------------------------------------------------------------------------
// Mock: TenantRepository
// ---------------------------------------------------------------------------

/// What [`MockTenantRepo::get_by_id`] — and a prefetching client lookup —
/// answers for `id`.
fn tenant_answer(outcome: &TenantOutcome, id: Uuid) -> AxiamResult<Tenant> {
    match outcome {
        TenantOutcome::Found => Ok(Tenant {
            kind: axiam_core::models::tenant::TenantKind::Standard,
            id,
            organization_id: Uuid::new_v4(),
            name: "T".into(),
            slug: "t".into(),
            status: TenantStatus::Active,
            metadata: serde_json::Value::Null,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }),
        TenantOutcome::NotFound => Err(not_found()),
        TenantOutcome::Db => Err(AxiamError::Database("outage".into())),
    }
}

/// The account a prefetching client lookup answers for the token's user —
/// deliberately never what [`MockUserRepo`] would answer (an active account),
/// so a test can tell which of the two the service used.
#[derive(Clone)]
enum UserPrefetch {
    NotFound,
    Db,
}

/// A prefetching client lookup's answers ([`MockClientRepo`]).
#[derive(Clone)]
struct Prefetch {
    tenant: TenantOutcome,
    user: UserPrefetch,
}

thread_local! {
    /// Set by a test to make [`MockClientRepo`] read the tenant and the
    /// account alongside the client (`get_by_client_id_with_context`).
    /// `#[tokio::test]` runs each test on its own current-thread runtime, so
    /// a value set here is seen by that test alone.
    static PREFETCH: std::cell::RefCell<Option<Prefetch>> = const { std::cell::RefCell::new(None) };
    /// How many prefetching lookups this thread's test made.
    static PREFETCH_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[derive(Clone)]
enum TenantOutcome {
    Found,
    NotFound,
    Db,
}

/// Counts its `get_by_id` reads: R1W1-03 reads the tenant once in client
/// authentication and the grants must not read it again.
#[derive(Clone)]
struct MockTenantRepo(TenantOutcome, Arc<std::sync::atomic::AtomicUsize>);

impl MockTenantRepo {
    fn new(outcome: TenantOutcome) -> Self {
        Self(outcome, Arc::new(std::sync::atomic::AtomicUsize::new(0)))
    }
}

impl TenantRepository for MockTenantRepo {
    async fn get_organization_tenant(
        &self,
        _organization_id: uuid::Uuid,
    ) -> axiam_core::error::AxiamResult<Tenant> {
        unimplemented!("this stub has no organization scope")
    }

    async fn create(&self, _i: CreateTenant) -> AxiamResult<Tenant> {
        unimplemented!()
    }
    async fn get_by_id(&self, id: Uuid) -> AxiamResult<Tenant> {
        self.1.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        tenant_answer(&self.0, id)
    }
    async fn get_by_slug(&self, _o: Uuid, _s: &str) -> AxiamResult<Tenant> {
        unimplemented!()
    }
    async fn update(&self, _i: Uuid, _u: UpdateTenant) -> AxiamResult<Tenant> {
        unimplemented!()
    }
    async fn delete(&self, _i: Uuid) -> AxiamResult<()> {
        unimplemented!()
    }
    async fn list_by_organization(
        &self,
        _o: Uuid,
        _p: Pagination,
    ) -> AxiamResult<PaginatedResult<Tenant>> {
        unimplemented!()
    }
}

// ---------------------------------------------------------------------------
// Mock: RefreshTokenRepository
// ---------------------------------------------------------------------------

/// `Found` is boxed because `RefreshToken` grew past clippy's
/// `large_enum_variant` threshold when T21.3 added its `resource` column, and a
/// 224-byte payload beside a unit variant makes every `Get` that size. A `Box`
/// here costs one allocation in a mock and nothing anywhere else.
#[derive(Clone)]
enum Get {
    Found(Box<RefreshToken>),
    NotFound,
}

#[derive(Clone)]
enum RevokeMode {
    Ok,
    NotFound,
    Db,
}

#[derive(Clone)]
struct MockRefreshRepo {
    get: Get,
    create_ok: bool,
    revoke: RevokeMode,
    /// T-254 — what `find_rotated` answers: the already-rotated row behind a
    /// hash the read path refused, if the test is staging a refused replay.
    rotated: Option<RefreshToken>,
    /// T-254 — which retirement lane rotation took, and with what grace
    /// instant. The choice between `supersede` and `revoke_rotated` is the
    /// whole decision, and it has no visible effect on the response, so the
    /// only way to assert it is to record the call.
    retired: RetireLog,
    /// T-241 — every `CreateRefreshToken` this repository was handed. What
    /// rotation writes onto the *successor* row is invisible in the response
    /// (the raw token is opaque), so recording the call is the only way to
    /// assert that the claims request was copied forward rather than dropped.
    created: Arc<Mutex<Vec<CreateRefreshToken>>>,
    /// G-C — every session whose refresh tokens this repository was asked to
    /// revoke. The revocation is a side effect with no visible response, so
    /// the log is how a test asserts it happened — and that it named the
    /// replayed session and no other.
    session_revocations: Arc<Mutex<Vec<Uuid>>>,
    /// TA-08 — the family every `revoke_family` call named.
    family_revocations: Arc<Mutex<Vec<Option<Uuid>>>>,
    /// G-C — make `revoke_all_for_session` and `revoke_family` fail, to pin that a failed
    /// revocation does not change the client's answer.
    session_revocation_fails: bool,
    /// SR16-1 — the hash every `revoke` call was made with, when a test asks
    /// for the log (`with_revocation_log`).
    revoked_hashes: Option<Arc<Mutex<Vec<String>>>>,
}

impl MockRefreshRepo {
    fn new() -> Self {
        Self {
            get: Get::NotFound,
            create_ok: true,
            revoke: RevokeMode::Ok,
            rotated: None,
            retired: Arc::new(Mutex::new(Vec::new())),
            created: Arc::new(Mutex::new(Vec::new())),
            session_revocations: Arc::new(Mutex::new(Vec::new())),
            family_revocations: Arc::new(Mutex::new(Vec::new())),
            session_revocation_fails: false,
            revoked_hashes: None,
        }
    }
    /// SR16-1 — record the hash of every `revoke` call into `log`.
    fn with_revocation_log(mut self, log: Arc<Mutex<Vec<String>>>) -> Self {
        self.revoked_hashes = Some(log);
        self
    }
    /// G-C — a handle on [`Self::session_revocations`], taken before the repo
    /// is moved into the service.
    fn session_revocation_log(&self) -> Arc<Mutex<Vec<Uuid>>> {
        Arc::clone(&self.session_revocations)
    }
    fn with_get(mut self, rt: RefreshToken) -> Self {
        self.get = Get::Found(Box::new(rt));
        self
    }
    /// T-254 — stage a refused replay: the read path finds nothing live, and
    /// `find_rotated` hands back the row that says the token had a successor.
    fn with_rotated(mut self, rt: RefreshToken) -> Self {
        self.rotated = Some(rt);
        self
    }
    /// T-254 — a handle on [`Self::retired`], taken before the repo is moved
    /// into the service.
    fn retire_log(&self) -> RetireLog {
        Arc::clone(&self.retired)
    }
}

impl RefreshTokenRepository for MockRefreshRepo {
    async fn create(&self, i: CreateRefreshToken) -> AxiamResult<RefreshToken> {
        self.created.lock().unwrap().push(i.clone());
        if self.create_ok {
            Ok(RefreshToken {
                id: Uuid::new_v4(),
                tenant_id: i.tenant_id,
                token_hash: i.token_hash,
                client_id: i.client_id,
                user_id: i.user_id,
                scopes: i.scopes,
                session_id: i.session_id,
                requested_userinfo_claims: i.requested_userinfo_claims,
                expires_at: i.expires_at,
                revoked: false,
                created_at: Utc::now(),
                rotated_at: None,
                resource: None,
                auth_time: i.auth_time,
                acr: i.acr,
                amr: i.amr,
                dpop_jkt: i.dpop_jkt,
                lineage_id: i.lineage_id,
                family_id: i.family_id,
                approved_singly: i.approved_singly,
            })
        } else {
            Err(AxiamError::Database("create failed".into()))
        }
    }
    async fn get_by_token_hash(&self, _t: Uuid, _h: &str) -> AxiamResult<RefreshToken> {
        match &self.get {
            Get::Found(rt) => Ok((**rt).clone()),
            Get::NotFound => Err(not_found()),
        }
    }
    async fn revoke(&self, _t: Uuid, h: &str) -> AxiamResult<()> {
        if let Some(log) = &self.revoked_hashes {
            log.lock().unwrap().push(h.to_string());
        }
        match self.revoke {
            RevokeMode::Ok => Ok(()),
            RevokeMode::NotFound => Err(not_found()),
            RevokeMode::Db => Err(AxiamError::Database("revoke failed".into())),
        }
    }
    /// Shares `RevokeMode` with [`Self::revoke`] deliberately.
    ///
    /// Rotation calls this instead of `revoke` now, and every existing test
    /// that asserts what a failing retirement does — `NotFound` becoming
    /// "already consumed", a database error becoming a server error — is
    /// asserting about rotation. Pointing both at the same knob keeps those
    /// tests testing the path they were written for rather than one that is no
    /// longer taken.
    async fn supersede(
        &self,
        _t: Uuid,
        _h: &str,
        grace_until: chrono::DateTime<chrono::Utc>,
    ) -> AxiamResult<()> {
        self.retired
            .lock()
            .unwrap()
            .push(Retirement::Supersede(grace_until));
        match self.revoke {
            RevokeMode::Ok => Ok(()),
            RevokeMode::NotFound => Err(not_found()),
            RevokeMode::Db => Err(AxiamError::Database("supersede failed".into())),
        }
    }
    /// T-254 — the non-FAPI rotation lane. Shares `RevokeMode` with the two
    /// above for the same reason `supersede` does: every existing test that
    /// asserts what a failing retirement does is asserting about rotation, and
    /// rotation now picks one of two methods by profile.
    async fn revoke_rotated(&self, _t: Uuid, _h: &str) -> AxiamResult<()> {
        self.retired.lock().unwrap().push(Retirement::RevokeRotated);
        match self.revoke {
            RevokeMode::Ok => Ok(()),
            RevokeMode::NotFound => Err(not_found()),
            RevokeMode::Db => Err(AxiamError::Database("revoke_rotated failed".into())),
        }
    }
    async fn find_rotated(&self, _t: Uuid, _h: &str) -> AxiamResult<Option<RefreshToken>> {
        Ok(self.rotated.clone())
    }
    async fn revoke_all_for_client(&self, _t: Uuid, _c: &str) -> AxiamResult<u64> {
        unimplemented!()
    }
    async fn revoke_all_for_user(&self, _t: Uuid, _u: Uuid) -> AxiamResult<u64> {
        unimplemented!()
    }
    async fn revoke_all_for_session(&self, _t: Uuid, session_id: Uuid) -> AxiamResult<u64> {
        self.session_revocations.lock().unwrap().push(session_id);
        if self.session_revocation_fails {
            Err(AxiamError::Database("revoke_all_for_session failed".into()))
        } else {
            Ok(1)
        }
    }
    async fn revoke_family(&self, token: &RefreshToken) -> AxiamResult<u64> {
        self.family_revocations
            .lock()
            .unwrap()
            .push(token.family_id);
        if self.session_revocation_fails {
            Err(AxiamError::Database("revoke_family failed".into()))
        } else {
            Ok(1)
        }
    }
    async fn delete_all_for_user(&self, _: Uuid, _: Uuid) -> AxiamResult<u64> {
        Ok(0)
    }
    async fn delete_expired(&self, _: chrono::DateTime<chrono::Utc>, _: u32) -> AxiamResult<u64> {
        Ok(0)
    }
}

// ---------------------------------------------------------------------------
// Mock: UserRepository (only get_by_id is exercised)
// ---------------------------------------------------------------------------

/// Counts reads per user id, so the ids below can answer differently the
/// second time: the re-read that follows a mint is the read under test.
#[derive(Clone, Default)]
struct MockUserRepo {
    reads: Arc<Mutex<std::collections::HashMap<Uuid, u32>>>,
}

/// F4 P23W1-01 — user ids for which [`MockUserRepo`] answers an account that
/// may no longer sign in, or no account at all. Every other id is an `Active`
/// account, which is what every test written before the review expects.
const LOCKED_USER: Uuid = Uuid::from_u128(0x0f4_0001);
const INACTIVE_USER: Uuid = Uuid::from_u128(0x0f4_0002);
const DELETED_USER: Uuid = Uuid::from_u128(0x0f4_0003);
const LAPSED_PENDING_USER: Uuid = Uuid::from_u128(0x0f4_0004);
const REMOVED_USER: Uuid = Uuid::from_u128(0x0f4_0005);
/// SA-06 (SR16-1) — users whose credential changed an hour AFTER (so after any
/// refresh token a test stages) and an hour BEFORE it.
const CREDENTIAL_MOVED_USER: Uuid = Uuid::from_u128(0x5a06_0001);
const CREDENTIAL_OLD_USER: Uuid = Uuid::from_u128(0x5a06_0002);
/// SR17-1 / QR17-3 — a user whose FIRST read shows no credential change and
/// whose later reads show one an hour in the future: a reset that lands after
/// the pre-check and before the post-mint re-read.
const CREDENTIAL_RACES_USER: Uuid = Uuid::from_u128(0x5a06_0003);
/// QR17-3 — a user whose first read succeeds and whose later reads fail with a
/// datastore error.
const READ_FAILS_AFTER_FIRST_USER: Uuid = Uuid::from_u128(0x5a06_0004);
/// QR17-3 — a user that exists for the first read and is gone for later ones.
const REMOVED_AFTER_FIRST_USER: Uuid = Uuid::from_u128(0x5a06_0005);

impl UserRepository for MockUserRepo {
    async fn create(&self, _i: CreateUser) -> AxiamResult<User> {
        unimplemented!()
    }
    async fn get_by_id(&self, tenant_id: Uuid, id: Uuid) -> AxiamResult<User> {
        let nth_read = {
            let mut reads = self.reads.lock().unwrap();
            let n = reads.entry(id).or_insert(0);
            *n += 1;
            *n
        };
        if id == READ_FAILS_AFTER_FIRST_USER && nth_read > 1 {
            return Err(AxiamError::Database("user read failed".into()));
        }
        if id == REMOVED_AFTER_FIRST_USER && nth_read > 1 {
            return Err(not_found());
        }
        let status = match id {
            LOCKED_USER => UserStatus::Locked,
            INACTIVE_USER => UserStatus::Inactive,
            DELETED_USER => UserStatus::Deleted,
            LAPSED_PENDING_USER => UserStatus::PendingVerification,
            REMOVED_USER => return Err(not_found()),
            _ => UserStatus::Active,
        };
        // A pending account created long before the grace period's end.
        let created_at = if id == LAPSED_PENDING_USER {
            Utc::now() - chrono::Duration::days(30)
        } else {
            Utc::now()
        };
        Ok(User {
            id,
            tenant_id,
            username: "alice".into(),
            email: "alice@example.com".into(),
            password_hash: "x".into(),
            status,
            mfa_enabled: false,
            mfa_secret: None,
            totp_last_used_step: None,
            failed_login_attempts: 0,
            last_failed_login_at: None,
            locked_until: None,
            password_failures: 0,
            email_verified_at: None,
            email_provenance: None,
            deletion_pending: false,
            scheduled_purge_at: None,
            phone_number: None,
            phone_number_verified_at: None,
            address: None,
            directory_external_id: None,
            credential_changed_at: match id {
                CREDENTIAL_MOVED_USER => Some(Utc::now() + chrono::Duration::hours(1)),
                CREDENTIAL_OLD_USER => Some(Utc::now() - chrono::Duration::hours(1)),
                CREDENTIAL_RACES_USER if nth_read > 1 => {
                    Some(Utc::now() + chrono::Duration::hours(1))
                }
                _ => None,
            },
            credential_version: 0,
            metadata: serde_json::Value::Null,
            created_at,
            updated_at: Utc::now(),
        })
    }
    async fn get_by_username(&self, _t: Uuid, _u: &str) -> AxiamResult<User> {
        unimplemented!()
    }
    async fn get_by_email(&self, _t: Uuid, _e: &str) -> AxiamResult<User> {
        unimplemented!()
    }
    async fn update(&self, _t: Uuid, _i: Uuid, _u: UpdateUser) -> AxiamResult<User> {
        unimplemented!()
    }
    async fn delete(&self, _t: Uuid, _i: Uuid) -> AxiamResult<()> {
        unimplemented!()
    }
    async fn update_totp_step(&self, _t: Uuid, _i: Uuid, _s: u64) -> AxiamResult<bool> {
        unimplemented!()
    }
    async fn list(&self, _t: Uuid, _p: Pagination) -> AxiamResult<PaginatedResult<User>> {
        unimplemented!()
    }
    async fn increment_failed_logins(
        &self,
        _t: Uuid,
        _u: Uuid,
        _lt: u32,
        _b: i64,
        _bm: f64,
        _m: i64,
    ) -> AxiamResult<()> {
        unimplemented!()
    }
    async fn anonymize_user(&self, _t: Uuid, _u: Uuid, _e: &str, _p: &str) -> AxiamResult<()> {
        unimplemented!()
    }
}

// ---------------------------------------------------------------------------
// Builders
// ---------------------------------------------------------------------------

/// Hash a secret in the current (v2, peppered HMAC-SHA256) scheme.
fn hash_client_secret(secret: &str) -> String {
    client_secret::global()
        .expect("debug-build test binary resolves the dev-default pepper")
        .hash(secret)
}

/// The exact pre-OBS-1 storage format: unsalted single-round SHA-256, hex.
/// Used to plant a legacy row and prove it still authenticates.
fn legacy_client_secret_hash(secret: &str) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(secret.as_bytes()))
}

/// The tenant every `make_client` row belongs to.
///
/// Fixed rather than random because `authenticate_client` re-checks
/// `client.tenant_id == tenant_id` as defence in depth (the repository lookup
/// is tenant-scoped in SQL, so the assertion only fires if that predicate is
/// ever dropped). A per-call random tenant made the fixture assert a property
/// no real deployment has — a client row belonging to nobody's tenant — and
/// every revoke/introspect test that passed `Uuid::new_v4()` was silently
/// exercising a cross-tenant request while claiming to test something else.
fn client_tenant() -> Uuid {
    Uuid::from_u128(0x0000_0000_0000_4000_8000_0000_0000_0001)
}

fn make_client(grants: &[&str], scopes: &[&str]) -> Box<OAuth2Client> {
    Box::new(OAuth2Client {
        id: Uuid::new_v4(),
        tenant_id: client_tenant(),
        client_id: "client-1".into(),
        client_secret_hash: hash_client_secret(SECRET),
        name: "Client".into(),
        redirect_uris: vec!["https://app.example.com/cb".into()],
        grant_types: grants.iter().map(|s| s.to_string()).collect(),
        scopes: scopes.iter().map(|s| s.to_string()).collect(),
        post_logout_redirect_uris: Vec::new(),
        backchannel_logout_uri: None,
        require_par: false,
        profile: axiam_core::models::oauth2_client::ClientProfile::Standard,
        token_endpoint_auth_method:
            axiam_core::models::oauth2_client::ClientAuthMethod::ClientSecretPost,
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
        created_at: Utc::now(),
        updated_at: Utc::now(),
        allowed_resources: Vec::new(),
        managed_by: axiam_core::models::oauth2_client::ManagedBy::Admin,
        registered_with_initial_access_token: false,
        last_authorized_at: None,
        ciba: Default::default(),
        default_idp: None,
        id_token_signed_response_alg: None,
    })
}

fn make_auth_code(scopes: &[&str], challenge: Option<&str>) -> AuthorizationCode {
    AuthorizationCode {
        id: Uuid::new_v4(),
        tenant_id: Uuid::new_v4(),
        client_id: "client-1".into(),
        user_id: Uuid::new_v4(),
        code_hash: "hash".into(),
        redirect_uri: "https://app.example.com/cb".into(),
        scopes: scopes.iter().map(|s| s.to_string()).collect(),
        session_id: Some(Uuid::new_v4()),
        lineage_id: None,
        code_challenge: challenge.map(String::from),
        code_challenge_method: challenge.map(|_| "S256".into()),
        nonce: None,
        // X7.2 — a code with no session evidence, which is what every code
        // issued before schema v55 carries and what the ignore lane produces
        // when no browser session is behind the request.
        auth_time: None,
        acr: None,
        amr: vec![],
        dpop_jkt: None,
        requested_userinfo_claims: Vec::new(),
        expires_at: Utc::now() + chrono::Duration::minutes(10),
        used: false,
        created_at: Utc::now(),
        resource: None,
    }
}

fn make_refresh(user_id: Option<Uuid>, client_id: &str, scopes: &[&str]) -> RefreshToken {
    RefreshToken {
        id: Uuid::new_v4(),
        tenant_id: Uuid::new_v4(),
        token_hash: "h".into(),
        client_id: client_id.into(),
        user_id,
        scopes: scopes.iter().map(|s| s.to_string()).collect(),
        session_id: None,
        requested_userinfo_claims: Vec::new(),
        expires_at: Utc::now() + chrono::Duration::days(30),
        revoked: false,
        created_at: Utc::now(),
        rotated_at: None,
        resource: None,
        auth_time: None,
        acr: None,
        amr: Vec::new(),
        dpop_jkt: None,
        lineage_id: None,
        family_id: None,
        approved_singly: false,
    }
}

// ---------------------------------------------------------------------------
// W4 — the session behind a refresh grant
// ---------------------------------------------------------------------------

/// A session store that holds at most one row.
///
/// `None` — the default here — is the state every test in this file was
/// written against: no session row behind the grant, so a refreshed ID token
/// carries no authentication evidence, exactly as before W4. A test that wants
/// the honour lane's behaviour supplies one.
#[derive(Clone, Default)]
struct MockSessionRepo(
    Option<axiam_core::models::session::Session>,
    /// Every `(tenant_id, session_id)` this repo was asked to invalidate.
    /// RFC 6749 §10.5 revocation is a side effect with no visible response, so
    /// the only way to assert it happened is to record the call.
    InvalidateLog,
    /// T-254 — every `(session_id, accepted_under_grace)` this repo was asked
    /// to mark. A replay marker is a side effect with no visible response
    /// either, so the same trick: record the call and assert on the log.
    ReplayLog,
    /// F4-W1-02 (#822) — when set, `invalidate` records the call and then
    /// fails, so the G-C failure path can be driven from the session side.
    bool,
);

impl axiam_core::repository::SessionRepository for MockSessionRepo {
    async fn create(
        &self,
        _input: axiam_core::models::session::CreateSession,
    ) -> AxiamResult<axiam_core::models::session::Session> {
        unimplemented!()
    }
    async fn create_if_credential_version(
        &self,
        _input: axiam_core::models::session::CreateSession,
        _expected_credential_version: i64,
    ) -> AxiamResult<axiam_core::models::session::Session> {
        unimplemented!()
    }
    async fn get_by_id(
        &self,
        _tenant_id: Uuid,
        id: Uuid,
    ) -> AxiamResult<axiam_core::models::session::Session> {
        self.0
            .clone()
            .filter(|s| s.id == id)
            .ok_or(AxiamError::NotFound {
                entity: "session".into(),
                id: id.to_string(),
            })
    }
    /// TA-07 — the session behind every code here is live, stored or not.
    async fn lineage_is_live(&self, _t: Uuid, _lineage: Uuid, _user: Uuid) -> AxiamResult<bool> {
        Ok(true)
    }
    async fn get_by_token_hash(
        &self,
        _tenant_id: Uuid,
        _token_hash: &str,
    ) -> AxiamResult<axiam_core::models::session::Session> {
        unimplemented!()
    }
    async fn get_by_browser_token_hash(
        &self,
        _tenant_id: Uuid,
        _token_hash: &str,
    ) -> AxiamResult<Option<axiam_core::models::session::Session>> {
        Ok(None)
    }
    async fn invalidate(&self, tenant_id: Uuid, id: Uuid) -> AxiamResult<()> {
        self.1.lock().unwrap().push((tenant_id, id));
        if self.3 {
            return Err(AxiamError::Database("invalidate failed".into()));
        }
        Ok(())
    }
    async fn consume(&self, _tenant_id: Uuid, _id: Uuid) -> AxiamResult<bool> {
        Ok(false)
    }
    async fn consume_by_token_hash(
        &self,
        _tenant_id: Uuid,
        _token_hash: &str,
    ) -> AxiamResult<Option<axiam_core::models::session::Session>> {
        Ok(None)
    }
    async fn invalidate_user_sessions(&self, _tenant_id: Uuid, _user_id: Uuid) -> AxiamResult<()> {
        Ok(())
    }
    async fn invalidate_user_sessions_except(
        &self,
        _tenant_id: Uuid,
        _user_id: Uuid,
        _current_session_id: Uuid,
    ) -> AxiamResult<u64> {
        Ok(0)
    }
    async fn cleanup_expired(&self, _tenant_id: Uuid) -> AxiamResult<u64> {
        Ok(0)
    }
    async fn list_by_user(
        &self,
        _tenant_id: Uuid,
        _user_id: Uuid,
    ) -> AxiamResult<Vec<axiam_core::models::session::Session>> {
        Ok(vec![])
    }
    async fn mark_refresh_replay(
        &self,
        _tenant_id: Uuid,
        session_id: Uuid,
        accepted_under_grace: bool,
    ) -> AxiamResult<()> {
        self.2
            .lock()
            .unwrap()
            .push((session_id, accepted_under_grace));
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// T-254 — the audit sink a refresh-token replay is recorded through
// ---------------------------------------------------------------------------

/// Every audit entry the service appended.
type AuditLog = Arc<Mutex<Vec<axiam_core::models::audit::CreateAuditLogEntry>>>;

/// An append-only audit repository that keeps what it was given.
///
/// Only `append` is ever reached from the token endpoint; the five read and
/// maintenance methods exist to satisfy the trait and say so by refusing to be
/// called, so a future path that starts reading the audit log from here fails
/// loudly rather than silently answering nothing.
#[derive(Clone, Default)]
struct MockAuditRepo(AuditLog);

impl axiam_core::repository::AuditLogRepository for MockAuditRepo {
    async fn datastore_now(&self) -> axiam_core::error::AxiamResult<chrono::DateTime<chrono::Utc>> {
        Ok(chrono::Utc::now())
    }
    async fn append(
        &self,
        input: axiam_core::models::audit::CreateAuditLogEntry,
    ) -> AxiamResult<axiam_core::models::audit::AuditLogEntry> {
        let entry = axiam_core::models::audit::AuditLogEntry {
            id: Uuid::new_v4(),
            tenant_id: input.tenant_id,
            actor_id: input.actor_id,
            actor_type: input.actor_type.clone(),
            action: input.action.clone(),
            resource_id: input.resource_id,
            outcome: input.outcome.clone(),
            ip_address: input.ip_address.clone(),
            metadata: input.metadata.clone().unwrap_or(serde_json::Value::Null),
            timestamp: Utc::now(),
            organization_id: None,
        };
        self.0.lock().unwrap().push(input);
        Ok(entry)
    }
    async fn list(
        &self,
        _tenant_id: Uuid,
        _filter: axiam_core::repository::AuditLogFilter,
        _pagination: axiam_core::repository::Pagination,
    ) -> AxiamResult<
        axiam_core::repository::PaginatedResult<axiam_core::models::audit::AuditLogEntry>,
    > {
        unimplemented!("the token endpoint never reads the audit log")
    }
    async fn list_system(
        &self,
        _organization_id: uuid::Uuid,
        _filter: axiam_core::repository::AuditLogFilter,
        _pagination: axiam_core::repository::Pagination,
    ) -> AxiamResult<
        axiam_core::repository::PaginatedResult<axiam_core::models::audit::AuditLogEntry>,
    > {
        unimplemented!("the token endpoint never reads the audit log")
    }
    async fn get_by_ids(
        &self,
        _tenant_id: Uuid,
        _ids: &[Uuid],
    ) -> AxiamResult<Vec<axiam_core::models::audit::AuditLogEntry>> {
        unimplemented!("the token endpoint never reads the audit log")
    }
    async fn pseudonymize_actor(
        &self,
        _tenant_id: Uuid,
        _user_id: Uuid,
        _pseudonym: &str,
    ) -> AxiamResult<u64> {
        unimplemented!("GDPR erasure does not run through the token endpoint")
    }
    async fn prune_older_than(&self, _cutoff: chrono::DateTime<Utc>) -> AxiamResult<u64> {
        unimplemented!("retention does not run through the token endpoint")
    }
}

/// The certificate inventory as these mocks have it: empty, so every
/// presented certificate is one AXIAM did not issue and is decided by the
/// match alone (#565). The revoked case is `mtls.rs`'s unit tests and the REST
/// crate's `crl_test.rs`, against a real inventory.
fn not_issued_here() -> Arc<dyn axiam_oauth2::mtls::IssuedCertificateLookup> {
    struct Empty;
    impl axiam_oauth2::mtls::IssuedCertificateLookup for Empty {
        fn standing<'a>(
            &'a self,
            _der: &'a [u8],
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = AxiamResult<axiam_oauth2::mtls::IssuedCertificateStanding>,
                    > + Send
                    + 'a,
            >,
        > {
            Box::pin(async { Ok(axiam_oauth2::mtls::IssuedCertificateStanding::NotIssuedHere) })
        }

        fn ca_records<'a>(
            &'a self,
            _fingerprints: &'a [String],
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = AxiamResult<Vec<axiam_core::models::certificate::CaCertificate>>,
                    > + Send
                    + 'a,
            >,
        > {
            Box::pin(async { Ok(Vec::new()) })
        }
    }
    Arc::new(Empty)
}

type Svc = TokenService<
    MockClientRepo,
    MockCodeRepo,
    MockTenantRepo,
    MockRefreshRepo,
    MockUserRepo,
    MockSaRepo,
    MockSessionRepo,
    MockAuditRepo,
>;

fn build(
    client: ClientOutcome,
    code: MockCodeRepo,
    tenant: TenantOutcome,
    refresh: MockRefreshRepo,
) -> Svc {
    build_with_upgrade_log(client, code, tenant, refresh).0
}

/// Same as [`build`], but the session store holds one live session, `session_id`
/// (SA-41: introspection reads the session a sign-in token names, so a fixture
/// token that is meant to be active needs a real session row behind it).
fn build_with_live_session(
    session_id: Uuid,
    user_id: Uuid,
    client: ClientOutcome,
    code: MockCodeRepo,
    tenant: TenantOutcome,
    refresh: MockRefreshRepo,
) -> Svc {
    build_with_config(
        test_config(),
        session_id,
        user_id,
        client,
        code,
        tenant,
        refresh,
    )
}

/// [`build_with_live_session`] under another configuration.
fn build_with_config(
    config: AuthConfig,
    session_id: Uuid,
    user_id: Uuid,
    client: ClientOutcome,
    code: MockCodeRepo,
    tenant: TenantOutcome,
    refresh: MockRefreshRepo,
) -> Svc {
    let log: UpgradeLog = Arc::new(Mutex::new(Vec::new()));
    TokenService::new(
        MockClientRepo(client, log.clone()),
        MockSaRepo(SaOutcome::NotFound, log.clone()),
        code,
        MockTenantRepo::new(tenant),
        refresh,
        MockUserRepo::default(),
        MockSessionRepo(
            Some(axiam_core::models::session::Session {
                user_id,
                ..sa41_session(session_id, chrono::Duration::hours(1))
            }),
            Arc::new(Mutex::new(Vec::new())),
            Arc::new(Mutex::new(Vec::new())),
            false,
        ),
        MockAuditRepo::default(),
        config,
        2_592_000,
        not_issued_here(),
    )
}

/// Same as [`build`], but also hands back the log of
/// `upgrade_client_secret_hash` calls so a test can assert that a legacy row
/// was (or was not) migrated.
fn build_with_upgrade_log(
    client: ClientOutcome,
    code: MockCodeRepo,
    tenant: TenantOutcome,
    refresh: MockRefreshRepo,
) -> (Svc, UpgradeLog) {
    let log: UpgradeLog = Arc::new(Mutex::new(Vec::new()));
    let svc = TokenService::new(
        MockClientRepo(client, log.clone()),
        MockSaRepo(SaOutcome::NotFound, log.clone()),
        code,
        MockTenantRepo::new(tenant),
        refresh,
        MockUserRepo::default(),
        MockSessionRepo::default(),
        MockAuditRepo::default(),
        test_config(),
        2_592_000,
        not_issued_here(),
    );
    (svc, log)
}

/// Same as [`build`], but hands back the log of session invalidations so a
/// test can assert RFC 6749 §10.5 revocation happened (or did not).
fn build_with_session_log(
    client: ClientOutcome,
    code: MockCodeRepo,
    tenant: TenantOutcome,
    refresh: MockRefreshRepo,
) -> (Svc, InvalidateLog) {
    let upgrade: UpgradeLog = Arc::new(Mutex::new(Vec::new()));
    let sessions: InvalidateLog = Arc::new(Mutex::new(Vec::new()));
    let svc = TokenService::new(
        MockClientRepo(client, upgrade.clone()),
        MockSaRepo(SaOutcome::NotFound, upgrade),
        code,
        MockTenantRepo::new(tenant),
        refresh,
        MockUserRepo::default(),
        MockSessionRepo(
            None,
            sessions.clone(),
            Arc::new(Mutex::new(Vec::new())),
            false,
        ),
        MockAuditRepo::default(),
        test_config(),
        2_592_000,
        not_issued_here(),
    );
    (svc, sessions)
}

fn base_req(grant: &str) -> TokenRequest {
    TokenRequest {
        grant_type: grant.into(),
        code: None,
        redirect_uri: None,
        client_id: Some("client-1".into()),
        client_secret: Some(SECRET.into()),
        code_verifier: None,
        refresh_token: None,
        scope: None,
        device_code: None,
        subject_token: None,
        subject_token_type: None,
        requested_token_type: None,
        actor_token: None,
        actor_token_type: None,
        audience: None,
        resource: None,
        ticket: None,
        claim_token: None,
        claim_token_format: None,
        client_assertion: None,
        client_assertion_type: None,
        auth_req_id: None,
        provider: None,
        id_token: None,
        nonce: None,
    }
}

fn dummy_code_repo() -> MockCodeRepo {
    MockCodeRepo {
        get: None,
        consume_ok: true,
    }
}

// ---------------------------------------------------------------------------
// Dispatch
// ---------------------------------------------------------------------------

#[tokio::test]
async fn exchange_unsupported_grant_type() {
    let svc = build(
        ClientOutcome::NotFound,
        dummy_code_repo(),
        TenantOutcome::Found,
        MockRefreshRepo::new(),
    );
    let err = svc
        .exchange(Uuid::new_v4(), base_req("password"), &no_cert())
        .await
        .unwrap_err();
    assert_eq!(err.error_code(), "unsupported_grant_type");
}

// ---------------------------------------------------------------------------
// authorization_code
// ---------------------------------------------------------------------------

fn auth_code_req(verifier: Option<&str>) -> TokenRequest {
    let mut r = base_req("authorization_code");
    r.code = Some("the-code".into());
    r.redirect_uri = Some("https://app.example.com/cb".into());
    r.code_verifier = verifier.map(String::from);
    r
}

#[tokio::test]
async fn auth_code_missing_code() {
    let svc = build(
        ClientOutcome::Found(make_client(&["authorization_code"], &[])),
        dummy_code_repo(),
        TenantOutcome::Found,
        MockRefreshRepo::new(),
    );
    let mut req = auth_code_req(None);
    req.code = None;
    assert_eq!(
        svc.exchange(Uuid::new_v4(), req, &no_cert())
            .await
            .unwrap_err()
            .error_code(),
        "invalid_request"
    );
}

#[tokio::test]
async fn auth_code_missing_redirect_uri() {
    let svc = build(
        ClientOutcome::Found(make_client(&["authorization_code"], &[])),
        dummy_code_repo(),
        TenantOutcome::Found,
        MockRefreshRepo::new(),
    );
    let mut req = auth_code_req(None);
    req.redirect_uri = None;
    assert_eq!(
        svc.exchange(Uuid::new_v4(), req, &no_cert())
            .await
            .unwrap_err()
            .error_code(),
        "invalid_request"
    );
}

#[tokio::test]
async fn auth_code_missing_client_id() {
    let svc = build(
        ClientOutcome::Found(make_client(&["authorization_code"], &[])),
        dummy_code_repo(),
        TenantOutcome::Found,
        MockRefreshRepo::new(),
    );
    let mut req = auth_code_req(None);
    req.client_id = None;
    assert_eq!(
        svc.exchange(Uuid::new_v4(), req, &no_cert())
            .await
            .unwrap_err()
            .error_code(),
        "invalid_request"
    );
}

#[tokio::test]
async fn auth_code_client_not_found() {
    let svc = build(
        ClientOutcome::NotFound,
        dummy_code_repo(),
        TenantOutcome::Found,
        MockRefreshRepo::new(),
    );
    assert_eq!(
        svc.exchange(Uuid::new_v4(), auth_code_req(None), &no_cert())
            .await
            .unwrap_err()
            .error_code(),
        "invalid_client"
    );
}

#[tokio::test]
async fn auth_code_client_db_outage_is_server_error() {
    let svc = build(
        ClientOutcome::Db,
        dummy_code_repo(),
        TenantOutcome::Found,
        MockRefreshRepo::new(),
    );
    assert_eq!(
        svc.exchange(Uuid::new_v4(), auth_code_req(None), &no_cert())
            .await
            .unwrap_err()
            .error_code(),
        "server_error"
    );
}

#[tokio::test]
async fn auth_code_client_not_authorized_for_grant() {
    let svc = build(
        ClientOutcome::Found(make_client(&["client_credentials"], &[])),
        dummy_code_repo(),
        TenantOutcome::Found,
        MockRefreshRepo::new(),
    );
    assert_eq!(
        svc.exchange(Uuid::new_v4(), auth_code_req(None), &no_cert())
            .await
            .unwrap_err()
            .error_code(),
        "unauthorized_client"
    );
}

#[tokio::test]
async fn auth_code_missing_client_secret() {
    let svc = build(
        ClientOutcome::Found(make_client(&["authorization_code"], &[])),
        dummy_code_repo(),
        TenantOutcome::Found,
        MockRefreshRepo::new(),
    );
    let mut req = auth_code_req(None);
    req.client_secret = None;
    assert_eq!(
        svc.exchange(Uuid::new_v4(), req, &no_cert())
            .await
            .unwrap_err()
            .error_code(),
        "invalid_client"
    );
}

#[tokio::test]
async fn auth_code_wrong_client_secret() {
    let svc = build(
        ClientOutcome::Found(make_client(&["authorization_code"], &[])),
        dummy_code_repo(),
        TenantOutcome::Found,
        MockRefreshRepo::new(),
    );
    let mut req = auth_code_req(None);
    req.client_secret = Some("wrong".into());
    assert_eq!(
        svc.exchange(Uuid::new_v4(), req, &no_cert())
            .await
            .unwrap_err()
            .error_code(),
        "invalid_client"
    );
}

#[tokio::test]
async fn auth_code_code_lookup_fails() {
    let svc = build(
        ClientOutcome::Found(make_client(&["authorization_code"], &[])),
        dummy_code_repo(), // get=None -> NotFound
        TenantOutcome::Found,
        MockRefreshRepo::new(),
    );
    assert_eq!(
        svc.exchange(Uuid::new_v4(), auth_code_req(None), &no_cert())
            .await
            .unwrap_err()
            .error_code(),
        "invalid_grant"
    );
}

#[tokio::test]
async fn auth_code_pkce_missing_verifier() {
    let svc = build(
        ClientOutcome::Found(make_client(&["authorization_code"], &[])),
        MockCodeRepo::ok(make_auth_code(&[], Some(PKCE_CHALLENGE))),
        TenantOutcome::Found,
        MockRefreshRepo::new(),
    );
    assert_eq!(
        svc.exchange(Uuid::new_v4(), auth_code_req(None), &no_cert())
            .await
            .unwrap_err()
            .error_code(),
        "invalid_grant"
    );
}

#[tokio::test]
async fn auth_code_pkce_wrong_verifier() {
    let svc = build(
        ClientOutcome::Found(make_client(&["authorization_code"], &[])),
        MockCodeRepo::ok(make_auth_code(&[], Some(PKCE_CHALLENGE))),
        TenantOutcome::Found,
        MockRefreshRepo::new(),
    );
    let bad = "wrong-verifier-padded-to-forty-three-characters";
    assert_eq!(
        svc.exchange(Uuid::new_v4(), auth_code_req(Some(bad)), &no_cert())
            .await
            .unwrap_err()
            .error_code(),
        "invalid_grant"
    );
}

#[tokio::test]
async fn auth_code_consume_fails() {
    let mut code = MockCodeRepo::ok(make_auth_code(&[], None));
    code.consume_ok = false;
    let svc = build(
        ClientOutcome::Found(make_client(&["authorization_code"], &[])),
        code,
        TenantOutcome::Found,
        MockRefreshRepo::new(),
    );
    assert_eq!(
        svc.exchange(Uuid::new_v4(), auth_code_req(None), &no_cert())
            .await
            .unwrap_err()
            .error_code(),
        "invalid_grant"
    );
}

#[tokio::test]
async fn auth_code_tenant_not_found_is_invalid_client() {
    let svc = build(
        ClientOutcome::Found(make_client(&["authorization_code"], &[])),
        MockCodeRepo::ok(make_auth_code(&[], None)),
        TenantOutcome::NotFound,
        MockRefreshRepo::new(),
    );
    assert_eq!(
        svc.exchange(Uuid::new_v4(), auth_code_req(None), &no_cert())
            .await
            .unwrap_err()
            .error_code(),
        "invalid_client"
    );
}

#[tokio::test]
async fn auth_code_tenant_db_outage_server_error() {
    let svc = build(
        ClientOutcome::Found(make_client(&["authorization_code"], &[])),
        MockCodeRepo::ok(make_auth_code(&[], None)),
        TenantOutcome::Db,
        MockRefreshRepo::new(),
    );
    assert_eq!(
        svc.exchange(Uuid::new_v4(), auth_code_req(None), &no_cert())
            .await
            .unwrap_err()
            .error_code(),
        "server_error"
    );
}

#[tokio::test]
async fn auth_code_success_no_refresh_no_openid() {
    let svc = build(
        ClientOutcome::Found(make_client(&["authorization_code"], &["profile"])),
        MockCodeRepo::ok(make_auth_code(&["profile"], None)),
        TenantOutcome::Found,
        MockRefreshRepo::new(),
    );
    let resp = svc
        .exchange(Uuid::new_v4(), auth_code_req(None), &no_cert())
        .await
        .unwrap();
    assert_eq!(resp.token_type, "Bearer");
    assert!(resp.refresh_token.is_none());
    assert!(resp.id_token.is_none());
    assert_eq!(resp.scope.as_deref(), Some("profile"));
}

#[tokio::test]
async fn auth_code_success_with_pkce_refresh_and_openid() {
    let svc = build(
        ClientOutcome::Found(make_client(
            &["authorization_code", "refresh_token"],
            &["openid"],
        )),
        MockCodeRepo::ok(make_auth_code(&["openid"], Some(PKCE_CHALLENGE))),
        TenantOutcome::Found,
        MockRefreshRepo::new(),
    );
    let resp = svc
        .exchange(
            Uuid::new_v4(),
            auth_code_req(Some(PKCE_VERIFIER)),
            &no_cert(),
        )
        .await
        .unwrap();
    assert!(resp.refresh_token.is_some());
    assert!(resp.id_token.is_some());
    assert_eq!(resp.scope.as_deref(), Some("openid"));
}

#[tokio::test]
async fn auth_code_refresh_create_failure_is_server_error() {
    let mut refresh = MockRefreshRepo::new();
    refresh.create_ok = false;
    let svc = build(
        ClientOutcome::Found(make_client(
            &["authorization_code", "refresh_token"],
            &["profile"],
        )),
        MockCodeRepo::ok(make_auth_code(&["profile"], None)),
        TenantOutcome::Found,
        refresh,
    );
    assert_eq!(
        svc.exchange(Uuid::new_v4(), auth_code_req(None), &no_cert())
            .await
            .unwrap_err()
            .error_code(),
        "server_error"
    );
}

// ---------------------------------------------------------------------------
// RFC 9449 §10 — the authorization code's binding to a DPoP key
// ---------------------------------------------------------------------------
//
// §10: "When a token request is received, the authorization server computes
// the JWK Thumbprint of the proof-of-possession public key in the DPoP proof
// and verifies that it matches the dpop_jkt parameter value in the
// authorization request. If they do not match, it MUST reject the request."
//
// The four tests below are the whole truth table of that sentence, and the
// fourth — an unbound code — is the non-regression claim: every client that
// has never sent `dpop_jkt` must be answered exactly as it was before §10 was
// implemented.

/// The thumbprints are 43-character base64url, as `jwk_thumbprint` produces;
/// nothing here parses them, but a test that used `"a"`/`"b"` would pass just
/// as well against an implementation comparing prefixes.
const KEY_A: &str = "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I";
const KEY_B: &str = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs";

/// A request that arrived carrying a verified DPoP proof for `jkt`.
///
/// Built directly rather than by verifying a real proof because
/// `TokenRequestContext::dpop_proof` is documented to carry a *conclusion*:
/// what this file is testing is what the token service does with a thumbprint,
/// and `dpop::verify_dpop_proof`'s own tests are what establish that the
/// thumbprint is right.
fn proof_for(jkt: &str) -> TokenRequestContext {
    TokenRequestContext {
        dpop_proof: Some(axiam_oauth2::dpop::PresentedDpopProof::new(
            axiam_oauth2::dpop::VerifiedDpopProof {
                jkt: jkt.into(),
                jti: "jti-for-this-request".into(),
                iat: Utc::now().timestamp(),
            },
            FreshProofs,
        )),
        ..TokenRequestContext::default()
    }
}

/// A replay store in which every proof is new.
struct FreshProofs;

impl axiam_core::repository::ProofReplayRepository for FreshProofs {
    async fn insert_proof_jti(
        &self,
        _tenant_id: Uuid,
        _kind: axiam_core::repository::ProofKind,
        _scope: &str,
        _jti: &str,
        _expires_at: chrono::DateTime<Utc>,
    ) -> AxiamResult<()> {
        Ok(())
    }
    async fn cleanup_expired_proofs(&self) -> AxiamResult<u64> {
        Ok(0)
    }
}

fn code_bound_to(jkt: Option<&str>) -> AuthorizationCode {
    let mut code = make_auth_code(&["profile"], None);
    code.dpop_jkt = jkt.map(str::to_owned);
    code
}

#[tokio::test]
async fn a_code_bound_to_a_dpop_key_refuses_a_proof_for_a_different_key() {
    let svc = build(
        ClientOutcome::Found(make_client(&["authorization_code"], &["profile"])),
        MockCodeRepo::ok(code_bound_to(Some(KEY_A))),
        TenantOutcome::Found,
        MockRefreshRepo::new(),
    );
    let err = svc
        .exchange(Uuid::new_v4(), auth_code_req(None), &proof_for(KEY_B))
        .await
        .unwrap_err();
    assert_eq!(
        err.error_code(),
        "invalid_grant",
        "a code pinned to another key is an unredeemable grant, not a bad proof: \
         the proof presented here is perfectly well-formed"
    );
}

#[tokio::test]
async fn a_code_bound_to_a_dpop_key_refuses_a_token_request_with_no_proof_at_all() {
    let svc = build(
        ClientOutcome::Found(make_client(&["authorization_code"], &["profile"])),
        MockCodeRepo::ok(code_bound_to(Some(KEY_A))),
        TenantOutcome::Found,
        MockRefreshRepo::new(),
    );
    let err = svc
        .exchange(Uuid::new_v4(), auth_code_req(None), &no_cert())
        .await
        .unwrap_err();
    assert_eq!(
        err.error_code(),
        "invalid_grant",
        "an absent proof must not read as a matching one — that is the case a \
         stolen code actually presents"
    );
}

#[tokio::test]
async fn a_code_bound_to_a_dpop_key_redeems_against_a_proof_for_that_key() {
    let svc = build(
        ClientOutcome::Found(make_client(&["authorization_code"], &["profile"])),
        MockCodeRepo::ok(code_bound_to(Some(KEY_A))),
        TenantOutcome::Found,
        MockRefreshRepo::new(),
    );
    let resp = svc
        .exchange(Uuid::new_v4(), auth_code_req(None), &proof_for(KEY_A))
        .await
        .expect("the bound key was proven; the code must redeem");
    assert_eq!(resp.scope.as_deref(), Some("profile"));
}

/// The non-regression claim, stated as a test rather than left to inference:
/// a code carrying no binding redeems with no proof, exactly as every code
/// issued before schema v58 does.
#[tokio::test]
async fn an_unbound_code_still_redeems_with_no_dpop_proof() {
    let svc = build(
        ClientOutcome::Found(make_client(&["authorization_code"], &["profile"])),
        MockCodeRepo::ok(code_bound_to(None)),
        TenantOutcome::Found,
        MockRefreshRepo::new(),
    );
    let resp = svc
        .exchange(Uuid::new_v4(), auth_code_req(None), &no_cert())
        .await
        .expect("an unbound code must be unaffected by RFC 9449 §10");
    assert_eq!(resp.token_type, "Bearer");
}

// ---------------------------------------------------------------------------
// client_credentials
// ---------------------------------------------------------------------------

#[tokio::test]
async fn cc_missing_client_id() {
    let svc = build(
        ClientOutcome::Found(make_client(&["client_credentials"], &["api"])),
        dummy_code_repo(),
        TenantOutcome::Found,
        MockRefreshRepo::new(),
    );
    let mut req = base_req("client_credentials");
    req.client_id = None;
    assert_eq!(
        svc.exchange(Uuid::new_v4(), req, &no_cert())
            .await
            .unwrap_err()
            .error_code(),
        "invalid_request"
    );
}

#[tokio::test]
async fn cc_missing_secret() {
    let svc = build(
        ClientOutcome::Found(make_client(&["client_credentials"], &["api"])),
        dummy_code_repo(),
        TenantOutcome::Found,
        MockRefreshRepo::new(),
    );
    let mut req = base_req("client_credentials");
    req.client_secret = None;
    assert_eq!(
        svc.exchange(Uuid::new_v4(), req, &no_cert())
            .await
            .unwrap_err()
            .error_code(),
        "invalid_client"
    );
}

#[tokio::test]
async fn cc_client_not_found() {
    let svc = build(
        ClientOutcome::NotFound,
        dummy_code_repo(),
        TenantOutcome::Found,
        MockRefreshRepo::new(),
    );
    assert_eq!(
        svc.exchange(Uuid::new_v4(), base_req("client_credentials"), &no_cert())
            .await
            .unwrap_err()
            .error_code(),
        "invalid_client"
    );
}

#[tokio::test]
async fn cc_wrong_secret() {
    let svc = build(
        ClientOutcome::Found(make_client(&["client_credentials"], &["api"])),
        dummy_code_repo(),
        TenantOutcome::Found,
        MockRefreshRepo::new(),
    );
    let mut req = base_req("client_credentials");
    req.client_secret = Some("nope".into());
    assert_eq!(
        svc.exchange(Uuid::new_v4(), req, &no_cert())
            .await
            .unwrap_err()
            .error_code(),
        "invalid_client"
    );
}

#[tokio::test]
async fn cc_not_authorized_for_grant() {
    let svc = build(
        ClientOutcome::Found(make_client(&["authorization_code"], &["api"])),
        dummy_code_repo(),
        TenantOutcome::Found,
        MockRefreshRepo::new(),
    );
    assert_eq!(
        svc.exchange(Uuid::new_v4(), base_req("client_credentials"), &no_cert())
            .await
            .unwrap_err()
            .error_code(),
        "unauthorized_client"
    );
}

#[tokio::test]
async fn cc_invalid_requested_scope() {
    let svc = build(
        ClientOutcome::Found(make_client(&["client_credentials"], &["api"])),
        dummy_code_repo(),
        TenantOutcome::Found,
        MockRefreshRepo::new(),
    );
    let mut req = base_req("client_credentials");
    req.scope = Some("api forbidden".into());
    assert_eq!(
        svc.exchange(Uuid::new_v4(), req, &no_cert())
            .await
            .unwrap_err()
            .error_code(),
        "invalid_scope"
    );
}

#[tokio::test]
async fn cc_tenant_not_found_is_invalid_client() {
    let svc = build(
        ClientOutcome::Found(make_client(&["client_credentials"], &["api"])),
        dummy_code_repo(),
        TenantOutcome::NotFound,
        MockRefreshRepo::new(),
    );
    assert_eq!(
        svc.exchange(Uuid::new_v4(), base_req("client_credentials"), &no_cert())
            .await
            .unwrap_err()
            .error_code(),
        "invalid_client"
    );
}

#[tokio::test]
async fn cc_success_with_requested_scope_subset() {
    let svc = build(
        ClientOutcome::Found(make_client(&["client_credentials"], &["api", "read"])),
        dummy_code_repo(),
        TenantOutcome::Found,
        MockRefreshRepo::new(),
    );
    let mut req = base_req("client_credentials");
    req.scope = Some("read".into());
    let resp = svc.exchange(Uuid::new_v4(), req, &no_cert()).await.unwrap();
    assert_eq!(resp.scope.as_deref(), Some("read"));
    assert!(resp.refresh_token.is_none());
    assert!(resp.id_token.is_none());
}

#[tokio::test]
async fn cc_success_defaults_to_client_scopes() {
    let svc = build(
        ClientOutcome::Found(make_client(&["client_credentials"], &["api", "read"])),
        dummy_code_repo(),
        TenantOutcome::Found,
        MockRefreshRepo::new(),
    );
    let resp = svc
        .exchange(Uuid::new_v4(), base_req("client_credentials"), &no_cert())
        .await
        .unwrap();
    assert_eq!(resp.scope.as_deref(), Some("api read"));
}

#[tokio::test]
async fn cc_success_empty_scopes_yields_none() {
    let svc = build(
        ClientOutcome::Found(make_client(&["client_credentials"], &[])),
        dummy_code_repo(),
        TenantOutcome::Found,
        MockRefreshRepo::new(),
    );
    let resp = svc
        .exchange(Uuid::new_v4(), base_req("client_credentials"), &no_cert())
        .await
        .unwrap();
    assert!(resp.scope.is_none());
}

// ---------------------------------------------------------------------------
// refresh_token
// ---------------------------------------------------------------------------

fn refresh_req(raw: &str) -> TokenRequest {
    let mut r = base_req("refresh_token");
    r.refresh_token = Some(raw.into());
    r
}

#[tokio::test]
async fn refresh_missing_token() {
    let svc = build(
        ClientOutcome::Found(make_client(&["refresh_token"], &[])),
        dummy_code_repo(),
        TenantOutcome::Found,
        MockRefreshRepo::new(),
    );
    let mut req = base_req("refresh_token");
    req.refresh_token = None;
    assert_eq!(
        svc.exchange(Uuid::new_v4(), req, &no_cert())
            .await
            .unwrap_err()
            .error_code(),
        "invalid_request"
    );
}

#[tokio::test]
async fn refresh_missing_client_id() {
    let svc = build(
        ClientOutcome::Found(make_client(&["refresh_token"], &[])),
        dummy_code_repo(),
        TenantOutcome::Found,
        MockRefreshRepo::new(),
    );
    let mut req = refresh_req("tok");
    req.client_id = None;
    assert_eq!(
        svc.exchange(Uuid::new_v4(), req, &no_cert())
            .await
            .unwrap_err()
            .error_code(),
        "invalid_request"
    );
}

#[tokio::test]
async fn refresh_missing_secret() {
    let svc = build(
        ClientOutcome::Found(make_client(&["refresh_token"], &[])),
        dummy_code_repo(),
        TenantOutcome::Found,
        MockRefreshRepo::new(),
    );
    let mut req = refresh_req("tok");
    req.client_secret = None;
    assert_eq!(
        svc.exchange(Uuid::new_v4(), req, &no_cert())
            .await
            .unwrap_err()
            .error_code(),
        "invalid_client"
    );
}

#[tokio::test]
async fn refresh_client_not_found() {
    let svc = build(
        ClientOutcome::NotFound,
        dummy_code_repo(),
        TenantOutcome::Found,
        MockRefreshRepo::new(),
    );
    assert_eq!(
        svc.exchange(Uuid::new_v4(), refresh_req("tok"), &no_cert())
            .await
            .unwrap_err()
            .error_code(),
        "invalid_client"
    );
}

#[tokio::test]
async fn refresh_wrong_secret() {
    let svc = build(
        ClientOutcome::Found(make_client(&["refresh_token"], &[])),
        dummy_code_repo(),
        TenantOutcome::Found,
        MockRefreshRepo::new(),
    );
    let mut req = refresh_req("tok");
    req.client_secret = Some("bad".into());
    assert_eq!(
        svc.exchange(Uuid::new_v4(), req, &no_cert())
            .await
            .unwrap_err()
            .error_code(),
        "invalid_client"
    );
}

#[tokio::test]
async fn refresh_not_authorized_for_grant() {
    let svc = build(
        ClientOutcome::Found(make_client(&["authorization_code"], &[])),
        dummy_code_repo(),
        TenantOutcome::Found,
        MockRefreshRepo::new(),
    );
    assert_eq!(
        svc.exchange(Uuid::new_v4(), refresh_req("tok"), &no_cert())
            .await
            .unwrap_err()
            .error_code(),
        "unauthorized_client"
    );
}

#[tokio::test]
async fn refresh_token_lookup_fails() {
    let svc = build(
        ClientOutcome::Found(make_client(&["refresh_token"], &[])),
        dummy_code_repo(),
        TenantOutcome::Found,
        MockRefreshRepo::new(), // get = NotFound
    );
    assert_eq!(
        svc.exchange(Uuid::new_v4(), refresh_req("tok"), &no_cert())
            .await
            .unwrap_err()
            .error_code(),
        "invalid_grant"
    );
}

#[tokio::test]
async fn refresh_token_client_mismatch() {
    let refresh = MockRefreshRepo::new().with_get(make_refresh(
        Some(Uuid::new_v4()),
        "other-client",
        &["openid"],
    ));
    let svc = build(
        ClientOutcome::Found(make_client(&["refresh_token"], &[])),
        dummy_code_repo(),
        TenantOutcome::Found,
        refresh,
    );
    assert_eq!(
        svc.exchange(Uuid::new_v4(), refresh_req("tok"), &no_cert())
            .await
            .unwrap_err()
            .error_code(),
        "invalid_grant"
    );
}

#[tokio::test]
async fn refresh_success_user_token_with_openid() {
    let refresh = MockRefreshRepo::new().with_get(make_refresh(
        Some(Uuid::new_v4()),
        "client-1",
        &["openid"],
    ));
    let svc = build(
        // The registration names what the grant carries: since #520 a refresh
        // keeps only the scopes the client is still registered for.
        ClientOutcome::Found(make_client(&["refresh_token"], &["openid"])),
        dummy_code_repo(),
        TenantOutcome::Found,
        refresh,
    );
    let resp = svc
        .exchange(Uuid::new_v4(), refresh_req("tok"), &no_cert())
        .await
        .unwrap();
    assert!(resp.refresh_token.is_some());
    assert!(resp.id_token.is_some());
    assert_eq!(resp.scope.as_deref(), Some("openid"));
}

#[tokio::test]
async fn refresh_success_machine_token_no_user() {
    let refresh = MockRefreshRepo::new().with_get(make_refresh(None, "client-1", &["api"]));
    let svc = build(
        // The registration names what the grant carries: since #520 a refresh
        // keeps only the scopes the client is still registered for.
        ClientOutcome::Found(make_client(&["refresh_token"], &["api"])),
        dummy_code_repo(),
        TenantOutcome::Found,
        refresh,
    );
    let resp = svc
        .exchange(Uuid::new_v4(), refresh_req("tok"), &no_cert())
        .await
        .unwrap();
    assert!(resp.refresh_token.is_some());
    assert!(resp.id_token.is_none());
    assert_eq!(resp.scope.as_deref(), Some("api"));
}

/// #520, P23W1-13 — a refresh intersects the grant with the client's
/// **current** registered scopes. A registration narrowed after the grant was
/// made (RFC 7592 `PUT`, an administrator's update) narrows the access token,
/// the ID token, the response's `scope` and the rotated refresh token — so the
/// next rotation starts from the narrowed set — and keeps the grant's order. A
/// scope the registration gained since is never added.
#[tokio::test]
async fn p23w1_13_a_refresh_narrows_the_grant_to_the_clients_current_scopes() {
    let refresh = MockRefreshRepo::new().with_get(make_refresh(
        Some(Uuid::new_v4()),
        "client-1",
        &["profile", "openid", "email"],
    ));
    let created = refresh.created.clone();
    let svc = build(
        // `email` withdrawn; `offline_access` gained after the grant.
        ClientOutcome::Found(make_client(
            &["refresh_token"],
            &["openid", "profile", "offline_access"],
        )),
        dummy_code_repo(),
        TenantOutcome::Found,
        refresh,
    );
    let resp = svc
        .exchange(Uuid::new_v4(), refresh_req("tok"), &no_cert())
        .await
        .unwrap();
    assert_eq!(resp.scope.as_deref(), Some("profile openid"));
    let claims =
        axiam_auth::token::decode_access_token_any_audience(&resp.access_token, &test_config())
            .unwrap();
    assert_eq!(claims.scope.as_deref(), Some("profile openid"));
    assert!(resp.id_token.is_some(), "openid is still granted");
    {
        let calls = created.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(
            calls[0].scopes,
            vec!["profile".to_owned(), "openid".to_owned()]
        );
    }

    // `openid` withdrawn as well: no ID token, and a grant narrowed to nothing
    // still refreshes, carrying no scope.
    let refresh = MockRefreshRepo::new().with_get(make_refresh(
        Some(Uuid::new_v4()),
        "client-1",
        &["openid", "email"],
    ));
    let created = refresh.created.clone();
    let svc = build(
        ClientOutcome::Found(make_client(&["refresh_token"], &["profile"])),
        dummy_code_repo(),
        TenantOutcome::Found,
        refresh,
    );
    let resp = svc
        .exchange(Uuid::new_v4(), refresh_req("tok"), &no_cert())
        .await
        .unwrap();
    assert_eq!(resp.scope, None);
    assert!(resp.id_token.is_none(), "openid was withdrawn");
    assert!(created.lock().unwrap()[0].scopes.is_empty());
}

// ---------------------------------------------------------------------------
// #613 (T-289) — the tenant's `dcr_allowed_scopes` bounds an externally
// registered client at every grant, not only at registration
// ---------------------------------------------------------------------------

/// A tenant scope policy whose list a test sets, and which counts its reads so
/// a test can assert that an administrator's client never costs one.
#[derive(Clone)]
struct FakeScopePolicy {
    list: Arc<Mutex<Option<Vec<String>>>>,
    reads: Arc<Mutex<usize>>,
}

impl FakeScopePolicy {
    /// `None` makes every read fail.
    fn new(list: Option<&[&str]>) -> Self {
        Self {
            list: Arc::new(Mutex::new(
                list.map(|l| l.iter().map(|s| (*s).to_owned()).collect()),
            )),
            reads: Arc::new(Mutex::new(0)),
        }
    }

    fn reads(&self) -> usize {
        *self.reads.lock().unwrap()
    }
}

impl axiam_oauth2::scope_ceiling::ExternalClientScopePolicy for FakeScopePolicy {
    fn allowed_scopes<'a>(
        &'a self,
        _tenant_id: Uuid,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = AxiamResult<Vec<String>>> + Send + 'a>>
    {
        *self.reads.lock().unwrap() += 1;
        let list = self.list.lock().unwrap().clone();
        Box::pin(
            async move { list.ok_or_else(|| AxiamError::Database("settings read failed".into())) },
        )
    }
}

/// The user has consented to every externally registered client.
fn with_policy(svc: Svc, policy: &FakeScopePolicy) -> Svc {
    svc.with_scope_policy(Arc::new(policy.clone()))
        .with_client_consents(FakeConsents::standing())
}

/// TA-19 — the consent records a test hands out: one answer per read, the last
/// one again once they run out. `None` makes that read fail.
struct FakeConsents(Mutex<Vec<Option<Vec<Uuid>>>>);

impl FakeConsents {
    fn standing() -> Arc<Self> {
        Self::reads([Some(vec![Uuid::new_v4()])])
    }

    fn reads(answers: impl IntoIterator<Item = Option<Vec<Uuid>>>) -> Arc<Self> {
        let mut answers: Vec<_> = answers.into_iter().collect();
        answers.reverse();
        Arc::new(Self(Mutex::new(answers)))
    }
}

impl axiam_oauth2::grant_consent::ClientConsents for FakeConsents {
    fn live<'a>(
        &'a self,
        _: Uuid,
        _: Uuid,
        _: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = AxiamResult<Vec<Uuid>>> + Send + 'a>>
    {
        let mut answers = self.0.lock().unwrap();
        let answer = match answers.len() {
            0 | 1 => answers.first().cloned().flatten(),
            _ => answers.pop().unwrap(),
        };
        Box::pin(
            async move { answer.ok_or_else(|| AxiamError::Database("consent read failed".into())) },
        )
    }
}

fn external(
    mut client: Box<OAuth2Client>,
    managed_by: axiam_core::models::oauth2_client::ManagedBy,
) -> Box<OAuth2Client> {
    client.managed_by = managed_by;
    client
}

/// **The issue's acceptance case.** A `dcr` client registered with `openid
/// profile`, holding a refresh grant for both; the tenant then withdraws
/// `profile` from `dcr_allowed_scopes`. The client row still says `openid
/// profile` — nothing rewrote it — and the refresh no longer carries `profile`:
/// not in the response, not in the access token, not in the rotated grant.
#[tokio::test]
async fn t613_a_withdrawn_dcr_scope_is_gone_at_the_next_refresh() {
    use axiam_core::models::oauth2_client::ManagedBy;

    for managed_by in [ManagedBy::Dcr, ManagedBy::Cimd] {
        let refresh = MockRefreshRepo::new().with_get(make_refresh(
            Some(Uuid::new_v4()),
            "client-1",
            &["openid", "profile"],
        ));
        let created = refresh.created.clone();
        let policy = FakeScopePolicy::new(Some(&["openid"]));
        let svc = with_policy(
            build(
                ClientOutcome::Found(external(
                    make_client(&["refresh_token"], &["openid", "profile"]),
                    managed_by,
                )),
                dummy_code_repo(),
                TenantOutcome::Found,
                refresh,
            ),
            &policy,
        );
        let resp = svc
            .exchange(Uuid::new_v4(), refresh_req("tok"), &no_cert())
            .await
            .unwrap();
        assert_eq!(resp.scope.as_deref(), Some("openid"), "{managed_by}");
        let claims =
            axiam_auth::token::decode_access_token_any_audience(&resp.access_token, &test_config())
                .unwrap();
        assert_eq!(claims.scope.as_deref(), Some("openid"), "{managed_by}");
        assert_eq!(
            created.lock().unwrap()[0].scopes,
            vec!["openid".to_owned()],
            "{managed_by}: the rotated grant starts from the narrowed set"
        );
        assert_eq!(policy.reads(), 1, "{managed_by}: one policy read");
    }
}

/// The ceiling only ever narrows, and an unchanged list changes nothing: a
/// scope the tenant still offers is kept, in the grant's order, and an empty
/// list — "offer nothing", which is what registration reads it as — narrows to
/// nothing rather than meaning "no ceiling". Withdrawing the last scope must
/// not restore the others.
#[tokio::test]
async fn t613_the_ceiling_only_narrows_and_an_empty_list_offers_nothing() {
    use axiam_core::models::oauth2_client::ManagedBy;

    for (list, expected) in [
        (&["profile", "openid", "email"][..], Some("profile openid")),
        (&[][..], None),
    ] {
        let refresh = MockRefreshRepo::new().with_get(make_refresh(
            Some(Uuid::new_v4()),
            "client-1",
            &["profile", "openid"],
        ));
        let policy = FakeScopePolicy::new(Some(list));
        let svc = with_policy(
            build(
                ClientOutcome::Found(external(
                    make_client(&["refresh_token"], &["openid", "profile"]),
                    ManagedBy::Dcr,
                )),
                dummy_code_repo(),
                TenantOutcome::Found,
                refresh,
            ),
            &policy,
        );
        let resp = svc
            .exchange(Uuid::new_v4(), refresh_req("tok"), &no_cert())
            .await
            .unwrap();
        assert_eq!(resp.scope.as_deref(), expected, "list {list:?}");
    }
}

/// **A non-DCR client is unaffected.** An administrator's client, under the
/// same withdrawn list, keeps every scope its row grants — and the policy is
/// never read, so the admin path costs nothing new. The same holds with no
/// policy wired at all.
#[tokio::test]
async fn t613_an_administrators_client_is_unaffected_and_costs_no_read() {
    let refresh = MockRefreshRepo::new().with_get(make_refresh(
        Some(Uuid::new_v4()),
        "client-1",
        &["openid", "profile"],
    ));
    let policy = FakeScopePolicy::new(Some(&["openid"]));
    let svc = with_policy(
        build(
            ClientOutcome::Found(make_client(&["refresh_token"], &["openid", "profile"])),
            dummy_code_repo(),
            TenantOutcome::Found,
            refresh,
        ),
        &policy,
    );
    let resp = svc
        .exchange(Uuid::new_v4(), refresh_req("tok"), &no_cert())
        .await
        .unwrap();
    assert_eq!(resp.scope.as_deref(), Some("openid profile"));
    assert_eq!(policy.reads(), 0, "an admin client never reads the policy");

    // client_credentials and the authorization code, likewise.
    let svc = with_policy(
        build(
            ClientOutcome::Found(make_client(&["client_credentials"], &["api", "read"])),
            dummy_code_repo(),
            TenantOutcome::Found,
            MockRefreshRepo::new(),
        ),
        &policy,
    );
    let resp = svc
        .exchange(Uuid::new_v4(), base_req("client_credentials"), &no_cert())
        .await
        .unwrap();
    assert_eq!(resp.scope.as_deref(), Some("api read"));
    let svc = with_policy(
        build(
            ClientOutcome::Found(make_client(&["authorization_code"], &["profile"])),
            MockCodeRepo::ok(make_auth_code(&["profile"], None)),
            TenantOutcome::Found,
            MockRefreshRepo::new(),
        ),
        &policy,
    );
    let resp = svc
        .exchange(Uuid::new_v4(), auth_code_req(None), &no_cert())
        .await
        .unwrap();
    assert_eq!(resp.scope.as_deref(), Some("profile"));
    assert_eq!(policy.reads(), 0);

    // Unwired: the default policy refuses every read, which an admin client
    // never makes.
    let svc = build(
        ClientOutcome::Found(make_client(&["client_credentials"], &["api"])),
        dummy_code_repo(),
        TenantOutcome::Found,
        MockRefreshRepo::new(),
    );
    let resp = svc
        .exchange(Uuid::new_v4(), base_req("client_credentials"), &no_cert())
        .await
        .unwrap();
    assert_eq!(resp.scope.as_deref(), Some("api"));
}

/// **A read that fails refuses.** For an external client an unreadable policy
/// is `server_error` — never a fall-back to the row, which is the value #613
/// exists to distrust — and the refresh token is not rotated, so the client can
/// retry. An unwired service answers the same way.
#[tokio::test]
async fn t613_an_unreadable_policy_fails_closed_for_an_external_client() {
    use axiam_core::models::oauth2_client::ManagedBy;

    let refresh = MockRefreshRepo::new().with_get(make_refresh(
        Some(Uuid::new_v4()),
        "client-1",
        &["openid"],
    ));
    let created = refresh.created.clone();
    let policy = FakeScopePolicy::new(None);
    let svc = with_policy(
        build(
            ClientOutcome::Found(external(
                make_client(&["refresh_token"], &["openid"]),
                ManagedBy::Dcr,
            )),
            dummy_code_repo(),
            TenantOutcome::Found,
            refresh,
        ),
        &policy,
    );
    let err = svc
        .exchange(Uuid::new_v4(), refresh_req("tok"), &no_cert())
        .await
        .unwrap_err();
    assert_eq!(err.error_code(), "server_error");
    assert!(created.lock().unwrap().is_empty(), "nothing was rotated");

    let refresh = MockRefreshRepo::new().with_get(make_refresh(
        Some(Uuid::new_v4()),
        "client-1",
        &["openid"],
    ));
    let unwired = build(
        ClientOutcome::Found(external(
            make_client(&["refresh_token"], &["openid"]),
            ManagedBy::Cimd,
        )),
        dummy_code_repo(),
        TenantOutcome::Found,
        refresh,
    );
    assert_eq!(
        unwired
            .exchange(Uuid::new_v4(), refresh_req("tok"), &no_cert())
            .await
            .unwrap_err()
            .error_code(),
        "server_error"
    );
}

/// The other two grants a `dcr` client can reach through `TokenService`: an
/// authorization code issued before the withdrawal mints without the scope,
/// and `client_credentials` (which an administrator may have added to a `dcr`
/// row) refuses the scope by name and omits it by default.
#[tokio::test]
async fn t613_the_code_and_client_credentials_grants_are_bounded_too() {
    use axiam_core::models::oauth2_client::ManagedBy;

    let policy = FakeScopePolicy::new(Some(&["openid"]));
    let svc = with_policy(
        build(
            ClientOutcome::Found(external(
                make_client(&["authorization_code"], &["openid", "profile"]),
                ManagedBy::Dcr,
            )),
            MockCodeRepo::ok(make_auth_code(&["openid", "profile"], None)),
            TenantOutcome::Found,
            MockRefreshRepo::new(),
        ),
        &policy,
    );
    let resp = svc
        .exchange(Uuid::new_v4(), auth_code_req(None), &no_cert())
        .await
        .unwrap();
    assert_eq!(resp.scope.as_deref(), Some("openid"));

    let svc = with_policy(
        build(
            ClientOutcome::Found(external(
                make_client(&["client_credentials"], &["openid", "profile"]),
                ManagedBy::Dcr,
            )),
            dummy_code_repo(),
            TenantOutcome::Found,
            MockRefreshRepo::new(),
        ),
        &policy,
    );
    let resp = svc
        .exchange(Uuid::new_v4(), base_req("client_credentials"), &no_cert())
        .await
        .unwrap();
    assert_eq!(resp.scope.as_deref(), Some("openid"));
    let mut req = base_req("client_credentials");
    req.scope = Some("profile".into());
    assert_eq!(
        svc.exchange(Uuid::new_v4(), req, &no_cert())
            .await
            .unwrap_err()
            .error_code(),
        "invalid_scope"
    );
}

#[tokio::test]
async fn refresh_revoke_old_not_found_is_invalid_grant() {
    let mut refresh =
        MockRefreshRepo::new().with_get(make_refresh(Some(Uuid::new_v4()), "client-1", &[]));
    refresh.revoke = RevokeMode::NotFound;
    let svc = build(
        ClientOutcome::Found(make_client(&["refresh_token"], &[])),
        dummy_code_repo(),
        TenantOutcome::Found,
        refresh,
    );
    assert_eq!(
        svc.exchange(Uuid::new_v4(), refresh_req("tok"), &no_cert())
            .await
            .unwrap_err()
            .error_code(),
        "invalid_grant"
    );
}

#[tokio::test]
async fn refresh_revoke_old_db_error_is_server_error() {
    let mut refresh =
        MockRefreshRepo::new().with_get(make_refresh(Some(Uuid::new_v4()), "client-1", &[]));
    refresh.revoke = RevokeMode::Db;
    let svc = build(
        ClientOutcome::Found(make_client(&["refresh_token"], &[])),
        dummy_code_repo(),
        TenantOutcome::Found,
        refresh,
    );
    assert_eq!(
        svc.exchange(Uuid::new_v4(), refresh_req("tok"), &no_cert())
            .await
            .unwrap_err()
            .error_code(),
        "server_error"
    );
}

// ---------------------------------------------------------------------------
// revoke_token (RFC 7009)
// ---------------------------------------------------------------------------

fn revoke_req(token: &str) -> RevokeRequest {
    RevokeRequest {
        token: token.into(),
        token_type_hint: None,
        client_id: Some("client-1".into()),
        client_secret: Some(SECRET.into()),
        client_assertion: None,
        client_assertion_type: None,
    }
}

#[tokio::test]
async fn revoke_client_auth_fails() {
    let svc = build(
        ClientOutcome::NotFound,
        dummy_code_repo(),
        TenantOutcome::Found,
        MockRefreshRepo::new(),
    );
    assert!(
        svc.revoke_token(client_tenant(), revoke_req("t"), &no_cert())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn revoke_unknown_token_is_ok() {
    let svc = build(
        ClientOutcome::Found(make_client(&["refresh_token"], &[])),
        dummy_code_repo(),
        TenantOutcome::Found,
        MockRefreshRepo::new(),
    );
    assert!(
        svc.revoke_token(client_tenant(), revoke_req("t"), &no_cert())
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn revoke_owned_token_succeeds() {
    let refresh = MockRefreshRepo::new().with_get(make_refresh(None, "client-1", &[]));
    let svc = build(
        ClientOutcome::Found(make_client(&["refresh_token"], &[])),
        dummy_code_repo(),
        TenantOutcome::Found,
        refresh,
    );
    assert!(
        svc.revoke_token(client_tenant(), revoke_req("t"), &no_cert())
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn revoke_other_client_token_is_noop_ok() {
    let refresh = MockRefreshRepo::new().with_get(make_refresh(None, "someone-else", &[]));
    let svc = build(
        ClientOutcome::Found(make_client(&["refresh_token"], &[])),
        dummy_code_repo(),
        TenantOutcome::Found,
        refresh,
    );
    assert!(
        svc.revoke_token(client_tenant(), revoke_req("t"), &no_cert())
            .await
            .is_ok()
    );
}

// ---------------------------------------------------------------------------
// introspect_token (RFC 7662)
// ---------------------------------------------------------------------------

fn introspect_req(token: &str) -> IntrospectRequest {
    IntrospectRequest {
        token: token.into(),
        token_type_hint: None,
        client_id: Some("client-1".into()),
        client_secret: Some(SECRET.into()),
        client_assertion: None,
        client_assertion_type: None,
    }
}

#[tokio::test]
async fn introspect_client_auth_fails() {
    let svc = build(
        ClientOutcome::NotFound,
        dummy_code_repo(),
        TenantOutcome::Found,
        MockRefreshRepo::new(),
    );
    assert!(
        svc.introspect_token(client_tenant(), introspect_req("t"), &no_cert())
            .await
            .is_err()
    );
}

/// [`build`], but handing back the count of tenant reads.
fn build_counting_tenant_reads(
    client: ClientOutcome,
    tenant: TenantOutcome,
) -> (Svc, Arc<std::sync::atomic::AtomicUsize>) {
    build_counting_tenant_reads_with_session(client, tenant, None)
}

/// [`build_counting_tenant_reads`] with `session` behind the session lookup —
/// for an introspection test, whose user token is active only while the
/// session it names is live (SA-41).
fn build_counting_tenant_reads_with_session(
    client: ClientOutcome,
    tenant: TenantOutcome,
    session: Option<axiam_core::models::session::Session>,
) -> (Svc, Arc<std::sync::atomic::AtomicUsize>) {
    let log: UpgradeLog = Arc::new(Mutex::new(Vec::new()));
    let tenants = MockTenantRepo::new(tenant);
    let reads = tenants.1.clone();
    let svc = TokenService::new(
        MockClientRepo(client, log.clone()),
        MockSaRepo(SaOutcome::NotFound, log),
        dummy_code_repo(),
        tenants,
        MockRefreshRepo::new(),
        MockUserRepo::default(),
        MockSessionRepo(
            session,
            Arc::new(Mutex::new(Vec::new())),
            Arc::new(Mutex::new(Vec::new())),
            false,
        ),
        MockAuditRepo::default(),
        test_config(),
        2_592_000,
        not_issued_here(),
    );
    (svc, reads)
}

// R1W1-03 (#601, T-472): a client authenticates only while its tenant is there.
// The client row survives a tombstone until the purge, so the credential alone
// proves nothing about the tenant.

#[tokio::test]
async fn a_tombstoned_tenants_client_authenticates_nowhere() {
    let client = || ClientOutcome::Found(make_client(&["client_credentials"], &["api"]));
    let (svc, _) = build_counting_tenant_reads(client(), TenantOutcome::NotFound);
    assert_eq!(
        svc.revoke_token(client_tenant(), revoke_req("t"), &no_cert())
            .await
            .unwrap_err()
            .error_code(),
        "invalid_client"
    );
    assert_eq!(
        svc.introspect_token(client_tenant(), introspect_req("t"), &no_cert())
            .await
            .unwrap_err()
            .error_code(),
        "invalid_client"
    );
    assert_eq!(
        svc.authenticate_client(client_tenant(), "client-1", Some(SECRET), &no_cert())
            .await
            .unwrap_err()
            .error_code(),
        "invalid_client"
    );
    // The same client over a live tenant authenticates: the refusal is the
    // tenant's, not the fixture's.
    let (svc, _) = build_counting_tenant_reads(client(), TenantOutcome::Found);
    assert!(
        svc.authenticate_client(client_tenant(), "client-1", Some(SECRET), &no_cert())
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn a_tenant_read_that_fails_is_a_server_error_not_bad_credentials() {
    let (svc, _) = build_counting_tenant_reads(
        ClientOutcome::Found(make_client(&["client_credentials"], &["api"])),
        TenantOutcome::Db,
    );
    assert_eq!(
        svc.authenticate_client(client_tenant(), "client-1", Some(SECRET), &no_cert())
            .await
            .unwrap_err()
            .error_code(),
        "server_error"
    );
}

#[tokio::test]
async fn the_tenant_is_read_after_the_credential_and_once_per_grant() {
    use std::sync::atomic::Ordering::SeqCst;
    // A wrong secret is refused before the tenant is consulted: a caller who
    // has proven nothing costs no extra read.
    let (svc, reads) = build_counting_tenant_reads(
        ClientOutcome::Found(make_client(&["client_credentials"], &["api"])),
        TenantOutcome::Found,
    );
    let mut req = base_req("client_credentials");
    req.client_secret = Some("not-the-secret".into());
    assert_eq!(
        svc.exchange(client_tenant(), req, &no_cert())
            .await
            .unwrap_err()
            .error_code(),
        "invalid_client"
    );
    assert_eq!(reads.load(SeqCst), 0);

    // A grant reads it once — authentication's read serves the `org_id` claim.
    svc.exchange(client_tenant(), base_req("client_credentials"), &no_cert())
        .await
        .unwrap();
    assert_eq!(reads.load(SeqCst), 1, "client_credentials");

    // So does revocation, which needs no `org_id` at all.
    svc.revoke_token(client_tenant(), revoke_req("t"), &no_cert())
        .await
        .unwrap();
    assert_eq!(reads.load(SeqCst), 2, "revocation");
}

#[tokio::test]
async fn introspect_valid_access_token_same_tenant_active() {
    // The *introspecting client's* tenant, so "same tenant" means the token,
    // the request and the client all agree — which is the only combination a
    // real deployment can produce.
    let tenant_id = client_tenant();
    let cfg = test_config();
    // A sign-in token's `jti` is its session's id; the session is live.
    let session_id = Uuid::new_v4();
    let token = issue_access_token(
        sa41_user(),
        tenant_id,
        Uuid::new_v4(),
        &["profile".to_string()],
        &cfg,
        session_id.to_string(),
        AUD_USER,
    )
    .unwrap();

    let svc = build_with_live_session(
        session_id,
        sa41_user(),
        ClientOutcome::Found(make_client(&["refresh_token"], &[])),
        dummy_code_repo(),
        TenantOutcome::Found,
        MockRefreshRepo::new(),
    );
    let resp = svc
        .introspect_token(tenant_id, introspect_req(&token), &no_cert())
        .await
        .unwrap();
    assert!(resp.active);
    assert_eq!(resp.token_type.as_deref(), Some("Bearer"));
    assert!(resp.sub.is_some());
}

#[tokio::test]
async fn introspect_access_token_other_tenant_inactive() {
    let cfg = test_config();
    let token = issue_access_token(
        Uuid::new_v4(),
        Uuid::new_v4(), // token's tenant
        Uuid::new_v4(),
        &["profile".to_string()],
        &cfg,
        Uuid::new_v4().to_string(),
        AUD_USER,
    )
    .unwrap();
    let svc = build(
        ClientOutcome::Found(make_client(&["refresh_token"], &[])),
        dummy_code_repo(),
        TenantOutcome::Found,
        MockRefreshRepo::new(),
    );
    // Introspect under a *different* tenant.
    let resp = svc
        .introspect_token(client_tenant(), introspect_req(&token), &no_cert())
        .await
        .unwrap();
    assert!(!resp.active);
}

#[tokio::test]
async fn introspect_refresh_token_active() {
    let refresh = MockRefreshRepo::new().with_get(make_refresh(
        Some(Uuid::new_v4()),
        "client-1",
        &["openid"],
    ));
    let svc = build(
        ClientOutcome::Found(make_client(&["refresh_token"], &[])),
        dummy_code_repo(),
        TenantOutcome::Found,
        refresh,
    );
    // Use a non-JWT token so JWT decode fails and refresh lookup runs.
    let raw = generate_refresh_token();
    let resp = svc
        .introspect_token(client_tenant(), introspect_req(&raw), &no_cert())
        .await
        .unwrap();
    assert!(resp.active);
    assert_eq!(resp.token_type.as_deref(), Some("refresh_token"));
    assert_eq!(resp.scope.as_deref(), Some("openid"));
}

#[tokio::test]
async fn introspect_refresh_token_other_client_inactive() {
    let refresh = MockRefreshRepo::new().with_get(make_refresh(
        Some(Uuid::new_v4()),
        "another-client",
        &["openid"],
    ));
    let svc = build(
        ClientOutcome::Found(make_client(&["refresh_token"], &[])),
        dummy_code_repo(),
        TenantOutcome::Found,
        refresh,
    );
    let raw = generate_refresh_token();
    let resp = svc
        .introspect_token(client_tenant(), introspect_req(&raw), &no_cert())
        .await
        .unwrap();
    assert!(!resp.active);
}

/// #520, P23W1-12 — introspection re-reads the account a token names, by the
/// rule the grants use (`account_may_act`): a locked, inactive or deleted
/// account, or one that no longer exists, makes both its access token and its
/// refresh token `active: false`, with nothing else disclosed. A pending
/// account is not suspended, and a client-credentials token names no account,
/// so neither changes.
#[tokio::test]
async fn p23w1_12_introspection_reports_a_suspended_accounts_tokens_inactive() {
    let tenant_id = client_tenant();
    let cfg = test_config();
    for (user, active) in [
        (LOCKED_USER, false),
        (INACTIVE_USER, false),
        (DELETED_USER, false),
        (REMOVED_USER, false),
        (LAPSED_PENDING_USER, true),
        (Uuid::new_v4(), true),
    ] {
        let session_id = Uuid::new_v4();
        let access = issue_access_token(
            user,
            tenant_id,
            Uuid::new_v4(),
            &["openid".to_string()],
            &cfg,
            session_id.to_string(),
            AUD_USER,
        )
        .unwrap();
        let svc = build_with_live_session(
            session_id,
            user,
            ClientOutcome::Found(make_client(&["refresh_token"], &[])),
            dummy_code_repo(),
            TenantOutcome::Found,
            MockRefreshRepo::new().with_get(make_refresh(Some(user), "client-1", &["openid"])),
        );
        for (what, token) in [("access", access), ("refresh", generate_refresh_token())] {
            let resp = svc
                .introspect_token(tenant_id, introspect_req(&token), &no_cert())
                .await
                .unwrap();
            assert_eq!(resp.active, active, "{what} token of {user}");
            if !active {
                assert!(
                    resp.sub.is_none() && resp.scope.is_none() && resp.exp.is_none(),
                    "an inactive answer discloses nothing: {what} token of {user}"
                );
            }
        }
    }

    let client_token = axiam_auth::token::issue_client_credentials_token(
        "client-1",
        tenant_id,
        Uuid::new_v4(),
        &[],
        &cfg,
    )
    .unwrap();
    let svc = build(
        ClientOutcome::Found(make_client(&["refresh_token"], &[])),
        dummy_code_repo(),
        TenantOutcome::Found,
        MockRefreshRepo::new(),
    );
    let resp = svc
        .introspect_token(tenant_id, introspect_req(&client_token), &no_cert())
        .await
        .unwrap();
    assert!(resp.active, "a client-credentials token names no account");
}

#[tokio::test]
async fn introspect_unknown_token_inactive() {
    let svc = build(
        ClientOutcome::Found(make_client(&["refresh_token"], &[])),
        dummy_code_repo(),
        TenantOutcome::Found,
        MockRefreshRepo::new(),
    );
    let raw = generate_refresh_token();
    let resp = svc
        .introspect_token(client_tenant(), introspect_req(&raw), &no_cert())
        .await
        .unwrap();
    assert!(!resp.active);
}

// ---------------------------------------------------------------------------
// Additional residual-branch coverage (T4)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn auth_code_success_empty_scopes_yields_none_scope() {
    let svc = build(
        ClientOutcome::Found(make_client(&["authorization_code"], &[])),
        MockCodeRepo::ok(make_auth_code(&[], None)),
        TenantOutcome::Found,
        MockRefreshRepo::new(),
    );
    let resp = svc
        .exchange(Uuid::new_v4(), auth_code_req(None), &no_cert())
        .await
        .unwrap();
    assert!(resp.scope.is_none());
    assert!(resp.id_token.is_none());
}

#[tokio::test]
async fn cc_client_db_outage_is_server_error() {
    let svc = build(
        ClientOutcome::Db,
        dummy_code_repo(),
        TenantOutcome::Found,
        MockRefreshRepo::new(),
    );
    assert_eq!(
        svc.exchange(Uuid::new_v4(), base_req("client_credentials"), &no_cert())
            .await
            .unwrap_err()
            .error_code(),
        "server_error"
    );
}

#[tokio::test]
async fn cc_tenant_db_outage_is_server_error() {
    let svc = build(
        ClientOutcome::Found(make_client(&["client_credentials"], &["api"])),
        dummy_code_repo(),
        TenantOutcome::Db,
        MockRefreshRepo::new(),
    );
    assert_eq!(
        svc.exchange(Uuid::new_v4(), base_req("client_credentials"), &no_cert())
            .await
            .unwrap_err()
            .error_code(),
        "server_error"
    );
}

#[tokio::test]
async fn refresh_client_db_outage_is_server_error() {
    let svc = build(
        ClientOutcome::Db,
        dummy_code_repo(),
        TenantOutcome::Found,
        MockRefreshRepo::new(),
    );
    assert_eq!(
        svc.exchange(Uuid::new_v4(), refresh_req("tok"), &no_cert())
            .await
            .unwrap_err()
            .error_code(),
        "server_error"
    );
}

#[tokio::test]
async fn refresh_tenant_not_found_is_invalid_client() {
    let refresh =
        MockRefreshRepo::new().with_get(make_refresh(Some(Uuid::new_v4()), "client-1", &[]));
    let svc = build(
        ClientOutcome::Found(make_client(&["refresh_token"], &[])),
        dummy_code_repo(),
        TenantOutcome::NotFound,
        refresh,
    );
    assert_eq!(
        svc.exchange(Uuid::new_v4(), refresh_req("tok"), &no_cert())
            .await
            .unwrap_err()
            .error_code(),
        "invalid_client"
    );
}

#[tokio::test]
async fn refresh_tenant_db_outage_is_server_error() {
    let refresh =
        MockRefreshRepo::new().with_get(make_refresh(Some(Uuid::new_v4()), "client-1", &[]));
    let svc = build(
        ClientOutcome::Found(make_client(&["refresh_token"], &[])),
        dummy_code_repo(),
        TenantOutcome::Db,
        refresh,
    );
    assert_eq!(
        svc.exchange(Uuid::new_v4(), refresh_req("tok"), &no_cert())
            .await
            .unwrap_err()
            .error_code(),
        "server_error"
    );
}

#[tokio::test]
async fn refresh_success_openid_scope_but_no_user_yields_no_id_token() {
    // Defensive branch: a machine-token (no user_id) refresh token that
    // somehow carries the `openid` scope must not attempt ID token issuance.
    let refresh = MockRefreshRepo::new().with_get(make_refresh(None, "client-1", &["openid"]));
    let svc = build(
        // The registration names what the grant carries: since #520 a refresh
        // keeps only the scopes the client is still registered for.
        ClientOutcome::Found(make_client(&["refresh_token"], &["openid"])),
        dummy_code_repo(),
        TenantOutcome::Found,
        refresh,
    );
    let resp = svc
        .exchange(Uuid::new_v4(), refresh_req("tok"), &no_cert())
        .await
        .unwrap();
    assert!(resp.id_token.is_none());
    assert_eq!(resp.scope.as_deref(), Some("openid"));
}

#[tokio::test]
async fn refresh_success_empty_scopes_yields_none_scope() {
    let refresh =
        MockRefreshRepo::new().with_get(make_refresh(Some(Uuid::new_v4()), "client-1", &[]));
    let svc = build(
        ClientOutcome::Found(make_client(&["refresh_token"], &[])),
        dummy_code_repo(),
        TenantOutcome::Found,
        refresh,
    );
    let resp = svc
        .exchange(Uuid::new_v4(), refresh_req("tok"), &no_cert())
        .await
        .unwrap();
    assert!(resp.scope.is_none());
}

#[tokio::test]
async fn introspect_refresh_token_empty_scope_yields_none() {
    let refresh =
        MockRefreshRepo::new().with_get(make_refresh(Some(Uuid::new_v4()), "client-1", &[]));
    let svc = build(
        ClientOutcome::Found(make_client(&["refresh_token"], &[])),
        dummy_code_repo(),
        TenantOutcome::Found,
        refresh,
    );
    let raw = generate_refresh_token();
    let resp = svc
        .introspect_token(client_tenant(), introspect_req(&raw), &no_cert())
        .await
        .unwrap();
    assert!(resp.active);
    assert!(resp.scope.is_none());
}

#[tokio::test]
async fn introspect_client_db_outage_is_server_error() {
    let svc = build(
        ClientOutcome::Db,
        dummy_code_repo(),
        TenantOutcome::Found,
        MockRefreshRepo::new(),
    );
    let err = svc
        .introspect_token(client_tenant(), introspect_req("t"), &no_cert())
        .await
        .unwrap_err();
    assert_eq!(err.error_code(), "server_error");
}

#[tokio::test]
async fn revoke_wrong_secret_is_invalid_client() {
    let svc = build(
        ClientOutcome::Found(make_client(&["refresh_token"], &[])),
        dummy_code_repo(),
        TenantOutcome::Found,
        MockRefreshRepo::new(),
    );
    let mut req = revoke_req("t");
    req.client_secret = Some("wrong".into());
    let err = svc
        .revoke_token(client_tenant(), req, &no_cert())
        .await
        .unwrap_err();
    assert_eq!(err.error_code(), "invalid_client");
}

// ---------------------------------------------------------------------------
// OAuth2Error helpers (error.rs)
// ---------------------------------------------------------------------------

#[test]
fn error_codes_and_descriptions() {
    use axiam_oauth2::error::OAuth2Error;
    let cases = [
        (OAuth2Error::InvalidRequest("m".into()), "invalid_request"),
        (
            OAuth2Error::UnauthorizedClient("m".into()),
            "unauthorized_client",
        ),
        (OAuth2Error::AccessDenied("m".into()), "access_denied"),
        (
            OAuth2Error::UnsupportedResponseType,
            "unsupported_response_type",
        ),
        (OAuth2Error::InvalidScope("m".into()), "invalid_scope"),
        (OAuth2Error::InvalidGrant("m".into()), "invalid_grant"),
        (OAuth2Error::InvalidClient("m".into()), "invalid_client"),
        (
            OAuth2Error::InvalidRedirectUri("m".into()),
            "invalid_request",
        ),
        (OAuth2Error::UnsupportedGrantType, "unsupported_grant_type"),
        (OAuth2Error::ServerError("m".into()), "server_error"),
    ];
    for (err, code) in cases {
        assert_eq!(err.error_code(), code);
        // description must never be empty and must strip the code prefix.
        let desc = err.error_description();
        assert!(!desc.is_empty());
        assert!(!desc.starts_with(&format!("{code}: ")));
    }
}

#[test]
fn error_hash_refresh_and_client_secret_are_stable() {
    // Sanity: helper hashing used across the service is deterministic.
    assert_eq!(hash_refresh_token("abc"), hash_refresh_token("abc"));
    assert_eq!(hash_client_secret("abc"), hash_client_secret("abc"));
    // ...and the client-secret hash carries the scheme marker (OBS-1).
    assert!(hash_client_secret("abc").starts_with(V2_PREFIX));
    assert_ne!(hash_client_secret("abc"), legacy_client_secret_hash("abc"));
}

// ---------------------------------------------------------------------------
// OBS-1 — client-secret hash scheme migration
// ---------------------------------------------------------------------------

/// A row still stored in the pre-OBS-1 unsalted-SHA-256 scheme must keep
/// authenticating — there is no backfill possible, the secret was never
/// stored — and must be transparently rewritten in the keyed scheme.
#[tokio::test]
async fn legacy_sha256_client_secret_still_authenticates_and_is_upgraded() {
    let mut client = make_client(&["client_credentials"], &["api:read"]);
    client.client_secret_hash = legacy_client_secret_hash(SECRET);
    let legacy_hash = client.client_secret_hash.clone();

    let (svc, log) = build_with_upgrade_log(
        ClientOutcome::Found(client),
        dummy_code_repo(),
        TenantOutcome::Found,
        MockRefreshRepo::new(),
    );

    let res = svc
        .exchange(Uuid::new_v4(), base_req("client_credentials"), &no_cert())
        .await;
    assert!(res.is_ok(), "legacy row must still authenticate: {res:?}");

    let calls = log.lock().unwrap().clone();
    assert_eq!(calls.len(), 1, "exactly one upgrade write: {calls:?}");
    let (client_id, expected, new_hash) = &calls[0];
    assert_eq!(client_id, "client-1");
    assert_eq!(
        expected, &legacy_hash,
        "the upgrade must compare-and-swap against the hash that was read"
    );
    assert!(
        new_hash.starts_with(V2_PREFIX),
        "the replacement must be in the current scheme"
    );
    assert_eq!(new_hash, &hash_client_secret(SECRET));
}

/// A *failed* verification against a legacy row must never rehash and never
/// write — otherwise a wrong secret could rewrite the stored hash.
#[tokio::test]
async fn failed_verification_against_a_legacy_row_writes_nothing() {
    let mut client = make_client(&["client_credentials"], &["api:read"]);
    client.client_secret_hash = legacy_client_secret_hash(SECRET);

    let (svc, log) = build_with_upgrade_log(
        ClientOutcome::Found(client),
        dummy_code_repo(),
        TenantOutcome::Found,
        MockRefreshRepo::new(),
    );

    let mut req = base_req("client_credentials");
    req.client_secret = Some("wrong-secret".into());
    let err = svc
        .exchange(Uuid::new_v4(), req, &no_cert())
        .await
        .expect_err("a wrong secret must be rejected under the legacy scheme too");
    assert_eq!(err.error_code(), "invalid_client");
    assert!(
        log.lock().unwrap().is_empty(),
        "a failed verification must never trigger a rehash write"
    );
}

/// A row already in the current scheme authenticates with no migration write
/// at all — the hot path stays read-only.
#[tokio::test]
async fn current_scheme_client_authenticates_without_any_write() {
    let (svc, log) = build_with_upgrade_log(
        ClientOutcome::Found(make_client(&["client_credentials"], &["api:read"])),
        dummy_code_repo(),
        TenantOutcome::Found,
        MockRefreshRepo::new(),
    );

    assert!(
        svc.exchange(Uuid::new_v4(), base_req("client_credentials"), &no_cert())
            .await
            .is_ok()
    );
    assert!(
        log.lock().unwrap().is_empty(),
        "a v2 row must not be rewritten on every authentication"
    );
}

/// A wrong secret against a current-scheme row is rejected, and nothing is
/// written.
#[tokio::test]
async fn wrong_secret_under_the_current_scheme_is_rejected() {
    let (svc, log) = build_with_upgrade_log(
        ClientOutcome::Found(make_client(&["client_credentials"], &["api:read"])),
        dummy_code_repo(),
        TenantOutcome::Found,
        MockRefreshRepo::new(),
    );

    let mut req = base_req("client_credentials");
    req.client_secret = Some("wrong-secret".into());
    let err = svc
        .exchange(Uuid::new_v4(), req, &no_cert())
        .await
        .unwrap_err();
    assert_eq!(err.error_code(), "invalid_client");
    assert!(log.lock().unwrap().is_empty());
}

/// The migration is wired into every grant that authenticates a client, not
/// just client_credentials.
#[tokio::test]
async fn legacy_rows_are_upgraded_on_the_refresh_token_grant_too() {
    let mut client = make_client(&["refresh_token"], &["api:read"]);
    client.client_secret_hash = legacy_client_secret_hash(SECRET);

    let (svc, log) = build_with_upgrade_log(
        ClientOutcome::Found(client),
        dummy_code_repo(),
        TenantOutcome::Found,
        MockRefreshRepo::new().with_get(make_refresh(None, "client-1", &["api:read"])),
    );

    let res = svc
        .exchange(Uuid::new_v4(), refresh_req("tok"), &no_cert())
        .await;
    assert!(res.is_ok(), "{res:?}");
    assert_eq!(log.lock().unwrap().len(), 1);
}

// ---------------------------------------------------------------------------
// Service-account client-credentials (§16.6)
// ---------------------------------------------------------------------------
//
// Service accounts are AXIAM's machine principal, but until now the only way one
// could authenticate in a running server was mTLS. `create`/`rotate_secret`
// handed the operator a `client_secret` that NO flow accepted. These tests cover
// the grant that makes it usable, and the fail-closed edges around it.

/// Decode a JWT's payload without verifying — these tests own the signing key
/// via `test_config()`, and the property under test is which CLAIMS were
/// stamped, not whether the signature is valid (covered elsewhere).
fn decode_claims(token: &str) -> serde_json::Value {
    use base64::Engine as _;
    let payload = token.split('.').nth(1).expect("JWT has three segments");
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .expect("payload is base64url");
    serde_json::from_slice(&bytes).expect("payload is JSON")
}

/// A service account belonging to `tenant_id`.
///
/// The tenant is a parameter rather than a fresh UUID because the grant now
/// asserts that the row the repository returned really belongs to the tenant
/// the request was made under (§17.2 residual 6). The mock repository ignores
/// its `tenant_id` argument — that is deliberate, and it is what lets
/// `a_service_account_from_another_tenant_is_refused` below drive the
/// assertion — so every *other* test has to hand the fixture the same tenant
/// it exchanges under, or it would be exercising the cross-tenant refusal
/// instead of the behaviour it names.
fn make_service_account(
    tenant_id: Uuid,
    secret_hash: String,
    status: UserStatus,
) -> ServiceAccount {
    ServiceAccount {
        id: Uuid::new_v4(),
        tenant_id,
        name: "svc".into(),
        description: None,
        client_id: "sa_deadbeefdeadbeefdeadbeefdeadbeef".into(),
        client_secret_hash: secret_hash,
        tokens_valid_after: None,
        status,
        created_at: Utc::now(),
        updated_at: Utc::now(),
    }
}

/// T-254 — the whole observable surface of a refresh-token replay: the marker
/// written on the session, and the audit entries appended.
fn build_t254(client: ClientOutcome, refresh: MockRefreshRepo) -> (Svc, ReplayLog, AuditLog) {
    let upgrade: UpgradeLog = Arc::new(Mutex::new(Vec::new()));
    let replays: ReplayLog = Arc::new(Mutex::new(Vec::new()));
    let audit = MockAuditRepo::default();
    let audit_log = Arc::clone(&audit.0);
    let svc = TokenService::new(
        MockClientRepo(client, upgrade.clone()),
        MockSaRepo(SaOutcome::NotFound, upgrade),
        dummy_code_repo(),
        MockTenantRepo::new(TenantOutcome::Found),
        refresh,
        MockUserRepo::default(),
        MockSessionRepo(
            None,
            Arc::new(Mutex::new(Vec::new())),
            replays.clone(),
            false,
        ),
        audit,
        test_config(),
        2_592_000,
        not_issued_here(),
    );
    (svc, replays, audit_log)
}

fn build_sa(sa: SaOutcome) -> (Svc, UpgradeLog) {
    let log: UpgradeLog = Arc::new(Mutex::new(Vec::new()));
    let svc = TokenService::new(
        MockClientRepo(ClientOutcome::NotFound, log.clone()),
        MockSaRepo(sa, log.clone()),
        MockCodeRepo::none(),
        MockTenantRepo::new(TenantOutcome::Found),
        MockRefreshRepo::new(),
        MockUserRepo::default(),
        MockSessionRepo::default(),
        MockAuditRepo::default(),
        test_config(),
        2_592_000,
        not_issued_here(),
    );
    (svc, log)
}

fn sa_req(client_id: &str, secret: &str) -> TokenRequest {
    let mut r = base_req("client_credentials");
    r.client_id = Some(client_id.into());
    r.client_secret = Some(secret.into());
    r
}

/// The headline case: a service account can now obtain a token with the secret
/// the API issued it.
#[tokio::test]
async fn a_service_account_can_authenticate_with_client_credentials() {
    let secret = "sa-secret-value";
    let tenant = Uuid::new_v4();
    let sa = make_service_account(tenant, hash_client_secret(secret), UserStatus::Active);
    let sa_id = sa.id;
    let (svc, _log) = build_sa(SaOutcome::Found(Box::new(sa)));

    let resp = svc
        .exchange(
            tenant,
            sa_req("sa_deadbeefdeadbeefdeadbeefdeadbeef", secret),
            &no_cert(),
        )
        .await
        .expect("service account authenticates");

    assert_eq!(resp.token_type, "Bearer");
    assert!(
        resp.refresh_token.is_none(),
        "client_credentials issues no refresh token"
    );

    // `sub` must be the service-account ID, not the opaque client_id: the authz
    // engine resolves roles by subject id, so a client-id `sub` would
    // authenticate but carry no resolvable grants.
    let claims = decode_claims(&resp.access_token);
    assert_eq!(claims["sub"], sa_id.to_string());
    // §4.3 / SEC-006 route narrowing depends on this being the machine audience.
    assert_eq!(claims["aud"], "axiam:m2m");
    assert_eq!(claims["sub_kind"], "service_account");
}

#[tokio::test]
async fn a_wrong_service_account_secret_is_rejected() {
    let tenant = Uuid::new_v4();
    let sa = make_service_account(tenant, hash_client_secret("right"), UserStatus::Active);
    let (svc, _log) = build_sa(SaOutcome::Found(Box::new(sa)));

    let err = svc
        .exchange(
            tenant,
            sa_req("sa_deadbeefdeadbeefdeadbeefdeadbeef", "wrong"),
            &no_cert(),
        )
        .await
        .expect_err("a wrong secret must not authenticate");
    assert!(matches!(err, OAuth2Error::InvalidClient(_)), "got {err:?}");
}

/// A non-Active account must not authenticate even with the correct secret —
/// this is the revocation path for a compromised service account.
#[tokio::test]
async fn a_disabled_service_account_cannot_authenticate() {
    for status in [
        UserStatus::Inactive,
        UserStatus::Locked,
        UserStatus::PendingVerification,
    ] {
        let secret = "sa-secret-value";
        let tenant = Uuid::new_v4();
        let sa = make_service_account(tenant, hash_client_secret(secret), status.clone());
        let (svc, _log) = build_sa(SaOutcome::Found(Box::new(sa)));

        let err = svc
            .exchange(
                tenant,
                sa_req("sa_deadbeefdeadbeefdeadbeefdeadbeef", secret),
                &no_cert(),
            )
            .await
            .expect_err("a non-active service account must not authenticate");
        assert!(
            matches!(err, OAuth2Error::InvalidClient(_)),
            "status {status:?} must yield the generic invalid_client, got {err:?}"
        );
    }
}

/// An unknown `sa_` client id must not fall through to the oauth2_client table
/// or produce anything other than invalid_client.
#[tokio::test]
async fn an_unknown_service_account_is_invalid_client() {
    let (svc, _log) = build_sa(SaOutcome::NotFound);
    let err = svc
        .exchange(
            Uuid::new_v4(),
            sa_req("sa_deadbeefdeadbeefdeadbeefdeadbeef", "x"),
            &no_cert(),
        )
        .await
        .expect_err("unknown client");
    assert!(matches!(err, OAuth2Error::InvalidClient(_)), "got {err:?}");
}

/// #641 (W3.7, d; T-472): the `sa_` client-credentials path reads its tenant as
/// every other grant does, and a tombstoned tenant answers the same
/// `invalid_client` a wrong secret gets: after one verify, at every request
/// shape, scope or none (the scope check is not an oracle for the tenant).
#[tokio::test]
async fn a_tombstoned_tenants_service_account_authenticates_nowhere() {
    let secret = "sa-secret-value";
    let tenant = Uuid::new_v4();
    let build = |tenants: TenantOutcome| {
        let sa = make_service_account(tenant, hash_client_secret(secret), UserStatus::Active);
        let log: UpgradeLog = Arc::new(Mutex::new(Vec::new()));
        TokenService::new(
            MockClientRepo(ClientOutcome::NotFound, log.clone()),
            MockSaRepo(SaOutcome::Found(Box::new(sa)), log),
            MockCodeRepo::none(),
            MockTenantRepo::new(tenants),
            MockRefreshRepo::new(),
            MockUserRepo::default(),
            MockSessionRepo::default(),
            MockAuditRepo::default(),
            test_config(),
            2_592_000,
            not_issued_here(),
        )
    };
    let id = "sa_deadbeefdeadbeefdeadbeefdeadbeef";

    // Live tenant: the same account authenticates, so the refusal is the tenant's.
    assert!(
        build(TenantOutcome::Found)
            .exchange(tenant, sa_req(id, secret), &no_cert())
            .await
            .is_ok()
    );

    let gone = build(TenantOutcome::NotFound);
    for (what, req) in [
        ("the right secret", sa_req(id, secret)),
        ("a wrong secret", sa_req(id, "wrong")),
        ("a scope", {
            let mut r = sa_req(id, secret);
            r.scope = Some("admin:everything".into());
            r
        }),
    ] {
        let err = gone
            .exchange(tenant, req, &no_cert())
            .await
            .expect_err("a tombstoned tenant issues nothing");
        assert_eq!(err.error_code(), "invalid_client", "{what}: {err:?}");
        assert_eq!(
            err.to_string(),
            OAuth2Error::InvalidClient(CLIENT_AUTH_FAILED.into()).to_string(),
            "{what}: the same description a wrong secret gets"
        );
    }

    // A datastore fault stays a server error, never bad credentials.
    let err = build(TenantOutcome::Db)
        .exchange(tenant, sa_req(id, secret), &no_cert())
        .await
        .expect_err("a failing tenant read");
    assert_eq!(err.error_code(), "server_error", "{err:?}");
}

/// A service account registers no scopes, so the subset rule leaves the empty
/// set as the only valid request. Asking for one must not silently widen.
#[tokio::test]
async fn a_service_account_cannot_request_a_scope() {
    let secret = "sa-secret-value";
    let tenant = Uuid::new_v4();
    let sa = make_service_account(tenant, hash_client_secret(secret), UserStatus::Active);
    let (svc, _log) = build_sa(SaOutcome::Found(Box::new(sa)));

    let mut req = sa_req("sa_deadbeefdeadbeefdeadbeefdeadbeef", secret);
    req.scope = Some("admin:everything".into());

    let err = svc
        .exchange(tenant, req, &no_cert())
        .await
        .expect_err("a service account registers no scopes");
    assert!(matches!(err, OAuth2Error::InvalidScope(_)), "got {err:?}");
}

/// §15.2 Obs 4 closes properly: with a verification path in place, the lazy
/// upgrade of a legacy hash is finally reachable for service accounts.
#[tokio::test]
async fn a_legacy_service_account_hash_authenticates_and_migrates() {
    let secret = "sa-secret-value";
    let legacy = legacy_client_secret_hash(secret);
    let tenant = Uuid::new_v4();
    let sa = make_service_account(tenant, legacy.clone(), UserStatus::Active);
    let (svc, log) = build_sa(SaOutcome::Found(Box::new(sa)));

    svc.exchange(
        tenant,
        sa_req("sa_deadbeefdeadbeefdeadbeefdeadbeef", secret),
        &no_cert(),
    )
    .await
    .expect("a legacy row still authenticates");

    let calls = log.lock().unwrap();
    assert_eq!(
        calls.len(),
        1,
        "the legacy hash must be migrated on first use"
    );
    assert_eq!(
        calls[0].1, legacy,
        "the CAS must be against the hash that was read"
    );
    assert!(
        calls[0].2.starts_with("v2."),
        "the replacement must be the current scheme"
    );
}

/// A wrong secret must never cause a migration write.
#[tokio::test]
async fn a_failed_service_account_auth_never_migrates() {
    let tenant = Uuid::new_v4();
    let sa = make_service_account(
        tenant,
        legacy_client_secret_hash("right"),
        UserStatus::Active,
    );
    let (svc, log) = build_sa(SaOutcome::Found(Box::new(sa)));

    let _ = svc
        .exchange(
            tenant,
            sa_req("sa_deadbeefdeadbeefdeadbeefdeadbeef", "wrong"),
            &no_cert(),
        )
        .await;

    assert!(
        log.lock().unwrap().is_empty(),
        "a wrong secret must never trigger a write"
    );
}

/// §13.4 obs 3 composed with §16.6: a service account whose hash is keyed to a
/// SUPERSEDED pepper must still authenticate and be rewritten under the current
/// one. The scheme prefix is identical in both cases, so this is invisible to
/// `count_legacy_secret_hashes` — the only thing that drains it is a successful
/// authentication, which is exactly what this path now provides.
#[tokio::test]
async fn a_service_account_keyed_to_a_previous_pepper_migrates_on_use() {
    use axiam_auth::client_secret::ClientSecretHasher;

    let secret = "sa-secret-value";
    // A hash produced under an OLD pepper: current scheme, superseded key.
    let old_pepper_hash = ClientSecretHasher::from_pepper(b"an-outgoing-pepper-value-32bytes")
        .expect("hasher")
        .hash(secret);
    assert!(
        old_pepper_hash.starts_with("v2."),
        "precondition: a previous-pepper row is NOT legacy-scheme, which is why \
         the scheme count cannot see it"
    );

    let tenant = Uuid::new_v4();
    let sa = make_service_account(tenant, old_pepper_hash.clone(), UserStatus::Active);
    let (svc, log) = build_sa(SaOutcome::Found(Box::new(sa)));

    let result = svc
        .exchange(
            tenant,
            sa_req("sa_deadbeefdeadbeefdeadbeefdeadbeef", secret),
            &no_cert(),
        )
        .await;

    // The test binary's hasher has no previous pepper configured, so this row
    // cannot verify — which is the honest outcome and worth pinning: without
    // AXIAM__AUTH__PEPPER_PREVIOUS set, a previous-pepper row fails closed
    // rather than silently authenticating.
    assert!(
        result.is_err(),
        "a previous-pepper row must fail closed when no previous pepper is configured"
    );
    assert!(
        log.lock().unwrap().is_empty(),
        "a failed verification must never trigger a migration write"
    );
}

// ---------------------------------------------------------------------------
// §17.2 residual 6 — the cross-tenant boundary is asserted in the auth path
// ---------------------------------------------------------------------------

/// The grant must refuse a row that belongs to a different tenant than the one
/// the request was made under.
///
/// This is the test §17.2 residual 6 said could not exist: "the mock in the
/// test suite ignores `tenant_id`, so no test currently proves it; only the
/// real SQL does." That is precisely why the check belongs in the handler as
/// well as in the query — the mock's indifference to `tenant_id` models a
/// repository whose tenant predicate has been dropped, which is the regression
/// worth catching. Before the assertion this exchange **succeeded** and minted
/// a token for another tenant's service account.
#[tokio::test]
async fn a_service_account_from_another_tenant_is_refused() {
    let secret = "sa-secret-value";
    let account_tenant = Uuid::new_v4();
    let requested_tenant = Uuid::new_v4();
    assert_ne!(account_tenant, requested_tenant, "precondition");

    let sa = make_service_account(
        account_tenant,
        hash_client_secret(secret),
        UserStatus::Active,
    );
    let (svc, log) = build_sa(SaOutcome::Found(Box::new(sa)));

    let err = svc
        .exchange(
            requested_tenant,
            // The correct secret — so the refusal is attributable to the tenant
            // mismatch alone and not to a credential failure.
            sa_req("sa_deadbeefdeadbeefdeadbeefdeadbeef", secret),
            &no_cert(),
        )
        .await
        .expect_err("a service account must not authenticate outside its tenant");

    assert!(
        matches!(err, OAuth2Error::InvalidClient(_)),
        "must be the generic invalid_client, got {err:?}"
    );

    // The refusal happens before the secret is ever compared, so a foreign row
    // cannot be used as a verification oracle and cannot trigger a hash upgrade
    // write against another tenant's record.
    assert!(
        log.lock().unwrap().is_empty(),
        "a cross-tenant row must never reach the secret-verification path"
    );
}

// ---------------------------------------------------------------------------
// SEC-086 — the token endpoint must not reveal which client ids exist
// ---------------------------------------------------------------------------

/// An unknown client and a wrong secret must be **indistinguishable** to the
/// caller — same error code *and* same `error_description`.
///
/// Before SEC-086 the codes matched but the descriptions did not ("client not
/// found" versus "invalid client credentials"), and the description is
/// serialized verbatim into the 401 body, so an unauthenticated caller could
/// probe whether any given `sa_…` or `oa_…` client id existed.
#[tokio::test]
async fn an_unknown_client_is_indistinguishable_from_a_wrong_secret() {
    fn shape(e: &OAuth2Error) -> (String, String) {
        (e.error_code().to_string(), e.error_description())
    }

    // --- service-account branch (`sa_…`) ---
    let tenant = Uuid::new_v4();
    let sa = make_service_account(tenant, hash_client_secret("right"), UserStatus::Active);
    let (svc_found, _) = build_sa(SaOutcome::Found(Box::new(sa)));
    let (svc_missing, _) = build_sa(SaOutcome::NotFound);

    let wrong_secret = svc_found
        .exchange(
            tenant,
            sa_req("sa_deadbeefdeadbeefdeadbeefdeadbeef", "wrong"),
            &no_cert(),
        )
        .await
        .expect_err("wrong secret");
    let unknown_client = svc_missing
        .exchange(
            tenant,
            sa_req("sa_deadbeefdeadbeefdeadbeefdeadbeef", "wrong"),
            &no_cert(),
        )
        .await
        .expect_err("unknown client");

    assert_eq!(
        shape(&wrong_secret),
        shape(&unknown_client),
        "an unknown service-account client id must be indistinguishable from a bad secret"
    );

    // Pin the actual wording too, so a future edit cannot reintroduce the
    // oracle by changing both arms to something that still names the cause.
    assert_eq!(
        unknown_client.error_description(),
        "invalid client credentials"
    );
}

/// SEC-086 (second pass): the `authorization_code` grant must not reveal
/// whether a `client_id` exists — under **either** probe.
///
/// The first pass unified every `error_description` behind one constant but
/// left this grant's *ordering* alone, and ordering is what leaked here. Two
/// distinct probes existed, and the two safe grants
/// (`client_credentials`, `refresh_token`) were immune to both only because
/// they happen to check in the right order:
///
/// 1. **No `client_secret` at all.** With the lookup running first, an unknown
///    client answered `invalid_client`, a client lacking the grant answered
///    `unauthorized_client`, and a client that had it answered
///    `invalid_client`/"client_secret is required" — three outcomes, so
///    existence was decidable without presenting any credential.
/// 2. **Any dummy `client_secret`.** Fixing (1) alone does not close this:
///    with the grant-type check still ahead of secret verification, a client
///    that exists but lacks the grant answers `unauthorized_client` while an
///    unknown client answers `invalid_client`. The probe just costs one
///    throwaway secret.
///
/// Both arms are asserted because the fix for (1) is the one an auditor would
/// naturally reach for, and it is insufficient on its own.
#[tokio::test]
async fn authorization_code_does_not_reveal_whether_a_client_exists() {
    fn shape(e: &OAuth2Error) -> (String, String) {
        (e.error_code().to_string(), e.error_description())
    }

    async fn probe(client: ClientOutcome, secret: Option<&str>) -> OAuth2Error {
        let svc = build(
            client,
            dummy_code_repo(),
            TenantOutcome::Found,
            MockRefreshRepo::new(),
        );
        let mut req = auth_code_req(None);
        req.client_secret = secret.map(String::from);
        svc.exchange(Uuid::new_v4(), req, &no_cert())
            .await
            .expect_err("must not succeed")
    }

    // A client that exists but is not registered for this grant — the row an
    // attacker is trying to confirm the existence of.
    let other_grant = || ClientOutcome::Found(make_client(&["client_credentials"], &[]));
    // A client that exists and does have the grant, so only the secret is wrong.
    let right_grant = || ClientOutcome::Found(make_client(&["authorization_code"], &[]));

    // --- Probe 1: no secret presented at all ---
    let unknown = probe(ClientOutcome::NotFound, None).await;
    let exists_other_grant = probe(other_grant(), None).await;
    let exists_right_grant = probe(right_grant(), None).await;

    assert_eq!(
        shape(&unknown),
        shape(&exists_other_grant),
        "probe 1: a client that exists but lacks the grant must be \
         indistinguishable from one that does not exist"
    );
    assert_eq!(
        shape(&unknown),
        shape(&exists_right_grant),
        "probe 1: a client that exists and has the grant must be \
         indistinguishable from one that does not exist"
    );

    // --- Probe 2: a dummy secret, which defeats a presence-check-only fix ---
    let unknown = probe(ClientOutcome::NotFound, Some("wrong")).await;
    let exists_other_grant = probe(other_grant(), Some("wrong")).await;
    let exists_right_grant = probe(right_grant(), Some("wrong")).await;

    assert_eq!(
        shape(&unknown),
        shape(&exists_other_grant),
        "probe 2: `unauthorized_client` must be unreachable without first \
         proving possession of the secret"
    );
    assert_eq!(
        shape(&unknown),
        shape(&exists_right_grant),
        "probe 2: a wrong secret must look the same as an unknown client"
    );

    // Pin the wording, so a future edit cannot re-open the oracle by making
    // every arm say something that still names the cause.
    assert_eq!(unknown.error_code(), "invalid_client");
    assert_eq!(unknown.error_description(), "invalid client credentials");
}

// ---------------------------------------------------------------------------
// X1 / R2.2 — the `token.pre_issue` call site
//
// A mock gate, not a real dispatcher: what is under test here is whether the
// grant reads the outcome correctly, and the four outcomes are exactly the four
// a chain can compose. The timeout row is the outcome the gate produces for a
// timed-out reactor — `resolve_failure(policy, Timeout)`, which is `Allow`
// under `fail_open` and a `Deny` naming the failure under `fail_closed` — so
// this file does not have to link a broker to cover it. That resolution is
// itself tested in `axiam_amqp::reactor::gate`.
// ---------------------------------------------------------------------------

use axiam_core::models::reactor::{
    DynReactorGate, ReactorOutcome, SharedReactorGate, noop_reactor_gate,
};

/// What a [`FixedGate`] recorded: one entry per interception, as
/// `(tenant_id, event, payload)`.
type SeenInterceptions = Arc<Mutex<Vec<(Uuid, &'static str, serde_json::Value)>>>;

struct FixedGate {
    outcome: ReactorOutcome,
    seen: SeenInterceptions,
}

impl DynReactorGate for FixedGate {
    fn intercept_dyn<'a>(
        &'a self,
        tenant_id: Uuid,
        event: &'static str,
        payload: serde_json::Value,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ReactorOutcome> + Send + 'a>> {
        self.seen.lock().unwrap().push((tenant_id, event, payload));
        let outcome = self.outcome.clone();
        Box::pin(std::future::ready(outcome))
    }

    // SEC-101: a scripted test double stands in for a working
    // transport, so registrations are acceptable under it.
    fn can_dispatch_dyn(&self) -> bool {
        true
    }
}

type GateLog = Arc<Mutex<Vec<(Uuid, &'static str, serde_json::Value)>>>;

fn gate(outcome: ReactorOutcome) -> (SharedReactorGate, GateLog) {
    let seen: GateLog = Arc::new(Mutex::new(Vec::new()));
    (
        Arc::new(FixedGate {
            outcome,
            seen: seen.clone(),
        }),
        seen,
    )
}

/// What the gate returns when a `fail_closed` reactor times out. Written as the
/// literal the dispatcher's `resolve_failure` produces, so this test breaks if
/// that mapping ever changes shape.
fn timed_out_fail_closed() -> ReactorOutcome {
    ReactorOutcome::Deny {
        reason: "reactor unavailable (reactor timed out)".into(),
    }
}

fn cc_svc_with_gate(gate: SharedReactorGate) -> Svc {
    build(
        ClientOutcome::Found(make_client(&["client_credentials"], &["api"])),
        dummy_code_repo(),
        TenantOutcome::Found,
        MockRefreshRepo::new(),
    )
    .with_reactor_gate(gate)
}

#[tokio::test]
async fn pre_issue_allow_mints_a_token_with_no_ext_claim() {
    let (g, seen) = gate(ReactorOutcome::Allow);
    let svc = cc_svc_with_gate(g);
    let tenant = Uuid::new_v4();

    let resp = svc
        .exchange(tenant, base_req("client_credentials"), &no_cert())
        .await
        .expect("an allowing reactor does not change the grant");

    let claims = axiam_auth::token::validate_access_token(&resp.access_token, &test_config())
        .expect("token validates")
        .0;
    assert!(claims.ext.is_none(), "an allow adds no claims");

    let calls = seen.lock().unwrap();
    assert_eq!(calls.len(), 1, "the grant consults the gate exactly once");
    assert_eq!(calls[0].0, tenant);
    assert_eq!(calls[0].1, "token.pre_issue");
    // §22.3: the event says what is being decided, never the means to act on
    // it elsewhere.
    let payload = calls[0].2.to_string();
    assert!(payload.contains("client-1"));
    assert!(
        !payload.contains(SECRET),
        "the client secret must never reach a reactor"
    );
}

#[tokio::test]
async fn pre_issue_deny_refuses_the_grant_as_invalid_grant() {
    let (g, _) = gate(ReactorOutcome::Deny {
        reason: "issuance frozen for this client".into(),
    });
    let svc = cc_svc_with_gate(g);

    let err = svc
        .exchange(Uuid::new_v4(), base_req("client_credentials"), &no_cert())
        .await
        .expect_err("a veto must refuse the grant");

    assert_eq!(err.error_code(), "invalid_grant");
    assert!(
        !err.error_description().contains("frozen"),
        "a reactor's own text must not be echoed to an OAuth2 client: {}",
        err.error_description()
    );
}

#[tokio::test]
async fn pre_issue_mutate_writes_the_ext_claims_into_the_token() {
    let (g, _) = gate(ReactorOutcome::Mutate {
        patch: [
            ("ext.department".to_string(), "engineering".to_string()),
            ("ext.a.b.c".to_string(), "nested".to_string()),
        ]
        .into_iter()
        .collect(),
    });
    let svc = cc_svc_with_gate(g);

    let resp = svc
        .exchange(Uuid::new_v4(), base_req("client_credentials"), &no_cert())
        .await
        .expect("an allow-listed mutation is applied");

    let claims = axiam_auth::token::validate_access_token(&resp.access_token, &test_config())
        .expect("the enriched token still validates")
        .0;
    let ext = claims.ext.expect("ext claims present");
    assert_eq!(ext["department"], "engineering");
    assert_eq!(ext["a.b.c"], "nested");
}

/// The wiring-layer allow-list test the plan requires: a patch key outside
/// `token.pre_issue`'s allow-list cannot reach a claim, even if it somehow got
/// past the reply validator and the gate.
#[tokio::test]
async fn pre_issue_cannot_rewrite_a_standard_claim_even_from_inside_the_gate() {
    let subject_before = Uuid::new_v4();
    let (g, _) = gate(ReactorOutcome::Mutate {
        patch: [
            ("sub".to_string(), subject_before.to_string()),
            ("scope".to_string(), "admin".to_string()),
            ("exp".to_string(), "99999999999".to_string()),
            ("aud".to_string(), "axiam:user".to_string()),
            // One legitimate key alongside them, so the test distinguishes
            // "dropped the forbidden ones" from "dropped everything".
            ("ext.ok".to_string(), "yes".to_string()),
        ]
        .into_iter()
        .collect(),
    });
    let svc = cc_svc_with_gate(g);

    let resp = svc
        .exchange(Uuid::new_v4(), base_req("client_credentials"), &no_cert())
        .await
        .expect("the grant proceeds");

    let claims = axiam_auth::token::validate_access_token(&resp.access_token, &test_config())
        .expect("token validates")
        .0;
    assert_eq!(
        claims.sub, "client-1",
        "a reactor must never be able to move `sub`"
    );
    assert_eq!(claims.scope.as_deref(), Some("api"));
    assert_eq!(claims.aud.as_deref(), Some(axiam_auth::token::AUD_M2M));
    let ext = claims.ext.expect("the allow-listed key still applies");
    assert_eq!(ext.len(), 1);
    assert_eq!(ext["ok"], "yes");
}

#[tokio::test]
async fn pre_issue_timeout_denies_under_fail_closed_and_allows_under_fail_open() {
    // fail_closed → the gate hands the site a Deny.
    let (g, _) = gate(timed_out_fail_closed());
    let err = cc_svc_with_gate(g)
        .exchange(Uuid::new_v4(), base_req("client_credentials"), &no_cert())
        .await
        .expect_err("a fail_closed timeout must refuse issuance");
    assert_eq!(err.error_code(), "invalid_grant");

    // fail_open → the gate hands the site an Allow, and the token is the one
    // an un-hooked deployment would have minted.
    let (g, _) = gate(ReactorOutcome::Allow);
    let resp = cc_svc_with_gate(g)
        .exchange(Uuid::new_v4(), base_req("client_credentials"), &no_cert())
        .await
        .expect("a fail_open timeout must not break issuance");
    let claims = axiam_auth::token::validate_access_token(&resp.access_token, &test_config())
        .expect("token validates")
        .0;
    assert!(claims.ext.is_none());
}

/// `require_mfa` has no meaning at the token endpoint. The reply validator
/// refuses it on any event but `login.post_auth`; if one ever reached here it
/// must refuse the grant rather than be silently discarded.
#[tokio::test]
async fn pre_issue_refuses_a_step_up_demand_it_cannot_perform() {
    let (g, _) = gate(ReactorOutcome::RequireMfa);
    let err = cc_svc_with_gate(g)
        .exchange(Uuid::new_v4(), base_req("client_credentials"), &no_cert())
        .await
        .expect_err("a demand the endpoint cannot satisfy must not be ignored");
    assert_eq!(err.error_code(), "invalid_grant");
}

/// The default composition must be byte-for-byte the pre-X1 behaviour.
#[tokio::test]
async fn a_service_without_a_gate_behaves_exactly_as_before() {
    let with_noop = cc_svc_with_gate(noop_reactor_gate());
    let plain = build(
        ClientOutcome::Found(make_client(&["client_credentials"], &["api"])),
        dummy_code_repo(),
        TenantOutcome::Found,
        MockRefreshRepo::new(),
    );

    for svc in [&with_noop, &plain] {
        let resp = svc
            .exchange(Uuid::new_v4(), base_req("client_credentials"), &no_cert())
            .await
            .expect("issuance succeeds");
        let claims = axiam_auth::token::validate_access_token(&resp.access_token, &test_config())
            .expect("token validates")
            .0;
        assert!(claims.ext.is_none());
    }
}

/// The refresh grant mints an access token, so it is hooked too — and a veto
/// there must refuse the rotation.
#[tokio::test]
async fn the_refresh_grant_is_hooked_as_well() {
    let raw = generate_refresh_token();
    let mut stored = make_refresh(Some(Uuid::new_v4()), "client-1", &["api"]);
    stored.token_hash = hash_refresh_token(&raw);
    let refresh_repo = MockRefreshRepo::new().with_get(stored);

    let (g, seen) = gate(ReactorOutcome::Deny {
        reason: "rotation frozen".into(),
    });
    let svc = build(
        ClientOutcome::Found(make_client(&["refresh_token"], &["api"])),
        dummy_code_repo(),
        TenantOutcome::Found,
        refresh_repo,
    )
    .with_reactor_gate(g);

    let mut req = base_req("refresh_token");
    req.refresh_token = Some(raw);
    let err = svc
        .exchange(Uuid::new_v4(), req, &no_cert())
        .await
        .expect_err("a veto must refuse the refresh");

    assert_eq!(err.error_code(), "invalid_grant");
    assert_eq!(
        seen.lock().unwrap().len(),
        1,
        "the refresh path consulted the gate"
    );
}

// ---------------------------------------------------------------------------
// SEC-093 — the registered `token_endpoint_auth_method` is enforced at
// revoke and introspect, not just at the three grants
// ---------------------------------------------------------------------------
//
// `TokenService::authenticate_client` used to call `verify_client_secret`
// directly, so these two endpoints authenticated a client by shared secret
// whatever its registration said. Every client is issued a secret
// unconditionally at creation (`SurrealOAuth2ClientRepository::create`), so a
// client registered for `tls_client_auth` or `private_key_jwt` held a live
// password-equivalent credential here — the exact OR-over-two-credentials that
// `authenticate_client_credential`'s own doc comment says must not exist.
//
// The three grants' equivalent assertions live in `mtls_client_auth.rs` /
// `private_key_jwt` coverage; these are the two endpoints that were missed.

/// Register `client-1` for a method that is NOT a shared secret, while leaving
/// the (unavoidably present) secret hash in place — i.e. exactly the row shape
/// the repository produces for a strong-auth client.
fn strong_auth_client(
    method: axiam_core::models::oauth2_client::ClientAuthMethod,
) -> Box<OAuth2Client> {
    let mut c = make_client(&["refresh_token"], &[]);
    c.token_endpoint_auth_method = method;
    // A `tls_client_auth` registration names an expected subject DN; without
    // one the mTLS branch would refuse for a second, unrelated reason.
    c.tls_client_auth_subject_dn = Some("CN=strong-client".into());
    c
}

fn strong_methods() -> [axiam_core::models::oauth2_client::ClientAuthMethod; 3] {
    use axiam_core::models::oauth2_client::ClientAuthMethod as M;
    [
        M::TlsClientAuth,
        M::SelfSignedTlsClientAuth,
        M::PrivateKeyJwt,
    ]
}

#[tokio::test]
async fn sec093_revoke_refuses_the_secret_of_a_strong_auth_client() {
    for method in strong_methods() {
        let svc = build(
            ClientOutcome::Found(strong_auth_client(method)),
            dummy_code_repo(),
            TenantOutcome::Found,
            MockRefreshRepo::new(),
        );
        // The CORRECT secret, over a connection carrying no certificate and a
        // body carrying no assertion.
        let err = svc
            .revoke_token(client_tenant(), revoke_req("t"), &no_cert())
            .await
            .expect_err(&format!(
                "{}: revoke must refuse a shared secret (SEC-093)",
                method.as_str()
            ));
        assert_eq!(err.error_code(), "invalid_client", "{}", method.as_str());
    }
}

#[tokio::test]
async fn sec093_introspect_refuses_the_secret_of_a_strong_auth_client() {
    for method in strong_methods() {
        let svc = build(
            ClientOutcome::Found(strong_auth_client(method)),
            dummy_code_repo(),
            TenantOutcome::Found,
            MockRefreshRepo::new(),
        );
        let err = svc
            .introspect_token(client_tenant(), introspect_req("t"), &no_cert())
            .await
            .expect_err(&format!(
                "{}: introspect must refuse a shared secret (SEC-093)",
                method.as_str()
            ));
        assert_eq!(err.error_code(), "invalid_client", "{}", method.as_str());
    }
}

#[tokio::test]
async fn sec093_client_secret_post_still_authenticates_at_revoke_and_introspect() {
    // The other half of the fix: the ordinary path is untouched. If this ever
    // fails, SEC-093's remedy has become an outage.
    let svc = build(
        ClientOutcome::Found(make_client(&["refresh_token"], &[])),
        dummy_code_repo(),
        TenantOutcome::Found,
        MockRefreshRepo::new(),
    );
    assert!(
        svc.revoke_token(client_tenant(), revoke_req("t"), &no_cert())
            .await
            .is_ok(),
        "client_secret_post must still authenticate at revoke"
    );
    assert!(
        svc.introspect_token(client_tenant(), introspect_req("t"), &no_cert())
            .await
            .is_ok(),
        "client_secret_post must still authenticate at introspect"
    );
}

#[tokio::test]
async fn sec093_private_key_jwt_client_is_refused_when_no_verifier_is_configured() {
    // Not a duplicate of the test above: it pins WHICH branch refuses. A
    // deployment with no assertion verifier must refuse the strong-auth client
    // outright rather than fall back to the secret — the fallback is precisely
    // the bug.
    use axiam_core::models::oauth2_client::ClientAuthMethod as M;
    let svc = build(
        ClientOutcome::Found(strong_auth_client(M::PrivateKeyJwt)),
        dummy_code_repo(),
        TenantOutcome::Found,
        MockRefreshRepo::new(),
    );
    let mut req = revoke_req("t");
    req.client_assertion = Some("eyJ.not.verified".into());
    req.client_assertion_type =
        Some("urn:ietf:params:oauth:client-assertion-type:jwt-bearer".into());
    let err = svc
        .revoke_token(client_tenant(), req, &no_cert())
        .await
        .expect_err("no verifier configured must refuse, not fall back to the secret");
    assert_eq!(err.error_code(), "invalid_client");
}

// ---------------------------------------------------------------------------
// RFC 6749 §10.5 — a replayed authorization code revokes what it minted
// ---------------------------------------------------------------------------

/// The denial half was always there. This is the revocation half: "the
/// authorization server ... SHOULD revoke (when possible) all tokens previously
/// issued based on that authorization code".
///
/// AXIAM's access token is a stateless JWT, so the thing it can revoke is the
/// session the token's `sid` names — which every resource request already
/// checks. Found by the conformance suites: `oidcc-codereuse-30seconds` and
/// FAPI's `attempt-reuse-authorization-code-after-one-second` both replay a
/// code and then present the FIRST access token at the resource endpoint,
/// expecting 4xx.
#[tokio::test]
async fn a_replayed_authorization_code_revokes_its_session() {
    let session_id = Uuid::new_v4();
    let mut code = make_auth_code(&["openid"], None);
    code.session_id = Some(session_id);

    // `consume_ok: false` with a row present is the replay shape: the code
    // exists and has already been spent.
    let (svc, invalidations) = build_with_session_log(
        ClientOutcome::Found(make_client(&["authorization_code"], &[])),
        MockCodeRepo {
            get: Some(code),
            consume_ok: false,
        },
        TenantOutcome::Found,
        MockRefreshRepo::new(),
    );

    let err = svc
        .exchange(client_tenant(), auth_code_req(None), &no_cert())
        .await
        .expect_err("a replayed code must still be denied");
    assert_eq!(
        err.error_code(),
        "invalid_grant",
        "the denial is the guarantee; revocation is the clean-up"
    );

    let logged = invalidations.lock().unwrap().clone();
    assert_eq!(
        logged,
        vec![(client_tenant(), session_id)],
        "the session the replayed code was issued from must be invalidated"
    );
}

/// A code hash that names nothing revokes nothing — an attacker guessing codes
/// must not be able to sign anybody out, and the response is the same
/// `invalid_grant` either way.
#[tokio::test]
async fn an_unknown_code_revokes_nothing() {
    let (svc, invalidations) = build_with_session_log(
        ClientOutcome::Found(make_client(&["authorization_code"], &[])),
        MockCodeRepo::none(),
        TenantOutcome::Found,
        MockRefreshRepo::new(),
    );

    let err = svc
        .exchange(client_tenant(), auth_code_req(None), &no_cert())
        .await
        .expect_err("an unknown code is refused");
    assert_eq!(err.error_code(), "invalid_grant");
    assert!(
        invalidations.lock().unwrap().is_empty(),
        "an unknown code must not invalidate a session"
    );
}

/// A code with no session behind it — client-credentials-shaped, or issued
/// before sessions were recorded — is still denied, and there is simply
/// nothing to revoke. It must not error.
#[tokio::test]
async fn a_replayed_code_with_no_session_is_denied_without_revoking() {
    let (svc, invalidations) = build_with_session_log(
        ClientOutcome::Found(make_client(&["authorization_code"], &[])),
        MockCodeRepo {
            get: Some(AuthorizationCode {
                session_id: None,
                ..make_auth_code(&["openid"], None)
            }),
            consume_ok: false,
        },
        TenantOutcome::Found,
        MockRefreshRepo::new(),
    );

    let err = svc
        .exchange(client_tenant(), auth_code_req(None), &no_cert())
        .await
        .expect_err("a replayed code must still be denied");
    assert_eq!(err.error_code(), "invalid_grant");
    assert!(invalidations.lock().unwrap().is_empty());
}

/// **D-N41 (#842).** A replayed code also revokes every refresh token of the
/// session it was issued from — the code's own and any sibling grant's — with
/// G-C's `revoke_all_for_session`, beside the §10.5 session invalidation. The
/// answer is the same `invalid_grant`.
#[tokio::test]
async fn a_replayed_authorization_code_revokes_its_sessions_refresh_tokens() {
    let session_id = Uuid::new_v4();
    let mut code = make_auth_code(&["openid"], None);
    code.session_id = Some(session_id);
    let refresh = MockRefreshRepo::new();
    let revoked_sessions = refresh.session_revocation_log();

    let (svc, invalidations) = build_with_session_log(
        ClientOutcome::Found(make_client(&["authorization_code"], &[])),
        MockCodeRepo {
            get: Some(code),
            consume_ok: false,
        },
        TenantOutcome::Found,
        refresh,
    );

    let err = svc
        .exchange(client_tenant(), auth_code_req(None), &no_cert())
        .await
        .expect_err("a replayed code must still be denied");
    assert_eq!(err.error_code(), "invalid_grant");
    assert_eq!(
        invalidations.lock().unwrap().clone(),
        vec![(client_tenant(), session_id)],
        "the §10.5 session invalidation stays"
    );
    assert_eq!(
        revoked_sessions.lock().unwrap().clone(),
        vec![session_id],
        "the session's refresh tokens are revoked, and only that session's"
    );
}

/// D-N41 with G-C's failure handling: a refresh-token revocation that fails
/// does not change the answer (no `500`, which would tell the presenter its
/// replay reached a revocation), and the session invalidation is still
/// attempted — the two writes are independent.
#[tokio::test]
async fn a_failed_refresh_revocation_after_a_code_replay_is_still_invalid_grant() {
    let session_id = Uuid::new_v4();
    let mut code = make_auth_code(&["openid"], None);
    code.session_id = Some(session_id);
    let mut refresh = MockRefreshRepo::new();
    refresh.session_revocation_fails = true;
    let revoked_sessions = refresh.session_revocation_log();

    let (svc, invalidations) = build_with_session_log(
        ClientOutcome::Found(make_client(&["authorization_code"], &[])),
        MockCodeRepo {
            get: Some(code),
            consume_ok: false,
        },
        TenantOutcome::Found,
        refresh,
    );

    let err = svc
        .exchange(client_tenant(), auth_code_req(None), &no_cert())
        .await
        .expect_err("a replayed code must still be denied");
    assert_eq!(err.error_code(), "invalid_grant");
    assert_eq!(revoked_sessions.lock().unwrap().clone(), vec![session_id]);
    assert_eq!(
        invalidations.lock().unwrap().clone(),
        vec![(client_tenant(), session_id)],
        "the session write is attempted whatever the refresh-token write does"
    );
}

/// An unknown code, or a replayed one with no session behind it, revokes no
/// refresh token either.
#[tokio::test]
async fn a_code_with_no_replayed_session_revokes_no_refresh_token() {
    for code in [
        MockCodeRepo::none(),
        MockCodeRepo {
            get: Some(AuthorizationCode {
                session_id: None,
                ..make_auth_code(&["openid"], None)
            }),
            consume_ok: false,
        },
    ] {
        let refresh = MockRefreshRepo::new();
        let revoked_sessions = refresh.session_revocation_log();
        let (svc, _) = build_with_session_log(
            ClientOutcome::Found(make_client(&["authorization_code"], &[])),
            code,
            TenantOutcome::Found,
            refresh,
        );
        let err = svc
            .exchange(client_tenant(), auth_code_req(None), &no_cert())
            .await
            .expect_err("refused");
        assert_eq!(err.error_code(), "invalid_grant");
        assert!(revoked_sessions.lock().unwrap().is_empty());
    }
}

// ---------------------------------------------------------------------------
// H-013 — a public client's replayed code: the binding is proven before the
// §10.5 revocation
// ---------------------------------------------------------------------------

const H013_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1gpf3CRLp7ZNyMr8U";
/// The S256 challenge of [`H013_VERIFIER`].
const H013_CHALLENGE: &str = "mBfJ_DG86TwgG66p0HqviKPV1OGRzwVhTSNjvJvtRms";

/// Replay a spent code carrying `jkt` and a PKCE challenge, and return what was
/// revoked: `(sessions invalidated, sessions whose refresh tokens were revoked)`.
async fn h013_replay(
    client: Box<OAuth2Client>,
    jkt: Option<&str>,
    verifier: Option<&str>,
    ctx: TokenRequestContext,
    session_id: Uuid,
) -> (usize, usize) {
    replay_code_with_challenge(client, Some(H013_CHALLENGE), jkt, verifier, ctx, session_id).await
}

async fn replay_code_with_challenge(
    client: Box<OAuth2Client>,
    challenge: Option<&str>,
    jkt: Option<&str>,
    verifier: Option<&str>,
    ctx: TokenRequestContext,
    session_id: Uuid,
) -> (usize, usize) {
    let mut code = make_auth_code(&["openid"], challenge);
    code.session_id = Some(session_id);
    code.dpop_jkt = jkt.map(str::to_owned);
    code.used = true;
    let refresh = MockRefreshRepo::new();
    let revoked_sessions = refresh.session_revocation_log();
    let (svc, invalidations) = build_with_session_log(
        ClientOutcome::Found(client),
        MockCodeRepo {
            get: Some(code),
            consume_ok: false,
        },
        TenantOutcome::Found,
        refresh,
    );
    let mut req = auth_code_req(verifier);
    req.client_secret = None;
    let err = svc
        .exchange(client_tenant(), req, &ctx)
        .await
        .expect_err("a spent code is refused");
    assert_eq!(err.error_code(), "invalid_grant");
    let invalidated = invalidations.lock().unwrap().len();
    let revoked = revoked_sessions.lock().unwrap().len();
    (invalidated, revoked)
}

/// Somebody who holds only the code cannot end the victim's session.
#[tokio::test]
async fn h013_a_replay_without_the_clients_binding_revokes_nothing() {
    let dpop = || public_dpop_client(&["authorization_code"]);
    let pkce_only = || public_registered(&["authorization_code"]);
    let wrong_verifier = "a".repeat(43);
    for (label, client, jkt, verifier, ctx) in [
        (
            "dpop: no proof, no verifier",
            dpop(),
            Some(KEY_A),
            None,
            no_cert(),
        ),
        (
            "dpop: no proof",
            dpop(),
            Some(KEY_A),
            Some(H013_VERIFIER),
            no_cert(),
        ),
        (
            "dpop: another key",
            dpop(),
            Some(KEY_A),
            Some(H013_VERIFIER),
            proof_for(KEY_B),
        ),
        (
            "dpop: no verifier",
            dpop(),
            Some(KEY_A),
            None,
            proof_for(KEY_A),
        ),
        ("pkce: no verifier", pkce_only(), None, None, no_cert()),
        (
            "pkce: wrong verifier",
            pkce_only(),
            None,
            Some(wrong_verifier.as_str()),
            no_cert(),
        ),
    ] {
        assert_eq!(
            h013_replay(client, jkt, verifier, ctx, Uuid::new_v4()).await,
            (0, 0),
            "{label}"
        );
    }
}

/// S1 gate B F6: a public client's code that carries no PKCE challenge has
/// nothing its replay could prove, so the replay revokes nothing.
#[tokio::test]
async fn f6_a_public_clients_code_without_a_challenge_proves_nothing() {
    for (client, jkt, ctx) in [
        (public_registered(&["authorization_code"]), None, no_cert()),
        (
            public_dpop_client(&["authorization_code"]),
            Some(KEY_A),
            proof_for(KEY_A),
        ),
    ] {
        assert_eq!(
            replay_code_with_challenge(client, None, jkt, None, ctx, Uuid::new_v4()).await,
            (0, 0)
        );
    }
}

/// A replay by the party that does hold the binding still revokes.
#[tokio::test]
async fn h013_a_replay_proving_the_binding_still_revokes() {
    assert_eq!(
        h013_replay(
            public_dpop_client(&["authorization_code"]),
            Some(KEY_A),
            Some(H013_VERIFIER),
            proof_for(KEY_A),
            Uuid::new_v4(),
        )
        .await,
        (1, 1)
    );
    assert_eq!(
        h013_replay(
            public_registered(&["authorization_code"]),
            None,
            Some(H013_VERIFIER),
            no_cert(),
            Uuid::new_v4(),
        )
        .await,
        (1, 1)
    );
}

// ---------------------------------------------------------------------------
// T-254 — the refresh-rotation grace window is a `fapi2` behaviour, and every
// replay is marked
// ---------------------------------------------------------------------------
//
// Commit 065f37c made rotation SUPERSEDE rather than revoke, giving the
// previous refresh token a sixty-second life after its successor was issued.
// FAPI 2.0 §5.3.2.1-9 requires that, and the profile that requires it
// sender-constrains every token — so a replay inside the window needs the
// client's private key as well. AXIAM applied it to every profile, which on
// `standard` handed a bearer refresh token a sixty-second replay window the
// server could not tell from an honest retry (T-254).
//
// The maintainer's decision, 2026-09-12, is two things and both are asserted
// here:
//
//  1. **The window is `fapi2`-only.** Every other client is back to the
//     pre-065f37c behaviour — the predecessor is revoked at rotation and a
//     second presentation is refused. That is invariant 4 of the Basic OP
//     plan, and every test below that names a FAPI behaviour has a `standard`
//     twin immediately after it.
//  2. **A replay is always marked**, accepted or refused: a counter on the
//     session and an `oauth2.refresh_token_replayed` audit row naming the
//     client, the session and which of the two happened.
//
// The registration decides, never the request. There is no header, parameter
// or grant shape below that buys a `standard` client a window.

/// A registration that satisfies the FAPI 2.0 bundle, and the request context
/// that authenticates it.
///
/// `self_signed_tls_client_auth` (RFC 8705 §2.2) plus certificate-bound tokens
/// (§3): the credential is a thumbprint comparison, so this needs no TLS
/// listener and no assertion verifier, and the pairing is one of the four
/// `fapi::validate_registration` accepts. The fixture asserts that itself
/// below rather than asking the reader to take it on trust.
fn fapi2_refresh_client() -> (Box<OAuth2Client>, TokenRequestContext) {
    use axiam_core::models::certificate::CertTrust;
    use axiam_core::models::oauth2_client::{ClientAuthMethod, ClientProfile};
    use axiam_oauth2::mtls::PresentedCertificate;

    let cert = PresentedCertificate::from_der(b"t254-fapi2-client-leaf", CertTrust::SelfAsserted);
    let mut client = make_client(&["refresh_token"], &["api"]);
    client.profile = ClientProfile::Fapi2;
    client.require_par = true;
    client.token_endpoint_auth_method = ClientAuthMethod::SelfSignedTlsClientAuth;
    client.self_signed_tls_client_auth_thumbprints = vec![cert.thumbprint_s256.clone()];
    client.tls_client_certificate_bound_access_tokens = true;

    let ctx = TokenRequestContext {
        client_certificate: Some(cert),
        ..TokenRequestContext::default()
    };
    (client, ctx)
}

/// A stored refresh token that names a session, optionally already rotated.
fn t254_stored(raw: &str, session_id: Uuid, rotated: bool) -> RefreshToken {
    let mut stored = make_refresh(Some(Uuid::new_v4()), "client-1", &["api"]);
    stored.token_hash = hash_refresh_token(raw);
    stored.session_id = Some(session_id);
    stored.rotated_at = rotated.then(|| Utc::now() - chrono::Duration::seconds(5));
    stored
}

/// The single audit entry the service appended, or a panic naming what it
/// found instead.
fn only_replay_audit(audit: &AuditLog) -> axiam_core::models::audit::CreateAuditLogEntry {
    let entries = audit.lock().unwrap();
    assert_eq!(
        entries.len(),
        1,
        "exactly one audit entry is expected; found {:?}",
        entries.iter().map(|e| e.action.clone()).collect::<Vec<_>>()
    );
    let entry = entries[0].clone();
    assert_eq!(
        entry.action,
        axiam_oauth2::token::REFRESH_REPLAY_AUDIT_ACTION,
        "the replay must have its own action in the oauth2.* family"
    );
    entry
}

/// The fixture is a registration `fapi::validate_registration` would accept —
/// otherwise the tests below would be exercising a row an operator could never
/// create.
#[test]
fn t254_the_fapi2_fixture_is_a_registration_the_gate_accepts() {
    let (client, _) = fapi2_refresh_client();
    assert_eq!(axiam_oauth2::fapi::validate_registration(&*client), Ok(()));
    assert_eq!(
        axiam_oauth2::fapi::refresh_rotation_grace_secs(&client),
        Some(axiam_oauth2::fapi::FAPI2_REFRESH_ROTATION_GRACE_SECS),
        "a fapi2 client is the one that gets a grace window"
    );
}

/// **Invariant 4.** A client registered today on `standard` gets the
/// behaviour it had before beta13: rotation revokes.
#[test]
fn t254_a_standard_client_gets_no_grace_window_at_all() {
    let client = make_client(&["refresh_token"], &["api"]);
    assert_eq!(
        axiam_oauth2::fapi::refresh_rotation_grace_secs(&client),
        None,
        "the window is a fapi2 behaviour; every other profile revokes at rotation"
    );
}

/// A `fapi2` rotation supersedes, on the grace clock FAPI 2.0 §5.3.2.1-9 asks
/// for.
#[tokio::test]
async fn t254_a_fapi2_rotation_supersedes_on_the_grace_clock() {
    let raw = generate_refresh_token();
    let (client, ctx) = fapi2_refresh_client();
    let refresh_repo = MockRefreshRepo::new().with_get(t254_stored(&raw, Uuid::new_v4(), false));
    let retired = refresh_repo.retire_log();

    let (svc, replays, audit) = build_t254(ClientOutcome::Found(client), refresh_repo);
    let mut req = refresh_req(&raw);
    // The credential is the certificate, not the secret (SEC-093).
    req.client_secret = None;
    svc.exchange(Uuid::new_v4(), req, &ctx)
        .await
        .expect("an honest first rotation must succeed");

    let retired = retired.lock().unwrap().clone();
    match retired.as_slice() {
        [Retirement::Supersede(grace_until)] => {
            let remaining = (*grace_until - Utc::now()).num_seconds();
            assert!(
                remaining > 0 && remaining <= axiam_oauth2::fapi::FAPI2_REFRESH_ROTATION_GRACE_SECS,
                "the predecessor must be retired on the grace clock, not its \
                 original thirty days; {remaining}s were asked for"
            );
        }
        other => panic!("a fapi2 rotation must supersede; got {other:?}"),
    }
    assert!(
        replays.lock().unwrap().is_empty() && audit.lock().unwrap().is_empty(),
        "a first, honest rotation is not a replay and must record nothing"
    );
}

/// **Invariant 4's twin.** The same rotation on a `standard` client revokes
/// the predecessor outright — no window, nothing to replay into.
#[tokio::test]
async fn t254_a_standard_rotation_revokes_the_predecessor() {
    let raw = generate_refresh_token();
    let refresh_repo = MockRefreshRepo::new().with_get(t254_stored(&raw, Uuid::new_v4(), false));
    let retired = refresh_repo.retire_log();

    let (svc, replays, audit) = build_t254(
        ClientOutcome::Found(make_client(&["refresh_token"], &["api"])),
        refresh_repo,
    );
    svc.exchange(Uuid::new_v4(), refresh_req(&raw), &no_cert())
        .await
        .expect("an honest first rotation must succeed");

    assert_eq!(
        retired.lock().unwrap().clone(),
        vec![Retirement::RevokeRotated],
        "a standard client's predecessor is revoked at rotation, as it was \
         before 065f37c — not superseded onto a grace clock"
    );
    assert!(
        replays.lock().unwrap().is_empty() && audit.lock().unwrap().is_empty(),
        "a first, honest rotation is not a replay and must record nothing"
    );
}

/// Inside the FAPI grace the replay is **accepted** — the OIDF module
/// `fapi2-security-profile-final-refresh-token` sleeps thirty seconds and
/// expects a 200 — and it is marked all the same.
#[tokio::test]
async fn t254_a_replay_inside_the_fapi_grace_is_accepted_and_marked() {
    let raw = generate_refresh_token();
    let session_id = Uuid::new_v4();
    let (client, ctx) = fapi2_refresh_client();
    let client_id = client.client_id.clone();
    // Already superseded: still live, and carrying `rotated_at`.
    let refresh_repo = MockRefreshRepo::new().with_get(t254_stored(&raw, session_id, true));

    let (svc, replays, audit) = build_t254(ClientOutcome::Found(client), refresh_repo);
    let mut req = refresh_req(&raw);
    req.client_secret = None;
    svc.exchange(Uuid::new_v4(), req, &ctx)
        .await
        .expect("inside the grace window the previous token is still redeemable");

    assert_eq!(
        replays.lock().unwrap().clone(),
        vec![(session_id, true)],
        "the session must record the retry as accepted under the grace"
    );
    let entry = only_replay_audit(&audit);
    assert_eq!(
        entry.outcome,
        axiam_core::models::audit::AuditOutcome::Success
    );
    assert_eq!(entry.resource_id, Some(session_id));
    let metadata = entry.metadata.expect("the audit row carries metadata");
    assert_eq!(metadata["disposition"], "accepted_under_fapi_grace");
    assert_eq!(metadata["client_id"], client_id);
    assert_eq!(metadata["client_profile"], "fapi2");
}

/// **The twin.** On a `standard` client the predecessor is gone, so the same
/// second presentation is refused — and marked as a refusal, which is the
/// half T-254 says was missing.
#[tokio::test]
async fn t254_a_replay_on_a_standard_client_is_refused_and_marked() {
    let raw = generate_refresh_token();
    let session_id = Uuid::new_v4();
    // The read path finds nothing live, because rotation revoked it; the row
    // is still there and still says it was rotated.
    let refresh_repo = MockRefreshRepo::new().with_rotated(t254_stored(&raw, session_id, true));

    let (svc, replays, audit) = build_t254(
        ClientOutcome::Found(make_client(&["refresh_token"], &["api"])),
        refresh_repo,
    );
    let err = svc
        .exchange(Uuid::new_v4(), refresh_req(&raw), &no_cert())
        .await
        .expect_err("a rotated token must not redeem twice on a standard client");
    assert_eq!(err.error_code(), "invalid_grant");
    assert!(
        err.error_description().contains("already consumed"),
        "the refusal must say the token was consumed, not merely that it is \
         invalid: got {:?}",
        err.error_description()
    );

    assert_eq!(
        replays.lock().unwrap().clone(),
        vec![(session_id, false)],
        "a refused replay is marked on the session too — the window it was \
         refused for is exactly what makes it worth recording"
    );
    let entry = only_replay_audit(&audit);
    assert_eq!(
        entry.outcome,
        axiam_core::models::audit::AuditOutcome::Failure
    );
    let metadata = entry.metadata.expect("the audit row carries metadata");
    assert_eq!(metadata["disposition"], "refused");
    assert_eq!(metadata["client_profile"], "standard");
}

/// The registration decides, and it decides *now*. A row superseded while its
/// client was on `fapi2` is refused the moment the registration is moved off
/// it — the window is not a property the token keeps.
#[tokio::test]
async fn t254_the_registration_decides_a_superseded_row_is_refused_off_fapi() {
    let raw = generate_refresh_token();
    let session_id = Uuid::new_v4();
    let refresh_repo = MockRefreshRepo::new().with_get(t254_stored(&raw, session_id, true));
    let retired = refresh_repo.retire_log();

    let (svc, replays, audit) = build_t254(
        ClientOutcome::Found(make_client(&["refresh_token"], &["api"])),
        refresh_repo,
    );
    let err = svc
        .exchange(Uuid::new_v4(), refresh_req(&raw), &no_cert())
        .await
        .expect_err("a standard client may not redeem a superseded token");
    assert_eq!(err.error_code(), "invalid_grant");
    assert!(
        retired.lock().unwrap().is_empty(),
        "the request was refused before any rotation, so nothing was retired"
    );
    assert_eq!(replays.lock().unwrap().clone(), vec![(session_id, false)]);
    let entry = only_replay_audit(&audit);
    assert_eq!(entry.metadata.expect("metadata")["disposition"], "refused");
}

/// The non-regression claim: an ordinary stale refresh token — expired, or
/// revoked at logout — is refused exactly as it always was, and is **not**
/// filed as a security event. Nothing rotated it, so nothing replayed it.
#[tokio::test]
async fn t254_an_ordinary_stale_refresh_token_is_not_a_replay() {
    let raw = generate_refresh_token();
    // Neither found live nor found rotated: the shape a revoked-at-logout or
    // long-expired token presents.
    let refresh_repo = MockRefreshRepo::new();

    let (svc, replays, audit) = build_t254(
        ClientOutcome::Found(make_client(&["refresh_token"], &["api"])),
        refresh_repo,
    );
    let err = svc
        .exchange(Uuid::new_v4(), refresh_req(&raw), &no_cert())
        .await
        .expect_err("a stale refresh token is still refused");
    assert_eq!(err.error_code(), "invalid_grant");
    assert!(
        err.error_description()
            .contains("invalid, expired, or revoked"),
        "the wording for a stale credential is unchanged: got {:?}",
        err.error_description()
    );
    assert!(
        replays.lock().unwrap().is_empty(),
        "nothing was replayed, so nothing may be marked"
    );
    assert!(
        audit.lock().unwrap().is_empty(),
        "an ordinary stale credential must not appear in the audit log as a replay"
    );
}

/// The audit row names the client and the session and **never the token**.
/// An audit log that recorded the credential would be a place to steal one
/// from, and this is the assertion that keeps a future metadata key from
/// becoming that.
#[tokio::test]
async fn t254_the_replay_audit_record_never_carries_the_token() {
    let raw = generate_refresh_token();
    let hashed = hash_refresh_token(&raw);
    let session_id = Uuid::new_v4();
    let refresh_repo = MockRefreshRepo::new().with_rotated(t254_stored(&raw, session_id, true));

    let (svc, _replays, audit) = build_t254(
        ClientOutcome::Found(make_client(&["refresh_token"], &["api"])),
        refresh_repo,
    );
    let _ = svc
        .exchange(Uuid::new_v4(), refresh_req(&raw), &no_cert())
        .await;

    let entry = only_replay_audit(&audit);
    let rendered = serde_json::to_string(&entry.metadata).expect("metadata serializes");
    assert!(
        !rendered.contains(&raw),
        "the raw refresh token must never reach the audit log"
    );
    assert!(
        !rendered.contains(&hashed),
        "nor its hash — it is a lookup key for a live credential"
    );
    assert!(
        rendered.contains(&session_id.to_string()),
        "the session is what an investigation follows, and must be there"
    );
}

// ---------------------------------------------------------------------------
// G-C (#818) — a refused refresh-token replay revokes its session
// ---------------------------------------------------------------------------
//
// The T-254 amendment. A presentation of an already-rotated refresh token that
// is *refused* — every `standard` replay, and a `fapi2` replay once its grace
// has run out — now also invalidates the session the token names and revokes
// every refresh token of that session, unless the tenant chose
// `oauth2.refresh_reuse_response = refuse`. The `fapi2` presentation *inside*
// the window is untouched (D-N4). The answer to the client is the same
// `invalid_grant` in every case.

/// What a G-C test reads back: session invalidations, replay markers, the
/// audit log and the per-session refresh-token revocations.
struct GcLogs {
    invalidated: InvalidateLog,
    replays: ReplayLog,
    audit: AuditLog,
    revoked_sessions: Arc<Mutex<Vec<Uuid>>>,
}

/// [`build_t254`], with the session-invalidation log too, and the tenant's
/// policy pinned when `policy` is `Some` (left at the service's default —
/// `revoke_session` — when `None`).
fn build_g_c(
    client: ClientOutcome,
    refresh: MockRefreshRepo,
    policy: Option<axiam_core::models::settings::RefreshReuseResponse>,
) -> (Svc, GcLogs) {
    build_g_c_with(client, refresh, policy, false)
}

/// [`build_g_c`], with the session repository's `invalidate` failing when
/// `invalidate_fails` is set (F4-W1-02, #822).
fn build_g_c_with(
    client: ClientOutcome,
    refresh: MockRefreshRepo,
    policy: Option<axiam_core::models::settings::RefreshReuseResponse>,
    invalidate_fails: bool,
) -> (Svc, GcLogs) {
    let upgrade: UpgradeLog = Arc::new(Mutex::new(Vec::new()));
    let invalidated: InvalidateLog = Arc::new(Mutex::new(Vec::new()));
    let replays: ReplayLog = Arc::new(Mutex::new(Vec::new()));
    let revoked_sessions = refresh.session_revocation_log();
    let audit = MockAuditRepo::default();
    let audit_log = Arc::clone(&audit.0);
    let mut svc = TokenService::new(
        MockClientRepo(client, upgrade.clone()),
        MockSaRepo(SaOutcome::NotFound, upgrade),
        dummy_code_repo(),
        MockTenantRepo::new(TenantOutcome::Found),
        refresh,
        MockUserRepo::default(),
        MockSessionRepo(None, invalidated.clone(), replays.clone(), invalidate_fails),
        audit,
        test_config(),
        2_592_000,
        not_issued_here(),
    );
    if let Some(policy) = policy {
        svc = svc.with_refresh_reuse_policy(axiam_oauth2::refresh_reuse::fixed(policy));
    }
    (
        svc,
        GcLogs {
            invalidated,
            replays,
            audit: audit_log,
            revoked_sessions,
        },
    )
}

/// The refusal a replay gets, whatever the policy: `invalid_grant`, "already
/// consumed". Asserted on the code and the description, never on the body.
fn assert_refused_as_consumed(err: &axiam_oauth2::error::OAuth2Error) {
    assert_eq!(err.error_code(), "invalid_grant");
    assert!(
        err.error_description().contains("already consumed"),
        "a refused replay keeps its T-254 description"
    );
}

/// **The headline.** A `standard` replay is refused exactly as before, and the
/// session the replayed token names is now invalidated (which is what
/// publishes it to the revocation feed) and its refresh tokens — the
/// successor an attacker may hold among them — revoked. The audit row says so.
#[tokio::test]
async fn g_c_a_standard_replay_revokes_the_session_it_names() {
    let raw = generate_refresh_token();
    let tenant_id = Uuid::new_v4();
    let session_id = Uuid::new_v4();
    let refresh_repo = MockRefreshRepo::new().with_rotated(t254_stored(&raw, session_id, true));

    let (svc, logs) = build_g_c(
        ClientOutcome::Found(make_client(&["refresh_token"], &["api"])),
        refresh_repo,
        None,
    );
    let err = svc
        .exchange(tenant_id, refresh_req(&raw), &no_cert())
        .await
        .expect_err("a rotated token must not redeem twice on a standard client");
    assert_refused_as_consumed(&err);

    assert_eq!(
        logs.invalidated.lock().unwrap().clone(),
        vec![(tenant_id, session_id)],
        "the replayed token's session is invalidated — the revocation feed's publisher"
    );
    assert_eq!(
        logs.revoked_sessions.lock().unwrap().clone(),
        vec![session_id],
        "every refresh token of that session, and only that session, is revoked"
    );
    assert_eq!(
        logs.replays.lock().unwrap().clone(),
        vec![(session_id, false)],
        "the T-254 marker is written exactly as before"
    );
    let entry = only_replay_audit(&logs.audit);
    assert_eq!(
        entry.outcome,
        axiam_core::models::audit::AuditOutcome::Failure
    );
    let metadata = entry.metadata.expect("the audit row carries metadata");
    assert_eq!(metadata["disposition"], "refused");
    assert_eq!(metadata["response"], "revoked_session");
}

/// **D-N4.** Inside the `fapi2` grace the presentation is accepted and marked,
/// as T-254 decided, and nothing is revoked. The audit row's `response` is
/// absent: an accepted presentation was not refused, so there was nothing to
/// respond to.
#[tokio::test]
async fn g_c_a_fapi2_replay_inside_the_grace_is_accepted_and_revokes_nothing() {
    let raw = generate_refresh_token();
    let session_id = Uuid::new_v4();
    let (client, ctx) = fapi2_refresh_client();
    let refresh_repo = MockRefreshRepo::new().with_get(t254_stored(&raw, session_id, true));

    let (svc, logs) = build_g_c(ClientOutcome::Found(client), refresh_repo, None);
    let mut req = refresh_req(&raw);
    req.client_secret = None;
    svc.exchange(Uuid::new_v4(), req, &ctx)
        .await
        .expect("inside the grace window the previous token is still redeemable");

    assert_eq!(
        logs.replays.lock().unwrap().clone(),
        vec![(session_id, true)]
    );
    assert!(
        logs.invalidated.lock().unwrap().is_empty(),
        "an accepted grace retry must not sign anybody out"
    );
    assert!(logs.revoked_sessions.lock().unwrap().is_empty());
    let metadata = only_replay_audit(&logs.audit)
        .metadata
        .expect("the audit row carries metadata");
    assert_eq!(metadata["disposition"], "accepted_under_fapi_grace");
    assert!(metadata["response"].is_null());
}

/// A `fapi2` replay *after* the grace ran out — the superseded row has
/// expired, so only `find_rotated` sees it — is refused and now revokes, as on
/// `standard`.
#[tokio::test]
async fn g_c_a_fapi2_replay_after_the_grace_revokes_the_session() {
    let raw = generate_refresh_token();
    let tenant_id = Uuid::new_v4();
    let session_id = Uuid::new_v4();
    let (client, ctx) = fapi2_refresh_client();
    let refresh_repo = MockRefreshRepo::new().with_rotated(t254_stored(&raw, session_id, true));

    let (svc, logs) = build_g_c(ClientOutcome::Found(client), refresh_repo, None);
    let mut req = refresh_req(&raw);
    req.client_secret = None;
    let err = svc
        .exchange(tenant_id, req, &ctx)
        .await
        .expect_err("outside the window a superseded token is refused");
    assert_refused_as_consumed(&err);

    assert_eq!(
        logs.invalidated.lock().unwrap().clone(),
        vec![(tenant_id, session_id)]
    );
    assert_eq!(
        logs.revoked_sessions.lock().unwrap().clone(),
        vec![session_id]
    );
    assert_eq!(
        logs.replays.lock().unwrap().clone(),
        vec![(session_id, false)]
    );
    let metadata = only_replay_audit(&logs.audit)
        .metadata
        .expect("the audit row carries metadata");
    assert_eq!(metadata["client_profile"], "fapi2");
    assert_eq!(metadata["response"], "revoked_session");
}

/// A superseded row presented after the registration left `fapi2` is a
/// refused replay too (T-254's "the registration decides now"), so it revokes.
#[tokio::test]
async fn g_c_a_superseded_row_refused_off_fapi_revokes_the_session() {
    let raw = generate_refresh_token();
    let session_id = Uuid::new_v4();
    let refresh_repo = MockRefreshRepo::new().with_get(t254_stored(&raw, session_id, true));

    let (svc, logs) = build_g_c(
        ClientOutcome::Found(make_client(&["refresh_token"], &["api"])),
        refresh_repo,
        None,
    );
    let err = svc
        .exchange(Uuid::new_v4(), refresh_req(&raw), &no_cert())
        .await
        .expect_err("a standard client may not redeem a superseded token");
    assert_refused_as_consumed(&err);
    assert_eq!(
        logs.revoked_sessions.lock().unwrap().clone(),
        vec![session_id]
    );
    assert_eq!(logs.invalidated.lock().unwrap().len(), 1);
}

/// **`refuse` restores 1.1.x exactly**: the same refusal, the same marker,
/// the same audit row (with `response: "refused"`), and nothing revoked.
#[tokio::test]
async fn g_c_the_refuse_setting_restores_the_previous_behaviour() {
    use axiam_core::models::settings::RefreshReuseResponse;

    for (label, client, ctx, secret) in [
        (
            "standard",
            make_client(&["refresh_token"], &["api"]),
            no_cert(),
            true,
        ),
        (
            "fapi2 after the grace",
            fapi2_refresh_client().0,
            fapi2_refresh_client().1,
            false,
        ),
    ] {
        let raw = generate_refresh_token();
        let session_id = Uuid::new_v4();
        let refresh_repo = MockRefreshRepo::new().with_rotated(t254_stored(&raw, session_id, true));
        let (svc, logs) = build_g_c(
            ClientOutcome::Found(client),
            refresh_repo,
            Some(RefreshReuseResponse::Refuse),
        );
        let mut req = refresh_req(&raw);
        if !secret {
            req.client_secret = None;
        }
        let err = svc
            .exchange(Uuid::new_v4(), req, &ctx)
            .await
            .expect_err("refused under either policy");
        assert_refused_as_consumed(&err);

        assert!(
            logs.invalidated.lock().unwrap().is_empty(),
            "{label}: `refuse` must not invalidate the session"
        );
        assert!(
            logs.revoked_sessions.lock().unwrap().is_empty(),
            "{label}: `refuse` must not revoke the session's refresh tokens"
        );
        assert_eq!(
            logs.replays.lock().unwrap().clone(),
            vec![(session_id, false)],
            "{label}: the marker is written exactly as before"
        );
        let metadata = only_replay_audit(&logs.audit)
            .metadata
            .expect("the audit row carries metadata");
        assert_eq!(metadata["disposition"], "refused", "{label}");
        assert_eq!(metadata["response"], "refused", "{label}");
    }
}

/// A token revoked at logout and presented again is not a replay —
/// `find_rotated` requires `rotated_at` — and revokes nothing.
#[tokio::test]
async fn g_c_a_logout_revoked_token_presented_again_revokes_nothing() {
    let raw = generate_refresh_token();
    // Neither live nor rotated: what a revoked-at-logout token looks like.
    let refresh_repo = MockRefreshRepo::new();

    let (svc, logs) = build_g_c(
        ClientOutcome::Found(make_client(&["refresh_token"], &["api"])),
        refresh_repo,
        None,
    );
    let err = svc
        .exchange(Uuid::new_v4(), refresh_req(&raw), &no_cert())
        .await
        .expect_err("a stale refresh token is still refused");
    assert_eq!(err.error_code(), "invalid_grant");
    assert!(
        err.error_description()
            .contains("invalid, expired, or revoked")
    );
    assert!(logs.invalidated.lock().unwrap().is_empty());
    assert!(logs.revoked_sessions.lock().unwrap().is_empty());
    assert!(logs.replays.lock().unwrap().is_empty());
    assert!(logs.audit.lock().unwrap().is_empty());
}

/// A revocation that fails does not change the answer: still `invalid_grant`,
/// never a `500`, and the audit row does not claim a revocation that did not
/// complete — it says `revocation_failed` and names the failed write (#822).
#[tokio::test]
async fn g_c_a_failed_revocation_still_answers_invalid_grant() {
    let raw = generate_refresh_token();
    let session_id = Uuid::new_v4();
    let mut refresh_repo = MockRefreshRepo::new().with_rotated(t254_stored(&raw, session_id, true));
    refresh_repo.session_revocation_fails = true;

    let (svc, logs) = build_g_c(
        ClientOutcome::Found(make_client(&["refresh_token"], &["api"])),
        refresh_repo,
        None,
    );
    let err = svc
        .exchange(Uuid::new_v4(), refresh_req(&raw), &no_cert())
        .await
        .expect_err("still refused");
    assert_refused_as_consumed(&err);
    assert_eq!(
        logs.invalidated.lock().unwrap().len(),
        1,
        "the session invalidation is attempted independently of the token revocation"
    );
    let metadata = only_replay_audit(&logs.audit)
        .metadata
        .expect("the audit row carries metadata");
    assert_eq!(metadata["response"], "revocation_failed");
    assert_eq!(
        metadata["failed_writes"],
        serde_json::json!(["refresh_tokens_revoke"])
    );
}

/// F4-W1-02 (#822) — `invalidate` fails: the refresh tokens are still revoked
/// (the writes are independent), the answer is unchanged, and the audit row
/// says `revocation_failed` naming the session write. With both writes
/// failing it names both.
#[tokio::test]
async fn f4w102_a_failed_session_invalidation_is_audited_as_revocation_failed() {
    for (label, tokens_fail, expected) in [
        (
            "invalidate only",
            false,
            serde_json::json!(["session_invalidate"]),
        ),
        (
            "both writes",
            true,
            serde_json::json!(["session_invalidate", "refresh_tokens_revoke"]),
        ),
    ] {
        let raw = generate_refresh_token();
        let session_id = Uuid::new_v4();
        let mut refresh_repo =
            MockRefreshRepo::new().with_rotated(t254_stored(&raw, session_id, true));
        refresh_repo.session_revocation_fails = tokens_fail;

        let (svc, logs) = build_g_c_with(
            ClientOutcome::Found(make_client(&["refresh_token"], &["api"])),
            refresh_repo,
            None,
            true,
        );
        let err = svc
            .exchange(Uuid::new_v4(), refresh_req(&raw), &no_cert())
            .await
            .expect_err("still refused");
        assert_refused_as_consumed(&err);
        assert_eq!(
            logs.invalidated.lock().unwrap().len(),
            1,
            "{label}: the invalidation was attempted"
        );
        assert_eq!(
            logs.revoked_sessions.lock().unwrap().clone(),
            vec![session_id],
            "{label}: the token revocation is attempted whatever the session write did"
        );
        let metadata = only_replay_audit(&logs.audit)
            .metadata
            .expect("the audit row carries metadata");
        assert_eq!(metadata["response"], "revocation_failed", "{label}");
        assert_eq!(metadata["failed_writes"], expected, "{label}");
    }
}

/// `failed_writes` is `null` on every response that is not a failure.
#[tokio::test]
async fn f4w102_failed_writes_is_null_unless_the_revocation_failed() {
    let raw = generate_refresh_token();
    let session_id = Uuid::new_v4();
    let refresh_repo = MockRefreshRepo::new().with_rotated(t254_stored(&raw, session_id, true));
    let (svc, logs) = build_g_c(
        ClientOutcome::Found(make_client(&["refresh_token"], &["api"])),
        refresh_repo,
        None,
    );
    let _ = svc
        .exchange(Uuid::new_v4(), refresh_req(&raw), &no_cert())
        .await;
    let metadata = only_replay_audit(&logs.audit)
        .metadata
        .expect("the audit row carries metadata");
    assert_eq!(metadata["response"], "revoked_session");
    assert!(metadata["failed_writes"].is_null());
}

/// TA-08 (F-16, M-10) — a replayed token that names no session revokes the
/// family of its grant, and no session. `refuse` keeps its meaning, and a
/// failed revocation is audited as one.
#[tokio::test]
async fn g_c_a_replay_naming_no_session_revokes_its_family() {
    use axiam_core::models::settings::RefreshReuseResponse;
    for (policy, fails, response, revokes) in [
        (None, false, "revoked_family", true),
        (None, true, "revocation_failed", true),
        (Some(RefreshReuseResponse::Refuse), false, "refused", false),
    ] {
        let raw = generate_refresh_token();
        let family_id = Uuid::new_v4();
        let mut stored = t254_stored(&raw, Uuid::new_v4(), true);
        stored.session_id = None;
        stored.family_id = Some(family_id);
        let mut refresh_repo = MockRefreshRepo::new().with_rotated(stored);
        refresh_repo.session_revocation_fails = fails;
        let families = Arc::clone(&refresh_repo.family_revocations);

        let (svc, logs) = build_g_c(
            ClientOutcome::Found(make_client(&["refresh_token"], &["api"])),
            refresh_repo,
            policy,
        );
        let err = svc
            .exchange(Uuid::new_v4(), refresh_req(&raw), &no_cert())
            .await
            .expect_err("still refused");
        assert_refused_as_consumed(&err);
        assert!(logs.invalidated.lock().unwrap().is_empty());
        assert!(logs.revoked_sessions.lock().unwrap().is_empty());
        let expected: Vec<_> = revokes.then_some(Some(family_id)).into_iter().collect();
        assert_eq!(*families.lock().unwrap(), expected, "{response}");
        let metadata = only_replay_audit(&logs.audit)
            .metadata
            .expect("the audit row carries metadata");
        assert_eq!(metadata["response"], response);
        if fails {
            assert_eq!(
                metadata["failed_writes"],
                serde_json::json!(["refresh_tokens_revoke"])
            );
        }
    }
}

/// N-096 — two requests read one token as live and the other one retired it.
/// The loser is a replay, recorded and answered like a later one. Not when the
/// token was taken by a logout (no rotated row), nor when it was already
/// accepted under the `fapi2` grace, which ran out since.
#[tokio::test]
async fn ta08_the_loser_of_a_concurrent_refresh_is_a_replay() {
    for (rotated_meanwhile, already_recorded) in [(true, false), (false, false), (true, true)] {
        let raw = generate_refresh_token();
        let session_id = Uuid::new_v4();
        let (client, ctx) = if already_recorded {
            fapi2_refresh_client()
        } else {
            (make_client(&["refresh_token"], &["api"]), no_cert())
        };
        let mut refresh_repo =
            MockRefreshRepo::new().with_get(t254_stored(&raw, session_id, already_recorded));
        if rotated_meanwhile {
            refresh_repo = refresh_repo.with_rotated(t254_stored(&raw, session_id, true));
        }
        refresh_repo.revoke = RevokeMode::NotFound;

        let (svc, logs) = build_g_c(ClientOutcome::Found(client), refresh_repo, None);
        let mut req = refresh_req(&raw);
        if already_recorded {
            req.client_secret = None;
        }
        let err = svc
            .exchange(Uuid::new_v4(), req, &ctx)
            .await
            .expect_err("the loser is refused");
        assert_refused_as_consumed(&err);

        let replay = rotated_meanwhile && !already_recorded;
        let expected: Vec<Uuid> = replay.then_some(session_id).into_iter().collect();
        assert_eq!(*logs.revoked_sessions.lock().unwrap(), expected);
        let refusals: Vec<String> = logs
            .audit
            .lock()
            .unwrap()
            .iter()
            .filter_map(|e| e.metadata.as_ref()?["response"].as_str().map(Into::into))
            .collect();
        assert_eq!(refusals.len(), usize::from(replay), "{refusals:?}");
    }
}

/// The audit row carries the response and the session, and never the token
/// or its digest.
#[tokio::test]
async fn g_c_the_audit_row_carries_the_response_and_never_the_token() {
    let raw = generate_refresh_token();
    let hashed = hash_refresh_token(&raw);
    let session_id = Uuid::new_v4();
    let refresh_repo = MockRefreshRepo::new().with_rotated(t254_stored(&raw, session_id, true));

    let (svc, logs) = build_g_c(
        ClientOutcome::Found(make_client(&["refresh_token"], &["api"])),
        refresh_repo,
        None,
    );
    let _ = svc
        .exchange(Uuid::new_v4(), refresh_req(&raw), &no_cert())
        .await;

    let entry = only_replay_audit(&logs.audit);
    let metadata = entry.metadata.expect("the audit row carries metadata");
    assert_eq!(metadata["response"], "revoked_session");
    let rendered = serde_json::to_string(&metadata).expect("metadata serializes");
    assert!(
        !rendered.contains(&raw),
        "the raw refresh token must never reach the audit log"
    );
    assert!(
        !rendered.contains(&hashed),
        "nor its hash — it is a lookup key for a live credential"
    );
    assert!(rendered.contains(&session_id.to_string()));
}

// ---------------------------------------------------------------------------
// F4-W1-01 (#821) — only the token's own, proven client revokes by replay
// ---------------------------------------------------------------------------
//
// The authorization-code precedent: a code replay revokes only when the
// presenting client is the one the code was issued to. A refresh-token replay
// now does the same, and on a sender-constrained token also requires the
// proof the successful refresh would demand. Anything else is still the same
// `invalid_grant`, still marked and audited, and revokes nothing.

/// Asserts a refused replay that revoked nothing and was audited
/// `refused_unverified_presenter`, naming both clients.
fn assert_unverified_presenter(logs: &GcLogs, session_id: Uuid, token_client: &str, label: &str) {
    assert!(
        logs.invalidated.lock().unwrap().is_empty(),
        "{label}: an unproven presenter must not sign the user out"
    );
    assert!(
        logs.revoked_sessions.lock().unwrap().is_empty(),
        "{label}: an unproven presenter must not revoke the session's refresh tokens"
    );
    assert_eq!(
        logs.replays.lock().unwrap().clone(),
        vec![(session_id, false)],
        "{label}: the replay is still marked"
    );
    let metadata = only_replay_audit(&logs.audit)
        .metadata
        .expect("the audit row carries metadata");
    assert_eq!(metadata["disposition"], "refused", "{label}");
    assert_eq!(
        metadata["response"], "refused_unverified_presenter",
        "{label}"
    );
    assert_eq!(metadata["token_client_id"], token_client, "{label}");
}

/// A rotated token issued to another client, presented by `client-1`: the
/// same refusal, the replay marked and audited, nothing revoked.
#[tokio::test]
async fn f4w101_a_replay_through_another_client_revokes_nothing() {
    let raw = generate_refresh_token();
    let session_id = Uuid::new_v4();
    let mut stored = t254_stored(&raw, session_id, true);
    stored.client_id = "victim-client".into();
    let refresh_repo = MockRefreshRepo::new().with_rotated(stored);

    let (svc, logs) = build_g_c(
        ClientOutcome::Found(make_client(&["refresh_token"], &["api"])),
        refresh_repo,
        None,
    );
    let err = svc
        .exchange(Uuid::new_v4(), refresh_req(&raw), &no_cert())
        .await
        .expect_err("a rotated token is refused through any client");
    assert_refused_as_consumed(&err);
    assert_unverified_presenter(&logs, session_id, "victim-client", "another client");
    let metadata = only_replay_audit(&logs.audit)
        .metadata
        .expect("the audit row carries metadata");
    assert_eq!(
        metadata["client_id"], "client-1",
        "the presenting client is recorded beside the token's"
    );
}

/// A public DPoP-bound client's rotated token, bound to `KEY_A`, presented by
/// its own client with no proof or with another key's proof: refused, audited,
/// nothing revoked.
#[tokio::test]
async fn f4w101_a_bound_replay_without_its_proof_revokes_nothing() {
    for (label, ctx) in [
        ("no proof", no_cert()),
        ("another key's proof", proof_for(KEY_B)),
    ] {
        let raw = generate_refresh_token();
        let session_id = Uuid::new_v4();
        let mut stored = t254_stored(&raw, session_id, true);
        stored.dpop_jkt = Some(KEY_A.into());
        let refresh_repo = MockRefreshRepo::new().with_rotated(stored);

        let (svc, logs) = build_g_c(
            ClientOutcome::Found(public_dpop_client(&["refresh_token"])),
            refresh_repo,
            None,
        );
        let mut req = refresh_req(&raw);
        req.client_secret = None;
        let err = svc
            .exchange(Uuid::new_v4(), req, &ctx)
            .await
            .expect_err("a rotated token is refused");
        assert_refused_as_consumed(&err);
        assert_unverified_presenter(&logs, session_id, "client-1", label);
    }
}

/// The same bound token presented by its own client with a proof by the key
/// it is bound to: the presenter is proven, and the session is revoked.
#[tokio::test]
async fn f4w101_a_bound_replay_with_its_proof_revokes_the_session() {
    let raw = generate_refresh_token();
    let tenant_id = Uuid::new_v4();
    let session_id = Uuid::new_v4();
    let mut stored = t254_stored(&raw, session_id, true);
    stored.dpop_jkt = Some(KEY_A.into());
    let refresh_repo = MockRefreshRepo::new().with_rotated(stored);

    let (svc, logs) = build_g_c(
        ClientOutcome::Found(public_dpop_client(&["refresh_token"])),
        refresh_repo,
        None,
    );
    let mut req = refresh_req(&raw);
    req.client_secret = None;
    let err = svc
        .exchange(tenant_id, req, &proof_for(KEY_A))
        .await
        .expect_err("a rotated token is refused");
    assert_refused_as_consumed(&err);
    assert_eq!(
        logs.invalidated.lock().unwrap().clone(),
        vec![(tenant_id, session_id)]
    );
    assert_eq!(
        logs.revoked_sessions.lock().unwrap().clone(),
        vec![session_id]
    );
    let metadata = only_replay_audit(&logs.audit)
        .metadata
        .expect("the audit row carries metadata");
    assert_eq!(metadata["response"], "revoked_session");
}

/// A public client identified by its `client_id` alone, presenting its own
/// bearer refresh token: the standard lane, and it revokes.
#[tokio::test]
async fn f4w101_a_public_clients_own_bearer_replay_revokes_the_session() {
    let raw = generate_refresh_token();
    let tenant_id = Uuid::new_v4();
    let session_id = Uuid::new_v4();
    let refresh_repo = MockRefreshRepo::new().with_rotated(t254_stored(&raw, session_id, true));

    let (svc, logs) = build_g_c(
        ClientOutcome::Found(public_registered(&["refresh_token"])),
        refresh_repo,
        None,
    );
    let mut req = refresh_req(&raw);
    req.client_secret = None;
    let err = svc
        .exchange(tenant_id, req, &no_cert())
        .await
        .expect_err("a rotated token is refused");
    assert_refused_as_consumed(&err);
    assert_eq!(
        logs.invalidated.lock().unwrap().clone(),
        vec![(tenant_id, session_id)]
    );
    assert_eq!(
        logs.revoked_sessions.lock().unwrap().clone(),
        vec![session_id]
    );
    let metadata = only_replay_audit(&logs.audit)
        .metadata
        .expect("the audit row carries metadata");
    assert_eq!(metadata["response"], "revoked_session");
    assert_eq!(metadata["token_client_id"], "client-1");
}

// ---------------------------------------------------------------------------
// F4-W1-07 (#824) — a live superseded row presented through another client
// ---------------------------------------------------------------------------
//
// The live-row branch refuses another client's presentation before it reaches
// the replay record. A row that carries `rotated_at` is a rotated token, so
// that presentation is now recorded like a not-found replay — marked, audited
// `refused_unverified_presenter` with `token_client_id` — and still revokes
// nothing. The answer is the one this branch has always given. A row never
// rotated is not a replay and is not recorded.

/// The ownership refusal this branch has always answered, unchanged.
fn assert_refused_as_not_this_clients(err: &axiam_oauth2::error::OAuth2Error, label: &str) {
    assert_eq!(err.error_code(), "invalid_grant", "{label}");
    assert_eq!(
        err.error_description(),
        "refresh token was not issued to this client",
        "{label}: the live-row ownership refusal keeps its description"
    );
}

/// A `fapi2` row superseded inside its grace, and a superseded row whose
/// client has left `fapi2`, each presented by another client: recorded,
/// nothing revoked, nothing accepted, the same answer as before.
#[tokio::test]
async fn f4w107_a_live_superseded_row_through_another_client_is_recorded_and_revokes_nothing() {
    for (label, client, ctx, secret) in [
        (
            "fapi2 in-window row",
            fapi2_refresh_client().0,
            fapi2_refresh_client().1,
            false,
        ),
        (
            "superseded row off fapi2",
            make_client(&["refresh_token"], &["api"]),
            no_cert(),
            true,
        ),
    ] {
        let raw = generate_refresh_token();
        let session_id = Uuid::new_v4();
        let mut stored = t254_stored(&raw, session_id, true);
        stored.client_id = "victim-client".into();
        let refresh_repo = MockRefreshRepo::new().with_get(stored);
        let created = refresh_repo.created.clone();

        let (svc, logs) = build_g_c(ClientOutcome::Found(client), refresh_repo, None);
        let mut req = refresh_req(&raw);
        if !secret {
            req.client_secret = None;
        }
        let err = svc
            .exchange(Uuid::new_v4(), req, &ctx)
            .await
            .expect_err("another client's token is never redeemed");
        assert_refused_as_not_this_clients(&err, label);
        assert!(
            created.lock().unwrap().is_empty(),
            "{label}: nothing is rotated"
        );
        assert_unverified_presenter(&logs, session_id, "victim-client", label);
    }
}

/// A live row that was never rotated, presented by another client, is not a
/// replay: the same refusal, and no marker and no audit row.
#[tokio::test]
async fn f4w107_a_never_rotated_row_through_another_client_is_not_recorded() {
    let raw = generate_refresh_token();
    let session_id = Uuid::new_v4();
    let mut stored = t254_stored(&raw, session_id, false);
    stored.client_id = "victim-client".into();
    let refresh_repo = MockRefreshRepo::new().with_get(stored);

    let (svc, logs) = build_g_c(
        ClientOutcome::Found(make_client(&["refresh_token"], &["api"])),
        refresh_repo,
        None,
    );
    let err = svc
        .exchange(Uuid::new_v4(), refresh_req(&raw), &no_cert())
        .await
        .expect_err("another client's token is never redeemed");
    assert_refused_as_not_this_clients(&err, "never rotated");
    assert!(logs.replays.lock().unwrap().is_empty());
    assert!(logs.audit.lock().unwrap().is_empty());
    assert!(logs.invalidated.lock().unwrap().is_empty());
    assert!(logs.revoked_sessions.lock().unwrap().is_empty());
}

// ---------------------------------------------------------------------------
// T-241 — the OIDC Core §5.5 claims request survives a refresh
// ---------------------------------------------------------------------------
//
// The claims a client names with the `claims` parameter are resolved at the
// authorization endpoint, filtered through `claims_request::RELEASABLE`, and
// carried on the code into `axiam_requested_claims`. Until R-1…R-8 the refresh
// grant minted a token without them: the client's first access token released
// what it asked for and its second, fifteen minutes later, did not — with no
// recovery short of a whole new authorization. The end user experiences that
// as the consent not having worked.
//
// Four of the five tests below are about carrying the list; the fifth is the
// one that matters most, and it is a negative. The refresh path must copy, and
// must never *widen*.

/// The list travels onto the refresh token the code exchange issues, so a
/// rotation has something to carry.
#[tokio::test]
async fn the_code_exchange_puts_the_claims_request_on_the_refresh_token() {
    let mut code = make_auth_code(&["openid", "profile"], Some(PKCE_CHALLENGE));
    code.requested_userinfo_claims = vec!["email".into(), "email_verified".into()];
    let refresh = MockRefreshRepo::new();
    let created = refresh.created.clone();

    let svc = build(
        ClientOutcome::Found(make_client(
            &["authorization_code", "refresh_token"],
            &["openid", "profile"],
        )),
        MockCodeRepo::ok(code),
        TenantOutcome::Found,
        refresh,
    );
    svc.exchange(
        Uuid::new_v4(),
        auth_code_req(Some(PKCE_VERIFIER)),
        &no_cert(),
    )
    .await
    .unwrap();

    let calls = created.lock().unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(
        calls[0].requested_userinfo_claims,
        vec!["email".to_owned(), "email_verified".to_owned()]
    );
}

/// The refreshed access token asserts the same claims the code-exchanged one
/// did — which is the whole point.
#[tokio::test]
async fn a_refreshed_access_token_carries_the_requested_claims() {
    let mut stored = make_refresh(Some(Uuid::new_v4()), "client-1", &["openid", "profile"]);
    stored.requested_userinfo_claims = vec!["email".into(), "name".into()];

    let svc = build(
        ClientOutcome::Found(make_client(&["refresh_token"], &["openid", "profile"])),
        dummy_code_repo(),
        TenantOutcome::Found,
        MockRefreshRepo::new().with_get(stored),
    );
    let resp = svc
        .exchange(Uuid::new_v4(), refresh_req("raw-token"), &no_cert())
        .await
        .unwrap();

    assert_eq!(
        decode_claims(&resp.access_token)["axiam_requested_claims"],
        serde_json::json!(["email", "name"])
    );
}

/// And the successor refresh token carries it too, so the *second* rotation
/// still has it. A one-hop carry would look right in every test that refreshes
/// once and fail the first client that refreshes twice.
#[tokio::test]
async fn rotation_copies_the_claims_request_onto_the_successor() {
    let mut stored = make_refresh(Some(Uuid::new_v4()), "client-1", &["openid"]);
    stored.requested_userinfo_claims = vec!["email".into()];

    let refresh = MockRefreshRepo::new().with_get(stored);
    let created = refresh.created.clone();
    let svc = build(
        ClientOutcome::Found(make_client(&["refresh_token"], &["openid"])),
        dummy_code_repo(),
        TenantOutcome::Found,
        refresh,
    );
    svc.exchange(Uuid::new_v4(), refresh_req("raw-token"), &no_cert())
        .await
        .unwrap();

    let calls = created.lock().unwrap();
    assert_eq!(calls.len(), 1, "rotation creates exactly one successor");
    assert_eq!(
        calls[0].requested_userinfo_claims,
        vec!["email".to_owned()],
        "the successor must name the same claims, or the second refresh loses \
         them and the defect returns one rotation later"
    );
}

/// **I4 twin.** A refresh token written before schema v61 decodes with an
/// empty list — that is what `option<array>` and `unwrap_or_default` mean — and
/// refreshing it mints a token with no `axiam_requested_claims` at all. Today's
/// behaviour, for every token in flight across the migration.
#[tokio::test]
async fn a_pre_migration_refresh_token_still_mints_todays_token() {
    let stored = make_refresh(Some(Uuid::new_v4()), "client-1", &["openid"]);
    assert!(
        stored.requested_userinfo_claims.is_empty(),
        "the pre-v61 decode is the empty vector"
    );

    let svc = build(
        ClientOutcome::Found(make_client(&["refresh_token"], &["openid"])),
        dummy_code_repo(),
        TenantOutcome::Found,
        MockRefreshRepo::new().with_get(stored),
    );
    let resp = svc
        .exchange(Uuid::new_v4(), refresh_req("raw-token"), &no_cert())
        .await
        .unwrap();

    let claims = decode_claims(&resp.access_token);
    assert!(
        claims.get("axiam_requested_claims").is_none(),
        "an empty list must leave the member absent, not present and empty — \
         a token that gained a member is not byte-identical to the one this \
         path minted before v61: {claims}"
    );
}

/// The negative, and the reason this item needed one.
///
/// The refresh path must not become a way to name a sensitive claim into
/// release. The row here is **hand-built**, naming `phone_number` and
/// `address` as though `claims_request::RELEASABLE` had been bypassed at the
/// authorization endpoint or the datastore edited directly — because that is
/// the only shape in which the question is interesting. The token is minted;
/// what it says releases nothing, because the release decision is UserInfo's
/// and UserInfo re-asks all four W7 gates on every call.
///
/// The assertion here is the one this layer can make: the refresh path
/// **copies**, it does not filter and it does not widen. The companion
/// assertion — that a token carrying these members still releases neither at
/// UserInfo — already exists as
/// `oauth2_userinfo_post_test::a_consent_gated_claim_is_not_released_by_requesting_it`,
/// which mints a token "assuming the authorization-endpoint filter had been
/// bypassed entirely" for exactly this reason. The refresh path produces that
/// same shape, so the property is pinned where it belongs — at the endpoint
/// that would leak — rather than duplicated here.
#[tokio::test]
async fn the_refresh_path_copies_a_claims_request_and_never_widens_it() {
    let mut stored = make_refresh(Some(Uuid::new_v4()), "client-1", &["openid"]);
    stored.requested_userinfo_claims = vec!["phone_number".into(), "address".into()];

    let refresh = MockRefreshRepo::new().with_get(stored);
    let created = refresh.created.clone();
    let svc = build(
        ClientOutcome::Found(make_client(&["refresh_token"], &["openid"])),
        dummy_code_repo(),
        TenantOutcome::Found,
        refresh,
    );
    let resp = svc
        .exchange(Uuid::new_v4(), refresh_req("raw-token"), &no_cert())
        .await
        .unwrap();

    // Copied verbatim: nothing added.
    assert_eq!(
        decode_claims(&resp.access_token)["axiam_requested_claims"],
        serde_json::json!(["phone_number", "address"])
    );
    assert_eq!(
        created.lock().unwrap()[0].requested_userinfo_claims,
        vec!["phone_number".to_owned(), "address".to_owned()]
    );
    // And no scope was granted on the strength of the request: the scopes on
    // the successor are the stored scopes, not the named claims. A refresh
    // that read the claims request as an authorization would show up here.
    assert_eq!(created.lock().unwrap()[0].scopes, vec!["openid".to_owned()]);
}

// ---------------------------------------------------------------------------
// X7.2 / D-9 — the authentication evidence travels on the refresh token
// ---------------------------------------------------------------------------
//
// The refreshed ID token used to read its `auth_time`/`acr`/`amr` from the
// session row the authorization code was issued under. `AuthService::refresh`
// deletes that row at every browser-session rotation, so after the first one
// the honour lane's refreshed token silently lost the claims (T23.1.2, F-1;
// OIDC Core §12.2 wants the original `auth_time`). These pin the replacement:
// the code's snapshot is written onto the refresh token at code exchange, is
// copied verbatim at rotation, and is what the refresh grant reads — with no
// session row anywhere in sight, which is what `MockSessionRepo::default()`
// is.

const D9_AUTH_TIME: i64 = 1_764_500_000;

fn d9_snapshot_instant() -> chrono::DateTime<Utc> {
    chrono::DateTime::<Utc>::from_timestamp(D9_AUTH_TIME, 0).unwrap()
}

fn d9_honour_client() -> Box<OAuth2Client> {
    let mut client = make_client(&["authorization_code", "refresh_token"], &["openid"]);
    client.authn_request_params = AuthnRequestParamsMode::Honour;
    client
}

/// A stored refresh token carrying the snapshot an MFA login would have left.
fn d9_stored_with_snapshot() -> RefreshToken {
    use axiam_core::models::session::Amr;
    let mut stored = make_refresh(Some(Uuid::new_v4()), "client-1", &["openid"]);
    // A session id that no repository in this file can resolve: the browser
    // session this grant came from has long since rotated away.
    stored.session_id = Some(Uuid::new_v4());
    stored.auth_time = Some(d9_snapshot_instant());
    stored.acr = Some("urn:axiam:acr:mfa".into());
    stored.amr = vec![Amr::Pwd, Amr::Otp, Amr::Mfa];
    stored
}

/// The write path: the refresh token is stamped from the **code's** snapshot.
/// The mock session repo holds nothing, so there is no live session it could
/// have been read from instead.
#[tokio::test]
async fn d9_the_code_exchange_snapshots_the_codes_evidence_onto_the_refresh_token() {
    use axiam_core::models::session::Amr;
    let mut code = make_auth_code(&["openid"], Some(PKCE_CHALLENGE));
    code.session_id = Some(Uuid::new_v4());
    code.auth_time = Some(d9_snapshot_instant());
    code.acr = Some("urn:axiam:acr:1fa".into());
    code.amr = vec![Amr::Pwd];

    let refresh = MockRefreshRepo::new();
    let created = refresh.created.clone();
    let svc = build(
        ClientOutcome::Found(d9_honour_client()),
        MockCodeRepo::ok(code),
        TenantOutcome::Found,
        refresh,
    );
    svc.exchange(
        Uuid::new_v4(),
        auth_code_req(Some(PKCE_VERIFIER)),
        &no_cert(),
    )
    .await
    .unwrap();

    let calls = created.lock().unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].auth_time, Some(d9_snapshot_instant()));
    assert_eq!(calls[0].acr.as_deref(), Some("urn:axiam:acr:1fa"));
    assert_eq!(calls[0].amr, vec![Amr::Pwd]);
}

/// The snapshot is recorded whatever the client's lane — emission is the gate,
/// exactly as it is for the code — so an operator who later flips a client to
/// `honour` does not find its existing grants without evidence.
#[tokio::test]
async fn d9_the_snapshot_is_stored_for_an_ignore_lane_client_too() {
    let mut code = make_auth_code(&["openid"], Some(PKCE_CHALLENGE));
    code.auth_time = Some(d9_snapshot_instant());
    code.amr = vec![axiam_core::models::session::Amr::Pwd];

    let refresh = MockRefreshRepo::new();
    let created = refresh.created.clone();
    let svc = build(
        ClientOutcome::Found(make_client(
            &["authorization_code", "refresh_token"],
            &["openid"],
        )),
        MockCodeRepo::ok(code),
        TenantOutcome::Found,
        refresh,
    );
    svc.exchange(
        Uuid::new_v4(),
        auth_code_req(Some(PKCE_VERIFIER)),
        &no_cert(),
    )
    .await
    .unwrap();
    assert_eq!(
        created.lock().unwrap()[0].auth_time,
        Some(d9_snapshot_instant())
    );
}

/// The read path: an honour-lane refresh carries the snapshot's `auth_time`,
/// `acr` and `amr` although no session row exists behind the grant.
#[tokio::test]
async fn d9_a_refreshed_honour_lane_id_token_carries_the_snapshot_with_no_session_row() {
    let svc = build(
        ClientOutcome::Found(d9_honour_client()),
        dummy_code_repo(),
        TenantOutcome::Found,
        MockRefreshRepo::new().with_get(d9_stored_with_snapshot()),
    );
    let resp = svc
        .exchange(Uuid::new_v4(), refresh_req("raw-token"), &no_cert())
        .await
        .unwrap();

    let claims = decode_claims(&resp.id_token.expect("an ID token"));
    assert_eq!(claims["auth_time"], serde_json::json!(D9_AUTH_TIME));
    assert_eq!(claims["acr"], serde_json::json!("urn:axiam:acr:mfa"));
    assert_eq!(claims["amr"], serde_json::json!(["pwd", "otp", "mfa"]));
}

/// Rotation copies the snapshot verbatim, across two refreshes: the successor
/// of the successor still attests the original authentication.
#[tokio::test]
async fn d9_rotation_copies_the_snapshot_onto_the_successor_across_two_refreshes() {
    let mut stored = d9_stored_with_snapshot();
    let mut last_claims = None;
    for hop in 1..=2 {
        let refresh = MockRefreshRepo::new().with_get(stored.clone());
        let created = refresh.created.clone();
        let svc = build(
            ClientOutcome::Found(d9_honour_client()),
            dummy_code_repo(),
            TenantOutcome::Found,
            refresh,
        );
        let resp = svc
            .exchange(Uuid::new_v4(), refresh_req("raw-token"), &no_cert())
            .await
            .unwrap();
        last_claims = Some(decode_claims(&resp.id_token.expect("an ID token")));

        let calls = created.lock().unwrap();
        assert_eq!(calls.len(), 1, "hop {hop}: rotation creates one successor");
        assert_eq!(calls[0].auth_time, stored.auth_time, "hop {hop}");
        assert_eq!(calls[0].acr, stored.acr, "hop {hop}");
        assert_eq!(calls[0].amr, stored.amr, "hop {hop}");

        // The successor is what the next refresh presents.
        stored.auth_time = calls[0].auth_time;
        stored.acr = calls[0].acr.clone();
        stored.amr = calls[0].amr.clone();
    }
    assert_eq!(
        last_claims.unwrap()["auth_time"],
        serde_json::json!(D9_AUTH_TIME),
        "the second refresh's ID token still carries the original auth_time"
    );
}

/// **I4 twin.** A client on the ignore lane gets the claim set it has always
/// got — no `auth_time`, `acr` or `amr` — although its refresh token now
/// carries the snapshot.
#[tokio::test]
async fn d9_an_ignore_lane_refresh_emits_no_evidence_though_the_snapshot_is_stored() {
    let svc = build(
        ClientOutcome::Found(make_client(&["refresh_token"], &["openid"])),
        dummy_code_repo(),
        TenantOutcome::Found,
        MockRefreshRepo::new().with_get(d9_stored_with_snapshot()),
    );
    let resp = svc
        .exchange(Uuid::new_v4(), refresh_req("raw-token"), &no_cert())
        .await
        .unwrap();
    let claims = decode_claims(&resp.id_token.expect("an ID token"));
    for absent in ["auth_time", "acr", "amr"] {
        assert!(claims.get(absent).is_none(), "{absent} in {claims}");
    }
}

/// A `fapi2` client gets no evidence claims, even if its row were forced onto
/// the honour lane and its refresh token carries a snapshot: the lane predicate
/// refuses it at the last place that could emit.
#[tokio::test]
async fn d9_a_fapi2_refresh_emits_no_evidence_even_with_a_snapshot_and_a_forced_honour_row() {
    let (mut client, ctx) = fapi2_refresh_client();
    client.scopes = vec!["openid".into()];
    client.authn_request_params = AuthnRequestParamsMode::Honour;
    let mut stored = d9_stored_with_snapshot();
    stored.token_hash = hash_refresh_token("raw-token");

    let svc = build(
        ClientOutcome::Found(client),
        dummy_code_repo(),
        TenantOutcome::Found,
        MockRefreshRepo::new().with_get(stored),
    );
    let resp = svc
        .exchange(Uuid::new_v4(), refresh_req("raw-token"), &ctx)
        .await
        .unwrap();
    let claims = decode_claims(&resp.id_token.expect("an ID token"));
    for absent in ["auth_time", "acr", "amr"] {
        assert!(claims.get(absent).is_none(), "{absent} in {claims}");
    }
}

/// A grant written before schema v68 carries no snapshot. It falls back to the
/// live-session lookup — today's behaviour — and that is no worse than before:
/// with the session present the evidence is the session's, and with it gone
/// there is none.
#[tokio::test]
async fn d9_a_pre_v68_grant_falls_back_to_the_live_session_and_then_to_nothing() {
    use axiam_core::models::session::{Amr, Session};

    let session_id = Uuid::new_v4();
    let authenticated_at = d9_snapshot_instant();
    let session = Session {
        id: session_id,
        tenant_id: Uuid::new_v4(),
        user_id: Uuid::new_v4(),
        token_hash: "t".into(),
        ip_address: None,
        user_agent: None,
        expires_at: Utc::now() + chrono::Duration::hours(1),
        created_at: Utc::now(),
        authenticated_at,
        amr: vec![Amr::Pwd],
        browser_token_hash: None,
        refresh_replay_at: None,
        refresh_replay_grace_accepted: 0,
        refresh_replay_refused: 0,
        lineage_id: Uuid::nil(),
        credential_version: None,
    };

    // The hand-built pre-migration row: the columns are simply absent.
    let mut stored = make_refresh(Some(Uuid::new_v4()), "client-1", &["openid"]);
    stored.session_id = Some(session_id);
    assert!(stored.auth_time.is_none() && stored.acr.is_none() && stored.amr.is_empty());

    let upgrade: UpgradeLog = Arc::new(Mutex::new(Vec::new()));
    let build_with = |session: Option<Session>, stored: RefreshToken| {
        TokenService::new(
            MockClientRepo(ClientOutcome::Found(d9_honour_client()), upgrade.clone()),
            MockSaRepo(SaOutcome::NotFound, upgrade.clone()),
            dummy_code_repo(),
            MockTenantRepo::new(TenantOutcome::Found),
            MockRefreshRepo::new().with_get(stored),
            MockUserRepo::default(),
            MockSessionRepo(
                session,
                Arc::new(Mutex::new(Vec::new())),
                Arc::new(Mutex::new(Vec::new())),
                false,
            ),
            MockAuditRepo::default(),
            test_config(),
            2_592_000,
            not_issued_here(),
        )
    };

    let resp = build_with(Some(session), stored.clone())
        .exchange(Uuid::new_v4(), refresh_req("raw-token"), &no_cert())
        .await
        .unwrap();
    let claims = decode_claims(&resp.id_token.expect("an ID token"));
    assert_eq!(claims["auth_time"], serde_json::json!(D9_AUTH_TIME));
    assert_eq!(claims["amr"], serde_json::json!(["pwd"]));
    assert_eq!(claims["acr"], serde_json::json!("urn:axiam:acr:1fa"));

    let resp = build_with(None, stored)
        .exchange(Uuid::new_v4(), refresh_req("raw-token"), &no_cert())
        .await
        .unwrap();
    let claims = decode_claims(&resp.id_token.expect("an ID token"));
    for absent in ["auth_time", "acr", "amr"] {
        assert!(claims.get(absent).is_none(), "{absent} in {claims}");
    }
}

// ---------------------------------------------------------------------------
// F4 P23W1-01 — a user-bound grant re-reads the account it acts for
// ---------------------------------------------------------------------------
//
// An administrator who locks or deactivates a user revokes no credential: the
// session refresh path and (since T23.1.3) `/oauth2/authorize` re-read the
// account instead. The OAuth2 refresh grant did not, and each rotation stamps
// a fresh `expires_at`, so a relying party holding a suspended user's refresh
// token kept minting access and ID tokens for as long as it kept refreshing.

/// Every account state the sign-in rule refuses, with the id the mock answers
/// it for.
const REFUSED_ACCOUNTS: [(&str, Uuid); 4] = [
    ("locked", LOCKED_USER),
    ("inactive", INACTIVE_USER),
    ("deleted", DELETED_USER),
    ("removed", REMOVED_USER),
];

#[tokio::test]
async fn p23w1_01_a_refresh_grant_for_an_account_that_may_no_longer_sign_in_mints_nothing() {
    for (label, user_id) in REFUSED_ACCOUNTS {
        let refresh =
            MockRefreshRepo::new().with_get(make_refresh(Some(user_id), "client-1", &["openid"]));
        let created = refresh.created.clone();
        let svc = build(
            ClientOutcome::Found(make_client(&["refresh_token"], &[])),
            dummy_code_repo(),
            TenantOutcome::Found,
            refresh,
        );
        let err = svc
            .exchange(Uuid::new_v4(), refresh_req("tok"), &no_cert())
            .await
            .expect_err(label);
        assert_eq!(err.error_code(), "invalid_grant", "{label}: {err}");
        assert!(
            created.lock().unwrap().is_empty(),
            "{label}: no successor refresh token may be written"
        );
    }
}

/// The other side of the line: an active account, a grant with no user behind
/// it at all, and a `PendingVerification` account long past its grace period
/// (F4 P23W1-03 — every federated account is pending for life, so the grace
/// period is a password sign-in rule and never a reason to end a grant) all
/// refresh exactly as before.
#[tokio::test]
async fn p23w1_01_a_refresh_grant_for_an_active_account_or_no_account_still_rotates() {
    for (case, user_id) in [
        ("an active account", Some(Uuid::new_v4())),
        ("no account", None),
        ("a lapsed pending account", Some(LAPSED_PENDING_USER)),
    ] {
        let refresh =
            MockRefreshRepo::new().with_get(make_refresh(user_id, "client-1", &["openid"]));
        let svc = build(
            ClientOutcome::Found(make_client(&["refresh_token"], &[])),
            dummy_code_repo(),
            TenantOutcome::Found,
            refresh,
        );
        let resp = svc
            .exchange(Uuid::new_v4(), refresh_req("tok"), &no_cert())
            .await
            .unwrap();
        assert!(resp.refresh_token.is_some(), "{case}");
    }
}

/// SA-06 (N7, SR16-1): a credential change revokes every refresh token of the
/// user, and that revocation can land between the rotation's read of the token
/// and its `create`. The successor, written after the change, must not
/// survive: the rotation re-reads the user after the write and refuses a
/// predecessor older than the last credential change, removing the successor.
/// The control: a predecessor written after the last credential change, and a
/// user with no change on record, rotate as before.
#[tokio::test]
async fn sr16_1_a_refresh_token_older_than_the_credential_change_leaves_no_successor() {
    let refresh = MockRefreshRepo::new().with_get(make_refresh(
        Some(CREDENTIAL_MOVED_USER),
        "client-1",
        &["openid"],
    ));
    let created = refresh.created.clone();
    let revoked_successors = Arc::new(Mutex::new(Vec::<String>::new()));
    let refresh = refresh.with_revocation_log(revoked_successors.clone());
    let svc = build(
        ClientOutcome::Found(make_client(&["refresh_token"], &[])),
        dummy_code_repo(),
        TenantOutcome::Found,
        refresh,
    );
    let err = svc
        .exchange(Uuid::new_v4(), refresh_req("tok"), &no_cert())
        .await
        .expect_err("a token older than the credential change must be refused");
    assert_eq!(err.error_code(), "invalid_grant", "{err}");
    let created = created.lock().unwrap();
    assert_eq!(
        created.len(),
        1,
        "the successor was written before the re-check"
    );
    assert_eq!(
        revoked_successors.lock().unwrap().as_slice(),
        [created[0].token_hash.clone()],
        "and the re-check removes exactly that successor"
    );
}

#[tokio::test]
async fn sr16_1_a_refresh_token_newer_than_the_credential_change_still_rotates() {
    for user in [CREDENTIAL_OLD_USER, Uuid::new_v4()] {
        let refresh =
            MockRefreshRepo::new().with_get(make_refresh(Some(user), "client-1", &["openid"]));
        let revoked_successors = Arc::new(Mutex::new(Vec::<String>::new()));
        let refresh = refresh.with_revocation_log(revoked_successors.clone());
        let svc = build(
            ClientOutcome::Found(make_client(&["refresh_token"], &[])),
            dummy_code_repo(),
            TenantOutcome::Found,
            refresh,
        );
        let resp = svc
            .exchange(Uuid::new_v4(), refresh_req("tok"), &no_cert())
            .await
            .unwrap();
        assert!(resp.refresh_token.is_some());
        assert!(revoked_successors.lock().unwrap().is_empty());
    }
}

/// QR17-3: the post-create re-check's two other outcomes. A user read that
/// fails after the successor was written answers a server error; a user who no
/// longer exists answers `invalid_grant`. Either way the successor is revoked
/// (the same single hash) and nothing is returned.
#[tokio::test]
async fn qr17_3_a_failed_or_empty_user_re_read_after_the_successor_revokes_it() {
    for (label, user, code) in [
        ("read error", READ_FAILS_AFTER_FIRST_USER, "server_error"),
        ("user removed", REMOVED_AFTER_FIRST_USER, "invalid_grant"),
    ] {
        let refresh =
            MockRefreshRepo::new().with_get(make_refresh(Some(user), "client-1", &["openid"]));
        let created = refresh.created.clone();
        let revoked_successors = Arc::new(Mutex::new(Vec::<String>::new()));
        let refresh = refresh.with_revocation_log(revoked_successors.clone());
        let svc = build(
            ClientOutcome::Found(make_client(&["refresh_token"], &[])),
            dummy_code_repo(),
            TenantOutcome::Found,
            refresh,
        );
        let err = svc
            .exchange(Uuid::new_v4(), refresh_req("tok"), &no_cert())
            .await
            .expect_err(label);
        assert_eq!(err.error_code(), code, "{label}: {err}");
        let created = created.lock().unwrap();
        assert_eq!(created.len(), 1, "{label}: the successor was written");
        assert_eq!(
            revoked_successors.lock().unwrap().as_slice(),
            [created[0].token_hash.clone()],
            "{label}: and exactly that successor is revoked"
        );
    }
}

/// SR17-1: a code issued before a credential change mints nothing after it.
/// The mock user's credential changed an hour after the code was written.
#[tokio::test]
async fn sr17_1_a_code_issued_before_a_credential_change_mints_nothing() {
    let mut code = make_auth_code(&["profile"], None);
    code.user_id = CREDENTIAL_MOVED_USER;
    let refresh = MockRefreshRepo::new();
    let created = refresh.created.clone();
    let svc = build(
        ClientOutcome::Found(make_client(
            &["authorization_code", "refresh_token"],
            &["profile"],
        )),
        MockCodeRepo::ok(code),
        TenantOutcome::Found,
        refresh,
    );
    let err = svc
        .exchange(Uuid::new_v4(), auth_code_req(None), &no_cert())
        .await
        .expect_err("a code older than the credential change must be refused");
    assert_eq!(err.error_code(), "invalid_grant", "{err}");
    assert!(
        created.lock().unwrap().is_empty(),
        "no refresh token may be written"
    );
}

/// The control: a code issued after the last credential change, and one for a
/// user with no change on record, are redeemed as before.
#[tokio::test]
async fn sr17_1_a_code_issued_after_the_credential_change_is_still_redeemed() {
    for user in [CREDENTIAL_OLD_USER, Uuid::new_v4()] {
        let mut code = make_auth_code(&["profile"], None);
        code.user_id = user;
        let refresh = MockRefreshRepo::new();
        let revoked = Arc::new(Mutex::new(Vec::<String>::new()));
        let refresh = refresh.with_revocation_log(revoked.clone());
        let svc = build(
            ClientOutcome::Found(make_client(
                &["authorization_code", "refresh_token"],
                &["profile"],
            )),
            MockCodeRepo::ok(code),
            TenantOutcome::Found,
            refresh,
        );
        let resp = svc
            .exchange(Uuid::new_v4(), auth_code_req(None), &no_cert())
            .await
            .unwrap();
        assert!(resp.refresh_token.is_some());
        assert!(revoked.lock().unwrap().is_empty());
    }
}

/// SR17-1, the race: the credential changes after the pre-check and before the
/// refresh token is written. The re-read after the write sees it, revokes the
/// token it just minted and answers `invalid_grant`; a read error there
/// revokes too and answers a server error.
#[tokio::test]
async fn sr17_1_a_credential_change_after_the_pre_check_revokes_the_minted_token() {
    for (label, user, expected) in [
        ("change", CREDENTIAL_RACES_USER, "invalid_grant"),
        ("read error", READ_FAILS_AFTER_FIRST_USER, "server_error"),
        ("user removed", REMOVED_AFTER_FIRST_USER, "invalid_grant"),
    ] {
        let mut code = make_auth_code(&["profile"], None);
        code.user_id = user;
        let refresh = MockRefreshRepo::new();
        let created = refresh.created.clone();
        let revoked = Arc::new(Mutex::new(Vec::<String>::new()));
        let refresh = refresh.with_revocation_log(revoked.clone());
        let svc = build(
            ClientOutcome::Found(make_client(
                &["authorization_code", "refresh_token"],
                &["profile"],
            )),
            MockCodeRepo::ok(code),
            TenantOutcome::Found,
            refresh,
        );
        let err = svc
            .exchange(Uuid::new_v4(), auth_code_req(None), &no_cert())
            .await
            .expect_err(label);
        assert_eq!(err.error_code(), expected, "{label}: {err}");
        let created = created.lock().unwrap();
        assert_eq!(created.len(), 1, "{label}: the token was written");
        assert_eq!(
            revoked.lock().unwrap().as_slice(),
            [created[0].token_hash.clone()],
            "{label}: and exactly that token is revoked"
        );
    }
}

/// The code is redeemed within a minute of issuance, but it can be issued to
/// an access token (the bearer and `axiam_access` path at `/oauth2/authorize`
/// does not re-read the account), and redeeming it is what turns a 15-minute
/// credential into a long-lived refresh token. Refused there too.
#[tokio::test]
async fn p23w1_01_a_code_for_an_account_that_may_no_longer_sign_in_mints_nothing() {
    for (label, user_id) in REFUSED_ACCOUNTS {
        let mut code = make_auth_code(&["profile"], None);
        code.user_id = user_id;
        let refresh = MockRefreshRepo::new();
        let created = refresh.created.clone();
        let svc = build(
            ClientOutcome::Found(make_client(
                &["authorization_code", "refresh_token"],
                &["profile"],
            )),
            MockCodeRepo::ok(code),
            TenantOutcome::Found,
            refresh,
        );
        let err = svc
            .exchange(Uuid::new_v4(), auth_code_req(None), &no_cert())
            .await
            .expect_err(label);
        assert_eq!(err.error_code(), "invalid_grant", "{label}: {err}");
        assert!(created.lock().unwrap().is_empty(), "{label}");
    }
}

/// F4 P23W1-03 — the code grant's twin of the pending row above.
#[tokio::test]
async fn p23w1_03_a_code_for_a_pending_account_past_its_grace_period_is_redeemed() {
    let mut code = make_auth_code(&["profile"], None);
    code.user_id = LAPSED_PENDING_USER;
    let svc = build(
        ClientOutcome::Found(make_client(&["authorization_code"], &["profile"])),
        MockCodeRepo::ok(code),
        TenantOutcome::Found,
        MockRefreshRepo::new(),
    );
    svc.exchange(Uuid::new_v4(), auth_code_req(None), &no_cert())
        .await
        .expect("a federated account is pending for life and must still be served");
}

// ---------------------------------------------------------------------------
// D-17 (T23.1.5) — the profile's client-authentication rule at revoke and
// introspect
// ---------------------------------------------------------------------------

/// A `fapi2` row whose method is a shared secret, with the context that
/// presents its correct credential in the channel the method names.
fn d17_revoke_req(method: axiam_core::models::oauth2_client::ClientAuthMethod) -> RevokeRequest {
    let mut req = revoke_req("t");
    if method == axiam_core::models::oauth2_client::ClientAuthMethod::ClientSecretBasic {
        // One authentication method per request (RFC 6749 §2.3): the secret
        // travels in the header and nowhere else.
        req.client_secret = None;
    }
    req
}

fn d17_introspect_req(
    method: axiam_core::models::oauth2_client::ClientAuthMethod,
) -> IntrospectRequest {
    let mut req = introspect_req("t");
    if method == axiam_core::models::oauth2_client::ClientAuthMethod::ClientSecretBasic {
        req.client_secret = None;
    }
    req
}

fn d17_tampered_fapi2_client(
    method: axiam_core::models::oauth2_client::ClientAuthMethod,
) -> (Box<OAuth2Client>, TokenRequestContext) {
    use axiam_core::models::oauth2_client::{ClientAuthMethod, ClientProfile};
    use base64::Engine as _;

    let mut client = make_client(&["refresh_token"], &[]);
    client.profile = ClientProfile::Fapi2;
    client.token_endpoint_auth_method = method;
    let ctx = if method == ClientAuthMethod::ClientSecretBasic {
        let blob = base64::engine::general_purpose::STANDARD.encode(format!("client-1:{SECRET}"));
        let credentials = axiam_oauth2::client_secret_basic::decode_credentials(&blob)
            .expect("a well-formed credential");
        no_cert().with_basic_credentials(Some(credentials))
    } else {
        no_cert()
    };
    (client, ctx)
}

#[tokio::test]
async fn d17_revoke_and_introspect_refuse_a_tampered_fapi2_row_after_it_authenticates() {
    use axiam_core::models::oauth2_client::ClientAuthMethod as M;
    for method in [M::ClientSecretPost, M::ClientSecretBasic] {
        let (client, ctx) = d17_tampered_fapi2_client(method);

        // A `Db` revoke mode: had the refusal not come first, an owned token
        // would reach `revoke` and the answer would be a server error.
        let mut refresh = MockRefreshRepo::new().with_get(make_refresh(None, "client-1", &[]));
        refresh.revoke = RevokeMode::Db;
        let svc = build(
            ClientOutcome::Found(client.clone()),
            dummy_code_repo(),
            TenantOutcome::Found,
            refresh,
        );
        let err = svc
            .revoke_token(client_tenant(), d17_revoke_req(method), &ctx)
            .await
            .expect_err("revoke must refuse the row");
        assert_eq!(
            err.error_code(),
            "invalid_client",
            "revoke/{}",
            method.as_str()
        );

        let svc = build(
            ClientOutcome::Found(client),
            dummy_code_repo(),
            TenantOutcome::Found,
            MockRefreshRepo::new(),
        );
        let err = svc
            .introspect_token(client_tenant(), d17_introspect_req(method), &ctx)
            .await
            .expect_err("introspect must refuse the row");
        assert_eq!(
            err.error_code(),
            "invalid_client",
            "introspect/{}",
            method.as_str()
        );
    }
}

/// RFC 7009 §2.2 ("an invalid token is a 200") and a strong `fapi2` client are
/// both untouched: the gate asks about the client, never the token, and a
/// strong method passes it.
#[tokio::test]
async fn d17_a_strong_fapi2_client_still_revokes_and_introspects() {
    let (client, ctx) = fapi2_refresh_client();

    // An unknown token: 200, as RFC 7009 §2.2 requires.
    let svc = build(
        ClientOutcome::Found(client.clone()),
        dummy_code_repo(),
        TenantOutcome::Found,
        MockRefreshRepo::new(),
    );
    assert!(
        svc.revoke_token(client_tenant(), revoke_req("not-a-token"), &ctx)
            .await
            .is_ok(),
        "an unknown token is still a success for a strong fapi2 client"
    );
    assert!(
        svc.introspect_token(client_tenant(), introspect_req("not-a-token"), &ctx)
            .await
            .is_ok(),
        "introspection still answers for a strong fapi2 client"
    );

    // An owned token still reaches `revoke`: with a failing repository the
    // answer is the server error, which proves the gate did not stand in front
    // of it.
    let mut refresh = MockRefreshRepo::new().with_get(make_refresh(None, "client-1", &[]));
    refresh.revoke = RevokeMode::Db;
    let svc = build(
        ClientOutcome::Found(client),
        dummy_code_repo(),
        TenantOutcome::Found,
        refresh,
    );
    let err = svc
        .revoke_token(client_tenant(), revoke_req("t"), &ctx)
        .await
        .expect_err("the failing repository's error must surface");
    assert_eq!(err.error_code(), "server_error");
}

/// The control: the same two weak methods on a **standard** row authenticate
/// and revoke exactly as before (I4).
#[tokio::test]
async fn d17_a_standard_row_with_a_shared_secret_method_is_unaffected() {
    use axiam_core::models::oauth2_client::{ClientAuthMethod as M, ClientProfile};
    for method in [M::ClientSecretPost, M::ClientSecretBasic] {
        let (mut client, ctx) = d17_tampered_fapi2_client(method);
        client.profile = ClientProfile::Standard;
        let svc = build(
            ClientOutcome::Found(client),
            dummy_code_repo(),
            TenantOutcome::Found,
            MockRefreshRepo::new(),
        );
        assert!(
            svc.revoke_token(client_tenant(), d17_revoke_req(method), &ctx)
                .await
                .is_ok(),
            "revoke/{}",
            method.as_str()
        );
        assert!(
            svc.introspect_token(client_tenant(), d17_introspect_req(method), &ctx)
                .await
                .is_ok(),
            "introspect/{}",
            method.as_str()
        );
    }
}

// ---------------------------------------------------------------------------
// #679 — every refusal of a credential check costs one verify
//
// A caller who presented a secret must pay one client-secret verify whether the
// client it named is unknown, is another tenant's, is registered for another
// method, or holds a different secret — otherwise the cheap refusals are an
// existence oracle by timing (SEC-086, R110W3-06). `verify_probe` counts the
// verifies the calling thread performed; every test here runs on its own
// current-thread runtime, so the count is its own.
// ---------------------------------------------------------------------------

use axiam_oauth2::token::verify_probe;

async fn verifies_of<
    F: std::future::Future<Output = Result<T, OAuth2Error>>,
    T: std::fmt::Debug,
>(
    call: F,
) -> (u32, OAuth2Error) {
    verify_probe::reset();
    let err = call.await.expect_err("the request must be refused");
    (verify_probe::count(), err)
}

fn basic_registered(grants: &[&str]) -> Box<OAuth2Client> {
    let mut client = make_client(grants, &[]);
    client.token_endpoint_auth_method =
        axiam_core::models::oauth2_client::ClientAuthMethod::ClientSecretBasic;
    client
}

fn public_registered(grants: &[&str]) -> Box<OAuth2Client> {
    let mut client = make_client(grants, &[]);
    client.token_endpoint_auth_method = axiam_core::models::oauth2_client::ClientAuthMethod::None;
    client
}

fn svc_for(client: ClientOutcome) -> Svc {
    build(
        client,
        dummy_code_repo(),
        TenantOutcome::Found,
        MockRefreshRepo::new(),
    )
}

fn grant_request(grant: &str) -> TokenRequest {
    match grant {
        "authorization_code" => auth_code_req(None),
        "refresh_token" => {
            let mut r = base_req("refresh_token");
            r.refresh_token = Some("some-refresh-token".into());
            r
        }
        other => base_req(other),
    }
}

/// The three grants that look the client up and answer `invalid_client` for a
/// miss: each is run through the same five scenarios.
const CLIENT_GRANTS: [&str; 3] = ["authorization_code", "client_credentials", "refresh_token"];

#[tokio::test]
async fn an_unknown_client_with_a_secret_costs_one_verify_on_every_grant() {
    for grant in CLIENT_GRANTS {
        let svc = svc_for(ClientOutcome::NotFound);
        let (n, err) =
            verifies_of(svc.exchange(client_tenant(), grant_request(grant), &no_cert())).await;
        assert_eq!(err.error_code(), "invalid_client", "{grant}");
        assert_eq!(n, 1, "{grant}: unknown client, secret presented");
    }
}

#[tokio::test]
async fn a_wrong_secret_costs_one_verify_on_every_grant() {
    for grant in CLIENT_GRANTS {
        let svc = svc_for(ClientOutcome::Found(make_client(&[grant], &[])));
        let mut req = grant_request(grant);
        req.client_secret = Some("not-the-secret".into());
        let (n, err) = verifies_of(svc.exchange(client_tenant(), req, &no_cert())).await;
        assert_eq!(err.error_code(), "invalid_client", "{grant}");
        assert_eq!(n, 1, "{grant}: wrong secret");
    }
}

#[tokio::test]
async fn a_basic_client_given_a_body_secret_and_no_header_costs_one_verify_on_every_grant() {
    for grant in CLIENT_GRANTS {
        let svc = svc_for(ClientOutcome::Found(basic_registered(&[grant])));
        let (n, err) =
            verifies_of(svc.exchange(client_tenant(), grant_request(grant), &no_cert())).await;
        assert_eq!(err.error_code(), "invalid_client", "{grant}");
        assert_eq!(n, 1, "{grant}: Basic-registered, body secret, no header");
    }
}

#[tokio::test]
async fn a_public_client_given_a_secret_costs_one_verify_on_every_grant() {
    for grant in ["authorization_code", "refresh_token"] {
        let svc = svc_for(ClientOutcome::Found(public_registered(&[grant])));
        let (n, err) =
            verifies_of(svc.exchange(client_tenant(), grant_request(grant), &no_cert())).await;
        assert_eq!(err.error_code(), "invalid_client", "{grant}");
        assert_eq!(n, 1, "{grant}: public client, secret presented");
    }
}

#[tokio::test]
async fn the_right_secret_costs_exactly_one_verify() {
    for grant in ["authorization_code", "client_credentials"] {
        let svc = svc_for(ClientOutcome::Found(make_client(&[grant], &["api"])));
        verify_probe::reset();
        let _ = svc
            .exchange(client_tenant(), grant_request(grant), &no_cert())
            .await;
        assert_eq!(
            verify_probe::count(),
            1,
            "{grant}: the real verify is the only one"
        );
    }
}

#[tokio::test]
async fn an_unknown_client_with_no_secret_costs_no_verify() {
    // Refused before the lookup on client_credentials; refused with the same
    // answer after it on the others. Nothing was presented, nothing is hashed.
    for grant in CLIENT_GRANTS {
        let svc = svc_for(ClientOutcome::NotFound);
        let mut req = grant_request(grant);
        req.client_secret = None;
        let (n, _) = verifies_of(svc.exchange(client_tenant(), req, &no_cert())).await;
        assert_eq!(n, 0, "{grant}: no secret presented");
    }
}

const SA_ID: &str = "sa_deadbeefdeadbeefdeadbeefdeadbeef";

#[tokio::test]
async fn a_service_account_refusal_costs_one_verify_whichever_arm_refuses() {
    let tenant = Uuid::new_v4();

    // unknown `sa_…` id
    let (svc, _) = build_sa(SaOutcome::NotFound);
    let (n, err) = verifies_of(svc.exchange(tenant, sa_req(SA_ID, "anything"), &no_cert())).await;
    assert_eq!(err.error_code(), "invalid_client");
    assert_eq!(n, 1, "unknown service account");

    // a row from another tenant — never compared against its own hash
    let other = make_service_account(
        Uuid::new_v4(),
        hash_client_secret("right"),
        UserStatus::Active,
    );
    let (svc, _) = build_sa(SaOutcome::Found(Box::new(other)));
    let (n, err) = verifies_of(svc.exchange(tenant, sa_req(SA_ID, "right"), &no_cert())).await;
    assert_eq!(err.error_code(), "invalid_client");
    assert_eq!(n, 1, "cross-tenant row");

    // the wrong secret
    let sa = make_service_account(tenant, hash_client_secret("right"), UserStatus::Active);
    let (svc, _) = build_sa(SaOutcome::Found(Box::new(sa)));
    let (n, err) = verifies_of(svc.exchange(tenant, sa_req(SA_ID, "wrong"), &no_cert())).await;
    assert_eq!(err.error_code(), "invalid_client");
    assert_eq!(n, 1, "wrong secret");
}

#[tokio::test]
async fn authenticate_client_costs_one_verify_whichever_arm_refuses() {
    // unknown client
    let svc = svc_for(ClientOutcome::NotFound);
    let (n, err) =
        verifies_of(svc.authenticate_client(client_tenant(), "client-1", Some(SECRET), &no_cert()))
            .await;
    assert_eq!(err.error_code(), "invalid_client");
    assert_eq!(n, 1, "unknown client");

    // a row from another tenant
    let svc = svc_for(ClientOutcome::Found(make_client(
        &["client_credentials"],
        &[],
    )));
    let (n, err) =
        verifies_of(svc.authenticate_client(Uuid::new_v4(), "client-1", Some(SECRET), &no_cert()))
            .await;
    assert_eq!(err.error_code(), "invalid_client");
    assert_eq!(n, 1, "cross-tenant row");

    // Basic-registered, body secret, no header
    let svc = svc_for(ClientOutcome::Found(basic_registered(&[
        "client_credentials",
    ])));
    let (n, err) =
        verifies_of(svc.authenticate_client(client_tenant(), "client-1", Some(SECRET), &no_cert()))
            .await;
    assert_eq!(err.error_code(), "invalid_client");
    assert_eq!(n, 1, "Basic-registered, body secret, no header");

    // the secret rode in the header, wrong
    let (client, _) = d17_tampered_fapi2_client(
        axiam_core::models::oauth2_client::ClientAuthMethod::ClientSecretBasic,
    );
    let blob = {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode("client-1:wrong")
    };
    let creds = axiam_oauth2::client_secret_basic::decode_credentials(&blob).unwrap();
    let svc = svc_for(ClientOutcome::Found(client));
    let ctx = no_cert().with_basic_credentials(Some(creds));
    let (n, _) =
        verifies_of(svc.authenticate_client(client_tenant(), "client-1", None, &ctx)).await;
    assert_eq!(n, 1, "wrong secret in the Basic header");

    // an unknown client, nothing presented
    let svc = svc_for(ClientOutcome::NotFound);
    let (n, _) =
        verifies_of(svc.authenticate_client(client_tenant(), "client-1", None, &no_cert())).await;
    assert_eq!(n, 0, "nothing presented, nothing hashed");
}

// --- CIBA's token path ----------------------------------------------------

/// `exchange_ciba` reaches its request store only after the client has
/// authenticated, so every method is a tripwire: a refusal that got that far
/// would panic.
struct NeverReached;

impl axiam_core::repository::CibaRequestRepository for NeverReached {
    async fn create(
        &self,
        _: axiam_core::models::ciba::CreateCibaRequest,
    ) -> AxiamResult<axiam_core::models::ciba::CibaRequest> {
        unreachable!()
    }
    async fn get_by_hash(
        &self,
        _: Uuid,
        _: &str,
    ) -> AxiamResult<Option<axiam_core::models::ciba::CibaRequest>> {
        unreachable!()
    }
    async fn get_by_id(
        &self,
        _: Uuid,
        _: Uuid,
    ) -> AxiamResult<Option<axiam_core::models::ciba::CibaRequest>> {
        unreachable!()
    }
    async fn list_pending_for_user(
        &self,
        _: Uuid,
        _: Uuid,
        _: u32,
    ) -> AxiamResult<Vec<axiam_core::models::ciba::CibaRequest>> {
        unreachable!()
    }
    async fn count_pending_for_user(&self, _: Uuid, _: Uuid, _: Option<&str>) -> AxiamResult<u64> {
        unreachable!()
    }
    async fn approve(
        &self,
        _: Uuid,
        _: Uuid,
        _: u64,
        _: Uuid,
        _: axiam_core::models::ciba::CibaApprovalEvidence,
    ) -> AxiamResult<bool> {
        unreachable!()
    }
    async fn deny(&self, _: Uuid, _: Uuid, _: u64, _: Uuid) -> AxiamResult<bool> {
        unreachable!()
    }
    async fn mark_expired(&self, _: Uuid, _: Uuid, _: u64) -> AxiamResult<bool> {
        unreachable!()
    }
    async fn record_poll(
        &self,
        _: Uuid,
        _: Uuid,
        _: Option<chrono::DateTime<Utc>>,
        _: chrono::DateTime<Utc>,
        _: u64,
    ) -> AxiamResult<bool> {
        unreachable!()
    }
    async fn redeem(
        &self,
        _: Uuid,
        _: &str,
        _: &str,
    ) -> AxiamResult<Option<axiam_core::models::ciba::CibaRequest>> {
        unreachable!()
    }
    async fn ping_credentials(
        &self,
        _: Uuid,
        _: Uuid,
    ) -> AxiamResult<Option<axiam_core::models::ciba::CibaPingCredentials>> {
        unreachable!()
    }
    async fn sweep_expired(
        &self,
        _: chrono::DateTime<Utc>,
        _: chrono::Duration,
    ) -> AxiamResult<u64> {
        unreachable!()
    }
    async fn delete_all_for_client(&self, _: Uuid, _: &str) -> AxiamResult<u64> {
        unreachable!()
    }
}

#[tokio::test]
async fn the_ciba_token_path_costs_one_verify_whichever_arm_refuses() {
    let ciba_req = || {
        let mut r = base_req(axiam_core::models::ciba::CIBA_GRANT_TYPE);
        r.auth_req_id = Some("an-auth-req-id".into());
        r
    };

    // unknown client
    let svc = svc_for(ClientOutcome::NotFound);
    let (n, err) =
        verifies_of(svc.exchange_ciba(client_tenant(), ciba_req(), &no_cert(), &NeverReached))
            .await;
    assert_eq!(err.error_code(), "invalid_client");
    assert_eq!(n, 1, "unknown client");

    // a row from another tenant
    let svc = svc_for(ClientOutcome::Found(make_client(
        &[axiam_core::models::ciba::CIBA_GRANT_TYPE],
        &[],
    )));
    let (n, err) =
        verifies_of(svc.exchange_ciba(Uuid::new_v4(), ciba_req(), &no_cert(), &NeverReached)).await;
    assert_eq!(err.error_code(), "invalid_client");
    assert_eq!(n, 1, "cross-tenant row");

    // a wrong secret
    let svc = svc_for(ClientOutcome::Found(make_client(
        &[axiam_core::models::ciba::CIBA_GRANT_TYPE],
        &[],
    )));
    let mut req = ciba_req();
    req.client_secret = Some("wrong".into());
    let (n, _) =
        verifies_of(svc.exchange_ciba(client_tenant(), req, &no_cert(), &NeverReached)).await;
    assert_eq!(n, 1, "wrong secret");
}

// ---------------------------------------------------------------------------
// #681 (ii), RFC 9449 §5 — a public DPoP-bound client's refresh tokens are
// bound to its key
// ---------------------------------------------------------------------------

fn public_dpop_client(grants: &[&str]) -> Box<OAuth2Client> {
    let mut client = public_registered(grants);
    client.scopes = vec!["openid".into()];
    client.client_secret_hash = String::new();
    client.dpop_bound_access_tokens = true;
    client
}

fn bound_refresh(jkt: Option<&str>) -> RefreshToken {
    let mut stored = make_refresh(Some(Uuid::new_v4()), "client-1", &["openid"]);
    stored.dpop_jkt = jkt.map(str::to_owned);
    stored
}

fn public_refresh_req() -> TokenRequest {
    let mut req = refresh_req("tok");
    req.client_secret = None;
    req
}

/// The code grant binds a public DPoP-bound client's refresh token to the key
/// its token request proved; a confidential DPoP-bound client's stays unbound.
#[tokio::test]
async fn r681_the_code_grant_binds_only_a_public_dpop_clients_refresh_token() {
    let refresh = MockRefreshRepo::new();
    let created = refresh.created.clone();
    let svc = build(
        ClientOutcome::Found(public_dpop_client(&["authorization_code", "refresh_token"])),
        MockCodeRepo::ok(make_auth_code(&["openid"], Some(PKCE_CHALLENGE))),
        TenantOutcome::Found,
        refresh,
    );
    let mut req = auth_code_req(Some(PKCE_VERIFIER));
    req.client_secret = None;
    svc.exchange(Uuid::new_v4(), req, &proof_for(KEY_A))
        .await
        .expect("the public client's code redeems");
    assert_eq!(created.lock().unwrap()[0].dpop_jkt.as_deref(), Some(KEY_A));

    let refresh = MockRefreshRepo::new();
    let created = refresh.created.clone();
    let mut confidential = make_client(&["authorization_code", "refresh_token"], &["openid"]);
    confidential.dpop_bound_access_tokens = true;
    let svc = build(
        ClientOutcome::Found(confidential),
        MockCodeRepo::ok(make_auth_code(&["openid"], Some(PKCE_CHALLENGE))),
        TenantOutcome::Found,
        refresh,
    );
    svc.exchange(
        Uuid::new_v4(),
        auth_code_req(Some(PKCE_VERIFIER)),
        &proof_for(KEY_A),
    )
    .await
    .expect("the confidential client's code redeems");
    assert_eq!(created.lock().unwrap()[0].dpop_jkt, None);
}

/// A public DPoP-bound client's refresh: another key, or a token bound to no
/// key, is `invalid_grant` and writes no successor; the bound key is admitted
/// and the successor is bound to it.
#[tokio::test]
async fn r681_a_public_dpop_clients_refresh_needs_the_bound_key() {
    for (bound, proof) in [(Some(KEY_A), KEY_B), (None, KEY_A)] {
        let refresh = MockRefreshRepo::new().with_get(bound_refresh(bound));
        let created = refresh.created.clone();
        let svc = build(
            ClientOutcome::Found(public_dpop_client(&["refresh_token"])),
            dummy_code_repo(),
            TenantOutcome::Found,
            refresh,
        );
        let err = svc
            .exchange(Uuid::new_v4(), public_refresh_req(), &proof_for(proof))
            .await
            .unwrap_err();
        assert_eq!(err.error_code(), "invalid_grant", "bound {bound:?}");
        assert!(created.lock().unwrap().is_empty(), "a refusal rotated");
    }

    let refresh = MockRefreshRepo::new().with_get(bound_refresh(Some(KEY_A)));
    let created = refresh.created.clone();
    let svc = build(
        ClientOutcome::Found(public_dpop_client(&["refresh_token"])),
        dummy_code_repo(),
        TenantOutcome::Found,
        refresh,
    );
    let resp = svc
        .exchange(Uuid::new_v4(), public_refresh_req(), &proof_for(KEY_A))
        .await
        .expect("the bound key refreshes");
    assert_eq!(resp.token_type, "DPoP");
    assert_eq!(created.lock().unwrap()[0].dpop_jkt.as_deref(), Some(KEY_A));
}

/// A confidential DPoP-bound client's refresh is unchanged: an unbound token
/// refreshes under whatever key the request proves, and stays unbound.
#[tokio::test]
async fn r681_a_confidential_clients_refresh_is_unchanged() {
    let refresh = MockRefreshRepo::new().with_get(bound_refresh(None));
    let created = refresh.created.clone();
    let mut client = make_client(&["refresh_token"], &["openid"]);
    client.dpop_bound_access_tokens = true;
    let svc = build(
        ClientOutcome::Found(client),
        dummy_code_repo(),
        TenantOutcome::Found,
        refresh,
    );
    let resp = svc
        .exchange(Uuid::new_v4(), refresh_req("tok"), &proof_for(KEY_B))
        .await
        .expect("a confidential client's refresh needs no bound key");
    assert_eq!(resp.token_type, "DPoP");
    assert_eq!(created.lock().unwrap()[0].dpop_jkt, None);
}

// ---------------------------------------------------------------------------
// One round trip for the client, its tenant and the token's account
// (OAuth2ClientRepository::get_by_client_id_with_context)
// ---------------------------------------------------------------------------

fn prefetching(tenant: TenantOutcome, user: UserPrefetch) {
    PREFETCH.with(|p| *p.borrow_mut() = Some(Prefetch { tenant, user }));
    PREFETCH_CALLS.with(|c| c.set(0));
}

fn prefetch_calls() -> usize {
    PREFETCH_CALLS.with(std::cell::Cell::get)
}

/// The client-credentials grant reads the tenant in the client lookup's round
/// trip and never reads it again: one database round trip before minting.
#[tokio::test]
async fn client_credentials_reads_the_tenant_with_the_client() {
    prefetching(TenantOutcome::Found, UserPrefetch::NotFound);
    let (svc, tenant_reads) = build_counting_tenant_reads(
        ClientOutcome::Found(make_client(&["client_credentials"], &["api"])),
        TenantOutcome::Found,
    );
    svc.exchange(client_tenant(), base_req("client_credentials"), &no_cert())
        .await
        .unwrap();
    assert_eq!(prefetch_calls(), 1);
    assert_eq!(
        tenant_reads.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "the tenant came with the client"
    );
}

/// The prefetched tenant answers exactly as the tenant read did: a tombstoned
/// tenant is `invalid_client`, a datastore fault `server_error` — and a wrong
/// secret is refused for the secret, before the tenant is consulted.
#[tokio::test]
async fn a_prefetched_tenant_answers_as_the_read_did() {
    for (tenant, expected) in [
        (TenantOutcome::NotFound, "invalid_client"),
        (TenantOutcome::Db, "server_error"),
    ] {
        prefetching(tenant, UserPrefetch::NotFound);
        let (svc, tenant_reads) = build_counting_tenant_reads(
            ClientOutcome::Found(make_client(&["client_credentials"], &["api"])),
            TenantOutcome::Found,
        );
        assert_eq!(
            svc.exchange(client_tenant(), base_req("client_credentials"), &no_cert())
                .await
                .unwrap_err()
                .error_code(),
            expected
        );
        assert_eq!(tenant_reads.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    prefetching(TenantOutcome::NotFound, UserPrefetch::NotFound);
    let (svc, _) = build_counting_tenant_reads(
        ClientOutcome::Found(make_client(&["client_credentials"], &["api"])),
        TenantOutcome::Found,
    );
    let mut req = base_req("client_credentials");
    req.client_secret = Some("not-the-secret".into());
    assert_eq!(
        svc.exchange(client_tenant(), req, &no_cert())
            .await
            .unwrap_err()
            .error_code(),
        "invalid_client"
    );
}

/// Introspection reads the token's account with the client and decides on that
/// read: the prefetching double answers "no such account" where the user
/// repository would answer an active one, and the token is reported inactive.
#[tokio::test]
async fn introspection_decides_on_the_account_read_with_the_client() {
    let tenant_id = client_tenant();
    // A first-party sign-in token names its session by `jti`; the session is
    // live, so only the account decides (SA-41).
    let sid = Uuid::new_v4();
    let token = issue_access_token(
        sa41_user(),
        tenant_id,
        Uuid::new_v4(),
        &["profile".to_string()],
        &test_config(),
        sid.to_string(),
        AUD_USER,
    )
    .unwrap();
    let live = || Some(sa41_session(sid, chrono::Duration::hours(1)));

    // Without prefetching: the user repository's active account.
    PREFETCH.with(|p| *p.borrow_mut() = None);
    let (svc, _) = build_counting_tenant_reads_with_session(
        ClientOutcome::Found(make_client(&["refresh_token"], &[])),
        TenantOutcome::Found,
        live(),
    );
    assert!(
        svc.introspect_token(tenant_id, introspect_req(&token), &no_cert())
            .await
            .unwrap()
            .active
    );

    // With it: the account read alongside the client, and no tenant read.
    prefetching(TenantOutcome::Found, UserPrefetch::NotFound);
    let (svc, tenant_reads) = build_counting_tenant_reads_with_session(
        ClientOutcome::Found(make_client(&["refresh_token"], &[])),
        TenantOutcome::Found,
        live(),
    );
    assert!(
        !svc.introspect_token(tenant_id, introspect_req(&token), &no_cert())
            .await
            .unwrap()
            .active
    );
    assert_eq!(prefetch_calls(), 1);
    assert_eq!(tenant_reads.load(std::sync::atomic::Ordering::SeqCst), 0);

    // A failed account read is a server error, as it was.
    prefetching(TenantOutcome::Found, UserPrefetch::Db);
    let (svc, _) = build_counting_tenant_reads_with_session(
        ClientOutcome::Found(make_client(&["refresh_token"], &[])),
        TenantOutcome::Found,
        live(),
    );
    assert_eq!(
        svc.introspect_token(tenant_id, introspect_req(&token), &no_cert())
            .await
            .unwrap_err()
            .error_code(),
        "server_error"
    );
}

/// A refused client learns nothing about the token's account, whatever was
/// read alongside it: the answer is the credential's refusal.
#[tokio::test]
async fn a_refused_client_is_told_only_about_its_credential() {
    let tenant_id = client_tenant();
    let token = issue_access_token(
        Uuid::new_v4(),
        tenant_id,
        Uuid::new_v4(),
        &[],
        &test_config(),
        Uuid::new_v4().to_string(),
        AUD_USER,
    )
    .unwrap();
    prefetching(TenantOutcome::Found, UserPrefetch::Db);
    let (svc, _) = build_counting_tenant_reads(
        ClientOutcome::Found(make_client(&["refresh_token"], &[])),
        TenantOutcome::Found,
    );
    let mut req = introspect_req(&token);
    req.client_secret = Some("not-the-secret".into());
    assert_eq!(
        svc.introspect_token(tenant_id, req, &no_cert())
            .await
            .unwrap_err()
            .error_code(),
        "invalid_client"
    );
}

// ---------------------------------------------------------------------------
// SA-41 — PKCE downgrade, and introspection of a token whose session is gone
// ---------------------------------------------------------------------------

/// RFC 9700 §2.1.1 — a `code_verifier` presented for a code that carries no
/// stored challenge is refused, not silently ignored (PKCE downgrade).
#[tokio::test]
async fn sa41_a_verifier_for_a_code_with_no_stored_challenge_is_refused() {
    let svc = build(
        ClientOutcome::Found(make_client(&["authorization_code"], &["profile"])),
        MockCodeRepo::ok(make_auth_code(&["profile"], None)),
        TenantOutcome::Found,
        MockRefreshRepo::new(),
    );
    let verifier = "a-verifier-padded-to-at-least-forty-three-characters";
    assert_eq!(
        svc.exchange(Uuid::new_v4(), auth_code_req(Some(verifier)), &no_cert())
            .await
            .expect_err("a verifier with no stored challenge must be refused")
            .error_code(),
        "invalid_grant"
    );
}

/// The user [`sa41_session`] belongs to.
fn sa41_user() -> Uuid {
    Uuid::from_u128(0x41)
}

fn sa41_session(id: Uuid, expires_in: chrono::Duration) -> axiam_core::models::session::Session {
    axiam_core::models::session::Session {
        id,
        tenant_id: client_tenant(),
        user_id: sa41_user(),
        token_hash: "t".into(),
        ip_address: None,
        user_agent: None,
        expires_at: Utc::now() + expires_in,
        created_at: Utc::now(),
        authenticated_at: Utc::now(),
        amr: vec![],
        browser_token_hash: None,
        refresh_replay_at: None,
        refresh_replay_grace_accepted: 0,
        refresh_replay_refused: 0,
        lineage_id: Uuid::nil(),
        credential_version: None,
    }
}

/// Introspection reports `active: false` for a token whose `sid` session is
/// gone or expired, and `active: true` while it is live.
#[tokio::test]
async fn sa41_introspection_reports_a_token_of_a_dead_session_inactive() {
    let tenant_id = client_tenant();
    let cfg = test_config();
    let sid = Uuid::new_v4();
    let token = axiam_auth::token::AccessTokenSpec::user(
        sa41_user(),
        tenant_id,
        Uuid::new_v4(),
        Uuid::new_v4().to_string(),
    )
    .session(Some(sid))
    .issue(&cfg)
    .unwrap();

    let upgrade: UpgradeLog = Arc::new(Mutex::new(Vec::new()));
    for (session, active, what) in [
        (
            Some(sa41_session(sid, chrono::Duration::hours(1))),
            true,
            "live",
        ),
        (None, false, "logged out"),
        // H-041: live, but not the token's subject's.
        (
            Some(axiam_core::models::session::Session {
                user_id: Uuid::new_v4(),
                ..sa41_session(sid, chrono::Duration::hours(1))
            }),
            false,
            "another user's",
        ),
        (
            Some(sa41_session(sid, chrono::Duration::seconds(-5))),
            false,
            "expired",
        ),
    ] {
        let svc = TokenService::new(
            MockClientRepo(
                ClientOutcome::Found(make_client(&["refresh_token"], &[])),
                upgrade.clone(),
            ),
            MockSaRepo(SaOutcome::NotFound, upgrade.clone()),
            dummy_code_repo(),
            MockTenantRepo::new(TenantOutcome::Found),
            MockRefreshRepo::new(),
            MockUserRepo::default(),
            MockSessionRepo(
                session,
                Arc::new(Mutex::new(Vec::new())),
                Arc::new(Mutex::new(Vec::new())),
                false,
            ),
            MockAuditRepo::default(),
            test_config(),
            2_592_000,
            not_issued_here(),
        );
        let resp = svc
            .introspect_token(tenant_id, introspect_req(&token), &no_cert())
            .await
            .unwrap();
        assert_eq!(resp.active, active, "session {what}");
        if !active {
            assert!(resp.sub.is_none() && resp.scope.is_none() && resp.exp.is_none());
        }
    }
}

/// QR1-1: introspection reads the session by the REST extractor's rule (`sid`,
/// else `jti`, unless the token comes from a session-less grant).
///
/// A first-party sign-in token (password, OPAQUE, TOTP, WebAuthn, directory)
/// stores its session id in `jti` and has NO `sid`. It must introspect inactive
/// once its session row is gone, and active while it is live. Client
/// credentials, service-account and device-grant tokens name no session and
/// stay active whatever the session store holds.
#[tokio::test]
async fn qr1_1_introspection_reads_a_sign_in_tokens_session_from_jti() {
    let tenant_id = client_tenant();
    let cfg = test_config();
    let session_id = Uuid::new_v4();
    let org_id = Uuid::new_v4();

    // The shape `AuthService::create_session_and_tokens` mints: `jti` is the
    // session id, no `sid`, no `client_id`.
    let sign_in = axiam_auth::token::AccessTokenSpec::user(
        sa41_user(),
        tenant_id,
        org_id,
        session_id.to_string(),
    )
    .issue(&cfg)
    .unwrap();
    let client_credentials =
        axiam_auth::token::AccessTokenSpec::oauth2_client("client-1", tenant_id, org_id)
            .issue(&cfg)
            .unwrap();
    let service_account = axiam_auth::token::AccessTokenSpec::service_account(
        Uuid::new_v4(),
        tenant_id,
        org_id,
        Uuid::new_v4().to_string(),
    )
    .issue(&cfg)
    .unwrap();
    // A user token of a grant that names no session (device grant): a fresh
    // `jti` and a `client_id`, no `sid`.
    let device_grant = axiam_auth::token::AccessTokenSpec::user(
        Uuid::new_v4(),
        tenant_id,
        org_id,
        Uuid::new_v4().to_string(),
    )
    .client_id(Some("client-1"))
    .issue(&cfg)
    .unwrap();

    let upgrade: UpgradeLog = Arc::new(Mutex::new(Vec::new()));
    // (stored session, token, expected `active`, what)
    let cases: Vec<(Option<_>, &String, bool, &str)> = vec![
        (
            Some(sa41_session(session_id, chrono::Duration::hours(1))),
            &sign_in,
            true,
            "sign-in token, live session",
        ),
        (None, &sign_in, false, "sign-in token, session deleted"),
        (
            Some(sa41_session(session_id, chrono::Duration::seconds(-5))),
            &sign_in,
            false,
            "sign-in token, session expired",
        ),
        (None, &client_credentials, true, "client credentials"),
        (None, &service_account, true, "service account"),
        (None, &device_grant, true, "grant that names no session"),
    ];
    for (session, token, active, what) in cases {
        let svc = TokenService::new(
            MockClientRepo(
                ClientOutcome::Found(make_client(&["refresh_token"], &[])),
                upgrade.clone(),
            ),
            // H-026: the account behind the token is live.
            MockSaRepo(
                SaOutcome::Found(Box::new(make_service_account(
                    tenant_id,
                    String::new(),
                    UserStatus::Active,
                ))),
                upgrade.clone(),
            ),
            dummy_code_repo(),
            MockTenantRepo::new(TenantOutcome::Found),
            MockRefreshRepo::new(),
            MockUserRepo::default(),
            MockSessionRepo(
                session,
                Arc::new(Mutex::new(Vec::new())),
                Arc::new(Mutex::new(Vec::new())),
                false,
            ),
            MockAuditRepo::default(),
            test_config(),
            2_592_000,
            not_issued_here(),
        );
        let resp = svc
            .introspect_token(tenant_id, introspect_req(token), &no_cert())
            .await
            .unwrap();
        assert_eq!(resp.active, active, "{what}");
    }
}

// ---------------------------------------------------------------------------
// TA-19 (F-07) — a self-registered client refreshes only under a live consent
// ---------------------------------------------------------------------------

fn dcr_client(grant_types: &[&str]) -> ClientOutcome {
    ClientOutcome::Found(external(
        make_client(grant_types, &["openid"]),
        axiam_core::models::oauth2_client::ManagedBy::Dcr,
    ))
}

/// A withdrawal that lands while a code or a refresh token is being redeemed:
/// the consent stood before the mint and is gone, replaced or unreadable after
/// the refresh token was written. Each refuses and revokes what was written.
#[tokio::test]
async fn f07_a_withdrawal_during_the_mint_revokes_the_new_refresh_token() {
    let (given, given_again) = (Uuid::new_v4(), Uuid::new_v4());
    for grant in ["authorization_code", "refresh_token"] {
        for (after, expected) in [
            (Some(vec![]), Err("invalid_grant")),
            (Some(vec![given_again]), Err("invalid_grant")),
            (None, Err("server_error")),
            (Some(vec![given_again, given]), Ok(())),
        ] {
            let case = format!("{grant}, then {after:?}");
            let req = match grant {
                "refresh_token" => refresh_req("tok"),
                _ => auth_code_req(None),
            };
            let revoked = Arc::new(Mutex::new(Vec::new()));
            let repo = MockRefreshRepo::new()
                .with_get(make_refresh(Some(Uuid::new_v4()), "client-1", &["openid"]))
                .with_revocation_log(revoked.clone());
            let created = repo.created.clone();
            let svc = build(
                dcr_client(&["authorization_code", "refresh_token"]),
                MockCodeRepo::ok(make_auth_code(&["openid"], None)),
                TenantOutcome::Found,
                repo,
            )
            .with_scope_policy(Arc::new(FakeScopePolicy::new(Some(&["openid"]))))
            .with_client_consents(FakeConsents::reads([Some(vec![given]), after]));
            let answer = svc.exchange(Uuid::new_v4(), req, &no_cert()).await;
            assert_eq!(
                answer.as_ref().map(|_| ()).map_err(|e| e.error_code()),
                expected,
                "{case}"
            );
            let minted = created.lock().unwrap()[0].token_hash.clone();
            assert_eq!(
                revoked.lock().unwrap().contains(&minted),
                expected.is_err(),
                "{case}"
            );
        }
    }
}

/// Without a consent nothing is minted. The refresh token presented is revoked,
/// so that a later consent does not bring it back; an unreadable record leaves
/// it for a retry.
#[tokio::test]
async fn f07_a_refresh_without_a_consent_mints_nothing() {
    for (read, expected) in [(Some(vec![]), "invalid_grant"), (None, "server_error")] {
        let revoked = Arc::new(Mutex::new(Vec::new()));
        let repo = MockRefreshRepo::new()
            .with_get(make_refresh(Some(Uuid::new_v4()), "client-1", &["openid"]))
            .with_revocation_log(revoked.clone());
        let created = repo.created.clone();
        let svc = build(
            dcr_client(&["refresh_token"]),
            dummy_code_repo(),
            TenantOutcome::Found,
            repo,
        )
        .with_scope_policy(Arc::new(FakeScopePolicy::new(Some(&["openid"]))))
        .with_client_consents(FakeConsents::reads([read]));
        let err = svc
            .exchange(Uuid::new_v4(), refresh_req("tok"), &no_cert())
            .await
            .unwrap_err();
        assert_eq!(err.error_code(), expected);
        assert!(created.lock().unwrap().is_empty());
        assert_eq!(
            revoked.lock().unwrap().len(),
            usize::from(expected == "invalid_grant")
        );
    }
}

/// A grant approved with a device code or a CIBA request has no consent record
/// and needs none, and its successor says the same.
#[tokio::test]
async fn f07_a_grant_approved_singly_refreshes_without_a_consent() {
    let mut stored = make_refresh(Some(Uuid::new_v4()), "client-1", &["openid"]);
    stored.session_id = Some(Uuid::new_v4());
    stored.approved_singly = true;
    let repo = MockRefreshRepo::new().with_get(stored);
    let created = repo.created.clone();
    let svc = build(
        dcr_client(&["refresh_token"]),
        dummy_code_repo(),
        TenantOutcome::Found,
        repo,
    )
    .with_scope_policy(Arc::new(FakeScopePolicy::new(Some(&["openid"]))))
    .with_client_consents(FakeConsents::reads([Some(vec![])]));
    svc.exchange(Uuid::new_v4(), refresh_req("tok"), &no_cert())
        .await
        .unwrap();
    assert!(created.lock().unwrap()[0].approved_singly);
}

// ---------------------------------------------------------------------------
// #1109 — ES384 beside EdDSA
// ---------------------------------------------------------------------------

#[path = "../../axiam-auth/tests/support/jwt_forgeries.rs"]
mod jwt_forgeries;

fn signing_with(active: &jwt_forgeries::Pair, second: &jwt_forgeries::Pair) -> AuthConfig {
    AuthConfig {
        jwt_private_key_pem: active.0.clone(),
        jwt_public_key_pem: active.1.clone(),
        jwt_second_private_key_pem: second.0.clone(),
        jwt_second_public_key_pem: second.1.clone(),
        ..test_config()
    }
}

fn header_alg(token: &str) -> jsonwebtoken::Algorithm {
    jsonwebtoken::decode_header(token).unwrap().alg
}

/// Introspection reports a genuine token of either algorithm active and every
/// algorithm-confusion forgery of it inactive.
#[tokio::test]
async fn introspection_lets_no_token_choose_its_algorithm() {
    let (ed, ec) = (jwt_forgeries::ed25519(), jwt_forgeries::p384());
    for (active, second) in [(&ed, &ec), (&ec, &ed)] {
        let config = signing_with(active, second);
        let session_id = Uuid::new_v4();
        let genuine = issue_access_token(
            sa41_user(),
            client_tenant(),
            Uuid::new_v4(),
            &["profile".to_string()],
            &config,
            session_id.to_string(),
            AUD_USER,
        )
        .unwrap();
        let ring = config.keyring().unwrap();
        let second_kid = ring.published(Utc::now()).nth(1).unwrap().kid().to_owned();
        let svc = build_with_config(
            config,
            session_id,
            sa41_user(),
            ClientOutcome::Found(make_client(&["refresh_token"], &[])),
            dummy_code_repo(),
            TenantOutcome::Found,
            MockRefreshRepo::new(),
        );
        let is_active = async |token: &str| {
            svc.introspect_token(client_tenant(), introspect_req(token), &no_cert())
                .await
                .unwrap()
                .active
        };
        assert!(is_active(&genuine).await);
        for (what, forged) in jwt_forgeries::forgeries(&genuine, active, second, &second_kid) {
            assert!(!is_active(&forged).await, "{what}");
        }
    }
}

/// The ID token of the code and the refresh grant has the algorithm the client
/// registered; its access token keeps the deployment's.
#[tokio::test]
async fn a_client_gets_id_tokens_of_its_registered_algorithm() {
    use axiam_core::models::oauth2_client::TokenSigningAlg;
    use jsonwebtoken::Algorithm::{ES384, EdDSA};
    let config = signing_with(&jwt_forgeries::ed25519(), &jwt_forgeries::p384());
    for (registered, expected) in [
        (None, EdDSA),
        (Some(TokenSigningAlg::EdDsa), EdDSA),
        (Some(TokenSigningAlg::Es384), ES384),
    ] {
        let mut client = make_client(&["authorization_code", "refresh_token"], &["openid"]);
        client.id_token_signed_response_alg = registered;
        let svc = build_with_config(
            config.clone(),
            Uuid::new_v4(),
            sa41_user(),
            ClientOutcome::Found(client),
            MockCodeRepo::ok(make_auth_code(&["openid"], Some(PKCE_CHALLENGE))),
            TenantOutcome::Found,
            MockRefreshRepo::new().with_get(make_refresh(
                Some(Uuid::new_v4()),
                "client-1",
                &["openid"],
            )),
        );
        for req in [auth_code_req(Some(PKCE_VERIFIER)), refresh_req("tok")] {
            let tokens = svc.exchange(Uuid::new_v4(), req, &no_cert()).await.unwrap();
            assert_eq!(header_alg(&tokens.id_token.unwrap()), expected);
            assert_eq!(header_alg(&tokens.access_token), EdDSA);
        }
    }
}

/// A client whose algorithm the deployment no longer signs is refused and told
/// why, before its code, refresh token or CIBA request is looked at, so none of
/// them is lost. It never gets a token of another algorithm.
#[tokio::test]
async fn a_client_whose_algorithm_has_no_key_is_refused_before_anything_is_spent() {
    use axiam_core::models::ciba::CIBA_GRANT_TYPE;
    let mut client = make_client(
        &["authorization_code", "refresh_token", CIBA_GRANT_TYPE],
        &["openid"],
    );
    client.id_token_signed_response_alg =
        Some(axiam_core::models::oauth2_client::TokenSigningAlg::Es384);
    // `test_config()` has an Ed25519 key alone. Neither store holds a row: a
    // lookup would answer `invalid_grant`.
    let svc = build(
        ClientOutcome::Found(client),
        MockCodeRepo::none(),
        TenantOutcome::Found,
        MockRefreshRepo::new(),
    );
    let mut ciba = base_req(CIBA_GRANT_TYPE);
    ciba.auth_req_id = Some("an-auth-req-id".into());
    let refusals = [
        svc.exchange(
            client_tenant(),
            auth_code_req(Some(PKCE_VERIFIER)),
            &no_cert(),
        )
        .await,
        svc.exchange(client_tenant(), refresh_req("tok"), &no_cert())
            .await,
        svc.exchange_ciba(client_tenant(), ciba, &no_cert(), &NeverReached)
            .await,
    ];
    for refused in refusals {
        let err = refused.expect_err("no key signs ES384");
        assert_eq!(err.error_code(), "unauthorized_client");
        let said = err.error_description();
        assert!(
            said.contains("id_token_signed_response_alg ES384"),
            "{said}"
        );
        assert!(said.contains("available: EdDSA"), "{said}");
    }
}
