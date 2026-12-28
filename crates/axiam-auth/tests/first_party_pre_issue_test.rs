//! H-152 — `token.pre_issue` on the tokens [`AuthService`] mints: a completed
//! console sign-in and a refresh.
//!
//! The gate is a double that says which events are registered and what it
//! answers; the chain behind the real one is tested in
//! `axiam_amqp::reactor::gate`. What is under test is the call site: what is
//! asked, when, and what a refusal leaves behind.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use axiam_auth::config::AuthConfig;
use axiam_auth::pre_issue::MAX_CONSOLE_EXT_BYTES;
use axiam_auth::service::{
    AuthService, LoginInput, LoginOutput, LoginResult, RefreshInput, RefreshOutput, VerifyMfaInput,
};
use axiam_auth::token::validate_access_token;
use axiam_core::error::{AxiamError, AxiamResult};
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::reactor::{DynReactorGate, ReactorOutcome};
use axiam_core::models::session::{Amr, AuthenticationEvidence};
use axiam_core::models::tenant::{CreateTenant, TenantKind, TenantStatus, UpdateTenant};
use axiam_core::models::user::{CreateUser, UpdateUser, UserStatus};
use axiam_core::repository::{OrganizationRepository, TenantRepository, UserRepository};
use axiam_db::repository::{
    SurrealFederationLinkRepository, SurrealOrganizationRepository, SurrealRefreshTokenRepository,
    SurrealSessionRepository, SurrealTenantRepository, SurrealUserRepository,
};
use axiam_test_support::test_password;
use serde_json::{Value, json};
use surrealdb::Surreal;
use surrealdb::engine::local::{Db, Mem};
use uuid::Uuid;

const LOGIN: &str = "login.post_auth";
const PRE_ISSUE: &str = "token.pre_issue";
/// What a refresh token nobody issued is answered.
const UNKNOWN_REFRESH_TOKEN: &str = "refresh token not found or already used";

type Wait = Pin<Box<dyn Future<Output = ()> + Send>>;
type Meanwhile = Arc<dyn Fn() -> Wait + Send + Sync>;

/// A gate whose answers a test changes as it goes.
#[derive(Default)]
struct Gate {
    registered: Mutex<Vec<&'static str>>,
    answers: Mutex<BTreeMap<&'static str, ReactorOutcome>>,
    /// Runs while an event waits for its answer.
    meanwhile: Mutex<Option<(&'static str, Meanwhile)>>,
    seen: Mutex<Vec<(&'static str, Value)>>,
}

impl Gate {
    fn registered(events: &[&'static str]) -> Arc<Self> {
        let gate = Self::default();
        *gate.registered.lock().unwrap() = events.to_vec();
        Arc::new(gate)
    }
    fn answer(&self, event: &'static str, outcome: ReactorOutcome) {
        self.answers.lock().unwrap().insert(event, outcome);
    }
    fn deny(&self, event: &'static str) {
        let reason = "the reactor's own words".into();
        self.answer(event, ReactorOutcome::Deny { reason });
    }
    fn enrich(&self, name: &str, value: &str) {
        let patch = BTreeMap::from([(format!("ext.{name}"), value.to_owned())]);
        self.answer(PRE_ISSUE, ReactorOutcome::Mutate { patch });
    }
    /// The calls since the last time, oldest first.
    fn take(&self) -> Vec<(&'static str, Value)> {
        std::mem::take(&mut self.seen.lock().unwrap())
    }
    fn take_events(&self) -> Vec<&'static str> {
        self.take().into_iter().map(|(event, _)| event).collect()
    }
}

/// Local newtype for the orphan rule; the handle stays with the test.
struct Shared(Arc<Gate>);

impl DynReactorGate for Shared {
    fn intercept_dyn<'a>(
        &'a self,
        _tenant_id: Uuid,
        event: &'static str,
        payload: Value,
    ) -> Pin<Box<dyn Future<Output = ReactorOutcome> + Send + 'a>> {
        self.0.seen.lock().unwrap().push((event, payload));
        let answer = self.0.answers.lock().unwrap().get(event).cloned();
        let meanwhile = self.0.meanwhile.lock().unwrap().clone();
        Box::pin(async move {
            if let Some((during, run)) = meanwhile
                && during == event
            {
                run().await;
            }
            answer.unwrap_or(ReactorOutcome::Allow)
        })
    }

    fn can_dispatch_dyn(&self) -> bool {
        true
    }

    fn has_interceptors_dyn<'a>(
        &'a self,
        _tenant_id: Uuid,
        event: &'static str,
    ) -> Pin<Box<dyn Future<Output = bool> + Send + 'a>> {
        let registered = self.0.registered.lock().unwrap().contains(&event);
        Box::pin(std::future::ready(registered))
    }
}

type Svc = AuthService<
    SurrealUserRepository<Db>,
    SurrealSessionRepository<Db>,
    SurrealFederationLinkRepository<Db>,
    SurrealRefreshTokenRepository<Db>,
>;

struct Fixture {
    db: Surreal<Db>,
    svc: Svc,
    gate: Arc<Gate>,
    config: AuthConfig,
    org_id: Uuid,
    tenant_id: Uuid,
    user_id: Uuid,
}

fn config() -> AuthConfig {
    let pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    AuthConfig {
        jwt_private_key_pem: pair.serialize_pem(),
        jwt_public_key_pem: pair.public_key_pem(),
        jwt_issuer: "axiam-test".into(),
        totp_issuer: "axiam-test".into(),
        mfa_encryption_key: Some(rand::random()),
        ..Default::default()
    }
}

/// An active account, and an [`AuthService`] whose tenant has reactors for
/// `events`.
async fn fixture(events: &[&'static str]) -> Fixture {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();
    let org = SurrealOrganizationRepository::new(db.clone())
        .create(CreateOrganization {
            name: "Org".into(),
            slug: "org".into(),
            metadata: None,
        })
        .await
        .unwrap();
    let tenants = SurrealTenantRepository::new(db.clone());
    let tenant = tenants
        .create(CreateTenant {
            organization_id: org.id,
            kind: TenantKind::Standard,
            name: "Tenant".into(),
            slug: "tenant".into(),
            metadata: None,
        })
        .await
        .unwrap();
    let users = SurrealUserRepository::new(db.clone());
    let user = users
        .create(CreateUser {
            tenant_id: tenant.id,
            username: "alice".into(),
            email: "alice@example.com".into(),
            password: test_password(),
            metadata: None,
        })
        .await
        .unwrap();

    let gate = Gate::registered(events);
    let config = config();
    let svc = AuthService::new(
        users,
        SurrealSessionRepository::new(db.clone()),
        SurrealFederationLinkRepository::new(db.clone()),
        SurrealRefreshTokenRepository::new(db.clone()),
        config.clone(),
        Arc::new(tokio::sync::Semaphore::new(4)),
    )
    .with_tenant_admission(Arc::new(tenants))
    .with_reactor_gate(Arc::new(Shared(gate.clone())));
    let f = Fixture {
        db,
        svc,
        gate,
        config,
        org_id: org.id,
        tenant_id: tenant.id,
        user_id: user.id,
    };
    f.set_user(UpdateUser {
        status: Some(UserStatus::Active),
        ..Default::default()
    })()
    .await;
    f
}

impl Fixture {
    async fn login(&self) -> AxiamResult<LoginResult> {
        self.svc
            .login(LoginInput {
                tenant_id: self.tenant_id,
                org_id: self.org_id,
                username_or_email: "alice".into(),
                password: test_password(),
                ip_address: Some("203.0.113.7".into()),
                user_agent: Some("curl/8".into()),
                mfa_policy: None,
                lockout_policy: None,
            })
            .await
    }

    async fn signed_in(&self) -> LoginOutput {
        match self.login().await.expect("the sign-in succeeds") {
            LoginResult::Success(out) => out,
            _ => panic!("expected a session, got another variant"),
        }
    }

    async fn refresh(&self, token: &str) -> AxiamResult<RefreshOutput> {
        self.svc
            .refresh(RefreshInput {
                tenant_id: self.tenant_id,
                org_id: self.org_id,
                raw_refresh_token: token.into(),
                ip_address: None,
                user_agent: None,
            })
            .await
    }

    fn ext(&self, access_token: &str) -> Option<BTreeMap<String, String>> {
        validate_access_token(access_token, &self.config)
            .expect("a valid access token")
            .0
            .ext
    }

    /// Every session row, whole.
    async fn sessions(&self) -> Vec<Value> {
        let mut rows = self
            .db
            .query("SELECT *, meta::id(id) AS id FROM session")
            .await
            .unwrap();
        rows.take(0).unwrap()
    }

    fn set_user(&self, update: UpdateUser) -> impl Fn() -> Wait + Send + Sync + 'static {
        let users = SurrealUserRepository::new(self.db.clone());
        let (tenant_id, user_id) = (self.tenant_id, self.user_id);
        move || {
            let (users, update) = (users.clone(), update.clone());
            Box::pin(async move {
                users.update(tenant_id, user_id, update).await.unwrap();
            })
        }
    }

    fn suspend_tenant(&self) -> impl Fn() -> Wait + Send + Sync + 'static {
        let tenants = SurrealTenantRepository::new(self.db.clone());
        let tenant_id = self.tenant_id;
        move || {
            let tenants = tenants.clone();
            Box::pin(async move {
                let status = Some(TenantStatus::Suspended);
                let update = UpdateTenant {
                    status,
                    ..Default::default()
                };
                tenants.update(tenant_id, update).await.unwrap();
            })
        }
    }

    fn during(&self, event: &'static str, run: impl Fn() -> Wait + Send + Sync + 'static) {
        *self.gate.meanwhile.lock().unwrap() = Some((event, Arc::new(run)));
    }

    /// Questions about `event` wait for a permit of the answered semaphore.
    fn hold(&self, event: &'static str) -> Arc<tokio::sync::Semaphore> {
        let held = Arc::new(tokio::sync::Semaphore::new(0));
        let permits = held.clone();
        self.during(event, move || {
            let permits = permits.clone();
            Box::pin(async move { permits.acquire().await.unwrap().forget() })
        });
        held
    }

    /// Until `n` questions were asked.
    async fn asked(&self, n: usize) {
        in_time(async {
            while self.gate.seen.lock().unwrap().len() < n {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await;
    }

    /// Long enough for a request to arrive where it waits.
    async fn a_moment(&self) {
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }

    /// Drives the requests until one asks and the others wait for it.
    async fn none_answers<A: Future, B: Future>(
        &self,
        first: &mut std::pin::Pin<Box<A>>,
        waiting: &mut [std::pin::Pin<Box<B>>],
    ) {
        let answered = std::future::poll_fn(|cx| {
            let mut ready = first.as_mut().poll(cx).is_ready();
            for request in waiting.iter_mut() {
                ready |= request.as_mut().poll(cx).is_ready();
            }
            if ready {
                std::task::Poll::Ready(())
            } else {
                std::task::Poll::Pending
            }
        });
        tokio::select! {
            () = answered => panic!("a request was answered"),
            () = async { self.asked(1).await; self.a_moment().await } => {}
        }
    }

    async fn enrol_totp(&self) -> totp_rs::Totp {
        let enrolment = self
            .svc
            .enroll_mfa(self.tenant_id, self.user_id)
            .await
            .unwrap();
        let secret = totp_rs::Secret::try_from_base32(&enrolment.secret_base32).unwrap();
        let totp = totp_rs::Builder::new()
            .with_algorithm(totp_rs::Algorithm::SHA1)
            .with_digits(6)
            .with_skew(1)
            .with_step_duration(30)
            .with_secret(secret.as_bytes().to_vec())
            .with_issuer(Some("axiam-test"))
            .with_account_name("alice@example.com")
            .build()
            .unwrap();
        let code = totp.generate_current().to_string();
        self.svc
            .confirm_mfa(self.tenant_id, self.user_id, &code)
            .await
            .unwrap();
        totp
    }
}

/// `answer`, which must not wait for a reactor.
async fn in_time<T>(answer: impl Future<Output = T>) -> T {
    tokio::time::timeout(std::time::Duration::from_secs(20), answer)
        .await
        .expect("answered without waiting for a reactor")
}

fn text(refusal: &AxiamError) -> String {
    let AxiamError::AuthenticationFailed { reason } = refusal else {
        panic!("not a 401: {refusal:?}");
    };
    reason.clone()
}

// ---------------------------------------------------------------------------
// Sign-in
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_console_sign_in_asks_both_events_once_and_carries_the_ext_claims() {
    let f = fixture(&[LOGIN, PRE_ISSUE]).await;
    f.gate.enrich("department", "sales");

    let out = f.signed_in().await;

    let calls = f.gate.take();
    assert_eq!(
        calls.iter().map(|(e, _)| *e).collect::<Vec<_>>(),
        [LOGIN, PRE_ISSUE]
    );
    assert_eq!(
        calls[1].1,
        json!({
            "sub": f.user_id,
            "sub_kind": "user",
            "client_id": "axiam:first-party",
            "tenant_id": f.tenant_id,
            "scopes": [],
            "door": "first_party_login",
        })
    );
    assert!(calls[0].1.get("door").is_none(), "{}", calls[0].1);
    assert_eq!(f.ext(&out.access_token).unwrap()["department"], "sales");
}

#[tokio::test]
async fn a_veto_on_a_sign_ins_token_leaves_no_session() {
    let f = fixture(&[LOGIN, PRE_ISSUE]).await;

    f.gate.deny(LOGIN);
    let refused_sign_in = text(&f.login().await.unwrap_err());
    f.gate.answer(LOGIN, ReactorOutcome::Allow);

    f.gate.deny(PRE_ISSUE);
    let refused_token = text(&f.login().await.expect_err("the veto refuses the sign-in"));
    assert_eq!(refused_token, refused_sign_in, "one text for every refusal");
    assert!(f.sessions().await.is_empty());
}

/// The two events belong to the two steps: `login.post_auth` before the
/// challenge, `token.pre_issue` when the second factor has produced a session.
#[tokio::test]
async fn a_sign_in_with_totp_asks_about_the_token_after_the_second_factor() {
    let f = fixture(&[LOGIN, PRE_ISSUE]).await;
    let totp = f.enrol_totp().await;
    f.gate.deny(PRE_ISSUE);

    let LoginResult::MfaRequired(challenge) = f.login().await.unwrap() else {
        panic!("the account has a second factor");
    };
    assert_eq!(f.gate.take_events(), [LOGIN]);

    // The enrolment used up the current step.
    let next = std::time::SystemTime::now() + std::time::Duration::from_secs(30);
    let now = next
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let verify = || VerifyMfaInput {
        challenge_token: challenge.challenge_token.clone(),
        totp_code: totp.generate(now).to_string(),
        ip_address: None,
        user_agent: None,
        lockout_policy: None,
    };
    f.svc.verify_mfa(verify()).await.expect_err("vetoed");
    assert_eq!(f.gate.take_events(), [PRE_ISSUE]);
    assert!(f.sessions().await.is_empty());

    // The code is used up; the account is not.
    f.gate.answer(PRE_ISSUE, ReactorOutcome::Allow);
    f.svc.verify_mfa(verify()).await.expect_err("a used code");
    assert!(f.gate.take_events().is_empty());
}

/// Passkey, second-factor WebAuthn, MFA setup, OIDC, OAuth2, SAML and the
/// handoff end in this call, with and without a credential version.
#[tokio::test]
async fn every_door_that_creates_a_session_asks() {
    let f = fixture(&[PRE_ISSUE]).await;
    f.gate.deny(PRE_ISSUE);
    for version in [Some(0), None] {
        f.svc
            .create_session_and_tokens(
                f.user_id,
                f.tenant_id,
                f.org_id,
                None,
                None,
                AuthenticationEvidence::now(vec![Amr::Fed]),
                version,
            )
            .await
            .expect_err("vetoed");
        assert_eq!(f.gate.take_events(), [PRE_ISSUE]);
    }
    assert!(f.sessions().await.is_empty());
}

#[tokio::test]
async fn a_patch_too_large_for_the_cookie_is_dropped_whole() {
    let f = fixture(&[PRE_ISSUE]).await;
    let longest = MAX_CONSOLE_EXT_BYTES - r#"{"k":""}"#.len();

    f.gate.enrich("k", &"x".repeat(longest));
    let out = f.signed_in().await;
    assert_eq!(f.ext(&out.access_token).unwrap()["k"].len(), longest);
    assert!(
        out.access_token.len() < 4096 - "axiam_access=".len(),
        "the largest patch still fits a cookie: {}",
        out.access_token.len()
    );

    f.gate.enrich("k", &"x".repeat(longest + 1));
    let out = f.signed_in().await;
    assert_eq!(f.ext(&out.access_token), None);
    let out = f.refresh(&out.refresh_token).await.unwrap();
    assert_eq!(f.ext(&out.access_token), None);
}

/// A step-up answer has no meaning on this event and is not read as consent.
#[tokio::test]
async fn a_step_up_answer_refuses_the_token() {
    let f = fixture(&[PRE_ISSUE]).await;
    f.gate.answer(PRE_ISSUE, ReactorOutcome::RequireMfa);
    f.login().await.expect_err("refused");
    assert!(f.sessions().await.is_empty());
}

#[tokio::test]
async fn what_happens_while_a_reactor_answers_counts() {
    let locked_out = Some(Some(chrono::Utc::now() + chrono::Duration::hours(1)));
    for event in [LOGIN, PRE_ISSUE] {
        for case in ["suspended tenant", "locked account", "failed-login lockout"] {
            // Only the event that is waited for is registered.
            let f = fixture(&[event]).await;
            match case {
                "suspended tenant" => f.during(event, f.suspend_tenant()),
                "locked account" => f.during(
                    event,
                    f.set_user(UpdateUser {
                        status: Some(UserStatus::Locked),
                        ..Default::default()
                    }),
                ),
                _ => f.during(
                    event,
                    f.set_user(UpdateUser {
                        locked_until: locked_out,
                        ..Default::default()
                    }),
                ),
            }
            let refusal = f.login().await;
            assert!(refusal.is_err(), "{event}, {case}");
            assert!(f.sessions().await.is_empty(), "{event}, {case}");
        }
    }
}

// ---------------------------------------------------------------------------
// Refresh
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_refresh_asks_only_about_the_token_and_asks_again_each_time() {
    let f = fixture(&[LOGIN, PRE_ISSUE]).await;
    f.gate.enrich("department", "sales");
    let out = f.signed_in().await;
    f.gate.take();

    f.gate.enrich("department", "finance");
    let out = f.refresh(&out.refresh_token).await.unwrap();
    assert_eq!(
        f.gate.take(),
        [(
            PRE_ISSUE,
            json!({
                "sub": f.user_id,
                "sub_kind": "user",
                "client_id": "axiam:first-party",
                "tenant_id": f.tenant_id,
                "scopes": [],
                "door": "first_party_refresh",
            })
        )]
    );
    assert_eq!(f.ext(&out.access_token).unwrap()["department"], "finance");

    f.gate.answer(PRE_ISSUE, ReactorOutcome::Allow);
    let out = f.refresh(&out.refresh_token).await.unwrap();
    assert_eq!(f.ext(&out.access_token), None, "never copied");
}

#[tokio::test]
async fn a_veto_on_a_refresh_changes_nothing() {
    let f = fixture(&[PRE_ISSUE]).await;
    let out = f.signed_in().await;
    let before = f.sessions().await;

    f.gate.deny(PRE_ISSUE);
    for _ in 0..2 {
        let refusal = f.refresh(&out.refresh_token).await.expect_err("vetoed");
        let unknown = f.refresh(&Uuid::new_v4().to_string()).await.unwrap_err();
        assert_eq!(text(&refusal), text(&unknown));
        assert!(text(&refusal).contains(UNKNOWN_REFRESH_TOKEN));
        assert_eq!(f.sessions().await, before);
    }

    f.gate.answer(PRE_ISSUE, ReactorOutcome::Allow);
    f.refresh(&out.refresh_token)
        .await
        .expect("the same token works once the reactor allows");
}

/// Nobody is asked about a refresh that is refused anyway.
#[tokio::test]
async fn a_dead_refresh_token_is_refused_without_a_question() {
    let f = fixture(&[PRE_ISSUE]).await;
    let out = f.signed_in().await;
    f.gate.take();

    f.refresh(&Uuid::new_v4().to_string())
        .await
        .expect_err("unknown");
    f.db.query("UPDATE session SET expires_at = time::now() - 1h")
        .await
        .unwrap()
        .check()
        .unwrap();
    f.refresh(&out.refresh_token).await.expect_err("expired");
    assert!(f.sessions().await.is_empty(), "an expired one is used up");

    let out = f.signed_in().await;
    f.gate.take();
    f.set_user(UpdateUser {
        status: Some(UserStatus::Locked),
        ..Default::default()
    })()
    .await;
    f.refresh(&out.refresh_token).await.expect_err("locked");
    assert!(f.gate.take_events().is_empty());
}

#[tokio::test]
async fn an_account_or_tenant_stopped_during_a_refresh_gets_no_token() {
    for case in ["tenant", "account"] {
        let f = fixture(&[PRE_ISSUE]).await;
        let out = f.signed_in().await;
        if case == "tenant" {
            f.during(PRE_ISSUE, f.suspend_tenant());
        } else {
            let status = Some(UserStatus::Inactive);
            f.during(
                PRE_ISSUE,
                f.set_user(UpdateUser {
                    status,
                    ..Default::default()
                }),
            );
        }
        f.refresh(&out.refresh_token).await.expect_err(case);
        assert!(f.sessions().await.is_empty(), "{case}");
    }
}

/// Two tabs of a browser share a refresh token. Of two refreshes with it, one
/// asks and rotates; the other waits for that and is refused only then, so
/// that a tab that tries its request again finds the rotated cookies.
#[tokio::test]
async fn a_second_refresh_is_refused_after_the_first_has_rotated() {
    let f = fixture(&[PRE_ISSUE]).await;
    let out = f.signed_in().await;
    f.gate.take();
    let held = f.hold(PRE_ISSUE);
    let answered = std::sync::Mutex::new(Vec::new());

    let (first, second, ()) = tokio::join!(
        async {
            let first = f.refresh(&out.refresh_token).await;
            answered.lock().unwrap().push("first");
            first
        },
        async {
            f.asked(1).await;
            let second = f.refresh(&out.refresh_token).await;
            answered.lock().unwrap().push("second");
            second
        },
        async {
            f.asked(1).await;
            f.a_moment().await;
            assert!(answered.lock().unwrap().is_empty(), "both wait");
            held.add_permits(100);
        }
    );

    let first = first.expect("the one that asked");
    assert!(text(&second.expect_err("used by the first")).contains(UNKNOWN_REFRESH_TOKEN));
    assert_eq!(*answered.lock().unwrap(), ["first", "second"]);
    assert_eq!(f.gate.take_events(), [PRE_ISSUE]);
    assert_eq!(f.sessions().await.len(), 1);
    f.refresh(&first.refresh_token).await.expect("rotated");
}

/// A veto refuses whoever waited for it too, without another question, and the
/// token stays valid.
#[tokio::test]
async fn a_veto_refuses_the_waiting_refreshes_too() {
    let f = fixture(&[PRE_ISSUE]).await;
    let out = f.signed_in().await;
    f.gate.take();
    f.gate.deny(PRE_ISSUE);
    let held = f.hold(PRE_ISSUE);

    let (first, second, ()) = tokio::join!(
        f.refresh(&out.refresh_token),
        async {
            f.asked(1).await;
            f.refresh(&out.refresh_token).await
        },
        async {
            f.asked(1).await;
            f.a_moment().await;
            held.add_permits(100);
        }
    );

    for refusal in [first, second] {
        assert!(text(&refusal.expect_err("vetoed")).contains(UNKNOWN_REFRESH_TOKEN));
    }
    assert_eq!(f.gate.take_events(), [PRE_ISSUE], "asked once");
    f.gate.answer(PRE_ISSUE, ReactorOutcome::Allow);
    f.refresh(&out.refresh_token).await.expect("not used up");
}

/// The request that asked goes away before the answer. One that waited for it
/// neither hangs nor gets a token nobody was asked about: it asks itself.
#[tokio::test]
async fn a_waiting_refresh_asks_when_the_first_one_is_gone() {
    let f = fixture(&[PRE_ISSUE]).await;
    let out = f.signed_in().await;
    f.gate.take();
    let held = f.hold(PRE_ISSUE);

    let mut first = Box::pin(f.refresh(&out.refresh_token));
    let mut second = Box::pin(async {
        f.asked(1).await;
        f.refresh(&out.refresh_token).await
    });
    tokio::select! {
        _ = &mut first => panic!("nobody answered"),
        _ = &mut second => panic!("answered before the first one"),
        () = async { f.asked(1).await; f.a_moment().await } => {}
    }
    drop(first);
    let (second, ()) = tokio::join!(in_time(second), async {
        f.asked(2).await;
        held.add_permits(1);
    });

    second.expect("asked and allowed");
    assert_eq!(f.gate.take_events(), [PRE_ISSUE; 2]);
    assert_eq!(f.sessions().await.len(), 1);
}

/// A few requests wait for one refresh token and no more; the others are
/// refused at once. One that goes away makes room.
#[tokio::test]
async fn a_refresh_token_has_a_few_waiting_requests_and_no_more() {
    let f = fixture(&[PRE_ISSUE]).await;
    let out = f.signed_in().await;
    f.gate.take();
    let held = f.hold(PRE_ISSUE);
    let refresh = || f.refresh(&out.refresh_token);

    let mut first = Box::pin(refresh());
    let mut waiting: Vec<_> = (0..4).map(|_| Box::pin(refresh())).collect();
    f.none_answers(&mut first, &mut waiting).await;
    let refusal = in_time(refresh()).await.expect_err("the sixth");
    assert!(text(&refusal).contains(UNKNOWN_REFRESH_TOKEN));

    waiting.pop();
    waiting.push(Box::pin(refresh()));
    f.none_answers(&mut first, &mut waiting).await;

    held.add_permits(1);
    in_time(first).await.expect("the one that asked");
    for waiting in waiting {
        in_time(waiting).await.expect_err("used up");
    }
    assert_eq!(f.gate.take_events(), [PRE_ISSUE]);
}

/// B1: one account has a few questions open about its refreshes and a few about
/// its sign-ins, and no more; neither takes the other's places. What is refused
/// above that spends nothing, and the places come back with the answers.
#[tokio::test]
async fn an_account_has_a_few_questions_open_and_no_more() {
    let f = fixture(&[LOGIN, PRE_ISSUE]).await;
    let mut tokens = Vec::new();
    for _ in 0..5 {
        tokens.push(f.signed_in().await.refresh_token);
    }
    f.gate.take();
    let sessions = f.sessions().await.len();

    let held = f.hold(PRE_ISSUE);
    let (a, b, c, d, sign_in, ()) = tokio::join!(
        f.refresh(&tokens[0]),
        f.refresh(&tokens[1]),
        f.refresh(&tokens[2]),
        f.refresh(&tokens[3]),
        async {
            f.asked(4).await;
            f.login().await
        },
        async {
            // The sign-in has asked both its questions beside the four.
            f.asked(6).await;
            let fifth = in_time(f.refresh(&tokens[4])).await.unwrap_err();
            assert!(text(&fifth).contains(UNKNOWN_REFRESH_TOKEN));
            assert_eq!(f.gate.seen.lock().unwrap().len(), 6, "nobody was asked");
            assert_eq!(f.sessions().await.len(), sessions);
            held.add_permits(100);
        }
    );
    assert!([a, b, c, d].iter().all(Result::is_ok));
    sign_in.expect("a sign-in has places of its own");
    let last = f.refresh(&tokens[4]).await.expect("the token was not used");

    f.gate.take();
    let held = f.hold(LOGIN);
    let (a, b, c, d, ()) = tokio::join!(f.login(), f.login(), f.login(), f.login(), async {
        f.asked(4).await;
        in_time(f.login()).await.expect_err("the fifth sign-in");
        assert_eq!(f.gate.seen.lock().unwrap().len(), 4, "nobody was asked");
        in_time(f.refresh(&last.refresh_token))
            .await
            .expect("a refresh passes");
        held.add_permits(100);
    });
    assert!([a, b, c, d].iter().all(Result::is_ok));
    f.login().await.expect("and the account signs in again");
}

/// B1: a caller that goes away while it waits gives its place back.
#[tokio::test]
async fn an_abandoned_question_gives_its_place_back() {
    let f = fixture(&[PRE_ISSUE]).await;
    let out = f.signed_in().await;
    f.gate.take();
    let held = f.hold(PRE_ISSUE);
    for n in 1..=6 {
        tokio::select! {
            _ = f.refresh(&out.refresh_token) => panic!("nobody answered"),
            () = f.asked(n) => {}
        }
    }
    held.add_permits(1);
    f.refresh(&out.refresh_token).await.expect("asked again");
}

/// With nobody registered the gate is only asked whether it would ask.
#[tokio::test]
async fn an_unhooked_tenant_is_not_asked() {
    let f = fixture(&[]).await;
    f.gate.deny(PRE_ISSUE);
    let out = f.signed_in().await;
    f.refresh(&out.refresh_token).await.unwrap();
    assert_eq!(
        f.gate.take_events(),
        [LOGIN],
        "which answers from its table"
    );
}
