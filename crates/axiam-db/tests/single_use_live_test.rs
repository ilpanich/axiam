//! TA-27: the single-use claims and the checks that belong to a write, raced
//! against a real SurrealDB server.
//!
//! The embedded engines share the query layer with the server, not its HTTP or
//! WebSocket path, and each request here runs on a server thread of its own, so
//! the transactions overlap. Every test asserts both what the callers were told
//! and what the table holds.
//!
//! ```text
//! docker run -d -p 8000:8000 surrealdb/surrealdb:v4.1.5 start --user root --pass root
//! AXIAM_TEST_SURREALDB_URL=http://localhost:8000 \
//!   cargo test -p axiam-db --test single_use_live_test -- --ignored --test-threads=1
//! ```

use std::future::Future;
use std::sync::Arc;

use axiam_core::error::AxiamError;
use axiam_core::models::audit::{ActorType, AuditOutcome, CreateAuditLogEntry};
use axiam_core::models::mfa_method::{MfaFactor, MfaFactorRemoval, MfaMethodType};
use axiam_core::models::oauth2_registration_token::CreateOAuth2RegistrationToken;
use axiam_core::models::reactor::{CreateReactor, ReactorMode, UpdateReactor};
use axiam_core::models::user::{CreateUser, UpdateUser, UserStatus};
use axiam_core::models::webauthn_credential::{CreateWebauthnCredential, WebauthnCredentialType};
use axiam_core::repository::{
    AmqpNonceRepository, AuditLogRepository, OAuth2RegistrationTokenRepository, ProofKind,
    ProofReplayRepository, ReactorRepository, UserRepository, WebauthnCredentialRepository,
};
use axiam_db::{
    SurrealAmqpNonceRepository, SurrealAuditLogRepository,
    SurrealOAuth2RegistrationTokenRepository, SurrealProofReplayRepository,
    SurrealReactorRepository, SurrealUserRepository, SurrealWebauthnCredentialRepository,
};
use axiam_test_support::test_password;
use chrono::{Duration, Utc};
use surrealdb::Surreal;
use surrealdb::engine::any::{Any, connect};
use surrealdb::opt::auth::Root;
use tokio::sync::Barrier;
use uuid::Uuid;

const ROUNDS: usize = 60;
const RACERS: usize = 4;

/// A migrated database in a namespace of its own.
async fn database() -> Surreal<Any> {
    let url = std::env::var("AXIAM_TEST_SURREALDB_URL")
        .unwrap_or_else(|_| "http://localhost:8000".to_owned());
    let db = connect(url).await.expect("a live SurrealDB");
    db.signin(Root {
        username: "root".to_owned(),
        password: "root".to_owned(),
    })
    .await
    .unwrap();
    let namespace = format!("single_use_{}", Uuid::new_v4().simple());
    db.query(format!("DEFINE NAMESPACE {namespace}"))
        .await
        .unwrap()
        .check()
        .unwrap();
    db.use_ns(namespace).use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();
    db
}

/// Run `racer` for each number below `n` on a task of its own, all let go at
/// the same moment.
async fn race<T, F>(n: usize, racer: impl Fn(usize) -> F) -> Vec<T>
where
    T: Send + 'static,
    F: Future<Output = T> + Send + 'static,
{
    let start = Arc::new(Barrier::new(n));
    let tasks: Vec<_> = (0..n)
        .map(|i| {
            let (start, run) = (start.clone(), racer(i));
            tokio::spawn(async move {
                start.wait().await;
                run.await
            })
        })
        .collect();
    let mut results = Vec::with_capacity(n);
    for task in tasks {
        results.push(task.await.unwrap());
    }
    results
}

fn alice(tenant_id: Uuid) -> CreateUser {
    CreateUser {
        tenant_id,
        username: "alice".into(),
        email: "alice@example.com".into(),
        password: test_password(),
        metadata: None,
    }
}

fn key(tenant_id: Uuid, user_id: Uuid, round: usize, n: usize) -> CreateWebauthnCredential {
    CreateWebauthnCredential {
        tenant_id,
        user_id,
        credential_id: format!("{round}-{n}"),
        name: format!("key {n}"),
        credential_type: WebauthnCredentialType::Passkey,
        passkey_json: "{}".into(),
        aaguid: None,
        attestation_format: None,
        attested: false,
        authenticator_name: None,
        algorithm: None,
    }
}

/// H-021: a TOTP secret and three keys, removed at once; one factor stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a live SurrealDB instance (just dev-up)"]
async fn live_the_last_factor_survives_concurrent_removals() {
    let db = database().await;
    let users = SurrealUserRepository::new(db.clone());
    let keys = SurrealWebauthnCredentialRepository::new(db);
    let tenant_id = Uuid::new_v4();
    let user = users.create(alice(tenant_id)).await.unwrap();

    for round in 0..ROUNDS {
        users
            .update(
                tenant_id,
                user.id,
                UpdateUser {
                    status: Some(UserStatus::Active),
                    mfa_enabled: Some(true),
                    mfa_secret: Some(Some("sealed".into())),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        keys.delete_by_user(tenant_id, user.id).await.unwrap();
        let mut factors = vec![MfaFactor::Totp];
        for n in 1..RACERS {
            let made = keys.create(key(tenant_id, user.id, round, n)).await;
            factors.push(MfaFactor::Webauthn(made.unwrap().id));
        }

        let removals = race(RACERS, |i| {
            let (users, factor) = (users.clone(), factors[i]);
            async move { users.remove_mfa_factor(tenant_id, user.id, factor).await }
        })
        .await;

        let stored = users.get_by_id(tenant_id, user.id).await.unwrap();
        let left = usize::from(stored.mfa_secret.is_some())
            + usize::try_from(keys.count_by_user(tenant_id, user.id).await.unwrap()).unwrap();
        let removed = removals
            .iter()
            .filter(|r| matches!(r, Ok(MfaFactorRemoval::Removed)))
            .count();
        // A removal that lost every retry says so and has removed nothing.
        assert!(
            removals.iter().all(|r| matches!(
                r,
                Ok(MfaFactorRemoval::Removed | MfaFactorRemoval::LastFactor)
                    | Err(AxiamError::WriteContention)
            )),
            "round {round}: {removals:?}"
        );
        assert!(stored.mfa_enabled);
        assert!(left >= 1, "round {round}: no factor left");
        assert_eq!(removed + left, RACERS, "round {round}: {removals:?}");
    }
}

/// TA-74: a key is enrolled and deleted at once. MFA is on only with a factor.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a live SurrealDB instance (just dev-up)"]
async fn live_mfa_is_never_on_without_a_factor() {
    let db = database().await;
    let users = SurrealUserRepository::new(db.clone());
    let keys = SurrealWebauthnCredentialRepository::new(db);
    let tenant_id = Uuid::new_v4();
    let user = users.create(alice(tenant_id)).await.unwrap();
    for round in 0..ROUNDS {
        let off = UpdateUser {
            mfa_enabled: Some(false),
            ..Default::default()
        };
        users.update(tenant_id, user.id, off).await.unwrap();
        keys.delete_by_user(tenant_id, user.id).await.unwrap();
        let made = keys.create(key(tenant_id, user.id, round, 0)).await;
        let factor = MfaFactor::Webauthn(made.unwrap().id);

        let results = race(2, |i| {
            let users = users.clone();
            async move {
                if i == 0 {
                    let enabled = users.enable_mfa(tenant_id, user.id, MfaMethodType::Passkey);
                    format!("{:?}", enabled.await)
                } else {
                    let removed = users.remove_mfa_factor(tenant_id, user.id, factor);
                    format!("{:?}", removed.await)
                }
            }
        })
        .await;

        let stored = users.get_by_id(tenant_id, user.id).await.unwrap();
        let left = keys.count_by_user(tenant_id, user.id).await.unwrap();
        assert_eq!(
            u64::from(stored.mfa_enabled),
            left,
            "round {round}: {results:?}"
        );
    }
}

/// H-062: one registration for one initial access token.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a live SurrealDB instance (just dev-up)"]
async fn live_an_initial_access_token_has_one_redeemer() {
    let repo = SurrealOAuth2RegistrationTokenRepository::new(database().await);
    let tenant_id = Uuid::new_v4();
    for round in 0..ROUNDS {
        let hash = Uuid::new_v4().to_string();
        repo.create(CreateOAuth2RegistrationToken {
            tenant_id,
            name: "race".into(),
            token_hash: hash.clone(),
            created_by: Uuid::new_v4(),
            expires_at: Utc::now() + Duration::hours(1),
        })
        .await
        .unwrap();
        let spent = race(RACERS, |_| {
            let (repo, hash) = (repo.clone(), hash.clone());
            async move {
                repo.consume_by_token_hash(tenant_id, &hash, Utc::now())
                    .await
            }
        })
        .await;
        let winners: Vec<_> = spent.into_iter().filter_map(|s| s.unwrap()).collect();
        assert_eq!(winners.len(), 1, "round {round}");
        assert!(winners[0].used_at.is_some());
    }
}

/// H-018: the record that stands between a DPoP proof and a second token.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a live SurrealDB instance (just dev-up)"]
async fn live_a_dpop_proof_is_recorded_once() {
    let repo = SurrealProofReplayRepository::new(database().await);
    let tenant_id = Uuid::new_v4();
    for round in 0..ROUNDS {
        let jti = Uuid::new_v4().to_string();
        let recorded = race(RACERS, |_| {
            let (repo, jti) = (repo.clone(), jti.clone());
            async move {
                let until = Utc::now() + Duration::minutes(5);
                repo.insert_proof_jti(tenant_id, ProofKind::DpopProof, "jkt", &jti, until)
                    .await
            }
        })
        .await;
        let winners = recorded.iter().filter(|r| r.is_ok()).count();
        assert_eq!(winners, 1, "round {round}: {recorded:?}");
    }
}

/// #1123: updates that were all checked on the same row; one applies.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a live SurrealDB instance (just dev-up)"]
async fn live_a_reactor_update_applies_to_the_row_it_was_checked_on() {
    let repo = SurrealReactorRepository::new(database().await);
    let tenant_id = Uuid::new_v4();
    for round in 0..ROUNDS {
        let seen = repo
            .create(CreateReactor {
                tenant_id,
                name: format!("race-{round}"),
                description: String::new(),
                events: vec!["token.pre_issue".into()],
                mode: ReactorMode::Intercept,
                priority: 0,
                timeout_ms: Some(500),
                failure_policy: None,
                enabled: false,
            })
            .await
            .unwrap();
        let updated = race(RACERS, |i| {
            let (repo, seen) = (repo.clone(), seen.clone());
            let change = if i % 2 == 0 {
                UpdateReactor {
                    enabled: Some(true),
                    ..Default::default()
                }
            } else {
                UpdateReactor {
                    mode: Some(ReactorMode::Listen),
                    ..Default::default()
                }
            };
            async move { repo.update(&seen, change).await }
        })
        .await;
        let applied = updated
            .into_iter()
            .filter(|u| matches!(u, Ok(Some(_))))
            .count();
        assert_eq!(applied, 1, "round {round}");
        let stored = repo.get_by_id(tenant_id, seen.id).await.unwrap();
        assert!(!(stored.enabled && stored.mode == ReactorMode::Listen));
    }
}

/// N-109: deliveries of one audit event, appended at once; one row.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a live SurrealDB instance (just dev-up)"]
async fn live_an_audit_event_is_appended_once() {
    let db = database().await;
    let repo = SurrealAuditLogRepository::new(db.clone());
    let nonces = SurrealAmqpNonceRepository::new(db.clone());
    let tenant_id = Uuid::new_v4();
    for round in 0..ROUNDS {
        let nonce = Uuid::new_v4();
        // Every second nonce is one that 1.9 recorded without a row; then all
        // racers are redeliveries. Otherwise all but the first are.
        let recorded_by_1_9 = round % 2 == 1;
        let until = Utc::now() + Duration::minutes(5);
        if recorded_by_1_9 {
            nonces.insert_nonce(tenant_id, nonce, until).await.unwrap();
        }
        let written = race(RACERS, |i| {
            let repo = repo.clone();
            let redelivered = recorded_by_1_9 || i > 0;
            let entry = CreateAuditLogEntry {
                tenant_id,
                actor_id: tenant_id,
                actor_type: ActorType::User,
                action: "user.login".into(),
                resource_id: None,
                outcome: AuditOutcome::Success,
                ip_address: None,
                metadata: None,
                organization_id: None,
            };
            async move { repo.append_ingested(entry, nonce, until, redelivered).await }
        })
        .await;
        let written: Vec<bool> = written.into_iter().map(Result::unwrap).collect();
        assert_eq!(written.iter().filter(|w| **w).count(), 1, "round {round}");
    }
    let mut rows = db
        .query("SELECT VALUE action FROM audit_log")
        .await
        .unwrap();
    assert_eq!(rows.take::<Vec<String>>(0).unwrap().len(), ROUNDS);
}
