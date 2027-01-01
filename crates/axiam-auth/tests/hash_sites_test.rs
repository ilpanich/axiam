//! R-01: every Argon2 run a request can reach takes a permit of the
//! process-wide hash gate.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use axiam_auth::password::Peppers;
use axiam_auth::password_reset::PasswordResetService;
use axiam_core::models::settings::PasswordPolicy;
use axiam_core::models::user::{CreateUser, UpdateUser, UserStatus};
use axiam_core::repository::{PasswordResetTokenRepository, UserRepository};
use axiam_db::repository::{
    SurrealFederationLinkRepository, SurrealPasswordHistoryRepository,
    SurrealPasswordResetTokenRepository, SurrealRefreshTokenRepository, SurrealSessionRepository,
    SurrealUserRepository,
};
use axiam_test_support::{other_password, test_password};
use chrono::Utc;
use surrealdb::Surreal;
use surrealdb::engine::local::Mem;
use tokio::sync::Semaphore;
use uuid::Uuid;

/// A busy gate refuses a reset before it spends the link.
#[tokio::test]
async fn a_reset_refused_for_capacity_keeps_the_link_usable() {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();
    let tenant_id = Uuid::new_v4();
    let users = SurrealUserRepository::new(db.clone());
    let id = users
        .create(CreateUser {
            tenant_id,
            username: "alice".into(),
            email: "alice@example.com".into(),
            password: test_password(),
            metadata: None,
        })
        .await
        .unwrap()
        .id;
    users
        .update(
            tenant_id,
            id,
            UpdateUser {
                status: Some(UserStatus::Active),
                email_verified_at: Some(Some(Utc::now())),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let tokens = SurrealPasswordResetTokenRepository::new(db.clone());
    let permits = Arc::new(Semaphore::new(1));
    let svc = PasswordResetService::new(
        users,
        tokens.clone(),
        SurrealFederationLinkRepository::new(db.clone()),
        SurrealPasswordHistoryRepository::new(db.clone()),
        SurrealSessionRepository::new(db.clone()),
        SurrealRefreshTokenRepository::new(db),
        permits.clone(),
        0,
    );
    let (token, _, _) = svc
        .initiate_reset(tenant_id, "alice@example.com", 1, &Peppers::default())
        .await
        .unwrap()
        .expect("a reset token");
    let policy = PasswordPolicy {
        min_length: 8,
        require_uppercase: false,
        require_lowercase: false,
        require_digits: false,
        require_symbols: false,
        password_history_count: 0,
        hibp_check_enabled: false,
    };

    let held = permits.try_acquire().unwrap();
    let new = other_password();
    let refused = svc
        .confirm_reset(tenant_id, &token, &new, &policy, &Peppers::default(), None)
        .await;
    assert!(
        matches!(
            refused,
            Err(axiam_core::error::AxiamError::ServiceUnavailable(_))
        ),
        "{refused:?}"
    );
    tokens
        .get_by_token_hash(tenant_id, &axiam_auth::token::hash_refresh_token(&token))
        .await
        .expect("the link is still unspent");

    drop(held);
    svc.confirm_reset(tenant_id, &token, &new, &policy, &Peppers::default(), None)
        .await
        .expect("the same link works once there is capacity");
}

/// Production code calls Argon2 only where listed here, so that a new door
/// cannot be added beside the gate unnoticed. Test modules (everything from the
/// first `#[cfg(test)]` on) and comments are not looked at.
#[test]
fn no_argon2_call_outside_the_listed_places() {
    const CALLS: [&str; 6] = [
        "peppers().hash(",
        "peppers.hash(",
        "hash_password(",
        "hash_password_into(",
        "Argon2::new",
        "client_state.finish(",
    ];
    // (file, calls in it)
    let allowed: &[(&str, usize)] = &[
        // `HashGate::hash`.
        ("axiam-auth/src/crypto_gate.rs", 1),
        // The repository without a gate (tests and tools).
        ("axiam-db/src/repository/user.rs", 1),
        // The client half of bootstrap's OPAQUE enrolment, under `HashGate::run`.
        ("axiam-api-rest/src/handlers/bootstrap.rs", 1),
        // The key stretching of the OPAQUE client: it runs on clients.
        ("axiam-opaque/src/lib.rs", 2),
    ];

    // `password.rs` holds the functions themselves and the sign-in upgrade
    // under `try_acquire`; it is skipped.
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let mut files = Vec::new();
    for entry in std::fs::read_dir(crates).unwrap() {
        rust_files(&entry.unwrap().path().join("src"), &mut files);
    }
    let mut found = Vec::new();
    for file in files {
        let name = file.strip_prefix(crates).unwrap().to_str().unwrap();
        if name == "axiam-auth/src/password.rs" || name.ends_with("tests.rs") {
            continue;
        }
        let text = std::fs::read_to_string(&file).unwrap();
        let code: String = text
            .split("#[cfg(test)]\nmod ")
            .next()
            .unwrap()
            .lines()
            .map(str::trim)
            .filter(|line| !line.starts_with("//") && !line.contains("fn hash_password("))
            .collect();
        let count: usize = CALLS.iter().map(|call| code.matches(call).count()).sum();
        let expected = allowed.iter().find(|(f, _)| *f == name).map_or(0, |a| a.1);
        if count != expected {
            found.push(format!("{name}: {count} Argon2 calls, {expected} listed"));
        }
    }
    assert!(
        found.is_empty(),
        "run password hashing through `HashGate` (or list the place here): {found:#?}"
    );
    let boot = std::fs::read_to_string(crates.join("axiam-server/src/boot.rs")).unwrap();
    assert!(
        boot.contains("user_repo.with_hash_gate("),
        "the server's user repository hashes under the gate"
    );
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}
