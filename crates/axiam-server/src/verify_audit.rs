//! `axiam-server verify-audit` (TA-25, #1142): compare the whole audit log with
//! its signatures, every tenant's and the system rows, also those that name no
//! organization and that no API shows. It only reads.

use std::collections::HashSet;

use axiam_core::models::audit::AuditVerificationQuery;
use axiam_db::repository::SurrealAuditEvidenceRepository;
use surrealdb::Connection;

use crate::boot::{AppConfig, secret_provider};

/// The log is what was signed.
pub const INTACT: i32 = 0;
/// It could not be compared.
pub const FAILED: i32 = 1;
/// It is not what was signed.
pub const TAMPERED: i32 = 3;

/// Run the command with the configuration of this process and give its exit
/// code.
pub async fn run() -> i32 {
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::WARN)
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .try_init();
    let evidence = match connect().await {
        Ok(evidence) => evidence,
        Err(e) => {
            eprintln!("{e}");
            return FAILED;
        }
    };
    execute(&evidence).await
}

async fn connect() -> Result<SurrealAuditEvidenceRepository<axiam_db::DbClient>, String> {
    let mut config =
        AppConfig::load().map_err(|e| format!("the configuration cannot be read: {e}"))?;
    axiam_core::tls::install_outbound_default(config.outbound_tls.prefer_strongest_kex);
    let secrets = |e| format!("the secrets cannot be read: {e}");
    let provider = secret_provider().await.map_err(secrets)?;
    config.read_audit_keys(provider.as_ref()).map_err(secrets)?;
    crate::rekey::read_db_credentials(&mut config, provider.as_ref()).map_err(secrets)?;
    let pool = axiam_db::DbPool::connect_beside_servers(&config.db)
        .await
        .map_err(|e| format!("could not connect to the datastore: {e}"))?;
    Ok(SurrealAuditEvidenceRepository::new(
        pool.handle_for_repo(),
        config.audit_keys.clone(),
        config.audit_retention(),
    ))
}

/// Verify every chain, print the result and give the exit code.
pub async fn execute<C: Connection>(evidence: &SurrealAuditEvidenceRepository<C>) -> i32 {
    let chains = match evidence.chains().await {
        Ok(chains) => chains,
        Err(e) => {
            eprintln!("the audit log cannot be read: {e}");
            return FAILED;
        }
    };
    let (mut failed, mut tampered) = (false, false);
    for chain in chains {
        let mut query = AuditVerificationQuery::default();
        let (mut verified, mut pending, mut aged) = (0, 0, 0);
        // A batch at a seam is reported by both calls.
        let mut seen = HashSet::new();
        loop {
            let part = match evidence.verify(chain, &query).await {
                Ok(part) => part,
                Err(e) => {
                    eprintln!("{chain}: could not be verified: {e}");
                    failed = true;
                    break;
                }
            };
            verified += part.rows_verified;
            pending += part.rows_pending;
            aged += part.rows_aged_out;
            for finding in part.findings {
                if seen.insert(finding.clone()) {
                    tampered = true;
                    println!("{chain}: {}", serde_json::json!(finding));
                }
            }
            if part.next_cursor.is_none() {
                let head = part.head.map_or_else(
                    || "none".to_owned(),
                    |h| format!("{} {} {}", h.sequence, h.digest, h.signed_at.to_rfc3339()),
                );
                println!(
                    "{chain}: verified {verified}, not signed yet {pending}, aged out {aged}, \
                     findings {}, newest batch {head}",
                    seen.len()
                );
                break;
            }
            query.cursor = part.next_cursor;
        }
    }
    match (tampered, failed) {
        (true, _) => TAMPERED,
        (_, true) => FAILED,
        _ => INTACT,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    use axiam_auth::audit_keys::AuditKeys;
    use axiam_core::models::audit::{ActorType, AuditOutcome, CreateAuditLogEntry};
    use axiam_core::repository::AuditLogRepository;
    use surrealdb::Surreal;
    use surrealdb::engine::local::Mem;
    use uuid::Uuid;

    /// A system row without an organization is in no API answer; the command
    /// covers it.
    #[tokio::test]
    async fn the_exit_code_tells_a_changed_log_from_an_intact_one() {
        let db = Surreal::new::<Mem>(()).await.unwrap();
        db.use_ns("test").use_db("test").await.unwrap();
        axiam_db::run_migrations(&db).await.unwrap();
        axiam_db::SurrealAuditLogRepository::new(db.clone())
            .append(CreateAuditLogEntry {
                tenant_id: Uuid::nil(),
                actor_id: Uuid::nil(),
                actor_type: ActorType::System,
                action: "x".into(),
                resource_id: None,
                outcome: AuditOutcome::Failure,
                ip_address: None,
                metadata: None,
                organization_id: None,
            })
            .await
            .unwrap();
        let pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let keys = AuditKeys::from_pem(&pair.serialize_pem(), "").unwrap();
        let evidence = SurrealAuditEvidenceRepository::new(db.clone(), Arc::new(keys), None);
        let later = chrono::Utc::now() + chrono::Duration::minutes(10);
        evidence.sign_pending("me", later).await.unwrap();
        assert_eq!(execute(&evidence).await, INTACT);

        db.query("UPDATE audit_log SET outcome = 'Success'")
            .await
            .unwrap();
        assert_eq!(execute(&evidence).await, TAMPERED);
    }
}
