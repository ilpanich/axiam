//! What the datastore knows about the deployment's operators (H-105): the
//! account the bootstrap created, and why an account named as an operator cannot
//! act as one.

use surrealdb::{Connection, Surreal};
use surrealdb_types::SurrealValue;
use uuid::Uuid;

use crate::error::DbError;
use crate::repository::tenant::parse_kind;
use crate::repository::user::parse_status;

/// The account that `POST /api/v1/admin/bootstrap` created.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootstrapAccount {
    /// Nobody has bootstrapped this deployment yet.
    None,
    /// The deployment was bootstrapped before the account was recorded (v137).
    /// Which one it was cannot be told from the data, and is not guessed.
    Unrecorded,
    /// The account's user ID, written in the bootstrap's own transaction.
    Recorded(Uuid),
}

#[derive(SurrealValue)]
struct LockRow {
    admin_user_id: Option<String>,
}

#[derive(SurrealValue)]
struct AccountRow {
    tenant_id: String,
    status: String,
}

#[derive(SurrealValue)]
struct TenantKindRow {
    kind: Option<String>,
}

/// Reads who bootstrapped the deployment.
///
/// `bootstrap_lock:global` is created once, by the transaction that creates the
/// account, which spends the one-time setup token; no API writes it afterwards.
pub async fn bootstrap_account<C: Connection>(
    db: &Surreal<C>,
) -> Result<BootstrapAccount, DbError> {
    let mut result = db
        .query("SELECT admin_user_id FROM type::record('bootstrap_lock', 'global')")
        .query("SELECT tenant_id, status FROM user LIMIT 1")
        .await?;
    let lock: Option<LockRow> = result.take(0)?;
    match lock {
        Some(LockRow {
            admin_user_id: Some(id),
        }) => Uuid::parse_str(&id)
            .map(BootstrapAccount::Recorded)
            .map_err(|e| DbError::Serialization(format!("bootstrap_lock.admin_user_id: {e}"))),
        Some(_) => Ok(BootstrapAccount::Unrecorded),
        None => {
            // Older than the lock itself (v22), if it has an account.
            let any: Option<AccountRow> = result.take(1)?;
            Ok(any.map_or(BootstrapAccount::None, |_| BootstrapAccount::Unrecorded))
        }
    }
}

/// Why the account `user_id` cannot act as a deployment operator; `None` if
/// nothing stands in its way but, perhaps, a permission.
pub async fn operator_obstacle<C: Connection>(
    db: &Surreal<C>,
    user_id: Uuid,
) -> Result<Option<&'static str>, DbError> {
    let account: Option<AccountRow> = db
        .query("SELECT tenant_id, status FROM type::record('user', $id)")
        .bind(("id", user_id.to_string()))
        .await?
        .take(0)?;
    let Some(account) = account else {
        return Ok(Some("no user account has this ID"));
    };
    if parse_status(&account.status)?.shuts_out() {
        return Ok(Some("the account is disabled, locked or deleted"));
    }
    let tenant: Option<TenantKindRow> = db
        .query("SELECT kind FROM type::record('tenant', $id)")
        .bind(("id", account.tenant_id))
        .await?
        .take(0)?;
    let organization_level = match tenant {
        Some(tenant) => parse_kind(tenant.kind.as_deref())?.is_organization(),
        None => false,
    };
    Ok((!organization_level)
        .then_some("the account belongs to a tenant, not to an organization's own scope"))
}
