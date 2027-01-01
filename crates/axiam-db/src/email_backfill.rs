//! The data step between schema v153 and v154 (TA-01, F-01): give every
//! account that predates them the source of its address, and find the addresses
//! that are the same one but for letter case.
//!
//! It runs under the startup lease, once: v154 records it as done. It walks the
//! accounts in id order, [`PAGE`] at a time. Each page is one write that keeps
//! what is already there, so an interrupted run is simply started again. The
//! audit table is read through its `(tenant_id, actor_id)` index, once per
//! account whose address is unverified.
//!
//! # What the audit log can show (M-2)
//!
//! The row of a `PUT /api/v1/users/{id}` names the caller and the path, not the
//! fields, so it does not show that the address changed. The row of the notice
//! mailed to the previous address does ([`SELF_CHANGE_ACTION`]): it is written
//! for a change of address and for nothing else. An account that is its own
//! actor in such a row, and whose address is not verified since, holds its
//! owner's claim. Every other address counts as vouched for, as M-2 decides.
//! The notice exists since 1.7.0 and only for a previous address that was
//! verified; accounts the log is silent about are counted for the operator.

use surrealdb::{Connection, Surreal};
use surrealdb_types::SurrealValue;
use tracing::{info, warn};

use axiam_core::models::email_address::EmailSource;

use crate::error::DbError;
use crate::helpers::retry_on_write_conflict;

/// The audit action of the notice mailed to the previous address, as
/// `axiam-api-rest` writes it (`account_lock_reports::AUDIT_NOTICE_SENT`).
pub const SELF_CHANGE_ACTION: &str = "account.email_change_notice_sent";

/// Accounts read and written together.
const PAGE: usize = 200;

/// An account as a page reads it.
#[derive(Debug, Clone, SurrealValue)]
struct AccountRow {
    record_id: String,
    tenant_id: String,
    email: String,
    verified: bool,
    active: bool,
    recorded: bool,
}

/// What a page writes to one account.
#[derive(Debug, Clone, SurrealValue)]
struct PlannedRow {
    record_id: String,
    email: String,
    source: String,
}

/// What the account's own audit rows say.
#[derive(Debug, SurrealValue)]
struct EvidenceRow {
    changed_address: bool,
    updated_itself: bool,
}

/// An address another account already holds.
#[derive(Debug, SurrealValue)]
struct CollisionRow {
    record_id: String,
    tenant_id: String,
}

/// See the module documentation.
pub(crate) async fn run<C: Connection>(db: &Surreal<C>) -> Result<(), DbError> {
    let (mut accounts, mut claimed, mut silent, mut collisions) = (0usize, 0usize, 0usize, 0usize);
    let mut after = String::new();
    loop {
        let page = read_page(db, &after).await?;
        let Some(last) = page.last() else { break };
        after.clone_from(&last.record_id);

        let mut planned = Vec::with_capacity(page.len());
        for account in &page {
            let source = if account.recorded || account.verified {
                // A recorded source is kept by the write.
                EmailSource::Verification
            } else {
                let own = evidence(db, account).await?;
                if own.changed_address {
                    claimed += 1;
                    warn!(
                        tenant_id = %account.tenant_id,
                        user_id = %account.record_id,
                        "the holder of this account changed its address and has not verified it: \
                         it is not told to other systems until it is verified or an administrator \
                         sets it"
                    );
                    EmailSource::Owner
                } else {
                    silent += usize::from(own.updated_itself && account.active);
                    EmailSource::Upgrade
                }
            };
            planned.push(PlannedRow {
                record_id: account.record_id.clone(),
                email: account.email.clone(),
                source: source.as_str().to_owned(),
            });
        }
        accounts += planned.len();
        for held in write_page(db, planned).await? {
            collisions += 1;
            warn!(
                tenant_id = %held.tenant_id,
                user_id = %held.record_id,
                "another account of the tenant holds the same address but for letter case or \
                 whitespace: both keep it, each is found by its exact spelling only, and nobody \
                 else can take it; change one of them"
            );
        }
    }
    if accounts > 0 {
        info!(
            accounts,
            claimed, collisions, "recorded who each account's address comes from"
        );
    }
    if silent > 0 {
        warn!(
            accounts = silent,
            "active accounts with an unverified address have updated their own record, and the \
             audit log does not say whether they changed the address: it counts as vouched for"
        );
    }
    Ok(())
}

/// The next page after the account `after`, in id order.
async fn read_page<C: Connection>(
    db: &Surreal<C>,
    after: &str,
) -> Result<Vec<AccountRow>, DbError> {
    // The id is one this table returned; it is part of the range, which takes
    // no parameter.
    let from = if after.is_empty() {
        "user".to_owned()
    } else {
        format!("user:⟨{after}⟩>..")
    };
    let mut result = db
        .query(format!(
            "SELECT meta::id(id) AS record_id, tenant_id, email, \
                    (email_verified_at ?? NONE) != NONE AS verified, \
                    status = 'Active' AS active, \
                    (email_provenance ?? NONE) != NONE AS recorded \
             FROM {from} LIMIT {PAGE}"
        ))
        .await?;
    Ok(result.take(0)?)
}

/// What the audit rows of which `account` is the actor say about it. A
/// provisioning token acts as the account it is bound to; its rows name the
/// token and are not the holder's.
async fn evidence<C: Connection>(
    db: &Surreal<C>,
    account: &AccountRow,
) -> Result<EvidenceRow, DbError> {
    let mut result = db
        .query(
            "RETURN { \
                 changed_address: array::len((SELECT VALUE id FROM audit_log \
                     WHERE tenant_id = $tenant_id AND actor_id = $user_id \
                       AND action = $changed AND resource_id = $user_id \
                       AND outcome = 'Success' AND metadata.scim_token_id = NONE LIMIT 1)) > 0, \
                 updated_itself: array::len((SELECT VALUE id FROM audit_log \
                     WHERE tenant_id = $tenant_id AND actor_id = $user_id \
                       AND action = $updated AND outcome = 'Success' LIMIT 1)) > 0 \
             }",
        )
        .bind(("tenant_id", account.tenant_id.clone()))
        .bind(("user_id", account.record_id.clone()))
        .bind(("changed", SELF_CHANGE_ACTION))
        .bind((
            "updated",
            format!("PUT /api/v1/users/{}", account.record_id),
        ))
        .await?;
    let row: Option<EvidenceRow> = result.take(0)?;
    row.ok_or_else(|| DbError::Migration("the audit log gave no answer".into()))
}

/// Write a page, and return its accounts whose address an account with a lower
/// id already holds.
///
/// Writing a row is also what fills its derived columns (`email_folded`,
/// `email_key`), so the first pass writes every row of the page and the second
/// compares. Only a lower id is looked for: every one of those has been written
/// by an earlier page or the first pass.
async fn write_page<C: Connection>(
    db: &Surreal<C>,
    planned: Vec<PlannedRow>,
) -> Result<Vec<CollisionRow>, DbError> {
    retry_on_write_conflict(|| async {
        let mut result = db
            .query(
                "BEGIN TRANSACTION; \
                 FOR $row IN $rows { \
                     UPDATE type::record('user', $row.record_id) SET \
                         email_provenance = IF email_provenance != NONE THEN email_provenance \
                             ELSE { \
                                 source: IF email = $row.email THEN $row.source ELSE 'owner' END, \
                                 at: IF $row.source = 'verification' \
                                     THEN email_verified_at ?? time::now() \
                                     ELSE time::now() END, \
                                 address: email \
                             } END; \
                 }; \
                 FOR $row IN $rows { \
                     LET $held = (SELECT id, tenant_id, email_folded \
                         FROM ONLY type::record('user', $row.record_id)); \
                     LET $holders = (SELECT VALUE id FROM user \
                         WHERE tenant_id = $held.tenant_id AND email_folded = $held.email_folded \
                           AND id < $held.id LIMIT 1); \
                     IF array::len($holders) > 0 { \
                         UPDATE $held.id SET email_collision = $held.email_folded; \
                     }; \
                 }; \
                 SELECT meta::id(id) AS record_id, tenant_id \
                     FROM $rows.map(|$row| type::record('user', $row.record_id)) \
                     WHERE email_collision != NONE; \
                 COMMIT TRANSACTION",
            )
            .bind(("rows", planned.clone()))
            .await?
            .check()?;
        // Result slots: BEGIN (0), the two loops (1, 2), the SELECT (3).
        Ok(result.take(3)?)
    })
    .await
}
