//! SurrealDB implementation of [`AuditLogRepository`].
//!
//! Audit logs are append-only, and this module is where that is actually
//! enforced. The table's `FOR update NONE` / `FOR delete NONE` permissions
//! read like the guarantee but do not provide it: `axiam-server` connects as
//! a SurrealDB **root** user, and table permission clauses apply to record and
//! scope users, not to root. The real control is that only three methods here
//! write anything other than an INSERT, each deliberate and each documented:
//!
//! - [`AuditLogRepository::pseudonymize_actor`] — the GDPR erasure scrub
//!   (D-03/D-04), which anonymises the subject in place rather than deleting
//!   the record.
//! - [`AuditLogRepository::prune_older_than`] — retention (T-119), driven by
//!   the background sweep on a clock and reachable from no HTTP handler.
//!
//! One deletion lives outside this module: the tenant purge
//! (`super::tenant_purge`, run by the cleanup job after a tenant's deletion)
//! deletes that tenant's rows at or before the time of the export its
//! deletion required (T-118, R1W1-04), and the signatures over nothing else.
//! It deletes nothing the export does not hold and updates no row.
//!
//! `audit_signature` (TA-25) is append-only in the same way: `super::audit_evidence`
//! inserts, retention and the tenant purge delete, nothing updates. An erasure
//! may change only what a signature leaves out; the list of it is
//! [`axiam_core::audit_evidence::UNSIGNED_METADATA`] and `UNSIGNED_COLUMNS`.
//!
//! Adding a third is a security decision, not a refactor.

use axiam_core::audit_evidence::{
    ERASED_EXTERNAL_KEYS, ERASED_ID_KEYS, ERASED_PII_KEYS, ERASED_SINGLE_KEYS, action_without_ids,
};
use axiam_core::audit_minimisation::AuditMinimisation;
use axiam_core::error::AxiamResult;
use axiam_core::id::new_id;
use axiam_core::models::audit::{ActorType, AuditLogEntry, AuditOutcome, CreateAuditLogEntry};
use axiam_core::repository::{AuditLogFilter, AuditLogRepository, PaginatedResult, Pagination};
use chrono::{DateTime, Utc};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use surrealdb::Connection;
use surrealdb::method::Query;
use surrealdb_types::{RecordId, SurrealValue};
use uuid::Uuid;

use crate::error::DbError;
use crate::handle::DbHandle;
use crate::helpers::{
    CountRow, classify_write_error, paginate, retry_on_write_conflict, take_first_or_not_found,
    thrown,
};
use crate::repository::user::tx_error_text;

// ---------------------------------------------------------------------------
// Row structs
// ---------------------------------------------------------------------------

/// Every metadata key the Art. 17 erasure clears. A producer that records
/// another identifier of a person must get it cleared and listed here;
/// `audit_erasure_sources_test` reads the sources and fails until it is.
#[doc(hidden)]
pub fn erased_metadata_keys() -> Vec<&'static str> {
    // The single keys are named one by one in `ERASE_GRANTEE_SQL` and in the
    // actor scrub. No signature covers any of them (`UNSIGNED_METADATA`).
    [
        ERASED_SINGLE_KEYS,
        ERASED_ID_KEYS,
        ERASED_EXTERNAL_KEYS,
        ERASED_PII_KEYS,
    ]
    .concat()
}

/// Rows that name the account only by `resource_id`, with what the provider
/// asserted about it (`federation_link_offer`).
const LINK_OFFER_ACTIONS: &str = "['federation.link_offered', \
    'federation.link_offer_completed', 'federation.link_offer_declined', \
    'federation.link_offer_refused']";

/// The statement that clears the identifiers of erased accounts from the rows
/// that name them, whoever the actor is (F-17).
///
/// `$user_ids` are the accounts. `$resources` are the resource ids that stand
/// for them: their own ids during an erasure, and the nil id for an account
/// erased earlier, whose resource ids are cleared already. So it must run
/// before the erasure clears `resource_id`.
///
/// A directory sign-in refused before the account existed names only the
/// directory entry; it is found through the entry id of the account's other
/// rows. The address is removed from the rows of a sign-in or an offer that
/// nobody was signed in for: it is the person's. A signed-in actor's address
/// is the actor's.
fn erase_identifiers_sql(scope: &str) -> String {
    let offer = format!("(action IN {LINK_OFFER_ACTIONS} AND resource_id IN $resources)");
    let refused_entry = "(actor_id = $nil_uuid AND resource_id = NONE \
        AND metadata.directory_external_id IN $entries)";
    let named = "metadata.user_id IN $user_ids";

    let mut matches: Vec<String> = ERASED_ID_KEYS
        .iter()
        .map(|k| format!("metadata.{k} IN $user_ids"))
        .collect();
    matches.push(offer.clone());
    matches
        .push("(resource_id IN $resources AND metadata.directory_external_id != NONE)".to_owned());
    matches.push(refused_entry.to_owned());

    // Each assignment sees the ones before it, so whatever reads a key comes
    // before the assignment that clears it: `user_id` is last.
    let mut set = vec![format!(
        "ip_address = IF actor_id = $nil_uuid AND (\
             (action = 'federation.native_login' AND {named}) OR {offer} OR {refused_entry}) \
             THEN NONE ELSE ip_address END"
    )];
    let mut clear = |key: &str, when: &str, value: &str| {
        set.push(format!(
            "metadata.{key} = IF {when} THEN {value} ELSE metadata.{key} END"
        ));
    };
    clear("external_subject", named, "NONE");
    clear("external_account", &format!("{named} OR {offer}"), "NONE");
    clear(
        "directory_external_id",
        &format!("{named} OR resource_id IN $resources OR {refused_entry}"),
        "NONE",
    );
    for key in ERASED_PII_KEYS {
        clear(
            key,
            &format!("{named} AND metadata.{key} != NONE"),
            "'[redacted]'",
        );
    }
    for key in ERASED_ID_KEYS.iter().rev() {
        clear(key, &format!("metadata.{key} IN $user_ids"), "$nil_uuid");
    }

    format!(
        "LET $entries = array::distinct((SELECT VALUE metadata.directory_external_id \
             FROM audit_log WHERE {scope} AND resource_id IN $resources \
             AND metadata.directory_external_id != NONE)); \
         LET $rows = (SELECT VALUE id FROM audit_log WHERE {scope} AND ({})); \
         UPDATE $rows SET {} RETURN NONE",
        matches.join(" OR "),
        set.join(", ")
    )
}

/// How many erasures [`clear_identifiers_of_erased`] reads at a time.
const ERASED_PAGE: usize = 100;

#[derive(Debug, SurrealValue)]
struct ErasedRow {
    record_id: String,
    tenant_id: String,
    user_id: String,
}

/// Every account erased so far: from the proofs, read [`ERASED_PAGE`] at a
/// time, and from the accounts whose erasure still owes its record.
async fn erased_accounts<C: Connection>(
    db: &surrealdb::Surreal<C>,
) -> Result<Vec<ErasedRow>, DbError> {
    let mut erased: Vec<ErasedRow> = Vec::new();
    let mut after = String::new();
    loop {
        // The id is one this table returned; it is part of the range, which
        // takes no parameter.
        let from = if after.is_empty() {
            "erasure_proof".to_owned()
        } else {
            format!("erasure_proof:⟨{after}⟩>..")
        };
        let mut result = db
            .query(format!(
                "SELECT meta::id(id) AS record_id, tenant_id, user_id FROM {from} \
                 LIMIT {ERASED_PAGE}"
            ))
            .await?
            .check()?;
        let page: Vec<ErasedRow> = result.take(0)?;
        let Some(last) = page.last() else { break };
        after.clone_from(&last.record_id);
        erased.extend(page);
    }
    // Anonymized, but cut before the proof was written.
    let mut result = db
        .query(
            "SELECT meta::id(id) AS record_id, tenant_id, meta::id(id) AS user_id FROM user \
             WHERE erasure_audit_pending != NONE AND status = 'Anonymized'",
        )
        .await?
        .check()?;
    let pending: Vec<ErasedRow> = result.take(0)?;
    erased.extend(pending);
    Ok(erased)
}

/// The one-time clean-up for accounts erased before 1.10.0 (TA-14), run by the
/// schema migration under the startup lease.
///
/// Clears one statement per tenant of a page; no audit row is read into the
/// server. Running it again matches nothing new.
pub(crate) async fn clear_identifiers_of_erased<C: Connection>(
    db: &surrealdb::Surreal<C>,
) -> Result<(), DbError> {
    let repo = SurrealAuditLogRepository::new(db.clone());
    let erased = erased_accounts(db).await?;
    for page in erased.chunks(ERASED_PAGE) {
        repo.clear_page(page).await?;
    }
    if !erased.is_empty() {
        tracing::info!(
            erasures = erased.len(),
            "cleared the audit log's remaining identifiers of accounts erased before"
        );
    }
    Ok(())
}

/// The one-time step of TA-65, run by the schema migration: the ids of accounts
/// erased earlier leave the actions, in one pass over the log for all of them.
/// A start that is cut goes on after the last page it finished.
pub(crate) async fn clear_action_ids_of_erased<C: Connection>(
    db: &surrealdb::Surreal<C>,
) -> Result<(), DbError> {
    let repo = SurrealAuditLogRepository::new(db.clone());
    let mut scopes: BTreeMap<String, Arc<ErasureScope>> = BTreeMap::new();
    let mut erased: HashMap<Uuid, Arc<ErasureScope>> = HashMap::new();
    for row in erased_accounts(db).await? {
        let scope = match scopes.get(&row.tenant_id) {
            Some(scope) => scope.clone(),
            None => {
                let tenant_id = Uuid::parse_str(&row.tenant_id).map_err(|e| {
                    DbError::Migration(format!("erasure of a malformed tenant: {e}"))
                })?;
                let scope = Arc::new(
                    repo.organization_tenant_ids(tenant_id)
                        .await
                        .map_err(|e| DbError::Migration(e.to_string()))?
                        .into(),
                );
                scopes.insert(row.tenant_id.clone(), Arc::clone(&scope));
                scope
            }
        };
        let user_id = Uuid::parse_str(&row.user_id)
            .map_err(|e| DbError::Migration(format!("erasure of a malformed account: {e}")))?;
        erased.insert(user_id, scope);
    }
    if erased.is_empty() {
        return Ok(());
    }
    let rows = repo.erase_action_ids(&erased, Some(ACTION_RESUME)).await?;
    tracing::info!(
        rows,
        "took the ids of accounts erased before out of the audit log's actions"
    );
    Ok(())
}

/// Where the erasure of one account reaches: [`erasure_scope_clause`], for rows
/// that are already read.
struct ErasureScope {
    organization: Option<String>,
    tenant_ids: HashSet<String>,
}

impl From<(Option<String>, Vec<String>)> for ErasureScope {
    fn from((organization, tenant_ids): (Option<String>, Vec<String>)) -> Self {
        Self {
            organization,
            tenant_ids: tenant_ids.into_iter().collect(),
        }
    }
}

impl ErasureScope {
    fn holds(&self, row: &ActionRow) -> bool {
        self.tenant_ids.contains(&row.tenant_id)
            || (self.organization.is_some()
                && self.organization == row.organization_id
                && row.tenant_id == Uuid::nil().to_string())
    }
}

/// Where the one-time step keeps how far it came, beside the startup lease.
const ACTION_RESUME: &str = "_migration_lock:erased_action_ids";

/// How many rows [`SurrealAuditLogRepository::erase_action_ids`] reads at a
/// time.
const ACTION_PAGE: usize = 1000;

#[derive(Debug, SurrealValue)]
struct ActionRow {
    record_id: String,
    tenant_id: String,
    #[surreal(default)]
    organization_id: Option<String>,
    action: String,
}

#[derive(Debug, SurrealValue)]
struct ActionChange {
    record_id: String,
    action: String,
}

/// Query 2b of `pseudonymize_actor` (#808): one `SELECT` over the four
/// network-role actions, the rows about a reactor's question (S5g-L3) and the
/// request rows that came with the subject's unrelated token (F-05), then
/// one `UPDATE` that clears, per row, the field its action names. The `IF` per
/// field leaves every other field as it was.
///
/// `{scope}` is the erasure's partition clause ([`erasure_scope_clause`]).
const ERASE_GRANTEE_SQL: &str = "\
    LET $rows = (SELECT VALUE id FROM audit_log \
        WHERE {scope} \
        AND (action IN ['network_role.assigned', 'network_role.unassigned', \
                        'network_role.assign_refused', 'network_role.unassign_refused'] \
             OR string::starts_with(action, 'reactor.') \
             OR actor_id = $nil_uuid) \
        AND ((action IN ['network_role.assigned', 'network_role.unassigned'] \
              AND metadata.grantee.kind = 'user' AND metadata.grantee.id = $user_id) \
             OR (action IN ['network_role.assign_refused', 'network_role.unassign_refused'] \
                 AND (metadata.after.user = $user_id OR metadata.before.user = $user_id)) \
             OR (string::starts_with(action, 'reactor.') \
                 AND metadata.account_id = $user_id) \
             OR (actor_id = $nil_uuid AND metadata.unrelated_token.subject_id = $user_id))); \
    UPDATE $rows SET \
        metadata.grantee.id = IF action IN ['network_role.assigned', 'network_role.unassigned'] \
            AND metadata.grantee.kind = 'user' AND metadata.grantee.id = $user_id \
            THEN $nil_uuid ELSE metadata.grantee.id END, \
        metadata.after.user = IF action IN ['network_role.assign_refused', \
                'network_role.unassign_refused'] AND metadata.after.user = $user_id \
            THEN $nil_uuid ELSE metadata.after.user END, \
        metadata.before.user = IF action IN ['network_role.assign_refused', \
                'network_role.unassign_refused'] AND metadata.before.user = $user_id \
            THEN $nil_uuid ELSE metadata.before.user END, \
        metadata.account_id = IF string::starts_with(action, 'reactor.') \
                AND metadata.account_id = $user_id \
            THEN $nil_uuid ELSE metadata.account_id END, \
        metadata.unrelated_token.subject_id = IF metadata.unrelated_token.subject_id = $user_id \
            THEN $nil_uuid ELSE metadata.unrelated_token.subject_id END";

#[derive(Debug, SurrealValue)]
struct AuditLogRow {
    tenant_id: String,
    actor_id: String,
    actor_type: String,
    action: String,
    resource_id: Option<String>,
    outcome: String,
    ip_address: Option<String>,
    metadata: serde_json::Value,
    timestamp: DateTime<Utc>,
    /// SA-02 (N1): absent on every row written before v116.
    #[surreal(default)]
    organization_id: Option<String>,
}

#[derive(Debug, SurrealValue)]
pub(super) struct AuditLogRowWithId {
    record_id: String,
    tenant_id: String,
    actor_id: String,
    actor_type: String,
    action: String,
    resource_id: Option<String>,
    outcome: String,
    ip_address: Option<String>,
    metadata: serde_json::Value,
    timestamp: DateTime<Utc>,
    /// SA-02 (N1): absent on every row written before v116.
    #[surreal(default)]
    organization_id: Option<String>,
}

/// [`AuditLogRepository::append_many`]'s statement: every row of the batch,
/// in order, in one `INSERT`. `RETURN NONE` because the worker that calls it
/// needs to know only that the rows were written, and returning them would
/// serialise every row back over the wire for nothing.
///
/// `timestamp` is left to the field's `DEFAULT time::now()`, exactly as the
/// single-row `CREATE` leaves it: the datastore stamps audit rows, never the
/// application.
const INSERT_MANY_SQL: &str = "INSERT INTO audit_log $rows RETURN NONE";

/// One row of [`INSERT_MANY_SQL`]: the fields `append`'s `CREATE` sets, with
/// the same types. `None` options are sent as NONE, as the bound parameters
/// of the `CREATE` are, because the schema's `option<string>` refuses NULL.
#[derive(Debug, SurrealValue)]
struct AuditInsertRow {
    id: RecordId,
    tenant_id: String,
    actor_id: String,
    actor_type: String,
    action: String,
    resource_id: Option<String>,
    outcome: String,
    ip_address: Option<String>,
    metadata: serde_json::Value,
    organization_id: Option<String>,
}

impl AuditInsertRow {
    fn new(id: Uuid, input: CreateAuditLogEntry) -> Self {
        let organization_id = system_partition_organization(&input);
        Self {
            id: RecordId::new("audit_log", id.to_string()),
            tenant_id: input.tenant_id.to_string(),
            actor_id: input.actor_id.to_string(),
            actor_type: actor_type_str(&input.actor_type).to_string(),
            action: input.action,
            resource_id: input.resource_id.map(|r| r.to_string()),
            outcome: outcome_str(&input.outcome).to_string(),
            ip_address: input.ip_address,
            metadata: input
                .metadata
                .unwrap_or(serde_json::Value::Object(Default::default())),
            organization_id,
        }
    }
}

/// SA-02 (N1): the organization of a system-partition row only. A tenant's row
/// belongs to its tenant's organization, and a second copy of that would be one
/// that can disagree. Shared by the single-row `CREATE` and the batched
/// `INSERT`, so both write the same column.
fn system_partition_organization(input: &CreateAuditLogEntry) -> Option<String> {
    input
        .organization_id
        .filter(|_| input.tenant_id.is_nil())
        .map(|o| o.to_string())
}

// ---------------------------------------------------------------------------
// Enum helpers
// ---------------------------------------------------------------------------

fn parse_actor_type(s: &str) -> Result<ActorType, DbError> {
    match s {
        "User" => Ok(ActorType::User),
        "ServiceAccount" => Ok(ActorType::ServiceAccount),
        "System" => Ok(ActorType::System),
        other => Err(DbError::Migration(format!("unknown actor type: {other}"))),
    }
}

fn actor_type_str(t: &ActorType) -> &'static str {
    match t {
        ActorType::User => "User",
        ActorType::ServiceAccount => "ServiceAccount",
        ActorType::System => "System",
    }
}

fn parse_outcome(s: &str) -> Result<AuditOutcome, DbError> {
    match s {
        "Success" => Ok(AuditOutcome::Success),
        "Failure" => Ok(AuditOutcome::Failure),
        "Denied" => Ok(AuditOutcome::Denied),
        other => Err(DbError::Migration(format!(
            "unknown audit outcome: {other}"
        ))),
    }
}

fn outcome_str(o: &AuditOutcome) -> &'static str {
    match o {
        AuditOutcome::Success => "Success",
        AuditOutcome::Failure => "Failure",
        AuditOutcome::Denied => "Denied",
    }
}

fn parse_organization(raw: Option<&str>) -> Result<Option<Uuid>, DbError> {
    raw.map(Uuid::parse_str)
        .transpose()
        .map_err(|e| DbError::Migration(format!("invalid organization UUID: {e}")))
}

// ---------------------------------------------------------------------------
// Row → domain conversion
// ---------------------------------------------------------------------------

impl AuditLogRow {
    fn into_entry(self, id: Uuid) -> Result<AuditLogEntry, DbError> {
        let tenant_id = Uuid::parse_str(&self.tenant_id)
            .map_err(|e| DbError::Migration(format!("invalid tenant UUID: {e}")))?;
        let actor_id = Uuid::parse_str(&self.actor_id)
            .map_err(|e| DbError::Migration(format!("invalid actor UUID: {e}")))?;
        let resource_id = self
            .resource_id
            .as_deref()
            .map(Uuid::parse_str)
            .transpose()
            .map_err(|e| DbError::Migration(format!("invalid resource UUID: {e}")))?;

        Ok(AuditLogEntry {
            id,
            tenant_id,
            actor_id,
            actor_type: parse_actor_type(&self.actor_type)?,
            action: self.action,
            resource_id,
            outcome: parse_outcome(&self.outcome)?,
            ip_address: self.ip_address,
            metadata: self.metadata,
            timestamp: self.timestamp,
            organization_id: parse_organization(self.organization_id.as_deref())?,
        })
    }
}

impl AuditLogRowWithId {
    pub(super) fn try_into_entry(self) -> Result<AuditLogEntry, DbError> {
        let id = Uuid::parse_str(&self.record_id)
            .map_err(|e| DbError::Migration(format!("invalid UUID: {e}")))?;
        let tenant_id = Uuid::parse_str(&self.tenant_id)
            .map_err(|e| DbError::Migration(format!("invalid tenant UUID: {e}")))?;
        let actor_id = Uuid::parse_str(&self.actor_id)
            .map_err(|e| DbError::Migration(format!("invalid actor UUID: {e}")))?;
        let resource_id = self
            .resource_id
            .as_deref()
            .map(Uuid::parse_str)
            .transpose()
            .map_err(|e| DbError::Migration(format!("invalid resource UUID: {e}")))?;

        Ok(AuditLogEntry {
            id,
            tenant_id,
            actor_id,
            actor_type: parse_actor_type(&self.actor_type)?,
            action: self.action,
            resource_id,
            outcome: parse_outcome(&self.outcome)?,
            ip_address: self.ip_address,
            metadata: self.metadata,
            timestamp: self.timestamp,
            organization_id: parse_organization(self.organization_id.as_deref())?,
        })
    }
}

// ---------------------------------------------------------------------------
// Filter helpers (shared between count + data queries to avoid drift)
// ---------------------------------------------------------------------------

/// Pre-computed bind values for filter parameters.
enum FilterBind {
    Str(&'static str, String),
    DateTime(&'static str, DateTime<Utc>),
}

/// Build the WHERE clause and collected bind values from an `AuditLogFilter`.
///
/// Always includes `tenant_id = $tenant_id` (bound separately by the caller).
fn build_filter_clause(filter: &AuditLogFilter) -> (String, Vec<FilterBind>) {
    let mut conditions = vec!["tenant_id = $tenant_id".to_string()];
    let mut binds: Vec<FilterBind> = Vec::new();

    if let Some(actor_id) = &filter.actor_id {
        conditions.push("actor_id = $actor_id".into());
        binds.push(FilterBind::Str("actor_id", actor_id.to_string()));
    }
    if let Some(action) = &filter.action {
        conditions.push("action = $action".into());
        binds.push(FilterBind::Str("action", action.clone()));
    }
    if let Some(outcome) = &filter.outcome {
        conditions.push("outcome = $outcome".into());
        binds.push(FilterBind::Str("outcome", outcome_str(outcome).into()));
    }
    if let Some(resource_id) = &filter.resource_id {
        conditions.push("resource_id = $resource_id".into());
        binds.push(FilterBind::Str("resource_id", resource_id.to_string()));
    }
    if let Some(from) = &filter.from {
        conditions.push("timestamp >= $from_ts".into());
        binds.push(FilterBind::DateTime("from_ts", *from));
    }
    if let Some(to) = &filter.to {
        conditions.push("timestamp <= $to_ts".into());
        binds.push(FilterBind::DateTime("to_ts", *to));
    }

    (conditions.join(" AND "), binds)
}

/// Apply pre-computed filter binds to a query.
fn apply_filter_binds<'a, C: Connection>(
    mut query: surrealdb::method::Query<'a, C>,
    binds: &'a [FilterBind],
) -> surrealdb::method::Query<'a, C> {
    for bind in binds {
        match bind {
            FilterBind::Str(key, val) => {
                query = query.bind((*key, val.clone()));
            }
            FilterBind::DateTime(key, val) => {
                query = query.bind((*key, *val));
            }
        }
    }
    query
}

// ---------------------------------------------------------------------------
// Repository
// ---------------------------------------------------------------------------

/// SurrealDB implementation of the audit log repository.
#[derive(Clone)]
pub struct SurrealAuditLogRepository<C: Connection> {
    db: DbHandle<C>,
    /// T-110 — whether this deployment minimises what it collects.
    ///
    /// Held **here**, on the repository, and not on the audit middleware,
    /// because the middleware is one producer among eighteen: the OAuth2
    /// replay record, the GDPR erasure proof, the webhook consumer, the
    /// federation secret backfill and the rest all call
    /// [`AuditLogRepository::append`] directly. This is the only code every
    /// audit row passes through, and "before the append-only write" has to
    /// mean *every* write or it means nothing.
    minimisation: AuditMinimisation,
}

impl<C: Connection> SurrealAuditLogRepository<C> {
    /// Without minimisation — today's behaviour, and what every test and every
    /// caller that has no opinion gets.
    pub fn new(db: impl Into<DbHandle<C>>) -> Self {
        let db = db.into();
        Self {
            db,
            minimisation: AuditMinimisation::default(),
        }
    }

    /// With the deployment's minimisation policy (T-110).
    ///
    /// A builder rather than a second constructor parameter, so the several
    /// dozen existing `new` call sites stay unchanged and the composition root
    /// is the one place that opts in.
    #[must_use]
    pub fn with_minimisation(mut self, minimisation: AuditMinimisation) -> Self {
        self.minimisation = minimisation;
        self
    }
}

/// Writes one row, with what [`bind_row`] binds.
const CREATE_ROW: &str = "CREATE type::record('audit_log', $id) SET \
     tenant_id = $tenant_id, \
     actor_id = $actor_id, \
     actor_type = $actor_type, \
     action = $action, \
     resource_id = $resource_id, \
     outcome = $outcome, \
     ip_address = $ip_address, \
     metadata = $metadata, \
     organization_id = $organization_id";

/// The `THROW` of `append_ingested`: there is nothing left to write.
const NONCE_SPENT: &str = "axiam:audit_nonce_spent";

fn bind_row<C: Connection>(
    query: Query<'_, C>,
    id: Uuid,
    input: CreateAuditLogEntry,
) -> Query<'_, C> {
    let organization_id = system_partition_organization(&input);
    let metadata = input
        .metadata
        .unwrap_or(serde_json::Value::Object(Default::default()));
    query
        .bind(("id", id.to_string()))
        .bind(("tenant_id", input.tenant_id.to_string()))
        .bind(("actor_id", input.actor_id.to_string()))
        .bind(("actor_type", actor_type_str(&input.actor_type).to_string()))
        .bind(("action", input.action))
        .bind(("resource_id", input.resource_id.map(|r| r.to_string())))
        .bind(("outcome", outcome_str(&input.outcome).to_string()))
        .bind(("ip_address", input.ip_address))
        .bind(("metadata", metadata))
        .bind(("organization_id", organization_id))
}

/// Where the erasure scrub reaches (SB-15, N15; wave-4 review M3): the rows of
/// every tenant in `$tenant_ids` and, when the subject's organization is
/// known, the organization's own rows in the system partition (`tenant_id`
/// nil, `organization_id` that organization; bound as `$nil_uuid` and
/// `$org_id`). Without an organization the system partition is not touched:
/// `organization_id = NONE` would match every organization's rows written
/// before v116.
fn erasure_scope_clause(organization: bool) -> &'static str {
    if organization {
        "(tenant_id IN $tenant_ids OR (tenant_id = $nil_uuid AND organization_id = $org_id))"
    } else {
        "tenant_id IN $tenant_ids"
    }
}

impl<C: Connection> SurrealAuditLogRepository<C> {
    /// The subject's organization and the ids (as strings) of every tenant of
    /// it, the home tenant included:
    ///
    /// * the tenant rows of the organization, tombstoned ones included;
    /// * wave-4 review (M3): the tenants of the organization that the purge
    ///   has already removed, whose rows written after their audit export stay
    ///   until the retention sweep. Their tenant row is gone, so they are read
    ///   from the system log, whose `tenants.deleted` and `tenants.purged`
    ///   records name the tenant (`resource_id`) and its organization (the
    ///   purge never deletes a system row). A tenant removed with no such
    ///   record (an orphan of a deletion before #523) cannot be found.
    ///
    /// The organization is read from the home tenant's row, or, when that row
    /// is gone too, from its own deletion record. Falls back to `[tenant_id]`
    /// and no organization, so the scrub never narrows below the home tenant.
    async fn organization_tenant_ids(
        &self,
        tenant_id: Uuid,
    ) -> AxiamResult<(Option<String>, Vec<String>)> {
        let home = tenant_id.to_string();
        let mut r = self
            .db
            .current()
            .query(
                "LET $org = (SELECT VALUE organization_id FROM type::record('tenant', $tenant_id))[0] \
                     ?? (SELECT VALUE organization_id FROM audit_log \
                         WHERE tenant_id = $nil_uuid AND action IN $records \
                           AND resource_id = $tenant_id AND organization_id != NONE \
                         LIMIT 1)[0]; \
                 RETURN $org; \
                 RETURN IF $org = NONE THEN [] ELSE \
                     array::union( \
                         (SELECT VALUE meta::id(id) FROM tenant WHERE organization_id = $org), \
                         (SELECT VALUE resource_id FROM audit_log \
                             WHERE tenant_id = $nil_uuid AND organization_id = $org \
                               AND action IN $records AND resource_id != NONE)) \
                 END;",
            )
            .bind(("tenant_id", home.clone()))
            .bind(("nil_uuid", Uuid::nil().to_string()))
            .bind((
                "records",
                vec![
                    super::tenant_purge::TENANT_DELETED_ACTION.to_string(),
                    super::tenant_purge::TENANT_PURGED_ACTION.to_string(),
                ],
            ))
            .await
            .map_err(DbError::from)?
            .check()
            .map_err(|e| DbError::Migration(e.to_string()))?;
        let organization: Option<String> = r.take(1).map_err(DbError::from)?;
        let mut ids: Vec<String> = r.take(2).map_err(DbError::from)?;
        if !ids.contains(&home) {
            ids.push(home);
        }
        Ok((organization, ids))
    }

    /// Run [`erase_identifiers_sql`] over the organization of `tenant_id`.
    async fn erase_identifiers(
        &self,
        organization: &Option<String>,
        tenant_ids: &[String],
        user_ids: Vec<String>,
        resources: Vec<String>,
    ) -> Result<(), DbError> {
        let sql = erase_identifiers_sql(erasure_scope_clause(organization.is_some()));
        retry_on_write_conflict(|| async {
            self.db
                .current()
                .query(&sql)
                .bind(("nil_uuid", Uuid::nil().to_string()))
                .bind(("tenant_ids", tenant_ids.to_vec()))
                .bind(("org_id", organization.clone()))
                .bind(("user_ids", user_ids.clone()))
                .bind(("resources", resources.clone()))
                .await?
                .check()
        })
        .await
        .map_err(|e| DbError::Migration(e.to_string()))?;
        Ok(())
    }

    /// Make the id of an erased account the nil UUID wherever the path in an
    /// `action` names it, in rows its erasure reaches. No signature covers
    /// such an id (`audit_evidence`).
    ///
    /// A path can spell an id in ways no datastore predicate finds all of, and
    /// no index serves `action`: the whole log is read, [`ACTION_PAGE`] rows
    /// at a time in id order, so that no statement is long and none holds up a
    /// write. With `resume`, a record id, the pass starts where that record
    /// says and keeps it up to date. Returns the number of rows changed.
    async fn erase_action_ids(
        &self,
        erased: &HashMap<Uuid, Arc<ErasureScope>>,
        resume: Option<&str>,
    ) -> Result<usize, DbError> {
        let mut after = String::new();
        if let Some(record) = resume {
            let mut result = self
                .db
                .current()
                .query(format!("SELECT VALUE resume_after FROM {record}"))
                .await?
                .check()?;
            let saved: Vec<Option<String>> = result.take(0)?;
            after = saved.into_iter().flatten().next().unwrap_or_default();
        }
        let mut changed = 0;
        loop {
            // The id is one this table returned, as in [`erased_accounts`].
            let from = if after.is_empty() {
                "audit_log".to_owned()
            } else {
                format!("audit_log:⟨{after}⟩>..")
            };
            let mut result = self
                .db
                .current()
                .query(format!(
                    "LET $page = (SELECT meta::id(id) AS record_id, tenant_id, \
                         organization_id, action FROM {from} LIMIT {ACTION_PAGE}); \
                     RETURN array::last($page).record_id; \
                     RETURN $page[WHERE string::contains(action, '/')]"
                ))
                .await?
                .check()?;
            let Some(last) = result.take::<Option<String>>(1)? else {
                break;
            };
            after = last;
            let changes: Vec<ActionChange> = result
                .take::<Vec<ActionRow>>(2)?
                .into_iter()
                .filter_map(|row| {
                    action_without_ids(&row.action, |id| {
                        erased.get(&id).is_some_and(|scope| scope.holds(&row))
                    })
                    .map(|action| ActionChange {
                        record_id: row.record_id,
                        action,
                    })
                })
                .collect();
            changed += changes.len();
            let changes: Vec<surrealdb_types::Value> =
                changes.into_iter().map(SurrealValue::into_value).collect();
            if !changes.is_empty() {
                retry_on_write_conflict(|| async {
                    self.db
                        .current()
                        .query(
                            "FOR $change IN $changes { \
                                 UPDATE type::record('audit_log', $change.record_id) \
                                     SET action = $change.action RETURN NONE; \
                             }",
                        )
                        .bind(("changes", changes.clone()))
                        .await?
                        .check()
                })
                .await?;
            }
            if let Some(record) = resume {
                self.db
                    .current()
                    .query(format!(
                        "UPSERT {record} SET resume_after = $after RETURN NONE"
                    ))
                    .bind(("after", after.clone()))
                    .await?
                    .check()?;
            }
        }
        // Done: a later run, if one is ever forced, reads the whole log again.
        if let Some(record) = resume {
            self.db
                .current()
                .query(format!("DELETE {record}"))
                .await?
                .check()?;
        }
        Ok(changed)
    }

    /// The clean-up for one page of earlier erasures, tenant by tenant.
    async fn clear_page(&self, page: &[ErasedRow]) -> Result<(), DbError> {
        let mut by_tenant: BTreeMap<&str, Vec<String>> = BTreeMap::new();
        for row in page {
            by_tenant
                .entry(&row.tenant_id)
                .or_default()
                .push(row.user_id.clone());
        }
        for (tenant_id, user_ids) in by_tenant {
            let tenant_id = Uuid::parse_str(tenant_id)
                .map_err(|e| DbError::Migration(format!("erasure of a malformed tenant: {e}")))?;
            let (organization, tenant_ids) = self
                .organization_tenant_ids(tenant_id)
                .await
                .map_err(|e| DbError::Migration(e.to_string()))?;
            self.erase_identifiers(
                &organization,
                &tenant_ids,
                user_ids,
                vec![Uuid::nil().to_string()],
            )
            .await?;
        }
        Ok(())
    }

    /// Write one already-minimised entry under `id`.
    async fn create_one(&self, id: Uuid, input: CreateAuditLogEntry) -> AxiamResult<AuditLogEntry> {
        let id_str = id.to_string();
        let db = self.db.current();
        let result = bind_row(db.query(CREATE_ROW), id, input)
            .await
            .map_err(DbError::from)?;

        let mut result = result
            .check()
            .map_err(|e| DbError::Migration(e.to_string()))?;

        let rows: Vec<AuditLogRow> = result.take(0).map_err(DbError::from)?;
        let row = take_first_or_not_found(rows, "audit_log", &id_str)?;

        Ok(row.into_entry(id)?)
    }

    /// The rows of `tenant_id` matching `filter` and, with `organization_id`,
    /// recording that organization (SA-02, N1: the system partition's read).
    async fn list_where(
        &self,
        tenant_id: Uuid,
        organization_id: Option<Uuid>,
        filter: AuditLogFilter,
        pagination: Pagination,
    ) -> AxiamResult<PaginatedResult<AuditLogEntry>> {
        let tenant_id_str = tenant_id.to_string();

        // Build dynamic WHERE clause.
        let (mut where_clause, mut binds) = build_filter_clause(&filter);
        if let Some(org) = organization_id {
            where_clause.push_str(" AND organization_id = $organization_id");
            binds.push(FilterBind::Str("organization_id", org.to_string()));
        }

        // Count query.
        let count_sql =
            format!("SELECT count() AS total FROM audit_log WHERE {where_clause} GROUP ALL");
        let db = self.db.current();
        let mut count_query = db.query(&count_sql);
        count_query = count_query.bind(("tenant_id", tenant_id_str.clone()));
        count_query = apply_filter_binds(count_query, &binds);
        let mut count_result = count_query.await.map_err(DbError::from)?;
        let count_rows: Vec<CountRow> = count_result.take(0).map_err(DbError::from)?;

        // Data query.
        //
        // `id DESC` breaks ties. A batched append (`append_many`) is one
        // statement, and SurrealDB 4.x evaluates `time::now()` once per
        // statement, so every row of a batch carries the same `timestamp`.
        // Without a tiebreak those rows would come back in no defined order and
        // a page boundary falling among them could repeat or skip a row. Ids
        // are UUIDv7 minted in append order by one worker, so `id` restores
        // exactly the order the rows were written in. The index
        // `idx_audit_tenant_time` (tenant_id, timestamp) still serves the scan:
        // its entries are keyed by record id after the columns, so a backward
        // scan already yields this order (pinned by `audit_repository_test`).
        let data_sql = format!(
            "SELECT meta::id(id) AS record_id, * FROM audit_log \
             WHERE {where_clause} \
             ORDER BY timestamp DESC, id DESC \
             LIMIT $limit START $offset"
        );
        let db = self.db.current();
        let mut data_query = db.query(&data_sql);
        data_query = data_query.bind(("tenant_id", tenant_id_str));
        data_query = apply_filter_binds(data_query, &binds);
        data_query = data_query.bind(("limit", pagination.limit));
        data_query = data_query.bind(("offset", pagination.offset));

        let mut data_result = data_query.await.map_err(DbError::from)?;
        let rows: Vec<AuditLogRowWithId> = data_result.take(0).map_err(DbError::from)?;

        let items: Vec<AuditLogEntry> = rows
            .into_iter()
            .map(|r| r.try_into_entry())
            .collect::<Result<_, _>>()?;

        Ok(paginate(items, count_rows, &pagination))
    }
}

impl<C: Connection> AuditLogRepository for SurrealAuditLogRepository<C> {
    async fn datastore_now(&self) -> AxiamResult<DateTime<Utc>> {
        // The same function that stamps `audit_log.timestamp` (`DEFAULT
        // time::now()`), read from the same server: a bound taken here and a
        // row stamped by an append share one clock, whatever the application
        // host's says.
        let mut result = self
            .db
            .current()
            .query("RETURN time::now()")
            .await
            .map_err(DbError::from)?
            .check()
            .map_err(|e| DbError::Migration(e.to_string()))?;
        let now: Option<DateTime<Utc>> = result.take(0).map_err(DbError::from)?;
        Ok(now.ok_or_else(|| DbError::Migration("RETURN time::now() returned no value".into()))?)
    }

    async fn append(&self, input: CreateAuditLogEntry) -> AxiamResult<AuditLogEntry> {
        // T-110: the last thing before the write, because the table is
        // append-only and there is no second chance by construction.
        let mut input = input;
        self.minimisation.apply(&mut input);
        self.create_one(new_id(), input).await
    }

    async fn append_ingested(
        &self,
        input: CreateAuditLogEntry,
        nonce: Uuid,
        nonce_expires_at: DateTime<Utc>,
        redelivered: bool,
    ) -> AxiamResult<bool> {
        let mut input = input;
        self.minimisation.apply(&mut input);
        // Two deliveries of one event write the same key of the UNIQUE index on
        // (tenant_id, nonce), or the same nonce row: one is aborted, runs again
        // and finds the nonce spent.
        let sql = format!(
            "BEGIN TRANSACTION; \
             LET $spent = (SELECT id, audited FROM amqp_nonce_replay \
                 WHERE tenant_id = $tenant_id AND nonce = $nonce)[0]; \
             IF $spent != NONE AND ($spent.audited = true OR !$redelivered) \
                 {{ THROW '{NONCE_SPENT}'; }}; \
             IF $spent = NONE {{ \
                 CREATE type::record('amqp_nonce_replay', $id) SET tenant_id = $tenant_id, \
                     nonce = $nonce, expires_at = $nonce_expires_at, audited = true; \
             }} ELSE {{ UPDATE $spent.id SET audited = true; }}; \
             {CREATE_ROW}; \
             COMMIT TRANSACTION"
        );
        let written = retry_on_write_conflict(|| async {
            let db = self.db.current();
            let mut result = bind_row(db.query(&sql), new_id(), input.clone())
                .bind(("nonce", nonce.to_string()))
                .bind(("nonce_expires_at", nonce_expires_at))
                .bind(("redelivered", redelivered))
                .await
                .map_err(DbError::from)?;
            match tx_error_text(result.take_errors()) {
                None => Ok(true),
                Some(text) if thrown(&text, NONCE_SPENT) => Ok(false),
                Some(text) => Err(classify_write_error(text, "audit_log")),
            }
        })
        .await?;
        Ok(written)
    }

    async fn append_many(&self, inputs: Vec<CreateAuditLogEntry>) -> Vec<AxiamResult<()>> {
        if inputs.len() <= 1 {
            let mut out = Vec::with_capacity(inputs.len());
            for input in inputs {
                out.push(self.append(input).await.map(|_| ()));
            }
            return out;
        }

        // T-110, as in `append`: minimised once, here, before either write
        // path below sees the row.
        let rows: Vec<(Uuid, CreateAuditLogEntry)> = inputs
            .into_iter()
            .map(|mut input| {
                self.minimisation.apply(&mut input);
                (new_id(), input)
            })
            .collect();

        // One statement, one round trip, every row. A statement is one
        // transaction on SurrealDB 3.x and 4.x, so it either writes every row
        // or none (pinned by `audit_repository_test`): there is no
        // partly-written batch to reconcile.
        let batch: Vec<AuditInsertRow> = rows
            .iter()
            .map(|(id, input)| AuditInsertRow::new(*id, input.clone()))
            .collect();
        let written = match self
            .db
            .current()
            .query(INSERT_MANY_SQL)
            .bind(("rows", batch))
            .await
        {
            Ok(response) => response.check().is_ok(),
            Err(_) => false,
        };
        if written {
            return rows.iter().map(|_| Ok(())).collect();
        }

        // The batch was refused as a whole. Write the rows one at a time, so
        // one row the schema refuses costs that row alone, and every row
        // reports the error its own write met: the caller dead-letters exactly
        // the rows `append` would have failed. The same ids are reused, so a
        // batch that was in fact committed before its response was lost is
        // not written a second time here: its rows are refused as existing and
        // reported failed — the answer a lost response to `append` gives.
        let mut out = Vec::with_capacity(rows.len());
        for (id, input) in rows {
            out.push(self.create_one(id, input).await.map(|_| ()));
        }
        out
    }

    async fn list(
        &self,
        tenant_id: Uuid,
        filter: AuditLogFilter,
        pagination: Pagination,
    ) -> AxiamResult<PaginatedResult<AuditLogEntry>> {
        self.list_where(tenant_id, None, filter, pagination).await
    }

    async fn list_system(
        &self,
        organization_id: Uuid,
        filter: AuditLogFilter,
        pagination: Pagination,
    ) -> AxiamResult<PaginatedResult<AuditLogEntry>> {
        // System/unauthenticated entries are stored with nil tenant_id; of
        // those, only the ones that record this organization (SA-02, N1). A
        // row recording none — every row written before v116 — matches no
        // organization.
        self.list_where(Uuid::nil(), Some(organization_id), filter, pagination)
            .await
    }

    async fn pseudonymize_actor(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        pseudonym: &str,
    ) -> AxiamResult<u64> {
        // This is the SINGLE sanctioned non-INSERT write on audit_log (D-04).
        // It requires the v15 schema permission: FOR update WHERE $auth.role = 'gdpr_pseudonymizer'.
        //
        // Full D-03 scrub:
        // (a) actor_id → nil UUID
        // (b) metadata.actor_pseudonym → pseudonym string (the new correlation key)
        // (c) ip_address → NULL
        // (d) known PII metadata keys redacted to "[redacted]"
        // (h) in rows that name the user, whoever the actor: account ids to the
        //     nil UUID, external identifiers and the sign-in's address removed
        //     (F-17, [`erase_identifiers_sql`])
        // (e) resource_id → nil UUID in entries where resource_id == user_id
        // (f) metadata.grantee.id → nil UUID in `network_role.assigned` /
        //     `.unassigned` rows naming the user as grantee (#758 (e))
        // (g) metadata.account_id → nil UUID in `reactor.*` rows about a
        //     question whose sign-in or token was the user's (S5g-L3)
        // (i) the user's id in the path a request row's action holds → nil UUID
        //     (TA-65, [`SurrealAuditLogRepository::erase_action_ids`])
        //
        // NOTE: In SurrealDB in-memory engine (used by tests) the $auth context is not
        // set, so the permission check may be bypassed. The application-layer guard
        // (this method is the only path) is the true enforcement mechanism.
        let nil_uuid = Uuid::nil().to_string();
        let user_id_str = user_id.to_string();
        let tenant_id_str = tenant_id.to_string();
        // N15: an organization principal acting in a sibling tenant writes its
        // audit rows to THAT tenant with its own id as actor, so the scrub
        // covers every tenant of the subject's organization (tombstoned ones
        // included) and never another organization's.
        //
        // The wave-4 review (M3) widened it to the organization's own rows in
        // the system partition (`system_partition_organization` stamps them,
        // and an organization principal's request rows land there) and to the
        // rows a purged tenant of the organization keeps for the retention
        // sweep.
        let (organization, scope_tenant_ids) = self.organization_tenant_ids(tenant_id).await?;
        let scope = erasure_scope_clause(organization.is_some());
        let pii_set: String = ERASED_PII_KEYS
            .iter()
            .map(|k| format!(", metadata.{k} = IF metadata.{k} != NONE THEN '[redacted]' END"))
            .collect();

        // Query 0: the identifiers in rows that name the subject, whoever the
        // actor is. First, because it finds link offers and directory rows by
        // the `resource_id` that query 2 clears.
        self.erase_identifiers(
            &organization,
            &scope_tenant_ids,
            vec![user_id_str.clone()],
            vec![user_id_str.clone()],
        )
        .await?;

        // Query 1: scrub actor fields + metadata PII on all entries for this actor.
        // `metadata.forwarded_for_claimed` is the request row's second client
        // address (the caller's leftmost `X-Forwarded-For` entry, #752), so it
        // goes with `ip_address` (#794), as does the address a backend named
        // for the user on a token exchange (H-149).
        // Not the erasure's own record (#784): it names the erased account as
        // its actor on purpose, is written after the scrub, and carries only
        // the pseudonym — a unit stalled past its claim's lease that scrubs
        // after another unit recorded the erasure must not nil it. Matched by
        // the pseudonym too, a keyed HMAC no other writer of the trail holds.
        let q1_sql = format!(
            "UPDATE audit_log SET \
             actor_id = $nil_uuid, \
             metadata.actor_pseudonym = $pseudonym, \
             ip_address = NONE, \
             metadata.forwarded_for_claimed = NONE, \
             metadata.client_ip_unverified = NONE{} \
             WHERE {scope} AND actor_id = $user_id \
             AND NOT (action = 'gdpr.user_pseudonymized' AND metadata.pseudonym = $pseudonym)",
            pii_set
        );
        let _ = self
            .db
            .current()
            .query(&q1_sql)
            .bind(("nil_uuid", nil_uuid.clone()))
            .bind(("pseudonym", pseudonym.to_string()))
            .bind(("tenant_ids", scope_tenant_ids.clone()))
            .bind(("org_id", organization.clone()))
            .bind(("user_id", user_id_str.clone()))
            .await
            .map_err(DbError::from)?
            .check()
            .map_err(|e| DbError::Migration(e.to_string()))?;

        // Query 2: null-out resource_id in entries where someone acted ON this user.
        let _ = self
            .db
            .current()
            .query(format!(
                "UPDATE audit_log SET resource_id = $nil_uuid \
                 WHERE {scope} AND resource_id = $user_id"
            ))
            .bind(("nil_uuid", nil_uuid.clone()))
            .bind(("tenant_ids", scope_tenant_ids.clone()))
            .bind(("org_id", organization.clone()))
            .bind(("user_id", user_id_str.clone()))
            .await
            .map_err(DbError::from)?
            .check()
            .map_err(|e| DbError::Migration(e.to_string()))?;

        // Query 2b: the grantee of a `network_role.assigned` / `.unassigned`
        // row (and of a refused one, below) is the subject, whichever actor wrote it (an administrator, or the
        // erasure itself). Cleared to the nil UUID like the other identifiers;
        // idempotent, since the match is on the user's id, which a cleared row
        // no longer carries.
        //
        // No index serves the grantee, so the rows are chosen first by the
        // cheap predicates (a plain `SELECT VALUE id` that tests the action
        // before it reaches into `metadata`) and the `UPDATE` then writes only
        // the chosen ids; the same predicates in the `UPDATE`'s own `WHERE`
        // took 4.3 s per erasure at 100 000 rows in the tenant (R112W1-03).
        //
        // The gate's refusal rows (`network_role.assign_refused` /
        // `.unassign_refused`) name a user grantee by the `(kind, id)` pair of
        // the refused write: `metadata.after.user` for an assignment, and
        // `metadata.before.user` for an unassignment (the gate's and the
        // stale-claim refusal alike). That id is cleared the same way (#802,
        // R112-09 (a)). A service account's or a group's key is not `user`,
        // so it is not matched.
        //
        // The rows about a reactor's question (`reactor.*`) name the account
        // it was about in `metadata.account_id`, with the system as actor.
        //
        // A request row about another tenant that came with the account's token
        // names it in `metadata.unrelated_token.subject_id`, without an actor
        // (F-05).
        //
        // One `SELECT` reads the trail for all these rows (#808, R112-15:
        // three of them read the tenant's whole prefix three times), and one
        // `UPDATE` clears each field only where its own action and predicate
        // hold, so a row is changed exactly as the three statements did.
        let _ = self
            .db
            .current()
            .query(ERASE_GRANTEE_SQL.replace("{scope}", scope))
            .bind(("nil_uuid", nil_uuid.clone()))
            .bind(("tenant_ids", scope_tenant_ids.clone()))
            .bind(("org_id", organization.clone()))
            .bind(("user_id", user_id_str.clone()))
            .await
            .map_err(DbError::from)?
            .check()
            .map_err(|e| DbError::Migration(e.to_string()))?;

        // The actions, over the same rows. Before the anonymization, like all
        // of the above: a cut leaves the account due, and it all runs again.
        let scope = Arc::new(ErasureScope::from((organization, scope_tenant_ids)));
        self.erase_action_ids(&HashMap::from([(user_id, scope)]), None)
            .await?;

        // Query 3: count entries that now have nil actor_id (as a proxy for rows updated).
        let mut count_result = self
            .db
            .current()
            .query(
                "SELECT count() AS total FROM audit_log \
                 WHERE tenant_id = $tenant_id AND actor_id = $nil_uuid GROUP ALL",
            )
            .bind(("tenant_id", tenant_id_str))
            .bind(("nil_uuid", nil_uuid))
            .await
            .map_err(DbError::from)?
            .check()
            .map_err(|e| DbError::Migration(e.to_string()))?;

        let count_rows: Vec<CountRow> = count_result.take(0).map_err(DbError::from)?;
        Ok(count_rows.first().map(|r| r.total).unwrap_or(0))
    }

    async fn prune_older_than(&self, cutoff: DateTime<Utc>) -> AxiamResult<u64> {
        // T-119. Counted BEFORE deleting: SurrealDB's DELETE returns an empty
        // result set rather than a row count, and counting afterwards would
        // report zero no matter how much was removed.
        let mut count_result = self
            .db
            .current()
            .query("SELECT count() AS total FROM audit_log WHERE timestamp < $cutoff GROUP ALL")
            .bind(("cutoff", cutoff))
            .await
            .map_err(DbError::from)?
            .check()
            .map_err(|e| DbError::Migration(e.to_string()))?;
        let count_rows: Vec<CountRow> = count_result.take(0).map_err(DbError::from)?;
        let doomed = count_rows.first().map(|r| r.total).unwrap_or(0);
        if doomed == 0 {
            return Ok(0);
        }

        self.db
            .current()
            .query("DELETE audit_log WHERE timestamp < $cutoff")
            .bind(("cutoff", cutoff))
            .await
            .map_err(DbError::from)?
            .check()
            .map_err(|e| DbError::Migration(e.to_string()))?;

        // A signature is made no earlier than the rows it covers, so one signed
        // before the cutoff covers deleted rows only. The newest batch of a
        // chain stays: the next one continues from it (TA-25). The ids are read
        // first, so that no successor is deleted before it is looked for.
        self.db
            .current()
            .query(
                "LET $old = (SELECT VALUE id FROM audit_signature WHERE signed_at < $cutoff \
                     AND (sequence = NONE OR record::exists(type::record('audit_signature', \
                         string::concat(chain, '/', <string>(sequence + 1)))))); \
                 DELETE $old RETURN NONE",
            )
            .bind(("cutoff", cutoff))
            .await
            .map_err(DbError::from)?
            .check()
            .map_err(|e| DbError::Migration(e.to_string()))?;

        Ok(doomed)
    }

    async fn get_by_ids(&self, tenant_id: Uuid, ids: &[Uuid]) -> AxiamResult<Vec<AuditLogEntry>> {
        let id_strings: Vec<String> = ids.iter().map(|id| id.to_string()).collect();
        let r = self
            .db
            .current()
            .query(
                "SELECT meta::id(id) AS record_id, * FROM audit_log \
                 WHERE tenant_id = $tenant_id \
                 AND meta::id(id) IN $ids",
            )
            .bind(("tenant_id", tenant_id.to_string()))
            .bind(("ids", id_strings))
            .await
            .map_err(DbError::from)?;
        let mut result = r.check().map_err(|e| DbError::Migration(e.to_string()))?;
        let rows: Vec<AuditLogRowWithId> = result.take(0).map_err(DbError::from)?;
        let entries: Vec<AuditLogEntry> = rows
            .into_iter()
            .map(|r| r.try_into_entry().map_err(Into::into))
            .collect::<AxiamResult<Vec<_>>>()?;

        // Preserve caller-provided order for deterministic signing
        let index: std::collections::HashMap<Uuid, AuditLogEntry> =
            entries.into_iter().map(|e| (e.id, e)).collect();
        Ok(ids.iter().filter_map(|id| index.get(id).cloned()).collect())
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use axiam_core::models::audit::{ActorType, AuditOutcome, CreateAuditLogEntry};
    use serde_json::json;
    use surrealdb::Surreal;
    use surrealdb::engine::local::Mem;

    /// #808 (R112-15): query 2b reads the trail once (one `SELECT`) and writes
    /// it once (one `UPDATE`), however many network-role actions it covers.
    #[test]
    fn erasure_query_2b_issues_one_select_and_one_update() {
        assert_eq!(ERASE_GRANTEE_SQL.matches("SELECT").count(), 1);
        assert_eq!(ERASE_GRANTEE_SQL.matches("UPDATE").count(), 1);
    }

    async fn setup_db() -> Surreal<surrealdb::engine::local::Db> {
        let db = Surreal::new::<Mem>(()).await.unwrap();
        db.use_ns("test").use_db("test").await.unwrap();
        crate::schema::run_migrations(&db).await.unwrap();
        db
    }

    #[tokio::test]
    async fn pseudonymize_actor_full_scrub() {
        let db = setup_db().await;
        let repo = SurrealAuditLogRepository::new(db);

        let tenant_id = Uuid::new_v4();
        let user_id = Uuid::new_v4();
        let pseudonym = "DELETED_USER_deadbeef01234567";

        // Append an audit entry with PII in metadata.
        let entry = repo
            .append(CreateAuditLogEntry {
                tenant_id,
                actor_id: user_id,
                actor_type: ActorType::User,
                action: "user.login".into(),
                resource_id: Some(user_id), // acted ON self
                outcome: AuditOutcome::Success,
                ip_address: Some("192.168.1.1".into()),
                metadata: Some(json!({ "email": "user@example.com", "username": "alice" })),
                organization_id: None,
            })
            .await
            .unwrap();

        let original_action = entry.action.clone();
        let original_timestamp = entry.timestamp;

        // Pseudonymize.
        let count = repo
            .pseudonymize_actor(tenant_id, user_id, pseudonym)
            .await
            .unwrap();
        assert!(count >= 1, "at least one row should be updated");

        // Re-fetch via list with actor_id filter = nil UUID.
        let filter = AuditLogFilter {
            actor_id: Some(Uuid::nil()),
            ..Default::default()
        };
        let page = axiam_core::repository::Pagination::default();
        let result = repo.list(tenant_id, filter, page).await.unwrap();
        assert!(
            !result.items.is_empty(),
            "pseudonymized entry should be findable by nil actor_id"
        );

        let scrubbed = &result.items[0];
        // (a) actor_id → nil UUID
        assert_eq!(
            scrubbed.actor_id,
            Uuid::nil(),
            "actor_id must be nil after scrub"
        );
        // (c) ip_address → NULL
        assert!(scrubbed.ip_address.is_none(), "ip_address must be scrubbed");
        // (b) metadata.actor_pseudonym set
        assert_eq!(
            scrubbed
                .metadata
                .get("actor_pseudonym")
                .and_then(|v| v.as_str()),
            Some(pseudonym),
            "actor_pseudonym must be set in metadata"
        );
        // Immutable fields preserved
        assert_eq!(scrubbed.action, original_action);
        assert_eq!(scrubbed.timestamp, original_timestamp);
    }

    // -------------------------------------------------------------------
    // T-119 — audit retention
    // -------------------------------------------------------------------

    /// Backdate every existing row, so a subsequently appended entry is the
    /// only recent one. Simpler and less brittle than trying to target a
    /// single record by id.
    async fn backdate_all(db: &Surreal<surrealdb::engine::local::Db>, to: DateTime<Utc>) {
        db.query("UPDATE audit_log SET timestamp = $to")
            .bind(("to", to))
            .await
            .unwrap()
            .check()
            .unwrap();
    }

    #[tokio::test]
    async fn prune_older_than_deletes_only_entries_past_the_cutoff() {
        let db = setup_db().await;
        let repo = SurrealAuditLogRepository::new(db.clone());
        let tenant_id = Uuid::new_v4();

        let entry = |action: &str| CreateAuditLogEntry {
            tenant_id,
            actor_id: Uuid::new_v4(),
            actor_type: ActorType::System,
            action: action.into(),
            resource_id: None,
            outcome: AuditOutcome::Success,
            ip_address: None,
            metadata: None,
            organization_id: None,
        };

        repo.append(entry("old.event")).await.unwrap();
        backdate_all(&db, Utc::now() - chrono::Duration::days(400)).await;
        repo.append(entry("recent.event")).await.unwrap();

        let pruned = repo
            .prune_older_than(Utc::now() - chrono::Duration::days(365))
            .await
            .unwrap();
        assert_eq!(
            pruned, 1,
            "exactly the one backdated entry should be pruned"
        );

        let remaining = repo
            .list(
                tenant_id,
                AuditLogFilter::default(),
                axiam_core::repository::Pagination::default(),
            )
            .await
            .unwrap();
        assert_eq!(remaining.items.len(), 1, "the recent entry must survive");
        assert_eq!(remaining.items[0].action, "recent.event");
    }

    // -----------------------------------------------------------------
    // T-110 — collection minimisation, at the only funnel every producer
    // passes through
    // -----------------------------------------------------------------

    fn an_entry(tenant_id: Uuid, ip: Option<&str>) -> CreateAuditLogEntry {
        CreateAuditLogEntry {
            tenant_id,
            actor_id: Uuid::new_v4(),
            actor_type: ActorType::User,
            action: "POST /api/v1/users".into(),
            resource_id: None,
            outcome: AuditOutcome::Success,
            ip_address: ip.map(str::to_owned),
            metadata: Some(serde_json::json!({
                "http_status": 200,
                "user_agent": "Mozilla/5.0 (X11; Linux) Firefox/128.0",
                "client_id": "oa_reporting",
            })),
            organization_id: None,
        }
    }

    /// The row that reaches the append-only table carries the truncated
    /// address and the user-agent family, and still carries the producer's own
    /// structured metadata — which other threats' mitigations depend on
    /// (T-254's replay record, T-241's released claim names).
    #[tokio::test]
    async fn a_minimised_append_writes_the_truncated_values() {
        let db = setup_db().await;
        let tenant_id = Uuid::new_v4();
        let repo = SurrealAuditLogRepository::new(db.clone())
            .with_minimisation(AuditMinimisation::new(true));

        let written = repo
            .append(an_entry(tenant_id, Some("203.0.113.42")))
            .await
            .unwrap();

        assert_eq!(written.ip_address.as_deref(), Some("203.0.113.0/24"));
        assert_eq!(written.metadata["user_agent"], "Firefox");
        assert_eq!(written.metadata["client_id"], "oa_reporting");
        assert_eq!(written.metadata["http_status"], 200);
    }

    /// **I4 twin.** Minimisation is off by default, and off must be
    /// indistinguishable from the repository as it was before T-110.
    #[tokio::test]
    async fn an_unminimised_append_is_unchanged() {
        let db = setup_db().await;
        let tenant_id = Uuid::new_v4();
        let repo = SurrealAuditLogRepository::new(db.clone());

        let written = repo
            .append(an_entry(tenant_id, Some("203.0.113.42")))
            .await
            .unwrap();

        assert_eq!(written.ip_address.as_deref(), Some("203.0.113.42"));
        assert_eq!(
            written.metadata["user_agent"],
            "Mozilla/5.0 (X11; Linux) Firefox/128.0"
        );
    }

    /// Erasure has to keep working on a minimised row. It does, and for a
    /// reason worth pinning rather than assuming: `pseudonymize_actor` clears
    /// `ip_address` outright, so a truncated value is erased by exactly the
    /// same statement as a whole one — minimisation narrows what is collected
    /// and changes nothing about what erasure reaches.
    #[tokio::test]
    async fn erasure_still_works_on_a_minimised_row() {
        let db = setup_db().await;
        let tenant_id = Uuid::new_v4();
        let actor_id = Uuid::new_v4();
        let repo = SurrealAuditLogRepository::new(db.clone())
            .with_minimisation(AuditMinimisation::new(true));

        let mut entry = an_entry(tenant_id, Some("203.0.113.42"));
        entry.actor_id = actor_id;
        repo.append(entry).await.unwrap();

        repo.pseudonymize_actor(tenant_id, actor_id, "pseudo-1")
            .await
            .unwrap();

        let rows = repo
            .list(
                tenant_id,
                AuditLogFilter::default(),
                axiam_core::repository::Pagination::default(),
            )
            .await
            .unwrap();
        assert_eq!(rows.items.len(), 1);
        assert_eq!(rows.items[0].ip_address, None, "erasure clears the address");
        assert_eq!(rows.items[0].actor_id, Uuid::nil());
    }

    /// The Art. 15 export keeps working on minimised rows, and this is the
    /// precise form of that claim.
    ///
    /// The export's `audit_entries` section reads exactly four fields —
    /// `action`, `outcome`, `timestamp`, `resource_id`
    /// (`axiam_server::cleanup::aggregate_export_data`) — and **not**
    /// `ip_address`. So minimisation is invisible to Art. 15: a data subject's
    /// inventory is structurally and materially identical whether or not the
    /// deployment minimises.
    ///
    /// Asserting it here rather than in the export job is deliberate. The
    /// property is about what the repository hands the export, the export
    /// reads those four fields from this row, and a test at this level fails
    /// the moment a minimisation is added that touches one of them — which is
    /// the change that would break Art. 15 without anyone noticing.
    #[tokio::test]
    async fn minimisation_leaves_every_field_the_art_15_export_reads() {
        let db = setup_db().await;
        let tenant_id = Uuid::new_v4();
        let resource = Uuid::new_v4();

        let mut entry = an_entry(tenant_id, Some("203.0.113.42"));
        entry.resource_id = Some(resource);

        let minimised = SurrealAuditLogRepository::new(db.clone())
            .with_minimisation(AuditMinimisation::new(true))
            .append(entry.clone())
            .await
            .unwrap();
        let whole = SurrealAuditLogRepository::new(db.clone())
            .append(entry)
            .await
            .unwrap();

        assert_eq!(minimised.action, whole.action);
        assert_eq!(minimised.outcome, whole.outcome);
        assert_eq!(minimised.resource_id, whole.resource_id);
        assert_eq!(minimised.actor_id, whole.actor_id);
        // The one field that differs is the one the export never reads.
        assert_ne!(minimised.ip_address, whole.ip_address);
    }

    /// The count is taken before the DELETE, so this guards the easy mistake
    /// of counting afterwards and always reporting zero.
    #[tokio::test]
    async fn prune_older_than_reports_the_number_actually_deleted() {
        let db = setup_db().await;
        let repo = SurrealAuditLogRepository::new(db.clone());
        let tenant_id = Uuid::new_v4();

        for i in 0..5 {
            repo.append(CreateAuditLogEntry {
                tenant_id,
                actor_id: Uuid::new_v4(),
                actor_type: ActorType::System,
                action: format!("event.{i}"),
                resource_id: None,
                outcome: AuditOutcome::Success,
                ip_address: None,
                metadata: None,
                organization_id: None,
            })
            .await
            .unwrap();
        }
        backdate_all(&db, Utc::now() - chrono::Duration::days(400)).await;

        let pruned = repo.prune_older_than(Utc::now()).await.unwrap();
        assert_eq!(pruned, 5);

        let remaining = repo
            .list(
                tenant_id,
                AuditLogFilter::default(),
                axiam_core::repository::Pagination::default(),
            )
            .await
            .unwrap();
        assert!(remaining.items.is_empty());
    }

    /// Retention is deployment-wide on purpose (see the trait docs), so an
    /// entry belonging to some other tenant is pruned by the same cutoff.
    /// Pinning that here means a later change to per-tenant scoping has to be
    /// deliberate rather than incidental.
    #[tokio::test]
    async fn prune_older_than_spans_every_tenant() {
        let db = setup_db().await;
        let repo = SurrealAuditLogRepository::new(db.clone());
        let (a, b) = (Uuid::new_v4(), Uuid::new_v4());

        for tenant_id in [a, b] {
            repo.append(CreateAuditLogEntry {
                tenant_id,
                actor_id: Uuid::new_v4(),
                actor_type: ActorType::System,
                action: "old.event".into(),
                resource_id: None,
                outcome: AuditOutcome::Success,
                ip_address: None,
                metadata: None,
                organization_id: None,
            })
            .await
            .unwrap();
        }
        backdate_all(&db, Utc::now() - chrono::Duration::days(400)).await;

        assert_eq!(repo.prune_older_than(Utc::now()).await.unwrap(), 2);
    }

    #[tokio::test]
    async fn prune_older_than_is_a_no_op_when_nothing_is_old_enough() {
        let db = setup_db().await;
        let repo = SurrealAuditLogRepository::new(db.clone());

        repo.append(CreateAuditLogEntry {
            tenant_id: Uuid::new_v4(),
            actor_id: Uuid::new_v4(),
            actor_type: ActorType::System,
            action: "recent.event".into(),
            resource_id: None,
            outcome: AuditOutcome::Success,
            ip_address: None,
            metadata: None,
            organization_id: None,
        })
        .await
        .unwrap();

        let pruned = repo
            .prune_older_than(Utc::now() - chrono::Duration::days(365))
            .await
            .unwrap();
        assert_eq!(pruned, 0);
    }
}
