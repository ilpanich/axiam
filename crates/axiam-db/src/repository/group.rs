//! SurrealDB implementation of [`GroupRepository`].

use axiam_core::error::AxiamResult;
use axiam_core::id::new_id;
use axiam_core::models::group::{CreateGroup, DirectoryMembershipWrite, Group, UpdateGroup};
use axiam_core::models::service_account::ServiceAccount;
use axiam_core::models::user::{User, UserStatus};
use axiam_core::provisioning::ProvisioningSink;
use axiam_core::repository::{GroupRepository, PaginatedResult, Pagination};
use chrono::{DateTime, Utc};
use std::sync::Arc;
use surrealdb::Connection;
use surrealdb_types::SurrealValue;
use uuid::Uuid;

use crate::error::DbError;
use crate::handle::DbHandle;
use crate::helpers::{
    CountRow, classify_write_error, paginate, search_bind, search_filter, take_first_or_not_found,
};
use crate::repository::service_account::ServiceAccountRowWithId;

/// DB-side row struct for queries where the UUID is already known.
#[derive(Debug, SurrealValue)]
struct GroupRow {
    tenant_id: String,
    name: String,
    description: String,
    metadata: serde_json::Value,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

/// DB-side row struct that includes the record ID via `meta::id(id)`.
#[derive(Debug, SurrealValue)]
struct GroupRowWithId {
    record_id: String,
    tenant_id: String,
    name: String,
    description: String,
    metadata: serde_json::Value,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl GroupRowWithId {
    fn try_into_group(self) -> Result<Group, DbError> {
        let id = Uuid::parse_str(&self.record_id)
            .map_err(|e| DbError::Migration(format!("invalid UUID: {e}")))?;
        let tenant_id = Uuid::parse_str(&self.tenant_id)
            .map_err(|e| DbError::Migration(format!("invalid tenant UUID: {e}")))?;
        Ok(Group {
            id,
            tenant_id,
            name: self.name,
            description: self.description,
            metadata: self.metadata,
            created_at: self.created_at,
            updated_at: self.updated_at,
        })
    }
}

/// DB-side row struct for user members returned from edge queries.
#[derive(Debug, SurrealValue)]
struct MemberRow {
    record_id: String,
    tenant_id: String,
    username: String,
    email: String,
    password_hash: String,
    status: String,
    mfa_enabled: bool,
    mfa_secret: Option<String>,
    failed_login_attempts: u32,
    last_failed_login_at: Option<DateTime<Utc>>,
    locked_until: Option<DateTime<Utc>>,
    email_verified_at: Option<DateTime<Utc>>,
    email_provenance: Option<super::user::EmailProvenanceRow>,
    // Read only for `lockout_state`; the member's own fields are not hydrated.
    federation_provisioned_at: Option<DateTime<Utc>>,
    credential_changed_at: Option<DateTime<Utc>>,
    credential_version: Option<i64>,
    no_password_version: Option<i64>,
    directory_external_id: Option<String>,
    metadata: serde_json::Value,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

/// Most memberships [`GroupRepository::remove_members`] deletes in one
/// statement.
const REMOVE_MEMBERS_STEP: usize = 500;

#[derive(Debug, SurrealValue)]
struct MemberId {
    user_id: String,
}

fn member_ids(rows: Vec<MemberId>) -> AxiamResult<Vec<Uuid>> {
    rows.into_iter()
        .map(|row| {
            Uuid::parse_str(&row.user_id)
                .map_err(|e| DbError::Migration(format!("invalid UUID: {e}")).into())
        })
        .collect()
}

fn parse_status(s: &str) -> Result<UserStatus, DbError> {
    match s {
        "Active" => Ok(UserStatus::Active),
        "Inactive" => Ok(UserStatus::Inactive),
        "Locked" => Ok(UserStatus::Locked),
        "PendingVerification" => Ok(UserStatus::PendingVerification),
        "Anonymized" => Ok(UserStatus::Anonymized),
        "Deleted" => Ok(UserStatus::Deleted),
        other => Err(DbError::Migration(format!("unknown user status: {other}"))),
    }
}

impl MemberRow {
    fn try_into_user(self) -> Result<User, DbError> {
        let id = Uuid::parse_str(&self.record_id)
            .map_err(|e| DbError::Migration(format!("invalid UUID: {e}")))?;
        let tenant_id = Uuid::parse_str(&self.tenant_id)
            .map_err(|e| DbError::Migration(format!("invalid tenant UUID: {e}")))?;
        let (failed_login_attempts, locked_until) = super::user::lockout_state(
            super::user::has_no_own_password(
                self.federation_provisioned_at,
                self.directory_external_id.as_deref(),
                self.credential_changed_at,
                self.credential_version,
                self.no_password_version,
            ),
            self.failed_login_attempts,
            self.locked_until,
        );
        Ok(User {
            id,
            tenant_id,
            username: self.username,
            email: self.email,
            password_hash: self.password_hash,
            status: parse_status(&self.status)?,
            mfa_enabled: self.mfa_enabled,
            mfa_secret: self.mfa_secret,
            // Group queries do not fetch TOTP step — safe default.
            totp_last_used_step: None,
            failed_login_attempts,
            last_failed_login_at: self.last_failed_login_at,
            locked_until,
            // Listing members asks for no sign-in.
            password_failures: 0,
            email_verified_at: self.email_verified_at,
            email_provenance: super::user::decode_email_provenance(self.email_provenance),
            // Group queries do not fetch GDPR deletion fields — safe defaults.
            deletion_pending: false,
            scheduled_purge_at: None,
            // W7 / X7 G8: nor the two GDPR-sensitive columns. Listing a
            // group's members is not a reason to hydrate every member's
            // telephone number and postal address — the same projection
            // argument the user repository's list path makes.
            phone_number: None,
            phone_number_verified_at: None,
            address: None,
            directory_external_id: None,
            credential_changed_at: None,
            credential_version: 0,
            metadata: self.metadata,
            created_at: self.created_at,
            updated_at: self.updated_at,
        })
    }
}

/// The owner marker of a `member_of` edge; absent means manual.
#[derive(Debug, SurrealValue)]
struct EdgeSourceRow {
    source: Option<String>,
}

/// The group end of a `member_of` edge.
#[derive(Debug, SurrealValue)]
struct EdgeGroupRow {
    group_id: String,
}

/// SurrealDB implementation of the Group repository.
#[derive(Clone)]
pub struct SurrealGroupRepository<C: Connection> {
    db: DbHandle<C>,
    /// Told of every committed group and membership change (G-6, D-57).
    provisioning_sink: Option<Arc<dyn ProvisioningSink>>,
}

impl<C: Connection> SurrealGroupRepository<C> {
    pub fn new(db: impl Into<DbHandle<C>>) -> Self {
        let db = db.into();
        Self {
            db,
            provisioning_sink: None,
        }
    }

    /// Report committed changes to `sink` (G-6, D-57): group `create`,
    /// `update` and `delete` call [`ProvisioningSink::group_changed`], and
    /// every membership change of a **user** (`add_member`, `remove_member`,
    /// the two directory-member methods, and each member a deleted group
    /// loses) calls [`ProvisioningSink::membership_changed`] — **after** the
    /// write succeeded. A service account's membership is not provisioned and
    /// notifies nothing. The sink cannot fail the write.
    #[must_use]
    pub fn with_provisioning_sink(mut self, sink: Arc<dyn ProvisioningSink>) -> Self {
        self.provisioning_sink = Some(sink);
        self
    }

    async fn notify_group_changed(&self, tenant_id: Uuid, group_id: Uuid) {
        if let Some(sink) = &self.provisioning_sink {
            sink.group_changed(tenant_id, group_id).await;
        }
    }

    async fn notify_membership_changed(&self, tenant_id: Uuid, group_id: Uuid, user_id: Uuid) {
        if let Some(sink) = &self.provisioning_sink {
            sink.membership_changed(tenant_id, group_id, user_id).await;
        }
    }

    /// The user members of a group, read **before** the group is deleted so
    /// each can be reported as having lost the membership. Empty (and no query
    /// issued) when no active sink is attached.
    async fn user_member_ids_for_delete(
        &self,
        tenant_id: Uuid,
        group_id: Uuid,
    ) -> AxiamResult<Vec<Uuid>> {
        if !self
            .provisioning_sink
            .as_ref()
            .is_some_and(|sink| sink.is_active())
        {
            return Ok(Vec::new());
        }
        self.user_member_ids(tenant_id, group_id).await
    }

    /// The ids of every user in the group. Ids only and no order, so that a
    /// group of any size is one read of its edges.
    async fn user_member_ids(&self, tenant_id: Uuid, group_id: Uuid) -> AxiamResult<Vec<Uuid>> {
        let mut result = self
            .db
            .current()
            .query(
                "SELECT meta::id(in) AS user_id FROM member_of \
                 WHERE out = type::record('group', $group_id) \
                 AND out.tenant_id = $tenant_id \
                 AND record::tb(in) = 'user' \
                 AND in.tenant_id = $tenant_id",
            )
            .bind(("group_id", group_id.to_string()))
            .bind(("tenant_id", tenant_id.to_string()))
            .await
            .map_err(DbError::from)?
            .check()
            .map_err(DbError::from)?;
        member_ids(result.take(0).map_err(DbError::from)?)
    }
}

impl<C: Connection> SurrealGroupRepository<C> {
    /// Both endpoints of a user membership exist and belong to `tenant_id`.
    /// `member_of` carries no flat tenant column, so the guard has to be on the
    /// nodes. `NotFound` names the entity that is missing.
    async fn ensure_user_and_group(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        group_id: Uuid,
    ) -> AxiamResult<()> {
        let user_id_str = user_id.to_string();
        let group_id_str = group_id.to_string();
        let tenant_id_str = tenant_id.to_string();

        let mut check = self
            .db
            .current()
            .query(
                "SELECT count() AS total FROM user \
                 WHERE id = type::record('user', $user_id) \
                 AND tenant_id = $tenant_id GROUP ALL; \
                 SELECT count() AS total FROM group \
                 WHERE id = type::record('group', $group_id) \
                 AND tenant_id = $tenant_id GROUP ALL;",
            )
            .bind(("user_id", user_id_str.clone()))
            .bind(("group_id", group_id_str.clone()))
            .bind(("tenant_id", tenant_id_str))
            .await
            .map_err(DbError::from)?;

        let user_count: Vec<CountRow> = check.take(0).map_err(DbError::from)?;
        if user_count.first().map(|r| r.total).unwrap_or(0) == 0 {
            return Err(DbError::NotFound {
                entity: "user".into(),
                id: user_id_str,
            }
            .into());
        }

        let group_count: Vec<CountRow> = check.take(1).map_err(DbError::from)?;
        if group_count.first().map(|r| r.total).unwrap_or(0) == 0 {
            return Err(DbError::NotFound {
                entity: "group".into(),
                id: group_id_str,
            }
            .into());
        }

        Ok(())
    }
}

/// `externalId eq` over the column SCIM keeps it in (`SCIM_METADATA_KEY`),
/// served by the v135 index on it.
const EXTERNAL_ID_FILTER: &str = " AND metadata.scim.externalId = $external_id";

impl<C: Connection> SurrealGroupRepository<C> {
    /// One page of the tenant's rows that also match `filter`, a fragment that
    /// may use `$search` and `$external_id`, with the count of all of them.
    async fn list_matching(
        &self,
        tenant_id: Uuid,
        filter: &str,
        external_id: &str,
        pagination: Pagination,
    ) -> AxiamResult<PaginatedResult<Group>> {
        let tenant_id_str = tenant_id.to_string();

        // `filter` is applied to both queries below, so the total counts
        // matches rather than rows.
        let search_term = search_bind(&pagination);

        let mut count_result = self
            .db
            .current()
            .query(format!(
                "SELECT count() AS total FROM group \
                 WHERE tenant_id = $tenant_id{filter} GROUP ALL"
            ))
            .bind(("tenant_id", tenant_id_str.clone()))
            .bind(("search", search_term.clone()))
            .bind(("external_id", external_id.to_owned()))
            .await
            .map_err(DbError::from)?;
        let count_rows: Vec<CountRow> = count_result.take(0).map_err(DbError::from)?;

        let mut result = self
            .db
            .current()
            .query(format!(
                "SELECT meta::id(id) AS record_id, * FROM group \
                 WHERE tenant_id = $tenant_id{filter} \
                 ORDER BY created_at ASC \
                 LIMIT $limit START $offset"
            ))
            .bind(("tenant_id", tenant_id_str))
            .bind(("search", search_term))
            .bind(("external_id", external_id.to_owned()))
            .bind(("limit", pagination.limit))
            .bind(("offset", pagination.offset))
            .await
            .map_err(DbError::from)?;

        let rows: Vec<GroupRowWithId> = result.take(0).map_err(DbError::from)?;

        let items = rows
            .into_iter()
            .map(|row| row.try_into_group())
            .collect::<Result<Vec<_>, DbError>>()?;

        Ok(paginate(items, count_rows, &pagination))
    }
}

impl<C: Connection> GroupRepository for SurrealGroupRepository<C> {
    async fn create(&self, input: CreateGroup) -> AxiamResult<Group> {
        let id = new_id();
        let id_str = id.to_string();
        let tenant_id_str = input.tenant_id.to_string();

        let metadata = input
            .metadata
            .unwrap_or(serde_json::Value::Object(Default::default()));

        let result = self
            .db
            .current()
            .query(
                "CREATE type::record('group', $id) SET \
                 tenant_id = $tenant_id, \
                 name = $name, description = $description, \
                 metadata = $metadata",
            )
            .bind(("id", id_str.clone()))
            .bind(("tenant_id", tenant_id_str.clone()))
            .bind(("name", input.name))
            .bind(("description", input.description))
            .bind(("metadata", metadata))
            .await
            .map_err(DbError::from)?;

        let mut result = result
            .check()
            .map_err(|e| DbError::Migration(e.to_string()))?;

        let rows: Vec<GroupRow> = result.take(0).map_err(DbError::from)?;
        let row = take_first_or_not_found(rows, "group", &id_str)?;

        let tenant_id = Uuid::parse_str(&tenant_id_str)
            .map_err(|e| DbError::Migration(format!("invalid tenant UUID: {e}")))?;

        self.notify_group_changed(tenant_id, id).await;
        Ok(Group {
            id,
            tenant_id,
            name: row.name,
            description: row.description,
            metadata: row.metadata,
            created_at: row.created_at,
            updated_at: row.updated_at,
        })
    }

    async fn get_by_id(&self, tenant_id: Uuid, id: Uuid) -> AxiamResult<Group> {
        let id_str = id.to_string();
        let tenant_id_str = tenant_id.to_string();

        let mut result = self
            .db
            .current()
            .query(
                "SELECT * FROM type::record('group', $id) \
                 WHERE tenant_id = $tenant_id",
            )
            .bind(("id", id_str.clone()))
            .bind(("tenant_id", tenant_id_str))
            .await
            .map_err(DbError::from)?;

        let rows: Vec<GroupRow> = result.take(0).map_err(DbError::from)?;
        let row = take_first_or_not_found(rows, "group", &id_str)?;

        let tenant_id_parsed = Uuid::parse_str(&row.tenant_id)
            .map_err(|e| DbError::Migration(format!("invalid tenant UUID: {e}")))?;

        Ok(Group {
            id,
            tenant_id: tenant_id_parsed,
            name: row.name,
            description: row.description,
            metadata: row.metadata,
            created_at: row.created_at,
            updated_at: row.updated_at,
        })
    }

    async fn update(&self, tenant_id: Uuid, id: Uuid, input: UpdateGroup) -> AxiamResult<Group> {
        let id_str = id.to_string();
        let tenant_id_str = tenant_id.to_string();

        let mut sets = Vec::new();
        if input.name.is_some() {
            sets.push("name = $name");
        }
        if input.description.is_some() {
            sets.push("description = $description");
        }
        if input.metadata.is_some() {
            sets.push("metadata = $metadata");
        }
        sets.push("updated_at = time::now()");

        let query = format!(
            "UPDATE type::record('group', $id) SET {} \
             WHERE tenant_id = $tenant_id",
            sets.join(", ")
        );

        let db = self.db.current();
        let mut builder = db
            .query(&query)
            .bind(("id", id_str.clone()))
            .bind(("tenant_id", tenant_id_str));

        if let Some(name) = input.name {
            builder = builder.bind(("name", name));
        }
        if let Some(description) = input.description {
            builder = builder.bind(("description", description));
        }
        if let Some(metadata) = input.metadata {
            builder = builder.bind(("metadata", metadata));
        }

        let result = builder.await.map_err(DbError::from)?;
        let mut result = result
            .check()
            .map_err(|e| DbError::Migration(e.to_string()))?;

        let rows: Vec<GroupRow> = result.take(0).map_err(DbError::from)?;
        let row = take_first_or_not_found(rows, "group", &id_str)?;

        let tenant_id_parsed = Uuid::parse_str(&row.tenant_id)
            .map_err(|e| DbError::Migration(format!("invalid tenant UUID: {e}")))?;

        self.notify_group_changed(tenant_id_parsed, id).await;
        Ok(Group {
            id,
            tenant_id: tenant_id_parsed,
            name: row.name,
            description: row.description,
            metadata: row.metadata,
            created_at: row.created_at,
            updated_at: row.updated_at,
        })
    }

    async fn delete(&self, tenant_id: Uuid, id: Uuid) -> AxiamResult<()> {
        let id_str = id.to_string();
        let tenant_id_str = tenant_id.to_string();

        // G-6 (D-57): a user whose scope came from this group leaves it with
        // the group, so each member is reported once the delete committed. The
        // members are read first (the edges go in the transaction below) and
        // only when a sink is attached. A foreign group has no members in this
        // tenant, and the tenant-scoped delete below aborts with `NotFound`
        // before anything is announced.
        let members = self.user_member_ids_for_delete(tenant_id, id).await?;

        // Delete associated membership edges first, then the group record —
        // inside one transaction so a concurrent reader never observes a
        // partially-deleted group. The member_of edge carries no flat
        // tenant_id column, so tenant scoping is a node-tenant guard on the
        // edge's `out` endpoint (out.tenant_id), mirroring role.delete;
        // without it a caller with a foreign-tenant group id could strip
        // another tenant's memberships. `.check()` surfaces per-statement
        // failures instead of swallowing them as Ok.
        // SEC-104: the existence guard runs FIRST, inside the transaction, so
        // a delete against a foreign or unknown id aborts with `NotFound`
        // instead of reporting success — see `helpers::delete_existence_guard`.
        let guard = crate::helpers::delete_existence_guard("group");
        let query = format!(
            "BEGIN TRANSACTION; \
             {guard} \
             DELETE member_of WHERE out = group:`{id_str}` AND out.tenant_id = $tenant_id; \
             DELETE type::record('group', $id) WHERE tenant_id = $tenant_id; \
             COMMIT TRANSACTION"
        );

        let mut result = self
            .db
            .current()
            .query(query)
            .bind(("id", id_str.clone()))
            .bind(("tenant_id", tenant_id_str))
            .await
            .map_err(DbError::from)?;

        crate::helpers::map_delete_errors(result.take_errors(), "group", &id_str)?;

        self.notify_group_changed(tenant_id, id).await;
        for user_id in members {
            self.notify_membership_changed(tenant_id, id, user_id).await;
        }
        Ok(())
    }

    async fn list(
        &self,
        tenant_id: Uuid,
        pagination: Pagination,
    ) -> AxiamResult<PaginatedResult<Group>> {
        // Free-text filter. Empty when unsearched, so an unfiltered list runs
        // exactly the query it always ran.
        let search = search_filter(&pagination, &["name", "description"]);
        self.list_matching(tenant_id, &search, "", pagination).await
    }

    async fn list_by_external_id(
        &self,
        tenant_id: Uuid,
        external_id: &str,
        pagination: Pagination,
    ) -> AxiamResult<PaginatedResult<Group>> {
        self.list_matching(tenant_id, EXTERNAL_ID_FILTER, external_id, pagination)
            .await
    }

    async fn add_member(&self, tenant_id: Uuid, user_id: Uuid, group_id: Uuid) -> AxiamResult<()> {
        let user_id_str = user_id.to_string();
        let group_id_str = group_id.to_string();

        // Verify both user and group belong to the same tenant.
        self.ensure_user_and_group(tenant_id, user_id, group_id)
            .await?;

        // Create the membership edge.
        let query = format!("RELATE user:`{user_id_str}` -> member_of -> group:`{group_id_str}`;");

        let result = self
            .db
            .current()
            .query(query)
            .await
            .map_err(DbError::from)?;

        // QUAL-03/D-09: a RELATE's per-statement failure (e.g. a duplicate
        // membership violating idx_member_of_unique) only surfaces via
        // `.check()` — without it, a duplicate add_member call silently
        // "succeeded" while the edge was never (re-)created. classify_write_error
        // routes a genuine duplicate to 409; anything else (e.g. a DB outage)
        // still falls through to Migration (5xx).
        result
            .check()
            .map_err(|e| classify_write_error(e.to_string(), "group_membership"))?;

        self.notify_membership_changed(tenant_id, group_id, user_id)
            .await;
        Ok(())
    }

    async fn remove_member(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        group_id: Uuid,
    ) -> AxiamResult<()> {
        let user_id_str = user_id.to_string();
        let group_id_str = group_id.to_string();

        // Tenant scoping: the member_of edge carries no flat tenant_id column,
        // so scope the DELETE to the caller's tenant via node-tenant guards on
        // both endpoints (in.tenant_id / out.tenant_id). Without this a caller
        // with a foreign user+group id pair could sever another tenant's
        // membership. `.check()` surfaces per-statement failures.
        let mut result = self
            .db
            .current()
            .query(
                "DELETE member_of WHERE \
                 in = type::record('user', $user_id) AND \
                 out = type::record('group', $group_id) AND \
                 in.tenant_id = $tenant_id AND out.tenant_id = $tenant_id \
                 RETURN BEFORE",
            )
            .bind(("user_id", user_id_str))
            .bind(("group_id", group_id_str))
            .bind(("tenant_id", tenant_id.to_string()))
            .await
            .map_err(DbError::from)?
            .check()
            .map_err(|e| DbError::Migration(e.to_string()))?;

        // G-6 (D-57): only a membership that really went is reported.
        let removed: Vec<EdgeSourceRow> = result.take(0).map_err(DbError::from)?;
        if !removed.is_empty() {
            self.notify_membership_changed(tenant_id, group_id, user_id)
                .await;
        }
        Ok(())
    }

    async fn get_members(
        &self,
        tenant_id: Uuid,
        group_id: Uuid,
        pagination: Pagination,
    ) -> AxiamResult<PaginatedResult<User>> {
        let tenant_id_str = tenant_id.to_string();
        let group_id_str = group_id.to_string();

        // Count the group's USER members.
        //
        // `member_of` now also carries service accounts, so counting every edge
        // into the group would report a total this page cannot show — the rows
        // below are `user` records — and the pagination built from it would
        // promise pages that come back empty.
        let mut count_result = self
            .db
            .current()
            .query(
                "SELECT count() AS total FROM member_of \
                 WHERE out = type::record('group', $group_id) \
                 AND out.tenant_id = $tenant_id \
                 AND record::tb(in) = 'user' \
                 AND in.tenant_id = $tenant_id GROUP ALL",
            )
            .bind(("group_id", group_id_str.clone()))
            .bind(("tenant_id", tenant_id_str.clone()))
            .await
            .map_err(DbError::from)?;
        let count_rows: Vec<CountRow> = count_result.take(0).map_err(DbError::from)?;

        // Fetch member users via the edge.
        let mut result = self
            .db
            .current()
            .query(
                "SELECT meta::id(id) AS record_id, * FROM user \
                 WHERE tenant_id = $tenant_id \
                 AND id IN (\
                     SELECT VALUE in FROM member_of \
                     WHERE out = type::record('group', $group_id) \
                     AND out.tenant_id = $tenant_id \
                     AND record::tb(in) = 'user' \
                     AND in.tenant_id = $tenant_id\
                 ) \
                 ORDER BY created_at ASC \
                 LIMIT $limit START $offset",
            )
            .bind(("tenant_id", tenant_id_str))
            .bind(("group_id", group_id_str))
            .bind(("limit", pagination.limit))
            .bind(("offset", pagination.offset))
            .await
            .map_err(DbError::from)?;

        let rows: Vec<MemberRow> = result.take(0).map_err(DbError::from)?;

        let items = rows
            .into_iter()
            .map(|row| row.try_into_user())
            .collect::<Result<Vec<_>, DbError>>()?;

        Ok(paginate(items, count_rows, &pagination))
    }

    async fn get_member_ids(&self, tenant_id: Uuid, group_id: Uuid) -> AxiamResult<Vec<Uuid>> {
        self.user_member_ids(tenant_id, group_id).await
    }

    async fn remove_members(
        &self,
        tenant_id: Uuid,
        group_id: Uuid,
        user_ids: &[Uuid],
    ) -> AxiamResult<()> {
        for step in user_ids.chunks(REMOVE_MEMBERS_STEP) {
            // The tenant guards of `remove_member`. Retried on a write
            // conflict: the statement commits nothing then, and finds what is
            // left when it runs again.
            let removed: Vec<MemberId> = crate::helpers::retry_on_write_conflict(|| async {
                let mut result = self
                    .db
                    .current()
                    .query(
                        "LET $users = $user_ids.map(|$id| type::record('user', $id)); \
                         SELECT meta::id(in) AS user_id FROM \
                         (DELETE member_of WHERE in IN $users AND \
                          out = type::record('group', $group_id) AND \
                          in.tenant_id = $tenant_id AND out.tenant_id = $tenant_id \
                          RETURN BEFORE)",
                    )
                    .bind((
                        "user_ids",
                        step.iter().map(Uuid::to_string).collect::<Vec<_>>(),
                    ))
                    .bind(("group_id", group_id.to_string()))
                    .bind(("tenant_id", tenant_id.to_string()))
                    .await
                    .map_err(DbError::from)?
                    .check()
                    .map_err(|e| classify_write_error(e.to_string(), "group_membership"))?;
                result.take(1).map_err(DbError::from)
            })
            .await?;
            for user_id in member_ids(removed)? {
                self.notify_membership_changed(tenant_id, group_id, user_id)
                    .await;
            }
        }
        Ok(())
    }

    async fn get_user_groups(&self, tenant_id: Uuid, user_id: Uuid) -> AxiamResult<Vec<Group>> {
        let tenant_id_str = tenant_id.to_string();
        let user_id_str = user_id.to_string();

        let mut result = self
            .db
            .current()
            .query(
                "SELECT meta::id(id) AS record_id, * FROM group \
                 WHERE tenant_id = $tenant_id \
                 AND id IN (\
                     SELECT VALUE out FROM member_of \
                     WHERE in = type::record('user', $user_id)\
                 )",
            )
            .bind(("tenant_id", tenant_id_str))
            .bind(("user_id", user_id_str))
            .await
            .map_err(DbError::from)?;

        let rows: Vec<GroupRowWithId> = result.take(0).map_err(DbError::from)?;

        let groups = rows
            .into_iter()
            .map(|row| row.try_into_group())
            .collect::<Result<Vec<_>, DbError>>()?;

        Ok(groups)
    }

    async fn get_held_role_ids(&self, tenant_id: Uuid, group_id: Uuid) -> AxiamResult<Vec<Uuid>> {
        let mut result = self
            .db
            .current()
            .query(
                "SELECT VALUE meta::id(out) FROM has_role \
                 WHERE in = type::record('group', $group_id) \
                 AND in.tenant_id = $tenant_id AND out.tenant_id = $tenant_id",
            )
            .bind(("group_id", group_id.to_string()))
            .bind(("tenant_id", tenant_id.to_string()))
            .await
            .map_err(DbError::from)?
            .check()
            .map_err(DbError::from)?;
        let rows: Vec<String> = result.take(0).map_err(DbError::from)?;
        // One edge per resource the role is assigned on.
        let roles = rows
            .iter()
            .map(|id| Uuid::parse_str(id))
            .collect::<Result<std::collections::BTreeSet<_>, _>>()
            .map_err(|e| DbError::Migration(format!("invalid UUID: {e}")))?;
        Ok(roles.into_iter().collect())
    }

    async fn add_directory_member(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        group_id: Uuid,
    ) -> AxiamResult<DirectoryMembershipWrite> {
        self.ensure_user_and_group(tenant_id, user_id, group_id)
            .await?;
        let user_id_str = user_id.to_string();
        let group_id_str = group_id.to_string();

        let result = self
            .db
            .current()
            .query(format!(
                "RELATE user:`{user_id_str}` -> member_of -> group:`{group_id_str}` \
                 SET source = 'directory';"
            ))
            .await
            .map_err(DbError::from)?;
        match result.check() {
            Ok(_) => {
                self.notify_membership_changed(tenant_id, group_id, user_id)
                    .await;
                Ok(DirectoryMembershipWrite::Created)
            }
            Err(e) => match classify_write_error(e.to_string(), "group_membership") {
                // The unique `(in, out)` index decided: an edge is already
                // there. Whose it is decides what this call reports — and it
                // is never rewritten, so a manual edge cannot be turned into a
                // directory one that the next sign-in would remove.
                DbError::AlreadyExists { .. } => {
                    let mut owner = self
                        .db
                        .current()
                        .query(
                            "SELECT source FROM member_of WHERE \
                             in = type::record('user', $user_id) AND \
                             out = type::record('group', $group_id)",
                        )
                        .bind(("user_id", user_id_str))
                        .bind(("group_id", group_id_str))
                        .await
                        .map_err(DbError::from)?;
                    let rows: Vec<EdgeSourceRow> = owner.take(0).map_err(DbError::from)?;
                    Ok(match rows.first().and_then(|r| r.source.as_deref()) {
                        Some("directory") => DirectoryMembershipWrite::AlreadyDirectory,
                        _ => DirectoryMembershipWrite::AlreadyManual,
                    })
                }
                other => Err(other.into()),
            },
        }
    }

    async fn remove_directory_member(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        group_id: Uuid,
    ) -> AxiamResult<bool> {
        // Same node-tenant guards as `remove_member`, plus the one that makes
        // this the mapping's method: only an edge that says `directory` goes.
        let mut result = self
            .db
            .current()
            .query(
                "DELETE member_of WHERE \
                 in = type::record('user', $user_id) AND \
                 out = type::record('group', $group_id) AND \
                 source = 'directory' AND \
                 in.tenant_id = $tenant_id AND out.tenant_id = $tenant_id \
                 RETURN BEFORE",
            )
            .bind(("user_id", user_id.to_string()))
            .bind(("group_id", group_id.to_string()))
            .bind(("tenant_id", tenant_id.to_string()))
            .await
            .map_err(DbError::from)?
            .check()
            .map_err(|e| DbError::Migration(e.to_string()))?;
        let removed: Vec<EdgeSourceRow> = result.take(0).map_err(DbError::from)?;
        if removed.is_empty() {
            return Ok(false);
        }
        self.notify_membership_changed(tenant_id, group_id, user_id)
            .await;
        Ok(true)
    }

    async fn get_user_directory_group_ids(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
    ) -> AxiamResult<Vec<Uuid>> {
        let mut result = self
            .db
            .current()
            .query(
                "SELECT meta::id(out) AS group_id FROM member_of \
                 WHERE in = type::record('user', $user_id) \
                 AND source = 'directory' \
                 AND in.tenant_id = $tenant_id AND out.tenant_id = $tenant_id",
            )
            .bind(("user_id", user_id.to_string()))
            .bind(("tenant_id", tenant_id.to_string()))
            .await
            .map_err(DbError::from)?;
        let rows: Vec<EdgeGroupRow> = result.take(0).map_err(DbError::from)?;
        rows.into_iter()
            .map(|row| {
                Uuid::parse_str(&row.group_id)
                    .map_err(|e| DbError::Migration(format!("invalid UUID: {e}")).into())
            })
            .collect()
    }

    async fn add_service_account_member(
        &self,
        tenant_id: Uuid,
        service_account_id: Uuid,
        group_id: Uuid,
    ) -> AxiamResult<()> {
        let sa_id_str = service_account_id.to_string();
        let group_id_str = group_id.to_string();
        let tenant_id_str = tenant_id.to_string();

        // Verify both endpoints belong to the same tenant, exactly as the user
        // path does. `member_of` carries no flat tenant column, so the guard has
        // to be on the nodes.
        let mut check = self
            .db
            .current()
            .query(
                "SELECT count() AS total FROM service_account \
                 WHERE id = type::record('service_account', $sa_id) \
                 AND tenant_id = $tenant_id GROUP ALL; \
                 SELECT count() AS total FROM group \
                 WHERE id = type::record('group', $group_id) \
                 AND tenant_id = $tenant_id GROUP ALL;",
            )
            .bind(("sa_id", sa_id_str.clone()))
            .bind(("group_id", group_id_str.clone()))
            .bind(("tenant_id", tenant_id_str))
            .await
            .map_err(DbError::from)?;

        let sa_count: Vec<CountRow> = check.take(0).map_err(DbError::from)?;
        if sa_count.first().map(|r| r.total).unwrap_or(0) == 0 {
            return Err(DbError::NotFound {
                entity: "service_account".into(),
                id: sa_id_str,
            }
            .into());
        }
        let group_count: Vec<CountRow> = check.take(1).map_err(DbError::from)?;
        if group_count.first().map(|r| r.total).unwrap_or(0) == 0 {
            return Err(DbError::NotFound {
                entity: "group".into(),
                id: group_id_str,
            }
            .into());
        }

        let query =
            format!("RELATE service_account:`{sa_id_str}` -> member_of -> group:`{group_id_str}`;");
        let result = self
            .db
            .current()
            .query(query)
            .await
            .map_err(DbError::from)?;
        if let Err(e) = result.check() {
            return Err(classify_write_error(e.to_string(), "group_membership").into());
        }
        Ok(())
    }

    async fn remove_service_account_member(
        &self,
        tenant_id: Uuid,
        service_account_id: Uuid,
        group_id: Uuid,
    ) -> AxiamResult<()> {
        self.db
            .current()
            .query(
                "DELETE member_of WHERE \
                 in = type::record('service_account', $sa_id) AND \
                 out = type::record('group', $group_id) AND \
                 in.tenant_id = $tenant_id AND out.tenant_id = $tenant_id",
            )
            .bind(("sa_id", service_account_id.to_string()))
            .bind(("group_id", group_id.to_string()))
            .bind(("tenant_id", tenant_id.to_string()))
            .await
            .map_err(DbError::from)?
            .check()
            .map_err(|e| DbError::Migration(e.to_string()))?;
        Ok(())
    }

    async fn get_service_account_members(
        &self,
        tenant_id: Uuid,
        group_id: Uuid,
        pagination: Pagination,
    ) -> AxiamResult<PaginatedResult<ServiceAccount>> {
        let tenant_id_str = tenant_id.to_string();
        let group_id_str = group_id.to_string();

        let mut count_result = self
            .db
            .current()
            .query(
                "SELECT count() AS total FROM member_of \
                 WHERE out = type::record('group', $group_id) \
                 AND out.tenant_id = $tenant_id \
                 AND record::tb(in) = 'service_account' \
                 AND in.tenant_id = $tenant_id GROUP ALL",
            )
            .bind(("group_id", group_id_str.clone()))
            .bind(("tenant_id", tenant_id_str.clone()))
            .await
            .map_err(DbError::from)?;
        let count_rows: Vec<CountRow> = count_result.take(0).map_err(DbError::from)?;

        let mut result = self
            .db
            .current()
            .query(
                "SELECT meta::id(id) AS record_id, * FROM service_account \
                 WHERE tenant_id = $tenant_id \
                 AND id IN (\
                     SELECT VALUE in FROM member_of \
                     WHERE out = type::record('group', $group_id) \
                     AND out.tenant_id = $tenant_id \
                     AND record::tb(in) = 'service_account' \
                     AND in.tenant_id = $tenant_id\
                 ) \
                 ORDER BY created_at ASC \
                 LIMIT $limit START $offset",
            )
            .bind(("tenant_id", tenant_id_str))
            .bind(("group_id", group_id_str))
            .bind(("limit", pagination.limit))
            .bind(("offset", pagination.offset))
            .await
            .map_err(DbError::from)?;

        let rows: Vec<ServiceAccountRowWithId> = result.take(0).map_err(DbError::from)?;
        let items = rows
            .into_iter()
            .map(|row| row.try_into_service_account())
            .collect::<Result<Vec<_>, DbError>>()?;

        Ok(paginate(items, count_rows, &pagination))
    }

    async fn get_service_account_groups(
        &self,
        tenant_id: Uuid,
        service_account_id: Uuid,
    ) -> AxiamResult<Vec<Group>> {
        let mut result = self
            .db
            .current()
            .query(
                "SELECT meta::id(id) AS record_id, * FROM group \
                 WHERE tenant_id = $tenant_id \
                 AND id IN (\
                     SELECT VALUE out FROM member_of \
                     WHERE in = type::record('service_account', $sa_id)\
                 )",
            )
            .bind(("tenant_id", tenant_id.to_string()))
            .bind(("sa_id", service_account_id.to_string()))
            .await
            .map_err(DbError::from)?;

        let rows: Vec<GroupRowWithId> = result.take(0).map_err(DbError::from)?;
        Ok(rows
            .into_iter()
            .map(|row| row.try_into_group())
            .collect::<Result<Vec<_>, DbError>>()?)
    }
}
