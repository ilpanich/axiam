//! SurrealDB implementation of [`ScopeRepository`].

use axiam_core::error::AxiamResult;
use axiam_core::id::new_id;
use axiam_core::limits::check_name_len;
use axiam_core::models::scope::{CreateScope, Scope, ScopeDeny, UpdateScope};
use axiam_core::repository::ScopeRepository;
use chrono::{DateTime, Utc};
use surrealdb::Connection;
use surrealdb_types::{RecordId, SurrealValue};
use uuid::Uuid;

use crate::error::DbError;
use crate::handle::DbHandle;
use crate::helpers::{
    TxFail, changed_since_read, over_long_rows, parse_uuid, retry_on_write_conflict,
    take_first_or_not_found,
};

#[derive(Debug, SurrealValue)]
struct ScopeRow {
    tenant_id: String,
    resource_id: String,
    name: String,
    description: String,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

#[derive(Debug, SurrealValue)]
struct ScopeRowWithId {
    record_id: String,
    tenant_id: String,
    resource_id: String,
    name: String,
    description: String,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl ScopeRowWithId {
    fn try_into_scope(self) -> Result<Scope, DbError> {
        let id = Uuid::parse_str(&self.record_id)
            .map_err(|e| DbError::Migration(format!("invalid UUID: {e}")))?;
        let tenant_id = Uuid::parse_str(&self.tenant_id)
            .map_err(|e| DbError::Migration(format!("invalid tenant UUID: {e}")))?;
        let resource_id = Uuid::parse_str(&self.resource_id)
            .map_err(|e| DbError::Migration(format!("invalid resource UUID: {e}")))?;
        Ok(Scope {
            id,
            tenant_id,
            resource_id,
            name: self.name,
            description: self.description,
            created_at: self.created_at,
            updated_at: self.updated_at,
        })
    }
}

#[derive(Debug, SurrealValue)]
struct ScopeDenyRow {
    grant_id: String,
    role_id: String,
    permission_id: String,
    scope_ids: Vec<String>,
}

impl ScopeDenyRow {
    fn try_into_deny(self) -> Result<ScopeDeny, DbError> {
        Ok(ScopeDeny {
            grant_id: self.grant_id,
            role_id: parse_uuid(&self.role_id, "role")?,
            permission_id: parse_uuid(&self.permission_id, "permission")?,
            scope_ids: self
                .scope_ids
                .iter()
                .map(|id| parse_uuid(id, "scope"))
                .collect::<Result<_, _>>()?,
        })
    }
}

/// The deny grants of the tenant that name one of `$scope_ids`, as a `FROM` and
/// `WHERE`. Found through the tenant's roles, which a grant starts at: the edge
/// has no tenant of its own.
const DENIES_OF_SCOPES: &str = "FROM grants \
     WHERE in IN $tenant_roles AND effect = 'deny' AND scope_ids CONTAINSANY $scope_ids";

const TENANT_ROLES: &str =
    "LET $tenant_roles = (SELECT VALUE id FROM role WHERE tenant_id = $tenant_id);";

/// What a delete transaction `THROW`s when a deny that was not approved names
/// one of the scopes it deletes.
const DENIED_SINCE_READ: &str = "axiam:scope_denied_since_read";

/// The statements that refuse the deletion of `$scope_ids` if a deny names one
/// of them whose record id is not in `$approved_denies`, or nothing if nobody
/// was asked (TA-71). To run in the transaction of the deletion, before it.
///
/// A deny written at the same time writes the scope's row
/// (`permission::relate_grant`), so it conflicts with the deletion, and the
/// one that runs again sees the other.
pub(crate) fn approved_denies_guard(approved: Option<&[String]>) -> String {
    if approved.is_none() {
        return String::new();
    }
    format!(
        "{TENANT_ROLES} \
         LET $denies = (SELECT VALUE type::string(id) {DENIES_OF_SCOPES}); \
         IF array::len(array::complement($denies, $approved_denies)) > 0 {{ \
             THROW '{DENIED_SINCE_READ}'; \
         }};"
    )
}

/// The refusal of [`approved_denies_guard`], if `errors` holds it.
pub(crate) fn denied_since_read(errors: &str) -> Option<axiam_core::error::AxiamError> {
    errors
        .contains(DENIED_SINCE_READ)
        .then(|| changed_since_read("what the roles deny for the scope"))
}

/// SurrealDB implementation of the Scope repository.
#[derive(Clone)]
pub struct SurrealScopeRepository<C: Connection> {
    db: DbHandle<C>,
}

impl<C: Connection> SurrealScopeRepository<C> {
    pub fn new(db: impl Into<DbHandle<C>>) -> Self {
        let db = db.into();
        Self { db }
    }

    /// [`ScopeRepository::update`], writing only while the name is still
    /// `expected_name`: the one the four-eyes hook was asked about (TA-63).
    ///
    /// # Errors
    ///
    /// As the trait method, plus `Conflict` when the name is another one now.
    pub async fn update_claimed(
        &self,
        tenant_id: Uuid,
        id: Uuid,
        input: UpdateScope,
        expected_name: Option<String>,
    ) -> AxiamResult<Scope> {
        if let Some(name) = &input.name {
            check_name_len("name", name)?;
        }
        let id_str = id.to_string();
        let tenant_id_str = tenant_id.to_string();

        let mut sets = Vec::new();
        if input.name.is_some() {
            sets.push("name = $name");
        }
        if input.description.is_some() {
            sets.push("description = $description");
        }
        sets.push("updated_at = time::now()");

        let query = format!(
            "UPDATE type::record('scope', $id) SET {} \
             WHERE tenant_id = $tenant_id{}",
            sets.join(", "),
            if expected_name.is_some() {
                " AND name = $expected"
            } else {
                ""
            }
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
        let claimed = expected_name.is_some();
        if let Some(expected) = expected_name {
            builder = builder.bind(("expected", expected));
        }

        let result = builder.await.map_err(DbError::from)?;
        let mut result = result
            .check()
            .map_err(|e| DbError::Migration(e.to_string()))?;

        let rows: Vec<ScopeRow> = result.take(0).map_err(DbError::from)?;
        if claimed && rows.is_empty() {
            return Err(changed_since_read("the scope's name"));
        }
        let row = take_first_or_not_found(rows, "scope", &id_str)?;

        let tenant_id = Uuid::parse_str(&row.tenant_id)
            .map_err(|e| DbError::Migration(format!("invalid tenant UUID: {e}")))?;
        let resource_id = Uuid::parse_str(&row.resource_id)
            .map_err(|e| DbError::Migration(format!("invalid resource UUID: {e}")))?;

        Ok(Scope {
            id,
            tenant_id,
            resource_id,
            name: row.name,
            description: row.description,
            created_at: row.created_at,
            updated_at: row.updated_at,
        })
    }
}

impl<C: Connection> SurrealScopeRepository<C> {
    /// The deny grants that name one of the scopes.
    ///
    /// # Errors
    ///
    /// Only what the read returns.
    pub async fn denies_naming(
        &self,
        tenant_id: Uuid,
        scope_ids: &[Uuid],
    ) -> AxiamResult<Vec<ScopeDeny>> {
        if scope_ids.is_empty() {
            return Ok(Vec::new());
        }
        let scope_ids: Vec<String> = scope_ids.iter().map(Uuid::to_string).collect();
        let mut result = self
            .db
            .current()
            .query(format!(
                "{TENANT_ROLES} \
                 SELECT type::string(id) AS grant_id, meta::id(in) AS role_id, \
                     meta::id(out) AS permission_id, scope_ids {DENIES_OF_SCOPES}"
            ))
            .bind(("tenant_id", tenant_id.to_string()))
            .bind(("scope_ids", scope_ids))
            .await
            .map_err(DbError::from)?
            .check()
            .map_err(DbError::from)?;
        let rows: Vec<ScopeDenyRow> = result.take(1).map_err(DbError::from)?;
        rows.into_iter()
            .map(|row| row.try_into_deny().map_err(Into::into))
            .collect()
    }

    /// Delete the scopes together, or none of them. With `approved`, the record
    /// ids of the deny grants the four-eyes hook was asked about, only if no
    /// other deny names one of them (TA-71).
    ///
    /// # Errors
    ///
    /// `Conflict` when another deny does.
    pub async fn delete_claimed(
        &self,
        tenant_id: Uuid,
        scope_ids: &[Uuid],
        approved: Option<Vec<String>>,
    ) -> AxiamResult<()> {
        if scope_ids.is_empty() {
            return Ok(());
        }
        let ids: Vec<String> = scope_ids.iter().map(Uuid::to_string).collect();
        let records: Vec<RecordId> = ids
            .iter()
            .map(|id| RecordId::new("scope", id.clone()))
            .collect();
        let query = format!(
            "BEGIN TRANSACTION; {} \
             DELETE $records WHERE tenant_id = $tenant_id; \
             COMMIT TRANSACTION",
            approved_denies_guard(approved.as_deref())
        );
        let approved = approved.unwrap_or_default();
        retry_on_write_conflict(|| async {
            let errors = self
                .db
                .current()
                .query(query.as_str())
                .bind(("tenant_id", tenant_id.to_string()))
                .bind(("scope_ids", ids.clone()))
                .bind(("records", records.clone()))
                .bind(("approved_denies", approved.clone()))
                .await?
                .take_errors();
            if errors.is_empty() {
                return Ok(());
            }
            let errors: Vec<String> = errors.into_values().map(|e| e.to_string()).collect();
            let errors = errors.join("; ");
            Err(match denied_since_read(&errors) {
                Some(refusal) => TxFail::Refused(refusal),
                None => TxFail::Db(DbError::Migration(errors)),
            })
        })
        .await
        .map_err(Into::into)
    }

    /// `(tenant id, record id)` of every stored scope whose name is above
    /// the limit, across all tenants. Rows written before 1.10.0 only.
    pub async fn over_long_names(&self) -> AxiamResult<Vec<(String, String)>> {
        over_long_rows(&self.db.current(), "scope", "name").await
    }
}

impl<C: Connection> ScopeRepository for SurrealScopeRepository<C> {
    async fn create(&self, input: CreateScope) -> AxiamResult<Scope> {
        // No check may ask for a longer one (F-02, P-1).
        check_name_len("name", &input.name)?;
        let id = new_id();
        let id_str = id.to_string();
        let tenant_id_str = input.tenant_id.to_string();
        let resource_id_str = input.resource_id.to_string();

        let result = self
            .db
            .current()
            .query(
                "CREATE type::record('scope', $id) SET \
                 tenant_id = $tenant_id, \
                 resource_id = $resource_id, \
                 name = $name, description = $description",
            )
            .bind(("id", id_str.clone()))
            .bind(("tenant_id", tenant_id_str))
            .bind(("resource_id", resource_id_str))
            .bind(("name", input.name))
            .bind(("description", input.description))
            .await
            .map_err(DbError::from)?;

        let mut result = result
            .check()
            .map_err(|e| DbError::Migration(e.to_string()))?;

        let rows: Vec<ScopeRow> = result.take(0).map_err(DbError::from)?;
        let row = take_first_or_not_found(rows, "scope", &id_str)?;

        let tenant_id = Uuid::parse_str(&row.tenant_id)
            .map_err(|e| DbError::Migration(format!("invalid tenant UUID: {e}")))?;
        let resource_id = Uuid::parse_str(&row.resource_id)
            .map_err(|e| DbError::Migration(format!("invalid resource UUID: {e}")))?;

        Ok(Scope {
            id,
            tenant_id,
            resource_id,
            name: row.name,
            description: row.description,
            created_at: row.created_at,
            updated_at: row.updated_at,
        })
    }

    async fn get_by_id(&self, tenant_id: Uuid, id: Uuid) -> AxiamResult<Scope> {
        let id_str = id.to_string();

        let mut result = self
            .db
            .current()
            .query(
                "SELECT * FROM type::record('scope', $id) \
                 WHERE tenant_id = $tenant_id",
            )
            .bind(("id", id_str.clone()))
            .bind(("tenant_id", tenant_id.to_string()))
            .await
            .map_err(DbError::from)?;

        let rows: Vec<ScopeRow> = result.take(0).map_err(DbError::from)?;
        let row = take_first_or_not_found(rows, "scope", &id_str)?;

        let tenant_id = Uuid::parse_str(&row.tenant_id)
            .map_err(|e| DbError::Migration(format!("invalid tenant UUID: {e}")))?;
        let resource_id = Uuid::parse_str(&row.resource_id)
            .map_err(|e| DbError::Migration(format!("invalid resource UUID: {e}")))?;

        Ok(Scope {
            id,
            tenant_id,
            resource_id,
            name: row.name,
            description: row.description,
            created_at: row.created_at,
            updated_at: row.updated_at,
        })
    }

    async fn update(&self, tenant_id: Uuid, id: Uuid, input: UpdateScope) -> AxiamResult<Scope> {
        self.update_claimed(tenant_id, id, input, None).await
    }

    async fn delete(&self, tenant_id: Uuid, id: Uuid) -> AxiamResult<()> {
        self.delete_claimed(tenant_id, &[id], None).await
    }

    async fn list_by_resource(
        &self,
        tenant_id: Uuid,
        resource_id: Uuid,
    ) -> AxiamResult<Vec<Scope>> {
        let tenant_id_str = tenant_id.to_string();
        let resource_id_str = resource_id.to_string();

        let mut result = self
            .db
            .current()
            .query(
                "SELECT meta::id(id) AS record_id, * FROM scope \
                 WHERE tenant_id = $tenant_id AND resource_id = $resource_id \
                 ORDER BY created_at ASC",
            )
            .bind(("tenant_id", tenant_id_str))
            .bind(("resource_id", resource_id_str))
            .await
            .map_err(DbError::from)?;

        let rows: Vec<ScopeRowWithId> = result.take(0).map_err(DbError::from)?;

        rows.into_iter()
            .map(|row| row.try_into_scope())
            .collect::<Result<Vec<_>, DbError>>()
            .map_err(Into::into)
    }

    /// One query for the whole ancestor chain, rather than one per level.
    ///
    /// The engine calls this on every scoped authorization check with the
    /// target resource plus its ancestors, so a per-resource loop would put a
    /// query per hierarchy level on the hottest path in the system. `IN` over a
    /// bound array keeps the predicate a plain field comparison, which is what
    /// lets an index serve it — the same reasoning as the `has_role` and
    /// `grants` lookups in the role and permission repositories.
    async fn list_by_resources(
        &self,
        tenant_id: Uuid,
        resource_ids: &[Uuid],
    ) -> AxiamResult<Vec<Scope>> {
        if resource_ids.is_empty() {
            return Ok(Vec::new());
        }

        let tenant_id_str = tenant_id.to_string();
        let resource_id_strs: Vec<String> = resource_ids.iter().map(Uuid::to_string).collect();

        let mut result = self
            .db
            .current()
            .query(
                "SELECT meta::id(id) AS record_id, * FROM scope \
                 WHERE tenant_id = $tenant_id AND resource_id IN $resource_ids \
                 ORDER BY created_at ASC",
            )
            .bind(("tenant_id", tenant_id_str))
            .bind(("resource_ids", resource_id_strs))
            .await
            .map_err(DbError::from)?;

        let rows: Vec<ScopeRowWithId> = result.take(0).map_err(DbError::from)?;

        rows.into_iter()
            .map(|row| row.try_into_scope())
            .collect::<Result<Vec<_>, DbError>>()
            .map_err(Into::into)
    }
}
