//! SurrealDB implementation of [`ScopeRepository`].

use axiam_core::error::AxiamResult;
use axiam_core::id::new_id;
use axiam_core::limits::check_name_len;
use axiam_core::models::scope::{CreateScope, Scope, UpdateScope};
use axiam_core::repository::ScopeRepository;
use chrono::{DateTime, Utc};
use surrealdb::Connection;
use surrealdb_types::SurrealValue;
use uuid::Uuid;

use crate::error::DbError;
use crate::handle::DbHandle;
use crate::helpers::over_long_rows;
use crate::helpers::{changed_since_read, take_first_or_not_found};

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
        self.db
            .current()
            .query(
                "DELETE type::record('scope', $id) \
                 WHERE tenant_id = $tenant_id",
            )
            .bind(("id", id.to_string()))
            .bind(("tenant_id", tenant_id.to_string()))
            .await
            .map_err(DbError::from)?;

        Ok(())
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
