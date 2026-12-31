//! SurrealDB implementation of [`OrganizationRepository`].

use axiam_core::error::AxiamResult;
use axiam_core::id::new_id;
use axiam_core::models::organization::{CreateOrganization, Organization, UpdateOrganization};
use axiam_core::repository::{OrganizationRepository, PaginatedResult, Pagination};
use chrono::{DateTime, Utc};
use surrealdb::Connection;
use surrealdb_types::SurrealValue;
use uuid::Uuid;

use crate::error::DbError;
use crate::handle::DbHandle;
use crate::helpers::{
    CountRow, classify_write_error, paginate, search_bind, search_filter, take_first_or_not_found,
};

/// `THROW`n by the organization delete when no such organization is stored.
const ORGANIZATION_GONE: &str = "organization not found";

/// `THROW`n by the organization delete while a tenant of the organization is
/// live (SB-13, N2, D-2); also the reason of the `409` it answers.
pub const ORGANIZATION_HAS_TENANTS: &str = "this organization still has tenants. Delete each \
     tenant first (DELETE /api/v1/organizations/{org_id}/tenants/{tenant_id}, after its \
     audit export), then delete the organization";

/// DB-side row struct for queries where the UUID is already known.
#[derive(Debug, SurrealValue)]
struct OrganizationRow {
    name: String,
    slug: String,
    metadata: serde_json::Value,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

/// DB-side row struct that includes the record ID via `meta::id(id)`.
#[derive(Debug, SurrealValue)]
struct OrganizationRowWithId {
    record_id: String,
    name: String,
    slug: String,
    metadata: serde_json::Value,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl OrganizationRowWithId {
    fn try_into_organization(self) -> Result<Organization, DbError> {
        let id = Uuid::parse_str(&self.record_id)
            .map_err(|e| DbError::Migration(format!("invalid UUID: {e}")))?;
        Ok(Organization {
            id,
            name: self.name,
            slug: self.slug,
            metadata: self.metadata,
            created_at: self.created_at,
            updated_at: self.updated_at,
        })
    }
}

/// How often a running organization delete stamps its mark again.
pub const DELETE_MARK_REFRESH_EVERY: std::time::Duration = std::time::Duration::from_secs(5 * 60);

/// How long after its last stamp a delete mark counts as left behind (H-139):
/// twelve missed refreshes, so no delete that is still running has one this old.
pub const DELETE_MARK_STALE_AFTER: std::time::Duration = std::time::Duration::from_secs(60 * 60);

/// SurrealDB implementation of the Organization repository.
#[derive(Clone)]
pub struct SurrealOrganizationRepository<C: Connection> {
    db: DbHandle<C>,
}

impl<C: Connection> SurrealOrganizationRepository<C> {
    pub fn new(db: impl Into<DbHandle<C>>) -> Self {
        let db = db.into();
        Self { db }
    }

    /// Mark the organization as being deleted (wave-4 review of SB-13, L1),
    /// before the delete revokes anything: from this commit on no tenant is
    /// created in it ([`crate::repository::ORGANIZATION_BEING_DELETED`]).
    ///
    /// Refused as the delete itself is, in the same transaction as the mark:
    /// [`AxiamError::Conflict`](axiam_core::error::AxiamError::Conflict) while a
    /// tenant other than the scope is live, `NotFound` when no such
    /// organization is stored. Idempotent: a retried delete marks again, with
    /// a new stamp. A failed delete clears it with [`Self::abort_delete`].
    ///
    /// # Errors
    ///
    /// The refusals above, or a datastore failure.
    pub async fn begin_delete(&self, id: Uuid) -> AxiamResult<()> {
        let query = format!(
            "BEGIN TRANSACTION; \
             LET $org = (SELECT VALUE meta::id(id) FROM type::record('organization', $id)); \
             IF array::len($org) = 0 {{ THROW '{ORGANIZATION_GONE}'; }}; \
             LET $live = (SELECT VALUE meta::id(id) FROM tenant \
                 WHERE organization_id = $id AND deleted_at = NONE \
                   AND (kind = NONE OR kind != 'organization') LIMIT 1); \
             IF array::len($live) > 0 {{ THROW '{ORGANIZATION_HAS_TENANTS}'; }}; \
             UPDATE type::record('organization', $id) \
                 SET deleting_at = time::now(); \
             COMMIT TRANSACTION;"
        );
        let mut result = self
            .db
            .current()
            .query(query)
            .bind(("id", id.to_string()))
            .await
            .map_err(DbError::from)?;
        let errors = result.take_errors();
        if errors.is_empty() {
            return Ok(());
        }
        let combined = errors
            .into_values()
            .map(|e| e.to_string())
            .collect::<Vec<_>>()
            .join("; ");
        if combined.contains(ORGANIZATION_GONE) {
            return Err(DbError::NotFound {
                entity: "organization".into(),
                id: id.to_string(),
            }
            .into());
        }
        if combined.contains(ORGANIZATION_HAS_TENANTS) {
            return Err(axiam_core::error::AxiamError::Conflict {
                reason: ORGANIZATION_HAS_TENANTS.into(),
            });
        }
        Err(classify_write_error(combined, "organization").into())
    }

    /// Clear the mark [`Self::begin_delete`] set, after a delete that failed
    /// before it removed the organization, so tenants can be created again.
    /// A no-op for an organization that is not marked or no longer stored.
    ///
    /// # Errors
    ///
    /// A datastore failure.
    pub async fn abort_delete(&self, id: Uuid) -> AxiamResult<()> {
        self.db
            .current()
            .query("UPDATE type::record('organization', $id) SET deleting_at = NONE")
            .bind(("id", id.to_string()))
            .await
            .map_err(DbError::from)?
            .check()
            .map_err(|e| classify_write_error(e, "organization"))?;
        Ok(())
    }

    /// Stamp the mark of a delete that is still running again, so the cleanup
    /// task does not take it for a left-over one. Marks nothing that is not
    /// marked.
    ///
    /// # Errors
    ///
    /// A datastore failure.
    pub async fn keep_delete_mark(&self, id: Uuid) -> AxiamResult<()> {
        self.db
            .current()
            .query(
                "UPDATE type::record('organization', $id) SET deleting_at = time::now() \
                 WHERE deleting_at != NONE",
            )
            .bind(("id", id.to_string()))
            .await
            .map_err(DbError::from)?
            .check()
            .map_err(|e| classify_write_error(e, "organization"))?;
        Ok(())
    }

    /// Clear every delete mark not stamped for `max_age` (H-139): one left by a
    /// process that stopped in the middle of a delete, which would otherwise
    /// refuse new tenants for good. Both times are the datastore's. Returns the
    /// number cleared.
    ///
    /// # Errors
    ///
    /// A datastore failure.
    pub async fn clear_stale_delete_marks(&self, max_age: std::time::Duration) -> AxiamResult<u64> {
        let mut result = self
            .db
            .current()
            .query(
                "SELECT count() AS total FROM (UPDATE organization SET deleting_at = NONE \
                 WHERE deleting_at != NONE AND deleting_at < time::now() - $max_age \
                 RETURN AFTER) GROUP ALL",
            )
            .bind(("max_age", max_age))
            .await
            .map_err(DbError::from)?
            .check()
            .map_err(|e| classify_write_error(e, "organization"))?;
        let rows: Vec<crate::helpers::CountRow> = result.take(0).map_err(DbError::from)?;
        Ok(rows.first().map(|r| r.total).unwrap_or(0))
    }
}

impl<C: Connection> OrganizationRepository for SurrealOrganizationRepository<C> {
    async fn create(&self, input: CreateOrganization) -> AxiamResult<Organization> {
        let id = new_id();
        let id_str = id.to_string();

        let metadata = input
            .metadata
            .unwrap_or(serde_json::Value::Object(Default::default()));

        let result = self
            .db
            .current()
            .query(
                "CREATE type::record('organization', $id) SET \
                 name = $name, slug = $slug, metadata = $metadata",
            )
            .bind(("id", id_str.clone()))
            .bind(("name", input.name))
            .bind(("slug", input.slug))
            .bind(("metadata", metadata))
            .await
            .map_err(DbError::from)?;

        let mut result = result
            .check()
            .map_err(|e| DbError::Migration(e.to_string()))?;

        let rows: Vec<OrganizationRow> = result.take(0).map_err(DbError::from)?;
        let row = take_first_or_not_found(rows, "organization", &id_str)?;
        crate::repository::tenant::bump_tenant_generation();

        Ok(Organization {
            id,
            name: row.name,
            slug: row.slug,
            metadata: row.metadata,
            created_at: row.created_at,
            updated_at: row.updated_at,
        })
    }

    async fn get_by_id(&self, id: Uuid) -> AxiamResult<Organization> {
        let id_str = id.to_string();

        let mut result = self
            .db
            .current()
            .query("SELECT * FROM type::record('organization', $id)")
            .bind(("id", id_str.clone()))
            .await
            .map_err(DbError::from)?;

        let rows: Vec<OrganizationRow> = result.take(0).map_err(DbError::from)?;
        let row = take_first_or_not_found(rows, "organization", &id_str)?;

        Ok(Organization {
            id,
            name: row.name,
            slug: row.slug,
            metadata: row.metadata,
            created_at: row.created_at,
            updated_at: row.updated_at,
        })
    }

    async fn get_by_slug(&self, slug: &str) -> AxiamResult<Organization> {
        let slug_owned = slug.to_string();

        let mut result = self
            .db
            .current()
            .query(
                "SELECT meta::id(id) AS record_id, * \
                 FROM organization WHERE slug = $slug",
            )
            .bind(("slug", slug_owned))
            .await
            .map_err(DbError::from)?;

        let rows: Vec<OrganizationRowWithId> = result.take(0).map_err(DbError::from)?;
        let row = take_first_or_not_found(rows, "organization", &format!("slug={slug}"))?;

        Ok(row.try_into_organization()?)
    }

    async fn update(&self, id: Uuid, input: UpdateOrganization) -> AxiamResult<Organization> {
        let id_str = id.to_string();

        let mut sets = Vec::new();
        if input.name.is_some() {
            sets.push("name = $name");
        }
        if input.slug.is_some() {
            sets.push("slug = $slug");
        }
        if input.metadata.is_some() {
            sets.push("metadata = $metadata");
        }
        sets.push("updated_at = time::now()");

        let query = format!(
            "UPDATE type::record('organization', $id) SET {}",
            sets.join(", ")
        );

        let db = self.db.current();
        let mut builder = db.query(&query).bind(("id", id_str.clone()));

        if let Some(name) = input.name {
            builder = builder.bind(("name", name));
        }
        if let Some(slug) = input.slug {
            builder = builder.bind(("slug", slug));
        }
        if let Some(metadata) = input.metadata {
            builder = builder.bind(("metadata", metadata));
        }

        let result = builder.await.map_err(DbError::from)?;
        let mut result = result
            .check()
            .map_err(|e| DbError::Migration(e.to_string()))?;

        let rows: Vec<OrganizationRow> = result.take(0).map_err(DbError::from)?;
        let row = take_first_or_not_found(rows, "organization", &id_str)?;

        Ok(Organization {
            id,
            name: row.name,
            slug: row.slug,
            metadata: row.metadata,
            created_at: row.created_at,
            updated_at: row.updated_at,
        })
    }

    /// Delete the organization (SB-13, N2, D-2): refused while any tenant of
    /// it is live, and otherwise, in one transaction, the organization's own
    /// scope is tombstoned as a tenant deletion tombstones a tenant
    /// ([`super::tenant::TOMBSTONE_STATEMENTS`]), the organization-level CA
    /// rows are deleted, and the organization row last.
    ///
    /// * The refusal is decided inside the transaction, so a tenant created
    ///   after the caller's own check still holds the delete back:
    ///   [`AxiamError::Conflict`](axiam_core::error::AxiamError::Conflict),
    ///   with nothing written. A tombstoned tenant (deleted, awaiting its
    ///   purge) is not live and does not count; neither does the scope.
    /// * The scope holds every organization principal. Its tombstone ends
    ///   their sessions and refresh tokens, revokes its SCIM tokens,
    ///   certificates and signing CAs, and takes it out of every read, so
    ///   every door refuses its credentials as a deleted tenant's (SB-03, C3).
    ///   The cleanup job's `tenant_purge` sweep then removes its rows.
    /// * An organization-level CA (no `tenant_id`) leaves the database, and so
    ///   the mTLS trust store, with the organization. The handler revokes each
    ///   one first through the CA service, which releases its key at its
    ///   custodian. A tenant's signing CA rows are the tenant purge's: it
    ///   keeps a revoked one until it expires.
    /// * The organization's own configuration goes with it, as a tenant's goes
    ///   with the tenant: its email configuration (which holds the credential
    ///   of a mail provider outside AXIAM), email templates and security
    ///   settings.
    async fn delete(&self, id: Uuid) -> AxiamResult<()> {
        // The organization's own scope, if it has one. It is created with the
        // organization and never afterwards, so reading it outside the
        // transaction races nothing.
        let scope: Vec<String> = self
            .db
            .current()
            .query(
                "SELECT VALUE meta::id(id) FROM tenant \
                 WHERE organization_id = $id AND kind = 'organization' \
                   AND deleted_at = NONE",
            )
            .bind(("id", id.to_string()))
            .await
            .map_err(DbError::from)?
            .check()
            .map_err(DbError::from)?
            .take(0)
            .map_err(DbError::from)?;
        let scope = scope.into_iter().next();
        let tombstone = if scope.is_some() {
            super::tenant::TOMBSTONE_STATEMENTS
        } else {
            ""
        };

        let query = format!(
            "BEGIN TRANSACTION; \
             LET $org = (SELECT VALUE meta::id(id) FROM type::record('organization', $id)); \
             IF array::len($org) = 0 {{ THROW '{ORGANIZATION_GONE}'; }}; \
             LET $live = (SELECT VALUE meta::id(id) FROM tenant \
                 WHERE organization_id = $id AND deleted_at = NONE \
                   AND (kind = NONE OR kind != 'organization') LIMIT 1); \
             IF array::len($live) > 0 {{ THROW '{ORGANIZATION_HAS_TENANTS}'; }}; \
             {tombstone} \
             DELETE ca_certificate WHERE organization_id = $id AND tenant_id = NONE; \
             DELETE email_config WHERE scope = 'org' AND scope_id = $id; \
             DELETE email_template WHERE scope = 'org' AND scope_id = $id; \
             DELETE security_settings WHERE scope = 'org' AND scope_id = $id; \
             DELETE type::record('organization', $id); \
             COMMIT TRANSACTION;"
        );
        let mut result = self
            .db
            .current()
            .query(query)
            .bind(("id", id.to_string()))
            .bind(("tombstone_id", scope.unwrap_or_default()))
            .await
            .map_err(DbError::from)?;
        let errors = result.take_errors();
        if !errors.is_empty() {
            let combined = errors
                .into_values()
                .map(|e| e.to_string())
                .collect::<Vec<_>>()
                .join("; ");
            // The refusals first: the statements after a THROW report "not
            // executed due to a failed transaction", which is also a
            // write-conflict marker.
            if combined.contains(ORGANIZATION_GONE) {
                return Err(DbError::NotFound {
                    entity: "organization".into(),
                    id: id.to_string(),
                }
                .into());
            }
            if combined.contains(ORGANIZATION_HAS_TENANTS) {
                return Err(axiam_core::error::AxiamError::Conflict {
                    reason: ORGANIZATION_HAS_TENANTS.into(),
                });
            }
            return Err(classify_write_error(combined, "organization").into());
        }
        crate::repository::tenant::bump_tenant_generation();
        Ok(())
    }

    async fn list(&self, pagination: Pagination) -> AxiamResult<PaginatedResult<Organization>> {
        // Applied to both queries, so `total` counts matches.
        let filter = search_filter(&pagination, &["name", "slug"]);
        let mut count_result = self
            .db
            .current()
            .query(format!(
                "SELECT count() AS total FROM organization WHERE true{filter} GROUP ALL"
            ))
            .bind(("search", search_bind(&pagination)))
            .await
            .map_err(DbError::from)?;
        let count_rows: Vec<CountRow> = count_result.take(0).map_err(DbError::from)?;

        let mut result = self
            .db
            .current()
            .query(format!(
                "SELECT meta::id(id) AS record_id, * \
                 FROM organization \
                 WHERE true{filter} \
                 ORDER BY created_at ASC \
                 LIMIT $limit START $offset"
            ))
            .bind(("search", search_bind(&pagination)))
            .bind(("limit", pagination.limit))
            .bind(("offset", pagination.offset))
            .await
            .map_err(DbError::from)?;

        let rows: Vec<OrganizationRowWithId> = result.take(0).map_err(DbError::from)?;

        let items = rows
            .into_iter()
            .map(|row| row.try_into_organization())
            .collect::<Result<Vec<_>, DbError>>()?;

        Ok(paginate(items, count_rows, &pagination))
    }
}
