//! SurrealDB implementation of [`WebhookRepository`].

use axiam_core::error::{AxiamError, AxiamResult};
use axiam_core::id::new_id;
use axiam_core::models::webhook::{CreateWebhook, RetryPolicy, UpdateWebhook, Webhook};
use axiam_core::repository::{PaginatedResult, Pagination, WebhookRepository};
use chrono::{DateTime, Utc};
use surrealdb::Connection;
use surrealdb_types::SurrealValue;
use uuid::Uuid;

use crate::error::DbError;
use crate::handle::DbHandle;
use crate::helpers::{
    CountRow, classify_write_error, paginate, retry_on_write_conflict, search_bind, search_filter,
    take_first_or_not_found,
};

// ---------------------------------------------------------------------------
// Row structs
// ---------------------------------------------------------------------------

#[derive(Debug, SurrealValue)]
struct WebhookRow {
    tenant_id: String,
    url: String,
    events: Vec<String>,
    secret: String,
    previous_secret: Option<String>,
    previous_secret_expires_at: Option<DateTime<Utc>>,
    enabled: bool,
    max_retries: i64,
    initial_delay_secs: i64,
    backoff_multiplier: f64,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

#[derive(Debug, SurrealValue)]
struct WebhookRowWithId {
    record_id: String,
    tenant_id: String,
    url: String,
    events: Vec<String>,
    secret: String,
    previous_secret: Option<String>,
    previous_secret_expires_at: Option<DateTime<Utc>>,
    enabled: bool,
    max_retries: i64,
    initial_delay_secs: i64,
    backoff_multiplier: f64,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

// ---------------------------------------------------------------------------
// Row → Domain conversions
// ---------------------------------------------------------------------------

impl WebhookRow {
    fn try_into_entry(self, id: Uuid) -> Result<Webhook, DbError> {
        Ok(Webhook {
            id,
            tenant_id: Uuid::parse_str(&self.tenant_id)
                .map_err(|e| DbError::Migration(e.to_string()))?,
            url: self.url,
            events: self.events,
            secret: self.secret,
            previous_secret: self.previous_secret,
            previous_secret_expires_at: self.previous_secret_expires_at,
            enabled: self.enabled,
            retry_policy: RetryPolicy {
                max_retries: self.max_retries as u32,
                initial_delay_secs: self.initial_delay_secs as u64,
                backoff_multiplier: self.backoff_multiplier,
            },
            created_at: self.created_at,
            updated_at: self.updated_at,
        })
    }
}

impl WebhookRowWithId {
    fn try_into_entry(self) -> Result<Webhook, DbError> {
        let id = Uuid::parse_str(&self.record_id).map_err(|e| DbError::Migration(e.to_string()))?;
        Ok(Webhook {
            id,
            tenant_id: Uuid::parse_str(&self.tenant_id)
                .map_err(|e| DbError::Migration(e.to_string()))?,
            url: self.url,
            events: self.events,
            secret: self.secret,
            previous_secret: self.previous_secret,
            previous_secret_expires_at: self.previous_secret_expires_at,
            enabled: self.enabled,
            retry_policy: RetryPolicy {
                max_retries: self.max_retries as u32,
                initial_delay_secs: self.initial_delay_secs as u64,
                backoff_multiplier: self.backoff_multiplier,
            },
            created_at: self.created_at,
            updated_at: self.updated_at,
        })
    }
}

// ---------------------------------------------------------------------------
// Repository
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct SurrealWebhookRepository<C: Connection> {
    db: DbHandle<C>,
}

impl<C: Connection> SurrealWebhookRepository<C> {
    pub fn new(db: impl Into<DbHandle<C>>) -> Self {
        let db = db.into();
        Self { db }
    }
}

impl<C: Connection> WebhookRepository for SurrealWebhookRepository<C> {
    async fn create(&self, input: CreateWebhook) -> AxiamResult<Webhook> {
        let id = input.id.unwrap_or_else(new_id);
        let retry = input.retry_policy.unwrap_or_default();
        let result = self
            .db
            .current()
            .query(
                "CREATE type::record('webhook', $id) SET \
                 tenant_id = $tenant_id, \
                 url = $url, \
                 events = $events, \
                 secret = $secret, \
                 enabled = true, \
                 max_retries = $max_retries, \
                 initial_delay_secs = $initial_delay_secs, \
                 backoff_multiplier = $backoff_multiplier, \
                 created_at = time::now(), \
                 updated_at = time::now()",
            )
            .bind(("id", id.to_string()))
            .bind(("tenant_id", input.tenant_id.to_string()))
            .bind(("url", input.url))
            .bind(("events", input.events))
            .bind(("secret", input.secret))
            .bind(("max_retries", retry.max_retries as i64))
            .bind(("initial_delay_secs", retry.initial_delay_secs as i64))
            .bind(("backoff_multiplier", retry.backoff_multiplier))
            .await
            .map_err(DbError::from)?;

        let mut result = result
            .check()
            .map_err(|e| DbError::Migration(e.to_string()))?;
        let rows: Vec<WebhookRow> = result.take(0).map_err(DbError::from)?;
        let row = take_first_or_not_found(rows, "webhook", &id.to_string())?;
        row.try_into_entry(id).map_err(Into::into)
    }

    async fn get_by_id(&self, tenant_id: Uuid, id: Uuid) -> AxiamResult<Webhook> {
        let result = self
            .db
            .current()
            .query(
                "SELECT meta::id(id) AS record_id, * FROM webhook \
                 WHERE meta::id(id) = $id AND tenant_id = $tenant_id",
            )
            .bind(("id", id.to_string()))
            .bind(("tenant_id", tenant_id.to_string()))
            .await
            .map_err(DbError::from)?;

        let mut result = result
            .check()
            .map_err(|e| DbError::Migration(e.to_string()))?;
        let rows: Vec<WebhookRowWithId> = result.take(0).map_err(DbError::from)?;
        let row = take_first_or_not_found(rows, "webhook", &id.to_string())?;
        row.try_into_entry().map_err(Into::into)
    }

    async fn update(
        &self,
        tenant_id: Uuid,
        id: Uuid,
        input: UpdateWebhook,
    ) -> AxiamResult<Webhook> {
        let mut set_clauses = vec!["updated_at = time::now()".to_string()];
        let mut binds: Vec<(String, serde_json::Value)> = Vec::new();

        if let Some(ref url) = input.url {
            set_clauses.push("url = $url".into());
            binds.push(("url".into(), serde_json::json!(url)));
        }
        if let Some(ref events) = input.events {
            set_clauses.push("events = $events".into());
            binds.push(("events".into(), serde_json::json!(events)));
        }
        if let Some(enabled) = input.enabled {
            set_clauses.push("enabled = $enabled".into());
            binds.push(("enabled".into(), serde_json::json!(enabled)));
        }
        if let Some(ref retry) = input.retry_policy {
            set_clauses.push("max_retries = $max_retries".into());
            set_clauses.push("initial_delay_secs = $initial_delay_secs".into());
            set_clauses.push("backoff_multiplier = $backoff_multiplier".into());
            binds.push(("max_retries".into(), serde_json::json!(retry.max_retries)));
            binds.push((
                "initial_delay_secs".into(),
                serde_json::json!(retry.initial_delay_secs),
            ));
            binds.push((
                "backoff_multiplier".into(),
                serde_json::json!(retry.backoff_multiplier),
            ));
        }
        // D-02: secret rotation — only SET when the caller supplied a new
        // (already-encrypted) secret; otherwise the stored secret is left
        // untouched.
        //
        // CA-08: the replaced secret becomes the previous one in the same
        // statement, so no reader and no crash sees one without the other.
        // SurrealDB evaluates every right-hand side on the row as it was
        // before the statement, so `secret` below is the old one wherever it
        // stands; it is written first all the same, which is right under
        // either reading (`tests/webhook_secret_rotation_test.rs`).
        let mut previous_expires_at = None;
        if let Some(ref secret) = input.secret {
            if input.secret_grace_secs == 0 {
                set_clauses.push("previous_secret = NONE".into());
                set_clauses.push("previous_secret_expires_at = NONE".into());
            } else {
                set_clauses.push("previous_secret = secret".into());
                set_clauses.push("previous_secret_expires_at = $previous_expires_at".into());
                previous_expires_at =
                    Some(Utc::now() + chrono::Duration::seconds(input.secret_grace_secs.into()));
            }
            set_clauses.push("secret = $secret".into());
            binds.push(("secret".into(), serde_json::json!(secret)));
        } else if input.end_secret_grace {
            set_clauses.push("previous_secret = NONE".into());
            set_clauses.push("previous_secret_expires_at = NONE".into());
        }
        let expected = if input.expected_secret.is_some() {
            " AND secret = $expected_secret"
        } else {
            ""
        };

        let sql = format!(
            "UPDATE type::record('webhook', $id) SET {} \
             WHERE tenant_id = $tenant_id{expected}",
            set_clauses.join(", ")
        );

        // Two updates of one row conflict; the loser runs again on what the
        // winner left, where `expected_secret` is checked anew.
        let rows = retry_on_write_conflict(|| async {
            let db = self.db.current();
            let mut query = db
                .query(&sql)
                .bind(("id", id.to_string()))
                .bind(("tenant_id", tenant_id.to_string()));
            if let Some(at) = previous_expires_at {
                query = query.bind(("previous_expires_at", at));
            }
            if let Some(ref expected) = input.expected_secret {
                query = query.bind(("expected_secret", expected.clone()));
            }
            for (key, val) in binds.clone() {
                query = query.bind((key, val));
            }
            let mut result = query
                .await
                .map_err(DbError::from)?
                .check()
                .map_err(|e| classify_write_error(e, "webhook"))?;
            result.take::<Vec<WebhookRow>>(0).map_err(DbError::from)
        })
        .await?;
        if rows.is_empty() && input.expected_secret.is_some() {
            // Not there (`NotFound`, from the read), or there with another
            // secret than the caller saw.
            self.get_by_id(tenant_id, id).await?;
            return Err(AxiamError::Conflict {
                reason: "the webhook's secret was changed at the same time; try again".into(),
            });
        }
        let row = take_first_or_not_found(rows, "webhook", &id.to_string())?;
        row.try_into_entry(id).map_err(Into::into)
    }

    async fn delete(&self, tenant_id: Uuid, id: Uuid) -> AxiamResult<()> {
        let result = self
            .db
            .current()
            .query(
                "DELETE type::record('webhook', $id) \
                 WHERE tenant_id = $tenant_id RETURN BEFORE",
            )
            .bind(("id", id.to_string()))
            .bind(("tenant_id", tenant_id.to_string()))
            .await
            .map_err(DbError::from)?;

        let mut result = result
            .check()
            .map_err(|e| DbError::Migration(e.to_string()))?;
        let rows: Vec<WebhookRow> = result.take(0).map_err(DbError::from)?;
        if rows.is_empty() {
            return Err(DbError::NotFound {
                entity: "webhook".into(),
                id: id.to_string(),
            }
            .into());
        }
        Ok(())
    }

    async fn list(
        &self,
        tenant_id: Uuid,
        pagination: Pagination,
    ) -> AxiamResult<PaginatedResult<Webhook>> {
        let tid = tenant_id.to_string();

        // See `SurrealUserRepository::list` for why the filter is applied to
        // both the count and the page.
        let search = search_filter(&pagination, &["name", "url"]);
        let search_term = search_bind(&pagination);

        let count_result = self
            .db
            .current()
            .query(format!(
                "SELECT count() AS total FROM webhook \
                 WHERE tenant_id = $tenant_id{search} GROUP ALL"
            ))
            .bind(("tenant_id", tid.clone()))
            .bind(("search", search_term.clone()))
            .await
            .map_err(DbError::from)?;
        let mut count_result = count_result
            .check()
            .map_err(|e| DbError::Migration(e.to_string()))?;
        let count_rows: Vec<CountRow> = count_result.take(0).map_err(DbError::from)?;

        let data_result = self
            .db
            .current()
            .query(format!(
                "SELECT meta::id(id) AS record_id, * FROM webhook \
                 WHERE tenant_id = $tenant_id{search} \
                 ORDER BY created_at DESC \
                 LIMIT $limit START $offset"
            ))
            .bind(("tenant_id", tid))
            .bind(("search", search_term))
            .bind(("limit", pagination.limit))
            .bind(("offset", pagination.offset))
            .await
            .map_err(DbError::from)?;
        let mut data_result = data_result
            .check()
            .map_err(|e| DbError::Migration(e.to_string()))?;
        let rows: Vec<WebhookRowWithId> = data_result.take(0).map_err(DbError::from)?;

        let items: Vec<Webhook> = rows
            .into_iter()
            .map(|r| r.try_into_entry())
            .collect::<Result<_, _>>()?;

        Ok(paginate(items, count_rows, &pagination))
    }

    async fn get_by_event(&self, tenant_id: Uuid, event_type: &str) -> AxiamResult<Vec<Webhook>> {
        let result = self
            .db
            .current()
            .query(
                "SELECT meta::id(id) AS record_id, * FROM webhook \
                 WHERE tenant_id = $tenant_id \
                 AND enabled = true \
                 AND events CONTAINS $event_type",
            )
            .bind(("tenant_id", tenant_id.to_string()))
            .bind(("event_type", event_type.to_string()))
            .await
            .map_err(DbError::from)?;

        let mut result = result
            .check()
            .map_err(|e| DbError::Migration(e.to_string()))?;
        let rows: Vec<WebhookRowWithId> = result.take(0).map_err(DbError::from)?;

        rows.into_iter()
            .map(|r| r.try_into_entry().map_err(Into::into))
            .collect()
    }
    async fn clear_expired_previous_secrets(&self, now: DateTime<Utc>) -> AxiamResult<u64> {
        // The condition is on the write: a rotation that opened a new window
        // since the sweep began keeps it. Rows without a window hold `NONE`,
        // which SurrealDB orders before every datetime, hence the first test.
        let rows = retry_on_write_conflict(|| async {
            let mut result = self
                .db
                .current()
                .query(
                    "UPDATE webhook SET previous_secret = NONE, previous_secret_expires_at = NONE \
                     WHERE previous_secret_expires_at IS NOT NONE \
                     AND previous_secret_expires_at <= $now",
                )
                .bind(("now", now))
                .await
                .map_err(DbError::from)?
                .check()
                .map_err(|e| classify_write_error(e, "webhook"))?;
            result.take::<Vec<WebhookRow>>(0).map_err(DbError::from)
        })
        .await?;
        Ok(rows.len() as u64)
    }
}
