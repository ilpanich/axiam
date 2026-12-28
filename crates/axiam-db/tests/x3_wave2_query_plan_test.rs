//! X3 wave 2 — query-plan pins for the two new indexed lookups (D5/D10),
//! mirroring `authz_query_plan_test.rs`'s `EXPLAIN`-guard convention (see that
//! file's module docs for the `EXPLAIN` vocabulary this reuses).
//!
//! - `mds_entry.aaguid` — `MdsRepository::get_by_aaguid`, the registration-time
//!   policy lookup (D7/D8). This table is server-global and will accumulate
//!   every FIDO-certified authenticator model MDS knows (currently ~340), so a
//!   plan that degrades to `TableScan` turns a per-registration O(1) lookup
//!   into an O(entries) scan on every single WebAuthn registration attempt.
//! - `webauthn_attestation_policy.tenant_id` — the D5 policy-resolution
//!   lookup, on the registration hot path exactly like the authz checks
//!   `authz_query_plan_test.rs` already guards.

use serde_json::Value as Json;
use surrealdb::Surreal;
use surrealdb::engine::local::{Db, Mem};

/// Boot an in-memory SurrealDB with the production schema applied.
async fn fresh_db() -> Surreal<Db> {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();
    db
}

/// Recursively collect every `operator` value in an `EXPLAIN` plan tree.
fn operators(plan: &[Json]) -> Vec<String> {
    fn walk(node: &Json, out: &mut Vec<String>) {
        if let Some(op) = node.get("operator").and_then(|o| o.as_str()) {
            out.push(op.to_owned());
        }
        if let Some(children) = node.get("children").and_then(|c| c.as_array()) {
            for child in children {
                walk(child, out);
            }
        }
    }
    let mut out = Vec::new();
    for row in plan {
        walk(row, &mut out);
    }
    out
}

/// Recursively collect every `index` name referenced by an `IndexScan`.
fn indexes(plan: &[Json]) -> Vec<String> {
    fn walk(node: &Json, out: &mut Vec<String>) {
        if let Some(idx) = node
            .get("attributes")
            .and_then(|a| a.get("index"))
            .and_then(|i| i.as_str())
        {
            out.push(idx.to_owned());
        }
        if let Some(children) = node.get("children").and_then(|c| c.as_array()) {
            for child in children {
                walk(child, out);
            }
        }
    }
    let mut out = Vec::new();
    for row in plan {
        walk(row, &mut out);
    }
    out
}

fn assert_no_table_scan(plan: &[Json], what: &str) {
    let ops = operators(plan);
    assert!(
        !ops.iter().any(|o| o == "TableScan"),
        "{what} must not fall back to a full table scan; operators were {ops:?}, plan {plan:#?}"
    );
}

fn assert_uses_index(plan: &[Json], index: &str, what: &str) {
    let found = indexes(plan);
    assert!(
        found.iter().any(|i| i == index),
        "{what} must be served by index `{index}`; indexes used were {found:?}, plan {plan:#?}"
    );
}

// ---------------------------------------------------------------------------
// mds_entry.aaguid
// ---------------------------------------------------------------------------

#[tokio::test]
async fn mds_entry_aaguid_lookup_is_index_satisfied() {
    let db = fresh_db().await;
    let mut res = db
        .query("SELECT * FROM mds_entry WHERE aaguid = $aaguid LIMIT 1 EXPLAIN")
        .bind(("aaguid", "11111111-1111-1111-1111-111111111111".to_string()))
        .await
        .unwrap();
    let plan: Vec<Json> = res.take(0).unwrap();

    assert_no_table_scan(&plan, "mds_entry.aaguid lookup");
    assert_uses_index(&plan, "idx_mds_entry_aaguid", "mds_entry.aaguid lookup");
}

// ---------------------------------------------------------------------------
// webauthn_attestation_policy.tenant_id
// ---------------------------------------------------------------------------

#[tokio::test]
async fn webauthn_attestation_policy_tenant_lookup_is_index_satisfied() {
    let db = fresh_db().await;
    let mut res = db
        .query("SELECT * FROM webauthn_attestation_policy WHERE tenant_id = $tenant_id EXPLAIN")
        .bind((
            "tenant_id",
            "22222222-2222-2222-2222-222222222222".to_string(),
        ))
        .await
        .unwrap();
    let plan: Vec<Json> = res.take(0).unwrap();

    assert_no_table_scan(&plan, "webauthn_attestation_policy.tenant_id lookup");
    assert_uses_index(
        &plan,
        "idx_webauthn_attestation_policy_tenant",
        "webauthn_attestation_policy.tenant_id lookup",
    );
}

// ---------------------------------------------------------------------------
// rate_limit_bucket.updated_at (v109)
// ---------------------------------------------------------------------------

/// The selection of `SurrealRateLimitBucketRepository::delete_stale_once`
/// (#676, R111W3-04 (e)), read from the constant the sweep itself uses
/// (#773), so the two cannot drift. The caller binds `$cutoff`, and the
/// planner serves `updated_at < $cutoff` from `rate_limit_bucket_updated_at`.
/// SurrealDB 4 stopped doing that for `time::now() - duration::from_secs(..)`,
/// which is why the bound moved out of the query; a plan that scans would make
/// every pass of the server's sweep read a table holding a row per hint,
/// client IP and endpoint.
#[tokio::test]
async fn rate_limit_bucket_sweep_selection_is_index_satisfied() {
    let db = fresh_db().await;
    let mut res = db
        .query(format!(
            "{} EXPLAIN",
            axiam_db::repository::RATE_LIMIT_BUCKET_SWEEP_SELECTION
        ))
        .bind(("cutoff", chrono::Utc::now()))
        .bind(("limit", 500_i64))
        .await
        .unwrap();
    let plan: Vec<Json> = res.take(0).unwrap();

    assert_no_table_scan(&plan, "rate_limit_bucket sweep selection");
    assert_uses_index(
        &plan,
        "rate_limit_bucket_updated_at",
        "rate_limit_bucket sweep selection",
    );
}

// ---------------------------------------------------------------------------
// SCIM-SEARCH: `externalId eq` on users and groups
// ---------------------------------------------------------------------------

/// The filters of `list_by_external_id` in the user and the group repository.
#[tokio::test]
async fn external_id_searches_are_index_satisfied() {
    let db = fresh_db().await;
    for (table, status, index) in [
        (
            "user",
            " status != 'Deleted' AND",
            "idx_user_tenant_scim_external_id",
        ),
        ("group", "", "idx_group_tenant_scim_external_id"),
    ] {
        for (select, rest) in [
            ("count() AS total", "GROUP ALL"),
            ("*", "ORDER BY created_at ASC LIMIT 100 START 0"),
        ] {
            let mut res = db
                .query(format!(
                    "SELECT {select} FROM {table} WHERE tenant_id = $tenant_id AND{status} \
                     metadata.scim.externalId = $external_id {rest} EXPLAIN"
                ))
                .bind(("tenant_id", uuid::Uuid::new_v4().to_string()))
                .bind(("external_id", "ext".to_string()))
                .await
                .unwrap();
            let plan: Vec<Json> = res.take(0).unwrap();
            let what = format!("{table} externalId search");
            assert_no_table_scan(&plan, &what);
            // A count one index answers whole is shown without its name; without
            // that index the plan is an `IndexScan` and a `Filter`.
            if operators(&plan).iter().any(|o| o == "IndexCountScan") {
                continue;
            }
            assert_uses_index(&plan, index, &what);
        }
    }
}

/// CONSENT-IP: a page of `clear_removed_accounts_client_data` reads a range of
/// record keys and stops at its limit; it neither filters nor sorts the table.
#[tokio::test]
async fn a_consent_sweep_page_reads_only_its_key_range() {
    let db = fresh_db().await;
    let mut res = db
        .query(format!(
            "SELECT id FROM consent:⟨{}⟩>.. LIMIT 500 EXPLAIN",
            uuid::Uuid::nil()
        ))
        .await
        .unwrap();
    let plan: Vec<Json> = res.take(0).unwrap();
    assert_eq!(operators(&plan), ["SelectProject", "Limit", "RecordIdScan"]);
}

/// SESSION-SWEEP: a page of either sweep reads a range of record keys and stops
/// at its limit, whatever the table holds. The selections are the sweep's own.
#[tokio::test]
async fn a_session_sweep_page_reads_only_its_key_range() {
    let db = fresh_db().await;
    for table in ["session", "session_client"] {
        let page = axiam_db::repository::session_sweep_page(table, uuid::Uuid::nil());
        let mut res = db
            .query(format!("{page} EXPLAIN"))
            .bind(("limit", 500_i64))
            .bind(("before", chrono::Utc::now()))
            .await
            .unwrap();
        let plan: Vec<Json> = res.take(0).unwrap();
        assert_eq!(
            operators(&plan),
            ["SelectProject", "Limit", "RecordIdScan"],
            "{table}: {plan:#?}"
        );
    }
}

/// SESSION-SWEEP: what the sweep looks up for a row is an index read on both
/// columns, so it does not grow with the tenant's tokens or sessions. That holds
/// for bound parameters only, hence no variable of a closure or loop in them.
#[tokio::test]
async fn the_lookups_of_the_session_sweep_use_both_index_columns() {
    use axiam_db::repository::{session_sweep_lineage_read, session_sweep_token_reads};
    let db = fresh_db().await;
    let mut lookups = session_sweep_token_reads(7).to_vec();
    lookups.push(session_sweep_lineage_read(7));
    for lookup in lookups {
        let mut res = db
            .query(format!("{lookup} EXPLAIN"))
            .bind(("before", chrono::Utc::now()))
            .bind(("tenant_7", "the-tenant"))
            .bind(("session_7", "the-session"))
            .bind(("lineage_7", "the-session"))
            .await
            .unwrap();
        let plan: Vec<Json> = res.take(0).unwrap();
        assert!(
            serde_json::to_string(&plan)
                .unwrap()
                .contains("['the-tenant', 'the-session']"),
            "{lookup}: {plan:#?}"
        );
    }
}
