//! TA-34 (P-9): a new installation is recorded as one that writes only bound
//! envelopes; an existing one is left as it is.

use surrealdb::Surreal;
use surrealdb::engine::local::{Db, Mem};

async fn database() -> Surreal<Db> {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    db
}

async fn recorded(db: &Surreal<Db>) -> Option<String> {
    let mut response = db
        .query("SELECT VALUE at_rest_format FROM _installation:at_rest")
        .await
        .unwrap();
    response
        .take::<Vec<String>>(0)
        .unwrap_or_default()
        .into_iter()
        .next()
}

#[tokio::test]
async fn a_new_database_is_recorded_as_envelope_only_and_stays_so() {
    let db = database().await;
    axiam_db::run_migrations(&db).await.unwrap();
    assert_eq!(recorded(&db).await.as_deref(), Some("envelope_only"));

    // A restart, or a second replica that waited for the lease.
    axiam_db::run_migrations(&db).await.unwrap();
    assert_eq!(recorded(&db).await.as_deref(), Some("envelope_only"));
}

#[tokio::test]
async fn replicas_that_start_together_record_one_new_installation() {
    let db = database().await;
    let (first, second) =
        tokio::join!(axiam_db::run_migrations(&db), axiam_db::run_migrations(&db));
    first.unwrap();
    second.unwrap();
    assert_eq!(recorded(&db).await.as_deref(), Some("envelope_only"));
}

/// A database that an earlier release migrated, or a restored backup of one,
/// has versions and no record: it must get none.
#[tokio::test]
async fn an_existing_installation_gets_no_record() {
    let db = database().await;
    axiam_db::run_migrations(&db).await.unwrap();
    db.query("REMOVE TABLE IF EXISTS _installation")
        .await
        .unwrap()
        .check()
        .unwrap();

    axiam_db::run_migrations(&db).await.unwrap();
    assert_eq!(recorded(&db).await, None);
}

/// What the server and `rekey` read, also beside a release without the record.
#[tokio::test]
async fn the_record_reads_as_a_format() {
    use axiam_core::at_rest::AtRestFormat;

    let db = database().await;
    let read = axiam_db::installation_at_rest_format(&db).await.unwrap();
    assert_eq!(read, None);
    axiam_db::run_migrations(&db).await.unwrap();
    let read = axiam_db::installation_at_rest_format(&db).await.unwrap();
    assert_eq!(read, Some(AtRestFormat::EnvelopeOnly));
}
